"""Offline gateway regressions for the CodeArts first-frame deadline."""

import concurrent.futures
import contextlib
import http.client
import io
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

from _isolated_dirs import isolated_data_dirs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TMP = isolated_data_dirs("first-frame-deadline-")

import ca_deadline
import ca_proxy as P


_BUDGET = 10.0
_KEY = "deadline-test-account"
_SESSION = {
    "accessKey": "test-ak", "secretKey": "test-sk", "securitytoken": "test-token",
    "account": {"id": _KEY, "label": "deadline test"},
}
_SESSION_ID = "deadline-test-session"

_NOISE = (b': upstream heartbeat\n\ndata: not-json\n\ndata: {}\n\n'
          b'{"choices":[{"delta":{"role":"assistant"}}]}\n\n'
          b'data: {"choices":[]}\n\n')
_FIRST = b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'
_LATE = b'data: {"choices":[{"delta":{"content":"after-budget"}}]}\n\n'
_TAIL = b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
_TERMINAL = {
    "chat": b"data: [DONE]\n\n",
    "responses": b"event: response.completed\n",
    "messages": b"event: message_stop\n",
}


class _Handler(P.Handler):
    def __init__(self, endpoint):
        self.path = "/v1/" + ("chat/completions" if endpoint == "chat" else endpoint)
        self.request_version = "HTTP/1.1"
        self.headers = {}
        self.wfile = io.BytesIO()
        self.status_lines = []

    def log_request(self, *args):
        pass

    def send_response_only(self, code, message=None):
        self.status_lines.append(code)
        super().send_response_only(code, message)

    def _client_disconnected(self):
        return False

    def run_stream(self, endpoint, request=None):
        if request is None:
            request = {"model": "glm-5.3", "stream": True,
                       "messages": [{"role": "user", "content": "hi"}]}
        if endpoint == "chat":
            return self._handle_codearts_chat_stream(request)
        if endpoint == "responses":
            return self._responses_codearts_stream(request, set(), {}, {})
        return self._messages_codearts_stream(request, self._anthropic_error)


class _Response:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.close_count = 0

    def read1(self, size):
        return next(self.chunks, b"")

    def close(self):
        self.close_count += 1


class Request400Tests(unittest.TestCase):
    @staticmethod
    def _call(ref, args):
        return {"type": "function", "id": ref,
                "function": {"name": "private-function", "arguments": args}}

    def test_counts_only_adjacent_pairs_and_checks_argument_structure(self):
        calls = [self._call("a", "{}"), self._call("b", "[]"),
                 self._call("b", "{broken"), self._call("c", {}),
                 self._call([], "  "), None]
        messages = [{"role": "assistant", "tool_calls": calls},
                    {"role": "tool", "tool_call_id": "b", "content": "x"},
                    {"role": "tool", "tool_call_id": "a", "content": "y"},
                    {"role": "tool", "tool_call_id": "a", "content": "z"},
                    {"role": "user", "content": [{"type": "image_url"}, {"text": "hi"}]},
                    {"role": "tool", "tool_call_id": "c", "content": "late"},
                    {"role": "tool", "tool_call_id": {}, "content": ""}]
        payload = {"tools": [None, {"type": "function", "function": {
            "name": "private-tool", "parameters": []}}]}
        before = json.dumps([payload, messages])
        with mock.patch.object(json, "dumps", side_effect=AssertionError("serialized")):
            stats = P._codearts_400_shape(payload, messages, 128)
        self.assertEqual(json.dumps([payload, messages]), before)
        self.assertTrue(all(type(v) is int for v in stats.values()))
        expected = dict(calls=6, paired=2, unmatched_calls=4, orphan_results=3,
                        missing_call_id=2, duplicate_call_id=1, duplicate_result_id=1,
                        missing_result_id=1, bad_calls=1, bad_schema=1, bad_tools=1,
                        args_missing=1, args_invalid_json=1, args_non_object=1,
                        args_non_string=1, args_empty=1, chars=9, images=1, parts=2)
        self.assertEqual({key: stats[key] for key in expected}, expected)

    def test_large_arguments_have_per_call_and_total_parse_limits(self):
        chunk = '{}' + ' ' * 65534
        calls = [self._call("big", chunk * 16)] + [self._call(str(i), chunk) for i in range(5)]
        with mock.patch.object(json, "loads", wraps=json.loads) as parse:
            stats = P._codearts_400_shape({}, [{"role": "assistant", "tool_calls": calls}], 1)
        self.assertEqual(parse.call_count, 4)
        self.assertEqual(stats["args_unchecked"], 2)
        self.assertEqual(stats["arg_chars"], 21 * len(chunk))
        self.assertEqual(stats["max_arg_chars"], 16 * len(chunk))

    def _run(self, endpoint, source, broken=False):
        handler = _Handler(endpoint)
        pool = mock.Mock()
        pool.acquire.return_value = (_SESSION, _KEY)
        released = threading.Event()
        pool.release.side_effect = lambda _: released.set()
        request = {"model": "glm-5.3", "stream": True, "max_tokens": 123,
                   "messages": [{"role": "user", "content": "private-text"}],
                   "tools": [{"type": "function", "function": {"name": "private-function"}}],
                   "tool_choice": "private-choice", "private-key": "private-secret"}
        # 模拟投影后的消息，确保日志取的是 open_chat 收到的版本。
        sent = [{"role": "assistant", "tool_calls": [self._call("private-id", "private-arg")]},
                {"role": "tool", "tool_call_id": "private-id", "content": "private-result"}]
        text = '{"error_code":"InferHub.001001005.400","error_msg":"param is invalid"}'
        chunks = [_LATE] if source == "partial" else []
        chunks.append(b"data: " + text.encode() + b"\n\n")
        response = _Response(chunks)
        result = (400, None, text) if source == "http" else (200, response, "")
        with mock.patch.object(P, "_CODEARTS_POOL", pool), \
             mock.patch.object(P, "codearts_session_busy", return_value=(_SESSION_ID, True, "ok")), \
             mock.patch.object(P, "codearts_session_idle", return_value=(True, "ok")), \
             mock.patch.object(P, "_codearts_extra", return_value=None), \
             mock.patch.object(P, "prune_history_for_upstream", return_value=sent), \
             mock.patch.object(P.ca_codearts, "open_chat", return_value=result) as upstream, \
             mock.patch.object(P, "_codearts_400_shape", wraps=P._codearts_400_shape) as shape, \
             mock.patch.object(P, "_codearts_request_shape") as old_shape, \
             mock.patch.object(P, "dump_failed_request") as dump, \
             mock.patch.object(P, "record_error") as errors, \
             mock.patch.object(P, "record_usage") as usage, \
             mock.patch.object(P, "log") as logs:
            if broken:
                shape.side_effect = ValueError("private-exception")
            handler.run_stream(endpoint, request)
            self.assertTrue(released.wait(2))
        upstream.assert_called_once()
        sent_max_tokens = upstream.call_args.kwargs["max_tokens"]
        shape.assert_called_once_with(request, sent, sent_max_tokens)
        self.assertIs(shape.call_args.args[1], upstream.call_args.args[4])
        old_shape.assert_not_called()
        dump.assert_not_called()
        errors.assert_called_once()
        self.assertEqual(errors.call_args.args[1], 400)
        usage.assert_not_called()
        lines = [call.args[0] for call in logs.call_args_list]
        self.assertNotIn("private-", "\n".join(lines))
        diagnostic = [line for line in lines if line.startswith("codearts 400 request shape:")]
        if broken:
            self.assertEqual(diagnostic, [])
        else:
            self.assertEqual(len(diagnostic), 1)
            kind = "http" if source == "http" else "sse"
            self.assertRegex(diagnostic[0], r"^codearts 400 request shape: source=" + kind +
                             r"(?: [a-z_]+=\d+)+$")
            for field in ("paired=1", "args_invalid_json=1", "msgs=2", "max_tokens=%d" % sent_max_tokens):
                self.assertIn(field, diagnostic[0].split())
        wire = handler.wfile.getvalue()
        self.assertIn(b"param is invalid", wire)
        if source == "partial":
            self.assertEqual(handler.status_lines, [200])
            self.assertIn(b"after-budget", wire)
            self.assertIn({"chat": b'"error":', "responses": b"event: response.failed",
                           "messages": b"event: error"}[endpoint], wire)
        else:
            self.assertEqual(handler.status_lines, [400])
            self.assertEqual(json.loads(wire.split(b"\r\n\r\n", 1)[1])["error"]["type"],
                             "invalid_request_error")

    def test_http_and_sse_400_before_and_after_headers(self):
        for endpoint in _TERMINAL:
            for source in ("http", "sse", "partial"):
                with self.subTest(endpoint=endpoint, source=source):
                    self._run(endpoint, source)

    def test_diagnostic_failure_preserves_error(self):
        for source in ("http", "sse", "partial"):
            with self.subTest(source=source):
                self._run("chat", source, broken=True)


class FirstFrameDeadlineTests(unittest.TestCase):
    def test_upload_retry_requires_unsent_suffix_and_budget(self):
        for final, budget, attempts in ((False, 210, 2), (True, 210, 1), (False, 10, 1)):
            with self.subTest(final=final, budget=budget):
                handler = _Handler("chat")
                pool = mock.Mock()
                pool.acquire.return_value = (_SESSION, _KEY)
                error = P.ca_upstream_pool.UploadTimeout(True, final)
                def timeout(*args, deadline, **kwargs):
                    deadline.uploads.append(dict(attempt=deadline.attempts, stalled=1))
                    raise P.urllib.error.URLError(error)
                with mock.patch.multiple(P, _CODEARTS_POOL=pool,
                                         CODEARTS_OPEN_BUDGET=budget,
                                         CODEARTS_BUSY_DELAYS=(0, 0, 0)), \
                     mock.patch.object(P, "codearts_session_busy",
                                       return_value=(_SESSION_ID, True, "ok")), \
                     mock.patch.object(P, "codearts_session_idle", return_value=(True, "ok")), \
                     mock.patch.object(P, "_codearts_extra", return_value=None), \
                     mock.patch.object(P, "upstream_timeouts", return_value=(90, 90)), \
                     mock.patch.object(P.ca_settings, "egress_backoff_enabled", return_value=False), \
                     mock.patch.object(P.ca_codearts, "open_chat", side_effect=timeout) as post, \
                     mock.patch.object(P, "record_error") as errors, mock.patch.object(P, "log") as logs:
                    handler.run_stream("chat")
                self.assertEqual(post.call_count, attempts)
                self.assertEqual(pool.release.call_count, attempts)
                self.assertEqual(handler.status_lines, [502])
                errors.assert_called_once()
                uploads = [c.args[0] for c in logs.call_args_list
                           if c.args[0].startswith("codearts chat upload:")]
                self.assertEqual(len(uploads), attempts)
                self.assertIn("seq=%d attempt=%d stalled=1" % (attempts, attempts), uploads[-1])

    def _run(self, endpoint, scenario):
        handler = _Handler(endpoint)
        now = 100.0
        released = threading.Event()
        pool = mock.Mock(spec=["acquire", "release", "remember", "penalize"])
        pool.acquire.return_value = (_SESSION, _KEY)
        pool.release.side_effect = lambda key: released.set()
        reached_upstream = scenario != "no_account"

        def assert_uncommitted():
            self.assertEqual(handler.status_lines, [])
            self.assertEqual(handler.wfile.getvalue(), b"")

        def chunks():
            nonlocal now
            if scenario == "done_only":
                now = 101.0
                yield b"data: [DONE]\n\n"
                return
            yield _NOISE
            assert_uncommitted()
            if scenario == "completed":
                now = 108.0
                yield _FIRST
                self.assertEqual(handler.status_lines, [200])
            now = 111.0
            yield _LATE
            yield _TAIL

        response = _Response(chunks())

        def open_chat(*args, deadline, **kwargs):
            nonlocal now
            assert_uncommitted()
            if scenario == "headers":
                with deadline.phase("headers"):
                    now = 111.0
                    deadline.check()
                    self.fail("header deadline was not enforced")
            # Most of the total budget has already gone before the body starts.
            now = 107.0
            return 200, response, ""

        if scenario == "no_account":
            def no_account(*_args, **_kwargs):
                nonlocal now
                now = 109.999     # the wait gave out right at the budget
                return None, None
            pool.acquire.side_effect = no_account

        deadline_type = ca_deadline.Deadline

        def make_deadline(seconds, **kwargs):
            return deadline_type(seconds, clock=lambda: now)

        with mock.patch.object(ca_deadline, "Deadline", side_effect=make_deadline), \
             mock.patch.multiple(P, CODEARTS_OPEN_BUDGET=_BUDGET,
                                 CODEARTS_OPEN_BUDGET_CEILING=_BUDGET), \
             mock.patch.object(P, "_CODEARTS_POOL", pool), \
             mock.patch.object(P, "codearts_session_busy",
                               return_value=(_SESSION_ID, True, "ok")), \
             mock.patch.object(P, "codearts_session_idle", return_value=(True, "ok")) as idle, \
             mock.patch.object(P, "_codearts_extra", return_value=None), \
             mock.patch.object(P.ca_codearts, "open_chat", side_effect=open_chat) as upstream, \
             mock.patch.object(P.ca_codearts, "heartbeat",
                               side_effect=AssertionError("unexpected heartbeat")), \
             mock.patch.object(P, "record_error") as errors, \
             mock.patch.object(P, "record_usage") as usage, \
             mock.patch.object(P, "log") as logs, \
             mock.patch.object(handler, "_codearts_open_lease",
                               wraps=handler._codearts_open_lease) as open_lease:
            handler.run_stream(endpoint)
            if reached_upstream:
                self.assertTrue(released.wait(2), "the upstream account slot was not released")

        pool.acquire.assert_called_once()
        open_lease.assert_called_once()
        deadline = open_lease.call_args.kwargs["deadline"]
        self.assertIsInstance(deadline, deadline_type)
        if reached_upstream:
            pool.release.assert_called_once_with(_KEY)
            idle.assert_called_once()
            self.assertEqual(idle.call_args.args[1], _SESSION_ID)
            self.assertEqual(response.close_count, 0 if scenario == "headers" else 1)
            upstream.assert_called_once()
            self.assertIs(upstream.call_args.kwargs["deadline"], deadline)
        else:
            pool.release.assert_not_called()
            idle.assert_not_called()
            upstream.assert_not_called()

        wire = io.BytesIO(handler.wfile.getvalue())
        status_line = wire.readline()
        self.assertRegex(status_line, rb"^HTTP/1\.[01] \d{3} ")
        status = {"completed": 200, "done_only": 502}.get(scenario, 504)
        self.assertEqual(int(status_line.split()[1]), status, handler.wfile.getvalue())
        self.assertEqual(handler.status_lines, [status], "multiple status lines sent")
        headers = http.client.parse_headers(wire)

        timing = [str(call.args[0]) for call in logs.call_args_list
                  if str(call.args[0]).startswith("codearts stream timing:")]
        self.assertEqual(len(timing), 1, logs.call_args_list)
        self.assertIn("attempts=%d" % (0 if scenario == "no_account" else 1), timing[0])
        self.assertIn("budget_ms=10000", timing[0])
        self.assertFalse(any(call.args[0].startswith("codearts 400 request shape:")
                             for call in logs.call_args_list))
        if scenario == "completed":
            if endpoint == "chat":
                shapes = [call.args[0] for call in logs.call_args_list
                          if call.args[0].startswith("chat stream open:")]
                self.assertEqual(len(shapes), 1)
                self.assertIn("msgs=1 parts=0 chars=2 tchars=0 acall=0", shapes[0])
            self.assertIn("to_first_frame_ms=8000", timing[0])
            self.assertIn("after_first_frame_ms=3000", timing[0])
            errors.assert_not_called()
            usage.assert_called_once()
            self.assertEqual(usage.call_args.kwargs["outcome"], "completed")
        elif scenario == "done_only":
            self.assertIn("outcome=no_frame", timing[0])
            errors.assert_called_once()
            self.assertEqual(errors.call_args.args[1], 502)
            usage.assert_not_called()
        else:
            phase = "account" if scenario == "no_account" else scenario
            self.assertIn("outcome=deadline", timing[0])
            self.assertIn("phase=" + phase, timing[0])
            self.assertRegex(timing[0], r"\b" + phase + r"_ms=\d+")
            errors.assert_called_once()
            self.assertEqual(errors.call_args.args[1], 504)
            usage.assert_not_called()

        return headers.get_content_type(), wire.read()

    def _assert_timeout(self, endpoint, scenario):
        content_type, body = self._run(endpoint, scenario)
        self.assertEqual(content_type, "application/json")
        envelope = json.loads(body)
        self.assertTrue(envelope["error"]["message"])
        if endpoint == "messages":
            self.assertEqual(envelope["type"], "error")
        else:
            self.assertEqual(envelope["error"]["code"], 504)

    def test_missing_first_frame_returns_one_json_504(self):
        for endpoint in _TERMINAL:
            with self.subTest(endpoint=endpoint):
                self._assert_timeout(endpoint, "first_frame")

    def test_headers_deadline_returns_one_json_504(self):
        for endpoint in _TERMINAL:
            with self.subTest(endpoint=endpoint):
                self._assert_timeout(endpoint, "headers")

    def test_generation_continues_past_budget_after_first_valid_frame(self):
        for endpoint, terminal in _TERMINAL.items():
            with self.subTest(endpoint=endpoint):
                content_type, body = self._run(endpoint, "completed")
                self.assertEqual(content_type, "text/event-stream")
                self.assertIn(b"after-budget", body)
                self.assertIn(terminal, body)


    def test_account_wait_running_out_at_the_budget_is_the_deadline(self):
        # 账号池的等待以剩余预算为限，而等待原语可能比单调时钟早一点返回。
        # 这时不能当成「没号」回 429/503 —— 预算其实已经用完，该回 504。
        for endpoint in _TERMINAL:
            with self.subTest(endpoint=endpoint):
                self._assert_timeout(endpoint, "no_account")

    def test_stream_without_a_valid_frame_is_a_failure_not_an_empty_answer(self):
        # 只有 [DONE]、一帧有效事件都没有：不算首帧，也不能 200 + 一条空回答
        # 盖章成成功（Messages 入口以前会补出 message_start/stop）。
        for endpoint in ("responses", "messages"):
            with self.subTest(endpoint=endpoint):
                content_type, body = self._run(endpoint, "done_only")
                self.assertEqual(content_type, "application/json")
                self.assertTrue(json.loads(body)["error"]["message"])
                self.assertNotIn(b"response.completed", body)
                self.assertNotIn(b"message_stop", body)

    def test_sts_wait_waking_early_still_ends_at_the_deadline(self):
        # Future.result 这类等待可能比单调时钟的截止点早一点回来（Windows 上
        # 时钟粒度 ~15ms）。全量并行跑时真出现过：check() 判成「还没到期」，
        # 原始 TimeoutError 漏出去成了 500。这里模拟「提前 30ms 醒」。
        release = threading.Event()

        class EarlyFuture(concurrent.futures.Future):
            def result(self, timeout=None):
                if timeout is not None:
                    time.sleep(max(0.0, timeout - 0.03))
                    raise TimeoutError()
                return super().result()

        def slow_refresh(_sess):
            release.wait(2)
            return _SESSION

        deadline = ca_deadline.Deadline(0.12)
        self.addCleanup(deadline.close)
        with mock.patch.object(P, "_ensure_fresh", slow_refresh), \
             mock.patch.object(concurrent.futures, "Future", EarlyFuture):
            try:
                with self.assertRaises(ca_deadline.DeadlineExceeded) as caught:
                    P._await_codearts_refresh(_SESSION, deadline)
            finally:
                release.set()
        self.assertEqual(caught.exception.stage, "sts_refresh")
        elapsed = time.monotonic() - deadline.started_at
        self.assertGreaterEqual(elapsed, 0.11, elapsed)
        self.assertLess(elapsed, 0.12 + 0.5, elapsed)

    def test_retry_uses_the_original_deadline_and_does_not_wait_for_idle(self):
        handler = _Handler("chat")
        now = 100.0
        seen = []
        idle_can_finish = threading.Event()
        slots_returned = threading.Event()
        pool = mock.Mock()
        pool.acquire.return_value = (_SESSION, _KEY)
        pool.release.side_effect = lambda _: (
            slots_returned.set() if pool.release.call_count == 2 else None)

        def send(*args, deadline, **kwargs):
            nonlocal now
            seen.append((deadline, deadline.remaining(), kwargs["session_retry"]))
            if len(seen) == 1:
                now += 3
                raise ConnectionResetError("test first attempt")
            with deadline.phase("upload"):
                now = 110
                deadline.check()

        def idle(cred, session_id, *, deadline=None):
            if deadline is None:
                self.assertTrue(idle_can_finish.wait(2))
            return True, "ok"

        deadline_type = ca_deadline.Deadline
        with mock.patch.object(ca_deadline, "Deadline", side_effect=lambda seconds:
                               deadline_type(seconds, clock=lambda: now)), \
             mock.patch.multiple(P, CODEARTS_OPEN_BUDGET=10.0, CODEARTS_OPEN_BUDGET_CEILING=10.0,
                                 CODEARTS_BUSY_DELAYS=(0,), CODEARTS_FAST_RETRY_COST=1.0), \
             mock.patch.object(P, "upstream_timeouts", return_value=(1.0, 5.0)), \
             mock.patch.object(P.ca_settings, "egress_backoff_enabled", return_value=False), \
             mock.patch.object(P, "_CODEARTS_POOL", pool), \
             mock.patch.object(P, "codearts_session_busy", return_value=(_SESSION_ID, True, "ok")), \
             mock.patch.object(P, "codearts_session_idle", side_effect=idle), \
             mock.patch.object(P, "_codearts_extra", return_value=None), \
             mock.patch.object(P.ca_codearts, "open_chat", side_effect=send), \
             mock.patch.object(P, "record_error") as errors:
            try:
                handler.run_stream("chat")
                self.assertEqual(handler.status_lines, [504])
                self.assertFalse(slots_returned.is_set())
                self.assertEqual([(remaining, retry) for _, remaining, retry in seen],
                                 [(10.0, 0), (7.0, 1)])
                self.assertIs(seen[0][0], seen[1][0])
                errors.assert_called_once()
                self.assertIn("during upload", errors.call_args.args[2])
            finally:
                idle_can_finish.set()
                self.assertTrue(slots_returned.wait(2))

    def test_sts_wait_is_bounded_on_every_supported_python(self):
        # concurrent.futures.TimeoutError 到 3.11 才成为内建 TimeoutError 的
        # 别名；项目支持 3.9+。选号时的 STS 续期等待超时，在任何版本上都必须
        # 以 DeadlineExceeded（→ 504）收场，不能漏出一条并发库异常。
        # 「legacy」分支在 3.11+ 上模拟旧语义：Future.result 抛一个与内建
        # TimeoutError 无继承关系的异常。
        legacy_modes = ((False, True) if concurrent.futures.TimeoutError is TimeoutError
                        else (False,))
        for legacy in legacy_modes:
            with self.subTest(legacy_timeout_error=legacy):
                started = threading.Event()
                release = threading.Event()
                slots = P._REQUEST_STS_SLOTS
                free = slots._value

                def slow_refresh(_sess):
                    started.set()
                    release.wait(2)
                    return _SESSION

                patches = [mock.patch.object(P, "_ensure_fresh", slow_refresh)]
                if legacy:
                    class LegacyTimeoutError(Exception):
                        pass

                    class LegacyFuture(concurrent.futures.Future):
                        def result(self, timeout=None):
                            try:
                                return super().result(timeout)
                            except TimeoutError as exc:
                                raise LegacyTimeoutError from exc

                    patches += [mock.patch.object(concurrent.futures, "Future", LegacyFuture),
                                mock.patch.object(concurrent.futures, "TimeoutError",
                                                  LegacyTimeoutError)]
                deadline = ca_deadline.Deadline(0.1)
                self.addCleanup(deadline.close)
                with contextlib.ExitStack() as stack:
                    for patch in patches:
                        stack.enter_context(patch)
                    with self.assertRaises(ca_deadline.DeadlineExceeded) as caught:
                        P._await_codearts_refresh(_SESSION, deadline)
                    self.assertEqual(caught.exception.stage, "sts_refresh")
                    self.assertTrue(started.is_set())
                    self.assertTrue(deadline.expired())
                    # 调用方走了，但一次性 token 的续期仍要跑完并归还名额。
                    release.set()
                    for _ in range(300):
                        if slots._value == free:
                            break
                        time.sleep(0.01)
                    self.assertEqual(slots._value, free, "STS refresh slot leaked")


class MetadataRefreshTests(unittest.TestCase):
    def setUp(self):
        self.C = P.ca_codearts
        self.model = "glm-5.3"
        self.cred = ("test-ak", "test-sk", "test-token")
        self.now = 10000.0
        self.workers = []
        self.release = threading.Event()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.addCleanup(self._join_workers)
        self.thinking = self.C._MetadataRefresh("test-thinking-refresh")
        self.directory = self.C._MetadataRefresh("test-limits-refresh")
        self.patch(self.C, "_THINKING_REFRESH", self.thinking)
        self.patch(self.C, "_MODEL_LIMITS_REFRESH", self.directory)
        self.patch(self.C, "_THINKING_STRENGTHS", {})
        self.patch(self.C, "_MODEL_LIMITS_REFRESHED_AT", [self.now - 3601])
        self.patch(self.C, "BUILTIN_MODEL_LIMITS", {self.model: (1000, 100)})
        self.patch(self.C, "_MODEL_META", {})
        self.patch(self.C, "_MODEL_INDEX", None)
        self.patch(self.C, "_BUILTIN_DIRECTORY_GENERATION", 0)
        self.patch(self.C, "_EXTRA_MODELS", set())
        self.patch(self.C, "_EXTRA_MODELS_SEEN", set())
        self.patch(self.C, "_DIRECTORY_SEEN", set())
        self.patch(self.C, "_DROPPED_MODELS", set())
        self.patch(self.C, "_MODEL_VISION", {})
        self.patch(self.C, "time", mock.Mock(time=lambda: self.now,
                                             monotonic=lambda: self.now))
        real_thread = threading.Thread

        def keep_worker(**kwargs):
            worker = real_thread(**kwargs)
            self.workers.append(worker)
            return worker

        self.patch(self.C, "threading", mock.Mock(Thread=keep_worker))
        self.patch(self.C, "_qlog", mock.Mock())

    def patch(self, obj, key, value):
        return self.stack.enter_context(mock.patch.object(obj, key, value))

    def _join_workers(self):
        self.release.set()
        for worker in self.workers:
            worker.join(3)
            self.assertFalse(worker.is_alive())

    def test_inference_opens_while_both_stale_refreshes_are_blocked(self):
        started = [threading.Event(), threading.Event()]
        main_deadline = ca_deadline.Deadline(10)
        self.addCleanup(main_deadline.close)
        self.C._THINKING_STRENGTHS[self.model] = (self.now - 1, (), True)
        other = "GLM-5.2"
        self.C._THINKING_STRENGTHS[other] = (self.now - 1, ("high",), True)
        budgets = []

        def blocked(index, data, *, deadline, **kwargs):
            budgets.append(deadline)
            started[index].set()
            if not self.release.wait(3):
                raise TimeoutError("test refresh was not released")
            return data

        variants = self.patch(self.C, "thinking_variants", mock.Mock(side_effect=
            lambda *a, **k: blocked(0, {self.model: {"strengths": ["high"]}}, **k)))
        builtin = self.patch(self.C, "builtin_models", mock.Mock(side_effect=
            lambda *a, **k: blocked(1, [{"model_id": self.model}], **k)))
        self.patch(self.C, "agent_center_agents", mock.Mock(return_value={"agents": [{"agent_id": "agent"}]}))
        self.patch(self.C, "agent_center_agent_detail", mock.Mock(return_value={
            "gpts": {"models": [{"model_parameters": {"model_id": self.model,
                                                      "input_length": 2000, "max_tokens": 200}}]}}))
        pool = mock.Mock(spec=["acquire", "release", "remember", "penalize"])
        pool.acquire.return_value = (_SESSION, _KEY)
        self.patch(P, "_CODEARTS_POOL", pool)
        self.patch(P, "codearts_session_busy", mock.Mock(return_value=(_SESSION_ID, True, "ok")))
        self.patch(P, "codearts_session_idle", mock.Mock(return_value=(True, "ok")))
        self.patch(P, "log", mock.Mock())
        self.patch(P, "_touch_codearts_state", mock.Mock()) if hasattr(P, "_touch_codearts_state") else None
        handler = _Handler("messages")
        payload = {"model": self.model, "reasoning_effort": "high"}
        response = _Response([])

        def open_chat(*args, **kwargs):
            self.assertTrue(all(event.wait(2) for event in started))
            self.assertFalse(self.release.is_set())
            self.assertIs(kwargs["deadline"], main_deadline)
            self.assertNotIn("reasoning_effort", kwargs["extra"] or {})
            self.assertEqual(self.C.BUILTIN_MODEL_LIMITS[self.model], (1000, 100))
            # Same and different model hits cannot enqueue more refreshes.
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                list(executor.map(lambda name: P._codearts_extra({"model": name}, self.cred),
                                  [self.model, other] * 8))
            self.assertEqual((variants.call_count, builtin.call_count), (1, 1))
            return 200, response, ""

        upstream = self.patch(self.C, "open_chat", mock.Mock(side_effect=open_chat))
        error, lease = handler._codearts_open_lease(payload, self.model, [], 100,
            fail=handler._anthropic_error, anthropic=True, deadline=main_deadline)
        self.assertIsNone(error)
        self.assertIsNotNone(lease)
        lease.close()
        upstream.assert_called_once()
        self.assertEqual(len(budgets), 2)
        self.assertTrue(all(d is not main_deadline for d in budgets))
        self.assertEqual(sorted(d.seconds for d in budgets), [8.0, 15.0])
        self._join_workers()
        self.assertEqual(self.C.BUILTIN_MODEL_LIMITS[self.model], (2000, 200))
        self.assertEqual(P._codearts_extra(payload, self.cred)["reasoning_effort"], "high")
        self.assertEqual((variants.call_count, builtin.call_count), (1, 1))

    def test_failed_refresh_keeps_verified_data_and_backs_off(self):
        cached = (self.now - 1, (), True)
        self.C._THINKING_STRENGTHS[self.model] = cached
        old_at = self.C._MODEL_LIMITS_REFRESHED_AT[0]
        variants = self.patch(self.C, "thinking_variants", mock.Mock(side_effect=OSError("offline")))
        builtin = self.patch(self.C, "builtin_models", mock.Mock(return_value=[]))
        self.patch(self.C, "agent_center_agents", mock.Mock(return_value={"agents": []}))
        P._codearts_extra({"model": self.model}, self.cred)
        self._join_workers()
        self.assertIs(self.C._THINKING_STRENGTHS[self.model], cached)
        self.assertEqual(self.C._MODEL_LIMITS_REFRESHED_AT[0], old_at)
        for _ in range(5):
            P._codearts_extra({"model": self.model}, self.cred)
        self.assertEqual((variants.call_count, builtin.call_count), (1, 1))
        self.now += self.C._METADATA_RETRY_SECONDS + 1
        P._codearts_extra({"model": self.model}, self.cred)
        self._join_workers()
        self.assertEqual((variants.call_count, builtin.call_count), (2, 2))

    def test_cold_metadata_stays_synchronous_under_request_budget(self):
        self.C._MODEL_LIMITS_REFRESHED_AT[0] = 0
        deadline = ca_deadline.Deadline(10, clock=lambda: self.now)
        self.addCleanup(deadline.close)
        caller = threading.current_thread()

        def cold_variants(*args, deadline, **kwargs):
            self.assertIs(threading.current_thread(), caller)
            return {self.model: {"strengths": ["high"]}}

        def cold_builtin(*args, **kwargs):
            self.assertIs(threading.current_thread(), caller)
            self.assertIs(kwargs["deadline"], deadline)
            self.now += 11
            return [{"model_id": self.model}]

        self.patch(self.C, "thinking_variants", cold_variants)
        self.patch(self.C, "builtin_models", cold_builtin)
        with self.assertRaises(ca_deadline.DeadlineExceeded) as caught:
            with deadline.phase("metadata"):
                P._codearts_extra({"model": self.model}, self.cred, deadline=deadline)
        self.assertEqual(caught.exception.stage, "metadata")
        self.assertEqual(self.C._MODEL_LIMITS_REFRESHED_AT[0], 0)
        self.assertFalse(self.workers)


if __name__ == "__main__":
    unittest.main(verbosity=2)