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

    def run_stream(self, endpoint):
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


class FirstFrameDeadlineTests(unittest.TestCase):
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
        if scenario == "completed":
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


if __name__ == "__main__":
    unittest.main(verbosity=2)