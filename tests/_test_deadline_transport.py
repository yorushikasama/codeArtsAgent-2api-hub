"""Loopback coverage for first-frame deadline transport; no external services."""

import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
import types
from itertools import repeat
import unittest
from unittest import mock
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ca_codearts as C
from ca_deadline import Deadline, DeadlineExceeded
import ca_upstream_pool as U


def _read_request(sock):
    # Read only the headers. The upload fixture intentionally does not drain
    # the body; ordinary fixtures send requests without a body or small JSON.
    data = b""
    while b"\r\n\r\n" not in data:
        part = sock.recv(4096)
        if not part:
            raise EOFError("peer closed before completing request headers")
        data += part
    headers, _, body = data.partition(b"\r\n\r\n")
    return headers, body


@contextlib.contextmanager
def _upstream(*handlers):
    stopped = threading.Event()
    errors = []
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)

        def serve():
            try:
                for handler in handlers:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        handler(conn, stopped)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield "http://127.0.0.1:%d" % listener.getsockname()[1]
        finally:
            stopped.set()
            thread.join(3.5)
        if thread.is_alive():
            raise AssertionError("loopback server did not stop")
        if errors:
            raise errors[0]


class _WatchdogDeadline(Deadline):
    """Leave socket operation timeouts untouched to exercise active shutdown.

    POSIX wakes a thread blocked in a socket read from another thread reliably
    (shutdown is enough). Winsock does not - shutdown / closesocket during a
    pending poll are best-effort and intermittently leave the read blocked
    until the socket's own timeout - so on Windows the suite runs with the real
    timeouts. That is also what a Windows deployment relies on: connect, write,
    headers and first-frame reads are each capped by the remaining budget.
    """

    def limit(self, seconds):
        if seconds is None:
            return super().limit(seconds)
        self.check()
        return seconds


_WATCHDOG = _WatchdogDeadline if os.name != "nt" else Deadline


class DeadlineTransportTests(unittest.TestCase):
    def _deadline(self, seconds=0.40):
        deadline = _WATCHDOG(seconds)
        self.addCleanup(deadline.close)
        return deadline

    def _expired_at(self, deadline, stage, action):
        with self.assertRaises(DeadlineExceeded) as caught:
            action()
        self.assertEqual(caught.exception.stage, stage)
        self.assertLess(time.monotonic() - deadline.started_at, deadline.seconds + 0.8)

    def test_closed_first_attempt_then_stalled_upload(self):
        saw_second = threading.Event()

        def close_first(sock, stopped):
            _read_request(sock)
            stopped.wait(0.12)  # spend some of the same budget on attempt one

        def stall_upload(sock, stopped):
            self.assertIn(b"POST ", _read_request(sock)[0])
            saw_second.set()
            stopped.wait(2.5)

        with _upstream(close_first, stall_upload) as url:
            deadline = self._deadline(0.65)
            with self.assertRaises(urllib.error.URLError):
                C._send_chat_post(url, b"{}", {}, 3, 3, deadline=deadline)
            # Winsock can buffer a large single loopback write, even with
            # small socket buffers. Keep sending without growing memory.
            req = urllib.request.Request(url, data=repeat(b"x" * (256 * 1024)),
                                         method="POST")
            self._expired_at(deadline, "upload", lambda: U.urlopen(
                req, timeout=3, write_timeout=3, deadline=deadline))
            self.assertTrue(saw_second.is_set())
            self.assertIn("connect_ms", deadline.summary())
            self.assertIn("headers_ms", deadline.summary())

    def test_chat_upload_new_and_reused_preserve_signed_bytes(self):
        messages = [{"role": "user", "content": "中文" * 4000}]
        tools = [{"type": "function", "function": {"name": "test_fn",
                  "parameters": {"type": "object"}}}]
        expected = json.dumps(C.chat_body("glm-5.3", messages, tools=tools),
                              ensure_ascii=False).encode("utf-8")
        digest = hashlib.sha256(expected).hexdigest()

        def persistent(sock, stopped):
            for _ in range(2):
                headers, body = _read_request(sock)
                self.assertEqual(headers.lower().count(b"content-length:"), 1)
                self.assertIn(b"Content-Length: %d\r\n" % len(expected), headers)
                self.assertNotIn(b"transfer-encoding:", headers.lower())
                self.assertIn(b"Accept-Encoding: identity", headers)
                while len(body) < len(expected):
                    more = sock.recv(8192)
                    self.assertTrue(more)
                    body += more
                self.assertEqual(body, expected)
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
            _read_request(sock)  # auxiliary request on the same deadline
            sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")

        with _upstream(persistent) as url, mock.patch.object(C, "CHAT_PATH", url), \
             mock.patch.object(C, "chat_headers", return_value={}) as sign, \
             mock.patch.object(U, "enabled", return_value=True):
            deadline = self._deadline(3)
            for attempt in (1, 2):
                deadline.attempts = attempt
                status, resp, _ = C.open_chat("", "", "", "glm-5.3", messages,
                                               tools=tools, deadline=deadline)
                self.assertEqual(sign.call_args.args[3], digest)
                with resp:
                    self.assertEqual(status, 200)
                    self.assertEqual(resp.read(), b"x")
            with U.urlopen(urllib.request.Request(url), deadline=deadline) as resp:
                resp.read()
        self.assertEqual([s["reused"] for s in deadline.uploads], [0, 1])
        for i, stats in enumerate(deadline.uploads, 1):
            self.assertEqual(stats["attempt"], i)
            self.assertEqual(stats["body_bytes"], len(expected))
            self.assertEqual(stats["sent_bytes"], len(expected))
            self.assertEqual(stats["status"], 200)
            self.assertGreaterEqual(stats["headers_ms"], 0)
            self.assertEqual(stats["stalled"], 0)
            self.assertTrue(all(type(value) is int for value in stats.values()))

    def test_reused_connection_failing_before_body_retries_once(self):
        def keep_alive(sock, stopped):
            _read_request(sock)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
            self.assertEqual(sock.recv(1), b"")

        def fresh(sock, stopped):
            _, body = _read_request(sock)
            if len(body) < 2:
                body += sock.makefile("rb").read(2 - len(body))
            self.assertEqual(body, b"{}")
            sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\ny")

        with _upstream(keep_alive, fresh) as url, mock.patch.object(U, "enabled", return_value=True):
            deadline = self._deadline(3)
            with U.urlopen(urllib.request.Request(url), deadline=deadline) as resp:
                self.assertEqual(resp.read(), b"x")
            original = U._PooledHTTPConnection.request
            def fail_first(conn, *args, **kwargs):
                if len(deadline.uploads) == 1:
                    raise BrokenPipeError()
                return original(conn, *args, **kwargs)
            with mock.patch.object(U._PooledHTTPConnection, "request", fail_first), \
                 C._send_chat_post(url, b"{}", {}, 2, 2, deadline=deadline) as resp:
                self.assertEqual(resp.read(), b"y")
        self.assertEqual([(s["reused"], s["sent_bytes"]) for s in deadline.uploads],
                         [(1, 0), (0, 2)])

    def test_no_progress_discards_connection_before_deadline(self):
        def stall(sock, stopped):
            _read_request(sock)
            stopped.wait(2.5)

        pool = U._KeepAlivePool()
        with _upstream(stall) as url, mock.patch.object(U, "_POOL", pool), \
             mock.patch.object(C, "CHAT_UPLOAD_STALL", 0.2):
            deadline = self._deadline(3)
            with self.assertRaises(urllib.error.URLError) as caught:
                C._send_chat_post(url, b"a" * (8 * 1024 * 1024), {}, 3, 3,
                                  deadline=deadline)
            self.assertIsInstance(caught.exception.reason, U.UploadTimeout)
            self.assertFalse(caught.exception.reason.final_write)
            self.assertGreater(deadline.remaining(), 1)
            self.assertEqual(pool.stats["discarded"], 1)
            stats, = deadline.uploads
            self.assertGreater(stats["sent_bytes"], 0)
            self.assertLess(stats["sent_bytes"], stats["body_bytes"])
            self.assertGreaterEqual(stats["max_gap_ms"], 160)
            self.assertEqual(stats["stalled"], 1)

    def test_partial_writes_reset_only_idle_timer(self):
        now = 0.0
        sock = mock.Mock()
        def send(data):
            nonlocal now
            now += 30
            return min(5, len(data))
        sock.send.side_effect = send
        clock = types.SimpleNamespace(monotonic=lambda: now)
        with mock.patch.object(U, "time", clock):
            stats = {}
            deadline = Deadline(210, clock=clock.monotonic)
            U._send_chat_body(sock, b"x" * 30, deadline, 200, 60, stats)
            self.assertEqual(stats["body_ms"], 180000)
            self.assertEqual(stats["max_gap_ms"], 30000)
            self.assertEqual(stats["sent_bytes"], 30)
            self.assertEqual(sock.settimeout.call_args.args[0], 50)
            with self.assertRaises(U.UploadTimeout):
                U._send_chat_body(sock, b"abcdefgh", Deadline(210, clock=clock.monotonic),
                                  30, 0, stats)
            self.assertEqual(stats["stalled"], 0)
            self.assertEqual(stats["sent_bytes"], 5)

    def test_upload_deadline_and_final_write_timeout(self):
        sock = mock.Mock()
        sock.send.side_effect = socket.timeout()
        now = 0.0
        deadline = Deadline(3, clock=lambda: now)
        with self.assertRaises(U.UploadTimeout) as caught:
            U._send_chat_body(sock, b"last", deadline, 10, 1, {})
        self.assertTrue(caught.exception.final_write)
        def expire(data):
            nonlocal now
            now = 3.0
            raise socket.timeout()
        sock.send.side_effect = expire
        with self.assertRaises(DeadlineExceeded) as caught, deadline.phase("upload"):
            U._send_chat_body(sock, b"last", deadline, 10, 60, {})
        self.assertEqual(caught.exception.stage, "upload")
        self.assertEqual(sock.settimeout.call_args.args[0], 3)

    def test_partial_response_headers(self):
        def partial(sock, stopped):
            _read_request(sock)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event")
            stopped.wait(2.5)

        with _upstream(partial) as url:
            deadline = self._deadline()
            self._expired_at(deadline, "headers", lambda: U.urlopen(
                urllib.request.Request(url), timeout=3, deadline=deadline))

    def test_first_frame_read_is_bounded_even_if_the_watchdog_cannot_wake_it(self):
        # 看门狗线程唤不醒阻塞读时（Winsock 上偶发），首帧前的读仍要在截止点
        # 结束：靠的是把 socket 读超时压到剩余预算，而不是跨线程唤醒。
        def partial_chunk(sock, stopped):
            _read_request(sock)
            sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                         b"Transfer-Encoding: chunked\r\n\r\nfe")
            stopped.wait(2.5)

        with _upstream(partial_chunk) as url, \
             mock.patch.object(U._SocketLease, "shutdown", lambda self, how: None):
            deadline = _WatchdogDeadline(0.40)
            self.addCleanup(deadline.close)
            with U.urlopen(urllib.request.Request(url), timeout=3,
                           deadline=deadline) as resp:
                with deadline.phase("first_frame"):
                    self._expired_at(deadline, "first_frame", lambda: next(
                        C.iter_sse(resp)))

    def test_clean_eof_after_expiry_is_not_a_response(self):
        # Linux 上到期时的 shutdown 让阻塞的响应头读取以干净 EOF 结束，而
        # http.client 把截断的响应头当作读完 —— 成功路径上不检查到期的话，
        # 预算已经用完的请求会拿到一个 200（2026-12-05 服务器实测）。
        # 这里在不强制关闭 socket 的前提下让对端在到期后悄悄走掉，复现这条
        # 「读完了但读到的是 EOF」的路径。
        def partial_then_close(sock, stopped):
            _read_request(sock)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event")
            stopped.wait(0.5)

        def quiet_shutdown(self, how):
            self.raw.shutdown(how)

        with _upstream(partial_then_close) as url, \
             mock.patch.object(U._SocketLease, "shutdown", quiet_shutdown):
            deadline = self._deadline()
            self._expired_at(deadline, "headers", lambda: U.urlopen(
                urllib.request.Request(url), timeout=3, deadline=deadline))

    def test_stalled_tls_handshake(self):
        def stall(sock, stopped):
            self.assertTrue(sock.recv(4096))  # receive ClientHello; never reply
            stopped.wait(2.5)

        with _upstream(stall) as url:
            deadline = self._deadline(0.75)
            req = urllib.request.Request(url.replace("http:", "https:"))
            self._expired_at(deadline, "connect", lambda: U.urlopen(
                req, timeout=3, deadline=deadline))

    def test_partial_chunk_or_trickle_does_not_produce_a_frame(self):
        for partial_chunk in (True, False):
            with self.subTest(partial_chunk=partial_chunk):
                def send(sock, stopped):
                    _read_request(sock)
                    sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                 b"Transfer-Encoding: chunked\r\n\r\n")
                    try:
                        if partial_chunk:
                            sock.sendall(b"fe")  # block inside chunk-size readline
                            stopped.wait(2.5)
                        else:
                            while not stopped.wait(0.02):
                                sock.sendall(b"1\r\nx\r\n")  # no complete SSE line
                    except OSError:
                        pass  # client actively shut the connection down

                with _upstream(send) as url:
                    deadline = self._deadline()
                    with U.urlopen(urllib.request.Request(url), timeout=3,
                                   deadline=deadline) as resp:
                        with deadline.phase("first_frame"):
                            self._expired_at(deadline, "first_frame", lambda: next(
                                C.iter_sse(resp)))

    def test_finish_stops_watchdog_and_releases_connection_for_reuse(self):
        def persistent(sock, stopped):
            _read_request(sock)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx\n")
            stopped.wait(0.55)
            sock.sendall(b"y\n")
            _read_request(sock)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"
                         b"Connection: close\r\n\r\nz")

        with mock.patch.dict(U.os.environ, {"WB_UPSTREAM_KEEPALIVE": "1"}):
            with _upstream(persistent) as url:
                req = urllib.request.Request(url)
                deadline = self._deadline()
                with U.urlopen(req, timeout=3, deadline=deadline) as resp:
                    lines = C.iter_sse(resp)
                    self.assertEqual(next(lines), "x\n")
                    deadline.finish()
                    self.assertEqual(list(lines), ["y\n"])
                with U.urlopen(req, timeout=3, deadline=self._deadline()) as resp:
                    self.assertEqual(resp.read(), b"z")

    def test_dns_wait_waking_early_still_ends_at_the_deadline(self):
        # Event.wait 可能比单调时钟的截止点早一点回来。以前随后只 check()，
        # 结果还没到期的几毫秒里按「解析完成」去取结果（IndexError）。
        release = threading.Event()

        def blocked_lookup(*args):
            release.wait(2.5)
            return []

        class EarlyEvent(threading.Event):
            def wait(self, timeout=None):
                if timeout is None:
                    return super().wait()
                return super().wait(max(0.0, timeout - 0.03))

        early = types.SimpleNamespace(Event=EarlyEvent, Thread=threading.Thread)
        try:
            with mock.patch.object(U.socket, "getaddrinfo", blocked_lookup), \
                 mock.patch.object(U, "threading", early):
                deadline = self._deadline(0.12)
                with deadline.phase("connect"):
                    self._expired_at(deadline, "connect", lambda: U._resolve_address(
                        "dns.test", 80, deadline))
                self.assertGreaterEqual(time.monotonic() - deadline.started_at, 0.11)
        finally:
            release.set()

    def test_socket_timeout_a_hair_early_is_reported_as_the_budget(self):
        # 写阶段的 socket 超时以「min(写超时, 剩余预算)」为限。提前一点超时
        # 返回的那次，报的应该是预算和 upload 阶段，而不是一条连接错误。
        def idle(sock, stopped):
            stopped.wait(1.5)

        def early_timeout(self, *args, **kwargs):
            time.sleep(max(0.0, self._early_deadline.remaining() - 0.03))
            raise socket.timeout("simulated early wake")

        with _upstream(idle) as url:
            deadline = self._deadline(0.15)
            http.client.HTTPConnection._early_deadline = deadline
            try:
                with mock.patch.object(http.client.HTTPConnection, "request", early_timeout):
                    self._expired_at(deadline, "upload", lambda: U.urlopen(
                        urllib.request.Request(url, data=b"{}", method="POST"),
                        timeout=3, write_timeout=3, deadline=deadline))
                self.assertGreaterEqual(time.monotonic() - deadline.started_at, 0.14)
            finally:
                del http.client.HTTPConnection._early_deadline

    def test_dns_wait_is_bounded(self):
        started = threading.Event()
        release = threading.Event()

        def blocked_lookup(*args):
            started.set()
            release.wait(2.5)
            return []

        try:
            with mock.patch.object(U.socket, "getaddrinfo", blocked_lookup):
                deadline = self._deadline()
                self._expired_at(deadline, "connect", lambda: U.urlopen(
                    urllib.request.Request("http://dns.test"), timeout=3,
                    deadline=deadline))
                self.assertTrue(started.is_set())
        finally:
            release.set()


if __name__ == "__main__":
    unittest.main()
