"""Loopback coverage for first-frame deadline transport; no external services."""

import contextlib
import http.client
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
