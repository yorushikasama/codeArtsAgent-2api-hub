"""Monotonic budget and active socket cancellation before the first SSE frame."""

from contextlib import contextmanager
import math
import socket
import threading
import time


class DeadlineExceeded(TimeoutError):
    def __init__(self, stage):
        self.stage = stage
        super().__init__("codearts first-frame deadline exceeded during %s" % stage)


class Deadline:
    def __init__(self, seconds, *, clock=None):
        self._clock = clock or time.monotonic
        self.started_at = self._clock()
        self.seconds = seconds
        self._end = self.started_at + seconds
        self.first_frame_at = None
        self.attempts = 0
        # One record per inference POST, including queue resends and stale
        # connections. Only the request thread appends/reads these counters.
        self.uploads = []
        self.account = None
        self._lock = threading.Lock()
        self._timer = None
        self._sockets = set()
        self._phases = []
        self._durations = {}
        self._expired_at = None
        self._timeout_phase = None
        self._closed = False

    def _expire_locked(self, now, force=False):
        if not self._closed and self.first_frame_at is None and (
                force or now >= self._end):
            if self._expired_at is None:
                self._expired_at = now
                self._timeout_phase = self._phases[-1][0] if self._phases else "open"
                # Shutdown wakes active reads/writes without racing ownership of close().
                for sock in self._sockets:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                self._sockets.clear()
        return self._timeout_phase

    def _wake(self):
        with self._lock:
            self._timer = None
            self._expire_locked(self._clock())
            self._arm_locked()

    def _arm_locked(self):
        if (self._timer is None and self._sockets and not self._closed
                and self.first_frame_at is None and self._expired_at is None):
            self._timer = threading.Timer(max(0.0, self._end - self._clock()), self._wake)
            self._timer.daemon = True
            self._timer.start()

    def track_socket(self, sock):
        with self._lock:
            stage = self._expire_locked(self._clock())
            if stage:
                raise DeadlineExceeded(stage)
            if not self._closed and self.first_frame_at is None:
                self._sockets.add(sock)
                self._arm_locked()

    def untrack_socket(self, sock):
        with self._lock:
            self._sockets.discard(sock)

    @contextmanager
    def watch_socket(self, sock):
        self.track_socket(sock)
        try:
            yield sock
        finally:
            self.untrack_socket(sock)

    def remaining(self):
        with self._lock:
            if self.first_frame_at is not None or self._closed:
                return math.inf
            return max(0.0, self._end - self._clock())

    def expired(self):
        with self._lock:
            return self._expire_locked(self._clock()) is not None

    def check(self):
        with self._lock:
            stage = self._expire_locked(self._clock())
            if stage:
                raise DeadlineExceeded(stage)

    def settle(self, hair=0.1):
        """一次「以剩余预算为超时」的等待刚超时返回：在这里定性。

        等待原语（lock/semaphore 的 acquire、Future.result、Event.wait、socket
        超时）可能比单调时钟的截止点**早一点点**回来（Windows 上时钟粒度
        ~15ms）。此时直接 check() 会判成「还没到期」，调用方要么把原始超时
        异常漏出去（500 而不是 504），要么在没有拿到名额的情况下继续往下走。

        返回 False 表示这次超时与预算无关（剩余远大于 hair，是等待自己的更短
        超时），调用方按原逻辑处理。否则把剩下的这一点睡完，再以
        DeadlineExceeded 收场 —— 报出来的阶段就是真正卡住的那一段。
        """
        with self._lock:
            if self._closed or self.first_frame_at is not None:
                return False
            left = self._end - self._clock()
            if left > hair:
                return False
        if left > 0:
            time.sleep(left)
        with self._lock:
            self._expire_locked(self._clock(), force=True)
            stage = self._timeout_phase
        if stage:
            raise DeadlineExceeded(stage)
        return False

    def limit(self, seconds):
        self.check()
        remaining = self.remaining()
        if not remaining:
            self.check()
        if seconds is None:
            return None if math.isinf(remaining) else remaining
        return min(seconds, remaining)

    def sleep(self, seconds):
        time.sleep(self.limit(max(0.0, seconds)))
        self.check()

    @contextmanager
    def phase(self, name):
        self.check()
        if self.first_frame_at is not None:
            yield
            return
        entry = (name, self._clock())
        with self._lock:
            self._phases.append(entry)
        try:
            yield
        finally:
            with self._lock:
                now = self._clock()
                self._expire_locked(now)
                stop = self.first_frame_at or self._expired_at or now
                self._phases.remove(entry)
                self._durations[name] = self._durations.get(name, 0.0) + max(0.0, stop - entry[1])

    def finish(self):
        with self._lock:
            now = self._clock()
            stage = self._expire_locked(now)
            if stage:
                raise DeadlineExceeded(stage)
            if self.first_frame_at is None:
                self.first_frame_at = now
            self._disarm_locked()

    def _disarm_locked(self):
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self._sockets.clear()

    def close(self):
        with self._lock:
            self._closed = True
            self._disarm_locked()

    def summary(self, ended_at=None):
        with self._lock:
            now = self._clock() if ended_at is None else ended_at
            durations = dict(self._durations)
            stop = self.first_frame_at or self._expired_at or now
            for name, start in self._phases:
                durations[name] = durations.get(name, 0.0) + max(0.0, stop - start)
            result = {"budget_ms": round(self.seconds * 1000),
                      "total_ms": round((now - self.started_at) * 1000)}
            if self.first_frame_at is not None:
                result["to_first_frame_ms"] = round((self.first_frame_at - self.started_at) * 1000)
                result["after_first_frame_ms"] = round((now - self.first_frame_at) * 1000)
            result.update({name + "_ms": round(value * 1000)
                           for name, value in sorted(durations.items())})
            return result
