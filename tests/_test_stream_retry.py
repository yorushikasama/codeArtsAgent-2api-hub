"""2026-10-23 二轮 bug 修复的回归测试。

四条都已用桩/本地 socket 复现过，这里钉住修复后的语义：

2. **断流重开没把 tool_calls 算作「已输出」**：判断条件只看 content /
   reasoning。断流前只吐了半个工具调用时，重开的流又从 index=0 发同一个调用，
   客户端按 index 归并参数分片，两段粘起来就是坏 JSON
   （``{"path": "a"`` 接上 ``{"path": "a"}``）。

3. **401/403 的冷却永远不执行**：这个分支套在 ``if retryable`` 里面，而
   401 恰好是不可重试的，所以进不去。凭据被吊销的号一直留在池子里，
   有两个号时约一半请求报 credentials_error。

4. **Codex 链路不受 75 秒建连预算约束**：``responses_to_chat`` 转换时没带
   ``stream``，预算判断永远不成立。一次 APIG.0203 会重试 4 轮，最坏约
   255 秒。Messages 链路不受影响（``messages_to_chat`` 一直有拷贝）。

5. **iter_sse 判断静默只看 socket**：看不到 Python 读缓冲里已经收到的数据。
   响应头和前几块 body 在同一个 TCP 包里到达时，要等下一个包或 15 秒超时
   才转发，表现为首字延迟；更极端时把完好的流误报成断流。

不联网（第 5 条用本地 socketpair）。
"""

import io
import copy
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ca_codearts as C   # noqa: E402
import ca_stream as S
import ca_settings as SET
# 直接运行也要隔离数据目录（2026-10-25）：本套件会触发真实的 record_usage /
# record_error。经 run_all 跑时有沙箱；单独 `python tests/_test_xxx.py` 调试
# 时没有，stub 行就漏进真实 usage.jsonl（本地实测漏过 13 行）。这里在
# import ca_proxy 之前把目录指到本进程专属临时目录，两种跑法都安全。
import atexit as _atexit
import os as _os
import shutil as _shutil
import tempfile as _tf
_iso_dir = _tf.mkdtemp(prefix="wb-iso-%s-" % _os.path.basename(__file__)[:-3])
_os.environ["WB_PROXY_USAGE_DIR"] = _iso_dir
_atexit.register(lambda: _shutil.rmtree(_iso_dir, ignore_errors=True))

import ca_proxy as P      # noqa: E402

PASS = FAIL = 0


def check(label, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  [PASS] " + label)
    else:
        FAIL += 1
        print("  [FAIL] " + label + ("  " + str(extra) if extra else ""))


def section(name):
    print("\n" + name)


def _frame(obj):
    return "data: " + json.dumps(obj, ensure_ascii=False) + "\n\n"


class _Lease:
    """上游租约替身：按剧本吐行，可选在某一行之后抛 UpstreamBroken。"""

    account_label = "stub-label"
    account_key = "stub-key"

    def __init__(self, lines, broken_after=None):
        self._lines = list(lines)
        self._broken_after = broken_after
        self.started_at = time.time()
        self.closed = False

    def lines(self, _abort_check=None, _stats=None):
        for i, line in enumerate(self._lines):
            if self._broken_after is not None and i >= self._broken_after:
                if _stats is not None:
                    _stats["truncated"] = True
                raise C.UpstreamBroken("upstream closed early", 0)
            yield line
        if self._broken_after is not None:
            raise C.UpstreamBroken("upstream closed early", 0)

    def byte_lines(self, _abort_check=None, _stats=None):
        for line in self.lines(_abort_check, _stats):
            yield line.encode("utf-8")

    def close(self):
        self.closed = True

    # 真实租约把「关连接」和「idle + 还名额」拆开了（见 _CodeartsLease）：
    # close_upstream 先执行，[DONE] 之后才 release_slot。
    def close_upstream(self):
        self.closed = True

    def release_slot(self):
        self.slot_released = True


class _Handler(P.Handler):
    def __init__(self, path="/v1/chat/completions"):
        self.path = path
        self.wfile = io.BytesIO()
        self.status = 200
        self.open_calls = 0

    def _client_disconnected(self):
        return False

    def _json(self, code, obj):
        self.status = code
        return code, obj

    def _error(self, code, message, err_type=None):
        self.status = code
        return code, {"error": message}

    def _anthropic_error(self, code, message, err_type=None):
        return self._error(code, message, err_type)

    def send_response(self, code):
        self.status = code

    def send_header(self, _k, _v):
        pass

    def end_headers(self):
        pass

    def _key_id(self):
        return "test-key"

    def _handle_expect_continue(self):
        pass

    def _discard_body(self):
        pass


def _run_chat(leases):
    """依次把 leases 交给 chat 流式处理器，返回 (handler, SSE 文本)。"""
    h = _Handler()
    seq = list(leases)

    def _open(*_a, **_k):
        h.open_calls += 1
        return None, (seq.pop(0) if seq else _Lease([], 0))

    h._codearts_open_lease = _open
    h._handle_codearts_chat_stream({
        "model": "glm-5.3", "stream": True,
        "messages": [{"role": "user", "content": "hi"}]})
    return h, h.wfile.getvalue().decode("utf-8")


_rows = []
_orig_error, _orig_usage = P.record_error, P.record_usage


def _spy_error(*args, **kwargs):
    _rows.append(("error", args[1] if len(args) > 1 else kwargs.get("status"),
                  kwargs.get("outcome")))


def _spy_usage(*args, **kwargs):
    _rows.append(("usage", None, kwargs.get("outcome")))


class _NoSleep:
    """把退避睡眠打桩掉。

    重试环里的 ``time.sleep`` 是真实等待（BUSY 2/5/8s，RETRY 5/12/25/40s）。
    这个套件要验的是「重不重试、冷却了谁」，不是退避时长 —— 真等一遍会让
    套件慢到 80 秒以上。这里只记录睡了多少，不真睡。
    """

    def __init__(self):
        self.slept = []

    def __call__(self, seconds):
        self.slept.append(seconds)

    def __enter__(self):
        self._saved = P.time.sleep
        P.time.sleep = self
        return self

    def __exit__(self, *_exc):
        P.time.sleep = self._saved
        return False


class _spy:
    """临时替换记账函数，退出时必定还原。"""

    def __enter__(self):
        _rows.clear()
        P.record_error, P.record_usage = _spy_error, _spy_usage
        return _rows

    def __exit__(self, *_exc):
        P.record_error, P.record_usage = _orig_error, _orig_usage
        return False


# ---------------------------------------------------------------------------
# 2. 断流重开：tool_calls 也算「已经给过客户端」
# ---------------------------------------------------------------------------

section("2. 断流重开要把 tool_calls 算作已输出")

# 只剩半个工具调用：id/name 来了，arguments 只来了一半
_tc_half = _frame({"choices": [{"delta": {"tool_calls": [
    {"index": 0, "id": "call_a", "type": "function",
     "function": {"name": "read_file", "arguments": "{\"path\": \"a\""}}]}}]})
# 重开后如果又发同一个 index=0 的调用，客户端会把两段参数拼在一起
_tc_full = _frame({"choices": [{"delta": {"tool_calls": [
    {"index": 0, "id": "call_a", "type": "function",
     "function": {"name": "read_file", "arguments": "{\"path\": \"a\"}"}}]},
    "finish_reason": "tool_calls"}],
    "usage": {"prompt_tokens": 5, "completion_tokens": 2}})

with _spy(), _NoSleep():
    _h, _sse = _run_chat([_Lease([_tc_half], 1), _Lease([_tc_full], None)])

check("只吐了半个工具调用时**不重开**（重开会拼出坏 JSON）",
      _h.open_calls == 1, _h.open_calls)
check("断流按失败收尾，不补 finish_reason",
      '"finish_reason": "tool_calls"' not in _sse, _sse[-260:])
check("断流发明确的 error 帧", '"upstream_error"' in _sse
      or '"error"' in _sse, _sse[-260:])
check("半个工具调用的 delta 已经转发给客户端（不能假装没发生）",
      "call_a" in _sse, _sse[-260:])
check("断流记账为 upstream_aborted",
      _rows and _rows[0][0] == "error"
      and _rows[0][2] == "upstream_aborted", _rows)

# 反向对照：什么都没吐过时仍然重开（别为了让这条过而把重开整个关掉）
with _spy(), _NoSleep():
    _h2, _sse2 = _run_chat([_Lease([], 0), _Lease([_tc_full], None)])
check("一个字都没吐过时照常重开一次（修复不能把重开一起关掉）",
      _h2.open_calls == 2, _h2.open_calls)
check("重开后客户端只看到一份工具调用",
      _sse2.count("call_a") == 1, _sse2.count("call_a"))

# 正文只吐了空白之外的极短片段也要算「吐过」
with _spy(), _NoSleep():
    _h3, _sse3 = _run_chat([
        _Lease([_frame({"choices": [{"delta": {"content": "x"}}]})], 1),
        _Lease([_tc_full], None)])
check("正文吐过一个字也不算「没输出」", _h3.open_calls == 1, _h3.open_calls)

# reasoning 也算（原有行为，别回退）
with _spy(), _NoSleep():
    _h4, _sse4 = _run_chat([
        _Lease([_frame({"choices": [{"delta": {"reasoning_content": "想"}}]})], 1),
        _Lease([_tc_full], None)])
check("推理内容同样算已输出（原有语义保留）", _h4.open_calls == 1, _h4.open_calls)


# ---------------------------------------------------------------------------
# 3. 401/403 的号必须被冷却（哪怕这一条不重试）
# ---------------------------------------------------------------------------

section("3. 凭据失效的账号要被晾起来")


class _PoolSpy:
    """记录 penalize / acquire / release，账号池的替身。"""

    def __init__(self, keys):
        self.keys = list(keys)
        self.penalized = []
        self.acquired = []
        self.credit_exhausted = set()
        self.cursor = 0

    def acquire(self, _wait, session_key=None, model=None, exclude=()):
        available = [key for key in self.keys
                     if key not in self.credit_exhausted and key not in exclude]
        if not available:
            return None, None
        key = available[self.cursor % len(available)]
        self.cursor += 1
        self.acquired.append(key)
        # 形状要与真实池子一致：调用方读 session["account"]["label"] 与三个凭据
        return ({"account": {"label": key}, "accessKey": "AK",
                 "secretKey": "SK", "securitytoken": "TK"}, key)

    def release(self, _key):
        pass

    def penalize(self, key, seconds, model=None):
        self.penalized.append((key, round(seconds, 1), model))

    def mark_credit_exhausted(self, key):
        self.credit_exhausted.add(key)

    def all_credit_exhausted(self):
        return bool(self.keys) and all(key in self.credit_exhausted
                                       for key in self.keys)

    def _usable(self):
        return [{"account": {"id": k}} for k in self.keys]

    def limits_blocked(self, _model=None):
        return False

    def snapshot(self):
        return {}

    def remember(self, *_a, **_k):
        pass


def _run_aggregate(pool, status, body, model="glm-5.3"):
    """让聚合路径（非流式）跑一轮，返回 (handler, (error, result))。"""
    h = _Handler()
    h.headers = {}

    # 聚合路径走 ca_codearts.chat_for_model（不是 open_chat）：它返回的是
    # (状态码, 原始响应体)，正好是这条路径要的形状。
    responses = (list(zip(status, body))
                 if isinstance(status, list) else [(status, body)])

    def _chat_for_model(*_a, **_k):
        if responses:
            return responses.pop(0)
        if isinstance(status, list):
            return status[-1], body[-1]
        return status, body

    saved_pool = P._CODEARTS_POOL
    saved_chat = C.chat_for_model
    saved_idle = P.codearts_session_idle
    saved_busy = P.codearts_session_busy
    saved_extra = P._codearts_extra
    P._CODEARTS_POOL = pool
    C.chat_for_model = _chat_for_model
    P.codearts_session_idle = lambda *_a, **_k: None
    P.codearts_session_busy = lambda *_a, **_k: ("sid", True, "ok")
    P._codearts_extra = lambda *_a, **_k: None
    try:
        out = h._codearts_chat_result(
            {"model": model, "messages": [{"role": "user", "content": "hi"}]})
    finally:
        P._CODEARTS_POOL = saved_pool
        C.chat_for_model = saved_chat
        P.codearts_session_idle = saved_idle
        P.codearts_session_busy = saved_busy
        P._codearts_extra = saved_extra
    return h, out


class _FakeResp:
    def __init__(self, body):
        self._body = (body or "").encode("utf-8")
        self.closed = False

    def read1(self, _n):
        out, self._body = self._body, b""
        return out

    def read(self, _n=-1):
        out, self._body = self._body, b""
        return out

    def close(self):
        self.closed = True

    # 真实租约把「关连接」和「idle + 还名额」拆开了（见 _CodeartsLease）：
    # close_upstream 先执行，[DONE] 之后才 release_slot。
    def close_upstream(self):
        self.closed = True

    def release_slot(self):
        self.slot_released = True


_401 = json.dumps({"error_code": "APIG.0301",
                   "error_msg": "access key not found"})


with _spy(), _NoSleep():
    _pool = _PoolSpy(["acct-a", "acct-b"])
    _h, _out = _run_aggregate(_pool, 401, _401)
_err = _out[0]
check("401 对客户端仍是失败", _err is not None, _out)
check("401 不给客户端回「换个号就好了」的成功", _err != 200, _err)
check("**401 之后那个号被冷却了**（以前这个分支永远进不去）",
      any(p[0] == "acct-a" for p in _pool.penalized), _pool.penalized)
check("冷却是账号级的（不带 model，凭据失效影响这个号的所有模型）",
      all(p[2] is None for p in _pool.penalized), _pool.penalized)
check("冷却时长用的是 CODEARTS_AUTH_COOLDOWN",
      _pool.penalized and _pool.penalized[0][1] == round(
          P.CODEARTS_AUTH_COOLDOWN, 1), (_pool.penalized, P.CODEARTS_AUTH_COOLDOWN))
check("凭据失效不重试（同一请求再发还是 401）",
      len(_pool.acquired) == 1, _pool.acquired)

# 403 同理
with _spy(), _NoSleep():
    _pool403 = _PoolSpy(["acct-c"])
    _h403, _out403 = _run_aggregate(
        _pool403, 403,
        json.dumps({"error_code": "APIG.0303", "error_msg": "forbidden"}))
check("403 之后那个号同样被冷却",
      any(p[0] == "acct-c" for p in _pool403.penalized), _pool403.penalized)
check("403 也不重试", len(_pool403.acquired) == 1, _pool403.acquired)

# 反向对照：可重试的 429 仍然重试，且仍然带 model 冷却
with _spy(), _NoSleep():
    _pool429 = _PoolSpy(["acct-d", "acct-e"])
    _h429, _out429 = _run_aggregate(
        _pool429, 429, json.dumps({"error_code": "ModelArts.81114"}))
check("429 仍然重试（修复没把限流重试一起关掉）",
      len(_pool429.acquired) > 1, _pool429.acquired)
check("429 的冷却是按模型的（TPM 只影响这个模型）",
      any(p[2] == "glm-5.3" for p in _pool429.penalized), _pool429.penalized)


# ---------------------------------------------------------------------------
# 上游 TM.00001050：账号级隔离并立即换号
# ---------------------------------------------------------------------------

section("3b. 上游积分耗尽要隔离账号并换号")

_credit_empty = json.dumps({"error_code": "TM.00001050",
                             "error_msg": "account credits exhausted"})
_credit_success = _frame({"choices": [{"delta": {"content": "ok"},
                                       "finish_reason": "stop"}],
                          "usage": {"prompt_tokens": 1,
                                    "completion_tokens": 1}})
check("精确识别 TM.00001050", S.account_credit_exhausted(400, _credit_empty), None)
check("其他 400 不会被当成积分耗尽",
      not S.account_credit_exhausted(
          400, '{"error_code":"InferHub.001001005.400",'
               '"error_msg":"The request param is invalid"}'), None)
check("TM.00001050 允许快速换号重试",
      S.retryable(400, _credit_empty)
      and not S.slow_failure(400, _credit_empty), None)
check("普通参数 400 仍不重试",
      not S.retryable(400, '{"error_code":"InferHub.001001005.400"}'), None)
check("上游积分错误回明确的配额错误类型",
      S.fail_spec(400, "TM.00001050", "credits exhausted")
      == (402, "insufficient_quota"), None)

with _spy(), _NoSleep():
    _credit_pool = _PoolSpy(["acct-empty", "acct-healthy"])
    _credit_h, _credit_out = _run_aggregate(
        _credit_pool, [400, 200], [_credit_empty, _credit_success])
check("聚合请求首号积分耗尽后同一请求改走另一个账号",
      _credit_pool.acquired == ["acct-empty", "acct-healthy"]
      and _credit_out[0] is None
      and _credit_out[1]["content"] == "ok",
      (_credit_pool.acquired, _credit_out))
check("耗尽状态按账号隔离（非模型冷却）",
      _credit_pool.credit_exhausted == {"acct-empty"}
      and not _credit_pool.penalized, (_credit_pool.credit_exhausted,
                                       _credit_pool.penalized))

with _spy(), _NoSleep():
    _single_credit_pool = _PoolSpy(["acct-empty"])
    _single_h, _single_out = _run_aggregate(
        _single_credit_pool, 400, _credit_empty)
check("唯一账号耗尽时不重复打同一账号，返回积分耗尽",
      _single_credit_pool.acquired == ["acct-empty"]
      and _single_out[0][0] == 402,
      (_single_credit_pool.acquired, _single_out))

with _spy(), _NoSleep():
    _ordinary_400_pool = _PoolSpy(["acct-a", "acct-b"])
    _ordinary_400_h, _ordinary_400_out = _run_aggregate(
        _ordinary_400_pool, 400,
        '{"error_code":"InferHub.001001005.400",'
        '"error_msg":"The request param is invalid"}')
check("普通参数错误不会换号或隔离账号",
      _ordinary_400_pool.acquired == ["acct-a"]
      and not _ordinary_400_pool.credit_exhausted,
      (_ordinary_400_pool.acquired, _ordinary_400_pool.credit_exhausted))


# ---------------------------------------------------------------------------
# 4. Codex 链路的 stream 字段
# ---------------------------------------------------------------------------

section("4. responses_to_chat 必须带上 stream")


_chat_stream = P.responses_to_chat({
    "model": "glm-5.3", "stream": True,
    "input": [{"role": "user", "content": "hi"}]})
check("**流式请求转换后仍带 stream=True**（预算判断靠它）",
      _chat_stream.get("stream") is True, _chat_stream.get("stream"))

_chat_plain = P.responses_to_chat({
    "model": "glm-5.3",
    "input": [{"role": "user", "content": "hi"}]})
check("没给 stream 时不凭空加字段（与 messages_to_chat 同口径）",
      "stream" not in _chat_plain, sorted(_chat_plain))

_chat_off = P.responses_to_chat({
    "model": "glm-5.3", "stream": False,
    "input": [{"role": "user", "content": "hi"}]})
check("stream=false 原样保留成 False",
      _chat_off.get("stream") is False, _chat_off.get("stream"))

# 与 Messages 链路对齐（那条一直是对的，别在重构里丢）
_msg_chat = P.messages_to_chat({
    "model": "glm-5.3", "stream": True, "max_tokens": 16,
    "messages": [{"role": "user", "content": "hi"}]})
check("Messages 链路仍然带 stream（对照，不该被改坏）",
      _msg_chat.get("stream") is True, _msg_chat.get("stream"))

# 预算判断真的能拿到它：模拟一个流式请求走到预算检查
_src = io.open(P.__file__, encoding="utf-8").read()
check("预算判断读的是 payload 的 stream（chat 入口）或转换后的字段",
      'if (retryable and payload.get("stream")' in _src, None)
check("responses_to_chat 里有 stream 拷贝（这条静态钉住回归）",
      'chat["stream"] = bool(payload.get("stream"))' in _src, None)


# ---------------------------------------------------------------------------
# 5. 静默判断要看 Python 读缓冲
# ---------------------------------------------------------------------------

section("5. iter_sse 不能把「已缓冲的字节」当成静默")


def _pair():
    l, r = socket.socketpair()
    l.settimeout(15.0)
    return l, r, l.makefile("rb")


class _Resp:
    def __init__(self, fp, sock):
        self.fp = fp
        self._sock = sock

    def read1(self, n):
        return self.fp.read1(n)


# 场景：响应头与首批 body 在同一个包里 —— 解析响应头时 body 已进缓冲
_l, _r, _fp = _pair()
_r.sendall(b"HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\n"
           b'data: {"choices":[{"delta":{"content":"first"}}]}\n\n')
_fp.readline()                       # 消费掉第一行响应头，body 留在缓冲里
_buffered = len(_fp.peek(0))
check("构造出「缓冲里有数据、socket 上没新字节」的场景",
      _buffered > 0, _buffered)

_t0 = time.time()
_ready = C._wait_readable(_l, 2.0, _fp)
_waited = time.time() - _t0
check("**缓冲里有数据时立即判为可读**（不等满静默窗口）",
      _ready is True and _waited < 0.5, (_ready, round(_waited, 3)))

# 不传 fp 时退回旧语义（只看 socket）—— 保持向后兼容
_t0 = time.time()
_ready_nofp = C._wait_readable(_l, 1.0)
check("不传 fp 时退回「只看 socket」（旧调用点不会行为突变）",
      _ready_nofp is False, _ready_nofp)

# 端到端：首字不能被推迟
_l2, _r2, _fp2 = _pair()
_r2.sendall(b"HTTP/1.1 200 OK\r\n\r\n"
            b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n')
_fp2.readline()
_resp2 = _Resp(_fp2, _l2)
_t0 = time.time()
_first = None
# 反向验证时（把缓冲探测关掉）这个循环会空等到 max_idle 才抛 UpstreamBroken，
# 那正好也是本条要抓的失败形态 —— 包起来，别让反向验证把套件挂死。
try:
    _it2 = C.iter_sse(_resp2, idle_timeout=0.5, max_idle=3, stats={})
    for _line in _it2:
        if _line is C.KEEPALIVE:
            continue
        if "hi" in _line:
            _first = time.time() - _t0
            break
except C.UpstreamBroken:
    _it2.close() if hasattr(_it2, "close") else None
check("**首字立即可取**（修复前要等满 idle_timeout）",
      _first is not None and _first < 0.4, _first)

# 缓冲空、socket 也无数据 → 仍然走 select，行为不变
_l3, _r3, _fp3 = _pair()
_t0 = time.time()
_ready3 = C._wait_readable(_l3, 0.3, _fp3)
_elapsed3 = time.time() - _t0
check("缓冲空时仍然按 select 等满（静默检测本身没被削弱）",
      _ready3 is False and _elapsed3 >= 0.25, (_ready3, round(_elapsed3, 3)))

# 探测不能把连接弄坏：非阻塞 peek 之后照常读
_r3.sendall(b"data: after\n\n")
check("探测之后连接仍然可读（非阻塞 peek 没有毒化 SocketIO）",
      _fp3.read1(100) == b"data: after\n\n", None)


for _sock, _f in ((_l, _fp), (_l2, _fp2), (_l3, _fp3)):
    try:
        _f.close()
        _sock.close()
    except Exception:
        pass
for _s in (_r, _r2, _r3):
    try:
        _s.close()
    except Exception:
        pass

check("_wait_readable 的签名接受 fp（调用点已传）",
      "_wait_readable(sock, idle_timeout," in
      io.open(C.__file__, encoding="utf-8").read(), None)
check("iter_sse 把 resp 也传下去了（分帧判定要用 chunk_left）",
      "getattr(resp, \"fp\", None), resp)" in
      io.open(C.__file__, encoding="utf-8").read(), None)


# ---------------------------------------------------------------------------
# 5b. 回归：chunked 的分帧 CRLF 不能把「静默」误判成「可读」
#
# 6916c03 加了「先看 Python 读缓冲」之后，首字延迟修好了，但引入一个新问题：
# 一块载荷被 read1 取走之后，缓冲里还留着这一块的结束 CRLF。peek(0) 非空 →
# 判可读 → read1 进去先吃掉 CRLF、再去 socket 读下一块的长度行，**阻塞在
# socket 上**。后果是连锁的：模型思考时不再发 keepalive（中间层 60~100 秒
# 就切断连接）、客户端断开发现不了、静默上限退化成 socket 读超时。
# ---------------------------------------------------------------------------

print("\n[5b] chunked 分帧不再骗过静默判定")

_CRLF = b"\r\n"
_cases = [
    (b"", None, False, "空缓冲"),
    (_CRLF, 0, False, "只有本块的结束 CRLF（回归现场）"),
    (_CRLF + b"5" + _CRLF, 0, False, "长度行到了、载荷没到"),
    (_CRLF + b"5" + _CRLF + b"hello", 0, True, "长度行 + 载荷都到了"),
    (b"5" + _CRLF + b"hello", None, True, "还没进入块：长度行 + 载荷"),
    (b"5" + _CRLF, None, False, "只有长度行"),
    (b"0" + _CRLF + _CRLF, None, True, "末块完整"),
    (b"0" + _CRLF, None, False, "末块缺结尾空行"),
    (b"abc", 10, True, "块内还有载荷"),
]
for _data, _cl, _want, _why in _cases:
    check("分帧判定：%s" % _why,
          C._chunk_payload_ready(_data, _cl) is _want,
          (_data, _cl, C._chunk_payload_ready(_data, _cl)))


class _ChunkedResp:
    """只带 iter_sse 需要的形状：chunked + chunk_left。"""
    chunked = True
    length = None

    def __init__(self, fp, chunk_left):
        self.fp = fp
        self.chunk_left = chunk_left


_l4, _r4, _fp4 = _pair()
_r4.sendall(_CRLF)                    # 只有分帧 CRLF，没有载荷
_resp4 = _ChunkedResp(_fp4, 0)
_t0 = time.time()
_ready4 = C._wait_readable(_l4, 0.3, _fp4, _resp4)
_waited4 = time.time() - _t0
check("**缓冲里只有分帧 CRLF 时判为不可读**（回归核心）",
      _ready4 is False, _ready4)
check("并且真的等满了静默窗口（没有被提前放行）",
      _waited4 >= 0.25, round(_waited4, 3))

_r4.sendall(b"5" + _CRLF + b"hello")
# 注意：新到的字节还在内核里，pip 缓冲里没有 —— 所以要问 _wait_readable
# （它先看缓冲再退回 select），单问 _buffered_payload 会得到 False 是正常的。
check("载荷到了之后立刻判可读（走 select 那一半）",
      C._wait_readable(_l4, 0.3, _fp4, _ChunkedResp(_fp4, 0)) is True, None)
try:
    _fp4.close(); _l4.close(); _r4.close()
except Exception:
    pass

# 端到端：静默期间必须有 KEEPALIVE（不是「一块载荷之后就阻塞住」）
import http.client  # noqa: E402
import threading     # noqa: E402


def _serve_chunked(srv, hold):
    conn, _ = srv.accept()
    conn.recv(65536)
    body = b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n'
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                 b"Transfer-Encoding: chunked\r\n\r\n")
    conn.sendall(("%x\r\n" % len(body)).encode() + body + _CRLF)
    time.sleep(hold)
    last = b"data: [DONE]\n\n"
    conn.sendall(("%x\r\n" % len(last)).encode() + last + b"\r\n0\r\n\r\n")
    time.sleep(0.2)
    conn.close()


def _local_chunked(hold):
    """起一个本地 chunked SSE 服务，返回 (conn, resp)。"""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    threading.Thread(target=_serve_chunked, args=(srv, hold),
                     daemon=True).start()
    conn = http.client.HTTPConnection("127.0.0.1", srv.getsockname()[1],
                                      timeout=60)
    conn.request("GET", "/")
    return srv, conn, conn.getresponse()


_srv, _conn, _resp5 = _local_chunked(3.0)
_pings = 0
_lines5 = 0
_t0 = time.time()
for _piece in C.iter_sse(_resp5, idle_timeout=0.5, max_idle=20):
    if _piece is C.KEEPALIVE:
        _pings += 1
    else:
        _lines5 += 1
_elapsed5 = time.time() - _t0
check("**首帧之后的静默期照样发 keepalive**（回归：以前一个都没有）",
      _pings >= 3, _pings)
check("流照常读完（不会因为探测把自己弄断）",
      _lines5 >= 3 and _elapsed5 >= 2.5, (_lines5, round(_elapsed5, 1)))
try:
    _conn.close(); _srv.close()
except Exception:
    pass

# abort_check 在静默期必须被问到（客户端断开检测）
_srv2, _conn2, _resp6 = _local_chunked(5.0)
_abort = {"n": 0}


def _abort_check():
    _abort["n"] += 1
    return _abort["n"] >= 3


_t0 = time.time()
_aborted = False
try:
    for _ in C.iter_sse(_resp6, _abort_check, idle_timeout=0.5, max_idle=20):
        pass
except C.ChatAborted:
    _aborted = True
check("**静默期会问 abort_check**（回归：以前阻塞在 read1 上，问不到）",
      _aborted and _abort["n"] >= 3, (_aborted, _abort["n"]))
check("客户端断开能立刻收手（不等上游发下一块）",
      time.time() - _t0 < 3.0, round(time.time() - _t0, 2))
try:
    _conn2.close(); _srv2.close()
except Exception:
    pass




# ---------------------------------------------------------------------------
# 2026-10-24 官方对齐四件套（逆向 CodeArts Agent 客户端后落地）：
#   A. effort 档位白名单：官方对档位表为空的模型（glm-5.3）永远不发
#      reasoning_effort —— effort=max 的深思考 60s 静默是断流根源。
#   B. max_tokens 官方口径钳制：官方对 glm-5.3 每轮发 32000（能力值 65536）。
#   C. x-session-retry 头：重试计数让服务端看得见（官方重试协议）。
#   D. 同形状连续失败快停：官方 watchdog 超时重试上限 3 次，到顶 abort。
# ---------------------------------------------------------------------------

_orig_variants = C.thinking_variants
try:
    # A. 档位白名单
    check("白名单为空（glm-5.3）→ effort 不发",
          C.thinking_extra_from({"reasoning_effort": "max"},
                                effort_allowed=()) is None, None)
    check("白名单内 → effort 照发",
          C.thinking_extra_from({"reasoning_effort": "low"},
                                effort_allowed=("low", "high"))
          == {"thinking": {"type": "enabled"}, "reasoning_effort": "low"}, None)
    check("白名单外 → effort 丢弃",
          C.thinking_extra_from({"reasoning_effort": "max"},
                                effort_allowed=("low", "high")) is None, None)
    check("白名单未知（None）→ 维持转发（旧行为）",
          C.thinking_extra_from({"reasoning_effort": "max"})
          == {"thinking": {"type": "enabled"}, "reasoning_effort": "max"}, None)
    check("effort 被丢但客户端带 thinking → thinking 保留",
          C.thinking_extra_from({"thinking": {"type": "enabled"},
                                 "reasoning_effort": "max"},
                                effort_allowed=())
          == {"thinking": {"type": "enabled"}}, None)

    # 种子表 + 拉取失败回落
    check("种子表：glm-5.3 档位为空", C.THINKING_STRENGTHS_SEED["glm-5.3"] == (),
          None)
    C._THINKING_STRENGTHS.clear()
    _fetches = []
    C.thinking_variants = lambda *a, **k: _fetches.append(1) or {}
    check("上游拉取失败 → 回落种子（glm-5.3 → 空白名单）",
          C.refresh_thinking_strengths("ak", "sk", None, "glm-5.3") == (), None)
    check("未知模型拉取失败 → None（不约束）",
          C.refresh_thinking_strengths("ak", "sk", None, "mystery") is None,
          None)
    check("命中缓存不再发请求",
          (C.refresh_thinking_strengths("ak", "sk", None, "glm-5.3"), len(_fetches))
          == ((), 2), len(_fetches))   # 两次调用共 2 次拉取（每模型 1 次）
    C.thinking_variants = lambda *a, **k: {"x-model": {"strengths": ["low"]}}
    check("上游档位表覆盖种子",
          C.refresh_thinking_strengths("ak", "sk", None, "x-model")
          == ("low",), None)
    C._THINKING_STRENGTHS.clear()
finally:
    C.thinking_variants = _orig_variants

# B. max_tokens 钳制（官方请求形状）
check("glm-5.3 max_tokens 65536 → 32000",
      P._codearts_max_tokens({"model": "glm-5.3", "max_tokens": 65536}) == 32000,
      None)
check("glm-5.3 缺省（目录值 65536）→ 也钳到 32000",
      P._codearts_max_tokens({"model": "glm-5.3"}) == 32000, None)
check("低于官方值的也上钳到 32000（2026-10-24 官方镜像：预算恒定防思考吃光）",
      P._codearts_max_tokens({"model": "glm-5.3", "max_tokens": 1000}) == 32000,
      None)
check("没有实证值的模型不钳（显式值透传）",
      P._codearts_max_tokens({"model": "kimi-k3", "max_tokens": 999999})
      == 999999,   # kimi-k3 无 CAP 条目：客户端显式给值就照发
      P._codearts_max_tokens({"model": "kimi-k3", "max_tokens": 999999}))

# C. x-session-retry 头
_h = C.chat_headers("ak", "sk", None, "deadbeef", session_retry=2)
check("重试计数头存在", _h.get("x-session-retry") == "2", None)
_h0 = C.chat_headers("ak", "sk", None, "deadbeef")
check("首次尝试不带重试头", "x-session-retry" not in _h0, None)



# ---------------------------------------------------------------------------
# 2026-10-24 排队叫号协议（逆向 kernel queue-retry 后落地）：
#   请求带 is-need-queue → 429 + queue-status: queued → 轮询
#   /api/v1/concurrency/trace-queues/{traceId} → promoted 后原样重发。
#   not_found / 连续 3 次 GET 失败 / 超时上限 → 按 429 交回上层退避。
# ---------------------------------------------------------------------------

import io as _io
import json as _json
import urllib.error as _ue
import urllib.request as _ur


class _Headers(dict):
    """长成 HTTPError.headers 那样的键值表（大小写不敏感由解析侧统一）。"""


check("排队头解析：queued + 全字段",
      C._queue_info_from_headers(_Headers(
          {"queue-status": "queued", "trace-id": "t1", "retry-after": "7",
           "queue-length": "3", "queue-wait-time": "42"}))
      == {"trace_id": "t1", "retry_after": 7.0, "length": 3.0, "wait": 42.0},
      None)
check("排队头解析：rejected 不排队",
      C._queue_info_from_headers(
          _Headers({"queue-status": "rejected", "trace-id": "t"})) is None,
      None)
check("排队头解析：缺 trace-id 不排队",
      C._queue_info_from_headers(_Headers({"queue-status": "queued"})) is None,
      None)
check("排队头解析：坏 retry-after 按官方缺省 5s",
      C._queue_info_from_headers(_Headers(
          {"queue-status": "queued", "trace-id": "t",
           "retry-after": "soon"}))["retry_after"] == 5.0, None)
check("排队头解析：headers 为 None", C._queue_info_from_headers(None) is None,
      None)

# 请求头：is-need-queue / app-id 跟随开关
_h_q = C.chat_headers("ak", "sk", None, "deadbeef")
check("chat_headers 带 is-need-queue", _h_q.get("is-need-queue") == "true", None)
check("chat_headers 带 app-id", _h_q.get("app-id") == "CodeAgent3.0", None)
_prev_queue = C.QUEUE_ENABLED
C.QUEUE_ENABLED = False
try:
    _h_nq = C.chat_headers("ak", "sk", None, "deadbeef")
    check("QUEUE_ENABLED=False 不带排队头",
          "is-need-queue" not in _h_nq and "app-id" not in _h_nq, None)
finally:
    C.QUEUE_ENABLED = _prev_queue


class _FakeResp(_io.BytesIO):
    status = 200

    def close(self):
        pass


def _run_queue_flow(script, cap=180.0):
    """script: [(method, 次序)] 决定每次 urlopen 的行为。返回 (status, text)。

    POST 的行为从 script['post'] 列表里按序取；GET 一律按 script['get'] 取。

    POST 那一路打在 ``_send_chat_post`` 上（不再是 ``urllib.request.urlopen``）：
    推理请求现在自己走 http.client —— 写 body 与读响应头要分开预算，否则
    大 body 会把「等响应头」的 120 秒耗在写阶段上（见
    ca_codearts._send_chat_post 的注释）。打在它上面才是准确的接缝。
    GET（排队轮询）仍然走 urlopen，桩不变。
    """
    posts = list(script["post"])
    gets = list(script["get"])
    state = {"n": 0}

    def fake_post(url, body, headers, write_timeout, read_timeout):
        state["n"] += 1
        act = posts.pop(0) if posts else ("ok", None)
        if act[0] == "429":
            raise _ue.HTTPError(
                "u", 429, "Too Many",
                _Headers(act[1] or {"queue-status": "queued",
                                    "trace-id": "tr", "retry-after": "0.05"}),
                _io.BytesIO(b""))
        return _FakeResp(b"")

    def fake(req, timeout=None):
        act = gets.pop(0) if gets else ("promoted", None)
        if act[0] == "raise":
            raise OSError("poll boom")
        return _FakeResp(_json.dumps(act[1]).encode())

    real_post = C._send_chat_post
    real = _ur.urlopen
    C._send_chat_post = fake_post
    _ur.urlopen = fake
    saved_cap = C.QUEUE_MAX_WAIT
    C.QUEUE_MAX_WAIT = cap
    try:
        st, resp, text = C.open_chat("ak", "sk", None, "glm-5.3",
                                     [{"role": "user", "content": "hi"}],
                                     max_tokens=8)
        if resp is not None:
            resp.close()
        return st, text
    finally:
        C._send_chat_post = real_post
        _ur.urlopen = real
        C.QUEUE_MAX_WAIT = saved_cap


_st, _txt = _run_queue_flow(
    {"post": [("429", None), ("ok", None)], "get": [("ok", {"status": "promoted"})]})
check("promoted：排队后重发拿到 200", _st == 200 and _txt == "", (_st, _txt))

_st, _txt = _run_queue_flow(
    {"post": [("429", None)],
     "get": [("ok", {"status": "not_found"})]})
check("not_found：按 429 交回上层", _st == 429 and "not_found" in _txt, (_st, _txt))

_st, _txt = _run_queue_flow(
    {"post": [("429", None)],
     "get": [("raise", None)] * 3})
check("GET 连续失败 3 次 → 429", _st == 429, (_st, _txt))

_st, _txt = _run_queue_flow(
    {"post": [("429", None)], "get": [("ok", {"status": "queued",
                                               "retry_after": 30})]},
    cap=0.2)
check("超时上限 → 429 且文案带上限", _st == 429 and "within" in _txt, (_st, _txt))

_st, _txt = _run_queue_flow(
    {"post": [("429", {"queue-status": "rejected",
                       "trace-id": "tr"})], "get": []})
check("429-rejected：不排队，原样交回", _st == 429 and "rejected" in _txt,
      (_st, _txt))


# credit_package 的 token_usage（usageTokenChatMessages）
# 两段用同一个 AK 挂不同桩：credit_package 现在自带按 AK 缓存（与面板轮询
# 共用），每段前先清缓存，第二段的新桩才会真的被走到。
_prev_http = C._http
C._credit_cache.clear()
try:
    C._http = lambda *a, **k: {
        "metrics": [
            {"name": "usageTotalPackageCredit",
             "package_credit_amount": 100.0, "package_credit_used": 40.0,
             "package_credit_remain": 60.0},
            {"name": "usageTokenChatMessages", "show": True,
             "usage_token_num": 136734219, "package_token_amount": 1},
        ],
        "package": {},
    }
    _pkg = C.credit_package("ak", "sk", None)
    check("token_usage 解析",
          _pkg["token_usage"] == {"used": 136734219, "amount": 1, "show": True},
          _pkg.get("token_usage"))
    C._credit_cache.clear()
    C._http = lambda *a, **k: {
        "metrics": [
            {"name": "usageTotalPackageCredit",
             "package_credit_amount": 100.0, "package_credit_used": 0.0,
             "package_credit_remain": 100.0},
            {"name": "usageTokenChatMessages", "show": False,
             "usage_token_num": -1, "package_token_amount": 0},
        ],
        "package": {},
    }
    check("show=False（无 token 包）→ token_usage 为 None",
          C.credit_package("ak", "sk", None)["token_usage"] is None, None)
finally:
    C._http = _prev_http




# ---------------------------------------------------------------------------
# 2026-10-24 history-snip soft 档（投影式上下文裁剪，逐条对齐官方 ContextMod）：
#   压力 = 估算输入 token / (context_window - min(24000, maxOut))，≥0.4 触发；
#   只裁「最近 12 个 user turn 之外」的大工具结果（read/grep/glob + bash 只读），
#   写类工具与未知工具永不裁；头尾各留 1500，占位符与官方一字不差；
#   投影式 —— 入参列表与消息对象一律不动。
# ---------------------------------------------------------------------------

_orig_limits = C.BUILTIN_MODEL_LIMITS
try:
    C.BUILTIN_MODEL_LIMITS = dict(_orig_limits)
    C.BUILTIN_MODEL_LIMITS["test-tiny"] = (8000, 2000)
    _BIG = "x" * 12000          # est 3000 tok / budget 6000 → pressure 0.5

    def _session(tool_name, arguments):
        _m = [{"role": "system", "content": "sys"},
              {"role": "user", "content": "u1"},
              {"role": "assistant", "content": None,
               "tool_calls": [{"id": "c1", "type": "function",
                               "function": {"name": tool_name,
                                            "arguments": arguments}}]},
              {"role": "tool", "tool_call_id": "c1", "content": _BIG},
              {"role": "assistant", "content": "ok"}]
        for _i in range(2, 15):      # 共 14 个 user turn，turn 1 在可裁区
            _m += [{"role": "user", "content": "u%d" % _i},
                   {"role": "assistant", "content": "ok%d" % _i}]
        return _m

    def _tool_content(msgs):
        return [m for m in msgs if m.get("role") == "tool"][0]["content"]

    _base = _session("Read", '{"file_path":"a.txt"}')
    _snap = copy.deepcopy(_base)
    _out = P.prune_history_for_upstream(_base, "test-tiny", 2000, source="t")
    check("投影式：入参列表与消息对象不动", _base == _snap, None)
    check("soft 触发：大 read 结果被裁",
          len(_tool_content(_out)) == 3102, len(_tool_content(_out)))
    check("占位符与官方一字不差（含精确省略数）",
          "[Old tool result truncated: 9000 characters omitted. "
          "Original content remains in session transcript]" in _tool_content(_out),
          None)
    check("头尾各 1500 保留",
          _tool_content(_out).startswith("x" * 100)
          and _tool_content(_out).endswith("x" * 100), None)

    check("写类工具（Write）永不裁",
          _tool_content(P.prune_history_for_upstream(
              _session("Write", "{}"), "test-tiny", 2000)) == _BIG, None)
    check("未知工具按官方默认不裁",
          _tool_content(P.prune_history_for_upstream(
              _session("WebFetch", "{}"), "test-tiny", 2000)) == _BIG, None)
    check("bash 只读命令可裁",
          "[Old tool result" in _tool_content(P.prune_history_for_upstream(
              _session("Bash", '{"command":"ls -la"}'),
              "test-tiny", 2000)), None)
    check("bash 带元字符（;）不裁",
          _tool_content(P.prune_history_for_upstream(
              _session("Bash", '{"command":"rm -rf /tmp; echo hi"}'),
              "test-tiny", 2000)) == _BIG, None)

    _small = _session("Read", '{"file_path":"a.txt"}')
    for _m in _small:
        if _m.get("role") == "tool":
            _m["content"] = "y" * 3000          # ≤4000 不动
    check("soft 档小结果（≤4000 字符）不动",
          _tool_content(P.prune_history_for_upstream(
              _small, "test-tiny", 2000)) == "y" * 3000, None)

    _img = _session("read", "{}")
    for _m in _img:
        if _m.get("role") == "tool":
            _m["content"] = [{"type": "image_url",
                              "image_url": {"url": "data:image/png;base64,x"}},
                             {"type": "text", "text": _BIG}]
    _img_out = P.prune_history_for_upstream(_img, "test-tiny", 2000)
    _parts = _tool_content(_img_out)
    check("图片 part 永不裁、文本 part 照裁",
          _parts[0].get("image_url") is not None
          and "[Old tool result" in _parts[1]["text"], None)

    _few = [{"role": "user", "content": "u1"},
            {"role": "assistant", "content": None,
             "tool_calls": [{"id": "c1", "type": "function",
                             "function": {"name": "Read",
                                          "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": _BIG},
            {"role": "user", "content": "u2"}]
    check("保护窗：全部 turn 在窗内（≤12）→ 不裁",
          _tool_content(P.prune_history_for_upstream(
              _few, "test-tiny", 2000)) == _BIG, None)

    _tiny_msgs = [{"role": "user", "content": "hi"},
                  {"role": "assistant", "content": "yo"}]
    check("压力不到阈值 → 原样返回同一对象（零开销路径）",
          P.prune_history_for_upstream(_tiny_msgs, "test-tiny", 2000)
          is _tiny_msgs, None)

    check("估算器：len/4 半向上取整",
          (P._prune_est_tokens("abcd"), P._prune_est_tokens("abc"),
           P._prune_est_tokens(""), P._prune_est_tokens("ab")) == (1, 1, 0, 1),
          None)
finally:
    C.BUILTIN_MODEL_LIMITS = _orig_limits




# ---------------------------------------------------------------------------
# 2026-10-24 429 flow-control 分流 + 服务端 retry-after（逆向 kernel h_/rS）：
#   · 429 error_msg 内嵌 {"type":RPM..TPD,"quota","used"} —— 只有 RPM/TPM
#     （分钟级）重试，小时/日配额直接终止并附官方 UK map 中文文案；
#   · 429/503 的 retry-after-ms（毫秒）/ retry-after（秒）头由 open_chat 折成
#     [server-retry-after: Ns] 标记，重试 sleep 取 max(自家退避, 服务端提示)。
# ---------------------------------------------------------------------------

_fc_inner = _json.dumps({"type": "RPD", "message": "daily cap",
                         "identity": "userId", "quota": 10000000,
                         "used": 10000000})
_fc_wrapped = _json.dumps({"error": {"error_code": "InferHub.002002010.429",
                                     "error_msg": _fc_inner}})
_fc_top = _json.dumps({"error_code": "InferHub.002002010.429",
                       "error_msg": _fc_inner})

check("flow-control 解析：error 包一层",
      S.flow_control_from(_fc_wrapped)
      == {"type": "RPD", "quota": 10000000, "used": 10000000}, None)
check("flow-control 解析：顶层",
      S.flow_control_from(_fc_top)["type"] == "RPD", None)
check("flow-control 解析：type 不在八种之列 → None",
      S.flow_control_from('{"type":"XXX","quota":1}') is None, None)
check("flow-control 解析：普通错误体不受影响",
      S.flow_control_from('{"error_code":"TM.00001041","error_msg":"并发"}')
      is None, None)

check("RPD（日配额）不重试", not S.retryable(429, _fc_wrapped), None)
check("RPM（分钟级）重试",
      S.retryable(429, _json.dumps({"error": {"error_msg":
          _json.dumps({"type": "RPM"})}})), None)
check("TPM（分钟级）重试",
      S.retryable(429, _json.dumps({"error": {"error_msg":
          _json.dumps({"type": "TPM"})}})), None)
check("普通 429（无 type）仍重试", S.retryable(429, "Too many requests"), None)
check("ModelArts.811xx 仍重试",
      S.retryable(429, _json.dumps({"error": {
          "error_code": "ModelArts.81114.429",
          "error_msg": "rate limit is 5000000 tokens per minute"}})), None)
check("flow-control 是快失败（不占首字节窗口）",
      not S.slow_failure(429, _fc_wrapped), None)

check("RPD 文案（kernel UK map 原文 + 滑动窗口提示后缀）",
      S.flow_control_message(S.flow_control_from(_fc_wrapped))
      .startswith("今天的额度已经用完啦 🌙 辛苦了一天！明天额度刷新后我们再继续 ✨"),
      None)
_tpd = _json.dumps({"error": {"error_msg": _json.dumps(
    {"type": "TPD", "quota": 5000000})}})
check("TPD 文案的 {quota} 已替换（+ 提示后缀）",
      S.flow_control_message(S.flow_control_from(_tpd))
      .startswith("您的请求消耗Token过快，已达每日5000000 Token上限，请24:00点"
                  "后再试，或切换模型以继续。")
      and "sliding-window" in S.flow_control_message(
          S.flow_control_from(_tpd)), None)

check("server_retry_after：解析标记（秒）",
      S.server_retry_after("data: x\n [server-retry-after: 12.5s] y")
      == 12.5, None)
check("server_retry_after：无标记 → 0", S.server_retry_after("plain") == 0.0,
      None)
check("server_retry_after：坏标记 → 0",
      S.server_retry_after("[server-retry-after: abcs]") == 0.0, None)


# open_chat 的 retry-after 头标记（复用排队测试的桩手法）
def _run_retry_after_flow(headers, code=429):
    # 桩打在 _send_chat_post 上：推理请求自己走 http.client（写/读分开预算），
    # 打桩 urlopen 不再拦得住它。
    real_post = C._send_chat_post

    def fake_post(url, body, hdrs, write_timeout, read_timeout):
        raise _ue.HTTPError("u", code, "lim", _Headers(headers),
                            _io.BytesIO(b'{"error_code":"x","error_msg":"y"}'))

    C._send_chat_post = fake_post
    try:
        st, resp, text = C.open_chat("ak", "sk", None, "glm-5.3",
                                     [{"role": "user", "content": "hi"}],
                                     max_tokens=8)
        return st, text
    finally:
        C._send_chat_post = real_post


_st, _txt = _run_retry_after_flow({"retry-after-ms": "7000"})
check("429 带 retry-after-ms=7000 → 文本带 [7.0s] 标记",
      _st == 429 and "[server-retry-after: 7.0s]" in _txt, (_st, _txt))
_st, _txt = _run_retry_after_flow({"retry-after": "9"})
check("429 带 retry-after=9（秒）→ [9.0s]",
      "[server-retry-after: 9.0s]" in _txt, (_st, _txt))
_st, _txt = _run_retry_after_flow({})
check("429 无退避头 → 不加标记", "server-retry-after" not in _txt, (_st, _txt))
_st, _txt = _run_retry_after_flow({"retry-after-ms": "2000"}, code=400)
check("400（1041 的形状）不加标记 —— 官方也不睡它",
      "server-retry-after" not in _txt, (_st, _txt))
_st, _txt = _run_retry_after_flow({"retry-after-ms": "999999"}, code=503)
check("503 带超大提示（>600s）忽略", "server-retry-after" not in _txt,
      (_st, _txt))




# ---------------------------------------------------------------------------
# 2026-10-24 第六轮：官方请求头族 + AgentCenter 模型真值 + kimi-k3 补全。
#   · chat_headers 补 x-session-affinity / user-msg-id / x-message-id /
#     created-time / model-id / model-name（对齐官方 opencode 路径）；
#   · open_chat 的 msg_id 一次生成、各次尝试复用；
#   · agent_center_agents/detail：query 必须进签名（否则 APIG.0301）；
#   · refresh_model_limits 写回 BUILTIN_MODEL_LIMITS（种子→活数据）。
# ---------------------------------------------------------------------------

_h_fam = C.chat_headers("ak", "sk", None, "deadbeef", model="glm-5.3",
                        session_id="ses-x", msg_id="msg-y")
check("头族：x-session-affinity = 会话 id",
      _h_fam.get("x-session-affinity") == "ses-x", None)
check("头族：user-msg-id 与 x-message-id 同值",
      _h_fam.get("user-msg-id") == "msg-y"
      and _h_fam.get("x-message-id") == "msg-y", None)
check("头族：created-time 是 ISO 秒级",
      __import__("re").match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
                             _h_fam.get("created-time") or "") is not None,
      _h_fam.get("created-time"))
check("头族：model-id / model-name",
      _h_fam.get("model-id") == "glm-5.3"
      and _h_fam.get("model-name") is not None, None)
_h_bare = C.chat_headers("ak", "sk", None, "deadbeef")
check("头族：没给会话/消息就不带（created-time 恒有）",
      "x-session-affinity" not in _h_bare and "user-msg-id" not in _h_bare
      and "x-message-id" not in _h_bare
      and _h_bare.get("created-time") is not None, None)
_h_enc = C.chat_headers("ak", "sk", None, "deadbeef", model="中文 模型/x")
check("头族：model-name 做了 URL 编码",
      "/" not in (_h_enc.get("model-name") or "")
      and " " not in (_h_enc.get("model-name") or ""), _h_enc.get("model-name"))

check("kimi-k3 输入窗口已补全（kernel 真值 1044480）",
      C.BUILTIN_MODEL_LIMITS.get("kimi-k3") == (1044480, 65536), None)

# refresh_model_limits：种子→活数据（stub builtin + 两个 agent-center 接口）
# builtin 也要封住：这条路径同样会去拉上游目录，漏桩就是真外联（本套件不联网）。
_saved_agents = C.agent_center_agents
_saved_detail = C.agent_center_agent_detail
_saved_builtin = C.builtin_models
try:
    C.builtin_models = lambda *a, **k: []
    C.agent_center_agents = lambda *a, **k: {"agents": [
        {"agent_id": "other", "agent_name": "Other"},
        {"agent_id": "main", "agent_name": "CodeAgent"}]}
    C.agent_center_agent_detail = lambda *a, **k: {"gpts": {"models": [
        {"model_parameters": {"model_id": "glm-5.3", "input_length": 1044480,
                              "max_tokens": 65536}},
        {"model_parameters": {"model_id": "fresh-model", "input_length": 123456,
                              "max_tokens": 7777}},
        {"model_parameters": {"model_id": "broken", "input_length": 0,
                              "max_tokens": 0}},
    ]}}
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
    C.refresh_model_limits("ak", "sk", None)
    check("真值刷新：新模型自动入表（大小写归一可用）",
          C.BUILTIN_MODEL_LIMITS.get("fresh-model") == (123456, 7777)
          and C.resolve_model("Fresh-Model") == "fresh-model", None)
    check("真值刷新：坏值（0/0）跳过",
          "broken" not in C.BUILTIN_MODEL_LIMITS, None)
    check("真值刷新：TTL 内不重复拉",
          (C.refresh_model_limits("ak", "sk", None), True)[1], None)
    del C.BUILTIN_MODEL_LIMITS["fresh-model"]
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
    # 刷新失败（抛异常）保留旧值
    def _boom(*a, **k):
        raise OSError("down")
    C.agent_center_agents = _boom
    C.refresh_model_limits("ak", "sk", None)
    check("真值刷新：上游挂了保留旧表",
          C.BUILTIN_MODEL_LIMITS.get("glm-5.3") == (1044480, 65536), None)
finally:
    C.agent_center_agents = _saved_agents
    C.agent_center_agent_detail = _saved_detail
    C.builtin_models = _saved_builtin
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0




# ---------------------------------------------------------------------------
# 2026-10-24 晚：模型健康熔断 + 降级链已**移除**。
#
# 它把「请求内容不对」误判成「模型坏了」：客户端把图片发给纯文本模型，上游
# 回 InferHub.001001020.406 not multimodal —— 这是请求的问题（换任何纯文本
# 模型都一样），但那条 400 走上游流内错误帧路径、outcome 记作
# upstream_aborted，而判据把 upstream_aborted 一律算失败（在状态码判断之前
# 就 return True）。三次之后模型被判 down，此后**所有纯文本请求**都被改道
# 到降级链上的另外两个同样不支持图片的模型，一起打成 down。线上实测：该
# 模型连续 16 次成功（13 万 token 会话也跑通）后，一条带图请求就让它"突然
# 不可用"。
#
# 现在改成：入口处先问模型能力，纯文本模型带图直接回 400 并指名换哪个视觉
# 模型；不再有熔断、不再有换模型。
# ---------------------------------------------------------------------------

for _gone in ("note_model_result", "_model_blocked", "model_health",
              "_health_counts_failure", "_apply_model_fallback"):
    check("已移除：%s 不再存在" % _gone,
          not hasattr(P, _gone), None)
check("已移除：熔断阈值常量不再存在",
      not hasattr(P, "CODEARTS_MODEL_BREAKER_THRESHOLD")
      and not hasattr(P, "CODEARTS_MODEL_BREAKER_COOLDOWN"), None)
check("已移除：/v1/models 不再宣告 health 字段",
      "health" not in P.codearts_model_meta({"id": "glm-5.3"}), None)

# ---- 图片预检：纯文本模型带图，请求阶段就 400（不碰上游） ----
_IMG_MSGS = [{"role": "user", "content": [
    {"type": "text", "text": "看图"},
    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA"}}]}]
_TXT_MSGS = [{"role": "user", "content": "纯文本"}]
_orig_catalog = P.codearts_catalog
_orig_vision_table = dict(P.ca_codearts._MODEL_VISION)
# 预检现在优先查 AgentCenter 真值表；本段要测的是「清单回退」这条路，
# 所以先把真值表清空，测完在 finally 里还原（模块级状态，不还原会串到后面）。
P.ca_codearts._MODEL_VISION.clear()
try:
    P.codearts_catalog = lambda force=False: {"models": [
        {"id": "deepseek-v4.1-flash", "supportsImages": False,
         "disabledMultimodal": False},
        {"id": "Qwen3-VL-235B", "supportsImages": True,
         "disabledMultimodal": False},
        {"id": "glm-5.3", "supportsImages": True,
         "disabledMultimodal": True},   # 上游宣告多模态但通道不支持读图
    ]}
    check("预检：认得出 image_url 分片",
          P._payload_has_image(_IMG_MSGS)
          and not P._payload_has_image(_TXT_MSGS), None)
    check("预检：纯文本模型 + 图 -> 拒绝文案",
          bool(P._codearts_vision_error("deepseek-v4.1-flash", _IMG_MSGS)),
          None)
    _blind = P._codearts_vision_error("deepseek-v4.1-flash", _IMG_MSGS) or ""
    check("预检：文案点明「该模型不支持视觉」",
          "does not support image input" in _blind, _blind[:60])
    check("预检：文案不指名推荐其它模型（用户要求）",
          "Qwen3-VL" not in _blind and "kimi" not in _blind.lower(), None)
    check("预检：视觉模型 + 图 -> 放行",
          P._codearts_vision_error("Qwen3-VL-235B", _IMG_MSGS) is None, None)
    check("预检：纯文本模型 + 纯文本 -> 放行",
          P._codearts_vision_error("deepseek-v4.1-flash", _TXT_MSGS) is None,
          None)
    check("预检：disabledMultimodal 视为不支持图",
          P._codearts_vision_capable("glm-5.3") is False, None)
    check("预检：能力查不到时放行（不误伤新模型）",
          P._codearts_vision_error("brand-new-vl", _IMG_MSGS) is None, None)
    # Responses 形状（input_image）同样认得
    check("预检：认得出 input_image 分片",
          P._payload_has_image([{"role": "user", "content": [
              {"type": "input_image", "image_url": "data:x"}]}]), None)

    # ---- 三个入口的预检都必须记账（2026-10-26 线上暴露的统计失真）----
    # 以前只有 chat 入口调 record_error；responses / messages 的预检直接
    # return，于是这些本地拒绝在面板的成功率、错误分布、用量里全部隐形。
    # 这里按源码结构钉住：两处预检各自紧跟一次 record_error。
    import inspect as _inspect
    for _fn_name in ("_responses_codearts", "_messages_codearts"):
        _src = _inspect.getsource(getattr(P.Handler, _fn_name))
        check("%s：空会话预检后记账" % _fn_name,
              _src.count("record_error(") >= 2, None)
        # 2026-11-04 起多了一处：图片转写全部失败时的 record_error（三个入口
        # 同为 3 处）。原先这里写死 == 2，加了转写路径后必须同步。
        check("%s：空会话 + 视觉预检 + 转写失败都记账（3 处）" % _fn_name,
              _src.count("record_error(") == 3, _src.count("record_error("))
finally:
    P.codearts_catalog = _orig_catalog
    P.ca_codearts._MODEL_VISION.clear()
    P.ca_codearts._MODEL_VISION.update(_orig_vision_table)

# ---- AgentCenter 真值优先于 builtin 清单（2026-10-27 逆向 + 线上实测）----
# 官方客户端判「能不能读图」只读 model_parameters.supports_images，不看
# /v1/model/builtin —— 那份清单只供设置页列模型。网关原先只查 builtin，
# 等于放弃了一条与官方同源、而且每小时都在刷新的真值来源。
_VISION_TABLE = P.ca_codearts._MODEL_VISION
_saved = dict(_VISION_TABLE)
try:
    _VISION_TABLE.clear()
    _VISION_TABLE["deepseek-v4.1-flash"] = False
    _VISION_TABLE["Qwen3-VL-235B"] = True
    P.codearts_catalog = lambda force=False: {"models": [
        # 故意与真值表相反：真值表说不能、清单说能（glm-5.3-flash 那种坑）
        {"id": "deepseek-v4.1-flash", "supportsImages": True,
         "disabledMultimodal": False},
        {"id": "Qwen3-VL-235B", "supportsImages": False,
         "disabledMultimodal": False},
    ]}
    check("真值：AgentCenter 说不能读图时压过清单的「能」",
          P._codearts_vision_capable("deepseek-v4.1-flash") is False, None)
    check("真值：AgentCenter 说能读图时压过清单的「不能」",
          P._codearts_vision_capable("Qwen3-VL-235B") is True, None)
    check("真值：表里没有的模型退回清单",
          P._codearts_vision_capable("never-heard-of-it") is None, None)
    # 上游真报 406 之后，这个模型被记成不可读图（单向：只降不升）
    P.ca_codearts._MODEL_VISION["Qwen3-VL-235B"] = True
    P._note_vision_rejection("Qwen3-VL-235B", "InferHub.001001020.406",
                             "The request model is not multimodal")
    check("真值：上游 406 把「能读图」单向降级为不能",
          P.ca_codearts.model_vision_truth("Qwen3-VL-235B") is False, None)
    P._note_vision_rejection("Qwen3-VL-235B", "", "irrelevant error")
    check("真值：无关错误不改写能力表",
          P.ca_codearts.model_vision_truth("Qwen3-VL-235B") is False, None)
    # 反向永不发生：已经是 False 的模型不会被任何路径改成 True
    P._note_vision_rejection("deepseek-v4.1-flash", "001001020", "not multimodal")
    check("真值：406 只降不升（False 保持 False）",
          P.ca_codearts.model_vision_truth("deepseek-v4.1-flash") is False, None)
    check("真值：未知模型遇到 406 记成不能",
          (P._note_vision_rejection("mystery-model", "001001020", "not multimodal"),
           P.ca_codearts.model_vision_truth("mystery-model"))[1] is False, None)
finally:
    _VISION_TABLE.clear()
    _VISION_TABLE.update(_saved)

# ---- 图片转写：纯文本模型带图时先让 VLM 转成文字（2026-11-04）----
# 官方客户端从来不让主模型读图：kernel 的 ImageAnalyzePlugin 把图片 part 整个
# 换成 "[Image: analyzed by VLM...]"，再用一个 VLM 把图描述成文字塞进上下文
# （kernel 偏移 105208799 / 105210500 / 105181308）。网关原先是直接 400 拒绝，
# 用户传图在这些模型上等于不可用。现在按同一思路：转写成功就照常发请求。
_VRT = P.ca_codearts._MODEL_VISION
_saved_vrt = dict(_VRT)
_orig_describe_image = P._describe_image
try:
    _VRT.clear()
    _VRT["glm-5.3"] = False          # 纯文本
    _VRT["Qwen3-VL-235B"] = True     # 视觉
    _IMG = [{"role": "user", "content": [
        {"type": "text", "text": "看图"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA"}}]}]

    # 1) 视觉模型：原样放行，不转写、不动 messages
    _m1 = copy.deepcopy(_IMG)
    _n1, _f1 = P._transcribe_images_for("Qwen3-VL-235B", _m1)
    check("转写：视觉模型不改写消息", _n1 == 0 and not _f1, (_n1, _f1))
    check("转写：视觉模型的图片还在", P._payload_has_image(_m1), None)

    # 2) 纯文本模型 + VLM 成功：图片分片被换成文字描述
    P._describe_image = lambda model, url, timeout=None: ("一张红色的图片", "")
    _m2 = copy.deepcopy(_IMG)
    _n2, _f2 = P._transcribe_images_for("glm-5.3", _m2)
    check("转写：纯文本模型带图会被改写", _n2 == 1 and not _f2, (_n2, _f2))
    check("转写：图片分片消失、换成文字",
          not P._payload_has_image(_m2)
          and "红色的图片" in json.dumps(_m2, ensure_ascii=False),
          json.dumps(_m2, ensure_ascii=False)[:120])
    check("转写：改写后视觉预检不再拦（真会用这个模型）",
          P._codearts_vision_error("glm-5.3", _m2) is None, None)

    # 3) VLM 全挂：不改写、把失败原因交回调用方（不能静默丢图）
    P._describe_image = lambda model, url, timeout=None: ("", "VLM down")
    _m3 = copy.deepcopy(_IMG)
    _n3, _f3 = P._transcribe_images_for("glm-5.3", _m3)
    check("转写：VLM 全挂时不改写消息", _n3 == 0, _n3)
    check("转写：VLM 全挂要交回失败原因", bool(_f3) and "VLM down" in _f3[0], _f3)
    check("转写：VLM 全挂时图片仍在（不会被悄悄删掉）",
          P._payload_has_image(_m3), None)

    # 4) 主视觉模型挂了要按顺序退到下一个
    _tried = []
    def _fail_first(model, url, timeout=None):
        _tried.append(model)
        if model == P.CODEARTS_VISION_DESCRIBERS[0]:
            return "", "boom"
        return "退路成功", ""
    P._describe_image = _fail_first
    _m4 = copy.deepcopy(_IMG)
    _n4, _f4 = P._transcribe_images_for("glm-5.3", _m4)
    check("转写：首选 VLM 失败会退到下一个",
          _tried == list(P.CODEARTS_VISION_DESCRIBERS[:2])
          and _n4 == 1 and not _f4,
          (_tried, _n4, _f4))
    #: 这里**不钉具体模型名**：VLM 候选随上游下架而换（2026-11-24 就是
    #: kimi-k2.6-vl / Qwen3-VL-235B 双双 TM.000010051 无权调用，换成 kimi-k3
    #: 系列）。钉名字只会让这条测试变成「改配置就得改测试」的噪声。真正要钉的
    #: 是候选非空、且链路按顺序逐个真试过（上一条），以及不能拿已知读图造假的
    #: 模型当 VLM。
    check("转写：至少有一个 VLM 候选可用",
          bool(P.CODEARTS_VISION_DESCRIBERS), P.CODEARTS_VISION_DESCRIBERS)
    check("转写：不把已知读图能力造假的模型当 VLM",
          not (set(P.CODEARTS_VISION_DESCRIBERS)
               & set(C._VISION_DENIED)),
          (P.CODEARTS_VISION_DESCRIBERS, C._VISION_DENIED))

    # 5) 没有图片就不该触发转写（省一次上游调用）
    P._describe_image = lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("不该被调用"))
    _n5, _f5 = P._transcribe_images_for(
        "glm-5.3", [{"role": "user", "content": "纯文本"}])
    check("转写：纯文本请求不触发 VLM", _n5 == 0 and not _f5, (_n5, _f5))
finally:
    P._describe_image = _orig_describe_image
    _VRT.clear()
    _VRT.update(_saved_vrt)

# ---- 图片总字节预算（照本地 CodeArts 内核 compressForVlmBatch 的口径）----
#
# 2026-12-03 线上：一个 34 张图的会话把 body 顶到 1.19MB，
# 发上游时在写 body 阶段被反复掐断，两次分别卡 469s / 536s 才回 502。
# 本地客户端在发请求**之前**就把图压到 2048KB 总预算内，耗尽即跳过剩余图
# （[compressForVlmBatch] Total size budget exhausted, skipping remaining
# images）。网关是零第三方依赖、没法重编码，所以等价做法是把超额的图换成
# 一句明确的占位文字 —— 丢图，但不丢整个请求。
import base64 as _b64

def _fake_img(nbytes):
    return ("data:image/png;base64,"
            + _b64.b64encode(b"x" * nbytes).decode())

def _img_part(nbytes):
    return {"type": "image_url", "image_url": {"url": _fake_img(nbytes)}}

check("图片预算与客户端一致（2048KB）",
      P.CODEARTS_IMAGE_BUDGET_BYTES == 2048 * 1024,
      P.CODEARTS_IMAGE_BUDGET_BYTES)

# 1) 预算内不动
_m = [{"role": "user", "content": [_img_part(100_000)]}]
_d, _k = P._apply_image_budget(_m)
check("预算内：不动消息", _d == 0 and _k == 1, (_d, _k))
check("预算内：图片分片原样保留", P._payload_has_image(_m), None)

# 2) 超预算按**出现顺序**截：前面的留下，后面的换占位
_m2 = [{"role": "user", "content": [
    {"type": "text", "text": "看图"}] + [_img_part(1_000_000) for _ in range(3)]}]
_d2, _k2 = P._apply_image_budget(_m2)
check("超预算：只保留装得下的那些", _d2 == 1 and _k2 == 2, (_d2, _k2))
_texts = [p.get("text") or "" for p in _m2[0]["content"] if p.get("type") == "text"]
check("超预算：占位文字说清是第几张、为什么没发",
      any("第 3 张图片" in t and "2048 KB" in t for t in _texts), _texts)

# 3) 同一张图贴多次按**份数**算，不按去重后的 URL 算
#    （去重是 _image_urls_in 的语义，那是给转写用的；体积预算必须按份数）
_same = _fake_img(1_000_000)
_m3 = [{"role": "user", "content": [
    {"type": "image_url", "image_url": {"url": _same}},
    {"type": "image_url", "image_url": {"url": _same}},
    {"type": "image_url", "image_url": {"url": _same}}]}]
_d3, _k3 = P._apply_image_budget(_m3)
check("同一张图贴 3 次按 3 份算体积", _d3 == 1 and _k3 == 2, (_d3, _k3))

# 4) budget=0 是「关掉预算」，保持旧行为
_m4 = [{"role": "user", "content": [_img_part(5_000_000)]}]
_d4, _k4 = P._apply_image_budget(_m4, budget=0)
check("预算=0 表示不限", _d4 == 0 and _k4 == 0, (_d4, _k4))
check("预算=0 时图片原样在", P._payload_has_image(_m4), None)

# 5) 非 data URL（http 图片）体积未知，不参与预算判断（不能凭空判超额）
_m5 = [{"role": "user", "content": [
    {"type": "image_url",
     "image_url": {"url": "https://example.com/a.png"}}]}]
_d5, _k5 = P._apply_image_budget(_m5)
check("http 图片不参与预算判断", _d5 == 0 and _k5 == 1, (_d5, _k5))

# 6) 支持视觉的模型也要过预算（这才是 12-03 那条路径：
#    -1017 能读图 → 跳过转写 → 34 张原图整包发上游 → 1.19MB body）
_SAVED_CAP = P._codearts_vision_capable
try:
    P._codearts_vision_capable = lambda model: True
    _big = [{"role": "user", "content": "看图" + ""}]
    _big[0]["content"] = [_img_part(1_000_000) for _ in range(4)]
    _d6, _k6 = P._apply_image_budget(_big)
    check("视觉模型直传路径同样受预算约束", _d6 == 2 and _k6 == 2, (_d6, _k6))
finally:
    P._codearts_vision_capable = _SAVED_CAP

# ---- refresh_model_limits 必须真正收 supports_images ----
# 逆向确认这个字段就在 gpts.models[].model_parameters 里，和 input_length /
# max_tokens 同一层；以前只取后两个，把能力标签整条丢掉了。
import inspect as _inspect2
_rl_src = _inspect2.getsource(P.ca_codearts.refresh_model_limits)
check("刷新：从 AgentCenter 收 supports_images",
      'supports_images' in _rl_src, None)
check("刷新：只收真正的布尔值（不把缺失/字符串当 False）",
      "isinstance(raw_vision, bool)" in _rl_src, None)
check("刷新：能力与限值分开计数（vision 单独统计）",
      "vision += 1" in _rl_src and "fresh += 1" in _rl_src, None)

# 设置面：降级链两个键已从默认表消失，老 settings.json 里的残留值不报错
import ca_settings as SET
_cfg = SET.codearts_config("nonexistent")
check("设置：model_fallbacks 已从默认表移除",
      "model_fallbacks" not in _cfg
      and "model_fallback_enabled" not in _cfg, None)
try:
    SET.validate_codearts_patch({"model_fallbacks": "glm-5.3"})
    check("设置：再写 model_fallbacks 按未知键拒绝", False, None)
except ValueError:
    check("设置：再写 model_fallbacks 按未知键拒绝", True, None)

# tags/scenario 进 /v1/models 元数据（stub builtin + agent-center + 查 meta 组装）
_saved_a, _saved_d = C.agent_center_agents, C.agent_center_agent_detail
_saved_b = C.builtin_models
try:
    C.builtin_models = lambda *a, **k: []
    C._MODEL_META.clear()
    C.agent_center_agents = lambda *a, **k: {"agents": [
        {"agent_id": "m", "agent_name": "CodeAgent"}]}
    C.agent_center_agent_detail = lambda *a, **k: {"gpts": {"models": [
        {"model_parameters": {
            "model_id": "glm-5.3", "input_length": 1044480,
            "max_tokens": 65536,
            "custom_config": {"tags": "flagship,chat"},
            "scenario": "chat"}}]}}
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
    C.refresh_model_limits("ak", "sk", None)
    check("选模真值：tags/scenario 已捕获",
          C.model_truth_meta("glm-5.3")
          == {"tags": ["flagship", "chat"], "scenario": "chat"}, None)
    check("选模真值：未知模型返回空", C.model_truth_meta("nope") == {}, None)
    _meta = P.codearts_model_meta({"id": "glm-5.3"})
    check("/v1/models：不再带 health 字段（熔断已移除）",
          "health" not in _meta, _meta.get("health"))
    check("/v1/models：tags/scenario 已带出",
          _meta.get("tags") == ["flagship", "chat"]
          and _meta.get("scenario") == "chat", None)
    C.BUILTIN_MODEL_LIMITS.pop("glm-5.3", None)
    C._MODEL_INDEX = None
finally:
    C.agent_center_agents, C.agent_center_agent_detail = _saved_a, _saved_d
    C.builtin_models = _saved_b
    C._MODEL_META.clear()
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0


print("\nPASS=%d FAIL=%d" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
