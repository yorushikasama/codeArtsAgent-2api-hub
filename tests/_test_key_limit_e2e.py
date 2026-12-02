"""按 key 的两道闸门在**真实请求路径**上拦不拦得住。

单元测试（_test_key_limits.py）钉的是判定函数本身；这个套件钉的是「判定有没有
真的接进 HTTP 处理器」：起一个真网关，用配置好的 key 发真请求，看客户端拿到
的到底是 429 + 预期文案，还是被放过去撞上游。

为什么值得单独一条：这两道闸门都只在 `_dispatch_chat_with_accounting` 一个地方
生效，而三个协议入口（chat/completions、responses、messages）从三个不同的地方
进来。曾经有过「面板填了、保存成功、下一个请求照样不限流」的事故（并发上限那
次），判定函数单测全绿也照样没拦住——因为保存时把字段丢了。所以这里从**客户端
的视角**验：配额用满之后，下一发必须立刻拿到 429，不能碰上游。

两件事分开验：

  [1] 累计积分额度：预置一份用量日志把某个 key 的积分堆过上限，然后发请求。
      闸门在碰上游之前就判，所以这条路径不依赖任何上游账号——没有账号也该先
      拿到 429。文案必须说清「一生累计、不按天重置」，否则用户会等隔天。
  [2] 每分钟请求数：rpm=1 的 key 连发两次，第二次必须是 429 且带 Retry-After。

    python tests/_test_key_limit_e2e.py
"""
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = os.path.join(ROOT, "python", "python.exe")
if not os.path.exists(PY):
    PY = sys.executable
sys.path.insert(0, HERE)

import _lifecycle as life            # noqa: E402

PASS = 0
FAIL = 0

CREDIT_KEY = "key-credit-spent"       # 额度 10，日志里已经花了 25
CREDIT_KEY_OK = "key-credit-fresh"    # 额度 1000，日志里 0
RPM_KEY = "key-rpm-one"               # 每分钟 1 次


def check(label, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("  [PASS] %s" % label)
    else:
        FAIL += 1
        print("  [FAIL] %s %s" % (label, detail))


work = tempfile.mkdtemp(prefix="keylimit_e2e_")
store = os.path.join(work, "accounts")
usage_dir = os.path.join(work, "usage")
os.makedirs(store)
os.makedirs(usage_dir)

with open(os.path.join(store, "settings.json"), "w", encoding="utf-8") as fh:
    json.dump({
        "api_keys": [
            {"id": "k-credit-spent", "name": "已超额", "key": CREDIT_KEY,
             "credit_limit": 10, "enabled": True},
            {"id": "k-credit-fresh", "name": "还有额度", "key": CREDIT_KEY_OK,
             "credit_limit": 1000, "enabled": True},
            {"id": "k-rpm", "name": "一分钟一条", "key": RPM_KEY,
             "rate_limit_rpm": 1, "enabled": True},
        ],
        # Messages 入口默认关闭（fail closed，见 do_POST 里那段说明）。
        # 这里要验的是「同一个 key 在 messages 入口也走积分闸门」，所以显式打开。
        "enable_anthropic_messages": True,
    }, fh)

# 预置用量：把 k-credit-spent 堆到 25 积分（上限 10）。
# `at` 用当前时刻，折进累加器时才会被算进「至今累计」。
_now = time.time()
with open(os.path.join(usage_dir, "usage.jsonl"), "w", encoding="utf-8") as fh:
    for index in range(5):
        fh.write(json.dumps({
            "at": _now - 60 + index, "key": "k-credit-spent", "credit": 5.0,
            "total_tokens": 100, "model": "glm-5.3", "account": "acct-1",
            "outcome": "completed",
        }) + "\n")

proc, port = life.spawn_server(
    lambda p: [PY, os.path.join(ROOT, "ca_proxy.py"), "--port", str(p),
               "--host", "127.0.0.1", "--accounts-dir", store],
    cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    env=dict(os.environ, WB_PROXY_USAGE_DIR=usage_dir))


def chat(api_key, model="glm-5.3", stream=False):
    """发一条最小的 chat/completions；返回 (status, payload)。"""
    body = json.dumps({"model": model, "stream": stream,
                       "messages": [{"role": "user", "content": "hi"}]}
                      ).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.request("POST", "/v1/chat/completions", body=body,
                     headers={"Content-Type": "application/json",
                              "Content-Length": str(len(body)),
                              "Authorization": "Bearer " + api_key})
        resp = conn.getresponse()
        raw = resp.read()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {"_raw": raw[:200].decode("utf-8", "replace")}
        return resp.status, payload, resp.headers
    finally:
        conn.close()


def error_text(payload):
    err = (payload or {}).get("error") or {}
    return "%s %s" % (err.get("message") or "", err.get("code") or "")


try:
    print("[1] 累计积分额度：已用 25 / 上限 10 —— 请求必须在上游之前被拦下")
    status, payload, headers = chat(CREDIT_KEY)
    text = error_text(payload)
    check("是 429", status == 429, "%s %s" % (status, text[:120]))
    check("文案点名这把 key 的积分额度", "积分额度已用尽" in text, text[:200])
    check("文案带已用与上限两个数字（25.00 / 10.00）",
          "25.00" in text and "10.00" in text, text[:200])
    check("文案说清不按天重置（否则用户会等隔天）",
          "不会按天重置" in text, text[:200])
    check("带 Retry-After（客户端才知道该等）",
          headers.get("Retry-After") is not None, headers.get("Retry-After"))

    print("[2] 同一把 key 的 messages 入口走同一道闸门")
    mbody = json.dumps({"model": "glm-5.3", "max_tokens": 16,
                        "messages": [{"role": "user", "content": "hi"}]}
                       ).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.request("POST", "/v1/messages", body=mbody,
                     headers={"Content-Type": "application/json",
                              "Content-Length": str(len(mbody)),
                              "x-api-key": CREDIT_KEY})
        resp = conn.getresponse()
        raw = resp.read()
        mstatus = resp.status
    finally:
        conn.close()
    try:
        mpayload = json.loads(raw.decode("utf-8"))
    except Exception:
        mpayload = {}
    mtext = "%s %s" % ((mpayload.get("error") or {}).get("message") or "",
                       (mpayload.get("error") or {}).get("type") or "")
    check("/v1/messages 也是 429", mstatus == 429, "%s %s" % (mstatus, mtext[:120]))
    check("Anthropic 侧错误类型是 rate_limit_error",
          "rate_limit_error" in mtext, mtext[:160])

    print("[3] 还有额度的 key 不会被这道闸门拦（放过去撞上游，那是另一回事）")
    status, payload, _h = chat(CREDIT_KEY_OK)
    text = error_text(payload)
    check("不是积分额度 429", "积分额度已用尽" not in text,
          "%s %s" % (status, text[:160]))

    print("[4] 每分钟请求数：rpm=1 连发两次，第二次必须 429")
    # 第一次放行（会撞上游失败，那是另一回事），第二次必须在入口被拒。
    chat(RPM_KEY)
    status, payload, headers = chat(RPM_KEY)
    text = error_text(payload)
    check("第二次是 429", status == 429, "%s %s" % (status, text[:120]))
    check("文案说明每分钟上限是 1 次",
          "per minute" in text and "1 request" in text, text[:200])
    check("带 Retry-After",
          headers.get("Retry-After") is not None, headers.get("Retry-After"))

    print("[5] 面板能看到这把 key 已用多少积分")
    login_body = json.dumps({"password": "admin"}).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("POST", "/panel/login", body=login_body,
                     headers={"Content-Type": "application/json",
                              "Content-Length": str(len(login_body))})
        token = (json.loads(conn.getresponse().read().decode("utf-8"))
                 or {}).get("token") or ""
    finally:
        conn.close()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("GET", "/settings",
                     headers={"X-Panel-Token": token} if token else {})
        view = json.loads(conn.getresponse().read().decode("utf-8"))
    finally:
        conn.close()
    by_id = {e.get("id"): e for e in (view.get("api_keys") or [])}
    spent = by_id.get("k-credit-spent") or {}
    check("/settings 带回 credit_used", spent.get("credit_used") is not None,
          spent)
    check("已用积分与日志一致（5 条 × 5.0 = 25.0）",
          abs(float(spent.get("credit_used") or 0) - 25.0) < 1e-6,
          spent.get("credit_used"))
    fresh = by_id.get("k-credit-fresh") or {}
    check("没用过的 key 是 0.0 而不是缺字段",
          fresh.get("credit_used") == 0.0, fresh.get("credit_used"))

finally:
    life.stop_managed(proc)

print()
print("SUMMARY: PASS=%d FAIL=%d" % (PASS, FAIL))
if FAIL:
    sys.exit(1)
