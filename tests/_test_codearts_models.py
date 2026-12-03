# -*- coding: utf-8 -*-
"""模型清单：内置目录 / /v1/models 形状适配 / 只列码道 / 封锁不被分流绕过

不联网。2026-10-24 自 _test_codearts.py 按域拆出；共享夹具在
_codearts_fixtures.py。跑法：python tests/_test_codearts_models.py
"""
import calendar
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.parse
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _codearts_fixtures import SESSION as _session  # noqa: E402
from _isolated_dirs import isolated_data_dirs  # noqa: E402
isolated_data_dirs("wb-codearts-codearts-models-")

import ca_proxy as P  # noqa: E402
import ca_stream as S2  # noqa: E402
from ca_proxy import Handler  # noqa: E402
import ca_codearts as C  # noqa: E402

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


# ---------------------------------------------------------------------------
# 模型清单：只剩内置一组（福利渠道已由官方下线）
# ---------------------------------------------------------------------------

print()
print("== 模型清单（内置）==")
check("内置目录在 PromptCenter 那台主机上",
      C.BUILTIN_MODELS_PATH == "/v1/model/builtin", C.BUILTIN_MODELS_PATH)

# 这几行曾经两次判错过，都是被**假信号**带偏的：
#   · 限时福利 4 个全 404/429 → 被判「不在推理入口注册」，其实是限流不是不支持
#   · glm-5.3 连续 400 且响应体为空 → 被判「真的不通」，其实它只收 stream=true
# 所以不只钉「谁在清单里」，还要把这两个判据本身钉住。
check("清单 10 个模型（12 减掉 3 个纯福利模型，加 -1017 兜底）",
      len(C.CHAT_MODELS) == 10
      and "deepseek-v4.1-flash" in C.CHAT_MODELS
      and "GLM-5.2" in C.CHAT_MODELS
      and "glm-5.3" in C.CHAT_MODELS
      and "kimi-k3" in C.CHAT_MODELS
      and "deepseek-v4.1-flash-1017" in C.CHAT_MODELS,
      C.CHAT_MODELS)
# deepseek-v4.1-flash-1017 进种子表不是为了「多一个可选模型」，而是因为它
# 同时是 Responses 入口的兜底默认模型：没带 model 的请求必须能立刻被认出来，
# 不能等 `refresh_model_limits` 把目录拉回来（TTL 1h，首个请求根本等不到）。
check("兜底默认模型在种子表里（首轮目录之前就要认得）",
      "deepseek-v4.1-flash-1017" in C.CHAT_MODELS, C.CHAT_MODELS)
# kimi-k3 是 2026-10-23 才补的：上游内置目录里有、`display_enabled=true`，
# 但没进这张表 —— 表现不是「少一个可选模型」，而是请求被判成「不是码道模型」
# 掉进 WorkBuddy 池，只配码道账号的部署回 503，报错和模型名毫无关系。
check("kimi-k3 在可推理名单里（上游展示它，网关不能装作没有）",
      "kimi-k3" in C.CHAT_MODELS, C.CHAT_MODELS)
# 2026-10-23：福利渠道由官方下线（opengw gateway/config 回
# `[4000] invalid channel, group not found`）。那 3 个纯福利模型两条通道都
# 打不通，已从名单移除 —— 留着它们只会让清单广告一个必错的选项。
check("纯福利模型已从名单移除",
      not any(m in C.CHAT_MODELS for m in
              ("deepseek-v4-flash-0731", "glm-5.3-flash",
               "deepseek-v4-pro-0813")),
      [m for m in C.CHAT_MODELS if "deepseek" in m or m.startswith("glm")])
# deepseek-v4.1-flash 是例外：上游已把它内置化，不带 maas_type 实测 200 出字。
check("deepseek-v4.1-flash 留在名单里（已内置化）",
      "deepseek-v4.1-flash" in C.CHAT_MODELS, C.CHAT_MODELS)
check("glm-5.3 不再被标为不可路由（它只收流式，不是死的）",
      "glm-5.3" not in C.BUILTIN_UNROUTABLE, C.BUILTIN_UNROUTABLE)

# 请求体默认必须流式 —— glm-5.3 传非流式回 400 空响应体，看着像模型不存在
_body = C.chat_body("glm-5.3", [{"role": "user", "content": "hi"}])
check("chat_body 默认流式", _body["stream"] is True, _body)
check("chat_body 带模型名与消息", _body["model"] == "glm-5.3" and _body["messages"],
      _body)
check("chat_body 可显式关掉流式",
      C.chat_body("x", [], stream=False)["stream"] is False)
check("chat_body 的 max_tokens 默认 256", C.chat_body("x", [])["max_tokens"] == 256,
      C.chat_body("x", []))

# maas_type 曾是福利组的开关（2026-10-17 全套头对照实验得出）。福利渠道
# 下线后它不该再出现在任何请求里 —— 带上就是 `InferHub.4004.200 benefit
# not found`，deepseek-v4.1-flash 就是这么被误伤的（已内置化却仍被判成福利组）。
check("请求头不再带 maas_type",
      "maas_type" not in C.chat_headers("AK", "SK", "TOK", "0" * 64),
      C.chat_headers("AK", "SK", "TOK", "0" * 64))

# credit 是按 token 数分段的价格表，面板只要一个代表值
check("分段计费取第一档",
      C._credit_tier({"credit": [{"ratio_display": "0.7x", "input_price": "3.2",
                                  "output_price": "14.5"},
                                 {"ratio_display": "0.7x", "input_price": "4.8"}]})
      == ("0.7x", "3.2", "14.5"))
check("未定价的模型返回三个 None",
      C._credit_tier({"credit": []}) == (None, None, None))
check("credit 缺失也不炸", C._credit_tier({}) == (None, None, None))
check("credit 不是列表时不当成有价", C._credit_tier({"credit": {}}) == (None, None, None))

BUILTIN_SAMPLE = [
    {"model_id": "glm-5.2-sft-harmony", "model_name": "GLM-5.2-ArkTS-SPARK",
     "model_category": "文本生成", "model_desc": "鸿蒙代码增训", "provider": "zhipu",
     "supports_images": False,
     "credit": [{"ratio_display": "0.7x", "input_price": "8",
                 "output_price": "28"}]},
    {"model_id": "Qwen3-VL-235B", "model_name": "Qwen3-VL-235B",
     "model_category": "图片理解", "supports_images": True, "credit": []},
    {"model_id": "glm-5.3", "model_name": "GLM-5.3",
     "supports_images": False,
     "credit": [{"ratio_display": "0.79x"}]},
    {"model_id": "", "model_name": "没有 id 的条目"},
]
norm = C.normalize_builtin(BUILTIN_SAMPLE)
check("丢掉没有 id 的条目", len(norm) == 3, [m["id"] for m in norm])
# 界面上显示的是 model_name，发请求要发 model_id，两者常常不一样
check("展示名取 model_name 而非 model_id",
      norm[0]["name"] == "GLM-5.2-ArkTS-SPARK", norm[0])
check("请求名仍是 model_id", norm[0]["id"] == "glm-5.2-sft-harmony", norm[0])
check("标记为内置分组", norm[0]["group"] == C.GROUP_BUILTIN, norm[0])
check("倍率原样带出", norm[0]["creditRatio"] == "0.7x", norm[0])
check("输入输出价带出", norm[0]["inputPrice"] == "8" and norm[0]["outputPrice"] == "28",
      norm[0])
check("多模态标记取服务端而非猜",
      norm[1]["supportsImages"] is True and norm[0]["supportsImages"] is False,
      [norm[1]["supportsImages"], norm[0]["supportsImages"]])
check("未定价时倍率是 None 而不是 0",
      norm[1]["creditRatio"] is None, norm[1])
check("routable 由 BUILTIN_UNROUTABLE 决定",
      all(m["routable"] is True for m in norm), norm[2])
# 上游下架不进 BUILTIN_UNROUTABLE —— 那由「种子表服从上游目录」自动处理
# （见该常量的注释与下面 known_models 那组用例）。这里只钉住它是空的，防止
# 有人又把某个名字硬塞进来当黑名单用。
check("上游下架不用黑名单，集合保持为空",
      C.BUILTIN_UNROUTABLE == frozenset(), C.BUILTIN_UNROUTABLE)
check("分类与描述带出",
      norm[0]["category"] == "文本生成" and norm[0]["provider"] == "zhipu", norm[0])
# 上下文窗口：上游 /v1/model/builtin 不给这两个值，改用实测表兜底
# （2026-10-20 从 AgentCenter 取得）。表里没有的模型仍然留 0 —— 不编数字。
_LIMITS = C.BUILTIN_MODEL_LIMITS
check("上下文窗口按实测表兜底",
      (norm[0]["maxInputTokens"], norm[0]["maxOutputTokens"])
      == _LIMITS.get(norm[0]["id"], (0, 0)), norm[0])
check("实测表里没有的模型留 0，不编造",
      all(m["maxInputTokens"] == 0 and m["maxOutputTokens"] == 0
          for m in norm if m["id"] not in _LIMITS),
      [m["id"] for m in norm if m["id"] not in _LIMITS])

# 默认采样参数同样来自 AgentCenter detail 的实测值（2026-10-22）。
# 有实测值的模型带 temperature / top_p；没测过的不能凭空补一个默认值。
_SAMPLING = C.BUILTIN_MODEL_SAMPLING
check("采样参数按实测表带出",
      (norm[0].get("temperature"), norm[0].get("top_p"))
      == _SAMPLING["glm-5.2-sft-harmony"], norm[0])
check("采样参数对每个模型各自取值",
      (norm[2].get("temperature"), norm[2].get("top_p"))
      == _SAMPLING["glm-5.3"], norm[2])
check("没有实测值的模型不带采样参数键",
      "temperature" not in norm[1] and "top_p" not in norm[1], norm[1])
check("未实测的多模态模型不猜采样参数",
      "Qwen3-VL-235B" not in _SAMPLING and "kimi-k2.6-vl" not in _SAMPLING,
      sorted(_SAMPLING))


THINK_CALLS = []


def with_catalog(builtin_exc=None, variants=None, variants_exc=None):
    """跑一次 model_catalog：内置取数与思考档位全部打桩。

    思考档位也必须打桩：它是清单构建里唯一一个「顺手多问一次」的接口，
    忘了桩就会真的发出网络请求 —— 这个测试文件的前提是**不联网**，
    真发出去的结果只是随机失败（实测 APIG.0613 IAM unavailable）。
    """
    saved = (C.builtin_models, C.thinking_variants)

    def _fake_variants(*a, **k):
        names = a[3] if len(a) > 3 else k.get("model_names")
        THINK_CALLS.append(list(names or []))
        return dict(variants or {})

    C.builtin_models = (lambda *a, **k: (_ for _ in ()).throw(builtin_exc)) \
        if builtin_exc else (lambda *a, **k: list(BUILTIN_SAMPLE))
    C.thinking_variants = (lambda *a, **k: (_ for _ in ()).throw(variants_exc)) \
        if variants_exc else _fake_variants
    try:
        return C.model_catalog("AK", "SK", "TOK")
    finally:
        C.builtin_models, C.thinking_variants = saved


# 上游思考档位接口的键是 **model_name**，不是 model_id：
# glm-5.2-sft-harmony 的展示名是 GLM-5.2-ArkTS-SPARK。这里按真实形状打桩，
# 只按 id 查的实现会把它的 high/max 丢掉、面板错显示「原生」。
THINK_VARIANTS = {
    "GLM-5.2-ArkTS-SPARK": {"strengths": ["high", "max"], "default": "high"},
    "GLM-5.2": {"strengths": ["high", "max"], "default": "high"},
    "GLM-5.3": {"strengths": [], "default": ""},
}

cat = with_catalog(variants=THINK_VARIANTS)
check("清单只来自内置目录", len(cat["models"]) == 3, len(cat["models"]))
check("取数无错时 errors 为空", cat["errors"] == {}, cat["errors"])
# 请求侧同样要发展示名：上游只按 model_name 匹配，发 id 的模型问不到档位。
check("档位接口按展示名请求",
      THINK_CALLS[-1] == ["GLM-5.2-ArkTS-SPARK", "Qwen3-VL-235B", "GLM-5.3"],
      THINK_CALLS[-1])
_think = [m for m in cat["groups"][C.GROUP_BUILTIN]
          if m["id"] == "glm-5.2-sft-harmony"][0]
check("思考档位贴到模型上", _think.get("thinkingStrengths") == ["high", "max"],
      _think.get("thinkingStrengths"))
check("思考默认档位带出", _think.get("thinkingDefault") == "high", _think)
check("档位接口按展示名返回时仍按 id 贴对",
      _think.get("thinkingStrengths") == ["high", "max"], _think)
check("THINKING_STRENGTHS 被填上",
      C.THINKING_STRENGTHS.get("glm-5.2-sft-harmony", {}).get("strengths")
      == ["high", "max"], C.THINKING_STRENGTHS)
check("THINKING_STRENGTHS 用 id 作键，不残留展示名",
      "GLM-5.2-ArkTS-SPARK" not in C.THINKING_STRENGTHS, C.THINKING_STRENGTHS)
check("没有档位的模型是空数组而不是缺字段",
      [m for m in cat["groups"][C.GROUP_BUILTIN]
       if m["id"] == "Qwen3-VL-235B"][0]["thinkingStrengths"] == [])
check("有档位但为空时也不编档位",
      [m for m in cat["groups"][C.GROUP_BUILTIN]
       if m["id"] == "glm-5.3"][0]["thinkingStrengths"] == [], cat["models"])

# 档位接口挂了：清单照旧返回，但要记一笔 —— 否则面板上全显示「原生」，
# 分不清是「本来没有档位」还是「这次没问到」。
cat_t = with_catalog(variants_exc=RuntimeError("APIG.0613"))
check("档位失败不影响清单", len(cat_t["models"]) == 3, len(cat_t["models"]))
check("档位失败记进 errors", "thinking" in cat_t["errors"], cat_t["errors"])

# 目录本身也必须完成白名单收录：重启后的第一次列表请求不能依赖先发一条聊天。
_saved_registry = (set(C._EXTRA_MODELS), set(C._EXTRA_MODELS_SEEN),
                   dict(C._MODEL_VISION), C._MODEL_INDEX,
                   C.builtin_models, C.thinking_variants,
                   C.agent_center_agents)
try:
    C._EXTRA_MODELS.clear()
    C._EXTRA_MODELS_SEEN.clear()
    C._MODEL_VISION.clear()
    C._reset_model_index()
    _agent_center_called = []
    C.builtin_models = lambda *a, **k: [
        {"model_id": "catalog-discovered", "model_name": "Catalog Discovered",
         "enable": True, "supports_images": True},
        {"model_id": "catalog-retired", "enable": False,
         "supports_images": True},
    ]
    C.thinking_variants = lambda *a, **k: {}
    C.agent_center_agents = lambda *a, **k: _agent_center_called.append(True)
    _cold_cat = C.model_catalog("AK", "SK", "TOK")
    _cold_ids = [m["id"] for m in _cold_cat["models"]]
    check("首次目录请求立即收录新模型",
          _cold_ids == ["catalog-discovered"], _cold_ids)
    check("目录收录同步到模型准入与大小写解析",
          "catalog-discovered" in C.known_models()
          and C.resolve_model("CATALOG-DISCOVERED") == "catalog-discovered",
          C.known_models())
    check("目录不展示上游明确停用模型",
          "catalog-retired" not in _cold_ids, _cold_ids)
    check("目录收录不调用 AgentCenter",
          _agent_center_called == [], _agent_center_called)
finally:
    (old_extra, old_seen, old_vision, old_index, old_builtin,
     old_variants, old_agents) = _saved_registry
    C._EXTRA_MODELS.clear()
    C._EXTRA_MODELS.update(old_extra)
    C._EXTRA_MODELS_SEEN.clear()
    C._EXTRA_MODELS_SEEN.update(old_seen)
    C._MODEL_VISION.clear()
    C._MODEL_VISION.update(old_vision)
    C._MODEL_INDEX = old_index
    C.builtin_models = old_builtin
    C.thinking_variants = old_variants
    C.agent_center_agents = old_agents

# 内置目录取不到：回空清单 + 原因，绝不抛异常（面板靠 errors 说明）。
empty = with_catalog(builtin_exc=RuntimeError("PromptCenter 挂了"))
check("内置取数挂了回空清单而不是抛异常", empty["models"] == [], empty["models"])
check("并说明原因",
      "PromptCenter 挂了" in empty["errors"].get(C.GROUP_BUILTIN, ""),
      empty["errors"])


# ---------------------------------------------------------------------------
# 接进 /v1/models 的形状适配
# ---------------------------------------------------------------------------
#
# model_entry 的 meta 契约里 contextWindow 是**带 supportedLengths 的 dict**，
# 而 ca_codearts 归一出来的是数字。第一版直接把归一结果喂进去，抛
# AttributeError: 'int' object has no attribute 'get'，又被外层 try 吞成
# 「清单里没有码道模型」—— 表现成功能没生效、且不报错。这几条钉住那个适配。

print()
print("== 接进 /v1/models 的形状适配 ==")

import ca_proxy as P  # noqa: E402  (需要它才能验 model_entry 契约)
import ca_stream as S2  # noqa: E402

_META = {
    "id": "deepseek-v4.1-flash", "name": "deepseek-v4.1-flash",
    "group": C.GROUP_BUILTIN, "contextWindow": 1000000,
    "maxInputTokens": 1000000, "maxOutputTokens": 384000,
    "supportsImages": False, "supportsReasoning": True,
    "supportsToolCall": True, "routable": True, "creditRatio": None,
    "temperature": 0.5, "top_p": 0.0,
}

adapt = P.codearts_model_meta(_META)
check("contextWindow 被转成带 supportedLengths 的 dict",
      isinstance(adapt.get("contextWindow"), dict)
      and adapt["contextWindow"].get("supportedLengths") == [1000000], adapt)
check("上下文长度同时给了 maxInputTokens",
      adapt.get("maxInputTokens") == 1000000, adapt)
check("maxOutputTokens 一并带出", adapt.get("maxOutputTokens") == 384000, adapt)
check("厂商标成 codearts", adapt.get("vendor") == "codearts", adapt)
check("默认采样参数进 meta",
      adapt.get("temperature") == 0.5 and adapt.get("top_p") == 0.0, adapt)

# 关键：把适配结果喂给 model_entry 不能炸
try:
    entry = P.model_entry(_META["id"], adapt)
    boom = None
except Exception as exc:                      # noqa: BLE001
    entry, boom = None, exc
check("model_entry 能吃下适配后的 meta（曾经抛 int.get）", boom is None, boom)
if entry:
    check("条目 id 正确", entry.get("id") == _META["id"], entry.get("id"))
    check("条目 object 是 model", entry.get("object") == "model")
    check("条目有 context_length", bool(entry.get("context_length")), entry)
    check("条目带出默认采样参数",
          entry.get("temperature") == 0.5 and entry.get("top_p") == 0.0, entry)

# 没有上下文信息的模型（内置那组服务端不给）也不能炸
bare = dict(_META, id="GLM-5.2", contextWindow=0, maxInputTokens=0,
            maxOutputTokens=0, group=C.GROUP_BUILTIN, supportsImages=True)
bare_adapt = P.codearts_model_meta(bare)
check("缺上下文信息时不编造 contextWindow",
      "contextWindow" not in bare_adapt, bare_adapt)
try:
    P.model_entry("GLM-5.2", bare_adapt)
    bare_boom = None
except Exception as exc:                      # noqa: BLE001
    bare_boom = exc
check("缺上下文信息时 model_entry 也不炸", bare_boom is None, bare_boom)

wrapped = P.codearts_model_entry(_META)
check("包装后 owned_by 是 codearts", wrapped.get("owned_by") == "codearts", wrapped)
check("包装后带出分组", wrapped.get("group") == C.GROUP_BUILTIN, wrapped)

# 种子表里的名字在没有任何目录信息时也认得（进程刚起、目录还没取到时，
# 不能连种子模型都判成陌生名字 —— 那会让启动后的第一批请求全部 404）。
check("分流判定认得码道模型的种子项",
      P.is_codearts_model("glm-5.3") and P.is_codearts_model("kimi-k3"),
      C.known_models())
# 上游下架是**有状态**的判定，不是一张写死的黑名单：只有「上一轮目录里见过、
# 这一轮不见了」才算下架。直接 import 一张静态表当作「已知不可用」会是错的 ——
# 上游随时可能把它放回来（2026-12-03 的教训，见 _DROPPED_MODELS 的注释）。
# 那套状态机的独立用例在下面「上游下架」那一段。
check("下架判定不靠静态黑名单",
      C.BUILTIN_UNROUTABLE == frozenset(), C.BUILTIN_UNROUTABLE)
check("没有目录信息时不误判任何种子模型",
      P.is_codearts_model("deepseek-v4.1-flash"),
      C.known_models())
check("分流判定认得内置那组", P.is_codearts_model("GLM-5.2"))
check("分流判定不误伤 WorkBuddy 模型", not P.is_codearts_model("hy4-preview-f"))
check("空模型名不误判", not P.is_codearts_model(""))
check("None 不误判", not P.is_codearts_model(None))


# ---------------------------------------------------------------------------
# 模型目录：过期但可续期的账号仍要能刷出清单
# ---------------------------------------------------------------------------
#
# 旧实现只留 STS 未过期的会话，闲置两小时后目录整体变空、看板「刷新榜单」
# 只会回「没有可用码道账号」。refresh_token 明明还能换新 STS，所以判据必须
# 是「未过期 **或** 可续期」。

print()
print("== 模型目录对可续期账号可用 ==")

_cat_dir = tempfile.mkdtemp(prefix="wb-codearts-catalog-")
C.save_session(_cat_dir, dict(_session, expires_at="2020-01-01T00:00:00.000Z"))
_saved_dir = P.ACCOUNTS_DIR
_saved_catalog = dict(P._CODEARTS_CATALOG)
_saved_ensure_cat = C.ensure_fresh_session
_saved_model_catalog = C.model_catalog


def _ensure_cat(accounts_dir, session, margin=None):
    return dict(session, accessKey="FRESHAK", secretKey="S",
                securitytoken="T", expires_at="2099-01-01T00:00:00.000Z")


def _model_catalog_cat(ak, sk, tok, timeout=None):
    return {"models": [{"id": "deepseek-v4.1-flash", "routable": True}],
            "errors": {}}


P.ACCOUNTS_DIR = _cat_dir
C.ensure_fresh_session = _ensure_cat
C.model_catalog = _model_catalog_cat
try:
    _cat_out = dict(P.codearts_catalog(force=True))
finally:
    P.ACCOUNTS_DIR = _saved_dir
    C.ensure_fresh_session = _saved_ensure_cat
    C.model_catalog = _saved_model_catalog
    P._CODEARTS_CATALOG.clear()
    P._CODEARTS_CATALOG.update(_saved_catalog)
    shutil.rmtree(_cat_dir, ignore_errors=True)

check("过期但可续期的会话仍能刷新出模型",
      [m.get("id") for m in _cat_out.get("models") or []]
      == ["deepseek-v4.1-flash"], _cat_out)


# ---------------------------------------------------------------------------
# 上游下架：种子表必须服从目录，但不能靠静态黑名单
# ---------------------------------------------------------------------------
#
# 2026-12-03 线上故障：上游把 deepseek-v4.1-flash 从 builtin 目录里撤了，
# 网关仍按写死的 CHAT_MODELS 判它「可推理」，请求一路打到上游、拿回
# **200 + TM.000010051**（流内错误帧），对外就是 502。11-30 有 10 次、
# 12-03 有 4 次这种 502。
#
# 本地 CodeArts 客户端不维护本地白名单，直接拿上游 models 数组当清单；
# 网关要更保守（目录会抖、可能只回一部分），所以判据做成有状态的：
# 「目录里见过 → 之后某轮不见」才算下架。
#
# 这一组钉住状态机的四个性质，缺任一个都会让线上出问题：
#   1. 见过之后消失 → 剔除（这是修复本身）
#   2. 从没见过 → 不剔除（否则首轮/部分目录会把清单清空 → 全站 404）
#   3. 重新出现 → 恢复（上游上下架是双向的）
#   4. 目录塌缩 → 这一轮不判下架（分页/灰度异常不能当真）

print()
print("== 上游下架：种子表服从目录 ==")


def _reset_directory_state():
    C._DROPPED_MODELS.clear()
    C._DIRECTORY_SEEN.clear()
    C._reset_model_index()


def _seed_in_known(name):
    return name.lower() in [n.lower() for n in C.known_models()]


_SAVED_REGISTRY = (set(C._EXTRA_MODELS), set(C._EXTRA_MODELS_SEEN))
try:
    # 1) 先在目录里看到它
    _reset_directory_state()
    C.register_builtin_models([
        {"model_id": "deepseek-v4.1-flash", "enable": True},
        {"model_id": "glm-5.3", "enable": True},
        {"model_id": "kimi-k3", "enable": True},
    ])
    check("目录里出现过的模型仍可路由",
          _seed_in_known("deepseek-v4.1-flash"), C.known_models())

    # 2) 下一轮它消失了 → 剔除
    C.register_builtin_models([
        {"model_id": "glm-5.3", "enable": True},
        {"model_id": "kimi-k3", "enable": True},
    ])
    check("目录里消失的模型被剔除", not _seed_in_known("deepseek-v4.1-flash"),
          C.known_models())
    check("剔除后大小写索引同步失效",
          C.resolve_model("DEEPSEEK-V4.1-FLASH") != "deepseek-v4.1-flash",
          C.resolve_model("DEEPSEEK-V4.1-FLASH"))
    check("没被下架的模型不受影响",
          _seed_in_known("glm-5.3") and _seed_in_known("kimi-k3"),
          C.known_models())

    # 3) 上游又放回来了 → 恢复
    C.register_builtin_models([
        {"model_id": "deepseek-v4.1-flash", "enable": True},
        {"model_id": "glm-5.3", "enable": True},
        {"model_id": "kimi-k3", "enable": True},
    ])
    check("上游恢复后重新可路由", _seed_in_known("deepseek-v4.1-flash"),
          C.known_models())

    # 4) 从没见过的名字 → 绝不剔除（首轮目录只有几条也照样安全）
    _reset_directory_state()
    _first_round = C.known_models()
    C.register_builtin_models([{"model_id": "glm-5.3", "enable": True}])
    check("首轮目录很短也不会把种子表清空",
          set(C.known_models()) == set(_first_round),
          (C.known_models(), _first_round))

    # 5) 空目录这一轮什么都不断言
    _reset_directory_state()
    C.register_builtin_models([{"model_id": "glm-5.3", "enable": True}])
    C.register_builtin_models([])
    check("空目录不触发下架判定", _seed_in_known("glm-5.3"), C.known_models())

    # 6) 目录塌缩（少于上一轮一半）→ 这一轮不判下架
    _reset_directory_state()
    C.register_builtin_models([
        {"model_id": m, "enable": True}
        for m in ("glm-5.3", "kimi-k3", "glm-5.3-flash", "kimi-k3.1-pro")
    ])
    C.register_builtin_models([{"model_id": "glm-5.3", "enable": True}])
    check("目录塌缩时不把整张清单打成 404",
          _seed_in_known("kimi-k3") and _seed_in_known("glm-5.3-flash"),
          C.known_models())

    # 7) 冷启动：下架早于本次启动（线上 2026-12-03 的真实情形）
    #    第一轮目录里就没有它，靠「见过之后消失」永远命不中 —— 每次重启都会
    #    让已下架的模型复活、继续吃 502。所以首轮也要判，但只在目录足够完整时。
    _reset_directory_state()
    C.register_builtin_models([
        {"model_id": m, "enable": True}
        for m in ("GLM-5.2", "openpangu-2.1-pro", "glm-5.3", "glm-5.3-flash",
                  "glm-5.2-sft-harmony", "deepseek-v4.1-flash-1017", "kimi-k3",
                  "kimi-k3.1-pro", "speed")
    ])
    check("冷启动时首轮目录里没有的种子模型被剔除",
          not _seed_in_known("deepseek-v4.1-flash")
          and not _seed_in_known("Qwen3-VL-235B"),
          C.known_models())
    check("冷启动剔除后仍保留目录里真实存在的模型",
          _seed_in_known("glm-5.3") and _seed_in_known("kimi-k3")
          and _seed_in_known("deepseek-v4.1-flash-1017"),
          C.known_models())
finally:
    C._EXTRA_MODELS.clear()
    C._EXTRA_MODELS.update(_SAVED_REGISTRY[0])
    C._EXTRA_MODELS_SEEN.clear()
    C._EXTRA_MODELS_SEEN.update(_SAVED_REGISTRY[1])
    _reset_directory_state()


# ---------------------------------------------------------------------------
# 分流前提：只有真的配了码道账号，重名模型才归码道
# ---------------------------------------------------------------------------
#
# deepseek-v4.1-flash / glm-5.3 / glm-5.3-flash 两边都有。分流按「码道优先」，
# 但前提是部署真的配了码道账号：纯 WorkBuddy 部署里这些名字在 /v1/models
# 挂的是 WorkBuddy 条目，拐去码道只会让清单里列得出来的模型必然 503。

# ---------------------------------------------------------------------------
# /v1/models：只列码道（WorkBuddy 池已移除）
# ---------------------------------------------------------------------------
#
# 以前这里要验证「重名条目以码道为准」的合并规则。池删掉之后没有重名可合，
# 清单只可能来自码道目录 —— 于是要钉的是三件事：只出码道、没账号时回空表
# （不拿内置快照凑数）、别名照常展开。

print()
print("== /v1/models 只列码道 ==")


class _CatalogHandler(P.Handler):
    def __init__(self):
        self.captured = None

    def _authorized(self):
        return True

    def _request_realm(self):
        return "cn"

    def _json(self, code, obj):
        self.captured = (code, obj)


_CA_DS = {
    "id": "deepseek-v4.1-flash", "name": "deepseek-v4.1-flash",
    "group": C.GROUP_BUILTIN, "supportsImages": False,
    "supportsReasoning": True, "supportsToolCall": True,
    "creditRatio": "0.18x",
    "creditPricing": {"ratio": 0.05, "ratio_display": "0.18x",
                      "credits_per_mtok_output": 160.0, "time_slots": {}},
    "temperature": 0.5, "top_p": 0.0,
    "thinkingStrengths": [], "thinkingDefault": "",
}
_CA_GLM = dict(_CA_DS, id="glm-5.3", name="glm-5.3",
               creditRatio="0.79x",
               thinkingStrengths=["high", "max"], thinkingDefault="high")

_saved_list = (P.codearts_catalog, P.codearts_deployed, P.model_aliases,
               P.ca_modelsdev.refresh_async)
try:
    P.codearts_catalog = lambda: {"models": [dict(_CA_DS), dict(_CA_GLM)],
                                  "errors": {}}
    P.codearts_deployed = lambda: True
    P.model_aliases = lambda: {}
    P.ca_modelsdev.refresh_async = lambda *a, **k: None
    _list_handler = _CatalogHandler()
    _list_handler._get_v1_models()
    _list_code, _list_payload = _list_handler.captured
    _ids = [e["id"] for e in _list_payload["data"]]
    check("清单只出码道模型", sorted(_ids) == ["deepseek-v4.1-flash", "glm-5.3"],
          _ids)
    check("每条都标 owned_by=codearts",
          all(e.get("owned_by") == "codearts" for e in _list_payload["data"]),
          [e.get("owned_by") for e in _list_payload["data"]])
    check("codearts 段带出条数", _list_payload["codearts"]["count"] == 2,
          _list_payload.get("codearts"))
    check("不再有 WorkBuddy 目录来源字段",
          "catalog" not in _list_payload, sorted(_list_payload))

    # 别名：目标在本清单里才展开，且 ownership 跟着目标走。
    P.model_aliases = lambda: {"gpt-5-codex": "glm-5.3",
                               "claude-sonnet-4-5-20250929": "不存在的模型"}
    _alias_handler = _CatalogHandler()
    _alias_handler._get_v1_models()
    _alias_by_id = {e["id"]: e for e in _alias_handler.captured[1]["data"]}
    check("别名指向清单里的模型时展开成独立条目",
          "gpt-5-codex" in _alias_by_id
          and _alias_by_id["gpt-5-codex"].get("alias_of") == "glm-5.3",
          sorted(_alias_by_id))
    check("别名指向不存在的模型时不出现",
          "claude-sonnet-4-5-20250929" not in _alias_by_id, sorted(_alias_by_id))

    # 没有码道账号：回空清单并说明原因，绝不拿 WorkBuddy 快照兜底。
    P.codearts_deployed = lambda: False
    _empty_handler = _CatalogHandler()
    _empty_handler._get_v1_models()
    _empty_payload = _empty_handler.captured[1]
    check("没有码道账号时清单为空", _empty_payload["data"] == [],
          _empty_payload.get("data"))
    check("空清单要说明原因",
          _empty_payload["codearts"]["errors"].get("sessions") is not None,
          _empty_payload.get("codearts"))
finally:
    (P.codearts_catalog, P.codearts_deployed, P.model_aliases,
     P.ca_modelsdev.refresh_async) = _saved_list


# ---------------------------------------------------------------------------
# 模型封锁不能被码道分流绕过去
# ---------------------------------------------------------------------------
#
# /v1/responses 和 /v1/messages 都在分流前判「模型封禁 / 按 key 限模型」，
# 唯独 /v1/chat/completions 原来先分流走码道，封锁判断压根没机会执行 ——
# 面板里封掉的模型照样能通过码道调出去。三个入口必须一个口径。

print()
print("== 模型封锁不被码道分流绕过 ==")


class _FakeBanHandler(object):
    def __init__(self):
        self.path = "/v1/chat/completions"
        self.headers = {}
        self.reached = False

    def _error(self, code, message, err_type=None):
        return {"code": code, "message": message}

    def _banned_model_error(self, model):
        return "model is banned" if model == "deepseek-v4.1-flash" else ""

    def _key_model_error(self, model):
        return "model not allowed for this key" if model == "glm-5.3-flash" else ""

    def _handle_codearts_chat(self, payload):
        self.reached = True
        return {"code": 200}


_ban = _FakeBanHandler()
_banned_out = P.Handler._dispatch_chat_post(
    _ban, "/v1/chat/completions", {"model": "deepseek-v4.1-flash"})
check("封禁的码道模型在分流前就回 400",
      isinstance(_banned_out, dict) and _banned_out.get("code") == 400,
      _banned_out)
check("封禁的模型没走到码道", not _ban.reached, _ban.reached)

_ban2 = _FakeBanHandler()
_keyed_out = P.Handler._dispatch_chat_post(
    _ban2, "/v1/chat/completions", {"model": "glm-5.3-flash"})
check("按 key 限掉的码道模型在分流前就回 400",
      isinstance(_keyed_out, dict) and _keyed_out.get("code") == 400,
      _keyed_out)
check("按 key 限掉的模型没走到码道", not _ban2.reached, _ban2.reached)

_ban3 = _FakeBanHandler()
_ok_out = P.Handler._dispatch_chat_post(
    _ban3, "/v1/chat/completions", {"model": "GLM-5.2"})
check("没被封的码道模型照常走码道",
      _ban3.reached and isinstance(_ok_out, dict)
      and _ok_out.get("code") == 200, (_ban3.reached, _ok_out))


section("== Cold POST model admission ==")


class _AdmissionHandler(Handler):
    def __init__(self, key_entry=None):
        self.key_entry = key_entry

    def _error(self, code, message, err_type=None):
        return code, err_type, message

    _anthropic_error = _error

    def _handle_codearts_chat(self, payload, *args):
        return 200, payload["model"]

    _responses_codearts = _messages_codearts = _handle_codearts_chat

    def _authorized(self):
        return True

    _key_ok = _authorized

    def _payload_or_error(self, allow_list=False):
        return self._test_payload

    def post(self, route, model):
        self.path = route
        self._test_payload = {"model": model, "input": "hi", "max_tokens": 16,
                              "messages": [{"role": "user", "content": "hi"}]}
        return self.do_POST()


_POST_CHAT = "/v1/chat/completions"
_POST_RESPONSES = "/v1/responses"
_POST_MESSAGES = "/v1/messages"
_POST_ROUTES = (_POST_CHAT, _POST_RESPONSES, _POST_MESSAGES)
_DYNAMIC = "Cold-MixedCase"


@contextmanager
def _cold_admission(http, sessions=None):
    # The shared fixture has a fixed historical STS expiry. Make only this copy
    # current so the test never renews it or relies on the wall-clock date.
    if sessions is None:
        sessions = [dict(_session, expires_at="2099-01-01T00:00:00.000Z")]
    with patch.multiple(C, _EXTRA_MODELS=set(), _EXTRA_MODELS_SEEN=set(),
                        _MODEL_VISION={}, _MODEL_INDEX=None):
        with patch.multiple(P, _CODEARTS_ADMISSION={"flight": None, "until": 0.0, "ok": False},
                            _chat_slots=threading.BoundedSemaphore(3),
                            _anthropic_messages_enabled=lambda: True,
                            BLOCK_BACKGROUND_REQUESTS=False):
            with patch.object(C, "load_sessions", return_value=sessions) as loads, \
                    patch.object(C, "_http", side_effect=http) as upstream, \
                    patch.object(P, "model_aliases", return_value={"cold-alias": _DYNAMIC.lower()}), \
                    patch.object(P, "codearts_catalog", side_effect=AssertionError("full catalog called")) as catalog:
                yield upstream, loads, catalog


def _builtin_response(*args, **kwargs):
    return {"builtinModels": [{"model_id": _DYNAMIC, "display_enabled": False},
                              {"model_id": "Cold-Disabled", "enable": False}]}


for _route in _POST_ROUTES:
    with _cold_admission(_builtin_response) as (_upstream, _loads, _catalog):
        _handler = _AdmissionHandler({"models": [_DYNAMIC]})
        _out = _handler.post(_route, "COLD-ALIAS")
        check("cold POST %s resolves alias to discovered upstream ID" % _route,
              _out == (200, _DYNAMIC), _out)
        check("admission calls only builtin with a bounded socket timeout",
              _upstream.call_count == 1 and not _catalog.called
              and _upstream.call_args.args == ("GET", C.SNAP_HOST + C.BUILTIN_MODELS_PATH)
              and 0 < _upstream.call_args.kwargs["timeout"] <= P._CODEARTS_ADMISSION_TIMEOUT,
              _upstream.call_count)
        _loads.reset_mock()
        _warm = _handler.post(_route, _DYNAMIC.upper())
        check("warm dynamic and seed models both stay local",
              _warm == (200, _DYNAMIC)
              and _AdmissionHandler().post(_route, "glm-5.2") == (200, "GLM-5.2")
              and not _loads.called and _upstream.call_count == 1, _warm)


_started, _release, _joined = threading.Event(), threading.Event(), threading.Event()


def _slow_builtin(*args, **kwargs):
    _started.set()
    if not _release.wait(8):
        raise TimeoutError("test did not release the directory")
    return _builtin_response()


with _cold_admission(_slow_builtin) as (_upstream, _loads, _catalog):
    with ThreadPoolExecutor(max_workers=3) as _pool:
        _leader = _pool.submit(_AdmissionHandler().post, _POST_CHAT, _DYNAMIC.lower())
        try:
            if not _started.wait(2):
                raise AssertionError("directory worker did not start")
            with P._CODEARTS_ADMISSION_LOCK:
                _shared = P._CODEARTS_ADMISSION["flight"][0]
            _real_result = _shared.result

            def _joined_result(*args, **kwargs):
                _joined.set()
                return _real_result(*args, **kwargs)

            with patch.object(_shared, "result", side_effect=_joined_result):
                _follower = _pool.submit(_AdmissionHandler().post, _POST_RESPONSES, "not-in-builtin")
                check("distinct concurrent POST miss waits on the same refresh",
                      _joined.wait(2))
            _local = _pool.submit(_AdmissionHandler().post, _POST_MESSAGES, "glm-5.2")
            check("known model does not wait for the inflight directory",
                  _local.result(timeout=2) == (200, "GLM-5.2"))
        finally:
            _release.set()
        _results = (_leader.result(timeout=2), _follower.result(timeout=2))
        check("shared snapshot admits present model and rejects distinct absent miss",
              _results[0] == (200, _DYNAMIC)
              and _results[1][:2] == (404, "model_not_found")
              and _upstream.call_count == 1, _results)


with _cold_admission(_builtin_response) as (_upstream, _loads, _catalog):
    _handler = _AdmissionHandler()
    _disabled = _handler.post(_POST_MESSAGES, "Cold-Disabled")
    _absent = _handler.post(_POST_CHAT, "not-in-builtin")
    check("disabled and absent models get 404, sharing snapshot freshness",
          _disabled[:2] == (404, "not_found_error")
          and _absent[:2] == (404, "model_not_found")
          and _upstream.call_count == 1, (_disabled, _absent))
    P._CODEARTS_ADMISSION["until"] = 0
    check("negative freshness expires and permits a new refresh",
          _handler.post(_POST_CHAT, "still-absent")[0] == 404
          and _upstream.call_count == 2)


for _failure in (RuntimeError("directory down"), {"unexpected": []}):
    with _cold_admission(_failure if isinstance(_failure, Exception) else lambda *a, **k: _failure
                         ) as (_upstream, _loads, _catalog):
        _unavailable = [_AdmissionHandler().post(_route, "missing-" + str(i))
                        for i, _route in enumerate(_POST_ROUTES)]
        check("failed or malformed directory reports protocol 503 and cools down",
              [out[:2] for out in _unavailable] == [(503, "server_error"),
                                                    (503, "server_error"), (503, "api_error")]
              and _upstream.call_count == 1, _unavailable)
        P._CODEARTS_ADMISSION["until"] = 0
        _upstream.side_effect = _builtin_response
        check("an expired failure cooldown permits recovery",
              _AdmissionHandler().post(_POST_CHAT, "cold-alias") == (200, _DYNAMIC)
              and _upstream.call_count == 2)

with _cold_admission(lambda *a, **k: {"builtinModels": []}) as (_upstream, _, _catalog):
    check("explicitly empty builtin response is an authoritative 404",
          _AdmissionHandler().post(_POST_CHAT, "absent")[0] == 404 and _upstream.called)

with _cold_admission(_builtin_response, sessions=[]) as (_upstream, _, _catalog):
    check("no credentials means unavailable, without a builtin request",
          _AdmissionHandler().post(_POST_CHAT, "cold-alias")[0] == 503 and not _upstream.called)

_started.clear()
_release.clear()
with _cold_admission(_slow_builtin) as (_upstream, _loads, _catalog):
    with patch.object(P, "_CODEARTS_ADMISSION_TIMEOUT", 0.5), ThreadPoolExecutor(1) as _pool:
        _timed = _pool.submit(_AdmissionHandler().post, _POST_CHAT, "cold-alias")
        try:
            if not _started.wait(2):
                raise AssertionError("directory worker did not start")
            with P._CODEARTS_ADMISSION_LOCK:
                _shared = P._CODEARTS_ADMISSION["flight"][0]
            check("deadline returns 503 without spawning a second worker for late callers",
                  _timed.result(timeout=2)[0] == 503
                  and _AdmissionHandler().post(_POST_MESSAGES, "other-missing")[0] == 503
                  and _upstream.call_count == 1)
        finally:
            _release.set()
        check("late directory response does not publish registry or successful freshness",
              _shared.result(timeout=2) is False and not P.is_codearts_model(_DYNAMIC))

for _route in _POST_ROUTES:
    with _cold_admission(_builtin_response) as (_upstream, _loads, _catalog):
        with patch.object(P, "EXTRA_BANNED", {_DYNAMIC.lower()}):
            _banned = _AdmissionHandler().post(_route, "COLD-ALIAS")
        _key_denied = _AdmissionHandler({"models": ["cold-alias"]}).post(_route, "cold-alias")
        check("%s applies ban and key policy to the alias target before discovery" % _route,
              _banned[0] == _key_denied[0] == 400 and not _loads.called and not _upstream.called,
              (_banned, _key_denied))

    for _policy in ("_banned_model_error", "_key_model_error"):
        with _cold_admission(_builtin_response) as (_upstream, _loads, _catalog):
            _handler = _AdmissionHandler()
            # Make a case-sensitive spy so the provisional lowercase alias
            # target passes, but the canonical ID must be checked to block it.
            with patch.object(_handler, _policy, side_effect=lambda model: (
                    "canonical model denied" if model == _DYNAMIC else "")) as _policy_check:
                _denied = _handler.post(_route, "cold-alias")
            check("%s rechecks canonical model via %s after refresh" % (_route, _policy),
                  _denied[0] == 400 and _upstream.call_count == 1
                  and [call.args[0] for call in _policy_check.call_args_list]
                  == [_DYNAMIC.lower(), _DYNAMIC], _denied)

print()
print("== 上游新模型自动收录（2026-11-03）==")
# 背景：refresh_model_limits 的注释一直写「上游上新模型网关不用等手表更新」，
# 但它只写 BUILTIN_MODEL_LIMITS（限值），从不写白名单 —— 于是上游清单里明明
# 有 glm-5.3-flash / kimi-k3.1-pro / deepseek-v4.1-flash-1017（三个实测都能
# 跑通），网关却判 is_codearts_model=False，请求掉进 WorkBuddy 池回
# 503 no usable account。这一节钉住「收录真的会发生」。
_saved_bm = C.builtin_models
_saved_aa, _saved_ad = C.agent_center_agents, C.agent_center_agent_detail
try:
    C._EXTRA_MODELS.clear()
    C._EXTRA_MODELS_SEEN.clear()
    C._reset_model_index()
    C.builtin_models = lambda *a, **k: [
        # 新模型：种子表里没有 → 必须收
        {"model_id": "brand-new-model", "enable": True,
         "display_enabled": True, "supports_images": False},
        # enable=false 是上游的停用标记 → 不能收
        {"model_id": "retired-model", "enable": False,
         "display_enabled": True, "supports_images": False},
        # 缺 enable 字段：老目录没有它，按启用处理
        {"model_id": "legacy-model", "supports_images": False},
    ]
    C.agent_center_agents = lambda *a, **k: {"agents": []}
    C.agent_center_agent_detail = lambda *a, **k: {}
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
    C.refresh_model_limits("ak", "sk", None)

    check("收录：上游新增的 enable=true 模型进了白名单",
          "brand-new-model" in C.known_models(), C.known_models())
    check("收录：is_codearts_model 认它（不再掉进 WorkBuddy 池）",
          P.is_codearts_model("brand-new-model"), None)
    check("收录：大小写归一也认（限值查得到才钳得住 max_tokens）",
          C.resolve_model("BRAND-NEW-MODEL") == "brand-new-model", None)
    check("收录：enable=false 的停用模型不收",
          "retired-model" not in C.known_models(), C.known_models())
    check("收录：缺 enable 字段按启用处理（老目录兼容）",
          "legacy-model" in C.known_models(), C.known_models())
    check("收录：种子表本身不被改写",
          len(C.CHAT_MODELS) == 10, len(C.CHAT_MODELS))
finally:
    C.builtin_models = _saved_bm
    C.agent_center_agents, C.agent_center_agent_detail = _saved_aa, _saved_ad
    C._EXTRA_MODELS.clear()
    C._EXTRA_MODELS_SEEN.clear()
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
    C._reset_model_index()

print()
print("== thinking_variants 必须真的返回解析结果（2026-11-04）==")
# 这个函数以前漏了 `return out`：一路算到 out 就落到下一个常量定义，永远
# 返回 None。花了大代价逆向出来的「POST /v1/model/thinking-variants 取档位表」
# 于是一直没生效 —— 调用方拿到 None 当「上游没数据」，只剩写死的种子在用。
# 现有测试全都把 thinking_variants stub 掉，所以从来没测到函数本身。
_saved_http = C._http
try:
    C._http = lambda *a, **k: {"variants": {
        "GLM-5.2": {"strengths": ["high", "max"], "default_strength": "high"},
        "GLM-5.3": {"strengths": [], "default_strength": ""},
        "broken": "not-a-dict",
    }}
    _v = C.thinking_variants("ak", "sk", None, ["GLM-5.2", "GLM-5.3"])
    check("档位表：真的返回 dict（不是 None）",
          isinstance(_v, dict), type(_v))
    check("档位表：strengths 解析正确",
          _v.get("GLM-5.2") == {"strengths": ["high", "max"], "default": "high"}, _v)
    check("档位表：空数组原样保留（=没有可调档位）",
          _v.get("GLM-5.3") == {"strengths": [], "default": ""}, _v)
    check("档位表：非 dict 条目被跳过",
          "broken" not in _v, _v)
finally:
    C._http = _saved_http

print()
print("== 能力不能按模型名写死（2026-11-04）==")
# glm-5.3-flash 曾有一条写死的 `vision = False` 补丁（issue #315 时代：上游
# 清单写 supports_images=true、实际回 406）。上游后来已改成 false，补丁成了
# 死分支；更糟的是上游真开通视觉后它会把模型一直按住。现在能力只跟上游走。
_saved_bm2 = C.builtin_models
_saved_aa2 = C.agent_center_agents
try:
    for _declared in (True, False):
        C.builtin_models = (lambda *a, _d=_declared, **k: [
            {"model_id": "glm-5.3-flash", "enable": True,
             "supports_images": _d}])
        C.agent_center_agents = lambda *a, **k: {"agents": []}
        C._MODEL_VISION.clear()
        C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
        C.refresh_model_limits("ak", "sk", None)
        _cat = C.normalize_builtin(C.builtin_models())
        _entry = P.model_entry(_cat[0]["id"], P.codearts_model_meta(_cat[0]))
        check("能力跟上游：declared=%s → /v1/models vision=%s"
              % (_declared, _declared),
              _entry.get("supports_vision") is _declared, _entry.get("supports_vision"))
        check("能力跟上游：declared=%s → 不再有硬编码 vision_note" % _declared,
              not _entry.get("vision_note"), _entry.get("vision_note"))
finally:
    C.builtin_models = _saved_bm2
    C.agent_center_agents = _saved_aa2
    C._MODEL_VISION.clear()
    C._MODEL_LIMITS_REFRESHED_AT[0] = 0.0
    C._EXTRA_MODELS.clear()
    C._EXTRA_MODELS_SEEN.clear()
    C._reset_model_index()

print()
print("PASS=%d FAIL=%d" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
