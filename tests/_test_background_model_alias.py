"""Background-model redirection for desktop clients' off-thread traffic.

A desktop client's model picker only governs the MAIN chat thread. Its built-in
"model routing config" (codex-apps/protocol/src/model-routing-config.ts) sends
background work - memory generation, ambient suggestions, ephemeral
generation, automations - to its own hard-coded models. Those requests arrive
on this gateway under the same key as normal traffic, so on a shared key they
keep burning paid credits even when a free model is selected in the UI.

``WB_BACKGROUND_MODEL_NAMES`` (comma list, default covers the known set) marks
the models to intercept; ``WB_BACKGROUND_MODEL_TARGET`` (default
``deepseek-v4.1-flash``) is the free replacement. The rewrite happens at the
single POST dispatch point, before any account is chosen, so both OpenAI-shaped
routes and the Anthropic-shaped one are covered.

Run with: python _test_background_model_alias.py
No upstream credentials or outbound network are used.
"""
import os
import sys
import tempfile
import unittest

_startup_dir = tempfile.TemporaryDirectory(prefix="bg-model-alias-")
os.environ["ACCOUNTS_DIR"] = _startup_dir.name
os.environ["WB_PROXY_USAGE_DIR"] = _startup_dir.name
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ca_proxy


class BackgroundModelAliasTests(unittest.TestCase):
    """The rewrite must be narrow: listed models only, everything else intact."""

    def setUp(self):
        self._saved_names = ca_proxy.BACKGROUND_MODEL_NAMES
        self._saved_target = ca_proxy.BACKGROUND_MODEL_TARGET

    def tearDown(self):
        ca_proxy.BACKGROUND_MODEL_NAMES = self._saved_names
        ca_proxy.BACKGROUND_MODEL_TARGET = self._saved_target

    def _apply(self, payload):
        ca_proxy._apply_background_model_alias(payload)
        return payload

    def test_listed_models_are_redirected(self):
        # 断言的落点用常量而不是字面量：这个默认目标会随上游权限变动而换
        # （2026-12-03 deepseek-v4.1-flash 被收回权限，换成了 -1017）。写死
        # 名字只会让这条测试变成「改配置就得改测试」的噪声，而它真正要钉的
        # 是「清单里的名字都被改写到同一个目标上」。
        for name in ("gpt-5.6-terra", "gpt-5.6-luna", "gpt-5.3-codex"):
            body = self._apply({"model": name, "messages": []})
            self.assertEqual(body["model"], ca_proxy.BACKGROUND_MODEL_TARGET)

    def test_redirect_target_is_a_routable_model(self):
        # 目标模型必须是网关当前真的能推理的名字 —— 历史上它是
        # deepseek-v4.1-flash，上游收回权限后后台任务被改写过去全部 502，
        # 而客户端把这种 502 当静默失败，表现成「记忆/建议功能莫名不工作」。
        target = ca_proxy.BACKGROUND_MODEL_TARGET
        self.assertTrue(
            ca_proxy._registered_codearts_model(
                ca_proxy.ca_codearts.resolve_model(target)),
            "background model target %r is not a routable codearts model"
            % (target,))

    def test_normal_models_are_untouched(self):
        for name in ("deepseek-v4.1-flash", "gpt-6-astra", "glm-5.3"):
            body = self._apply({"model": name})
            self.assertEqual(body["model"], name)

    def test_matching_ignores_case_and_whitespace(self):
        body = self._apply({"model": "  GPT-5.6-TERRA "})
        self.assertEqual(body["model"], ca_proxy.BACKGROUND_MODEL_TARGET)

    def test_missing_or_non_string_model_is_left_alone(self):
        self.assertEqual(self._apply({}), {})
        self.assertEqual(self._apply({"model": None}), {"model": None})
        self.assertEqual(self._apply({"model": 42}), {"model": 42})

    def test_non_dict_payload_is_ignored(self):
        # The dispatch point forwards whatever it parsed; it must never raise.
        ca_proxy._apply_background_model_alias(None)
        ca_proxy._apply_background_model_alias("not-a-body")
        ca_proxy._apply_background_model_alias(["also", "not", "a-body"])

    def test_other_body_fields_survive_the_rewrite(self):
        body = self._apply({"model": "gpt-5.6-terra", "stream": True,
                            "max_tokens": 16, "messages": [{"role": "user",
                                                            "content": "hi"}]})
        self.assertEqual(body["model"], ca_proxy.BACKGROUND_MODEL_TARGET)
        self.assertTrue(body["stream"])
        self.assertEqual(body["max_tokens"], 16)
        self.assertEqual(body["messages"], [{"role": "user", "content": "hi"}])

    def test_names_and_target_are_env_overridable(self):
        # The defaults are module constants, so an operator can also flip them
        # at runtime; the env parsing is covered by a fresh tuple here.
        names = tuple(
            m.strip().lower()
            for m in "Model-A, model-b".split(",")
            if m.strip()
        )
        ca_proxy.BACKGROUND_MODEL_NAMES = names
        ca_proxy.BACKGROUND_MODEL_TARGET = "some-free-model"
        body = self._apply({"model": "MODEL-B"})
        self.assertEqual(body["model"], "some-free-model")
        untouched = self._apply({"model": "gpt-5.6-terra"})
        self.assertEqual(untouched["model"], "gpt-5.6-terra")


if __name__ == "__main__":
    unittest.main()
