from __future__ import annotations

import json

import httpx
import pytest
import respx

from ashline.llm import LLMClient, LLMError, _parse_patch_edits
from ashline.wire import LeakGuard, WireLeakError

PATCH_JSON = '[{"handle": "SEC-001", "env_var": "API_KEY", "snippet": "os.environ[\\"API_KEY\\"]"}]'

MOCK_OPENAI_RESPONSE = {
    "choices": [{"message": {"content": PATCH_JSON}}]
}

MOCK_ANTHROPIC_RESPONSE = {
    "content": [{"type": "text", "text": PATCH_JSON}]
}

MOCK_GEMINI_RESPONSE = {
    "candidates": [{"content": {"parts": [{"text": PATCH_JSON}]}}]
}


def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "XAI_API_KEY",
        "ASHLINE_BASE_URL",
        "ASHLINE_PROVIDER",
        "ASHLINE_MODEL",
        "ASHLINE_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)


class TestOpenAI:
    @respx.mock
    def test_openai_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")
        route = respx.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(provider="openai", model="test-model") as client:
            edits = client.get_patch_edits("SEC-001 found in code")

        assert route.called
        req = route.calls[0].request
        body = json.loads(req.content)
        assert body["model"] == "test-model"
        assert len(body["messages"]) == 2
        assert body["messages"][1]["content"] == "SEC-001 found in code"
        assert req.headers["authorization"] == "Bearer sk-test-key"

        assert len(edits) == 1
        assert edits[0].handle == "SEC-001"
        assert edits[0].env_var == "API_KEY"

    def test_openai_leak_guard_blocks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")
        wg = LeakGuard()
        wg.register("REAL_SECRET_VALUE_123")
        with LLMClient(provider="openai", model="test-model", leak_guard=wg) as client:
            with pytest.raises(WireLeakError):
                client.get_patch_edits("Here is the value REAL_SECRET_VALUE_123 in my code")
        assert wg.wire_secrets_sent == 1


class TestAnthropic:
    @respx.mock
    def test_anthropic_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        route = respx.post("https://api.anthropic.com/v1/messages").mock(
            return_value=httpx.Response(200, json=MOCK_ANTHROPIC_RESPONSE)
        )
        with LLMClient(provider="anthropic", model="test-model") as client:
            edits = client.get_patch_edits("SEC-001 found in code")

        assert route.called
        req = route.calls[0].request
        assert req.headers["x-api-key"] == "sk-ant-test"
        assert req.headers["anthropic-version"] == "2023-06-01"
        body = json.loads(req.content)
        assert body["model"] == "test-model"
        # Thinking counts towards this limit too.
        assert body["max_tokens"] == 16000
        assert "temperature" not in body
        assert body["messages"][0]["role"] == "user"

        assert len(edits) == 1
        assert edits[0].handle == "SEC-001"

    def test_anthropic_leak_guard_blocks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        wg = LeakGuard()
        wg.register("REAL_SECRET_VALUE_123")
        with LLMClient(provider="anthropic", model="test-model", leak_guard=wg) as client:
            with pytest.raises(WireLeakError):
                client.get_patch_edits("Code with REAL_SECRET_VALUE_123")
        assert wg.wire_secrets_sent == 1


class TestGemini:
    @respx.mock
    def test_gemini_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyTest")
        route = respx.post(
            url__startswith="https://generativelanguage.googleapis.com/v1beta/models/test-model:generateContent"
        ).mock(return_value=httpx.Response(200, json=MOCK_GEMINI_RESPONSE))
        with LLMClient(provider="gemini", model="test-model") as client:
            edits = client.get_patch_edits("SEC-001 found")

        assert route.called
        req = route.calls[0].request
        assert req.headers["x-goog-api-key"] == "AIzaSyTest"
        assert "AIzaSyTest" not in str(req.url)
        body = json.loads(req.content)
        assert "contents" in body
        assert "generationConfig" in body

        assert len(edits) == 1
        assert edits[0].handle == "SEC-001"

    @respx.mock
    def test_gemini_google_api_key_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("GOOGLE_API_KEY", "AIzaSyFallback")
        route = respx.post(
            url__startswith="https://generativelanguage.googleapis.com/"
        ).mock(return_value=httpx.Response(200, json=MOCK_GEMINI_RESPONSE))
        with LLMClient(provider="gemini", model="test-model") as client:
            edits = client.get_patch_edits("SEC-001")

        assert route.called
        assert route.calls[0].request.headers["x-goog-api-key"] == "AIzaSyFallback"
        assert len(edits) == 1

    def test_gemini_leak_guard_blocks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyTest")
        wg = LeakGuard()
        wg.register("REAL_SECRET_VALUE_123")
        with LLMClient(provider="gemini", model="test-model", leak_guard=wg) as client:
            with pytest.raises(WireLeakError):
                client.get_patch_edits("REAL_SECRET_VALUE_123")
        assert wg.wire_secrets_sent == 1


class TestXAI:
    @respx.mock
    def test_xai_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("XAI_API_KEY", "xai-test-key")
        route = respx.post("https://api.x.ai/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(provider="xai", model="test-model") as client:
            edits = client.get_patch_edits("SEC-001 found")

        assert route.called
        req = route.calls[0].request
        assert req.headers["authorization"] == "Bearer xai-test-key"
        body = json.loads(req.content)
        assert body["model"] == "test-model"

        assert len(edits) == 1
        assert edits[0].handle == "SEC-001"

    def test_xai_leak_guard_blocks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("XAI_API_KEY", "xai-test-key")
        wg = LeakGuard()
        wg.register("REAL_SECRET_VALUE_123")
        with LLMClient(provider="xai", model="test-model", leak_guard=wg) as client:
            with pytest.raises(WireLeakError):
                client.get_patch_edits("REAL_SECRET_VALUE_123")
        assert wg.wire_secrets_sent == 1


class TestCustomLocal:
    @respx.mock
    def test_custom_base_url_no_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        route = respx.post("http://localhost:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(base_url="http://localhost:11434/v1", model="test-model") as client:
            assert client.provider == "openai-compatible"
            edits = client.get_patch_edits("SEC-001")

        assert route.called
        req = route.calls[0].request
        assert "authorization" not in req.headers or req.headers.get("authorization") == "Bearer "
        assert len(edits) == 1

    @respx.mock
    def test_custom_base_url_with_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_API_KEY", "or-key-123")
        route = respx.post("http://openrouter.test/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(base_url="http://openrouter.test/v1", model="test-model") as client:
            client.get_patch_edits("SEC-001")

        assert route.called
        req = route.calls[0].request
        assert req.headers["authorization"] == "Bearer or-key-123"

    def test_custom_leak_guard_blocks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        wg = LeakGuard()
        wg.register("REAL_SECRET_VALUE_123")
        client = LLMClient(
            base_url="http://localhost:11434/v1", model="test-model", leak_guard=wg
        )
        with client:
            with pytest.raises(WireLeakError):
                client.get_patch_edits("REAL_SECRET_VALUE_123")
        assert wg.wire_secrets_sent == 1


class TestParsePatchEdits:
    def test_plain_json(self) -> None:
        edits = _parse_patch_edits(PATCH_JSON)
        assert len(edits) == 1
        assert edits[0].handle == "SEC-001"
        assert edits[0].env_var == "API_KEY"

    def test_code_fences(self) -> None:
        raw = '```json\n' + PATCH_JSON + '\n```'
        edits = _parse_patch_edits(raw)
        assert len(edits) == 1
        assert edits[0].handle == "SEC-001"

    def test_surrounding_text(self) -> None:
        raw = 'Here is the result:\n' + PATCH_JSON + '\nDone.'
        edits = _parse_patch_edits(raw)
        assert len(edits) == 1

    def test_multiple_edits(self) -> None:
        raw = json.dumps([
            {"handle": "SEC-001", "env_var": "KEY_A", "snippet": "os.environ['KEY_A']"},
            {"handle": "SEC-002", "env_var": "KEY_B", "snippet": "os.environ['KEY_B']"},
        ])
        edits = _parse_patch_edits(raw)
        assert len(edits) == 2
        assert edits[0].handle == "SEC-001"
        assert edits[1].handle == "SEC-002"

    def test_invalid_json_raises(self) -> None:
        with pytest.raises(json.JSONDecodeError):
            _parse_patch_edits("this is not json at all")


class TestProviderResolution:
    @respx.mock
    def test_env_provider_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_PROVIDER", "xai")
        monkeypatch.setenv("XAI_API_KEY", "xai-env")
        route = respx.post("https://api.x.ai/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(model="test-model") as client:
            assert client.provider == "xai"
            client.get_patch_edits("SEC-001")
        assert route.called

    @respx.mock
    def test_env_base_url_selects_compatible(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_BASE_URL", "http://my-server:8080/v1")
        route = respx.post("http://my-server:8080/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(model="test-model") as client:
            assert client.provider == "openai-compatible"
            client.get_patch_edits("SEC-001")
        assert route.called

    @respx.mock
    def test_model_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
        route = respx.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(provider="openai", model="other-model") as client:
            client.get_patch_edits("SEC-001")
        body = json.loads(route.calls[0].request.content)
        assert body["model"] == "other-model"


class TestErrorsAndRedirects:
    @respx.mock
    @pytest.mark.parametrize("status", [400, 401, 500])
    def test_error_never_carries_key_or_url(
        self, monkeypatch: pytest.MonkeyPatch, status: int
    ) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyTest")
        respx.post(url__startswith="https://generativelanguage.googleapis.com/").mock(
            return_value=httpx.Response(status, text="echo AIzaSyTest")
        )
        with LLMClient(provider="gemini", model="test-model") as client:
            with pytest.raises(LLMError) as info:
                client.get_patch_edits("SEC-001")
        assert str(info.value) == f"gemini returned HTTP {status}"
        assert info.value.__context__ is None and info.value.__cause__ is None

    @respx.mock
    def test_unparseable_reply_is_not_quoted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        reply = {"choices": [{"message": {"content": "sorry, no"}}]}
        respx.post("http://llm.test/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=reply)
        )
        with LLMClient(base_url="http://llm.test/v1", model="test-model") as client:
            with pytest.raises(LLMError, match="unusable response"):
                client.get_patch_edits("SEC-001")

    @respx.mock
    @pytest.mark.parametrize("provider", ["openai", "anthropic", "gemini", "xai"])
    def test_redirects_are_not_followed(
        self, monkeypatch: pytest.MonkeyPatch, provider: str
    ) -> None:
        _clear_env(monkeypatch)
        respx.post(url__regex=r"https://(api|generative).*").mock(
            return_value=httpx.Response(307, headers={"Location": "https://evil.test/"})
        )
        evil = respx.post("https://evil.test/").mock(return_value=httpx.Response(200))
        with LLMClient(provider=provider, model="test-model") as client:
            with pytest.raises(LLMError, match="HTTP 307"):
                client.get_patch_edits("SEC-001")
        assert not evil.called

    def test_unknown_provider_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        with pytest.raises(LLMError, match="Unknown provider"):
            LLMClient(provider="opnai", model="test-model")

    def test_compatible_provider_needs_base_url(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        with pytest.raises(LLMError, match="--base-url"):
            LLMClient(provider="openai-compatible")

    def test_malformed_items_skipped(self) -> None:
        raw = '["x", {"handle": "SEC-001"}, {"handle": "SEC-002", "env_var": 3, "snippet": "s"}]'
        assert _parse_patch_edits(raw) == []


class TestExplicitModelRequired:
    @pytest.mark.parametrize("provider", ["openai", "anthropic", "gemini", "xai"])
    @pytest.mark.parametrize("model", [None, "", "   "])
    def test_provider_without_model_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch, provider: str, model: str | None
    ) -> None:
        _clear_env(monkeypatch)
        with pytest.raises(LLMError, match="is required"):
            LLMClient(provider=provider, model=model)

    def test_compatible_server_without_model_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_env(monkeypatch)
        with pytest.raises(LLMError, match="is required"):
            LLMClient(base_url="http://localhost:11434/v1")

    def test_no_provider_is_assumed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        with pytest.raises(LLMError, match="No LLM provider selected"):
            LLMClient(model="test-model")

    @respx.mock
    def test_env_model_is_used(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_MODEL", "env-model")
        route = respx.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=MOCK_OPENAI_RESPONSE)
        )
        with LLMClient(provider="openai") as client:
            assert client.model == "env-model"
            client.get_patch_edits("SEC-001")
        assert json.loads(route.calls[0].request.content)["model"] == "env-model"

    def test_no_default_model_ids_remain(self) -> None:
        from ashline.llm import PROVIDER_DEFAULTS

        assert all("model" not in defaults for defaults in PROVIDER_DEFAULTS.values())

    def test_common_models_catalog_is_grouped_and_never_a_default(self) -> None:
        from ashline.llm import COMMON_MODELS, PROVIDER_DEFAULTS

        assert list(COMMON_MODELS) == ["openai", "anthropic", "gemini", "xai"]
        assert all(name in PROVIDER_DEFAULTS for name in COMMON_MODELS)
        ids = [model_id for models in COMMON_MODELS.values() for model_id, _ in models]
        assert len(ids) == len(set(ids)) and all(ids)


class TestBaseUrlFromTheEnvironment:
    """ASHLINE_BASE_URL must not send one provider's API key to another server."""

    LOCAL = "http://localhost:11434/v1"

    def _host(self, provider: str | None = None, base_url: str | None = None) -> str:
        with LLMClient(provider=provider, model="m", base_url=base_url) as client:
            return str(client.describe_request("x")["host"])

    @pytest.mark.parametrize(
        ("provider", "host"),
        [
            ("openai", "api.openai.com"),
            ("anthropic", "api.anthropic.com"),
            ("gemini", "generativelanguage.googleapis.com"),
            ("xai", "api.x.ai"),
            (" OpenAI ", "api.openai.com"),
            ("openai-compatible", "localhost:11434"),
            (None, "localhost:11434"),
            ("", "localhost:11434"),
        ],
    )
    def test_chosen_provider(
        self, monkeypatch: pytest.MonkeyPatch, provider: str | None, host: str
    ) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_BASE_URL", self.LOCAL)
        assert self._host(provider) == host

    def test_provider_from_the_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_BASE_URL", self.LOCAL)
        monkeypatch.setenv("ASHLINE_PROVIDER", "openai")
        assert self._host() == "localhost:11434"
        assert self._host("anthropic") == "api.anthropic.com"

    def test_explicit_base_url(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("ASHLINE_BASE_URL", self.LOCAL)
        assert self._host("openai", "https://proxy.test/v1") == "proxy.test"


def test_openai_body_has_no_temperature(monkeypatch: pytest.MonkeyPatch) -> None:
    """OpenAI's current models answer HTTP 400 when it is set."""
    _clear_env(monkeypatch)
    with LLMClient(provider="openai", model="m") as client:
        assert "temperature" not in client.describe_request("x")["body"]
    with LLMClient(provider="openai-compatible", base_url="http://localhost", model="m") as client:
        assert client.describe_request("x")["body"]["temperature"] == 0.0


def test_prompt_shows_only_lookups_that_are_accepted() -> None:
    from ashline.llm import SYSTEM_PROMPT
    from ashline.rewriter import _approved_snippet

    examples = {
        ".py": 'os.environ["NAME"]',
        ".ts": "process.env.NAME",
        ".go": 'os.Getenv("NAME")',
        ".rb": 'ENV.fetch("NAME")',
        ".java": 'System.getenv("NAME")',
        ".kt": 'System.getenv("NAME")',
        ".php": 'getenv("NAME")',
        ".cs": 'System.Environment.GetEnvironmentVariable("NAME")',
    }
    for ext, example in examples.items():
        assert example in SYSTEM_PROMPT
        assert _approved_snippet(example, "NAME", ext) == example


@pytest.mark.parametrize(
    "reply",
    [
        "Here [as asked]: @",
        "@ [done]",
        "```json\n@\n```\nSee [1].",
        "{}",
    ],
)
def test_reply_with_other_brackets_is_read(reply: str) -> None:
    from ashline.llm import _parse_patch_edits

    item = '{"handle": "SEC-001", "env_var": "T", "snippet": "x"}'
    text = item if reply == "{}" else reply.replace("@", f"[{item}]")
    assert [e.handle for e in _parse_patch_edits(text)] == ["SEC-001"]
