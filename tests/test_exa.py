from __future__ import annotations

import asyncio
import json

import httpx
import pytest
import respx

from ashline.exa_docs import (
    ExaResult,
    get_console_url,
    lookup_revocation_docs,
    validate_provider_name,
)


class TestValidateProviderName:
    def test_valid_simple(self) -> None:
        assert validate_provider_name("github") is True

    def test_valid_with_spaces_and_dashes(self) -> None:
        assert validate_provider_name("my-provider name") is True

    def test_valid_with_underscores(self) -> None:
        assert validate_provider_name("my_provider_2") is True

    def test_empty(self) -> None:
        assert validate_provider_name("") is False

    def test_too_long(self) -> None:
        assert validate_provider_name("a" * 65) is False

    def test_special_chars(self) -> None:
        assert validate_provider_name("provider=bad") is False
        assert validate_provider_name("provider/bad") is False
        assert validate_provider_name("provider;bad") is False

    def test_looks_like_path(self) -> None:
        assert validate_provider_name("/etc/passwd") is False

    def test_looks_like_code(self) -> None:
        assert validate_provider_name("os.system('rm')") is False


class TestGetConsoleUrl:
    def test_known_providers(self) -> None:
        assert get_console_url("github") == "https://github.com/settings/tokens"
        assert get_console_url("aws") is not None
        assert get_console_url("stripe") is not None
        assert get_console_url("openai") is not None
        assert get_console_url("anthropic") is not None
        assert get_console_url("slack") is not None

    def test_case_insensitive(self) -> None:
        assert get_console_url("GitHub") == get_console_url("github")

    def test_unknown_provider(self) -> None:
        assert get_console_url("unknown-provider-xyz") is None


class TestLookupRevocationDocs:
    def test_no_api_key_returns_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("EXA_API_KEY", raising=False)
        with respx.mock(assert_all_called=False) as router:
            router.route().respond(500)
            result = asyncio.run(lookup_revocation_docs("github"))
            assert result is None
            assert not router.calls

    @respx.mock
    def test_with_api_key_returns_result(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("EXA_API_KEY", "test-exa-key")
        respx.post("https://api.exa.ai/search").mock(
            return_value=httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "url": "https://docs.example.com/rotate",
                            "title": "How to rotate keys",
                        }
                    ]
                },
            )
        )
        result = asyncio.run(lookup_revocation_docs("twilio"))
        assert result is not None
        assert isinstance(result, ExaResult)
        assert result.url == "https://docs.example.com/rotate"
        assert result.title == "How to rotate keys"

    @respx.mock
    def test_request_body_contains_only_query(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("EXA_API_KEY", "test-exa-key")
        respx.post("https://api.exa.ai/search").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        asyncio.run(lookup_revocation_docs("datadog"))
        assert len(respx.calls) == 1
        req = respx.calls[0].request
        body = json.loads(req.content)
        assert "datadog" in body["query"]
        assert "secret" not in body["query"].lower() or "API key" in body["query"]
        for key in body:
            if key != "query":
                val = str(body[key])
                assert "/" not in val or val == "neural"

    def test_invalid_provider_name_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("EXA_API_KEY", "test-exa-key")
        with pytest.raises(ValueError, match="Invalid provider name"):
            asyncio.run(lookup_revocation_docs("bad/name!"))

    @respx.mock
    def test_http_error_returns_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("EXA_API_KEY", "test-exa-key")
        respx.post("https://api.exa.ai/search").mock(
            return_value=httpx.Response(500, text="Internal Server Error")
        )
        result = asyncio.run(lookup_revocation_docs("twilio"))
        assert result is None
