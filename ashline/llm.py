"""Provider-agnostic LLM client for blind secret rewriting."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from typing import Any

import httpx

from ashline.wire import LeakGuard

# No provider has a default model: the caller must name one explicitly.
PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "key_env": "OPENAI_API_KEY",
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com",
        "key_env": "ANTHROPIC_API_KEY",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "key_env": "GEMINI_API_KEY",
    },
    "xai": {
        "base_url": "https://api.x.ai/v1",
        "key_env": "XAI_API_KEY",
    },
    "openai-compatible": {
        "base_url": "",
        "key_env": "",
    },
}

# The common models the UI's Rewriter dropdown offers, grouped by provider.
# (model_id, label). Listed for convenience only: nothing here is ever selected
# automatically, and the deterministic rewrite stays the default.
COMMON_MODELS: dict[str, tuple[tuple[str, str], ...]] = {
    "openai": (
        ("gpt-6.3-astra", "GPT-6.3 Astra"),
        ("gpt-6.2-sol", "GPT-6.2 Sol"),
        ("gpt-6.1-terra", "GPT-6.1 Terra"),
        ("gpt-6-luna", "GPT-6 Luna"),
    ),
    "anthropic": (
        ("claude-opus-5-6", "Claude Opus 5.6"),
        ("claude-sonnet-5-6", "Claude Sonnet 5.6"),
        ("claude-haiku-5-5", "Claude Haiku 5.5"),
    ),
    "gemini": (
        ("gemini-4-carbon", "Gemini 4 Carbon"),
        ("gemini-4-neon", "Gemini 4 Neon"),
        ("gemini-helium", "Gemini Helium"),
    ),
    "xai": (
        ("grok-4.7", "Grok 4.7"),
        ("grok-4.6", "Grok 4.6"),
        ("grok-4.5", "Grok 4.5"),
    ),
}


MISSING_MODEL = (
    "--model (or ASHLINE_MODEL) is required when an LLM provider is set; "
    "Ashline does not hardcode default models."
)


SYSTEM_PROMPT = (
    "You are a code rewriter. You receive code snippets where hardcoded secrets "
    "have been replaced with handles like SEC-001, SEC-002, etc. "
    "For each handle, suggest an environment variable name and a replacement code snippet "
    "that reads from that environment variable instead of using the hardcoded value.\n\n"
    "Respond with a JSON array of objects, each with:\n"
    '- "handle": the SEC-NNN handle\n'
    '- "env_var": suggested environment variable name (UPPER_SNAKE_CASE). Use the usual name '
    "where there is one, such as GITHUB_TOKEN\n"
    '- "snippet": one expression that takes the place of the quoted string. Not a statement, '
    "and no default value\n\n"
    "Any other form of snippet is rejected. With NAME as the variable, use:\n"
    'Python: os.environ["NAME"]\n'
    "JavaScript and TypeScript: process.env.NAME\n"
    'Go: os.Getenv("NAME")\n'
    'Ruby: ENV.fetch("NAME")\n'
    'Java and Kotlin: System.getenv("NAME")\n'
    'PHP: getenv("NAME")\n'
    'C#: System.Environment.GetEnvironmentVariable("NAME")\n\n'
    "Only output the JSON array, nothing else."
)


class LLMError(Exception):
    """LLM request failure whose message never contains URLs, headers or bodies."""


class PatchEdit:
    __slots__ = ("handle", "env_var", "snippet")

    def __init__(self, handle: str, env_var: str, snippet: str) -> None:
        self.handle = handle
        self.env_var = env_var
        self.snippet = snippet


def _strip_code_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines)
    return text.strip()


def _parse_patch_edits(raw: str) -> list[PatchEdit]:
    cleaned = _strip_code_fences(raw)
    # There can be brackets in the text around the answer, so take the first that holds objects.
    data: list[Any] | None = None
    for start in re.finditer(r"[\[{]", cleaned):
        try:
            value, _end = json.JSONDecoder().raw_decode(cleaned, start.start())
        except (ValueError, RecursionError):
            continue
        items = value if isinstance(value, list) else [value]
        if any(isinstance(item, dict) for item in items):
            data = items
            break
        data = items if data is None and not items else data
    if data is None:
        raise json.JSONDecodeError("No JSON answer in the reply", "", 0)
    edits: list[PatchEdit] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        handle, env_var, snippet = (item.get(k) for k in ("handle", "env_var", "snippet"))
        if isinstance(handle, str) and isinstance(env_var, str) and isinstance(snippet, str):
            edits.append(PatchEdit(handle=handle, env_var=env_var, snippet=snippet))
    return edits


def _env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


def llm_requested(
    provider: str | None = None, model: str | None = None, base_url: str | None = None
) -> bool:
    """True when the user enabled a BYO LLM through a flag or an ASHLINE_* variable.

    ASHLINE_MODEL alone does not count: it only says which model to use once one is turned on.
    """
    return any(
        (v or "").strip()
        for v in (
            provider,
            model,
            base_url,
            os.environ.get("ASHLINE_PROVIDER"),
            os.environ.get("ASHLINE_BASE_URL"),
        )
    )


def _resolve_provider(provider: str | None, base_url: str | None) -> tuple[str, str, str]:
    chosen = (provider or "").strip().lower()
    if not chosen:
        provider = _env("ASHLINE_PROVIDER")
    if not (base_url or "").strip():
        # The variable belongs to the provider set next to it. For a provider named by the
        # caller, it would send that provider's API key to another server.
        use_env = chosen in ("", "openai-compatible")
        base_url = _env("ASHLINE_BASE_URL") if use_env else None

    if provider is None and base_url:
        provider = "openai-compatible"

    if provider is None:
        raise LLMError(
            "No LLM provider selected. Pass --provider or set ASHLINE_PROVIDER "
            "(or --base-url / ASHLINE_BASE_URL for an OpenAI-compatible server)."
        )

    provider = provider.strip().lower()
    if provider not in PROVIDER_DEFAULTS:
        raise LLMError(
            f"Unknown provider {provider!r}. Use one of: {', '.join(PROVIDER_DEFAULTS)}"
        )

    defaults = PROVIDER_DEFAULTS[provider]

    if base_url is None:
        base_url = defaults["base_url"]
    if not base_url:
        raise LLMError(f"{provider} requires --base-url or ASHLINE_BASE_URL")

    key_env = defaults["key_env"]
    if provider == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
    elif provider == "openai-compatible":
        api_key = os.environ.get("ASHLINE_API_KEY", "")
    else:
        api_key = os.environ.get(key_env, "") if key_env else ""

    return provider, base_url, api_key


def _build_openai_body(
    model: str, redacted_snippets: str, provider: str = "openai"
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": redacted_snippets},
        ],
    }
    if provider != "openai":  # its current models answer HTTP 400 when this is set
        body["temperature"] = 0.0
    return body


def _build_anthropic_body(
    model: str, redacted_snippets: str
) -> dict[str, Any]:
    return {
        "model": model,
        "max_tokens": 16000,  # thinking counts towards this too
        "system": SYSTEM_PROMPT,
        "messages": [
            {"role": "user", "content": redacted_snippets},
        ],
    }


def _build_gemini_body(
    model: str, redacted_snippets: str
) -> dict[str, Any]:
    return {
        "contents": [
            {
                "parts": [
                    {"text": SYSTEM_PROMPT + "\n\n" + redacted_snippets}
                ]
            }
        ],
        "generationConfig": {"temperature": 0.0},
    }


def _extract_openai_text(data: dict[str, Any]) -> str:
    return str(data["choices"][0]["message"]["content"])


def _extract_anthropic_text(data: dict[str, Any]) -> str:
    for block in data["content"]:
        if block.get("type") == "text":
            return str(block["text"])
    raise ValueError("No text content in Anthropic response")


def _extract_gemini_text(data: dict[str, Any]) -> str:
    return str(data["candidates"][0]["content"]["parts"][0]["text"])


class LLMClient:
    def __init__(
        self,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        leak_guard: LeakGuard | None = None,
    ) -> None:
        resolved_provider, resolved_base_url, api_key = _resolve_provider(provider, base_url)
        chosen_model = (model or "").strip() or _env("ASHLINE_MODEL")
        if not chosen_model:
            raise LLMError(MISSING_MODEL)
        self._provider = resolved_provider
        self._base_url = resolved_base_url.rstrip("/")
        self._api_key = api_key
        self._model = chosen_model
        self._leak_guard = leak_guard or LeakGuard()

        headers: dict[str, str] = {}
        if self._provider == "anthropic":
            headers["x-api-key"] = self._api_key
            headers["anthropic-version"] = "2023-06-01"
            headers["content-type"] = "application/json"
        elif self._provider == "gemini":
            # Header, not ?key=: URLs end up in exception messages and httpx logs.
            headers["x-goog-api-key"] = self._api_key
        else:
            if self._api_key:
                headers["Authorization"] = f"Bearer {self._api_key}"
            headers["Content-Type"] = "application/json"

        self._client = httpx.Client(
            headers=headers,
            event_hooks={"request": [self._leak_guard.request_hook]},
            timeout=120.0,
            follow_redirects=False,
        )

    @property
    def leak_guard(self) -> LeakGuard:
        return self._leak_guard

    @property
    def provider(self) -> str:
        return self._provider

    @property
    def model(self) -> str:
        return self._model

    def describe_request(self, redacted_snippets: str) -> dict[str, Any]:
        """The request get_patch_edits sends, without headers, credentials or URL query."""
        _method, url, body = self._build_request(redacted_snippets)
        try:
            parts = urllib.parse.urlsplit(url)
            host = parts.netloc.rpartition("@")[2]
            path = parts.path
        except ValueError:
            host = path = ""
        return {
            "provider": self._provider,
            "model": self._model,
            "host": host,
            "path": path,
            "body": body,
        }

    def _build_request(self, redacted_snippets: str) -> tuple[str, str, dict[str, Any]]:
        if self._provider == "anthropic":
            url = f"{self._base_url}/v1/messages"
            body = _build_anthropic_body(self._model, redacted_snippets)
            return "POST", url, body

        if self._provider == "gemini":
            url = f"{self._base_url}/models/{self._model}:generateContent"
            body = _build_gemini_body(self._model, redacted_snippets)
            return "POST", url, body

        url = f"{self._base_url}/chat/completions"
        body = _build_openai_body(self._model, redacted_snippets, self._provider)
        return "POST", url, body

    def _extract_text(self, data: dict[str, Any]) -> str:
        if self._provider == "anthropic":
            return _extract_anthropic_text(data)
        if self._provider == "gemini":
            return _extract_gemini_text(data)
        return _extract_openai_text(data)

    def get_patch_edits(self, redacted_snippets: str) -> list[PatchEdit]:
        method, url, body = self._build_request(redacted_snippets)
        failure: str
        try:
            response = self._client.request(method, url, json=body)
            if response.is_success:
                return _parse_patch_edits(self._extract_text(response.json()))
            failure = f"returned HTTP {response.status_code}"
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            failure = f"request failed ({type(exc).__name__})"
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            failure = "returned an unusable response"
        # Raised outside the except block so no httpx exception (URL, headers) is chained.
        raise LLMError(f"{self._provider} {failure}")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> LLMClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
