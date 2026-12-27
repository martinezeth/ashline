"""Optional Exa lookup for provider key-revocation documentation."""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass
from typing import Any

import httpx

CONSOLE_URLS: dict[str, str] = {
    "github": "https://github.com/settings/tokens",
    "aws": "https://console.aws.amazon.com/iam/home#/security_credentials",
    "stripe": "https://dashboard.stripe.com/apikeys",
    "openai": "https://platform.openai.com/api-keys",
    "anthropic": "https://console.anthropic.com/settings/keys",
    "slack": "https://api.slack.com/apps",
}

_PROVIDER_NAME_RE = re.compile(r"^[a-zA-Z0-9_\- ]+$")


def validate_provider_name(name: str) -> bool:
    """Return True only for short, safe, alphanumeric-ish provider names."""
    if not name or len(name) > 64:
        return False
    if not _PROVIDER_NAME_RE.match(name):
        return False
    return True


def get_console_url(provider: str) -> str | None:
    """Return the built-in console URL for a known provider, or None."""
    return CONSOLE_URLS.get(provider.lower())


@dataclass(frozen=True)
class ExaResult:
    """A single Exa search result."""

    url: str
    title: str


async def lookup_revocation_docs(
    provider: str,
    http_client: httpx.AsyncClient | None = None,
) -> ExaResult | None:
    """Search Exa for official key-revocation docs for a provider.

    Returns None immediately when EXA_API_KEY is unset (no network call).
    Raises ValueError if the provider name fails validation.
    """
    api_key = os.environ.get("EXA_API_KEY")
    if not api_key:
        return None

    if not validate_provider_name(provider):
        raise ValueError(f"Invalid provider name: {provider!r}")

    query = f"{provider} official API key revoke rotate documentation"
    payload: dict[str, Any] = {
        "query": query,
        "num_results": 1,
        "type": "neural",
    }
    headers = {"x-api-key": api_key}

    try:
        if http_client is not None:
            client = http_client
            response = await client.post(
                "https://api.exa.ai/search",
                json=payload,
                headers=headers,
            )
        else:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    "https://api.exa.ai/search",
                    json=payload,
                    headers=headers,
                )

        response.raise_for_status()
        data: dict[str, Any] = response.json()
        results = data.get("results", [])
        if not results:
            return None
        first = results[0]
        return ExaResult(url=first.get("url", ""), title=first.get("title", ""))
    except (httpx.HTTPError, ImportError, ValueError, LookupError, TypeError, AttributeError):
        return None


def lookup_revocation_docs_sync(provider: str) -> ExaResult | None:
    """Synchronous wrapper around :func:`lookup_revocation_docs`."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is not None and loop.is_running():
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, lookup_revocation_docs(provider)).result()

    return asyncio.run(lookup_revocation_docs(provider))
