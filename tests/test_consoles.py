"""Built-in links to the page where a key is revoked."""

from __future__ import annotations

from ashline.consoles import CONSOLE_URLS, get_console_url


def test_known_providers_have_a_link() -> None:
    assert set(CONSOLE_URLS) == {"github", "aws", "stripe", "openai", "anthropic", "slack"}
    assert all(url.startswith("https://") for url in CONSOLE_URLS.values())
    assert get_console_url("GitHub") == "https://github.com/settings/tokens"


def test_unknown_provider_has_none() -> None:
    assert get_console_url("twilio") is None
