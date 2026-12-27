"""Where to revoke a key, for the providers Ashline knows."""

from __future__ import annotations

CONSOLE_URLS: dict[str, str] = {
    "github": "https://github.com/settings/tokens",
    "aws": "https://console.aws.amazon.com/iam/home#/security_credentials",
    "stripe": "https://dashboard.stripe.com/apikeys",
    "openai": "https://platform.openai.com/api-keys",
    "anthropic": "https://console.anthropic.com/settings/keys",
    "slack": "https://api.slack.com/apps",
}


def get_console_url(provider: str) -> str | None:
    """Return the built-in console URL for a known provider, or None."""
    return CONSOLE_URLS.get(provider.lower())
