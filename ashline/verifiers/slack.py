from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register

# Not invalid_auth: a live token gets that too, from an IP address that is not allowed.
_DEAD_TOKEN_ERRORS = frozenset({"token_revoked", "token_expired", "account_inactive"})


@_register
class SlackVerifier(BaseVerifier):
    provider = "slack"
    hosts = ("slack.com",)

    @classmethod
    def accepts(cls, key: str) -> bool:
        # Webhook URLs and app-level tokens cannot be checked with auth.test.
        return key.startswith("xox")

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.post(
            "https://slack.com/api/auth.test",
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="",
        )
        if resp.status_code != 200:
            return ("unknown", resp.status_code)

        data = resp.json()
        if data.get("ok") is True:
            return ("live", 200)
        if data.get("error") in _DEAD_TOKEN_ERRORS:
            return ("revoked", 200)
        return ("unknown", 200)
