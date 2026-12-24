from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify


@_register
class GitHubVerifier(BaseVerifier):
    provider = "github"

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"token {key}", "Accept": "application/json"},
        )
        return classify(resp)
