from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify


@_register
class GitHubVerifier(BaseVerifier):
    provider = "github"
    hosts = ("api.github.com",)

    @classmethod
    def accepts(cls, key: str) -> bool:
        return key.startswith(("ghp_", "gho_", "ghu_", "ghs_", "github_pat_"))

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"token {key}", "Accept": "application/json"},
        )
        return classify(resp)
