from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify


@_register
class AnthropicVerifier(BaseVerifier):
    provider = "anthropic"
    hosts = ("api.anthropic.com",)

    @classmethod
    def accepts(cls, key: str) -> bool:
        # Others, such as admin keys and OAuth tokens, are refused here even while live.
        return key.startswith("sk-ant-api")

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.get(
            "https://api.anthropic.com/v1/models",
            headers={
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
        )
        return classify(resp)
