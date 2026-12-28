from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify


@_register
class AnthropicVerifier(BaseVerifier):
    provider = "anthropic"
    hosts = ("api.anthropic.com",)

    @classmethod
    def accepts(cls, key: str) -> bool:
        # Admin keys and OAuth tokens are not accepted here even while live.
        refused = ("sk-ant-admin", "sk-ant-oat", "sk-ant-ort")
        return key.startswith("sk-ant-") and not key.startswith(refused)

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
