from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify


@_register
class AnthropicVerifier(BaseVerifier):
    provider = "anthropic"

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        if key.startswith(("sk-ant-admin", "sk-ant-oat", "sk-ant-ort")):
            # Admin keys and OAuth tokens are not accepted here even while live.
            return ("unknown", None)
        resp = client.get(
            "https://api.anthropic.com/v1/models",
            headers={
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
        )
        return classify(resp)
