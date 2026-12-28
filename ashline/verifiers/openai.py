from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify, error_code

# "sk-" alone is shared with other vendors (OpenRouter, DeepSeek, ...), whose live keys
# also get a 401 from OpenAI. These markers identify keys OpenAI actually issued.
_OPENAI_PREFIXES = ("sk-proj-", "sk-svcacct-")
_OPENAI_MARKER = "T3BlbkFJ"


@_register
class OpenAIVerifier(BaseVerifier):
    provider = "openai"
    hosts = ("api.openai.com",)

    @classmethod
    def accepts(cls, key: str) -> bool:
        # Admin keys are refused here even while live.
        return key.startswith(_OPENAI_PREFIXES) or (
            key.startswith("sk-") and _OPENAI_MARKER in key and not key.startswith("sk-admin-")
        )

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.get(
            "https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {key}"},
        )
        status, code = classify(resp)
        # OpenAI also answers 401 for an IP address or organization that is not allowed.
        if status == "revoked" and error_code(resp) != "invalid_api_key":
            return ("unknown", code)
        return (status, code)
