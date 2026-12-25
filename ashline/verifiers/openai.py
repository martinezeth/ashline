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

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.get(
            "https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {key}"},
        )
        status, code = classify(resp)
        issued_by_openai = key.startswith(_OPENAI_PREFIXES) or _OPENAI_MARKER in key
        # OpenAI also answers 401 for an IP address or organization that is not allowed.
        dead = error_code(resp) == "invalid_api_key"
        if status == "revoked" and not (
            dead and issued_by_openai and not key.startswith("sk-admin-")
        ):
            return ("unknown", code)
        return (status, code)
