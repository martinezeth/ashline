from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify


@_register
class StripeVerifier(BaseVerifier):
    provider = "stripe"

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        if key.startswith("pk_"):
            # Publishable keys are rejected by this endpoint even while live.
            return ("unknown", None)
        resp = client.get(
            "https://api.stripe.com/v1/balance",
            headers={"Authorization": f"Bearer {key}"},
        )
        return classify(resp)
