from __future__ import annotations

import httpx

from ashline.verifiers.base import BaseVerifier, _register, classify, error_code


@_register
class StripeVerifier(BaseVerifier):
    provider = "stripe"
    hosts = ("api.stripe.com",)

    @classmethod
    def accepts(cls, key: str) -> bool:
        # Publishable keys are rejected by this endpoint even while live.
        return key.startswith(("sk_", "rk_"))

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        resp = client.get(
            "https://api.stripe.com/v1/balance",
            headers={"Authorization": f"Bearer {key}"},
        )
        status, code = classify(resp)
        # Paystack and Clerk keys also start with sk_live_. Stripe answers 401 for those too,
        # but only a key it issued itself can have expired.
        if status == "revoked" and error_code(resp) != "api_key_expired":
            return ("unknown", code)
        return (status, code)
