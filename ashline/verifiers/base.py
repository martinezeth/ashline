from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass
class VerifyResult:
    provider: str
    old_key_status: str
    old_http_code: int | None
    new_key_status: str
    new_http_code: int | None
    agent_claim_verified: bool


class BaseVerifier:
    provider: str = ""
    # Every host that a check can send a key to. Users are shown these names and agree to them.
    hosts: tuple[str, ...] = ()

    @classmethod
    def accepts(cls, key: str) -> bool:
        """Whether key looks like one this provider issued and can judge. Others are never sent."""
        raise NotImplementedError

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        raise NotImplementedError

    @classmethod
    def verify(
        cls,
        old_key: str,
        new_key: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> VerifyResult:
        client = http_client or httpx.Client(timeout=15.0)
        own_client = http_client is None
        try:
            old_status, old_code = _safe_check(cls, old_key, client)

            new_status: str = "unknown"
            new_code: int | None = None
            if new_key is not None:
                new_status, new_code = _safe_check(cls, new_key, client)

            if old_status == "revoked":
                if new_key is None or new_status == "live":
                    verified = True
                else:
                    verified = False
            else:
                verified = False

            return VerifyResult(
                provider=cls.provider,
                old_key_status=old_status,
                old_http_code=old_code,
                new_key_status=new_status,
                new_http_code=new_code,
                agent_claim_verified=verified,
            )
        finally:
            if own_client:
                client.close()


def _safe_check(
    verifier_cls: type[BaseVerifier], key: str, client: httpx.Client
) -> tuple[str, int | None]:
    if not verifier_cls.accepts(key):
        return ("unknown", None)
    try:
        return verifier_cls._check_key(key, client)
    except (httpx.RequestError, ValueError):
        # Network failure, non-JSON reply, or a value that cannot form a valid request.
        return ("unknown", None)


def classify(resp: httpx.Response) -> tuple[str, int | None]:
    """Map a response to a key status: only 401 is revoked, only 200 is live."""
    status = {401: "revoked", 200: "live"}.get(resp.status_code, "unknown")
    return (status, resp.status_code)


def error_code(resp: httpx.Response) -> str | None:
    """The code in a reply shaped like {"error": {"code": "..."}}."""
    try:
        data = resp.json()
    except ValueError:
        return None
    error = data.get("error") if isinstance(data, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else None


_REGISTRY: dict[str, type[BaseVerifier]] = {}


def _register(cls: type[BaseVerifier]) -> type[BaseVerifier]:
    _REGISTRY[cls.provider] = cls
    return cls


def get_verifier(provider: str) -> type[BaseVerifier] | None:
    _ensure_loaded()
    return _REGISTRY.get(provider.lower())


_loaded = False


def _ensure_loaded() -> None:
    global _loaded  # noqa: PLW0603
    if _loaded:
        return
    from ashline.verifiers import anthropic as _a  # noqa: F401
    from ashline.verifiers import aws_iam as _aws  # noqa: F401
    from ashline.verifiers import github as _gh  # noqa: F401
    from ashline.verifiers import openai as _oai  # noqa: F401
    from ashline.verifiers import slack as _sl  # noqa: F401
    from ashline.verifiers import stripe as _st  # noqa: F401
    # Last, so that a second thread waits for the imports instead of finding half the registry.
    _loaded = True
