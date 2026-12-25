"""Tests for all 6 Deterministic Check verifiers plus cross-cutting get_verifier logic."""

from __future__ import annotations

import httpx
import pytest

from ashline.verifiers.base import VerifyResult, get_verifier
from tests import fakes


def _mock_client(responses: list[httpx.Response]) -> httpx.Client:
    call_idx = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        resp = responses[call_idx % len(responses)]
        call_idx += 1
        return resp

    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------------------
# AWS IAM (SigV4)
# ---------------------------------------------------------------------------

AWS_KEY = f"{fakes.aws_key_id()}:{fakes.aws_secret()}"

# provider -> (old key, new key, reply for a dead key, its HTTP status)
_CASES = {
    "github": ("old_token", "new_token", {"status_code": 401}),
    "aws": (AWS_KEY, AWS_KEY, {"status_code": 403, "text": "<Code>InvalidClientTokenId</Code>"}),
    "stripe": ("sk_old", "sk_new", {"status_code": 401}),
    "openai": ("sk-proj-old", "sk-proj-new", {"status_code": 401}),
    "anthropic": ("sk-ant-old", "sk-ant-new", {"status_code": 401}),
    "slack": (
        "xoxb-old",
        "xoxb-new",
        {"status_code": 200, "json": {"ok": False, "error": "invalid_auth"}},
    ),
}


def _verify(
    provider: str, *replies: httpx.Response, new_key: str | None = None
) -> VerifyResult:
    verifier = get_verifier(provider)
    assert verifier is not None
    client = _mock_client(list(replies))
    return verifier.verify(_CASES[provider][0], new_key=new_key, http_client=client)


@pytest.mark.parametrize("provider", _CASES)
def test_revoked_and_new_live(provider: str) -> None:
    _, new_key, dead = _CASES[provider]
    replies = httpx.Response(**dead), httpx.Response(200, json={"ok": True})
    result = _verify(provider, *replies, new_key=new_key)
    assert (result.old_key_status, result.old_http_code) == ("revoked", dead["status_code"])
    assert (result.new_key_status, result.new_http_code) == ("live", 200)
    assert result.agent_claim_verified is True


@pytest.mark.parametrize("provider", _CASES)
def test_old_still_live(provider: str) -> None:
    result = _verify(provider, httpx.Response(200, json={"ok": True}))
    assert (result.old_key_status, result.agent_claim_verified) == ("live", False)


@pytest.mark.parametrize("status", [429, 500])
@pytest.mark.parametrize("provider", _CASES)
def test_no_verdict_is_unknown(provider: str, status: int) -> None:
    result = _verify(provider, httpx.Response(status))
    assert (result.old_key_status, result.old_http_code) == ("unknown", status)



def test_aws_403_without_invalid_token() -> None:
    client = _mock_client([
        httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
    ])
    from ashline.verifiers.aws_iam import AWSIAMVerifier

    result = AWSIAMVerifier.verify(AWS_KEY, http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 403


# ---------------------------------------------------------------------------
# Anthropic
# ---------------------------------------------------------------------------


def test_anthropic_sends_correct_headers() -> None:
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, json={"data": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    from ashline.verifiers.anthropic import AnthropicVerifier

    AnthropicVerifier.verify("sk-ant-test", http_client=client)
    req = captured_requests[0]
    assert req.headers["x-api-key"] == "sk-ant-test"
    assert req.headers["anthropic-version"] == "2023-06-01"


# ---------------------------------------------------------------------------
# Cross-cutting: get_verifier + network errors
# ---------------------------------------------------------------------------

def test_get_verifier_known() -> None:
    from ashline.verifiers.github import GitHubVerifier

    cls = get_verifier("github")
    assert cls is GitHubVerifier


def test_get_verifier_case_insensitive() -> None:
    cls = get_verifier("GitHub")
    assert cls is not None
    assert cls.provider == "github"


def test_get_verifier_unknown() -> None:
    assert get_verifier("unknown_provider_xyz") is None


def test_network_error_returns_unknown() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("old_token", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code is None
    assert result.agent_claim_verified is False


def test_revoked_old_no_new_key_verified() -> None:
    client = _mock_client([httpx.Response(401)])
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("old_token", http_client=client)
    assert result.old_key_status == "revoked"
    assert result.new_key_status == "unknown"
    assert result.agent_claim_verified is True


# ---------------------------------------------------------------------------
# Credentials an endpoint cannot judge must never be reported as revoked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "key"),
    [
        ("openai", "sk-or-v1-" + fakes.text(16)),
        ("openai", "sk-" + fakes.text(16)),
        ("openai", "sk-admin-abcT3BlbkFJdef"),
        ("anthropic", "sk-ant-admin01-abc"),
        ("anthropic", "sk-ant-oat01-abc"),
        ("stripe", "pk_live_abc"),
        ("slack", "https://hooks.slack.com/services/T0/B0/xyz"),
        ("slack", "xapp-1-abc"),
        ("aws", fakes.aws_key_id().replace("AKIA", "ASIA") + ":secret"),
        ("aws", fakes.aws_key_id()),
    ],
)
def test_unjudgeable_credentials_are_unknown(provider: str, key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "slack" in request.url.host:
            return httpx.Response(200, json={"ok": False, "error": "invalid_auth"})
        if "amazonaws" in request.url.host:
            return httpx.Response(403, text="InvalidClientTokenId")
        return httpx.Response(401)

    verifier = get_verifier(provider)
    assert verifier is not None
    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = verifier.verify(key, http_client=client)
    assert result.old_key_status == "unknown"
    assert result.agent_claim_verified is False


@pytest.mark.parametrize("error", ["token_revoked", "token_expired", "account_inactive"])
def test_slack_dead_token_errors_are_revoked(error: str) -> None:
    client = _mock_client([httpx.Response(200, json={"ok": False, "error": error})])
    verifier = get_verifier("slack")
    assert verifier is not None
    assert verifier.verify("xoxb-old", http_client=client).old_key_status == "revoked"


def test_non_json_reply_is_unknown() -> None:
    client = _mock_client([httpx.Response(200, text="<html>proxy login</html>")])
    verifier = get_verifier("slack")
    assert verifier is not None
    assert verifier.verify("xoxb-old", http_client=client).old_key_status == "unknown"
