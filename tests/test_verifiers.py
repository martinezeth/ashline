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

OPENAI_DEAD = {"error": {"code": "invalid_api_key", "message": "Incorrect API key provided"}}
STRIPE_DEAD = {"error": {"code": "api_key_expired", "type": "invalid_request_error"}}
AWS_HOSTS = (
    "sts.amazonaws.com",
    "sts.us-gov-west-1.amazonaws.com",
    "sts.cn-north-1.amazonaws.com.cn",
    "sts.eusc-de-east-1.amazonaws.eu",
)

# provider -> (old key, new key, reply for a dead key)
_CASES = {
    "github": ("ghp_old", "ghp_new", {"status_code": 401}),
    "aws": (AWS_KEY, AWS_KEY, {"status_code": 403, "text": "<Code>InvalidClientTokenId</Code>"}),
    "stripe": ("sk_old", "sk_new", {"status_code": 401, "json": STRIPE_DEAD}),
    "openai": ("sk-proj-old", "sk-proj-new", {"status_code": 401, "json": OPENAI_DEAD}),
    "anthropic": ("sk-ant-api-old", "sk-ant-api-new", {"status_code": 401}),
    "slack": (
        "xoxb-old",
        "xoxb-new",
        {"status_code": 200, "json": {"ok": False, "error": "token_revoked"}},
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
    # AWS asks one address per separate cloud before it calls a key dead.
    refusals = [httpx.Response(**dead) for _ in (AWS_HOSTS if provider == "aws" else (1,))]
    result = _verify(provider, *refusals, httpx.Response(200, json={"ok": True}), new_key=new_key)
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

    AnthropicVerifier.verify("sk-ant-api-test", http_client=client)
    req = captured_requests[0]
    assert req.headers["x-api-key"] == "sk-ant-api-test"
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

    result = GitHubVerifier.verify("ghp_old", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code is None
    assert result.agent_claim_verified is False


def test_revoked_old_no_new_key_verified() -> None:
    client = _mock_client([httpx.Response(401)])
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("ghp_old", http_client=client)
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
        ("anthropic", "sk-ant-abc"),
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
            return httpx.Response(200, json={"ok": False, "error": "token_revoked"})
        if "amazonaws" in request.url.host:
            return httpx.Response(403, text="InvalidClientTokenId")
        dead = STRIPE_DEAD if "stripe" in request.url.host else OPENAI_DEAD
        return httpx.Response(401, json=dead)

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


# ---------------------------------------------------------------------------
# A refusal that a working key can also get is never reported as revoked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "reply"),
    [
        # A working key used from an address that is not allowed, or outside an organization.
        ("openai", {"status_code": 401, "json": {"error": {"code": "ip_not_authorized"}}}),
        ("openai", {"status_code": 401, "json": {"error": {"code": None}}}),
        # Paystack and Clerk keys also start with sk_live_, and Stripe does not know them.
        ("stripe", {"status_code": 401, "json": {"error": {"type": "invalid_request_error"}}}),
        ("slack", {"status_code": 200, "json": {"ok": False, "error": "invalid_auth"}}),
        *[
            (provider, {"status_code": 401, **body})
            for provider in ("openai", "stripe")
            for body in ({}, {"text": "<html>"}, {"json": []}, {"json": {"error": "x"}})
        ],
    ],
)
def test_ambiguous_refusal_is_unknown(provider: str, reply: dict) -> None:
    result = _verify(provider, httpx.Response(**reply))
    assert (result.old_key_status, result.old_http_code) == ("unknown", reply["status_code"])
    assert result.agent_claim_verified is False


_DEAD_AWS = httpx.Response(403, text="<Code>InvalidClientTokenId</Code>")


def _verify_aws(replies: dict[str, httpx.Response | None]) -> tuple[str, dict[str, str]]:
    """The status, and the Authorization header each host got. None means no connection."""
    asked: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["host"] == request.url.host
        asked[request.url.host] = request.headers["authorization"]
        reply = replies.get(request.url.host, _DEAD_AWS)
        if reply is None:
            raise httpx.ConnectError("no route")
        return reply

    verifier = get_verifier("aws")
    assert verifier is not None
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return verifier.verify(AWS_KEY, http_client=client).old_key_status, asked


def test_aws_dead_in_every_cloud_is_revoked() -> None:
    status, asked = _verify_aws({})
    assert status == "revoked"
    assert tuple(asked) == AWS_HOSTS
    regions = [header.split("/")[2] for header in asked.values()]
    assert regions == ["us-east-1", "us-gov-west-1", "cn-north-1", "eusc-de-east-1"]


@pytest.mark.parametrize("host", AWS_HOSTS[1:])
def test_aws_other_clouds_decide(host: str) -> None:
    assert _verify_aws({host: httpx.Response(200)})[0] == "live"
    assert _verify_aws({host: httpx.Response(403, text="AccessDenied")})[0] == "unknown"
    assert _verify_aws({host: httpx.Response(500)})[0] == "unknown"
    assert _verify_aws({host: None})[0] == "unknown"


def test_aws_live_wins_over_an_unreachable_cloud() -> None:
    assert _verify_aws({AWS_HOSTS[1]: None, AWS_HOSTS[3]: httpx.Response(200)})[0] == "live"


def test_aws_other_clouds_are_asked_only_about_unknown_ids() -> None:
    status, asked = _verify_aws({AWS_HOSTS[0]: httpx.Response(200)})
    assert (status, list(asked)) == ("live", [AWS_HOSTS[0]])
