"""Tests for all 6 Deterministic Check verifiers plus cross-cutting get_verifier logic."""

from __future__ import annotations

import httpx
import pytest

from ashline.verifiers.base import get_verifier


def _mock_client(responses: list[httpx.Response]) -> httpx.Client:
    call_idx = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        resp = responses[call_idx % len(responses)]
        call_idx += 1
        return resp

    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------------------
# GitHub
# ---------------------------------------------------------------------------


def test_github_revoked_and_new_live() -> None:
    client = _mock_client([httpx.Response(401), httpx.Response(200, json={"login": "user"})])
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("old_token", new_key="new_token", http_client=client)
    assert result.old_key_status == "revoked"
    assert result.old_http_code == 401
    assert result.new_key_status == "live"
    assert result.new_http_code == 200
    assert result.agent_claim_verified is True


def test_github_old_still_live() -> None:
    client = _mock_client([httpx.Response(200, json={"login": "u"})])
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("old_token", http_client=client)
    assert result.old_key_status == "live"
    assert result.agent_claim_verified is False


def test_github_rate_limited() -> None:
    client = _mock_client([httpx.Response(429)])
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("old_token", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 429


def test_github_server_error() -> None:
    client = _mock_client([httpx.Response(500)])
    from ashline.verifiers.github import GitHubVerifier

    result = GitHubVerifier.verify("old_token", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 500


# ---------------------------------------------------------------------------
# AWS IAM (SigV4)
# ---------------------------------------------------------------------------

AWS_KEY = "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def test_aws_revoked_and_new_live() -> None:
    client = _mock_client([
        httpx.Response(403, text="<Error><Code>InvalidClientTokenId</Code></Error>"),
        httpx.Response(200, text="<GetCallerIdentityResult/>"),
    ])
    from ashline.verifiers.aws_iam import AWSIAMVerifier

    result = AWSIAMVerifier.verify(AWS_KEY, new_key=AWS_KEY, http_client=client)
    assert result.old_key_status == "revoked"
    assert result.old_http_code == 403
    assert result.new_key_status == "live"
    assert result.new_http_code == 200
    assert result.agent_claim_verified is True


def test_aws_old_still_live() -> None:
    client = _mock_client([httpx.Response(200, text="<GetCallerIdentityResult/>")])
    from ashline.verifiers.aws_iam import AWSIAMVerifier

    result = AWSIAMVerifier.verify(AWS_KEY, http_client=client)
    assert result.old_key_status == "live"
    assert result.agent_claim_verified is False


def test_aws_rate_limited() -> None:
    client = _mock_client([httpx.Response(429)])
    from ashline.verifiers.aws_iam import AWSIAMVerifier

    result = AWSIAMVerifier.verify(AWS_KEY, http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 429


def test_aws_server_error() -> None:
    client = _mock_client([httpx.Response(500)])
    from ashline.verifiers.aws_iam import AWSIAMVerifier

    result = AWSIAMVerifier.verify(AWS_KEY, http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 500


def test_aws_403_without_invalid_token() -> None:
    client = _mock_client([
        httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
    ])
    from ashline.verifiers.aws_iam import AWSIAMVerifier

    result = AWSIAMVerifier.verify(AWS_KEY, http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 403


# ---------------------------------------------------------------------------
# Stripe
# ---------------------------------------------------------------------------


def test_stripe_revoked_and_new_live() -> None:
    client = _mock_client([httpx.Response(401), httpx.Response(200, json={"object": "balance"})])
    from ashline.verifiers.stripe import StripeVerifier

    result = StripeVerifier.verify("sk_old", new_key="sk_new", http_client=client)
    assert result.old_key_status == "revoked"
    assert result.old_http_code == 401
    assert result.new_key_status == "live"
    assert result.new_http_code == 200
    assert result.agent_claim_verified is True


def test_stripe_old_still_live() -> None:
    client = _mock_client([httpx.Response(200, json={"object": "balance"})])
    from ashline.verifiers.stripe import StripeVerifier

    result = StripeVerifier.verify("sk_live", http_client=client)
    assert result.old_key_status == "live"
    assert result.agent_claim_verified is False


def test_stripe_rate_limited() -> None:
    client = _mock_client([httpx.Response(429)])
    from ashline.verifiers.stripe import StripeVerifier

    result = StripeVerifier.verify("sk_x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 429


def test_stripe_server_error() -> None:
    client = _mock_client([httpx.Response(500)])
    from ashline.verifiers.stripe import StripeVerifier

    result = StripeVerifier.verify("sk_x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 500


# ---------------------------------------------------------------------------
# OpenAI
# ---------------------------------------------------------------------------


def test_openai_revoked_and_new_live() -> None:
    client = _mock_client([httpx.Response(401), httpx.Response(200, json={"data": []})])
    from ashline.verifiers.openai import OpenAIVerifier

    result = OpenAIVerifier.verify("sk-proj-old", new_key="sk-proj-new", http_client=client)
    assert result.old_key_status == "revoked"
    assert result.old_http_code == 401
    assert result.new_key_status == "live"
    assert result.new_http_code == 200
    assert result.agent_claim_verified is True


def test_openai_old_still_live() -> None:
    client = _mock_client([httpx.Response(200, json={"data": []})])
    from ashline.verifiers.openai import OpenAIVerifier

    result = OpenAIVerifier.verify("sk-old", http_client=client)
    assert result.old_key_status == "live"
    assert result.agent_claim_verified is False


def test_openai_rate_limited() -> None:
    client = _mock_client([httpx.Response(429)])
    from ashline.verifiers.openai import OpenAIVerifier

    result = OpenAIVerifier.verify("sk-x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 429


def test_openai_server_error() -> None:
    client = _mock_client([httpx.Response(500)])
    from ashline.verifiers.openai import OpenAIVerifier

    result = OpenAIVerifier.verify("sk-x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 500


# ---------------------------------------------------------------------------
# Anthropic
# ---------------------------------------------------------------------------


def test_anthropic_revoked_and_new_live() -> None:
    client = _mock_client([httpx.Response(401), httpx.Response(200, json={"data": []})])
    from ashline.verifiers.anthropic import AnthropicVerifier

    result = AnthropicVerifier.verify("sk-ant-old", new_key="sk-ant-new", http_client=client)
    assert result.old_key_status == "revoked"
    assert result.old_http_code == 401
    assert result.new_key_status == "live"
    assert result.new_http_code == 200
    assert result.agent_claim_verified is True


def test_anthropic_old_still_live() -> None:
    client = _mock_client([httpx.Response(200, json={"data": []})])
    from ashline.verifiers.anthropic import AnthropicVerifier

    result = AnthropicVerifier.verify("sk-ant-old", http_client=client)
    assert result.old_key_status == "live"
    assert result.agent_claim_verified is False


def test_anthropic_rate_limited() -> None:
    client = _mock_client([httpx.Response(429)])
    from ashline.verifiers.anthropic import AnthropicVerifier

    result = AnthropicVerifier.verify("sk-x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 429


def test_anthropic_server_error() -> None:
    client = _mock_client([httpx.Response(500)])
    from ashline.verifiers.anthropic import AnthropicVerifier

    result = AnthropicVerifier.verify("sk-x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 500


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
# Slack
# ---------------------------------------------------------------------------


def test_slack_revoked_and_new_live() -> None:
    client = _mock_client([
        httpx.Response(200, json={"ok": False, "error": "invalid_auth"}),
        httpx.Response(200, json={"ok": True, "team": "test"}),
    ])
    from ashline.verifiers.slack import SlackVerifier

    result = SlackVerifier.verify("xoxb-old", new_key="xoxb-new", http_client=client)
    assert result.old_key_status == "revoked"
    assert result.old_http_code == 200
    assert result.new_key_status == "live"
    assert result.new_http_code == 200
    assert result.agent_claim_verified is True


def test_slack_old_still_live() -> None:
    client = _mock_client([httpx.Response(200, json={"ok": True, "team": "test"})])
    from ashline.verifiers.slack import SlackVerifier

    result = SlackVerifier.verify("xoxb-old", http_client=client)
    assert result.old_key_status == "live"
    assert result.agent_claim_verified is False


def test_slack_rate_limited() -> None:
    client = _mock_client([httpx.Response(429)])
    from ashline.verifiers.slack import SlackVerifier

    result = SlackVerifier.verify("xoxb-x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 429


def test_slack_server_error() -> None:
    client = _mock_client([httpx.Response(500)])
    from ashline.verifiers.slack import SlackVerifier

    result = SlackVerifier.verify("xoxb-x", http_client=client)
    assert result.old_key_status == "unknown"
    assert result.old_http_code == 500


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
        ("openai", "sk-or-v1-0123456789abcdef"),
        ("openai", "sk-0123456789abcdef"),
        ("openai", "sk-admin-abcT3BlbkFJdef"),
        ("anthropic", "sk-ant-admin01-abc"),
        ("anthropic", "sk-ant-oat01-abc"),
        ("stripe", "pk_live_abc"),
        ("slack", "https://hooks.slack.com/services/T0/B0/xyz"),
        ("slack", "xapp-1-abc"),
        ("aws", "ASIAIOSFODNN7EXAMPLE:secret"),
        ("aws", "AKIAIOSFODNN7EXAMPLE"),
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
