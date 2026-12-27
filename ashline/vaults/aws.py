"""AWS Secrets Manager vault adapter."""

from __future__ import annotations

from typing import Any


def _is_not_found(exc: Exception) -> bool:
    """Any other error, such as a missing permission, says nothing about the secret."""
    response = getattr(exc, "response", None) or {}
    return bool(response.get("Error", {}).get("Code") == "ResourceNotFoundException")


def _error(key: str, detail: str) -> RuntimeError:
    return RuntimeError(f"AWS Secrets Manager error for key '{key}': {detail}")


class AWSVault:
    """Stores secrets in AWS Secrets Manager via boto3."""

    name: str = "aws"

    def __init__(self) -> None:
        try:
            import boto3  # noqa: F401
        except ImportError:
            raise RuntimeError(
                "boto3 is required for AWS vault. Install with: pipx inject ashline-pkg boto3"
            )
        self._client: Any = boto3.client("secretsmanager")

    def put(self, key: str, value: str) -> None:
        """Create the secret. Fails if it exists, so another value is never overwritten."""
        try:
            self._client.create_secret(Name=key, SecretString=value)
            return
        except Exception as exc:
            error = _error(key, str(exc).replace(value, "***"))
        # Raised outside the except block so the unredacted boto3 error is not chained.
        raise error

    def get(self, key: str) -> str | None:
        try:
            resp = self._client.get_secret_value(SecretId=key)
        except Exception as exc:
            if _is_not_found(exc):
                return None
            raise _error(key, str(exc)) from None
        return str(resp.get("SecretString", ""))

    def exists(self, key: str) -> bool:
        try:
            self._client.describe_secret(SecretId=key)
        except Exception as exc:
            if _is_not_found(exc):
                return False
            raise _error(key, str(exc)) from None
        return True
