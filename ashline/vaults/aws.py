"""AWS Secrets Manager vault adapter."""

from __future__ import annotations

from typing import Any


class AWSVault:
    """Stores secrets in AWS Secrets Manager via boto3."""

    name: str = "aws"

    def __init__(self) -> None:
        try:
            import boto3  # noqa: F401
        except ImportError:
            raise RuntimeError(
                "boto3 is required for AWS vault. Install with: pip install boto3"
            )
        self._client: Any = boto3.client("secretsmanager")

    def put(self, key: str, value: str) -> None:
        try:
            try:
                self._client.create_secret(Name=key, SecretString=value)
            except self._client.exceptions.ResourceExistsException:
                self._client.put_secret_value(SecretId=key, SecretString=value)
            return
        except Exception as exc:
            msg = str(exc).replace(value, "***")
        # Raised outside the except block so the unredacted boto3 error is not chained.
        raise RuntimeError(f"AWS Secrets Manager error for key '{key}': {msg}")

    def get(self, key: str) -> str | None:
        try:
            resp = self._client.get_secret_value(SecretId=key)
            return str(resp.get("SecretString", ""))
        except Exception:
            return None

    def exists(self, key: str) -> bool:
        try:
            self._client.describe_secret(SecretId=key)
            return True
        except Exception:
            return False

    def run_env_hint(self, key: str) -> str:
        return (
            f"aws secretsmanager get-secret-value --secret-id {key}"
            " --query SecretString --output text"
        )
