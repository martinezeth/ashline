"""Made-up keys, built when the tests run so that no key-shaped text is stored in this repository.

The same seed always gives the same value. gitleaks detects each of them like a real key.
"""

from __future__ import annotations

import base64
import json
import random
import string

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

_ALPHANUMERIC = string.ascii_letters + string.digits


def text(length: int, seed: int = 1, alphabet: str = _ALPHANUMERIC) -> str:
    return "".join(random.Random(seed).choices(alphabet, k=length))


def github(seed: int = 1) -> str:
    return "ghp_" + text(36, seed)


def stripe(seed: int = 1) -> str:
    return "sk_live_" + text(24, seed)


def openai(seed: int = 1) -> str:
    return "sk-proj-" + text(24, seed)


def anthropic(seed: int = 1) -> str:
    return "sk-ant-api03-" + text(24, seed)


def slack(seed: int = 1) -> str:
    numbers = text(24, seed, string.digits)
    return f"xoxb-{numbers[:12]}-{numbers[12:]}-{text(24, seed)}"


def aws_key_id(seed: int = 1) -> str:
    return "AKIA" + text(16, seed, string.ascii_uppercase + "234567")


def aws_secret(seed: int = 1) -> str:
    return text(40, seed)


def private_key(seed: int = 1) -> str:
    """A loadable private key in PEM format, several lines long."""
    key = ec.derive_private_key(random.Random(seed).getrandbits(500), ec.SECP521R1())
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return pem.decode().strip()


def _uuid(seed: int) -> str:
    digits = text(32, seed, "0123456789abcdef")
    return "-".join((digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:]))


def teams_webhook() -> str:
    return (
        f"https://acmecorp.webhook.office.com/webhookb2/{_uuid(1)}@{_uuid(2)}"
        f"/IncomingWebhook/{text(32, 3, '0123456789abcdef')}/{_uuid(4)}"
    )


def jwt_base64(seed: int = 1) -> str:
    """A JSON Web Token that was base64-encoded once more, as in a Kubernetes manifest."""

    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    token = f"{part({'alg': 'HS256'})}.{part({'sub': text(12, seed)})}.{text(43, seed)}"
    return base64.b64encode(token.encode()).decode()
