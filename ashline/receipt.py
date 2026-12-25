"""Signed receipt schema v1.0 — creation, signing, verification, and Markdown rendering."""

from __future__ import annotations

import json
import re
import secrets
import string
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

VALID_EVENT_TYPES = frozenset({"leak", "offboarding", "scheduled_rotation"})

# Why an answer other than a clear rejection never counts as proof.
UNKNOWN_NOTE = (
    "Unknown is never counted as revoked. HTTP 403 can mean the key lacks a permission or "
    "scope, not that it was revoked."
)
HISTORY_NOTE = (
    "Rewriting code does not remove secrets from git history. Revoking the key is what kills "
    "it; git-filter-repo or BFG Repo-Cleaner can then clean the history."
)

_ID_ALPHABET = string.ascii_lowercase + string.digits


def generate_receipt_id() -> str:
    return "ash_" + "".join(secrets.choice(_ID_ALPHABET) for _ in range(26))


def canonical_json(receipt: dict[str, Any]) -> bytes:
    filtered = {k: v for k, v in receipt.items() if k != "signature"}
    return json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_keypair() -> tuple[bytes, bytes]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return private_pem, public_pem_for(private_pem)


def load_private_key(pem: bytes) -> Ed25519PrivateKey:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected an Ed25519 private key")
    return key


def public_pem_for(private_key_pem: bytes) -> bytes:
    return load_private_key(private_key_pem).public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    """Load the key, or raise a ValueError that says what is wrong without quoting it."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    if b"PRIVATE KEY" in pem:
        raise ValueError("Public key is a private key. Use ashline.pub instead")
    if not pem.strip():
        raise ValueError("Public key is empty")
    try:
        key = load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm):
        raise ValueError("Public key is not a PEM public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Public key is not an Ed25519 key")
    return key


def sign_receipt(receipt: dict[str, Any], private_key_pem: bytes, key_id: str) -> dict[str, Any]:
    without_sig: dict[str, Any] = {k: v for k, v in receipt.items() if k != "signature"}
    payload = canonical_json(without_sig)
    private_key = load_private_key(private_key_pem)
    sig = private_key.sign(payload)
    without_sig["signature"] = {
        "alg": "ed25519",
        "key_id": key_id,
        "sig": sig.hex(),
    }
    return without_sig


def verify_signature(receipt: dict[str, Any], public_key_pem: bytes) -> list[str]:
    """Return signature problems; an empty list means the signature is valid."""
    try:
        public_key = load_public_key(public_key_pem)
    except ValueError as exc:
        return [str(exc)]
    sig_block = receipt.get("signature")
    if not isinstance(sig_block, dict):
        return ["Missing or invalid signature block"]
    if sig_block.get("alg") != "ed25519":
        return ["Unsupported signature algorithm"]
    try:
        sig_bytes = bytes.fromhex(sig_block.get("sig", ""))
    except (TypeError, ValueError):
        return ["Signature is not valid hex"]

    try:
        public_key.verify(sig_bytes, canonical_json(receipt))
    except InvalidSignature:
        return ["Signature verification failed"]
    except Exception as exc:
        return [f"Signature check error: {type(exc).__name__}"]
    return []


def check_claims(receipt: dict[str, Any]) -> list[str]:
    """Return reasons the receipt's contents do not prove every old key is dead."""
    errors: list[str] = []
    if receipt.get("schema_version") != "1.0":
        errors.append(f"Unsupported schema_version: {receipt.get('schema_version')}")
    if receipt.get("event_type") not in VALID_EVENT_TYPES:
        errors.append(f"Unsupported event_type: {receipt.get('event_type')}")

    wire_sent = receipt.get("wire_secrets_sent")
    if type(wire_sent) is not int or wire_sent != 0:
        errors.append(f"wire_secrets_sent is {wire_sent}, expected 0")

    findings = receipt.get("findings")
    if not isinstance(findings, list) or not findings:
        errors.append("Receipt has no findings")
        return errors
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"Finding {i} is malformed")
        elif f.get("old_key_status") != "revoked":
            errors.append(
                f"Finding {f.get('handle', i)}: old_key_status is "
                f"'{f.get('old_key_status')}', expected 'revoked'"
            )
    return errors


def unverified_claims(receipt: dict[str, Any]) -> list[str]:
    """Findings not fully verified, e.g. old key revoked but the replacement is not live."""
    return [
        f"Finding {f.get('handle', i)}: not verified (new_key_status is "
        f"'{f.get('new_key_status')}')"
        for i, f in enumerate(receipt.get("findings") or [])
        if f.get("agent_claim_verified") is not True
    ]


def verify_receipt(receipt: dict[str, Any], public_key_pem: bytes) -> tuple[bool, list[str]]:
    # Contents are only worth checking once the signature shows they are authentic.
    errors = verify_signature(receipt, public_key_pem) or check_claims(receipt)
    return not errors, errors


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except (OSError, ValueError):  # for example a value too long to be a path
        return False


def _shown_path(path: Path) -> str:
    """": path", or nothing if the value may be a key given by mistake: reports are public."""
    text = str(path)
    is_key = "-----" in text or re.fullmatch(r"[A-Za-z0-9+/=]{40,}", text)
    return "" if is_key or len(text) >= 200 or len(text.splitlines()) > 1 else f": {text}"


def evaluate_receipt(
    receipt_path: str | Path, pub_path: Path, fail_on_unverified: bool, pub_hint: str = ""
) -> tuple[dict[str, Any] | None, str, list[str]]:
    """Return (receipt, signature state, problems). No problems means verification passes."""
    receipt_file = Path(receipt_path)
    if not _is_file(receipt_file):
        return None, "not checked", [f"Receipt not found: {receipt_path}"]
    if not _is_file(pub_path):
        return None, "not checked", [f"Public key not found{_shown_path(pub_path)}{pub_hint}"]
    try:
        public_key_pem = pub_path.read_bytes()
        load_public_key(public_key_pem)
    except OSError as exc:
        return None, "not checked", [f"Public key could not be read ({type(exc).__name__})"]
    except ValueError as exc:
        return None, "not checked", [f"{exc}{_shown_path(pub_path)}"]
    try:
        receipt = json.loads(receipt_file.read_bytes())
    except (ValueError, RecursionError):
        receipt = None
    if not isinstance(receipt, dict):
        return None, "not checked", [f"Receipt is not a valid JSON object: {receipt_path}"]
    errors = verify_signature(receipt, public_key_pem)
    if errors:
        return receipt, "invalid", errors
    errors = check_claims(receipt)
    if fail_on_unverified and not errors:
        errors = unverified_claims(receipt)
    return receipt, "valid", errors


_PUBLIC_FIELDS = (
    "schema_version", "receipt_id", "event_type", "repo", "commit_sha", "timestamp_utc",
    "wire_secrets_sent",
)
_PUBLIC_FINDING_FIELDS = (
    "handle", "provider", "fingerprint", "vault", "env_var", "old_key_status", "old_http_code",
    "new_key_status", "new_http_code", "agent_claim_verified",
)


def public_view(receipt: dict[str, Any]) -> dict[str, Any]:
    """The receipt's documented fields only, so an unexpected field is never repeated."""
    findings = receipt.get("findings")
    return {
        **{k: receipt.get(k) for k in _PUBLIC_FIELDS},
        "findings": [
            {k: f.get(k) for k in _PUBLIC_FINDING_FIELDS}
            for f in (findings if isinstance(findings, list) else [])
            if isinstance(f, dict)
        ],
    }


def _md(value: object) -> str:
    """Neutralise receipt values so they cannot break the table or inject markup or mentions."""
    text = " ".join(str(value).split())
    for char in "\\`|[]":
        text = text.replace(char, "\\" + char)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@\u200b")


def render_markdown(receipt: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# Ashline Receipt {_md(receipt.get('receipt_id', 'unknown'))}")
    lines.append("")
    lines.append(f"- **Timestamp:** {_md(receipt.get('timestamp_utc', 'N/A'))}")
    lines.append(f"- **Repo:** {_md(receipt.get('repo', 'N/A'))}")
    lines.append(f"- **Commit:** {_md(receipt.get('commit_sha', 'N/A'))}")
    lines.append(f"- **Event:** {_md(receipt.get('event_type', 'N/A'))}")
    blocked = _md(receipt.get("wire_secrets_sent", "N/A"))
    lines.append(f"- **Leak Guard blocked requests:** {blocked}")
    lines.append("")
    lines.append("| Handle | Provider | Env Var | Old Key | New Key | Verified |")
    lines.append("|--------|----------|---------|---------|---------|----------|")

    findings = receipt.get("findings", [])
    if isinstance(findings, list):
        for f in findings:
            if not isinstance(f, dict):
                continue
            old_code = f.get("old_http_code")
            old_str = f.get("old_key_status", "unknown")
            if old_code is not None:
                old_str = f"{old_str} ({old_code})"

            new_code = f.get("new_http_code")
            new_str = f.get("new_key_status", "unknown")
            if new_code is not None:
                new_str = f"{new_str} ({new_code})"

            verified = f.get("agent_claim_verified", False)

            lines.append(
                f"| {_md(f.get('handle', ''))} "
                f"| {_md(f.get('provider', ''))} "
                f"| {_md(f.get('env_var') or '')} "
                f"| {_md(old_str)} "
                f"| {_md(new_str)} "
                f"| {'yes' if verified else 'no'} |"
            )

    if isinstance(findings, list) and any(
        isinstance(f, dict) and f.get("old_key_status") not in ("revoked", "live")
        for f in findings
    ):
        lines.append("")
        lines.append(UNKNOWN_NOTE)

    lines.append("")
    status = "FAIL" if check_claims(receipt) else "PASS"
    lines.append(f"**Verification: {status}**")
    lines.append("")
    return "\n".join(lines)


def render_report(
    receipt: dict[str, Any] | None, signature: str, errors: list[str]
) -> str:
    """Markdown verification report: signature state and overall result shown separately.

    The receipt table is included only when the signature is valid; otherwise its
    contents are unauthenticated.
    """
    lines = ["## Ashline Receipt", ""]
    if receipt is not None and signature == "valid":
        table = render_markdown(receipt).rsplit("**Verification:", 1)[0]
        lines = [table.rstrip(), ""]
    lines.append(f"**Signature: {signature}**")
    lines.append("")
    lines.append(f"**Verification: {'FAIL' if errors else 'PASS'}**")
    if errors:
        lines.append("")
        lines.extend(f"- {_md(e)}" for e in errors)
    return "\n".join(lines) + "\n"


def create_receipt(
    repo: str,
    commit_sha: str,
    event_type: str,
    wire_secrets_sent: int,
    findings: list[dict[str, Any]],
    private_key_pem: bytes,
    key_id: str,
) -> dict[str, Any]:
    if event_type not in VALID_EVENT_TYPES:
        raise ValueError(f"Unsupported event_type: {event_type}")
    receipt: dict[str, Any] = {
        "schema_version": "1.0",
        "receipt_id": generate_receipt_id(),
        "event_type": event_type,
        "repo": repo,
        "commit_sha": commit_sha,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "wire_secrets_sent": wire_secrets_sent,
        "findings": findings,
    }
    return sign_receipt(receipt, private_key_pem, key_id)
