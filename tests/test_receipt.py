from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from ashline.receipt import (
    canonical_json,
    create_receipt,
    evaluate_receipt,
    generate_keypair,
    generate_receipt_id,
    render_markdown,
    sign_receipt,
    verify_receipt,
)
from tests import fakes


def _sample_finding(old_key_status: str = "revoked", old_http_code: int | None = 401) -> dict:
    return {
        "handle": "SEC-001",
        "provider": "github",
        "fingerprint": "hmac-sha256:abc123",
        "vault": "local",
        "env_var": "GITHUB_TOKEN",
        "old_key_status": old_key_status,
        "old_http_code": old_http_code,
        "new_key_status": "live",
        "new_http_code": 200,
        "agent_claim_verified": True,
    }


def _sample_receipt(**overrides: object) -> dict:
    base: dict = {
        "schema_version": "1.0",
        "receipt_id": "ash_testreceipt00000000000",
        "event_type": "leak",
        "repo": "test/repo",
        "commit_sha": "abc1234",
        "timestamp_utc": "2026-12-18T19:04:12Z",
        "wire_secrets_sent": 0,
        "findings": [_sample_finding()],
    }
    base.update(overrides)
    return base


def test_generate_receipt_id_format():
    rid = generate_receipt_id()
    assert rid.startswith("ash_")
    assert len(rid) == 30  # "ash_" + 26 chars


def test_generate_receipt_id_uniqueness():
    ids = {generate_receipt_id() for _ in range(50)}
    assert len(ids) == 50


def test_canonical_json_sorted_compact():
    data = {"z": 1, "a": 2, "m": 3}
    result = canonical_json(data)
    assert result == b'{"a":2,"m":3,"z":1}'


def test_canonical_json_excludes_signature():
    data = {"b": 1, "a": 2, "signature": {"alg": "ed25519", "sig": "deadbeef"}}
    result = canonical_json(data)
    parsed = json.loads(result)
    assert "signature" not in parsed
    assert parsed == {"a": 2, "b": 1}


def test_generate_keypair_pem():
    priv, pub = generate_keypair()
    assert b"BEGIN PRIVATE KEY" in priv
    assert b"END PRIVATE KEY" in priv
    assert b"BEGIN PUBLIC KEY" in pub
    assert b"END PUBLIC KEY" in pub


def test_sign_and_verify():
    priv, pub = generate_keypair()
    receipt = _sample_receipt()
    signed = sign_receipt(receipt, priv, "test-key")
    assert "signature" in signed
    assert signed["signature"]["alg"] == "ed25519"
    assert signed["signature"]["key_id"] == "test-key"
    valid, errors = verify_receipt(signed, pub)
    assert valid is True
    assert errors == []


def test_tamper_rejection_modified_field():
    priv, pub = generate_keypair()
    signed = sign_receipt(_sample_receipt(), priv, "k")
    signed["repo"] = "tampered/repo"
    valid, errors = verify_receipt(signed, pub)
    assert valid is False
    assert any("signature" in e.lower() or "Signature" in e for e in errors)


def test_tamper_rejection_modified_signature():
    priv, pub = generate_keypair()
    signed = sign_receipt(_sample_receipt(), priv, "k")
    sig = signed["signature"]["sig"]
    tampered_sig = "00" * (len(sig) // 2)
    if tampered_sig == sig:
        tampered_sig = "ff" * (len(sig) // 2)
    signed["signature"]["sig"] = tampered_sig
    valid, errors = verify_receipt(signed, pub)
    assert valid is False


def test_wrong_key_fails():
    priv1, _pub1 = generate_keypair()
    _priv2, pub2 = generate_keypair()
    signed = sign_receipt(_sample_receipt(), priv1, "k")
    valid, errors = verify_receipt(signed, pub2)
    assert valid is False


def test_wire_secrets_sent_nonzero_fails():
    priv, pub = generate_keypair()
    receipt = _sample_receipt(wire_secrets_sent=3)
    signed = sign_receipt(receipt, priv, "k")
    valid, errors = verify_receipt(signed, pub)
    assert valid is False
    assert any("wire_secrets_sent" in e for e in errors)


def test_non_revoked_old_key_fails():
    priv, pub = generate_keypair()
    receipt = _sample_receipt(findings=[_sample_finding(old_key_status="live", old_http_code=200)])
    signed = sign_receipt(receipt, priv, "k")
    valid, errors = verify_receipt(signed, pub)
    assert valid is False
    assert any("old_key_status" in e for e in errors)


def test_render_markdown_table():
    priv, pub = generate_keypair()
    signed = sign_receipt(_sample_receipt(), priv, "k")
    md = render_markdown(signed)
    assert "| Handle" in md
    assert "| Provider" in md
    assert "SEC-001" in md
    assert "github" in md
    assert "GITHUB_TOKEN" in md
    assert "PASS" in md


def test_render_markdown_fail():
    priv, pub = generate_keypair()
    receipt = _sample_receipt(wire_secrets_sent=1)
    signed = sign_receipt(receipt, priv, "k")
    md = render_markdown(signed)
    assert "FAIL" in md


def test_create_receipt_full():
    priv, pub = generate_keypair()
    receipt = create_receipt(
        repo="org/repo",
        commit_sha="deadbeef",
        event_type="leak",
        wire_secrets_sent=0,
        findings=[_sample_finding()],
        private_key_pem=priv,
        key_id="ci-key",
    )
    assert receipt["schema_version"] == "1.0"
    assert receipt["receipt_id"].startswith("ash_")
    assert receipt["event_type"] == "leak"
    assert "signature" in receipt
    valid, errors = verify_receipt(receipt, pub)
    assert valid is True
    assert errors == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"findings": []},
        {"findings": None},
        {"findings": "revoked"},
        {"findings": ["x"]},
        {"wire_secrets_sent": False},
        {"wire_secrets_sent": None},
        {"event_type": "party"},
    ],
)
def test_signed_but_malformed_receipt_fails(overrides: dict) -> None:
    priv, pub = generate_keypair()
    signed = sign_receipt(_sample_receipt(**overrides), priv, "k")
    valid, errors = verify_receipt(signed, pub)
    assert not valid and errors
    assert "FAIL" in render_markdown(signed)


@pytest.mark.parametrize("sig", [None, 5, "zz", ["00"]])
def test_malformed_signature_value_fails_cleanly(sig: object) -> None:
    _priv, pub = generate_keypair()
    receipt = _sample_receipt(signature={"alg": "ed25519", "sig": sig})
    assert verify_receipt(receipt, pub) == (False, ["Signature is not valid hex"])


def test_markdown_values_cannot_break_out() -> None:
    finding = _sample_finding()
    finding["env_var"] = "A | yes |\n<img src=x> @org [x](http://evil.test)"
    md = render_markdown(_sample_receipt(findings=[finding]))
    row = next(line for line in md.splitlines() if "SEC-001" in line)
    assert "\\| yes \\|" in row
    assert "<img" not in md and "@org" not in md and "[x](" not in md


def test_create_receipt_rejects_unknown_event_type() -> None:
    priv, _pub = generate_keypair()
    with pytest.raises(ValueError, match="event_type"):
        create_receipt("r", "c", "party", 0, [_sample_finding()], priv, "k")


class TestPublicKeyProblems:
    def _evaluate(self, tmp_path: Path, pub: Path) -> tuple[str, str]:
        priv, _pub = generate_keypair()
        path = tmp_path / "receipt.json"
        path.write_text(json.dumps(sign_receipt(_sample_receipt(), priv, "k")))
        _receipt, signature, errors = evaluate_receipt(path, pub, True)
        assert len(errors) == 1
        return signature, errors[0]

    def test_a_key_given_as_the_path_is_never_repeated(self, tmp_path: Path) -> None:
        pem = generate_keypair()[0].decode()
        body = "".join(pem.splitlines()[1:-1])
        long_pem = fakes.private_key()
        for value in (pem, pem.replace("\n", " "), pem.replace("\n", "\\n"), body, long_pem):
            signature, error = self._evaluate(tmp_path, Path(value))
            assert signature == "not checked"
            assert error.startswith("Public key not found")
            assert body[:20] not in error and "KEY-----" not in error
            assert long_pem.splitlines()[1][:20] not in error

    def test_a_very_long_path_is_not_a_crash(self, tmp_path: Path) -> None:
        signature, error = self._evaluate(tmp_path, Path("k" * 5000))
        assert signature == "not checked" and "kkk" not in error

    def test_a_normal_path_is_shown(self, tmp_path: Path) -> None:
        missing = tmp_path / "keys" / "ashline.pub"
        assert str(missing) in self._evaluate(tmp_path, missing)[1]

    def test_an_unusable_key_file_is_named_as_the_problem(self, tmp_path: Path) -> None:
        from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        other = generate_private_key(SECP256R1()).public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        private = generate_keypair()[0]
        for content, reason in (
            (b"", "empty"),
            (b"hello", "not a PEM public key"),
            (base64.b64encode(b"x" * 40), "not a PEM public key"),
            (other, "Ed25519"),
            (private, "private key"),
        ):
            pub = tmp_path / "k.pub"
            pub.write_bytes(content)
            signature, error = self._evaluate(tmp_path, pub)
            assert signature == "not checked", content
            assert error.startswith("Public key") and reason in error
            assert private.decode().splitlines()[1] not in error

    def test_verify_receipt_blames_the_key_before_the_signature(self) -> None:
        assert "Public key" in verify_receipt(_sample_receipt(), b"hello")[1][0]
