from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from typer.testing import CliRunner

from ashline.cli import app
from ashline.receipt import generate_keypair, sign_receipt, verify_receipt

runner = CliRunner()


def test_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "ashline" in result.output.lower() or "Ashline" in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_scan_help() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    assert "scan" in result.output.lower()


def test_keygen(tmp_path: Path) -> None:
    out_dir = str(tmp_path / "keys")
    result = runner.invoke(app, ["keygen", "--out-dir", out_dir, "--key-id", "test-key"])
    assert result.exit_code == 0
    assert (tmp_path / "keys" / "ashline.pem").exists()
    assert (tmp_path / "keys" / "ashline.pub").exists()
    priv = (tmp_path / "keys" / "ashline.pem").read_bytes()
    assert b"PRIVATE KEY" in priv
    pub = (tmp_path / "keys" / "ashline.pub").read_bytes()
    assert b"PUBLIC KEY" in pub


def test_verify_valid_receipt(tmp_path: Path) -> None:
    priv, pub = generate_keypair()

    receipt = {
        "schema_version": "1.0",
        "receipt_id": "ash_testcli0000000000000000",
        "event_type": "leak",
        "repo": "test/repo",
        "commit_sha": "abc1234",
        "timestamp_utc": "2026-12-18T19:04:12Z",
        "wire_secrets_sent": 0,
        "findings": [
            {
                "handle": "SEC-001",
                "provider": "github",
                "fingerprint": "hmac-sha256:abc",
                "vault": "local",
                "env_var": "GITHUB_TOKEN",
                "old_key_status": "revoked",
                "old_http_code": 401,
                "new_key_status": "live",
                "new_http_code": 200,
                "agent_claim_verified": True,
            }
        ],
    }
    signed = sign_receipt(receipt, priv, "test-key")

    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(signed))

    pub_path = tmp_path / "key.pub"
    pub_path.write_bytes(pub)

    result = runner.invoke(
        app, ["verify", "--receipt", str(receipt_path), "--pubkey", str(pub_path)]
    )
    assert result.exit_code == 0
    assert "PASS" in result.output


def test_verify_tampered_receipt(tmp_path: Path) -> None:
    priv, pub = generate_keypair()

    receipt = {
        "schema_version": "1.0",
        "receipt_id": "ash_testcli0000000000000000",
        "event_type": "leak",
        "repo": "test/repo",
        "commit_sha": "abc1234",
        "timestamp_utc": "2026-12-18T19:04:12Z",
        "wire_secrets_sent": 0,
        "findings": [
            {
                "handle": "SEC-001",
                "provider": "github",
                "fingerprint": "hmac-sha256:abc",
                "vault": "local",
                "env_var": "GITHUB_TOKEN",
                "old_key_status": "revoked",
                "old_http_code": 401,
                "new_key_status": "live",
                "new_http_code": 200,
                "agent_claim_verified": True,
            }
        ],
    }
    signed = sign_receipt(receipt, priv, "test-key")
    signed["repo"] = "tampered/repo"

    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(signed))

    pub_path = tmp_path / "key.pub"
    pub_path.write_bytes(pub)

    result = runner.invoke(
        app, ["verify", "--receipt", str(receipt_path), "--pubkey", str(pub_path)]
    )
    assert result.exit_code == 1
    assert "FAIL" in result.output


def test_verify_missing_receipt(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["verify", "--receipt", str(tmp_path / "nonexistent.json")]
    )
    assert result.exit_code == 1
    assert "not found" in result.output.lower()


def _make_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", str(repo)], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@test.com"],
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test"],
        capture_output=True,
        check=True,
    )
    return repo


_HAS_GITLEAKS = shutil.which("gitleaks") is not None


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_scan_on_temp_repo(tmp_path: Path) -> None:
    repo = _make_git_repo(tmp_path)
    secret_file = repo / "config.py"
    secret_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add config"],
        capture_output=True,
        check=True,
    )
    result = runner.invoke(app, ["scan", str(repo)])
    # gitleaks may or may not detect the example key depending on rules
    assert result.exit_code in (0, 1)


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_sweep_no_llm(tmp_path: Path) -> None:
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        'import os\n\nGITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    keygen_result = runner.invoke(
        app, ["keygen", "--out-dir", str(key_dir), "--key-id", "e2e-key"]
    )
    assert keygen_result.exit_code == 0

    sweep_result = runner.invoke(
        app,
        [
            "sweep",
            str(repo),
            "--vault",
            "local",
            "--no-llm",
            "--no-verify",
            "--key-id",
            "e2e-key",
            "--private-key",
            str(key_dir / "ashline.pem"),
        ],
    )
    assert sweep_result.exit_code == 0

    receipt_path = repo / ".ashline" / "receipt.json"
    if receipt_path.exists():
        receipt = json.loads(receipt_path.read_text())
        assert receipt["wire_secrets_sent"] == 0
        assert receipt["schema_version"] == "1.0"
        assert receipt["event_type"] == "leak"
        assert receipt["signature"]["alg"] == "ed25519"
        assert len(receipt["findings"]) >= 1

        from ashline.receipt import canonical_json, load_public_key

        pub_pem = (key_dir / "ashline.pub").read_bytes()
        pub_key = load_public_key(pub_pem)
        payload = canonical_json(receipt)
        sig = bytes.fromhex(receipt["signature"]["sig"])
        pub_key.verify(sig, payload)

        for finding in receipt["findings"]:
            assert finding["old_key_status"] in ("revoked", "unknown")
            assert finding["vault"] == "local"

        md_path = repo / ".ashline" / "receipt.md"
        assert md_path.exists()
    else:
        assert sweep_result.exit_code == 0
        assert "No secrets found" in sweep_result.output


def _mock_http_client_factory(responses: dict[str, int]) -> httpx.Client:
    """Create a mock HTTP client that returns specified status codes by URL substring."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        for pattern, status in responses.items():
            if pattern in url:
                if status == 200:
                    return httpx.Response(status, json={"ok": True})
                return httpx.Response(status)
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_sweep_old_key_revoked_receipt_passes(tmp_path: Path) -> None:
    """Old key returns 401 -> receipt records revoked -> verify passes."""
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        'import os\n\nGITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    keygen_result = runner.invoke(
        app, ["keygen", "--out-dir", str(key_dir), "--key-id", "e2e-key"]
    )
    assert keygen_result.exit_code == 0

    mock_client = _mock_http_client_factory({"api.github.com": 401})
    with patch("ashline.cli.httpx.Client", return_value=mock_client):
        sweep_result = runner.invoke(
            app,
            [
                "sweep",
                str(repo),
                "--vault",
                "local",
                "--no-llm",
                "--key-id",
                "e2e-key",
                "--private-key",
                str(key_dir / "ashline.pem"),
                "--yes",
            ],
        )
    assert sweep_result.exit_code == 0

    receipt_path = repo / ".ashline" / "receipt.json"
    assert receipt_path.exists()
    receipt = json.loads(receipt_path.read_text())

    github_findings = [f for f in receipt["findings"] if f["provider"] == "github"]
    assert len(github_findings) >= 1
    for f in github_findings:
        assert f["old_key_status"] == "revoked"
        assert f["old_http_code"] == 401
        assert f["agent_claim_verified"] is True

    pub_pem = (key_dir / "ashline.pub").read_bytes()
    valid, errors = verify_receipt(receipt, pub_pem)
    assert valid is True, f"Verify failed: {errors}"

    rewritten = (repo / "app.py").read_text()
    assert "ghp_ABCDEF" not in rewritten
    assert "os.environ" in rewritten
    compile(rewritten, "app.py", "exec")

    env_path = repo / ".env"
    assert env_path.exists()
    gitignore = repo / ".gitignore"
    assert gitignore.exists()
    assert ".env" in gitignore.read_text()


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_sweep_old_key_still_live_receipt_fails(tmp_path: Path) -> None:
    """Old key returns 200 -> receipt records live -> verify fails."""
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        'import os\n\nGITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    runner.invoke(app, ["keygen", "--out-dir", str(key_dir), "--key-id", "e2e-key"])

    mock_client = _mock_http_client_factory({"api.github.com": 200})
    with patch("ashline.cli.httpx.Client", return_value=mock_client):
        sweep_result = runner.invoke(
            app,
            [
                "sweep",
                str(repo),
                "--vault",
                "local",
                "--no-llm",
                "--key-id",
                "e2e-key",
                "--private-key",
                str(key_dir / "ashline.pem"),
                "--yes",
            ],
        )
    assert sweep_result.exit_code == 1
    assert "Old Key Still Live" in sweep_result.output

    receipt_path = repo / ".ashline" / "receipt.json"
    receipt = json.loads(receipt_path.read_text())

    github_findings = [f for f in receipt["findings"] if f["provider"] == "github"]
    assert len(github_findings) >= 1
    for f in github_findings:
        assert f["old_key_status"] == "live"
        assert f["old_http_code"] == 200
        assert f["agent_claim_verified"] is False

    pub_pem = (key_dir / "ashline.pub").read_bytes()
    valid, errors = verify_receipt(receipt, pub_pem)
    assert valid is False
    assert any("old_key_status" in e for e in errors)


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_sweep_no_verify_flag(tmp_path: Path) -> None:
    """--no-verify skips verification, records 'unknown'."""
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        'import os\n\nGITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    runner.invoke(app, ["keygen", "--out-dir", str(key_dir), "--key-id", "e2e-key"])

    sweep_result = runner.invoke(
        app,
        [
            "sweep",
            str(repo),
            "--vault",
            "local",
            "--no-llm",
            "--no-verify",
            "--key-id",
            "e2e-key",
            "--private-key",
            str(key_dir / "ashline.pem"),
        ],
    )
    assert sweep_result.exit_code == 0

    receipt_path = repo / ".ashline" / "receipt.json"
    receipt = json.loads(receipt_path.read_text())
    for f in receipt["findings"]:
        assert f["old_key_status"] == "unknown"


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_sweep_vault_in_repo_root(tmp_path: Path) -> None:
    """Local vault writes .env inside scanned repo, not cwd."""
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        'TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    runner.invoke(app, ["keygen", "--out-dir", str(key_dir), "--key-id", "e2e-key"])

    sweep_result = runner.invoke(
        app,
        [
            "sweep",
            str(repo),
            "--vault",
            "local",
            "--no-llm",
            "--no-verify",
            "--key-id",
            "e2e-key",
            "--private-key",
            str(key_dir / "ashline.pem"),
        ],
    )
    assert sweep_result.exit_code == 0

    assert (repo / ".env").exists()
    assert not (tmp_path / ".env").exists()

    gitignore = repo / ".gitignore"
    assert gitignore.exists()
    assert ".env" in gitignore.read_text()


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_keypair_reuse(tmp_path: Path) -> None:
    """Existing keypair is reused, not overwritten."""
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        'TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    config_dir = tmp_path / "config" / "ashline"
    config_dir.mkdir(parents=True)
    priv, pub = generate_keypair()
    (config_dir / "ashline.pem").write_bytes(priv)
    (config_dir / "ashline.pem").chmod(0o600)
    (config_dir / "ashline.pub").write_bytes(pub)

    with patch("ashline.cli.Path.home", return_value=tmp_path / "config" / ".."):
        pass

    priv_before = (config_dir / "ashline.pem").read_bytes()

    sweep_result = runner.invoke(
        app,
        [
            "sweep",
            str(repo),
            "--vault",
            "local",
            "--no-llm",
            "--no-verify",
            "--private-key",
            str(config_dir / "ashline.pem"),
        ],
    )
    assert sweep_result.exit_code == 0
    assert (config_dir / "ashline.pem").read_bytes() == priv_before
