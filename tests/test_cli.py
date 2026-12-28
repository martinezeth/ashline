from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

from ashline.cli import app
from ashline.receipt import generate_keypair, sign_receipt, verify_receipt
from tests import fakes

runner = CliRunner()

GH = fakes.github()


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
    result = runner.invoke(app, ["keygen", "--out-dir", out_dir])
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
    subprocess.run(
        ["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/acme/demo.git"],
        capture_output=True,
        check=True,
    )
    return repo


_HAS_GITLEAKS = shutil.which("gitleaks") is not None


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_scan_on_temp_repo(tmp_path: Path) -> None:
    repo = _make_git_repo(tmp_path)
    secret_file = repo / "config.py"
    secret_file.write_text(f'API_KEY = "{fakes.aws_key_id()}"\n')
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add config"],
        capture_output=True,
        check=True,
    )
    result = runner.invoke(app, ["scan", str(repo)])
    assert result.exit_code == 1


@pytest.mark.skipif(not _HAS_GITLEAKS, reason="gitleaks not installed")
def test_e2e_sweep_no_llm(tmp_path: Path) -> None:
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(
        f'import os\n\nGITHUB_TOKEN = "{GH}"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    keygen_result = runner.invoke(app, ["keygen", "--out-dir", str(key_dir)])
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
        f'import os\n\nGITHUB_TOKEN = "{GH}"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    keygen_result = runner.invoke(app, ["keygen", "--out-dir", str(key_dir)])
    assert keygen_result.exit_code == 0

    responses = {"api.github.com": 401}
    with patch(
        "ashline.engine.provider_client", side_effect=lambda: _mock_http_client_factory(responses)
    ):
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
                "--verify",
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
    assert GH not in rewritten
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
        f'import os\n\nGITHUB_TOKEN = "{GH}"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    runner.invoke(app, ["keygen", "--out-dir", str(key_dir)])

    responses = {"api.github.com": 200}
    with patch(
        "ashline.engine.provider_client", side_effect=lambda: _mock_http_client_factory(responses)
    ):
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
                "--verify",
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
        f'import os\n\nGITHUB_TOKEN = "{GH}"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    runner.invoke(app, ["keygen", "--out-dir", str(key_dir)])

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
        f'TOKEN = "{GH}"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    runner.invoke(app, ["keygen", "--out-dir", str(key_dir)])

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
def test_e2e_keypair_reuse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The keypair made by the first sweep is reused by the second, not replaced."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    repo = _make_git_repo(tmp_path)

    secret_file = repo / "app.py"
    secret_file.write_text(f'TOKEN = "{GH}"\n')
    subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add secrets"],
        capture_output=True,
        check=True,
    )

    config_dir = tmp_path / "home" / ".config" / "ashline"
    args = ["sweep", str(repo), "--vault", "local", "--no-llm", "--no-verify"]

    first = runner.invoke(app, args)
    assert first.exit_code == 0 and "Generated keypair" in first.output
    keys = [(config_dir / name).read_bytes() for name in ("ashline.pem", "ashline.pub")]

    second = runner.invoke(app, args)
    assert second.exit_code == 0 and "Using existing keypair" in second.output
    assert [(config_dir / name).read_bytes() for name in ("ashline.pem", "ashline.pub")] == keys


def test_install_hints_use_the_package_name() -> None:
    root = Path(__file__).parent.parent
    name = tomllib.loads((root / "pyproject.toml").read_text())["project"]["name"]
    hints = [
        hint
        for path in (root / "ashline").rglob("*.py")
        for hint in re.findall(r"pipx inject (\S+)", path.read_text())
    ]
    assert hints and set(hints) == {name}


class TestBanner:
    ART = "█▀█ ▄█ █▀█ █▄▄ █ █ ▀█ ██▄"

    def _plain(self, monkeypatch: pytest.MonkeyPatch, terminal: bool, **env: str) -> str:
        monkeypatch.setattr("ashline.cli._in_terminal", lambda: terminal)
        # Rich ignores a width without a height in some terminals.
        console = Console(width=int(env.get("COLUMNS", "100")), height=24)
        monkeypatch.setattr("ashline.cli.console", console)
        return runner.invoke(app, [], env=env).output

    def test_only_a_person_sees_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        shown = self._plain(monkeypatch, True)
        assert self.ART in shown and "v0." in shown and "Usage" in shown
        assert self.ART not in self._plain(monkeypatch, False)

    def test_not_in_a_narrow_window(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert self.ART not in self._plain(monkeypatch, True, COLUMNS="49")

    def test_terminal_without_block_characters(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("ashline.cli._in_terminal", lambda: True)
        result = CliRunner(charset="ascii").invoke(app, [], env={"NO_COLOR": "1"})
        assert self.ART not in result.output and not isinstance(
            result.exception, UnicodeEncodeError
        ), result.exception

    @pytest.mark.parametrize("command", ["scan", "sweep", "verify"])
    def test_not_before_results(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
    ) -> None:
        monkeypatch.setattr("ashline.cli._in_terminal", lambda: True)
        assert self.ART not in runner.invoke(app, [command, str(tmp_path)]).output
