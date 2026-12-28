"""End-to-end sweeps against real gitleaks; only provider and LLM HTTP is mocked."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from typer.testing import CliRunner, Result

from ashline.cli import app
from ashline.engine import Scan, Sweep, SweepError, get_commit_sha, get_repo_name
from ashline.receipt import create_receipt, generate_keypair
from ashline.scanner import Finding, run_gitleaks
from ashline.vaults.local import LocalVault
from tests import fakes

runner = CliRunner()

GH = fakes.github(1)
GH2 = fakes.github(2)
STRIPE = fakes.stripe()
AKID = fakes.aws_key_id()
AWS_SECRET = fakes.aws_secret()
GITHUB_API = "https://api.github.com/user"

needs_gitleaks = pytest.mark.skipif(
    shutil.which("gitleaks") is None, reason="gitleaks not installed"
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True)


def _commit(repo: Path) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "x")


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for var in ("ASHLINE_PROVIDER", "ASHLINE_BASE_URL", "ASHLINE_MODEL"):
        monkeypatch.delenv(var, raising=False)
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init")
    _git(path, "config", "user.email", "t@example.com")
    _git(path, "config", "user.name", "T")
    _git(path, "remote", "add", "origin", "https://github.com/acme/demo.git")
    return path


def _sweep(repo: Path, *args: str) -> Result:
    # --yes alone sends no key, so a test that wants a check has to agree to it.
    agree = [] if "--no-verify" in args else ["--verify"]
    result = runner.invoke(app, ["sweep", str(repo), "--yes", *agree, *args])
    for secret in (GH, GH2, AKID, AWS_SECRET):
        assert secret not in result.output
    return result


def _receipt(repo: Path) -> dict:
    text = (repo / ".ashline" / "receipt.json").read_text()
    markdown = (repo / ".ashline" / "receipt.md").read_text()
    for secret in (GH, GH2, AKID, AWS_SECRET):
        assert secret not in text + markdown
    return json.loads(text)


@needs_gitleaks
class TestScanFailuresAreNotCleanResults:
    def test_missing_path(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", str(tmp_path / "nope")])
        assert result.exit_code == 2 and "No known key" not in result.output

    def test_not_a_git_repo(self, tmp_path: Path) -> None:
        (tmp_path / "a.py").write_text(f'k = "{GH}"\n')
        result = runner.invoke(app, ["scan", str(tmp_path)])
        assert result.exit_code == 2 and "No known key" not in result.output

    def test_bad_commit_range(self, repo: Path) -> None:
        (repo / "a.py").write_text("x = 1\n")
        _commit(repo)
        result = runner.invoke(app, ["scan", str(repo), "--log-opts", "no-such-ref"])
        assert result.exit_code == 2 and "No known key" not in result.output


@needs_gitleaks
class TestScanReadsTheWholeRepository:
    """Settings on this computer, or the folder given, must not change what is found."""

    @pytest.fixture
    def leaky(self, repo: Path) -> Path:
        (repo / "sub").mkdir()
        (repo / "sub" / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        return repo

    @pytest.mark.parametrize(
        ("name", "value"),
        [("color.ui", "always"), ("color.diff", "always"), ("diff.noprefix", "true"),
         ("diff.mnemonicPrefix", "true"), ("format.pretty", "oneline")],
    )
    def test_git_settings(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch, name: str, value: str
    ) -> None:
        _git(leaky, "config", name, value)
        assert [(f.file_path, bool(f.commit)) for f in run_gitleaks(str(leaky))] == [
            ("sub/a.py", True)
        ]
        _git(leaky, "config", "--unset", name)
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", name)
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", value)
        assert [f.file_path for f in run_gitleaks(str(leaky))] == ["sub/a.py"]

    def test_unreadable_commits_are_an_error(self, repo: Path) -> None:
        # Unlike .gitattributes, this file cannot be switched off for one command.
        (repo / ".git" / "info" / "attributes").write_text("* -diff\n")
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        result = runner.invoke(app, ["scan", str(repo)])
        assert result.exit_code == 2 and "No known key" not in result.output
        assert "no commits" in result.output

    @pytest.mark.parametrize("rule", ["*.txt -diff", "*.txt binary", "*.txt diff=hidden"])
    def test_files_that_gitattributes_hides_from_diffs(self, repo: Path, rule: str) -> None:
        _git(repo, "config", "diff.hidden.textconv", "true")
        (repo / ".gitattributes").write_text(rule + "\n")
        (repo / "a.txt").write_text(f'k = "{GH}"\n')
        _git(repo, "add", "-A")
        assert [f.file_path for f in run_gitleaks(str(repo), staged=True)] == ["a.txt"]
        _commit(repo)
        assert [f.file_path for f in run_gitleaks(str(repo))] == ["a.txt"]

    def test_merge_commits(self, repo: Path) -> None:
        (repo / "a.py").write_text("x = 1\n")
        _commit(repo)
        main = subprocess.run(
            ["git", "-C", str(repo), "branch", "--show-current"], capture_output=True, text=True
        ).stdout.strip()
        _git(repo, "checkout", "-b", "side")
        (repo / "a.py").write_text("x = 2\n")
        (repo / "side.py").write_text(f'k = "{GH2}"\n')
        _commit(repo)
        _git(repo, "checkout", main)
        (repo / "a.py").write_text("x = 3\n")
        _commit(repo)
        subprocess.run(["git", "-C", str(repo), "merge", "side"], capture_output=True)
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        # The merge also brings in side.py, which its own commit already reports.
        for log_opts in (None, "--all"):
            found = run_gitleaks(str(repo), log_opts=log_opts)
            assert sorted((f.file_path, f.handle) for f in found) == [
                ("a.py", "SEC-001"), ("side.py", "SEC-002"),
            ]

    def test_only_empty_files_is_a_clean_result(self, repo: Path) -> None:
        (repo / "__init__.py").touch()
        _commit(repo)
        assert runner.invoke(app, ["scan", str(repo)]).exit_code == 0

    def test_no_commits_is_a_clean_result(self, repo: Path) -> None:
        assert runner.invoke(app, ["scan", str(repo)]).exit_code == 0

    def test_subfolder_uses_the_root_config(self, leaky: Path) -> None:
        (leaky / "docs").mkdir()
        (leaky / "docs" / "example.py").write_text(f'k = "{GH2}"\n')
        (leaky / ".gitleaks.toml").write_text(
            "[extend]\nuseDefault = true\n[[allowlists]]\npaths = ['^docs/']\n"
        )
        _commit(leaky)
        for path in (leaky, leaky / "sub", leaky / "docs"):
            assert [f.file_path for f in run_gitleaks(str(path))] == ["sub/a.py"]

    def test_staged_from_a_subfolder(self, leaky: Path) -> None:
        (leaky / "b.py").write_text(f'k = "{GH2}"\n')
        _git(leaky, "add", "b.py")
        for path in (leaky, leaky / "sub"):
            assert [f.file_path for f in run_gitleaks(str(path), staged=True)] == ["b.py"]


@needs_gitleaks
class TestWholeSecretIsRewritten:
    """Rules for which gitleaks reports only part of the secret, or more than the secret."""

    def _swept(self, repo: Path, name: str, source: str) -> tuple[str, dict[str, str], str]:
        (repo / name).write_text(source)
        _commit(repo)
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0, result.output
        stored = LocalVault(repo / ".env")._entries()
        return (repo / name).read_text(), stored, " ".join(result.output.split())

    @pytest.mark.parametrize("value", [fakes.teams_webhook(), fakes.jwt_base64()])
    def test_nothing_is_left_behind(self, repo: Path, value: str) -> None:
        code, stored, _ = self._swept(repo, "a.py", f'x = "{value}"\n')
        assert value in stored.values()
        assert code.startswith("import os\n\nx = os.environ[")

    @pytest.mark.parametrize("quote", ["'", '"'])
    def test_curl_user(self, repo: Path, quote: str) -> None:
        value = "admin:" + fakes.text(20)
        code, stored, _ = self._swept(
            repo, "a.sh", f"curl -u {quote}{value}{quote} https://example.org/x\n"
        )
        assert list(stored.values()) == [value]
        assert code == f'curl -u "${{{next(iter(stored))}}}" https://example.org/x\n'

    def test_terraform_password(self, repo: Path) -> None:
        value = fakes.text(16)
        line = f'administrator_login_password = "{value}"\n'
        code, stored, _ = self._swept(repo, "main.tf", line)
        assert list(stored.values()) == [value]
        assert code == f'administrator_login_password = "${{{next(iter(stored))}}}"\n'

    def test_kubernetes_secret(self, repo: Path) -> None:
        value = base64.b64encode(fakes.text(20).encode()).decode()
        manifest = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ndata:\n  password: "
        code, stored, output = self._swept(repo, "secret.yaml", f"{manifest}{value}\n")
        name = next(k for k, v in stored.items() if v == value)
        assert code == f'{manifest}"${{{name}}}"\n'
        assert "kubectl does not expand" in output


@needs_gitleaks
class TestWhereTheLeakIsNow:
    """A value is looked for in every tracked file, not only where gitleaks saw it."""

    PEM = fakes.private_key()

    @pytest.fixture
    def leaky(self, repo: Path) -> Path:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        return repo

    def test_renamed_file(self, leaky: Path) -> None:
        (leaky / "lib").mkdir()
        _git(leaky, "mv", "a.py", "lib/b.py")
        result = _sweep(leaky, "--no-verify")
        assert result.exit_code == 0, result.output
        assert (leaky / "lib" / "b.py").read_text() == (
            'import os\n\nk = os.environ["GITHUB_TOKEN"]\n'
        )
        assert f"GITHUB_TOKEN={GH}\n" in (leaky / ".env").read_text()
        assert [f["handle"] for f in _receipt(leaky)["findings"]] == ["SEC-001", "SEC-002"]

    def test_copied_to_a_file_gitleaks_ignores(self, leaky: Path) -> None:
        # A lock file is on gitleaks' own allowlist, so it is never reported.
        (leaky / "package-lock.json").write_text(f'{{\n  "url": "https://x:{GH}@host"\n}}\n')
        _commit(leaky)
        scan = Scan(str(leaky))
        copy = scan.findings[-1]
        assert (copy.handle, copy.provider, copy.line) == ("SEC-002", "github", 2)
        assert copy.file_path == str(leaky.resolve() / "package-lock.json")
        assert copy.fingerprint == scan.findings[0].fingerprint
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert GH not in (leaky / "a.py").read_text() + (leaky / "package-lock.json").read_text()

    def test_files_that_are_not_searched(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("ashline.engine._MAX_SEARCHED_BYTES", 1000)
        (leaky / "blob.bin").write_bytes(b"\0" + GH.encode())
        (leaky / "big.txt").write_text(GH + "\n" * 1000)
        _git(leaky, "add", "-A")
        (leaky / "untracked.txt").write_text(GH)
        assert [Path(f.file_path).name for f in Scan(str(leaky)).findings] == ["a.py"]

    def test_short_values_match_whole_words_only(self, leaky: Path) -> None:
        (leaky / "b.txt").write_text("prefixsesame1\n")
        (leaky / "c.txt").write_text("open sesame1!\n")
        _commit(leaky)
        scan = Scan(str(leaky))
        scan.findings[0]._raw_value = "sesame1"
        scan.find_copies()
        assert [Path(f.file_path).name for f in scan.findings] == ["a.py", "c.txt"]

    @pytest.mark.parametrize("moved", [False, True])
    def test_private_key_with_crlf_line_endings(self, repo: Path, moved: bool) -> None:
        source = f'import os\n\nKEY = """{self.PEM}\n"""\nx = 1\n'
        (repo / "a.py").write_bytes(source.replace("\n", "\r\n").encode())
        _commit(repo)
        name = "b.py" if moved else "a.py"
        if moved:
            _git(repo, "mv", "a.py", "b.py")
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0 and "still present" not in result.output
        written = (repo / name).read_bytes()
        assert b"PRIVATE KEY" not in written and b"os.environ[" in written
        assert written.count(b"\r\n") == written.count(b"\n") == 5
        assert self.PEM in LocalVault(repo / ".env")._entries().values()

    @pytest.mark.parametrize(
        "encoded",
        [base64.b64encode(f"user:{GH}".encode()).decode(), GH.encode().hex(),
         "".join(f"%{ord(c):02X}" for c in GH)],
    )
    def test_encoded_copy(self, repo: Path, encoded: str) -> None:
        source = f"a: 1\nnote: {encoded}\n"
        (repo / "a.yaml").write_text(source)
        _commit(repo)
        assert GH in [f._raw_value for f in Scan(str(repo)).findings]
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0, result.output
        output = " ".join(result.output.split())
        assert "still in a.yaml, but encoded: replace it by hand" in output
        assert "only in git history" not in output
        assert (repo / "a.yaml").read_text() == source

    def test_encoded_copy_next_to_a_plain_one(self, repo: Path) -> None:
        encoded = base64.b64encode(GH.encode()).decode()
        (repo / "a.py").write_text(f'k = "{GH}"\nb = "{encoded}"\n')
        _commit(repo)
        result = _sweep(repo, "--no-verify")
        assert GH not in (repo / "a.py").read_text()
        assert "still in a.py, but encoded" in " ".join(result.output.split())

    def test_no_hand_edit_if_the_encoded_form_was_replaced(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'x = "{fakes.jwt_base64()}"\n')
        _commit(repo)
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0 and "encoded" not in result.output

    @pytest.mark.parametrize("folder", [False, True])
    def test_links_are_not_followed(self, repo: Path, tmp_path: Path, folder: bool) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        source = f'k = "{GH}"\nprivate_note = 1\n'
        (outside / "a.py").write_text(source)
        (repo / "d").mkdir()
        (repo / "d" / "a.py").write_text(source)
        (repo / "b.py").write_text(f'k = "{GH2}"\n')
        _commit(repo)
        (repo / "d" / "a.py").unlink()
        if folder:
            (repo / "d").rmdir()
            (repo / "d").symlink_to(outside)
        else:
            (repo / "d" / "a.py").symlink_to(outside / "a.py")
        _commit(repo)
        url = "http://llm.test/v1"
        with respx.mock:
            llm = respx.post(f"{url}/chat/completions").mock(return_value=httpx.Response(500))
            result = _sweep(repo, "--no-verify", "--base-url", url, "--model", "m")
        assert result.exit_code == 0, result.output
        assert "SEC-001" in result.output or "SEC-002" in result.output
        assert (outside / "a.py").read_text() == source
        assert b"private_note" not in llm.calls[0].request.content
        assert GH2 not in (repo / "b.py").read_text()


@needs_gitleaks
class TestSweep:
    def test_deleted_file_is_reported_and_verified(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        (repo / "a.py").unlink()
        _commit(repo)
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            result = _sweep(repo, "--no-llm")
        assert result.exit_code == 0, result.output
        assert "only in git history" in result.output
        assert [f["old_key_status"] for f in _receipt(repo)["findings"]] == ["revoked"]
        assert not (repo / ".env").exists()

    def test_rerun_keeps_rotated_key_and_checks_it(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        assert _sweep(repo, "--no-llm", "--no-verify").exit_code == 0
        assert GH in (repo / ".env").read_text()
        (repo / ".env").write_text(f'GITHUB_TOKEN="{GH2}"\n')

        def github(request: httpx.Request) -> httpx.Response:
            live = request.headers["authorization"] == f"token {GH2}"
            return httpx.Response(200 if live else 401)

        with respx.mock:
            respx.get(GITHUB_API).mock(side_effect=github)
            assert _sweep(repo, "--no-llm").exit_code == 0
        assert (repo / ".env").read_text() == f'GITHUB_TOKEN="{GH2}"\n'
        finding = _receipt(repo)["findings"][0]
        assert (finding["old_key_status"], finding["new_key_status"]) == ("revoked", "live")

    def test_unrelated_vault_entry_is_not_overwritten(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        (repo / ".env").write_text("GITHUB_TOKEN=something_else\n")
        assert _sweep(repo, "--no-llm", "--no-verify").exit_code == 0
        env = (repo / ".env").read_text()
        assert env == f"GITHUB_TOKEN=something_else\nGITHUB_TOKEN_2={GH}\n"
        assert 'os.environ["GITHUB_TOKEN_2"]' in (repo / "a.py").read_text()

    def test_committed_dotenv_keeps_its_value(self, repo: Path) -> None:
        (repo / ".env").write_text(f"GH={GH}\n")
        _commit(repo)
        result = _sweep(repo, "--no-llm", "--no-verify")
        assert result.exit_code == 0 and "git rm --cached .env" in result.output
        assert (repo / ".env").read_text() == f"GH={GH}\n"
        assert _receipt(repo)["findings"][0]["env_var"] == "GH"

    def test_subdirectory_path(self, repo: Path) -> None:
        (repo / "sub").mkdir()
        (repo / "sub" / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        assert _sweep(repo / "sub", "--no-llm", "--no-verify").exit_code == 0
        assert GH not in (repo / "sub" / "a.py").read_text()
        assert (repo / ".env").exists() and not (repo / "sub" / ".env").exists()

    def test_aws_pair_verified_together(self, repo: Path) -> None:
        (repo / "a.py").write_text(
            f'aws_access_key_id = "{AKID}"\naws_secret_access_key = "{AWS_SECRET}"\n'
        )
        _commit(repo)
        with respx.mock:
            sts = respx.post(url__regex=r"https://sts\..*amazonaws\.").mock(
                return_value=httpx.Response(403, text="InvalidClientTokenId")
            )
            result = _sweep(repo, "--no-llm")
        assert result.exit_code == 0, result.output
        assert all(AKID in c.request.headers["authorization"] for c in sts.calls)
        findings = _receipt(repo)["findings"]
        assert [(f["env_var"], f["old_key_status"]) for f in findings] == [
            ("AWS_ACCESS_KEY_ID", "revoked"),
            ("AWS_SECRET_ACCESS_KEY", "revoked"),
        ]

    @pytest.mark.parametrize("url", ["https://github.example.org/acme/demo.git", None])
    def test_token_of_another_server_is_never_sent(self, repo: Path, url: str | None) -> None:
        _git(repo, "remote", *(["set-url", "origin", url] if url else ["remove", "origin"]))
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        with respx.mock:
            result = _sweep(repo, "--no-llm")
            assert respx.calls.call_count == 0
        assert result.exit_code == 0 and "Not proven revoked: SEC-001" in result.output
        assert "SEC-001: not sent, Ashline cannot tell who issued this key" in result.output
        assert "github.com/settings" not in result.output
        finding = _receipt(repo)["findings"][0]
        assert (finding["old_key_status"], finding["old_http_code"]) == ("unknown", None)
        assert finding["agent_claim_verified"] is False

    def test_unrelated_secret_next_to_a_dead_aws_key(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'key = "{AKID}"\nother_secret = "{AWS_SECRET}"\n')
        _commit(repo)
        with respx.mock:
            result = _sweep(repo, "--no-llm")
        assert result.exit_code == 0, result.output
        assert [f["old_key_status"] for f in _receipt(repo)["findings"]] == ["unknown"] * 2

    def test_lone_aws_key_id_is_unknown(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'key = "{AKID}"\n')
        _commit(repo)
        with respx.mock:
            result = _sweep(repo, "--no-llm")
        assert result.exit_code == 0, result.output
        assert _receipt(repo)["findings"][0]["old_key_status"] == "unknown"

    @pytest.mark.parametrize(
        "args",
        [["--private-key", "/nonexistent.pem"], ["--vault", "bogus"], ["--vault", "1password"]],
    )
    def test_setup_failures_leave_code_untouched(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> None:
        source = f'k = "{GH}"\n'
        (repo / "a.py").write_text(source)
        _commit(repo)
        monkeypatch.setattr(
            "ashline.vaults.onepassword._run_op",
            lambda a, stdin=None: subprocess.CompletedProcess(a, 1, b"", b"not signed in"),
        )
        result = _sweep(repo, "--no-llm", "--no-verify", *args)
        assert result.exit_code == 2
        assert isinstance(result.exception, SystemExit)
        assert (repo / "a.py").read_text() == source

    def test_vault_that_stores_wrong_value_aborts(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = f'k = "{GH}"\n'
        (repo / "a.py").write_text(source)
        _commit(repo)

        def op(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
            missing = args[:2] == ["item", "get"]
            return subprocess.CompletedProcess(args, int(missing), b"-\n", b"")

        monkeypatch.setattr("ashline.vaults.onepassword._run_op", op)
        result = _sweep(repo, "--no-llm", "--no-verify", "--vault", "1password")
        assert result.exit_code == 2 and "no code was changed" in result.output
        assert (repo / "a.py").read_text() == source

    def test_missing_public_key_does_not_replace_private_key(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        config = Path.home() / ".config" / "ashline"
        config.mkdir(parents=True)
        priv, pub = generate_keypair()
        (config / "ashline.pem").write_bytes(priv)
        assert _sweep(repo, "--no-llm", "--no-verify").exit_code == 0
        assert (config / "ashline.pem").read_bytes() == priv
        assert (config / "ashline.pub").read_bytes() == pub


@needs_gitleaks
class TestVaultEntries:
    @pytest.fixture
    def leaky(self, repo: Path) -> Path:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        return repo

    @staticmethod
    def _check(repo: Path, live: str) -> tuple[Result, list[str]]:
        """Sweep again with a check. Returns the keys GitHub was asked about."""
        asked: list[str] = []

        def github(request: httpx.Request) -> httpx.Response:
            asked.append(request.headers["authorization"].removeprefix("token "))
            return httpx.Response(200 if asked[-1] == live else 401)

        with respx.mock:
            respx.get(GITHUB_API).mock(side_effect=github)
            return _sweep(repo, "--no-llm"), asked

    def test_numbered_entry_is_checked_after_a_rescan(self, leaky: Path) -> None:
        unrelated = fakes.github(7)
        (leaky / ".env").write_text(f"GITHUB_TOKEN={unrelated}\n")
        assert _sweep(leaky, "--no-verify").exit_code == 0
        _commit(leaky)
        env = (leaky / ".env").read_text()
        assert f"GITHUB_TOKEN_2={GH}\n" in env
        (leaky / ".env").write_text(env.replace(GH, GH2))
        result, asked = self._check(leaky, live=GH2)
        assert result.exit_code == 0, result.output
        assert set(asked) == {GH, GH2}
        finding = _receipt(leaky)["findings"][0]
        assert finding["env_var"] == "GITHUB_TOKEN_2" and finding["new_key_status"] == "live"

    def test_no_entry_is_read_for_a_value_that_was_never_stored(self, leaky: Path) -> None:
        (leaky / "a.py").write_text("k = 1\n")
        (leaky / ".env").write_text(f"GITHUB_TOKEN={GH2}\n")
        (leaky / ".gitignore").write_text(".env\n")
        _commit(leaky)
        result, asked = self._check(leaky, live=GH2)
        assert result.exit_code == 0, result.output
        assert asked == [GH]
        finding = _receipt(leaky)["findings"][0]
        assert finding["env_var"] is None and finding["new_key_status"] == "unknown"
        assert "None" not in (leaky / ".ashline" / "receipt.md").read_text()

    def test_a_new_leak_never_takes_over_the_name_of_an_old_one(self, leaky: Path) -> None:
        assert _sweep(leaky, "--no-verify").exit_code == 0
        (leaky / ".env").unlink()
        (leaky / "b.py").write_text(f'k = "{GH2}"\n')
        _commit(leaky)
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert (leaky / ".env").read_text() == f"GITHUB_TOKEN_2={GH2}\n"

    def test_gitignore_even_if_the_value_is_already_stored(self, leaky: Path) -> None:
        (leaky / ".env").write_text(f"MY_GH={GH}\n")
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert (leaky / ".gitignore").read_text() == ".env\n"
        _git(leaky, "add", "-A")
        assert ".env" not in _output(leaky, "ls-files").splitlines()

    def test_entry_that_changed_since_it_was_planned(self, leaky: Path) -> None:
        (leaky / "b.py").write_text(f'k = "{STRIPE}"\n')
        _commit(leaky)
        vault = LocalVault(leaky / ".env")
        job = Sweep(Scan(str(leaky)), vault)
        job.assign()
        (leaky / ".env").write_text("STRIPE_API_KEY=another\n")
        with pytest.raises(SweepError, match="STRIPE_API_KEY"):
            job.store()
        # Not even the entry without a conflict was written.
        assert (leaky / ".env").read_text() == "STRIPE_API_KEY=another\n"

    @pytest.mark.parametrize("newline", ["\\n", "\\r\\n"])
    def test_one_line_private_key_is_stored_usable(self, repo: Path, newline: str) -> None:
        pem = fakes.private_key()
        (repo / "a.py").write_text(f'k = "{pem}"\n'.replace("\n", newline, pem.count("\n")))
        _commit(repo)
        assert _sweep(repo, "--no-verify").exit_code == 0
        code = (repo / "a.py").read_text()
        assert "PRIVATE KEY" not in code
        name, stored = next(iter(LocalVault(repo / ".env")._entries().items()))
        assert load_pem_private_key(stored.encode(), password=None)
        # The stored form is recognised, so a second sweep adds nothing.
        before = (repo / ".env").read_text()
        _git(repo, "checkout", "a.py")
        assert _sweep(repo, "--no-verify").exit_code == 0
        assert (repo / ".env").read_text() == before and (repo / "a.py").read_text() == code
        assert name in code

    def test_vault_that_fails_during_the_check(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def check(self: Sweep, *args: object, **kwargs: object) -> None:
            raise RuntimeError("AWS Secrets Manager error for key 'X'")

        monkeypatch.setattr("ashline.engine.Sweep.check", check)
        result = _sweep(leaky)
        assert result.exit_code == 2 and isinstance(result.exception, SystemExit)
        assert "AWS Secrets Manager error" in result.output
        assert _receipt(leaky)["findings"][0]["old_key_status"] == "unknown"


@needs_gitleaks
class TestSweepWithLLM:
    URL = "http://llm.test/v1"

    def _reply(self, edits: list[dict]) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(edits)}}]})

    def test_llm_sees_code_but_no_secrets(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\nheader = "Bearer {GH2}"\n')
        _commit(repo)
        snippet = 'os.environ["TOKEN"]'
        edits = [
            {"handle": h, "env_var": "TOKEN", "snippet": snippet} for h in ("SEC-001", "SEC-002")
        ]
        with respx.mock:
            llm = respx.post(f"{self.URL}/chat/completions").mock(return_value=self._reply(edits))
            result = _sweep(repo, "--no-verify", "--base-url", self.URL, "--model", "test-model")
        assert result.exit_code == 0, result.output
        sent = llm.calls[0].request.content.decode()
        assert "header = " in sent and "SEC-002" in sent
        assert GH not in sent and GH2 not in sent and str(repo) not in sent
        # Both secrets were given the same name; neither may be lost.
        env = (repo / ".env").read_text()
        assert f"TOKEN={GH}\n" in env and f"TOKEN_2={GH2}\n" in env
        code = (repo / "a.py").read_text()
        assert GH not in code and GH2 not in code and "TOKEN_2" in code
        assert _receipt(repo)["wire_secrets_sent"] == 0

    def test_llm_failure_falls_back(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        with respx.mock:
            respx.post(f"{self.URL}/chat/completions").mock(return_value=httpx.Response(500))
            result = _sweep(repo, "--no-verify", "--base-url", self.URL, "--model", "test-model")
        assert result.exit_code == 0 and "HTTP 500" in result.output
        assert (repo / "a.py").read_text() == 'import os\n\nk = os.environ["GITHUB_TOKEN"]\n'



    @pytest.mark.parametrize("newline", ["\n", "\r\n"])
    @pytest.mark.parametrize("moved", [False, True])
    def test_private_key_lines_never_reach_the_model(
        self, repo: Path, newline: str, moved: bool
    ) -> None:
        pem = fakes.private_key()
        source = f'k = "{GH}"\nafter = 1\nKEY = """{pem}\n"""\n'
        (repo / "a.py").write_bytes(source.replace("\n", newline).encode())
        _commit(repo)
        if moved:
            _git(repo, "mv", "a.py", "b.py")
        with respx.mock:
            llm = respx.post(f"{self.URL}/chat/completions").mock(return_value=self._reply([]))
            result = _sweep(repo, "--no-verify", "--base-url", self.URL, "--model", "test-model")
        assert result.exit_code == 0, result.output
        sent = llm.calls[0].request.content.decode()
        assert "after = 1" in sent
        assert not [line for line in pem.splitlines()[1:-1] if line in sent]
        assert _receipt(repo)["wire_secrets_sent"] == 0

    def test_key_that_is_only_in_history_is_redacted_too(self, repo: Path) -> None:
        # GH2 was found in b.py only, and a.py is not committed with it.
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        (repo / "b.py").write_text(f'k = "{GH2}"\n')
        _commit(repo)
        _git(repo, "rm", "b.py")
        _git(repo, "rm", "--cached", "a.py")
        (repo / "a.py").write_text(f'k = "{GH}"\nother = "{GH2}"\n')
        with respx.mock:
            llm = respx.post(f"{self.URL}/chat/completions").mock(return_value=self._reply([]))
            result = _sweep(repo, "--no-verify", "--base-url", self.URL, "--model", "test-model")
        assert result.exit_code == 0 and "LLM error" not in result.output
        assert GH2 not in llm.calls[0].request.content.decode()


@needs_gitleaks
class TestDeterministicByDefault:
    def _leaky(self, repo: Path) -> None:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)

    def test_sweep_without_llm_settings_calls_no_model(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._leaky(repo)
        # An API key alone never turns a model on.
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-used")
        with respx.mock(assert_all_called=False) as router:
            anything = router.route().mock(return_value=httpx.Response(500))
            result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0, result.output
        assert not anything.called
        assert "LLM" not in result.output
        assert (repo / "a.py").read_text() == 'import os\n\nk = os.environ["GITHUB_TOKEN"]\n'

    @pytest.mark.parametrize(
        "args",
        [
            ["--provider", "openai"],
            ["--provider", "anthropic"],
            ["--base-url", "http://llm.test/v1"],
            ["--model", "test-model"],
        ],
    )
    def test_llm_without_model_or_provider_stops_before_changes(
        self, repo: Path, args: list[str]
    ) -> None:
        self._leaky(repo)
        before = {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()}
        result = _sweep(repo, "--no-verify", *args)
        assert result.exit_code == 2, result.output
        assert "LLM configuration error" in result.output
        assert {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()} == before
        assert not (repo / ".ashline").exists()

    def test_env_provider_without_model_is_an_error(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._leaky(repo)
        monkeypatch.setenv("ASHLINE_PROVIDER", "xai")
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 2
        assert "--model (or ASHLINE_MODEL) is required" in result.output

    def test_no_llm_overrides_llm_settings(self, repo: Path) -> None:
        self._leaky(repo)
        result = _sweep(repo, "--no-verify", "--no-llm", "--provider", "openai")
        assert result.exit_code == 0, result.output
        assert (repo / "a.py").read_text() == 'import os\n\nk = os.environ["GITHUB_TOKEN"]\n'


def _output(repo: Path, *args: str) -> str:
    command = ["git", "-C", str(repo), *args]
    return subprocess.run(command, capture_output=True, check=True, text=True).stdout


@needs_gitleaks
class TestTrackedVaultFile:
    """The local vault is <root>/.env. A sweep must not add secrets to it while git tracks it."""

    SOURCE = f'k = "{GH}"\n'

    @pytest.fixture
    def tracked(self, repo: Path) -> Path:
        (repo / "a.py").write_text(self.SOURCE)
        (repo / ".env").write_text("PORT=8080\n")
        _commit(repo)
        return repo

    def _assert_untouched(self, repo: Path) -> None:
        assert (repo / "a.py").read_text() == self.SOURCE
        assert (repo / ".env").read_text() == "PORT=8080\n"
        assert not (repo / ".gitignore").exists() and not (repo / ".ashline").exists()
        assert _output(repo, "status", "--porcelain") == ""

    @pytest.mark.parametrize("args", [[], ["--no-verify"]])
    def test_refused_before_any_change(self, tracked: Path, args: list[str]) -> None:
        with respx.mock:
            result = _sweep(tracked, "--no-llm", *args)
        assert result.exit_code == 2, result.output
        assert '"git rm --cached .env"' in result.output
        assert "Nothing in the repository was changed" in result.output
        self._assert_untouched(tracked)

    def test_refused_from_a_subdirectory(self, tracked: Path) -> None:
        (tracked / "sub").mkdir()
        assert _sweep(tracked / "sub", "--no-verify").exit_code == 2
        self._assert_untouched(tracked)

    def test_refused_before_a_model_is_asked(self, tracked: Path) -> None:
        with respx.mock(assert_all_called=False) as router:
            anything = router.route().mock(return_value=httpx.Response(500))
            result = _sweep(
                tracked, "--provider", "openai-compatible", "--base-url", "http://llm.test/v1",
                "--model", "test-model",
            )
        assert result.exit_code == 2 and "git rm --cached .env" in result.output
        assert not anything.called
        self._assert_untouched(tracked)

    def test_tracked_after_the_first_check(
        self, tracked: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("ashline.engine.Sweep.preflight", lambda self: None)
        result = _sweep(tracked, "--no-verify")
        assert result.exit_code == 2 and "no code was changed: .env is tracked" in result.output
        self._assert_untouched(tracked)

    def test_following_the_advice(self, tracked: Path) -> None:
        assert _sweep(tracked, "--no-verify").exit_code == 2
        _git(tracked, "rm", "--cached", ".env")
        result = _sweep(tracked, "--no-verify")
        assert result.exit_code == 0, result.output
        assert (tracked / ".env").read_text() == f"PORT=8080\nGITHUB_TOKEN={GH}\n"
        assert (tracked / ".env").stat().st_mode & 0o777 == 0o600
        assert (tracked / ".gitignore").read_text() == ".env\n"
        _git(tracked, "add", "-A")
        assert ".env" not in _output(tracked, "ls-files").splitlines()
        assert GH not in _output(tracked, "grep", "--cached", "-h", "-e", "")

    def test_history_only_finding_needs_no_write(self, tracked: Path) -> None:
        (tracked / "a.py").unlink()
        _commit(tracked)
        assert _sweep(tracked, "--no-verify").exit_code == 0
        assert (tracked / ".env").read_text() == "PORT=8080\n"

    def test_value_already_in_the_vault_needs_no_write(self, repo: Path) -> None:
        (repo / "a.py").write_text(self.SOURCE)
        (repo / ".env").write_text(f"MY_GH={GH}\n")
        _commit(repo)
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0 and "git rm --cached .env" in result.output
        assert (repo / ".env").read_text() == f"MY_GH={GH}\n"
        assert 'os.environ["MY_GH"]' in (repo / "a.py").read_text()

    def test_no_untrack_advice_once_untracked(self, repo: Path) -> None:
        (repo / ".env").write_text(f"GH={GH}\n")
        _commit(repo)
        _git(repo, "rm", "--cached", ".env")
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0 and "git rm --cached" not in result.output

    def test_symlink(self, repo: Path) -> None:
        (repo / "a.py").write_text(self.SOURCE)
        (repo / "real.env").write_text("PORT=8080\n")
        (repo / ".env").symlink_to("real.env")
        _commit(repo)
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 2 and "symbolic link" in result.output
        self._assert_untouched(repo)

    def test_directory(self, repo: Path) -> None:
        (repo / "a.py").write_text(self.SOURCE)
        _commit(repo)
        (repo / ".env").mkdir()
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 2 and "not a regular file" in result.output
        assert isinstance(result.exception, SystemExit)
        assert (repo / "a.py").read_text() == self.SOURCE

    def test_vault_file_in_another_encoding(self, repo: Path) -> None:
        (repo / "a.py").write_text(self.SOURCE)
        _commit(repo)
        (repo / ".env").write_bytes(b"A=\xff\n")
        result = _sweep(repo, "--no-verify")
        assert result.exit_code == 0
        assert (repo / ".env").read_bytes().startswith(b"A=\xff\nGITHUB_TOKEN=")
        assert GH not in (repo / "a.py").read_text()

    def test_dotenv_in_a_subdirectory_is_not_the_vault(self, repo: Path) -> None:
        (repo / "sub").mkdir()
        (repo / "sub" / ".env").write_text(f"GH={GH}\n")
        _commit(repo)
        assert _sweep(repo, "--no-verify").exit_code == 0
        assert GH not in (repo / "sub" / ".env").read_text()
        assert GH in (repo / ".env").read_text()

    def test_other_vaults_are_unaffected(
        self, tracked: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        items: dict[str, str] = {}

        def op(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
            if args[:2] == ["item", "create"]:
                template = json.loads(stdin or b"")
                items[template["title"]] = template["fields"][0]["value"]
                return subprocess.CompletedProcess(args, 0, b"", b"")
            name = args[2] if args[0] == "item" else args[1].split("/")[3]
            found = name in items
            return subprocess.CompletedProcess(args, int(not found), items.get(name, "").encode())

        monkeypatch.setattr("ashline.vaults.onepassword._run_op", op)
        result = _sweep(tracked, "--no-verify", "--vault", "1password")
        assert result.exit_code == 0, result.output
        assert items == {"GITHUB_TOKEN": GH}
        assert (tracked / ".env").read_text() == "PORT=8080\n"


def _signed(tmp_path: Path, **finding: object) -> tuple[Path, Path]:
    priv, pub = generate_keypair()
    entry = {
        "handle": "SEC-001", "provider": "github", "env_var": "GITHUB_TOKEN",
        "old_key_status": "revoked", "old_http_code": 401,
        "new_key_status": "unknown", "agent_claim_verified": True, **finding,
    }
    receipt = create_receipt("o/r", "abc1234", "leak", 0, [entry], priv, "k")
    (tmp_path / "r.json").write_text(json.dumps(receipt))
    (tmp_path / "k.pub").write_bytes(pub)
    return tmp_path / "r.json", tmp_path / "k.pub"


class TestVerifyCommand:
    def _run(self, tmp_path: Path, receipt: Path, pub: Path, *args: str) -> tuple[Result, str]:
        report = tmp_path / "report.md"
        result = runner.invoke(
            app,
            ["verify", "--receipt", str(receipt), "--pubkey", str(pub), "--report", str(report)]
            + list(args),
        )
        assert result.exception is None or isinstance(result.exception, SystemExit)
        return result, report.read_text()

    def test_live_key_with_valid_signature_is_labelled_accurately(self, tmp_path: Path) -> None:
        receipt, pub = _signed(tmp_path, old_key_status="live", old_http_code=200)
        result, report = self._run(tmp_path, receipt, pub)
        assert result.exit_code == 1
        assert "**Signature: valid**" in report and "**Verification: FAIL**" in report
        assert "live (200)" in report and "PASS" not in report

    def test_tampered_receipt_contents_are_not_shown(self, tmp_path: Path) -> None:
        receipt, pub = _signed(tmp_path)
        receipt.write_text(receipt.read_text().replace("o/r", "evil/evil"))
        result, report = self._run(tmp_path, receipt, pub)
        assert result.exit_code == 1
        assert "**Signature: invalid**" in report and "**Verification: FAIL**" in report
        assert "evil" not in report and "PASS" not in report

    def test_pass(self, tmp_path: Path) -> None:
        result, report = self._run(tmp_path, *_signed(tmp_path))
        assert result.exit_code == 0
        assert "**Signature: valid**" in report and "**Verification: PASS**" in report

    @pytest.mark.parametrize("content", [b"{bad", b"[]", b"null", b"\xff\xfe", b""])
    def test_malformed_receipt(self, tmp_path: Path, content: bytes) -> None:
        receipt, pub = _signed(tmp_path)
        receipt.write_bytes(content)
        result, report = self._run(tmp_path, receipt, pub)
        assert result.exit_code == 1 and "not a valid JSON object" in result.output
        assert "**Signature: not checked**" in report

    def test_missing_files(self, tmp_path: Path) -> None:
        receipt, pub = _signed(tmp_path)
        result, report = self._run(tmp_path, tmp_path / "none.json", pub)
        assert result.exit_code == 1 and "Receipt not found" in report
        result, report = self._run(tmp_path, receipt, tmp_path / "none.pub")
        assert result.exit_code == 1 and "Public key not found" in report

    def test_fail_on_unverified_requires_live_replacement(self, tmp_path: Path) -> None:
        receipt, pub = _signed(tmp_path, new_key_status="revoked", agent_claim_verified=False)
        assert self._run(tmp_path, receipt, pub)[0].exit_code == 0
        assert self._run(tmp_path, receipt, pub, "--fail-on-unverified")[0].exit_code == 1

    def test_markup_in_receipt_does_not_crash(self, tmp_path: Path) -> None:
        receipt, pub = _signed(tmp_path, handle="[/red]", old_key_status="live")
        result, _report = self._run(tmp_path, receipt, pub)
        assert result.exit_code == 1 and "[/red]" in result.output


def test_keygen_refuses_to_overwrite(tmp_path: Path) -> None:
    args = ["keygen", "--out-dir", str(tmp_path)]
    assert runner.invoke(app, args).exit_code == 0
    before = (tmp_path / "ashline.pem").read_bytes()
    assert (tmp_path / "ashline.pem").stat().st_mode & 0o777 == 0o600
    result = runner.invoke(app, args)
    assert result.exit_code == 1 and "--force" in result.output
    assert (tmp_path / "ashline.pem").read_bytes() == before
    assert runner.invoke(app, [*args, "--force"]).exit_code == 0
    assert (tmp_path / "ashline.pem").read_bytes() != before


def test_tracebacks_never_show_locals() -> None:
    assert app.pretty_exceptions_show_locals is False


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/org/repo.git", "org/repo"),
        ("git@github.com:org/repo.git", "org/repo"),
        ("https://user:hunter2@host.test/org/repo", "org/repo"),
        ("https://hunter2@host.test/repo.git", "repo"),
        ("ssh://git@host.test:22/org/repo", "org/repo"),
    ],
)
def test_repo_name_never_contains_credentials(repo: Path, url: str, expected: str) -> None:
    _git(repo, "remote", "set-url", "origin", url)
    assert get_repo_name(str(repo)) == expected


def test_action_scripts_do_not_interpolate_expressions() -> None:
    """Expressions pasted into a script body would let input values run as code."""
    lines = (Path(__file__).parent.parent / "action.yml").read_text().splitlines()
    block_indent: int | None = None
    checked = 0
    for line in lines:
        indent = len(line) - len(line.lstrip())
        if block_indent is not None and line.strip() and indent <= block_indent:
            block_indent = None
        if block_indent is not None:
            checked += 1
            assert "${{" not in line, line
        elif line.strip().startswith(("run:", "script:")):
            assert "${{" not in line, line
            block_indent = indent
    assert checked > 20


def _verify_step() -> str:
    """The shell script of the Action's "Verify receipt" step."""
    text = (Path(__file__).parent.parent / "action.yml").read_text()
    step = text.split("- name: Verify receipt", 1)[1].split("    - name:", 1)[0]
    return textwrap.dedent(step.split("run: |\n", 1)[1])


@pytest.mark.parametrize("private", [True, False])
def test_action_refuses_a_private_key(tmp_path: Path, private: bool) -> None:
    pem = generate_keypair()[0 if private else 1].decode()
    (tmp_path / "ashline").write_text("#!/bin/sh\necho called\n")
    (tmp_path / "ashline").chmod(0o755)
    done = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", _verify_step()],
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "PUBKEY": pem, "RECEIPT": "r",
            "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "out"),
        },
        capture_output=True, text=True,
    )
    assert pem.splitlines()[1] not in done.stdout + done.stderr
    assert (done.returncode != 0) is private
    assert ("::error::" in done.stdout and "private key" in done.stdout) is private
    assert ("called" in done.stdout) is not private
    assert (tmp_path / "ashline.pub").exists() is not private


@pytest.mark.parametrize(
    ("setting", "strict"), [("true", True), ("false", False), ("False ", True), ("", True)]
)
def test_action_passes_its_setting_to_verify(tmp_path: Path, setting: str, strict: bool) -> None:
    (tmp_path / "ashline").write_text('#!/bin/sh\necho "called $*"\nexit 1\n')
    (tmp_path / "ashline").chmod(0o755)
    done = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", _verify_step()],
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "PUBKEY": "k", "RECEIPT": "a b",
            "FAIL_ON_UNVERIFIED": setting, "RUNNER_TEMP": str(tmp_path),
            "GITHUB_OUTPUT": str(tmp_path / "out"),
        },
        capture_output=True, text=True,
    )
    assert "called verify --receipt a b --pubkey k" in done.stdout, done.stderr
    assert ("--fail-on-unverified" in done.stdout) is strict
    assert (tmp_path / "out").read_text() == "result=fail\n"


def test_action_always_fails_on_a_bad_receipt() -> None:
    """fail-on-unverified must not let a changed or missing receipt pass."""
    text = (Path(__file__).parent.parent / "action.yml").read_text()
    step = text.split("- name: Fail on a bad receipt", 1)[1]
    assert "if: steps.verify.outputs.result != 'pass'\n" in step


@needs_gitleaks
class TestWritingTheReceipt:
    @pytest.fixture
    def leaky(self, repo: Path) -> Path:
        (repo / "sub").mkdir()
        (repo / "sub" / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        return repo

    def test_names_the_commit_that_was_scanned(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scanned = get_commit_sha(str(leaky))

        def scan_then_commit(path: str) -> list[Finding]:
            findings = run_gitleaks(path)
            _git(leaky, "commit", "--allow-empty", "-m", "later")
            return findings

        monkeypatch.setattr("ashline.engine.run_gitleaks", scan_then_commit)
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert get_commit_sha(str(leaky)) != scanned
        assert _receipt(leaky)["commit_sha"] == scanned

    def test_repo_name_from_a_subfolder_without_a_remote(self, leaky: Path) -> None:
        _git(leaky, "remote", "remove", "origin")
        assert _sweep(leaky / "sub", "--no-verify").exit_code == 0
        assert _receipt(leaky)["repo"] == "repo"

    @pytest.mark.parametrize("kind", ["link", "dangling link", "file", "receipt folder"])
    def test_an_unsafe_folder_is_refused_first(
        self, leaky: Path, tmp_path: Path, kind: str
    ) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        folder = leaky / ".ashline"
        if kind == "file":
            folder.write_text("x")
        elif kind == "receipt folder":
            (folder / "receipt.json").mkdir(parents=True)
        else:
            folder.symlink_to(outside if kind == "link" else tmp_path / "none")
        result = _sweep(leaky, "--no-verify")
        assert result.exit_code == 2 and ".ashline" in result.output
        assert isinstance(result.exception, SystemExit)
        assert list(outside.iterdir()) == [] and not (tmp_path / "none").exists()
        assert GH in (leaky / "sub" / "a.py").read_text() and not (leaky / ".env").exists()

    def test_linked_receipt_files_are_replaced(self, leaky: Path, tmp_path: Path) -> None:
        (leaky / ".ashline").mkdir()
        for name in ("receipt.json", "receipt.md"):
            (tmp_path / name).write_text("keep")
            (leaky / ".ashline" / name).symlink_to(tmp_path / name)
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert _receipt(leaky)["findings"]
        for name in ("receipt.json", "receipt.md"):
            assert (tmp_path / name).read_text() == "keep"
            assert not (leaky / ".ashline" / name).is_symlink()
        assert len(list((leaky / ".ashline").iterdir())) == 2


@needs_gitleaks
class TestSweepIsNotStoppedHalfway:
    @pytest.fixture
    def leaky(self, repo: Path) -> Path:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        (repo / "b.py").write_text(f'j = "{GH2}"\n')
        _commit(repo)
        return repo

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can write to any file")
    def test_read_only_file(self, leaky: Path) -> None:
        (leaky / "a.py").chmod(0o444)
        result = _sweep(leaky, "--no-verify")
        assert result.exit_code == 0, result.output
        assert "SEC-001: still present in" in result.output
        assert "could not be written" in " ".join(result.output.split())
        assert GH in (leaky / "a.py").read_text()
        assert GH2 not in (leaky / "b.py").read_text()
        assert len(_receipt(leaky)["findings"]) == 2

    def test_unusable_proxy_is_refused_first(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ALL_PROXY", "nonsense://user:hunter2@127.0.0.1:9")
        result = _sweep(leaky)
        assert result.exit_code == 2 and isinstance(result.exception, SystemExit)
        assert "proxy" in result.output and "hunter2" not in result.output
        assert GH in (leaky / "a.py").read_text() and not (leaky / ".env").exists()
        # Without the check nothing is sent, so the proxy does not matter.
        assert _sweep(leaky, "--no-verify").exit_code == 0

    def test_model_name_alone_does_not_turn_a_model_on(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ASHLINE_MODEL", "some-model")
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert GH not in (leaky / "a.py").read_text()

    def test_linked_gitignore_is_refused_first(self, leaky: Path) -> None:
        (leaky / "rules").write_text("*.log\n")
        (leaky / ".gitignore").symlink_to("rules")
        result = _sweep(leaky, "--no-verify")
        assert result.exit_code == 2 and ".gitignore is a symbolic link" in result.output
        assert (leaky / "rules").read_text() == "*.log\n"
        assert GH in (leaky / "a.py").read_text() and not (leaky / ".env").exists()
        # Git reads this file whatever .gitignore is.
        (leaky / ".git" / "info" / "exclude").write_text(".env\n")
        assert _sweep(leaky, "--no-verify").exit_code == 0
        assert (leaky / "rules").read_text() == "*.log\n"

    def test_signing_key_given_as_text_is_not_printed(self, leaky: Path) -> None:
        pem = generate_keypair()[0].decode()
        body = pem.splitlines()[1]
        for value in (pem, body):
            result = _sweep(leaky, "--no-verify", "--private-key", value)
            assert result.exit_code == 2 and "Ed25519 private key" in result.output
            assert body[:20] not in result.output.replace("\n", "")
        result = _sweep(leaky, "--no-verify", "--private-key", str(leaky / "none.pem"))
        assert "none.pem" in result.output.replace("\n", "")

    def test_lone_public_key_is_not_replaced(self, leaky: Path) -> None:
        folder = Path(os.environ["HOME"]) / ".config" / "ashline"
        folder.mkdir(parents=True)
        (folder / "ashline.pub").write_text("mine")
        result = _sweep(leaky, "--no-verify")
        assert result.exit_code == 2 and "keygen --force" in result.output
        assert (folder / "ashline.pub").read_text() == "mine"
        assert GH in (leaky / "a.py").read_text()


@needs_gitleaks
@respx.mock
@pytest.mark.parametrize(
    ("line", "new_status", "verified"),
    [
        (f'GITHUB_TOKEN="{GH2}" # new', "live", True),
        (f"GITHUB_TOKEN='{GH2}'  # new", "live", True),
        ("GITHUB_TOKEN=", "unknown", True),
        ('GITHUB_TOKEN=""', "unknown", True),
    ],
    ids=["double quotes", "single quotes", "empty", "empty quotes"],
)
def test_replacement_key_is_read_like_a_loader_would(
    repo: Path, line: str, new_status: str, verified: bool
) -> None:
    (repo / "a.py").write_text(f'k = "{GH}"\n')
    _commit(repo)
    assert _sweep(repo, "--no-verify").exit_code == 0
    (repo / ".env").write_text(line + "\n")
    respx.get(GITHUB_API).mock(
        side_effect=lambda r: httpx.Response(
            200 if r.headers["authorization"].split(" ", 1)[1] == GH2 else 401
        )
    )
    assert _sweep(repo).exit_code == 0
    finding = _receipt(repo)["findings"][0]
    assert (finding["old_key_status"], finding["new_key_status"]) == ("revoked", new_status)
    assert finding["agent_claim_verified"] is verified


@needs_gitleaks
def test_scan_table_shows_whole_paths(repo: Path) -> None:
    name = "services/payments/internal/configuration/production/credentials_loader.py"
    (repo / name).parent.mkdir(parents=True)
    (repo / name).write_text(f'k = "{GH}"\n')
    _commit(repo)
    output = runner.invoke(app, ["scan", str(repo)]).output
    column = [row.split("│")[3].strip() for row in output.splitlines() if row.count("│") == 6]
    assert "".join(column) == name


def test_verify_report_in_a_new_or_unusable_folder(tmp_path: Path) -> None:
    receipt, pub = _signed(tmp_path)
    args = ["verify", "--receipt", str(receipt), "--pubkey", str(pub), "--report"]
    result = runner.invoke(app, [*args, str(tmp_path / "new" / "r.md")])
    assert result.exit_code == 0 and (tmp_path / "new" / "r.md").exists()
    result = runner.invoke(app, [*args, str(receipt / "r.md")])
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    assert "verification: PASS" in result.output and "report" in result.output


def test_keygen_has_no_key_id_option(tmp_path: Path) -> None:
    result = runner.invoke(app, ["keygen", "--out-dir", str(tmp_path), "--key-id", "x"])
    assert result.exit_code == 2 and not (tmp_path / "ashline.pem").exists()


@needs_gitleaks
class TestExitCodesAndJson:
    @pytest.fixture
    def leaky(self, repo: Path) -> Path:
        (repo / "a.py").write_text(f'k = "{GH}"\n')
        _commit(repo)
        return repo

    def test_scan_exit_codes(self, leaky: Path, tmp_path: Path) -> None:
        assert runner.invoke(app, ["scan", str(leaky)]).exit_code == 1
        clean = tmp_path / "clean"
        clean.mkdir()
        _git(clean, "init")
        _git(clean, "-c", "user.name=T", "-c", "user.email=t@e.c", "commit", "--allow-empty",
             "-m", "x")
        result = runner.invoke(app, ["scan", str(clean)])
        assert result.exit_code == 0 and "No known key patterns found" in result.output
        assert "does not prove there are none" in result.output
        result = runner.invoke(app, ["sweep", str(clean)])
        assert result.exit_code == 0 and "does not prove there are none" in result.output
        result = runner.invoke(app, ["scan", str(clean), "--json"])
        assert result.exit_code == 0 and json.loads(result.stdout) == {"count": 0, "findings": []}

    def test_scan_json(self, leaky: Path) -> None:
        result = runner.invoke(app, ["scan", str(leaky), "--json"])
        assert result.exit_code == 1 and GH not in result.output
        data = json.loads(result.stdout)
        finding = data["findings"][0]
        assert data["count"] == 1
        assert set(finding) == {"handle", "provider", "file_path", "line", "fingerprint"}
        assert (finding["handle"], finding["file_path"], finding["line"]) == ("SEC-001", "a.py", 1)

    def test_scan_json_error(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", str(tmp_path / "nope"), "--json"])
        assert result.exit_code == 2 and "Not a directory" in json.loads(result.stdout)["error"]

    @pytest.mark.parametrize(
        ("http_code", "exit_code", "text"),
        [(401, 0, "revoked"), (200, 1, "Old Key Still Live"), (403, 0, "HTTP 403 can mean"),
         (500, 0, "Not proven revoked: SEC-001")],
    )
    def test_sweep(self, leaky: Path, http_code: int, exit_code: int, text: str) -> None:
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(http_code))
            result = _sweep(leaky, "--no-llm")
        assert result.exit_code == exit_code, result.output
        assert text in " ".join(result.output.split())
        assert "git history" in result.output
        # Only a proven revocation verifies.
        verified = runner.invoke(app, ["verify", "--receipt", f"{leaky}/.ashline/receipt.json"])
        assert verified.exit_code == (0 if http_code == 401 else 1)

    def test_sweep_invalid_path(self, tmp_path: Path) -> None:
        assert _sweep(tmp_path / "nope").exit_code == 2

    def test_help_documents_exit_codes(self) -> None:
        for command in ("scan", "sweep", "verify"):
            assert "Exit codes" in runner.invoke(app, [command, "--help"]).output


class TestVerifyJson:
    def _run(self, receipt: Path, pub: Path) -> tuple[int, dict]:
        args = ["verify", "--receipt", str(receipt), "--pubkey", str(pub), "--json"]
        result = runner.invoke(app, args)
        assert GH not in result.output
        return result.exit_code, json.loads(result.stdout)

    def test_pass(self, tmp_path: Path) -> None:
        code, data = self._run(*_signed(tmp_path))
        assert code == 0 and data["verified"] is True and data["signature"] == "valid"
        assert data["receipt"]["findings"][0]["old_key_status"] == "revoked"

    def test_unexpected_fields_are_dropped(self, tmp_path: Path) -> None:
        code, data = self._run(*_signed(tmp_path, raw_value=GH))
        assert code == 0 and "raw_value" not in data["receipt"]["findings"][0]

    def test_unrevoked(self, tmp_path: Path) -> None:
        code, data = self._run(*_signed(tmp_path, old_key_status="live", old_http_code=200))
        assert code == 1 and data["verified"] is False and data["errors"]

    def test_tampered_contents_are_withheld(self, tmp_path: Path) -> None:
        receipt, pub = _signed(tmp_path)
        receipt.write_text(receipt.read_text().replace("o/r", GH))
        code, data = self._run(receipt, pub)
        assert code == 1 and data["receipt"] is None and data["signature"] == "invalid"

    def test_missing(self, tmp_path: Path) -> None:
        code, data = self._run(tmp_path / "none.json", tmp_path / "none.pub")
        assert code == 1 and data["errors"]
