"""What a coding agent uses: the preview, JSON output and the printed guide."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner, Result

from ashline.cli import app
from tests import fakes

runner = CliRunner()
GH, STRIPE = fakes.github(1), fakes.stripe()
GITHUB_API = "https://api.github.com/user"

needs_gitleaks = pytest.mark.skipif(
    shutil.which("gitleaks") is None, reason="gitleaks not installed"
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("ASHLINE_PROVIDER", "ASHLINE_BASE_URL", "ASHLINE_MODEL"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init")
    _git(path, "config", "user.email", "t@example.com")
    _git(path, "config", "user.name", "T")
    _git(path, "remote", "add", "origin", "https://github.com/acme/demo.git")
    return path


@pytest.fixture
def leaky(repo: Path) -> Path:
    (repo / "a.py").write_text(f'x = 1\nk = "{GH}"\n')
    (repo / "b.json").write_text(f'{{"stripe": "{STRIPE}"}}\n')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "x")
    return repo


def _files(tmp_path: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(tmp_path)): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file() and ".git" not in p.parts
    }


def _run(*args: str) -> Result:
    result = runner.invoke(app, list(args))
    assert GH not in result.output and STRIPE not in result.output
    return result


@needs_gitleaks
class TestDryRun:
    def test_shows_the_change_and_writes_nothing(self, leaky: Path, tmp_path: Path) -> None:
        before = _files(tmp_path)
        result = _run("sweep", str(leaky), "--dry-run")
        assert result.exit_code == 0, result.output
        assert '- k = "SEC-001"' in result.output
        assert '+ k = os.environ["GITHUB_TOKEN"]' in result.output
        assert "b.json" in result.output and "Nothing was changed" in result.output
        # No vault entry, receipt or signing key either.
        assert _files(tmp_path) == before

    def test_json(self, leaky: Path, tmp_path: Path) -> None:
        before = _files(tmp_path)
        result = _run("sweep", str(leaky), "--dry-run", "--json")
        data = json.loads(result.stdout)
        assert result.exit_code == 0 and data["dry_run"] is True and data["count"] == 2
        assert [f["file_path"] for f in data["findings"]] == ["a.py", "b.json"]
        assert data["findings"][0]["env_var"] == "GITHUB_TOKEN"
        assert data["findings"][0]["location"] == "working_tree"
        assert '+k = os.environ["GITHUB_TOKEN"]' in data["files"][0]["diff"].splitlines()
        assert len(data["warnings"]) == 1 and "SEC-002" in data["warnings"][0]
        assert data["receipt"] is None and _files(tmp_path) == before

    def test_encoded_copy_beside_the_key_is_not_shown(self, repo: Path) -> None:
        import base64

        encoded = base64.b64encode(GH.encode()).decode()
        (repo / "a.py").write_text(f'k = "{GH}"\nj = "{encoded}"\n')
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "x")
        result = _run("sweep", str(repo), "--dry-run", "--json")
        assert encoded not in result.output
        assert json.loads(result.stdout)["files"][0]["diff"] is None
        assert encoded not in _run("sweep", str(repo), "--dry-run").output


@needs_gitleaks
class TestSweepJson:
    @respx.mock
    def test_result(self, leaky: Path) -> None:
        respx.get(GITHUB_API).mock(return_value=httpx.Response(200))
        respx.get("https://api.stripe.com/v1/balance").mock(return_value=httpx.Response(500))
        result = _run("sweep", str(leaky), "--json", "--verify")
        data = json.loads(result.stdout)
        assert result.exit_code == 1 and data["dry_run"] is False
        github, stripe = data["findings"]
        assert (github["old_key_status"], github["old_http_code"]) == ("live", 200)
        assert github["rewritten"] is True and github["verified"] is False
        assert github["revoke_url"] == "https://github.com/settings/tokens"
        assert stripe["old_key_status"] == "unknown"
        assert data["receipt"] == ".ashline/receipt.json" and data["vault"] == "local"
        # People still see what happens, on stderr.
        assert "Receipt written" in result.stderr

        # Once the keys are revoked, the same command checks them again.
        respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
        again = json.loads(_run("sweep", str(leaky), "--json", "--verify").stdout)["findings"][0]
        assert again["location"] == "git_history" and again["old_key_status"] == "revoked"
        assert again["env_var"] == "GITHUB_TOKEN" and again["verified"] is True

    def test_no_findings(self, repo: Path) -> None:
        result = _run("sweep", str(repo), "--json")
        assert result.exit_code == 0
        assert json.loads(result.stdout) == {"count": 0, "findings": []}

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can write to any file")
    def test_unwritable_file_is_reported(self, leaky: Path) -> None:
        (leaky / "a.py").chmod(0o444)
        data = json.loads(_run("sweep", str(leaky), "--json", "--no-verify").stdout)
        assert [f["rewritten"] for f in data["findings"]] == [False, True]
        assert data["findings"][0]["location"] == "working_tree"

    @pytest.mark.parametrize("args", [["--vault", "nope"], ["--private-key", "/none"]])
    def test_errors(self, leaky: Path, args: list[str]) -> None:
        result = _run("sweep", str(leaky), "--json", *args)
        assert result.exit_code == 2 and set(json.loads(result.stdout)) == {"error"}

    def test_output_goes_back_to_stdout_afterwards(self, leaky: Path) -> None:
        _run("sweep", str(leaky), "--json", "--vault", "nope")
        assert "SEC-001" in _run("scan", str(leaky)).stdout


@needs_gitleaks
class TestAgreement:
    """No key leaves the computer before the user has seen where it goes and agreed."""

    @pytest.mark.parametrize(
        "args", [[], ["--yes"], ["--json"], ["--no-verify"], ["--dry-run", "--verify"]]
    )
    @respx.mock
    def test_nothing_is_sent_without_it(self, leaky: Path, args: list[str]) -> None:
        result = _run("sweep", str(leaky), *args)
        assert result.exit_code == 0, result.output
        assert respx.calls.call_count == 0
        if "--dry-run" not in args:
            text = result.stderr if "--json" in args else result.stdout
            assert "No key was sent to a provider" in text
            assert "Nothing left this computer" in text
        if args == ["--json"]:
            data = json.loads(result.stdout)
            assert data["check"] == {
                "ran": False, "keys": 2, "sends_to": ["api.github.com", "api.stripe.com"],
            }

    @pytest.mark.parametrize(
        ("answer", "sent"),
        [("", []), ("\n\n", []), ("n\nn\n", []), ("y\ny\n", ["api.github.com", "api.stripe.com"]),
         ("y\n\n", ["api.github.com"]), ("n\ny\n", ["api.stripe.com"]),
         # Stopped at the second question, for example with Ctrl+C: nothing is sent at all.
         ("y\n", [])],
    )
    @respx.mock
    def test_question(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch, answer: str, sent: list[str]
    ) -> None:
        monkeypatch.setattr("ashline.cli._can_ask", lambda: True)
        respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
        respx.get("https://api.stripe.com/v1/balance").mock(return_value=httpx.Response(500))
        result = runner.invoke(app, ["sweep", str(leaky)], input=answer)
        asked = result.output.index("Send SEC-001 (github) to api.github.com?")
        for told in ("api.github.com", "api.stripe.com", "never to an Ashline server",
                     "SEC-001 (github) goes to api.github.com",
                     "SEC-002 (stripe) goes to api.stripe.com",
                     "--no-verify skips this check"):
            assert told in result.output[:asked]
        assert [call.request.url.host for call in respx.calls] == sent
        assert ("No key was sent to a provider" in result.output) is not bool(sent)
        if len(sent) == 1:
            held = "SEC-002" if "github" in sent[0] else "SEC-001"
            assert f"Not proven revoked: {held}" in result.output
        assert (leaky / ".ashline" / "receipt.json").is_file()

    @respx.mock
    def test_addresses_are_shown_before_a_check_agreed_in_advance(self, leaky: Path) -> None:
        shown: list[str] = []
        monitor = respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
        respx.get("https://api.stripe.com/v1/balance").mock(return_value=httpx.Response(500))
        result = _run("sweep", str(leaky), "--yes", "--verify")
        shown += [line for line in result.output.splitlines() if "api.github.com" in line]
        assert monitor.called and "Sends 2 keys over HTTPS to api.github.com" in shown[0]
        assert result.output.index(shown[0]) < result.output.index("old_key=")

    @respx.mock
    def test_key_that_cannot_be_checked_is_named_before_the_question(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("ashline.cli._can_ask", lambda: True)
        _git(leaky, "remote", "set-url", "origin", "https://git.example.com/acme/demo.git")
        result = runner.invoke(app, ["sweep", str(leaky)], input="n\n")
        told = "SEC-001: not sent, Ashline cannot tell who issued this key"
        assert told in result.output[: result.output.index("Send SEC-002 (stripe) to")]
        assert respx.calls.call_count == 0

    def test_vault_or_model_is_never_called_offline(
        self, leaky: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ASHLINE_MODEL", "m")
        with respx.mock:
            respx.post("http://localhost:1/v1/chat/completions").mock(
                return_value=httpx.Response(500)
            )
            result = _run(
                "sweep", str(leaky), "--no-verify", "--base-url", "http://localhost:1/v1"
            )
        assert "No key was sent to a provider" in result.output
        assert "Nothing left this computer" not in result.output

    def test_help_and_guide_say_it(self) -> None:
        shown = runner.invoke(app, ["sweep", "--help"], env={"COLUMNS": "400", "NO_COLOR": "1"})
        # Rich draws a box around the options, and its borders cut through a wrapped sentence.
        text = " ".join(re.sub(r"\x1b\[[0-9;]*m|│", "", shown.output).split())
        for told in ("over HTTPS", "api.github.com", "never to an Ashline server",
                     "--no-verify sends no key"):
            assert told in text
        guide = " ".join(runner.invoke(app, ["agent"]).stdout.split())
        for told in ("over HTTPS", "never to an Ashline server", "Only if they say yes",
                     "--verify unless the user agreed"):
            assert told in guide


def test_guide_names_only_commands_that_exist() -> None:
    result = runner.invoke(app, ["agent"])
    assert result.exit_code == 0
    guide = result.stdout
    for rule in ("Never", ".env", "git history", "revoke"):
        assert rule in guide
    commands = [line.strip() for line in guide.splitlines() if line.startswith("    ashline ")]
    assert len(commands) >= 4
    for command in commands:
        name, *options = command.split()[1:]
        shown = runner.invoke(app, [name, "--help"], env={"COLUMNS": "200", "NO_COLOR": "1"})
        assert shown.exit_code == 0, command
        # On GitHub the help text has style codes inside option names.
        text = re.sub(r"\x1b\[[0-9;]*m", "", shown.output)
        for option in options:
            assert not option.startswith("--") or option in text, command


def test_plain_ashline_prints_the_guide_to_a_program() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert result.stdout == runner.invoke(app, ["agent"]).stdout


def test_plain_ashline_prints_help_to_a_person(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ashline.cli._in_terminal", lambda: True)
    result = runner.invoke(app, [], env={"COLUMNS": "200", "NO_COLOR": "1"})
    assert result.exit_code == 0
    assert "Usage" in result.stdout and "# Fixing leaked keys" not in result.stdout
    # Some agents run commands in a terminal too.
    assert "Coding agents: run 'ashline agent' first" in result.stdout
