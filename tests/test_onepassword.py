"""1Password, with a fake op: Environments, regular vaults, failures, and staying opt-in."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from ashline.cli import app
from ashline.engine import SweepError, assign_env_vars, entry_names, onepassword_target
from ashline.scanner import Finding
from ashline.ui import Session
from ashline.vaults import onepassword
from ashline.vaults.base import VaultAdapter
from ashline.vaults.local import LocalVault
from ashline.vaults.onepassword import (
    OnePasswordEnvironment,
    OnePasswordError,
    OnePasswordTarget,
    OnePasswordVault,
    SignedOutError,
)
from tests import fakes
from tests.fake_op import FakeOp

GH = fakes.github(1)
VALUE = 's3cr3t"value\nline 2'
needs_gitleaks = pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs gitleaks")


@pytest.fixture
def op(monkeypatch: pytest.MonkeyPatch) -> FakeOp:
    fake = FakeOp()
    monkeypatch.setattr(onepassword, "_run_op", fake)
    return fake


def _never_in_arguments(op: FakeOp, value: str) -> None:
    assert not [arg for call in op.calls for arg in call if value in arg]


class TestEnvironment:
    def test_is_an_adapter_with_the_same_name(self) -> None:
        for vault in (OnePasswordEnvironment(), OnePasswordVault()):
            assert isinstance(vault, VaultAdapter) and vault.name == "1password"

    def test_created_on_the_first_put_only(self, op: FakeOp) -> None:
        vault = OnePasswordEnvironment()
        vault.check_ready()
        assert vault.exists("K") is False and vault.get("K") is None
        assert vault.run_command is None
        assert not op.ran("environment", "create")
        vault.put("K", VALUE)
        vault.put("L", "other")
        assert len(op.ran("environment", "create")) == 1
        assert op.secrets("ashline") == {"K": VALUE, "L": "other"}
        assert vault.exists("K") is True and vault.get("K") == VALUE

    def test_value_goes_over_stdin(self, op: FakeOp) -> None:
        OnePasswordEnvironment().put("K", VALUE)
        assert json.loads(op.stdins[-1] or b"") == {"value": VALUE, "concealed": True}
        _never_in_arguments(op, "s3cr3t")

    def test_existing_environment_by_name_or_id(self, op: FakeOp) -> None:
        op.add_environment("other")
        wanted = op.add_environment("Staging")
        for choice in ("Staging", wanted):
            vault = OnePasswordEnvironment(choice)
            assert vault.exists("K") is False
            assert vault.run_command == f"op run --environment {wanted} -- <your command>"
        assert not op.ran("environment", "create")

    def test_shared_name_asks_for_the_id(self, op: FakeOp) -> None:
        ids = [op.add_environment("ashline"), op.add_environment("ashline")]
        for call in (OnePasswordEnvironment().exists, OnePasswordEnvironment().get):
            with pytest.raises(OnePasswordError, match="More than one") as info:
                call("K")
            assert "--op-env" in str(info.value) and all(i in str(info.value) for i in ids)
        with pytest.raises(OnePasswordError, match="More than one"):
            OnePasswordEnvironment().put("K", VALUE)
        assert OnePasswordEnvironment(ids[1]).exists("K") is False

    def test_unknown_id_is_not_created(self, op: FakeOp) -> None:
        with pytest.raises(OnePasswordError, match="No 1Password Environment has the ID"):
            OnePasswordEnvironment("a1" * 13).put("K", VALUE)
        assert op.environments == {}

    def test_empty_list_as_no_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            onepassword, "_run_op", lambda args, stdin=None: subprocess.CompletedProcess(args, 0)
        )
        assert OnePasswordEnvironment().exists("K") is False

    def test_old_op_version(self, op: FakeOp) -> None:
        op.failures["environment"] = 'unknown command "environment" for "op"'
        with pytest.raises(OnePasswordError, match="2.42 or newer"):
            OnePasswordEnvironment().exists("K")

    def test_never_uses_environment_read(self, op: FakeOp) -> None:
        vault = OnePasswordEnvironment()
        vault.put("K", VALUE)
        vault.get("K")
        assert not op.ran("environment", "read")


class TestRegularVault:
    def test_store_and_read(self, op: FakeOp) -> None:
        op.__init__(vaults=["ashline", "Team Keys"])  # type: ignore[misc]
        vault = OnePasswordVault("Team Keys")
        assert vault.exists("K") is False and vault.get("K") is None
        vault.put("K", VALUE)
        assert vault.exists("K") is True and vault.get("K") == VALUE
        template = json.loads(op.stdins[op.calls.index(op.ran("item", "create")[0])] or b"")
        assert template["title"] == "K" and template["category"] == "PASSWORD"
        _never_in_arguments(op, "s3cr3t")
        assert not op.ran("environment")
        assert OnePasswordVault().exists("K") is False

    def test_item_without_a_password(self, op: FakeOp) -> None:
        op.__init__(vaults=["ashline"])  # type: ignore[misc]
        next(iter(op.vaults.values()))["items"]["i1"] = {"title": "K", "fields": [{"id": "note"}]}
        assert OnePasswordVault().exists("K") is True and OnePasswordVault().get("K") is None

    def test_two_items_with_one_title(self, op: FakeOp) -> None:
        op.__init__(vaults=["ashline"])  # type: ignore[misc]
        OnePasswordVault().put("K", "1")
        OnePasswordVault().put("K", "2")
        with pytest.raises(OnePasswordError, match="More than one item"):
            OnePasswordVault().exists("K")

    def test_missing_vault(self, op: FakeOp) -> None:
        for call in (OnePasswordVault("nope").exists, OnePasswordVault("nope").get):
            with pytest.raises(OnePasswordError, match="Cannot open the 1Password vault nope"):
                call("K")
        with pytest.raises(OnePasswordError, match="--op-vault"):
            OnePasswordVault("nope").put("K", VALUE)


@pytest.fixture(params=[OnePasswordEnvironment, OnePasswordVault])
def vault(request: pytest.FixtureRequest) -> Any:
    return request.param()


class TestFailures:
    def test_signed_out(self, op: FakeOp, vault: Any) -> None:
        op.signed_in = False
        for call in (vault.exists, vault.get, lambda key: vault.put(key, VALUE)):
            with pytest.raises(SignedOutError, match="op signin"):
                call("K")
        # Nothing but the sign-in check ran.
        assert op.calls == [["whoami"]] * 3

    def test_signed_out_later(self, op: FakeOp, vault: Any) -> None:
        op.__init__(["ashline"], ["ashline"])  # type: ignore[misc]
        assert vault.exists("K") is False
        op.signed_in = False
        for call in (vault.exists, vault.get):
            with pytest.raises(OnePasswordError, match="not signed in"):
                call("K")

    def test_read_failure_is_not_absence(self, op: FakeOp, vault: Any) -> None:
        op.__init__(["ashline"], ["ashline"])  # type: ignore[misc]
        vault.put("K", VALUE)
        op.failures = {"environment secret get": "network down", "item get": "network down"}
        with pytest.raises(OnePasswordError, match="network down"):
            vault.get("K")

    def test_put_failure_is_redacted(self, op: FakeOp, vault: Any) -> None:
        op.__init__(["ashline"], ["ashline"])  # type: ignore[misc]
        echo = f"bad: {VALUE} {json.dumps(VALUE)}"
        op.failures = {"environment secret create": echo, "item create": echo}
        with pytest.raises(OnePasswordError, match="create failed for key 'K'") as info:
            vault.put("K", VALUE)
        assert "s3cr3t" not in str(info.value) and "***" in str(info.value)

    def test_unreadable_answer_is_not_quoted(
        self, monkeypatch: pytest.MonkeyPatch, vault: Any
    ) -> None:
        def run(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(args, 0, b"s3cr3t not json", b"")

        monkeypatch.setattr(onepassword, "_run_op", run)
        with pytest.raises(OnePasswordError, match="cannot read") as info:
            vault.exists("K")
        assert "s3cr3t" not in str(info.value) and info.value.__context__ is None

    def test_timeout(self, monkeypatch: pytest.MonkeyPatch, vault: Any) -> None:
        limits: list[float] = []

        def run(cmd: list[str], **kwargs: Any) -> None:
            assert cmd[0] == "op"
            limits.append(kwargs["timeout"])
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], output=b"s3cr3t")

        monkeypatch.setattr(subprocess, "run", run)
        with pytest.raises(OnePasswordError, match="did not answer within 30 seconds") as info:
            vault.exists("K")
        # The original error holds the output of op.
        assert info.value.__context__ is None and limits == [30.0]

    def test_missing_cli(self, monkeypatch: pytest.MonkeyPatch, vault: Any) -> None:
        def missing(cmd: list[str], **kwargs: Any) -> None:
            raise FileNotFoundError("op")

        monkeypatch.setattr(subprocess, "run", missing)
        with pytest.raises(OnePasswordError, match="not found on PATH"):
            vault.exists("K")


class TestTarget:
    def test_defaults(self) -> None:
        assert onepassword_target("local") == onepassword_target("1password")
        assert isinstance(OnePasswordTarget().open(), OnePasswordEnvironment)
        assert OnePasswordTarget().flags() == []

    def test_choices(self) -> None:
        env = onepassword_target("1password", op_env="Staging")
        assert env.flags() == ["--op-env", "Staging"]
        regular = onepassword_target("1password", op_vault="ashline")
        assert isinstance(regular.open(), OnePasswordVault)
        assert regular.flags() == ["--op-vault", "ashline"]

    @pytest.mark.parametrize(
        ("args", "problem"),
        [
            (("1password", "a", "b"), "not both"),
            (("local", "a", None), "--op-env only works with --vault 1password"),
            (("aws", None, "b"), "--op-vault only works with --vault 1password"),
            (("1password", "-", None), "--op-env needs a name"),
            (("1password", None, ""), "--op-vault needs a name"),
        ],
    )
    def test_refused(self, args: Any, problem: str) -> None:
        with pytest.raises(SweepError, match=problem):
            onepassword_target(*args)

    @pytest.mark.parametrize("command", ["sweep", "ui"])
    @pytest.mark.parametrize(
        "flags",
        [["--op-env", "a"], ["--op-vault", "a"],
         ["--vault", "1password", "--op-env", "a", "--op-vault", "b"]],
    )
    def test_refused_before_a_scan(
        self, command: str, flags: list[str], op: FakeOp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_scan(*_args: Any) -> None:
            raise AssertionError("scanned")

        monkeypatch.setattr("ashline.engine.Scan.__init__", no_scan)
        result = CliRunner().invoke(app, [command, ".", *flags])
        assert result.exit_code == 2 and "--op-" in result.output
        assert op.calls == []


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    path = tmp_path / "repo"
    path.mkdir()
    (path / "a.py").write_text(f'k = "{GH}"\n')
    for args in (["init"], ["add", "-A"],
                 ["-c", "user.name=T", "-c", "user.email=t@e.c", "commit", "-m", "x"]):
        subprocess.run(["git", "-C", str(path), *args], capture_output=True, check=True)
    return path


def _sweep(repo: Path, *args: str) -> Result:
    command = ["sweep", str(repo), "--no-llm", "--no-verify", "--yes", *args]
    result = CliRunner().invoke(app, command)
    assert GH not in result.output
    return result


def test_name_taken_by_another_value(op: FakeOp, tmp_path: Path) -> None:
    op.add_environment("ashline")
    op.secrets("ashline")["GITHUB_TOKEN"] = "unrelated"
    finding = Finding(
        handle="SEC-001", provider="github", file_path="a.py", line=1, fingerprint="f" * 64,
        raw_value=GH,
    )
    names = entry_names(tmp_path, "1password")
    found = assign_env_vars([finding], {}, {"SEC-001"}, OnePasswordEnvironment(), names)
    assert found == {"SEC-001": "GITHUB_TOKEN_2"}


@needs_gitleaks
class TestSweep:
    def test_default_is_local_and_never_runs_op(self, repo: Path, op: FakeOp) -> None:
        result = _sweep(repo)
        assert result.exit_code == 0, result.output
        assert LocalVault(repo / ".env").get("GITHUB_TOKEN") == GH
        assert op.calls == [] and "op run" not in result.output

    def test_stores_in_an_environment(self, repo: Path, op: FakeOp) -> None:
        result = _sweep(repo, "--vault", "1password")
        assert result.exit_code == 0, result.output
        assert op.secrets("ashline") == {"GITHUB_TOKEN": GH}
        assert GH not in (repo / "a.py").read_text() and not (repo / ".env").exists()
        env_id = next(iter(op.environments))
        assert f"Run your app with: op run --environment {env_id} -- <your" in result.output
        receipt = json.loads((repo / ".ashline" / "receipt.json").read_text())
        assert receipt["findings"][0]["vault"] == "1password"
        _never_in_arguments(op, GH)

    def test_chosen_environment_and_json(self, repo: Path, op: FakeOp) -> None:
        chosen = op.add_environment("Staging")
        result = _sweep(repo, "--vault", "1password", "--op-env", "Staging", "--json")
        data = json.loads(result.stdout)
        assert data["run_command"] == f"op run --environment {chosen} -- <your command>"
        assert op.secrets("Staging") == {"GITHUB_TOKEN": GH} and len(op.environments) == 1

    def test_regular_vault(self, repo: Path, op: FakeOp) -> None:
        op.__init__(vaults=["Keys"])  # type: ignore[misc]
        result = _sweep(repo, "--vault", "1password", "--op-vault", "Keys")
        assert result.exit_code == 0, result.output
        assert OnePasswordVault("Keys").get("GITHUB_TOKEN") == GH
        assert "op run" not in result.output and op.environments == {}

    def test_dry_run_creates_nothing(self, repo: Path, op: FakeOp) -> None:
        result = _sweep(repo, "--vault", "1password", "--dry-run")
        assert result.exit_code == 0, result.output
        assert op.environments == {} and "op run" not in result.output

    @pytest.mark.parametrize("problem", ["signed out", "vault"])
    def test_failure_changes_nothing(self, repo: Path, op: FakeOp, problem: str) -> None:
        op.signed_in = problem != "signed out"
        flags = ["--op-vault", "nope"] if problem == "vault" else []
        result = _sweep(repo, "--vault", "1password", *flags)
        output = " ".join(result.output.split())
        assert result.exit_code == 2 and "Nothing in the repository was changed." in output
        assert ("op signin" if problem == "signed out" else "vault nope") in output
        assert GH in (repo / "a.py").read_text() and not (repo / ".ashline").exists()


@needs_gitleaks
class TestPage:
    @staticmethod
    def _note(state: dict[str, Any]) -> str:
        return next(str(v["note"]) for v in state["vaults"] if v["id"] == "1password")

    @pytest.fixture(autouse=True)
    def installed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("ashline.ui.shutil.which", lambda name: name)

    def test_default_never_runs_op(self, repo: Path, op: FakeOp) -> None:
        session = Session(str(repo))
        state = session.state()
        assert state["vault"] == state["default_vault"] == "local"
        plan = session.preview({})["preview"]["plan_id"]
        assert session.apply({"plan_id": plan})["preview"]["run_command"] is None
        assert session.check_vault({}) == {"vaults": state["vaults"], "problem": None}
        assert op.calls == []

    def test_state_never_runs_op(self, repo: Path, op: FakeOp) -> None:
        assert self._note(Session(str(repo), vault="1password").state()) == ""
        assert op.calls == []

    def test_sign_in_check(self, repo: Path, op: FakeOp) -> None:
        session = Session(str(repo))
        op.signed_in = False
        reply = session.check_vault({"vault": "1password"})
        assert "op signin" in reply["problem"] and self._note(reply) == "not signed in"
        assert self._note(session.state()) == "not signed in"
        op.signed_in = True
        reply = session.check_vault({"vault": "1password"})
        assert reply["problem"] is None and self._note(reply) == ""
        assert op.calls == [["whoami"], ["whoami"]]

    def test_check_that_hangs(
        self, repo: Path, op: FakeOp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def hangs(_args: list[str], _stdin: bytes | None = None) -> None:
            raise OnePasswordError("did not answer")

        monkeypatch.setattr(onepassword, "_run_op", hangs)
        reply = Session(str(repo)).check_vault({"vault": "1password"})
        assert reply["problem"] == "did not answer" and self._note(reply) == "not answering"

    def test_apply_shows_the_next_step(self, repo: Path, op: FakeOp) -> None:
        session = Session(str(repo), "1password", OnePasswordTarget("Staging"))
        view = session.preview({})["preview"]
        assert op.environments == {}
        assert "--vault 1password --op-env Staging" in session.t3_prompt({})["prompt"]
        view = session.apply({"plan_id": view["plan_id"]})["preview"]
        env_id = next(iter(op.environments))
        assert view["run_command"] == f"op run --environment {env_id} -- <your command>"
        assert op.secrets("Staging") == {"GITHUB_TOKEN": GH}

    def test_regular_vault(self, repo: Path, op: FakeOp) -> None:
        op.__init__(vaults=["Team Keys"])  # type: ignore[misc]
        session = Session(str(repo), "1password", OnePasswordTarget(vault="Team Keys"))
        plan = session.preview({})["preview"]["plan_id"]
        assert "--op-vault 'Team Keys'" in session.t3_prompt({})["prompt"]
        assert session.apply({"plan_id": plan})["preview"]["run_command"] is None
        assert OnePasswordVault("Team Keys").get("GITHUB_TOKEN") == GH


@needs_gitleaks
def test_sign_in_check_needs_the_token(repo: Path, op: FakeOp) -> None:
    import http.client
    import threading

    from ashline.ui import UIServer

    server = UIServer(Session(str(repo)), 0)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        for headers, status in (({}, 403), ({"X-Ashline-Token": server.session.token}, 200)):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            connection.request("GET", "/api/vault?vault=1password", headers=headers)
            assert connection.getresponse().status == status
            connection.close()
            assert len(op.calls) == (status == 200)
    finally:
        server.shutdown()
        server.server_close()
