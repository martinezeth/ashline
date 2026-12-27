from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest


class TestLocalVault:
    def test_put_creates_env_file(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        vault = LocalVault(env_path=env_path)
        vault.put("MY_KEY", "my_value")
        assert env_path.exists()
        assert "MY_KEY=my_value" in env_path.read_text()

    def test_put_updates_existing_key(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        env_path.write_text("MY_KEY=old_value\nOTHER=keep\n")
        vault = LocalVault(env_path=env_path)
        vault.put("MY_KEY", "new_value")
        content = env_path.read_text()
        assert "MY_KEY=new_value" in content
        assert "MY_KEY=old_value" not in content
        assert "OTHER=keep" in content

    def test_put_appends_new_key(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        env_path.write_text("EXISTING=val\n")
        vault = LocalVault(env_path=env_path)
        vault.put("NEW_KEY", "new_val")
        content = env_path.read_text()
        assert "EXISTING=val" in content
        assert "NEW_KEY=new_val" in content

    def test_put_creates_gitignore_if_missing(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        gitignore = tmp_path / ".gitignore"
        assert not gitignore.exists()
        vault = LocalVault(env_path=env_path)
        vault.put("KEY", "val")
        assert gitignore.exists()
        assert ".env" in gitignore.read_text()

    def test_put_appends_to_existing_gitignore(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        gitignore = tmp_path / ".gitignore"
        gitignore.write_text("node_modules/\n")
        vault = LocalVault(env_path=env_path)
        vault.put("KEY", "val")
        content = gitignore.read_text()
        assert "node_modules/" in content
        assert ".env" in content

    def test_put_does_not_duplicate_gitignore_entry(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        gitignore = tmp_path / ".gitignore"
        gitignore.write_text(".env\n")
        vault = LocalVault(env_path=env_path)
        vault.put("KEY", "val")
        assert gitignore.read_text().count(".env") == 1

    def test_gitignore_written_before_env(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        gitignore = tmp_path / ".gitignore"
        vault = LocalVault(env_path=env_path)
        vault.put("SECRET", "s3cr3t")
        assert gitignore.exists()
        assert ".env" in gitignore.read_text()
        assert env_path.exists()

    def test_exists_true(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        env_path.write_text("MY_KEY=val\n")
        vault = LocalVault(env_path=env_path)
        assert vault.exists("MY_KEY") is True

    def test_exists_false(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env_path = tmp_path / ".env"
        vault = LocalVault(env_path=env_path)
        assert vault.exists("MISSING") is False


class TestOnePasswordVault:
    def test_put_pipes_via_stdin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        calls: list[dict[str, Any]] = []

        def mock_run(
            cmd: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            calls.append({"cmd": cmd, "kwargs": kwargs})
            return subprocess.CompletedProcess(cmd, returncode=0)

        monkeypatch.setattr(subprocess, "run", mock_run)
        vault = OnePasswordVault()
        vault.put("MY_SECRET", "super_secret_value")

        assert len(calls) == 1
        call = calls[0]
        assert "op" in call["cmd"][0]
        assert "item" in call["cmd"]
        assert "create" in call["cmd"]
        template = json.loads(call["kwargs"]["input"])
        assert template["title"] == "MY_SECRET"
        assert template["fields"][0]["value"] == "super_secret_value"
        assert call["cmd"][3] == "-"
        for arg in call["cmd"]:
            assert "super_secret_value" not in arg

    def test_put_raises_on_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        def mock_run(
            cmd: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(cmd, returncode=1, stderr=b"auth failed")

        monkeypatch.setattr(subprocess, "run", mock_run)
        vault = OnePasswordVault()
        with pytest.raises(RuntimeError, match="op item create failed"):
            vault.put("KEY", "val")

    def test_exists_returns_true(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        def mock_run(
            cmd: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(cmd, returncode=0)

        monkeypatch.setattr(subprocess, "run", mock_run)
        vault = OnePasswordVault()
        assert vault.exists("KEY") is True

    def test_exists_returns_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        def mock_run(
            cmd: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(cmd, returncode=1)

        monkeypatch.setattr(subprocess, "run", mock_run)
        vault = OnePasswordVault()
        assert vault.exists("KEY") is False


class TestAWSVault:
    def _mock_boto3(self, monkeypatch: pytest.MonkeyPatch) -> MagicMock:
        mock_client = MagicMock()
        mock_boto3 = MagicMock()
        mock_boto3.client.return_value = mock_client
        monkeypatch.setitem(__import__("sys").modules, "boto3", mock_boto3)
        return mock_client

    def test_put_creates_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)
        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        vault._client = mock_client
        vault.put("MY_KEY", "secret_val")
        mock_client.create_secret.assert_called_once_with(
            Name="MY_KEY", SecretString="secret_val"
        )

    @staticmethod
    def _error(code: str) -> Exception:
        """Like botocore's ClientError, which carries the code in a response dict."""
        error = Exception(f"An error occurred ({code})")
        error.response = {"Error": {"Code": code}}  # type: ignore[attr-defined]
        return error

    def test_put_never_replaces_a_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)
        mock_client.create_secret.side_effect = self._error("ResourceExistsException")
        from ashline.vaults.aws import AWSVault

        with pytest.raises(RuntimeError, match="ResourceExistsException"):
            AWSVault().put("MY_KEY", "new_val")
        mock_client.put_secret_value.assert_not_called()

    def test_exists_true(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)
        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        vault._client = mock_client
        assert vault.exists("KEY") is True
        mock_client.describe_secret.assert_called_once_with(SecretId="KEY")

    def test_only_not_found_means_absent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)
        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        missing = self._error("ResourceNotFoundException")
        mock_client.describe_secret.side_effect = missing
        mock_client.get_secret_value.side_effect = missing
        assert vault.exists("MISSING") is False
        assert vault.get("MISSING") is None

        for error in (self._error("AccessDeniedException"), ConnectionError("no route")):
            mock_client.describe_secret.side_effect = error
            mock_client.get_secret_value.side_effect = error
            with pytest.raises(RuntimeError, match="AWS Secrets Manager error for key 'K'"):
                vault.exists("K")
            with pytest.raises(RuntimeError, match="AWS Secrets Manager error for key 'K'"):
                vault.get("K")

    def test_import_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import builtins

        real_import = builtins.__import__

        def mock_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "boto3":
                raise ImportError("No module named 'boto3'")
            return real_import(name, *args, **kwargs)

        from ashline.vaults.aws import AWSVault

        monkeypatch.setattr(builtins, "__import__", mock_import)

        with pytest.raises(RuntimeError, match="boto3 is required"):
            AWSVault()


class TestVaultSecretIsolation:
    def test_aws_errors_are_redacted_and_unchained(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = MagicMock()

        class Exists(Exception):
            pass

        client.exceptions.ResourceExistsException = Exists
        client.create_secret.side_effect = Exists()
        client.put_secret_value.side_effect = ValueError("bad value s3cr3t-value")
        fake_boto3 = MagicMock()
        fake_boto3.client.return_value = client
        monkeypatch.setitem(__import__("sys").modules, "boto3", fake_boto3)
        from ashline.vaults.aws import AWSVault

        with pytest.raises(RuntimeError) as info:
            AWSVault().put("K", "s3cr3t-value")
        assert "s3cr3t-value" not in str(info.value)
        assert info.value.__context__ is None and info.value.__cause__ is None

    def test_onepassword_stderr_is_redacted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        value = 'a"secret'
        stderr = json.dumps({"value": value}).encode() + value.encode()
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=stderr),
        )
        with pytest.raises(RuntimeError) as info:
            OnePasswordVault().put("K", value)
        assert "secret" not in str(info.value)

    def test_onepassword_missing_cli(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        def missing(cmd: list[str], **kwargs: Any) -> None:
            raise FileNotFoundError("op")

        monkeypatch.setattr(subprocess, "run", missing)
        with pytest.raises(RuntimeError, match="not found on PATH"):
            OnePasswordVault().exists("K")


class TestLocalVaultValues:
    @pytest.mark.parametrize(
        "value", ["-----BEGIN KEY-----\nab\\c\n-----END KEY-----", "a b#c", "it's", 'q"$x', "a=b"]
    )
    def test_round_trip(self, tmp_path: Path, value: str) -> None:
        from ashline.vaults.local import LocalVault

        vault = LocalVault(env_path=tmp_path / ".env")
        vault.put("FIRST", "1")
        vault.put("K", value)
        vault.put("LAST", "2")
        assert vault.get("K") == value
        assert (vault.get("FIRST"), vault.get("LAST")) == ("1", "2")
        assert vault.find_key(value) == "K"

    def test_reads_values_as_people_write_them(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env = tmp_path / ".env"
        env.write_text("export A=\"new\"\nB = 'x'\nC=plain # note\n")
        vault = LocalVault(env_path=env)
        assert [vault.get(k) for k in "ABC"] == ["new", "x", "plain"]

    def test_new_file_is_owner_only(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        LocalVault(env_path=tmp_path / ".env").put("K", "v")
        assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600


VALUE = "s3cr3t-value"


def _git(repo: Path, *args: str) -> str:
    command = ["git", "-C", str(repo), "-c", "user.name=T", "-c", "user.email=t@e.c", *args]
    return subprocess.run(command, capture_output=True, check=True, text=True).stdout


class TestLocalVaultAndGit:
    """The local vault never writes into a file that git tracks or that it cannot vouch for."""

    @pytest.fixture
    def repo(self, tmp_path: Path) -> Path:
        path = tmp_path / "repo"
        path.mkdir()
        _git(path, "init")
        return path

    def _track(self, repo: Path, name: str = ".env", commit: bool = True) -> Path:
        path = repo / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("PORT=8080\n")
        _git(repo, "add", "-f", name)
        if commit:
            _git(repo, "commit", "-m", "x")
        return path

    def _refused(self, env: Path) -> str:
        from ashline.vaults.local import LocalVault, VaultFileError

        gitignore = env.parent / ".gitignore"
        before = gitignore.read_bytes() if gitignore.exists() else None
        with pytest.raises(VaultFileError) as info:
            LocalVault(env_path=env).put("K", VALUE)
        assert VALUE not in str(info.value)
        assert (gitignore.read_bytes() if gitignore.exists() else None) == before
        return str(info.value)

    @pytest.mark.parametrize("commit", [True, False])
    def test_tracked_or_staged(self, repo: Path, commit: bool) -> None:
        env = self._track(repo, commit=commit)
        assert '"git rm --cached .env"' in self._refused(env)
        assert env.read_text() == "PORT=8080\n"

    def test_deleted_from_the_working_tree_only(self, repo: Path) -> None:
        env = self._track(repo)
        env.unlink()
        assert "tracked by git" in self._refused(env)
        assert not env.exists()

    def test_tracked_and_ignored(self, repo: Path) -> None:
        env = self._track(repo)
        (repo / ".gitignore").write_text(".env\n")
        assert "tracked by git" in self._refused(env)
        assert env.read_text() == "PORT=8080\n"

    @pytest.mark.parametrize(
        ("name", "shown"),
        [
            ("config/secrets.env", "config/secrets.env"),
            ("my vault.env", "'my vault.env'"),
            ("[a]*.env", "'[a]*.env'"),
            ("caf\u00e9.env", "'caf\u00e9.env'"),
        ],
    )
    def test_tracked_custom_path(self, repo: Path, name: str, shown: str) -> None:
        env = self._track(repo, name)
        assert f'"git rm --cached {shown}"' in self._refused(env)
        assert env.read_text() == "PORT=8080\n"

    def test_name_is_not_a_pattern(self, repo: Path) -> None:
        from ashline.vaults.local import LocalVault

        self._track(repo, "a.env")
        assert LocalVault(env_path=repo / "*.env").tracked() is False

    def test_merge_conflict_names_the_file_once(self, repo: Path) -> None:
        env = self._track(repo)
        blob = _git(repo, "rev-parse", "HEAD:.env").strip()
        entries = "".join(f"100644 {blob} {stage}\t.env\n" for stage in (1, 2, 3))
        _git(repo, "rm", "--cached", ".env")
        subprocess.run(
            ["git", "-C", str(repo), "update-index", "--index-info"],
            input=entries, text=True, check=True,
        )
        assert self._refused(env).startswith(".env is tracked by git, ")

    def test_untracked(self, repo: Path) -> None:
        from ashline.vaults.local import LocalVault

        env = repo / ".env"
        env.write_text("PORT=8080\n")
        env.chmod(0o644)
        LocalVault(env_path=env).put("K", VALUE)
        assert env.read_text() == f"PORT=8080\nK={VALUE}\n"
        assert env.stat().st_mode & 0o777 == 0o600
        assert (repo / ".gitignore").read_text() == ".env\n"
        _git(repo, "add", "-A")
        assert _git(repo, "ls-files").split() == [".gitignore"]

    def test_untracked_custom_name(self, repo: Path) -> None:
        from ashline.vaults.local import LocalVault

        (repo / "config").mkdir()
        LocalVault(env_path=repo / "config" / "secrets.env").put("K", VALUE)
        assert (repo / "config" / ".gitignore").read_text() == "secrets.env\n"
        _git(repo, "add", "-A")
        assert _git(repo, "ls-files").split() == ["config/.gitignore"]

    @pytest.mark.parametrize("rules", [".env\n!.env\n", ".env\n!.env*\n", "!.env\n"])
    def test_later_gitignore_rule_does_not_expose_the_vault(self, repo: Path, rules: str) -> None:
        from ashline.vaults.local import LocalVault

        (repo / ".gitignore").write_text(rules)
        vault = LocalVault(env_path=repo / ".env")
        vault.put("K", VALUE)
        vault.put("L", VALUE)
        assert (repo / ".gitignore").read_text() == rules + ".env\n"
        _git(repo, "add", "-A")
        assert _git(repo, "ls-files").split() == [".gitignore"]

    def test_put_works_after_untracking(self, repo: Path) -> None:
        from ashline.vaults.local import LocalVault

        env = self._track(repo)
        _git(repo, "rm", "--cached", ".env")
        LocalVault(env_path=env).put("K", VALUE)
        assert env.read_text() == f"PORT=8080\nK={VALUE}\n"

    @pytest.mark.parametrize("target", ["tracked", "outside", "dangling"])
    def test_symlink(self, repo: Path, tmp_path: Path, target: str) -> None:
        paths = {"tracked": repo / "real.env", "outside": tmp_path / "x", "dangling": repo / "no"}
        self._track(repo, "real.env")
        paths["outside"].write_text("PORT=8080\n")
        (repo / ".env").symlink_to(paths[target])
        assert "symbolic link" in self._refused(repo / ".env")
        if target == "dangling":
            assert not paths[target].exists()
        else:
            assert paths[target].read_text() == "PORT=8080\n"

    def test_symlink_created_after_the_check(
        self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from ashline.vaults.local import LocalVault

        (tmp_path / "x").write_text("PORT=8080\n")
        (repo / ".env").symlink_to(tmp_path / "x")
        monkeypatch.setattr(LocalVault, "check_writable", lambda self: None)
        LocalVault(env_path=repo / ".env").put("K", VALUE)
        # The link is replaced, so nothing is written to the file it points to.
        assert (tmp_path / "x").read_text() == "PORT=8080\n"
        assert not (repo / ".env").is_symlink()

    def test_directory(self, repo: Path) -> None:
        from ashline.vaults.local import LocalVault

        (repo / ".env").mkdir()
        assert "not a regular file" in self._refused(repo / ".env")
        assert LocalVault(env_path=repo / ".env").find_key(VALUE) is None

    def test_filesystem_without_modes(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.local import LocalVault

        def refuse(*args: Any, **kwargs: Any) -> None:
            raise PermissionError

        monkeypatch.setattr("ashline.vaults.local.os.chmod", refuse)
        (repo / ".env").write_text("PORT=8080\n")
        LocalVault(env_path=repo / ".env").put("K", VALUE)
        assert (repo / ".env").read_text() == f"PORT=8080\nK={VALUE}\n"

    def test_outside_a_repository(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        vault = LocalVault(env_path=tmp_path / ".env")
        assert vault.tracked() is False
        vault.put("K", VALUE)
        assert vault.get("K") == VALUE

    def test_broken_worktree_link_is_not_taken_for_no_repository(self, tmp_path: Path) -> None:
        (tmp_path / ".git").write_text("gitdir: /nonexistent/worktree\n")
        assert "Cannot tell" in self._refused(tmp_path / ".env")
        assert not (tmp_path / ".env").exists()

    def test_git_missing(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def missing(*args: Any, **kwargs: Any) -> None:
            raise FileNotFoundError("git")

        monkeypatch.setattr(subprocess, "run", missing)
        assert "Cannot tell whether .env" in self._refused(repo / ".env")
        assert not (repo / ".env").exists()

    def test_git_failure(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def broken(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 128, "", f"fatal: dubious ownership {VALUE}")

        monkeypatch.setattr(subprocess, "run", broken)
        message = self._refused(repo / ".env")
        assert "git exit code 128" in message and "dubious" not in message

    def test_tracked(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from ashline.vaults.local import LocalVault

        vault = LocalVault(env_path=repo / ".env")
        assert vault.tracked() is False
        self._track(repo)
        assert vault.tracked() is True

        def missing(*args: Any, **kwargs: Any) -> None:
            raise FileNotFoundError("git")

        monkeypatch.setattr(subprocess, "run", missing)
        assert vault.tracked() is True


class TestLocalVaultKeepsTheFile:
    def test_other_bytes_are_untouched(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault

        env = tmp_path / ".env"
        env.write_bytes(b"A=caf\xe9\r\nB=\"x\x0cy\"\r\nK=old\r\n")
        (tmp_path / ".gitignore").write_bytes(b"a\r\nb")
        vault = LocalVault(env_path=env)
        vault.put("K", "new")
        vault.put("N", "1")
        assert env.read_bytes() == b"A=caf\xe9\r\nB=\"x\x0cy\"\r\nK=new\r\nN=1\r\n"
        assert (tmp_path / ".gitignore").read_bytes() == b"a\r\nb\r\n.env\r\n"
        assert vault.get("N") == "1"

    def test_full_disk_loses_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from ashline.vaults.local import LocalVault

        env = tmp_path / ".env"
        env.write_text("A=1\n")

        def full(fd: int) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("ashline.vaults.local.os.fsync", full)
        with pytest.raises(OSError):
            LocalVault(env_path=env).put("K", "v")
        assert env.read_text() == "A=1\n"
        assert sorted(p.name for p in tmp_path.iterdir()) == [".env", ".gitignore"]

    def test_tracked_file_in_other_case(self, tmp_path: Path) -> None:
        from ashline.vaults.local import LocalVault, VaultFileError

        (tmp_path / ".ENV").write_text("A=1\n")
        if not (tmp_path / ".env").exists():
            pytest.skip("this file system tells upper and lower case apart")
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        subprocess.run(["git", "-C", str(tmp_path), "add", "-f", ".ENV"], check=True)
        with pytest.raises(VaultFileError, match="tracked by git"):
            LocalVault(env_path=tmp_path / ".env").put("K", "v")
        assert (tmp_path / ".ENV").read_text() == "A=1\n"
