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

    def test_run_env_hint(self) -> None:
        from ashline.vaults.local import LocalVault

        vault = LocalVault()
        hint = vault.run_env_hint("MY_KEY")
        assert "MY_KEY" in hint
        assert "export" in hint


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

    def test_run_env_hint(self) -> None:
        from ashline.vaults.onepassword import OnePasswordVault

        vault = OnePasswordVault()
        hint = vault.run_env_hint("MY_KEY")
        assert "op read" in hint
        assert "MY_KEY" in hint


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

    def test_put_updates_on_exists(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)

        class FakeExc(Exception):
            pass

        mock_client.exceptions.ResourceExistsException = FakeExc
        mock_client.create_secret.side_effect = FakeExc("already exists")

        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        vault._client = mock_client
        vault.put("MY_KEY", "new_val")
        mock_client.put_secret_value.assert_called_once_with(
            SecretId="MY_KEY", SecretString="new_val"
        )

    def test_exists_true(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)
        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        vault._client = mock_client
        assert vault.exists("KEY") is True
        mock_client.describe_secret.assert_called_once_with(SecretId="KEY")

    def test_exists_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_client = self._mock_boto3(monkeypatch)
        mock_client.describe_secret.side_effect = Exception("not found")
        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        vault._client = mock_client
        assert vault.exists("MISSING") is False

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

    def test_run_env_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._mock_boto3(monkeypatch)
        from ashline.vaults.aws import AWSVault

        vault = AWSVault()
        hint = vault.run_env_hint("KEY")
        assert "aws secretsmanager" in hint
        assert "KEY" in hint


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
