"""1Password vault adapters using the op CLI: an Environment, or items in a regular vault."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any, NamedTuple

OP_TIMEOUT = 30.0
DEFAULT_NAME = "ashline"
# An ID that matches nothing is a mistake, not the name of an Environment to create.
_ID_RE = re.compile(r"[a-z0-9]{26}")


class OnePasswordError(RuntimeError):
    """An op call failed. The message never contains a secret."""


class SignedOutError(OnePasswordError):
    """op has no signed-in account."""


class OnePasswordTarget(NamedTuple):
    """Where in 1Password the values go: a regular vault if one is named, or an Environment."""

    environment: str = DEFAULT_NAME
    vault: str | None = None

    def open(self) -> OnePasswordEnvironment | OnePasswordVault:
        if self.vault is not None:
            return OnePasswordVault(self.vault)
        return OnePasswordEnvironment(self.environment)

    def flags(self) -> list[str]:
        """The command line options that choose this place, or none for the default."""
        if self.vault is not None:
            return ["--op-vault", self.vault]
        return [] if self.environment == DEFAULT_NAME else ["--op-env", self.environment]


def _run_op(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["op", *args], input=stdin, capture_output=True, timeout=OP_TIMEOUT)
    except FileNotFoundError:
        problem = "1Password CLI (op) not found on PATH."
    except subprocess.TimeoutExpired:
        problem = (
            f"1Password CLI (op) did not answer within {OP_TIMEOUT:.0f} seconds. If 1Password is "
            "locked or asks for approval, unlock or approve it, then try again."
        )
    # Raised outside the except block: a timeout error holds the output, which can be a secret.
    raise OnePasswordError(problem)


def _stderr(result: subprocess.CompletedProcess[bytes], secret: str | None = None) -> str:
    text = (result.stderr or b"").decode(errors="replace").strip()
    for form in (secret, json.dumps(secret)[1:-1]) if secret else ():
        text = text.replace(form, "***")
    return text or f"op exit code {result.returncode}"


def check_signed_in() -> None:
    """Raise SignedOutError unless op has a signed-in account."""
    result = _run_op(["whoami"])
    if result.returncode != 0:
        raise SignedOutError(
            'Not signed in to 1Password. Run "op signin" in the terminal where you use Ashline, '
            'or "eval $(op signin)" without the 1Password desktop app, then start Ashline again '
            f"from there. (op said: {_stderr(result)})"
        )


class _OpClient:
    """Runs op for one adapter. Checks the sign-in once, before the first command."""

    def __init__(self) -> None:
        self._signed_in = False

    def run(
        self, args: list[str], failed: str, stdin: bytes | None = None, secret: str | None = None
    ) -> bytes:
        """The output of an op command. Any failure is an error that starts with failed."""
        if not self._signed_in:
            check_signed_in()
            self._signed_in = True
        result = _run_op(args, stdin)
        if result.returncode == 0:
            return result.stdout or b""
        detail = _stderr(result, secret)
        if args[0] == "environment" and "unknown command" in detail:
            detail = (
                "this version of op does not support Environments. Update op to 2.42 or newer, "
                "or use --op-vault"
            )
        raise OnePasswordError(f"{failed}: {detail}")

    def _json(self, args: list[str], failed: str) -> Any:
        output = self.run([*args, "--format=json"], failed)
        try:
            return json.loads(output) if output.strip() else None
        except ValueError:
            pass
        # Raised outside the except block: the original error holds the output.
        raise OnePasswordError(f"{failed}: op gave an answer that Ashline cannot read")

    def record(self, args: list[str], failed: str) -> dict[str, Any]:
        data = self._json(args, failed)
        if not isinstance(data, dict):
            raise OnePasswordError(f"{failed}: op gave an answer that Ashline cannot read")
        return data

    def rows(self, args: list[str], failed: str) -> list[dict[str, Any]]:
        """op prints nothing, or null, for an empty list."""
        data = self._json(args, failed)
        if data is None:
            return []
        if not isinstance(data, list) or not all(isinstance(entry, dict) for entry in data):
            raise OnePasswordError(f"{failed}: op gave an answer that Ashline cannot read")
        return data


def _id(data: dict[str, Any], failed: str) -> str:
    value = data.get("id")
    if not isinstance(value, str) or not value:
        raise OnePasswordError(f"{failed}: op did not return an ID")
    return value


class OnePasswordEnvironment:
    """Stores secrets in a 1Password Environment, which is created by the first put()."""

    name: str = "1password"

    def __init__(self, environment: str = DEFAULT_NAME) -> None:
        self._wanted = environment
        self._id: str | None = None
        self._op = _OpClient()

    def check_ready(self) -> None:
        """Raise unless op is signed in and the Environment is clear. Creates nothing."""
        self._find()

    @property
    def run_command(self) -> str | None:
        """How to start a program with these secrets, once the Environment is known."""
        return f"op run --environment {self._id} -- <your command>" if self._id else None

    def _find(self) -> str | None:
        """The ID of the Environment, or None if it does not exist yet."""
        if self._id:
            return self._id
        failed = "Cannot list the 1Password Environments"
        found = self._op.rows(["environment", "list"], failed)
        matches = [e for e in found if e.get("id") == self._wanted] or [
            e for e in found if e.get("name") == self._wanted
        ]
        if len(matches) > 1:
            ids = ", ".join(_id(e, failed) for e in matches)
            raise OnePasswordError(
                f"More than one 1Password Environment is named {self._wanted}. Choose one by its "
                f"ID with --op-env: {ids}."
            )
        if matches:
            self._id = _id(matches[0], failed)
        elif _ID_RE.fullmatch(self._wanted):
            raise OnePasswordError(
                f"No 1Password Environment has the ID {self._wanted}, or this account cannot see "
                "it. Check --op-env."
            )
        return self._id

    def _create(self) -> str:
        failed = f"Cannot create the 1Password Environment {self._wanted}"
        self._id = _id(self._op.record(["environment", "create", self._wanted], failed), failed)
        return self._id

    def put(self, key: str, value: str) -> None:
        environment = self._find() or self._create()
        self._op.run(
            ["environment", "secret", "create", key, "-", "--environment", environment],
            f"op environment secret create failed for key '{key}'",
            stdin=json.dumps({"value": value, "concealed": True}).encode(),
            secret=value,
        )

    def get(self, key: str) -> str | None:
        if not self.exists(key):
            return None
        failed = f"Cannot read '{key}' from the 1Password Environment {self._wanted}"
        args = ["environment", "secret", "get", key, "--environment", str(self._id), "--reveal"]
        value = self._op.record(args, failed).get("value")
        if not isinstance(value, str):
            raise OnePasswordError(f"{failed}: op did not return a value")
        return value

    def exists(self, key: str) -> bool:
        environment = self._find()
        if environment is None:
            return False
        # The list tells a missing name from a failed call. It holds no concealed values.
        found = self._op.rows(
            ["environment", "secret", "list", environment],
            f"Cannot list the names in the 1Password Environment {self._wanted}",
        )
        return any(secret.get("name") == key for secret in found)


class OnePasswordVault:
    """Stores secrets as items in a regular 1Password vault, which must exist."""

    name: str = "1password"

    def __init__(self, vault: str = DEFAULT_NAME) -> None:
        self._wanted = vault
        self._id: str | None = None
        self._op = _OpClient()

    def check_ready(self) -> None:
        """Raise unless op is signed in and the vault can be opened."""
        self._vault()

    def _vault(self) -> str:
        if not self._id:
            failed = (
                f"Cannot open the 1Password vault {self._wanted}. Create it, or choose another "
                "with --op-vault"
            )
            self._id = _id(self._op.record(["vault", "get", self._wanted], failed), failed)
        return self._id

    def _find(self, key: str) -> str | None:
        """The ID of the item titled key, or None if there is none."""
        failed = f"Cannot list the items in the 1Password vault {self._wanted}"
        # The list tells a missing item from a failed call. It holds no values.
        found = self._op.rows(["item", "list", f"--vault={self._vault()}"], failed)
        matches = [_id(item, failed) for item in found if item.get("title") == key]
        if len(matches) > 1:
            raise OnePasswordError(
                f"More than one item in the 1Password vault {self._wanted} is titled {key}. "
                "Rename or archive all but one."
            )
        return matches[0] if matches else None

    def put(self, key: str, value: str) -> None:
        # op reads an item template from stdin with "-". An assignment such as "password=-"
        # is not a stdin marker and would store a literal dash.
        template = {
            "title": key,
            "category": "PASSWORD",
            "fields": [
                {
                    "id": "password",
                    "type": "CONCEALED",
                    "purpose": "PASSWORD",
                    "label": "password",
                    "value": value,
                }
            ],
        }
        self._op.run(
            ["item", "create", "-", f"--vault={self._vault()}"],
            f"op item create failed for key '{key}'",
            stdin=json.dumps(template).encode(),
            secret=value,
        )

    def get(self, key: str) -> str | None:
        """The password of the item, or None if there is no such item or it has no password."""
        item = self._find(key)
        if item is None:
            return None
        failed = f"Cannot read '{key}' from the 1Password vault {self._wanted}"
        data = self._op.record(
            ["item", "get", item, f"--vault={self._vault()}", "--reveal"], failed
        )
        fields = data.get("fields")
        for field in fields if isinstance(fields, list) else ():
            if isinstance(field, dict) and field.get("id") == "password":
                value = field.get("value")
                return value if isinstance(value, str) else None
        return None

    def exists(self, key: str) -> bool:
        return self._find(key) is not None
