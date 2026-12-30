"""A stand-in for the op CLI, with Environments and regular vaults held in memory."""

from __future__ import annotations

import json
import subprocess
from typing import Any

SIGNED_OUT = "[ERROR] account is not signed in"


class FakeOp:
    """Replaces ashline.vaults.onepassword._run_op. Records every call in calls."""

    def __init__(
        self,
        environments: list[str] | None = None,
        vaults: list[str] | None = None,
        signed_in: bool = True,
        stores_wrong_value: bool = False,
    ) -> None:
        self.calls: list[list[str]] = []
        self.stdins: list[bytes | None] = []
        self.signed_in = signed_in
        self.stores_wrong_value = stores_wrong_value
        # Command prefix to stderr, for commands that must fail.
        self.failures: dict[str, str] = {}
        self.environments: dict[str, dict[str, Any]] = {}
        self.vaults: dict[str, dict[str, Any]] = {}
        for name in environments or []:
            self.add_environment(name)
        for name in vaults or []:
            self.vaults[f"vault{len(self.vaults):021d}"] = {"name": name, "items": {}}

    def add_environment(self, name: str) -> str:
        new = f"env{len(self.environments):023d}"
        self.environments[new] = {"name": name, "secrets": {}}
        return new

    def secrets(self, environment: str) -> dict[str, str]:
        found = [e["secrets"] for e in self.environments.values() if e["name"] == environment]
        assert len(found) == 1
        secrets: dict[str, str] = found[0]
        return secrets

    def ran(self, *prefix: str) -> list[list[str]]:
        return [c for c in self.calls if c[: len(prefix)] == list(prefix)]

    def __call__(
        self, args: list[str], stdin: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(args)
        self.stdins.append(stdin)

        def fail(message: str) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(args, 1, b"", message.encode())

        def reply(data: Any) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(args, 0, json.dumps(data).encode(), b"")

        if not self.signed_in:
            return fail(SIGNED_OUT)
        for prefix, message in self.failures.items():
            if " ".join(args).startswith(prefix):
                return fail(message)

        sent = json.loads(stdin) if stdin else {}
        match args:
            case ["whoami"]:
                return reply({})
            case ["environment", "list", "--format=json"]:
                return reply([{"id": i, "name": e["name"]} for i, e in self.environments.items()])
            case ["environment", "create", name, "--format=json"]:
                return reply({"id": self.add_environment(name), "name": name})
            case ["environment", "secret", "list", env, "--format=json"]:
                names = self.environments[env]["secrets"]
                return reply([{"name": n, "concealed": True} for n in names])
            case ["environment", "secret", "create", key, "-", "--environment", env]:
                assert sent["concealed"] is True
                value = "-" if self.stores_wrong_value else sent["value"]
                self.environments[env]["secrets"][key] = value
                return reply({"name": key, "concealed": True})
            case ["environment", "secret", "get", key, "--environment", env, "--reveal",
                  "--format=json"]:
                value = self.environments[env]["secrets"][key]
                return reply({"name": key, "value": value, "concealed": True})
            case ["vault", "get", name, "--format=json"]:
                for vault, data in self.vaults.items():
                    if name in (vault, data["name"]):
                        return reply({"id": vault, "name": data["name"]})
                return fail(f'"{name}" isn\'t a vault in this account.')
            case ["item", "list", vault, "--format=json"]:
                items = self.vaults[vault.removeprefix("--vault=")]["items"]
                return reply([{"id": i, "title": item["title"]} for i, item in items.items()])
            case ["item", "create", "-", vault]:
                items = self.vaults[vault.removeprefix("--vault=")]["items"]
                items[f"item{len(items):022d}"] = sent
                return reply({})
            case ["item", "get", item, vault, "--reveal", "--format=json"]:
                return reply(self.vaults[vault.removeprefix("--vault=")]["items"][item])
        raise AssertionError(f"unexpected op command: {args}")
