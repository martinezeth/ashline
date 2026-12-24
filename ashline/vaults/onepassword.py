"""1Password vault adapter using the op CLI."""

from __future__ import annotations

import json
import subprocess


def _run_op(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["op", *args], input=stdin, capture_output=True)
    except FileNotFoundError:
        pass
    raise RuntimeError("1Password CLI (op) not found on PATH")


class OnePasswordVault:
    """Stores secrets in 1Password via the op CLI. Never passes secrets as arguments."""

    name: str = "1password"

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
        result = _run_op(
            ["item", "create", "-", "--vault=ashline"], stdin=json.dumps(template).encode()
        )
        if result.returncode != 0:
            stderr = result.stderr.decode(errors="replace")
            for form in (value, json.dumps(value)[1:-1]):
                stderr = stderr.replace(form, "***")
            raise RuntimeError(f"op item create failed for key '{key}': {stderr}")

    def get(self, key: str) -> str | None:
        result = _run_op(["read", f"op://ashline/{key}/password"])
        if result.returncode == 0:
            return result.stdout.decode(errors="replace").strip()
        return None

    def exists(self, key: str) -> bool:
        return _run_op(["item", "get", key, "--vault=ashline"]).returncode == 0

    def run_env_hint(self, key: str) -> str:
        return f'op read "op://ashline/{key}/password"'
