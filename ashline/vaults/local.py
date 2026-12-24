"""Local .env vault adapter."""

from __future__ import annotations

import os
import re
from pathlib import Path

_NEEDS_QUOTING = re.compile(r"[\s\"'#\\$`]")
_LINE_RE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_ESCAPES = {"n": "\n", "r": "\r"}


def _format_value(value: str) -> str:
    if not _NEEDS_QUOTING.search(value):
        return value
    if not re.search(r"['\\\r\n]", value):
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + escaped.replace("\n", "\\n").replace("\r", "\\r") + '"'


def _parse_value(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1]
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return re.sub(r"\\(.)", lambda m: _ESCAPES.get(m.group(1), m.group(1)), text[1:-1])
    return re.split(r"\s#", text, maxsplit=1)[0].rstrip()


class LocalVault:
    """Stores secrets in a local .env file, ensuring .gitignore coverage."""

    name: str = "local"

    def __init__(self, env_path: Path | None = None) -> None:
        self._env_path = env_path or Path.cwd() / ".env"

    @property
    def env_path(self) -> Path:
        return self._env_path

    def _ensure_gitignore(self) -> None:
        gitignore = self._env_path.parent / ".gitignore"
        entries: list[str] = []
        if gitignore.exists():
            entries = gitignore.read_text().splitlines()
        if ".env" not in entries:
            entries.append(".env")
            gitignore.write_text("\n".join(entries) + "\n")

    def _lines(self) -> list[str]:
        return self._env_path.read_text().splitlines() if self._env_path.exists() else []

    def put(self, key: str, value: str) -> None:
        self._ensure_gitignore()
        new_line = f"{key}={_format_value(value)}"
        lines = self._lines()
        for i, line in enumerate(lines):
            m = _LINE_RE.match(line)
            if m and m.group(1) == key:
                lines[i] = new_line
                break
        else:
            lines.append(new_line)
        # A newly created file is owner-only from the start; an existing file keeps its mode.
        fd = os.open(self._env_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write("\n".join(lines) + "\n")

    def _entries(self) -> dict[str, str]:
        matches = (_LINE_RE.match(line) for line in self._lines())
        return {m.group(1): _parse_value(m.group(2)) for m in matches if m}

    def get(self, key: str) -> str | None:
        return self._entries().get(key)

    def find_key(self, value: str) -> str | None:
        """Return the variable that already holds value, if any."""
        return next((k for k, v in self._entries().items() if v == value), None)

    def exists(self, key: str) -> bool:
        return self.get(key) is not None

    def run_env_hint(self, key: str) -> str:
        return f"export {key}=$(grep '^{key}=' .env | cut -d= -f2-)"
