"""Local .env vault adapter."""

from __future__ import annotations

import os
import re
import secrets
import shlex
import subprocess
from pathlib import Path

_NEEDS_QUOTING = re.compile(r"[\s\"'#\\$`]")
_LINE_RE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_ESCAPES = {"n": "\n", "r": "\r"}
# A quoted value, with nothing after it but a comment.
_SINGLE_QUOTED_RE = re.compile(r"('[^']*')\s*#.*")
_DOUBLE_QUOTED_RE = re.compile(r'("(?:\\.|[^"\\])*")\s*#.*')


def _format_value(value: str) -> str:
    if not _NEEDS_QUOTING.search(value):
        return value
    if not re.search(r"['\\\r\n]", value):
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + escaped.replace("\n", "\\n").replace("\r", "\\r") + '"'


def _parse_value(text: str) -> str:
    commented = _SINGLE_QUOTED_RE.fullmatch(text) or _DOUBLE_QUOTED_RE.fullmatch(text)
    if commented:
        text = commented.group(1)
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1]
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return re.sub(r"\\(.)", lambda m: _ESCAPES.get(m.group(1), m.group(1)), text[1:-1])
    return re.split(r"\s#", text, maxsplit=1)[0].rstrip()


def _read(path: Path) -> str:
    """The file's text. _replace writes every byte back as it was, whatever the encoding."""
    return path.read_bytes().decode("utf-8", "surrogateescape") if path.is_file() else ""


def _with_line(text: str, line: str) -> str:
    """text with line added at the end, in the line ending it already uses."""
    newline = "\r\n" if "\r\n" in text else "\n"
    return text + (newline if text and not text.endswith("\n") else "") + line + newline


def _replace(path: Path, text: str) -> None:
    """Write a private file in one step, so that a full disk or a crash never leaves half of it."""
    temporary = path.with_name(f"{path.name}.{secrets.token_hex(8)}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(text.encode("utf-8", "surrogateescape"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _name_on_disk(path: Path) -> str:
    """The name git knows the file by. On macOS and Windows .env also opens a file named .ENV."""
    if path.exists():
        names = os.listdir(path.parent)
        if path.name not in names:
            return next((n for n in names if n.lower() == path.name.lower()), path.name)
    return path.name


class VaultFileError(RuntimeError):
    """The vault file is not a safe place for a secret. The message never contains a secret."""


def _git_path(path: Path) -> str | None:
    """Return the repo-relative path if git tracks path, or None if it does not.

    Asks the index, so a file that is only staged, or deleted from the working tree, counts
    as tracked. Raises VaultFileError when git gives no clear answer.
    """
    reason = "git was not found"
    try:
        result = subprocess.run(
            ["git", "-C", str(path.parent), "ls-files", "-z", "--full-name", "--error-unmatch",
             "--", _name_on_disk(path)],
            env={**os.environ, "LC_ALL": "C", "GIT_LITERAL_PATHSPECS": "1"},
            capture_output=True,
            text=True,
            errors="replace",
        )
    except OSError:
        pass
    else:
        if result.returncode == 0:
            # A file with a merge conflict is listed once per version.
            return result.stdout.split("\0")[0]
        # A broken worktree link says "not a git repository: <path>", which proves nothing.
        no_repo = "not a git repository (or any" in result.stderr
        if result.returncode == 1 or (result.returncode == 128 and no_repo):
            return None
        reason = f"git exit code {result.returncode}"
    raise VaultFileError(
        f"Cannot tell whether {path.name} is tracked by git ({reason}), so Ashline will not store "
        "secrets in it. Use the 1Password or AWS vault, or fix git for this repository."
    )


class LocalVault:
    """Stores secrets in a local .env file that git ignores and does not track."""

    name: str = "local"

    def __init__(self, env_path: Path | None = None) -> None:
        self._env_path = env_path or Path.cwd() / ".env"

    @property
    def env_path(self) -> Path:
        return self._env_path

    def check_writable(self) -> None:
        """Raise VaultFileError unless a secret can be stored without git picking it up."""
        name = self._env_path.name
        if self._env_path.is_symlink():
            raise VaultFileError(
                f"{name} is a symbolic link, so Ashline will not store secrets in it: they would "
                "be written to another file. Replace it with a regular file, or use the "
                "1Password or AWS vault."
            )
        if self._env_path.exists() and not self._env_path.is_file():
            raise VaultFileError(
                f"{name} is not a regular file, so Ashline cannot store secrets in it."
            )
        self._check_gitignore()
        tracked = _git_path(self._env_path)
        if tracked is not None:
            raise VaultFileError(
                f"{tracked} is tracked by git, so Ashline will not store secrets in it: your next "
                f'commit would include them. Run "git rm --cached {shlex.quote(tracked)}" and '
                "sweep again, or use the 1Password or AWS vault."
            )

    def tracked(self) -> bool:
        """Whether git tracks the vault file. Unknown counts as tracked."""
        try:
            return _git_path(self._env_path) is not None
        except VaultFileError:
            return True

    def _is_unignored(self) -> bool:
        """Whether git says outright that no ignore rule covers the vault file."""
        result = subprocess.run(
            ["git", "-C", str(self._env_path.parent), "check-ignore", "-q", "--",
             f"./{self._env_path.name}"],
            capture_output=True,
        )
        return result.returncode == 1

    @property
    def _gitignore(self) -> Path:
        return self._env_path.parent / ".gitignore"

    def _check_gitignore(self) -> None:
        """Raise VaultFileError if .gitignore is a link and nothing else ignores the vault file.

        Git does not read a linked .gitignore, so a rule written there would do nothing.
        """
        if self._gitignore.is_symlink() and self._is_unignored():
            raise VaultFileError(
                ".gitignore is a symbolic link, which git does not read, so your next commit could "
                f"include {self._env_path.name}. Replace it with a regular file, or use the "
                "1Password or AWS vault."
            )

    def ensure_gitignore(self) -> None:
        """Add an ignore rule for the vault file, unless a working one is there."""
        self._check_gitignore()
        if self._gitignore.is_symlink():
            return
        name = self._env_path.name
        gitignore = self._gitignore
        text = _read(gitignore)
        # A later rule such as "!.env" can undo an existing entry; the last match wins.
        if name not in text.splitlines() or self._is_unignored():
            gitignore.write_bytes(_with_line(text, name).encode("utf-8", "surrogateescape"))

    def _lines(self) -> list[str]:
        return _read(self._env_path).split("\n")

    def put(self, key: str, value: str) -> None:
        self.check_writable()
        self.ensure_gitignore()
        new_line = f"{key}={_format_value(value)}"
        lines = self._lines()
        for i, line in enumerate(lines):
            m = _LINE_RE.match(line)
            if m and m.group(1) == key:
                lines[i] = new_line + ("\r" if line.endswith("\r") else "")
                text = "\n".join(lines)
                break
        else:
            text = _with_line("\n".join(lines), new_line)
        _replace(self._env_path, text)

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
