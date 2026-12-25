"""Remembers which vault entry each leaked value was stored under, without the value itself."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any


class EntryNames:
    """Entry names for one repository and vault, kept in a file shared by all of them.

    The file maps an HMAC of each value, keyed with a random salt, to a variable name:
    {"salt": "...", "repos": {"/path/to/repo": {"local": {"<hmac>": "GITHUB_TOKEN_2"}}}}
    """

    def __init__(self, path: Path, root: Path, vault: str) -> None:
        self._path = path
        self._root = str(root)
        self._vault = vault

    def _load(self) -> tuple[bytes, dict[str, Any]]:
        """The salt and the repos. A damaged file counts as empty."""
        try:
            data = json.loads(self._path.read_bytes())
            salt, repos = bytes.fromhex(data["salt"]), data["repos"]
        except (OSError, ValueError, KeyError, TypeError):
            salt, repos = b"", None
        if not salt or not isinstance(repos, dict):
            return secrets.token_bytes(32), {}
        return salt, repos

    def _names(self, repos: dict[str, Any]) -> dict[str, str]:
        vaults = repos.get(self._root)
        names = vaults.get(self._vault) if isinstance(vaults, dict) else None
        if not isinstance(names, dict):
            return {}
        return {k: v for k, v in names.items() if isinstance(v, str)}

    @staticmethod
    def _digest(salt: bytes, value: str) -> str:
        return hmac.new(salt, value.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()

    def get(self, value: str) -> str | None:
        """The entry that value was stored under, or None if it never was."""
        salt, repos = self._load()
        return self._names(repos).get(self._digest(salt, value))

    def used_by_another(self, name: str, value: str) -> bool:
        """Whether a different value was stored under name, even if the entry is gone now."""
        salt, repos = self._load()
        digest = self._digest(salt, value)
        return any(v == name and k != digest for k, v in self._names(repos).items())

    def remember(self, stored: dict[str, str]) -> None:
        """Record the entry name for each value."""
        if not stored:
            return
        salt, repos = self._load()
        names = self._names(repos)
        names.update({self._digest(salt, value): name for value, name in stored.items()})
        vaults = repos.get(self._root)
        repos[self._root] = {**(vaults if isinstance(vaults, dict) else {}), self._vault: names}

        self._path.parent.mkdir(parents=True, exist_ok=True)
        # mkstemp makes the file readable by its owner only.
        fd, temporary = tempfile.mkstemp(dir=self._path.parent)
        try:
            with os.fdopen(fd, "w") as handle:
                json.dump({"salt": salt.hex(), "repos": repos}, handle, indent=2)
            os.replace(temporary, self._path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
