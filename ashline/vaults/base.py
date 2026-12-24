"""VaultAdapter protocol for secret storage backends."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class VaultAdapter(Protocol):
    """Minimal protocol for secret vault backends."""

    name: str

    def put(self, key: str, value: str) -> None: ...

    def get(self, key: str) -> str | None: ...

    def exists(self, key: str) -> bool: ...

    def run_env_hint(self, key: str) -> str: ...
