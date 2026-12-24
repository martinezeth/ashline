"""Vault adapters for secret storage."""

from ashline.vaults.base import VaultAdapter
from ashline.vaults.local import LocalVault

__all__ = ["VaultAdapter", "LocalVault"]
