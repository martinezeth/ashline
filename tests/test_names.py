"""The record of which vault entry holds which leaked value."""

from __future__ import annotations

from pathlib import Path

import pytest
from ashline.names import EntryNames

from tests import fakes

SECRET, OTHER = fakes.github(1), fakes.github(2)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "config" / "vault-names.json"


def test_remembers_per_repo_and_vault(path: Path) -> None:
    names = EntryNames(path, Path("/repo"), "local")
    assert names.get(SECRET) is None
    names.remember({SECRET: "TOKEN_2"})
    assert EntryNames(path, Path("/repo"), "local").get(SECRET) == "TOKEN_2"
    assert EntryNames(path, Path("/repo"), "local").get(OTHER) is None
    assert EntryNames(path, Path("/repo"), "aws").get(SECRET) is None
    assert EntryNames(path, Path("/other"), "local").get(SECRET) is None

    EntryNames(path, Path("/repo"), "aws").remember({SECRET: "A"})
    names.remember({OTHER: "B"})
    assert EntryNames(path, Path("/repo"), "aws").get(SECRET) == "A"
    assert EntryNames(path, Path("/repo"), "local").get(SECRET) == "TOKEN_2"


def test_used_by_another_value(path: Path) -> None:
    names = EntryNames(path, Path("/repo"), "local")
    names.remember({SECRET: "TOKEN"})
    assert names.used_by_another("TOKEN", OTHER)
    assert not names.used_by_another("TOKEN", SECRET)
    assert not names.used_by_another("TOKEN_2", OTHER)


def test_file_is_private_and_holds_no_secret(path: Path) -> None:
    EntryNames(path, Path("/repo"), "local").remember({SECRET: "TOKEN"})
    assert path.stat().st_mode & 0o777 == 0o600
    assert SECRET not in path.read_text()
    assert [p.name for p in path.parent.iterdir()] == ["vault-names.json"]


def test_salt_differs_between_files(tmp_path: Path) -> None:
    texts = []
    for name in ("a.json", "b.json"):
        EntryNames(tmp_path / name, Path("/repo"), "local").remember({SECRET: "TOKEN"})
        texts.append((tmp_path / name).read_text())
    assert texts[0] != texts[1]


@pytest.mark.parametrize("content", ["", "{bad", "[]", '{"salt": 1}', '{"salt": "zz"}',
                                     '{"salt": "ab", "repos": []}'])
def test_damaged_file_knows_nothing_and_is_replaced(path: Path, content: str) -> None:
    path.parent.mkdir()
    path.write_text(content)
    names = EntryNames(path, Path("/repo"), "local")
    assert names.get(SECRET) is None and not names.used_by_another("TOKEN", SECRET)
    names.remember({SECRET: "TOKEN"})
    assert EntryNames(path, Path("/repo"), "local").get(SECRET) == "TOKEN"
