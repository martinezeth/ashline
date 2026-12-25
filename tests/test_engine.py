"""Engine rules that need no gitleaks run."""

from __future__ import annotations

import pytest

from ashline.engine import find_aws_pair, on_github
from ashline.scanner import Finding
from tests import fakes

ID, ID2 = fakes.aws_key_id(1), fakes.aws_key_id(2)
KEY, KEY2 = fakes.aws_secret(3), fakes.aws_secret(4)


def _findings(*rows: tuple[str, int, str, str]) -> list[Finding]:
    return [
        Finding(
            handle=f"SEC-{i:03d}", provider="aws", file_path=path, line=line, fingerprint="",
            raw_value=value, commit=commit,
        )
        for i, (path, line, commit, value) in enumerate(rows, 1)
    ]


def _pairs(*rows: tuple[str, int, str, str]) -> list[tuple[str, str] | None]:
    findings = _findings(*rows)
    pairs = [find_aws_pair(findings, f) for f in findings]
    return [(p[0]._raw_value, p[1]._raw_value) if p else None for p in pairs]


class TestAwsPairs:
    def test_same_file_and_commit(self) -> None:
        assert _pairs(("a", 1, "c1", ID), ("a", 9, "c1", KEY)) == [(ID, KEY)] * 2

    def test_never_across_files(self) -> None:
        assert _pairs(("a", 1, "c1", ID), ("b", 1, "c1", KEY)) == [None, None]

    def test_never_across_commits(self) -> None:
        assert _pairs(("a", 1, "c1", ID), ("a", 2, "c2", KEY)) == [None, None]

    def test_pair_rotated_on_the_same_lines(self) -> None:
        rows = [("a", 1, "c1", ID), ("a", 1, "c2", ID2), ("a", 2, "c1", KEY), ("a", 2, "c2", KEY2)]
        old, new = (ID, KEY), (ID2, KEY2)
        assert _pairs(*rows) == [old, new, old, new]
        assert _pairs(*rows[::-1]) == [new, old, new, old]

    def test_two_pairs_apart(self) -> None:
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 9, "c", ID2), ("a", 10, "c", KEY2)]
        assert _pairs(*rows) == [(ID, KEY)] * 2 + [(ID2, KEY2)] * 2

    def test_equally_close_candidates(self) -> None:
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 3, "c", ID2)]
        assert _pairs(*rows) == [None, None, None]

    def test_closest_must_be_mutual(self) -> None:
        # The first secret is closest to the ID; the second has no ID of its own.
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 9, "c", KEY2)]
        assert _pairs(*rows) == [(ID, KEY), (ID, KEY), None]

    def test_same_value_reported_by_two_rules(self) -> None:
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 2, "c", KEY)]
        assert _pairs(*rows) == [(ID, KEY)] * 3


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/o/r.git", True),
        ("https://user:pw@GitHub.com/o/r", True),
        ("git@github.com:o/r.git", True),
        ("git@github.com-work:o/r.git", True),
        ("ssh://git@github.com:22/o/r", True),
        ("ssh://git@ssh.github.com:443/o/r", True),
        ("https://github.example.org/o/r", False),
        ("https://github.com.example.org/o/r", False),
        ("https://notgithub.com/o/r", False),
        ("https://gitlab.com/github.com/r", False),
        ("https://github.com@example.org/o/r", False),
        ("/srv/github.com/o/r", False),
        ("", False),
    ],
)
def test_on_github(url: str, expected: bool) -> None:
    assert on_github(url) is expected
