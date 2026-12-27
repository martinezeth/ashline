"""Redacted diffs: right line numbers, no hidden change, and no secret from a .env file."""

from __future__ import annotations

import time
from typing import Any

from ashline.diff import redacted_rows
from ashline.scanner import Finding
from ashline.wire import LeakGuard
from tests import fakes

KEY = fakes.github(1)


def _rows(before: str, after: str, raw: str = KEY, path: str = "a.py") -> list[list[Any]]:
    finding = Finding(
        handle="SEC-001", provider="github", file_path=path, line=1, fingerprint="x", raw_value=raw
    )
    guard = LeakGuard()
    guard.register(raw)
    rows = redacted_rows(path, before, after, [finding], guard)
    assert rows is not None
    return rows


def _changed(rows: list[list[Any]]) -> list[tuple[str, str]]:
    return [(row[0], row[3]) for row in rows if row[0] in "+-"]


def test_partial_dotenv_value_shows_what_changes() -> None:
    rows = _rows(f"URL=https://me:{KEY}@host # note\n", "URL=https://me:${TOKEN}@host # note\n",
                 path=".env.example")
    assert _changed(rows) == [
        ("-", "URL=••••••SEC-001••••••"), ("+", "URL=••••••${TOKEN}••••••")
    ]


def test_every_line_of_a_multi_line_dotenv_value_is_hidden() -> None:
    text = 'CERT="first-line\nsecond_line=abc\n# third-line\nlast-line"\n# a comment\nA=1\nT={}\n'
    shown = "\n".join(row[3] for row in _rows(text.format(KEY), text.format("${T}"), path=".env.x"))
    assert "line" not in shown and "abc" not in shown
    assert "# a comment" in shown and "A=••••••" in shown


def test_line_numbers_below_a_private_key_and_a_form_feed() -> None:
    pem = "\n".join(["-----BEGIN X-----", *[fakes.text(40) for _ in range(3)], "-----END X-----"])
    rows = _rows(f'K = """{pem}"""\n\f\nz = 1\n', 'K = os.environ["K"]\n\f\nz = 1\n', raw=pem)
    assert [row[1:3] for row in rows if row[3] == "z = 1"] == [[7, 3]]


def test_change_far_to_the_right_is_visible() -> None:
    pad = "x" * 900
    changed = _changed(_rows(f'a = "{pad}"; t = "{KEY}"\n', f'a = "{pad}"; t = os.environ["T"]\n'))
    assert "SEC-001" in changed[0][1] and 'os.environ["T"]' in changed[1][1]
    assert all(len(text) < 420 for _sign, text in changed)


def test_long_file_of_repeated_lines_is_fast() -> None:
    lines = ['  "same",'] * 6000
    before, after = [*lines, f'  "{KEY}",', *lines], [*lines, '  "${T}",', *lines]
    started = time.perf_counter()
    assert len(_changed(_rows("\n".join(before), "\n".join(after), path="a.json"))) == 2
    assert time.perf_counter() - started < 3


def test_long_file_shows_the_same_rows_as_a_short_one() -> None:
    """Long files of equal length take a faster path."""
    def pair(copies: int) -> tuple[str, str]:
        old = [f"a{i}" for i in range(40 * copies)]
        for i in (0, 12, 13, 38):
            old[i] = f"k{i} = {KEY}"
        return "\n".join(old), "\n".join(old).replace(KEY, "${T}")

    assert _rows(*pair(20)) == _rows(*pair(4))
