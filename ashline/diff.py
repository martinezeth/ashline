"""Redacted before-and-after views of a rewrite, for the CLI preview and the local UI."""

from __future__ import annotations

import difflib
import os
import re
from pathlib import Path
from typing import Any

from ashline.rewriter import JS_EXTS, is_dotenv, normalize_newlines, redact_snippet
from ashline.scanner import Finding
from ashline.wire import LeakGuard

_CONTEXT = 8
_MAX_LINE = 400
# Comparing every line with every other one takes too long above this many lines.
_MAX_EXACT_LINES = 1000
# Stands for a line break inside a secret, which redaction turns into one line.
_FOLDED = "\ue000"

_DOTENV_RE = re.compile(r"^(\s*#?\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(\S.*)$")
_HANDLE_OR_REF_RE = re.compile(r"(SEC-\d{3,}|\$\{[A-Z_][A-Z0-9_]*\})")
_MASK = "••••••"
# Control characters other than a tab would move text around in a terminal.
_CONTROL = {code: " " for code in (*range(9), *range(10, 32), *range(127, 160), 0x2028, 0x2029)}


def _mask(text: str) -> str:
    """Hide everything except handles, ${VAR} references and quotes around them."""
    parts = _HANDLE_OR_REF_RE.split(text.strip())
    if len(parts) == 1:
        return _MASK
    return "".join(p if i % 2 or p in ("", '"', "'") else _MASK for i, p in enumerate(parts))


def _mask_dotenv(lines: list[str]) -> list[str]:
    """Hide dotenv values, which may be secrets gitleaks did not report."""
    out: list[str] = []
    quote = ""
    for line in lines:
        if quote:
            out.append(_mask(line))
            quote = "" if quote in line else quote
            continue
        match = _DOTENV_RE.match(line)
        if match:
            value = match.group(2)
            out.append(match.group(1) + _mask(value))
            if value[0] in "\"'" and value[0] not in value[1:]:
                quote = value[0]
        else:
            shown = not line.strip() or line.lstrip().startswith("#")
            out.append(line if shown else _mask(line))
    return out


def _lines(text: str, findings: list[Finding], dotenv: bool) -> tuple[list[str], list[int]]:
    """The redacted lines of text, and the number each one has in the real file."""
    text = normalize_newlines(text)
    for f in sorted(findings, key=lambda f: len(f._raw_value), reverse=True):
        raw = normalize_newlines(f._raw_value)
        if "\n" in raw:
            text = text.replace(raw, f.handle + _FOLDED * raw.count("\n"))
    text = redact_snippet(text, findings).encode("utf-8", "replace").decode("utf-8")
    lines = text.split("\n")
    if not lines[-1]:
        lines.pop()
    numbers, number = [], 1
    for line in lines:
        numbers.append(number)
        number += 1 + line.count(_FOLDED)
    lines = [line.replace(_FOLDED, "").translate(_CONTROL) for line in lines]
    return (_mask_dotenv(lines) if dotenv else lines), numbers


def _groups(old: list[str], new: list[str]) -> list[list[tuple[str, int, int, int, int]]]:
    """Changed parts with a few lines around them, as difflib's grouped opcodes."""
    exact = len(old) + len(new) <= _MAX_EXACT_LINES
    if not exact and len(old) == len(new):
        changed = [i for i, (a, b) in enumerate(zip(old, new)) if a != b]
        if all("SEC-" in old[i] for i in changed):
            # A rewrite that only replaced keys: each line still has its own partner.
            groups: list[list[tuple[str, int, int, int, int]]] = []
            end = -_CONTEXT
            for i in changed:
                if not groups or i - end > 2 * _CONTEXT:
                    if groups:
                        groups[-1].append(("equal", end, end + _CONTEXT, end, end + _CONTEXT))
                    groups.append([])
                    end = max(0, i - _CONTEXT)
                if i == end and groups[-1]:
                    _, first, *_ = groups[-1].pop()
                    groups[-1].append(("replace", first, i + 1, first, i + 1))
                else:
                    groups[-1] += [("equal", end, i, end, i), ("replace", i, i + 1, i, i + 1)]
                end = i + 1
            if groups:
                last = min(len(old), end + _CONTEXT)
                groups[-1].append(("equal", end, last, end, last))
            return groups
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=not exact)
    return [list(group) for group in matcher.get_grouped_opcodes(_CONTEXT)]


def _cut(text: str, start: int = 0) -> str:
    """At most _MAX_LINE characters of a line, from start."""
    end = start + _MAX_LINE
    return ("... " if start else "") + text[start:end] + (" ..." if len(text) > end else "")


def redacted_rows(
    path: str, before: str, after: str, findings: list[Finding], guard: LeakGuard
) -> list[list[Any]] | None:
    """Rows of [kind, old line number, new line number, text]; "@" marks skipped lines.

    Returns None if a secret would still show, for example an encoded copy in a nearby line.
    """
    dotenv = is_dotenv(Path(path).name)
    old, old_numbers = _lines(before, findings, dotenv)
    new, new_numbers = _lines(after, findings, dotenv)
    rows: list[list[Any]] = []
    # The part of each row to show, so that a change far to the right is visible.
    starts: list[int] = []
    for group in _groups(old, new):
        if rows:
            rows.append(["@", None, None, ""])
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                rows += [
                    ["=", old_numbers[a1 + i], new_numbers[b1 + i], old[a1 + i]]
                    for i in range(a2 - a1)
                ]
                continue
            pairs = zip(old[a1:a2], new[b1:b2])
            same = [len(os.path.commonprefix(pair)) for pair in pairs]
            for size, first in ((a2 - a1, len(rows)), (b2 - b1, len(rows) + a2 - a1)):
                starts += [0] * (first - len(starts))
                starts += [
                    max(0, same[i] - 100) if i < len(same) and same[i] > _MAX_LINE - 100 else 0
                    for i in range(size)
                ]
            rows += [["-", old_numbers[i], None, old[i]] for i in range(a1, a2)]
            rows += [["+", None, new_numbers[i], new[i]] for i in range(b1, b2)]
    # Checked before long lines are cut: part of a secret would not be recognised.
    if guard.contains_secret("\n".join(row[3] for row in rows)):
        return None
    starts += [0] * (len(rows) - len(starts))
    for row, start in zip(rows, starts):
        row[3] = _cut(row[3], start)
    return rows


def current_rows(
    path: str, text: str, env_var: str, findings: list[Finding], guard: LeakGuard
) -> list[list[Any]] | None:
    """Rows as in redacted_rows, with "+" for each line of text that reads env_var.

    Empty if no line does. None if a secret would still show.
    """
    name = re.escape(env_var)
    lookup = rf"""env\w*(?:\.\w+)?\s*[\[(]\s*(["']){name}\1|\benv\.{name}(?!\w)"""
    if Path(path).suffix.lower() not in {*JS_EXTS, ".py"}:
        # In those languages ${NAME} and {NAME} are a variable of the program.
        lookup += rf"|\$\{{?{name}(?!\w)"
    lines, numbers = _lines(text, findings, is_dotenv(Path(path).name))
    reads = {i for i, line in enumerate(lines) if re.search(lookup, line, re.IGNORECASE)}
    near = {n for i in reads for n in range(i - _CONTEXT, i + _CONTEXT + 1)}
    rows: list[list[Any]] = []
    last = -1
    for i in sorted(near & set(range(len(lines)))):
        if rows and i != last + 1:
            rows.append(["@", None, None, ""])
        rows.append(["+" if i in reads else "=", None, numbers[i], lines[i]])
        last = i
    # Checked before long lines are cut, as above.
    if guard.contains_secret("\n".join(row[3] for row in rows)):
        return None
    for row in rows:
        row[3] = _cut(row[3])
    return rows


def as_text(rows: list[list[Any]]) -> str:
    """Rows as the body of a unified diff."""
    signs = {"=": " ", "@": "..."}
    return "\n".join(signs.get(kind, kind) + text for kind, _old, _new, text in rows)
