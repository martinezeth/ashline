"""Redacted before-and-after views of a rewrite, for the CLI preview and the local UI."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any

from ashline.rewriter import is_dotenv, redact_snippet
from ashline.scanner import Finding
from ashline.wire import LeakGuard

_CONTEXT = 8
_MAX_LINE = 400

_DOTENV_RE = re.compile(r"^(\s*#?\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(\S.*)$")
_HANDLE_OR_REF_RE = re.compile(r"[\"']?(?:SEC-\d{3,}|\$\{[A-Z_][A-Z0-9_]*\})[\"']?")


def _mask_dotenv(line: str) -> str:
    """Hide dotenv values, which may be secrets gitleaks did not report."""
    match = _DOTENV_RE.match(line)
    if match and not _HANDLE_OR_REF_RE.fullmatch(match.group(2).strip()):
        return match.group(1) + "••••••"
    return line


def _rows(before: str, after: str, dotenv: bool) -> list[list[Any]]:
    def lines(text: str) -> list[str]:
        out = text.encode("utf-8", "replace").decode("utf-8").splitlines()
        return [_mask_dotenv(line) for line in out] if dotenv else out

    old, new = lines(before), lines(after)
    rows: list[list[Any]] = []
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for group in matcher.get_grouped_opcodes(_CONTEXT):
        if rows:
            rows.append(["@", None, None, ""])
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                rows += [["=", a1 + i + 1, b1 + i + 1, old[a1 + i]] for i in range(a2 - a1)]
                continue
            rows += [["-", i + 1, None, old[i]] for i in range(a1, a2)]
            rows += [["+", None, i + 1, new[i]] for i in range(b1, b2)]
    return rows


def redacted_rows(
    path: str, before: str, after: str, findings: list[Finding], guard: LeakGuard
) -> list[list[Any]] | None:
    """Rows of [kind, old line number, new line number, text]; "@" marks skipped lines.

    Returns None if a secret would still show, for example an encoded copy in a nearby line.
    """
    rows = _rows(
        redact_snippet(before, findings),
        redact_snippet(after, findings),
        is_dotenv(Path(path).name),
    )
    # Checked before long lines are cut: part of a secret would not be recognised.
    if guard.contains_secret("\n".join(row[3] for row in rows)):
        return None
    for row in rows:
        if len(row[3]) > _MAX_LINE:
            row[3] = row[3][:_MAX_LINE] + " ..."
    return rows


def as_text(rows: list[list[Any]]) -> str:
    """Rows as the body of a unified diff."""
    signs = {"=": " ", "@": "..."}
    return "\n".join(signs.get(kind, kind) + text for kind, _old, _new, text in rows)
