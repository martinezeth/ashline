"""Blind rewriter: redacts secrets to handles, applies LLM patch edits."""

from __future__ import annotations

import ast
import re
import sys
import warnings
from collections.abc import Callable
from pathlib import Path

from ashline.llm import PatchEdit
from ashline.scanner import Finding, env_var_for

# Lines of redacted context sent to the LLM on each side of a handle.
_CONTEXT_LINES = 5


def _effective_ext(file_path: str) -> str:
    name = Path(file_path).name
    if name == ".env" or name.startswith(".env."):
        return ".env"
    return Path(file_path).suffix.lower()


def normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def redact_snippet(source: str, findings: list[Finding]) -> str:
    result = source
    for finding in sorted(findings, key=lambda f: len(f._raw_value), reverse=True):
        value = finding._raw_value
        for form in (value, value.replace("\n", "\r\n")):
            result = result.replace(form, finding.handle)
    return result


_JS_EXTS = frozenset({".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
_SHELL_EXTS = frozenset({".sh", ".bash", ".zsh"})
# Formats whose usual loaders do not expand ${VAR} by themselves.
_NO_EXPANSION_EXTS = frozenset({".json", ".toml"})
_CONFIG_EXTS = frozenset({".env", ".yaml", ".yml"}) | _NO_EXPANSION_EXTS

_PY_LITERAL_RE = re.compile(
    r"""(?P<comment>\#[^\n]*)
    |(?:(?<!\w)(?P<prefix>[rRbBuUfF]{1,2}))?
     (?P<quote>\"\"\"|\'\'\'|"|')(?P<body>(?:\\.|(?!(?P=quote))[^\\])*)(?P=quote)""",
    re.DOTALL | re.VERBOSE,
)
_JS_LITERAL_RE = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?\*/)
    |(?P<quote>["'])(?P<body>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)
    |`(?P<template>(?:\\.|[^\\`])*)`""",
    re.DOTALL | re.VERBOSE,
)
_SHELL_LITERAL_RE = re.compile(
    r"""(?P<comment>(?<!\S)\#[^\n]*)|'(?P<single>[^']*)'|"(?P<double>(?:\\.|[^\\"])*)\"""",
    re.DOTALL | re.VERBOSE,
)
_KUBERNETES_SECRET_RE = re.compile(r"^kind:[ \t]*[\"']?Secret\b", re.MULTILINE)
_JSX_ATTRIBUTE_RE = re.compile(r"<[A-Za-z][^<>;(){}]*\s[\w-]+=$")

# The only shapes an LLM snippet may take. Anything else could smuggle arbitrary code
# (or a hardcoded default) into the repository.
_PY_SNIPPETS = ('os.environ["{v}"]', 'os.environ.get("{v}")', 'os.getenv("{v}")')
_JS_SNIPPETS = ("process.env.{v}", 'process.env["{v}"]', "import.meta.env.{v}")
_OTHER_SNIPPETS = (
    'os.Getenv("{v}")',
    'ENV["{v}"]',
    'ENV.fetch("{v}")',
    'getenv("{v}")',
    'System.getenv("{v}")',
    'Environment.GetEnvironmentVariable("{v}")',
)


def read_source(path: Path) -> str:
    """Read a file so that write_source reproduces untouched bytes and line endings exactly."""
    return path.read_bytes().decode("utf-8", "surrogateescape")


def write_source(path: Path, content: str) -> None:
    path.write_bytes(content.encode("utf-8", "surrogateescape"))


def _approved_snippet(snippet: str, env_var: str, ext: str) -> str | None:
    """Return the snippet if it is a plain read of env_var in the file's language."""
    if ext in _CONFIG_EXTS or ext in _SHELL_EXTS:
        return None
    shapes = (
        _PY_SNIPPETS if ext == ".py" else _JS_SNIPPETS if ext in _JS_EXTS else _OTHER_SNIPPETS
    )
    normalized = snippet.strip().replace("'", '"')
    return normalized if normalized in {s.format(v=env_var) for s in shapes} else None


def _parse_python(content: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(content.encode("utf-8", "surrogateescape"))
    except (SyntaxError, ValueError):
        return None


def _rewrite_python(content: str, secret: str, env_var: str, whole: str | None) -> str:
    """Replace secret in every literal. With whole=None, whole literals become f-strings too."""
    tree = _parse_python(content)
    bare_strings = {
        (node.lineno, node.col_offset)
        for node in (ast.walk(tree) if tree else ())
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }

    def repl(m: re.Match[str]) -> str:
        text = m.group(0)
        if secret not in text:
            return text
        line_start = content.rfind("\n", 0, m.start()) + 1
        before = content[line_start : m.start()]
        position = (
            content.count("\n", 0, m.start()) + 1,
            len(before.encode("utf-8", "surrogateescape")),
        )
        if m.group("comment") or position in bare_strings:
            return text.replace(secret, env_var)

        prefix = (m.group("prefix") or "").lower()
        quote, body = m.group("quote"), m.group("body")
        space = " " if before[-1:].isalnum() else ""
        if body == secret and whole is not None:
            return space + whole + (".encode()" if "b" in prefix else "")

        parts = body.split(secret)
        if "f" not in prefix:
            parts = [part.replace("{", "{{").replace("}", "}}") for part in parts]
        inner = "'" if quote[0] == '"' else '"'
        new_body = f"{{os.environ[{inner}{env_var}{inner}]}}".join(parts)
        literal = f"f{'r' if 'r' in prefix else ''}{quote}{new_body}{quote}"
        return space + literal + ('.encode("latin-1")' if "b" in prefix else "")

    return _PY_LITERAL_RE.sub(repl, content)


def _rewrite_js(content: str, secret: str, env_var: str, whole: str, jsx: bool) -> str:
    embedded = f"${{process.env.{env_var}}}"

    def repl(m: re.Match[str]) -> str:
        text = m.group(0)
        if secret not in text:
            return text
        if m.group("comment"):
            return text.replace(secret, env_var)
        template = m.group("template")
        body = m.group("body") if template is None else template
        if body == secret:
            result = whole
        elif template is not None:
            result = "`" + template.replace(secret, embedded) + "`"
        else:
            parts = [p.replace("`", "\\`").replace("${", "\\${") for p in body.split(secret)]
            result = "`" + embedded.join(parts) + "`"
        before = content[max(0, m.start() - 500) : m.start()]
        if jsx and _JSX_ATTRIBUTE_RE.search(before):
            return "{" + result + "}"
        return (" " if before[-1:].isalnum() else "") + result

    return _JS_LITERAL_RE.sub(repl, content)


def _rewrite_shell(content: str, secret: str, env_var: str) -> str:
    ref = f"${{{env_var}}}"

    def repl(m: re.Match[str]) -> str:
        text = m.group(0)
        if secret not in text:
            return text
        if m.group("comment"):
            return text.replace(secret, env_var)
        if m.group("single") is None:
            return text.replace(secret, ref)
        # Variables do not expand in single quotes: close, splice in "${VAR}", reopen.
        spliced = text.replace(secret, f"'\"{ref}\"'")
        return spliced.removeprefix("''").removesuffix("''")

    content = _SHELL_LITERAL_RE.sub(repl, content)
    content = re.sub(rf"={re.escape(secret)}(?=[\s;]|$)", lambda _m: f'="{ref}"', content)
    return content.replace(secret, ref)


def _rewrite_config(content: str, secret: str, env_var: str, ext: str) -> str:
    ref = f"${{{env_var}}}"
    whole = ref if ext == ".env" else f'"{ref}"'
    for quote in ('"', "'"):
        content = content.replace(quote + secret + quote, whole)
    if ext in (".yaml", ".yml"):
        pattern = rf"((?::|-)[ \t]+){re.escape(secret)}(?=\s|$)"
        content = re.sub(pattern, lambda m: m.group(1) + whole, content)
    return content.replace(secret, ref)


def _replace_secret_in_content(
    content: str, secret: str, env_var: str, ext: str, snippet: str | None = None
) -> tuple[str, str | None]:
    """Replace every occurrence of secret. Returns (new content, warning or None)."""
    if ext == ".py":
        must_parse = _parse_python(content) is not None
        for whole in (snippet or f'os.environ["{env_var}"]', None):
            candidate = _rewrite_python(content, secret, env_var, whole)
            if secret not in candidate and (not must_parse or _parse_python(candidate)):
                return candidate, None
        return content, "could not be rewritten safely; edit this file by hand"

    if ext in _JS_EXTS:
        whole_js = snippet or f"process.env.{env_var}"
        content = _rewrite_js(content, secret, env_var, whole_js, jsx=ext in (".jsx", ".tsx"))
        if secret in content:
            return content, "could not be rewritten safely; edit this file by hand"
        return content, None

    if ext in _SHELL_EXTS:
        return _rewrite_shell(content, secret, env_var), None

    if ext in _CONFIG_EXTS:
        content = _rewrite_config(content, secret, env_var, ext)
        if ext in (".yaml", ".yml") and _KUBERNETES_SECRET_RE.search(content):
            return content, f"kubectl does not expand ${{{env_var}}}; fill it in before you apply"
        if ext in _NO_EXPANSION_EXTS:
            return content, f"${{{env_var}}} is only expanded if this file's loader supports it"
        return content, None

    if snippet:
        for quote in ('"', "'"):
            content = content.replace(quote + secret + quote, snippet)
        if secret not in content:
            return content, "check that this file imports what the environment lookup needs"
    content = content.replace(secret, f"${{{env_var}}}")
    return content, "unsupported file type; replaced with a placeholder, finish by hand"


def _ensure_python_import_os(content: str) -> str:
    tree = _parse_python(content)
    body = tree.body if tree else []
    for node in body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is None and alias.name.split(".")[0] == "os":
                    return content

    newline = "\r\n" if "\r\n" in content else "\n"
    lines = content.split(newline)

    # Imports must follow the module docstring and any __future__ imports.
    insert_idx = 0
    for i, node in enumerate(body):
        is_docstring = (
            i == 0
            and isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
        is_future = isinstance(node, ast.ImportFrom) and node.module == "__future__"
        if not (is_docstring or is_future):
            break
        insert_idx = node.end_lineno or insert_idx
    while insert_idx < len(lines):
        stripped = lines[insert_idx].strip()
        if stripped and not stripped.startswith("#"):
            break
        insert_idx += 1

    lines.insert(insert_idx, "import os")
    if insert_idx < len(lines) - 1 and lines[insert_idx + 1].strip():
        lines.insert(insert_idx + 1, "")
    return newline.join(lines)


def apply_edits(
    file_path: str,
    findings: list[Finding],
    edits: list[PatchEdit],
    env_var_map: dict[str, str] | None = None,
    warn: Callable[[str], None] | None = None,
) -> str:
    """Return the file's content with each finding replaced by an env var reference.

    An LLM edit is used only when its snippet is a plain environment lookup;
    otherwise the deterministic rewrite for the file type applies. Warnings go to
    warn, or to stderr without it.
    """
    source = read_source(Path(file_path))
    # A file that uses only CRLF is rewritten as LF and converted back at the end.
    crlf = "\r\n" in source and source.count("\n") == source.count("\r\n")
    original = content = normalize_newlines(source) if crlf else source
    ext = _effective_ext(file_path)
    edit_map = {e.handle: e for e in edits}

    for finding in sorted(findings, key=lambda f: len(f._raw_value), reverse=True):
        if finding.file_path != file_path:
            continue
        value = finding._raw_value
        if value not in content:
            value = value.replace("\n", "\r\n")
        if value not in content:
            continue
        env_var = (env_var_map or {}).get(finding.handle, env_var_for(finding))
        edit = edit_map.get(finding.handle)
        snippet = _approved_snippet(edit.snippet, env_var, ext) if edit else None
        content, warning = _replace_secret_in_content(
            content, value, env_var, ext, snippet
        )
        if warning:
            where = f"{file_path}:{finding.line}"
            message = f"{finding.handle} ({env_var}) at {where}: {warning}"
            if warn:
                warn(message)
            else:
                print(f"Warning: {message}", file=sys.stderr)

    if ext == ".py" and content != original and re.search(r"\bos\.(environ|getenv)\b", content):
        content = _ensure_python_import_os(content)
    return content.replace("\n", "\r\n") if crlf else content


# A key block that gitleaks did not report. Without an END line it runs to the end of the text.
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN[^\n-]*PRIVATE KEY[^\n-]*-----.*?"
    r"(?:-----END[^\n-]*PRIVATE KEY[^\n-]*-----|\Z)",
    re.DOTALL,
)


def _context_around_handles(redacted: str, handles: list[str]) -> str:
    lines = redacted.splitlines()
    keep: set[int] = set()
    for i, line in enumerate(lines):
        if any(h in line for h in handles):
            keep.update(range(max(0, i - _CONTEXT_LINES), min(len(lines), i + _CONTEXT_LINES + 1)))
    out: list[str] = []
    previous = -1
    for i in sorted(keep):
        if i != previous + 1:
            out.append("...")
        out.append(lines[i])
        previous = i
    return "\n".join(out)


def build_redacted_prompt(
    findings: list[Finding], root: Path | None = None, known: list[Finding] | None = None
) -> str:
    """Describe findings to the LLM: handles plus a few redacted lines around each one.

    Values of the known findings are redacted too, although those are not described. Paths are
    shown relative to root when given. Dotenv content is never included, since it is rewritten
    deterministically and may hold secrets gitleaks missed.
    """

    def shown(file_path: str) -> str:
        path = Path(file_path)
        return str(path.relative_to(root)) if root and path.is_relative_to(root) else file_path

    parts: list[str] = []
    for file_path in dict.fromkeys(f.file_path for f in findings):
        path = Path(file_path)
        if not path.is_file() or _effective_ext(file_path) == ".env":
            continue
        # Redact every known secret, not just the ones reported for this file. Where several
        # findings share a value, the first in the list gives the handle.
        own_first = sorted(findings, key=lambda f: f.file_path != file_path)
        source = normalize_newlines(read_source(path))
        redacted = redact_snippet(source, own_first + (known or []))
        redacted = _PRIVATE_KEY_RE.sub("[private key]", redacted)
        snippet = _context_around_handles(redacted, [f.handle for f in findings])
        if snippet:
            # Undecodable bytes cannot be sent as JSON.
            snippet = snippet.encode("utf-8", "replace").decode("utf-8")
            parts.append(f"### File: {shown(file_path)}\n```\n{snippet}\n```")

    handles_summary = "\n".join(
        f"- {f.handle}: {f.provider} secret at {shown(f.file_path)}:{f.line}" for f in findings
    )
    parts.append(f"\n### Handles\n{handles_summary}")

    return "\n\n".join(parts)
