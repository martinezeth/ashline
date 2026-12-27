"""Blind rewriter: redacts secrets to handles, applies LLM patch edits."""

from __future__ import annotations

import ast
import json
import re
import sys
import tomllib
import warnings
from collections.abc import Callable
from pathlib import Path

from ashline.llm import PatchEdit
from ashline.scanner import Finding, env_var_for

# Lines of redacted context sent to the LLM on each side of a handle.
_CONTEXT_LINES = 5


# .env, .env.local, .env-prod, .envrc, .flaskenv and prod.env, but not .env-loader.js.
_DOTENV_NAME_RE = re.compile(r"\.env(\..*|[-_][^.]*|rc)?|\.flaskenv|.*\.env")


def is_dotenv(name: str) -> bool:
    """Whether a file with this name holds environment variables, so any line may be a secret."""
    return _DOTENV_NAME_RE.fullmatch(name.lower()) is not None


def _effective_ext(file_path: str) -> str:
    return ".env" if is_dotenv(Path(file_path).name) else Path(file_path).suffix.lower()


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
# A regular expression. Elsewhere a slash divides, or starts a comment.
_JS_REGEX = (
    r"(?:(?<=[=(,:;!&|?\[{}\n])|(?<=[=(,:;!&|?\[{}]\ )|(?<=\breturn\ ))"
    r"/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/"
)
_JS_LITERAL_RE = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?\*/)
    |(?P<regex>"""
    + _JS_REGEX
    + r""")
    |(?P<quote>["'])(?P<body>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)
    |`(?P<template>(?:\\.|[^\\`])*)`""",
    re.DOTALL | re.VERBOSE,
)
_ANSI_C_STRING_RE = re.compile(r"\$'(?:\\.|[^'\\])*(?:'|\Z)", re.DOTALL)
_HEREDOC_START_RE = re.compile(
    r"""<<(?!<)(?P<tabs>-)?[ \t]*(?P<quote>["'\\])?(?P<name>[A-Za-z_][\w.-]*)["']?"""
)
_OS_LOOKUP_RE = re.compile(r"\bos\.(environ|getenv)\b")
_KUBERNETES_SECRET_RE = re.compile(r"^kind:[ \t]*[\"']?Secret\b", re.MULTILINE)
# TypeScript files without JSX, where "<" is never a tag.
_NO_JSX_EXTS = frozenset({".ts", ".mts", ".cts"})
_ATTRIBUTE_NAME_RE = re.compile(r"(?<![\w:.$-])[\w:-]+(\s*)=\s*$")
_WORD_END_RE = re.compile(r"[\w:.$-]+$")
# Tokens that start or end something, in code and in the text of a template literal.
_JS_CODE_TOKEN_RE = re.compile(
    _JS_REGEX + r"""|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|[`{}]""", re.DOTALL
)
_JS_TEMPLATE_TOKEN_RE = re.compile(r"\\.|`|\$\{", re.DOTALL)
# What stands around a string that is the name of a property in an object.
_JS_KEY_START_RE = re.compile(r"[{,]\s*$")
_JS_KEY_END_RE = re.compile(r"\s*:")
_BLOCK_SCALAR_RE = re.compile(r"[|>][-+0-9]*\s*(#.*)?$")
_BY_HAND = "could not be rewritten safely; edit this file by hand"

# The only shapes an LLM snippet may take. Anything else could smuggle arbitrary code
# (or a hardcoded default) into the repository.
_PY_SNIPPETS = ('os.environ["{v}"]', 'os.environ.get("{v}")', 'os.getenv("{v}")')
_JS_SNIPPETS = ("process.env.{v}", 'process.env["{v}"]', "import.meta.env.{v}")
# The first one is what the built-in rewrite uses.
_SNIPPETS_BY_EXT = {
    ".go": ('os.Getenv("{v}")',),
    ".rb": ('ENV.fetch("{v}")', 'ENV["{v}"]'),
    ".java": ('System.getenv("{v}")',),
    ".kt": ('System.getenv("{v}")',),
    ".kts": ('System.getenv("{v}")',),
    ".php": ('getenv("{v}")',),
    # With the namespace, so that it works without "using System;".
    ".cs": ('System.Environment.GetEnvironmentVariable("{v}")',),
}
_OTHER_SNIPPETS = tuple(dict.fromkeys(s for group in _SNIPPETS_BY_EXT.values() for s in group))

_LINE_STRINGS = r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
_LONG_STRINGS = r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"""
_SLASH_COMMENTS = r"//[^\n]*|/\*.*?\*/"


def _literals(comments: str, strings: str) -> re.Pattern[str]:
    return re.compile(rf"(?P<comment>{comments})|(?:{strings})", re.DOTALL)


_C_LIKE_RE = _literals(_SLASH_COMMENTS, r'"""+.*?"""+|' + _LINE_STRINGS)
_LITERALS_BY_EXT = {
    ".go": _literals(_SLASH_COMMENTS, r"`[^`]*`|" + _LINE_STRINGS),
    ".rb": _literals(r"\#[^\n]*", _LONG_STRINGS),
    ".java": _C_LIKE_RE,
    ".kt": _C_LIKE_RE,
    ".kts": _C_LIKE_RE,
    ".php": _literals(_SLASH_COMMENTS + r"|\#(?!\[)[^\n]*", _LONG_STRINGS),
    ".cs": _C_LIKE_RE,
}
# Text in a heredoc can look like a string.
_HEREDOC_RE = re.compile(r"<<[~-]?[\"'`]?[A-Za-z_]|<<<[ \t]*[\"']?[A-Za-z_]")
_ANNOTATION = r"@\w[\w.:]*\s*\([^()]*$"
# What comes before a string where only a constant is allowed, so a lookup would not compile.
_CONSTANT_ONLY = {
    ".go": re.compile(r"^\s*const\b"),
    ".java": re.compile(rf"{_ANNOTATION}|\bcase\b[^:>]*$"),
    ".kt": re.compile(rf"\bconst\b|{_ANNOTATION}"),
    ".kts": re.compile(rf"\bconst\b|{_ANNOTATION}"),
    ".php": re.compile(
        r"\b(const|public|protected|private|var|static|readonly|function|fn)\b|\#\["
    ),
    ".cs": re.compile(
        r"\bconst\b|\[\s*\w[\w.:]*\s*\([^()]*$|\bcase\b[^:>]*$|\([^()]*\w[?\]>]*\s+\w+\s*=\s*$"
    ),
}
_GO_CONST_BLOCK_RE = re.compile(r"^[ \t]*const[ \t]*\((?!.*^[ \t]*\))", re.DOTALL | re.MULTILINE)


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
        _PY_SNIPPETS
        if ext == ".py"
        else _JS_SNIPPETS
        if ext in _JS_EXTS
        else _SNIPPETS_BY_EXT.get(ext, _OTHER_SNIPPETS)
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


def _template_expressions(content: str) -> list[tuple[int, int]]:
    """Where the code inside each ${...} of a JavaScript template literal starts and ends."""
    spans: list[tuple[int, int]] = []
    # For each open ${: where it starts, and how many braces are open inside it.
    open_expressions: list[list[int]] = []
    in_template = False
    position = 0
    while m := (_JS_TEMPLATE_TOKEN_RE if in_template else _JS_CODE_TOKEN_RE).search(
        content, position
    ):
        token, position = m.group(0), m.end()
        if token == "`":
            in_template = not in_template
        elif token == "${" and in_template:
            open_expressions.append([position, 0])
            in_template = False
        elif token == "{" and open_expressions:
            open_expressions[-1][1] += 1
        elif token == "}" and open_expressions:
            if open_expressions[-1][1]:
                open_expressions[-1][1] -= 1
            else:
                spans.append((open_expressions.pop()[0], m.start()))
                in_template = True
    return spans + [(start, len(content)) for start, _ in open_expressions]


def _without_literals(content: str) -> str:
    """content at the same length, with comments and the text of strings blanked out."""

    def blank(m: re.Match[str]) -> str:
        text = m.group(0)
        if m.group("comment"):
            return " " * len(text)
        if m.group("regex"):
            return "_" * len(text)
        return text[0] + "_" * (len(text) - 2) + text[-1]

    return _JS_LITERAL_RE.sub(blank, content)


def _is_jsx_attribute(code: str, end: int) -> bool | None:
    """Whether the string at end is the value of a JSX attribute. None means it is unclear.

    Walks back over earlier attributes to the tag they belong to. code has no literals left.
    """
    name = _ATTRIBUTE_NAME_RE.search(code, max(0, end - 200), end)
    if not name:
        return False
    i = name.start()
    while True:
        spaced = i
        while i and code[i - 1].isspace():
            i -= 1
        if not i:
            return False
        char = code[i - 1]
        if char == "}":
            depth = 0
            while i:
                i -= 1
                depth += {"}": 1, "{": -1}.get(code[i], 0)
                if not depth:
                    break
            if depth:
                return None
            inner = code[i + 1 :].lstrip()
            if inner.startswith(("...", "}")):
                continue  # {...props}, or a comment
        elif char in "\"'":
            i = code.rfind(char, 0, i - 1)
            if i < 0:
                return None
        elif word := _WORD_END_RE.search(code, max(0, i - 200), i):
            if code[word.start() - 1 : word.start()] == "<":
                return True
            if i == spaced or word.group(0) in ("const", "let", "var", "return"):
                return False
            i = word.start()
            continue  # an attribute without a value
        else:
            # A type argument, as in <List<Item> key="...">, looks like the end of a tag. With
            # spaces around the equals sign it is an assignment, which JSX is not written like.
            return None if char == ">" and not name.group(1) else False
        # A value: its attribute name must come right before it.
        value_name = _ATTRIBUTE_NAME_RE.search(code, max(0, i - 200), i)
        if not value_name:
            return False
        i = value_name.start()


def _rewrite_js(content: str, secret: str, env_var: str, whole: str, jsx: bool) -> str | None:
    """Replace secret in every literal, or return None if one cannot be replaced safely."""
    # A string in ${...} would need its own kind of rewrite, and quotes there are ambiguous.
    for start, end in _template_expressions(content):
        if secret in content[start:end]:
            return None
    embedded = f"${{process.env.{env_var}}}"
    code = _without_literals(content) if jsx else ""
    unclear = False

    def repl(m: re.Match[str]) -> str:
        nonlocal unclear
        text = m.group(0)
        if secret not in text:
            return text
        if m.group("comment"):
            return text.replace(secret, env_var)
        if m.group("regex"):
            return text
        template = m.group("template")
        body = m.group("body") if template is None else template
        if body == secret:
            result = whole
        elif template is not None:
            result = "`" + template.replace(secret, embedded) + "`"
        else:
            parts = [p.replace("`", "\\`").replace("${", "\\${") for p in body.split(secret)]
            result = "`" + embedded.join(parts) + "`"
        attribute = _is_jsx_attribute(code, m.start()) if jsx else False
        if attribute:
            return "{" + result + "}"
        unclear = unclear or attribute is None
        if _JS_KEY_START_RE.search(content[max(0, m.start() - 200) : m.start()]) and (
            _JS_KEY_END_RE.match(content, m.end())
        ):
            return f"[{result}]"
        return (" " if content[m.start() - 1 : m.start()].isalnum() else "") + result

    result = _JS_LITERAL_RE.sub(repl, content)
    return None if unclear or secret in result else result


def _shell_segments(content: str) -> list[tuple[str, int, int]]:
    """Split a script into (kind, start, end), so that each part can be quoted the right way.

    "plain" is unquoted, "double" is inside double quotes or a heredoc that expands variables,
    "single" is a single-quoted string with its quotes. "literal" is anything where a variable is
    not expanded or cannot be added safely. Only text in $(...) is looked into.
    """
    segments: list[tuple[str, int, int]] = []
    stack = ["plain"]
    heredocs: list[tuple[str, bool, bool]] = []  # delimiter, quoted, tabs stripped
    i, size = 0, len(content)

    def add(kind: str, end: int) -> None:
        nonlocal i
        if segments and segments[-1][0] == kind and kind != "single":
            segments[-1] = (kind, segments[-1][1], end)
        else:
            segments.append((kind, i, end))
        i = end

    while i < size:
        kind, char = stack[-1], content[i]
        if char == "\\":
            add(kind, min(i + 2, size))
        elif content.startswith("$(", i):
            stack.append("plain")
            add(kind, i + 2)
        elif char == "`":
            end = content.find("`", i + 1)
            add("literal", end + 1 if end > 0 else size)
        elif char == '"':
            if kind == "double":
                stack.pop()
            else:
                stack.append("double")
            add("plain", i + 1)
        elif kind == "double":
            add(kind, i + 1)
        elif ansi := _ANSI_C_STRING_RE.match(content, i):
            add("literal", ansi.end())
        elif char == "'":
            end = content.find("'", i + 1)
            add("single" if end > 0 else "literal", end + 1 if end > 0 else size)
        elif char == "#" and (not i or content[i - 1] in " \t\n;&|("):
            end = content.find("\n", i)
            add("comment", end if end > 0 else size)
        elif heredoc := _HEREDOC_START_RE.match(content, i):
            name = heredoc.group("name")
            heredocs.append((name, bool(heredoc.group("quote")), bool(heredoc.group("tabs"))))
            add(kind, heredoc.end())
        elif content.startswith("<<<", i):
            add(kind, i + 3)
        elif char == "\n" and heredocs:
            add(kind, i + 1)
            for name, quoted, tabs in heredocs:
                indent = r"\t*" if tabs else ""
                last = re.compile(rf"^{indent}{re.escape(name)}$", re.MULTILINE).search(content, i)
                add("literal" if quoted else "double", last.end() if last else size)
            heredocs = []
        else:
            if char == "(":
                stack.append("plain")
            elif char == ")" and len(stack) > 1:
                stack.pop()
            add(kind, i + 1)
    return segments


def _rewrite_shell(content: str, secret: str, env_var: str) -> str | None:
    """Replace secret everywhere, or return None if one cannot be replaced safely."""
    ref = f"${{{env_var}}}"
    out = []
    for kind, start, end in _shell_segments(content):
        text = content[start:end]
        if secret in text:
            if kind == "literal":
                return None
            if kind == "comment":
                text = text.replace(secret, env_var)
            elif kind == "single":
                # Variables do not expand in single quotes: close, splice in "${VAR}", reopen.
                spliced = text.replace(secret, f"'\"{ref}\"'")
                text = spliced.removeprefix("''").removesuffix("''")
            elif kind == "plain":
                text = re.sub(
                    rf"={re.escape(secret)}(?=[\s;]|$)", lambda _m: f'="{ref}"', text
                )
            text = text.replace(secret, ref)
        out.append(text)
    result = "".join(out)
    return None if secret in result else result


def _in_block_scalar(content: str, line_start: int) -> bool:
    """Whether the YAML line at line_start is text under a key that ends in | or >."""
    line = content[line_start:].split("\n", 1)[0]
    indent = len(line) - len(line.lstrip())
    for previous in reversed(content[:line_start].split("\n")):
        if not indent:
            break
        width = len(previous) - len(previous.lstrip())
        if previous.strip() and width < indent:
            if _BLOCK_SCALAR_RE.search(previous):
                return True
            indent = width
    return False


def _rewrite_config(content: str, secret: str, env_var: str, ext: str) -> str:
    """Replace only the value. Quotes around it stay, whatever they belong to."""
    ref = f"${{{env_var}}}"
    value = re.escape(secret)
    if ext == ".env":
        # Quotes around the whole value go, so that it reads like any other reference.
        content = re.sub(
            rf"""^([ \t]*(?:export[ \t]+)?[\w.-]+[ \t]*=[ \t]*)"""
            rf"""(["']){value}\2(?=[ \t]*(?:\#.*)?$)""",
            lambda m: m.group(1) + ref,
            content,
            flags=re.MULTILINE,
        )
    elif ext in (".yaml", ".yml"):
        # A bare value needs quotes, because { and } mean something in YAML.
        source = content

        def quoted(m: re.Match[str]) -> str:
            block = _in_block_scalar(source, m.start())
            return m.group(1) + (ref if block else f'"{ref}"')

        content = re.sub(
            rf"""^([ \t]*(?:-[ \t]+)*(?:-[ \t]+|[^\s"'#][^"'#\n]*?:[ \t]+|"[^"\n]*":[ \t]+))"""
            rf"""{value}(?=[ \t]*(?:[ \t]\#.*)?$)""",
            quoted,
            content,
            flags=re.MULTILINE,
        )
        # The same in a list or map in brackets, on a line that has no quotes to get wrong.
        content = re.sub(
            rf"""^([^"'#\n]*?(?:-|:)[ \t]+[\[{{](?:[^"'#\n]*[\[{{,:])?[ \t]*)"""
            rf"""{value}(?=[ \t]*[,\]}}])""",
            lambda m: f'{m.group(1)}"{ref}"',
            content,
            flags=re.MULTILINE,
        )
    return content.replace(secret, ref)


def _constant_only(code: str, end: int, ext: str) -> bool:
    """Whether the string at end is somewhere a function call is not allowed."""
    pattern = _CONSTANT_ONLY.get(ext)
    if not pattern:
        return False
    start = code.rfind("\n", 0, end) + 1
    if ext in (".java", ".cs", ".php"):
        # These end every statement with one of these characters.
        start = max(code.rfind(char, 0, end) for char in ";{}") + 1
    if pattern.search(code[start:end]):
        return True
    return ext == ".go" and _GO_CONST_BLOCK_RE.search(code[:end]) is not None


def _rewrite_strings(content: str, secret: str, env_var: str, whole: str, ext: str) -> str:
    """Replace strings that hold only the secret with a lookup, where one is allowed.

    Every other occurrence is left alone, apart from those in comments.
    """
    literal = _LITERALS_BY_EXT[ext]
    if ext in (".rb", ".php") and _HEREDOC_RE.search(content):
        return content
    if ext == ".php" and (not content.lstrip().startswith("<?php") or "?>" in content):
        return content  # text outside the PHP tags is HTML
    code = literal.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), content)

    def repl(m: re.Match[str]) -> str:
        text = m.group(0)
        if m.group("comment"):
            return text.replace(secret, env_var)
        if text[1:-1] != secret:
            return text
        before, after = content[: m.start()][-1:], content[m.end() :][:1]
        # A prefix such as C#'s @, a doubled quote inside a longer string, or a Ruby hash key.
        if before in ("@", "$", '"', "'") or before.isalnum() or after in ("\"", "'"):
            return text
        if ext == ".rb" and after == ":":
            return text
        return text if _constant_only(code, m.start(), ext) else whole

    return literal.sub(repl, content)


def _ensure_go_import_os(content: str) -> str:
    literal = _LITERALS_BY_EXT[".go"]
    if re.search(r'^[ \t]*(?:import[ \t]*\(?[ \t]*)?"os"', content, re.MULTILINE):
        return content
    code = literal.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), content)
    package = re.search(r"^[ \t]*package[ \t]+\w+[^\n]*", code, re.MULTILINE)
    if not package:
        return content
    return content[: package.end()] + '\n\nimport "os"' + content[package.end() :]


def _parses(content: str, ext: str) -> bool:
    try:
        if ext == ".json":
            json.loads(content)
        elif ext == ".toml":
            tomllib.loads(content)
    except (ValueError, RecursionError):
        return False
    return True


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
        return content, _BY_HAND

    if ext in _JS_EXTS:
        whole_js = snippet or f"process.env.{env_var}"
        rewritten = _rewrite_js(content, secret, env_var, whole_js, jsx=ext not in _NO_JSX_EXTS)
        return (content, _BY_HAND) if rewritten is None else (rewritten, None)

    if ext in _SHELL_EXTS:
        script = _rewrite_shell(content, secret, env_var)
        return (content, _BY_HAND) if script is None else (script, None)

    if ext in _CONFIG_EXTS:
        was_valid = _parses(content, ext)
        original, content = content, _rewrite_config(content, secret, env_var, ext)
        if was_valid and not _parses(content, ext):
            return original, _BY_HAND
        if ext in (".yaml", ".yml") and _KUBERNETES_SECRET_RE.search(content):
            return content, f"kubectl does not expand ${{{env_var}}}; fill it in before you apply"
        if ext in _NO_EXPANSION_EXTS:
            return content, f"${{{env_var}}} is only expanded if this file's loader supports it"
        return content, None

    if ext in _LITERALS_BY_EXT:
        whole_string = snippet or _SNIPPETS_BY_EXT[ext][0].format(v=env_var)
        content = _rewrite_strings(content, secret, env_var, whole_string, ext)
        if secret not in content:
            return content, None
        content = content.replace(secret, f"${{{env_var}}}")
        return content, "replaced with a placeholder that nothing fills in, finish by hand"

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
    first_use = next(
        (i for i, line in enumerate(content.split("\n"), 1) if _OS_LOOKUP_RE.search(line)), 0
    )
    for node in body:
        # An import further down does not help a lookup that runs before it.
        if isinstance(node, ast.Import) and node.lineno <= first_use:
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
    if not tree:  # a template, for example
        for i, line in enumerate(lines, 1):
            if line.startswith("from __future__"):
                insert_idx = i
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
    # Python and JSON cannot be parsed with a byte order mark, and it must stay the first thing.
    mark = "\ufeff" if content.startswith("\ufeff") else ""
    content = content[len(mark) :]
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

    if ext == ".py" and mark + content != original and _OS_LOOKUP_RE.search(content):
        content = _ensure_python_import_os(content)
    if ext == ".go" and mark + content != original and "os.Getenv(" in content:
        content = _ensure_go_import_os(content)
    content = mark + content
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
