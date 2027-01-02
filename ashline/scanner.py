from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def generate_fingerprint(salt: bytes, raw_value: str) -> str:
    digest = hmac.new(salt, raw_value.encode(), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


class Finding:
    __slots__ = ("handle", "provider", "file_path", "line", "fingerprint", "commit", "_raw_value")

    def __init__(
        self,
        *,
        handle: str,
        provider: str,
        file_path: str,
        line: int,
        fingerprint: str,
        raw_value: str,
        commit: str = "",
    ) -> None:
        self.handle = handle
        self.provider = provider
        self.file_path = file_path
        self.line = line
        self.fingerprint = fingerprint
        self.commit = commit
        self._raw_value = raw_value

    def __repr__(self) -> str:
        return (
            f"Finding(handle={self.handle!r}, provider={self.provider!r}, "
            f"file_path={self.file_path!r}, line={self.line}, "
            f"fingerprint={self.fingerprint!r})"
        )

    def __str__(self) -> str:
        return f"{self.handle} ({self.provider}) at {self.file_path}:{self.line}"

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "provider": self.provider,
            "file_path": self.file_path,
            "line": self.line,
            "fingerprint": self.fingerprint,
        }


RULE_ID_TO_PROVIDER: dict[str, str] = {
    "github-pat": "github",
    "github-fine-grained-pat": "github",
    "github-oauth": "github",
    "github-app-token": "github",
    "aws-access-token": "aws",
    "stripe-access-token": "stripe",
    "openai-api-key": "openai",
    "anthropic-api-key": "anthropic",
    "slack-bot-token": "slack",
    "slack-user-token": "slack",
    "slack-app-token": "slack",
    "slack-webhook-url": "slack",
    "slack-legacy-token": "slack",
    "gitlab-pat": "gitlab",
    "gitlab-ptt": "gitlab",
    "gitlab-rrt": "gitlab",
    "generic-api-key": "generic",
}

PREFIX_RULES: list[tuple[str, str]] = [
    ("github_pat_", "github"),
    ("ghp_", "github"),
    ("gho_", "github"),
    ("ghu_", "github"),
    ("ghs_", "github"),
    ("sk_live_", "stripe"),
    ("sk_test_", "stripe"),
    ("rk_live_", "stripe"),
    ("rk_test_", "stripe"),
    ("pk_live_", "stripe"),
    ("pk_test_", "stripe"),
    ("sk-ant-", "anthropic"),
    ("sk-proj-", "openai"),
    ("sk-svcacct-", "openai"),
    ("sk-admin-", "openai"),
    ("sk-or-", "openrouter"),
    ("xoxb-", "slack"),
    ("xoxp-", "slack"),
    ("xoxa-", "slack"),
    ("xoxr-", "slack"),
    ("xoxs-", "slack"),
    ("xoxo-", "slack"),
    ("AKIA", "aws"),
    ("ASIA", "aws"),
]

DEFAULT_ENV_VARS: dict[str, str] = {
    "github": "GITHUB_TOKEN",
    "stripe": "STRIPE_API_KEY",
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "slack": "SLACK_TOKEN",
    "aws": "AWS_SECRET_ACCESS_KEY",
    "gitlab": "GITLAB_TOKEN",
}

_AWS_SECRET_RE = re.compile(r"[A-Za-z0-9/+]{40}")
_AWS_NAME_RE = re.compile(r"aws|secret[_-]?access[_-]?key", re.IGNORECASE)
# For these rules gitleaks' Secret is a fragment and Match is the whole secret.
_WHOLE_MATCH_RULES = frozenset({"microsoft-teams-webhook", "jwt-base64"})
# "key: value", where a block scalar puts the value on the next line.
_YAML_ENTRY_RE = re.compile(r"[\w.-]+:\s*(?:[|>][-+]?\s+)?(.*)", re.DOTALL)
# gitleaks parses the output of git log -p, so settings that change its format hide leaks.
_PLAIN_GIT_OUTPUT = {
    "color.ui": "never",
    "color.diff": "never",
    "diff.noprefix": "false",
    "diff.mnemonicPrefix": "false",
    "format.pretty": "medium",
}
# git log -p says nothing about merge commits, so a key typed while resolving a conflict would be
# missed. This shows what each merge changed compared with the branch it was made on.
_SHOW_MERGES = "--diff-merges=first-parent"
# What gitleaks passes to git log by itself. Its --log-opts replaces these.
_FULL_HISTORY = "--full-history --all --diff-filter=tuxdb"
# Set here because older versions of gitleaks do not decode base64 and hex unless told to.
_DECODE_DEPTH = "--max-decode-depth=5"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# Any code other than 0, 1 or 126, which gitleaks uses for its own purposes.
_LEAKS_EXIT_CODE = 10

_ENV_VAR_RE = re.compile(r"[^A-Za-z0-9_]")


def sanitize_env_var(name: str) -> str:
    result = _ENV_VAR_RE.sub("_", name).upper()
    if not result.strip("_"):
        return "SECRET_KEY"
    return "_" + result if result[0].isdigit() else result


def default_env_var(provider: str) -> str:
    if provider in DEFAULT_ENV_VARS:
        return DEFAULT_ENV_VARS[provider]
    return sanitize_env_var(f"{provider}_API_KEY")


def is_aws_access_key_id(value: str) -> bool:
    return value.startswith(("AKIA", "ASIA"))


def env_var_for(finding: Finding) -> str:
    if finding.provider == "aws" and is_aws_access_key_id(finding._raw_value):
        return "AWS_ACCESS_KEY_ID"
    return default_env_var(finding.provider)


def _identify_provider_from_prefix(secret: str) -> str | None:
    for prefix, provider in PREFIX_RULES:
        if secret.startswith(prefix):
            return provider
    # "sk-" alone is not enough: DeepSeek and others use it too, and a key must not be sent to
    # another company. Every older OpenAI key holds this marker.
    return "openai" if secret.startswith("sk-") and "T3BlbkFJ" in secret else None


def _derive_provider(rule_id: str, secret: str = "") -> str:
    lower = rule_id.lower()
    if lower in RULE_ID_TO_PROVIDER:
        mapped = RULE_ID_TO_PROVIDER[lower]
        if mapped != "generic":
            return mapped
        from_prefix = _identify_provider_from_prefix(secret)
        if from_prefix:
            return from_prefix
        return "generic"

    from_prefix = _identify_provider_from_prefix(secret)
    if from_prefix:
        return from_prefix

    name = lower
    suffixes = (
        "-api-key",
        "-api-token",
        "-secret-key",
        "-access-key",
        "-access-token",
        "-token",
        "-key",
        "-secret",
    )
    for suffix in suffixes:
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


def _label_aws_secrets(findings: list[Finding], matches: list[str]) -> None:
    """gitleaks reports AWS secret keys under its generic rule; attribute them to AWS.

    Only the name in the matched text counts. Another service's key can look the same and sit
    next to an AWS access key ID.
    """
    for finding, match in zip(findings, matches):
        value = finding._raw_value
        if finding.provider != "generic" or not _AWS_SECRET_RE.fullmatch(value):
            continue
        if _AWS_NAME_RE.search(match.replace(value, "")):
            finding.provider = "aws"


def _secret_value(entry: dict[str, Any]) -> str:
    """The secret itself, with LF line endings and without anything else the rule matched."""
    rule = entry.get("RuleID", "")
    secret: str = entry.get("Secret") or ""
    match: str = entry.get("Match") or ""
    if not secret or rule in _WHOLE_MATCH_RULES:
        secret = match.strip() or secret
    if rule == "kubernetes-secret-yaml" and (yaml_entry := _YAML_ENTRY_RE.fullmatch(secret)):
        secret = yaml_entry.group(1).strip()
    if len(secret) >= 2 and secret[0] == secret[-1] and secret[0] in "\"'":
        secret = secret[1:-1]
    return secret.replace("\r\n", "\n")


def parse_gitleaks_json(
    data: str | list[dict[str, Any]],
    salt: bytes | None = None,
) -> list[Finding]:
    if isinstance(data, str):
        entries: list[dict[str, Any]] = json.loads(data)
    else:
        entries = data

    if salt is None:
        salt = os.urandom(32)

    # Every field that can differ is in the key, so handles are the same on every run.
    sorted_entries = sorted(
        entries,
        key=lambda e: (
            e.get("File", ""),
            e.get("StartLine", 0),
            e.get("StartColumn", 0),
            e.get("Commit", ""),
            e.get("RuleID", ""),
            e.get("Secret") or "",
        ),
    )

    findings: list[Finding] = []
    matches: list[str] = []
    for entry in sorted_entries:
        raw_value = _secret_value(entry)
        if not raw_value:
            continue
        matches.append(entry.get("Match") or "")
        findings.append(
            Finding(
                handle=f"SEC-{len(findings) + 1:03d}",
                provider=_derive_provider(entry.get("RuleID", "unknown"), raw_value),
                file_path=entry.get("File", ""),
                line=entry.get("StartLine", 0),
                fingerprint=generate_fingerprint(salt, raw_value),
                raw_value=raw_value,
                commit=entry.get("Commit", ""),
            )
        )
    _label_aws_secrets(findings, matches)
    return findings


def git_root(path: str) -> Path:
    """Return the repository root for path; gitleaks reports files relative to it."""
    if not Path(path).is_dir():
        raise RuntimeError(f"Not a directory: {path}")
    try:
        result = subprocess.run(
            ["git", "-C", path, "rev-parse", "--show-toplevel"], capture_output=True, text=True
        )
    except FileNotFoundError as e:
        raise RuntimeError("git not found. Install git or add it to your PATH.") from e
    if result.returncode != 0:
        raise RuntimeError(f"Not a readable git repository: {path}")
    return Path(result.stdout.rstrip("\n"))


def _find_gitleaks() -> str:
    path = shutil.which("gitleaks")
    if path:
        return path
    fallback = os.path.expanduser("~/.local/bin/gitleaks")
    if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
        return fallback
    raise RuntimeError(
        "gitleaks not found. Install it from https://github.com/gitleaks/gitleaks "
        "or place the binary at ~/.local/bin/gitleaks"
    )


def _git_lines(root: Path, *args: str) -> list[str]:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    return result.stdout.split() if result.returncode == 0 else []


def _gitleaks_env(root: Path) -> dict[str, str]:
    """The environment, with git settings that keep its output in the format gitleaks reads."""
    env = dict(os.environ)
    # A file marked "-diff" or "binary" in .gitattributes would be left out of the diffs. Reading
    # the attributes from an empty tree turns that off, and real binary files are still skipped.
    empty_tree = _git_lines(root, "hash-object", "-t", "tree", os.devnull)
    if empty_tree:
        env["GIT_ATTR_SOURCE"] = empty_tree[0]
    count = int(env.get("GIT_CONFIG_COUNT") or 0)
    for i, (name, value) in enumerate(_PLAIN_GIT_OUTPUT.items(), start=count):
        env[f"GIT_CONFIG_KEY_{i}"] = name
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    env["GIT_CONFIG_COUNT"] = str(count + len(_PLAIN_GIT_OUTPUT))
    return env


def _head_has_content(root: Path) -> bool:
    """Whether HEAD holds a file that is not empty."""
    result = subprocess.run(
        ["git", "-C", str(root), "grep", "-a", "-q", "-e", "", "HEAD"], capture_output=True
    )
    return result.returncode == 0


def _without_merge_repeats(entries: list[dict[str, Any]], root: Path) -> list[dict[str, Any]]:
    """Drop what a merge commit only brought in from a commit that is reported itself."""

    def leak(entry: dict[str, Any]) -> tuple[Any, Any]:
        return entry.get("File"), entry.get("Secret")

    merges = set(_git_lines(root, "rev-list", "--merges", "--all", "HEAD")) if entries else set()
    seen = {leak(e) for e in entries if e.get("Commit") not in merges}
    kept = []
    for entry in entries:
        if entry.get("Commit") in merges:
            if leak(entry) in seen:
                continue
            seen.add(leak(entry))
        kept.append(entry)
    return kept


def run_gitleaks(
    path: str,
    staged: bool = False,
    log_opts: str | None = None,
) -> list[Finding]:
    gitleaks_bin = _find_gitleaks()
    # Always the root: gitleaks looks for .gitleaks.toml only in the folder it is given.
    root = git_root(path)

    # The report holds every raw secret, and gitleaks lets all users read it. Only this user can
    # open the folder it is in.
    folder = tempfile.mkdtemp(prefix="ashline-")
    report_path = os.path.join(folder, "report.json")

    try:
        if staged:
            cmd = [
                gitleaks_bin,
                "protect",
                "--staged",
                "--source",
                str(root),
                "--report-format",
                "json",
                "--report-path",
                report_path,
                "--no-banner",
            ]
        else:
            cmd = [
                gitleaks_bin,
                "detect",
                "--source",
                str(root),
                "--report-format",
                "json",
                "--report-path",
                report_path,
                "--no-banner",
            ]
            chosen = _FULL_HISTORY if log_opts is None else log_opts
            cmd.append(f"--log-opts={_SHOW_MERGES} {chosen}")

        cmd += [_DECODE_DEPTH, f"--exit-code={_LEAKS_EXIT_CODE}"]
        result = subprocess.run(cmd, capture_output=True, text=True, env=_gitleaks_env(root))

        # gitleaks can log a fatal scan error and still exit 0, so check both. Treating a
        # failed scan as a clean one would be a false all-clear.
        log = _ANSI_RE.sub("", result.stderr)
        errors = [line for line in log.splitlines() if re.search(r"\b(ERR|FTL)\b", line)]
        if result.returncode not in (0, _LEAKS_EXIT_CODE) or errors:
            detail = "\n".join(errors) or log.strip()
            raise RuntimeError(f"gitleaks failed (exit code {result.returncode}): {detail}")
        full_scan = not staged and log_opts is None
        if full_scan and re.search(r"\b0 commits scanned", log) and _head_has_content(root):
            raise RuntimeError(
                "gitleaks read no commits, although the repository has files. Check for git "
                'settings that hide file contents from "git log -p".'
            )

        report = Path(report_path)
        if not report.exists() or report.stat().st_size == 0:
            return []

        raw = report.read_text(encoding="utf-8")
        if not raw.strip():
            return []

        return parse_gitleaks_json(_without_merge_repeats(json.loads(raw), root))
    finally:
        shutil.rmtree(folder, ignore_errors=True)
