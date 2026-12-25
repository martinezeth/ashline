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
    ("sk-", "openai"),
    ("xoxb-", "slack"),
    ("xoxp-", "slack"),
    ("xoxa-", "slack"),
    ("xoxr-", "slack"),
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
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
# An unlabelled AWS secret key is recognised this many lines from an access key ID.
_AWS_PAIR_LINES = 5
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
    return None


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
    """gitleaks reports AWS secret keys under its generic rule; attribute them to AWS."""
    key_ids = [f for f in findings if f.provider == "aws" and is_aws_access_key_id(f._raw_value)]
    for finding, match in zip(findings, matches):
        value = finding._raw_value
        if finding.provider != "generic" or not _AWS_SECRET_RE.fullmatch(value):
            continue
        near_key_id = any(
            k.file_path == finding.file_path and abs(k.line - finding.line) <= _AWS_PAIR_LINES
            for k in key_ids
        )
        if "aws" in match.replace(value, "").lower() or (
            near_key_id and not _HEX_RE.fullmatch(value)
        ):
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
    result = subprocess.run(
        ["git", "-C", path, "rev-parse", "--show-toplevel"], capture_output=True, text=True
    )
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


def _gitleaks_env() -> dict[str, str]:
    """The environment, with git settings that keep its output in the format gitleaks reads."""
    env = dict(os.environ)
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


def run_gitleaks(
    path: str,
    staged: bool = False,
    log_opts: str | None = None,
) -> list[Finding]:
    gitleaks_bin = _find_gitleaks()
    # Always the root: gitleaks looks for .gitleaks.toml only in the folder it is given.
    root = git_root(path)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name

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
            if log_opts is not None:
                cmd.append(f"--log-opts={log_opts}")

        cmd.append(f"--exit-code={_LEAKS_EXIT_CODE}")
        result = subprocess.run(cmd, capture_output=True, text=True, env=_gitleaks_env())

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

        raw = report.read_text()
        if not raw.strip():
            return []

        return parse_gitleaks_json(raw)
    finally:
        Path(report_path).unlink(missing_ok=True)
