"""Local web UI: a small HTTP server on 127.0.0.1 over the same engine as the CLI.

No response ever carries a raw secret. Findings are described by handle, fingerprint,
location and env var name, code is redacted before it is serialised, and every JSON
response is checked by Leak Guard before it is written.
"""

from __future__ import annotations

import contextlib
import errno
import functools
import hmac
import importlib.util
import json
import os
import secrets
import shutil
import socket
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

from ashline import __version__, t3
from ashline.diff import current_rows, redacted_rows
from ashline.engine import (
    VAULT_NAMES,
    CheckPlan,
    Scan,
    Sweep,
    SweepError,
    config_dir,
    entry_names,
    get_commit_sha,
    get_repo_name,
    get_vault,
    load_signing_key,
    origin_url,
    provider_client,
    safe_detail,
    vault_value,
)
from ashline.receipt import evaluate_receipt, public_view, render_report
from ashline.rewriter import read_source, redact_snippet
from ashline.scanner import Finding, env_var_for
from ashline.vaults.local import LocalVault, VaultFileError
from ashline.vaults.onepassword import (
    OnePasswordError,
    OnePasswordTarget,
    SignedOutError,
    check_signed_in,
)
from ashline.verifiers import VerifyResult
from ashline.wire import LeakGuard

HOST = "127.0.0.1"
DEFAULT_PORT = 4319
_MAX_BODY = 64 * 1024

_KEY_ENVS = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "xai": ("XAI_API_KEY",),
    "openai-compatible": ("ASHLINE_API_KEY",),
}
_STATIC = {
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/logo.svg": ("logo.svg", "image/svg+xml"),
    "/static/icon.png": ("icon.png", "image/png"),
}
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(data: dict[str, Any], key: str, limit: int = 4096) -> str | None:
    """An optional string field; blank counts as absent."""
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise ApiError(400, f"Invalid {key}.")
    return value.strip() or None


# --- session --------------------------------------------------------------------------------


class Plan:
    """A previewed sweep, kept so that apply() writes exactly what was shown."""

    def __init__(self, job: Sweep, rewrites: dict[str, str], view: dict[str, Any]) -> None:
        self.id = secrets.token_urlsafe(12)
        self.job = job
        self.rewrites = rewrites
        self.originals = {path: read_source(Path(path)) for path in rewrites}
        self.view = view


class Session:
    """State behind one running UI. Raw secrets stay in memory and never enter a response."""

    def __init__(
        self,
        path: str = ".",
        vault: str = "local",
        onepassword: OnePasswordTarget = OnePasswordTarget(),
    ) -> None:
        self.path = path
        self.onepassword = onepassword
        # What the last sign-in check found, for the vault menu. Empty if it passed or never ran.
        self.onepassword_note = ""
        self.token = secrets.token_urlsafe(32)
        # Names the keys in the page's agreement. Kept for the session, so a rescan changes none.
        self.salt = secrets.token_bytes(32)
        self.default_vault = vault
        self.lock = threading.Lock()
        # Checks every JSON response. Separate from the per-sweep guard on model requests.
        self.outbound = LeakGuard()
        # Secrets that are not findings: the user's own API keys and replacement keys.
        self.protected: set[str] = set()
        for names in _KEY_ENVS.values():
            for name in names:
                self._protect(os.environ.get(name))
        self._rescan()

    def _protect(self, value: str | None) -> None:
        # Very short values would match ordinary text.
        if value and len(value) >= 8:
            self.protected.add(value)
            self.outbound.register(value)

    def _protect_new_key(self, value: str | None) -> None:
        """Keep a vault entry out of the page, unless it is only a placeholder.

        The page names variables, files and the repository. An entry with such a text is not a
        key, and hiding it would block the whole page.
        """
        if not value or len(value) < 8:
            return
        guard = LeakGuard()
        guard.register(value)
        if guard.contains_secret(json.dumps({**self.state(), "preview": None})):
            return
        self._protect(value)
        for view in (self.plan.view if self.plan else None, self.applied):
            for file in view["files"] if view else ():
                if guard.contains_secret("\n".join(row[3] for row in file["rows"])):
                    file.update(rows=[], withheld=True)

    def _rescan(self) -> None:
        scan = Scan(self.path)
        # A new guard: a value that is allowlisted by now is not a secret any more.
        guard = LeakGuard()
        for value in {*self.protected, *(f._raw_value for f in scan.findings)}:
            guard.register(value)
        self.outbound, self.scan = guard, scan
        self.scanned_at = _now()
        self.plan: Plan | None = None
        # The sweep that was applied, or that the last check used.
        self.job: Sweep | None = None
        self.applied: dict[str, Any] | None = None
        self.replaced: set[str] = set()
        self.results: dict[str, VerifyResult] = {}
        self.check_log: list[dict[str, Any]] = []
        self.checked_at: str | None = None

    # --- views ---

    def _relative(self, file_path: str) -> str:
        path = Path(file_path)
        root = self.scan.root
        shown = str(path.relative_to(root)) if path.is_relative_to(root) else file_path
        # A file can be named after the key it holds.
        return redact_snippet(shown, self.scan.findings)

    def _env_vars(self) -> dict[str, str | None]:
        """The variable for each finding, or None for a value not known to be stored."""
        # A pending preview comes first: these are the names it will write.
        job = self.plan.job if self.plan else self.job
        known = job.env_vars if job else {}
        names = entry_names(self.scan.root, self._vault_in_use())
        return {
            f.handle: known[f.handle]
            if f.handle in known
            else names.get(vault_value(f._raw_value))
            or (env_var_for(f) if f.handle in self.scan.in_tree else None)
            for f in self.scan.findings
        }

    def _vault_in_use(self) -> str:
        """The vault of the pending preview or of the last sweep, so a reload keeps it."""
        if self.plan:
            return self.plan.job.vault.name
        last = self.job.vault.name if self.job else self.default_vault
        return self._vault_of_replaced_keys(last) or last

    def _vault_of_replaced_keys(self, first: str) -> str | None:
        """The vault that Ashline stored the keys in that are gone from the code, if any.

        A key can be in more than one vault, so the given one is looked at first.
        """
        gone = [f for f in self.scan.findings if f.handle not in self.scan.in_tree]
        for vault in (first, *VAULT_NAMES):
            names = entry_names(self.scan.root, vault)
            if any(names.get(vault_value(f._raw_value)) for f in gone):
                return vault
        return None

    def _finding(
        self, f: Finding, env_vars: dict[str, str | None], plan: CheckPlan
    ) -> dict[str, Any]:
        result = self.results.get(f.handle)
        return {
            **f.to_public_dict(),
            "file_path": self._relative(f.file_path),
            "line": self.scan.lines.get(f.handle, f.line),
            "env_var": env_vars[f.handle],
            "in_working_tree": f.handle in self.scan.in_tree,
            "encoded_in_file": f.handle in self.scan.encoded,
            "in_vault_file": f.file_path == str(self.scan.root / ".env"),
            "replaced": f.handle in self.replaced,
            "console_url": plan.console_url(f),
            # Why the key is never sent to anyone, or None if a check would send it.
            "check_skipped": plan.skipped.get(f.handle),
            "old_key_status": result.old_key_status if result else None,
            "old_http_code": result.old_http_code if result else None,
            "new_key_status": result.new_key_status if result else None,
            "new_http_code": result.new_http_code if result else None,
            "verified": result.agent_claim_verified if result else False,
        }

    def state(self) -> dict[str, Any]:
        env_vars = self._env_vars()
        receipt = self.receipt()
        plan = CheckPlan(self.scan)
        return {
            "version": __version__,
            "repo": get_repo_name(str(self.scan.root)),
            "commit": self.scan.commit,
            "root": str(self.scan.root),
            "scanned_at": self.scanned_at,
            "checked_at": self.checked_at,
            "findings": [self._finding(f, env_vars, plan) for f in self.scan.findings],
            "summary": {
                "total": len(self.scan.findings),
                "in_working_tree": len(self.scan.in_tree),
                "live": sum(r.old_key_status == "live" for r in self.results.values()),
                "revoked": sum(r.old_key_status == "revoked" for r in self.results.values()),
            },
            "vaults": self._vaults(),
            "vault": self._vault_in_use(),
            "default_vault": self.default_vault,
            "vault_file_tracked": LocalVault(self.scan.root / ".env").tracked(),
            "t3_installed": t3.installed(),
            "preview": self.plan.view if self.plan else self.applied,
            "check_log": self.check_log,
            # What a check would send, shown before the user can start one.
            "check_plan": {
                "summary": plan.summary(),
                "details": plan.details(),
                "hosts": plan.hosts,
                "keys": [
                    {
                        "id": k.digest(self.salt),
                        "provider": k.provider,
                        "handles": k.handles,
                        "hosts": k.hosts,
                    }
                    for k in plan.keys
                ],
            },
            "gate": receipt["gate"],
        }

    def _vaults(self) -> list[dict[str, Any]]:
        available = {
            "local": True,
            "1password": shutil.which("op") is not None,
            "aws": importlib.util.find_spec("boto3") is not None,
        }
        labels = {"local": "Local .env", "1password": "1Password", "aws": "AWS Secrets Manager"}
        needs = {"local": "", "1password": "needs the op CLI", "aws": "needs boto3"}
        notes = {name: "" if available[name] else needs[name] for name in VAULT_NAMES}
        # State is read on every page load, so it never runs op itself.
        notes["1password"] = notes["1password"] or self.onepassword_note
        return [
            {
                "id": name,
                "label": labels[name],
                "note": notes[name],
            }
            for name in VAULT_NAMES
        ]

    def check_vault(self, data: dict[str, Any]) -> dict[str, Any]:
        """Whether op is signed in. The page asks only once 1Password is chosen."""
        problem = None
        if self._vault_name(data) == "1password":
            self.onepassword_note = ""
            try:
                check_signed_in()
            except OnePasswordError as exc:
                problem = str(exc)
                signed_out = isinstance(exc, SignedOutError)
                self.onepassword_note = "not signed in" if signed_out else "not answering"
        return {"vaults": self._vaults(), "problem": problem}

    def receipt(self) -> dict[str, Any]:
        path = self.scan.root / ".ashline" / "receipt.json"
        if not path.is_file():
            return {"exists": False, "gate": "none"}
        # The same rules as the PR Gate action, which verifies with --fail-on-unverified.
        receipt, signature, errors = evaluate_receipt(path, config_dir() / "ashline.pub", True)
        shown: dict[str, Any] | None = None
        if receipt is not None:
            shown = public_view(receipt)
            block = receipt.get("signature")
            if isinstance(block, dict):
                shown["signature"] = {k: block.get(k) for k in ("alg", "key_id", "sig")}
        commit = get_commit_sha(self.path)
        return {
            "exists": True,
            "gate": "blocked" if errors else "pass",
            "path": ".ashline/receipt.json",
            "receipt": shown,
            "signature": signature,
            "errors": [e.replace(str(self.scan.root) + os.sep, "") for e in errors],
            "comment": render_report(receipt, signature, errors),
            "head_commit": commit,
            "made_for_head": shown is not None and shown.get("commit_sha") == commit,
        }

    def code(self, data: dict[str, Any]) -> dict[str, Any]:
        """The lines that read a finding's variable now, or the problem with showing them."""
        handle = _text(data, "handle")
        f = next((f for f in self.scan.findings if f.handle == handle), None)
        if f is None:
            raise ApiError(404, "No such finding.")
        name = self._env_vars()[f.handle]
        text = self.scan.read(f.file_path, searchable_only=True)
        if text is None:
            return {"rows": [], "problem": "unreadable" if os.path.lexists(f.file_path) else "gone"}
        if name is None:
            return {"rows": [], "problem": "not_found"}
        rows = current_rows(f.file_path, text, name, self.scan.findings, self.outbound)
        if rows is None:
            return {"rows": [], "problem": "withheld"}
        return {"rows": rows, "problem": None if rows else "not_found"}

    # --- actions ---

    def rescan(self, _data: dict[str, Any]) -> dict[str, Any]:
        try:
            self._rescan()
        except RuntimeError as exc:
            raise ApiError(500, str(exc)) from None
        return self.state()

    def _vault_name(self, data: dict[str, Any]) -> str:
        name = _text(data, "vault") or self.default_vault
        if name not in VAULT_NAMES:
            raise ApiError(400, "Unknown vault. Use local, 1password, or aws.")
        return name

    def _new_job(self, vault: str) -> Sweep:
        try:
            if vault == "1password":
                return Sweep(self.scan, get_vault(vault, self.scan.root, self.onepassword))
            return Sweep(self.scan, get_vault(vault, self.scan.root))
        except Exception as exc:
            detail = safe_detail(exc)
        raise ApiError(400, f"Vault error: {detail}")

    def preview(self, data: dict[str, Any]) -> dict[str, Any]:
        """Plan a sweep and return its redacted diff. Changes no file and no vault.

        Always the built-in rewrite. Only the CLI can ask a model.
        """
        # Files can have been edited, moved or checked out again since the scan.
        self.scan.locate()
        job = self._new_job(self._vault_name(data))
        if not job.rewritable:
            raise ApiError(409, "No leaked value is left in the working tree to rewrite.")
        try:
            job.preflight()
        except (VaultFileError, SweepError) as exc:
            raise ApiError(409, str(exc)) from None
        except Exception as exc:
            raise ApiError(502, f"Vault error: {safe_detail(exc)}") from None

        try:
            job.assign()
        except Exception as exc:
            raise ApiError(502, f"Vault error: {safe_detail(exc)}") from None

        if job.vault.name == "1password":
            self.onepassword_note = ""

        warnings: list[str] = []
        rewrites = job.rewrites(warnings.append)
        view: dict[str, Any] = {
            "applied": False,
            # Made by the page itself when it opened, not by a click.
            "auto": data.get("auto") is True,
            "vault": job.vault.name,
            "warnings": [
                redact_snippet(w.replace(str(self.scan.root) + os.sep, ""), self.scan.findings)
                for w in warnings
            ],
        }
        plan = Plan(job, rewrites, view)
        view["plan_id"] = plan.id
        view["files"] = [self._file_diff(plan, *item) for item in rewrites.items()]
        # Last, because the page can ask for the state at any time.
        self.plan = plan
        return self.state()

    def cancel(self, _data: dict[str, Any]) -> dict[str, Any]:
        """Drop the pending preview."""
        self.plan = None
        return self.state()

    def _file_diff(self, plan: Plan, path: str, content: str) -> dict[str, Any]:
        findings = self.scan.findings
        rows = redacted_rows(path, plan.originals[path], content, findings, self.outbound)
        return {
            "file": self._relative(path),
            "handles": [f.handle for f in plan.job.rewritable if f.file_path == path],
            "rows": rows or [],
            "withheld": rows is None,
        }

    def apply(self, data: dict[str, Any]) -> dict[str, Any]:
        """Store the old values, write the previewed files and sign a receipt."""
        plan = self.plan
        if plan is None or _text(data, "plan_id") != plan.id:
            raise ApiError(409, "This preview is out of date. Preview the fix again.")
        self._refuse_changed_files(plan)

        key = load_signing_key()
        job = plan.job
        try:
            job.store()
        except VaultFileError as exc:
            raise ApiError(409, f"No code was changed. {exc}") from None
        except Exception as exc:
            detail = safe_detail(exc)
            raise ApiError(502, f"Vault error, no code was changed: {detail}") from None
        # A vault can take a while to answer, for example when it asks for a fingerprint.
        self._refuse_changed_files(plan)
        remaining = {f.handle for f in job.apply(plan.rewrites)}

        self.replaced |= {f.handle for f in job.rewritable} - remaining
        self.scan.in_tree = {
            h for h in self.scan.in_tree if h not in {f.handle for f in job.rewritable}
        } | remaining
        self.job, self.plan = job, None
        self.applied = {
            **plan.view,
            "applied": True,
            "plan_id": None,
            "run_command": job.run_command,
        }
        self.results, self.check_log, self.checked_at = {}, [], None
        # Keys are not rotated yet, so nothing is claimed about them until a check is run.
        job.write_receipt({}, key, "local-dev-key")
        return self.state()

    def _refuse_changed_files(self, plan: Plan) -> None:
        for path, original in plan.originals.items():
            if not Path(path).is_file() or read_source(Path(path)) != original:
                self.plan = None
                raise ApiError(
                    409,
                    "A file changed since the preview. No code was changed. "
                    "Look at the new preview before you apply it.",
                )

    def check(self, data: dict[str, Any]) -> dict[str, Any]:
        """Deterministic Check. Updates the receipt once no secret is left to rewrite.

        Sends only the keys that the request names: those the user saw with their address and
        ticked. Refused if there are keys to send and none was ticked.
        """
        vault = self._vault_name(data)
        if not self.scan.findings:
            raise ApiError(409, "There are no findings to check.")
        plan = CheckPlan(self.scan)
        named = data.get("agreed_keys")
        agreed = named if isinstance(named, list) else []
        if not plan.keep(lambda key: key.digest(self.salt) in agreed) and plan.keys:
            raise ApiError(409, "No key was sent. Tick the keys to send, then check again.")
        # A key that was replaced by hand since the scan is no longer in the code.
        self.scan.locate()
        self.replaced -= self.scan.in_tree
        if not self.scan.in_tree:
            # Nothing is left to store, so the choice of a vault no longer matters.
            vault = self._vault_in_use()
        job = self.job
        if (
            job is None
            or job.vault.name != vault
            or not all(f.handle in job.env_vars for f in self.scan.findings)
        ):
            job = self._new_job(vault)
        key = load_signing_key()
        job.in_tree = self.scan.in_tree
        try:
            # Every time: a key that was replaced by hand was never stored under its name.
            job.assign()
        except Exception as exc:
            raise ApiError(502, f"Vault error: {safe_detail(exc)}") from None

        log: list[dict[str, Any]] = []
        current: dict[str, str] = {}
        started: dict[int, tuple[float, dict[str, Any]]] = {}

        def on_key(f: Finding, old: str, new: str | None) -> None:
            for part in {new, *(new or "").split(":")}:
                self._protect_new_key(part)
            current.update(handle=f.handle, old=old.split(":")[0] if f.provider == "aws" else old)

        def on_request(request: httpx.Request) -> None:
            is_old = any(current["old"] in value for value in request.headers.values())
            entry = {
                "handle": current["handle"],
                "key": "old" if is_old else "new",
                "method": request.method,
                "url": f"https://{request.url.host}{request.url.path}",
                "http_code": None,
                "ms": None,
                "at": _now(),
            }
            log.append(entry)
            started[id(request)] = (time.perf_counter(), entry)

        def on_response(response: httpx.Response) -> None:
            begun, entry = started.pop(id(response.request))
            entry["http_code"] = response.status_code
            entry["ms"] = round((time.perf_counter() - begun) * 1000)

        hooks: dict[str, list[Callable[..., Any]]] = {
            "request": [on_request],
            "response": [on_response],
        }
        try:
            with provider_client(event_hooks=hooks) as client:
                results = job.check(client, plan, on_key=on_key)
        except RuntimeError as exc:
            raise ApiError(502, f"Vault error: {safe_detail(exc)}") from None

        self.job, self.results, self.check_log = job, results, log
        self.checked_at = _now()
        still_to_rewrite = [
            f
            for f in self.scan.findings
            if f.handle in self.scan.in_tree and f.file_path != job.vault_file
        ]
        if not still_to_rewrite:
            job.write_receipt(results, key, "local-dev-key")
        return {**self.state(), "receipt_written": not still_to_rewrite}

    # --- prompt to copy, and the optional T3 Code handoff ---

    def _target(self, data: dict[str, Any]) -> t3.Target:
        kind = _text(data, "kind", 20) or "local"
        project = _text(data, "project")
        return t3.Target(
            kind=kind,
            label=_text(data, "label", 100) or "",
            environment_id=t3.local_environment_id()
            if kind == "local"
            else _text(data, "environment_id", 200),
            ssh_host=_text(data, "ssh_host", 255),
            project=project or (str(self.scan.root) if kind == "local" else "."),
        )

    def _chosen(self, data: dict[str, Any]) -> list[Finding]:
        handles = data.get("handles")
        if handles is None:
            return self.scan.findings
        if not isinstance(handles, list):
            raise ApiError(400, "Invalid handles.")
        chosen = [f for f in self.scan.findings if f.handle in handles]
        if not chosen:
            raise ApiError(404, "No such finding.")
        return chosen

    def _to_fix(self, findings: list[Finding], vault: str) -> set[str]:
        """The keys that a sweep with this vault would take out of the code."""
        kept = str(self.scan.root / ".env") if vault == "local" else None
        return {
            f.handle
            for f in findings
            if f.handle in self.scan.in_tree and f.file_path != kept
        }

    def _t3_prompt(self, findings: list[Finding], vault: str) -> str:
        words = {"live": "still live", "revoked": "revoked", "unknown": "unknown"}
        statuses = {
            handle: words.get(r.old_key_status, "unknown")
            + (f" (HTTP {r.old_http_code})" if r.old_http_code else "")
            for handle, r in self.results.items()
        }
        return t3.build_prompt(
            findings,
            self._env_vars(),
            statuses,
            self.outbound,
            self.scan.root,
            self.scan.lines,
            to_fix=self._to_fix(findings, vault),
            by_hand=self.scan.encoded,
            vault=vault,
            vault_flags=self.onepassword.flags() if vault == "1password" else [],
            sweep_fixes_more=self._to_fix(self.scan.findings, vault)
            > self._to_fix(findings, vault),
            untrack_env=vault == "local"
            and any(f.file_path == str(self.scan.root / ".env") for f in findings)
            and LocalVault(self.scan.root / ".env").tracked(),
            revoked={h for h, r in self.results.items() if r.old_key_status == "revoked"},
            new_key_works={h for h, r in self.results.items() if r.new_key_status == "live"},
        )

    def _prompt_vault(self, data: dict[str, Any]) -> str:
        return self._vault_name(data) if _text(data, "vault") else self._vault_in_use()

    def t3_environments(self) -> dict[str, Any]:
        return {**t3.list_environments(self.outbound), "project": str(self.scan.root)}

    def t3_threads(self, data: dict[str, Any]) -> dict[str, Any]:
        return {"threads": t3.list_threads(self._target(data), self.outbound)}

    def t3_prompt(self, data: dict[str, Any]) -> dict[str, Any]:
        """The prompt, and the draft link for the chosen target."""
        prompt = self._t3_prompt(self._chosen(data), self._prompt_vault(data))
        repo = t3.github_repo(origin_url(self.path))
        link = t3.draft_link(self._target(data), prompt, _text(data, "thread_id", 200), repo)
        return {"prompt": prompt, "deep_link": link, "length": len(prompt), "raw_secrets": 0}

    def t3_send(self, data: dict[str, Any]) -> dict[str, Any]:
        """Send the prompt. The text is always built here, never taken from the request."""
        findings = self._chosen(data)
        names = ", ".join(f.handle for f in findings[:3]) + ("..." if len(findings) > 3 else "")
        target, thread_id = self._target(data), _text(data, "thread_id", 200)
        vault = self._prompt_vault(data)
        todo = "fix" if self._to_fix(findings, vault) else "finish cleanup of"
        if thread_id and target.can_run:
            t3.check_thread_id(thread_id)
            # The list in the page can be old, and t3 would deliver the prompt as an answer.
            with contextlib.suppress(t3.T3Error):
                for thread in t3.list_threads(target, self.outbound):
                    if thread["thread_id"] == thread_id and thread["waiting_for_input"]:
                        raise ApiError(
                            409, "That thread is waiting for an answer. Answer it in T3 Code first."
                        )
        return t3.send(
            target,
            self._t3_prompt(findings, vault),
            self.outbound,
            thread_id=thread_id,
            title=f"Ashline: {todo} {names}",
            worktree=_text(data, "worktree", 200),
            repo=t3.github_repo(origin_url(self.path)),
        )


# --- HTTP -----------------------------------------------------------------------------------


def _query(raw: str) -> dict[str, Any]:
    data: dict[str, Any] = {k: v[0] for k, v in parse_qs(raw).items()}
    handles = parse_qs(raw).get("handle")
    if handles:
        data["handles"] = handles
    return data


class _Handler(BaseHTTPRequestHandler):
    server: UIServer
    server_version = "Ashline"
    sys_version = ""
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        text = json.dumps(data)
        if self.server.session.outbound.contains_secret(text):
            status = 500
            text = json.dumps({"error": "Leak Guard withheld this response: it held a secret."})
        self._send(status, text.encode(), "application/json; charset=utf-8")

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        self._send(code, b'{"error": "Bad request."}', "application/json; charset=utf-8")

    def _dispatch(self) -> None:
        try:
            body = self._read_body()
            self._check_request()
            self._route(body)
        except ApiError as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except (t3.T3Error, SweepError) as exc:
            self._send_json(400, {"error": str(exc)})
        except ConnectionError:
            pass
        except Exception as exc:
            # Only the type: a message could quote file contents or a vault reply.
            self._send_json(500, {"error": f"Internal error ({type(exc).__name__})."})

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _dispatch

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= _MAX_BODY:
            raise ApiError(413 if length > 0 else 400, "The request body is too large or invalid.")
        # Read even when the request is about to be refused, so the reply is not lost to a reset.
        return self.rfile.read(length)

    def _check_request(self) -> None:
        """DNS rebinding and cross-site request defences."""
        port = self.server.server_port
        hosts = [f"{HOST}:{port}", f"localhost:{port}"]
        if port == 80:
            # Browsers leave out the default port.
            hosts += [HOST, "localhost"]
        host = self.headers.get_all("Host") or []
        if len(host) != 1 or host[0] not in hosts:
            raise ApiError(403, "Unexpected Host header.")
        path = urlsplit(self.path).path
        if self.command in ("GET", "HEAD") and not path.startswith("/api/"):
            return
        origins = self.headers.get_all("Origin") or []
        if any(origin not in [f"http://{h}" for h in hosts] for origin in origins):
            raise ApiError(403, "Cross-origin request refused.")
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            raise ApiError(403, "Cross-site request refused.")
        # These reads need the token as well: they run t3, ssh or op.
        runs_program = path == "/api/vault" or path.startswith("/api/t3/")
        if self.command not in ("GET", "HEAD") or runs_program:
            token = self.headers.get("X-Ashline-Token") or ""
            if not hmac.compare_digest(token.encode(), self.server.session.token.encode()):
                raise ApiError(403, "Missing or wrong session token. Reload the page.")

    def _route(self, body: bytes) -> None:
        session = self.server.session
        url = urlsplit(self.path)
        if self.command in ("GET", "HEAD"):
            if url.path == "/":
                page = _asset("index.html").replace(b"__ASHLINE_TOKEN__", session.token.encode())
                self._send(200, page, "text/html; charset=utf-8")
                return
            if url.path in _STATIC:
                name, content_type = _STATIC[url.path]
                self._send(200, _asset(name), content_type)
                return
            query = _query(url.query)
            reads: dict[str, Callable[[], dict[str, Any]]] = {
                "/api/state": session.state,
                "/api/receipt": session.receipt,
                "/api/code": lambda: session.code(query),
                "/api/vault": lambda: session.check_vault(query),
                "/api/t3/environments": session.t3_environments,
                "/api/t3/threads": lambda: session.t3_threads(query),
                "/api/t3/prompt": lambda: session.t3_prompt(query),
            }
            if url.path in reads:
                self._send_json(200, reads[url.path]())
                return
            raise ApiError(404, "Not found.")

        if self.command != "POST":
            raise ApiError(405, "Method not allowed.")
        actions: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "/api/scan": session.rescan,
            "/api/sweep/preview": session.preview,
            "/api/sweep/apply": session.apply,
            "/api/sweep/cancel": session.cancel,
            "/api/check": session.check,
            "/api/t3/send": session.t3_send,
        }
        if url.path not in actions:
            raise ApiError(404, "Not found.")
        if self.headers.get_content_type() != "application/json":
            raise ApiError(415, "Send JSON.")
        try:
            data = json.loads(body or b"{}")
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            raise ApiError(400, "Send a JSON object.")
        if not session.lock.acquire(blocking=False):
            raise ApiError(409, "Another action is still running.")
        try:
            result = actions[url.path](data)
        finally:
            session.lock.release()
        self._send_json(200, result)


@functools.cache
def _asset(name: str) -> bytes:
    return resources.files("ashline").joinpath("static", name).read_bytes()


class UIServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option would let a second process take over the port.
    allow_reuse_address = os.name != "nt"

    def __init__(self, session: Session, port: int) -> None:
        self.session = session
        super().__init__((HOST, port), _Handler)

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.server_port}/"

    def handle_error(self, request: Any, client_address: Any) -> None:
        # The default prints a traceback, which is only noise for a dropped connection.
        pass


def _in_use(port: int) -> bool:
    """macOS lets two programs share a port if one of them listens on every address."""
    try:
        socket.create_connection((HOST, port), timeout=1).close()
    except OSError:
        return False
    return True


def create_server(session: Session, port: int | None = None) -> UIServer:
    """Listen on 127.0.0.1. A busy port is an error only if the caller chose it."""
    try:
        if _in_use(port or DEFAULT_PORT):
            raise OSError(errno.EADDRINUSE, os.strerror(errno.EADDRINUSE))
        return UIServer(session, port or DEFAULT_PORT)
    except OSError as exc:
        if port is not None or exc.errno != errno.EADDRINUSE:
            raise
    return UIServer(session, 0)
