"""Sweep engine shared by the CLI and the local UI, so both have the same effects."""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from ashline.consoles import get_console_url
from ashline.llm import LLMClient, LLMError, PatchEdit
from ashline.names import EntryNames
from ashline.receipt import (
    create_receipt,
    generate_keypair,
    load_private_key,
    public_pem_for,
    render_markdown,
    shown_path,
)
from ashline.rewriter import (
    apply_edits,
    build_redacted_prompt,
    normalize_newlines,
    read_source,
    write_source,
)
from ashline.scanner import (
    Finding,
    env_var_for,
    generate_fingerprint,
    git_root,
    is_aws_access_key_id,
    run_gitleaks,
    sanitize_env_var,
)
from ashline.vaults.base import VaultAdapter
from ashline.vaults.local import LocalVault
from ashline.vaults.onepassword import (
    OnePasswordEnvironment,
    OnePasswordTarget,
    OnePasswordVault,
)
from ashline.verifiers import VerifyResult, get_verifier
from ashline.wire import LeakGuard, WireLeakError

VAULT_NAMES = ("local", "1password", "aws")

# Names an LLM suggestion must not repoint at a secret.
_RESERVED_ENV_VARS = frozenset(
    {"PATH", "HOME", "SHELL", "USER", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "NODE_OPTIONS"}
)


# Bigger files are not searched for copies of a leaked value.
_MAX_SEARCHED_BYTES = 5 * 1024 * 1024
# Shorter values can be ordinary words, so a copy must stand on its own.
_MIN_SUBSTRING_LEN = 12


class SweepError(RuntimeError):
    """A sweep step failed. The message never contains a secret."""


def config_dir() -> Path:
    return Path.home() / ".config" / "ashline"


def origin_url(path: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", path, "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def on_github(url: str) -> bool:
    """Whether a remote is on github.com. Host aliases from an SSH config count too."""
    if "://" in url:
        host = urlsplit(url).hostname or ""
    else:
        host = url.split(":", 1)[0].rsplit("@", 1)[-1] if ":" in url else ""
    return re.fullmatch(r"(www\.|ssh\.)?github\.com(-[\w.-]+)?", host.lower()) is not None


def get_repo_name(path: str) -> str:
    # Drop scheme, any user:token@ credentials and host, for URL and scp-style remotes.
    url = re.sub(r"^[a-z][a-z0-9+.-]*://", "", origin_url(path), flags=re.I)
    url = url.rsplit("@", 1)[-1].rstrip("/").removesuffix(".git")
    parts = [p for p in re.split(r"[/:]", url) if p]
    return "/".join(parts[1:][-2:] or parts) or Path(path).resolve().name


def get_commit_sha(path: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True
        )
    except OSError:
        return "unknown"
    return result.stdout.strip()[:7] if result.returncode == 0 else "unknown"


def onepassword_target(
    vault: str, op_env: str | None = None, op_vault: str | None = None
) -> OnePasswordTarget:
    """Where --op-env and --op-vault point, or a SweepError if they make no sense."""
    if op_env is not None and op_vault is not None:
        raise SweepError(
            "Use --op-env or --op-vault, not both: values go to one Environment or one vault."
        )
    for flag, value in (("--op-env", op_env), ("--op-vault", op_vault)):
        if value is None:
            continue
        if vault != "1password":
            raise SweepError(f"{flag} only works with --vault 1password.")
        # op reads "-" as stdin, and other names like it as options.
        if not value or value != value.strip() or value.startswith("-"):
            raise SweepError(f"{flag} needs a name or ID that does not start with a dash or space.")
    if op_vault is not None:
        return OnePasswordTarget(vault=op_vault)
    return OnePasswordTarget() if op_env is None else OnePasswordTarget(environment=op_env)


def get_vault(
    name: str, scan_root: Path, onepassword: OnePasswordTarget = OnePasswordTarget()
) -> VaultAdapter:
    if name == "local":
        return LocalVault(env_path=scan_root / ".env")
    if name == "1password":
        return onepassword.open()
    if name == "aws":
        from ashline.vaults.aws import AWSVault

        return AWSVault()
    raise SweepError(f"Unknown vault: {name}. Use local, 1password, or aws.")


def safe_detail(exc: Exception) -> str:
    """Describe exc using its message only when that is known to hold no URL, key or payload."""
    known = isinstance(exc, (LLMError, WireLeakError, RuntimeError))
    return str(exc) if known else type(exc).__name__


def write_private_key(path: Path, pem: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    path.chmod(0o600)


def _receipt_dir(root: Path) -> Path:
    """The folder for receipts, or a SweepError if writing there could reach another place."""
    folder = root / ".ashline"
    if folder.is_symlink():
        raise SweepError(".ashline is a symbolic link, so the receipt cannot be written safely.")
    if folder.exists() and not folder.is_dir():
        raise SweepError(".ashline is not a folder, so the receipt cannot be written.")
    for name in ("receipt.json", "receipt.md"):
        if (folder / name).is_dir():
            raise SweepError(f".ashline/{name} is a folder, so the receipt cannot be written.")
    return folder


def _replace_file(path: Path, text: str) -> None:
    """Write text to path in one step. A link at path is replaced, not followed."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    try:
        with open(temporary, "x", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def load_signing_key(
    private_key: str | None = None, notify: Callable[[str], None] = lambda _message: None
) -> bytes:
    """Load the signing key, generating the default keypair only if no private key exists."""
    folder = config_dir()
    path = Path(private_key) if private_key else folder / "ashline.pem"
    if not private_key and not path.exists():
        if (folder / "ashline.pub").exists():
            raise SweepError(
                f"{folder} holds ashline.pub but not its private key, ashline.pem. Restore "
                "ashline.pem, pass --private-key, or replace both with: ashline keygen --force"
            )
        pem, public_pem = generate_keypair()
        write_private_key(path, pem)
        (folder / "ashline.pub").write_bytes(public_pem)
        notify(f"Generated keypair at {folder}")
        return pem

    failure = ""
    try:
        pem = path.read_bytes()
        load_private_key(pem)
    except (OSError, ValueError, TypeError) as exc:
        failure = type(exc).__name__
    if failure:
        # The value may be the key itself, given by mistake instead of its path.
        raise SweepError(
            f"Cannot load the Ed25519 private key file{shown_path(path)} ({failure}). Give the "
            "path to the file, not its contents."
        )
    if not private_key:
        notify(f"Using existing keypair at {folder}")
        default_pub = folder / "ashline.pub"
        if not default_pub.exists():
            default_pub.write_bytes(public_pem_for(pem))
    return pem


def provider_client(**options: Any) -> httpx.Client:
    """The client for asking providers about keys, or a SweepError if none can be created."""
    try:
        return httpx.Client(timeout=15.0, **options)
    except (ImportError, ValueError, OSError, httpx.InvalidURL) as exc:
        # The original message is left out: a proxy address can hold a password.
        failure = type(exc).__name__
    raise SweepError(
        f"Cannot connect to the key providers ({failure}). Check the proxy settings, such as "
        "ALL_PROXY, and SSL_CERT_FILE. A SOCKS proxy also needs the socksio package: "
        "pipx inject ashline-sec socksio"
    )


def entry_names(root: Path, vault: str) -> EntryNames:
    return EntryNames(config_dir() / "vault-names.json", root, vault)


def vault_value(raw: str) -> str:
    """The value a program needs, which the vault holds.

    A private key typed on one line with \\n in it only loads with real line breaks.
    """
    if "-----BEGIN" in raw and "\\n" in raw:
        return raw.replace("\\r\\n", "\n").replace("\\n", "\n")
    return raw


def assign_env_vars(
    findings: list[Finding],
    suggestions: dict[str, str],
    in_tree: set[str],
    vault: VaultAdapter,
    names: EntryNames,
) -> dict[str, str | None]:
    """Give each distinct secret its own env var name, keyed by finding handle.

    A name whose vault entry holds a different value is skipped for secrets still in
    the working tree, so storing them never overwrites an existing entry. Any other secret
    has a name only if it is known to be stored under it: the entry with the usual name could
    be an unrelated key.
    """
    by_secret: dict[str, str | None] = {}
    used: set[str] = set()
    for f in sorted(findings, key=lambda f: f.handle not in in_tree):
        raw = f._raw_value
        if raw in by_secret:
            continue
        value = vault_value(raw)
        stored_as = vault.find_key(value) if isinstance(vault, LocalVault) else None
        stored_as = stored_as or names.get(value)
        if f.handle not in in_tree:
            by_secret[raw] = stored_as
            continue
        base = sanitize_env_var(suggestions.get(f.handle) or env_var_for(f))
        if base in _RESERVED_ENV_VARS:
            base = env_var_for(f)
        var, suffix = stored_as or base, 2
        while (
            var in used
            or (vault.exists(var) and vault.get(var) != value)
            or (var != stored_as and names.used_by_another(var, value))
        ):
            var = f"{base}_{suffix}"
            suffix += 1
        by_secret[raw] = var
        used.add(var)
    return {f.handle: by_secret[f._raw_value] for f in findings}


def store_in_vault(vault: VaultAdapter, entries: dict[str, str]) -> None:
    """Store each value and read it back, so code never points at a bad entry.

    Every existing entry is compared first, so a conflict is found before anything is written.
    """

    def holds(env_var: str, value: str) -> bool:
        return (vault.get(env_var) or "").strip() == value.strip()

    missing = {}
    for env_var, value in entries.items():
        if not vault.exists(env_var):
            missing[env_var] = value
        elif not holds(env_var, value):
            raise SweepError(
                f"{env_var} in the {vault.name} vault now holds another value. Sweep again to "
                "store the old key under a new name"
            )
    for env_var, value in missing.items():
        vault.put(env_var, value)
        if not holds(env_var, value):
            raise SweepError(f"{vault.name} vault did not return the value stored for {env_var}")


def find_aws_pair(findings: list[Finding], target: Finding) -> tuple[Finding, Finding] | None:
    """Return (access key ID, secret) for target, or None if the match is ambiguous.

    Both must come from the same file and commit, and each must be the other's single closest
    candidate: a wrong pairing could report a live key as revoked.
    """

    def closest(finding: Finding) -> Finding | None:
        is_id = is_aws_access_key_id(finding._raw_value)
        others = [
            f
            for f in findings
            if f.provider == "aws"
            and is_aws_access_key_id(f._raw_value) != is_id
            and (f.file_path, f.commit) == (finding.file_path, finding.commit)
        ]
        distance = min((abs(f.line - finding.line) for f in others), default=0)
        nearest = {f._raw_value: f for f in others if abs(f.line - finding.line) == distance}
        return next(iter(nearest.values())) if len(nearest) == 1 else None

    partner = closest(target)
    back = closest(partner) if partner else None
    if partner is None or back is None or back._raw_value != target._raw_value:
        return None
    return (target, partner) if is_aws_access_key_id(target._raw_value) else (partner, target)


_STRIPE_RE = re.compile(r"Stripe(?![sd]\b)|(?<![A-Za-z])stripe(?![sd]\b)|STRIPE(?![SD]\b)")
_NOT_STRIPE_RE = re.compile(r"paystack|clerk", re.IGNORECASE)


def _names_stripe(text: str) -> bool | None:
    """Whether text says a key is Stripe's. None if it names nobody."""
    if _NOT_STRIPE_RE.search(text):
        return False
    return True if _STRIPE_RE.search(text) else None


def issued_by_stripe(root: Path, findings: list[Finding], raw: str) -> bool:
    """Whether the code that leaked raw says it is a Stripe key.

    Paystack and Clerk keys start with sk_live_ and sk_test_ too. The commits are read, not the
    files: a rewrite puts STRIPE_API_KEY in the file, which would prove nothing.
    """
    if raw.startswith("rk_"):
        return True
    verdicts: set[bool | None] = set()
    for f in findings:
        if f._raw_value != raw or not f.commit:
            continue
        name = Path(f.file_path).relative_to(root).as_posix()
        shown = subprocess.run(
            ["git", "-C", str(root), "show", f"{f.commit}:{name}"], capture_output=True
        )
        text = shown.stdout.decode("utf-8", "replace") if shown.returncode == 0 else ""
        # The line with the key is the best witness: one file can list keys of several services.
        lines = [line.replace(raw, "") for line in text.split("\n") if raw in line]
        on_line = _names_stripe("\n".join(lines))
        whole = _names_stripe(f"{name}\n{text.replace(raw, '')}")
        verdicts.add(whole if on_line is None else on_line)
    return True in verdicts and False not in verdicts


# Why a key is not sent to anyone.
SKIP_REASONS = {
    "no_check": "Ashline has no check for this provider",
    "aws_pair": "needs both the AWS access key ID and secret",
    "kind": "this kind of key cannot be checked",
    "issuer": "Ashline cannot tell who issued this key",
}


class PlannedKey:
    """One key that a check would send. Several findings can share it, such as an AWS pair."""

    def __init__(self, provider: str, key: str, hosts: tuple[str, ...]) -> None:
        self.provider = provider
        self.hosts = hosts
        self.handles: list[str] = []
        self._key = key

    def digest(self, salt: bytes) -> str:
        """Names this key without giving it away. Unlike a handle, a new scan never moves it."""
        return generate_fingerprint(salt, f"{self.provider}:{self._key}")


class CheckPlan:
    """What a Deterministic Check sends, and where. Made before anything is sent."""

    def __init__(self, scan: Scan) -> None:
        # The key to send for each finding, by handle, and why the others are not sent.
        self.old_keys: dict[str, str] = {}
        self.skipped: dict[str, str] = {}
        planned: dict[tuple[str, str], PlannedKey] = {}
        github_repo = on_github(origin_url(scan.path))
        for f in scan.findings:
            verifier = get_verifier(f.provider)
            key: str | None = f._raw_value
            if f.provider == "aws":
                # AWS can only be checked with the access key ID and secret together.
                pair = find_aws_pair(scan.findings, f)
                key = ":".join(p._raw_value for p in pair) if pair else None
            if verifier is None:
                self.skipped[f.handle] = "no_check"
            elif key is None:
                self.skipped[f.handle] = "aws_pair"
            elif not verifier.accepts(key):
                self.skipped[f.handle] = "kind"
            elif (f.provider == "github" and not github_repo) or (
                f.provider == "stripe" and not scan.is_stripe_key(key)
            ):
                # The token may belong to a company's own GitHub server, or to another service.
                self.skipped[f.handle] = "issuer"
            else:
                self.old_keys[f.handle] = key
                entry = PlannedKey(f.provider, key, verifier.hosts)
                planned.setdefault((f.provider, key), entry).handles.append(f.handle)
        self.keys = list(planned.values())
        self.count = len(self.keys)
        self.providers = list(dict.fromkeys(k.provider for k in self.keys))
        self.hosts = list(dict.fromkeys(host for k in self.keys for host in k.hosts))

    def keep(self, agreed: Callable[[PlannedKey], bool]) -> bool:
        """Drop each key that the user did not agree to send. True if any key is left."""
        kept = {handle for k in self.keys if agreed(k) for handle in k.handles}
        self.old_keys = {h: key for h, key in self.old_keys.items() if h in kept}
        return bool(self.old_keys)

    def short(self) -> str:
        """What leaves this computer, and where it goes."""
        if not self.hosts:
            return "No key will be sent: Ashline cannot check any of these keys."
        *most, last = self.hosts
        hosts = f"{', '.join(most)} and {last}" if most else last
        return f"Sends {self.count} key{'' if self.count == 1 else 's'} over HTTPS to {hosts}"

    def summary(self) -> str:
        """The same with the reason, as one sentence."""
        if not self.hosts:
            return self.short()
        reason = "it still works" if self.count == 1 else "they still work"
        return f"{self.short()} to check if {reason}."

    def details(self) -> list[str]:
        """What else a user should know before agreeing."""
        if not self.hosts:
            return []
        notes = [
            "Each key goes straight to the company that issued it, never to an Ashline server.",
            "A new key that you put in the vault is sent to the same place.",
        ]
        if "aws" in self.providers:
            notes.append("AWS gets the access key ID and a signature, never the secret key.")
        return notes

    def console_url(self, finding: Finding) -> str | None:
        """Where to revoke the key, unless that would only be a guess."""
        if self.skipped.get(finding.handle) == "issuer":
            return None
        return get_console_url(finding.provider)


def _tracked_files(root: Path) -> list[str]:
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(f"Cannot list the files git tracks in {root}")
    names = dict.fromkeys(os.fsdecode(name) for name in result.stdout.split(b"\0") if name)
    return [str(root / name) for name in names]


def _find_value(text: str, value: str) -> int:
    """Index of a copy of value in text, or -1."""
    if len(value) >= _MIN_SUBSTRING_LEN:
        return text.find(value)
    match = re.search(rf"(?<!\w){re.escape(value)}(?!\w)", text)
    return match.start() if match else -1


class Scan:
    """Findings for one repository, with absolute paths and where each secret still is.

    in_tree holds the handles whose value is in their file as it is now, and encoded those
    whose value is there in base64, URL or hex form. The others are only in git history.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        # Read first: a commit made during the scan was not scanned.
        self.commit = get_commit_sha(path)
        self.findings = run_gitleaks(path)
        self.root = git_root(path).resolve()
        for f in self.findings:
            f.file_path = str(self.root / f.file_path)
        self.in_tree: set[str] = set()
        self.encoded: set[str] = set()
        # Where each value is now. A finding holds the line of the commit that leaked it.
        self.lines: dict[str, int] = {}
        self._stripe_keys: dict[str, bool] = {}
        self.locate()

    def is_stripe_key(self, raw: str) -> bool:
        if raw not in self._stripe_keys:
            self._stripe_keys[raw] = issued_by_stripe(self.root, self.findings, raw)
        return self._stripe_keys[raw]

    def locate(self) -> None:
        """Look again at which files hold a leaked value now. Commits are not scanned again."""
        in_tree: set[str] = set()
        encoded: set[str] = set()
        for f in self.findings:
            text = self.read(f.file_path)
            index = -1 if text is None else text.find(f._raw_value)
            if text is not None and index >= 0:
                in_tree.add(f.handle)
                self.lines[f.handle] = text.count("\n", 0, index) + 1
            elif self.holds_encoded(f):
                encoded.add(f.handle)
        self.in_tree, self.encoded = in_tree, encoded
        self.find_copies()

    def read(self, file_path: str, searchable_only: bool = False) -> str | None:
        """The file with LF line endings, or None for a link or anything outside the root."""
        path = Path(file_path)
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(self.root):
            return None
        if searchable_only and path.stat().st_size > _MAX_SEARCHED_BYTES:
            return None
        text = read_source(path)
        return None if searchable_only and "\0" in text else normalize_newlines(text)

    def holds_encoded(self, finding: Finding) -> bool:
        """Whether the finding's file holds its value in another encoding."""
        text = self.read(finding.file_path, searchable_only=True)
        guard = LeakGuard()
        guard.register(finding._raw_value)
        return text is not None and guard.contains_secret(text)

    def find_copies(self) -> None:
        """Add a finding for each tracked file that holds a leaked value gitleaks saw elsewhere."""
        known = {(f.file_path, f._raw_value) for f in self.findings if f.handle in self.in_tree}
        leaks = {f._raw_value: f for f in reversed(self.findings)}
        for file_path in _tracked_files(self.root):
            text = self.read(file_path, searchable_only=True)
            for raw, leak in reversed(leaks.items()) if text else ():
                index = _find_value(text or "", raw)
                if index < 0 or (file_path, raw) in known:
                    continue
                copy = Finding(
                    handle=f"SEC-{len(self.findings) + 1:03d}",
                    provider=leak.provider,
                    file_path=file_path,
                    line=(text or "").count("\n", 0, index) + 1,
                    fingerprint=leak.fingerprint,
                    raw_value=raw,
                )
                self.findings.append(copy)
                self.in_tree.add(copy.handle)


class Sweep:
    """One sweep over a scan. Nothing is written until store() and apply()."""

    def __init__(self, scan: Scan, vault: VaultAdapter) -> None:
        self.scan = scan
        self.vault = vault
        self.findings = scan.findings
        self.in_tree = scan.in_tree
        self.vault_file = str(vault.env_path) if isinstance(vault, LocalVault) else None
        self.rewritable = [
            f for f in self.findings if f.handle in self.in_tree and f.file_path != self.vault_file
        ]
        self.guard = LeakGuard()
        for f in self.findings:
            self.guard.register(f._raw_value)
        self.names = entry_names(scan.root, vault.name)
        # Files that apply() could not write.
        self.unwritable: set[str] = set()
        # Handles that apply() replaced in the code.
        self.rewritten: set[str] = set()
        self.edits: list[PatchEdit] = []
        # None for a value that is neither in the code nor known to be in the vault.
        self.env_vars: dict[str, str | None] = {}

    @property
    def vault_file_is_committed(self) -> bool:
        """Whether a leak was found in the local vault file and git still tracks that file."""
        return (
            isinstance(self.vault, LocalVault)
            and any(f.file_path == self.vault_file for f in self.findings)
            and self.vault.tracked()
        )

    def preflight(self) -> None:
        """Raise if the receipt or a local vault is an unsafe place, or 1Password is not ready.

        Writes nothing, so callers can refuse before a model is asked or a file is changed.
        """
        _receipt_dir(self.scan.root)
        if isinstance(self.vault, LocalVault) and any(
            self.vault.find_key(vault_value(f._raw_value)) is None for f in self.rewritable
        ):
            self.vault.check_writable()
        if self.rewritable and isinstance(self.vault, (OnePasswordEnvironment, OnePasswordVault)):
            self.vault.check_ready()

    @property
    def run_command(self) -> str | None:
        """How to start the program with the values that store() put in the vault, if known."""
        if self.rewritable and isinstance(self.vault, OnePasswordEnvironment):
            return self.vault.run_command
        return None

    def model_prompt(self) -> str:
        return build_redacted_prompt(self.rewritable, self.scan.root, self.findings)

    def ask_model(self, client: LLMClient) -> None:
        self.edits = client.get_patch_edits(self.model_prompt())

    def assign(self) -> None:
        self.env_vars = assign_env_vars(
            self.findings,
            {e.handle: e.env_var for e in self.edits},
            self.in_tree,
            self.vault,
            self.names,
        )

    def _entries(self, findings: list[Finding]) -> dict[str, str]:
        """Vault entries for findings: variable name to value."""
        return {
            name: vault_value(f._raw_value) for f in findings if (name := self.env_vars[f.handle])
        }

    def store(self) -> None:
        store_in_vault(self.vault, self._entries(self.rewritable))
        in_use = [f for f in self.findings if f.handle in self.in_tree]
        if isinstance(self.vault, LocalVault) and (self.rewritable or self.vault.env_path.exists()):
            # Also if nothing was written: the replacement key goes into the same file.
            self.vault.ensure_gitignore()
        self.names.remember({value: name for name, value in self._entries(in_use).items()})

    def rewrites(self, warn: Callable[[str], None] | None = None) -> dict[str, str]:
        """New content for each file that needs rewriting."""
        env_vars = {handle: name for handle, name in self.env_vars.items() if name}
        return {
            path: apply_edits(
                path,
                [f for f in self.rewritable if f.file_path == path],
                self.edits,
                env_vars,
                warn,
            )
            for path in sorted({f.file_path for f in self.rewritable})
        }

    def apply(self, rewrites: dict[str, str]) -> list[Finding]:
        """Write the files. Returns findings whose secret is still in the new content.

        Also brings scan.encoded up to date: a rewrite can leave an encoded copy behind, or
        replace the text that held one.
        """
        self.unwritable = set()
        for path, content in rewrites.items():
            try:
                write_source(Path(path), content)
            except OSError:
                # The other files are still worth rewriting, and every value is in the vault.
                self.unwritable.add(path)
        remaining = [
            f
            for f in self.rewritable
            if f.file_path in self.unwritable
            or f._raw_value in normalize_newlines(rewrites.get(f.file_path, ""))
        ]
        self.rewritten = {f.handle for f in self.rewritable} - {f.handle for f in remaining}
        plain = self.in_tree - {f.handle for f in self.rewritable}
        plain |= {f.handle for f in remaining}
        self.scan.encoded = {
            f.handle
            for f in self.findings
            if f.handle not in plain and self.scan.holds_encoded(f)
        }
        return remaining

    def _vault_entry(self, finding: Finding) -> str | None:
        name = self.env_vars[finding.handle]
        # An empty entry is waiting for its new key. It is not a key to check.
        return (self.vault.get(name) or None) if name else None

    def check(
        self,
        http_client: httpx.Client,
        plan: CheckPlan,
        on_result: Callable[[Finding, VerifyResult], None] = lambda _f, _r: None,
        on_key: Callable[[Finding, str, str | None], None] = lambda _f, _old, _new: None,
    ) -> dict[str, VerifyResult]:
        """Deterministic Check: ask each provider about its old key, and new key if replaced.

        Sends only what is in plan, which the user has agreed to. on_key receives raw keys just
        before they are checked; callers must not output them.
        """
        results: dict[str, VerifyResult] = {}
        for f in self.findings:
            verifier_cls = get_verifier(f.provider)
            old_key = plan.old_keys.get(f.handle)
            if verifier_cls is None or old_key is None:
                continue
            new_key = self._vault_entry(f)
            if f.provider == "aws":
                pair = find_aws_pair(self.findings, f) or ()
                new_parts = [self._vault_entry(p) for p in pair]
                new_key = ":".join(p for p in new_parts if p) if all(new_parts) else None
            if new_key == vault_value(old_key):
                new_key = None
            on_key(f, old_key, new_key)
            result = verifier_cls.verify(old_key, new_key=new_key, http_client=http_client)
            results[f.handle] = result
            on_result(f, result)
        return results

    def write_receipt(
        self, results: dict[str, VerifyResult], private_key_pem: bytes, key_id: str
    ) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        for f in self.findings:
            vr = results.get(f.handle)
            entries.append(
                {
                    "handle": f.handle,
                    "provider": f.provider,
                    "fingerprint": f.fingerprint,
                    "vault": self.vault.name,
                    "env_var": self.env_vars[f.handle],
                    "old_key_status": vr.old_key_status if vr else "unknown",
                    "old_http_code": vr.old_http_code if vr else None,
                    "new_key_status": vr.new_key_status if vr else "unknown",
                    "new_http_code": vr.new_http_code if vr else None,
                    "agent_claim_verified": vr.agent_claim_verified if vr else False,
                }
            )
        receipt = create_receipt(
            repo=get_repo_name(str(self.scan.root)),
            commit_sha=self.scan.commit,
            event_type="leak",
            wire_secrets_sent=self.guard.wire_secrets_sent,
            findings=entries,
            private_key_pem=private_key_pem,
            key_id=key_id,
        )
        out_dir = _receipt_dir(self.scan.root)
        out_dir.mkdir(exist_ok=True)
        _replace_file(out_dir / "receipt.json", json.dumps(receipt, indent=2) + "\n")
        _replace_file(out_dir / "receipt.md", render_markdown(receipt))
        return receipt
