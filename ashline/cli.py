"""Ashline CLI: scan, sweep, verify, ui, keygen, agent."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, NoReturn, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from ashline import __version__

if TYPE_CHECKING:
    from ashline.engine import CheckPlan, Sweep
    from ashline.scanner import Finding
    from ashline.verifiers import VerifyResult

app = typer.Typer(
    name="ashline",
    help=(
        "Find leaked secrets, rewrite them without showing them to a model, and check with "
        "the provider that the old keys are revoked."
    ),
    epilog="Coding agents: run 'ashline agent' first. It prints the steps and the rules.",
    # Tracebacks must never print local variables: they can hold raw secrets.
    pretty_exceptions_show_locals=False,
)
console = Console()

# The logo and the name.
_BANNER = """\
    ▄▄▄▄     ▄▀█ █▀ █ █ █   █ █▄ █ █▀▀
▄▄▄ ████ ▄   █▀█ ▄█ █▀█ █▄▄ █ █ ▀█ ██▄
▄▄▄▄▄▄▄▄▄▄   """

_SCAN_EXIT_CODES = (
    "Exit codes: 0 no secrets found, 1 secrets found, 2 the scan could not run "
    "(invalid path or gitleaks failure)."
)
_SWEEP_EXIT_CODES = (
    "Exit codes: 0 no old key is known to be live, 1 an old key is still live, 2 the sweep "
    "or its check could not run. Exit 0 does not prove revocation: keys reported as unknown are "
    "not proven revoked. Use 'ashline verify' for that."
)
_VERIFY_EXIT_CODES = (
    "Exit codes: 0 the signature is valid and every old key is revoked, 1 anything else, "
    "including a missing receipt or an unknown key status."
)


def _fail_with(message: str, code: int) -> NoReturn:
    _fail(message, code)


def _fail(message: str, code: int = 1) -> NoReturn:
    console.print(f"[red]Error:[/red] {escape(message)}", soft_wrap=True)
    raise typer.Exit(code)


def _print_nothing_found() -> None:
    console.print("[green]No known key patterns found.[/green]")
    console.print(
        "[dim]This does not prove there are none: gitleaks can miss an unusual key. You can add "
        "your own rules in .gitleaks.toml.[/dim]",
        soft_wrap=True,
    )


def _print_json(data: dict[str, Any]) -> None:
    typer.echo(json.dumps(data, indent=2))


@app.command(epilog=_SCAN_EXIT_CODES)
def scan(
    path: str = typer.Argument(".", help="Repository path to scan"),
    staged: bool = typer.Option(False, "--staged", help="Scan staged changes only"),
    log_opts: Optional[str] = typer.Option(
        None, "--log-opts", help="Git log options for commit range"
    ),
    as_json: bool = typer.Option(False, "--json", help="Print redacted JSON on stdout"),
) -> None:
    """Run gitleaks to find leaked secrets."""
    from ashline.scanner import run_gitleaks

    try:
        findings = run_gitleaks(path, staged=staged, log_opts=log_opts)
    except (RuntimeError, OSError, ValueError) as e:
        # A ValueError (unreadable report) could quote the report, so only its type is shown.
        detail = str(e) if isinstance(e, RuntimeError) else f"Scan failed: {type(e).__name__}"
        if as_json:
            _print_json({"error": detail})
            raise typer.Exit(2)
        _fail(detail, code=2)

    if as_json:
        _print_json({"count": len(findings), "findings": [f.to_public_dict() for f in findings]})
        raise typer.Exit(1 if findings else 0)

    if not findings:
        _print_nothing_found()
        raise typer.Exit(0)

    table = Table(title="Leaked Secrets Found")
    table.add_column("Handle", style="bold")
    table.add_column("Provider")
    # Folded, not cut off: in a CI log this is the only place that names the file.
    table.add_column("File", overflow="fold")
    table.add_column("Line")
    table.add_column("Fingerprint")

    for f in findings:
        table.add_row(
            f.handle,
            escape(f.provider),
            escape(f.file_path),
            str(f.line),
            f.fingerprint[:32] + "...",
        )

    console.print(table)
    console.print(f"\n[yellow]{len(findings)} secret(s) found.[/yellow]")
    raise typer.Exit(1)


@app.command(epilog=_SWEEP_EXIT_CODES)
def sweep(
    path: str = typer.Argument(".", help="Repository path to sweep"),
    vault: str = typer.Option("local", "--vault", help="Vault backend: local, 1password, aws"),
    op_env: Optional[str] = typer.Option(
        None,
        "--op-env",
        help=(
            "1Password Environment, by name or ID. Needs --vault 1password. Without it, "
            "'ashline' is used, and created if it does not exist"
        ),
    ),
    op_vault: Optional[str] = typer.Option(
        None,
        "--op-vault",
        help=(
            "Store items in this regular 1Password vault instead of an Environment. Needs "
            "--vault 1password"
        ),
    ),
    model: Optional[str] = typer.Option(
        None, "--model", help="LLM model ID. Required when a BYO LLM provider is used"
    ),
    provider: Optional[str] = typer.Option(
        None, "--provider", help="Optional BYO LLM provider; needs --model"
    ),
    base_url: Optional[str] = typer.Option(None, "--base-url", help="Custom LLM base URL"),
    no_llm: bool = typer.Option(
        False, "--no-llm", help="Use only the built-in rewrite, even if LLM settings are present"
    ),
    key_id: str = typer.Option("local-dev-key", "--key-id", help="Key ID for receipt signing"),
    private_key: Optional[str] = typer.Option(
        None, "--private-key", help="Path to Ed25519 private key PEM"
    ),
    check: Optional[bool] = typer.Option(
        None,
        "--verify/--no-verify",
        show_default=False,
        help=(
            "--verify agrees to send each old key over HTTPS to the API of the company that "
            "issued it, such as api.github.com, to test if it still works. --no-verify sends no "
            "key. With neither, sweep asks first, and sends no key if it cannot ask"
        ),
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y", help="Never pause or ask. Sends no key unless --verify is given too"
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show the changes with the secrets hidden, and write nothing"
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Print redacted JSON on stdout, messages on stderr, and never pause"
    ),
) -> None:
    """Rewrite leaked secrets, store them in a vault, check the old keys, sign a receipt.

    The check is optional. It sends each old key over HTTPS straight to the API of the company
    that issued it, never to an Ashline server, and only after you agree. With --no-verify, the
    local vault and no model, nothing leaves this computer.
    """
    options = _SweepOptions(
        path=path, vault=vault, model=model, provider=provider, base_url=base_url, no_llm=no_llm,
        key_id=key_id, private_key=private_key, check=check, pause=not (yes or as_json),
        dry_run=dry_run, op_env=op_env, op_vault=op_vault,
    )
    if not as_json:
        _sweep(options, {})
        return
    data: dict[str, Any] = {}
    console.stderr = True
    try:
        _sweep(options, data)
    finally:
        console.stderr = False
        if data:
            _print_json(data)


class _SweepOptions(NamedTuple):
    path: str
    vault: str
    model: str | None
    provider: str | None
    base_url: str | None
    no_llm: bool
    key_id: str
    private_key: str | None
    # True and False are answers given in advance. None means that the user must be asked.
    check: bool | None
    pause: bool
    dry_run: bool
    op_env: str | None
    op_vault: str | None


def _relative(path: str, root: Path) -> str:
    return str(Path(path).relative_to(root))


def _sweep_json(
    job: Sweep,
    original_places: dict[str, str],
    results: dict[str, VerifyResult],
    warnings: list[str],
    plan: CheckPlan,
    ran: bool,
) -> dict[str, Any]:
    """What a program needs to know about a sweep. Holds no secret."""
    from ashline.engine import SKIP_REASONS

    findings: list[dict[str, Any]] = []
    for f in job.findings:
        result = results.get(f.handle)
        findings.append(
            {
                **f.to_public_dict(),
                "file_path": _relative(f.file_path, job.scan.root),
                "location": original_places[f.handle],
                "env_var": job.env_vars.get(f.handle),
                "rewritten": f.handle in job.rewritten,
                "revoke_url": plan.console_url(f),
                "check_skipped": SKIP_REASONS.get(plan.skipped.get(f.handle, "")),
                "old_key_status": result.old_key_status if result else "unknown",
                "old_http_code": result.old_http_code if result else None,
                "new_key_status": result.new_key_status if result else "unknown",
                "new_http_code": result.new_http_code if result else None,
                "verified": result.agent_claim_verified if result else False,
            }
        )
    return {
        "count": len(findings),
        "vault": job.vault.name,
        "check": {"ran": ran, "keys": plan.count, "sends_to": plan.hosts},
        "findings": findings,
        "warnings": [w.replace(str(job.scan.root) + os.sep, "") for w in warnings],
    }


def _show_plan(job: Sweep, rewrites: dict[str, str]) -> list[dict[str, Any]]:
    """Print what a sweep would change, and return the same for JSON."""
    from ashline.diff import as_text, redacted_rows
    from ashline.rewriter import read_source

    files: list[dict[str, Any]] = []
    for path, content in rewrites.items():
        rows = redacted_rows(path, read_source(Path(path)), content, job.findings, job.guard)
        name = _relative(path, job.scan.root)
        files.append({"file": name, "diff": None if rows is None else as_text(rows)})
        console.print(f"\n[bold]{escape(name)}[/bold]", soft_wrap=True)
        if rows is None:
            console.print("  [yellow]Not shown: an encoded copy of a secret is nearby.[/yellow]")
        for kind, _old, _new, text in rows or []:
            style = {"-": "red", "+": "green"}.get(kind, "dim")
            sign = {"=": " ", "@": "..."}.get(kind, kind)
            console.print(f"  {sign} {text}", style=style, markup=False, soft_wrap=True)
    return files


def _sweep(options: _SweepOptions, data: dict[str, Any]) -> None:
    """Run a sweep. data is filled with the JSON result."""
    path, vault, model, provider, base_url = options[:5]
    no_llm, key_id, private_key, check = options[5:9]

    def _fail(message: str, code: int) -> NoReturn:
        data.clear()
        data["error"] = message
        _fail_with(message, code)

    from ashline.engine import (
        VAULT_NAMES,
        CheckPlan,
        Scan,
        Sweep,
        get_vault,
        load_signing_key,
        onepassword_target,
        provider_client,
        safe_detail,
    )
    from ashline.llm import LLMClient, llm_requested
    from ashline.receipt import HISTORY_NOTE

    if vault not in VAULT_NAMES:
        _fail(f"Unknown vault: {vault}. Use local, 1password, or aws.", code=2)
    try:
        target = onepassword_target(vault, options.op_env, options.op_vault)
    except RuntimeError as exc:
        _fail(str(exc), code=2)

    try:
        scanned = Scan(path)
    except (RuntimeError, OSError, ValueError) as e:
        _fail(str(e) if isinstance(e, RuntimeError) else f"Scan failed: {type(e).__name__}", code=2)
    findings = scanned.findings

    if not findings:
        data.update(count=0, findings=[])
        _print_nothing_found()
        raise typer.Exit(0)

    console.print(f"[yellow]Found {len(findings)} secret(s). Starting sweep...[/yellow]")

    # Anything that can fail on configuration happens before files are touched.
    pk_pem = b""
    try:
        if not options.dry_run:
            pk_pem = load_signing_key(
                private_key, lambda m: console.print(f"[dim]{escape(m)}[/dim]")
            )
    except RuntimeError as exc:
        _fail(str(exc), code=2)
    try:
        job = Sweep(scanned, get_vault(vault, scanned.root, target))
    except Exception as exc:
        known = isinstance(exc, RuntimeError)
        _fail(str(exc) if known else f"Vault error: {type(exc).__name__}", code=2)
    try:
        job.preflight()
        if check is not False and not options.dry_run:
            # Bad proxy settings must show up now, not after the code is rewritten.
            provider_client().close()
    except Exception as exc:
        known = isinstance(exc, RuntimeError)
        detail = str(exc) if known else f"Vault error: {type(exc).__name__}."
        if not detail.endswith((".", ")")):
            detail += "."
        _fail(f"{detail} Nothing in the repository was changed.", code=2)

    for f in findings:
        if f.handle not in job.in_tree | scanned.encoded:
            console.print(f"  {f.handle}: only in git history, no file to rewrite")

    plan = CheckPlan(scanned)
    use_llm = not no_llm and llm_requested(provider, model, base_url)
    if use_llm and job.rewritable:
        try:
            # Configuration errors are reported before any file is touched.
            client = LLMClient(
                provider=provider, model=model, base_url=base_url, leak_guard=job.guard
            )
        except Exception as exc:
            _fail(f"LLM configuration error: {safe_detail(exc)}", code=2)
        try:
            with client:
                job.ask_model(client)
        except Exception as exc:
            console.print(f"[red]LLM error:[/red] {escape(safe_detail(exc))}")
            console.print("[yellow]Falling back to deterministic mode.[/yellow]")

    # Vault first: if storing fails, the code still works and nothing is lost.
    warnings: list[str] = []
    places = {
        f.handle: "working_tree"
        if f.handle in job.in_tree
        else "encoded" if f.handle in scanned.encoded else "git_history"
        for f in findings
    }
    try:
        job.assign()
        if not options.dry_run:
            job.store()
    except Exception as exc:
        _fail(f"Vault error, no code was changed: {safe_detail(exc)}", code=2)

    rewrites = job.rewrites(warnings.append)
    for warning in warnings:
        typer.echo(f"Warning: {warning}", err=True)
    if options.dry_run:
        files = _show_plan(job, rewrites)
        data.update(
            _sweep_json(job, places, {}, warnings, plan, ran=False),
            dry_run=True,
            files=files,
            receipt=None,
        )
        console.print("\n[green]Preview only. Nothing was changed.[/green]")
        return

    for f in job.apply(rewrites):
        why = ", which could not be written" if f.file_path in job.unwritable else ""
        console.print(f"[red]  {f.handle}: still present in {escape(f.file_path)}{why}[/red]")
    for f in findings:
        if f.handle in scanned.encoded:
            shown = escape(str(Path(f.file_path).relative_to(scanned.root)))
            console.print(
                f"[yellow]  {f.handle}: still in {shown}, but encoded: replace it by hand[/yellow]"
            )
    if job.vault_file_is_committed:
        console.print(
            "[yellow]  .env is committed to git. It is also the local vault, so it was not "
            "rewritten; untrack it with: git rm --cached .env[/yellow]"
        )

    stored = {f.handle for f in job.rewritable}
    console.print("\n[bold]Rotation instructions:[/bold]")
    for f in findings:
        where = f"  {f.handle} ({escape(f.provider)})"
        url = plan.console_url(f)
        if url:
            console.print(f"{where}: Revoke at {url}")
        else:
            console.print(f"{where}: Revoke the old key with the company that issued it")
        if f.handle in stored:
            console.print(
                f"    Old value stored as {job.env_vars[f.handle]} in {job.vault.name}; "
                "replace it with the new key"
            )
    console.print(f"[dim]  {HISTORY_NOTE}[/dim]")
    if job.run_command:
        console.print(
            f"\n[bold]Run your app with:[/bold] {escape(job.run_command)}",
            soft_wrap=True,
            highlight=False,
        )

    results: dict[str, VerifyResult] = {}
    check_failed = False
    ran = check is not False and _agreed(plan, options)
    if ran:
        http_client = provider_client()
        try:
            results = job.check(http_client, plan, on_result=_print_check)
        except RuntimeError as exc:
            # The code is already rewritten, so a receipt without any verdict is still written.
            check_failed = True
            console.print(f"[red]The check stopped:[/red] {escape(safe_detail(exc))}")
        finally:
            http_client.close()
    else:
        console.print("\n[bold]Not checked. No key was sent to a provider.[/bold]")
        if vault == "local" and not use_llm:
            console.print("  Nothing left this computer.")

    job.write_receipt(results, pk_pem, key_id)
    out_dir = scanned.root / ".ashline"
    data.update(
        _sweep_json(job, places, results, warnings, plan, ran=ran),
        dry_run=False,
        receipt=".ashline/receipt.json",
        run_command=job.run_command,
    )
    console.print(f"\n[green]Receipt written to {escape(str(out_dir / 'receipt.json'))}[/green]")
    console.print(f"[green]Markdown written to {escape(str(out_dir / 'receipt.md'))}[/green]")

    live = [h for h, r in results.items() if r.old_key_status == "live"]
    unproven = [
        f.handle
        for f in findings
        if f.handle not in results or results[f.handle].old_key_status == "unknown"
    ]
    if unproven:
        console.print(f"[yellow]Not proven revoked: {', '.join(unproven)}[/yellow]")
    if live:
        console.print(f"[red]Unrevoked Key: {', '.join(live)} (Old Key Still Live)[/red]")
        raise typer.Exit(1)
    if check_failed:
        raise typer.Exit(2)


def _agreed(plan: CheckPlan, options: _SweepOptions) -> bool:
    """Say what a check would send and where. True if the user agreed to send any key.

    Takes the keys that the user held back out of plan.
    """
    from ashline.engine import SKIP_REASONS

    console.print("\n[bold]Deterministic Check (optional):[/bold]")
    console.print(f"  {plan.summary()}", soft_wrap=True)
    for key in plan.keys:
        verb = "goes" if len(key.handles) == 1 else "go"
        console.print(
            f"    {', '.join(key.handles)} ({escape(key.provider)}) {verb} to "
            f"{', '.join(key.hosts)}",
            soft_wrap=True,
        )
    for handle, reason in plan.skipped.items():
        console.print(f"    {handle}: not sent, {SKIP_REASONS[reason]}.", soft_wrap=True)
    for note in plan.details():
        console.print(f"  {note}", soft_wrap=True)
    if not plan.hosts:
        return False
    console.print("  --no-verify skips this check, so no key is sent.")
    if not (options.pause and _can_ask()):
        if options.check is None:
            console.print("[yellow]  Not sent: nobody agreed. Add --verify to agree.[/yellow]")
        return options.check is True
    if options.check:
        console.print("\n[bold]Press Enter after rotating your keys to verify...[/bold]")
        input()
        return True
    console.print("\n[bold]Revoke the old keys first, then answer for each key.[/bold]")
    console.print("  Type y and press Enter to send it. Enter alone means no.")
    try:
        chosen = [
            key
            for key in plan.keys
            if typer.confirm(
                f"Send {', '.join(key.handles)} ({key.provider}) to {', '.join(key.hosts)}?",
                default=False,
            )
        ]
        return plan.keep(lambda key: key in chosen)
    except typer.Abort:
        # Ctrl+C or no answer is a no. The code is already fixed, so the receipt still follows.
        console.print()
        return False


def _print_check(finding: Finding, result: VerifyResult) -> None:
    from ashline.receipt import UNKNOWN_NOTE

    status = result.old_key_status
    color = {"revoked": "green", "live": "red"}.get(status, "yellow")
    note = " Old Key Still Live" if status == "live" else ""
    console.print(
        f"  {finding.handle}: old_key=[{color}]{status}[/{color}] ({result.old_http_code}){note}"
    )
    if status == "unknown" and result.old_http_code == 403:
        console.print(f"    [yellow]{UNKNOWN_NOTE}[/yellow]")
    elif status == "unknown" and result.old_http_code == 401:
        console.print(
            "    [yellow]The provider refused the key, but it can refuse a working key the same "
            "way, so this does not prove it is revoked.[/yellow]"
        )


@app.command(epilog=_VERIFY_EXIT_CODES)
def verify(
    receipt_path: str = typer.Option(
        ".ashline/receipt.json", "--receipt", help="Path to receipt JSON"
    ),
    pubkey: Optional[str] = typer.Option(None, "--pubkey", help="Path to Ed25519 public key PEM"),
    fail_on_unverified: bool = typer.Option(
        False,
        "--fail-on-unverified",
        help="Also fail if a finding is not fully verified, e.g. its new key is not live",
    ),
    report: Optional[str] = typer.Option(
        None, "--report", help="Write a Markdown verification report to this path"
    ),
    as_json: bool = typer.Option(False, "--json", help="Print redacted JSON on stdout"),
) -> None:
    """Verify a signed receipt."""
    from ashline.receipt import evaluate_receipt, public_view, render_report

    pub_path = Path(pubkey) if pubkey else Path.home() / ".config" / "ashline" / "ashline.pub"
    receipt, signature, errors = evaluate_receipt(
        receipt_path, pub_path, fail_on_unverified, "" if pubkey else " (pass --pubkey)"
    )

    report_failed = False
    if report:
        try:
            Path(report).parent.mkdir(parents=True, exist_ok=True)
            Path(report).write_text(render_report(receipt, signature, errors), encoding="utf-8")
        except OSError as exc:
            # Shown on stderr, so that --json output stays valid. The verdict still follows.
            report_failed = True
            typer.echo(f"Error: cannot write the report ({type(exc).__name__}): {report}", err=True)

    if as_json:
        _print_json(
            {
                "verified": not errors,
                "signature": signature,
                "errors": errors,
                # Contents are unauthenticated unless the signature is valid.
                "receipt": public_view(receipt) if receipt and signature == "valid" else None,
            }
        )
        raise typer.Exit(1 if errors or report_failed else 0)

    if errors or receipt is None:
        console.print("[red]Receipt verification: FAIL[/red]")
        console.print(f"  Signature: {signature}")
        for err in errors:
            console.print(f"  [red]- {escape(err)}[/red]", soft_wrap=True)
        raise typer.Exit(1)

    console.print("[green]Receipt verification: PASS[/green]")
    console.print(f"  Signature: {signature}")
    console.print(f"  Receipt ID: {escape(str(receipt.get('receipt_id')))}")
    console.print(f"  Leak Guard blocked requests: {receipt.get('wire_secrets_sent')}")
    console.print(f"  Findings: {len(receipt['findings'])} (all old keys revoked)")
    if report_failed:
        raise typer.Exit(1)


@app.command()
def ui(
    path: str = typer.Argument(".", help="Repository path to open"),
    port: Optional[int] = typer.Option(
        None,
        "--port",
        min=1,
        max=65535,
        help="Port on 127.0.0.1. Without it, 4319 is used, or a free port if 4319 is busy.",
    ),
    no_open: bool = typer.Option(False, "--no-open", help="Do not open a browser"),
    vault: str = typer.Option("local", "--vault", help="Vault backend: local, 1password, aws"),
    op_env: Optional[str] = typer.Option(
        None,
        "--op-env",
        help=(
            "1Password Environment, by name or ID. Needs --vault 1password. Without it, "
            "'ashline' is used, and created if it does not exist"
        ),
    ),
    op_vault: Optional[str] = typer.Option(
        None,
        "--op-vault",
        help=(
            "Store items in this regular 1Password vault instead of an Environment. Needs "
            "--vault 1password"
        ),
    ),
) -> None:
    """Open the local web UI. It listens on 127.0.0.1 only."""
    import threading
    import webbrowser

    from ashline.engine import VAULT_NAMES, onepassword_target
    from ashline.ui import Session, create_server

    if vault not in VAULT_NAMES:
        _fail(f"Unknown vault: {vault}. Use local, 1password, or aws.", code=2)
    try:
        target = onepassword_target(vault, op_env, op_vault)
    except RuntimeError as e:
        _fail(str(e), code=2)
    _print_banner()
    console.print("[dim]Scanning...[/dim]")
    try:
        session = Session(path, vault=vault, onepassword=target)
    except (RuntimeError, OSError, ValueError) as e:
        _fail(str(e) if isinstance(e, RuntimeError) else f"Scan failed: {type(e).__name__}", code=2)
    try:
        server = create_server(session, port)
    except OSError as e:
        _fail(f"Cannot listen on 127.0.0.1:{port or 4319} ({e.strerror}).", code=2)

    if port is None and server.server_port != 4319:
        console.print("[yellow]Port 4319 is busy, using a free port instead.[/yellow]")
    console.print(f"Ashline UI: {server.url}", soft_wrap=True)
    console.print("[dim]Only reachable from this computer. Press Ctrl+C to stop.[/dim]")
    if not no_open:
        # A browser that runs in this terminal blocks until it is closed.
        threading.Thread(target=webbrowser.open, args=(server.url,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


@app.command()
def keygen(
    out_dir: str = typer.Option(
        str(Path.home() / ".config" / "ashline"),
        "--out-dir",
        help="Output directory for keypair",
    ),
    force: bool = typer.Option(False, "--force", help="Replace an existing keypair"),
) -> None:
    """Generate an Ed25519 keypair for receipt signing."""
    from ashline.engine import write_private_key
    from ashline.receipt import generate_keypair

    out = Path(out_dir)
    priv_path = out / "ashline.pem"
    pub_path = out / "ashline.pub"
    if not force and (priv_path.exists() or pub_path.exists()):
        _fail(
            f"A keypair already exists in {out}. Replacing it makes earlier receipts "
            "unverifiable; use --force to do so."
        )

    private_pem, public_pem = generate_keypair()
    write_private_key(priv_path, private_pem)
    pub_path.write_bytes(public_pem)

    console.print("[green]Keypair generated[/green]")
    console.print(f"  Public key: {escape(str(pub_path))}")
    console.print("[dim]  Private key stored securely (contents not displayed)[/dim]")


@app.command()
def agent() -> None:
    """Print instructions that let a coding agent fix leaked keys without seeing them."""
    from ashline.agent import GUIDE

    typer.echo(GUIDE, nl=False)


def _can_ask() -> bool:
    return sys.stdin.isatty()


def _in_terminal() -> bool:
    return sys.stdout.isatty()


def _print_banner() -> None:
    """Greet a person. Programs, narrow windows and terminals without block characters get none."""
    if not _in_terminal() or console.width < 50:
        return
    try:
        _BANNER.encode(sys.stdout.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return
    console.print(f"\n[bold]{_BANNER}[/bold][dim]v{__version__}[/dim]\n", highlight=False)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", help="Show version"),
) -> None:
    """Ashline: check that leaked secrets are actually revoked."""
    if version:
        console.print(f"ashline {__version__}")
        raise typer.Exit(0)
    if ctx.invoked_subcommand is None:
        # Told to "run ashline", a coding agent runs just that and reads the output through a pipe.
        if _in_terminal():
            _print_banner()
            console.print(ctx.get_help())
        else:
            agent()
