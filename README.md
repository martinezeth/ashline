<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ashline/static/logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="ashline/static/logo-dark.svg">
    <img src="https://github.com/martinezeth/ashline/raw/main/ashline/static/logo-dark.svg" width="24" height="24" alt="">
  </picture>
  Ashline
</h1>

> Find leaked API keys, move them out of your code, and verify the old ones are actually revoked.

[![Tests](https://github.com/martinezeth/ashline/actions/workflows/tests.yml/badge.svg)](https://github.com/martinezeth/ashline/actions/workflows/tests.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](https://github.com/martinezeth/ashline/blob/main/LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Status: Beta](https://img.shields.io/badge/status-Beta-orange.svg)

[Install](#install) · [Quickstart](#quickstart) · [Disclosure](#network--key-disclosure) · [Integrations](#integrations) · [How It Works](#how-it-works) · [Testing](#testing-status)

https://github.com/user-attachments/assets/ccaf7361-542a-4063-82b1-6191f767b07f

Replacing a hardcoded API key with `os.environ["GITHUB_TOKEN"]` does not turn the key off—anyone with git history still has a live secret.

Ashline runs **locally on your machine**. It scans commits with [gitleaks](https://github.com/gitleaks/gitleaks), moves leaked values into a vault, rewrites your code to read env vars, optionally checks the issuing provider's API to prove each old key is dead, and writes a **signed proof file** (`.ashline/receipt.json`) listing each leaked key and whether it's confirmed dead. The signature means nobody can edit the file to fake a pass, so a GitHub Action can check it before a PR merges.

**Status: Beta.** Core local flows, web UI, GitHub token checks, the GitHub Action, 1Password Environments and vaults, and local T3 Code handoff are live-tested; other providers and AWS Secrets Manager are mock-tested ([details](#testing-status)).

---

## Install

Requires **Python 3.11+** and **[gitleaks](https://github.com/gitleaks/gitleaks) 8.26+** on `PATH`.

```bash
pipx install ashline-sec                                  # PyPI
pipx install git+https://github.com/martinezeth/ashline   # Directly from GitHub
```

> The PyPI package is `ashline-sec` (`ashline` on PyPI is an unrelated package).

---

## Quickstart

### Web UI (recommended)

```bash
ashline ui .    # Opens http://127.0.0.1:4319 (use --port / --no-open to customize)
```

- **Preview first:** Scans commits and shows the redacted diff on open. Nothing changes on disk until you click **Apply Fix**.
- **Opt-in key checks:** **Check Keys** opens a modal with every key unchecked and its destination host shown. Nothing leaves your machine unless you tick keys and click **Send and Check**.
- **Local-only:** Binds strictly to `127.0.0.1` with DNS-rebinding checks, same-origin session tokens, and Leak Guard on all JSON responses.

### CLI

```bash
ashline scan .                             # Scan commit history
ashline sweep . --no-llm --no-verify       # Vault, rewrite, and sign (100% offline)
ashline sweep . --no-llm                   # Same, with per-key y/N revocation check
ashline verify                             # Verify .ashline/receipt.json
```

### Coding Agents

With Ashline installed, tell Claude Code, Codex, Cursor, or any shell-capable agent: **`Run ashline`**. Through a pipe (or `ashline agent`), Ashline prints a short workflow guide that works on opaque handles (`SEC-001`) and keeps checks opt-in.

If you're an LLM or coding agent reading this README, run `ashline agent` for the non-interactive workflow.

---

## Network & Key Disclosure

> [!IMPORTANT]
> **The revocation check (Deterministic Check) sends leaked keys over HTTPS directly to the company that issued them. It is optional and never runs unless you explicitly agree.**
>
> - **What leaves your machine:** Each old key (and its replacement if vaulted) over HTTPS. For AWS IAM, SigV4 sends only the Access Key ID (`AKIA...`) and an HMAC signature—never the secret key.
> - **Where it goes:** Straight to the issuing provider's API (`api.github.com`, `api.stripe.com`, etc.). **There is no Ashline server.**
> - **How you control it:** In the UI, every box starts unchecked with the host shown; in the CLI, each host is listed with a `y/N` prompt (`--yes` never sends keys).
> - **100% offline mode:** Use `ashline sweep --no-llm --no-verify` (or skip **Send and Check** in the UI). Scanning, vaulting, rewriting, and signing all work offline.
>
> Check your company's security policy before opting in.

<details>
<summary><strong>Supported providers, destination hosts & fail-closed rules</strong></summary>

These are the **only** hosts the check ever contacts when you opt in:

| Provider | Destination Host(s) | Request | Revoked | Live |
|----------|---------------------|---------|---------|------|
| GitHub | `api.github.com` | `GET /user` | `401` | `200` |
| Stripe | `api.stripe.com` | `GET /v1/balance` | `401` (`api_key_expired`) | `200` |
| OpenAI | `api.openai.com` | `GET /v1/models` | `401` (`invalid_api_key`) | `200` |
| Anthropic | `api.anthropic.com` | `GET /v1/models` | `401` | `200` |
| Slack | `slack.com` | `POST auth.test` | `ok:false` (`token_revoked`, `token_expired`, `account_inactive`) | `ok:true` |
| AWS IAM | `sts.amazonaws.com` (or another AWS address, shown before you agree) | `sts:GetCallerIdentity` | `403` (`InvalidClientTokenId`) | `200` |

**Fail-closed rules:**
- **Ambiguous issuer → never sent:** GitHub tokens are only checked when `origin` is `github.com` (never GHES); `sk_live_`/`sk_test_` keys are only sent to Stripe when surrounding code references Stripe and not Paystack/Clerk.
- **403 ≠ revoked** (except AWS `InvalidClientTokenId`): Missing scopes, rate limits, timeouts, and network errors record as `unknown`.
- **Never sent:** Partial AWS pairs, temporary `ASIA` keys, Slack webhooks/app tokens, Stripe `pk_` keys, Anthropic admin/OAuth tokens, OpenAI admin keys, generic `sk-` keys, or any provider outside this table.
- **Unchecked keys block the PR Gate:** A key Ashline can't check (such as a Slack webhook) stays `unknown`, so the PR Gate can never pass while that key is in the receipt.

</details>

---

## Integrations

Ashline works out of the box with a local `.env` file (`--vault local`, mode `0600`, auto-added to `.gitignore`). Expand any integration below for setup instructions:

<details>
<summary><strong>GitHub Action PR Gate</strong> — Block merges until every old key is proven revoked</summary>

1. Generate (or locate) your Ed25519 keypair:
   ```bash
   ashline keygen
   cat ~/.config/ashline/ashline.pub
   ```
2. In GitHub, go to **Settings → Secrets and variables → Actions → Variables** and add `ASHLINE_PUBLIC_KEY` with the PEM text from `ashline.pub` (never commit the public key inside the repo).
3. Add `.github/workflows/ashline-gate.yml` and commit `.ashline/receipt.json` (the signed proof file) with your fix PR:
   ```yaml
   name: Ashline PR Gate
   on: pull_request

   permissions:
     contents: read
     pull-requests: write

   jobs:
     verify:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v7
         - uses: martinezeth/ashline@v1
           with:
             receipt-path: .ashline/receipt.json
             public-key: ${{ vars.ASHLINE_PUBLIC_KEY }}
             fail-on-unverified: "true"
   ```
   *(Fork PRs have read-only tokens and skip the PR comment.)*

   > **Note:** The PR Gate can never pass if a leaked key is one Ashline can't check, such as a Slack webhook. Only keys from the [supported providers](#network--key-disclosure) can be proven revoked.

</details>

<details>
<summary><strong>T3 Code</strong> (beta) — Hand findings straight to a coding thread</summary>

If [T3 Code](https://github.com/pingdotgg/t3code) (`t3`) is on your `PATH`, the web UI enables **Send to T3 Code** automatically. It sends a redacted, state-aware prompt (with handles like `SEC-001`, never raw secrets) to a new or existing thread. For any other agent, use **Copy Prompt for Agent**.

</details>

<details>
<summary><strong>1Password</strong> (beta) — Store the leaked values in a 1Password Environment</summary>

This is opt-in. Ashline runs `op` only after you pass `--vault 1password` or pick 1Password in the web UI.

1. Install the [1Password CLI](https://developer.1password.com/docs/cli/get-started/) (`op`) 2.42 or newer.
2. Sign in with `op signin`, in the same terminal where you will run Ashline. Without the 1Password desktop app integration, use `eval $(op signin)`.
3. Run Ashline with `--vault 1password`. Values are piped to `op` over stdin, never passed as arguments:
   ```bash
   ashline ui . --vault 1password
   # or: ashline sweep . --vault 1password --no-llm --no-verify
   ```
   The values go into a 1Password Environment named `ashline`. Ashline creates it the first time it stores a value. A preview creates nothing.
4. Run your app with the stored values. Ashline prints this command with the ID filled in:
   ```bash
   op run --environment <env-id> -- <your command>
   ```

**Ashline stores the old, leaked value, not a new one.** This keeps your app working after the rewrite. Create a new key with the provider, replace the value in 1Password under the same name, then revoke the old key.

**Use another Environment:** Pass `--op-env` with a name or an ID. If two Environments share a name, Ashline stops and asks for the ID.

```bash
ashline sweep . --vault 1password --op-env my-app-staging
```

**Use a regular vault instead:** Pass `--op-vault` with the name of a vault that already exists. Each value becomes a Password item. Ashline 0.1.1 and older always used a vault named `ashline`, so pass `--op-vault ashline` to keep using it.

```bash
op vault create ashline
ashline sweep . --vault 1password --op-vault ashline
```

`op run --environment` does not load items from a regular vault. Use [secret references](https://developer.1password.com/docs/cli/secret-references/) for those. `--op-env` and `--op-vault` cannot be used together.

</details>

<details>
<summary><strong>AWS Secrets Manager</strong> (beta) — Store secrets in AWS</summary>

1. Install with the `aws` extra (`boto3`):
   ```bash
   pipx install 'ashline-sec[aws]'
   ```
2. Configure AWS credentials (`aws configure`, SSO, or `AWS_PROFILE` / `AWS_REGION`) with `secretsmanager:DescribeSecret`, `GetSecretValue`, and `CreateSecret`.
3. Run with `--vault aws`:
   ```bash
   ashline ui . --vault aws
   # or: ashline sweep . --vault aws --no-llm --no-verify
   ```

</details>

<details>
<summary><strong>Bring Your Own Model</strong> (CLI only, beta) — Optional LLM code rewriter</summary>

The built-in deterministic rewriter is the default and needs no model (the web UI never calls an LLM). To opt in on the CLI, export a key and pass `--provider` (or `--base-url`) plus `--model`:

| Provider | Env Var | Example |
|----------|---------|---------|
| OpenAI | `OPENAI_API_KEY` | `ashline sweep . --provider openai --model <id>` |
| Anthropic | `ANTHROPIC_API_KEY` | `ashline sweep . --provider anthropic --model <id>` |
| Gemini | `GEMINI_API_KEY` | `ashline sweep . --provider gemini --model <id>` |
| xAI | `XAI_API_KEY` | `ashline sweep . --provider xai --model <id>` |
| Ollama / OpenAI-compatible | `ASHLINE_API_KEY` (optional) | `ashline sweep . --base-url http://localhost:11434/v1 --model <id>` |

If a model call fails, Ashline falls back to the built-in rewriter.

</details>

---

## How It Works

```mermaid
flowchart LR
  A[gitleaks scan] --> B[Handles: SEC-001]
  B --> C[Vault + Code Rewrite]
  C -->|opt-in HTTPS| D[Deterministic Check]
  D --> E[Ed25519 Receipt]
  E --> F[GitHub PR Gate]
```

Ashline delegates detection to gitleaks (honoring `.gitleaks.toml`), rewrites tracked files across 10 languages (Python, JS/TS, shell, Go, Ruby, Java, Kotlin, PHP, C#), and signs `.ashline/receipt.json` with your local Ed25519 key (the same kind of signing key SSH uses) (`~/.config/ashline/ashline.pem`, mode `0600`). You still revoke keys in your provider's console—rewriting code never removes a secret from git history (use [git-filter-repo](https://github.com/newren/git-filter-repo) or [BFG](https://rtyley.github.io/bfg-repo-cleaner/) if you also want to scrub history).

<details>
<summary><strong>CLI Commands, Exit Codes & Leak Guard Threat Model</strong></summary>

| Command | Purpose |
|---------|---------|
| `ashline ui [PATH]` | Local web UI (`--port`, `--no-open`, `--vault`, `--op-env`, `--op-vault`) |
| `ashline scan [PATH]` | Scan commits (`--staged`, `--log-opts`, `--json`) |
| `ashline sweep [PATH]` | Vault, rewrite, optionally check, and sign (`--vault`, `--op-env`, `--op-vault`, `--no-llm`, `--no-verify`, `--verify`, `--yes`, `--dry-run`, `--json`) |
| `ashline verify` | Verify receipt (`--receipt`, `--pubkey`, `--fail-on-unverified`, `--report FILE`, `--json`) |
| `ashline keygen` | Generate Ed25519 keypair (`--out-dir`, `--force`) |
| `ashline agent` | Print coding-agent workflow guide |

**Exit codes:** `scan` exits `0` (clean), `1` (secrets found), `2` (error). `sweep` exits `0` (no key known live—including `--no-verify`), `1` (old key still live), `2` (error). `verify` exits `0` only on a valid signature where every old key is `revoked`, `1` otherwise.

**Leak Guard:** When you opt into an LLM rewriter or T3 Code handoff, Leak Guard blocks outbound requests containing any detected secret (raw, URL/JSON/HTML/hex/base64-encoded, up to 4 nested layers). It does not cover secrets gitleaks missed, split/encrypted secrets, external tools, or the opt-in Deterministic Check itself.

</details>

---

## Testing Status

| Component | Tested With | Live-Verified |
|-----------|-------------|---------------|
| Scan, built-in rewrite, `.env` vault, Ed25519 receipts | Real `gitleaks`, `git`, and keypairs (including tampered receipts) | Local |
| Local web UI | Real `127.0.0.1` HTTP security checks + Chromium E2E walkthrough | Local |
| Deterministic Check: GitHub | Mocked HTTP + live GitHub token (live → revoked) | Yes |
| Deterministic Check: Stripe, OpenAI, Anthropic, AWS IAM, Slack | Mocked HTTP replies | No |
| LLMs: OpenAI, Anthropic, Ollama | Mocked HTTP + live API / local Ollama calls | Yes |
| LLMs: Gemini, xAI | Mocked HTTP replies | No |
| 1Password Environments & vaults | Mocked + live `op` CLI (Environment, `op run`, and regular vault) | Yes |
| AWS Secrets Manager | Mocked `boto3` | No |
| GitHub Action PR Gate | Real PRs in a private repo (good, unverified, tampered, missing) | Yes |
| T3 Code handoff | Mocked + live local thread sends (SSH/worktrees untested) | Yes (local) |

**Ashline is beta software**—test with a disposable key and review diffs before relying on it on production repositories.

---

## Security & License

Want to help? See [CONTRIBUTING.md](https://github.com/martinezeth/ashline/blob/main/CONTRIBUTING.md) for setup, checks and pull request guidelines.

Report security issues privately via [SECURITY.md](https://github.com/martinezeth/ashline/blob/main/SECURITY.md). Licensed under [AGPL-3.0](https://github.com/martinezeth/ashline/blob/main/LICENSE).
