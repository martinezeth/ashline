# Ashline

> Find leaked keys, move them out of your code, and check with the provider that the old ones are revoked.

[![Tests](https://github.com/martinezeth/ashline/actions/workflows/tests.yml/badge.svg)](https://github.com/martinezeth/ashline/actions/workflows/tests.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Replacing a leaked key in code does not turn the key off. Ashline handles both halves:

1. **Finds** leaked secrets in your commits with [gitleaks](https://github.com/gitleaks/gitleaks).
2. **Rewrites** the code to read environment variables. The rewrite is built in. A model is optional, and it only sees handles such as `SEC-001`.
3. **Stores** the old values in your vault, so nothing breaks before you rotate.
4. **Checks** each old key against the provider's API (the Deterministic Check).
5. **Signs** a receipt that a pull request can be gated on (the PR Gate).

You still revoke the keys yourself, in the provider's console. Ashline tells you where, and whether it worked.

**Status: beta.** Scanning, rewriting, the local vault and signed receipts are tested with the real tools. Some of the outside services have been tried with real accounts, others only with made-up replies. See [Testing status](#testing-status).

## Install

Requires Python 3.11+ and [gitleaks](https://github.com/gitleaks/gitleaks) 8.26 or newer on `PATH`. Older versions miss some encoded keys.

```bash
pipx install git+https://github.com/martinezeth/ashline

# with AWS Secrets Manager support
pipx install 'ashline-pkg[aws] @ git+https://github.com/martinezeth/ashline'
```

[pipx](https://pipx.pypa.io) keeps Ashline apart from your projects and makes `ashline` available everywhere. The package is called `ashline-pkg`, because `ashline` on PyPI is an unrelated project. Do not run `pip install ashline`.

## Quickstart

```bash
# 1. Look for leaked secrets
ashline scan .

# 2. Rewrite, store, pause while you rotate, check the old keys, sign a receipt
ashline sweep . --no-llm

# 3. Verify the receipt
ashline verify

# Or do all of it in a local web UI
ashline ui .
```

### With a coding agent

Once Ashline is installed, tell your agent (Claude Code, Codex, Cursor or any other that can run commands):

> Run ashline

A program that runs plain `ashline` gets a short guide instead of the help text. In a terminal, `ashline agent` prints the same guide. It explains how to find the keys, show you the changes, apply them and check the old keys, using handles such as `SEC-001` instead of the values. It asks you to revoke the keys, and adds no files to your repository. The guide is advice to the agent. It cannot stop an agent from opening a file that holds a key.

## Commands

| Command | What it does |
|---------|--------------|
| `ashline scan [PATH]` | Find leaked secrets in commits. `--staged` scans staged changes, `--log-opts` limits the commit range, `--json` prints JSON |
| `ashline sweep [PATH]` | Rewrite, store, check and sign. `--vault`, `--provider`, `--model`, `--base-url`, `--no-llm`, `--no-verify`, `--yes`. `--dry-run` shows the changes and writes nothing. `--json` prints JSON and never pauses |
| `ashline verify` | Verify a receipt. `--receipt`, `--pubkey`, `--fail-on-unverified`, `--report FILE`, `--json` |
| `ashline ui [PATH]` | Open the local web UI. `--port`, `--no-open`, `--vault` |
| `ashline keygen` | Create a signing keypair. `--out-dir`, `--force` |
| `ashline agent` | Print instructions for a coding agent |

JSON output holds handles, fingerprints, locations and statuses, never a detected value.

### Exit codes

| Command | 0 | 1 | 2 |
|---------|---|---|---|
| `scan` | No secrets found | Secrets found | Could not run: invalid path or gitleaks failure |
| `sweep` | No old key is known to be live | An old key is still live | Could not run: invalid path, vault, or signing key. Or the vault failed during the check |
| `verify` | Signature valid and every old key revoked | Anything else, including a missing receipt | Invalid command-line options |

`sweep` exits 0 when a key's status is unknown, for example with `--no-verify`, and lists those keys as not proven revoked. Use `ashline verify` when you need proof.

## How a sweep works

```mermaid
flowchart LR
  A[gitleaks] --> B[Handles: SEC-001]
  B -->|redacted code| C[Your model, optional]
  C -->|Leak Guard scans each request| D[Code rewrite]
  B -->|old value| E[Vault: .env / 1Password / AWS]
  E --> F[Deterministic Check]
  F --> G[Signed receipt]
  G --> H[PR Gate]
```

- **Scan.** gitleaks reads all of the repository's commits, with the `.gitleaks.toml` in its root if there is one, even when you pass a subfolder. That includes keys typed while resolving a merge, and files that `.gitattributes` hides from diffs. Uncommitted changes are not scanned, except staged ones with `scan --staged`.
- **Locate.** Each value is then looked for in every tracked file as it is now, so renamed and copied files are rewritten too. Links, binary files and files over 5 MB are skipped. A copy in base64, URL or hex form is reported for you to replace by hand.
- **Store.** Each old value goes into the vault and is read back before any code changes. Existing entries are never overwritten: a numbered name such as `GITHUB_TOKEN_2` is used instead. Ashline remembers which entry it used in `~/.config/ashline/vault-names.json`, which holds keyed hashes of the values, not the values.
- **Rewrite.** Each hardcoded value becomes an environment variable lookup in the file's language. This covers Python, JavaScript, TypeScript, shell, Go, Ruby, Java, Kotlin, PHP and C#. A model's suggestion is used only if it is a plain lookup. In the last six, a key inside a longer string, or where only a constant is allowed, gets a `${VAR}` placeholder and a warning. JSON, TOML, Kubernetes Secrets and unrecognised files get a `${VAR}` placeholder and a warning, because most loaders do not expand it. If a rewrite could break a file, for example a string inside `${...}` in a JavaScript template, the file stays as it is and Ashline tells you to edit it by hand.
- **Rotate.** Ashline prints the provider's console link and waits. Skip the pause with `--yes`. Put the new key in the same vault entry to have it checked too. For a value that is only in git history and that Ashline never stored, there is no entry to check, and the receipt has `null` as its `env_var`.
- **Check and sign.** Results go into `.ashline/receipt.json` and `.ashline/receipt.md`.

### Git history

**Rewriting code does not remove a secret from git history.** Anyone with the repository can still read it in old commits. Revoking the key is what actually kills it. To clean the history as well, use [git-filter-repo](https://github.com/newren/git-filter-repo) or [BFG Repo-Cleaner](https://rtyley.github.io/bfg-repo-cleaner/) after you revoke. Clones and forks made earlier keep the old commits.

## Deterministic Check

The Deterministic Check sends each old key to its matched provider in a read-only request and reads the answer. No model is involved. The table shows the rules Ashline applies. They are tested with mocked replies, not yet with real keys.

| Provider | Request | Revoked | Live |
|----------|---------|---------|------|
| GitHub | `GET /user` | 401, if the repository's `origin` is on github.com | 200 |
| Stripe | `GET /v1/balance` | 401 with `api_key_expired` | 200 |
| OpenAI | `GET /v1/models` | 401 with `invalid_api_key` | 200 |
| Anthropic | `GET /v1/models` | 401 | 200 |
| AWS IAM | `sts:GetCallerIdentity` | 403 with `InvalidClientTokenId`, from the standard, GovCloud, China and European Sovereign Cloud addresses alike | 200 from any of them |
| Slack | `POST auth.test` | `ok:false` with `token_revoked`, `token_expired` or `account_inactive` | `ok:true` |

- **Revoked** is recorded only for the replies in the table. Any other refusal is one that a working key can get too, for example from an IP address that is not allowed.
- **HTTP 403 does not prove revocation.** A live key that lacks a permission or scope also gets 403. Apart from the AWS reply above, 403 is recorded as `unknown`.
- **Everything else is `unknown`**: rate limits, server errors, timeouts. Unknown is never counted as revoked.

Some keys cannot be judged and stay `unknown`: GitHub tokens in a repository hosted elsewhere or without an `origin` (they may belong to a company's own GitHub server), keys of other services that start with `sk_live_`, AWS keys without a clear other half in the same file and commit, temporary `ASIA` keys, Slack webhooks and app tokens, Stripe publishable keys, Anthropic admin and OAuth tokens, and `sk-` keys not recognisably issued by OpenAI. Providers outside this table have no check.

An old key that still works is reported as an **Unrevoked Key** (**Old Key Still Live**).

## Threat model

**Leak Guard** is a hook on Ashline's requests to your model. It scans the URL, headers and body of each request, and blocks the request if it holds a detected secret.

It catches a detected secret in raw, URL-encoded, JSON or unicode-escaped, HTML-escaped, base64 and hex form, including up to four nested layers and line-wrapped base64.

It does not catch:

- Secrets gitleaks did not find. A few lines of code around each finding are sent to the model, and an undetected secret there would be sent too. Files of environment variables, such as `.env`, `.env.local`, `.envrc` and `.flaskenv`, are never sent.
- A secret that was encrypted, split into pieces or otherwise transformed.
- Traffic from other programs, such as your editor or a coding agent.

Every long line of a detected private key counts as a secret of its own. Private key blocks that gitleaks did not report are replaced with a placeholder before any code is quoted.

Also by design:

- The Deterministic Check sends each key to its provider. That is how it works, and Leak Guard does not cover it.
- Old values sit in your vault until you replace them. The local vault is a plain-text `.env` file, added to `.gitignore`.
- Use `--no-llm` to send no code to any model, even if LLM settings are present.

## Local UI

```bash
ashline ui .                 # http://127.0.0.1:4319
ashline ui . --port 5000 --no-open
```

The UI runs the same engine as the CLI: findings and redacted diffs, the Leak Guard request inspector, the Deterministic Check (**Check Old Keys**), and the receipt with a preview of the PR comment. **Preview Fix** shows the change, and nothing is written until you click **Apply Fix**.

The **Rewriter** picker always starts on **Deterministic (No LLM)**, even when an API key or `ASHLINE_PROVIDER` is set. You can pick an LLM for messy rewrites. **Copy Prompt** gives you a redacted cleanup prompt for any coding agent.

- It listens on `127.0.0.1` only. If port 4319 is busy, a free port is chosen. A port you pass with `--port` is never swapped.
- It checks the `Host` header against DNS rebinding, and changes need a same-origin request with a token created for that session.
- Responses never contain a detected secret. Every JSON response goes through Leak Guard before it is sent.
- Other programs and other user accounts on this computer can still reach it while it runs.

## Optional: Send to T3 Code (beta)

Ashline does not need T3 Code. Scan, sweep, verify and the UI all work without it. The UI shows **Send to T3 Code** only if `t3` is on `PATH`. **Copy Prompt** is always there.

If you use [T3 Code](https://github.com/pingdotgg/t3code), the UI can hand it a finding. The prompt has handles, file locations, providers, environment variable names and check results. It tells the agent not to read `.env` files or search git history for keys. If Leak Guard finds a detected secret in the prompt, nothing is sent.

| Environment | How Ashline reaches it |
|-------------|------------------------|
| This computer | Runs `t3 thread list`, `start` or `send` with the prompt on stdin |
| Linked or custom, with an SSH host | Runs the same commands there over `ssh`. It needs key-based login, because password prompts are off |
| Linked or custom, without an SSH host | Opens a `t3code://` draft, or copies the prompt |

Linked environments come from `t3 environment list`. The `t3 thread` command only talks to the server on its own machine, which is why other machines need SSH.

Links only fill in a draft, and you press send. A link to an existing thread needs the environment ID and thread ID. A new-thread link cannot choose the environment, so pick it in T3 Code.

If `t3` is missing or a send fails, you still get the prompt to copy and the link.

## Optional: bring your own model (beta)

The built-in rewrite needs no model, and it is the default for `ashline sweep` and the UI. A model is used only when you turn one on with `--provider`, `--base-url`, `ASHLINE_PROVIDER` or `ASHLINE_BASE_URL`.

Ashline does not hardcode a default model for any provider. Whenever a model is turned on, you must name it with `--model` or `ASHLINE_MODEL`. If it is missing, `ashline sweep` stops with an error before changing any file, and the UI refuses the request.

| Provider | Key | Model |
|----------|-----|-------|
| OpenAI | `OPENAI_API_KEY` | Required: `--model` or `ASHLINE_MODEL` |
| Anthropic | `ANTHROPIC_API_KEY` | Required: `--model` or `ASHLINE_MODEL` |
| Google Gemini | `GEMINI_API_KEY` or `GOOGLE_API_KEY` | Required: `--model` or `ASHLINE_MODEL` |
| xAI | `XAI_API_KEY` | Required: `--model` or `ASHLINE_MODEL` |
| OpenAI-compatible (Ollama, LM Studio, vLLM, OpenRouter) | `ASHLINE_API_KEY`, if needed | Required, plus `--base-url` or `ASHLINE_BASE_URL` |

```bash
# Use your own model for the rewrite. Replace <model-id> with the model you want.
ashline sweep . --provider openai --model <model-id>

# A local OpenAI-compatible server
ashline sweep . --base-url http://localhost:11434/v1 --model <model-id>
```

`ASHLINE_BASE_URL` applies to `ASHLINE_PROVIDER` and to `openai-compatible`. If you name another provider with `--provider` or in the UI, its API key goes only to that provider's own server, unless you also pass `--base-url`.

In the UI, the **Rewriter** dropdown starts on **Deterministic (No LLM)**. It lists common models grouped by provider (OpenAI, Anthropic, Google Gemini, xAI), and picking one sets its provider and model ID with no typing. For local servers (Ollama, vLLM) or newer models, choose **Custom Model ID (OpenAI-Compatible / Ollama / Other)...** and enter the provider, base URL if needed, and model ID.

If the model fails, Ashline falls back to its built-in rewrite.

## Vaults

| Vault | Flag | Notes |
|-------|------|-------|
| `.env` file | `--vault local` | In the repository root. New files are readable only by you |
| 1Password (beta) | `--vault 1password` | Uses the `op` CLI and a vault named `ashline`. Values go in on stdin |
| AWS Secrets Manager (beta) | `--vault aws` | Uses your AWS credentials, which must be allowed to describe, read and create secrets. Needs `boto3`, see [Install](#install) |

## Signed receipts

```json
{
  "schema_version": "1.0",
  "receipt_id": "ash_01j...",
  "event_type": "leak",
  "repo": "org/repo",
  "commit_sha": "abc1234",
  "timestamp_utc": "2026-12-18T19:04:12Z",
  "wire_secrets_sent": 0,
  "findings": [
    {
      "handle": "SEC-001",
      "provider": "github",
      "fingerprint": "hmac-sha256:...",
      "vault": "local",
      "env_var": "GITHUB_TOKEN",
      "old_key_status": "revoked",
      "old_http_code": 401,
      "new_key_status": "unknown",
      "new_http_code": null,
      "agent_claim_verified": true
    }
  ],
  "signature": { "alg": "ed25519", "key_id": "local-dev-key", "sig": "..." }
}
```

`wire_secrets_sent` counts model requests that Leak Guard blocked. `ashline verify` needs a valid Ed25519 signature, a count of 0, and `revoked` for every old key. `--fail-on-unverified` also fails when a replacement key was checked and does not work.

A receipt shows what the holder of the signing key recorded at that time. It is only as trustworthy as that key. `commit_sha` is the commit that was checked out when the scan started, which is usually the one before your fix. The signature does not cover `key_id`: it is only a label, and `ashline verify` ignores it.

The keypair is `~/.config/ashline/ashline.pem` (private, mode `0600`) and `ashline.pub`. It is created on first use and then reused.

## GitHub Action: PR Gate (beta)

The Action has run on real pull requests in a private test repository. `@v1` works only once that tag is published.

Commit `.ashline/receipt.json` with your fix, then add:

```yaml
name: Ashline PR Gate
on: pull_request

permissions:
  contents: read
  pull-requests: write # to post the comment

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

The PR Gate verifies the receipt and posts the result as a comment. A missing or changed receipt fails the check, and so does an old key that is not proven revoked. With `fail-on-unverified: "true"`, the default, a finding that is not fully verified fails it too, for example because the provider rejected the new key. Make the check required to block merging.

- Put the public key's PEM text in a repository variable. With a path inside the repository, a pull request could replace the key and sign its own receipt.
- The gate does not check that the receipt was made for this pull request. Compare the commit shown in the comment: it should be the one your fix is based on.
- If the `public-key` input holds a private key, the Action stops and posts nothing.
- Pull requests from forks get no comment, because their token is read-only.

## Testing status

Several integrations with an outside account or service have not been verified live. "Mocked" means the tests check what Ashline sends and how it handles replies written by hand, so a difference in the real service would not be caught.

| Part | Tested with | Live-verified |
|------|-------------|---------------|
| Scan, built-in rewrite, `.env` vault | Real gitleaks and git on temporary repositories | Not applicable, runs locally |
| Receipts and `ashline verify` | Real Ed25519 keys, including tampered receipts | Not applicable, runs locally |
| Local UI server | Real HTTP requests on `127.0.0.1`, including bad `Host`, `Origin` and token. Page behaviour in the browser is checked by hand | Not applicable, runs locally |
| Deterministic Check: GitHub | Mocked HTTP replies, a real token that worked (reported live) and made-up tokens (refused, so reported revoked). A real token that was then revoked has not been tried | Partly |
| Deterministic Check: Stripe, OpenAI, Anthropic, AWS IAM, Slack | Mocked HTTP replies | No |
| LLMs: OpenAI, Anthropic, OpenAI-compatible | Mocked HTTP replies, and real ones from the listed OpenAI and Anthropic models and a small model on Ollama | Yes |
| LLMs: Gemini, xAI | Mocked HTTP replies | No |
| 1Password vault | Mocked `op` command | No |
| AWS Secrets Manager vault | Mocked `boto3` client | No |
| GitHub Action | Real pull requests in a private repository, with a good, an unverified, a changed and a missing receipt. Pull requests from forks have not been tried | Yes |
| T3 Code handoff | Mocked `t3` and `ssh` commands, and real sends to a new and an existing thread on the same computer. SSH, worktrees and draft links have not been tried | Partly |

Before you rely on a beta integration, try it with a key or account you can afford to lose.

## Security

Found a way to make Ashline leak a key, or sign a wrong receipt? Report it privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
