# Contributing to Ashline

Thanks for helping. Ashline finds API keys that were committed to git, moves them out of the code,
and can ask the company that issued each key whether the old one has been turned off. The
[README](README.md) explains how to use it.

Found a security problem? Do not open a public issue. See [Security issues](#security-issues).

## Set up your computer

These steps work on macOS and Linux. You need git and:

- **Python 3.11 or newer.** Check with `python3 --version`. On Debian and Ubuntu, you may also need
  the `python3-venv` package.
- **[Gitleaks](https://github.com/gitleaks/gitleaks) 8.26 or newer**, the tool Ashline uses to find
  keys. Check with `gitleaks version`.
  - macOS: `brew install gitleaks`
  - Linux: download a build from the
    [Gitleaks releases page](https://github.com/gitleaks/gitleaks/releases) and put the `gitleaks`
    program in a folder on your `PATH`. Packages from your Linux distribution can be too old.

Fork the repository on GitHub, then run this with your own username:

```bash
git clone https://github.com/YOUR-USERNAME/ashline.git
cd ashline
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,aws]"
```

The last line is the same install command our automated checks use. It includes the test tools and
the optional AWS library. Run `source .venv/bin/activate` again in each new terminal.

## Run the checks

```bash
ruff check .    # code style
mypy ashline    # type checks
pytest          # tests
```

GitHub runs all three on every pull request, using Python 3.11 and 3.14
([tests.yml](.github/workflows/tests.yml)). It also scans the repository's history for leaked keys.
You can run that scan on your commits too:

```bash
gitleaks git . --redact --no-banner
```

Some tests are skipped when a tool such as Gitleaks is missing. `pytest -rs` lists skipped tests
and the reasons.

## Add a service to the revocation check

The revocation check asks a service whether an old key still works. Each service has a small class
in [ashline/verifiers/](ashline/verifiers/). [github.py](ashline/verifiers/github.py) is the
simplest example. [stripe.py](ashline/verifiers/stripe.py) shows a service whose error message
must be checked too.

First, find a request in the service's official documentation that only reads data and gives a
different answer for a dead key than for a working one. Then:

1. **Add the class** in a new file in `ashline/verifiers/`. Extend `BaseVerifier` from
   [base.py](ashline/verifiers/base.py), add `@_register`, and define:
   - `provider`: a short lowercase name.
   - `hosts`: every server the check can send a key to. Users see this list before they agree.
   - `accepts()`: returns true only for keys that this service issued and this request can judge.
     Other keys are never sent.
   - `_check_key()`: makes the request and returns the status and the HTTP code. The status is
     `"revoked"`, `"live"` or `"unknown"`.
2. **Load it** by importing your file in `_ensure_loaded()` in `base.py`.
3. **Make sure Ashline recognizes the key.** In [scanner.py](ashline/scanner.py),
   `RULE_ID_TO_PROVIDER` maps Gitleaks rule names to services, and `PREFIX_RULES` maps the first
   characters of a key. `DEFAULT_ENV_VARS` sets the environment variable name if
   `<SERVICE>_API_KEY` is not right.
4. **Add the page where users revoke keys** to [consoles.py](ashline/consoles.py).
5. **Update what users read:** the provider table in the [README](README.md), and "Exact Rules per
   Provider" in [index.html](ashline/static/index.html). If the name needs special capital letters,
   add it to `PROVIDERS` in [app.js](ashline/static/app.js).
6. **Add tests:**
   - [test_verifiers.py](tests/test_verifiers.py): add the service to `_CASES`, and test keys and
     replies that must give `"unknown"`.
   - [test_engine.py](tests/test_engine.py): add it to
     `test_every_host_is_declared_and_documented`.
   - [test_scanner.py](tests/test_scanner.py) and [test_consoles.py](tests/test_consoles.py): cover
     the changes from steps 3 and 4.

**When in doubt, return `"unknown"`.** Calling a working key revoked is the worst mistake this check
can make. The `classify()` helper treats 401 as revoked and 200 as live, so use it alone only if a
working key can never get a 401 from that request. Rate limits, missing permissions and network
errors must be `"unknown"`.

If other services use keys that look the same, or companies can run the service on their own
servers, Ashline may not know where a key belongs. `CheckPlan` in [engine.py](ashline/engine.py)
holds such keys back for GitHub and Stripe. Please open an issue to discuss it before you start.

## Open a pull request

Keep each pull request to one change, and say what it does and why. Please also:

- **Add tests for new behavior.** A bug fix needs a test that fails without the fix.
- **Keep the local `.env` file as the default place to store keys.** Other storage must stay
  something the user chooses.
- **Never send a raw key over the network, except in these two existing cases:**
  - The user agrees to a revocation check. Ashline then sends the old key, and its replacement if
    there is one in storage, straight to the service that issued it. For AWS, it sends the access
    key ID and a signature made with the secret key, never the secret key itself.
  - The user chooses to store keys in 1Password or AWS Secrets Manager. The keys go to that service.

  Keys that Ashline finds must never reach AI models, coding tools, logs or error messages. If a
  user turns on an AI service, Ashline signs in with the user's own API key for that service.
- **Use only made-up keys in tests.** Build them with the helpers in
  [tests/fakes.py](tests/fakes.py), which create keys while the tests run. Do not paste in text that
  looks like a real key, and never use a real one, even if it is revoked.
- **Do not contact real services in tests.** Use fake replies, as `test_verifiers.py` does.

## Security issues

Please report security problems privately. [SECURITY.md](SECURITY.md) has the link to the private
form and explains what to include. Never put a real key in a report, an issue or a pull request.
