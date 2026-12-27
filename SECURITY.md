# Security policy

## Report a problem

Please do not open a public issue. Use GitHub's private form instead:
[report a vulnerability](https://github.com/martinezeth/ashline/security/advisories/new).

Say what you did, what happened and which version you used (`ashline --version`). **Never include a
real key**, even a revoked one.

## What counts

These matter most:

- A detected key shown in output, a log, a receipt or the local UI, or sent to a model.
- A key sent to any server other than its own provider's.
- A receipt that says a key is revoked when it is not, or that verifies after being changed.
- A repository that makes Ashline run code or change files outside that repository.

A leaked key that gitleaks does not detect is best reported to
[gitleaks](https://github.com/gitleaks/gitleaks).

## Supported versions

Ashline is in beta. Only the latest version gets fixes.
