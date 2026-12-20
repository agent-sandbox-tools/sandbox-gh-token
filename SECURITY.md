# Security policy

`sandbox-gh-token` handles GitHub credentials, so please report security problems privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/agent-sandbox-tools/sandbox-gh-token/security/advisories/new)). Please do not open a public issue, pull request or discussion for a suspected vulnerability.

Helpful in a report: the version or commit, macOS, `sbx` and ghtkn versions, what you did, what you expected, and what happened. Never include real tokens, client secrets, passphrases or keys; redact them, as the tool itself does (it prints fingerprints only).

## What to expect

This is a single-maintainer project maintained in spare time. Reports are acknowledged and handled on a best-effort basis; fixes go into the main branch and, once releases exist, into the next release. Only the latest commit on `main` is supported.

## Scope

In scope: anything that gives a sandbox broader GitHub access than its binding, a token, client secret or passphrase that reaches output, logs, arguments or files, a token that survives `close` longer than SPEC promises, and ways around the checks in [docs/SPEC.md](docs/SPEC.md) (for example the mount rule S-6). The security model, including what the tool trusts (the host user, the sandbox runtime's proxy), is described there (§ 9.3, § 10).
