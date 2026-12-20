# sandbox-gh-token

Short-lived GitHub App user tokens for AI agent sandboxes: one per sandbox, limited to its repositories and permissions, injected from the host and never stored in the VM. Built on [ghtkn](https://github.com/suzuki-shunsuke/ghtkn); works with Docker Sandboxes (`sbx`) on macOS today.

## Why

An agent sandbox usually gets GitHub access through a fine-grained personal access token made by hand and passed into the VM, where anything the agent runs can read it and use it from anywhere until it expires. `sandbox-gh-token` replaces that token: each sandbox gets its own GitHub App user token, narrowed to exactly the repositories and permissions it was registered for, short-lived, and kept on the host.

## How it works

- **A host-side helper, no daemon.** `sandbox-gh-token` is a single Go binary on the Mac. A sandbox tool calls `register` when it creates a sandbox and `close` when it removes it; the sandbox runtime calls `token` whenever it needs a fresh credential.
- **ghtkn holds the authorization.** Each person authorizes the domain's GitHub App once with the device flow. ghtkn's agent keeps the refresh-token chain encrypted on the host; the tool asks it for the person's token and derives a **scoped child token** from it (`POST /applications/{client_id}/token/scoped`), limited to the sandbox's repository set and permission profile (`read`, `push` or `pr`).
- **Verified before hand-out.** Every child token is checked against GitHub before it is emitted: its permissions, the repositories it can and cannot reach, and its remaining lifetime. A token that is broader, narrower or shorter-lived than required, or whose check is inconclusive, is never handed out; its revocation is attempted at once and, if that fails, retried by `close` or `reap` until the revocation is confirmed or the token has expired.
- **Injected by the sandbox proxy.** With Docker Sandboxes, the tool registers itself as the sandbox's `github` secret command (`sbx secret set github --command …`). The `sbx` host proxy injects the token into requests to `github.com` and `api.github.com`; inside the VM there is only a placeholder.
- **Revoked on close.** `close` detaches the secret and revokes every token the sandbox got; other sandboxes keep working.
- **Domains stay apart.** Separate GitHub Apps, keychain files and ghtkn agents per trust domain (for example work and private projects) on one Mac.

The token core is defined independently of the sandbox runtime. Docker Sandboxes (`sbx`) on macOS is the first and currently only supported runtime; others are on the [backlog](BACKLOG.md).

## Status

- Works today for interactive sandboxes with Docker Sandboxes (`sbx`) on Apple silicon Macs, for private repositories on `github.com`.
- Requirements: an Apple silicon Mac, Docker Sandboxes (`sbx`), ghtkn 0.4.3, the 1Password CLI (`op`; the only supported source for the GitHub App's client secret, see [BACKLOG](BACKLOG.md)), and one private GitHub App per account with its repositories installed.
- Build from source; there are no published releases yet. Attested release builds are planned ([SPEC](docs/SPEC.md) S-9, § 13).
- Installation tokens for unattended jobs, and Linux servers, are on the roadmap (SPEC § 13), not implemented.

## Quick start

Follow [docs/INSTALL.md](docs/INSTALL.md): build with `make build`, install ghtkn 0.4.3 with its verified procedure, write the domain configuration (see [config.example.yaml](config.example.yaml)), then run `setup`, `agent start`, `unlock`, `auth` and `doctor`.

To give your sandbox tool GitHub access through this tool, follow the [caller contract](docs/caller-contract.md).

## Documents

| File | What it is |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | The specification: design, lifecycle, verification, interface, exit codes, security requirements. The binding contract. |
| [docs/caller-contract.md](docs/caller-contract.md) | Checklist for a sandbox tool that calls `sandbox-gh-token`. |
| [docs/INSTALL.md](docs/INSTALL.md) | Build, install, configure and first run on a Mac. |
| [docs/sbx-0.57.0-shapes.md](docs/sbx-0.57.0-shapes.md) | The `sbx` output shapes the adapter relies on. |
| [docs/ghtkn-0.4.3-messages.md](docs/ghtkn-0.4.3-messages.md) | ghtkn 0.4.3's messages, streams and agent behaviour, read from its source. |
| [docs/research-existing-tools.md](docs/research-existing-tools.md) | Existing tools compared, and the GitHub facts the design rests on. |
| [BACKLOG.md](BACKLOG.md) | What is not built yet. |

## Development

`make build`, `make test` and `make vet`. `make keychain-test` exercises the macOS keychain code with real throwaway keychain files; it is not run in CI because it failed on the GitHub-hosted `macos-15` runner (cause not yet known, see the backlog), so run it locally after changing that code. `make e2e` runs the end-to-end tests against fakes of `sbx`, ghtkn, `op` and GitHub inside a macOS `sandbox-exec` profile; it needs `SGT_E2E_ROOT` set to an existing 0700 directory for its temporary homes (see `test/e2e/doc.go`). Contributors and coding agents: see [AGENTS.md](AGENTS.md).

## Contributing and security

Issues are welcome. Outside code contributions are not accepted for now. Security problems: please report them privately as described in [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 Sören Kress.

sandbox-gh-token is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License, version 3 only ([`LICENSE`](LICENSE); SPDX `AGPL-3.0-only`). It is distributed without any warranty, to the extent permitted by applicable law; see the license for details.

Dependencies keep their own licenses: `gopkg.in/yaml.v3` (MIT and Apache-2.0). ghtkn (MIT) is a separate program that the tool runs; it is not part of this repository.
