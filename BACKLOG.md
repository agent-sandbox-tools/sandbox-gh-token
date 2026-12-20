# Backlog

What is not built yet. [docs/SPEC.md](docs/SPEC.md) is the contract; items here change nothing until they are specified there. The roadmap's larger steps (jobs on a Mac and on servers, interactive sandboxes on servers, the public release) are in SPEC § 13.

## Integration with sandbox tools

- **Sandbox tool integrations.** A sandbox tool gets GitHub access for its sandboxes by calling `status`, `register` and `close` as the [caller contract](docs/caller-contract.md) describes: a fresh name per binding, GitHub blocked until `register` succeeded, the binding ID kept host-side, `close` before removal, the mount rule (S-6). Each integration lives in the sandbox tool; reference integrations and their tests are welcome.

## Other sandbox runtimes

- **A runtime-neutral interface.** Today the only adapter is Docker Sandboxes (`sbx`) on macOS: the tool registers itself as the sandbox's `github` secret command and reads sandbox identity and mounts from `sbx`. Runtimes that run their own microVMs and broker credentials themselves (for example through placeholders that a host proxy replaces) would need an interface the runtime calls per sandbox lifecycle event, with the token core (narrowing, verification, ledger, revocation) unchanged. Questions to settle per runtime:
  - who holds the parent chain and the App's client secret (they must stay with the person's host-side stores, never in the runtime's shared configuration);
  - whether the injected credential covers later `git push` and `gh` calls or only the initial clone (a short-lived token needs a refresh path, like `sbx`'s `--refresh`);
  - which lifecycle operation of the runtime (stop, archive, recreate, delete) ends a binding and triggers `close`;
  - that the runtime's diagnostics and logs never record the injected token (S-1);
  - how the runtime reports a sandbox's identity (a stable ID per lifetime, F6) and its host mounts (S-6).
- Alternatively, a runtime could adopt the design natively (scoped GitHub App user tokens, verification before hand-out, revocation on close), using SPEC as its design input.

## Remote hosts

- **A second macOS host over SSH.** Untested: unlocking the domain's keychain file and the ghtkn agent over SSH without a GUI login. Then install, set up the domains, and repeat the two-domain isolation check (SPEC § 13) there. The tool runs on every host whose `sbx` daemon holds bound sandboxes; authorizations are never copied between hosts, and a sandbox tool calls `status`, `register` and `close` over SSH as the user that owns that host's `sbx` daemon.
- **Linux servers**: jobs with installation tokens (SPEC § 13, M3) and interactive sandboxes acting as their person (M4), one Unix user per person and domain.

## Releases

- **Attestation-based release workflow** (SPEC S-9, § 13 "Public release"): a CI build from a tagged commit, `SHA256SUMS` and a GitHub artifact attestation; an installer that verifies the archive against the exact repository, release workflow and tag before anything is extracted or run, with negative checks (another repository, workflow or tag is refused); restricted rights to create release tags and change the workflow. No Apple signing in CI.

## Operations

- A launchd user agent that runs `agent start` at login (today the agent is started by hand), and scheduled `reap`.
- Report ghtkn 0.4.3's agent limits upstream (refreshes of one App not serialized; a lock or stop during a refresh can lose the rotated chain; SPEC F11, [ghtkn-0.4.3-messages.md](docs/ghtkn-0.4.3-messages.md)); revisit the adapter lock and A9 when a fixed ghtkn version is pinned.

## Scope extensions

- **Sandboxes across two accounts** (SPEC O7, A18), for example a repository in a person's own account together with an organization's repositories of the same project. `sbx` injects one GitHub credential per sandbox, the helper cannot tell which repository a request is for, and a scoped child names one account. Options, all unproven:
  - a read-only snapshot: the host copies the other account's code in at recorded commits, without any credential in the VM and without later `fetch`;
  - the second account's repository moved into the organization with encrypted contents (the decryption key would sit in the VM; names, sizes, history and commit messages stay readable);
  - two credentials in one sandbox through distinct placeholders, or a host-side git broker (`gh` API calls would remain unsolved).
- **A separate agent account working through forks.** A second GitHub account with only the Read role on the real repository (available for organization-owned repositories; a personal account's private repository has no Read-only collaborators) pushes to its own fork and opens pull requests that only a maintainer can merge, which works on plans without branch protection for private repositories. The fork and the base belong to two accounts, so a sandbox would span two account boundaries (see the item above); the agent account needs its own domain on the host (a domain holds one authorization per App); and opening the pull request needs `Pull requests: write` on the base while pushing needs `Contents: write` on the fork, so the App must reach both repositories. A private App installs only on the account that owns it, and authorization of a private App by other users is not documented for personal owners. Open: whether a public App installed on both accounts can serve both operations through one user token within this tool's narrowing rules (repository IDs and permissions of one installation).
- **Other secret sources.** `setup` imports the App's client secret (and optionally the keychain file's password) only from 1Password through `op read` (`secret_source.type: 1password`, SPEC § 9.1). Alternatives: entering the secret once interactively straight into the domain's keychain file, the macOS keychain alone, or other password managers with a CLI; the rule that secrets never appear in arguments, output or files stays (S-1).
- **Private and public repositories in one sandbox** (SPEC O8): the PAT path for the public repository puts a credential into the VM.
- **Organizations of other parties as domains.** Default: the organization creates a private App and hands over client ID and secret; this works only for its members. Alternative for the interactive App only: a public App installed by that organization on selected repositories, with a separate registration per domain so that no client secret is shared across domains. Never a public jobs App, whose key could mint across organizations.
- **GitHub Enterprise (GHE.com, GHES).** The GitHub instance would be configured per account boundary and bound with the account and installation IDs; REST calls, device flow, git and `gh` must all use that instance. Injection for other hosts is unverified with `sbx` (observed only for `github.com` and `api.github.com`); probe fetch, push and `gh` before designing.
- **GitLab.** GitLab can create project access tokens with scopes, role and expiry through its API, but that needs a personal access token. To settle first: who holds that minting credential; whether a project bot identity is acceptable for attribution; how a proxy injects the token.

## Continuous integration

- **Keychain tests on hosted runners.** `make keychain-test` fails on GitHub-hosted `macos-15` runners (the empty-password check fires on keychains the tests create with a password, and the typed-password path exits 2); it passes on a logged-in Mac. Find out why (no login session, an older macOS, the runner's security settings), then run it in CI or on a self-hosted Mac.

## Deferred proposals

Each would go beyond what SPEC requires today. None is a defect; each needs a SPEC change or a decision before it is built.

**Registration and lifecycle**

- `register` reads the keychain file's lock state in step 1, so a locked file gives a clean exit 4 before any record, ledger entry or scoped secret exists. Today it surfaces at the first token (step 4), and the rolled-back binding stays `closing`, holding the name, until `unlock` and `close` or `reap`. Cost: one status call and a check-order row (about 10 lines), SPEC § 6.4 1(d) wording, a test.
- Name the configuration lock (between `setup` and `register`) in SPEC § 6.4 "Locks" and § 9.2. Wording only.
- A clearer exit than 9 for `token` and `close` on a domain that is configured but was never set up (2 or 3 with "run `setup`").
- Tell the person when `setup` waits behind a running `register` of the domain, or bound that wait.
- Make a lock handle non-copyable (or let its "held" check ask the `flock` itself), so a copied handle whose original was released cannot pass a lock precondition; no caller copies one today.

**`doctor`**

- Check that a client secret is stored for each current client ID (a `setup` interrupted at the wrong moment shows up before a mint fails).
- Skip the checks that use credentials when the S-6 check of the configuration fails.
- A bounded or non-blocking lifecycle lock for the leftover-temporary-file check, so `doctor` stays responsive while a `register` or `close` of that name runs.

**ghtkn adapter and terminal**

- Bind the incident-warning slot of the output relay to the configured client ID (today any string of the allowed characters passes; ghtkn 0.4.3 fills it with the client ID).
- Guard against two overlapping `unlock` runs on one terminal (the echo restore of one could re-enable echo while the other's passphrase is typed).
- End a typed keychain-password prompt when the wrapper alone receives SIGTERM (Ctrl-C already works); relevant once `unlock` gets a caller that signals it.
- A `ghtkn revoke` wrapper, for the case where `auth` silently refreshes a stored chain instead of running a device flow.

**Mounts and paths (S-6)**

- Refuse a binary or configuration file whose link count is above 1 (a hard link inside a mounted folder is invisible to the path-based check; may refuse legitimate links).
- Refuse a single-file mount of a hard link to a file in the state directory.
- Treat `ENOTDIR` like absence for a reported mount path (today a conservative exit 9).
- Judge reported paths that do not exist yet by kernel identity (case-variant spellings of a future path inside the state directory).

**Supply chain**

- A Go test that `docs/INSTALL.md`'s pinned ghtkn executable hash equals `doctor`'s constant (with the next ghtkn version).
- Independent trust in ghtkn's build: a reproducible rebuild of the pinned version compared with the released executable, or a source review of the pinned commit and workflow (the attestation proves where it was built, not that the build was honest).

**Tests**

- End-to-end coverage for `ls` and `doctor`.
- Prove that the runs overlapped in the concurrent `register` and concurrent `token` tests, with a pause point right before `flock`.
- A separate file keychain store per test domain, so cross-domain tests mirror production; an end-to-end variant with a real temporary keychain file.
- Fixture rows: a `user_id` issuer change; an unrelated eligible orphan next to an unreadable record; a hop-limit boundary and other gaps a mutation would pass today.
- Make the `agent start` bound a test variable and let fakes block on a file instead of sleeping; robust cleanup of the PTY test's temporary agent.
- A per-command test that the message `item access refused, cause could not be determined` reaches stderr intact.
