# Spec: `sandbox-gh-token`, GitHub App tokens for agent sandboxes

Status: version 7, the binding contract for the tool. Section numbers and the identifiers G-n (goals), F-n (facts), S-n (security requirements), A-n (assumptions) and O-n (open issues) are stable references; gaps in a numbering are intended.

Companion documents in this directory:

- [caller-contract.md](caller-contract.md): the checklist for a sandbox tool that calls this tool (§ 6.3, § 8.3, S-6).
- [INSTALL.md](INSTALL.md): building, installing and first run on a Mac, including the verified ghtkn install procedure (S-9, O9).
- [sbx-0.57.0-shapes.md](sbx-0.57.0-shapes.md): the `sbx` output shapes the adapter relies on (A7).
- [ghtkn-0.4.3-messages.md](ghtkn-0.4.3-messages.md): ghtkn 0.4.3's messages, streams and agent behaviour, read from its source (F11, § 8.3).
- [research-existing-tools.md](research-existing-tools.md): existing tools compared, and GitHub facts with quotes.

Wiring into a particular sandbox tool is kept outside this spec; the caller contract (§ 6.3) is its interface.

## 1. Summary

Agent sandboxes each need a GitHub credential for a small set of repositories of one GitHub account, often a single one. The usual answer is a fine-grained PAT made by hand in the browser and passed into the VM as an environment variable, where anything the agent runs can read it. This tool replaces it:

- Credentials are **GitHub App tokens minted on the host**, limited to the sandbox's repositories and to the rights the sandbox needs, short-lived, and **never inside the VM**. The sandbox runtime's proxy injects them into requests to GitHub; the VM sees only a placeholder.
- **Interactive sandboxes** (a person works in them) get **user access tokens**: pushes, pull requests and comments appear as that person; pull requests also carry the App's badge.
- **Unattended jobs** get **installation access tokens**: actions appear as the App's bot, so a person can review and approve a job's pull request (roadmap, § 13).
- Every person runs the tool on their own Mac with their own authorization.
- It is a thin Go wrapper without a daemon of its own. **ghtkn** (MIT, maintained) keeps each person's refresh-token chain in a long-running agent; the wrapper narrows each sandbox's token, verifies it, hands it to the runtime, and revokes it when the sandbox goes.

**Runtime.** The token core (bindings, narrowing, verification, the ledger, revocation) is defined independently of the sandbox runtime; a runtime adapter is how a token reaches the sandbox's requests and how the tool learns a sandbox's identity and mounts. Docker Sandboxes (`sbx`: Linux microVMs with a host-side egress proxy) on macOS is the first and currently only adapter. Its parts of this spec are F1–F6 and F16, the `sbx` steps of § 6.3 and § 6.4, § 8.2, S-5 and A7.

## 2. Problem

1. **PATs are not a viable option for sandboxes.**
   - GitHub has no API to create fine-grained PATs ([docs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)), so each sandbox's token is made by hand in the browser, stored in a password manager, and renewed by hand.
   - In organizations that require approval, each one also waits for an owner's approval (possible through REST only for a GitHub App with the matching organization permission).
   - Each user can create at most 50 fine-grained PATs, and GitHub points to Apps beyond that: "There is a limit of 50 fine-grained personal access tokens you can create. If you require more tokens or are building automations, consider using a GitHub App for better scalability and management." (same page)
   - Creating each token is a browser step, so per-sandbox provisioning cannot run unattended, and the count limit caps it even when done by hand.
2. The token sits in the VM's environment (for example `GH_TOKEN`) and in an in-VM git credential helper. A prompt-injected agent can read it and use it from anywhere until it expires.
3. Unattended jobs need an identity other than a person's, because GitHub does not let authors approve their own pull requests.

## 3. Goals and non-goals

**Goals**

- G1. No GitHub credential inside any VM: not in the environment, git config, `gh` config or files.
- G2. Per sandbox a non-empty set of repositories of one account boundary and one installation (one repository by default), **private ones for interactive sandboxes**, with one explicit permission profile for the whole set; anything broader is refused before a token is handed out. Public repositories in interactive sandboxes are outside this tool (§ 7.2).
- G3. No manual token creation per sandbox. A person authorizes once per interactive App with the device flow; the authorization lasts while it is used (GitHub: refresh tokens expire after 6 months; ghtkn's agent drops a stored chain whose access token expired longer ago than its refresh-token TTL, which `unlock` sets to 30 days on the Mac (A15; servers: M4); ghtkn allows up to 180 days). Jobs need no person at all.
- G4. Attribution: user tokens for interactive sandboxes (commits show the person when the VM's git identity is one of the person's verified or noreply addresses; pushes show the person; pull requests show the person with the App's badge; F14), installation tokens for unattended jobs.
- G5. Fail closed: when anything is wrong the sandbox gets no credential from this tool, never a broader one.
- G6. Closing a sandbox ends its credential without disturbing other sandboxes.
- G7. Domains (§ 4) never share Apps, secrets, wrapper processes or secret stores. Two recorded exceptions, both because one `sbx` daemon serves every domain on a Mac (§ 9.3): the daemon's cache of narrowed access tokens, and the wrapper's directory of non-secret binding records used for name ownership.

**Proportionality.** This tool is a pragmatic safeguard, not a life-critical system. Its purpose is G2 together with G5: a sandbox gets GitHub access scoped to exactly its binding, or none. A refusal or an outage when something is wrong or uncertain is an acceptable outcome; a broader credential, a leaked secret or token, or a broken explicit guarantee (such as revocation on close, domain separation, or an exit code the caller acts on) is not. Requirements are read for the cases that occur: normal use, a mistake a person plausibly makes (an accidental broad mount is one), and anything an untrusted party (the sandbox and its agent, GitHub's answers, the network) can do. A layout or input the host user would have to construct on purpose does not make a defect: handling it is a small fail-closed fix at most, or a proposal (see [AGENTS.md](../AGENTS.md)). Where such a case meets an explicit guarantee or a promised pass case, the guarantee decides whether it is a defect and proportionality only sizes the fix; waiving a guarantee is a change of this spec. A simple check that fails closed in the cases that occur is preferred to complete handling of every spelling or race; where the tool cannot tell, it refuses.

**Non-goals (v1)**

- Sandboxes that combine repositories of two accounts (§ 16, O7).
- Public repositories in interactive sandboxes. A sandbox that must push to one uses a fine-grained PAT outside this tool; `register` refuses a public repository with that hint (§ 7.2). A request mixing public and private repositories is refused as a whole (O8). For jobs, the policy is decided before M2 (O10).
- Different profiles for repositories of one sandbox.
- GitHub instances other than `github.com` (GHE.com, GitHub Enterprise Server): an account configured for another host is rejected before any credential is read. The API base is pinned to `https://api.github.com`.
- Approving fine-grained PAT requests through an App with "Personal access token requests: write". That is a separate concern with its own App and is never mixed with sandbox access.
- GitLab; SSH-based git; macOS VMs; model-subscription logins.
- A long-running wrapper daemon. (ghtkn's agent is long-running; the wrapper is not.)

## 4. Context and vocabulary

- **Host**: the machine running the sandbox runtime and this tool, in one of two **roles**: a person's **Mac** (interactive sandboxes; later also a job runner) and a **server** (Linux; a dispatcher with no AI inside creates job sandboxes; M4 adds interactive sandboxes on a server).
- **Person**: the user of a Mac. Each person has their own ghtkn agent, authorization, keychain file and binding records; Macs share nothing but the domain's Apps and its password-manager vault.
- **Domain**: a trust context with its own Apps, stores, ghtkn agent and configuration file, for example a person's employer and their private projects. A domain is added only after its isolation from the domains already on that Mac is checked (§ 13). The sandbox tool shows the selected domain; every credential-bearing command names it explicitly. Repository credentials, Apps and secret stores of different domains never meet, except as recorded in § 9.3.
- **Account boundary**: one GitHub account (organization or user) that owns repositories. A domain may contain several. Each has its own Apps, because whoever holds an App's private key can mint installation tokens for every account the App is installed on.
- **Interactive App** and **jobs App**: the two GitHub Apps per account boundary (§ 6.2).
- **Sandbox tool**: the program that creates and removes sandboxes (a CLI on the Mac, a dispatcher or job runner). It calls this tool; it owns the runtime's network policy.
- **Repository set**: a non-empty set of distinct repositories of one account boundary and one installation. Canonical form: lowercase `owner/name`, sorted, deduplicated.
- **Binding**: the record that ties one sandbox lifetime (name plus `sbx` sandbox ID) to one repository set, one token kind and one profile. Created only by `register`, identified by an opaque **binding ID**.
- **Parent token**: a non-scoped user access token of an interactive App. Stored only by ghtkn's agent; the wrapper handles it transiently in memory and never emits it.
- **Child token**: a user access token derived from the parent with `POST /applications/{client_id}/token/scoped`, narrowed to the binding's repository set and its profile's permissions. For user-kind bindings, only child tokens leave the wrapper.
- **Profile**: the permission set a binding gets (§ 7).

## 5. Facts this design rests on

Sources and quotes for the documented facts are in the [research note](research-existing-tools.md). "Observed" means measured on macOS (Apple silicon) with `sbx` 0.54.0, ghtkn 0.4.3 and a private GitHub App of an organization, unless a fact names other versions. Later `sbx` versions are covered by A7.

- F1. `sbx secret set github --sandbox S --command '<absolute helper>' --refresh <duration>`: the host proxy injects the helper's stdout as the credential on `github.com` and `api.github.com`; the VM sees `GH_TOKEN=gho_sbxproxymanaged000…`. With no in-VM credential and no git credential helper, clone, fetch, push of a branch, `gh pr create` and `gh api` worked (observed). (Docker's docs list further GitHub hosts for this service; not observed.) **Containers started inside the VM are not covered by themselves** (observed on `sbx` 0.57.0 with a registered binding): the VM's environment names the proxy and a CA bundle that includes the proxy's certificate, and Docker's daemon in the VM is configured with the same proxy, but a container started with a plain `docker run` had neither. Its requests to an allowed host arrived without the credential: `GET /repos/<private repository>` answered 404, a public repository 200, and `git ls-remote` of the private repository failed with `could not read Username`; a host without an allow rule did not resolve. Given the VM's `HTTPS_PROXY` value but not the CA, the container's TLS verification failed; given both (the VM's CA bundle mounted and named as CA file), the API answered 200 and `git ls-remote` listed the private repository.
- F2. `--refresh on-demand` runs the helper about twice per HTTP request. With a duration, `sbx` serves the cached value until the interval has passed and then calls the helper on the next request; after a failure it calls the helper again on each later request, with no back-off seen (observed). The helper gets no argument naming the request or repository.
- F3. The helper runs in a fresh temporary directory and inherits the `sbx` daemon's environment, whatever that is (observed). That `sbx` replays the command string through the host shell is assumed, not observed: keep the command free of shell syntax (§ 8.2).
- F4. When the helper exits non-zero or prints nothing, the proxy injects nothing: public requests succeed anonymously, private ones fail (git in the VM: `could not read Username for 'https://github.com'`), and an `Authorization` header supplied by the VM passes through unchanged (observed). `sbx secret set` refuses a failing helper unless `--no-verify`.
- F5. Removing a sandbox-scoped secret lets a global secret for the same service apply instead (Docker docs). So no global `github` secret may exist. `sbx rm` removes the sandbox's scoped secrets and its policy rules (observed).
- F6. `sbx ls --json` reports each sandbox's `name` and a UUID `id`; a sandbox removed and recreated under the same name gets a new `id` (observed). Whether `sbx` accepts the ID in place of the name for `secret set`, `secret rm` and `stop` is not yet checked (O4).
- F7. (Documented.) Installation tokens: JWT-authenticated mint with `repositories`/`repository_ids` and `permissions`; they cannot exceed the installation or the App's permissions; they last 1 hour; `DELETE /installation/token` revokes one with itself. New tokens use a longer `ghs_APPID_JWT` format, so token length must not be validated.
- F8. (Documented.) User tokens: device flow (enabled in App settings, on `github.com`); with expiring tokens, access tokens last 8 hours and refresh tokens 6 months; "Once you use a refresh token, that refresh token and the old user access token will no longer work"; refresh of a device-flow token needs no client secret. A user token reaches only what both the user and the installation can reach.
- F9. (Upstream report.) `repository_id` at device-flow time is silently ignored if inaccessible, and **refreshing such a token currently fails with HTTP 500** (GitHub Support, reported in ghtkn issue 447, unfixed as of 2026-09-12).
- F10. `POST /applications/{client_id}/token/scoped` (Basic auth with client ID and **client secret**) derives a repository- and permission-scoped token from a non-scoped user token (`target`/`target_id`, `repository_ids`, `permissions`). Observed:
  - A child lives **8 hours from its own mint**, not capped at its parent's expiry.
  - A child **survives a refresh-token rotation of its parent**, through the API and through `sbx`.
  - A second child for an identical set and profile neither invalidates nor replaces the first. Deleting one child (`DELETE /applications/{client_id}/token`) leaves the parent and every sibling working; the deleted child gets 401.
  - The response's `installation.permissions` equals the requested profile plus `metadata: read`, and differs between a `read` and a `pr` child. Not child-specific: the check-token endpoint, `GET /user/installations`, a repository's `permissions` (the person's role), the `X-Accepted-GitHub-Permissions` header.
  - As itself, a child's `GET /user/installations/{id}/repositories` lists the **whole installation**, not its set. Its `GET /user/repos?visibility=private` lists exactly the private repositories of its set. On a repository of the installation outside its set it gets 403 (`GET /repos`, writes) and git refuses.
  - A set with a repository outside the installation, or an invalid ID, is refused with 403 ("There is at least one repository that does not exist or is not accessible to the parent installation"). A set with a nonexistent, very large ID got 200 and a child **silently narrowed** to the other members.
- F11. (Documented by ghtkn, except where marked.) ghtkn's agent backend keeps refresh tokens encrypted (AES-256-GCM, passphrase-wrapped key, never exported), starts locked (`ghtkn agent unlock --enable-refresh` after every start), and `ghtkn get <app> -m <margin>` prints a token or fails fast without starting a device flow. `ghtkn auth <app>` with refresh enabled and a valid refresh token refreshes without a device flow; after an agent restart and `unlock`, the stored chain is usable without `auth` (observed). Errors (0.4.3): "the ghtkn agent is locked …", "the ghtkn agent is not running; run 'ghtkn agent start'". Tokens are keyed by client ID: one chain per App per agent. Its storage paths come from `GHTKN_AGENT_TOKEN_DIR`/`XDG_CACHE_HOME`, `GHTKN_AGENT_KEY`/`XDG_DATA_HOME`, the config and socket paths. **Read from the 0.4.3 source ([ghtkn-0.4.3-messages.md](ghtkn-0.4.3-messages.md)):** contrary to ghtkn's documentation, the agent does not serialize refreshes of one App; an `agent lock` or `agent stop` during an in-flight refresh can lose the rotated chain or store it under a zeroed key; a device flow keeps polling on the agent after its `auth` client is killed and answers further `get`s as pending until the flow ends (authorized, failed, or the code expired after about 15 minutes); the "run `auth`" message also appears when refresh was disabled at the agent's first unlock and for an undecryptable cache entry; a rejected refresh token gives the same warning as a 5xx.
- F12. Token counts: the limits GitHub documents for OAuth apps (ten tokens per user, application and scope; ten new tokens per hour) did not show for an App's user tokens and children: 12 live children of one chain, and 18 issuances within one hour, without revocation or re-authorization (observed on one host; S14 phases 1–2, § 12). Phase 1 kept to fewer than ten issuances per hour except that one uncertain issuance (a lost response) could make one window ten; S14 is not a gate.
- F13. A push that adds a workflow file is refused without the `workflows` permission: "refusing to allow a GitHub App to create or update workflow `.github/workflows/…` without `workflows` permission" (observed).
- F14. Attribution (observed): a pull request created with a child shows the person and `performed_via_github_app`; pushes appear in the repository's activity as the person without an App badge, exactly like pushes made without the App; a commit is linked to the person's account when its email is the account's noreply address (observed) or, per GitHub's docs, a verified address. GitHub's web audit log has no `git.push` events (GitHub docs).
- F15. A keychain file's lock state can be read without a prompt (`SecKeychainGetStatus` with user interaction disabled). Locked keychain file or locked or stopped agent: the helper failed at once; the user noticed no dialog (observed).
- F16. A sandbox removed and recreated under a name used by an earlier binding can fail to get its new binding's credential, although `secret set` (with its verification run of the helper) succeeds. On `sbx` 0.54.0 the VM's requests failed (`gh`: 401 "Bad credentials"; git: `could not read Username`), no further helper completion was observed, and a sandbox restart did not help; what the proxy sent was not determined. On 0.54.1 a calibrated probe from the VM (`GET /user` without an `Authorization` header) got 401 "Requires authentication" with the anonymous rate limit, i.e. the request reached GitHub without credentials, and no further helper completion was observed. In that run it occurred after a binding that reached `active`, also when its sandbox had made no GitHub request; it lasted at least 27 minutes; after `sbx daemon restart` (which stops every sandbox) and a start of the sandbox, the already-registered binding's next request was served with its token. Not observed: when the same sandbox instance was rebound after its binding's `close`, and on never-used names; a name affected on 0.54.0 worked again on 0.54.1 after a Mac restart and the update. A targeted check on 0.55.0 reproduced the case. In no observed case was an old or foreign credential shown to be injected; whether that can happen is not established. Docker does not document the cache key or what `sbx rm` and a daemon restart do to it.
- F17. `contents: write` covers tags as well as branches (observed on `sbx` 0.57.0 with a `pr` binding): from the sandbox, `git push origin <tag>` created a tag in the repository and `git push --delete origin <tag>` removed it. GitHub App permissions do not tell branches from tags.

## 6. Architecture

```
 Mac (person)                                                             GitHub
┌───────────────────────────────────────────────────────────────────┐
│ sandbox tool ── register ─► owner root: bindings/<B>.json (one root │
│                             per sbx daemon, a record per binding)   │
│                             sbx secret set github --sandbox S       │
│                             --command '<abs> token --domain D       │
│                                        --binding B'                 │
│ sbx daemon + proxy ── every refresh ─► sandbox-gh-token token       │
│     ▲ injects the emitted token          │ user kind:               │
│     │ on github.com, api.github.com      │  ghtkn get (domain agent) ─► parent
│ ┌───┴────────┐                           │  POST …/token/scoped ───────► child
│ │ microVM S  │ placeholder only          │  verify child ──────────────►
│ └────────────┘                           │ installation kind:
│                                          │  JWT ─► POST …/access_tokens, verify
│  owner root (per sbx daemon): bindings/, locks/ (lifecycle locks)   │
│  per domain: ghtkn agent (parent chains) · keychain file (client    │
│  secrets, jobs keys, ledger) · state dir (binding and ledger locks, │
│  log)                                                               │
└───────────────────────────────────────────────────────────────────┘
```

### 6.1 Components

1. **`sandbox-gh-token`**: one Go binary for macOS (arm64) and Linux (amd64, arm64). No daemon. Subcommands in § 8. It owns: binding records (which also decide name ownership), the `sbx` helper contract, narrowing and verification of every token it emits, the token ledger, and the lifecycle (register, close, reap).
2. **ghtkn** (adopted, pinned version, invoked as a subprocess, never as a library): one **ghtkn agent per domain** on the Mac, holding the parent chains of that domain's interactive Apps. The wrapper starts, unlocks and queries it with an explicit environment that pins every path (§ 9.2). Not used on jobs-only hosts; on a Linux host with the interactive role (M4), one agent per person and domain.
3. **Installation-token minting**: in-process, with a pinned Go library (`jferrl/go-githubauth` first, `bradleyfalzon/ghinstallation` second) or about 100 lines of own JWT code. The library must send the pinned installation ID, the numeric IDs of the whole pinned set and explicit permissions, and return the full mint response (repositories, permissions, `expires_at`) for verification.
4. **`sbx`**: its proxy injects the helper's output. Nothing in the VM changes except that it no longer gets a token.

### 6.2 Apps per account boundary

Per account boundary in use, two private Apps ("Only on this account"):

| | Interactive App | Jobs App |
|---|---|---|
| Used for | user tokens for interactive sandboxes | installation tokens for unattended jobs |
| Repository permissions | Contents: read and write; Pull requests: read and write; Metadata: read (mandatory) | same |
| Not granted | Workflows, Administration, Actions, Secrets, everything else | same |
| Device flow | enabled | disabled |
| Expire user authorization tokens | enabled (default) | n/a |
| Client secret | one, in the domain's password-manager vault and each person's domain keychain file (needed for scoped children and token deletion); custody per § 10, S-12 | none |
| Private key | none kept | one, in the domain's vault; on hosts that mint |
| Webhook | inactive | inactive |
| Installation | "Only select repositories": **private** repositories with interactive sandboxes, never a public one (§ 7.3) | "Only select repositories": job-eligible repositories |
| Appears as | the person; pull requests with the App's badge (F14) | `<app-slug>[bot]` |

Why two Apps: a Mac with only the interactive role holds no private key, so no minting power beyond the person's own access; a host with the jobs role holds the jobs key, whose minting power is bounded by its own select-repository installation; jobs get a distinct bot identity.

### 6.3 Caller contract: order of operations

The sandbox tool must keep this order; the tool enforces the parts it can. [caller-contract.md](caller-contract.md) is the checklist form.

**Create (profile `read`, `push` or `pr`):**

1. Check that no binding holds the name: `sandbox-gh-token status --sandbox S` (exit 0 "free", or 3 with the holding binding). Never create a sandbox under a held name. Every new binding, also one registered on an existing sandbox, uses a sandbox name never used before on this Mac (F16); `status` reports only whether a binding holds the name, not whether it was used, and this tool keeps no list of used names, so the sandbox tool supplies fresh names. A resume or a retry of the identical `register` by the current holder keeps the name.
2. Create the sandbox with GitHub hosts **not** reachable (deny-all egress, or GitHub hosts explicitly blocked), and with no rule that covers them, such as a wildcard. A covering rule limited to HTTP methods or paths lets matching requests through although `sbx policy check network` answers `allowed: false` for the host (then with `deny_kind: authorization_required`; observed on `sbx` 0.57.0). Blocked means that the check answers `allowed: false` with `deny_kind` `implicit` or `explicit` for both hosts.
3. `register` (§ 6.4) with the domain, the sandbox, one `--repo` per member of the set, the kind and the one profile. It checks that no global `github` secret exists, registers and verifies the sandbox-scoped secret, and returns the binding ID. If the reply is lost, the identical call (same sandbox, same set in any order, same kind and profile) resumes the binding and prints its ID. The sandbox tool stores the binding ID in **host-side** metadata (not in the VM), so close works when the VM is unavailable.
4. Only then allow `github.com` and `api.github.com` for the sandbox, then provision (clone every member). A rule that also covers GitHub (for example GET and HEAD to any host, for reading the web) may be added for the sandbox at this point and no earlier, if the sandbox tool recorded it host-side before creating the sandbox and removes it, like the GitHub rules, before every retry. Inside the VM: no token, no git credential helper; `GH_TOKEN` keeps `sbx`'s placeholder; the git identity is the person's (G4).

Only exit 0 lets creation continue. Any other exit leaves GitHub blocked; the sandbox tool shows the message. Exit 3 for a public repository carries the hint to use a fine-grained PAT for that sandbox instead; that path is the sandbox tool's matter, outside this tool, and the sandbox then holds a credential.

**Create (profile `none`):** do not register; keep GitHub hosts blocked for the sandbox's whole life.

**Mounts (every profile, `none` included; S-6):** before creating a sandbox and before every change of its mounts or working directory, the sandbox tool refuses when a mount source or working directory (symlinks resolved) lies at or above the binary, the configuration file or the tool's state directory, or at or under the state directory (a single-file mount included). `register` and `doctor` check what the daemon reports, but only the sandbox tool sees a sandbox before it is created or while its mounts change.

**Remove:**

1. The sandbox tool runs its own checks first (for example, refusing to remove a sandbox with unpushed work).
2. Stop the sandbox.
3. `close` (§ 6.4), then remove the sandbox. The sandbox tool does not create a sandbox under the same name before `close` has succeeded, and a later binding uses a new name anyway (step 1 of Create, F16).

**Retries** of provisioning follow the same order: the GitHub rules, and a rule that covers GitHub, are removed before the retry's `register` and added again only after its exit 0.

The sandbox tool is the only program that creates and removes sandboxes on the host; a sandbox made by hand under a held name in the moment between this tool's identity check and its name-based `sbx` call is a residual risk accepted for v1 (§ 16, O4).

### 6.4 Lifecycle

**States** of a binding: `registering` → `active` → `closing` → `closed`. Only `registering` (for the verification callback) and `active` may emit tokens. `closed` is final.

**Binding record.** One file per binding, `bindings/<B>.json`, in the **owner root** (§ 9.2): one directory per host user that runs an `sbx` daemon, so on a Mac it is shared by all its domains, on Linux it belongs to one domain's service user. The record holds only non-secret data: binding ID (UUID), domain, sandbox name, the sandbox's `sbx` ID (F6), kind, profile, the repository set in canonical form and (once resolved) the complete name → ID mapping, the issuer identity (account boundary ID used as `target_id`, installation ID, and either the interactive App's client ID and expected user ID or the jobs App's ID), state, register stage, `closing_from`, and `created_at` (the time stage `reserved` was committed). Everything but state, stage, `closing_from` and the name → ID mapping is fixed when the record is created; the mapping is written once, completely, when stage `pinned` is committed, and never changes afterwards. Tokens, keys, client secrets, raw errors and per-token cleanup progress live only in the domain's private stores (§ 9.2). Records are never deleted in v1, so `close` of a closed binding stays distinguishable from an unknown binding.

**Durable writes.** A record changes only by writing a temporary file, `fsync`, `rename` to `<B>.json`, then `fsync` of the directory, all under the lifecycle lock for its sandbox name. Only files named exactly `<lowercase UUID>.json` are records; other spellings are ignored by scans and refused when opened. A temporary file is named `.tmp.<domain>.<sandbox>.<hex nonce>`; dots separate the fields unambiguously because neither grammar allows a dot. `reap` parses the whole name, skips malformed names and other domains' files, and removes one only after taking that sandbox name's lifecycle lock and finding the file still there.

**Path components.** Every command validates a sandbox name against `^[a-z0-9][a-z0-9-]{0,62}$` and a domain name against § 9.1's grammar before building any path from it (records, lock files, temporary files), `status` included; anything else is exit 2. The binding ID is validated as a lowercase UUID: the tool generates lowercase IDs, and any other spelling is exit 2. The directory `fsync` is the commit point: a state, stage or creation counts only after it, and nothing that depends on it (a mint, an `sbx` call, success output) happens before it. Because a writer can die after the rename and before the directory sync, every command that observes a record first `fsync`s the directory before relying on what it read (under the lifecycle lock, or for `token` under the binding lock); a failed sync is exit 9. In particular, stages `reserved` and `pinned` are committed before minting or attaching, and the detach and ledger cleanup of `close` are finished before `closed` is committed.

**Name ownership is derived, not stored.** Under the lifecycle lock for S, S is held if and only if a committed record with sandbox name S is not `closed`, whatever its domain. Creating the record (stage `reserved`) is the reservation; committing `closed` is the release; no second write can be lost. Scans read all records; an unreadable record, or two records for S that are not `closed`, fail closed (exit 9) and are reported by `doctor`. A command of domain D reads another domain's records only to answer "is S held?" and passes on nothing but that answer and, for `status`, the holder's domain, binding ID and state; it never modifies them. A `status` answer is advisory once the lock is released, so `register` always scans again. Every name-based `sbx` call (`secret set`, `secret rm`, `stop`) is preceded by a check that the sandbox's current `sbx` ID equals the record's; on a mismatch the binding's sandbox counts as gone and nothing is done under that name.

**Locks.** A **lifecycle lock** per sandbox name, `locks/<sandbox>.lock` in the owner root (a stable path, never deleted), serializes `register`, `close`, `reap` and `status` for that name for their whole run. `token` never takes it; it reads the committed record under the binding lock. A **binding lock** serializes `token` and state changes of one binding; it is held for one token routine (mint, verification and ledger transitions, network calls included) or one state change, and never while waiting for `sbx`: `register` releases it before `sbx secret set`, whose callback takes it. A **ledger lock** per domain is held only for one ledger read or write, never during GitHub I/O. Order: lifecycle → binding → ledger.

**Register**, under the lifecycle lock for S. Its durable stages are record transitions: `reserved` (step 2), `pinned` (step 3), `attached` (step 5), then `active` (step 6); each is committed before the next step starts, and a retry resumes at the first unfinished one. Step 1 creates or changes no binding record, ledger entry or scoped secret; step 4 writes only ledger entries and is replayed on resume (it reuses an eligible `emitted` child of the binding).

1. *Checks*, in this order; the first failing check decides the exit code. This tool creates or changes no binding record, ledger entry or `sbx` secret (creating its directories and lock files, taking its locks and the command's log line are allowed); a `ghtkn get` in (d) may refresh the parent inside ghtkn's agent, which is ghtkn's state, not this tool's.
   a. Local, without reading any credential: arguments valid; domain configuration valid (§ 9.1); host role allows the kind; every member of the set is a well-formed `owner/name` of one configured account boundary → exit 2 (usage, configuration, role) or 3 (a member of another account).
   b. `sbx`: the sandbox's ID from `sbx ls --json` (absent → exit 3; inventory failure → exit 9); `sbx secret ls` for a global `github` secret (present → exit 8; failure → exit 9); then S-6's mount rule over every sandbox of the daemon, its host mounts and working directories with symlinks resolved: the binary or the configuration file at or under one, or the tool's state directory at, above or under one → exit 2; missing or unparsable mount evidence for any sandbox → exit 9, even when another sandbox already shows a violation (exit 2 only once every sandbox's evidence was read).
   c. Name ownership: step 2's scan, read-only (held by another binding → exit 3).
   d. User kind only, **public repositories before policy** (§ 7.2): the parent via `ghtkn get` (store locked → 4; authorization gone → 5; GitHub unavailable → 7), then `GET /repos/{owner}/{name}` for each member. A 200 for a public repository → exit 3 with the PAT hint. A 200 for a private one, or 403/404, passes this check (an unreachable member fails later, in policy or pinning). A 5xx, timeout or rate-limited answer → exit 7.
   e. Policy: every member allowed for that account boundary and kind with a profile ≥ the requested one (§ 7.2) → else exit 3.
2. *Reserve:* scan the records. If S is held by a record of this domain with the same `sbx` ID, repository set, kind and profile in `registering`, resume it; in `active`, print its ID and exit 0 if the configured issuer identity still equals the record's, else exit 3 (close and re-register); held by anything else → exit 3 naming the holder. Otherwise create and commit the record (`registering`, stage `reserved`).
3. *Pin the repositories* (stage `pinned`): every member resolved to its numeric ID. User kind: `GET /repos/{owner}/{name}` with the parent for each member; each must answer 200, be private, and return a `full_name` equal to the member's canonical name after lowercasing (GitHub may differ in case; a rename or transfer resolves to another name and fails). Installation kind: one installation token minted with `repositories` = all names and `permissions: {metadata: read}`, whose response carries the IDs; that lookup token goes into the ledger as `lookup` before use and is revoked right after. The **complete** mapping is committed in one write; any member that cannot be resolved fails the whole request, so a partial set is never pinned: an inaccessible or wrong member (403, 404, a public or renamed repository) → exit 3; a rejected parent → 5; a timeout, 5xx or rate-limited answer → 7.
4. *First token* (still `pinned`): `register` runs the token routine below in-process, without printing, so that the first child is minted, verified and ledgered as `emitted` by `register` itself, with the routine's exit code (3, 4, 5, 6, 7, 9) as `register`'s on failure.
5. *Attach* (stage `attached`): after checking the sandbox's current `sbx` ID, `sbx secret set github --sandbox S --command '<abs path> token --domain D --binding B' --refresh <r> --force` with verification on. The callback runs while the binding is `registering` and normally reuses the child from stage 4. If `sbx secret set` fails, `register` runs the token routine in-process once more: a non-zero code from it is `register`'s exit code. If it succeeds, the failure did not reproduce and stays unclassified (exit 9; a transient callback failure or the daemon's different environment are possible causes). On resume this stage is always repeated, because `sbx secret ls` does not show which command is stored.
6. *Activate:* under the binding lock, only if the record is still `registering`, commit `active`; print the binding ID.

On a failure in steps 3–5, `register` runs the close steps (below) for the binding, with the lifecycle lock it already holds, and exits with the failure's code, not the rollback's (an incomplete rollback is reported in the message); if that cleanup is incomplete, the binding stays `closing` with its cleanup records for `reap`.

**Lock precondition.** The close steps are one internal routine that requires the lifecycle lock to be held by the caller. The `close` command acquires it and calls the routine; `register`'s rollback and `reap` call the routine under the lock they already hold, never the command, so nothing acquires the lifecycle lock twice.

**Token** (every refresh interval, called by `sbx`), under the binding lock:

1. Load the binding; not `registering`/`active` → exit 3; `registering` before stage `pinned` is committed, or without a complete, non-empty name → ID mapping → exit 3 (a token is never minted for an unpinned set: for installation kind, omitting the IDs would grant the installation's default). Re-check against the current configuration, also before reusing a cached token: **every** member still allowed for this kind with a profile ≥ the binding's, and the configured issuer identity (App, installation, account, user) still equal to the binding's; otherwise exit 3 (the binding must be closed and re-registered).
2. Reuse a cached token only if it is a ledger entry of **this** binding with purpose `emitted` (it passed § 7.3 when it was minted), revocation state `live`, at least 30 minutes left, and, for user kind, the stored parent digest equal to the SHA-256 of the parent `ghtkn get` returns now. Entries with purpose `lookup` or `rejected`, or in state `revoking`/`done`, are never emitted.
   A mint refused because a pinned member is no longer in the installation (user kind: 403 "… not accessible to the parent installation"; installation kind: 403 or 422) exits 3: the binding can no longer be satisfied and must be closed and re-registered.
3. Otherwise mint:
   - *User kind:* `ghtkn get <app> -m 2h` against the domain's agent → parent; for a parent not seen before, check `GET /user` returns the binding's expected user ID; then `POST /applications/{client_id}/token/scoped` with `target_id`, `repository_ids` = **all** pinned IDs, `permissions` = the profile.
   - *Installation kind:* JWT from the jobs App's key (issued 60 s in the past, expiring ≤ 9 minutes ahead); `POST /app/installations/{installation_id}/access_tokens` with `repository_ids` = all pinned IDs and `permissions` = the profile, both always present (omitting either grants the installation's default).
4. Write the new token to the ledger as purpose `candidate` (durably: atomic write, fsync where applicable), then verify (§ 7.3). On failure: set purpose `rejected`, revoke best-effort (state `revoking` until GitHub confirms), exit 6; if verification was only inconclusive (§ 7.3), the same, but exit 7.
5. On success set purpose `emitted` durably. Right before printing, for a cached and a fresh token alike (and before step 4 of `register` returns), check once more that at least 30 minutes are left: a slow verification or a sleeping Mac can eat into it. If not, a cached token is skipped (it stays in the ledger, tracked for `close`); a fresh one is set to purpose `rejected`, state `revoking`, durably, before its best-effort deletion. The routine then mints once more; a second token under the floor is treated the same way and the routine ends with exit 6. Otherwise print it. Tokens are never shared between bindings, even with identical sets, because each `close` revokes its own. A crash between mint and the first ledger write leaves an unrecorded token that expires on its own (≤ 1 hour for installation tokens, the child's lifetime for children); this window is accepted. `candidate` entries found later are treated like `rejected`.

**Close** (by `--binding B`, or `--domain D --sandbox S`), idempotent, under the lifecycle lock for the binding's sandbox name:

1. Record unknown → exit 3. Record of another domain → exit 3 (also when it is `closed`). Record `closed` → exit 0. Record `closing` → keep its `closing_from` and go on. Otherwise, under the binding lock, commit `closing` with `closing_from` set to the state it leaves (from now on `token` exits 3); `closing_from` is written only on this first entry.
2. Inventory with `sbx ls --json` (failure → exit 9, binding stays `closing`). The sandbox is confirmed gone, or present with another `sbx` ID → skip to step 4. Present with the binding's ID and running: if the binding never became `active` (the record keeps which state `closing` was entered from), continue without stopping (§ 6.3 keeps GitHub hosts blocked until `active`, so no global secret could be used); otherwise stop it if `--stop` was given, else exit 3 (binding stays `closing`).
3. `sbx secret ls` (failure → exit 9): a global `github` secret → exit 8, binding stays `closing`, sandbox stays as it was. No sandbox-scoped `github` secret for S → already detached. Otherwise `sbx secret rm github --sandbox S --force` (failure → exit 9, binding stays `closing`).
4. Revoke every ledger entry of the binding not yet `done` (all purposes): installation tokens with `DELETE /installation/token` authenticated by the token; children with `DELETE /applications/{client_id}/token` using the binding's stored client ID and that App's client secret. Record progress per entry. An entry is `done` only on evidence: a 204 from the deletion; for an installation token, a 401 on its own authentication; a child that itself gets 401 on `GET /user`; or its `expires_at` passed. A 404 or 422 from the deletion is ambiguous (GitHub documents 422 also for endpoint abuse): the entry stays for a retry. A rejected **client secret** (401 on the Basic authentication) is not the token's state: the entry stays, and `close` exits 5 with "client secret rejected: check the vault item and run `setup`". A locked keychain file → 4; GitHub unavailable → 7; the entry stays for a retry or `reap`.
5. When every entry is `done`: delete them, then commit `closed`, exit 0. A crash before the commit leaves `closing`, and a retry finishes. Otherwise the binding stays `closing`. Steps 1–3 return at their first error (3, 9 or 8, in the order the steps meet them). Only step 4 aggregates: when entries remain, `close` exits 4 if the keychain file was locked, else 5 if the client secret was rejected, else 7 if GitHub was unavailable, else 9. A keychain item refusal whose cause cannot be determined (S-1) counts as 9 in this order, and its message is shown in `close`'s output whatever code the order selects.

The parent is never revoked by a close.

**Reap** (manual or scheduled, per domain): `sbx ls` or `sbx secret ls` failing → do nothing, exit 9. Otherwise, each under its lifecycle lock, re-reading the record's state and `created_at` after acquiring it (a scan before the lock can be stale), and never revoking a `candidate` that a running `token` is still verifying: `reap` runs the close routine, which takes the binding lock itself, and for a retry on a binding that is not closing it takes the binding lock and re-reads each entry first: run close for `closing` bindings; run close for `registering` bindings older than 10 minutes (close step 2 lets them proceed even if their sandbox is running); revoke and drop ledger entries of this domain whose record is confirmed absent, with the ledger lock only around each read and write (released during GitHub I/O, the entry re-read before the outcome is recorded), since no `token` can run without a record (a read error is not absence; transient revocation failures keep the entry); remove leftover temporary files of this domain as described under durable writes; run close for `active` bindings whose sandbox is confirmed gone or has another `sbx` ID; retry revocation of every entry in state `revoking`, and of `rejected` or `candidate` entries, of any binding, `active` ones included; delete `done` ledger entries and expired `emitted` ones after confirming expiry; report a global `github` secret. Exit 1 if anything was reported, else 0.

## 7. Profiles, policy, verification

### 7.1 Profiles

Ordered `read` < `push` < `pr`. **One profile covers the whole repository set** of a binding: a sandbox cannot give one repository `pr` and another `read`.

| Profile | Permissions sent | For |
|---|---|---|
| `none` | no token; the caller does not register and keeps GitHub hosts blocked | jobs whose inputs are all staged |
| `read` | `contents: read` | knowledge jobs that read their repositories |
| `push` | `contents: write` | sandboxes that push commits but open no pull requests |
| `pr` | `contents: write`, `pull_requests: write` | code jobs and interactive sandboxes that open pull requests |

`push` and `pr` can create and delete **tags** as well as branches (F17). Where a release or deployment workflow starts on a tag, a sandbox with such a binding can start it; this tool has no profile that allows branch pushes without tag pushes, so restricting tags is the repository's matter (for example a tag ruleset).

`metadata: read` is implicit in every GitHub App token. No profile includes `workflows`: a push that adds or changes `.github/workflows/*` is refused by GitHub (A11, F13).

### 7.2 Policy

The domain configuration (§ 9.1) lists, per account boundary and kind, which repositories may be bound and the highest profile for each. A set is allowed only if **every** member is allowed with a profile ≥ the requested one. `register` refuses anything else; `token` re-checks every member at every emission, cache reuse included (§ 6.4). Approval follows the **names** at registration; from then on the binding is pinned to the numeric IDs, so a repository deleted and recreated under the same name needs a new registration. The sandbox tool chooses kind, set and profile from its own trusted configuration; nothing a job brief or an agent writes reaches these arguments.

**Public repositories (user kind).** `register` refuses a set with a public member, before the policy check, with exit 3 and a message that names the repository, says that the GitHub App path covers private repositories only, and tells the person to use a fine-grained personal access token limited to that repository through the sandbox tool instead (the message is shown in full). The account's owners keep public repositories out of the interactive App's installation: one public repository there makes **every** mint fail verification (§ 7.3). `doctor` reports a public repository in the installation. For installation-kind bindings the policy on public repositories is decided before M2 (O10): their verification would work, because the mint response lists the repositories (§ 7.3), but a jobs host has no parent for the preflight.

### 7.3 Verification before emission (fail closed)

A token is printed only after all of these hold.

- **Always:** non-empty, the expected prefix (`ghs_` for installation, `ghu_` for user tokens), no whitespace, no length check (F7).
- **Installation kind:** the mint response's `repositories` is exactly the pinned ID set (same count, same IDs); its `permissions` equals the profile plus `metadata: read`; `expires_at` ≥ now + 30 minutes.
- **User kind (child)**, valid for an installation of private repositories only (the child's view of the installation's listing does not show its set, F10):
  1. `expires_at` present and ≥ now + 30 minutes, here and again right before printing (§ 6.4, token step 5).
  2. **Permission evidence:** `installation.permissions` of the scoped response equals the profile plus `metadata: read`, compared as a whole map.
  3. **Universe:** the **parent** lists the installation's repositories (`GET /user/installations/{installation_id}/repositories`, all pages). Every pinned ID is in it; every repository in it is private; no ID appears twice; `total_count` equals the number of items.
  4. **Listing:** the **child's** `GET /user/repos?visibility=private` (all pages) lists exactly the pinned IDs: same count, same IDs, no duplicates.
  5. **Behaviour:** for every repository of the universe, the child's `GET /repos/{owner}/{name}` answers 200 with the same ID if it is pinned. Otherwise it answers 403 or 404, and the refusal counts only if the parent resolves the same name to the same ID at that moment.

  **Listings are complete** only when every page was fetched by following the `Link: rel="next"` header until it is absent (each `next` URL must be on `https://api.github.com`, S-3; anything else is inconclusive), no page failed, and, where the endpoint reports `total_count`, the value on every page is the same and equals the number of items.

  **Inconclusive** (the child is not emitted, it is revoked like a rejected one, `token` exits 7): a transport error or timeout; a 5xx; a 429; a 403 that is rate-limited (`X-RateLimit-Remaining: 0`, a `Retry-After` header, or a rate-limit message; a 200 is a 200 whatever its remaining budget); an incomplete listing; a duplicate ID; a `total_count` that changes between pages; an excluded repository the parent no longer resolves to the same ID. **Conclusive mismatch** (exit 6): a permission map that differs; a pinned ID missing from the universe; a public repository in the universe; a child listing that differs from the pinned set; a pinned repository the child cannot read (a 403 or 404 that is not rate-limited); a repository outside the set the child reads with 200.

  The checks attest **effective access at verification time**; neither a paginated read nor the parent's view is an atomic inventory of the installation. Private repositories outside the installation are not checked: a user token reaches only what the installation reaches (F8). Public repositories anywhere stay readable by anyone, the child included, and are out of scope (§ 7.2).

  Cost: about two requests per installation repository plus the listings' pages per mint; mints are rare (§ 15, A12). A cached child is not re-checked against the installation; it was verified when it was minted, and the policy re-check (§ 6.4) runs before every emission.

Response headers that describe an endpoint's requirements or OAuth scopes are not evidence. Neither are a repository's `permissions` (the person's role) or the installation's listing as seen by the child (F10).

## 8. Interface

### 8.1 Commands

Every command except `status` opens exactly one domain: from `--domain D`, which must name a configured domain (an existing configuration file), and every binding it touches must belong to it. `status --sandbox S` is daemon-wide and needs neither a domain nor a repository set. Roles come from the configuration, not the operating system: a Linux host may have the interactive role (M4). Commands are role-aware: on a host without the interactive role, `agent`, `auth` and user-kind registration are refused (exit 2); without the jobs role, installation-kind registration is refused. `unlock`, `lock` and `doctor` touch only the stores the host's roles use (no keychain file on Linux; no ghtkn agent on a Linux jobs host). `status` is the one command that reads no domain store.

| Command | What it does |
|---|---|
| `setup --domain D` | Creates the domain's state directory and, on hosts that keep static secrets locally (the Mac), the keychain file (no auto-lock, no lock on sleep, not in the keychain search list); imports static secrets from the password-manager references in the configuration (S-1 paths), never printing them; writes the domain's ghtkn configuration. Re-runnable for rotation. |
| `unlock --domain D` / `lock --domain D` | Unlocks or locks the domain's keychain file (its password read from the vault reference, or typed if none is configured) and the domain's ghtkn agent (`ghtkn agent unlock --enable-refresh`, which prompts for its passphrase). Needed after each login and each agent restart. |
| `agent start\|stop\|status --domain D` | Runs ghtkn's agent for the domain with the pinned environment (§ 9.2). Started by hand for now; a launchd user agent (Mac) that calls `agent start` is on the backlog. |
| `auth --domain D --account A` | Runs ghtkn's device flow for the account boundary's interactive App, then checks the resulting user ID equals the configured one. Once per App while the authorization is in use (G3). |
| `register --domain D --sandbox S --repo owner/name [--repo owner/name …] --kind user\|installation --profile read\|push\|pr` | § 6.4. One `--repo` per member of the set. Prints the binding ID on stdout. |
| `token --domain D --binding B` | The `sbx` helper (§ 8.2). |
| `close --domain D (--binding B \| --sandbox S) [--stop]` | § 6.4. |
| `reap --domain D` | § 6.4. |
| `status --sandbox S` | Whether a binding of any domain holds the name (reads only the non-secret binding records in the owner root, under the name's lifecycle lock): exit 0 free, exit 3 held (prints domain, binding ID, state). Used by the sandbox tool before creating a sandbox. |
| `ls --domain D` | Bindings with state, sandbox name and ID, repository set, kind, profile, newest token's expiry and display fingerprint. Never a token. |
| `doctor --domain D` | Configuration valid; no global `github` secret; for the roles present: agent running and unlocked, keychain file unlocked, each App reachable (JWT for jobs Apps; `GET /user` with the parent for interactive Apps); no public repository in an interactive App's installation (as the parent sees it); S-6's mount rule over every sandbox (a violation is a finding; missing mount evidence is exit 9). Prints findings, never secrets. An invalid configuration is exit 2 and stops `doctor`; findings are exit 1. Organization membership is not checked (S-12). |

### 8.2 The `sbx` helper contract

- Registered as `sbx secret set github --sandbox S --command '<abs path> token --domain D --binding B' --refresh <r>`. The path is absolute, matches `^/[A-Za-z0-9._/-]+$`, is outside every sandbox mount, and is writable only by its owner: the host user on the Mac, root on Linux (S-6; F3: `sbx` neither copies nor confines helpers). `D` and `B` are validated (`D` a configured domain name, `B` a lowercase UUID). Nothing else is in the command; kind, repository set and profile come from the binding.
- `<r>` is not a CLI option: **20 minutes** for both kinds (children survive a parent rotation, F10, § 12). The emission floor is fixed at 30 minutes. Invariant: `r` + 10 minutes ≤ 30 minutes, so `sbx` never holds an expired token from this tool. `on-demand` is never used (F2).
- The helper ignores its working directory and inherited environment (F3): it finds its configuration through fixed per-role paths (§ 9.1) and runs ghtkn with an explicit environment.
- Exit 0 with exactly the token on stdout and no trailing newline; or non-zero with empty stdout and one sanitized line on stderr. On the failure path the proxy injects nothing (F4): private requests fail, public ones succeed anonymously, and whatever the VM itself sends passes through.
- If stdout is a terminal, `token` refuses (exit 2) so a person running it by hand does not print a token.

### 8.3 Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | `doctor`/`reap` completed and reported findings, such as a global `github` secret (details on stderr) |
| 2 | usage or configuration error; command not available in this host's role; stdout is a terminal for `token` |
| 3 | binding unknown, not in a state that allows the action, or no longer allowed by policy or identity check; a repository or the profile not allowed; a public repository (user kind; the message names the PAT alternative); a member of the set unresolvable or of another account; a set or profile that differs from the binding holding the name; name held by another binding; sandbox not found at `register`; sandbox still running at `close` without `--stop` |
| 4 | a store is locked or unavailable (ghtkn agent locked or down, keychain file locked); never prompts. A keychain item refusal whose cause cannot be determined is 9 (S-1); in `close` it counts as 9 in § 6.4 step 5's order, so a 4, 5 or 7 there wins and the refusal's message is still shown |
| 5 | credentials confirmed rejected, or ghtkn says `auth` is needed. User kind: ghtkn reports the refresh token missing, expired or rejected, or gives its "run `auth`" message (the message says to run `auth` and also names a pending or just-aborted `auth` and refresh disabled at the agent's first unlock, which 0.4.3 reports the same way); or the scoped endpoint refuses the App's client secret while the parent is valid (the message says to check the vault item and run `setup`; `auth` cannot fix it). Installation kind: the App key refused (the message says to check the key in the vault). |
| 6 | verification failed (§ 7.3) |
| 7 | GitHub unavailable: network error, timeout, 5xx, or rate limit; also an inconclusive verification (§ 7.3). Retryable |
| 8 | a global `github` secret exists in `sbx` (`register`, `close`) |
| 9 | local operational error: file I/O, `sbx` command failed or its output could not be parsed (an inventory failure is 9 even when `doctor`/`reap` also have findings), ghtkn failed in a way not classified above, close incomplete; a keychain item access refused twice while the file was seen unlocked both times, whose cause (lock or access list) could not be determined (S-1; in `close` only when § 6.4 step 5's order selects no 4, 5 or 7, the message is shown either way) |

ghtkn's "incident" warnings on 5xx or timeouts are mapped to 7, not 5 (ghtkn issue 743); with 0.4.3 this includes a rejected refresh token, which it reports the same way (F11). Only a confirmed lost, expired or rejected credential, or ghtkn's own "run `auth`" message, maps to 5; when ghtkn reports both an incident warning and the "run `auth`" message, the warning decides and the exit is 7.

**What the sandbox tool does** (only exit 0 lets creation or removal continue):

| Code | Action |
|---|---|
| 0 | continue |
| 2 | fix the configuration |
| 3 | show the message; for a held name pick another name or close the holder; for a public repository the message names the PAT alternative |
| 4 | if the agent is stopped, `sandbox-gh-token agent start --domain D`; then `sandbox-gh-token unlock --domain D` |
| 5 | as the message says: `auth --domain D --account A`; or finish or wait out a pending `auth` (up to about 15 minutes); or `lock`, then `unlock`, if refresh was disabled; or the client secret: vault item and `setup` |
| 6 | stop and report it; the token was never handed out |
| 7 | retry later |
| 8 | report the global secret to whoever set it; never delete it automatically |
| 9 | show the message; retry |

If `close` fails, the sandbox stays stopped and the sandbox tool keeps the binding ID, for a retry or for `reap`.

## 9. Configuration and state

### 9.1 Configuration (one file per domain)

Mac: `~/.config/sandbox-gh-token/<domain>.yaml`. Linux jobs host: `/etc/sandbox-gh-token/<domain>.yaml`, readable only by that domain's service user. Linux interactive identity (M4): `~/.config/sandbox-gh-token/<domain>.yaml` of that identity's Unix user. A domain name matches `^[a-z][a-z0-9-]{0,30}$` and is not `owner` (reserved: the owner root's directory name); the file name equals its `domain`. Required: `domain`, `roles`, `accounts` with `login` and `id`, and per role the App block (`interactive`: `ghtkn_app`, `client_id`, `client_secret_ref`, `installation_id`, `user_id`, `allow`; `jobs`: `app_id`, `private_key_ref`, `installation_id`, `allow`); `secret_source` and, on a Mac, `keychain_password_ref` are optional. There is no host or URL setting: the API base is fixed, and a key naming another host is an unknown key. App blocks are optional per host role; a block for a role the host does not have is ignored with a `doctor` warning. Unknown keys, duplicate account entries or repositories, a repository whose owner is not its account's login, and an account on any host other than `github.com` are configuration errors (exit 2), found before any credential is read.

```yaml
domain: work
roles: [interactive]                # what this host does for this domain
secret_source:                      # where setup (Mac) or token (Linux) reads static secrets
  type: 1password                   # `op read`; on Linux the domain's service account
  account: example.1password.com
keychain_password_ref: op://example-private/example-item/keychain-password   # Mac; omit to type it at unlock
accounts:                           # account boundaries in this domain (github.com only)
  - login: example-org              # GitHub account that owns the repositories
    id: 1000001                     # numeric account ID; target_id for children
    interactive:
      ghtkn_app: example-org-sandboxes
      client_id: Iv23liEXAMPLE
      client_secret_ref: op://example-vault/example-org-sandboxes/credential   # a field ID, not a localized label
      installation_id: 11111111
      user_id: 7654321              # this person; checked against the parent
      allow: { example-org/backend: pr, example-org/ios: pr, example-org/android: pr }
```

A host with the jobs role adds `jobs` to `roles` and, per account, a block `jobs: { app_id, private_key_ref, installation_id, allow }`.

Each person's file differs only in `user_id` (and the keychain password reference). The account's owners keep the template (client ID, installation ID, account ID, allow-list, vault references; nothing secret) as an item in the domain's vault; each person copies it and fills `user_id` with their numeric GitHub ID (`gh api user --jq .id`, or shown by `auth` when it does not match). The configuration is validated before any credential is read.

Timing is not configurable in v1 (§ 8.2).

### 9.2 Stores, per domain

| What | Mac | Linux host |
|---|---|---|
| Parent refresh chains | the domain's ghtkn agent (encrypted, a passphrase per domain), with config, socket, `GHTKN_AGENT_TOKEN_DIR` and `GHTKN_AGENT_KEY` all pinned under the domain's state directory | jobs-only hosts: none. Hosts with the interactive role (M4): a ghtkn agent per person and domain, run by that identity's own Unix user with the same pinned paths under its home |
| Client secrets, jobs private keys | the domain's keychain **file** `~/Library/Application Support/sandbox-gh-token/<domain>/sandbox-gh-token-<domain>.keychain-db`, not the login keychain and never under a path containing `/Library/Keychains` (measured on macOS with ad-hoc-signed local builds: a keychain file created under `~/Library/Keychains` gives its items a partition list naming the writing binary, `cdhash:<hash>`, and a different such build was refused without a dialog; a keychain file created at this path layout had no partition list, and another build read, updated and deleted its items; Developer-ID-signed builds of one team were observed to share a `teamid:` partition); its items admit any application of the person's user while the file is unlocked (A5: the file's lock is the boundary, and binary upgrades must not prompt) | not stored: `op read` with the domain's read-only service account at mint time, in memory only |
| Token ledger | the domain's keychain file | `<state>/ledger/`, files 0600 |
| Binding and ledger locks, log | `~/Library/Application Support/sandbox-gh-token/<domain>/` (0700, files 0600) | `/var/lib/sandbox-gh-token/<domain>/` (0700, owned by the domain's service user) |
| Owner root: binding records and lifecycle locks (non-secret; one per `sbx` daemon) | `~/Library/Application Support/sandbox-gh-token/owner/` (0700), shared by all domains on that Mac | `/var/lib/sandbox-gh-token/<domain>/owner/`, since each domain's service user runs its own `sbx` daemon |

**Linux interactive identities (M4)** keep all state under their own home (`~/.local/state/sandbox-gh-token/<domain>/`, 0700) instead of `/var/lib`, so two people in one domain never share a path; their owner root is per Unix user, since each runs its own `sbx` daemon. The client secret must be readable by **every** command that uses it (`token` called by the `sbx` daemon, and `close` and `reap` run from an SSH session or a unit) from one source, kept per client ID as in § 9.2. M4 starts with a 0600 file in the identity's state directory, or that identity's own 1Password service account, which sees only the interactive App's secret, never the dispatcher's vault with the jobs key. A `systemd-creds` variant is accepted only after a real daemon callback, an SSH `close` and a `reap` after restart all succeed with it and without access to the jobs vault.

**Ledger entry:** the token itself (needed for revocation), kind, binding ID, purpose (`candidate`, `emitted`, `lookup`, `rejected`), for children the issuing client ID (so an entry can be revoked even when its binding record is gone) and the full SHA-256 of the parent, `created_at`, `expires_at`, revocation state (`live`, `revoking`, `done`) and last error. The 8-hex display fingerprint is derived, never used for matching.

**Locks** (`flock`): lifecycle → binding → ledger, as defined in § 6.4. ghtkn 0.4.3 does not serialize refreshes itself (F11); the wrapper serializes its own ghtkn calls per domain (`get`, `auth`, `agent lock`, `agent stop`) under an adapter lock. Agent-side work that outlives a timed-out or killed client, and `ghtkn` run by hand against the domain's agent, are not covered (A9).

**Client secrets** are stored per client ID and kept while any binding that is not `closed`, or any ledger entry not yet `done`, references that client ID, so tokens of an App since replaced in the configuration can still be revoked; `doctor` reports secrets kept only for that reason, and `setup` removes a retired client ID's secret once nothing references it; the secret of a client ID in the current configuration is always kept, bindings or not. A hand edit of the configuration file while `setup` runs is not covered: if it makes a retired client ID current in the instant `setup` deletes that ID's secret, and `setup` is then interrupted or its vault read fails, the secret is missing until the next `setup`.

### 9.3 Recorded exception and trust assumption

**Exceptions to "never in one process or store".** Both come from the fact that one `sbx` daemon serves every domain on a Mac; both are accepted (O2).

1. The `sbx` daemon caches the resolved value of every sandbox's `github` secret, so it holds child and installation tokens of every domain on that Mac. Accepted because those tokens are short-lived and narrowed to their binding's repository set. Parent tokens, refresh tokens, client secrets and private keys never reach `sbx`.
2. The wrapper keeps one directory of binding records per `sbx` daemon (the owner root, § 9.2), because a sandbox name belongs to the daemon, not to a domain. It holds non-secret data, but that data includes private repository names, profiles and App, installation and user IDs of every domain on that Mac. A domain's commands use other domains' records only to answer whether a name is held.

**Trust on the Mac.** Separate files, sockets and passphrases prevent accidental mixing, but any process running as the person's macOS user can ask an unlocked agent or keychain file for tokens. The host user is trusted; sandboxes are not.

## 10. Security requirements

- S-1. Secrets never appear on a command line, in terminal output, logs, diagnostics, crash output or repositories. Authorized secret paths, all host-only: `token`'s stdout to `sbx`; `ghtkn get`'s stdout pipe to the wrapper (the parent); `op read`'s stdout pipe to the wrapper (static secrets); the Security framework called in-process for the keychain file (reads, writes, and unlock with a password from the vault), with user interaction disabled for the process, so every operation the lock blocks, also when the file was locked between the status check and the item access, ends with exit 4 and never a dialog (S-7). Exception: macOS returns the same status for an item call that the lock refuses and one that the item's access list refuses (measured for reads and deletes), so a refused item call is classified by the file's state read right after it: locked or missing → exit 4; a failed state read ends the command with that read's error; unlocked → the call is retried once and a second refusal is classified the same way. If that second recheck also sees the file unlocked, the command ends with exit 9 and the message `item access refused, cause could not be determined`. A file locked and unlocked again around both attempts therefore ends with 9, not 4. In `close`, § 6.4 step 5's order decides the exit code when it selects 4, 5 or 7 (also when the same ledger entry met both); the message is still shown. Neither outcome prompts. A keychain password typed by the person is prompted by `security` itself on the terminal and never passes through the wrapper. Subprocess output is captured, never forwarded raw.
- S-2. The log records timestamp, domain, binding ID, action, outcome, exit code, the display fingerprint and `expires_at`. Never a token, a request or response body, or an `Authorization` header.
- S-3. The wrapper's REST calls go only to `https://api.github.com`, with TLS verification, a 15-second timeout and no redirects followed. The device flow's `github.com` endpoints are used only by ghtkn.
- S-4. No fallback to any other credential: not a PAT, not `gh auth token`, not a parent token, not a broader child.
- S-5. A global `github` secret in `sbx` makes `register` fail with exit 8, and `close` whenever it has to detach a sandbox that is present with the binding's `sbx` ID (close step 3); `close` of a `closed` binding, or of a binding whose sandbox is gone or replaced, does not check it (idempotence; a global secret cannot reach a removed sandbox). `doctor` and `reap` report it (exit 1). Nobody deletes it automatically.
- S-6. The binary and its configuration are outside every sandbox mount, owned by the host user (Mac) or root (Linux), and not writable by anything else. The tool's state (§ 9.2; on the Mac the directory `~/Library/Application Support/sandbox-gh-token/`, which holds every domain's keychain file, ghtkn agent state and log, and the owner root) is outside every sandbox mount too, in both directions: no host mount or working directory at or above it, and none inside it, including a single-file mount of anything in it. `register` and `doctor` check this like the binary and the configuration; the sandbox tool's caller contract carries the same rule.
- S-7. `token` never prompts; a locked store is exit 4 (S-1 names the one case that ends with 9 instead). Prompts happen only in `setup`, `unlock` and `auth`.
- S-8. One domain per process; a binding's domain is fixed at `register`.
- S-9. Go modules pinned with checksums. Until releases are published, a person builds the binary from source (ad-hoc signed by the Go linker); nothing is distributed. A distributed release (§ 13, public release) is built in CI from a tagged commit and published with `SHA256SUMS` and a GitHub artifact attestation; before anything is extracted or run, the installer verifies the archive against the exact repository, release workflow and tag (as O9 does for ghtkn). CI performs no Apple signing or notarization and holds no Apple credentials; notarized assets, if ever offered, are signed outside CI with the maintainer's own Developer ID and get their own checksum and verification. ghtkn at a pinned version with its release provenance checked at install (O9).
- S-10. Tests cover storage and network errors and assert that no stdout content, response body or header leaks into stderr or the log.
- S-11. Verification (§ 7.3) is never relaxed to make a configuration work: a public repository in the interactive installation stops minting rather than being skipped.
- S-12. **Client-secret custody**: the interactive App's client secret is on the Mac of every person who uses the domain, imported from the domain's vault (readable by those people). The account's owners own rotation and offboarding. On every offboarding of a person who held it: remove that person's vault access first; generate a new secret and put it into the vault item; run `setup` on the remaining Macs (it re-imports from the vault); check that minting and `close` work; only then delete the old secret at GitHub. Any current secret of the App revokes older children (inferred; check on a test child at the first rotation). Alone the secret opens no repository; with a member's leaked token it allows checking, resetting or deleting that token. Only members of an organization can authorize its private App; every user of an organization boundary is expected to be one. For a personal account boundary, the account owner holds the App and its client secret in their own vault and rotates it with the same order of steps.

## 11. Failure behaviour

| Situation | Result |
|---|---|
| ghtkn agent locked or stopped | `token` exit 4; a sandbox keeps any token `sbx` still caches until that cache entry expires, then loses GitHub access until `unlock` (observed, F15); after `unlock` the next request recovers |
| A sandbox recreated under a used name gets no credential (F16) | the VM's GitHub requests fail (on 0.54.1: anonymous; private repositories fail), `register` and `status` report nothing wrong, and no further helper completion is observed; remedy: close the binding and create a sandbox under a new name. As a manual repair of the existing binding only, a person can run `sbx daemon restart` (it stops every sandbox on the Mac) and start the sandbox again; in the one observed case its next request was served. This never makes a used name acceptable for a new binding: the fresh-name rule of § 6.3 still applies |
| Refresh token confirmed rejected or expired, or ghtkn says `auth` is needed | exit 5; the person runs `auth` (the message also names a pending `auth` and refresh disabled at the agent's first unlock). With ghtkn 0.4.3 a rejected refresh token looks like a 5xx and is exit 7 (F11) |
| Parent rotated while a sibling's child is cached in `sbx` | the sibling keeps working: children survive their parent's rotation (F10); its next refresh mints a new child, because the parent digest changed |
| GitHub 5xx, timeout, rate limit, inconclusive verification | exit 7; no fallback; `sbx` calls the helper again on the next request (F2) |
| Public repository requested (user kind) | `register` exit 3 with the PAT hint; nothing written |
| Public repository added to the interactive installation | every new child fails verification (exit 6); cached children work until they need replacing; `doctor` reports it |
| Token broader, narrower or shorter-lived than required | exit 6; never emitted; revoked best-effort, retried by `close`/`reap`; logged |
| Binding closing, closed or no longer allowed by policy | exit 3 |
| Global `github` secret appears | `register` exit 8; `close` exit 8 when it has to detach (S-5), the binding stays `closing`, the sandbox stays as it was (stopped, or, for a binding that never became `active`, running with GitHub blocked); the sandbox tool keeps the binding ID and reports the secret to whoever set it |
| Mac asleep | nothing runs; sandboxes may be found stopped after wake and start on the next request. Observed (O11): after about 30 minutes the cached child was served without a new helper completion; after an overnight sleep, with the cached child expired, the first request ran the helper, which minted and verified a fresh child. What triggers the post-wake refresh (the sandbox's start or elapsed time) is not established |
| GitHub consumed a refresh token but the new pair was not stored | ghtkn's concern; the person runs `auth` |

## 12. Verification record (user kind)

The items below were checked for **user kind** on private test repositories A, B, C (in the interactive installation) and D (outside it), with `sbx` 0.54.0, ghtkn 0.4.3 and Go 1.27.4 on macOS, except where a row names a later measurement. The facts they established are in § 5.

| Item | User kind | Installation kind |
|---|---|---|
| S1 clone, fetch, push, `gh pr create` through the proxy | **passed** (no username supplied, no in-VM helper; whether another username changes anything not tested) | open |
| S2 a repository outside the binding refused | **passed** as observed: C (in the installation): `git ls-remote` refused, `gh api repos/…` 403, API write 403; D (outside it): `git ls-remote` refused. Clone and push of C not tried separately | open |
| S3 invalid or inaccessible repositories fail `register`, never a broader token | **passed** for whole-request refusal (D alone and with A, C by policy, a public repository); a nonexistent ID narrowed a child silently (F10). § 7.3's listing check rejects such a child by design; not exercised end to end through `token` | open |
| S4 repository and permission evidence | **passed** with § 7.3's evidence (the child's view of the installation's listing does not show its set, F10); `read` cannot push (git and API) | n/a |
| S5 child `expires_at` | **passed**: 8 h from mint | n/a |
| S6 children after a parent rotation | **passed**: they survive → 20 minutes | n/a |
| S7 independence, identical and different sets | **passed** | n/a |
| S8 installation token request including a private repository outside the installation: 422 or silently dropped? | n/a | open |
| S9 no credential in the VM | **passed** | open |
| S10 locked stores, `sbx` retry timing, Mac sleep | **passed** for locks and retry timing (F2, F15); Mac sleep passed later, on `sbx` 0.54.1 (O11) | open |
| S11 attribution | **passed in revised form** (G4, F14): no App badge on pushes | open |
| S12 workflow file refused | **passed** (F13) | open |
| S13 recreated sandbox gets a new `sbx` ID; stale `close` does not touch it | **passed**; ID in place of the name for `sbx` calls **not checked** (O4) | — |
| S14 token counts, phases 1–2 | **no limit observed** (F12); phase 3 belongs to M4 | n/a |

**Outcome:** interactive sandboxes use **scoped children with a 20-minute refresh** (§ 8.2), with § 7.3's user-kind verification and private repositories only. Installation-kind items S1–S3 and S8–S12 must pass before M2.

## 13. Roadmap

**Current scope: interactive sandboxes on a Mac** (`sbx`, user kind, one or more domains per Mac). `setup`, `unlock`/`lock`, `agent`, `auth`, `status`, `register`/`token`/`close`/`reap` with repository sets, `ls`, `doctor`, and a sandbox tool that follows the caller contract. The agent is started by hand, with `unlock` after a restart; `reap` runs by hand. A second domain on the same Mac is added only after a recorded isolation check: one test sandbox per domain at the same time, each reaching its own domain's private repository and refused the other domain's; with one domain's keychain file or agent locked, a fresh credential request of that domain fails closed while the other domain keeps refreshing; closing one domain's binding leaves the other working.

Acceptance, on test sandboxes and repositories: S1–S4, S9–S11 for user kind, with a set of two; a sandbox tool run with clone, push and pull request for a set of two and an out-of-set repository refused; a public repository refused with the hint; a public repository added to the installation stops minting and is reported by `doctor`; two sandboxes refreshing concurrently; Mac sleep and wake; closing one sandbox while another keeps working; a `read` binding cannot push; `register` interrupted after each stage, then resumed by a retry, and separately reaped; two concurrent `register` calls for the same name, and `register` racing `close`, leave exactly one consistent outcome; a binding of another domain cannot take a held name; a delayed `close` of an old binding never touches a replacement sandbox under the same name; `close` of a `closed` binding exits 0; a crash after the rename and before the directory `fsync` at each durable stage of `register` and at the `closing` and `closed` commits of `close`, a crash after step 4's ledger commit, and a crash after `sbx secret set` succeeded but before `attached` was committed, each followed by a retry and by `reap`; `reap` overlapping a live `token` verification never revokes its candidate; a retried `close` of an active, running sandbox keeps `closing_from = active`; a same-name `register` from the other domain after such a crash; a `close` retry after ledger cleanup finished but before `closed` was committed; an unreadable record and two open records for one name fail closed; a ledger entry whose record is gone is revoked by `reap`; a forced verification mismatch with failed revocation, followed by another `token` call, never prints the rejected token; a configuration change of the issuer identity stops emission for existing bindings while `close` still revokes their tokens.

**Public release.** Releases as in S-9 (CI build from a tag, `SHA256SUMS`, artifact attestation verified against repository, workflow and tag; no Apple signing in CI); who may create release tags and change the release workflow is restricted. Before the first public tag, the release workflow, the installer and its verifier are built for this scheme and checked: a valid archive passes; an archive from another repository, another workflow or another tag is refused before anything is extracted. Finish line: a second person installs from a release on their own Mac, authorizes their domain's App as themselves, and works through a sandbox tool, with G4's attribution check (S11 in its revised form) passing for that person, and with an upgrade from one release to the next exercising existing keychain items and a real refresh.

**M2: jobs on the Mac.** First the installation-kind items of § 12. Installation kind; the Mac's job runner calls `register` when a person gives the go for a queued job and `close` when the job is closed. Acceptance: S1, S2, S8, S11 for installation kind; a `read` binding cannot push; close revokes all live tokens of the binding, not just the newest, and the lookup token from `register`; the rejected-token and concurrency cases of the current scope for installation kind.

**M3: jobs on a server.** Installation kind only, one service user and state directory per domain; the jobs key read at mint time through the domain's read-only service account; the dispatcher's own configuration (never a job brief) supplies repository and profile. Acceptance: run as the actual domain service user, a job's push and pull request are scoped and attributed correctly; vault access needs no prompt; a request naming the other domain's configuration or binding is refused; after a server restart, `reap` cleans up bindings of sandboxes that are gone.

**M4: interactive sandboxes on a server.** For people who work in long-running sandboxes on a server, acting as themselves (user kind), with scoped children as on the Mac.

- **Identity.** One Unix user per person and domain, with its own `sbx` daemon, ghtkn agent, configuration, binding records and ledger (§ 9.2). Never the user that runs the jobs dispatcher: anything able to act as that Unix user can ask an unlocked agent for the person's parent token. Where a domain's Unix user already admits a dispatcher's SSH key, the interactive identity is a new user next to it.
- **Authorization.** The server holds its own authorization. `auth` runs in the person's SSH session, and the device code is entered in their browser. The expected user ID is checked on the server. Refresh chains are never copied between hosts, and the server never contacts the Mac.
- **Unlock.** By hand over SSH after any agent restart (`sandbox-gh-token unlock --domain D`). Detached sandboxes come back after a reboot by their own unit. While the agent is locked the helper emits nothing; a child still in `sbx`'s cache may keep working until that entry expires (whether the cache survives a reboot is measured in the acceptance); `unlock` over SSH restores issuance. Automatic unlock is not part of M4: it needs a verified non-interactive interface in the pinned ghtkn version, and upstream support is preferred to a terminal wrapper. `systemd-creds` without TPM2 keeps its key on the same disk, so it does not protect against theft of that disk. Whether to offer automatic unlock per domain is decided after that probe (O6).
- **Idle chains.** ghtkn drops a chain whose access token expired longer ago than its refresh-token TTL (7 days by default, a per person and domain choice up to 90 days on servers). What counts is the App's chain in that host's agent, not a single sandbox: a dormant sandbox resumes without `auth` if a sibling kept the chain in use, and needs `auth` once the chain was dropped.
- **Acceptance.** Run as the person's interactive user over SSH:
  - authorize and unlock;
  - an **agent-only restart** with a warm proxy cache, and separately a **host reboot** with a detached sandbox that comes back while the agent is locked: record in each case whether `sbx`'s cache survived; the locked helper emits nothing; private access fails once the cache has expired; after `unlock` over SSH access returns;
  - `close` from an SSH session and `reap` after a restart revoke children with the client secret from the same source as `token`;
  - isolation from another person on the same server and from the dispatcher's user;
  - the two-host test: refresh the server chain while a Mac sandbox is active, and both keep working;
  - S14 phase 3: on two independently refreshed chains (the Mac's and the server's), separately a live-token experiment (more than ten live children, fewer than ten issuances per hour) and an issuance-rate experiment (more than ten issuances within an hour, few alive), counting every issuance (authorizations, refreshes, children); after each, check earlier children, both parents and the next refreshes.

**Later.** Further domains after their isolation checks, and the items in [BACKLOG.md](../BACKLOG.md).

## 14. Moving a sandbox from a PAT

1. ghtkn's pinned release is verified before any install (S-9, O9); every install uses the procedure in [INSTALL.md](INSTALL.md) (with `gh` 2.102.0 or newer).
2. The repositories to be used (private only) are added to the domain's App installation and to its configuration's allow-list, by the account's owners.
3. Each sandbox is recreated through the new path under a name never used before on that Mac (F16; never under the old sandbox's name), its normal work (fetch, push, pull request where its profile allows) is verified (for a person's first sandbox also G4's attribution, S11), and only then its hand-made PAT is revoked. A VM that ever held a PAT is replaced, not converted.
4. The jobs App and M2/M3 follow the installation-kind items of § 12; further domains follow their isolation checks.

## 15. Assumptions

Each can be revisited.

- A1. The tool lives in its own repository, written in Go, named `sandbox-gh-token`.
- A2. Each person runs the tool on their own Mac with their own authorization; one Mac may serve several domains (§ 4).
- A3. Two private Apps per account boundary (interactive, jobs), created only for boundaries in use: the interactive App for the current scope; the jobs App when M2 starts.
- A4. Prerequisites to verify per account boundary, not assumed: an organization owner creates and installs the Apps (the App-manager role alone does not grant installation authority); whether SAML SSO applies and needs an active session during `auth`. For a personal account boundary the account owner creates and installs the App; no SSO applies.
- A5. The Mac's login session is the trust boundary on the Mac: processes of the person's user are trusted, sandboxes are not.
- A6. Unlocking the domain stores once per login and after agent restarts is acceptable friction. Keychain files have no auto-lock and do not lock on sleep: with lock on sleep every sandbox would lose GitHub after each wake until `unlock`. A locked file fails without a prompt (S10), so a person may still lock it by hand as an off switch: it stops further emissions by the helper, while tokens already cached by `sbx` keep serving until their cache entries expire (§ 11).
- A7. `sbx` stays the sandbox runtime and keeps the behaviour observed (F1–F6). Its version is not pinned. When the installed version differs from the last version whose output shapes were recorded ([sbx-0.57.0-shapes.md](sbx-0.57.0-shapes.md)), `doctor` notes it as information naming that version, not as a finding. The version changes no exit code: an `sbx` command that fails, or output that fails the adapter's checks, is classified as before (§ 6.4, § 8.3; a local error, exit 9, unless those sections name another code, such as 4 for a store that locked during `sbx secret set`); a compatible change passes. After an update the shapes are re-recorded on a test sandbox when convenient (not blocking). Re-running the behaviour probe (F1–F5 and F16's recreated-name case) after an update is a judgment call: it was not re-run for 0.55.0 or 0.57.0; for 0.55.0 a targeted check confirmed injection (F1) and reproduced F16.
- A8. Interactive sandboxes get `pr` only where the allow-list says so; otherwise `push`.
- A9. ghtkn's agent behaves as documented (F11) on macOS, within the 0.4.3 limits F11 lists. The residual risk that a refresh outliving its client, or a `ghtkn` command run by hand against the domain's agent, loses the chain is accepted; the person then runs `auth`.
- A10. GitHub's 500 on refreshing `repository_id` tokens (F9) stays unfixed for now; it is not needed.
- A11. No profile grants `workflows`; agents don't change CI definitions through these tokens.
- A12. Load: per sandbox, one helper call per refresh interval (3 an hour); a mint only when the cached token falls below the floor or the parent changed (about 2 an hour for installation tokens; for children about every 6 hours, when the parent is refreshed). A child's verification costs about two requests per installation repository plus listing pages (§ 7.3): with 20 repositories about 45 requests per mint. Far below GitHub's limits (≥ 5,000 an hour per installation; 5,000 an hour per person, shared with their other tools).
- A13. A server's dispatcher calls `register`/`close` as the domain's service user; its read-only service account may read the jobs key, which widens the dispatcher's minting power to the jobs App's selected repositories; accepted.
- A14. Emitted children and installation tokens are stored in the ledger (keychain file on the Mac, 0600 files on Linux: installation tokens on jobs hosts, children on interactive hosts, M4), because revocation needs them.
- A15. Idle authorizations: ghtkn's agent drops a stored chain whose access token expired longer ago than its refresh-token TTL, checked when it is unlocked with refresh enabled and then daily; once the chain is dropped, the person runs `auth` again. On the Mac the TTL is **30 days**: `unlock` passes `--refresh-token-ttl 30d` (ghtkn's 7-day default drops a chain after an ordinary break of a week or two; timing is not configurable in v1, § 9.1). It takes effect at the first refresh-enabled unlock after an agent start or a `lock`; an agent that is already unlocked keeps its earlier TTL until `lock` and `unlock`. The pinned ghtkn accepts up to 180 days. GitHub allows refresh tokens up to 6 months; on servers (M4) the policy is 7 days by default and at most 90 days per person and domain.
- A16. On a server, root is trusted with every person's tokens there; sandboxes are not. People on a shared server are separated by Unix users, not from root.
- A17. The interactive App's installation holds private repositories only; the account's owners maintain this (§ 7.2).
- A18. One account per sandbox. A sandbox needing another account's repository is out of scope (O7).

## 16. Open issues

- O2. **Resolved:** the two exceptions in § 9.3 (the `sbx` cache of narrowed tokens; the shared directory of non-secret binding records) are accepted; there is no viable alternative with one `sbx` daemon per Mac.
- O4. **Check-then-act on sandbox names.** Until `sbx` accepts sandbox IDs for `secret set`, `secret rm` and `stop` (S13), a sandbox created by hand under a held name between this tool's ID check and its name-based call could receive or lose the secret. Accepted for v1 because the sandbox tool is the only creator and checks `status` first (§ 6.3).
- O6. **Automatic unlock on servers** (M4): convenience against the weaker protection of a passphrase the server can recover by itself. Decided per domain, after the ghtkn capability probe.
- O7. **Sandboxes across two accounts** (for example a repository in a person's own account together with an organization's repositories of the same project). Out of scope (A18); options, all unproven, are listed in [BACKLOG.md](../BACKLOG.md).
- O8. **A sandbox with private repositories and a public one.** The PAT path sets `GH_TOKEN` in the VM, which overrides nothing on the proxy side but puts a credential in the VM; how the sandbox tool combines both is undecided.
- O9. **Resolved:** ghtkn's release provenance (S-9). ghtkn v0.4.3's release workflow at the tag calls the reusable workflow `suzuki-shunsuke/go-release-workflow/.github/workflows/release.yaml@e897cae161ab26b8c5471a4749e69432bb4be396`, which signs SLSA provenance (Sigstore public good) for the assets; the release is immutable and carries GitHub's release attestation. Without a signer option, `gh attestation verify --repo suzuki-shunsuke/ghtkn` expects a signer in the ghtkn repository itself and fails with the generic `Error: verifying with issuer "sigstore.dev"`. With `--signer-workflow` and `--signer-digest` naming that reusable workflow, `--source-ref refs/tags/v0.4.3`, `--source-digest 67bfedfcaf7ab647612ae5f5d1517947f9d2fb42` and `--deny-self-hosted-runners`, verification passes, `gh release verify-asset` passes, and negative controls fail. The archive's and the executable's SHA-256 are pinned in [INSTALL.md](INSTALL.md), whose install procedure (requiring `gh` 2.102.0 or newer, because older `gh` matches the signer workflow as a prefix) every person runs before first use; the executable's hash is `doctor`'s constant.
- O10. **Installation-kind items of § 12** are not run; they gate M2.
- O11. **Resolved:** Mac sleep with active bindings (S10, user kind), measured on `sbx` 0.54.1. Short run (about 30 minutes asleep): after wake both sandboxes were found stopped and were started by `sbx exec`; their Git operations succeeded, and neither binding logged a new helper completion although the refresh interval had passed by the wall clock (whether `sbx` counts sleep time is not established). Overnight run: the sandbox was found stopped after wake (when it stopped is unknown) and was started by the first request; the helper ran, minted and verified a fresh child because the cached one had expired, and the request and a fetch succeeded. The runs do not separate a refresh caused by the sandbox's start from one caused by elapsed time.
