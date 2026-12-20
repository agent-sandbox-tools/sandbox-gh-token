# GitHub App tokens for sandboxes: existing tools

Researched 2026-11-18, before the design was settled. The question: which existing tool can act as the host-side helper behind `sbx secret set github --sandbox <name> --command <helper> --refresh <d>`? The helper prints a short-lived GitHub credential for exactly one repository and never exposes it inside the VM. Two token kinds are needed: GitHub App **user access tokens** (device flow, 8 h, rotating refresh tokens) for interactive sandboxes, and **installation access tokens** (JWT, 1 h) for unattended jobs. The design that followed is [SPEC.md](SPEC.md); some of the questions marked "to be tested" below were measured later; SPEC § 5 (F-n) and § 12 give the individual outcomes and the checks that are still open.

Method: READMEs, docs and source read on GitHub. Repository metadata (stars, latest release, last push, open issues) from the GitHub REST API on 2026-11-18. GitHub facts from docs.github.com, fetched as Markdown the same day. No tool binary was run. Labels: **[verified]** means a primary source is cited, **[unverified]** means no primary source was found, **[inference]** means my conclusion from the sources.

## Summary table

| Tool | Token kinds | One repo + permissions | Refresh, serialized | Token to stdout (`--command` fit) | Where secrets live | Client secret | Runtime | License, maintenance |
|---|---|---|---|---|---|---|---|---|
| **ghtkn** | user (device flow) | Only through the App's installation; `repository_id` not supported (#447, blocked by a GitHub bug) | Yes (agent backend, macOS and Linux): per App, one refresh at a time, others wait | `ghtkn get [app]` prints `ghu_…`, never starts the device flow, fails fast | OS keyring, plaintext files, or the agent (AES-256-GCM, passphrase-wrapped key) | No | Go binary | MIT; 468★; v0.4.3 2026-10-26; very active |
| **octo-sts/app** | installation | Yes (trust policy: `permissions`, `repositories`/`repository_ids`) | n/a (mints new tokens) | Via HTTP exchange (`curl`); no CLI | App key in the service; policies in GitHub repos | No | Hosted service (octo-sts.dev) or self-hosted Go service; caller needs an **OIDC token** | Apache-2.0; 436★; v0.14.3 2026-11-06 |
| **actions/create-github-app-token** | installation | Yes (`repositories`, `permission-*`) | n/a; revokes at job end | Action output only | Actions secret | No | GitHub Actions, node24 | MIT; 919★; v3.3.0 2026-10-12 |
| **Link-/gh-token** | installation | **No** (no repository or permission flags) | n/a | `generate --token-only` | Key file or `--base64-key` | No | Go binary / `gh` extension | MIT (by license text); 426★; v2.0.10 2026-03-25 |
| **mackee/git-credential-github-apps** | installation | No (not documented) | in-process cache | git credential protocol only | Key file | No | Go | MIT; 24★; v1.1.1 **2020-01-24**, last commit 2025-01 |
| **AmadeusITGroup/gh-app-auth** | installation (plus stored PATs) | **No**: mints with body `{}`, so the token covers the whole installation | in-memory cache (55 min) | `gh app-auth token --repo …` | OS keyring (file fallback) | No | Go, `gh` extension | MIT; 21★; v0.2.0 2026-11-14 (young) |
| **octokit/auth-app.js** (+ auth-oauth-device.js) | both (library) | Installation: `repositoryIds`/`repositoryNames`/`permissions`. User: no | Installation: LRU cache. User refresh: library call, **no cross-process serialization** | No (library) | Caller's choice | Required for user-token refresh in its types | Node.js | MIT; 181★; v8.3.1 2026-09-01 |
| *Extra:* **jferrl/go-githubauth** (`githubauth`) | installation (+ JWT) | Yes (`--repos owner/repo`, `--permissions contents:write`) | n/a | Yes: "The token goes to stdout and nothing else does"; documented exit codes | Key from file, env, or **stdin** (`--key -`) | No | Go binary / `gh` extension; also a Go library | MIT; 35★; v1.12.0 2026-11-02 |
| *Extra:* isometry/ghait | installation | Yes (`--repo`, `--permission`) | n/a | Yes | File, or signing via AWS/GCP/Azure KMS or Vault transit | No | Go | Apache-2.0; 2★; v91.0.0 2026-09-12 |
| *Extra:* bradleyfalzon/ghinstallation | installation (library) | Yes (`InstallationTokenOptions`) | `http.RoundTripper` cache | No (library) | Caller's choice | No | Go | Apache-2.0; 377★; v2.19.0 2026-06-11 |

Short version: **ghtkn** is the only tool that handles user tokens well. Its custody and serialization of single-use refresh tokens is exactly the hard part, but it cannot limit a token to one repository except through the App's installation. For installation tokens, **go-githubauth** is the best CLI fit (scoped, prints only the token, key from stdin). octo-sts solves a different problem (federating OIDC workloads).

---

## 1. suzuki-shunsuke/ghtkn

**What it does.** A CLI that gets GitHub App user access tokens through the device flow. "No secrets required - Only needs a Client ID (which isn't secret), no Private Keys or Client Secrets." [verified, [README](https://github.com/suzuki-shunsuke/ghtkn)]. Commands: `init`, `auth` (the only command that runs the device flow, since v0.4.0), `get`, `exec`, `git-credential`, `revoke`, `agent {start,unlock,lock,status,stop,reset}`, `info`, `json-schema`.

**Maintenance.** MIT, Go, 468★, 11 open issues. Latest release v0.4.3 on 2026-10-26, last push 2026-11-18. A single maintainer, but very active and security-minded (incident warnings, `PR_SET_DUMPABLE`, the phishing-safe device-flow rule). It also ships a Go SDK, [ghtkn-go-sdk](https://github.com/suzuki-shunsuke/ghtkn-go-sdk) (v0.6.2, 2026-11-10), used by aqua and pinact. [verified, GitHub API]

**Config and App choice.** The config file is `${XDG_CONFIG_HOME:-~/.config}/ghtkn/ghtkn.yaml` and has a JSON Schema:

```yaml
apps:
  - name: example-org/write   # free label
    client_id: Iv1.xxxx       # required
    git_owners: [example-org] # optional, picks the app for the git credential helper
backend:
  type: agent                 # keyring (default) | text | agent
min_expiration: 1h            # optional
```

The App is chosen by argument (`ghtkn get example-org/write`), then `GHTKN_APP`, then by repository owner (git credential helper only), else the first entry. "`client_id` identifies the GitHub App everywhere below the configuration: the stored access token, its refresh, and its revocation are all keyed by it." No two entries may share a client ID. [verified, [docs/multiple-apps.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/multiple-apps.md), [docs/configuration.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/configuration.md)]
→ So there is **one token chain per App per host user**, shared by every caller. [inference]

**`repository_id`: not supported.** Issue [#447 "Feature Request: repository_id scoped token"](https://github.com/suzuki-shunsuke/ghtkn/issues/447) is open. The maintainer implemented it and found that refreshing a user token minted with `repository_id` returns **HTTP 500**. The maintainer quotes GitHub Support's answer (2026-08-03): "Refreshing that token is currently returning a 500 Internal Server Error … the 500 is a server-side error we need to fix." Support suggested two workarounds: limit access through the App's installation, or re-run the device flow with `repository_id` instead of refreshing. The support ticket was closed on 2026-09-12 with no fix and a pointer to watch the changelog. [verified as a report in the issue thread; GitHub's own docs say nothing about it]
Issue [#594](https://github.com/suzuki-shunsuke/ghtkn/issues/594) asks for installation tokens (open, no work yet).

**Backends and storage** [verified, [docs/backend.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/backend.md)]:
- `keyring` (default): macOS Keychain, GNOME Keyring / Secret Service, Windows Credential Manager. Stores access tokens only.
- `text`: plaintext files, mode `0600`, under `~/.cache/ghtkn/tokens`.
- `agent`: a long-running process behind a `0600` unix socket (`$XDG_RUNTIME_DIR/ghtkn/agent.sock` or `~/.cache/ghtkn/agent.sock`). Tokens are encrypted with AES-256-GCM. The data key is wrapped by an Argon2id key derived from a passphrase that is never written to disk. The agent starts **locked**: `ghtkn agent unlock` (passphrase, needs a terminal) must run after every start. `ghtkn agent lock` drops the key without needing the passphrase.

**Refresh and concurrency.** "Only the agent backend supports refresh tokens … refresh tokens are supported only on macOS and Linux". Enabling it takes `ghtkn agent unlock --enable-refresh` on every unlock. Unused refresh tokens are swept after `--refresh-token-ttl` (7 days by default, at most 6 months). On serialization: "A refresh token can be used only once: GitHub rotates it on every refresh. So the agent refreshes one app's token for one request at a time. When several commands ask for the same app's token at once … the first request refreshes the token and the others wait for it, then receive the token it stored. Requests for different apps do not wait for each other." If a refresh token that should still be valid is rejected, every waiting client gets an "incident" warning. Known false positive: 5xx errors and timeouts also trigger it ([#743](https://github.com/suzuki-shunsuke/ghtkn/issues/743), open). The refresh token never leaves the agent: "there is no API that exposes it externally." Since v0.3.4 the agent itself runs the device flow and the refresh. [verified, [docs/refresh-token.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/refresh-token.md)]
**Later correction:** the 0.4.3 source does not serialize refreshes of one App as documented; see [ghtkn-0.4.3-messages.md](ghtkn-0.4.3-messages.md) and SPEC F11.

**As an `sbx --command` helper.** `ghtkn get [app]` prints the `ghu_…` token on stdout (`-f json` is also available). It never starts the device flow: if no usable token or refresh token exists, it "fail[s] fast with an actionable error". `-m/--min-expiration 1h` treats a token with less than an hour left as expired, so the agent refreshes it. [verified, [docs/token-management.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/token-management.md)]
→ This fits the helper contract well. The helper runs **on the host**, so it reaches the agent socket directly. ghtkn's documented trouble with forwarding the socket into containers on macOS does not apply. A locked agent means the helper fails, so the sandbox gets no credential: it fails closed. [inference]

**macOS / Linux.** Installed via Homebrew cask, aqua, `go install`, or release binaries. Release assets can be verified with Cosign / SLSA. A systemd user service is documented for Linux. For macOS, only `ghtkn agent start &` is documented, so a launchd plist would be our own addition. [verified for install and systemd, [docs/install.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/install.md), [docs/agent-deployment.md](https://github.com/suzuki-shunsuke/ghtkn/blob/main/docs/agent-deployment.md); launchd is an inference]

**Fit for our requirements.**
- Interactive user tokens with safe refresh: **yes**, best in class.
- One repository per sandbox: **only** if each App is installed on just that repository. That contradicts the decided "one App per account boundary". Otherwise it takes an extra step on top: a scoped child token (§ c) or `repository_id`.
- Installation tokens: no.

## 2. octo-sts/app

**What it does.** A GitHub App acting as a "Security Token Service for the GitHub API": workloads present an **OIDC token** and receive a short-lived installation token. Trust policies live in the target repository (`.github/chainguard/{name}.sts.yaml`) or in an org-level policy repository. They match `issuer`, `subject` and custom claims (regex allowed) and grant `permissions`. Org policies can also set `repositories`, `repository_ids`, or `caller_repository: true`. [verified, [README](https://github.com/octo-sts/app)]
**Maintenance.** Apache-2.0, Go, 436★, 8 open issues. v0.14.3 on 2026-11-06, last push 2026-11-17. [verified, GitHub API]
**Deployment.** Public instance at octo-sts.dev, or self-hosted (Terraform module, container image `ghcr.io/octo-sts/app`). The README notes that the public instance does not support organizations with IP allow lists. Exchange happens over HTTP (`/sts/exchange?scope=…&identity=…`), with no CLI. [verified, README]
**Fit.** Poor for us. The Mac and a Linux server have no OIDC identity, so we would first have to run an OIDC issuer with publicly reachable discovery and JWKS. The public instance would hold our App's installation. Policies live in GitHub repositories, which is a policy plane we don't need when the minting host is already trusted. No user tokens. [inference]

## 3. actions/create-github-app-token

**What it does.** A GitHub Action that mints an installation token. Inputs: `client-id` (or legacy `app-id`), `private-key`, `owner`, `repositories`, `permission-<name>`, `skip-token-revoke`, `github-api-url`. Outputs: `token`, `installation-id`, `app-slug`. It revokes the token in its post step unless told not to. Runs on `node24` (`dist/main.cjs`, `dist/post.cjs`) and is built on `@octokit/auth-app` ^8.3.1. [verified, [README](https://github.com/actions/create-github-app-token), `action.yml`, `package.json`]
**Maintenance.** MIT, 919★. v3.3.0 on 2026-10-12, last push 2026-11-18.
**Fit.** A reference for semantics only. It runs inside GitHub Actions, not as a host CLI. Calling `dist/main.cjs` outside Actions would be a hack. [inference]

## 4. Link-/gh-token

**What it does.** A Go CLI and `gh` extension: `generate`, `revoke`, `installations`. `generate` flags: `--app-id`, `--installation-id` (defaults to the first installation), `--key` (file) or `--base64-key`, `--hostname`, `--token-only`, `--jwt`, `--duration`, `--silent`. **There are no repository or permission flags**: the token always covers the whole installation with all of the App's permissions. [verified, [internal/generate_flags.go](https://github.com/Link-/gh-token/blob/main/internal/generate_flags.go), [README](https://github.com/Link-/gh-token)]
**Maintenance.** MIT text in LICENSE (the API reports "NOASSERTION"), 426★, 10 open issues. v2.0.10 on 2026-03-25, last commit 2026-11-05.
**Fit.** It fails the one-repository requirement. [inference]

## 5. mackee/git-credential-github-apps

**What it does.** A git credential helper (`-privatekey`, `-appid`, `-login`) that returns an installation token and caches it until expiry. No repository or permission limits are documented. [verified, [README](https://github.com/mackee/git-credential-github-apps)]
**Maintenance.** MIT, 24★. Last release v1.1.1 on **2020-01-24**, last commit 2025-01-18 (dependency update). Effectively unmaintained.
**Fit.** It speaks the git credential protocol rather than "print a token", has no scoping, and is stale. Reject. [inference]

## 6. AmadeusITGroup/gh-app-auth

**What it does.** A `gh` extension that routes URL prefixes to GitHub App or PAT credentials. Commands include `setup`, `token`, `exec`, `git-credential`, `scope`, `migrate`. Private keys go to the OS keyring ("Keys never stored in config files"), with a filesystem fallback. Installation tokens are cached in memory for 55 minutes. `token --repo …` prints the token. [verified, [README](https://github.com/AmadeusITGroup/gh-app-auth)]
**Scoping.** None. The mint request body is literally `{}` ([pkg/auth/authenticator.go](https://github.com/AmadeusITGroup/gh-app-auth/blob/main/pkg/auth/authenticator.go), `GetInstallationToken`), so the token covers every repository of the installation with all of the App's permissions. `--repo` only chooses which App and installation to use. [verified, source]
**Maintenance.** MIT, 21★, 4 open issues. Created 2025-10, v0.2.0 on 2026-11-14.
**Fit.** Keychain storage of the key is attractive, but without scoping it fails the core requirement. Reject unless it gains `repositories`/`permissions`. [inference]

## 7. octokit/auth-app.js and octokit/auth-oauth-device.js

**auth-app.js.** A library (TypeScript, MIT, 181★, 24 open issues; v8.3.1 on 2026-09-01). `auth({type: "installation", installationId, repositoryIds | repositoryNames, permissions})` with a built-in cache of up to 15,000 tokens. It also covers user tokens (`type: "oauth-user"`), with `clientSecret` among the strategy options. [verified, [README](https://github.com/octokit/auth-app.js)]
**auth-oauth-device.js.** Device-flow library (MIT, 15★; v8.0.5 on 2026-08-30). It returns `refreshToken`, `expiresAt` and `refreshTokenExpiresAt` for GitHub Apps with expiring tokens, but its `refresh` option only means "create a new token". Refreshing lives in `@octokit/oauth-methods`, whose `RefreshTokenOptions` type declares `clientSecret: string` as required and always sends `client_secret`. [verified, [README](https://github.com/octokit/auth-oauth-device.js), [oauth-methods src/refresh-token.ts](https://github.com/octokit/oauth-methods.js/blob/main/src/refresh-token.ts)]. GitHub does not require the secret for device-flow tokens (§ b), so with octokit we would pass an empty or dummy value. [inference]
**Fit.** These are building blocks for a Node "build" path. Neither serializes refresh across processes or stores tokens durably; that would be ours to write. [inference]

## Other tools (brief)

- **jferrl/go-githubauth**: a Go library plus a CLI, also installable as the `gh` extension `jferrl/gh-githubauth` (since v1.12.0). Usage: `githubauth token --client-id … --key - --repos acme/api --permissions contents:write`. "The token goes to stdout and nothing else does". The key can come from a file, from `$GITHUB_APP_PRIVATE_KEY`, or from stdin (`--key -`). `--owner`/`owner/repo` look up the installation ID. Exit codes are documented (3 = refused key or permissions, 5 = App not installed there). `--exec` revokes the token when the child process exits. Release artifacts carry build-provenance attestations. MIT, 35★, v1.12.0 on 2026-11-02. [verified, [README](https://github.com/jferrl/go-githubauth)]. On macOS the key can come from the Keychain with `security find-generic-password -w … | githubauth token --key - …`, so it never sits in a file. [inference]
- **isometry/ghait**: an installation-token CLI with `--repository` and `--permission`. It can sign the JWT through AWS/GCP/Azure KMS or Vault transit, so the private key never reaches the host. Apache-2.0, 2★, v91.0.0 on 2026-09-12. Interesting only if the App key should live in Vault. [verified, [README](https://github.com/isometry/ghait)]
- **bradleyfalzon/ghinstallation**: the long-standing Go `RoundTripper` for installation tokens (Apache-2.0, 377★, v2.19.0 on 2026-06-11). A library, not a CLI. [verified, GitHub API, README]
- I found no tool that does device flow, refresh serialization **and** one-repository user tokens. [inference, based on the searches done]

---

## Verified GitHub facts

**a) Installation tokens.**
- Body parameters and expiry: "Optionally, you can use the `repositories` or `repository_ids` body parameters to specify individual repositories that the installation access token can access. … The installation access token cannot be granted access to repositories that the installation was not granted access to. You can list up to 500 repositories." "Optionally, use the `permissions` body parameter … The installation access token cannot be granted permissions that the app was not granted." "The installation access token will expire after 1 hour." [verified, [generating-an-installation-access-token-for-a-github-app](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)]
- The REST reference adds: "Installation tokens expire one hour from the time you create them. Using an expired token produces a status code of 401". Listed status codes: 201, 401, 403, 404, **422** ("Validation failed"). [verified, [REST: create an installation access token](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app)]
- Repositories outside the installation: the docs say such access "cannot be granted" and list 422 among the codes. They do not say explicitly that the request fails rather than silently dropping the repository. [unverified]; to be tested (still open: SPEC § 12, S8).
- New format: "Starting April 27, 2026, GitHub began a staged rollout of a stateless format (`ghs_APPID_JWT`) to all newly minted GitHub App installation tokens". Installation tokens are no longer 40 characters long. [verified, same page]

**b) User access tokens.**
- Device flow: "If your app is headless or does not have access to a browser, you should use the device flow … Before you can use the device flow, you must first enable it in your app's settings." [verified, [generating-a-user-access-token-for-a-github-app](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app#using-the-device-flow-to-generate-a-user-access-token)]
- Lifetimes: "The user access token expires after eight hours, and the refresh token expires after six months." The response values are always `28800` and `15897600`. [verified, [refreshing-user-access-tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens)]
- Single-use refresh and invalidation of the old token, stated explicitly: "**Once you use a refresh token, that refresh token and the old user access token will no longer work.**" [verified, same page]
- Client secret on refresh: `client_secret` is "**Required** unless the user access token was generated using the device flow." [verified, same page]
- `repository_id` (device flow polling parameter): "The ID of a single repository that the user access token can access. **If the GitHub App or user cannot access the repository, this will be ignored.** Use this parameter to restrict the access of the user access token further." So an inaccessible ID silently yields an **unrestricted** token. [verified, generating page]
- Does `repository_id` survive a refresh? The refresh endpoint has no `repository_id` parameter, and the docs say nothing on the question. [verified: not documented]. In practice the refresh of such a token currently **fails with HTTP 500**, a bug acknowledged by GitHub Support and still unfixed as of 2026-09-12. [reported in [ghtkn#447](https://github.com/suzuki-shunsuke/ghtkn/issues/447); not in GitHub's docs, unverified by us]

**c) Create a scoped access token (`POST /applications/{client_id}/token/scoped`).**
- "Use a non-scoped user access token to create a repository-scoped and/or permission-scoped user access token." "This endpoint requires Basic authentication. Use the application's `client_id` as the username and the `client_secret` as the password." Body: `access_token` (required), `target` or `target_id` (one required), `repositories` or `repository_ids` (mutually exclusive), `permissions`. Status codes 200, 401, 403, 404, 422. The response includes `expires_at` ("string or null"). [verified, [REST: create a scoped access token](https://docs.github.com/en/rest/apps/apps#create-a-scoped-access-token)]
- Not documented: how long the scoped token lives (its own 8 h, or the parent's remaining lifetime), whether it can be refreshed (no refresh token is in the response schema), whether minting it affects the parent, and whether **refreshing the parent invalidates its scoped children**. [unverified]: all four to be tested. (Measured later: a child lives 8 h from its own mint and survives its parent's refresh, SPEC F10.)

**d) Revoking.**
- `DELETE /installation/token`: "Revokes the installation token you're using to authenticate". It authenticates with the token itself and returns 204. [verified, [REST: revoke an installation access token](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)]
- `DELETE /applications/{client_id}/token`: "requires Basic authentication … `client_id` as the username and the `client_secret` as the password". So yes, it needs the client secret. [verified, [REST: delete an app token](https://docs.github.com/en/rest/apps/oauth-applications#delete-an-app-token)]
- Without a secret: `POST /credentials/revoke` accepts `ghu_` and `ghr_` tokens, unauthenticated only ("Any authenticated requests will return a 403"), with a limit of 60 requests per hour and 1000 tokens per request. "Credential owners will be notified of the revocation." ghtkn uses this. [verified, [REST: revoke a list of credentials](https://docs.github.com/en/rest/credentials/revoke)]

**e) Git over HTTPS and prefixes.**
- Installation token: "use the installation access token as the HTTP password … `git clone https://x-access-token:TOKEN@github.com/owner/repo.git`". It needs the Contents permission. [verified, [authenticating-as-a-github-app-installation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)]
- User token (`ghu_`): the docs give **no** username for Git over HTTPS. Most likely any non-empty username works with the token as password, as it does for PATs. [unverified]; to be tested. If the sbx proxy injects an `Authorization` header, the username may not matter at all. [inference]
- Prefixes: `ghu_` "User access token for a GitHub App", `ghs_` "Installation access token", `ghr_` "Refresh token for a GitHub App" (also `ghp_`, `github_pat_`, `gho_`). [verified, [about-authentication-to-github#githubs-token-formats](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats)]

**f) Rate limits.** "GitHub Apps authenticating with an installation access token use the installation's minimum rate limit of 5,000 requests per hour". On a GitHub Enterprise Cloud organization the limit is 15,000. Otherwise it scales by repositories and users up to 12,500. "Primary rate limits for GitHub App user access tokens … are dictated by the primary rate limits for the authenticated user. This rate limit is combined with any requests that another GitHub App or OAuth app makes on that user's behalf". That is 5,000 per hour, shared with the person's PATs and other apps. [verified, [rate-limits-for-the-rest-api](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)]

**g) Intersection.** "a user access token can only access resources that both the user and app can access. For example, if an app is granted access to repository `A` and `B`, and the user can access repository `B` and `C`, the user access token can access repository `B` but not `A` or `C`." Also: "The app can only access resources in an account where it is installed." So a user token can never reach a repository outside the App's installation. [verified, [generating-a-user-access-token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app), [authenticating-on-behalf-of-a-user](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-with-a-github-app-on-behalf-of-a-user)]. Reading public repositories presumably still works with any token. [inference]

---

## Recommendation

What the requirements need, and who covers it:

1. **User tokens, refresh custody and serialization**, the hard and risky part. **ghtkn's agent** does exactly this: refresh tokens encrypted at rest, never exported, one refresh per App at a time with waiting callers, incident warnings, a lock switch, and a TTL sweep. It runs on macOS and Linux, and `ghtkn get <app> -m <margin>` is a clean non-interactive stdout helper that fails closed. Writing this ourselves would mean rebuilding it, with the same bugs to find.
2. **One repository per sandbox for user tokens.** No tool does it. GitHub offers three paths, each with a catch:
   (a) Install the App only on that repository. Clean, but it means one App per repository, which contradicts "one App per account boundary".
   (b) `repository_id` at device-flow time. Refresh is currently broken (500), so every sandbox would need a device flow every 8 h, and ghtkn doesn't support it.
   (c) `POST /applications/{client_id}/token/scoped` from ghtkn's parent token. It needs the client secret on the host (Keychain), and its expiry and parent-refresh behavior are undocumented.
   **(c) is the one to test first; (a) is the fallback for a handful of high-value repositories.** [inference]
3. **Installation tokens for unattended jobs.** **go-githubauth's `githubauth token --repos owner/repo --permissions …`** does it in one line, prints only the token, has stable exit codes, and reads the key from stdin, so it can come from the Keychain or a server's secret store. If the key should never touch the host, ghait with Vault transit is the alternative. Installation tokens need no serialization: each call mints an independent token. [inference]

So the helper we add is thin: about 50 lines of shell or Go. It maps sandbox → (kind, owner/repo, permissions). For user tokens it calls `ghtkn get <app> -m 1h` and exchanges the result for a scoped child. For installation tokens it calls `githubauth token`. It prints the token and fails closed on any error. sbx `--refresh` must stay below the child token's lifetime (to be measured, see § c). What a first test must prove: the scoped child token's lifetime and survival across a parent refresh, repository B being refused, git push and `gh pr create` through the proxy, and the `ghu_` Git username.

The user-token path was then tested and adopted (SPEC § 12); the thin helper became `sandbox-gh-token`, which also verifies every token before hand-out (SPEC § 7.3).

**adopt ghtkn and add a thin host-side helper (scoped-token exchange for user tokens, go-githubauth for installation tokens)**
