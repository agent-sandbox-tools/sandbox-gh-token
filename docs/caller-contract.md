# Caller contract: what a sandbox tool does with `sandbox-gh-token`

For any program that creates and removes `sbx` sandboxes on a Mac (the **sandbox tool**, SPEC § 4) and gives them GitHub access through `sandbox-gh-token`. [SPEC.md](SPEC.md) is binding; this page is its checklist (§ 6.3, § 6.4, § 8.3, S-6). Paths are the Mac's (SPEC § 9).

Call the tool by its absolute path, `~/.local/bin/sandbox-gh-token` (no `PATH` lookup), with `--domain D` on every command but `status`. `register` prints the binding ID on stdout, `status` "free" or the holding binding; stderr is a message composed by the tool, safe to show.

## Create (profile `read`, `push` or `pr`)

1. **Fresh name.** Every new binding gets a sandbox name never used before on this Mac (F16), e.g. a base name plus a timestamp and a random part; keep the name in host-side metadata. Only a retry of the identical `register` keeps it. Then `sandbox-gh-token status --sandbox S`: continue only on exit 0 ("free"); exit 3 means a binding holds it, so pick another name.
2. **Create blocked.** Create the sandbox with `github.com` and `api.github.com` not reachable: deny-all egress, no GitHub allow rule, and no rule that covers them (a wildcard, a port-qualified host, a rule with `--method` or `--path` for `**` or for a GitHub host). A sandbox with a binding takes no such rule from other options either, so that a retry can block GitHub again by removing its rules; the one exception is a recorded covering rule (below). Right before `register`, run the block check (below).
3. **Register.** `register --domain D --sandbox S --repo owner/name [--repo owner/name …] --kind user --profile P`, one `--repo` per member of the set (§ 8.1). On exit 0 stdout is the binding ID: store it **host-side** with the domain, the name, the set, the kind and the profile (never in the VM), so `close` works when the VM is gone and a retry can repeat the identical call.
4. **Only then** allow `github.com` and `api.github.com` for that sandbox, then provision: clone every member of the set. Inside the VM: no token, no git credential helper for GitHub; `GH_TOKEN` stays `sbx`'s placeholder; the git identity is the person's (G4: one of their verified or noreply addresses).

Any exit other than 0: GitHub stays blocked; show the message and act on the exit code (below).

**The block check.** GitHub counts as blocked for a sandbox only if `sbx policy check network --sandbox S --json <host>` answers, for `github.com` and for `api.github.com`, JSON with `"allowed": false` **and** `"deny_kind": "implicit"` (no rule matches) or `"explicit"` (a deny rule). `"allowed": false` alone is not enough: while a rule with `--method` or `--path` covers the host (GET and HEAD for `**`, `**.github.com` with a method, `api.github.com` with a path), the answer is `"allowed": false` with `"deny_kind": "authorization_required"`, and requests from the VM that match the rule reach GitHub, with the binding's token injected (observed on `sbx` 0.57.0, [sbx-0.57.0-shapes.md](sbx-0.57.0-shapes.md)). Any other answer, another `deny_kind`, a missing one, or output that is not such JSON: not blocked.

**A recorded covering rule** (for example GET and HEAD to any host, so that an agent can read the web). A sandbox with a binding may get one rule that also covers GitHub, under all of these conditions:

- it is recorded in host-side metadata before the sandbox is created, with exactly the arguments needed to remove it again (`sbx policy rm network` finds a method rule only with the same `--method`);
- it is sandbox-scoped, and it is added only after `register` exited 0, together with the GitHub hosts (step 4);
- on every retry it is removed together with the GitHub rules, before the block check, and added back only after that retry's `register` exited 0;
- if it cannot be removed, or the block check then does not pass, the sandbox is stopped and the retry stops.

So the rule is added under the same conditions as the GitHub rules themselves; like them it stays on the stopped sandbox until `sbx rm` (Remove). A covering rule the sandbox tool has not recorded this way, and any global one, stays forbidden for a sandbox with a binding.

**Profile `none`:** do not register; GitHub hosts stay blocked for the sandbox's whole life (§ 6.3).

## Retries (§ 6.3 "Retries")

- First make sure GitHub is blocked for the sandbox (remove its GitHub allow rules). If that fails, leave the sandbox stopped and stop. The exit status of `sbx policy rm network` does not say whether GitHub is blocked: it exits 1 when a rule is absent, and the two-resource form (`--resource github.com,api.github.com`) can leave a present rule in place while other sandboxes cover the same host (observed on `sbx` 0.55.0 and 0.57.0, [sbx-0.57.0-shapes.md](sbx-0.57.0-shapes.md)). A sequence that worked in every observed case: remove `github.com` and `api.github.com` one resource at a time (`sbx policy rm network --sandbox S --resource <host> --force`), ignore each exit status, remove a recorded covering rule the same way (with its recorded arguments), then run the block check (above) for both hosts, and go on only if it passes. A rule that stays, an allowed answer, a `deny_kind` other than `implicit` or `explicit`, or output that is not such JSON: stop the sandbox and stop. The same check without the removal, right before the first `register`, also catches a global allow rule that covers GitHub (or `**`). The check answers for the host on port 443 and was observed for the rules named here; it does not replace knowing which rules the sandbox gets (last point of this list).
- Repeat the **identical** `register`: same domain, name, set (any order), kind and profile. If an earlier reply was lost, this call resumes the binding and prints its ID: save it before anything else.
- Allow GitHub hosts, and add a recorded covering rule back, only after that exit 0. No other way of refreshing a credential.
- A retry never creates a new binding under a name a binding has used (a `register` that failed after reserving rolls its binding back to `closed`). Before the retry's `register`: with an ID stored, read `status`. Exit 0: the binding released the name, so recreate the sandbox under a fresh name. Exit 3 naming this binding: it still holds the name, so go on with the identical call. Any other code (2, 4, 7, 9, ...): say nothing about the name, so show the § 8.3 action for that code and retry, and keep GitHub blocked. Without a stored ID, either `status` says a binding holds it (exit 3: a lost reply, which the identical call resumes), or it is free and `ls --domain D` succeeds and lists no binding under that name (a refusal before reservation). Otherwise keep GitHub blocked and recreate the sandbox under a fresh name. A rollback that could not close its binding leaves it `closing` for `reap` (§ 8.3); a retry then gets exit 3 from `register` (the name is held), which fails closed.
- Re-check before the retry that no other rule the sandbox gets reaches GitHub (configuration may have changed since creation).

## Remove (§ 6.3 "Remove")

1. The sandbox tool's own checks (for example unpushed work).
2. Stop the sandbox.
3. `close --domain D --binding B`. Exit 0 required.
4. Only then remove the sandbox (`sbx rm`) and its metadata. If `close` fails, the sandbox stays (stopped) and the binding ID stays stored, for a retry or `reap` (§ 8.3).

Without a stored ID (register never succeeded, its reply was lost, or the metadata is gone) remove the sandbox only when `status` says the name is free (exit 0); otherwise recover the ID with the identical `register`, or `close --domain D --sandbox S`, first.

## Exit codes and what the sandbox tool does (§ 8.3)

Only exit 0 lets creation, a retry or removal continue.

| Code | Action |
|---|---|
| 0 | continue |
| 2 | fix the configuration |
| 3 | show the message; for a held name pick another name or close the holder; for a public repository the message names the PAT alternative (that path is the sandbox tool's own matter) |
| 4 | if the agent is stopped, `sandbox-gh-token agent start --domain D`; then `sandbox-gh-token unlock --domain D` |
| 5 | as the message says: `auth --domain D --account A`; or finish or wait out a pending `auth`; or `lock`, then `unlock`; or the client secret: vault item and `setup` |
| 6 | stop and report it; the token was never handed out |
| 7 | retry later |
| 8 | report the global `github` secret to whoever set it; never delete it automatically |
| 9 | show the message; retry |

## Mounts (S-6, § 6.3 "Mounts"; every profile, `none` included)

The sandbox tool checks, **before creating a sandbox and before every change of its mounts or of its working directory alone**, every host mount source and the working directory, directories and single files alike, with symlinks resolved on both sides. It refuses when one:

- is `~/.local/bin/sandbox-gh-token` or `~/.local/bin/ghtkn`, or lies above one of them;
- lies at, above or inside `~/.config/sandbox-gh-token/` (the domain configuration files; § 6.3 asks for at or above the file, and inside also covers a single-file mount of it);
- lies at, above or inside `~/Library/Application Support/sandbox-gh-token/` (the state directory: keychain files, ghtkn agent state, binding records);
- is, or lies above, the resolved target of the binary, of ghtkn or of a domain configuration file, when one of them is a symlink to elsewhere (a domain file kept in a dotfiles checkout, for example);
- cannot be resolved, or the check is unsure for any other reason (refuse, don't guess).

`register` and `doctor` check what `sbx` reports, but only the sandbox tool sees a sandbox before it exists or while its mounts change. Test it in the sandbox tool's harness: both state-directory directions, on creation, on a mount change and on a working-directory change with unchanged mounts (or, for a tool that has no such operation, that it passes no host mount or working directory and refuses such inputs).

## Reach of the credential

- **Containers inside the sandbox** do not get the credential by themselves: `sbx` injects it only into requests that go through its proxy, and a container started in the VM with a plain `docker run` had neither the VM's proxy setting nor the proxy's CA certificate (observed on `sbx` 0.57.0). Its requests reached GitHub without the credential: public repositories worked, private ones failed. A container that needs a private repository has to send its requests through the proxy and trust its certificate; what worked was passing the VM's `HTTPS_PROXY` value and mounting the VM's CA bundle (`/etc/ssl/certs/ca-certificates.crt`) as the container's CA file. Its requests then carried the binding's token like the VM's own (SPEC F1).
- **Tags.** A `push` or `pr` binding can create and delete tags as well as branches (SPEC F17, § 7.1). If a repository's release or deployment workflow starts on a tag, say so to whoever allows that repository for sandboxes; restricting tags is done in the repository (for example a tag ruleset), not here.

## Never

- A GitHub credential in the VM (G1): not in its environment, git config, `gh` config or files. No fallback to a PAT or `gh auth token` for a sandbox with a binding (S-4).
- A global `github` secret in `sbx` (S-5).
- A sandbox created under a name held by a binding, or under a used name for a new binding.
