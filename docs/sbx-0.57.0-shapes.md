# `sbx` 0.57.0: observed output shapes

What `sandbox-gh-token`'s `sbx` adapter parses, and the `policy` commands a sandbox tool uses to keep GitHub blocked, as recorded on `sbx` v0.57.0 (Homebrew cask) on macOS (Apple silicon). The tool does not pin the `sbx` version ([SPEC](SPEC.md) A7): `doctor` notes a version other than v0.57.0 as information, and output that fails the adapter's checks fails closed (exit 9).

**How it was recorded.** On one test sandbox under a never-used name, created with `sbx create --name shape-test --skills off shell <workspace-dir>` (an empty workspace directory), with no GitHub traffic: the secret commands used a dummy `--command /usr/bin/true --no-verify`. (One observation under `policy check network` was recorded separately with GitHub traffic and says so.) Before and after, `sbx secret ls`, `sbx ls` and `sbx policy ls` (and their `--json`/`--wide` forms) were compared; afterwards the scoped secret, the sandbox's policy rules, the sandbox and its workspace were removed, and the listings matched the snapshots taken before. Names, IDs, hashes and rule IDs below are placeholders.

**Summary.** The `ls`, `inspect` and `secret ls` shapes the adapter parses are the same as on v0.55.0; the `sbx version` line has the same shape; no parser changed for v0.57.0. `sbx ls --json` gained `effective_working_dir`, a field the adapter does not read.

**Not covered here:** the behaviour the design rests on (SPEC F1–F5, and F16's recreated-name case). This recording did not re-observe injection; of F6 only the `name` and UUID `id` in `sbx ls --json` are re-observed.

## Upstream release notes between v0.55.0 and v0.57.0

From docs.docker.com/ai/sandboxes/release-notes (v0.55.2, v0.56.0, v0.57.0; there is no v0.55.1 or v0.56.1), the items that touch what the tool or a sandbox tool uses:

- v0.55.2: "Fixes a daemon restart regression that can remove existing sandboxes" (also in v0.56.0); `cdn.alpinelinux.org` joins the default Balanced network policy. Neither concerns GitHub.
- v0.56.0, credential injection: a `secret.allowPlaintextHTTP` setting lets host credentials be injected into plaintext HTTP requests (`sbx settings get secret.allowPlaintextHTTP` printed `none`, source `default`); the proxy refuses with a 403 a request whose custom-secret placeholders sit in headers they are not bound to. Not observed here (no GitHub traffic).
- v0.56.0, secrets: "`sbx secret set` now warns when a secret is saved for a sandbox name that has no sandbox" (not observed: the sandbox existed; the adapter reads only `secret set`'s exit status). `sbx secret ls` gained a note about custom secrets stored before v0.55.0 that name no header (custom secrets only; the tool sets a `github` service secret).
- v0.56.0, removal: kit block volumes belong to the sandbox name and survive `sbx rm`. Sandboxes set `WORKSPACE_DIR`, `SANDBOX_NAME`, `SANDBOX_ID` and `IS_SANDBOX` themselves.
- v0.57.0: "Local `sbx ls --json` includes `effective_working_dir` when available" (seen, below); local network rules reject unsupported host wildcards when saved; the local credential proxy keeps long-lived registry refresh tokens out of sandboxes. Breaking: `SBX_NO_TELEMETRY` is retired; local sandboxes reject new mounts that overlap the Sandboxes credentials bindings directory.
- Nothing about `sbx inspect` or `secret ls` JSON, `sbx version`, local `policy ls`/`allow`/`rm`/`check`, the `github` service, `--command` secrets or secret caching. The notes do not mention F16.

## `sbx version`

`sbx version v0.57.0 <commit> (build <id>)`: the words `sbx version`, the client version, the hex commit and `(build <id>)`. The adapter's version grammar finds exactly `v0.57.0`; a test row holds this line, and the fake `sbx` of the end-to-end tests prints it by default. `sbx version --json` (not used by the adapter) has `client` and `server` with `version` `v0.57.0`, `revision`, `build_id`, `server.state` `running` and `server.api_version` `0.68.0`. `sbx inspect` reports `created_version` and `daemon_version` `v0.57.0`.

## `sbx ls --json`

A JSON array (indented), one object per sandbox, with `name`, `id` (lowercase UUID), `agent`, `status`, `last_used_at`, `created_at`. Test sandbox: `id` `00000000-0000-4000-8000-000000000001`, `status` `running` after creation and `stopped` after `sbx stop`; with the workspace it carried `mounts` (`"host:target"`, both the workspace path) and `workspaces` (host paths). New in v0.57.0: **`effective_working_dir`** on every sandbox: the workspace path on the test sandbox, `/home/agent/workspace` (a path inside the sandbox) on sandboxes without a workspace mount. `cpus`, `memory` and `memory_mib` may be absent; a detached sandbox carries `detached` (`true`).

The adapter reads only `name`, `id` and `status` and ignores other fields; a test row holds this shape.

## `sbx inspect <name> --format json`

One JSON object with 24 top-level fields: `id`, `created_at`, `name`, `agent`, `kits`, `state`, `created_version`, `uptime`, `image`, `image_digest`, `workspace`, `network`, `network_policy` (`{"scope": "global"}`), `proxy`, `mcp_gateway`, `mcp_mode`, `mcp_servers`, `runtime_mounts`, `sessions`, `daemon_version`, `daemon_uptime`, `host_mounts`, `working_dir`, `effective_working_dir`.

With the workspace directory:

- `host_mounts`: one object `{"container_target": <path>, "host_path": <path>, "read_only": false}`, both the workspace path.
- `runtime_mounts`: `[]`. A non-empty entry has not been seen; the adapter refuses any entry with exit 9.
- `working_dir`: `""`.
- `effective_working_dir` and `workspace`: the workspace path.

The mount check (SPEC S-6) uses the mount and working-directory fields. Values the adapter does not read: `kits` (one entry, `docker.io/sbx/shell@sha256:…`), `image` (`sandbox-kit-assembled:<hex>`), `network` (the sandbox name), `mcp_gateway` `true`, `mcp_mode` `dynamic`, `sessions` `0`. `sbx create` printed on stderr `info: "shell" now ships as a kit; resolving docker.io/sbx/shell:latest`.

Stopped sandboxes created by older `sbx` versions (0.54.0 and 0.51.0) still parse: `runtime_mounts` and `host_mounts` `[]`, `working_dir` `""`, `effective_working_dir` `/home/agent/workspace`; `uptime`, `workspace` and `mcp_servers` absent (stopped); `cpus` and `memory` present, and `detached` on a detached one.

## `sbx secret ls --json`

Empty (`secret ls --json`, `secret ls -g --json`, `secret ls --sandbox shape-test --json`):

```json
{"secrets": [], "custom_secrets": [], "shadowed_services": [], "env_only_count": 0}
```

After `sbx secret set github --sandbox shape-test --command /usr/bin/true --refresh 20m --no-verify` (exit 0; stdout: `Applied secret to sandbox shape-test`, `Saved command secret github (shape-test)`; stderr empty), `secret ls --json` and `secret ls --sandbox shape-test --json` showed:

```json
{"secrets": [{"scope": "shape-test", "type": "service", "name": "github", "secret": "(stored)"}], "custom_secrets": [], "shadowed_services": [], "env_only_count": 0}
```

`secret ls -g --json` stayed empty. The table output has the columns `SCOPE TYPE NAME SECRET`. The JSON is printed indented.

The flags the adapter passes exist in v0.57.0's help: `secret set` `--sandbox`, `--command`, `--refresh` (help: "on-demand or after a duration (default: 55m)"), `--force` (`-f`), `--no-verify`; `secret rm` `--sandbox`, `--force`; `secret ls` `-g`/`--global`, `--sandbox`, `--json`; `ls --json`; `inspect --format json`. `secret set` without `--no-verify` (the tool's own call) was not run here.

## Removal

`sbx secret rm github --sandbox shape-test --force` exited 0 and printed on stdout `SCOPE        SERVICE   SECRET` / `shape-test   github    ` / `Removed secret github (shape-test)`; stderr empty. The adapter checks the exit status only. The set/rm pair was run twice with identical output.

`sbx stop shape-test` printed `Stopped sandbox shape-test`. `sbx rm shape-test` without a terminal refuses with exit 1: `error: stdin is not a terminal; run the command in an interactive terminal to confirm removal; use --force to skip confirmation`. The adapter never calls `sbx rm`. `sbx rm --force shape-test` printed `Removed sandbox shape-test`.

## `sbx policy rm network` for the GitHub rules

The adapter calls no `policy` command; a sandbox tool uses them to keep GitHub blocked until `register` succeeded ([caller-contract.md](caller-contract.md), "Retries"). All runs on the test sandbox with stdin not a terminal; `sbx policy ls` compared with the snapshot after each. Other sandboxes on the same daemon had their own `github.com` rules, which matters for cases 1 and 6.

1. **Rules absent** (none ever added for the sandbox): `sbx policy rm network --sandbox shape-test --resource github.com,api.github.com --force` → **exit 1**, stdout empty, stderr one line: `error: remove network rule: "github.com" is covered by rules in multiple policies:   - rule <rule-id> (sandbox:<other sandbox>, local)` (one entry per other sandbox with a `github.com` rule) ` re-run with --id and the RULE_ID of the rule to remove`. Nothing changed. `--resource github.com` alone: the same.
2. **Rules present:** `sbx policy allow network --sandbox shape-test github.com,api.github.com` → exit 0, stdout `Added rule <id> to policy local (scope: sandbox:shape-test): github.com [tcp]` and the same for `api.github.com`; `sbx policy ls` gained `<policy-id>   local    sandbox:shape-test   network: 2 allow`; `policy ls --wide` showed two rows `local  added  sandbox:shape-test  -  <policy-id>  -  <rule-id>  network  -  -  allow  tcp  active  github.com` (and `api.github.com`). The two-resource `policy rm` → **exit 0**, stdout `Removed rule from policy local: resources=github.com, api.github.com`, stderr empty; `sbx policy ls` equal to the snapshot.
3. **Repeated after removal:** exit 1 with case 1's stderr.
4. **A resource the sandbox has no rule for and no other policy covers:** on a sandbox that never had a rule (`--resource absent.invalid`, and `--resource api.github.com` alone) → exit 1, stdout empty, stderr `error: remove network rule: no scoped policy found for sandbox "shape-test"; use "sbx policy ls --wide" to find rule IDs`. After the sandbox had had rules (all removed again), the same commands printed `error: remove network rule: remove-resource: not found; use "sbx policy ls --wide" to find rule IDs`, exit 1. So the message depends on whether the sandbox ever had a scoped policy; the exit status is 1 in both.
5. **Partly present, only `api.github.com`:** the two-resource command → exit 1 with case 1's error; the `api.github.com` rule stayed (`policy check`: `github.com` `allowed: false`, `api.github.com` `allowed: true`). `--resource api.github.com` alone then exited 0 (`Removed rule from policy local: resources=api.github.com`).
6. **Partly present, only `github.com`:** the two-resource command → exit 1, stderr case 1's error with the test sandbox's own `github.com` rule among the entries; nothing removed (`policy check`: `github.com` `allowed: true`, `api.github.com` `allowed: false`). So with `--sandbox` and several resources, a `github.com` rule in the sandbox's own policy does not make the command unambiguous while other sandboxes cover `github.com` too.
7. **One resource per call, then `policy check`:** with only `github.com` present, `--resource github.com` → exit 0 (`Removed rule from policy local: resources=github.com`), `--resource api.github.com` → exit 1 (case 4, "remove-resource: not found"), both checks `allowed: false`. With both present, each single-resource rm → exit 0, both checks `allowed: false`, `policy ls` equal to the snapshot. So a single-resource rm with `--sandbox` removes the sandbox's own rule even where other sandboxes cover the same host, unlike the two-resource form in case 6.

Cases 1–5 had the same exit status and effect on v0.55.0. Consequence for a caller: the exit status says "removed" (0) or "not removed" (1), not whether anything was there; removing one host per call and then asking `policy check` works for every case observed.

## `sbx policy check network`

`sbx policy check network [--sandbox S] TARGET [--json] [--protocol tcp|udp]`.

- **Denied** (no rule for the sandbox; the global policy has none for GitHub): `sbx policy check network --sandbox shape-test --json github.com` → **exit 1**, stdout one indented JSON object, stderr empty: `action` `net:connect:tcp`, `allowed` `false`, `context` `sandbox:shape-test`, `deny_kind` `implicit`, `governance` `{"active": false}`, `reason` `No matching allow rule (default deny)`, `resource_type` `net:domain`, `resource_value` `github.com:443`, `target` `github.com:443`, `type` `network`. The same for `api.github.com`.
- **Allowed** (after `policy allow network --sandbox shape-test github.com,api.github.com`): **exit 0**, stderr empty, stdout:

  ```json
  {"action": "net:connect:tcp", "allowed": true, "context": "sandbox:shape-test", "governance": {"active": false}, "resource_type": "net:domain", "resource_value": "github.com:443", "rule": "<rule-id>", "target": "github.com:443", "type": "network"}
  ```

  (printed indented; `rule` is the RULE_ID that `policy ls --wide` shows). Against the denied shape, `deny_kind` and `reason` are absent and `rule` is present. The same for `api.github.com` with its own rule ID.
- **Denied by the host check, but reachable for matching requests** (a sandbox-scoped rule with `--method` or `--path` covers the host): after `sbx policy allow network --sandbox S "**" --method GET,HEAD` (stdout `Added rule <id> to policy local (scope: sandbox:S): GET,HEAD **/**`), `policy check` for `github.com`, `api.github.com` and any other host → exit 1, `allowed` `false`, `deny_kind` `authorization_required`, `reason` `Authorization required by policy`. The same for `api.github.com` after `policy allow network --sandbox S api.github.com --method GET --path '/repos/**'` (`github.com` stays `implicit`), and for `**.github.com --method GET`. Recorded separately, on a throwaway sandbox with a registered binding (the only observation on this page with GitHub traffic): with such a rule, a GET from the VM to a private repository on `api.github.com` answered 200 with the injected token, while a POST and a git fetch were refused. So `allowed: false` alone does not mean that nothing reaches the host. `implicit` and `explicit` were the answers whenever no allow rule covered the host; how an explicit deny and an overlapping allow rule combine in this answer was not recorded.
- **Explicit deny** (`sbx policy deny network --sandbox S github.com`): exit 1, `allowed` `false`, `deny_kind` `explicit`, `reason` `Denied by local rule`, `rule` `local:<rule-id>`.
- Removing a method rule: `sbx policy rm network --sandbox S --resource "**" --method GET,HEAD --force` → `Removed rule from policy local (scope: sandbox:S): GET,HEAD **/**`. Without `--method` the rule is not found; where another sandbox has a rule for `**`, the error names that sandbox's rule instead.
- Unknown sandbox (`--sandbox does-not-exist`): stderr `error: check network policy: sandbox "does-not-exist" not found`, exit 1, no JSON.
- Exit status: 0 allowed, 1 denied, 1 for an error without JSON. A caller reads `allowed` and `deny_kind` from the JSON and counts only `false` with `implicit` or `explicit` as blocked.
- `sbx policy ls --wide` has the columns SOURCE, CREATED VIA, APPLIES TO, POLICY, POLICY_ID, RULE, RULE_ID, TYPE, METHOD, PATH, DECISION, PROTOCOLS, STATUS, RESOURCES.

## Sandbox name grammar

`sbx create --help` in v0.57.0 describes `--name` as "2–63 ASCII letters, numbers, hyphens or periods; each dot-separated part must start and end with a letter or number; periods are rejected with --cloud; 'default' is reserved; on Windows, device names such as 'con' are also reserved". The tool's own grammar is narrower (`^[a-z0-9][a-z0-9-]{0,62}$`, SPEC § 6.4) and applies to every name it binds or acts on; `sbx inspect`, which the mount check runs for every sandbox the daemon reports, accepts the wider `sbx` grammar.
