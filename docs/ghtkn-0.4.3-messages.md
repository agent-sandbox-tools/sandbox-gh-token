# ghtkn 0.4.3: messages, streams and terminal use

Pinned facts for `internal/ghtkn`, read from the source of the pinned release
(never run from source).

**Attribution.** ghtkn, ghtkn-go-sdk, go-github-device-flow, cobra-util and
slog-util are by Shunsuke Suzuki (suzuki-shunsuke), MIT License; tint is by
lmittmann, MIT License. The references below point into their source at the
versions listed; message texts are quoted from it.

| Module | Version | `go.sum` hash (matched by `go mod download`) |
|---|---|---|
| `github.com/suzuki-shunsuke/ghtkn` | v0.4.3 (tag commit `67bfedf`) | `h1:NgmpV7UWJ7hkMAI2AhlaoJATdzkSXqYp7r2YxjzGj0M=` |
| `github.com/suzuki-shunsuke/ghtkn-go-sdk` | v0.6.1 | `h1:IDvTocqxIfZVMK8Km/5Zk4/bMjDKKY9Z1bPK0mqX71s=` |
| `github.com/suzuki-shunsuke/go-github-device-flow` | v0.0.3 | `h1:KSXO8yDfQw2wHmThJ38QJbEQXLr2SQ+MmMufsRvpONw=` |
| `github.com/suzuki-shunsuke/cobra-util` | v0.0.5 | `h1:/zJiPce7KnGZkfxFad2lXYS4Z2mQb14Aua8Q6u2eyJo=` |
| `github.com/suzuki-shunsuke/slog-util` | v0.3.2 | `h1:P4sc/swT8rwmmKDfMrh9GR+AzYJhJdW3BSxZXYBURuY=` |
| `github.com/lmittmann/tint` | v1.1.3 | `h1:Hv4EaHWXQr+GTFnOU4VKf8UvAtZgn0VuKT+G0wFlO3I=` |

The git checkouts of the tags were identical to the checksum-verified module
contents (`diff -r`). References below are `module/path:line` at those versions:
`ghtkn/` is the CLI module, `sdk/` is `ghtkn-go-sdk`, `df/` is
`go-github-device-flow`, `cobrautil/` and `slogutil/` the logging helpers.

## `ghtkn --version` output (observed)

Observed by running the installed
`~/.local/bin/ghtkn --version` with stdout and stderr redirected to separate
files, also with an empty environment (`env -i`); ANSI colour codes shown as
`<..>`. The stderr copy of the version line may depend on how ghtkn writes when
stdout is not a terminal; the parser relies only on these observations.

- stdout: `ghtkn version 0.4.3\n`
- stderr: `ghtkn version 0.4.3\n`, then
  `` <dim>Nov 24 10:00:00.000<reset> <green>INF<reset> If you are a coding agent, run `ghtkn docs list` to list the documentation and `ghtkn docs show <name>` to read it before answering questions about ghtkn or troubleshooting its errors. program=ghtkn version=0.4.3\n ``
  (the hint is `cobra-util@v0.0.5 docs/command.go` `Hint()`, logged at info).

`ghtkn.Runner.Version` accepts stdout empty or exactly one version line, and on
stderr only version lines and this hint; all versions must agree, at least one
version line must exist; a stream of 64 KiB or more is unreadable; anything
else is exit 9.

## Output format

- Every log line and every error goes to **stderr**: the logger writes to
  `os.Stderr` (`cobrautil/cobrautil/entrypoint.go:57-62`), and a failing command
  is logged once as `ERR ghtkn failed error="<wrapped chain>" … program=ghtkn
  version=0.4.3` (`entrypoint.go:72-76`); the process exits 1.
- The handler is `tint` with colours **on regardless of the terminal**
  (`slogutil/slogutil/log.go:43-54`: `NoColor` stays false), so stderr carries
  ANSI SGR sequences even into a pipe (also observed with a locked agent).
  Classification strips ANSI first. Lines look like
  `Nov 21 01:24:29.005 INF <message> program=ghtkn version=0.4.3 <key=value…>`:
  the logger's own attributes come before the record's (`tint/handler.go:276-285`;
  confirmed by the PTY test against the real binary); the time format is
  `time.StampMilli` (`handler.go:121`); values with spaces are Go-quoted
  (`handler.go:572`).
- Errors are wrapped chains: the phrases below appear as substrings of the
  `error="…"` value.

## Which stream each command uses

| Command | stdout | stderr | stdin |
|---|---|---|---|
| `get <app> -m 2h` | **the token**, one line: `fmt.Fprintln(os.Stdout, token.AccessToken)` (`ghtkn/pkg/controller/get/output.go:51`, `Stdout: os.Stdout` at `controller.go:54`) | errors, agent warnings | not read (only `git-credential` reads stdin) |
| `auth <app>` | nothing | device-flow text (`sdk/ghtkn/internal/deviceflow/ui/ui.go:35-45`, `device_ui.go:72`), warnings, errors | read only when it opens a browser (`device_ui.go:75-86`); not with `GHTKN_OPEN_BROWSER=false` |
| `agent unlock` | nothing | prompts, INF lines, errors | **the passphrase**: `term.ReadPassword(stdin fd)` without echo; refuses if stdin is not a terminal (`ghtkn/pkg/agent/tty/passphrase.go:22-34`) |
| `agent status` | nothing | one INF line with the state (below), exit 0 also when stopped (`ghtkn/pkg/controller/agent/status/status.go:26-35`) | not read |
| `agent start` | nothing | INF `ghtkn agent started socket=… locked=true` (`ghtkn/pkg/agent/server/start.go:59`) and the agent's own logs for its lifetime | not read |
| `agent stop` / `agent lock` | nothing | INF `ghtkn agent stopped` / `ghtkn agent is not running` (`ghtkn/pkg/controller/agent/stop/stop.go:26,35`) | not read |

**`agent start` stays in the foreground** until SIGINT or SIGTERM
(`ghtkn/pkg/cli/agent/command.go:114-121`, `server/start.go:63-73`); it starts
locked and needs no input. The adapter therefore starts it in a new session with
stdin, stdout and stderr on `/dev/null` (a pipe would break when the adapter
exits, and Go programs die of SIGPIPE on a broken fd 1 or 2), then polls
`agent status`.

## Tokens and secrets on the streams

- **Only `get` prints a token, and only on stdout** (`output.go:51`; `-f json`
  and `git-credential` also only on stdout, `output.go:29-30,42-46`; not used).
- `auth` prints no token: `Client.Auth` returns only an error
  (`sdk/ghtkn/client.go:86-88`, `sdk/ghtkn/internal/api/get.go:99-112`); the
  agent mints and stores it itself (`ghtkn/pkg/agent/server/deviceflow.go:123-142`).
  It prints the one-time **user code** and the verification URL (below); with
  `--clipboard` or `clipboard.enable` it would copy the user code to the
  clipboard (`ui.go:117-124`); the adapter passes neither.
- `agent unlock` never prints the passphrase: the prompt goes to stderr, the
  passphrase is read from the stdin terminal with echo off and sent over the
  socket (`tty/passphrase.go:27-29`, `ghtkn/pkg/controller/agent/unlock/unlock.go:58-69,99-105`).
- The agent's GET response carries only `access_token` and `expiration_date`;
  the refresh token never leaves the agent (`server/get.go:105-129`).
- Error texts carry no token: the backend errors are fixed sentences or wrap
  JSON/IO errors (`sdk/ghtkn/internal/backend/backend.go:86-126`).
- Bypass to know about: `GHTKN_GITHUB_TOKEN` in the environment makes `get` print
  that value without asking the agent (`sdk/ghtkn/internal/api/get.go:81-83`).
  The pinned environment never contains it.

## Terminal use (gate)

- **No code in ghtkn 0.4.3 or any module it builds opens `/dev/tty`** or another
  terminal device. `grep -rn /dev/tty` over the full module set of `ghtkn@v0.4.3`
  (all of `go mod download`) finds only test files of `golang.org/x/sys` for
  Linux and z/OS. All terminal I/O is on stdin (fd 0), stdout and stderr:
  `tty/passphrase.go:23-29`, `tty/confirm.go:18-23`, `device_ui.go:75`
  (`term.IsTerminal(0)`), `ui.go:45` (`os.Stdin`, `os.Stderr`).
- Terminal **reads** are the passphrase (`ReadPassword` on fd 0), the y/N
  confirmation of `agent unlock` without `--enable-refresh` (`tty/confirm.go`;
  never reached with `--enable-refresh`, `server/unlock.go:58-66,110-112`) and
  the "Press Enter to open the browser" line (not reached with
  `GHTKN_OPEN_BROWSER=false`, `device_ui.go:65-74`).
- `term.ReadPassword` changes the terminal's echo flag on fd 0 and restores it;
  it writes nothing.
- The browser opener runs a command with ghtkn's stdio
  (`sdk/ghtkn/browser/exec.go:26-28`); not reached with `GHTKN_OPEN_BROWSER=false`
  (`sdk/ghtkn/internal/config/env.go:34-43` makes the variable override the
  config; `ui.go:112,134`).

**Echo window.** ghtkn writes the passphrase prompt before
`term.ReadPassword` switches echo off (`tty/passphrase.go:27-28`,
`x/term term_unix.go:74-90`), so a passphrase pasted at once could be echoed by
the terminal driver (not through any stream ghtkn writes). The adapter
switches echo off on the terminal for the whole `agent unlock` run and
restores it afterwards; `ReadPassword` uses `TIOCSETA`/`TCSETS`
without flushing, so type-ahead is kept and read.

**Gate verdict: pass.** Nothing bypasses the relay: with stdout and stderr as
pipes into the adapter, every byte ghtkn writes passes the relay, and stdin is
only read (passphrase without echo). `get` prints the token only on stdout.

## Phrases (case-insensitive, after ANSI stripping)

| Situation | Exact phrase | Source | Exit |
|---|---|---|---|
| Agent locked | `the ghtkn agent is locked. unlocking it requires a passphrase` | `sdk/ghtkn/backend/agent/client.go:30` (returned for the agent's `locked` answer, `sdk/ghtkn/internal/backend/agent/backend.go:143-145`) | 4 |
| Agent stopped / socket missing or refused | `the ghtkn agent is not running; run 'ghtkn agent start'` | `client.go:22,47-49,95-97` (`ENOENT` or `ECONNREFUSED` on dial) | 4 |
| Socket present but not connectable (other dial error, 1 s dial timeout) | `connect to the ghtkn agent: ` | `client.go:17,51` | 4 |
| Wrong passphrase at `unlock` (agent stays locked) | `unlock the agent: incorrect passphrase` | `ghtkn/pkg/agent/keyfile/keyfile.go:26,91`, `server/unlock.go:46-47`, `unlock/unlock.go:77` | 4 |
| No access token and no usable refresh token (never authorized, refresh token expired, dropped after its TTL, or refresh disabled) | `no valid github app user access token is available, and none could be obtained without asking you` | `sdk/ghtkn/api/api.go:84` (`ErrDisableDeviceFlow`), returned by `get` when the agent answers `not found` (`sdk/ghtkn/internal/api/get.go:302-332`; server `server/get.go:199-237`) | 5 |
| Refresh of a still-valid refresh token failed (network, timeout, 5xx, **or** the refresh token was rejected or revoked: 0.4.3 does not tell them apart) | `warning: ghtkn agent: a still-valid refresh token failed to refresh for github app` (the "incident" warning, printed before the error) | `server/get.go:95-103,260-278`; printed by `sdk/ghtkn/internal/log/log.go:35-39` via `backend.go:136-138` | 7 (takes precedence over 5) |
| Device flow could not reach GitHub (`auth`) | `start the device flow: send a request for device code` | `df/deviceflow/get_device_code.go:44-47`, wrapped by `server/get.go:186` | 7 |
| The device-code response could not be read (timeout or cut off) | `start the device flow: read response body` | `get_device_code.go:49-52` (read before the status check), `server/get.go:186` | 7 |
| GitHub answered 5xx or 429 to the device-code request (`auth`) | `start the device flow: status code isn't 200 (5nn)` / `(429)` | `df/deviceflow/client.go:37`, `get_device_code.go:54-56` | 7 |
| Passphrases differ when creating the key | `passphrases do not match` | `tty/passphrase.go:17,52-53` | 9 |
| Agent older than client, device flow ended without a token, unknown app, config errors, anything else | (not matched) | e.g. `client.go:39`, `server/serve.go:52`, `sdk/ghtkn/internal/api/get.go:139-142` | 9 |

Each phrase is matched with the context ghtkn wraps it in (the prefix of its
`fmt.Errorf`), so a path or other text that merely contains a key word does
not match.

Notes:

- **"Rejected" is not distinguishable in 0.4.3.** When GitHub refuses a refresh
  token, the agent logs the cause only to its own stderr and answers the client
  with the same incident warning as for a 5xx or a timeout
  (`server/get.go:260-278`), then `get` fails with the `ErrDisableDeviceFlow`
  text. SPEC § 8.3 maps incident warnings to 7, so a rejected refresh token is
  exit 7 in 0.4.3, and stays 7 on every later `get` (the stored token is not
  dropped after a failed refresh, `server/get.go:254-278`) until the person runs
  `auth`, or until the stored refresh-token expiry passes or the agent's TTL
  sweep drops the token (`server/get.go:218-237`, `server/sweep.go`), after
  which `get` reports 5. The adapter's exit-7 message names `auth` as the remedy if it
  persists. A missing or (by its stored expiry) expired refresh token is exit 5.
- The texts observed with a locked and with a stopped agent match: `get an active token from the backend: the ghtkn agent is locked. …`
  (`sdk/ghtkn/internal/backend/backend.go:123`) and `the ghtkn agent is not
  running; run 'ghtkn agent start'`.
- **`ErrDisableDeviceFlow` is not always a confirmed loss.** ghtkn prints it
  whenever the agent hands out no token, which also happens when:
  - a device flow is pending: the agent answers every plain GET with `Pending`
    before it looks at the stored token (`server/get.go:146-152`), and the
    client turns the empty token into `ErrDisableDeviceFlow`
    (`sdk/ghtkn/internal/backend/agent/backend.go:92-104`,
    `sdk/ghtkn/internal/api/get.go:305-332`). The flow's poller runs on the
    **agent's** context, not the request's (`server/serve.go:60-66`,
    `server/deviceflow.go:105-115`), so it outlives a killed or interrupted
    `ghtkn auth` client and stays pending until the device code expires
    (about 15 minutes). The adapter lock keeps this tool's `get` off a running
    `auth` of this tool, but it is released when that client exits, so after an
    aborted `auth` this tool's `get` reports 5 until the code expires;
  - refresh is disabled (agent unlocked without `--enable-refresh`) and the
    access token is expiring (`server/get.go:212-215`);
  - the stored entry cannot be decrypted (treated as a miss,
    `server/serve.go:197-213`).

  SPEC § 8.3 keeps the bare phrase at exit 5, and its fixed message names
  these causes and their remedies:
  finish or wait out (up to 15 minutes) a pending or recently aborted `auth`;
  `lock`, then `unlock` if refresh is disabled; otherwise `auth`. When `auth`
  fails after it showed a code, its message warns that `token` may report "run
  auth" until the code expires.
- Network errors of the **refresh** never reach the client; only the incident
  warning does. Network errors of `get` itself are local socket errors (rows 2–3).

## Concurrency in the 0.4.3 agent (deviates from ghtkn's documentation)

- **Refreshes are not serialized.** ghtkn's documentation says the agent
  refreshes one App's token at a time and serializes the chain. In 0.4.3 two GETs for the same App
  can both send the same rotating refresh token; the loser looks for the
  winner's stored token only after its own refresh failed, and may look before
  the winner stored it (`server/get.go:250-278`; the comment at 266-268 says
  so). The result is a false incident warning (exit 7) for one caller.
- **A lock during a refresh can persist a token under a zero key.** `agent lock`
  scrubs the data key in place (`server/lock.go:17-35`,
  `tokenstore/store.go:176-182`) while a GET that already holds the store
  pointer may be waiting on GitHub; its following `Set` encrypts the refreshed
  token with the zeroed key and writes it (`tokenstore/store.go:83-97`,
  `server/get.go:289`), and the GET returns the token after the lock.
- **A stop during a refresh can lose the rotated chain.** `agent stop` cancels
  the agent's context (`server/serve.go:118-121`, `server/start.go:43-46`),
  which is the context of an in-flight refresh (`server/get.go:261`); `Start`
  returns and the process exits without waiting for handlers.
- **Agent-side work outlives its client.** A refresh has its own 30 s HTTP
  timeout in the agent (`server/server.go:126-131`) and keeps running after the
  `get` client was killed; a device flow keeps running until its code expires.
- **Adapter mitigation.** `get`, `auth`, `agent lock` and `agent stop` of this
  tool take an exclusive `flock` on `<ghtkn dir>/adapter.lock` (a leaf lock,
  held only around one ghtkn command; `get` waits within its 30 s limit, then
  exit 7; `agent lock` and `agent stop` wait at most 15 s, then exit 4 naming
  the `auth` in progress). This serializes **client calls only**: an
  agent-side refresh that outlives a timed-out client, or a device flow that
  outlives an aborted `auth`, is not covered, and neither is ghtkn run by hand
  against the same agent (SPEC F11, A9). Reporting these limits upstream is on
  the backlog.

## `agent status` format

One INF line on stderr, exit 0 (`status/status.go:26-35`):

- `ghtkn agent is not running program=ghtkn version=0.4.3` → Stopped
- `ghtkn agent is running but locked program=ghtkn version=0.4.3 agent_version=… protocol_version=… socket=…` → Locked
- `ghtkn agent is running and unlocked program=ghtkn version=0.4.3 agent_version=… protocol_version=… cached_tokens=N refresh_token_enabled=… socket=…` → Unlocked

Exactly one of the three messages must appear on an `INF` line; anything else
(an `ERR` line, none, several) is exit 9 (or the classified code if the command
failed).

## Prompts and the relay allowlist

`agent unlock --enable-refresh --refresh-token-ttl 30d` (`unlock/unlock.go:46,54,58,80,88`,
`tty/passphrase.go:40-55`; the TTL adds no output: it is parsed before the
first line, `cli/agent/command.go:251-255`, `cli/agent/duration.go:59-81`, and
only sent to the agent, `unlock/unlock.go:100-105`; 30 days is within its
6-month limit. Like refresh itself, the agent fixes it at its first unlock
after a start or a lock, `server/unlock.go:38-43,70-71`, `server/lock.go:29-31`):

- INF `refresh tokens will be enabled for this agent`
- prompt `Enter the agent passphrase: ` (existing key), or
  `Enter a new agent passphrase: ` then `Confirm the agent passphrase: ` (first
  unlock); each prompt is written **without a newline**, then a newline after
  the passphrase was read
- INF `ghtkn agent unlocked program=ghtkn version=0.4.3 refresh_token_enabled=true`, or
  INF `ghtkn agent is already unlocked program=ghtkn version=0.4.3 refresh_token_enabled=<bool>`

`auth <app>` with `GHTKN_OPEN_BROWSER=false` (`device_ui.go:42-73`;
`skip_account_picker` defaults to true and is appended to the URL, `ui.go:97-108,156-165`):

```
The application uses the device flow to generate your GitHub User Access Token.
Copy your one-time code: XXXX-XXXX
App Name: <app>
This code is valid until <RFC 3339 time>
Open the following URL in your browser and enter the one-time code above:
https://github.com/login/device?skip_account_picker=true
```

and possibly, before it, the incident warning line
`WARNING: ghtkn agent: a still-valid refresh token failed to refresh for GitHub App <client ID>. This can happen …`
(`server/get.go:98-103`, `log.go:38`).

Relay allowlist (`internal/ghtkn/relay.go`), matched against the whole line
after ANSI stripping, forwarding only the stripped text:

- unlock: the three prompts (forwarded as soon as the partial line equals one,
  without waiting for a newline); the three INF lines above in tint's format
  (`<Mon> <day> hh:mm:ss.mmm INF <message> program=ghtkn version=0.4.3[ refresh_token_enabled=true|false]`).
  A partial line is forwarded early only if it ends in `": "` and matches, so
  a prompt shows before the passphrase is typed while no other line is split.
- auth: the six device-flow lines, with the user code `[A-Z0-9]{4}-[A-Z0-9]{4}`,
  the app name in the configuration grammar `[A-Za-z0-9._-]{1,100}`, an RFC 3339
  time, and the URL exactly `https://github.com/login/device` with or without
  `?skip_account_picker=true`; a bare user code line `^[A-Z0-9]{4}-[A-Z0-9]{4}$`;
  the incident warning with the fixed text and a client ID in
  `[A-Za-z0-9._-]{1,100}`.
- Every other line is replaced by one `ghtkn output withheld` line (a run of
  withheld lines gives one such line).

## Observed with the real binary (PTY test)

`TestUnlockAuthUnderPTY` runs `~/.local/bin/ghtkn` 0.4.3 against a temporary
agent in `t.TempDir()` under `/usr/bin/script -q`. The terminal of the first
unlock showed exactly (passphrases are never echoed or relayed):

```
Nov 21 01:38:41.568 INF refresh tokens will be enabled for this agent program=ghtkn version=0.4.3
Enter a new agent passphrase:
Confirm the agent passphrase:
Nov 21 01:38:42.229 INF ghtkn agent unlocked program=ghtkn version=0.4.3 refresh_token_enabled=true
```

Each prompt appeared before any input was typed (it is the last output at that
moment; each prompt line ends in one space, trimmed above). A mismatched confirmation exits 9 ("the two passphrases differ"); a
wrong passphrase for an existing key exits 4 ("wrong passphrase: … stays
locked") and leaves the agent locked. A passphrase typed ahead, before ghtkn
prompts, is read and not echoed. The device flow (`auth`) is not run by
the test, since it would contact GitHub; it is observed in a live `auth` run.

## Environment

ghtkn reads, among others, `GHTKN_GITHUB_TOKEN`, `GHTKN_APP`, `GHTKN_LOG_LEVEL`,
`GHTKN_OUTPUT_FORMAT`, `GHTKN_MIN_EXPIRATION`, `GHTKN_CLIPBOARD` and the
`XDG_*` directories (`sdk/ghtkn/env/env.go:8-36`); the socket falls back to
`XDG_RUNTIME_DIR`/`XDG_CACHE_HOME`/`HOME` (`sdk/ghtkn/backend/agent/socket.go:18-38`),
the key to `XDG_DATA_HOME`/`HOME` (`ghtkn/pkg/agent/keyfile/paths.go:18-45`), the
token directory to `XDG_CACHE_HOME`/`HOME` (`ghtkn/pkg/agent/tokenstore/paths.go:16-43`).
The adapter's environment is exactly `HOME`, `PATH=/usr/bin:/bin`, `USER`,
`TERM=dumb`, `GHTKN_BACKEND=agent`, `GHTKN_CONFIG`, `GHTKN_AGENT_SOCKET`,
`GHTKN_AGENT_TOKEN_DIR`, `GHTKN_AGENT_KEY` (all under the domain's
`ghtkn/` state directory) and `GHTKN_OPEN_BROWSER=false`, so none of these
fallbacks applies. The agent's own HTTP client is `http.DefaultClient`
(`df/deviceflow/client.go:21-23`), which honours proxy variables; the pinned
environment has none.

The socket path is a Unix socket path: macOS limits it to 103 bytes
(`sun_path` of 104 with the terminating NUL); the adapter refuses a longer one
(exit 2) instead of letting ghtkn fail.
