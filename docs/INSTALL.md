# Installing sandbox-gh-token on a Mac

For Apple silicon Macs with Docker Sandboxes (`sbx`). In this order:

1. [Prerequisites](#prerequisites)
2. [sandbox-gh-token: build and install from source](#sandbox-gh-token-build-and-install-from-source)
3. [ghtkn 0.4.3](#ghtkn-043) (its dependency, verified before its first run)
4. [Configuration](#configuration)
5. [First run: setup, agent, unlock, auth, doctor](#first-run-setup-agent-unlock-auth-doctor)
6. [After each login or agent restart](#after-each-login-or-agent-restart)
7. [Rules for sandboxes](#rules-for-sandboxes)
8. [Where things live](#where-things-live)

The commands below use the domain `work` (a domain is a trust context with its own GitHub App, configuration and stores, [SPEC](SPEC.md) § 4); use your own domain name. Paste each block that starts with `/bin/sh -euc` as a whole into a terminal: it runs in `/bin/sh -eu`, so it stops at the first failed command or check, also when your shell is zsh. The short command lists (first run, after login) are run one by one; stop at the first one that fails.

## Prerequisites

- A Mac with Apple silicon (arm64). The ghtkn block refuses any other Mac (`uname -m` other than `arm64`, also a terminal running under Rosetta).
- Go 1.27 or newer and the Xcode Command Line Tools (the build uses cgo for the macOS Security framework).
- `~/.local` and `~/.local/bin`, where they exist, real directories (not symlinks) with no access-list entry that lets anyone else change them; see [Your install directories](#your-install-directories).
- `gh` 2.102.0 or newer, logged in to github.com with any account (`gh auth status`). The ghtkn block refuses older `gh` versions.
- `sbx` (any recent version; output shapes last recorded for v0.57.0, [sbx-0.57.0-shapes.md](sbx-0.57.0-shapes.md)), at `/opt/homebrew/bin/sbx` or `/usr/local/bin/sbx`; the tool looks only there. `doctor` notes another version without making it a finding; output the tool cannot parse fails closed.
- A GitHub App for your account boundary (organization or user account), set up as in SPEC § 6.2: private, device flow enabled, expiring user tokens, repository permissions Contents and Pull requests (read and write) and nothing else, installed on **private** repositories only. You need its client ID and client secret, its installation ID and the account's numeric ID.
- The 1Password CLI `op` at `/opt/homebrew/bin/op` or `/usr/local/bin/op`, signed in to the account that holds the domain's vault (for example through the 1Password app's CLI integration). `setup` reads the App's client secret with `op read`; nothing else is supported as a secret source yet.

## sandbox-gh-token: build and install from source

There are no published releases yet (SPEC S-9). Build from a checkout of this repository:

```sh
make build
```

This writes `bin/sandbox-gh-token` (`CGO_ENABLED=1 go build -trimpath`). Install it at `~/.local/bin/sandbox-gh-token`, the only path the tool accepts for itself (`register` refuses a binary anywhere else, or one whose path or parent directories others can write: SPEC § 8.2, S-6), by renaming a new file into place:

```sh
/bin/sh -euc '
mkdir -p "$HOME/.local/bin"
chmod go-w "$HOME/.local" "$HOME/.local/bin"
rm -f "$HOME/.local/bin/sandbox-gh-token.new"
cp bin/sandbox-gh-token "$HOME/.local/bin/sandbox-gh-token.new"
chmod 0755 "$HOME/.local/bin/sandbox-gh-token.new"
mv -f "$HOME/.local/bin/sandbox-gh-token.new" "$HOME/.local/bin/sandbox-gh-token"
shasum -a 256 bin/sandbox-gh-token "$HOME/.local/bin/sandbox-gh-token"
'
```

Both hashes must be equal. **Upgrades:** build again and run the same block. Never install by copying over the installed binary: a copy writes into the existing file, which a `token` call of the `sbx` daemon may be running; the rename replaces it in one step, and a running call keeps the old file until it ends. A local build reports `sandbox-gh-token dev dev` for `version`.

A firewall app may ask once after an install or an upgrade whether `sandbox-gh-token` may connect to `api.github.com`: allow it (until it is answered, `doctor` times out, and so does a `token` call that has to reach GitHub, so the sandbox gets no new credential).

## ghtkn 0.4.3

ghtkn (by suzuki-shunsuke, MIT) holds your GitHub App user authorization (refresh-token custody, SPEC § 6.1). `sandbox-gh-token` expects exactly version 0.4.3 at `~/.local/bin/ghtkn`, and `doctor` reports any other version or executable (SPEC S-9). Install it only from the release below and only after every check passes. This is the only supported way: other routes (`go install`, Homebrew, aqua) are not covered by the checks below, and `go install` builds a different executable, which `doctor` reports.

### Pinned values

| What | Value |
|---|---|
| Release | [suzuki-shunsuke/ghtkn v0.4.3](https://github.com/suzuki-shunsuke/ghtkn/releases/tag/v0.4.3) (immutable release, published 2026-10-26) |
| Tag `v0.4.3` | tag object `13cf4c103980298e31086d60c90dea743b85c725` → commit `67bfedfcaf7ab647612ae5f5d1517947f9d2fb42` |
| Signing workflow | `suzuki-shunsuke/go-release-workflow/.github/workflows/release.yaml` at commit `e897cae161ab26b8c5471a4749e69432bb4be396` (v10.2.0), called by ghtkn's [`.github/workflows/release.yaml`](https://github.com/suzuki-shunsuke/ghtkn/blob/v0.4.3/.github/workflows/release.yaml#L9) |
| SHA-256 of `ghtkn_darwin_arm64.tar.gz` | `9ed2f1e9b191d4e5161841d8b7d173a96d217ac5ae79be100ec5dcd4ddeb5197` |
| SHA-256 of the executable `ghtkn` in it | `a956c262ed31751f0043b2ec88f7ddac5925b963ae149d066f0776ea2eacb2b1` (the value `doctor` checks) |

### How the release is signed

ghtkn's release workflow calls the reusable workflow `suzuki-shunsuke/go-release-workflow` (pinned by commit). Its `attestation` job signs GitHub artifact attestations (SLSA provenance v1) for the archives and `ghtkn_checksums.txt` with `actions/attest`, through Sigstore's public-good instance; its `cosign` job signs `ghtkn_checksums.txt` with `cosign sign-blob` (`ghtkn_checksums.txt.sigstore.json`). The release is an immutable GitHub release, so GitHub also signs a release attestation over the tag and every asset's digest.

Because the signer is the reusable workflow, the certificate's identity is `https://github.com/suzuki-shunsuke/go-release-workflow/.github/workflows/release.yaml@e897cae…`, not a workflow of `suzuki-shunsuke/ghtkn`. `gh attestation verify --repo suzuki-shunsuke/ghtkn` alone expects a signer in `suzuki-shunsuke/ghtkn` and fails with `Error: verifying with issuer "sigstore.dev"`; an explicit signer flag is required (`--signer-workflow`, the narrower choice, is used; `--signer-repo` would also pass). With the flags in the block below, verification passes and the negative controls (another source tag, another signer digest) fail (SPEC O9).

### Steps

Needs `gh` 2.102.0 or newer, logged in to github.com with any account (the repository is public), and network access. gh 2.101.0 and older treat `--signer-workflow` as a prefix (GHSA-wjmr-j3rp-mh2g) and compare `--source-ref` case-insensitively (GHSA-4mq3-hpgx-9cx8), so the block refuses them (and a `gh --version` it cannot parse) before it downloads anything; update gh first. Before that it also refuses a Mac that is not arm64 and an unsafe `~/.local` or `~/.local/bin` (see [Your install directories](#your-install-directories)), and its three `gh` calls name github.com explicitly (`-R github.com/suzuki-shunsuke/ghtkn`, `--hostname github.com`), so `GH_HOST` or `gh`'s default host cannot redirect them. Paste the whole block into a terminal. It runs in `sh -eu`, so it stops at the first failed command or check, and it runs the new ghtkn only after the installed file has the pinned hash.

```sh
/bin/sh -euc '
archive_sha=9ed2f1e9b191d4e5161841d8b7d173a96d217ac5ae79be100ec5dcd4ddeb5197
exe_sha=a956c262ed31751f0043b2ec88f7ddac5925b963ae149d066f0776ea2eacb2b1

# Remove the download directory and any staging file on every exit. The
# "|| :" lets one failing removal not skip the next one under -e.
dir=""
new=""
cleanup() {
  cd /
  if [ -n "$new" ]; then rm -f "$new" || :; fi
  if [ -n "$dir" ]; then rm -rf "$dir" || :; fi
}
trap cleanup EXIT
trap "exit 130" HUP INT TERM

# 0. Before any download: an Apple silicon Mac, and ~/.local and
#    ~/.local/bin (where they exist) real directories that only you can
#    change: no symlink, and no access-list entry that allows anyone else a
#    write-like right (add_file, add_subdirectory, delete, delete_child,
#    writeattr, writeextattr, writesecurity, chown; "deny" entries pass).
#    Output of /bin/ls -lde it cannot parse is refused too.
arch=$(uname -m)
if [ "$arch" != arm64 ]; then
  echo "this Mac reports $arch, not arm64: the release is for Apple silicon only (in a Rosetta terminal, open a native one)" >&2
  exit 1
fi
me=$(id -un)
nl="
"
checkdirs() {
  for p in "$HOME/.local" "$HOME/.local/bin"; do
    if [ -L "$p" ]; then
      echo "$p is a symlink: make it a real directory, then run this again" >&2
      exit 1
    fi
    if [ ! -e "$p" ]; then
      # Absent, or present but not readable (then refused).
      lsout=$(LC_ALL=C /bin/ls -ldq "$p" 2>&1 || :)
      case $lsout in *": No such file or directory") continue ;; esac
      echo "cannot read $p: $lsout" >&2
      exit 1
    fi
    if [ ! -d "$p" ]; then
      echo "$p is not a directory" >&2
      exit 1
    fi
    if ! acl=$(LC_ALL=C /bin/ls -ldeq "$p"); then
      echo "cannot read the access list of $p" >&2
      exit 1
    fi
    # The listing line, then entries " N: <who> [inherited] allow|deny <rights>"
    # numbered from 0 without gaps (ls skips an entry it cannot read but
    # still counts it). A "+" after the mode means an access list exists, but
    # "@" (extended attributes) takes its place when both apply, so the
    # "+ without entries" check cannot fire for such a directory.
    hdr=""
    n=0
    oldifs=$IFS
    IFS=$nl
    set -f
    for line in $acl; do
      if [ -z "$hdr" ]; then
        case $line in d[-r][-w][-xsS][-r][-w][-xsS][-r][-w][-xtT]*) hdr=$line; continue ;; esac
        echo "cannot parse the listing of $p: $line" >&2
        exit 1
      fi
      bad="cannot parse the access list of $p: $line"
      case $line in " "[0-9]*": "?*" "?*" "*) ;; *) echo "$bad" >&2; exit 1 ;; esac
      idx=${line%%:*}
      idx=${idx# }
      if [ "$idx" != "$n" ]; then echo "$bad (entry $n missing)" >&2; exit 1; fi
      n=$((n + 1))
      rest=${line#*: }
      rights=${rest##* }
      head=${rest% *}
      case $head in ?*" "?*) ;; *) echo "$bad" >&2; exit 1 ;; esac
      verb=${head##* }
      who=${head% *}
      who=${who% inherited}
      case $verb in allow | deny) ;; *) echo "$bad" >&2; exit 1 ;; esac
      w=0
      r=""
      if [ -n "$rights" ]; then r=$rights,; fi
      while [ -n "$r" ]; do
        t=${r%%,*}
        r=${r#*,}
        case $t in
          add_file | write | append | add_subdirectory | delete | delete_child | writeattr | writeextattr | writesecurity | chown) w=1 ;;
          read | list | execute | search | readattr | readextattr | readsecurity | synchronize | file_inherit | directory_inherit | limit_inherit | only_inherit) ;;
          *) echo "$bad" >&2; exit 1 ;;
        esac
      done
      if [ "$verb" = allow ] && [ "$w" = 1 ] && [ "$who" != "user:$me" ]; then
        echo "$p: its access list lets $who change it ($rights): remove that entry (chmod -a# $idx \"$p\"), then run this again" >&2
        exit 1
      fi
    done
    if [ -z "$hdr" ]; then
      echo "cannot parse the listing of $p" >&2
      exit 1
    fi
    sfx=${hdr#??????????}
    sfx=${sfx%"${sfx#?}"}
    if [ "$sfx" = "+" ] && [ "$n" = 0 ]; then
      echo "the access list of $p could not be read in full" >&2
      exit 1
    fi
    IFS=$oldifs
    set +f
  done
}
checkdirs

# gh 2.102.0 or newer (older versions match --signer-workflow as a prefix
# and --source-ref case-insensitively); refuse if the version is unreadable.
ghver=$(gh --version 2>/dev/null | sed -n "1s/^gh version \([0-9][0-9]*\)\.\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2 \3/p")
if [ -z "$ghver" ]; then
  echo "cannot read the version of gh (need gh 2.102.0 or newer, logged in to github.com)" >&2
  exit 1
fi
set -- $ghver
if [ "$1" -lt 2 ] || { [ "$1" -eq 2 ] && [ "$2" -lt 102 ]; }; then
  echo "gh $1.$2.$3 is too old: need gh 2.102.0 or newer (update gh, then run this again)" >&2
  exit 1
fi

# 1. Download into a new, empty directory. The directory is made absolute
#    (TMPDIR may be relative; cleanup runs after "cd /").
d=$(mktemp -d)
dir=$(cd "$d" && pwd -P)
cd "$dir"
gh release download v0.4.3 -R github.com/suzuki-shunsuke/ghtkn -p ghtkn_darwin_arm64.tar.gz

# 2. The file is the asset of the immutable release v0.4.3 (release attestation by GitHub).
gh release verify-asset v0.4.3 ghtkn_darwin_arm64.tar.gz -R github.com/suzuki-shunsuke/ghtkn

# 3. Build provenance: signer workflow and its commit, source tag and commit, GitHub-hosted runner.
gh attestation verify ghtkn_darwin_arm64.tar.gz --hostname github.com --repo suzuki-shunsuke/ghtkn \
  --signer-workflow suzuki-shunsuke/go-release-workflow/.github/workflows/release.yaml \
  --signer-digest e897cae161ab26b8c5471a4749e69432bb4be396 \
  --source-ref refs/tags/v0.4.3 \
  --source-digest 67bfedfcaf7ab647612ae5f5d1517947f9d2fb42 \
  --deny-self-hosted-runners

# 4. Pinned hashes of the archive and of the executable extracted from it.
echo "$archive_sha  ghtkn_darwin_arm64.tar.gz" | shasum -a 256 -c
mkdir x
tar -xzf ghtkn_darwin_arm64.tar.gz -C x ghtkn
echo "$exe_sha  x/ghtkn" | shasum -a 256 -c

# 5. Install to ~/.local/bin/ghtkn, mode 0755, by rename from a new staging
#    file in the same directory (mktemp creates it, so no existing file or
#    link is written through).
if [ -d "$HOME/.local/bin/ghtkn" ]; then
  echo "$HOME/.local/bin/ghtkn is a directory (or a link to one): remove it first" >&2
  exit 1
fi
mkdir -p "$HOME/.local/bin"
# The checks of step 0 again: a directory mkdir just created can carry
# entries it inherited from the directory above it.
checkdirs
chmod go-w "$HOME/.local" "$HOME/.local/bin"
new=$(mktemp "$HOME/.local/bin/.ghtkn.XXXXXXXX")
cat x/ghtkn > "$new"
chmod 0755 "$new"
echo "$exe_sha  $new" | shasum -a 256 -c
mv -f "$new" "$HOME/.local/bin/ghtkn"
new=""

# 6. Check the installed file, then (only then) run it.
echo "$exe_sha  $HOME/.local/bin/ghtkn" | shasum -a 256 -c
"$HOME/.local/bin/ghtkn" --version
echo "ghtkn 0.4.3 installed and verified"
'
```

Expected, in order: `✓ Verification succeeded! ghtkn_darwin_arm64.tar.gz is present in release v0.4.3`; the attestation check prints several lines on a terminal, starting with `Loaded digest sha256:…` and ending with a `✓ Verification succeeded!` block (nothing when its output is not a terminal); `ghtkn_darwin_arm64.tar.gz: OK`, `x/ghtkn: OK`, `…/.ghtkn.<random>: OK`, `…/ghtkn: OK`; `ghtkn version 0.4.3`, which may appear twice (stdout and stderr), possibly followed by an `INF` hint line; `ghtkn 0.4.3 installed and verified`. Without the last line the installation did not complete: read the error, and do not use `~/.local/bin/ghtkn` until the block runs through. A failure before the `mv` of step 5 leaves an existing `~/.local/bin/ghtkn` untouched.

On success, on failure and on Ctrl-C, the block removes its download directory and its staging file. One gap remains: a Ctrl-C in the instant between `mktemp` creating a directory or file and the assignment of its name can leave an empty temporary directory (under `$TMPDIR` or `/tmp`) or an empty 0600 file `~/.local/bin/.ghtkn.XXXXXXXX` (eight random characters). Neither is used by anything; remove them by hand (`rm -f ~/.local/bin/.ghtkn.????????`; the directory with `rmdir`). The download directory is made absolute with `pwd -P` after `mktemp -d` (which is its own assignment, so a failing `mktemp` stops the block before `dir` is set and the cleanup removes nothing), because `mktemp` honours a relative `$TMPDIR` and the cleanup runs after `cd /`; `mktemp -d` itself would not help (`/usr/bin/mktemp` honours `$TMPDIR` too).

Step 5 removes group and other write permission from `~/.local` and `~/.local/bin`, also when they exist already: `sandbox-gh-token`, installed in the same directory, refuses `register` when a parent directory of its binary is writable by others (SPEC S-6). A symlinked or access-list-writable `~/.local` or `~/.local/bin` is refused before the download (step 0) and again after `mkdir -p` (see [Your install directories](#your-install-directories)). A running `ghtkn agent` keeps the old file open until it is restarted.

### Your install directories

The ghtkn block checks `~/.local` and `~/.local/bin` before it downloads anything, and again right after `mkdir -p` (a directory it just created can carry access-list entries inherited from the directory above it). Each check refuses, with a message naming the directory, and the block stops before it installs anything (an earlier installation stays as it was), when either directory:

- is a symlink (also a dangling one): `mkdir -p` and `chmod go-w` would act on the link's target, and the files would land in whatever directory the link points to, whose own parents and access list the block does not check. Replace the link with a real directory.
- exists but is not a directory, or cannot be read (for example its access list denies you `readsecurity`).
- has an access-list entry that **allows** anyone other than you (another user, a group, `everyone`, or a principal shown as a bare UUID) any write-like right: `add_file` (`write`), `add_subdirectory` (`append`), `delete`, `delete_child`, `writeattr`, `writeextattr`, `writesecurity` or `chown`, the same set `register` treats as write-like. The block refuses by the right alone, conservatively: most of these let that principal add, replace or remove files in the directory or change its access list, and some (`writeattr`, or an entry marked `only_inherit`, which applies only to new files and directories inside) do less, but are refused all the same. `deny` entries pass (also one without rights), and so does an `allow` entry for your own user alone. The message names the entry and its number; remove it with `chmod -a# <number> <directory>` (numbers shift after each removal: run the block again to see the next one).
- has an access list whose `/bin/ls -lde` output the block cannot parse (an unexpected listing line, an unknown right, a gap in the entry numbers, which `ls` leaves when it cannot read an entry, or a `+` after the mode with no entry shown). `ls` does not report every failure to read an access list, so this check relies on what `ls` shows; `register` reads the access list of its own binary's parent directories natively and refuses one it cannot read.

To see the access list yourself: `ls -lde ~/.local ~/.local/bin` (each entry is one line such as ` 0: group:everyone deny delete`). `register` is stricter about its own binary's parent directories: it refuses any `allow` entry with a write-like right, also one for your own user, so remove such entries from `~/.local` and `~/.local/bin` too. The source install block above does not run these checks; run the ghtkn block (or `ls -lde`) to see them.

Once `sandbox-gh-token` is installed, `sandbox-gh-token doctor --domain <domain>` checks the installed ghtkn's version and SHA-256 again.

## Configuration

One file per domain: `~/.config/sandbox-gh-token/<domain>.yaml`, mode 0600, owned by you, in directories nobody else can write (SPEC § 9.1, S-6). Start from [config.example.yaml](../config.example.yaml) in this repository. Where several people share a domain, the account's owners can keep a filled-in template (client ID, installation ID, account ID, allow-list, vault references; nothing secret) as an item in the domain's vault; each person's file then differs only in `user_id` and, if used, `keychain_password_ref` (SPEC § 9.1).

The keys:

- `domain`: the domain name (`^[a-z][a-z0-9-]{0,30}$`, not `owner`); the file name must equal it.
- `roles`: `[interactive]` on a Mac (the configuration accepts the `jobs` role, but this version does not serve installation-kind registration).
- `secret_source`: `type: 1password` and `account:` the 1Password account that holds the vault (its sign-in address).
- `keychain_password_ref` (optional): where the domain's keychain-file password is read with `op`. Without it, `setup` asks you for a new password (typed twice at the prompt of macOS's `security`), and `unlock` asks for it again. With it, it must point to an item only you can read, not to a shared vault.
- `accounts`: one entry per account boundary: `login` (the GitHub organization or user that owns the repositories) and `id` (its numeric ID: `gh api users/<login> --jq .id`), and an `interactive` block:
  - `ghtkn_app`: a label for the App in ghtkn's configuration (letters, digits, `.`, `_`, `-`);
  - `client_id`, `installation_id`: from the App's settings;
  - `client_secret_ref`: the vault reference of the App's client secret;
  - `user_id`: your own numeric GitHub user ID (`gh api --hostname github.com user --jq .id`); `auth` checks the authorized user against it;
  - `allow`: the repositories that may be bound, each with the highest profile (`read`, `push` or `pr`), for example `{ example-org/backend: pr, example-org/docs: read }`. Repositories must be private and in the App's installation.

**Vault references** have the form `op://<vault>/<item>/<field>` or `op://<vault>/<item>/<section>/<field>`; each segment uses only ASCII letters, digits, space, `-`, `_` and `.` (use 1Password's IDs where a name has other characters). Prefer a field ID to a localized field label.

Unknown keys, missing required keys, a repository whose owner is not its account's `login`, or a file or directory above it that you do not own or that others can write are refused with exit 2 and a message naming the rule. The configuration is checked before any credential is read.

To create the file without overwriting anything, run this block from your checkout of this repository; set `domain=` first, and `src=` to the shared template's file if you saved one instead of using `config.example.yaml`. It creates the directory (0700) and copies `src` into a new file (0600). It never overwrites anything at the file's name: it writes a new staging file and links it to the name with `/bin/link`, which refuses if anything exists at the name (a file, a symlink, a directory or a symlink to one), and it reports success only if the name is then that very file (a directory created at the name in the same instant would get the link inside it instead; the block then says so and stops). The block removes its staging file on success, failure and Ctrl-C. A Ctrl-C in the instant between `mktemp` creating the staging file and the assignment of its name can leave an empty 0600 file `~/.config/sandbox-gh-token/.<domain>.yaml.XXXXXXXX` (eight random characters); nothing uses it: remove it by hand.

```sh
/bin/sh -euc '
domain=work
src=config.example.yaml
umask 077
if [ ! -s "$src" ]; then
  echo "$src is missing or empty" >&2
  exit 1
fi
id=$(gh api --hostname github.com user --jq .id)
case $id in
  "" | *[!0-9]*) echo "cannot read your GitHub user ID with gh" >&2; exit 1 ;;
esac
mkdir -p "$HOME/.config/sandbox-gh-token"
chmod go-w "$HOME/.config"
chmod 0700 "$HOME/.config/sandbox-gh-token"
f="$HOME/.config/sandbox-gh-token/$domain.yaml"
new=""
trap "rm -f \"\$new\"" EXIT
new=$(mktemp "$HOME/.config/sandbox-gh-token/.$domain.yaml.XXXXXXXX")
cat "$src" > "$new"
chmod 0600 "$new"
# link(2), not ln: ln would put the link inside a directory of that name.
if ! /bin/link "$new" "$f"; then
  echo "$f exists already (or a link of that name): edit it instead" >&2
  exit 1
fi
# A directory appearing at the name meanwhile would receive the link
# instead: success only if the name is now this very file.
if [ -L "$f" ] || ! [ "$f" -ef "$new" ]; then
  echo "$f changed while it was written: check it, then run this again" >&2
  exit 1
fi
echo "written: $f"
echo "your numeric GitHub user ID (for user_id): $id"
'
```

Then open the file in an editor: set `domain:` to the name you chose, `user_id:` to the number the block printed, and (starting from `config.example.yaml`) replace every other placeholder with your App's and account's values; starting from a shared template, change nothing but `user_id` (and `keychain_password_ref`, if you use one). Run `setup` only after that.

## First run: setup, agent, unlock, auth, doctor

Once, in this order (`--account` is the `login` of the account boundary):

```sh
~/.local/bin/sandbox-gh-token setup --domain work
~/.local/bin/sandbox-gh-token agent start --domain work
~/.local/bin/sandbox-gh-token unlock --domain work
~/.local/bin/sandbox-gh-token auth --domain work --account example-org
~/.local/bin/sandbox-gh-token doctor --domain work
```

- `setup` creates the domain's state directory and its keychain file, imports the App's client secret with `op` (1Password may ask you to approve the access; the secret is never printed) and writes the domain's ghtkn configuration. It ends with `setup of domain work is complete`.
- `agent start` starts the domain's ghtkn agent (it reports it as running and locked).
- `unlock` unlocks the keychain file and the ghtkn agent. The first time it asks you to choose the agent's passphrase (typed twice); keep it in your password manager, you need it after every login.
- `auth` runs GitHub's device flow for the App: open the URL it shows, enter the code, authorize the App as yourself. It then checks that the authorized user is the `user_id` of your configuration (`auth ok: user <id> is authorized for account example-org …`). Needed once per App while the authorization is in use.
- `doctor` checks the configuration, that `sbx` has no global `github` secret, that the agent runs and is unlocked, that the keychain file is unlocked and not in your keychain search list, that the App is reachable as you, that no public repository is in the App's installation, that no sandbox mounts the tool's files (SPEC S-6), and ghtkn 0.4.3 with the executable's SHA-256 from the ghtkn table above; an `sbx` version other than v0.57.0 is noted as information. Findings end with exit 1; `no findings` is the goal.

## After each login or agent restart

The ghtkn agent does not start by itself yet (a launchd agent is on the backlog). After a login the agent is not running and the keychain file is locked; after an agent restart the agent is locked (the keychain file may still be unlocked: `unlock` then says so). After each login, and after the agent was stopped or restarted:

```sh
~/.local/bin/sandbox-gh-token agent start --domain work
~/.local/bin/sandbox-gh-token unlock --domain work
```

Until then no new token can be minted: the `sbx` daemon's call to `sandbox-gh-token token` fails with exit 4 (a token `sbx` already holds can still be used until it expires, SPEC A6). Its message says what to do: `agent start` and then `unlock` when the agent is not running, `unlock` when the keychain file or the agent is locked.

`auth` is needed again when the tool says so: exit 5, for example when no usable authorization is stored (never authorized, or dropped after 30 days without use, SPEC A15); the message also names a pending `auth` and refresh disabled in the agent. Exit 5 also comes when GitHub rejects the access token ghtkn hands out. One case looks different: when ghtkn 0.4.3's agent fails to refresh with a stored refresh token that GitHub has revoked or rejected, it reports this like a GitHub outage, so the tool exits 7 with the message ``ghtkn could not refresh the parent token (GitHub unavailable, or the authorization was revoked): retry later, and run `auth` for this account if it persists`` on every attempt (SPEC § 8.3, F11). If that message persists while GitHub is reachable, run `auth`; other exit-7 messages (GitHub unavailable, an inconclusive verification) need no `auth`.

## Rules for sandboxes

- **Never mount the tool's files into a sandbox** (SPEC S-6): not `~/.local` or `~/.config`, nor a directory above them (such as your home directory), nor `~/.local/bin/sandbox-gh-token`, `~/.local/bin/ghtkn` or the configuration file itself; and nothing at, above or inside `~/Library/Application Support/sandbox-gh-token/` (so not `~/Library` either). A sandbox that could write the binary, ghtkn or the configuration could take over every other sandbox's credentials; the state directory holds the keychain files and ghtkn's encrypted chains. `register` and `doctor` check the mounts they can see, but only you and the sandbox tool decide what gets mounted.
- **Every new binding uses a sandbox name never used before on this Mac**, also when you register a sandbox that already exists, and a removed sandbox is never recreated under its old name (SPEC § 6.3, F16: `sbx` can fail to hand the credential to a sandbox recreated under a used name). `sandbox-gh-token status --sandbox <name>` tells only whether a binding holds a name now, not whether the name was ever used. The sandbox tool supplies fresh names; when you create a binding by hand, pick a name never used before. The one exception: a retry or resume of the identical `register` (same sandbox, same repositories, kind and profile) by the binding that holds the name keeps that name (SPEC § 6.3).
- Allow `github.com` and `api.github.com` for a sandbox only after `register` succeeded (exit 0), and remove a sandbox only after `close` succeeded (SPEC § 6.3). The [caller contract](caller-contract.md) has the full order.

## Where things live

| What | Where |
|---|---|
| The binary | `~/.local/bin/sandbox-gh-token` (0755) |
| ghtkn | `~/.local/bin/ghtkn` (0755) |
| Configuration | `~/.config/sandbox-gh-token/<domain>.yaml` (0600) |
| State directory of the domain (locks, log, ghtkn agent files) | `~/Library/Application Support/sandbox-gh-token/<domain>/` (0700) |
| Keychain file of the domain (client secret, token ledger) | `~/Library/Application Support/sandbox-gh-token/<domain>/sandbox-gh-token-<domain>.keychain-db`: not the login keychain, not in the keychain search list, never under `~/Library/Keychains` (SPEC § 9.2) |
| Binding records of all domains | `~/Library/Application Support/sandbox-gh-token/owner/` (0700) |

`doctor --domain <domain>` checks ghtkn's pin (0.4.3, by version and executable hash) and notes an `sbx` version other than v0.57.0, the last one whose output shapes were recorded. Run it after upgrading any of the three.
