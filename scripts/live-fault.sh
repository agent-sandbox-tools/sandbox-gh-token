#!/bin/bash
# live-fault.sh: run one command against a faults build of sandbox-gh-token
# installed at the helper path, then put the release binary back. It serves
# the live acceptance item "register interrupted after each stage, resumed by
# a retry, and separately reaped" (docs/SPEC.md § 13) against the real sbx and
# GitHub. Run no other register, close or reap while the faults build is
# installed (until the script prints "restored"); token calls of other
# bindings reach no fault point.
#
# Usage:
#   LIVE_FAULT_RELEASE_SHA256=<recorded SHA-256 of the release build> \
#   LIVE_FAULT_FAULTS_BIN=<path of a -tags testhooks build> \
#   scripts/live-fault.sh <fault point> -- <command> [args...]
#
# Environment:
#   LIVE_FAULT_RELEASE_SHA256  required: the SHA-256 (64 lowercase hex) of the
#                              release build, taken from the build or its
#                              recorded hash (not from what is installed now):
#                              it must be installed now and again afterwards.
#   LIVE_FAULT_FAULTS_BIN      required: the faults build, for example
#                                d=$(mktemp -d) && CGO_ENABLED=1 go build -trimpath \
#                                  -tags testhooks -o "$d/sandbox-gh-token" ./cmd/sandbox-gh-token
#   LIVE_FAULT_HELPER          the helper path; default <home>/.local/bin/sandbox-gh-token
#                              with <home> from the user database (as the tool
#                              computes it, SPEC S-6), never from $HOME. Tests
#                              point it at a temporary directory.
#   LIVE_FAULT_TEST_LAUNCH_PAUSE  tests only, honoured only together with
#                              LIVE_FAULT_HELPER: a file created right after the
#                              command is started and before its PID is
#                              recorded, followed by a 1 s pause there.
#
# Fault points (exactly one): {before-rename,after-rename,after-commit}:<stage>
# with <stage> one of reserved pinned attached active closing closed, and
# register:after-first-token, register:after-secret-set,
# close:after-ledger-cleanup.
#
# Names next to the helper <dir>/<base> (all in the same directory, so every
# move is a rename(2) within one directory):
#   <dir>/.<base>.live-fault          lock directory (mkdir), empty
#   <dir>/.<base>.live-fault.release  the release binary, kept as a hard link
#   <dir>/.<base>.live-fault.faults.XXXXXX  the faults build, staged (mktemp:
#   <dir>/.<base>.live-fault.hooks.XXXXXX   the hooks file, staged   a new file)
#
# What it does, in this order:
#   1. Refuses (exit 64, nothing changed) unless: the fault point is known; a
#      command follows "--"; the helper path is a regular file (not a symlink)
#      in a directory given by its physical path; none of the names above
#      exists (a previous run's leftover; the message says how to restore by
#      hand); no hooks file <helper>.testhooks.json exists; the helper's
#      SHA-256 equals LIVE_FAULT_RELEASE_SHA256 (`version` prints the same
#      "dev dev" for both builds, so only the hash tells the release build
#      apart); the faults build is a regular file with a different SHA-256.
#   2. Takes the lock (mkdir; it also stops a concurrent run).
#   3. Keeps the release binary as a hard link .release (the helper path never
#      goes missing) and checks the link's SHA-256.
#   4. Copies the faults build to a new .faults.XXXXXX file (mktemp; the live
#      binary is never written to) and checks its SHA-256.
#   5. Writes the hooks file {"faults":["<point>"]} (nothing else: no
#      override, the live run uses production paths) to a new .hooks.XXXXXX
#      file, publishes it as <helper>.testhooks.json with ln (atomic, and it
#      never replaces a name: a hooks file that appeared from elsewhere is
#      left alone and reported, 70) and removes the staged name. The hooks
#      file is in place before the faults build is.
#   6. Renames the staged faults build over the helper path.
#   7. Runs the command (stdin kept) and waits for it.
#   8. Restores, on every exit path: renames .release back over the helper
#      path (only rename, never a copy), then removes the hooks file, checks
#      that the helper's SHA-256 equals the release hash and no hooks file is
#      left, and only then removes the staged files and the lock. On a
#      terminating signal it sends the command SIGTERM, restores at once (a
#      hung command cannot delay the restore), waits for the command, checks
#      again and then releases the lock (so no other run can install while
#      the command still runs). Diagnostics are written only after the
#      restore, so a blocked stderr cannot hold it up. Signals that arrive
#      while the lock is taken, a file is linked or created, or the command
#      is started are held and handled right after.
#
# Signals: HUP INT QUIT TRAP ABRT ALRM TERM XCPU XFSZ VTALRM PROF USR1 USR2
# are trapped and handled as above (exit 128 + the signal number: 129 HUP,
# 130 INT, 131 QUIT, 143 TERM, ...). The hardware-fault signals ILL FPE BUS
# SEGV SYS EMT are left to bash (a trap on a real fault would spin): bash
# runs the EXIT trap for them, which also ends the command, restores, waits
# and only then releases the lock; the status is bash's (128 + the number).
# SIGPIPE is ignored (see say). SIGKILL cannot be trapped: the next run
# refuses because of the leftovers and prints the commands that restore by
# hand (they work in zsh and bash and check before each step).
#
# Exit status:
#   the command's exit status   restore succeeded (137: the fault fired)
#   64                          refused before anything was changed
#   65                          installing failed; the release binary is restored
#   70                          the restore failed or could not be verified, or
#                               a file this run did not make appeared at one of
#                               its names (left alone): the message names the
#                               helper path and the kept release binary; nothing
#                               is deleted and the lock stays (the next run
#                               refuses)
#   128 + n                     ended by signal n (see Signals); restored
#
# Output: only paths, the fault point, 8-hex SHA-256 prefixes and exit
# statuses, on stderr. The command's own output passes through unchanged.
#
# Shell: bash (also /bin/bash 3.2 on macOS), set -eu -o pipefail.

set -eu -o pipefail

prog=live-fault
EX_REFUSED=64
EX_INSTALL=65
EX_RESTORE=70

# A diagnostic that cannot be written (stderr closed, its pipe gone) is lost,
# never fatal: SIGPIPE is ignored here (and reset for the command) and say
# never fails, so no write can end the script before it restores.
trap '' PIPE
# The external printf, where there is one: bash 3.2's builtin keeps a failed
# write in its buffer and later spills it onto stdout.
if [ -x /usr/bin/printf ]; then
	say() { /usr/bin/printf '%s: %s\n' "$prog" "$*" >&2 2>/dev/null || true; }
else
	say() { printf '%s: %s\n' "$prog" "$*" >&2 || true; }
fi

# The terminating signals this script traps (see Signals above), those this
# system knows. Without a trap bash ends on some of them without the EXIT trap
# (bash 3.2 on SIGQUIT, every bash on SIGPROF) and on the others without
# ending the command first.
sigs=
for s in HUP INT QUIT TRAP ABRT ALRM TERM XCPU XFSZ VTALRM PROF USR1 USR2; do
	if kill -l "$s" >/dev/null 2>&1; then
		sigs="$sigs $s"
	fi
done

refuse() {
	say "refused: $*"
	exit "$EX_REFUSED"
}

sha256_of() {
	local out
	if command -v shasum >/dev/null 2>&1; then
		out=$(shasum -a 256 -- "$1" | awk '{print $1}') || return 1
	else
		out=$(sha256sum -- "$1" | awk '{print $1}') || return 1
	fi
	case $out in
	*[!0-9a-f]* | "") return 1 ;;
	esac
	[ "${#out}" -eq 64 ] || return 1
	printf '%s\n' "$out"
}

fp() { printf '%s' "$1" | cut -c1-8; }

exists() { [ -e "$1" ] || [ -L "$1" ]; }

valid_point() {
	case $1 in
	before-rename:* | after-rename:* | after-commit:*)
		case ${1#*:} in
		reserved | pinned | attached | active | closing | closed) return 0 ;;
		esac
		return 1
		;;
	register:after-first-token | register:after-secret-set | close:after-ledger-cleanup) return 0 ;;
	esac
	return 1
}

# ---- arguments and preconditions (nothing is changed before the lock) ----

[ "$#" -ge 3 ] || refuse "usage: $prog <fault point> -- <command> [args...]"
point=$1
shift
[ "$1" = "--" ] || refuse "usage: $prog <fault point> -- <command> [args...]"
shift
valid_point "$point" || refuse "unknown fault point: $point"

release_sha=${LIVE_FAULT_RELEASE_SHA256:-}
case $release_sha in
*[!0-9a-f]* | "") refuse "LIVE_FAULT_RELEASE_SHA256 must be 64 lowercase hex digits" ;;
esac
[ "${#release_sha}" -eq 64 ] || refuse "LIVE_FAULT_RELEASE_SHA256 must be 64 lowercase hex digits"

faults_src=${LIVE_FAULT_FAULTS_BIN:-}
[ -n "$faults_src" ] || refuse "LIVE_FAULT_FAULTS_BIN is not set"

if [ -n "${LIVE_FAULT_HELPER:-}" ]; then
	helper=$LIVE_FAULT_HELPER
else
	# The tool takes the home directory from the user database
	# (os/user.Current, getpwuid of the real user ID), never from $HOME.
	home=$(/usr/bin/perl -e 'my @p = getpwuid($<); print $p[7] if @p') || home=
	case $home in
	/*) ;;
	*) refuse "cannot read the home directory from the user database" ;;
	esac
	helper=$home/.local/bin/sandbox-gh-token
fi
case $helper in
/*) ;;
*) refuse "the helper path is not absolute: $helper" ;;
esac
case $helper in
*[!A-Za-z0-9._/-]*) refuse "the helper path is outside the helper grammar ^/[A-Za-z0-9._/-]+\$: $helper" ;;
esac

dir=${helper%/*}
[ -n "$dir" ] || dir=/
base=${helper##*/}
[ -n "$base" ] || refuse "the helper path names a directory: $helper"
# The testhooks build reads <executable, symlinks resolved>.testhooks.json, and
# register refuses an executable whose resolved path is not the helper path: so
# the directory must be given by its physical path and the helper must not be
# a symlink.
phys=$(cd -P -- "$dir" 2>/dev/null && pwd -P) || refuse "the helper directory does not exist: $dir"
[ "$phys" = "$dir" ] || refuse "the helper directory is not a physical path (resolves to $phys): $dir"
hooks=$helper.testhooks.json
lock=$dir/.$base.live-fault
stash=$lock.release
staged_faults= # made by mktemp at install
staged_hooks=

[ ! -L "$helper" ] || refuse "the helper path is a symlink: $helper"
[ -f "$helper" ] || refuse "the helper path is not a regular file: $helper"

launch_pause=
if [ -n "${LIVE_FAULT_HELPER:-}" ]; then
	launch_pause=${LIVE_FAULT_TEST_LAUNCH_PAUSE:-}
fi

# recovery_help prints the commands that restore by hand. They name the exact
# files found now (no glob: zsh, macOS's default shell, fails on a glob that
# matches nothing) and work in zsh and bash; each line checks before it
# changes anything and fails when its check fails. The paths need no quoting
# (the helper grammar has no blank and no glob or quoting character).
recovery_help() {
	local f found_lock=0 found_stash=0 foreign_hooks=0 gone= hash_cmd base_re pat
	for f in "$lock" "$lock".*; do
		exists "$f" || continue
		case $f in
		"$lock") found_lock=1 ;;
		"$stash") found_stash=1 ;;
		*) gone="$gone $f" ;; # staged files
		esac
	done
	# hooks_ours is not yet defined when a previous run's leftover is refused:
	# then the hooks file is that run's. A hooks file this run found and did
	# not create is never offered for removal.
	if exists "$hooks"; then
		if [ "${hooks_ours:-1}" = 1 ]; then
			gone=" $hooks$gone"
		else
			foreign_hooks=1
		fi
	fi
	if command -v shasum >/dev/null 2>&1; then hash_cmd="shasum -a 256"; else hash_cmd=sha256sum; fi
	base_re=$(printf '%s' "$base" | sed 's/\./\\./g')
	pat="\\.$base_re\\.live-fault|$base_re\\.testhooks\\.json|$base_re (register|close|reap)"
	say "restore by hand: run the lines marked \$ in order, in zsh or bash, each only after the one before succeeded (a line whose check fails changes nothing and fails), with the recorded release hash exported first: export LIVE_FAULT_RELEASE_SHA256=<recorded release hash>"
	say "  the command under test, every live-fault.sh run and their file commands have ended; pgrep finds them by their command line (no PID of an earlier run is kept), lists what still runs and fails while anything does:"
	say "  \$ if pgrep -fl -- '$pat'; then echo 'still running: wait until it has ended'; false; fi"
	if [ "$found_stash" = 1 ]; then
		say "  the kept release binary has the release hash: rename it back over the helper path or, when it is the helper's own file (the faults build was never installed), remove the extra link:"
		say "  \$ [ \"\$($hash_cmd < $stash | cut -c1-64)\" = \"\${LIVE_FAULT_RELEASE_SHA256:?}\" ] && if [ $helper -ef $stash ]; then rm -f -- $stash; else mv -f -- $stash $helper; fi"
	fi
	if [ "$foreign_hooks" = 1 ]; then
		say "  a hooks file not created by this run was found at $hooks: the owner must check it and remove it by hand if it is not needed; no step here deletes it (the lines below that need it gone fail while it is there)"
	fi
	if [ -n "$gone" ]; then
		say "  remove the staged files found now:"
		say "  \$ rm -f --$gone"
	fi
	if [ "$found_lock" = 1 ]; then
		say "  the helper has the release hash and neither the hooks file nor the kept link is left; only then remove the lock:"
		say "  \$ [ \"\$($hash_cmd < $helper | cut -c1-64)\" = \"\${LIVE_FAULT_RELEASE_SHA256:?}\" ] && [ ! -e $hooks ] && [ ! -e $stash ] && rmdir -- $lock"
	else
		say "  the helper has the release hash and neither the hooks file nor the kept link is left:"
		say "  \$ [ \"\$($hash_cmd < $helper | cut -c1-64)\" = \"\${LIVE_FAULT_RELEASE_SHA256:?}\" ] && [ ! -e $hooks ] && [ ! -e $stash ]"
	fi
}
for f in "$lock" "$lock".*; do # the lock, the kept release link, staged files
	if exists "$f"; then
		say "refused: a leftover of a previous run, or the lock of a run still running, exists: $f"
		recovery_help
		exit "$EX_REFUSED"
	fi
done
! exists "$hooks" || refuse "a hooks file exists: $hooks"

installed_sha=$(sha256_of "$helper") || refuse "cannot hash the helper: $helper"
[ "$installed_sha" = "$release_sha" ] ||
	refuse "the installed helper is not the release build (SHA-256 $(fp "$installed_sha"), expected $(fp "$release_sha")): $helper"

[ ! -L "$faults_src" ] && [ -f "$faults_src" ] || refuse "the faults build is not a regular file: $faults_src"
faults_sha=$(sha256_of "$faults_src") || refuse "cannot hash the faults build: $faults_src"
[ "$faults_sha" != "$release_sha" ] || refuse "the faults build has the release build's SHA-256: $faults_src"

# ---- restore (idempotent; runs on every exit path once the lock is ours) ----

owned=0      # 1 once mkdir "$lock" succeeded: only then is anything ours to restore
hooks_ours=0 # 1 once this run's link of its hooks file to $hooks succeeded
stash_ours=0 # 1 once this run's link of the release binary to $stash succeeded
swapped=0    # 1 from just before this run renames the faults build over the helper
staged=      # the staged files this run created (removed at unlock)
files_ok=1   # 0 once a restore step failed or could not be verified (sticky)
unlocked=0   # 1 once the lock was released
finished=0   # 1 once a trap handler ran restore_files and unlock
child=       # PID of the command while it runs
cmd_status=  # the command's exit status once it ended on its own
fail_msg=    # why installing failed, reported after the restore
pending=     # a signal held while a step must not be split

# Every message from here on is written only after the files are restored
# (or, for a failure, after files_ok is set): a blocked stderr must not hold
# up the restore while the faults build is installed.
restore_msgs= # queued by restore_failed, printed by flush_restore_msgs
restore_failed() {
	files_ok=0
	restore_msgs="${restore_msgs}RESTORE FAILED: $*
  helper path: $helper; release binary: $stash if it exists, else at the helper path
"
}
flush_restore_msgs() {
	local rest=$restore_msgs line nl='
'
	restore_msgs=
	while [ -n "$rest" ]; do
		line=${rest%%"$nl"*}
		rest=${rest#"$line"}
		rest=${rest#"$nl"}
		say "$line"
	done
}

# check_restored verifies the end state: release hash at the helper path, no
# hooks file, no kept release link.
check_restored() {
	local now
	now=$(sha256_of "$helper") || now=
	if [ "$now" != "$release_sha" ]; then
		restore_failed "the helper's SHA-256 is $(fp "${now:-unreadable}"), not the release build's $(fp "$release_sha")"
	fi
	if exists "$hooks"; then
		if [ "$hooks_ours" = 1 ]; then
			restore_failed "the hooks file is still present: $hooks"
		else
			restore_failed "a hooks file this run did not write is present (left alone): $hooks"
		fi
	fi
	if exists "$stash"; then
		if [ "$stash_ours" = 1 ]; then
			restore_failed "the kept release link is still present: $stash"
		else
			restore_failed "a $stash this run did not make is present (left alone)"
		fi
	fi
}

# restore_files puts the release binary back, then removes the hooks file
# (the release binary is restored by rename and the hooks file
# removed; so the faults build is never at the helper path without it).
restore_files() {
	[ "$owned" = 1 ] || return 0
	set +e
	if [ "$stash_ours" = 1 ] && exists "$stash"; then
		if [ "$helper" -ef "$stash" ]; then
			# The faults build was never renamed over the helper: drop the
			# extra link only (the helper path holds the same release file).
			rm -f -- "$stash" || restore_failed "cannot remove the extra link $stash"
		elif [ "$swapped" = 0 ]; then
			# Not the helper's file and the helper was never replaced: the
			# link was not made by this run. Leave both alone.
			restore_failed "$stash is not the release file this run kept (left alone); the helper was not replaced"
		elif ! mv -f -- "$stash" "$helper"; then
			restore_failed "could not rename $stash to $helper"
		fi
	fi
	if [ "$hooks_ours" = 1 ]; then
		rm -f -- "$hooks" || restore_failed "cannot remove the hooks file $hooks"
	fi
	check_restored
	set -e
}

# unlock removes the staged files and the lock, only after a verified restore.
unlock() {
	[ "$owned" = 1 ] && [ "$unlocked" = 0 ] || return 0
	set +e
	[ "$files_ok" = 0 ] || check_restored
	flush_restore_msgs
	if [ "$files_ok" = 1 ]; then
		local f
		for f in $staged; do # unquoted: paths match the helper grammar (no blank, no glob character)
			rm -f -- "$f"
		done
		local left=
		for f in "$lock".*; do
			! exists "$f" || left="$left $f"
		done
		if [ -n "$left" ] || ! rmdir -- "$lock" 2>/dev/null; then
			restore_failed "cannot remove the lock $lock or a file next to it:${left:- (none)} (the next run refuses until they are gone)"
			flush_restore_msgs
			recovery_help
		else
			unlocked=1
			say "restored: $helper has the release build's SHA-256 $(fp "$release_sha"); no hooks file"
		fi
	else
		say "nothing is deleted while the restore is unverified; the lock $lock stays"
		recovery_help
	fi
	set -e
}

# end_command sends the command SIGTERM, restores at once, then waits for the
# command and reports; the lock is released only afterwards (unlock).
end_command() {
	if [ -n "$child" ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
	restore_files
	flush_restore_msgs
	[ -z "$1" ] || say "$1"
	[ -z "$fail_msg" ] || say "$fail_msg"
	if [ -n "$child" ]; then
		set +e
		wait "$child" 2>/dev/null
		cmd_status=$?
		set -e
	fi
	[ -z "$cmd_status" ] || say "command exited $cmd_status"
	unlock
}

# on_exit runs on every exit. A signal bash handles itself (ILL FPE BUS SEGV
# SYS EMT) ends the script through here while the command may still run.
on_exit() {
	local st=$?
	trap '' $sigs
	if [ "$finished" = 0 ]; then
		finished=1
		end_command ""
	fi
	[ "$files_ok" = 1 ] || exit "$EX_RESTORE"
	exit "$st"
}

on_signal() {
	local sig=$1 code
	trap '' $sigs
	code=$((128 + $(kill -l "$sig")))
	finished=1
	end_command "caught SIG$sig"
	[ "$files_ok" = 1 ] || exit "$EX_RESTORE"
	exit "$code"
}

# hold_signals and arm_signals bracket a step that must not be split by a
# signal (taking the lock and recording owned; linking a file and recording
# that it is ours; creating a staging file and recording its name; starting
# the command and recording its PID): a signal in between is held and handled
# after it. The step's own command runs shielded (it ignores these signals, so
# a Ctrl-C to the process group cannot end it after it acted).
hold_signals() {
	local s
	for s in $sigs; do
		trap "pending=\${pending:-$s}" "$s"
	done
}
arm_signals() {
	local s
	for s in $sigs; do
		trap "on_signal $s" "$s"
	done
	if [ -n "$pending" ]; then
		on_signal "$pending"
	fi
}

install_failed() {
	fail_msg="install failed: $*"
	exit "$EX_INSTALL"
}

trap on_exit EXIT

# ---- install ----

# Before anything is changed: a blocked stderr can stall only this.
say "installing the faults build (SHA-256 $(fp "$faults_sha")) at $helper with fault point $point"

umask 077
hold_signals
# mkdir is shielded: killed after creating the lock but before reporting it,
# it would leave a lock this run does not know is its own.
(trap '' $sigs && exec mkdir -- "$lock") || refuse "cannot create the lock (a concurrent run?): $lock"
owned=1
arm_signals

# Re-check under the lock: nothing appeared between the checks and mkdir.
for f in "$lock".* "$hooks"; do
	! exists "$f" || install_failed "$f appeared before the lock was taken"
done

# stash_ours is set only for a link this run made (ln never replaces an
# existing name).
hold_signals
if (trap '' $sigs && exec ln -- "$helper" "$stash"); then
	stash_ours=1
fi
arm_signals
[ "$stash_ours" = 1 ] || install_failed "cannot link the release binary to $stash"
[ "$helper" -ef "$stash" ] || install_failed "the link $stash is not the helper's file"
kept_sha=$(sha256_of "$stash") || install_failed "cannot hash $stash"
[ "$kept_sha" = "$release_sha" ] || install_failed "the kept release binary's SHA-256 is $(fp "$kept_sha"), not $(fp "$release_sha")"

# Staged files are new files from mktemp (exclusive create, unique name), so
# the copy never writes into an existing file, and only they are removed.
hold_signals
staged_faults=$(trap '' $sigs && exec mktemp "$lock.faults.XXXXXX") || staged_faults=
[ -z "$staged_faults" ] || staged="$staged $staged_faults"
arm_signals
[ -n "$staged_faults" ] || install_failed "cannot create a staging file $lock.faults.XXXXXX"
cp -- "$faults_src" "$staged_faults" || install_failed "cannot copy the faults build to $staged_faults"
chmod 0755 "$staged_faults" || install_failed "cannot make $staged_faults executable"
copied_sha=$(sha256_of "$staged_faults") || install_failed "cannot hash $staged_faults"
[ "$copied_sha" = "$faults_sha" ] || install_failed "the copied faults build's SHA-256 differs from $faults_src"

hold_signals
staged_hooks=$(trap '' $sigs && exec mktemp "$lock.hooks.XXXXXX") || staged_hooks=
[ -z "$staged_hooks" ] || staged="$staged $staged_hooks"
arm_signals
[ -n "$staged_hooks" ] || install_failed "cannot create a staging file $lock.hooks.XXXXXX"
printf '{"faults":["%s"]}\n' "$point" >"$staged_hooks" || install_failed "cannot write $staged_hooks"
# The hooks file first, published with ln: it never replaces a hooks file
# that appeared from elsewhere (that one is left alone and reported, 70).
hold_signals
if (trap '' $sigs && exec ln -- "$staged_hooks" "$hooks"); then
	hooks_ours=1
fi
arm_signals
[ "$hooks_ours" = 1 ] || install_failed "cannot link $staged_hooks to $hooks"
rm -f -- "$staged_hooks" || true # else removed at unlock
swapped=1
mv -f -- "$staged_faults" "$helper" || install_failed "cannot rename $staged_faults to $helper"

# ---- run ----

# In the background so that a signal to this script is handled at once (bash
# defers traps while a foreground command runs); stdin is passed explicitly,
# since a background command would otherwise read /dev/null. Without job
# control the command ignores SIGINT and SIGQUIT: Ctrl-C or Ctrl-\ reaches
# this script, which sends the command SIGTERM. From the swap until the
# restore nothing is written to stderr.
hold_signals
(trap - PIPE && exec "$@") <&0 &
if [ -n "$launch_pause" ]; then
	: >"$launch_pause"
	sleep 1
fi
child=$!
arm_signals
set +e
wait "$child"
status=$?
cmd_status=$status
child=
set -e
exit "$status"
