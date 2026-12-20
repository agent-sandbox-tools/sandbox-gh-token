#!/bin/bash
# live-fault_test.sh: tests scripts/live-fault.sh in temporary directories with
# a fake release binary and a fake faults build (small shell scripts). Never
# touches ~/.local/bin, sbx, GitHub or a keychain.
#
# Usage: scripts/live-fault_test.sh            (runs under /bin/bash and, if
#                                              different, the bash on PATH)
#        LIVE_FAULT_TEST_SHELL=/path/to/bash scripts/live-fault_test.sh

set -eu -o pipefail

here=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
script=$here/live-fault.sh

if [ -z "${LIVE_FAULT_TEST_SHELL:-}" ]; then
	st=0
	LIVE_FAULT_TEST_SHELL=/bin/bash "$0" || st=1
	other=$(command -v bash || true)
	if [ -n "$other" ] && ! [ "$other" -ef /bin/bash ]; then
		LIVE_FAULT_TEST_SHELL=$other "$0" || st=1
	fi
	exit "$st"
fi
sh_under_test=$LIVE_FAULT_TEST_SHELL

root=$(cd -P -- "$(mktemp -d "${TMPDIR:-/tmp}/live-fault-test.XXXXXX")" && pwd -P)
trap 'rm -rf -- "$root"' EXIT

pass=0
fail=0
current=
ok() { pass=$((pass + 1)); }
bad() {
	fail=$((fail + 1))
	printf 'FAIL [%s] %s\n' "$current" "$*" >&2
}
expect_eq() { # what got want
	if [ "$2" = "$3" ]; then ok; else bad "$1: got '$2', want '$3'"; fi
}

sha() { shasum -a 256 -- "$1" | awk '{print $1}'; }

# ---- fixtures ----

fakebin=$root/fakebin
mkdir -p "$fakebin"

# mv, cp, ln, rm wrappers: fail, pause or interfere on request, record the order of
# their calls in $OPS_LOG when set, else delegate.
cat >"$fakebin/mv" <<'EOF'
#!/bin/bash
src=${@: -2:1}
dst=${@: -1}
if [ -n "${OPS_LOG:-}" ]; then echo "mv $src $dst" >>"$OPS_LOG"; fi
if [ -n "${FAIL_MV_SRC:-}" ] && [[ $src == $FAIL_MV_SRC ]]; then [ -n "${FAIL_MV_QUIET:-}" ] || echo "fake mv: refused $src" >&2; exit 1; fi
if [ -n "${FAIL_MV_DST:-}" ] && [[ $dst == $FAIL_MV_DST ]]; then echo "fake mv: refused $dst" >&2; exit 1; fi
exec /bin/mv "$@"
EOF
cat >"$fakebin/cp" <<'EOF'
#!/bin/bash
if [ -n "${FAIL_CP:-}" ]; then echo "fake cp: refused" >&2; exit 1; fi
if [ -n "${PAUSE_CP:-}" ]; then : >"$PAUSE_CP"; sleep 2; fi
# a hooks file from elsewhere appears after the checks, before it is published
if [ -n "${FOREIGN_HOOKS:-}" ]; then printf '{"faults":[]}\n' >"$LIVE_FAULT_HELPER.testhooks.json"; fi
exec /bin/cp "$@"
EOF
cat >"$fakebin/ln" <<'EOF'
#!/bin/bash
src=${@: -2:1}
dst=${@: -1}
if [ -n "${OPS_LOG:-}" ]; then echo "ln $src $dst" >>"$OPS_LOG"; fi
if [ -n "${FAIL_LN:-}" ]; then echo "fake ln: refused" >&2; exit 1; fi
if [ -n "${FAIL_LN_DST:-}" ] && [[ $dst == $FAIL_LN_DST ]]; then echo "fake ln: refused $dst" >&2; exit 1; fi
case ${FOREIGN_LN:-} in
file) echo foreign >"$dst" ;;
link) /bin/ln "$src" "$dst" ;;
esac
exec /bin/ln "$@"
EOF
cat >"$fakebin/mkdir" <<'EOF'
#!/bin/bash
/bin/mkdir "$@" || exit
if [ -n "${PAUSE_MKDIR:-}" ]; then : >"$PAUSE_MKDIR"; sleep 2; fi
EOF
cat >"$fakebin/rm" <<'EOF'
#!/bin/bash
if [ -n "${OPS_LOG:-}" ]; then echo "rm $*" >>"$OPS_LOG"; fi
if [ -n "${FAIL_RM:-}" ]; then
	for a; do [[ $a == $FAIL_RM ]] && { echo "fake rm: refused $a" >&2; exit 1; }; done
fi
exec /bin/rm "$@"
EOF
cat >"$fakebin/rmdir" <<'EOF'
#!/bin/bash
if [ -n "${FAIL_RMDIR:-}" ]; then echo "fake rmdir: refused" >&2; exit 1; fi
exec /bin/rmdir "$@"
EOF
chmod 0755 "$fakebin/mv" "$fakebin/cp" "$fakebin/ln" "$fakebin/mkdir" "$fakebin/rm" "$fakebin/rmdir"

release_src=$root/release-build
cat >"$release_src" <<'EOF'
#!/bin/sh
# fake release build
echo "release $*" >>"$LF_LOG"
exit 0
EOF
faults_src=$root/faults-build
cat >"$faults_src" <<'EOF'
#!/bin/sh
# fake faults build: reads <executable>.testhooks.json like a testhooks build
h=$(cat "$0.testhooks.json" 2>/dev/null || echo none)
echo "faults $h $*" >>"$LF_LOG"
case $1 in
fault) case $h in *'"after-commit:pinned"'*) exit 137 ;; esac; exit 0 ;;
code) exit "$2" ;;
stdin) read -r line; echo "stdin $line" >>"$LF_LOG"; exit 0 ;;
sleep) echo $$ >"$LF_PID"; exec sleep 30 ;;
register|reap) trap 'kill $! 2>/dev/null; exit 143' TERM; echo $$ >"$LF_PID"; sleep 30 & wait; exit 0 ;;
fillerr) yes x >&2 & echo $! >"$LF_FILLPID"; echo $$ >"$LF_PID"; exec sleep 30 ;;
nap) sleep 0.5; exit 0 ;;
pipe) /bin/bash -c 'yes | head -1 >/dev/null; echo "pipe ${PIPESTATUS[0]}" >>"$LF_LOG"'; exit 0 ;;
slowterm) trap 'echo term >>"$LF_LOG"' TERM; echo $$ >"$LF_PID"; sleep 2; sleep 1; exit 0 ;;
esac
exit 0
EOF
chmod 0755 "$release_src" "$faults_src"
release_sha=$(sha "$release_src")

n=0
# setup: a fresh helper directory with the release build installed.
setup() {
	current=$1
	n=$((n + 1))
	case_dir=$root/case$n
	mkdir -p "$case_dir/bin"
	helper=$case_dir/bin/sandbox-gh-token
	/bin/cp "$release_src" "$helper"
	chmod 0755 "$helper"
	hooks=$helper.testhooks.json
	lock=$case_dir/bin/.sandbox-gh-token.live-fault
	stash=$lock.release
	export LF_LOG=$case_dir/log LF_PID=$case_dir/pid LF_FILLPID=$case_dir/fillpid
	: >"$LF_LOG"
	export LIVE_FAULT_HELPER=$helper LIVE_FAULT_FAULTS_BIN=$faults_src LIVE_FAULT_RELEASE_SHA256=$release_sha
	unset FAIL_MV_QUIET FAIL_MV_SRC FAIL_MV_DST FAIL_CP PAUSE_CP FAIL_LN FAIL_LN_DST PAUSE_MKDIR FAIL_RM FAIL_RMDIR FOREIGN_LN FOREIGN_HOOKS OPS_LOG LIVE_FAULT_TEST_LAUNCH_PAUSE
	out=$case_dir/stderr
}

# start_bg <point> <command...>: the script in the background, in its own
# process group (job control on just for the launch: a background job keeps
# SIGINT only then, else the script under test could not trap it); sets sp.
start_bg() {
	set -m
	PATH=$fakebin:$PATH "$sh_under_test" "$script" "$1" -- "${@:2}" 2>"$out" </dev/null &
	sp=$!
	set +m
} 2>/dev/null # bash may warn "child setpgid" when the child wins the race; the group is set either way

run() { # run <point> <command...>; sets status
	status=0
	PATH=$fakebin:$PATH "$sh_under_test" "$script" "$1" -- "${@:2}" 2>"$out" </dev/null || status=$?
}

# check_restored: the helper is the release build, a regular file, nothing else
# is in its directory (no hooks file, no lock, no kept or staged file).
check_restored() {
	[ -f "$helper" ] && [ ! -L "$helper" ] || bad "helper not a regular file"
	expect_eq "helper SHA-256" "$(sha "$helper")" "$release_sha"
	[ ! -e "$hooks" ] && ok || bad "hooks file left: $hooks"
	[ ! -e "$lock" ] && ok || bad "lock left: $lock"
	expect_eq "helper directory entries" "$(ls -A "$case_dir/bin")" "sandbox-gh-token"
	[ -x "$helper" ] && ok || bad "helper not executable"
}

# wait_for <file>: until it exists and is non-empty (empty: just exists), up to 10 s.
wait_for() {
	local i=0
	until { [ "${2:-}" = exists ] && [ -e "$1" ]; } || [ -s "$1" ]; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || return 1
		sleep 0.1
	done
}

alive() { kill -0 "$1" 2>/dev/null; }

# quick: the script ended within 5 s of the signal (the fake command sleeps 30 s,
# so a trap deferred until the command ends would fail this).
quick() {
	if [ $((SECONDS - t0)) -le 5 ]; then ok; else bad "took $((SECONDS - t0)) s after the signal"; fi
}

zsh_bin=$(command -v zsh || true)

# replay_recovery <shell> [args...]: runs the lines marked "$ " of the manual
# recovery printed in $out, in order, each as <shell> [args...] -c <line>,
# and stops at the first that fails. Sets rec_count (lines printed) and
# rec_failed (the number of the line that failed; 0 when all succeeded).
replay_recovery() {
	local line i=0
	sed -n 's/^live-fault:   \$ //p' "$out" >"$case_dir/recovery"
	rec_count=$(wc -l <"$case_dir/recovery" | tr -d ' ')
	rec_failed=0
	while IFS= read -r line; do
		i=$((i + 1))
		if ! "$@" -c "$line" >>"$case_dir/replay" 2>&1 </dev/null; then
			rec_failed=$i
			return 0
		fi
	done <"$case_dir/recovery"
}

# recovery_works <shell> [args...]: the printed recovery has lines, none uses
# a glob, and replayed in order under the shell every line succeeds.
recovery_works() {
	replay_recovery "$@"
	[ "$rec_count" -ge 2 ] && ok || bad "no recovery lines: $(cat "$out")"
	if grep -q '\*' "$case_dir/recovery"; then bad "a glob in the recovery: $(cat "$case_dir/recovery")"; else ok; fi
	expect_eq "recovery under $1: first failing line (0: none)" "$rec_failed" 0
	[ "$rec_failed" = 0 ] || bad "replay output: $(cat "$case_dir/replay")"
}

# gone <pid>: the process has ended within 5 s.
gone() {
	local i=0
	while alive "$1"; do
		i=$((i + 1))
		[ "$i" -lt 50 ] || return 1
		sleep 0.1
	done
}

recovery_shells() { # the shells the printed recovery is replayed under
	if [ -n "$zsh_bin" ]; then echo zsh; else echo "note: no zsh on PATH; the recovery is replayed under bash only" >&2; fi
	echo bash
}
recovery_cmd() { # recovery_cmd zsh|bash: sets rcmd
	case $1 in
	zsh) rcmd=("$zsh_bin" -f) ;;
	*) rcmd=("$sh_under_test") ;;
	esac
}

# ---- cases ----

setup "success passes exit 0 through; the faults build ran at the helper path with the hooks file"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 0
expect_eq log "$(cat "$LF_LOG")" 'faults {"faults":["after-commit:pinned"]} code 0'
check_restored
"$helper" x
expect_eq "after restore" "$(tail -1 "$LF_LOG")" "release x"

setup "the command's own exit code is passed through"
run register:after-first-token "$helper" code 5
expect_eq status "$status" 5
check_restored

setup "fault: 137 passed through"
run after-commit:pinned "$helper" fault
expect_eq status "$status" 137
grep -q 'command exited 137' "$out" && ok || bad "no exit report: $(cat "$out")"
check_restored

setup "stdin reaches the command"
status=0
printf 'hello\n' | PATH=$fakebin:$PATH "$sh_under_test" "$script" close:after-ledger-cleanup -- "$helper" stdin 2>"$out" || status=$?
expect_eq status "$status" 0
expect_eq stdin "$(tail -1 "$LF_LOG")" "stdin hello"
check_restored

setup "install and restore order: the hooks file before the faults build; the release binary back before the hooks file goes"
export OPS_LOG=$case_dir/ops
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 0
line_of() { awk -v op="$1" -v src="$2" -v dst="$3" '$1 == op && (src == "" || $2 == src) && $NF == dst { print NR; exit }' "$OPS_LOG"; }
hooks_in=$(line_of ln "" "$hooks")
faults_in=$(awk -v h="$helper" '$1 == "mv" && $2 ~ /\.live-fault\.faults\./ && $3 == h { print NR; exit }' "$OPS_LOG")
release_back=$(line_of mv "$stash" "$helper")
hooks_out=$(line_of rm "" "$hooks")
if [ -n "$hooks_in" ] && [ -n "$faults_in" ] && [ -n "$release_back" ] && [ -n "$hooks_out" ] &&
	[ "$hooks_in" -lt "$faults_in" ] && [ "$faults_in" -lt "$release_back" ] && [ "$release_back" -lt "$hooks_out" ]; then
	ok
else
	bad "order (hooks in $hooks_in, faults in $faults_in, release back $release_back, hooks out $hooks_out): $(cat "$OPS_LOG")"
fi
check_restored

# Every trapped signal to the script during the command: the command ended,
# restored, 128 + the signal number.
for sig in TERM INT HUP QUIT TRAP ABRT ALRM XCPU XFSZ VTALRM PROF USR1 USR2; do
	want=$((128 + $(kill -l "$sig")))
	setup "SIG$sig to the script during the command: command ended, restored, $want"
	start_bg after-rename:active "$helper" sleep
	if wait_for "$LF_PID"; then
		cp_pid=$(cat "$LF_PID")
		t0=$SECONDS
		kill -"$sig" "$sp"
		status=0
		wait "$sp" || status=$?
		expect_eq status "$status" "$want"
		quick
		gone "$cp_pid" && ok || { bad "command still running"; kill -KILL "$cp_pid" 2>/dev/null || true; }
		check_restored
	else
		bad "command never started: $(cat "$out")"
		kill -KILL "$sp" 2>/dev/null || true
	fi
done

for sig in INT QUIT; do
	want=$((128 + $(kill -l "$sig")))
	setup "SIG$sig (Ctrl-C, Ctrl-\\) to the whole process group during the command: restored, $want"
	start_bg after-rename:active "$helper" sleep
	if wait_for "$LF_PID"; then
		cp_pid=$(cat "$LF_PID")
		t0=$SECONDS
		kill -"$sig" -- "-$sp" # set -m: the job's process group id is the script's PID
		status=0
		wait "$sp" || status=$?
		expect_eq status "$status" "$want"
		quick
		gone "$cp_pid" && ok || { bad "command still running"; kill -KILL "$cp_pid" 2>/dev/null || true; }
		check_restored
	else
		bad "command never started"
		kill -KILL "$sp" 2>/dev/null || true
	fi
done

setup "SIGTERM while installing (during the copy): restored, command never ran"
PAUSE_CP=$case_dir/cp-started
export PAUSE_CP
start_bg after-commit:pinned "$helper" code 0
if wait_for "$PAUSE_CP" exists; then
	kill -TERM "$sp"
	status=0
	wait "$sp" || status=$?
	expect_eq status "$status" 143
	expect_eq "log (command never ran)" "$(cat "$LF_LOG")" ""
	check_restored
else
	bad "copy never started"
	kill -KILL "$sp" 2>/dev/null || true
fi
unset PAUSE_CP

setup "linking the release binary fails: 65, nothing left"
export FAIL_LN=1
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 65
expect_eq log "$(cat "$LF_LOG")" ""
check_restored

setup "copying the faults build fails: 65, restored"
export FAIL_CP=1
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 65
check_restored

setup "linking the hooks file into place fails: 65, restored"
export FAIL_LN_DST="*.testhooks.json"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 65
expect_eq log "$(cat "$LF_LOG")" ""
grep -q "install failed: cannot link" "$out" && ok || bad "message: $(cat "$out")"
check_restored

setup "a hooks file appears between the check and its link: left alone (not overwritten), the faults build never installed, 70"
export FOREIGN_HOOKS=1
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 70
expect_eq "foreign hooks file untouched" "$(cat "$hooks")" '{"faults":[]}'
expect_eq "helper" "$(sha "$helper")" "$release_sha"
expect_eq log "$(cat "$LF_LOG")" ""
grep -q "a hooks file this run did not write is present (left alone): $hooks" "$out" && ok || bad "message: $(cat "$out")"
[ -d "$lock" ] && ok || bad "lock removed though a foreign file is present"
unset FOREIGN_HOOKS
grep -q "a hooks file not created by this run was found at $hooks: the owner must check it and remove it by hand" "$out" && ok || bad "no foreign-hooks line: $(cat "$out")"
if sed -n 's/^live-fault:   \$ //p' "$out" | grep -q "rm .*$hooks"; then bad "the recovery offers to remove the foreign hooks file"; else ok; fi
replay_recovery "$sh_under_test"
[ "$rec_failed" != 0 ] && ok || bad "the replay did not stop at the foreign hooks file"
expect_eq "foreign hooks file untouched by the replay" "$(cat "$hooks" 2>/dev/null)" '{"faults":[]}'
rm -f -- "$hooks" # the owner removes it by hand
replay_recovery "$sh_under_test"
expect_eq "recovery after the owner removed the hooks file: first failing line" "$rec_failed" 0
check_restored

setup "renaming the faults build over the helper fails (hooks file already installed): 65, restored"
export FAIL_MV_SRC="*.live-fault.faults.*"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 65
expect_eq log "$(cat "$LF_LOG")" ""
check_restored

setup "restore fails: 70, loud, the release binary kept, hooks removed; the next run refuses; the printed recovery works"
export FAIL_MV_SRC="*.live-fault.release"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 70
grep -q "RESTORE FAILED: could not rename $stash to $helper" "$out" && ok || bad "message: $(cat "$out")"
grep -q "helper path: $helper; release binary: $stash" "$out" && ok || bad "message: $(cat "$out")"
expect_eq "kept release binary" "$(sha "$stash")" "$release_sha"
[ ! -e "$hooks" ] && ok || bad "hooks file left after a failed binary restore"
[ -d "$lock" ] && ok || bad "lock removed after a failed restore"
unset FAIL_MV_SRC
run after-commit:pinned "$helper" code 0
expect_eq "second run" "$status" 64
grep -q "a leftover of a previous run, or the lock of a run still running, exists" "$out" && ok || bad "message: $(cat "$out")"
recovery_works "$sh_under_test"
check_restored

setup "removing the hooks file fails: 70, names the paths, the release binary back, the lock stays; the printed recovery works"
export FAIL_RM="*.testhooks.json"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 70
grep -q "RESTORE FAILED: cannot remove the hooks file $hooks" "$out" && ok || bad "message: $(cat "$out")"
grep -q "helper path: $helper; release binary: $stash" "$out" && ok || bad "message: $(cat "$out")"
expect_eq "helper" "$(sha "$helper")" "$release_sha"
[ -d "$lock" ] && ok || bad "lock removed after a failed restore"
unset FAIL_RM
recovery_works "$sh_under_test"
check_restored

for rsh in $(recovery_shells); do
	recovery_cmd "$rsh"
	setup "SIGKILL of the script during the command: the next run refuses and prints a recovery that works under $rsh"
	start_bg after-rename:active "$helper" sleep
	if wait_for "$LF_PID"; then
		kill -KILL "$sp"
		wait "$sp" 2>/dev/null || true
		kill -TERM "$(cat "$LF_PID")" 2>/dev/null || true
		run after-commit:pinned "$helper" code 0
		expect_eq status "$status" 64
		grep -q "mv -f -- $stash $helper" "$out" && ok || bad "no recovery command: $(cat "$out")"
		expect_eq "kept release binary" "$(sha "$stash")" "$release_sha"
		recovery_works "${rcmd[@]}"
		check_restored
	else
		bad "command never started"
		kill -KILL "$sp" 2>/dev/null || true
	fi
done

setup "the still-running check also finds a reap command"
start_bg after-rename:active "$helper" reap
if wait_for "$LF_PID"; then
	cp_pid=$(cat "$LF_PID")
	kill -KILL "$sp"
	wait "$sp" 2>/dev/null || true
	run after-commit:pinned "$helper" code 0
	expect_eq status "$status" 64
	replay_recovery "$sh_under_test"
	expect_eq "first failing line while reap runs" "$rec_failed" 1
	grep -q 'still running' "$case_dir/replay" && ok || bad "no still-running report: $(cat "$case_dir/replay")"
	kill -TERM "$cp_pid" 2>/dev/null || true
	gone "$cp_pid" && ok || bad "command did not end"
	recovery_works "$sh_under_test"
	check_restored
else
	bad "command never started"
	kill -KILL "$sp" 2>/dev/null || true
fi

setup "the printed recovery checks before it acts: while the command runs, or with another hash, it changes nothing"
start_bg after-rename:active "$helper" register
if wait_for "$LF_PID"; then
	cp_pid=$(cat "$LF_PID")
	kill -KILL "$sp"
	wait "$sp" 2>/dev/null || true
	run after-commit:pinned "$helper" code 0
	expect_eq status "$status" 64
	replay_recovery "$sh_under_test"
	expect_eq "first failing line while the command runs" "$rec_failed" 1
	grep -q 'still running' "$case_dir/replay" && ok || bad "no still-running report: $(cat "$case_dir/replay")"
	expect_eq "helper (still the faults build)" "$(sha "$helper")" "$(sha "$faults_src")"
	[ -e "$stash" ] && [ -e "$hooks" ] && [ -d "$lock" ] && ok || bad "the recovery changed something while the command ran"
	kill -TERM "$cp_pid" 2>/dev/null || true
	gone "$cp_pid" && ok || bad "command did not end"
	LIVE_FAULT_RELEASE_SHA256=$(sha "$faults_src")
	replay_recovery "$sh_under_test"
	LIVE_FAULT_RELEASE_SHA256=$release_sha
	expect_eq "first failing line with another hash" "$rec_failed" 2
	expect_eq "helper (still the faults build)" "$(sha "$helper")" "$(sha "$faults_src")"
	[ -e "$stash" ] && [ -e "$hooks" ] && [ -d "$lock" ] && ok || bad "the recovery changed something though the hash differs"
	recovery_works "$sh_under_test"
	check_restored
else
	bad "command never started"
	kill -KILL "$sp" 2>/dev/null || true
fi

setup "a signal right after the lock is taken: held, then restored and the lock released"
export PAUSE_MKDIR=$case_dir/mkdir-done
start_bg after-commit:pinned "$helper" code 0
if wait_for "$PAUSE_MKDIR" exists; then
	kill -TERM "$sp"
	status=0
	wait "$sp" || status=$?
	expect_eq status "$status" 143
	expect_eq "log (command never ran)" "$(cat "$LF_LOG")" ""
	check_restored
else
	bad "mkdir never ran"
	kill -KILL "$sp" 2>/dev/null || true
fi
unset PAUSE_MKDIR

setup "a signal between starting the command and recording its PID: held, then the command is ended"
export LIVE_FAULT_TEST_LAUNCH_PAUSE=$case_dir/launched
start_bg after-rename:active "$helper" sleep
if wait_for "$LIVE_FAULT_TEST_LAUNCH_PAUSE" exists; then
	t0=$SECONDS
	kill -TERM "$sp"
	status=0
	wait "$sp" || status=$?
	expect_eq status "$status" 143
	quick
	if wait_for "$LF_PID"; then
		cp_pid=$(cat "$LF_PID")
		gone "$cp_pid" && ok || { bad "command still running after the script ended"; kill -KILL "$cp_pid" 2>/dev/null || true; }
	else
		bad "the command never started"
	fi
	check_restored
else
	bad "the launch pause was never reached: $(cat "$out")"
	kill -KILL "$sp" 2>/dev/null || true
fi
unset LIVE_FAULT_TEST_LAUNCH_PAUSE

# A command that outlives the signal: restored at once, the lock held until it
# ends. TERM and USR1 are trapped; SEGV is left to bash, which runs the EXIT
# trap.
for sig in TERM USR1 SEGV; do
	want=$((128 + $(kill -l "$sig")))
	setup "a command that outlives SIG$sig: restored at once, the lock held until it ends (a second run refuses), $want"
	start_bg after-rename:active "$helper" slowterm
	if wait_for "$LF_PID"; then
		kill -"$sig" "$sp"
		sleep 0.5
		expect_eq "helper restored while the command runs" "$(sha "$helper")" "$release_sha"
		[ ! -e "$hooks" ] && ok || bad "hooks file present while the command runs"
		[ -d "$lock" ] && ok || bad "lock released while the command runs"
		alive "$(cat "$LF_PID")" && ok || bad "the command ended early (the case proves nothing)"
		out1=$out
		out=$case_dir/stderr2
		run after-commit:pinned "$helper" code 0
		expect_eq "second run" "$status" 64
		out=$out1
		status=0
		wait "$sp" 2>/dev/null || status=$? # quiet: bash reports a SEGV of its job
		expect_eq status "$status" "$want"
		grep -q 'command exited 0' "$out" && ok || bad "command's end not reported: $(cat "$out")"
		check_restored
	else
		bad "command never started"
		kill -KILL "$sp" 2>/dev/null || true
	fi
done

setup "a blocked stderr when a signal arrives: restored within 3 s, the diagnostics wait"
mkfifo "$case_dir/errpipe"
sleep 60 <"$case_dir/errpipe" & # the reader that never reads
reader=$!
out=$case_dir/errpipe
start_bg after-rename:active "$helper" fillerr
out=$case_dir/stderr
if wait_for "$LF_PID" && wait_for "$LF_FILLPID"; then
	sleep 0.5 # the filler fills the pipe
	kill -TERM "$sp"
	i=0
	until { [ "$(sha "$helper")" = "$release_sha" ] && [ ! -e "$hooks" ]; } || [ "$i" -ge 30 ]; do
		i=$((i + 1))
		sleep 0.1
	done
	expect_eq "helper restored while stderr is blocked" "$(sha "$helper")" "$release_sha"
	[ ! -e "$hooks" ] && ok || bad "hooks file present while stderr is blocked"
	alive "$sp" && ok || bad "the script ended: its stderr was not blocked (the case proves nothing)"
	kill "$reader" 2>/dev/null || true
	wait "$reader" 2>/dev/null || true
	status=0
	wait "$sp" || status=$?
	expect_eq status "$status" 143
	check_restored
else
	bad "command never started"
	kill -KILL "$sp" 2>/dev/null || true
fi
kill "$reader" "$(cat "$LF_FILLPID" 2>/dev/null)" 2>/dev/null || true
wait "$reader" 2>/dev/null || true

setup "a failing restore rename with a blocked stderr: the hooks file is removed within 3 s, the message waits"
mkfifo "$case_dir/errpipe"
sleep 60 <"$case_dir/errpipe" & # the reader that never reads
reader=$!
export FAIL_MV_SRC="*.live-fault.release" FAIL_MV_QUIET=1
out=$case_dir/errpipe
start_bg after-rename:active "$helper" fillerr
out=$case_dir/stderr
if wait_for "$LF_PID" && wait_for "$LF_FILLPID"; then
	sleep 0.5 # the filler fills the pipe
	kill -TERM "$sp"
	i=0
	until [ ! -e "$hooks" ] || [ "$i" -ge 30 ]; do
		i=$((i + 1))
		sleep 0.1
	done
	[ ! -e "$hooks" ] && ok || bad "hooks file present while a failed restore message is blocked"
	alive "$sp" && ok || bad "the script ended: its stderr was not blocked (the case proves nothing)"
	kill "$reader" 2>/dev/null || true
	wait "$reader" 2>/dev/null || true
	status=0
	wait "$sp" || status=$?
	expect_eq status "$status" 70
	[ -e "$stash" ] && ok || bad "the kept release binary is gone"
else
	bad "command never started"
	kill -KILL "$sp" 2>/dev/null || true
fi
kill "$reader" "$(cat "$LF_FILLPID" 2>/dev/null)" 2>/dev/null || true
wait "$reader" 2>/dev/null || true
unset FAIL_MV_SRC FAIL_MV_QUIET
/bin/rm -f -- "$hooks"
/bin/mv -f -- "$stash" "$helper" 2>/dev/null || true
/bin/rmdir -- "$lock" 2>/dev/null || true
/bin/rm -f -- "$lock".* 2>/dev/null || true

setup "a closed stderr pipe: no diagnostic can end the script before it restores"
set +e +o pipefail
PATH=$fakebin:$PATH "$sh_under_test" "$script" after-commit:pinned -- "$helper" nap 2>&1 >"$case_dir/stdout" </dev/null | (exec 0<&-)
status=${PIPESTATUS[0]}
set -e -o pipefail
expect_eq status "$status" 0
expect_eq "stdout (no diagnostic spilled onto it)" "$(cat "$case_dir/stdout")" ""
expect_eq log "$(head -1 "$LF_LOG")" 'faults {"faults":["after-commit:pinned"]} nap'
check_restored

setup "the command gets SIGPIPE back at its default (the script ignores it)"
run after-commit:pinned "$helper" pipe
expect_eq status "$status" 0
expect_eq "writer's status on a closed pipe" "$(tail -1 "$LF_LOG")" "pipe 141"
check_restored

setup "Ctrl-C to the process group while the lock is being made: mkdir completes, then restored, 130"
export PAUSE_MKDIR=$case_dir/mkdir-done
start_bg after-commit:pinned "$helper" code 0
if wait_for "$PAUSE_MKDIR" exists; then
	kill -INT -- "-$sp"
	status=0
	wait "$sp" || status=$?
	expect_eq status "$status" 130
	expect_eq "log (command never ran)" "$(cat "$LF_LOG")" ""
	check_restored
else
	bad "mkdir never ran"
	kill -KILL "$sp" 2>/dev/null || true
fi
unset PAUSE_MKDIR

setup "a .release appears between the check and the link: left alone, the helper untouched, 70"
export FOREIGN_LN=file
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 70
expect_eq "foreign file untouched" "$(cat "$stash")" foreign
expect_eq "helper" "$(sha "$helper")" "$release_sha"
[ ! -e "$hooks" ] && ok || bad "hooks file written"
expect_eq log "$(cat "$LF_LOG")" ""
grep -q "this run did not make is present (left alone)" "$out" && ok || bad "message: $(cat "$out")"
unset FOREIGN_LN
/bin/rm -f "$stash" && rmdir "$lock"
check_restored

setup "a .release that is a foreign hard link to the helper appears before the link: left alone, 70"
export FOREIGN_LN=link
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 70
[ "$helper" -ef "$stash" ] && ok || bad "the foreign link was removed or replaced"
expect_eq "helper" "$(sha "$helper")" "$release_sha"
[ ! -e "$hooks" ] && ok || bad "hooks file written"
unset FOREIGN_LN
/bin/rm -f "$stash" && rmdir "$lock"
check_restored

for rsh in $(recovery_shells); do
	recovery_cmd "$rsh"
	setup "SIGKILL of the script before the swap: the printed recovery removes the extra link and the staged file under $rsh"
	export PAUSE_CP=$case_dir/cp-started
	start_bg after-commit:pinned "$helper" code 0
	if wait_for "$PAUSE_CP" exists; then
		kill -KILL "$sp"
		wait "$sp" 2>/dev/null || true
		sleep 2.2 # let the paused copy finish
		unset PAUSE_CP
		[ "$helper" -ef "$stash" ] && ok || bad "expected the extra link to be the helper's file"
		run after-commit:pinned "$helper" code 0
		expect_eq status "$status" 64
		recovery_works "${rcmd[@]}"
		check_restored
	else
		bad "copy never started"
		kill -KILL "$sp" 2>/dev/null || true
	fi
done

setup "removing the lock fails: 70, names the paths and prints the recovery; the release binary back"
export FAIL_RMDIR=1
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 70
grep -q "helper path: $helper; release binary: $stash" "$out" && ok || bad "message: $(cat "$out")"
grep -q "restore by hand" "$out" && ok || bad "no recovery help: $(cat "$out")"
expect_eq "helper" "$(sha "$helper")" "$release_sha"
[ ! -e "$hooks" ] && ok || bad "hooks file left"
unset FAIL_RMDIR
recovery_works "$sh_under_test"
check_restored

setup "a pre-existing hooks file: refused, untouched"
printf '{"faults":[]}\n' >"$hooks"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
expect_eq "hooks file" "$(cat "$hooks")" '{"faults":[]}'
expect_eq "helper" "$(sha "$helper")" "$release_sha"
expect_eq log "$(cat "$LF_LOG")" ""
rm -f "$hooks"
check_restored

setup "a previous run's lock: refused, untouched"
mkdir "$lock"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
[ -d "$lock" ] && ok || bad "lock removed"
rmdir "$lock"
check_restored

for leftover in release faults.Ab12Cd hooks.Ab12Cd; do
	setup "a previous run's .$leftover file: refused, untouched"
	echo x >"$lock.$leftover"
	run after-commit:pinned "$helper" code 0
	expect_eq status "$status" 64
	expect_eq "leftover" "$(cat "$lock.$leftover")" x
	/bin/rm -f "$lock.$leftover"
	check_restored
done

setup "a leftover lock and a hooks file: the leftover refusal (with the recovery) comes first"
mkdir "$lock"
printf '{"faults":[]}\n' >"$hooks"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
grep -q "restore by hand" "$out" && ok || bad "no recovery help: $(cat "$out")"
rmdir "$lock"
/bin/rm -f "$hooks"
check_restored

setup "the installed helper is not the release build: refused"
/bin/cp "$faults_src" "$helper"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
expect_eq "helper unchanged" "$(sha "$helper")" "$(sha "$faults_src")"
expect_eq log "$(cat "$LF_LOG")" ""

setup "the faults build is the release build: refused"
export LIVE_FAULT_FAULTS_BIN=$release_src
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
check_restored

setup "the helper is a symlink: refused"
/bin/mv "$helper" "$case_dir/real"
/bin/ln -s "$case_dir/real" "$helper"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
[ -L "$helper" ] && ok || bad "symlink replaced"

setup "the helper directory is not a physical path: refused"
/bin/ln -s "$case_dir/bin" "$case_dir/link"
export LIVE_FAULT_HELPER=$case_dir/link/sandbox-gh-token
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
check_restored

for bad_point in after-commit:bogus lock-created "" 'after-commit:pinned"'; do
	setup "unknown fault point '$bad_point': refused"
	run "$bad_point" "$helper" code 0
	expect_eq status "$status" 64
	check_restored
done

setup "missing -- : refused"
status=0
PATH=$fakebin:$PATH "$sh_under_test" "$script" after-commit:pinned "$helper" code 0 2>"$out" </dev/null || status=$?
expect_eq status "$status" 64
check_restored

setup "missing release hash: refused"
unset LIVE_FAULT_RELEASE_SHA256
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
check_restored

# hash_fields_short: the output shows a fingerprint and no hex run longer than
# 8 digits outside the paths (the paths, under $root, may hold any hex).
hash_fields_short() {
	grep -Eq 'SHA-256 [0-9a-f]{8}([^0-9a-f]|$)' "$out" && ok || bad "no 8-hex fingerprint in the output: $(cat "$out")"
	if sed "s|$root|<root>|g" "$out" | grep -Eq '[0-9a-f]{9,}'; then bad "long hex in output: $(cat "$out")"; else ok; fi
}

setup "a run's output carries only 8-hex fingerprints of hashes"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 0
hash_fields_short
check_restored

setup "a refusal's output carries only 8-hex fingerprints of hashes"
/bin/cp "$faults_src" "$helper"
run after-commit:pinned "$helper" code 0
expect_eq status "$status" 64
hash_fields_short

printf '%s: %d checks passed, %d failed (%s)\n' "${0##*/}" "$pass" "$fail" "$sh_under_test"
[ "$fail" -eq 0 ]
