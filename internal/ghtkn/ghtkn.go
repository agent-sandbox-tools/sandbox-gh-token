// Package ghtkn runs the pinned ghtkn (0.4.3) as a subprocess with a pinned
// environment (SPEC 6.1, 9.2): it reads the parent token from `ghtkn get`'s
// stdout (an authorized secret path, S-1), starts, stops and queries the
// domain's agent, and relays the interactive prompts of `agent unlock` and
// `auth` through an allowlist. Everything else ghtkn writes is used only for
// classification and never reaches a message, log or terminal.
//
// The facts this rests on (streams, phrases, prompts) are in
// docs/ghtkn-0.4.3-messages.md.
package ghtkn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
)

// Parent yields the person's parent token for an interactive App (user kind).
type Parent interface {
	Get(ctx context.Context, app string) (string, error) // ghtkn get <app> -m 2h
}

// AgentState is what `ghtkn agent status` reports.
type AgentState int

const (
	Stopped AgentState = iota + 1
	Locked
	Unlocked
)

func (s AgentState) String() string {
	switch s {
	case Stopped:
		return "stopped"
	case Locked:
		return "locked"
	case Unlocked:
		return "unlocked"
	}
	return "unknown"
}

// App is one entry of ghtkn's configuration.
type App struct{ Name, ClientID string }

// Runner runs ghtkn for one domain.
type Runner struct {
	Bin   string
	Paths config.Paths
}

var _ Parent = Runner{}

// Time limits (variables for tests).
var (
	getTimeout   = 30 * time.Second
	agentTimeout = 15 * time.Second
)

// Limits.
const (
	startWait     = 5 * time.Second
	stopWait      = 5 * time.Second
	pollInterval  = 100 * time.Millisecond
	maxCapture    = 64 << 10
	maxSocketPath = 103 // macOS sun_path is 104 bytes including the NUL
	// waitDelay bounds the wait for a subprocess's output after it ended.
	waitDelay = 2 * time.Second
)

// New returns the Runner for paths: ghtkn at paths.Ghtkn, or the fake named by
// the "ghtkn" override of a -tags testhooks build.
func New(paths config.Paths) Runner {
	bin := paths.Ghtkn
	if v, ok := hooks.Override("ghtkn"); ok {
		bin = v
	}
	return Runner{Bin: bin, Paths: paths}
}

func (r Runner) socket() string { return filepath.Join(r.Paths.GhtknDir, "agent.sock") }

// Env is ghtkn's entire environment: every path pinned under the domain's
// ghtkn directory; nothing of the caller's environment passes (F3).
func (r Runner) Env() []string {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	d := r.Paths.GhtknDir
	return []string{
		"HOME=" + r.Paths.Home,
		"PATH=/usr/bin:/bin",
		"USER=" + name,
		"TERM=dumb",
		"GHTKN_BACKEND=agent",
		"GHTKN_CONFIG=" + filepath.Join(d, "ghtkn.yaml"),
		"GHTKN_AGENT_SOCKET=" + r.socket(),
		"GHTKN_AGENT_TOKEN_DIR=" + filepath.Join(d, "tokens"),
		"GHTKN_AGENT_KEY=" + filepath.Join(d, "key"),
		"GHTKN_OPEN_BROWSER=false",
	}
}

// checkApp refuses an App name that ghtkn could read as a flag or that could
// change its argv (empty, leading '-', whitespace, control characters).
func checkApp(app string) error {
	if app == "" || app[0] == '-' || !utf8.ValidString(app) {
		return exit.New(exit.Usage, "%s", msgBadApp)
	}
	for _, c := range app {
		if unicode.IsSpace(c) || unicode.IsControl(c) || c == '\u2028' || c == '\u2029' || c == '\u0085' || c == '\u00a0' {
			return exit.New(exit.Usage, "%s", msgBadApp)
		}
	}
	return nil
}

// checkPaths refuses relative paths and a socket path over the macOS limit.
func (r Runner) checkPaths() error {
	for _, p := range []string{r.Bin, r.Paths.Home, r.Paths.GhtknDir} {
		if !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
			return exit.New(exit.Local, "%s", msgBadPaths)
		}
	}
	if len(r.socket()) > maxSocketPath {
		return exit.New(exit.Usage, "%s", msgSocketLong)
	}
	return nil
}

// command builds the exec.Cmd, killed when ctx ends.
func (r Runner) command(ctx context.Context, args ...string) (*exec.Cmd, error) {
	if err := r.checkPaths(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, r.Bin, args...)
	cmd.WaitDelay = waitDelay
	cmd.Env = r.Env()
	cmd.Dir = "/"
	return cmd, nil
}

// capBuf keeps at most maxCapture bytes and discards the rest.
type capBuf struct{ b bytes.Buffer }

func (c *capBuf) Write(p []byte) (int, error) {
	if room := maxCapture - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}

// capture runs ghtkn with a timeout and returns its output and exit code.
// err is set only when ghtkn could not be run to completion (exit 9; on the
// timeout 7 for get, 4 for agent commands); a non-zero exit code is not an
// error here.
func (r Runner) capture(ctx context.Context, d time.Duration, stdin io.Reader, args ...string) (stdout, stderr []byte, code int, err error) {
	c, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	cmd, err := r.command(c, args...)
	if err != nil {
		return nil, nil, 0, err
	}
	var o, e capBuf
	runErr := runCaptured(c, cmd, stdin, &o, &e)
	op := strings.Join(args[:min(2, len(args))], " ")
	if args[0] != "agent" {
		op = args[0]
	}
	if c.Err() != nil && ctx.Err() == nil {
		// get may wait on GitHub (the agent refreshes); an agent command
		// waits only on the agent, a store that is unavailable.
		code := exit.Unavailable
		if args[0] == "agent" {
			code = exit.Locked
		}
		return nil, nil, 0, exit.New(code, "ghtkn %s: %s", op, msgTimeout)
	}
	var ee *exec.ExitError
	switch {
	case runErr == nil:
		return o.b.Bytes(), e.b.Bytes(), 0, nil
	case errors.As(runErr, &ee) && ee.Exited():
		return o.b.Bytes(), e.b.Bytes(), ee.ExitCode(), nil
	}
	return nil, nil, 0, exit.New(exit.Local, "ghtkn %s: %s", op, msgNotRunnable)
}

// runCaptured runs cmd with stdout and stderr copied into o and e. It returns
// only after the process has ended and been reaped (cmd.Wait: the adapter
// lock is released when the caller returns, so no ghtkn client may outlive
// it; ctx's end kills the process). The pipes are this function's own, so
// Wait does not wait on them: a descendant holding them open is given up
// after waitDelay or at ctx's end, whichever comes first, and the call ends
// within the short kill, reap and join time after the caller's deadline (`agent start` has one 5 s
// budget, its final status call included).
func runCaptured(ctx context.Context, cmd *exec.Cmd, stdin io.Reader, o, e io.Writer) error {
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, outW, errW
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return err
	}
	copied := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); io.Copy(o, outR) }()
		go func() { defer wg.Done(); io.Copy(e, errR) }()
		wg.Wait()
		close(copied)
	}()
	runErr := cmd.Wait()
	t := time.NewTimer(waitDelay)
	defer t.Stop()
	select {
	case <-copied:
		outR.Close()
		errR.Close()
		return runErr
	case <-ctx.Done():
	case <-t.C:
	}
	// Given up: closing the read ends ends the copies, then o and e are ours
	// again. As with exec's WaitDelay, a process that succeeded reports
	// exec.ErrWaitDelay (its output may be incomplete); an exit status stays.
	outR.Close()
	errR.Close()
	<-copied
	if runErr == nil {
		runErr = exec.ErrWaitDelay
	}
	return runErr
}

var userTokenRe = regexp.MustCompile(`^ghu_[A-Za-z0-9_]{1,250}$`)

// Get returns the parent token: `ghtkn get <app> -m 2h`, whose stdout must be
// exactly one line holding a user access token.
func (r Runner) Get(ctx context.Context, app string) (string, error) {
	if err := checkApp(app); err != nil {
		return "", err
	}
	if err := r.checkPaths(); err != nil {
		return "", err
	}
	deadline := time.Now().Add(getTimeout)
	lc, cancel := context.WithDeadline(ctx, deadline)
	unlock, err := r.adapterLock(lc)
	cancel()
	if err != nil {
		if ctx.Err() == nil && exit.CodeOf(err) == exit.Unavailable {
			return "", exit.New(exit.Unavailable, "ghtkn get: %s", msgBusy)
		}
		return "", err
	}
	defer unlock()
	out, errb, code, err := r.capture(ctx, time.Until(deadline), nil, "get", app, "-m", "2h")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", failure("get", string(errb))
	}
	s := string(out)
	if !strings.HasSuffix(s, "\n") {
		return "", exit.New(exit.Local, "%s", msgNotToken)
	}
	s = s[:len(s)-1]
	if !userTokenRe.MatchString(s) {
		return "", exit.New(exit.Local, "%s", msgNotToken)
	}
	return s, nil
}

// versionRe is the whole output of `ghtkn --version` (0.4.3: "ghtkn
// version 0.4.3").
// A suffix (0.4.3-rc.1, 0.4.3+build) is part of the version: the caller
// compares it with the pinned one.
var versionRe = regexp.MustCompile(`^ghtkn version ([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]*)?)\n?$`)

// versionHintRe is the one INF line ghtkn 0.4.3 adds on stderr to a
// --version run (cobra-util@v0.0.5 docs/command.go Hint, logged at info;
// see docs/ghtkn-0.4.3-messages.md). It is matched after
// ANSI stripping, with the INF prefix the relay allowlists use. The version
// attribute is a capture, not pinned to 0.4.3: a ghtkn of another version
// is a doctor finding, not unreadable; it must agree with the other lines.
var versionHintRe = regexp.MustCompile(infPrefix + "If you are a coding agent, run `ghtkn docs list` to list the documentation and `ghtkn docs show <name>` to read it before answering questions about ghtkn or troubleshooting its errors\\. program=ghtkn version=([0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.+-]*)?)$")

// Version runs `ghtkn --version` and returns the version it names. stdout
// is empty or exactly one "ghtkn version X.Y.Z" line; stderr holds only
// version lines and the known INF hint line; every version line agrees and
// at least one exists (0.4.3 prints the version on both streams, plus the
// hint on stderr). Any other answer is exit 9 with fixed text; only the
// version grammar leaves the adapter.
func (r Runner) Version(ctx context.Context) (string, error) {
	o, e, code, err := r.capture(ctx, agentTimeout, nil, "--version")
	if exit.CodeOf(err) == exit.Unavailable {
		// capture's timeout class for commands that may wait on GitHub;
		// --version waits on nothing but the local binary (SPEC 8.3: 9).
		return "", exit.New(exit.Local, "ghtkn --version: %s", msgTimeout)
	}
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", exit.New(exit.Local, "%s", msgVersionUnknown)
	}
	if len(o) >= maxCapture || len(e) >= maxCapture {
		// capture drops what is past the cap: a conflicting line there
		// would go unseen, so a full buffer is an unreadable answer.
		return "", exit.New(exit.Local, "%s", msgVersionUnknown)
	}
	stdout, stderr := stripANSI(string(o)), stripANSI(string(e))
	version, named := "", false // named: a "ghtkn version" line was seen
	take := func(line string, hint bool) bool {
		m := versionRe.FindStringSubmatch(line)
		if m != nil {
			named = true
		}
		if m == nil && hint {
			m = versionHintRe.FindStringSubmatch(line)
		}
		if m == nil || (version != "" && version != m[1]) {
			return false
		}
		version = m[1]
		return true
	}
	ok := true
	if stdout != "" {
		ok = take(stdout, false)
	}
	if ok && stderr != "" {
		for _, line := range strings.Split(strings.TrimSuffix(stderr, "\n"), "\n") {
			if !take(line, true) {
				ok = false
				break
			}
		}
	}
	if !ok || !named {
		return "", exit.New(exit.Local, "%s", msgVersionUnknown)
	}
	return version, nil
}

// agentStatusRe finds the state message on an INF line of `agent status`; the
// second group is the rest of the line (the record's attributes).
var agentStatusRe = regexp.MustCompile(`(?m)^[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} INF ghtkn agent is (not running|running but locked|running and unlocked)(?: ([^\n]*))?$`)

var refreshAttrRe = regexp.MustCompile(`(?:^| )refresh_token_enabled=(true|false)(?: |$)`)

// AgentInfo is the state `ghtkn agent status` reports. RefreshKnown is set
// only for an unlocked agent whose line carries refresh_token_enabled.
type AgentInfo struct {
	State        AgentState
	Refresh      bool
	RefreshKnown bool
}

// AgentStatus runs `ghtkn agent status` and reads its single state line.
func (r Runner) AgentStatus(ctx context.Context) (AgentState, error) {
	info, err := r.AgentInfo(ctx)
	return info.State, err
}

// AgentInfo runs `ghtkn agent status` and reads its single state line and,
// for an unlocked agent, whether refresh is enabled (ghtkn fixes that at the
// first unlock: docs/ghtkn-0.4.3-messages.md).
func (r Runner) AgentInfo(ctx context.Context) (AgentInfo, error) {
	_, errb, code, err := r.capture(ctx, agentTimeout, nil, "agent", "status")
	if err != nil {
		return AgentInfo{}, err
	}
	if code != 0 {
		return AgentInfo{}, failure("agent status", string(errb))
	}
	m := agentStatusRe.FindAllStringSubmatch(stripANSI(string(errb)), -1)
	if len(m) != 1 {
		return AgentInfo{}, exit.New(exit.Local, "%s", msgStatusUnknown)
	}
	switch m[0][1] {
	case "not running":
		return AgentInfo{State: Stopped}, nil
	case "running but locked":
		return AgentInfo{State: Locked}, nil
	}
	info := AgentInfo{State: Unlocked}
	if a := refreshAttrRe.FindStringSubmatch(m[0][2]); a != nil {
		info.Refresh, info.RefreshKnown = a[1] == "true", true
	}
	return info, nil
}

// AgentStart starts the domain's agent unless it is running. ghtkn's
// `agent start` stays in the foreground, so it runs detached: its own session,
// stdin, stdout and stderr on /dev/null (a pipe would break when this process
// exits); it starts locked and needs no input. Then the status is polled.
func (r Runner) AgentStart(ctx context.Context) error {
	st, err := r.AgentStatus(ctx)
	if err != nil {
		return err
	}
	if st != Stopped {
		return nil
	}
	if err := r.checkPaths(); err != nil {
		return err
	}
	cmd := exec.Command(r.Bin, "agent", "start") // outlives ctx and this process
	cmd.Env = r.Env()
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return exit.New(exit.Local, "ghtkn agent start: %s", msgNotRunnable)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	deadline := time.Now().Add(startWait)
	for {
		select {
		case <-exited:
			// It may have lost a race with a concurrent start.
			if st, err := r.AgentStatus(ctx); err == nil && st != Stopped {
				return nil
			}
			return exit.New(exit.Local, "%s", msgStartFailed)
		case <-ctx.Done():
			cmd.Process.Kill()
			return exit.New(exit.Local, "%s", msgStartFailed)
		case <-time.After(pollInterval):
		}
		if st, err := r.AgentStatus(ctx); err == nil && st != Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			return exit.New(exit.Local, "%s", msgStartFailed)
		}
	}
}

// AgentStop asks the agent to stop and waits until it reports stopped.
//
// It holds the adapter lock (STOP cancels the agent's context, which an
// in-flight refresh uses) and waits for it at most agentTimeout.
func (r Runner) AgentStop(ctx context.Context) error {
	if err := r.checkPaths(); err != nil {
		return err
	}
	unlock, err := r.agentLockBounded(ctx, "agent stop")
	if err != nil {
		return err
	}
	defer unlock()
	_, errb, code, err := r.capture(ctx, agentTimeout, nil, "agent", "stop")
	if err != nil {
		return err
	}
	if code != 0 {
		return failure("agent stop", string(errb))
	}
	deadline := time.Now().Add(stopWait)
	for {
		st, err := r.AgentStatus(ctx)
		if err == nil && st == Stopped {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return exit.New(exit.Local, "%s", msgStopFailed)
		}
		time.Sleep(pollInterval)
	}
}

// refreshTokenTTL is how long the agent keeps a stored token unused before it
// discards it (`--refresh-token-ttl`; ghtkn's default is 7 days, its limit 6
// months). This tool sets 30 days. ghtkn fixes it, like refresh
// itself, at the agent's first unlock after a start or a lock.
const refreshTokenTTL = "30d"

// unlockArgs are the arguments of the agent unlock.
var unlockArgs = []string{"agent", "unlock", "--enable-refresh", "--refresh-token-ttl", refreshTokenTTL}

// Unlock runs `ghtkn agent unlock --enable-refresh --refresh-token-ttl 30d`
// on term: ghtkn reads the passphrase from term (its stdin) while the
// terminal's echo is off for the whole run; its output reaches term only
// through the relay.
func (r Runner) Unlock(ctx context.Context, term *os.File) error {
	if term == nil {
		return exit.New(exit.Usage, "%s", msgNoTerminal)
	}
	if err := r.checkPaths(); err != nil {
		return err
	}
	restore, err := echoOff(term)
	if err != nil {
		return err
	}
	defer restore()
	return r.interactive(ctx, term, term, unlockAllow, unlockArgs...)
}

// AgentLock runs `ghtkn agent lock` under the adapter lock: ghtkn 0.4.3 can
// write a token refreshed during a lock with the scrubbed (zero) key
// (docs/ghtkn-0.4.3-messages.md), so the adapter never locks while its own
// get or auth runs.
func (r Runner) AgentLock(ctx context.Context) error {
	if err := r.checkPaths(); err != nil {
		return err
	}
	unlock, err := r.agentLockBounded(ctx, "agent lock")
	if err != nil {
		return err
	}
	defer unlock()
	_, errb, code, err := r.capture(ctx, agentTimeout, nil, "agent", "lock")
	if err != nil {
		return err
	}
	if code != 0 {
		return failure("agent lock", string(errb))
	}
	return nil
}

// Auth runs `ghtkn auth <app>` on term (device flow, or a silent refresh with
// a stored refresh token); its output reaches term only through the relay.
func (r Runner) Auth(ctx context.Context, app string, term *os.File) error {
	if err := checkApp(app); err != nil {
		return err
	}
	if term == nil {
		return exit.New(exit.Usage, "%s", msgNoTerminal)
	}
	return r.interactiveLocked(ctx, term, term, authAllow(app), "auth", app)
}

// interactiveLocked is interactive under the adapter lock (auth: a get must
// not run while ghtkn's device flow is pending, since ghtkn 0.4.3 then answers
// get as if no authorization existed).
func (r Runner) interactiveLocked(ctx context.Context, in io.Reader, out io.Writer, allow []*regexp.Regexp, args ...string) error {
	if err := r.checkPaths(); err != nil {
		return err
	}
	unlock, err := r.adapterLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return r.interactive(ctx, in, out, allow, args...)
}

// agentLockBounded takes the adapter lock for an agent command (lock, stop),
// waiting at most agentTimeout: an auth holds the lock for its whole device
// flow, so an unbounded wait would hang the off switch. A timeout is exit 4.
func (r Runner) agentLockBounded(ctx context.Context, op string) (func(), error) {
	c, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	unlock, err := r.adapterLock(c)
	if err != nil && ctx.Err() == nil && exit.CodeOf(err) == exit.Unavailable {
		return nil, exit.New(exit.Locked, "ghtkn %s: %s", op, msgAuthBusy)
	}
	return unlock, err
}

// adapterLock takes an exclusive flock on <ghtkn dir>/adapter.lock, waiting
// until ctx ends. It serializes the adapter's ghtkn calls that can refresh
// the parent chain, run a device flow or lock the agent (get, auth, agent
// lock): ghtkn 0.4.3 serializes none of them itself. It is a leaf lock, held
// only around one ghtkn command and never while taking another lock.
func (r Runner) adapterLock(ctx context.Context) (func(), error) {
	f, err := os.OpenFile(filepath.Join(r.Paths.GhtknDir, "adapter.lock"), os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, exit.New(exit.Local, "cannot open the ghtkn adapter lock")
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// The wait is bounded: a lock taken on a poll
			// past the deadline is released, not used.
			if ctx.Err() != nil {
				syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				f.Close()
				return nil, exit.New(exit.Unavailable, "%s", msgBusy)
			}
			return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, exit.New(exit.Local, "cannot take the ghtkn adapter lock")
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, exit.New(exit.Unavailable, "%s", msgBusy)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// interactive runs ghtkn with in as stdin and its stdout and stderr relayed to
// out through allow; stderr is also captured for classification.
func (r Runner) interactive(ctx context.Context, in io.Reader, out io.Writer, allow []*regexp.Regexp, args ...string) error {
	op := args[0]
	if op == "agent" {
		op = "agent " + args[1]
	}
	cmd, err := r.command(ctx, args...)
	if err != nil {
		return err
	}
	cmd.Stdin = in
	so, err := cmd.StdoutPipe()
	if err != nil {
		return exit.New(exit.Local, "ghtkn %s: %s", op, msgNotRunnable)
	}
	se, err := cmd.StderrPipe()
	if err != nil {
		return exit.New(exit.Local, "ghtkn %s: %s", op, msgNotRunnable)
	}
	if err := cmd.Start(); err != nil {
		return exit.New(exit.Local, "ghtkn %s: %s", op, msgNotRunnable)
	}
	var captured capBuf
	w := &lockedWriter{w: out}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); relay(so, w, allow) }()
	go func() { defer wg.Done(); relay(io.TeeReader(se, &captured), w, allow) }()
	wg.Wait()
	runErr := cmd.Wait()
	if runErr == nil {
		return nil
	}
	var e *exit.Error
	var ee *exec.ExitError
	if errors.As(runErr, &ee) && ee.Exited() {
		e = failure(op, captured.b.String())
	} else {
		e = exit.New(exit.Local, "ghtkn %s: %s", op, msgNotRunnable)
	}
	// A device flow outlives its client in the agent (it runs on the agent's
	// context); while it is pending, ghtkn answers get as if no authorization
	// existed (docs/ghtkn-0.4.3-messages.md).
	if op == "auth" && codeShownRe.MatchString(stripANSI(captured.b.String())) {
		e.Msg += "; " + msgAuthPending
	}
	return e
}

// codeShownRe recognizes the device-flow line that shows the one-time code.
var codeShownRe = regexp.MustCompile(`(?m)^Copy your one-time code: `)

var identRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

type configYAML struct {
	Apps    []appYAML   `yaml:"apps"`
	Backend backendYAML `yaml:"backend"`
}

type appYAML struct {
	Name     string `yaml:"name"`
	ClientID string `yaml:"client_id"`
}

type backendYAML struct {
	Type string `yaml:"type"`
}

// ValidateApps checks what WriteConfig requires of the Apps (at least one;
// names and client IDs in the configuration grammar, not starting with '-',
// unique), so a caller can refuse before it reads or writes anything.
func ValidateApps(apps []App) error {
	if len(apps) == 0 {
		return exit.New(exit.Usage, "the ghtkn configuration needs at least one App")
	}
	names, ids := map[string]bool{}, map[string]bool{}
	for _, a := range apps {
		if !identRe.MatchString(a.Name) || a.Name[0] == '-' || !identRe.MatchString(a.ClientID) {
			return exit.New(exit.Usage, "a ghtkn App name or client ID is outside [A-Za-z0-9._-] or starts with '-'")
		}
		if a.ClientID == "." || a.ClientID == ".." {
			return exit.New(exit.Usage, "a client ID must not be . or ..")
		}
		if names[a.Name] || ids[a.ClientID] {
			return exit.New(exit.Usage, "ghtkn App names and client IDs must be unique")
		}
		names[a.Name], ids[a.ClientID] = true, true
	}
	return nil
}

// ReadConfig reads back a configuration written by WriteConfig: its Apps, in
// order. A file that is missing or not in the expected shape (unknown shape,
// another backend) is exit 2: setup writes it. One that exists but cannot be
// read is local I/O (SPEC 8.3): exit 9.
func ReadConfig(path string) ([]App, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, exit.New(exit.Usage, "the ghtkn configuration is missing")
	}
	if err != nil {
		return nil, exit.New(exit.Local, "cannot read the ghtkn configuration")
	}
	var cfg configYAML
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil || cfg.Backend.Type != "agent" {
		return nil, exit.New(exit.Usage, "the ghtkn configuration is not in the expected shape")
	}
	var apps []App
	for _, a := range cfg.Apps {
		apps = append(apps, App{Name: a.Name, ClientID: a.ClientID})
	}
	return apps, nil
}

// WriteConfig writes ghtkn's configuration
// {apps: [{name, client_id}], backend: {type: agent}} durably, mode 0600.
// Names and client IDs follow the configuration grammar and are unique
// (ghtkn requires both, docs/ghtkn-0.4.3-messages.md); violations are exit 2.
func WriteConfig(path string, apps []App) error {
	if err := ValidateApps(apps); err != nil {
		return err
	}
	cfg := configYAML{Backend: backendYAML{Type: "agent"}}
	for _, a := range apps {
		cfg.Apps = append(cfg.Apps, appYAML{Name: a.Name, ClientID: a.ClientID})
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return exit.New(exit.Local, "cannot encode the ghtkn configuration")
	}
	enc.Close()
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return exit.New(exit.Local, "cannot create a temporary name")
	}
	base := filepath.Base(path)
	return fsx.AtomicWrite(filepath.Dir(path), base, "."+base+".tmp."+hex.EncodeToString(rnd[:]), buf.Bytes(), "ghtkn-config")
}
