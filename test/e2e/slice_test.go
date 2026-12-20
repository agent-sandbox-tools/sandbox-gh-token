//go:build darwin && testhooks

package e2e

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

const (
	passphrase = "e2e-agent-passphrase-not-a-secret"
	promptLine = "Enter the agent passphrase: "
)

var uuidLine = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n$`)

// want fails the test unless code is the expected exit code.
func want(t *testing.T, step string, code, wantCode int, stdout, stderr []byte) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("%s: exit %d, want %d (stdout %d bytes, stderr %q)", step, code, wantCode, len(stdout), Redact(stderr))
	}
}

// unlockScript is ghtkn's `agent unlock` on a locked agent: the passphrase
// prompt, one line read, the unlocked line.
func unlockScript() map[string][]Resp {
	return map[string][]Resp{
		"agent status": Status(StLocked, StUnlocked),
		"agent unlock": {{Steps: []Step{Err(promptLine), {ReadLine: true}, Err("\n" + Inf("ghtkn agent unlocked", "refresh_token_enabled=true"))}}},
	}
}

// authScript is ghtkn's device flow (allowlisted lines) for the App.
func authScript() []Resp {
	return []Resp{{Steps: []Step{
		Err("App Name: " + appName + "\n"),
		Err("The application uses the device flow to generate your GitHub User Access Token.\n"),
		Err("Copy your one-time code: ABCD-1234\n"),
		Err("This code is valid until 2026-11-22T12:00:00Z\n"),
		Err("Open the following URL in your browser and enter the one-time code above:\n"),
		Err("https://github.com/login/device\n"),
	}}}
}

// prepare runs setup, agent start, unlock and auth (all exit 0).
func prepare(t *testing.T, e *Env, extra func(map[string][]Resp)) {
	t.Helper()
	add := func(m map[string][]Resp) map[string][]Resp {
		if extra != nil {
			extra(m)
		}
		return m
	}
	out, errb, code := e.Run("setup", "--domain", Domain)
	want(t, "setup", code, 0, out, errb)
	if !strings.Contains(string(out), "setup of domain "+Domain+" is complete") {
		t.Errorf("setup stdout %q", Redact(out))
	}

	e.SetGhtkn(add(map[string][]Resp{"agent status": Status(StNotRunning, StLocked), "agent start": {{}}}))
	out, errb, code = e.Run("agent", "start", "--domain", Domain)
	want(t, "agent start", code, 0, out, errb)
	if !strings.Contains(string(out), "running, locked") {
		t.Errorf("agent start stdout %q", Redact(out))
	}

	e.SetGhtkn(add(unlockScript()))
	out, errb, scr, code := e.RunTerm([]Answer{{promptLine, passphrase}}, "unlock", "--domain", Domain)
	want(t, "unlock", code, 0, out, errb)
	if !strings.Contains(string(out), "ghtkn agent unlocked (refresh enabled)") || !strings.Contains(string(scr), promptLine) {
		t.Errorf("unlock stdout %q screen %q", Redact(out), Redact(scr))
	}
	if strings.Contains(string(scr), passphrase) {
		t.Error("unlock: the passphrase was echoed")
	}

	e.SetGhtkn(add(map[string][]Resp{"auth": authScript(), "get": Parent(testkit.CanaryParent)}))
	out, errb, scr, code = e.RunTerm(nil, "auth", "--domain", Domain, "--account", "example-org")
	want(t, "auth", code, 0, out, errb)
	if !strings.Contains(string(out), "auth ok: user "+strconv.Itoa(userID)) || !strings.Contains(string(scr), "Copy your one-time code: ABCD-1234") {
		t.Errorf("auth stdout %q screen %q", Redact(out), Redact(scr))
	}
}

// slice runs the rest of the slice on sandbox: status (0), register {A,B}
// pr (fakesbx runs the helper with an empty environment), the helper again
// through fakesbx, status (3), close --stop, status (0). It returns the
// binding ID.
func slice(t *testing.T, e *Env, sandbox string) string {
	t.Helper()
	out, errb, code := e.Run("status", "--sandbox", sandbox)
	want(t, "status before", code, 0, out, errb)
	if string(out) != "free\n" {
		t.Errorf("status before: %q", Redact(out))
	}

	mints, helpers := e.W.Minted(), len(e.Helpers())
	out, errb, code = e.Run("register", "--domain", Domain, "--sandbox", sandbox, "--repo", "example-org/alpha", "--repo", "example-org/beta", "--kind", "user", "--profile", "pr")
	want(t, "register", code, 0, out, errb)
	if !uuidLine.Match(out) {
		t.Fatalf("register stdout is not a binding ID (%d bytes)", len(out))
	}
	id := strings.TrimSuffix(string(out), "\n")
	if got := e.W.Minted(); got != mints+1 {
		t.Errorf("register minted %d children, want 1", got-mints)
	}
	child := testkit.CanaryChild(mints + 1)
	hs := e.Helpers()
	if len(hs) != helpers+1 {
		t.Fatalf("fakesbx ran the helper %d times during register, want 1", len(hs)-helpers)
	}
	checkHelper(t, e, hs[len(hs)-1], id, child)

	_, errb, code = e.RunSbx("credential", "--sandbox", sandbox)
	want(t, "token by fakesbx", code, 0, nil, errb)
	hs = e.Helpers()
	if len(hs) != helpers+2 {
		t.Fatalf("fakesbx ran the helper %d times, want 2", len(hs)-helpers)
	}
	checkHelper(t, e, hs[len(hs)-1], id, child)
	if got := e.W.Minted(); got != mints+1 {
		t.Errorf("the second token minted again (%d children)", got-mints)
	}

	out, errb, code = e.Run("status", "--sandbox", sandbox)
	want(t, "status held", code, 3, out, errb)
	if string(out) != "held "+Domain+" "+id+" active\n" {
		t.Errorf("status held: %q", Redact(out))
	}

	out, errb, code = e.Run("close", "--domain", Domain, "--binding", id, "--stop")
	want(t, "close --stop", code, 0, out, errb)
	if len(out) != 0 {
		t.Errorf("close stdout %q", Redact(out))
	}
	if !e.W.IsRevoked(child) {
		t.Error("close did not revoke the child")
	}
	st := e.ReadSbx()
	if _, ok := st.Scoped[sandbox]["github"]; ok {
		t.Error("close left the scoped github secret")
	}
	for _, s := range st.Sandboxes {
		if s.Name == sandbox && s.Status != "stopped" {
			t.Errorf("close --stop: sandbox %s is %s", sandbox, s.Status)
		}
	}

	out, errb, code = e.Run("status", "--sandbox", sandbox)
	want(t, "status after", code, 0, out, errb)
	if string(out) != "free\n" {
		t.Errorf("status after: %q", Redact(out))
	}
	return id
}

// checkHelper: fakesbx ran exactly the registered command, with an empty
// environment, and it printed the expected child (compared by fingerprint).
func checkHelper(t testing.TB, e *Env, h testkit.Call, id, child string) {
	t.Helper()
	wantArgs := []string{e.Bin, "token", "--domain", Domain, "--binding", id}
	if strings.Join(h.Args, " ") != strings.Join(wantArgs, " ") {
		t.Errorf("helper command %s, want %s", redactList(h.Args), redactList(wantArgs))
	}
	if len(h.Env) != 0 {
		t.Errorf("helper environment %s, want empty", redactList(h.Env))
	}
	if h.Exit == nil || *h.Exit != 0 || h.Signal != 0 || h.Stderr != "" {
		t.Errorf("helper exit %s signal %d stderr %q", exitText(h.Exit), h.Signal, Redact([]byte(h.Stderr)))
	}
	if h.OutFP != exit.Fingerprint(child) {
		t.Errorf("helper printed fingerprint %s, want %s", h.OutFP, exit.Fingerprint(child))
	}
}

func TestSliceHappyPath(t *testing.T) {
	e := New(t)
	prepare(t, e, nil)
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParent)})
	slice(t, e, "sbx-test-1")
	// New's cleanup runs AssertNoLeak and AssertDecoyUntouched.
}

// TestHelperUsesHooksFileWithEmptyEnv: the helper that fakesbx starts with
// an empty environment (in a fresh working directory) finds the temporary
// home, the fakes and the fake GitHub through its hooks file alone. The real
// home is closed to every process by the sandbox profile (outside the
// temporary home nothing of it can be read, written or executed, except
// ~/.CFUserTextEncoding and the metadata of the folders down to
// $SGT_E2E_ROOT), so a helper falling back to it is killed; the decoy home that the other
// processes get as $HOME holds canary files whose access times prove nobody
// read them (makeDecoy proves on each file that a read moves its access
// time; a stat or a listing of the decoy home is not detected).
func TestHelperUsesHooksFileWithEmptyEnv(t *testing.T) {
	e := New(t)
	out, errb, code := e.Run("setup", "--domain", Domain)
	want(t, "setup", code, 0, out, errb)
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParent)})

	out, errb, code = e.Run("register", "--domain", Domain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr")
	want(t, "register", code, 0, out, errb)
	if !uuidLine.Match(out) {
		t.Fatalf("register stdout is not a binding ID (%d bytes)", len(out))
	}
	id := strings.TrimSuffix(string(out), "\n")
	_, errb, code = e.RunSbx("credential", "--sandbox", "sbx-test-1")
	want(t, "token by fakesbx", code, 0, nil, errb)

	hs := e.Helpers()
	if len(hs) != 2 {
		t.Fatalf("helper runs %d, want 2", len(hs))
	}
	for _, h := range hs {
		checkHelper(t, e, h, id, testkit.CanaryChild(1))
	}
	// Every ghtkn call (those of the helper included) ran with the pinned
	// environment under the temporary home.
	calls := e.GhtknCalls()
	if len(calls) < 3 {
		t.Errorf("ghtkn calls %d, want register's and both helper runs'", len(calls))
	}
	for _, c := range calls {
		if !contains(c.Env, "HOME="+e.Home) {
			t.Errorf("ghtkn %s ran without HOME=%s", redactList(c.Args), e.Home)
		}
	}
	if e.W.Minted() != 1 {
		t.Errorf("mints %d, want 1", e.W.Minted())
	}
	// New's cleanup runs AssertDecoyUntouched and AssertNoLeak.
}

// redactList is a list of arguments or environment entries for a failure
// message, canaries redacted.
func redactList(l []string) string {
	q := make([]string, len(l))
	for i, v := range l {
		q[i] = strconv.Quote(Redact([]byte(v)))
	}
	return "[" + strings.Join(q, " ") + "]"
}

func exitText(p *int) string {
	if p == nil {
		return "(none)"
	}
	return strconv.Itoa(*p)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestHelperFailuresAreFlagged: fakesbx keeps a helper's exit status, and
// the harness flags a helper the profile killed (an executable outside the
// allowlist) apart from one that could not be started.
func TestHelperFailuresAreFlagged(t *testing.T) {
	e := New(t)
	for _, c := range []struct {
		name, cmd, finding string
	}{
		{"killed by the profile", "/bin/echo x", "was killed: the sandbox profile refused an access"},
		{"cannot be started", "/nonexistent/sgt-helper token", "could not start a helper"},
	} {
		e.UpdateSbx(func(s *SbxState) { s.Scoped = map[string]map[string]string{"sbx-test-1": {"github": c.cmd}} })
		_, errb, code := e.RunSbx("credential", "--sandbox", "sbx-test-1")
		want(t, c.name+": fakesbx credential", code, 1, nil, errb)
		fs := helperFindings(e.Helpers())
		if len(fs) != 1 || !strings.Contains(fs[0], c.finding) {
			t.Errorf("%s: findings %q, want one with %q", c.name, fs, c.finding)
		}
		// Expected here: move the log aside (it is still checked for leaks),
		// so New's cleanup does not report it.
		e.archiveCalls(e.Sbx)
	}
}
