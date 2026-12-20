package ghtkn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// ---------------------------------------------------------------------------
// Test plumbing: the fake ghtkn and its script / call log.

var (
	fakeOnce  sync.Once
	fakeBuilt string
	fakeErr   error
	fakeDir   string
)

func TestMain(m *testing.M) {
	if os.Getenv("SGT_GHTKN_PTY_CHILD") != "" {
		ptyChild()
		os.Exit(0)
	}
	code := m.Run()
	if fakeDir != "" {
		os.RemoveAll(fakeDir)
	}
	os.Exit(code)
}

// fakeBin builds fakeghtkn once and copies it into a fresh directory, so each
// test has its own script and call log next to its own executable.
func fakeBin(t *testing.T) string {
	t.Helper()
	fakeOnce.Do(func() {
		fakeDir, fakeErr = os.MkdirTemp("", "fakeghtkn")
		if fakeErr != nil {
			return
		}
		fakeBuilt = filepath.Join(fakeDir, "fakeghtkn")
		cmd := exec.Command("go", "build", "-o", fakeBuilt, "github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit/cmd/fakeghtkn")
		cmd.Stderr = os.Stderr
		fakeErr = cmd.Run()
	})
	if fakeErr != nil {
		t.Fatalf("building fakeghtkn: %v", fakeErr)
	}
	b, err := os.ReadFile(fakeBuilt)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "ghtkn")
	if err := os.WriteFile(dst, b, 0o700); err != nil {
		t.Fatal(err)
	}
	return dst
}

type fakeStep struct {
	Stdout   *string `json:"stdout,omitempty"`
	Stderr   *string `json:"stderr,omitempty"`
	ReadLine bool    `json:"read_line,omitempty"`
	SleepMS  int     `json:"sleep_ms,omitempty"`
	HoldMS   int     `json:"hold_ms,omitempty"`
}

type fakeResp struct {
	Steps []fakeStep `json:"steps"`
	Exit  int        `json:"exit"`
	Block bool       `json:"block,omitempty"`
}

func out(s string) fakeStep  { return fakeStep{Stdout: &s} }
func errw(s string) fakeStep { return fakeStep{Stderr: &s} }

func setScript(t *testing.T, bin string, responses map[string][]fakeResp) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"responses": responses})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin+".script.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(bin + ".calls.jsonl")
}

type fakeCall struct {
	Key  string   `json:"key"`
	Args []string `json:"args"`
	Env  []string `json:"env"`
	PID  int      `json:"pid"`
}

func calls(t *testing.T, bin string) []fakeCall {
	t.Helper()
	b, err := os.ReadFile(bin + ".calls.jsonl")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var cs []fakeCall
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var c fakeCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	return cs
}

// shortGhtknDir returns a ghtkn state directory inside t.TempDir() reached
// through a short symlink, so the agent socket path stays under the macOS
// limit of 103 bytes whatever the test name.
func shortGhtknDir(t *testing.T) string {
	t.Helper()
	real := filepath.Join(t.TempDir(), "ghtkn")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp("", "g")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	link := filepath.Join(base, "d")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	return link
}

func testRunner(t *testing.T) (Runner, string) {
	t.Helper()
	bin := fakeBin(t)
	home := t.TempDir()
	return Runner{Bin: bin, Paths: config.Paths{Home: home, GhtknDir: shortGhtknDir(t), Ghtkn: bin}}, bin
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// tint-style log lines as ghtkn 0.4.3 writes them (colours always on).
// The logger's own attributes (program, version) come before the record's.
func infLine(msg string, attrs ...string) string {
	l := "\x1b[2mNov 21 01:24:29.005\x1b[0m \x1b[92mINF\x1b[0m " + msg + " \x1b[2mprogram=\x1b[0mghtkn \x1b[2mversion=\x1b[0m0.4.3"
	for _, a := range attrs {
		k, v, _ := strings.Cut(a, "=")
		l += " \x1b[2m" + k + "=\x1b[0m" + v
	}
	return l + "\n"
}

func errLine(chain string) string {
	return "\x1b[2mNov 21 01:24:29.005\x1b[0m \x1b[91mERR\x1b[0m ghtkn failed \x1b[2mprogram=\x1b[0mghtkn \x1b[2mversion=\x1b[0m0.4.3 \x1b[2merror=\x1b[0m" + strconv.Quote(chain) +
		" \x1b[2mhelp=\x1b[0m\"Run `ghtkn docs list` to see documentation\"\n"
}

// Phrases from docs/ghtkn-0.4.3-messages.md.
const (
	msgLocked       = "the ghtkn agent is locked. Unlocking it requires a passphrase entered in an interactive terminal, which a background or non-interactive process can't do. If you are a coding agent, do NOT try to unlock it yourself; instead, ask the user to run `ghtkn agent unlock` in their own interactive terminal"
	msgNotRunning   = "the ghtkn agent is not running; run 'ghtkn agent start'"
	msgDisableFlow  = "no valid GitHub App User access token is available, and none could be obtained without asking you: there is no usable refresh token either, so the only way left is the Device Flow. The Device Flow is only started by `ghtkn auth`, so that it is never started on your behalf, and it is interactive, so it can't be completed by a background or non-interactive process. If you are a coding agent, do NOT run `ghtkn get` yourself because it would fail the same way; instead, ask the user to run `ghtkn auth` in their own interactive terminal to authenticate"
	incidentWarning = "WARNING: ghtkn agent: a still-valid refresh token failed to refresh for GitHub App Iv23liEXAMPLE0000001. This can happen if the refresh token was leaked and used from elsewhere, or the app's authorization was revoked. If you did not expect this, treat it as a possible security incident: revoke this app's tokens, or suspend or uninstall the GitHub App.\n"
)

func getChain(inner string) string {
	return "get or create access token: get or create token: get an active token from the backend: " + inner
}

// ---------------------------------------------------------------------------

func TestEnvIsPinned(t *testing.T) {
	r, bin := testRunner(t) // before the caller environment below is set
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GHTKN_GITHUB_TOKEN"} {
		t.Setenv(k, testkit.CanaryParent)
	}
	t.Setenv("GHTKN_APP", "evil")
	t.Setenv("GHTKN_LOG_LEVEL", "debug")
	t.Setenv("GHTKN_OUTPUT_FORMAT", "json")
	t.Setenv("XDG_CONFIG_HOME", "/evil")
	t.Setenv("XDG_RUNTIME_DIR", "/evil")
	t.Setenv("XDG_CACHE_HOME", "/evil")
	t.Setenv("HTTPS_PROXY", "http://evil.invalid")
	t.Setenv("HOME", "/evil")
	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{out("ghu_x\n")}}}})
	if _, err := r.Get(ctx(t), "app"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	cs := calls(t, bin)
	if len(cs) != 1 {
		t.Fatalf("calls: %d", len(cs))
	}
	got := slices.Clone(cs[0].Env)
	want := slices.Clone(r.Env())
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("subprocess environment\n got %q\nwant %q", got, want)
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	d := r.Paths.GhtknDir
	exact := []string{
		"HOME=" + r.Paths.Home,
		"PATH=/usr/bin:/bin",
		"USER=" + u.Username,
		"TERM=dumb",
		"GHTKN_BACKEND=agent",
		"GHTKN_CONFIG=" + filepath.Join(d, "ghtkn.yaml"),
		"GHTKN_AGENT_SOCKET=" + filepath.Join(d, "agent.sock"),
		"GHTKN_AGENT_TOKEN_DIR=" + filepath.Join(d, "tokens"),
		"GHTKN_AGENT_KEY=" + filepath.Join(d, "key"),
		"GHTKN_OPEN_BROWSER=false",
	}
	if !slices.Equal(r.Env(), exact) {
		t.Errorf("Env()\n got %q\nwant %q", r.Env(), exact)
	}
	for _, kv := range cs[0].Env {
		for _, bad := range []string{"GH_TOKEN=", "GITHUB_TOKEN=", "GHTKN_GITHUB_TOKEN=", "GHTKN_APP=", "GHTKN_LOG_LEVEL=", "GHTKN_OUTPUT_FORMAT=", "XDG_", "HTTPS_PROXY="} {
			if strings.HasPrefix(kv, bad) {
				t.Errorf("caller variable passed through: %s", strings.SplitN(kv, "=", 2)[0])
			}
		}
	}
	testkit.AssertNoLeak(t, "subprocess env", []byte(strings.Join(cs[0].Env, "\n")))
}

func TestGetArgsAndValidation(t *testing.T) {
	r, bin := testRunner(t)
	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{out("ghu_x\n")}}}})
	tok, err := r.Get(ctx(t), "example-sandboxes")
	if err != nil || tok != "ghu_x" {
		t.Fatalf("Get = %q, %v", tok, err)
	}
	if cs := calls(t, bin); len(cs) != 1 || !slices.Equal(cs[0].Args, []string{"get", "example-sandboxes", "-m", "2h"}) {
		t.Fatalf("args: %+v", cs)
	}

	for name, stdout := range map[string]string{
		"server token":  "ghs_x\n",
		"empty":         "",
		"newline only":  "\n",
		"whitespace":    "ghu_a b\n",
		"two lines":     "ghu_a\nghu_b\n",
		"no newline":    "ghu_x",
		"carriage ret":  "ghu_x\r\n",
		"bare prefix":   "ghu_\n",
		"leading space": " ghu_x\n",
	} {
		setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{out(stdout)}}}})
		tok, err := r.Get(ctx(t), "app")
		if exit.CodeOf(err) != exit.Local || tok != "" {
			t.Errorf("%s: Get = %q, code %d", name, tok, exit.CodeOf(err))
		}
	}

	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{out("ghu_x\n")}}}})
	for _, app := range []string{"", "-m", "--help", "a b", "a\tb", "a\nb", "a\x01b", "a\x7fb", "a\u0085b", "a\u00a0b", "a\u2028b"} {
		if _, err := r.Get(ctx(t), app); exit.CodeOf(err) != exit.Usage {
			t.Errorf("app %q: code %d", app, exit.CodeOf(err))
		}
	}
	if cs := calls(t, bin); len(cs) != 0 {
		t.Errorf("a refused app name reached ghtkn: %d calls", len(cs))
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name   string
		stderr string
		want   exit.Code
	}{
		{"locked", errLine(getChain(msgLocked)), exit.Locked},
		{"not running", errLine(getChain(msgNotRunning)), exit.Locked},
		{"socket missing", errLine("query the agent status: " + msgNotRunning), exit.Locked},
		{"socket not connectable", errLine(getChain("connect to the ghtkn agent: dial unix /x/agent.sock: connect: permission denied")), exit.Locked},
		{"wrong passphrase", errLine("unlock the agent: incorrect passphrase"), exit.Locked},
		{"refresh token missing or expired", errLine("get or create access token: get or create token: create a GitHub App User Access Token: " + msgDisableFlow), exit.Rejected},
		// 0.4.3 reports a rejected refresh token with the same incident warning
		// as a 5xx or a timeout (docs/ghtkn-0.4.3-messages.md); SPEC 8.3 maps it to 7.
		{"refresh token rejected (incident)", incidentWarning + errLine("get or create access token: get or create token: create a GitHub App User Access Token: "+msgDisableFlow), exit.Unavailable},
		{"incident", incidentWarning, exit.Unavailable},
		{"network", errLine("create an access token: get or create token: create a GitHub App User Access Token: begin the device flow on the agent: begin the device flow through the backend: get an access token through the agent: start the device flow: send a request for device code: Post \"https://github.com/login/device/code\": dial tcp: lookup github.com: no such host"), exit.Unavailable},
		{"device code 502", errLine("get an access token through the agent: start the device flow: status code isn't 200 (502)"), exit.Unavailable},
		{"device code 429", errLine("get an access token through the agent: start the device flow: status code isn't 200 (429)"), exit.Unavailable},
		{"device code body cut off", errLine("get an access token through the agent: start the device flow: read response body: context deadline exceeded"), exit.Unavailable},
		{"phrase only in a path", errLine("read config: open /x/incorrect passphrase/the ghtkn agent is not running/ghtkn.yaml: no such file or directory"), exit.Local},
		{"device code 404", errLine("get an access token through the agent: start the device flow: status code isn't 200 (404)"), exit.Local},
		{"passphrase mismatch", errLine("passphrases do not match"), exit.Local},
		{"obsolete agent", errLine(getChain("the running ghtkn agent is older than this client and does not speak the current agent protocol.")), exit.Local},
		{"unknown", errLine("app is not found in the config"), exit.Local},
		{"empty", "", exit.Local},
		{"loose wording", errLine("ghtkn agent not running; locked out; refresh token expired; network error"), exit.Local},
	}
	for _, c := range cases {
		if got := Classify(c.stderr); got != c.want {
			t.Errorf("%s: Classify = %d, want %d", c.name, got, c.want)
		}
		plain := ansiRe.ReplaceAllString(c.stderr, "")
		if got := Classify(plain); got != c.want {
			t.Errorf("%s (no ANSI): Classify = %d, want %d", c.name, got, c.want)
		}
		if got := Classify(strings.ToUpper(plain)); got != c.want {
			t.Errorf("%s (upper case): Classify = %d, want %d", c.name, got, c.want)
		}
	}
	// Colour codes inside a phrase do not hide it.
	if got := Classify("the \x1b[1mghtkn agent\x1b[0m is \u009b31mlocked\u009b0m. Unlocking it requires a passphrase"); got != exit.Locked {
		t.Errorf("ANSI inside the phrase: %d", got)
	}
}

func TestSubprocessTextNeverSurfaces(t *testing.T) {
	r, bin := testRunner(t)
	canaries := strings.Join(testkit.AllCanaries(), " ") + " UNIQUE-SUBPROCESS-TEXT\n"
	resp := func(stderrPrefix string) []fakeResp {
		return []fakeResp{{Steps: []fakeStep{out(canaries), errw(stderrPrefix + canaries)}, Exit: 1}}
	}
	check := func(label string, err error, want exit.Code) {
		t.Helper()
		if exit.CodeOf(err) != want {
			t.Errorf("%s: code %d, want %d", label, exit.CodeOf(err), want)
		}
		if err == nil {
			return
		}
		msg := err.Error()
		testkit.AssertNoLeak(t, label, []byte(msg))
		for _, s := range []string{"UNIQUE-SUBPROCESS-TEXT", "Unlocking it requires", "ghtkn failed", "\x1b"} {
			if strings.Contains(msg, s) {
				t.Errorf("%s: subprocess text in error: %q", label, msg)
			}
		}
	}
	setScript(t, bin, map[string][]fakeResp{"get": resp("")})
	_, err := r.Get(ctx(t), "app")
	check("get unclassified", err, exit.Local)

	setScript(t, bin, map[string][]fakeResp{"get": resp(errLine(getChain(msgLocked)))})
	_, err = r.Get(ctx(t), "app")
	check("get locked", err, exit.Locked)

	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{out("ghs_" + testkit.CanaryParent + "\n"), errw(canaries)}}}})
	_, err = r.Get(ctx(t), "app")
	check("get bad stdout", err, exit.Local)

	setScript(t, bin, map[string][]fakeResp{"agent status": resp("")})
	_, err = r.AgentStatus(ctx(t))
	check("status", err, exit.Local)

	setScript(t, bin, map[string][]fakeResp{"agent status": {{Steps: []fakeStep{errw(canaries)}}}})
	_, err = r.AgentStatus(ctx(t))
	check("status unparsable", err, exit.Local)

	setScript(t, bin, map[string][]fakeResp{"agent stop": resp("")})
	check("stop", r.AgentStop(ctx(t)), exit.Local)

	in := strings.NewReader("")
	var term bytes.Buffer
	setScript(t, bin, map[string][]fakeResp{"agent unlock": resp(errLine("unlock the agent: incorrect passphrase"))})
	check("unlock", r.interactive(ctx(t), in, &term, unlockAllow, "agent", "unlock", "--enable-refresh"), exit.Locked)
	testkit.AssertNoLeak(t, "unlock relay", term.Bytes())

	term.Reset()
	setScript(t, bin, map[string][]fakeResp{"auth": resp("")})
	check("auth", r.interactive(ctx(t), in, &term, authAllow("app"), "auth", "app"), exit.Local)
	testkit.AssertNoLeak(t, "auth relay", term.Bytes())
	if strings.Contains(term.String(), "UNIQUE-SUBPROCESS-TEXT") {
		t.Errorf("relay forwarded unlisted text: %q", term.String())
	}
}

// syncBuf is a goroutine-safe buffer.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, get func() string, want string, d time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(get(), want) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestRelayAllowlist(t *testing.T) {
	pr, pw := io.Pipe()
	var dst syncBuf
	done := make(chan struct{})
	allow := append(slices.Clone(unlockAllow), authAllow("example-sandboxes")...)
	go func() { relay(pr, &dst, allow); close(done) }()

	// A prompt without a newline is forwarded before anything else arrives.
	io.WriteString(pw, "\x1b[0mEnter the agent ")
	io.WriteString(pw, "passphrase: ")
	if !waitFor(t, dst.String, "Enter the agent passphrase: ", 2*time.Second) {
		t.Fatalf("prompt without newline not forwarded: %q", dst.String())
	}
	io.WriteString(pw, "\n")
	io.WriteString(pw, infLine("ghtkn agent unlocked", "refresh_token_enabled=true"))
	io.WriteString(pw, "secret "+testkit.CanaryParent+"\n")
	io.WriteString(pw, "another "+testkit.CanaryKeychainPassword+"\n")
	io.WriteString(pw, "The application uses the device flow to generate your GitHub User Access Token.\n")
	io.WriteString(pw, "Copy your one-time code: WDJB-MJHT\n")
	io.WriteString(pw, "App Name: example-sandboxes\n")
	io.WriteString(pw, "This code is valid until 2026-11-21T10:15:00+01:00\n")
	io.WriteString(pw, "Open the following URL in your browser and enter the one-time code above:\n")
	io.WriteString(pw, "https://github.com/login/device?skip_account_picker=true\n")
	io.WriteString(pw, "https://github.com/login/device\n")
	io.WriteString(pw, "WDJB-MJHT\n")
	io.WriteString(pw, "https://github.com/login/device/../evil "+testkit.CanaryParent+"\n")
	io.WriteString(pw, "Copy your one-time code: "+testkit.CanaryParent+"\n")
	io.WriteString(pw, "Enter the agent passphrase: "+testkit.CanaryKeychainPassword+"\n")
	io.WriteString(pw, strings.Repeat("x", 10000)+testkit.CanaryParent) // long, no newline
	pw.Close()
	<-done

	got := dst.String()
	testkit.AssertNoLeak(t, "relay output", []byte(got))
	if strings.ContainsRune(got, 0x1b) {
		t.Errorf("ANSI forwarded: %q", got)
	}
	for _, want := range []string{
		"Enter the agent passphrase: \n",
		"INF ghtkn agent unlocked program=ghtkn version=0.4.3 refresh_token_enabled=true\n",
		"Copy your one-time code: WDJB-MJHT\n",
		"App Name: example-sandboxes\n",
		"This code is valid until 2026-11-21T10:15:00+01:00\n",
		"Open the following URL in your browser and enter the one-time code above:\n",
		"\nhttps://github.com/login/device?skip_account_picker=true\n",
		"\nhttps://github.com/login/device\n",
		"\nWDJB-MJHT\n",
		withheldLine,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in relay output:\n%s", want, got)
		}
	}
	if strings.Contains(got, withheldLine+withheldLine) {
		t.Errorf("consecutive withheld lines not collapsed:\n%s", got)
	}
	if strings.Contains(got, strings.Repeat("x", 100)) {
		t.Error("long unlisted line forwarded")
	}
}

func TestUnlockAndAuthRelayWithFake(t *testing.T) {
	r, bin := testRunner(t)
	setScript(t, bin, map[string][]fakeResp{
		"agent unlock": {{Steps: []fakeStep{
			errw(infLine("refresh tokens will be enabled for this agent")),
			errw("Enter the agent passphrase: "), {ReadLine: true}, errw("\n"),
			out(testkit.CanaryParent + "\n"),
			errw(infLine("ghtkn agent unlocked", "refresh_token_enabled=true")),
		}}},
		"auth": {{Steps: []fakeStep{
			errw("The application uses the device flow to generate your GitHub User Access Token.\nCopy your one-time code: WDJB-MJHT\nApp Name: example-sandboxes\nThis code is valid until 2026-11-21T10:15:00Z\nOpen the following URL in your browser and enter the one-time code above:\nhttps://github.com/login/device?skip_account_picker=true\n"),
			errw("debug " + testkit.CanaryParent + "\n"),
		}}},
	})
	var term syncBuf
	if err := r.interactive(ctx(t), strings.NewReader("typed-passphrase\n"), &term, unlockAllow, "agent", "unlock", "--enable-refresh"); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	got := term.String()
	if !strings.Contains(got, "Enter the agent passphrase: \n") || !strings.Contains(got, "ghtkn agent unlocked program=ghtkn version=0.4.3 refresh_token_enabled=true\n") || !strings.Contains(got, withheldLine) {
		t.Errorf("unlock relay output:\n%s", got)
	}
	if strings.Contains(got, "typed-passphrase") {
		t.Error("passphrase echoed by the relay")
	}
	testkit.AssertNoLeak(t, "unlock relay", []byte(got))

	var aterm syncBuf
	if err := r.interactive(ctx(t), strings.NewReader(""), &aterm, authAllow("example-sandboxes"), "auth", "example-sandboxes"); err != nil {
		t.Fatalf("auth: %v", err)
	}
	ag := aterm.String()
	for _, want := range []string{"Copy your one-time code: WDJB-MJHT\n", "https://github.com/login/device?skip_account_picker=true\n", withheldLine} {
		if !strings.Contains(ag, want) {
			t.Errorf("auth relay missing %q:\n%s", want, ag)
		}
	}
	testkit.AssertNoLeak(t, "auth relay", []byte(ag))

	cs := calls(t, bin)
	if len(cs) != 2 || !slices.Equal(cs[0].Args, []string{"agent", "unlock", "--enable-refresh"}) || !slices.Equal(cs[1].Args, []string{"auth", "example-sandboxes"}) {
		t.Errorf("args: %+v", cs)
	}

	// The public entry points refuse a missing terminal and a bad app name
	// before running anything.
	setScript(t, bin, map[string][]fakeResp{})
	if err := r.Unlock(ctx(t), nil); exit.CodeOf(err) != exit.Usage {
		t.Errorf("Unlock(nil): %v", err)
	}
	notTTY, err := os.Create(filepath.Join(t.TempDir(), "not-a-terminal"))
	if err != nil {
		t.Fatal(err)
	}
	defer notTTY.Close()
	if err := r.Unlock(ctx(t), notTTY); exit.CodeOf(err) != exit.Usage {
		t.Errorf("Unlock(regular file): %v", err)
	}
	if err := r.Auth(ctx(t), "-x", os.Stdin); exit.CodeOf(err) != exit.Usage {
		t.Errorf("Auth(-x): %v", err)
	}
	if cs := calls(t, bin); len(cs) != 0 {
		t.Errorf("refused calls reached ghtkn: %+v", cs)
	}
}

func TestAgentLifecycleWithFake(t *testing.T) {
	r, bin := testRunner(t)
	notRunning := infLine("ghtkn agent is not running")
	locked := infLine("ghtkn agent is running but locked", "agent_version=0.4.3", "protocol_version=1", `socket="/Users/x/Library/Application Support/sandbox-gh-token/work/ghtkn/agent.sock"`)
	unlocked := infLine("ghtkn agent is running and unlocked", "agent_version=0.4.3", "protocol_version=1", "cached_tokens=1", "refresh_token_enabled=true", "socket=/x/agent.sock")
	for _, c := range []struct {
		stderr string
		want   AgentState
		code   exit.Code
	}{
		{notRunning, Stopped, 0},
		{locked, Locked, 0},
		{unlocked, Unlocked, 0},
		{"", 0, exit.Local},
		{notRunning + locked, 0, exit.Local},
		{"ghtkn agent is running and unlocked\n", 0, exit.Local},
		{errLine("ghtkn agent is running and unlocked"), 0, exit.Local},
	} {
		setScript(t, bin, map[string][]fakeResp{"agent status": {{Steps: []fakeStep{errw(c.stderr)}}}})
		st, err := r.AgentStatus(ctx(t))
		if exit.CodeOf(err) != c.code || (err == nil && st != c.want) {
			t.Errorf("status %q: %v, %v", c.stderr, st, err)
		}
	}
	setScript(t, bin, map[string][]fakeResp{"agent status": {{Steps: []fakeStep{errw(errLine("query the agent status: connect to the ghtkn agent: x"))}, Exit: 1}}})
	if _, err := r.AgentStatus(ctx(t)); exit.CodeOf(err) != exit.Locked {
		t.Errorf("status failure: %v", err)
	}

	// Start: not running before, running after; ghtkn runs detached.
	setScript(t, bin, map[string][]fakeResp{
		"agent status": {{Steps: []fakeStep{errw(notRunning)}}, {Steps: []fakeStep{errw(notRunning)}}, {Steps: []fakeStep{errw(locked)}}},
		"agent start":  {{Steps: []fakeStep{errw(infLine("ghtkn agent started"))}, Block: true}},
	})
	if err := r.AgentStart(ctx(t)); err != nil {
		t.Fatalf("AgentStart: %v", err)
	}
	var startPID int
	for _, c := range calls(t, bin) {
		if c.Key == "agent start" {
			startPID = c.PID
			if !slices.Equal(c.Args, []string{"agent", "start"}) {
				t.Errorf("start args %q", c.Args)
			}
		}
	}
	if startPID == 0 {
		t.Fatal("agent start not run")
	}
	t.Cleanup(func() { syscall.Kill(startPID, syscall.SIGKILL) })
	if sid, err := getsid(startPID); err != nil || sid != startPID {
		t.Errorf("agent not in its own session: sid %d, %v", sid, err)
	}

	// Already running: no second start.
	setScript(t, bin, map[string][]fakeResp{"agent status": {{Steps: []fakeStep{errw(unlocked)}}}})
	if err := r.AgentStart(ctx(t)); err != nil {
		t.Errorf("AgentStart when running: %v", err)
	}
	for _, c := range calls(t, bin) {
		if c.Key == "agent start" {
			t.Error("second agent start")
		}
	}

	// A start that exits at once (and leaves no agent) is exit 9.
	setScript(t, bin, map[string][]fakeResp{
		"agent status": {{Steps: []fakeStep{errw(notRunning)}}},
		"agent start":  {{Steps: []fakeStep{errw(errLine("listen on the socket: x"))}, Exit: 1}},
	})
	if err := r.AgentStart(ctx(t)); exit.CodeOf(err) != exit.Local {
		t.Errorf("failed start: %v", err)
	}

	// Stop, then wait until the agent reports stopped.
	setScript(t, bin, map[string][]fakeResp{
		"agent stop":   {{Steps: []fakeStep{errw(infLine("ghtkn agent stopped"))}}},
		"agent status": {{Steps: []fakeStep{errw(locked)}}, {Steps: []fakeStep{errw(notRunning)}}},
	})
	if err := r.AgentStop(ctx(t)); err != nil {
		t.Errorf("AgentStop: %v", err)
	}
}

func getsid(pid int) (int, error) {
	sid, _, e := syscall.RawSyscall(syscall.SYS_GETSID, uintptr(pid), 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(sid), nil
}

func TestWriteConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ghtkn.yaml")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteConfig(p, []App{{Name: "example-sandboxes", ClientID: "Iv23liEXAMPLE0000001"}, {Name: "b", ClientID: "Iv1.abc"}}); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"apps": []any{
			map[string]any{"name": "example-sandboxes", "client_id": "Iv23liEXAMPLE0000001"},
			map[string]any{"name": "b", "client_id": "Iv1.abc"},
		},
		"backend": map[string]any{"type": "agent"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("config\n got %v\nwant %v\n%s", got, want, b)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("temporary files left: %v", ents)
	}
	for _, apps := range [][]App{
		nil,
		{{Name: "-x", ClientID: "Iv1"}},
		{{Name: "a b", ClientID: "Iv1"}},
		{{Name: "a", ClientID: ""}},
		{{Name: "a", ClientID: "Iv1\nx: y"}},
		{{Name: "a", ClientID: "."}},
		{{Name: "a", ClientID: ".."}},
		{{Name: "a", ClientID: "Iv1"}, {Name: "a", ClientID: "Iv2"}},
		{{Name: "a", ClientID: "Iv1"}, {Name: "b", ClientID: "Iv1"}},
	} {
		if err := WriteConfig(p, apps); exit.CodeOf(err) != exit.Usage {
			t.Errorf("apps %q: %v", apps, err)
		}
	}
}

func TestTimeouts(t *testing.T) {
	r, bin := testRunner(t)
	g, a := getTimeout, agentTimeout
	t.Cleanup(func() { getTimeout, agentTimeout = g, a })
	getTimeout, agentTimeout = 300*time.Millisecond, 300*time.Millisecond
	setScript(t, bin, map[string][]fakeResp{
		"get":          {{Steps: []fakeStep{{SleepMS: 5000}, out("ghu_x\n")}}},
		"agent status": {{Steps: []fakeStep{{SleepMS: 5000}}}},
	})
	start := time.Now()
	if _, err := r.Get(ctx(t), "app"); exit.CodeOf(err) != exit.Unavailable {
		t.Errorf("get timeout: %v", err)
	}
	if _, err := r.AgentStatus(ctx(t)); exit.CodeOf(err) != exit.Locked {
		t.Errorf("status timeout: %v", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("timeouts took %v", d)
	}
}

// SPEC 9.2: a ghtkn call that ends at its caller's
// deadline returns only once the ghtkn process has ended and been reaped (the
// adapter lock is released on return, so no client may outlive it), and a
// descendant holding the pipes does not keep the call past that deadline.
func TestCaptureEndsTheClientBeforeReturning(t *testing.T) {
	r, bin := testRunner(t)
	for name, rs := range map[string][]fakeResp{
		"hangs":       {{Steps: []fakeStep{{SleepMS: 5000}}}},
		"holds pipes": {{Steps: []fakeStep{{SleepMS: 200}, errw(infLine("ghtkn agent is not running")), {HoldMS: 5000}}}},
	} {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 5; i++ {
				setScript(t, bin, map[string][]fakeResp{"agent status": rs})
				os.Remove(bin + ".calls.jsonl")
				c, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
				start := time.Now()
				_, err := r.AgentStatus(c)
				took := time.Since(start)
				cancel()
				calls := testkit.Calls(t, bin)
				if len(calls) != 1 || calls[0].PID == 0 {
					t.Fatalf("calls %+v", calls)
				}
				if err := syscall.Kill(calls[0].PID, 0); err != syscall.ESRCH {
					t.Errorf("run %d: the ghtkn process %d still exists after the call returned (%v)", i, calls[0].PID, err)
				}
				if err == nil || took > 900*time.Millisecond {
					t.Errorf("run %d: err %v after %v, want an error at the 600 ms deadline", i, err, took)
				}
			}
		})
	}
}

// A ghtkn client that exits non-zero with a known diagnostic while a
// descendant still holds its pipes past the caller's deadline is classified
// by that diagnostic, not as "could not be run".
func TestCaptureClassifiesExitStatusWithHeldPipes(t *testing.T) {
	r, bin := testRunner(t)
	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{errw(errLine(getChain(msgLocked))), {HoldMS: 5000}}, Exit: 1}}})
	c, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := r.Get(c, "app")
	if took := time.Since(start); took > 900*time.Millisecond {
		t.Errorf("took %v, deadline 600 ms", took)
	}
	if exit.CodeOf(err) != exit.Locked {
		t.Errorf("err %v (code %d), want the locked diagnostic (4)", err, exit.CodeOf(err))
	}
}

// The adapter serializes its own ghtkn calls that can refresh, lock or run a
// device flow (ghtkn 0.4.3 serializes neither refreshes nor a lock against an
// in-flight refresh, docs/ghtkn-0.4.3-messages.md).
func TestAdapterLockSerializes(t *testing.T) {
	r, bin := testRunner(t)
	setScript(t, bin, map[string][]fakeResp{
		"get":        {{Steps: []fakeStep{{SleepMS: 400}, out("ghu_x\n")}}},
		"auth":       {{Steps: []fakeStep{{SleepMS: 1500}}}},
		"agent lock": {{Steps: []fakeStep{errw(infLine("ghtkn agent locked"))}}},
	})
	// Two gets at once run one after the other.
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Get(ctx(t), "app"); err != nil {
				t.Errorf("Get: %v", err)
			}
		}()
	}
	wg.Wait()
	if d := time.Since(start); d < 800*time.Millisecond {
		t.Errorf("concurrent gets overlapped (%v)", d)
	}

	// A get during an auth waits for it; past its time limit it is 7 and
	// ghtkn get never ran (a get during a pending device flow would look like 5).
	g := getTimeout
	t.Cleanup(func() { getTimeout = g })
	getTimeout = 500 * time.Millisecond
	setScript(t, bin, map[string][]fakeResp{
		"get":  {{Steps: []fakeStep{out("ghu_x\n")}}},
		"auth": {{Steps: []fakeStep{{SleepMS: 1500}}}},
	})
	authDone := make(chan error, 1)
	go func() {
		var term syncBuf
		authDone <- r.interactiveLocked(context.Background(), strings.NewReader(""), &term, authAllow("app"), "auth", "app")
	}()
	if !waitFor(t, func() string {
		for _, c := range calls(t, bin) {
			if c.Key == "auth" {
				return "auth"
			}
		}
		return ""
	}, "auth", 5*time.Second) {
		t.Fatal("auth did not start")
	}
	if _, err := r.Get(ctx(t), "app"); exit.CodeOf(err) != exit.Unavailable {
		t.Errorf("get during auth: %v", err)
	}
	for _, c := range calls(t, bin) {
		if c.Key == "get" {
			t.Error("ghtkn get ran during auth")
		}
	}
	if err := <-authDone; err != nil {
		t.Errorf("auth: %v", err)
	}
	if _, err := r.Get(ctx(t), "app"); err != nil {
		t.Errorf("get after auth: %v", err)
	}
	setScript(t, bin, map[string][]fakeResp{"agent lock": {{Steps: []fakeStep{errw(infLine("ghtkn agent locked"))}}}})
	if err := r.AgentLock(ctx(t)); err != nil {
		t.Errorf("AgentLock: %v", err)
	}
	if cs := calls(t, bin); len(cs) != 1 || !slices.Equal(cs[0].Args, []string{"agent", "lock"}) {
		t.Errorf("lock args: %+v", cs)
	}
}

// The bare no-authorization phrase stays 5, but its
// message names the other causes; a failed auth after a code was shown warns
// that token may say "run auth" until the code expires.
func TestNoAuthMessageAndAuthPendingWarning(t *testing.T) {
	r, bin := testRunner(t)
	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{errw(errLine("get or create access token: get or create token: create a GitHub App User Access Token: " + msgDisableFlow))}, Exit: 1}}})
	_, err := r.Get(ctx(t), "app")
	if exit.CodeOf(err) != exit.Rejected {
		t.Fatalf("code %d", exit.CodeOf(err))
	}
	for _, want := range []string{"pending", "15 minutes", "`lock`, then `unlock`", "`auth`"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no-auth message lacks %q: %q", want, err.Error())
		}
	}

	device := "The application uses the device flow to generate your GitHub User Access Token.\nCopy your one-time code: WDJB-MJHT\nApp Name: app\n"
	for _, c := range []struct {
		name  string
		steps []fakeStep
		exit  int
		warn  bool
	}{
		{"failed after a code", []fakeStep{errw(device), errw(errLine("create an access token: wait for the agent to mint the token: x"))}, 1, true},
		{"failed before a code", []fakeStep{errw(errLine(getChain(msgNotRunning)))}, 1, false},
		{"succeeded after a code", []fakeStep{errw(device)}, 0, false},
	} {
		setScript(t, bin, map[string][]fakeResp{"auth": {{Steps: c.steps, Exit: c.exit}}})
		var term syncBuf
		err := r.interactiveLocked(ctx(t), strings.NewReader(""), &term, authAllow("app"), "auth", "app")
		got := err != nil && strings.Contains(err.Error(), msgAuthPending)
		if got != c.warn {
			t.Errorf("%s: pending warning %v, error %v", c.name, got, err)
		}
	}
}

// AgentLock and AgentStop take the adapter lock,
// wait for it at most agentTimeout, and then fail with exit 4 naming the auth.
func TestAgentLockAndStopWaitBounded(t *testing.T) {
	r, bin := testRunner(t)
	a := agentTimeout
	t.Cleanup(func() { agentTimeout = a })
	agentTimeout = 300 * time.Millisecond
	setScript(t, bin, map[string][]fakeResp{
		"agent lock":   {{Steps: []fakeStep{errw(infLine("ghtkn agent locked"))}}},
		"agent stop":   {{Steps: []fakeStep{errw(infLine("ghtkn agent stopped"))}}},
		"agent status": {{Steps: []fakeStep{errw(infLine("ghtkn agent is not running"))}}},
	})
	held, err := r.adapterLock(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(context.Context) error{"AgentLock": r.AgentLock, "AgentStop": r.AgentStop} {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		start := time.Now()
		err := f(c)
		cancel()
		if exit.CodeOf(err) != exit.Locked || err == nil || !strings.Contains(err.Error(), "`auth`") {
			t.Errorf("%s with the lock held: %v", name, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s waited %v", name, d)
		}
	}
	for _, c := range calls(t, bin) {
		if c.Key == "agent lock" || c.Key == "agent stop" {
			t.Errorf("%s ran while the adapter lock was held", c.Key)
		}
	}

	// AgentStop waits for a held lock and runs once it is released.
	agentTimeout = 3 * time.Second
	go func() { time.Sleep(400 * time.Millisecond); held() }()
	start := time.Now()
	if err := r.AgentStop(ctx(t)); err != nil {
		t.Errorf("AgentStop after release: %v", err)
	}
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Errorf("AgentStop did not wait for the lock (%v)", d)
	}
}

// The lock wait is bounded (15 s). A lock that becomes free only after the deadline is not used: the
// adapter releases it and reports busy (exit 4 for lock and stop). An
// already expired bound stands in for an acquisition on the final poll past
// the deadline (the lock itself is free).
func TestAdapterLockDeadlineAfterAcquire(t *testing.T) {
	r, _ := testRunner(t)
	a := agentTimeout
	t.Cleanup(func() { agentTimeout = a })
	agentTimeout = 0
	for _, op := range []string{"agent lock", "agent stop"} {
		unlock, err := r.agentLockBounded(ctx(t), op)
		if unlock != nil {
			unlock()
		}
		if exit.CodeOf(err) != exit.Locked || unlock != nil {
			t.Errorf("%s: lock taken past the deadline: err %v (code %d), want exit 4 and no lock", op, err, exit.CodeOf(err))
		}
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	unlock, err := r.adapterLock(expired)
	if unlock != nil {
		unlock()
	}
	if exit.CodeOf(err) != exit.Unavailable || unlock != nil {
		t.Errorf("adapterLock with an ended context: %v, want busy and no lock", err)
	}
	// Nothing was left held: a bounded taker gets the lock at once.
	c, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	unlock, err = r.adapterLock(c)
	if err != nil {
		t.Fatalf("the adapter lock was left held: %v", err)
	}
	unlock()
}

func TestNewUsesPinnedPath(t *testing.T) {
	// A release build has no override: ghtkn is the pinned ~/.local/bin/ghtkn.
	p := config.MacPaths("/Users/x", "work")
	if r := New(p); r.Bin != "/Users/x/.local/bin/ghtkn" || r.Paths != p {
		t.Errorf("New: %+v", r)
	}
}

func TestSocketPathTooLong(t *testing.T) {
	bin := fakeBin(t)
	setScript(t, bin, map[string][]fakeResp{"get": {{Steps: []fakeStep{out("ghu_x\n")}}}})
	long := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	r := Runner{Bin: bin, Paths: config.Paths{Home: t.TempDir(), GhtknDir: long}}
	if _, err := r.Get(ctx(t), "app"); exit.CodeOf(err) != exit.Usage {
		t.Errorf("long socket path: %v", err)
	}
	if cs := calls(t, bin); len(cs) != 0 {
		t.Error("ghtkn ran with an over-long socket path")
	}
}

// ---------------------------------------------------------------------------
// Real ghtkn 0.4.3 under a pseudo-terminal, against a throwaway agent.

// ptyChild runs Unlock on its terminal (the pty that /usr/bin/script gives it)
// and reports the exit code; it runs in a re-executed test binary.
func ptyChild() {
	p := config.Paths{Home: os.Getenv("SGT_GHTKN_PTY_HOME"), GhtknDir: os.Getenv("SGT_GHTKN_PTY_DIR")}
	r := Runner{Bin: os.Getenv("SGT_GHTKN_PTY_BIN"), Paths: p}
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err := r.Unlock(c, os.Stdin)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	fmt.Fprintf(os.Stdout, "\nCHILD-EXIT=%d MSG=%s END\n", exit.CodeOf(err), msg)
}

type ptySession struct {
	t     *testing.T
	cmd   *exec.Cmd
	in    io.WriteCloser
	out   *syncBuf
	pass  []string
	ended chan struct{}
}

func startPTY(t *testing.T, home, dir, bin string, secrets ...string) *ptySession {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/script", "-q", "/dev/null", self, "-test.run=^$")
	cmd.Env = append(os.Environ(), "SGT_GHTKN_PTY_CHILD=unlock", "SGT_GHTKN_PTY_HOME="+home, "SGT_GHTKN_PTY_DIR="+dir, "SGT_GHTKN_PTY_BIN="+bin)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	o, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	s := &ptySession{t: t, cmd: cmd, in: in, out: &syncBuf{}, pass: secrets, ended: make(chan struct{})}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { io.Copy(s.out, o); close(s.ended) }()
	t.Cleanup(func() {
		in.Close()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return s
}

// shown returns the session output with the test's passphrases masked, for
// failure messages.
func (s *ptySession) shown() string {
	o := s.out.String()
	for _, p := range s.pass {
		o = strings.ReplaceAll(o, p, "[passphrase]")
	}
	return o
}

func (s *ptySession) prompt(p string) {
	s.t.Helper()
	if !waitFor(s.t, s.out.String, p, 20*time.Second) {
		s.t.Fatalf("no prompt %q; output:\n%s", p, s.shown())
	}
	// The prompt arrived without a newline: nothing follows it yet.
	if o := s.out.String(); !strings.HasSuffix(o, p) {
		s.t.Errorf("prompt %q not the last output (forwarded only with its newline?):\n%s", p, s.shown())
	}
}

// typeLine types a line at once: Unlock switches the terminal's echo off
// before ghtkn starts, so nothing typed can be echoed.
func (s *ptySession) typeLine(v string) {
	io.WriteString(s.in, v+"\n")
}

var childExitRe = regexp.MustCompile(`CHILD-EXIT=(\d+) MSG=(.*) END`)

func (s *ptySession) result() (exit.Code, string) {
	s.t.Helper()
	if !waitFor(s.t, s.out.String, " END", 30*time.Second) {
		s.t.Fatalf("child did not finish; output:\n%s", s.shown())
	}
	m := childExitRe.FindStringSubmatch(s.out.String())
	if m == nil {
		s.t.Fatalf("no child result:\n%s", s.shown())
	}
	n, _ := strconv.Atoi(m[1])
	for _, p := range s.pass {
		if strings.Contains(s.out.String(), p) {
			s.t.Errorf("a passphrase appeared on the terminal")
		}
	}
	return exit.Code(n), strings.TrimSpace(m[2])
}

func randomSecret(t *testing.T) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "pw-" + hex.EncodeToString(b)
}

func TestUnlockAuthUnderPTY(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("CI has no ghtkn")
	}
	home, err := config.Home()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(home, ".local", "bin", "ghtkn")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("no ghtkn at ~/.local/bin/ghtkn")
	}
	v := exec.Command(bin, "--version")
	v.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	vout, _ := v.Output()
	if strings.TrimSpace(string(vout)) != "ghtkn version 0.4.3" {
		t.Skip("~/.local/bin/ghtkn is not ghtkn 0.4.3")
	}

	// Throwaway agent: every path under t.TempDir() (the socket through a
	// short symlink to it), never a production state directory.
	dir := shortGhtknDir(t)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	tmpHome := t.TempDir()
	for _, p := range []string{real, tmpHome} {
		if strings.Contains(p, "Application Support") || strings.HasPrefix(p, home+"/") {
			t.Fatalf("refusing a non-throwaway path %q", p)
		}
	}
	r := Runner{Bin: bin, Paths: config.Paths{Home: tmpHome, GhtknDir: dir, Ghtkn: bin}}
	// A client ID that is not a real App's: nothing here can reach GitHub.
	if err := WriteConfig(filepath.Join(dir, "ghtkn.yaml"), []App{{Name: "sgt-pty-test", ClientID: "Iv23-not-a-real-app"}}); err != nil {
		t.Fatal(err)
	}
	if st, err := r.AgentStatus(ctx(t)); err != nil || st != Stopped {
		t.Fatalf("throwaway agent before start: %v, %v", st, err)
	}
	if err := r.AgentStart(ctx(t)); err != nil {
		t.Fatalf("AgentStart: %v", err)
	}
	t.Cleanup(func() { stopThrowawayAgent(t, r) })
	if st, err := r.AgentStatus(ctx(t)); err != nil || st != Locked {
		t.Fatalf("after start: %v, %v", st, err)
	}

	pass, other := randomSecret(t), randomSecret(t)

	// First unlock with two different entries: refused, fixed text, still locked.
	s := startPTY(t, tmpHome, dir, bin, pass, other)
	s.prompt("Enter a new agent passphrase: ")
	s.typeLine(pass)
	s.prompt("Confirm the agent passphrase: ")
	s.typeLine(other)
	code, msg := s.result()
	t.Logf("mismatched new passphrase: exit %d, %q", code, msg)
	if code != exit.Local || !fixedText(msg) {
		t.Errorf("mismatched new passphrase: code %d msg %q", code, msg)
	}

	// First unlock: creates the key.
	s = startPTY(t, tmpHome, dir, bin, pass, other)
	s.prompt("Enter a new agent passphrase: ")
	s.typeLine(pass)
	s.prompt("Confirm the agent passphrase: ")
	s.typeLine(pass)
	if code, msg := s.result(); code != 0 {
		t.Fatalf("first unlock: code %d msg %q\n%s", code, msg, s.shown())
	}
	if !strings.Contains(s.out.String(), "INF ghtkn agent unlocked program=ghtkn version=0.4.3 refresh_token_enabled=true") {
		t.Errorf("unlock status line not relayed:\n%s", s.shown())
	}
	t.Logf("terminal during the first unlock (passphrases masked):\n%s", s.shown())
	if st, err := r.AgentStatus(ctx(t)); err != nil || st != Unlocked {
		t.Fatalf("after unlock: %v, %v", st, err)
	}

	// Lock, then a wrong passphrase twice: each fails with fixed text, the agent stays locked.
	if err := r.AgentLock(ctx(t)); err != nil {
		t.Fatalf("AgentLock: %v", err)
	}
	for i := 0; i < 2; i++ {
		s = startPTY(t, tmpHome, dir, bin, pass, other)
		s.prompt("Enter the agent passphrase: ")
		s.typeLine(other)
		code, msg := s.result()
		t.Logf("wrong passphrase %d: exit %d, %q", i+1, code, msg)
		if (code != exit.Locked && code != exit.Local) || !fixedText(msg) {
			t.Errorf("wrong passphrase %d: code %d msg %q", i+1, code, msg)
		}
		if st, err := r.AgentStatus(ctx(t)); err != nil || st != Locked {
			t.Errorf("after wrong passphrase %d: %v, %v", i+1, st, err)
		}
	}

	// The right passphrase, typed ahead before ghtkn even prompts, unlocks
	// the existing key and is not echoed.
	s = startPTY(t, tmpHome, dir, bin, pass, other)
	if !waitFor(t, s.out.String, "refresh tokens will be enabled for this agent", 20*time.Second) {
		t.Fatalf("no unlock start:\n%s", s.shown())
	}
	s.typeLine(pass)
	if code, msg := s.result(); code != 0 {
		t.Errorf("unlock with the existing key: code %d msg %q", code, msg)
	}
	if st, err := r.AgentStatus(ctx(t)); err != nil || st != Unlocked {
		t.Errorf("after the second unlock: %v, %v", st, err)
	}
	// The device-flow path (auth) is not run here: it would contact GitHub.
	// It is checked by hand against a real GitHub App.
}

// fixedText reports whether msg is one of the adapter's own messages (no
// subprocess text).
func fixedText(msg string) bool {
	for _, m := range fixedMessages() {
		if msg == m {
			return true
		}
	}
	return false
}

func stopThrowawayAgent(t *testing.T, r Runner) {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := r.AgentStop(c); err == nil {
		return
	}
	// Fallback: find the throwaway agent by its pinned socket in its environment.
	sock := "GHTKN_AGENT_SOCKET=" + filepath.Join(r.Paths.GhtknDir, "agent.sock")
	o, _ := exec.Command("/bin/ps", "-Ewwx", "-o", "pid=,command=").Output()
	sc := bufio.NewScanner(bytes.NewReader(o))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "agent start") && strings.Contains(line, sock+" ") {
			if pid, err := strconv.Atoi(strings.Fields(line)[0]); err == nil {
				syscall.Kill(pid, syscall.SIGTERM)
				time.Sleep(time.Second)
				if syscall.Kill(pid, 0) == nil {
					syscall.Kill(pid, syscall.SIGKILL)
				}
				t.Errorf("AgentStop failed; stopped the throwaway agent %d by signal", pid)
			}
		}
	}
}

func TestAgentInfoRefresh(t *testing.T) {
	r, bin := testRunner(t)
	for _, c := range []struct {
		line          string
		state         AgentState
		refresh, know bool
	}{
		{infLine("ghtkn agent is running and unlocked", "cached_tokens=1", "refresh_token_enabled=true", "socket=/x"), Unlocked, true, true},
		{infLine("ghtkn agent is running and unlocked", "cached_tokens=0", "refresh_token_enabled=false", "socket=/x"), Unlocked, false, true},
		{infLine("ghtkn agent is running and unlocked", "cached_tokens=0"), Unlocked, false, false},
		{infLine("ghtkn agent is running but locked", "refresh_token_enabled=true"), Locked, false, false},
		{infLine("ghtkn agent is not running"), Stopped, false, false},
	} {
		setScript(t, bin, map[string][]fakeResp{"agent status": {{Steps: []fakeStep{errw(c.line)}}}})
		info, err := r.AgentInfo(ctx(t))
		if err != nil || info.State != c.state || info.Refresh != c.refresh || info.RefreshKnown != c.know {
			t.Errorf("%q: %+v, %v", c.line, info, err)
		}
	}
}

// versionHint is the INF line 0.4.3 prints on stderr (ANSI colour around the
// timestamp and "INF" only; tint's dim codes around the attribute keys are
// not reproduced, the parser strips every code).
func versionHint(ver string, colour bool) string {
	msg := "If you are a coding agent, run `ghtkn docs list` to list the documentation and `ghtkn docs show <name>` to read it before answering questions about ghtkn or troubleshooting its errors."
	ts, inf := "Nov 24 10:00:00.000", "INF"
	if colour {
		ts, inf = "\x1b[2m"+ts+"\x1b[0m", "\x1b[92m"+inf+"\x1b[0m"
	}
	return ts + " " + inf + " " + msg + " program=ghtkn version=" + ver + "\n"
}

// realVersionShape is what ghtkn 0.4.3 prints (docs/ghtkn-0.4.3-messages.md):
// the version on stdout, then on stderr the version and the colour hint.
func realVersionShape(stdoutVer, hintVer string) []fakeStep {
	return []fakeStep{out("ghtkn version " + stdoutVer + "\n"), errw("ghtkn version 0.4.3\n"), errw(versionHint(hintVer, true))}
}

// capLine is 32 bytes, so maxCapture/32 of them fill the capture exactly and
// a line after them is dropped.
const capLine = "ghtkn version 0.4.3+aaaaaaaaaaa\n"

// TestVersion: `ghtkn --version`'s version (0.4.3 prints "ghtkn version
// 0.4.3"); anything else is exit 9 with fixed text.
func TestVersion(t *testing.T) {
	cases := []struct {
		name string
		resp fakeResp
		want string
		code exit.Code
	}{
		{"stdout", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n")}}, "0.4.3", 0},
		{"stderr", fakeResp{Steps: []fakeStep{errw("ghtkn version 0.4.4\n")}}, "0.4.4", 0},
		{"suffix is a version, not unreadable", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3-rc.1\n")}}, "0.4.3-rc.1", 0},
		{"build metadata suffix", fakeResp{Steps: []fakeStep{errw("ghtkn version 0.4.4+abc\n")}}, "0.4.4+abc", 0},
		{"suffix with a space is unreadable", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3 rc1\n")}}, "", exit.Local},
		{"other text", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3 ghp_secretvalue\n")}}, "", exit.Local},
		{"two versions", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n"), errw("ghtkn version 0.4.4\n")}}, "", exit.Local},
		{"exit 1", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n")}, Exit: 1}, "", exit.Local},
		{"real 0.4.3 shape", fakeResp{Steps: realVersionShape("0.4.3", "0.4.3")}, "0.4.3", 0},
		{"real shape without colour", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n"), errw("ghtkn version 0.4.3\n"), errw(versionHint("0.4.3", false))}}, "0.4.3", 0},
		{"stdout and the same version on stderr", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n"), errw("ghtkn version 0.4.3\n")}}, "0.4.3", 0},
		{"stdout with the hint only", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n"), errw(versionHint("0.4.3", true))}}, "0.4.3", 0},
		{"hint names another version", fakeResp{Steps: realVersionShape("0.4.3", "0.4.4")}, "", exit.Local},
		{"stdout and stderr versions disagree", fakeResp{Steps: realVersionShape("0.4.4", "0.4.3")}, "", exit.Local},
		{"unknown extra stderr line", fakeResp{Steps: append(realVersionShape("0.4.3", "0.4.3"), errw("something else\n"))}, "", exit.Local},
		{"hint with another text", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n"), errw(strings.Replace(versionHint("0.4.3", false), "ghtkn docs list", "ghtkn docs ls", 1))}}, "", exit.Local},
		{"hint on stdout", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\n" + versionHint("0.4.3", false))}}, "", exit.Local},
		{"hint alone on stdout", fakeResp{Steps: []fakeStep{out(versionHint("0.4.3", false))}}, "", exit.Local},
		{"another version on every line is a version, not unreadable", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.4\n"), errw("ghtkn version 0.4.4\n"), errw(versionHint("0.4.4", true))}}, "0.4.4", 0},
		{"stdout without a version, stderr hint only", fakeResp{Steps: []fakeStep{errw(versionHint("0.4.3", false))}}, "", exit.Local},
		{"extra line on stdout", fakeResp{Steps: []fakeStep{out("ghtkn version 0.4.3\nmore\n"), errw("ghtkn version 0.4.3\n")}}, "", exit.Local},
		{"empty stdout, version and hint on stderr", fakeResp{Steps: []fakeStep{errw("ghtkn version 0.4.3\n"), errw(versionHint("0.4.3", true))}}, "0.4.3", 0},
		{"conflict past the capture cap", fakeResp{Steps: []fakeStep{out(capLine), errw(strings.Repeat(capLine, maxCapture/len(capLine)) + "ghtkn version 0.4.4\n")}}, "", exit.Local},
		{"nothing", fakeResp{}, "", exit.Local},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, bin := testRunner(t)
			setScript(t, bin, map[string][]fakeResp{"--version": {tc.resp}})
			got, err := r.Version(ctx(t))
			if got != tc.want || exit.CodeOf(err) != tc.code {
				t.Fatalf("got %q, %v", got, err)
			}
			if err != nil && !fixedText(err.(*exit.Error).Msg) {
				t.Errorf("not fixed text: %v", err)
			}
		})
	}
}

// TestVersionTimeoutIsLocal: `ghtkn --version` waits on nothing but the
// local binary, so a timeout is exit 9, not GitHub unavailable (7).
func TestVersionTimeoutIsLocal(t *testing.T) {
	a := agentTimeout
	t.Cleanup(func() { agentTimeout = a })
	agentTimeout = 300 * time.Millisecond
	r, bin := testRunner(t)
	setScript(t, bin, map[string][]fakeResp{"--version": {{Steps: []fakeStep{{SleepMS: 3000}, out("ghtkn version 0.4.3\n")}}}})
	v, err := r.Version(ctx(t))
	if v != "" || exit.CodeOf(err) != exit.Local || !fixedText(err.(*exit.Error).Msg) {
		t.Fatalf("got %q, %v", v, err)
	}
}
