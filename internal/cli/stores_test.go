package cli

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

const (
	testDomain   = "work"
	testAccount  = "example.1password.com"
	secretRef    = "op://Example-Vault/example-sandboxes/credential"
	passwordRef  = "op://vault/item/keychain-password"
	testClientID = "Iv23liEXAMPLE"
	testApp      = "example-sandboxes"
	testUserID   = 7654321
)

// ---------------------------------------------------------------------------
// Fake ghtkn and fake op scripts.

type step struct {
	Stdout   *string `json:"stdout,omitempty"`
	Stderr   *string `json:"stderr,omitempty"`
	ReadLine bool    `json:"read_line,omitempty"`
	SleepMS  int     `json:"sleep_ms,omitempty"`
	WaitFile string  `json:"wait_file,omitempty"`
	HoldMS   int     `json:"hold_ms,omitempty"`
}

type resp struct {
	Steps []step `json:"steps,omitempty"`
	Exit  int    `json:"exit,omitempty"`
	Block bool   `json:"block,omitempty"`
}

func errw(s string) step { return step{Stderr: &s} }

func inf(msg string, attrs ...string) string {
	return "Nov 21 10:00:00.000 INF " + msg + " program=ghtkn version=0.4.3" + strings.Join(append([]string{""}, attrs...), " ") + "\n"
}

var (
	stNotRunning = inf("ghtkn agent is not running")
	stLocked     = inf("ghtkn agent is running but locked", "agent_version=0.4.3", "protocol_version=1", "socket=/x/agent.sock")
	stUnlockedOn = inf("ghtkn agent is running and unlocked", "agent_version=0.4.3", "protocol_version=1", "cached_tokens=0", "refresh_token_enabled=true", "socket=/x/agent.sock")
	stUnlockedNo = inf("ghtkn agent is running and unlocked", "agent_version=0.4.3", "protocol_version=1", "cached_tokens=0", "refresh_token_enabled=false", "socket=/x/agent.sock")
)

func status(lines ...string) []resp {
	var rs []resp
	for _, l := range lines {
		rs = append(rs, resp{Steps: []step{errw(l)}})
	}
	return rs
}

// ---------------------------------------------------------------------------
// Fixture.

type opResp struct {
	Stdout  string `json:"stdout,omitempty"`
	Stderr  string `json:"stderr,omitempty"`
	Exit    int    `json:"exit,omitempty"`
	SleepMS int    `json:"sleep_ms,omitempty"`
}

type fx struct {
	t      *testing.T
	home   string
	paths  config.Paths
	op     string
	ghtkn  string
	kcDir  string
	kc     *recKC
	gh     *testkit.FakeGitHub
	env    Env
	term   *os.File
	events []string
}

// recKC records the keychain lifecycle calls and what password they received.
type recKC struct {
	kv.FileKeychain
	f           *fx
	createPW    []byte
	createSet   bool
	unlockPW    []byte
	unlockSet   bool
	unlockErr   error
	lockErr     error
	accountsErr error
	creates     int
	unlocks     int
	ghtknAtUnl  int
}

func (k *recKC) Create(pw []byte) error {
	k.f.events = append(k.f.events, "kc-create")
	k.creates++
	k.createSet, k.createPW = true, append([]byte(nil), pw...)
	if pw == nil {
		k.createPW = nil
	}
	return k.FileKeychain.Create(pw)
}

func (k *recKC) Configure() error {
	k.f.events = append(k.f.events, "kc-configure")
	return k.FileKeychain.Configure()
}

func (k *recKC) Unlock(pw []byte) error {
	k.f.events = append(k.f.events, "kc-unlock")
	k.unlocks++
	k.ghtknAtUnl = len(testkit.Calls(k.f.t, k.f.ghtkn))
	k.unlockSet, k.unlockPW = true, append([]byte(nil), pw...)
	if pw == nil {
		k.unlockPW = nil
	}
	if k.unlockErr != nil {
		return k.unlockErr
	}
	return k.FileKeychain.Unlock(pw)
}

func (k *recKC) Lock() error {
	k.f.events = append(k.f.events, "kc-lock")
	if k.lockErr != nil {
		return k.lockErr
	}
	return k.FileKeychain.Lock()
}

func (k *recKC) Accounts(service string) ([]string, error) {
	if k.accountsErr != nil && service == ledger.Service {
		return nil, k.accountsErr
	}
	return k.FileKeychain.Accounts(service)
}

type fxOpts struct {
	passwordRef bool
	clientID    string
	jobsOnly    bool
}

func configYAML(o fxOpts) string {
	if o.clientID == "" {
		o.clientID = testClientID
	}
	pw := ""
	if o.passwordRef {
		pw = "keychain_password_ref: " + passwordRef + "\n"
	}
	if o.jobsOnly {
		return "domain: " + testDomain + "\nroles: [jobs]\nsecret_source:\n  type: 1password\n  account: " + testAccount + "\n" + pw + `accounts:
  - login: example-org
    id: 1000001
    jobs:
      app_id: 123
      private_key_ref: op://vault/item/key
      installation_id: 456
      allow: { example-org/backend: pr }
`
	}
	return "domain: " + testDomain + "\nroles: [interactive]\nsecret_source:\n  type: 1password\n  account: " + testAccount + "\n" + pw + fmt.Sprintf(`accounts:
  - login: example-org
    id: 1000001
    interactive:
      ghtkn_app: %s
      client_id: %s
      client_secret_ref: %s
      installation_id: 11111111
      user_id: %d
      allow: { example-org/backend: pr }
`, testApp, o.clientID, secretRef, testUserID)
}

// newFx builds a temp home (short, under /tmp: the agent socket path limit is
// 103 bytes), the fakes and the Env that points the commands at them.
func newFx(t *testing.T, o fxOpts) *fx {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "sgt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	f := &fx{t: t, home: home, paths: config.MacPaths(home, testDomain), kcDir: filepath.Join(t.TempDir(), "kc")}
	f.op = testkit.BuildFake(t, "fakeop")
	f.ghtkn = testkit.BuildFake(t, "fakeghtkn")
	f.setOp(map[string]opResp{
		secretRef:   {Stdout: testkit.CanaryClientSecret},
		passwordRef: {Stdout: testkit.CanaryKeychainPassword},
	})
	f.setGhtkn(map[string][]resp{})
	f.writeConfig(configYAML(o))
	f.kc = &recKC{f: f, FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	f.gh = testkit.NewFakeGitHub(t)
	f.env = Env{
		Home:     func() (string, error) { return f.home, nil },
		OpBin:    f.op,
		GhtknBin: f.ghtkn,
		Keychain: func(config.Paths) (Keychain, error) { return f.kc, nil },
		Protect:  func(string, string) error { return nil },
		// No test reaches a real binary or service by default: sbx is
		// refused, GitHub is the fake, the running executable is the
		// installed helper's path. Tests inject real fakes explicitly.
		SbxFind:    func() (string, error) { return "", exit.New(exit.Local, "sbx not found (test default)") },
		GitHub:     github.New(f.gh.URL(), f.gh.Client()),
		Executable: func() (string, error) { return f.paths.Binary, nil },
	}
	return f
}

func (f *fx) writeConfig(y string) {
	f.t.Helper()
	dir := filepath.Dir(f.paths.Config)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.paths.Config, []byte(y), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) setOp(rs map[string]opResp) {
	testkit.WriteScript(f.t, f.op, map[string]any{"responses": rs})
}

func (f *fx) setGhtkn(rs map[string][]resp) {
	f.t.Helper()
	testkit.WriteScript(f.t, f.ghtkn, map[string]any{"responses": rs})
	os.Remove(f.ghtkn + ".calls.jsonl")
}

func (f *fx) mkGhtknDir() {
	f.t.Helper()
	if err := os.MkdirAll(f.paths.GhtknDir, 0o700); err != nil {
		f.t.Fatal(err)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func (f *fx) run(args ...string) (int, string, string) {
	f.t.Helper()
	var out, errb bytes.Buffer
	env := f.env
	env.Term = f.term
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code := RunWith(ctx, args, IO{Stdout: &out, Stderr: &errb, StdoutIsTerminal: func() bool { return false }}, env)
	return code, out.String(), errb.String()
}

func (f *fx) ghtknKeys() []string {
	var ks []string
	for _, c := range testkit.Calls(f.t, f.ghtkn) {
		ks = append(ks, c.Key)
	}
	return ks
}

func eq(a, b []string) bool { return strings.Join(a, "|") == strings.Join(b, "|") }

// walkFiles returns the contents of every regular file under dir.
func walkFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			out[p] = b
		}
		return nil
	})
	return out
}

func (f *fx) assertNoSecretsOutsideStore(outs ...string) {
	f.t.Helper()
	for p, b := range walkFiles(f.t, f.home) {
		testkit.AssertNoLeak(f.t, p, b)
	}
	for i, o := range outs {
		testkit.AssertNoLeak(f.t, fmt.Sprintf("output %d", i), []byte(o))
	}
	testkit.AssertNoLeak(f.t, "op call log", testkit.CallsRaw(f.t, f.op))
	testkit.AssertNoLeak(f.t, "ghtkn call log", testkit.CallsRaw(f.t, f.ghtkn))
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return fi.Mode().Perm()
}

func (f *fx) storedSecret(clientID string) string {
	f.t.Helper()
	b, err := secrets.Store{KV: f.kc}.Get(clientID)
	if err != nil {
		f.t.Fatalf("secret of %s: %v", clientID, err)
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// setup

func TestSetupCreatesStores(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("code %d\nstdout %s\nstderr %s", code, out, errs)
	}
	for _, d := range []string{f.paths.StateDir, f.paths.GhtknDir, f.paths.StateLocks, f.paths.OwnerRoot, f.paths.Bindings, f.paths.LifecycleLocks} {
		if m := mode(t, d); m != 0o700 {
			t.Errorf("%s mode %o", d, m)
		}
	}
	// ghtkn's configuration holds the domain's interactive Apps.
	b, err := os.ReadFile(filepath.Join(f.paths.GhtknDir, "ghtkn.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var gc struct {
		Apps    []struct{ Name, ClientID string } `yaml:"apps"`
		Backend struct{ Type string }             `yaml:"backend"`
	}
	var raw map[string]any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &gc); err != nil {
		t.Fatal(err)
	}
	apps, _ := raw["apps"].([]any)
	var app map[string]any
	if len(apps) == 1 {
		app, _ = apps[0].(map[string]any)
	}
	if app == nil || app["name"] != testApp || app["client_id"] != testClientID || gc.Backend.Type != "agent" {
		t.Errorf("ghtkn config: %s", b)
	}
	if m := mode(t, filepath.Join(f.paths.GhtknDir, "ghtkn.yaml")); m != 0o600 {
		t.Errorf("ghtkn.yaml mode %o", m)
	}
	// The client secret sits under its client ID; the output shows its fingerprint only.
	if got := f.storedSecret(testClientID); got != testkit.CanaryClientSecret {
		t.Errorf("stored secret differs")
	}
	if !strings.Contains(out, exit.Fingerprint(testkit.CanaryClientSecret)) {
		t.Errorf("output lacks the fingerprint: %s", out)
	}
	// The keychain password came from the vault, in-process, into Create.
	if string(f.kc.createPW) != testkit.CanaryKeychainPassword || f.kc.creates != 1 {
		t.Errorf("Create got %q (%d calls)", f.kc.createPW, f.kc.creates)
	}
	if !eq(f.events, []string{"kc-create", "kc-configure"}) {
		t.Errorf("keychain events %v", f.events)
	}
	calls := testkit.Calls(t, f.op)
	for _, c := range calls {
		if len(c.Args) != 5 || c.Args[0] != "read" || c.Args[1] != "--no-newline" || c.Args[2] != "--account" || c.Args[3] != testAccount {
			t.Errorf("op args %v", c.Args)
		}
	}
	if len(calls) != 2 {
		t.Errorf("op ran %d times", len(calls))
	}
	if len(f.ghtknKeys()) != 0 {
		t.Errorf("setup ran ghtkn: %v", f.ghtknKeys())
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

func TestSetupTypedKeychainPassword(t *testing.T) {
	f := newFx(t, fxOpts{})
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	// No reference: the password is typed to `security` itself, never read here.
	if !f.kc.createSet || f.kc.createPW != nil {
		t.Errorf("Create got a password: set=%v pw=%q", f.kc.createSet, f.kc.createPW)
	}
	for _, c := range testkit.Calls(t, f.op) {
		if c.Args[len(c.Args)-1] == passwordRef {
			t.Errorf("password reference read without a configured reference")
		}
	}
}

func TestSetupIsRerunnable(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	const rotated = "rotated-secret-0123456789abcdef0123456789"
	f.setOp(map[string]opResp{secretRef: {Stdout: rotated}, passwordRef: {Stdout: testkit.CanaryKeychainPassword}})
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("rerun: %d %s %s", code, out, errs)
	}
	if got := f.storedSecret(testClientID); got != rotated {
		t.Errorf("rotation did not replace the secret")
	}
	if !strings.Contains(out, exit.Fingerprint(rotated)) || strings.Contains(out, rotated) {
		t.Errorf("rerun output: %s", out)
	}
	if f.kc.creates != 1 {
		t.Errorf("the keychain file was created %d times", f.kc.creates)
	}
	pwReads := 0
	for _, c := range testkit.Calls(t, f.op) {
		if c.Args[len(c.Args)-1] == passwordRef {
			pwReads++
		}
	}
	if pwReads != 1 {
		t.Errorf("the keychain password was read %d times (an unlocked file needs none)", pwReads)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

func TestSetupRerunUnlocksLockedKeychainFirst(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if err := f.kc.FileKeychain.Lock(); err != nil {
		t.Fatal(err)
	}
	f.events = nil
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if string(f.kc.unlockPW) != testkit.CanaryKeychainPassword || !eq(f.events, []string{"kc-unlock", "kc-configure"}) {
		t.Errorf("events %v, unlock password %q", f.events, f.kc.unlockPW)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

func mustUUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func TestSetupRetention(t *testing.T) {
	const (
		oldBound  = "Iv23liOLDBOUND"
		oldOrphan = "Iv23liOLDORPHAN"
		oldDone   = "Iv23liOLDDONE"
		oldFree   = "Iv23liOLDFREE"
	)
	f := newFx(t, fxOpts{passwordRef: true, clientID: oldBound})
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	ss := secrets.Store{KV: f.kc}
	for _, id := range []string{oldOrphan, oldDone, oldFree} {
		if err := ss.Put(id, []byte("secret-of-"+id)); err != nil {
			t.Fatal(err)
		}
	}
	// A non-closed binding of oldBound.
	rec := record.Record{
		BindingID: mustUUID(1), Domain: testDomain, Sandbox: "sbx-test-x", SbxID: mustUUID(2),
		Kind: "user", Profile: "pr", Repos: []string{"example-org/backend"},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: 1000001, InstallationID: 1, ClientID: oldBound, UserID: testUserID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: time.Now(),
	}
	if err := (record.Store{Dir: f.paths.Bindings}).Create(rec); err != nil {
		t.Fatal(err)
	}
	// Ledger entries whose binding record is gone: one not done, one done.
	led := ledger.Ledger{KV: f.kc, LocksDir: f.paths.StateLocks}
	exp := time.Now().Add(time.Hour)
	for i, c := range []struct {
		client string
		state  ledger.RevState
	}{{oldOrphan, ledger.Live}, {oldDone, ledger.Live}} {
		e := ledger.Entry{
			ID: fmt.Sprintf("%016x", i+1), Token: fmt.Sprintf("ghu_LEDGERTOKEN%d", i), Kind: "user", BindingID: mustUUID(10 + i),
			Purpose: ledger.Candidate, ClientID: c.client, ParentSHA256: strings.Repeat("a", 64),
			CreatedAt: time.Now(), ExpiresAt: &exp, State: ledger.Live,
		}
		if err := led.Add(e); err != nil {
			t.Fatal(err)
		}
		if c.client == oldDone {
			e.State = ledger.Done
			if err := led.Update(e); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The configuration now names another client ID.
	f.writeConfig(configYAML(fxOpts{passwordRef: true, clientID: testClientID}))
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, passwordRef: {Stdout: testkit.CanaryKeychainPassword}})
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	ids, err := ss.List()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{testClientID, oldBound, oldOrphan}
	if !eq(ids, want) {
		t.Errorf("stored secrets %v, want %v", ids, want)
	}
	for _, kept := range []string{oldBound, oldOrphan} {
		if !strings.Contains(out, "kept: client secret of client ID "+kept) {
			t.Errorf("no kept report for %s:\n%s", kept, out)
		}
	}
	for _, gone := range []string{oldDone, oldFree} {
		if !strings.Contains(out, "removed: client secret of client ID "+gone) {
			t.Errorf("no removed report for %s:\n%s", gone, out)
		}
	}
	if strings.Contains(out+errs, "secret-of-") {
		t.Errorf("a retired secret's value was printed")
	}
	if got := f.storedSecret(testClientID); got != testkit.CanaryClientSecret {
		t.Errorf("current secret not stored")
	}
}

func TestSetupOpFailure(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	f.setOp(map[string]opResp{
		secretRef:   {Exit: 1, Stderr: "[ERROR] " + testkit.CanaryClientSecret + "\n"},
		passwordRef: {Stdout: testkit.CanaryKeychainPassword},
	})
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 9 {
		t.Fatalf("code %d (stderr %s)", code, errs)
	}
	if strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "op read failed") {
		t.Errorf("stderr %q", errs)
	}
	f.assertNoSecretsOutsideStore(out, errs)
	// Nothing written: no state directory, no keychain file, no ghtkn config.
	for _, p := range []string{f.paths.StateDir, f.paths.OwnerRoot, f.kcDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s exists after a failed setup", p)
		}
	}
	if f.kc.creates != 0 {
		t.Errorf("keychain created")
	}
}

func TestSetupNeedsSecretSourceForReferences(t *testing.T) {
	f := newFx(t, fxOpts{})
	y := strings.Replace(configYAML(fxOpts{}), "secret_source:\n  type: 1password\n  account: "+testAccount+"\n", "", 1)
	f.writeConfig(y)
	code, _, errs := f.run("setup", "--domain", testDomain)
	if code != 2 || !strings.Contains(errs, "secret_source") {
		t.Fatalf("code %d %q", code, errs)
	}
	if _, err := os.Stat(f.paths.StateDir); !os.IsNotExist(err) {
		t.Errorf("state directory created")
	}
}

func TestSetupChecksProtectedConfig(t *testing.T) {
	f := newFx(t, fxOpts{})
	// A real home under t.TempDir() and the real S-6 check.
	home := t.TempDir()
	paths := config.MacPaths(home, testDomain)
	if err := os.MkdirAll(filepath.Dir(paths.Config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte(configYAML(fxOpts{})), 0o600); err != nil {
		t.Fatal(err)
	}
	f.home, f.paths = home, paths
	f.env.Protect = nil
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		t.Fatalf("a protected configuration was refused: %d %s %s", code, out, errs)
	}
	// Group-writable configuration: refused before any credential is read.
	home2 := t.TempDir()
	paths2 := config.MacPaths(home2, testDomain)
	os.MkdirAll(filepath.Dir(paths2.Config), 0o700)
	os.WriteFile(paths2.Config, []byte(configYAML(fxOpts{})), 0o600)
	os.Chmod(paths2.Config, 0o666)
	f.home, f.paths = home2, paths2
	f.setOp(map[string]opResp{})
	os.Remove(f.op + ".calls.jsonl")
	code, _, errs := f.run("setup", "--domain", testDomain)
	if code != 2 || !strings.Contains(errs, "S-6") {
		t.Fatalf("code %d %q", code, errs)
	}
	if n := len(testkit.Calls(t, f.op)); n != 0 {
		t.Errorf("op ran %d times before the S-6 check", n)
	}
}

func TestDomainGrammarCheckedFirst(t *testing.T) {
	f := newFx(t, fxOpts{})
	for _, d := range []string{"../x", "owner", "Work", ""} {
		for _, cmd := range []string{"setup", "unlock", "lock", "auth"} {
			if code, _, _ := f.run(cmd, "--domain", d); code != 2 {
				t.Errorf("%s --domain %q: %d", cmd, d, code)
			}
		}
	}
	if code, _, _ := f.run("setup"); code != 2 {
		t.Errorf("setup without --domain: %d", code)
	}
	if code, _, _ := f.run("setup", "--domain", "nosuchdomain"); code != 2 {
		t.Errorf("unconfigured domain: %d", code)
	}
}

// ---------------------------------------------------------------------------
// lock, agent, role awareness

func (f *fx) readyStores() {
	f.t.Helper()
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		f.t.Fatalf("setup: %d %s %s", code, out, errs)
	}
	f.events = nil
	os.Remove(f.op + ".calls.jsonl")
}

func TestLockLocksBoth(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.setGhtkn(map[string][]resp{
		"agent status": status(stUnlockedOn),
		"agent lock":   {{Steps: []step{errw(inf("ghtkn agent locked"))}}},
	})
	code, out, errs := f.run("lock", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if !eq(f.events, []string{"kc-lock"}) {
		t.Errorf("events %v", f.events)
	}
	if st, _ := f.kc.Status(); st != kv.Locked {
		t.Errorf("keychain status %v", st)
	}
	if ks := f.ghtknKeys(); !eq(ks, []string{"agent status", "agent lock"}) {
		t.Errorf("ghtkn calls %v (lock must go through AgentLock, never other commands)", ks)
	}
	// Locked or stopped already: both are fine.
	f.setGhtkn(map[string][]resp{"agent status": status(stNotRunning)})
	if code, out, errs := f.run("lock", "--domain", testDomain); code != 0 || !strings.Contains(out, "not running") {
		t.Errorf("stopped agent: %d %s %s", code, out, errs)
	}
}

func TestLockTriesBothWhenOneFails(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.kc.lockErr = exit.New(exit.Local, "keychain: boom")
	f.setGhtkn(map[string][]resp{
		"agent status": status(stUnlockedOn),
		"agent lock":   {{Steps: []step{errw(inf("ghtkn agent locked"))}}},
	})
	code, _, errs := f.run("lock", "--domain", testDomain)
	if code != 9 {
		t.Fatalf("code %d %q", code, errs)
	}
	if ks := f.ghtknKeys(); !eq(ks, []string{"agent status", "agent lock"}) {
		t.Errorf("the agent was not locked after the keychain failed: %v", ks)
	}
}

func TestLockWithoutGhtknDirectory(t *testing.T) {
	f := newFx(t, fxOpts{})
	if err := f.kc.FileKeychain.Create(nil); err != nil {
		t.Fatal(err)
	}
	code, out, errs := f.run("lock", "--domain", testDomain)
	if code != 0 || len(f.ghtknKeys()) != 0 {
		t.Fatalf("%d %s %s %v", code, out, errs, f.ghtknKeys())
	}
}

func TestAgentStartStopStatus(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.setGhtkn(map[string][]resp{
		"agent status": status(stNotRunning, stLocked),
		"agent start":  {{Steps: []step{errw(inf("ghtkn agent started"))}}},
	})
	code, out, errs := f.run("agent", "start", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("start: %d %s %s", code, out, errs)
	}
	if !strings.Contains(out, "locked") || !strings.Contains(out, "unlock") {
		t.Errorf("start output %q", out)
	}
	ks := f.ghtknKeys()
	if ks[0] != "agent status" || !strings.Contains(strings.Join(ks, "|"), "agent start") {
		t.Errorf("ghtkn calls %v", ks)
	}
	for _, c := range testkit.Calls(t, f.ghtkn) {
		if c.Key == "agent start" && len(c.Args) != 2 {
			t.Errorf("agent start args %v", c.Args)
		}
	}

	f.setGhtkn(map[string][]resp{"agent status": status(stUnlockedOn)})
	code, out, _ = f.run("agent", "status", "--domain", testDomain)
	if code != 0 || !strings.Contains(out, "unlocked") || !strings.Contains(out, "refresh enabled") {
		t.Errorf("status: %d %q", code, out)
	}
	f.setGhtkn(map[string][]resp{"agent status": status(stUnlockedNo)})
	if code, out, _ = f.run("agent", "status", "--domain", testDomain); code != 0 || !strings.Contains(out, "refresh disabled") {
		t.Errorf("status: %d %q", code, out)
	}
	f.setGhtkn(map[string][]resp{"agent status": status(stNotRunning)})
	if code, out, _ = f.run("agent", "status", "--domain", testDomain); code != 0 || !strings.Contains(out, "not running") {
		t.Errorf("status: %d %q", code, out)
	}

	f.setGhtkn(map[string][]resp{
		"agent stop":   {{Steps: []step{errw(inf("ghtkn agent stopped"))}}},
		"agent status": status(stNotRunning),
	})
	if code, out, errs = f.run("agent", "stop", "--domain", testDomain); code != 0 {
		t.Fatalf("stop: %d %s %s", code, out, errs)
	}
	if ks := f.ghtknKeys(); ks[0] != "agent stop" {
		t.Errorf("stop calls %v", ks)
	}
}

func TestAgentStartNeedsSetup(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.setGhtkn(map[string][]resp{"agent status": status(stNotRunning)})
	code, _, errs := f.run("agent", "start", "--domain", testDomain)
	if code != 2 || !strings.Contains(errs, "setup") || len(f.ghtknKeys()) != 0 {
		t.Fatalf("%d %q %v", code, errs, f.ghtknKeys())
	}
}

func TestAgentStopWithoutGhtknDirectory(t *testing.T) {
	f := newFx(t, fxOpts{})
	code, out, errs := f.run("agent", "stop", "--domain", testDomain)
	if code != 0 || !strings.Contains(out, "not running") || errs != "" || len(f.ghtknKeys()) != 0 {
		t.Fatalf("%d %q %q %v", code, out, errs, f.ghtknKeys())
	}
	code, out, _ = f.run("agent", "status", "--domain", testDomain)
	if code != 0 || !strings.Contains(out, "not running") || len(f.ghtknKeys()) != 0 {
		t.Fatalf("status: %d %q %v", code, out, f.ghtknKeys())
	}
}

func TestRoleAware(t *testing.T) {
	f := newFx(t, fxOpts{jobsOnly: true})
	f.mkGhtknDir()
	f.setGhtkn(map[string][]resp{"agent status": status(stNotRunning)})
	for _, args := range [][]string{
		{"agent", "start", "--domain", testDomain},
		{"agent", "stop", "--domain", testDomain},
		{"agent", "status", "--domain", testDomain},
		{"auth", "--domain", testDomain, "--account", "example-org"},
	} {
		code, out, errs := f.run(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "interactive role") {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	// lock touches only the stores the roles use: the keychain, not the agent.
	if err := f.kc.FileKeychain.Create(nil); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := f.run("lock", "--domain", testDomain); code != 0 {
		t.Errorf("lock: %d %s %s", code, out, errs)
	}
	if n := len(f.ghtknKeys()); n != 0 {
		t.Errorf("ghtkn ran %d times on a host without the interactive role", n)
	}
}

// ---------------------------------------------------------------------------
// Setup, ghtkn configuration and agent edge cases.

func TestSetupInvalidGhtknAppRefusedBeforeAnyRead(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	f.writeConfig(strings.Replace(configYAML(fxOpts{passwordRef: true}), "ghtkn_app: "+testApp, "ghtkn_app: -bad", 1))
	code, _, errs := f.run("setup", "--domain", testDomain)
	if code != 2 {
		t.Fatalf("code %d %q", code, errs)
	}
	if n := len(testkit.Calls(t, f.op)); n != 0 {
		t.Errorf("the vault was read %d times before the configuration was found invalid", n)
	}
	if _, err := os.Stat(f.paths.StateDir); !os.IsNotExist(err) || f.kc.creates != 0 {
		t.Errorf("something was written")
	}
}

func TestSetupFailedRerunWritesNothing(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	f.readyStores()
	before := walkFiles(t, f.home)
	f.setOp(map[string]opResp{secretRef: {Exit: 1}, passwordRef: {Stdout: testkit.CanaryKeychainPassword}})
	if code, _, errs := f.run("setup", "--domain", testDomain); code != 9 {
		t.Fatalf("code %d %q", code, errs)
	}
	after := walkFiles(t, f.home)
	if len(before) != len(after) {
		t.Errorf("files before %d, after %d", len(before), len(after))
	}
	for p, b := range before {
		if string(after[p]) != string(b) {
			t.Errorf("%s changed by a failed setup", p)
		}
	}
}

func newBinding(domain, clientID string, n int) record.Record {
	return record.Record{
		BindingID: mustUUID(n), Domain: domain, Sandbox: fmt.Sprintf("sbx-test-%d", n), SbxID: mustUUID(n + 100),
		Kind: "user", Profile: "pr", Repos: []string{"example-org/backend"},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: 1000001, InstallationID: 1, ClientID: clientID, UserID: testUserID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: time.Now(),
	}
}

func TestSetupRetentionIgnoresOtherDomainsBindings(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	f.readyStores()
	ss := secrets.Store{KV: f.kc}
	if err := ss.Put("Iv23liSHARED", []byte("secret-of-shared")); err != nil {
		t.Fatal(err)
	}
	// A live binding of ANOTHER domain with the same client ID: that domain
	// keeps its own secret in its own keychain.
	if err := (record.Store{Dir: f.paths.Bindings}).Create(newBinding("other", "Iv23liSHARED", 1)); err != nil {
		t.Fatal(err)
	}
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	ids, _ := ss.List()
	if !eq(ids, []string{testClientID}) {
		t.Errorf("stored secrets %v: another domain's binding kept a retired secret", ids)
	}
}

func TestSetupRetentionFailsClosed(t *testing.T) {
	for _, tc := range []string{"unreadable binding record", "unreadable ledger"} {
		t.Run(tc, func(t *testing.T) {
			f := newFx(t, fxOpts{passwordRef: true})
			f.readyStores()
			ss := secrets.Store{KV: f.kc}
			if err := ss.Put("Iv23liRETIRED", []byte("secret-of-retired")); err != nil {
				t.Fatal(err)
			}
			if tc == "unreadable binding record" {
				name := filepath.Join(f.paths.Bindings, mustUUID(7)+".json")
				if err := os.WriteFile(name, []byte("not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				f.kc.accountsErr = exit.New(exit.Local, "boom")
			}
			code, _, errs := f.run("setup", "--domain", testDomain)
			if code != 9 {
				t.Fatalf("code %d %q", code, errs)
			}
			f.kc.accountsErr = nil
			ids, _ := ss.List()
			if !eq(ids, []string{testClientID, "Iv23liRETIRED"}) {
				t.Errorf("a retired secret was deleted although the references could not be read: %v", ids)
			}
		})
	}
}

// SPEC 9.1: keychain_password_ref is validated
// whenever it is set, also when the keychain is unlocked and the password
// will not be read.
func TestSetupChecksPasswordRefWhenUnlocked(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores() // the keychain is unlocked
	long := "op://vault/" + strings.Repeat("a", 520) + "/keychain-password"
	f.writeConfig(strings.Replace(configYAML(fxOpts{}), "accounts:", "keychain_password_ref: "+long+"\naccounts:", 1))
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 2 || strings.Count(errs, "\n") != 1 {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
	if n := len(testkit.Calls(t, f.op)); n != 0 {
		t.Errorf("the vault was read %d times before the configuration was found invalid", n)
	}
}

// An unreadable ghtkn configuration is local I/O (SPEC 8.3: exit 9), not a
// stale one (2): a directory at its path opens but cannot be read.
func TestUnreadableGhtknConfigurationIsLocal(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	p := filepath.Join(f.paths.GhtknDir, "ghtkn.yaml")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	f.setGhtkn(map[string][]resp{"agent status": status(stNotRunning, stLocked)})
	code, _, errs := f.run("agent", "start", "--domain", testDomain)
	if code != 9 || !strings.Contains(errs, "cannot read the ghtkn configuration") || len(f.ghtknKeys()) != 0 {
		t.Fatalf("code %d %q %v", code, errs, f.ghtknKeys())
	}
}

func TestStaleGhtknConfigurationRefused(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	// The domain configuration moves to another client ID; setup has not run.
	f.writeConfig(configYAML(fxOpts{clientID: "Iv23liCHANGED"}))
	f.setGhtkn(map[string][]resp{"agent status": status(stNotRunning, stLocked)})
	code, _, errs := f.run("agent", "start", "--domain", testDomain)
	if code != 2 || !strings.Contains(errs, "run `setup`") {
		t.Fatalf("code %d %q", code, errs)
	}
	if n := len(f.ghtknKeys()); n != 0 {
		t.Errorf("ghtkn ran with a stale configuration: %v", f.ghtknKeys())
	}
}

func TestAgentStartReportsAgentThatIsStillStopped(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.setGhtkn(map[string][]resp{
		"agent status": status(stNotRunning, stLocked, stNotRunning),
		"agent start":  {{Steps: []step{errw(inf("ghtkn agent started"))}}},
	})
	code, out, errs := f.run("agent", "start", "--domain", testDomain)
	if code != 9 || strings.Contains(out, "not running") {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
}

// `agent start` has one 5 s budget, the final status call included, also
// against an agent that never
// starts and a status call that hangs.
// A status call whose process leaves a descendant
// holding its stdout and stderr open does not stretch the budget: the pipes
// are given up at the budget's end, not 2 s (WaitDelay) after the exit.
func TestAgentStartBoundedWithPipeHolder(t *testing.T) {
	// The first status calls are clean and slow; the one that ends near the
	// budget's end (about 4.6 s) leaves a holder behind.
	slow := resp{Steps: []step{{SleepMS: 1400}, errw(stNotRunning)}}
	held := resp{Steps: []step{{SleepMS: 1400}, errw(stNotRunning), {HoldMS: 10000}}}
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.setGhtkn(map[string][]resp{
		"agent status": {status(stNotRunning)[0], slow, slow, held},
		"agent start":  {{Steps: []step{{SleepMS: 8000}}}},
	})
	began := time.Now()
	code, out, errs := f.run("agent", "start", "--domain", testDomain)
	if took := time.Since(began); took > 5750*time.Millisecond {
		t.Errorf("agent start took %v, budget 5 s", took)
	}
	if code != 9 || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "did not start") {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
}

func TestAgentStartBoundedAt5s(t *testing.T) {
	slowStopped := resp{Steps: []step{{SleepMS: 1000}, errw(stNotRunning)}}
	hung := resp{Steps: []step{{SleepMS: 30000}, errw(stLocked)}}
	start := resp{Steps: []step{{SleepMS: 8000}}}
	for name, script := range map[string]map[string][]resp{
		"never starts":       {"agent status": {slowStopped}, "agent start": {start}},
		"final status hangs": {"agent status": {status(stNotRunning)[0], status(stLocked)[0], hung}, "agent start": {start}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, fxOpts{})
			f.readyStores()
			f.setGhtkn(script)
			began := time.Now()
			code, out, errs := f.run("agent", "start", "--domain", testDomain)
			took := time.Since(began)
			if took > 6*time.Second {
				t.Errorf("agent start took %v, budget 5 s", took)
			}
			if code != 9 || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "did not start") {
				t.Errorf("code %d out %q err %q", code, out, errs)
			}
		})
	}
}

// SPEC 9.1: the configuration is validated
// before any credential is read: every reference and client ID check runs
// before the first `op read` (here the keychain password would be read
// first).
func TestSetupValidatesEverythingBeforeTheFirstVaultRead(t *testing.T) {
	long := "op://vault/" + strings.Repeat("a", 520) + "/credential"
	both := strings.Replace(configYAML(fxOpts{passwordRef: true}), "roles: [interactive]", "roles: [interactive, jobs]", 1) + `    jobs:
      app_id: 123
      private_key_ref: ` + long + `
      installation_id: 456
      allow: { example-org/backend: pr }
`
	for name, y := range map[string]string{
		"jobs reference over 512 bytes": both,
		"reference over 512 bytes":      strings.Replace(configYAML(fxOpts{passwordRef: true}), "client_secret_ref: "+secretRef, "client_secret_ref: "+long, 1),
		"client ID .":                   configYAML(fxOpts{passwordRef: true, clientID: "."}),
		"client ID ..":                  configYAML(fxOpts{passwordRef: true, clientID: ".."}),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, fxOpts{passwordRef: true})
			f.writeConfig(y)
			f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, long: {Stdout: testkit.CanaryClientSecret}, passwordRef: {Stdout: testkit.CanaryKeychainPassword}})
			code, out, errs := f.run("setup", "--domain", testDomain)
			if code != 2 || strings.Count(errs, "\n") != 1 {
				t.Errorf("code %d out %q err %q", code, out, errs)
			}
			if n := len(testkit.Calls(t, f.op)); n != 0 {
				t.Errorf("the vault was read %d times before the configuration was found invalid", n)
			}
			for _, p := range []string{f.paths.StateDir, f.paths.OwnerRoot, f.kcDir} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("%s exists after a refused setup", p)
				}
			}
		})
	}
}

// TestEveryCommandRefusesDotClientIDFirst is SPEC 9.1: a client ID . or ..
// is a configuration error in every command that
// reads the domain configuration, found before any credential is read (no
// op, ghtkn or GitHub call).
func TestEveryCommandRefusesDotClientIDFirst(t *testing.T) {
	for _, id := range []string{".", ".."} {
		for name, args := range commandProbes {
			if name == "status" { // no domain, no configuration
				continue
			}
			t.Run(id+"/"+name, func(t *testing.T) {
				f := newFx(t, fxOpts{})
				f.readyStores()
				f.writeConfig(strings.Replace(configYAML(fxOpts{}), "client_id: "+testClientID, `client_id: "`+id+`"`, 1))
				f.setGhtkn(map[string][]resp{})
				code, out, errs := f.run(args...)
				if code != 2 || !strings.Contains(errs, "client_id") {
					t.Errorf("code %d out %q err %q", code, out, errs)
				}
				if n := len(testkit.Calls(t, f.op)); n != 0 {
					t.Errorf("op ran %d times", n)
				}
				if ks := f.ghtknKeys(); len(ks) != 0 {
					t.Errorf("ghtkn ran: %v", ks)
				}
				if n := len(f.gh.Requests()); n != 0 {
					t.Errorf("GitHub asked %d times", n)
				}
			})
		}
	}
}
