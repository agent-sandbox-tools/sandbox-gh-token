package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

// Fictitious non-secret IDs of a test domain; the secrets are canaries.
const (
	dom        = "work"
	otherDom   = "personal"
	clientID   = "Iv23liEXAMPLE0000001"
	newClient  = "Iv23NEWCLIENTID00000"
	appName    = "example-sandboxes"
	acctID     = int64(1000001)
	instID     = int64(2000002)
	userID     = int64(3000003)
	bindID     = "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
	bindID2    = "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"
	sbxID      = "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7"
	otherSbxID = "6f1a7b8c-9dae-4fb0-81c2-e3f4a5b6c7d8"
	sbName     = "sbx-test-1"
	repoA      = "example-org/alpha"
	repoB      = "example-org/beta"
	idA        = int64(101)
	idB        = int64(102)
	// newSecret is the new client ID's secret after an issuer change; it is
	// checked for leaks like the canaries.
	newSecret = "5ec0nd5ec4e7000000000000000000000000beef"
	msgSecret = "client secret rejected: check the vault item and run `setup`"
)

var (
	parentTok = testkit.CanaryParent
	t0        = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	fakeSbx   string // built once in TestMain
	fakeGhtkn string // built once in TestMain (register tests)
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lifecycle-fakes")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fakeSbx = filepath.Join(dir, "fakesbx")
	fakeGhtkn = filepath.Join(dir, "fakeghtkn")
	for bin, pkg := range map[string]string{fakeSbx: "fakesbx", fakeGhtkn: "fakeghtkn"} {
		cmd := exec.Command("go", "build", "-o", bin, "github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit/cmd/"+pkg)
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "building %s: %v\n%s", pkg, err, out)
			os.Exit(1)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---------------------------------------------------------------------------
// Scripted GitHub: token deletion and GET /user with a child.

type delCall struct{ ClientID, Secret, Token string }

type ghWorld struct {
	mu         sync.Mutex
	secrets    map[string]string // client ID → the secret GitHub accepts
	del        map[string]int    // token → deletion status (default 204)
	user       map[string]int    // token → GET /user status (default 200)
	onDelete   func(token string)
	deletes    []delCall
	probes     []string
	lockFiles  []string // locks that must be free during GitHub I/O
	gh         *testkit.FakeGitHub
	violations []string
}

// busy reports whether another open file holds path's flock.
func busy(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

func (w *ghWorld) checkLocks(where string) {
	for _, p := range w.lockFiles {
		if busy(p) {
			w.violations = append(w.violations, where+": "+filepath.Base(p)+" held")
		}
	}
}

func writeJSON(rw http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	rw.Write(b)
}

func (w *ghWorld) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.checkLocks("github " + r.Method)
	switch {
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/applications/") && strings.HasSuffix(r.URL.Path, "/token"):
		cid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/applications/"), "/token")
		var body struct {
			AccessToken string `json:"access_token"`
		}
		// The fake has read the body already; it is its last request's.
		reqs := w.gh.Requests()
		json.Unmarshal(reqs[len(reqs)-1].Body, &body)
		id, secret, ok := r.BasicAuth()
		w.deletes = append(w.deletes, delCall{cid, secret, body.AccessToken})
		status := w.del[body.AccessToken]
		if !ok || id != cid || w.secrets[cid] == "" || secret != w.secrets[cid] {
			status = 401
		}
		cb := w.onDelete
		w.mu.Unlock()
		if cb != nil {
			cb(body.AccessToken)
		}
		if status < 0 { // headers of -status, then the body breaks off
			truncate(rw, -status)
			return
		}
		if status == 0 || status == 204 {
			rw.WriteHeader(204)
			return
		}
		writeJSON(rw, status, map[string]string{"message": "canary " + testkit.CanaryClientSecret + " " + body.AccessToken})
		return
	case r.Method == "GET" && r.URL.Path == "/user":
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.probes = append(w.probes, tok)
		status := w.user[tok]
		w.mu.Unlock()
		if status == -1 { // 200 headers, then the body breaks off
			truncate(rw, 200)
			return
		}
		if status == 0 || status == 200 {
			writeJSON(rw, 200, map[string]any{"id": userID, "login": "example-user"})
			return
		}
		writeJSON(rw, status, map[string]string{"message": "canary " + tok})
		return
	}
	w.mu.Unlock()
	writeJSON(rw, 404, nil)
}

// truncate answers status with a body shorter than its Content-Length and
// closes the connection: the client's body read fails.
func truncate(rw http.ResponseWriter, status int) {
	hj, ok := rw.(http.Hijacker)
	if !ok {
		panic("no hijacker")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(buf, "HTTP/1.1 %d %s\r\nContent-Type", status, http.StatusText(status))
	buf.WriteString(": application/json\r\nContent-Length: 100\r\n\r\n{\"id\":")
	buf.Flush()
	conn.Close()
}

func (w *ghWorld) deleted() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, d := range w.deletes {
		out = append(out, d.Token)
	}
	return out
}

func (w *ghWorld) probed() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.probes...)
}

// ---------------------------------------------------------------------------
// Fake sbx state, a lock-checking sbx client, a ghtkn that must not be used,
// an observing kv store.

type sbxBox struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Status string `json:"status"`
}

type sbxState struct {
	Sandboxes []sbxBox                     `json:"sandboxes"`
	Global    []map[string]string          `json:"global"`
	Scoped    map[string]map[string]string `json:"scoped"`
	Fail      []map[string]any             `json:"fail,omitempty"`
	Recreate  []map[string]any             `json:"recreate,omitempty"`
}

const helperCmd = "/Users/x/.local/bin/sandbox-gh-token token --domain work --binding " + bindID

// stoppedWithSecret: the binding's sandbox, stopped, with its scoped secret.
func stoppedWithSecret() sbxState {
	return sbxState{
		Sandboxes: []sbxBox{{sbName, sbxID, "stopped"}},
		Global:    []map[string]string{},
		Scoped:    map[string]map[string]string{sbName: {"github": helperCmd}},
	}
}

func gone() sbxState {
	return sbxState{Sandboxes: []sbxBox{}, Global: []map[string]string{}, Scoped: map[string]map[string]string{}}
}

func fail(key string, nth int) map[string]any {
	return map[string]any{"key": key, "nth": nth, "exit": 1, "stderr": "boom " + testkit.CanaryParent}
}

// checkedSbx checks before every sbx call that neither the binding lock nor
// the ledger lock is held (SPEC 6.4 Locks: never while waiting for sbx).
type checkedSbx struct {
	sbx.Client
	w *ghWorld
}

func (c checkedSbx) check() { c.w.mu.Lock(); c.w.checkLocks("sbx"); c.w.mu.Unlock() }
func (c checkedSbx) List(ctx context.Context) ([]sbx.Sandbox, error) {
	c.check()
	return c.Client.List(ctx)
}
func (c checkedSbx) GlobalGitHubSecret(ctx context.Context) (bool, error) {
	c.check()
	return c.Client.GlobalGitHubSecret(ctx)
}
func (c checkedSbx) ScopedGitHubSecret(ctx context.Context, s string) (bool, error) {
	c.check()
	return c.Client.ScopedGitHubSecret(ctx, s)
}
func (c checkedSbx) SecretRm(ctx context.Context, s string) error {
	c.check()
	return c.Client.SecretRm(ctx, s)
}
func (c checkedSbx) Stop(ctx context.Context, s string) error {
	c.check()
	return c.Client.Stop(ctx, s)
}

// noParent is ghtkn: close never needs the parent.
type noParent struct {
	mu    sync.Mutex
	calls int
}

func (p *noParent) Get(context.Context, string) (string, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return "", exit.New(exit.Local, "ghtkn must not be called by close")
}

// obsKV calls onLedgerDelete before each ledger item deletion.
type obsKV struct {
	kv.FileStore
	onLedgerDelete func()
}

func (k *obsKV) Delete(service, account string) error {
	if service == ledger.Service && k.onLedgerDelete != nil {
		k.onLedgerDelete()
	}
	return k.FileStore.Delete(service, account)
}

// ---------------------------------------------------------------------------
// Environment.

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

type env struct {
	t      *testing.T
	home   string
	paths  config.Paths
	kvDir  string
	kv     *obsKV
	gh     *testkit.FakeGitHub
	w      *ghWorld
	sbxBin string
	clk    *clock
	parent *noParent
	deps   tokenflow.Deps
	errs   []string
}

func testConfig(cid string) *config.Domain {
	return &config.Domain{
		Name:  dom,
		Roles: []string{"interactive"},
		Accounts: []config.Account{{
			Login: "example-org", ID: acctID,
			Interactive: &config.Interactive{
				GhtknApp: appName, ClientID: cid, ClientSecretRef: "op://vault/item/field",
				InstallationID: instID, UserID: userID,
				Allow: map[names.Repo]config.Profile{
					{Owner: "example-org", Name: "alpha"}: config.PR,
					{Owner: "example-org", Name: "beta"}:  config.PR,
				},
			},
		}},
	}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "sgt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	e := &env{t: t, home: home, paths: config.MacPaths(home, dom), clk: &clock{t: t0}, parent: &noParent{}}
	for _, d := range []string{e.paths.StateDir, e.paths.StateLocks, e.paths.OwnerRoot, e.paths.Bindings, e.paths.LifecycleLocks} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.kvDir = filepath.Join(home, "kc")
	if err := os.Mkdir(e.kvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.kv = &obsKV{FileStore: kv.FileStore{Dir: e.kvDir}}
	if err := (secrets.Store{KV: e.kv}).Put(clientID, []byte(testkit.CanaryClientSecret)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(fakeSbx)
	if err != nil {
		t.Fatal(err)
	}
	e.sbxBin = filepath.Join(t.TempDir(), "fakesbx")
	if err := os.WriteFile(e.sbxBin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	e.setSbx(stoppedWithSecret())
	e.w = &ghWorld{secrets: map[string]string{clientID: testkit.CanaryClientSecret}, del: map[string]int{}, user: map[string]int{},
		lockFiles: []string{
			filepath.Join(e.paths.StateLocks, "ledger.lock"),
			filepath.Join(e.paths.StateLocks, bindID+".lock"),
			filepath.Join(e.paths.StateLocks, bindID2+".lock"),
		}}
	e.gh = testkit.NewFakeGitHub(t)
	e.w.gh = e.gh
	e.gh.SetHandler(e.w.serve)
	e.deps = tokenflow.Deps{
		Cfg:     testConfig(clientID),
		Paths:   e.paths,
		Records: record.Store{Dir: e.paths.Bindings},
		KV:      e.kv,
		Ledger:  ledger.Ledger{KV: e.kv, LocksDir: e.paths.StateLocks},
		Secrets: secrets.Store{KV: e.kv},
		Parent:  e.parent,
		GH:      github.New(e.gh.URL(), e.gh.Client()),
		Log:     logx.Open(e.paths.Log),
		Now:     e.clk.Now,
	}
	t.Cleanup(e.finish)
	return e
}

// finish: no canary (or the new secret) in what close prints, the log, the
// records or the fake sbx's call log and state; no lock held during sbx or
// GitHub I/O; ghtkn never asked.
func (e *env) finish() {
	leak := func(label string, b []byte) {
		testkit.AssertNoLeak(e.t, label, b)
		if strings.Contains(string(b), newSecret) {
			e.t.Errorf("%s: the new client secret leaked", label)
		}
	}
	leak("stderr", []byte(strings.Join(e.errs, "\n")))
	logb, _ := os.ReadFile(e.paths.Log)
	leak("log", logb)
	filepath.WalkDir(e.paths.Bindings, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			leak("record "+filepath.Base(p), b)
		}
		return nil
	})
	leak("sbx calls", testkit.CallsRaw(e.t, e.sbxBin))
	st, _ := os.ReadFile(e.sbxBin + ".script.json")
	// The fake's scripted failures carry a canary on stderr; the state's
	// other contents must not.
	var s sbxState
	json.Unmarshal(st, &s)
	s.Fail = nil
	sb, _ := json.Marshal(s)
	leak("sbx state", sb)
	e.w.mu.Lock()
	v := append([]string(nil), e.w.violations...)
	e.w.mu.Unlock()
	if len(v) > 0 {
		e.t.Errorf("locks held during sbx or GitHub I/O: %v", v)
	}
	if e.parent.calls != 0 {
		e.t.Errorf("close called ghtkn %d times", e.parent.calls)
	}
}

func (e *env) setSbx(s sbxState) {
	e.t.Helper()
	testkit.WriteScript(e.t, e.sbxBin, s)
	os.Remove(e.sbxBin + ".calls.jsonl")
}

func (e *env) sbxState() sbxState {
	e.t.Helper()
	b, err := os.ReadFile(e.sbxBin + ".script.json")
	if err != nil {
		e.t.Fatal(err)
	}
	var s sbxState
	if err := json.Unmarshal(b, &s); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) sbxKeys() []string {
	var ks []string
	for _, c := range testkit.Calls(e.t, e.sbxBin) {
		ks = append(ks, c.Key)
	}
	return ks
}

func (e *env) client() sbx.Client { return checkedSbx{Client: sbx.Exec{Bin: e.sbxBin}, w: e.w} }

func (e *env) ctx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	e.t.Cleanup(cancel)
	return ctx
}

func (e *env) note(err error) error {
	if err != nil {
		e.errs = append(e.errs, err.Error())
	}
	return err
}

func (e *env) close(binding string, o CloseOpts) error {
	e.t.Helper()
	return e.note(Close(e.ctx(), e.deps, e.client(), dom, binding, "", o))
}

func (e *env) closeSandbox(sandbox string, o CloseOpts) error {
	e.t.Helper()
	return e.note(Close(e.ctx(), e.deps, e.client(), dom, "", sandbox, o))
}

func baseRecord(id, domain string) record.Record {
	return record.Record{
		Version: record.Version, BindingID: id, Domain: domain, Sandbox: sbName, SbxID: sbxID, Kind: "user", Profile: "pr",
		Repos:  []string{repoA, repoB},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: acctID, InstallationID: instID, ClientID: clientID, UserID: userID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: t0,
	}
}

// bind commits a record of domain up to target: reserved, pinned, attached,
// active, closing (from active), closing-reg (from registering at pinned)
// or closed.
func (e *env) bind(id, domain, target string) record.Record {
	e.t.Helper()
	return e.bindWith(id, domain, target, nil)
}

// bindWith is bind with mut applied to the new record before it is created
// (another sandbox name, sbx ID or creation time).
func (e *env) bindWith(id, domain, target string, mut func(*record.Record)) record.Record {
	e.t.Helper()
	s := e.deps.Records
	r := baseRecord(id, domain)
	if mut != nil {
		mut(&r)
	}
	if err := s.Create(r); err != nil {
		e.t.Fatal(err)
	}
	if target == "reserved" {
		return r
	}
	steps := []struct {
		name string
		mut  func(*record.Record)
	}{
		{"pinned", func(r *record.Record) {
			r.Stage = record.Pinned
			r.RepoIDs = map[string]int64{repoA: idA, repoB: idB}
		}},
		{"attached", func(r *record.Record) { r.Stage = record.Attached }},
		{"active", func(r *record.Record) { r.State = record.Active }},
		{"closing", func(r *record.Record) { r.State, r.ClosingFrom = record.Closing, record.Active }},
		{"closed", func(r *record.Record) { r.State = record.Closed }},
	}
	if target == "closing-reg" {
		steps[0].mut(&r)
		if err := s.Commit(r, "pinned"); err != nil {
			e.t.Fatal(err)
		}
		r.State, r.ClosingFrom = record.Closing, record.Registering
		if err := s.Commit(r, "closing"); err != nil {
			e.t.Fatal(err)
		}
		return r
	}
	for _, st := range steps {
		st.mut(&r)
		if err := s.Commit(r, st.name); err != nil {
			e.t.Fatalf("commit %s: %v", st.name, err)
		}
		if st.name == target {
			return r
		}
	}
	e.t.Fatalf("unknown target %s", target)
	return r
}

func (e *env) load(id string) record.Record {
	e.t.Helper()
	r, err := e.deps.Records.Load(id)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) addEntry(binding string, n int, mut func(*ledger.Entry)) ledger.Entry {
	e.t.Helper()
	exp := t0.Add(8 * time.Hour)
	en := ledger.Entry{ID: fmt.Sprintf("%016x", n), Token: testkit.CanaryChild(n), Kind: "user", BindingID: binding,
		Purpose: ledger.Emitted, ClientID: clientID, ParentSHA256: sha(parentTok), CreatedAt: t0, ExpiresAt: &exp, State: ledger.Live}
	if mut != nil {
		mut(&en)
	}
	if err := e.deps.Ledger.Add(en); err != nil {
		e.t.Fatal(err)
	}
	return en
}

func (e *env) entries(binding string) []ledger.Entry {
	e.t.Helper()
	es, err := e.deps.Ledger.ForBinding(binding)
	if err != nil {
		e.t.Fatal(err)
	}
	return es
}

func (e *env) entry(binding string, n int) ledger.Entry {
	e.t.Helper()
	en, ok, err := e.deps.Ledger.Get(binding, fmt.Sprintf("%016x", n))
	if err != nil || !ok {
		e.t.Fatalf("entry %d: ok %v err %v", n, ok, err)
	}
	return en
}

func (e *env) lockKeychain() {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.kvDir, kv.LockedMarker), nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) unlockKeychain() { os.Remove(filepath.Join(e.kvDir, kv.LockedMarker)) }

func wantCode(t *testing.T, err error, code exit.Code) {
	t.Helper()
	if exit.CodeOf(err) != code {
		t.Fatalf("exit %d (%v), want %d", exit.CodeOf(err), err, code)
	}
}

func wantState(t *testing.T, r record.Record, st, from record.State) {
	t.Helper()
	if r.State != st || r.ClosingFrom != from {
		t.Fatalf("record %s/%q, want %s/%q", r.State, r.ClosingFrom, st, from)
	}
}

// ---------------------------------------------------------------------------
// Step 1.

func TestCloseStep1(t *testing.T) {
	t.Run("unknown", func(t *testing.T) {
		e := newEnv(t)
		wantCode(t, e.close(bindID, CloseOpts{}), exit.State)
		if len(e.sbxKeys()) != 0 || len(e.gh.Requests()) != 0 {
			t.Errorf("sbx %v, GitHub %d requests", e.sbxKeys(), len(e.gh.Requests()))
		}
	})
	for _, target := range []string{"active", "closed"} {
		t.Run("other domain "+target, func(t *testing.T) {
			e := newEnv(t)
			before := e.bind(bindID2, otherDom, target)
			wantCode(t, e.close(bindID2, CloseOpts{Stop: true}), exit.State)
			if after := e.load(bindID2); after.State != before.State {
				t.Errorf("another domain's record changed: %s", after.State)
			}
			if len(e.sbxKeys()) != 0 || len(e.gh.Requests()) != 0 {
				t.Errorf("sbx %v, GitHub %d requests", e.sbxKeys(), len(e.gh.Requests()))
			}
		})
	}
	t.Run("closed", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "closed")
		if err := e.close(bindID, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
		if len(e.sbxKeys()) != 0 || len(e.gh.Requests()) != 0 {
			t.Errorf("sbx %v, GitHub %d requests", e.sbxKeys(), len(e.gh.Requests()))
		}
	})
	t.Run("closing keeps closing_from", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "closing-reg")
		e.setSbx(gone())
		if err := e.close(bindID, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
		wantState(t, e.load(bindID), record.Closed, record.Registering)
	})
	t.Run("active to closing under the binding lock", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		st := stoppedWithSecret()
		st.Fail = []map[string]any{fail("ls", 0)} // stop right after step 1
		e.setSbx(st)
		bl, err := lock.Binding(e.paths.StateLocks, bindID)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- Close(e.ctx(), e.deps, e.client(), dom, bindID, "", CloseOpts{}) }()
		lifecycleLock := filepath.Join(e.paths.LifecycleLocks, sbName+".lock")
		for deadline := time.Now().Add(10 * time.Second); !busy(lifecycleLock); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("close never took the lifecycle lock")
			}
		}
		time.Sleep(200 * time.Millisecond) // now inside, waiting for the binding lock
		if r := e.load(bindID); r.State != record.Active {
			t.Errorf("committed %s without the binding lock", r.State)
		}
		if len(e.sbxKeys()) != 0 {
			t.Errorf("sbx called before step 1 committed: %v", e.sbxKeys())
		}
		bl.Release()
		err = e.note(<-done)
		wantCode(t, err, exit.Local)
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
}

// SPEC 6.4 "Lock precondition": the routine requires the caller to hold the
// lifecycle lock of the record's sandbox name.
func TestCloseRequiresHeldLock(t *testing.T) {
	e := newEnv(t)
	rec := e.bind(bindID, dom, "active")
	e.setSbx(gone())
	other, err := lock.Lifecycle(e.paths.LifecycleLocks, "sbx-test-2")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	bl, err := lock.Binding(e.paths.StateLocks, "2d6e3f40-5162-4c7d-8e9f-a0b1c2d3e4f5")
	if err != nil {
		t.Fatal(err)
	}
	defer bl.Release()
	released, err := lock.Lifecycle(e.paths.LifecycleLocks, sbName)
	if err != nil {
		t.Fatal(err)
	}
	released.Release()
	elsewhere, err := lock.Lifecycle(t.TempDir(), sbName) // same name, another owner root
	if err != nil {
		t.Fatal(err)
	}
	defer elsewhere.Release()
	for name, l := range map[string]*lock.Lock{"nil": nil, "another name": other, "a binding lock": bl, "released": released, "another directory": elsewhere} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			CloseRoutine(e.ctx(), e.deps, e.client(), l, rec, CloseOpts{})
		}()
		if r := e.load(bindID); r.State != record.Active {
			t.Fatalf("%s: record became %s", name, r.State)
		}
	}
	if len(e.sbxKeys()) != 0 {
		t.Errorf("sbx called: %v", e.sbxKeys())
	}
	held, err := lock.Lifecycle(e.paths.LifecycleLocks, sbName)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if err := e.note(CloseRoutine(e.ctx(), e.deps, e.client(), held, rec, CloseOpts{})); err != nil {
		t.Fatal(err)
	}
	wantState(t, e.load(bindID), record.Closed, record.Active)
}

// ---------------------------------------------------------------------------
// Step 2.

func TestCloseInventory(t *testing.T) {
	t.Run("ls fails", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Fail = []map[string]any{fail("ls", 0)}
		e.setSbx(st)
		wantCode(t, e.close(bindID, CloseOpts{Stop: true}), exit.Local)
		wantState(t, e.load(bindID), record.Closing, record.Active)
		if len(e.gh.Requests()) != 0 || e.entry(bindID, 1).State != ledger.Live {
			t.Error("revocation ran after a failed inventory")
		}
	})
	for name, st := range map[string]sbxState{
		"gone": gone(),
		"other ID": {Sandboxes: []sbxBox{{sbName, otherSbxID, "running"}}, Global: []map[string]string{{"name": "github", "type": "service"}},
			Scoped: map[string]map[string]string{sbName: {"github": "/other/helper token"}}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			e.setSbx(st)
			if err := e.close(bindID, CloseOpts{Stop: true}); err != nil {
				t.Fatal(err)
			}
			if k := e.sbxKeys(); !slices.Equal(k, []string{"ls"}) {
				t.Errorf("sbx calls %v, want only ls", k)
			}
			if name == "other ID" {
				s := e.sbxState()
				if s.Sandboxes[0].Status != "running" || s.Scoped[sbName]["github"] == "" {
					t.Error("the replacement sandbox was touched")
				}
			}
			if d := e.w.deleted(); !slices.Equal(d, []string{testkit.CanaryChild(1)}) {
				t.Errorf("deleted %d tokens, want the entry's", len(d))
			}
			wantState(t, e.load(bindID), record.Closed, record.Active)
		})
	}
	t.Run("running active without --stop", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		e.setSbx(st)
		err := e.close(bindID, CloseOpts{})
		wantCode(t, err, exit.State)
		if !strings.Contains(err.Error(), "--stop") {
			t.Errorf("message %q does not name --stop", err)
		}
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls"}) {
			t.Errorf("sbx calls %v", k)
		}
		wantState(t, e.load(bindID), record.Closing, record.Active)
		if len(e.gh.Requests()) != 0 {
			t.Error("revocation ran")
		}
	})
	t.Run("running active with --stop", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		e.setSbx(st)
		if err := e.close(bindID, CloseOpts{Stop: true}); err != nil {
			t.Fatal(err)
		}
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls", "ls", "stop", "secret ls", "secret ls", "ls", "secret rm"}) {
			t.Errorf("sbx calls %v", k)
		}
		s := e.sbxState()
		if s.Sandboxes[0].Status != "stopped" || s.Scoped[sbName]["github"] != "" {
			t.Errorf("sandbox %s, scoped secret %q", s.Sandboxes[0].Status, s.Scoped[sbName]["github"])
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
	t.Run("running registering", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "pinned")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		e.setSbx(st)
		if err := e.close(bindID, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls", "secret ls", "secret ls", "ls", "secret rm"}) {
			t.Errorf("sbx calls %v", k)
		}
		if s := e.sbxState(); s.Sandboxes[0].Status != "running" {
			t.Error("a registering binding's sandbox was stopped")
		}
		wantState(t, e.load(bindID), record.Closed, record.Registering)
	})
	t.Run("replaced before stop", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		st.Recreate = []map[string]any{{"key": "ls", "nth": 2, "sandbox": sbName}}
		e.setSbx(st)
		if err := e.close(bindID, CloseOpts{Stop: true}); err != nil {
			t.Fatal(err)
		}
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls", "ls"}) {
			t.Errorf("sbx calls %v: the replacement was touched", k)
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
	t.Run("stop fails", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		st.Fail = []map[string]any{fail("stop", 0)}
		e.setSbx(st)
		wantCode(t, e.close(bindID, CloseOpts{Stop: true}), exit.Local)
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
}

// ---------------------------------------------------------------------------
// Step 3.

func TestCloseDetach(t *testing.T) {
	t.Run("global secret", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Global = []map[string]string{{"name": "github", "type": "service"}}
		e.setSbx(st)
		wantCode(t, e.close(bindID, CloseOpts{Stop: true}), exit.GlobalSecret)
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls", "secret ls"}) {
			t.Errorf("sbx calls %v", k)
		}
		s := e.sbxState()
		if s.Sandboxes[0].Status != "stopped" || s.Scoped[sbName]["github"] == "" || len(s.Global) != 1 {
			t.Error("the sandbox or a secret was touched")
		}
		wantState(t, e.load(bindID), record.Closing, record.Active)
		if len(e.gh.Requests()) != 0 {
			t.Error("revocation ran")
		}
	})
	t.Run("global secret, running registering", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "pinned")
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		st.Global = []map[string]string{{"name": "github", "type": "service"}}
		e.setSbx(st)
		wantCode(t, e.close(bindID, CloseOpts{}), exit.GlobalSecret)
		if s := e.sbxState(); s.Sandboxes[0].Status != "running" {
			t.Error("the sandbox was stopped")
		}
	})
	t.Run("global secret, sandbox gone", func(t *testing.T) { // S-5: not checked
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		st := gone()
		st.Global = []map[string]string{{"name": "github", "type": "service"}}
		e.setSbx(st)
		if err := e.close(bindID, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no scoped secret", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		st := stoppedWithSecret()
		st.Scoped = map[string]map[string]string{}
		e.setSbx(st)
		if err := e.close(bindID, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls", "secret ls", "secret ls"}) {
			t.Errorf("sbx calls %v", k)
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
	t.Run("replaced between stop and detach", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		st := stoppedWithSecret()
		st.Sandboxes[0].Status = "running"
		st.Recreate = []map[string]any{{"key": "ls", "nth": 3, "sandbox": sbName}}
		e.setSbx(st)
		if err := e.close(bindID, CloseOpts{Stop: true}); err != nil {
			t.Fatal(err)
		}
		if k := e.sbxKeys(); !slices.Equal(k, []string{"ls", "ls", "stop", "secret ls", "secret ls", "ls"}) {
			t.Errorf("sbx calls %v: something was removed under the replaced name", k)
		}
		if len(e.w.deleted()) != 1 {
			t.Error("revocation did not proceed")
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
	for _, key := range []string{"secret rm", "secret ls"} {
		t.Run(key+" fails", func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			st := stoppedWithSecret()
			st.Fail = []map[string]any{fail(key, 0)}
			e.setSbx(st)
			wantCode(t, e.close(bindID, CloseOpts{}), exit.Local)
			wantState(t, e.load(bindID), record.Closing, record.Active)
			if len(e.gh.Requests()) != 0 {
				t.Error("revocation ran")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Steps 4 and 5.

// closeGone runs close on an active binding whose sandbox is gone.
func (e *env) closeGone() error {
	e.t.Helper()
	e.setSbx(gone())
	return e.close(bindID, CloseOpts{})
}

func TestCloseRevocation(t *testing.T) {
	t.Run("204", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		if err := e.closeGone(); err != nil {
			t.Fatal(err)
		}
		if len(e.w.probed()) != 0 {
			t.Error("a 204 was probed")
		}
		if len(e.entries(bindID)) != 0 {
			t.Error("entries kept")
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
	for _, status := range []int{404, 422} {
		t.Run(fmt.Sprintf("%d, child 401", status), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			e.w.del[testkit.CanaryChild(1)] = status
			e.w.user[testkit.CanaryChild(1)] = 401
			if err := e.closeGone(); err != nil {
				t.Fatal(err)
			}
			if p := e.w.probed(); !slices.Equal(p, []string{testkit.CanaryChild(1)}) {
				t.Errorf("probes %d, want the child once", len(p))
			}
			wantState(t, e.load(bindID), record.Closed, record.Active)
		})
		t.Run(fmt.Sprintf("%d, child alive", status), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			e.w.del[testkit.CanaryChild(1)] = status
			wantCode(t, e.closeGone(), exit.Local)
			en := e.entry(bindID, 1)
			if en.State != ledger.Revoking || en.LastError != fmt.Sprintf("http-%d", status) {
				t.Errorf("entry %s/%s", en.State, en.LastError)
			}
			wantState(t, e.load(bindID), record.Closing, record.Active)
		})
	}
	t.Run("404, probe unavailable", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.w.del[testkit.CanaryChild(1)] = 404
		e.w.user[testkit.CanaryChild(1)] = 502
		wantCode(t, e.closeGone(), exit.Unavailable)
		if en := e.entry(bindID, 1); en.State == ledger.Done {
			t.Error("entry done without evidence")
		}
	})
	t.Run("404, probe body breaks off", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.w.del[testkit.CanaryChild(1)] = 404
		e.w.user[testkit.CanaryChild(1)] = -1
		wantCode(t, e.closeGone(), exit.Unavailable)
	})
	for _, status := range []int{404, 422} {
		t.Run(fmt.Sprintf("%d body breaks off, child alive", status), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			e.w.del[testkit.CanaryChild(1)] = -status
			wantCode(t, e.closeGone(), exit.Unavailable)
		})
		t.Run(fmt.Sprintf("%d body breaks off, child 401", status), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			e.w.del[testkit.CanaryChild(1)] = -status
			e.w.user[testkit.CanaryChild(1)] = 401
			if err := e.closeGone(); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("404, probe 403", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.w.del[testkit.CanaryChild(1)] = 404
		e.w.user[testkit.CanaryChild(1)] = 403
		err := e.closeGone()
		wantCode(t, err, exit.Local)
		if strings.Contains(err.Error(), "still authenticates") {
			t.Errorf("a 403 probe reported as a valid token: %q", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, func(en *ledger.Entry) { x := t0.Add(-time.Minute); en.ExpiresAt = &x })
		if err := e.closeGone(); err != nil {
			t.Fatal(err)
		}
		if len(e.gh.Requests()) != 0 {
			t.Error("an expired token was sent to GitHub")
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
	t.Run("client secret rejected", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.w.secrets[clientID] = "another-secret"
		err := e.closeGone()
		wantCode(t, err, exit.Rejected)
		if !strings.Contains(err.Error(), msgSecret) {
			t.Errorf("message %q", err)
		}
		if en := e.entry(bindID, 1); en.State == ledger.Done || en.LastError != "rejected" {
			t.Errorf("entry %s/%s", en.State, en.LastError)
		}
		if len(e.w.probed()) != 0 {
			t.Error("a Basic-auth 401 was taken as the token's state")
		}
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
	t.Run("keychain locked", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.lockKeychain()
		wantCode(t, e.closeGone(), exit.Locked)
		wantState(t, e.load(bindID), record.Closing, record.Active)
		if len(e.gh.Requests()) != 0 {
			t.Error("GitHub called with a locked keychain")
		}
		e.unlockKeychain()
		if en := e.entry(bindID, 1); en.State != ledger.Live {
			t.Errorf("entry %s", en.State)
		}
	})
	for _, status := range []int{502, 429} {
		t.Run(fmt.Sprintf("%d", status), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			e.w.del[testkit.CanaryChild(1)] = status
			wantCode(t, e.closeGone(), exit.Unavailable)
			if en := e.entry(bindID, 1); en.State != ledger.Revoking || en.LastError != "unavailable" {
				t.Errorf("entry %s/%s", en.State, en.LastError)
			}
			wantState(t, e.load(bindID), record.Closing, record.Active)
		})
	}
	t.Run("never a parent", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		// Entry 2 holds the parent of entry 1 (and claims another parent).
		e.addEntry(bindID, 2, func(en *ledger.Entry) { en.Token, en.ParentSHA256 = parentTok, sha("ghu_someotherparent") })
		e.addEntry(bindID, 3, func(en *ledger.Entry) { en.Token = parentTok })
		err := e.closeGone()
		wantCode(t, err, exit.Local)
		if !strings.Contains(err.Error(), "parent") {
			t.Errorf("message %q", err)
		}
		for _, tok := range append(e.w.deleted(), e.w.probed()...) {
			if tok == parentTok {
				t.Fatal("the parent was sent to GitHub")
			}
		}
		if en := e.entry(bindID, 2); en.State != ledger.Live {
			t.Errorf("parent entry %s", en.State)
		}
		if en := e.entry(bindID, 1); en.State != ledger.Done {
			t.Errorf("child entry %s", en.State)
		}
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
	t.Run("every purpose and state", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Candidate })
		e.addEntry(bindID, 2, func(en *ledger.Entry) {
			en.Purpose, en.State, en.LastError = ledger.Rejected, ledger.Revoking, "unavailable"
		})
		e.addEntry(bindID, 3, func(en *ledger.Entry) { en.Purpose = ledger.Lookup })
		e.addEntry(bindID, 4, func(en *ledger.Entry) { en.State = ledger.Done })
		e.addEntry(bindID, 5, func(en *ledger.Entry) { en.ExpiresAt = nil })
		other := e.addEntry(bindID2, 6, nil)
		if err := e.closeGone(); err != nil {
			t.Fatal(err)
		}
		want := []string{testkit.CanaryChild(1), testkit.CanaryChild(2), testkit.CanaryChild(3), testkit.CanaryChild(5)}
		if d := e.w.deleted(); !slices.Equal(d, want) {
			t.Errorf("deleted %d tokens, want %d (not the done entry, not another binding's)", len(d), len(want))
		}
		if len(e.entries(bindID)) != 0 {
			t.Error("entries kept")
		}
		if en := e.entry(bindID2, 6); en.State != other.State {
			t.Error("another binding's entry changed")
		}
	})
}

// SPEC 6.4 close step 5: with entries remaining, 4 if the keychain file was
// locked, else 5 if the client secret was rejected, else 7, else 9.
func TestClosePrecedence(t *testing.T) {
	c1, c2, c3 := testkit.CanaryChild(1), testkit.CanaryChild(2), testkit.CanaryChild(3)
	for _, tc := range []struct {
		name  string
		setup func(e *env)
		want  exit.Code
	}{
		{"4 over 5", func(e *env) {
			e.w.del[c1] = 401
			e.w.onDelete = func(tok string) {
				if tok == c2 {
					e.lockKeychain()
				}
			}
		}, exit.Locked},
		{"5 over 7 and 9", func(e *env) { e.w.del[c1], e.w.del[c2], e.w.del[c3] = 502, 401, 404 }, exit.Rejected},
		{"7 over 9", func(e *env) { e.w.del[c1], e.w.del[c2] = 404, 502 }, exit.Unavailable},
		{"9", func(e *env) { e.w.del[c2] = 404 }, exit.Local},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			for n := 1; n <= 3; n++ {
				e.addEntry(bindID, n, nil)
			}
			tc.setup(e)
			err := e.closeGone()
			wantCode(t, err, tc.want)
			if tc.want == exit.Rejected && !strings.Contains(err.Error(), msgSecret) {
				t.Errorf("message %q", err)
			}
			e.unlockKeychain()
			wantState(t, e.load(bindID), record.Closing, record.Active)
		})
	}
}

func TestCloseCommit(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.addEntry(bindID, 1, nil)
	e.addEntry(bindID, 2, nil)
	e.addEntry(bindID2, 3, nil)
	deletions := 0
	e.kv.onLedgerDelete = func() {
		deletions++
		if r := e.load(bindID); r.State != record.Closing {
			t.Errorf("ledger entry deleted while the record is %s", r.State)
		}
	}
	if err := e.close(bindID, CloseOpts{}); err != nil {
		t.Fatal(err)
	}
	if deletions != 2 || len(e.entries(bindID)) != 0 || len(e.entries(bindID2)) != 1 {
		t.Errorf("deletions %d, left %d of this binding, %d of the other", deletions, len(e.entries(bindID)), len(e.entries(bindID2)))
	}
	wantState(t, e.load(bindID), record.Closed, record.Active)
	logb, _ := os.ReadFile(e.paths.Log)
	for _, want := range []string{`"action":"revoke","outcome":"revoked"`, `"action":"detach","outcome":"ok"`, `"binding_id":"` + bindID + `","action":"close","outcome":"ok","exit_code":0`} {
		if !strings.Contains(string(logb), want) {
			t.Errorf("log lacks %s", want)
		}
	}
	// Idempotent: a second close is 0 and touches nothing.
	sbxCalls, reqs := len(e.sbxKeys()), len(e.gh.Requests())
	if err := e.close(bindID, CloseOpts{Stop: true}); err != nil {
		t.Fatal(err)
	}
	if len(e.sbxKeys()) != sbxCalls || len(e.gh.Requests()) != reqs {
		t.Error("a second close called sbx or GitHub")
	}
}

// A retry finishes a close that stopped after detaching (or crashed before
// committing closed): the binding is closing, the sandbox gone.
func TestCloseRetryFinishes(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.addEntry(bindID, 1, nil)
	e.w.del[testkit.CanaryChild(1)] = 502
	wantCode(t, e.close(bindID, CloseOpts{}), exit.Unavailable)
	wantState(t, e.load(bindID), record.Closing, record.Active)
	e.w.del[testkit.CanaryChild(1)] = 204
	e.setSbx(gone())
	if err := e.close(bindID, CloseOpts{}); err != nil {
		t.Fatal(err)
	}
	wantState(t, e.load(bindID), record.Closed, record.Active)
}

// The record's stored client ID and its retained secret revoke the
// binding's children after the configuration moved to another App.
func TestCloseAfterIssuerChange(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.addEntry(bindID, 1, nil)
	e.deps.Cfg = testConfig(newClient)
	if err := e.deps.Secrets.Put(newClient, []byte(newSecret)); err != nil {
		t.Fatal(err)
	}
	e.w.secrets[newClient] = newSecret
	if err := e.closeGone(); err != nil {
		t.Fatal(err)
	}
	e.w.mu.Lock()
	ds := append([]delCall(nil), e.w.deletes...)
	e.w.mu.Unlock()
	if len(ds) != 1 || ds[0].ClientID != clientID || ds[0].Secret != testkit.CanaryClientSecret {
		t.Errorf("deletion not with the record's client ID and its secret (%d calls)", len(ds))
	}
	wantState(t, e.load(bindID), record.Closed, record.Active)

	t.Run("retained secret missing", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.deps.Cfg = testConfig(newClient)
		if err := e.deps.Secrets.Delete(clientID); err != nil {
			t.Fatal(err)
		}
		err := e.closeGone()
		wantCode(t, err, exit.Local)
		if !strings.Contains(err.Error(), "setup") {
			t.Errorf("message %q", err)
		}
		if len(e.gh.Requests()) != 0 {
			t.Error("GitHub called without the secret")
		}
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
}

func TestCloseBySandbox(t *testing.T) {
	t.Run("this domain's binding", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "closed")
		e.bind(bindID2, dom, "active")
		e.setSbx(gone())
		if err := e.closeSandbox(sbName, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
		wantState(t, e.load(bindID2), record.Closed, record.Active)
	})
	t.Run("another domain's binding", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID2, otherDom, "active")
		wantCode(t, e.closeSandbox(sbName, CloseOpts{Stop: true}), exit.State)
		if r := e.load(bindID2); r.State != record.Active {
			t.Errorf("another domain's record became %s", r.State)
		}
		if len(e.sbxKeys()) != 0 || len(e.gh.Requests()) != 0 {
			t.Error("sbx or GitHub called")
		}
	})
	t.Run("two holders", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.bind(bindID2, otherDom, "active")
		err := e.closeSandbox(sbName, CloseOpts{})
		wantCode(t, err, exit.Local)
		if strings.Contains(err.Error(), bindID2) {
			t.Errorf("another domain's binding ID disclosed: %q", err)
		}
		if len(e.sbxKeys()) != 0 {
			t.Error("sbx called")
		}
	})
	t.Run("free, no record", func(t *testing.T) {
		e := newEnv(t)
		wantCode(t, e.closeSandbox(sbName, CloseOpts{}), exit.State)
	})
	t.Run("free, another domain's closed record", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID2, otherDom, "closed")
		wantCode(t, e.closeSandbox(sbName, CloseOpts{}), exit.State)
	})
	t.Run("free, this domain's closed record", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "closed")
		if err := e.closeSandbox(sbName, CloseOpts{}); err != nil {
			t.Fatal(err)
		}
		if len(e.sbxKeys()) != 0 {
			t.Error("sbx called")
		}
	})
}

func TestCloseArguments(t *testing.T) {
	e := newEnv(t)
	for name, c := range map[string][3]string{
		"neither":         {dom, "", ""},
		"both":            {dom, bindID, sbName},
		"bad binding":     {dom, strings.ToUpper(bindID), ""},
		"bad sandbox":     {dom, "", "SBX-TEST-1"},
		"bad domain":      {"Work", bindID, ""},
		"reserved domain": {"owner", bindID, ""},
	} {
		err := e.note(Close(e.ctx(), e.deps, e.client(), c[0], c[1], c[2], CloseOpts{}))
		if exit.CodeOf(err) != exit.Usage {
			t.Errorf("%s: exit %d (%v)", name, exit.CodeOf(err), err)
		}
	}
}

// TestCloseOtherDomainBindingAnsweredAsUnknown is SPEC 6.4 "Name ownership":
// close --binding of another domain's binding,
// also one whose mapping is incomplete, gets exactly the answer for an
// unknown binding, and nothing is changed or called.
func TestCloseOtherDomainBindingAnsweredAsUnknown(t *testing.T) {
	unknown := newEnv(t).close(bindID, CloseOpts{Stop: true})
	if exit.CodeOf(unknown) != exit.State {
		t.Fatalf("unknown binding: %v", unknown)
	}
	for name, plant := range map[string]func(e *env){
		"active":             func(e *env) { e.bind(bindID, otherDom, "active") },
		"closing":            func(e *env) { e.bind(bindID, otherDom, "closing") },
		"incomplete mapping": func(e *env) { corruptMapping(e, e.bind(bindID, otherDom, "active")) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			plant(e)
			before, _ := os.ReadFile(filepath.Join(e.paths.Bindings, bindID+".json"))
			err := e.close(bindID, CloseOpts{Stop: true})
			if exit.CodeOf(err) != exit.CodeOf(unknown) || err.Error() != unknown.Error() {
				t.Errorf("another domain's binding: exit %d %q, unknown: exit %d %q", exit.CodeOf(err), err, exit.CodeOf(unknown), unknown)
			}
			if after, _ := os.ReadFile(filepath.Join(e.paths.Bindings, bindID+".json")); !bytes.Equal(before, after) {
				t.Error("another domain's record changed")
			}
			if len(e.sbxKeys()) != 0 || len(e.gh.Requests()) != 0 {
				t.Error("sbx or GitHub called")
			}
		})
	}
}

// corruptMapping rewrites r's record with a mapping that lacks a member.
func corruptMapping(e *env, r record.Record) {
	e.t.Helper()
	r.RepoIDs = map[string]int64{repoA: idA}
	b, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(e.paths.Bindings, r.BindingID+".json"), b, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// A record whose name → ID mapping is incomplete from
// stage pinned on is corrupt for close (9, no "register again" advice), not
// an unknown binding (3).
func TestCloseCorruptRecord(t *testing.T) {
	e := newEnv(t)
	r := e.bind(bindID, dom, "active")
	r.RepoIDs = map[string]int64{repoA: idA}
	b, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(e.paths.Bindings, bindID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"by binding": func() error { return e.close(bindID, CloseOpts{}) },
		"by sandbox": func() error { return e.closeSandbox(sbName, CloseOpts{}) },
	} {
		err := run()
		if exit.CodeOf(err) != exit.Local || strings.Contains(err.Error(), "register again") {
			t.Errorf("%s: exit %d (%v)", name, exit.CodeOf(err), err)
		}
	}
	if len(e.sbxKeys()) != 0 || len(e.gh.Requests()) != 0 {
		t.Error("sbx or GitHub called for a corrupt record")
	}
	var exitErr *exit.Error
	if errors.As(e.close(bindID, CloseOpts{}), &exitErr) && strings.Contains(exitErr.Msg, "unknown") {
		t.Error("a corrupt record reported as unknown")
	}
}

// refusingKV refuses the item calls refuse names, as the keychain does after
// two refusals with two unlocked rechecks.
type refusingKV struct {
	kv.Store
	refuse func(op, service, account string) bool
}

func (k refusingKV) Get(service, account string) ([]byte, bool, error) {
	if k.refuse("get", service, account) {
		return nil, false, kv.RefusedUnknown()
	}
	return k.Store.Get(service, account)
}

func (k refusingKV) Put(service, account string, v []byte) error {
	if k.refuse("put", service, account) {
		return kv.RefusedUnknown()
	}
	return k.Store.Put(service, account, v)
}

// SPEC S-1: close keeps the exact message of a
// refusal whose cause could not be determined, for the client secret's read
// and for a ledger write.
func TestCloseKeepsRefusedUnknownMessage(t *testing.T) {
	for name, refuse := range map[string]func(op, service, account string) bool{
		"client secret read": func(op, service, account string) bool { return op == "get" && service == secrets.Service },
		"ledger write":       func(op, service, account string) bool { return op == "put" && service == ledger.Service },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.addEntry(bindID, 1, nil)
			k := refusingKV{Store: e.kv, refuse: refuse}
			e.deps.Secrets = secrets.Store{KV: k}
			e.deps.Ledger.KV = k
			err := e.closeGone()
			wantCode(t, err, exit.Local)
			if err == nil || !strings.Contains(err.Error(), kv.MsgRefusedUnknown) {
				t.Errorf("message %q lacks %q", err, kv.MsgRefusedUnknown)
			}
			wantState(t, e.load(bindID), record.Closing, record.Active)
		})
	}
}

// SPEC 6.4 close step 5, S-1: a refusal whose
// cause cannot be determined counts as 9 in the aggregate order, and its
// message stays in close's output when the order selects 4, 5 or 7.
func TestCloseRefusedUnknownUnderAggregate(t *testing.T) {
	const unavailableRemedy = "GitHub is unavailable or rate-limited: retry later"
	account := func(n int) string { return bindID + "/" + fmt.Sprintf("%016x", n) }
	t.Run("refused entry next to an unavailable one", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.addEntry(bindID, 2, nil)
		e.w.del[testkit.CanaryChild(1)] = 502
		e.deps.Ledger.KV = refusingKV{Store: e.kv, refuse: func(op, service, acc string) bool {
			return op == "put" && service == ledger.Service && acc == account(2)
		}}
		err := e.closeGone()
		wantCode(t, err, exit.Unavailable)
		needBoth(t, err, unavailableRemedy)
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
	t.Run("the same entry unavailable, then its ledger write refused", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.w.del[testkit.CanaryChild(1)] = 502
		puts := 0
		e.deps.Ledger.KV = refusingKV{Store: e.kv, refuse: func(op, service, acc string) bool {
			if op != "put" || service != ledger.Service || acc != account(1) {
				return false
			}
			puts++
			return puts == 2 // the write recording the outcome
		}}
		err := e.closeGone()
		wantCode(t, err, exit.Unavailable)
		needBoth(t, err, unavailableRemedy)
		if puts != 2 {
			t.Errorf("%d ledger writes, want 2", puts)
		}
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
	t.Run("refused entry next to a locked keychain", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.addEntry(bindID, 2, nil)
		e.deps.Ledger.KV = refusingKV{Store: e.kv, refuse: func(op, service, acc string) bool {
			if op == "put" && service == ledger.Service && acc == account(1) {
				e.lockKeychain() // the next entry meets a locked file
				return true
			}
			return false
		}}
		err := e.closeGone()
		wantCode(t, err, exit.Locked)
		needBoth(t, err, "run `unlock` for this domain, then close again")
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
	t.Run("refused entry next to a rejected client secret", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.addEntry(bindID, 2, nil)
		e.w.secrets[clientID] = "another-secret"
		e.deps.Ledger.KV = refusingKV{Store: e.kv, refuse: func(op, service, acc string) bool {
			return op == "put" && service == ledger.Service && acc == account(2)
		}}
		err := e.closeGone()
		wantCode(t, err, exit.Rejected)
		needBoth(t, err, msgSecret)
		wantState(t, e.load(bindID), record.Closing, record.Active)
	})
	t.Run("exit 9 shows the refusal before long local reasons", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		for n, probe := range []int{400, 402, 403, 404, 405} {
			e.addEntry(bindID, n+1, nil)
			e.w.del[testkit.CanaryChild(n+1)] = 404
			e.w.user[testkit.CanaryChild(n+1)] = probe
		}
		e.addEntry(bindID, 6, nil)
		e.deps.Ledger.KV = refusingKV{Store: e.kv, refuse: func(op, service, acc string) bool {
			return op == "put" && service == ledger.Service && acc == account(6)
		}}
		err := e.closeGone()
		wantCode(t, err, exit.Local)
		needBoth(t, err, "GET /user status 400")
		if n := len(err.Error()); n <= 500 {
			t.Errorf("message is %d bytes: the local reasons no longer exceed the 500-byte cap this test needs", n)
		}
		if got := exit.Sanitize(err.Error()); !strings.Contains(got, kv.MsgRefusedUnknown) {
			t.Errorf("the refusal is cut by Sanitize: %q", got)
		}
	})
	t.Run("the refusal alone stays 9 with its message", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.addEntry(bindID, 1, nil)
		e.addEntry(bindID, 2, nil)
		e.deps.Ledger.KV = refusingKV{Store: e.kv, refuse: func(op, service, acc string) bool {
			return op == "put" && service == ledger.Service && acc == account(2)
		}}
		err := e.closeGone()
		wantCode(t, err, exit.Local)
		needBoth(t, err, "")
	})
}

// needBoth: the message holds the remedy of the selected code and, exactly,
// the refusal message, which exit.Sanitize (500 bytes) keeps.
func needBoth(t *testing.T, err error, remedy string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	if !strings.Contains(msg, remedy) || !strings.Contains(msg, kv.MsgRefusedUnknown) {
		t.Errorf("message %q lacks %q or %q", msg, remedy, kv.MsgRefusedUnknown)
	}
	if !strings.Contains(exit.Sanitize(msg), kv.MsgRefusedUnknown) {
		t.Errorf("message %q loses the refusal under Sanitize (500-byte cap)", msg)
	}
}
