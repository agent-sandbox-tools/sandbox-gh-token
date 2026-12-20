package tokenflow

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// Fictitious non-secret IDs of a test domain; the secrets are canaries.
const (
	dom      = "work"
	clientID = "Iv23liEXAMPLE0000001"
	appName  = "example-sandboxes"
	acctID   = int64(1000001)
	instID   = int64(2000002)
	userID   = int64(3000003)
	bindID   = "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
	bindID2  = "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"
	sbxID    = "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7"
	repoA    = "example-org/alpha"
	repoB    = "example-org/beta"
	repoC    = "example-org/gamma"
	idA      = int64(101)
	idB      = int64(102)
	idC      = int64(103)
)

var (
	parentTok  = testkit.CanaryParent
	t0         = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	mintPath   = "/applications/" + clientID + "/token/scoped"
	deletePath = "/applications/" + clientID + "/token"
	uniPath    = fmt.Sprintf("/user/installations/%d/repositories", instID)
	fakeGhtkn  string // built once in TestMain
)

const childEnv = "TOKENFLOW_CONCURRENT_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "tokenflow-fakes")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fakeGhtkn = filepath.Join(dir, "fakeghtkn")
	cmd := exec.Command("go", "build", "-o", fakeGhtkn, "github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit/cmd/fakeghtkn")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building fakeghtkn: %v\n%s", err, out)
		os.Exit(1)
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
// Clock, scripted GitHub, recording store.

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func (c *clock) Set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// world is the scripted GitHub: universe {A, B, C} (private), the child
// lists and reads exactly {A, B}; every mint answers the n-th child canary.
type world struct {
	mu           sync.Mutex
	now          func() time.Time
	userID       int64
	userAnswers  []int // GET /user with the parent, in order; the last repeats; default 200
	userCalls    int
	mintAnswer   func(w http.ResponseWriter, n int) bool // custom answer for the n-th mint; false: default
	mintCalls    int
	mintSleep    time.Duration
	mintDoneAt   time.Time
	expiresIn    time.Duration
	childExtra   bool   // the child's private listing also shows C: conclusive mismatch
	childExtraAs string // the name C is listed under there; default its own
	universe502  bool   // the universe listing answers 502: inconclusive
	deleteStatus int    // default 204
	onVerify     func() // at the first verification request of each mint
	onDelete     func()
	order        []string
}

func (w *world) log(s string) { w.order = append(w.order, s) }

func repoJSON(id int64, name string) map[string]any {
	return map[string]any{"id": id, "full_name": name, "private": true}
}

var repoIDs = map[string]int64{repoA: idA, repoB: idB, repoC: idC}

func writeJSON(rw http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	rw.Write(b)
}

func (w *world) serve(rw http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	isParent := auth == "Bearer "+parentTok
	isChild := strings.HasPrefix(auth, "Bearer ghu_CANARYCHILDTOKEN")
	w.mu.Lock()
	switch {
	case r.Method == "GET" && r.URL.Path == "/user":
		w.log("user")
		status := 200
		if isParent {
			w.userCalls++
			if len(w.userAnswers) > 0 {
				status = w.userAnswers[min(w.userCalls, len(w.userAnswers))-1]
			}
		} else if !isChild {
			status = 401
		}
		uid := w.userID
		w.mu.Unlock()
		if status != 200 {
			writeJSON(rw, status, map[string]string{"message": "canary " + testkit.CanaryParent})
			return
		}
		writeJSON(rw, 200, map[string]any{"id": uid, "login": "example-user"})
		return
	case r.Method == "POST" && r.URL.Path == mintPath:
		w.log("mint")
		id, secret, ok := r.BasicAuth()
		if !ok || id != clientID || secret != testkit.CanaryClientSecret {
			w.mu.Unlock()
			writeJSON(rw, 401, map[string]string{"message": "Bad credentials"})
			return
		}
		w.mintCalls++
		n := w.mintCalls
		answer, sleep := w.mintAnswer, w.mintSleep
		exp := w.now().Add(w.expiresIn)
		w.mu.Unlock()
		time.Sleep(sleep)
		defer func() { w.mu.Lock(); w.mintDoneAt = time.Now(); w.mu.Unlock() }()
		if answer != nil && answer(rw, n) {
			return
		}
		writeJSON(rw, 200, map[string]any{
			"token":      testkit.CanaryChild(n),
			"expires_at": exp.UTC().Format(time.RFC3339),
			"installation": map[string]any{"permissions": map[string]string{
				"contents": "write", "pull_requests": "write", "metadata": "read"}},
		})
		return
	case r.Method == "GET" && r.URL.Path == uniPath:
		w.log("verify")
		cb := w.onVerify
		bad := w.universe502
		w.mu.Unlock()
		if cb != nil {
			cb()
		}
		if !isParent {
			writeJSON(rw, 401, nil)
			return
		}
		if bad {
			writeJSON(rw, 502, map[string]string{"message": "canary " + testkit.CanaryClientSecret})
			return
		}
		writeJSON(rw, 200, map[string]any{"total_count": 3, "repositories": []any{
			repoJSON(idA, repoA), repoJSON(idB, repoB), repoJSON(idC, repoC)}})
		return
	case r.Method == "GET" && r.URL.Path == "/user/repos":
		extra, extraAs := w.childExtra, w.childExtraAs
		w.mu.Unlock()
		if !isChild || r.URL.Query().Get("visibility") != "private" {
			writeJSON(rw, 401, nil)
			return
		}
		list := []any{repoJSON(idA, repoA), repoJSON(idB, repoB)}
		if extra {
			if extraAs == "" {
				extraAs = repoC
			}
			list = append(list, repoJSON(idC, extraAs))
		}
		writeJSON(rw, 200, list)
		return
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/repos/"):
		w.mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/repos/")
		id, known := repoIDs[name]
		switch {
		case !known:
			writeJSON(rw, 404, nil)
		case isParent || (isChild && name != repoC):
			writeJSON(rw, 200, repoJSON(id, name))
		default:
			writeJSON(rw, 404, map[string]string{"message": "Not Found"})
		}
		return
	case r.Method == "DELETE" && r.URL.Path == deletePath:
		w.log("delete")
		status, cb := w.deleteStatus, w.onDelete
		w.mu.Unlock()
		if cb != nil {
			cb()
		}
		if status == 0 {
			status = 204
		}
		rw.WriteHeader(status)
		return
	}
	w.mu.Unlock()
	writeJSON(rw, 404, nil)
}

// recKV records the purpose/state of every ledger write and can fail Puts.
type recKV struct {
	kv.FileStore
	mu     sync.Mutex
	seq    []string
	putErr func(service string) error
}

func (k *recKV) Put(service, account string, value []byte) error {
	if k.putErr != nil {
		if err := k.putErr(service); err != nil {
			return err
		}
	}
	if err := k.FileStore.Put(service, account, value); err != nil {
		return err
	}
	if service == ledger.Service {
		var e ledger.Entry
		json.Unmarshal(value, &e)
		k.mu.Lock()
		k.seq = append(k.seq, string(e.Purpose)+"/"+string(e.State))
		k.mu.Unlock()
	}
	return nil
}

func (k *recKV) writes() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.seq...)
}

// ---------------------------------------------------------------------------
// Environment.

type env struct {
	t     *testing.T
	home  string
	paths config.Paths
	kvDir string
	kv    *recKV
	gh    *testkit.FakeGitHub
	w     *world
	ghtkn string
	clk   *clock
	deps  Deps
	errs  []string // every failing Run's message (what token prints on stderr)
}

func testConfig() *config.Domain {
	return &config.Domain{
		Name:  dom,
		Roles: []string{"interactive"},
		Accounts: []config.Account{{
			Login: "example-org", ID: acctID,
			Interactive: &config.Interactive{
				GhtknApp: appName, ClientID: clientID, ClientSecretRef: "op://vault/item/field",
				InstallationID: instID, UserID: userID,
				Allow: map[names.Repo]config.Profile{
					{Owner: "example-org", Name: "alpha"}: config.PR,
					{Owner: "example-org", Name: "beta"}:  config.PR,
					{Owner: "example-org", Name: "gamma"}: config.Push,
				},
			},
		}},
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	// Short home under /tmp: the ghtkn socket path is limited to 103 bytes.
	home, err := os.MkdirTemp("/tmp", "sgt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	e := &env{t: t, home: home, paths: config.MacPaths(home, dom), clk: &clock{t: t0}}
	for _, d := range []string{e.paths.StateDir, e.paths.GhtknDir, e.paths.StateLocks, e.paths.OwnerRoot, e.paths.Bindings, e.paths.LifecycleLocks} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.kvDir = filepath.Join(home, "kc")
	if err := os.Mkdir(e.kvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.kv = &recKV{FileStore: kv.FileStore{Dir: e.kvDir}}
	if err := (secrets.Store{KV: e.kv}).Put(clientID, []byte(testkit.CanaryClientSecret)); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(e.kvDir, kv.CallLog))
	e.ghtkn = filepath.Join(t.TempDir(), "fakeghtkn")
	copyFile(t, fakeGhtkn, e.ghtkn)
	e.parentAnswers(okParent())
	e.w = &world{now: e.clk.Now, userID: userID, expiresIn: 8 * time.Hour}
	e.gh = testkit.NewFakeGitHub(t)
	e.gh.SetHandler(e.w.serve)
	e.deps = Deps{
		Cfg:     testConfig(),
		Paths:   e.paths,
		Records: record.Store{Dir: e.paths.Bindings},
		KV:      e.kv,
		Ledger:  ledger.Ledger{KV: e.kv, LocksDir: e.paths.StateLocks},
		Secrets: secrets.Store{KV: e.kv},
		Parent:  ghtkn.Runner{Bin: e.ghtkn, Paths: e.paths},
		GH:      github.New(e.gh.URL(), e.gh.Client()),
		Log:     logx.Open(e.paths.Log),
		Now:     e.clk.Now,
	}
	t.Cleanup(e.assertNoLeak)
	return e
}

// assertNoLeak: no canary in what token prints on stderr, in the log or in
// the binding records (every test ends with it).
func (e *env) assertNoLeak() {
	testkit.AssertNoLeak(e.t, "stderr", []byte(strings.Join(e.errs, "\n")))
	logb, _ := os.ReadFile(e.paths.Log)
	testkit.AssertNoLeak(e.t, "log", logb)
	filepath.WalkDir(e.paths.Bindings, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			testkit.AssertNoLeak(e.t, "record "+filepath.Base(p), b)
		}
		return nil
	})
}

type ghtknResp struct {
	Steps []map[string]any `json:"steps,omitempty"`
	Exit  int              `json:"exit,omitempty"`
}

func okParent() ghtknResp {
	return ghtknResp{Steps: []map[string]any{{"stdout": parentTok + "\n"}}}
}

func ghtknErr(chain string) ghtknResp {
	line := "\x1b[2mNov 21 01:24:29.005\x1b[0m \x1b[91mERR\x1b[0m ghtkn failed error=" + fmt.Sprintf("%q", chain) + "\n"
	return ghtknResp{Steps: []map[string]any{{"stderr": line}, {"stderr": testkit.CanaryParent}}, Exit: 1}
}

func (e *env) parentAnswers(rs ...ghtknResp) {
	e.t.Helper()
	testkit.WriteScript(e.t, e.ghtkn, map[string]any{"responses": map[string][]ghtknResp{"get": rs}})
}

func (e *env) ghtknCalls() int { return len(testkit.Calls(e.t, e.ghtkn)) }

func (e *env) mints() int { return e.gh.Hits(mintPath) }

// bodies returns the request bodies of method and path (the fake keeps them).
func (e *env) bodies(method, path string) [][]byte {
	var out [][]byte
	for _, r := range e.gh.Requests() {
		if r.Method == method && r.Path == path {
			out = append(out, r.Body)
		}
	}
	return out
}

// deleted lists the tokens whose deletion was requested, in order.
func (e *env) deleted() []string {
	var out []string
	for _, b := range e.bodies("DELETE", deletePath) {
		var v struct {
			AccessToken string `json:"access_token"`
		}
		json.Unmarshal(b, &v)
		out = append(out, v.AccessToken)
	}
	return out
}

func (e *env) kvCalls() string {
	b, _ := os.ReadFile(filepath.Join(e.kvDir, kv.CallLog))
	return string(b)
}

func baseRecord(id, domain string) record.Record {
	return record.Record{
		Version: record.Version, BindingID: id, Domain: domain, Sandbox: "sbx-test-1", SbxID: sbxID, Kind: "user", Profile: "pr",
		Repos:  []string{repoA, repoB},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: acctID, InstallationID: instID, ClientID: clientID, UserID: userID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: t0,
	}
}

// bind commits a record of domain up to target: reserved, pinned, attached,
// active, closing or closed.
func (e *env) bind(id, domain, target string) record.Record {
	e.t.Helper()
	s := e.deps.Records
	r := baseRecord(id, domain)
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
	if err := s.Create(r); err != nil {
		e.t.Fatal(err)
	}
	if target == "reserved" {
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

func (e *env) runOut(id string, out io.Writer) error {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err := Run(ctx, e.deps, dom, id, Opts{Out: out})
	if err != nil {
		e.errs = append(e.errs, err.Error())
	}
	return err
}

func (e *env) run(id string) (string, error) {
	e.t.Helper()
	var out bytes.Buffer
	err := e.runOut(id, &out)
	if err != nil && out.Len() != 0 {
		e.t.Errorf("output written although Run failed (%v)", err)
	}
	return out.String(), err
}

func (e *env) entries(id string) []ledger.Entry {
	e.t.Helper()
	es, err := e.deps.Ledger.ForBinding(id)
	if err != nil {
		e.t.Fatal(err)
	}
	return es
}

func (e *env) only(id string) ledger.Entry {
	e.t.Helper()
	es := e.entries(id)
	if len(es) != 1 {
		e.t.Fatalf("want 1 ledger entry, got %d", len(es))
	}
	return es[0]
}

func (e *env) byToken(id, tok string) ledger.Entry {
	e.t.Helper()
	for _, en := range e.entries(id) {
		if en.Token == tok {
			return en
		}
	}
	e.t.Fatalf("no ledger entry for child %s", exit.Fingerprint(tok))
	return ledger.Entry{}
}

// seed adds a ledger entry; by default an eligible cached child of bindID.
func (e *env) seed(n int, mut func(*ledger.Entry)) ledger.Entry {
	e.t.Helper()
	eid, err := ledger.NewID()
	if err != nil {
		e.t.Fatal(err)
	}
	exp := e.clk.Now().Add(2 * time.Hour)
	en := ledger.Entry{ID: eid, Token: testkit.CanaryChild(n), Kind: "user", BindingID: bindID, Purpose: ledger.Emitted,
		ClientID: clientID, ParentSHA256: sha(parentTok), CreatedAt: e.clk.Now(), ExpiresAt: &exp, State: ledger.Live}
	if mut != nil {
		mut(&en)
	}
	if err := e.deps.Ledger.Add(en); err != nil {
		e.t.Fatal(err)
	}
	e.kv.mu.Lock()
	e.kv.seq = nil
	e.kv.mu.Unlock()
	os.Remove(filepath.Join(e.kvDir, kv.CallLog))
	return en
}

func wantCode(t *testing.T, err error, want exit.Code) {
	t.Helper()
	if got := exit.CodeOf(err); got != want {
		t.Fatalf("exit %d (%v), want %d", got, err, want)
	}
}

func logLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		out = append(out, m)
	}
	return out
}

// ---------------------------------------------------------------------------
// Step 1: record, domain, state, policy and issuer.

func TestTokenOtherDomainBinding(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, "personal", "active")
	out, err := e.run(bindID)
	wantCode(t, err, exit.State)
	if out != "" {
		t.Errorf("output %q", out)
	}
	if c := e.kvCalls(); c != "" {
		t.Errorf("store accessed before the domain check:\n%s", c)
	}
	if n := e.ghtknCalls(); n != 0 {
		t.Errorf("ghtkn called %d times", n)
	}
	if n := len(e.gh.Requests()); n != 0 {
		t.Errorf("GitHub called %d times", n)
	}
}

// TestTokenOtherDomainAnsweredAsUnknown is SPEC 6.4 "Name ownership":
// another domain's binding, also one whose mapping is
// incomplete, gets exactly the answer for an unknown binding.
func TestTokenOtherDomainAnsweredAsUnknown(t *testing.T) {
	_, unknown := newEnv(t).run(bindID)
	if exit.CodeOf(unknown) != exit.State {
		t.Fatalf("unknown binding: %v", unknown)
	}
	for name, plant := range map[string]func(e *env){
		"active": func(e *env) { e.bind(bindID, "personal", "active") },
		"incomplete mapping": func(e *env) {
			r := e.bind(bindID, "personal", "active")
			r.RepoIDs = map[string]int64{repoA: idA}
			b, _ := json.Marshal(r)
			if err := os.WriteFile(filepath.Join(e.paths.Bindings, bindID+".json"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			plant(e)
			_, err := e.run(bindID)
			if exit.CodeOf(err) != exit.CodeOf(unknown) || err.Error() != unknown.Error() {
				t.Errorf("another domain's binding: exit %d %q, unknown: exit %d %q", exit.CodeOf(err), err, exit.CodeOf(unknown), unknown)
			}
			if c := e.kvCalls(); c != "" || e.ghtknCalls() != 0 || len(e.gh.Requests()) != 0 {
				t.Error("a store, ghtkn or GitHub was touched")
			}
		})
	}
}

func TestTokenUnknownBinding(t *testing.T) {
	e := newEnv(t)
	_, err := e.run(bindID)
	wantCode(t, err, exit.State)
	if e.kvCalls() != "" || e.ghtknCalls() != 0 {
		t.Error("stores touched for an unknown binding")
	}
}

func TestTokenStateGate(t *testing.T) {
	for _, target := range []string{"closing", "closed", "reserved"} {
		t.Run(target, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, target)
			e.seed(7, nil) // an eligible cached child must not be emitted either
			out, err := e.run(bindID)
			wantCode(t, err, exit.State)
			if out != "" || e.mints() != 0 || e.ghtknCalls() != 0 {
				t.Errorf("out %q mints %d ghtkn %d", out, e.mints(), e.ghtknCalls())
			}
		})
	}
	for _, target := range []string{"pinned", "attached"} {
		t.Run("registering-"+target, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, target)
			out, err := e.run(bindID)
			if err != nil || out != testkit.CanaryChild(1) {
				t.Fatalf("registering at %s: %v", target, err)
			}
		})
	}
	t.Run("repo-ids-missing-a-member", func(t *testing.T) {
		e := newEnv(t)
		r := e.bind(bindID, dom, "active")
		r.RepoIDs = map[string]int64{repoA: idA}
		r.Version = record.Version
		b, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(filepath.Join(e.paths.Bindings, bindID+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := e.run(bindID)
		wantCode(t, err, exit.State)
		if out != "" || e.mints() != 0 || e.ghtknCalls() != 0 {
			t.Errorf("out %q mints %d ghtkn %d", out, e.mints(), e.ghtknCalls())
		}
	})
}

func TestTokenPolicyAndIssuerRecheck(t *testing.T) {
	for name, mut := range map[string]func(*config.Domain){
		"allow-list now push for a pr binding": func(d *config.Domain) {
			d.Accounts[0].Interactive.Allow[names.Repo{Owner: "example-org", Name: "alpha"}] = config.Push
		},
		"member no longer allowed": func(d *config.Domain) {
			delete(d.Accounts[0].Interactive.Allow, names.Repo{Owner: "example-org", Name: "beta"})
		},
		"client ID changed":    func(d *config.Domain) { d.Accounts[0].Interactive.ClientID = "Iv23liOTHER" },
		"installation changed": func(d *config.Domain) { d.Accounts[0].Interactive.InstallationID = 999 },
		"account changed":      func(d *config.Domain) { d.Accounts[0].ID = 4242 },
		"user changed":         func(d *config.Domain) { d.Accounts[0].Interactive.UserID = 777 },
		"interactive role gone": func(d *config.Domain) {
			d.Roles = []string{"jobs"}
			d.Accounts[0].Interactive = nil
		},
		"account gone": func(d *config.Domain) { d.Accounts[0].Login = "other" },
	} {
		for _, cached := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cached=%v", name, cached), func(t *testing.T) {
				e := newEnv(t)
				e.bind(bindID, dom, "active")
				if cached {
					e.seed(7, nil)
				}
				mut(e.deps.Cfg)
				out, err := e.run(bindID)
				wantCode(t, err, exit.State)
				if out != "" || e.mints() != 0 || e.ghtknCalls() != 0 || e.kvCalls() != "" {
					t.Errorf("out %q mints %d ghtkn %d kv %q", out, e.mints(), e.ghtknCalls(), e.kvCalls())
				}
			})
		}
	}
}

// ---------------------------------------------------------------------------
// Step 2: reuse.

func TestTokenReuse(t *testing.T) {
	t.Run("eligible", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		cached := e.seed(7, nil)
		out, err := e.run(bindID)
		if err != nil || out != testkit.CanaryChild(7) {
			t.Fatalf("err %v, reused %v", err, out == testkit.CanaryChild(7))
		}
		if e.mints() != 0 || e.gh.Hits("/user") != 0 {
			t.Errorf("mints %d, GET /user %d", e.mints(), e.gh.Hits("/user"))
		}
		if got := e.byToken(bindID, cached.Token); got.Purpose != ledger.Emitted || got.State != ledger.Live {
			t.Errorf("cached entry now %s/%s", got.Purpose, got.State)
		}
		var reused bool
		for _, l := range logLines(t, e.paths.Log) {
			if l["action"] == "emit" && l["outcome"] == "reused" && l["fingerprint"] == exit.Fingerprint(cached.Token) {
				reused = true
			}
		}
		if !reused {
			t.Error("no emit/reused log line with the fingerprint")
		}
	})
	t.Run("the longest-lived of several", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.seed(7, nil)
		e.seed(8, func(en *ledger.Entry) { x := e.clk.Now().Add(5 * time.Hour); en.ExpiresAt = &x })
		if out, err := e.run(bindID); err != nil || out != testkit.CanaryChild(8) {
			t.Fatalf("err %v", err)
		}
	})
	for name, mut := range map[string]func(*ledger.Entry){
		"another binding's": func(en *ledger.Entry) { en.BindingID = bindID2 },
		"lookup":            func(en *ledger.Entry) { en.Purpose = ledger.Lookup },
		"rejected":          func(en *ledger.Entry) { en.Purpose = ledger.Rejected },
		"candidate":         func(en *ledger.Entry) { en.Purpose = ledger.Candidate },
		"revoking":          func(en *ledger.Entry) { en.State = ledger.Revoking },
		"done":              func(en *ledger.Entry) { en.State = ledger.Done },
		"29 min left": func(en *ledger.Entry) {
			x := t0.Add(29 * time.Minute)
			en.ExpiresAt = &x
		},
		"no expiry":             func(en *ledger.Entry) { en.ExpiresAt = nil },
		"another parent digest": func(en *ledger.Entry) { en.ParentSHA256 = sha("ghu_anotherparent") },
	} {
		t.Run("not reused: "+name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			seeded := e.seed(7, mut)
			out, err := e.run(bindID)
			if err != nil || out != testkit.CanaryChild(1) {
				t.Fatalf("err %v; wrote the seeded token: %v", err, out == seeded.Token)
			}
			if e.mints() != 1 {
				t.Errorf("mints %d", e.mints())
			}
			got, ok, err := e.deps.Ledger.Get(seeded.BindingID, seeded.ID)
			if err != nil || !ok || got.Purpose != seeded.Purpose || got.State != seeded.State {
				t.Errorf("seeded entry changed: %v %v %s/%s", err, ok, got.Purpose, got.State)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Steps 3-5: mint, verify, emit.

type probeWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	before func()
	after  func() // once the bytes are in the buffer
}

func (p *probeWriter) Write(b []byte) (int, error) {
	if p.before != nil {
		p.before()
	}
	p.mu.Lock()
	n, err := p.buf.Write(b)
	p.mu.Unlock()
	if p.after != nil {
		p.after()
	}
	return n, err
}

func (p *probeWriter) String() string { p.mu.Lock(); defer p.mu.Unlock(); return p.buf.String() }

// bindingLockHeld tries the binding lock without blocking.
func bindingLockHeld(t *testing.T, dir, id string) bool {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, id+".lock"))
	if err != nil {
		t.Fatalf("binding lock file: %v", err)
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false
	}
	return errors.Is(err, syscall.EWOULDBLOCK)
}

func TestTokenMintVerifyEmit(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	other := ledger.Ledger{KV: kv.FileStore{Dir: e.kvDir}, LocksDir: e.paths.StateLocks}
	var atVerify, atWrite []string
	var lockedAtWrite bool
	purposes := func() []string {
		es, err := other.ForBinding(bindID)
		if err != nil {
			return []string{"error"}
		}
		var out []string
		for _, en := range es {
			out = append(out, string(en.Purpose)+"/"+string(en.State))
		}
		return out
	}
	e.w.onVerify = func() { atVerify = purposes() } // also proves the ledger lock is free during GitHub I/O
	pw := &probeWriter{before: func() {
		atWrite = purposes()
		lockedAtWrite = bindingLockHeld(t, e.paths.StateLocks, bindID)
	}}
	if err := e.runOut(bindID, pw); err != nil {
		t.Fatal(err)
	}
	if pw.String() != testkit.CanaryChild(1) {
		t.Fatal("stdout is not exactly the child token (no newline)")
	}
	if !slices.Equal(atVerify, []string{"candidate/live"}) {
		t.Errorf("at verification: %v", atVerify)
	}
	if !slices.Equal(atWrite, []string{"emitted/live"}) {
		t.Errorf("at the write: %v", atWrite)
	}
	if !lockedAtWrite {
		t.Error("the binding lock was not held during the write")
	}
	if got := e.kv.writes(); !slices.Equal(got, []string{"candidate/live", "emitted/live"}) {
		t.Errorf("ledger writes %v", got)
	}
	en := e.only(bindID)
	if en.ParentSHA256 != sha(parentTok) || en.ClientID != clientID || en.Kind != "user" || en.ExpiresAt == nil ||
		!en.ExpiresAt.Equal(t0.Add(8*time.Hour)) || !en.CreatedAt.Equal(t0) {
		t.Errorf("entry %+v", en.ExpiresAt)
	}
	// GET /user with the parent before every mint.
	if i, j := slices.Index(e.w.order, "user"), slices.Index(e.w.order, "mint"); i < 0 || j < 0 || i > j {
		t.Errorf("order %v", e.w.order)
	}
	var body struct {
		AccessToken   string            `json:"access_token"`
		TargetID      int64             `json:"target_id"`
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(e.bodies("POST", mintPath)[0], &body); err != nil {
		t.Fatal(err)
	}
	if body.AccessToken != parentTok || body.TargetID != acctID || !slices.Equal(body.RepositoryIDs, []int64{idA, idB}) ||
		len(body.Permissions) != 2 || body.Permissions["contents"] != "write" || body.Permissions["pull_requests"] != "write" {
		t.Errorf("mint request target %d ids %v perms %v", body.TargetID, body.RepositoryIDs, body.Permissions)
	}
	var verified, emitted bool
	for _, l := range logLines(t, e.paths.Log) {
		if l["fingerprint"] == exit.Fingerprint(testkit.CanaryChild(1)) {
			verified = verified || (l["action"] == "verify" && l["outcome"] == "verified")
			emitted = emitted || (l["action"] == "emit" && l["outcome"] == "ok" && l["expires_at"] != nil)
		}
	}
	if !verified || !emitted {
		t.Errorf("log: verified %v emitted %v", verified, emitted)
	}
}

func TestTokenParentIdentity(t *testing.T) {
	t.Run("wrong user", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.w.userID = 4711
		_, err := e.run(bindID)
		wantCode(t, err, exit.State)
		if e.mints() != 0 || len(e.entries(bindID)) != 0 {
			t.Errorf("mints %d", e.mints())
		}
	})
	for status, want := range map[int]exit.Code{401: exit.Rejected, 502: exit.Unavailable, 429: exit.Unavailable} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.w.userAnswers = []int{status}
			_, err := e.run(bindID)
			wantCode(t, err, want)
			if want == exit.Rejected && !strings.Contains(err.Error(), "run `auth") {
				t.Errorf("message %q", err)
			}
			if e.mints() != 0 {
				t.Errorf("mints %d", e.mints())
			}
		})
	}
}

func TestTokenMalformedMintIsLedgered(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
		writeJSON(rw, 200, map[string]any{"token": testkit.CanaryChild(n), "expires_at": "not-a-date",
			"installation": map[string]any{"permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}})
		return true
	}
	var atDelete []string
	e.w.onDelete = func() { atDelete = e.kv.writes() }
	out, err := e.run(bindID)
	wantCode(t, err, exit.Verify)
	if out != "" {
		t.Error("output written")
	}
	if !slices.Equal(atDelete, []string{"candidate/live", "rejected/revoking"}) {
		t.Errorf("ledger writes before the deletion: %v", atDelete)
	}
	if !slices.Equal(e.deleted(), []string{testkit.CanaryChild(1)}) {
		t.Errorf("deleted %d tokens", len(e.deleted()))
	}
	en := e.only(bindID)
	if en.Purpose != ledger.Rejected || en.State != ledger.Done || en.ExpiresAt != nil {
		t.Errorf("entry %s/%s", en.Purpose, en.State)
	}
	if e.gh.Hits(uniPath) != 0 {
		t.Error("verification requests for a malformed mint")
	}
}

// A token in a 200 body that could not be read completely is ledgered and
// revoked (the client returns it together with exit 7).
func TestTokenMintTokenWithReadError(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
		conn, buf, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return true
		}
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4000\r\n\r\n{\"token\":%q,\"expires_at\":", testkit.CanaryChild(n))
		buf.Flush()
		conn.Close()
		return true
	}
	_, err := e.run(bindID)
	wantCode(t, err, exit.Unavailable)
	en := e.only(bindID)
	if en.Token != testkit.CanaryChild(1) || en.Purpose != ledger.Rejected || en.State != ledger.Done {
		t.Errorf("entry %s/%s", en.Purpose, en.State)
	}
	if !slices.Equal(e.deleted(), []string{testkit.CanaryChild(1)}) {
		t.Error("the token was not revoked")
	}
}

// The parent is never treated as a child: not ledgered, not revoked.
func TestTokenMintReturnsParent(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
		writeJSON(rw, 200, map[string]any{"token": parentTok, "expires_at": t0.Add(8 * time.Hour).Format(time.RFC3339),
			"installation": map[string]any{"permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}})
		return true
	}
	out, err := e.run(bindID)
	wantCode(t, err, exit.Verify)
	if out != "" || len(e.entries(bindID)) != 0 || len(e.deleted()) != 0 || e.gh.Hits(uniPath) != 0 {
		t.Errorf("entries %d deleted %d", len(e.entries(bindID)), len(e.deleted()))
	}
}

func verifyFailure(t *testing.T, mutate func(*world), want exit.Code) {
	for _, deleteFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("deleteFails=%v", deleteFails), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			mutate(e.w)
			if deleteFails {
				e.w.deleteStatus = 502
			}
			out, err := e.run(bindID)
			wantCode(t, err, want)
			if out != "" {
				t.Error("output written")
			}
			if !slices.Equal(e.deleted(), []string{testkit.CanaryChild(1)}) {
				t.Errorf("deletion attempts %d", len(e.deleted()))
			}
			en := e.only(bindID)
			wantState := ledger.Done
			if deleteFails {
				wantState = ledger.Revoking
			}
			if en.Purpose != ledger.Rejected || en.State != wantState {
				t.Errorf("entry %s/%s", en.Purpose, en.State)
			}
			if deleteFails && en.LastError != "unavailable" {
				t.Errorf("last error %q", en.LastError)
			}
			if !deleteFails {
				return
			}
			// TestRejectedNeverReturned: a later Run never writes it.
			e.w.mu.Lock()
			e.w.childExtra, e.w.universe502 = false, false
			e.w.mu.Unlock()
			out, err = e.run(bindID)
			if err != nil || out != testkit.CanaryChild(2) {
				t.Fatalf("later run: %v (rejected token written: %v)", err, out == testkit.CanaryChild(1))
			}
			if r := e.byToken(bindID, testkit.CanaryChild(1)); r.Purpose != ledger.Rejected || r.State != ledger.Revoking {
				t.Errorf("rejected entry now %s/%s", r.Purpose, r.State)
			}
		})
	}
}

func TestTokenVerifyMismatch(t *testing.T) {
	verifyFailure(t, func(w *world) { w.childExtra = true }, exit.Verify)
}

// TestTokenRepoLabelFiltersClientSecret is S-1: a
// repository name GitHub returns that carries the client secret is named by
// its numeric ID in the diagnostic.
func TestTokenRepoLabelFiltersClientSecret(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.childExtra, e.w.childExtraAs = true, "example-org/"+testkit.CanaryClientSecret
	_, err := e.run(bindID)
	wantCode(t, err, exit.Verify)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("repository %d", idC)) {
		t.Errorf("message %q does not name the repository by its ID", err)
	}
	if err != nil && strings.Contains(err.Error(), testkit.CanaryClientSecret) {
		t.Errorf("the client secret reached the message: %q", err)
	}
}

func TestTokenVerifyInconclusive(t *testing.T) {
	verifyFailure(t, func(w *world) { w.universe502 = true }, exit.Unavailable)
}

func TestRejectedNeverReturned(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	for i, p := range []ledger.Purpose{ledger.Rejected, ledger.Candidate} {
		e.seed(7+i, func(en *ledger.Entry) { en.Purpose = p; en.State = ledger.Revoking })
	}
	out, err := e.run(bindID)
	if err != nil || out != testkit.CanaryChild(1) {
		t.Fatalf("%v", err)
	}
}

// ---------------------------------------------------------------------------
// The floor at emission.

func setEmitHook(t *testing.T, f func(n int)) {
	t.Helper()
	n := 0
	emitHook = func() { n++; f(n) }
	t.Cleanup(func() { emitHook = func() {} })
}

func TestTokenFloorAtEmission(t *testing.T) {
	t.Run("fresh under the floor, then a second mint", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		setEmitHook(t, func(n int) {
			if n == 1 {
				e.clk.Add(7*time.Hour + 40*time.Minute) // 20 minutes left
			}
		})
		out, err := e.run(bindID)
		if err != nil || out != testkit.CanaryChild(2) {
			t.Fatalf("%v", err)
		}
		if e.mints() != 2 || !slices.Equal(e.deleted(), []string{testkit.CanaryChild(1)}) {
			t.Errorf("mints %d deleted %d", e.mints(), len(e.deleted()))
		}
		if r := e.byToken(bindID, testkit.CanaryChild(1)); r.Purpose != ledger.Rejected || r.State != ledger.Done {
			t.Errorf("first %s/%s", r.Purpose, r.State)
		}
		want := []string{"candidate/live", "emitted/live", "rejected/revoking", "rejected/done", "candidate/live", "emitted/live"}
		if got := e.kv.writes(); !slices.Equal(got, want) {
			t.Errorf("ledger writes %v", got)
		}
	})
	t.Run("second also under the floor", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		e.w.deleteStatus = 502
		setEmitHook(t, func(int) { e.clk.Add(7*time.Hour + 40*time.Minute) })
		out, err := e.run(bindID)
		wantCode(t, err, exit.Verify)
		if out != "" || e.mints() != 2 {
			t.Errorf("mints %d", e.mints())
		}
		for _, n := range []int{1, 2} {
			if r := e.byToken(bindID, testkit.CanaryChild(n)); r.Purpose != ledger.Rejected || r.State != ledger.Revoking {
				t.Errorf("child %d %s/%s", n, r.Purpose, r.State)
			}
		}
	})
	t.Run("cached under the floor is skipped and stays emitted", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "active")
		cached := e.seed(7, func(en *ledger.Entry) { x := t0.Add(31 * time.Minute); en.ExpiresAt = &x })
		setEmitHook(t, func(n int) {
			if n == 1 {
				e.clk.Add(2 * time.Minute)
			}
		})
		out, err := e.run(bindID)
		if err != nil || out != testkit.CanaryChild(1) {
			t.Fatalf("%v (cached written: %v)", err, out == cached.Token)
		}
		if r := e.byToken(bindID, cached.Token); r.Purpose != ledger.Emitted || r.State != ledger.Live {
			t.Errorf("cached now %s/%s", r.Purpose, r.State)
		}
		if len(e.deleted()) != 0 {
			t.Error("the cached token was revoked")
		}
	})
}

// ---------------------------------------------------------------------------
// Mint refusals and error mapping.

func TestTokenMintRefusedNotInInstallation(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
		writeJSON(rw, 403, map[string]string{"message": "Resource not accessible: the repository is not accessible to the parent installation " + testkit.CanaryParent})
		return true
	}
	_, err := e.run(bindID)
	wantCode(t, err, exit.State)
	if len(e.entries(bindID)) != 0 {
		t.Error("ledger entry without a token")
	}
}

func TestTokenScoped401(t *testing.T) {
	for _, c := range []struct {
		parent int
		want   exit.Code
		msg    string
	}{
		{200, exit.Rejected, "client secret rejected: check the vault item and run `setup`"},
		{401, exit.Rejected, "run `auth"},
		{502, exit.Unavailable, ""},
	} {
		t.Run(fmt.Sprint(c.parent), func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.w.userAnswers = []int{200, c.parent}
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
				writeJSON(rw, 401, map[string]string{"message": "Bad credentials " + testkit.CanaryClientSecret})
				return true
			}
			_, err := e.run(bindID)
			wantCode(t, err, c.want)
			if c.msg != "" && !strings.Contains(err.Error(), c.msg) {
				t.Errorf("message %q", err)
			}
			if e.w.userCalls != 2 {
				t.Errorf("GET /user with the parent %d times", e.w.userCalls)
			}
		})
	}
}

func TestTokenErrorMapping(t *testing.T) {
	cases := []struct {
		name  string
		setup func(e *env)
		want  exit.Code
		check func(t *testing.T, e *env)
	}{
		{"keychain locked", func(e *env) {
			os.WriteFile(filepath.Join(e.kvDir, kv.LockedMarker), nil, 0o600)
		}, exit.Locked, func(t *testing.T, e *env) {
			if e.ghtknCalls() != 0 {
				t.Error("ghtkn called with the keychain locked")
			}
		}},
		{"keychain missing", func(e *env) { os.RemoveAll(e.kvDir) }, exit.Locked, func(t *testing.T, e *env) {
			if e.ghtknCalls() != 0 {
				t.Error("ghtkn called with the keychain missing")
			}
		}},
		{"ghtkn locked", func(e *env) {
			e.parentAnswers(ghtknErr("get or create access token: " + "the ghtkn agent is locked. Unlocking it requires a passphrase entered in an interactive terminal"))
		}, exit.Locked, nil},
		{"ghtkn stopped", func(e *env) {
			e.parentAnswers(ghtknErr("the ghtkn agent is not running; run 'ghtkn agent start'"))
		}, exit.Locked, nil},
		{"ghtkn refresh rejected", func(e *env) {
			e.parentAnswers(ghtknErr("no valid GitHub App User access token is available, and none could be obtained without asking you: there is no usable refresh token either"))
		}, exit.Rejected, nil},
		{"network", func(e *env) {
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
				conn, _, _ := rw.(http.Hijacker).Hijack()
				conn.Close()
				return true
			}
		}, exit.Unavailable, nil},
		{"5xx", func(e *env) {
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool { writeJSON(rw, 502, nil); return true }
		}, exit.Unavailable, nil},
		{"429", func(e *env) {
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool { writeJSON(rw, 429, nil); return true }
		}, exit.Unavailable, nil},
		{"rate-limited 403", func(e *env) {
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
				rw.Header().Set("X-RateLimit-Remaining", "0")
				writeJSON(rw, 403, nil)
				return true
			}
		}, exit.Unavailable, nil},
		{"ledger write failure", func(e *env) {
			e.kv.putErr = func(service string) error {
				if service == ledger.Service {
					return exit.New(exit.Local, "file store: cannot write")
				}
				return nil
			}
		}, exit.Local, func(t *testing.T, e *env) {
			// The live process still revokes the unledgered child.
			if !slices.Equal(e.deleted(), []string{testkit.CanaryChild(1)}) {
				t.Errorf("deletion attempts %d", len(e.deleted()))
			}
		}},
		{"client secret missing", func(e *env) {
			(secrets.Store{KV: e.kv}).Delete(clientID)
		}, exit.Usage, func(t *testing.T, e *env) {
			if e.mints() != 0 {
				t.Error("minted without a client secret")
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			c.setup(e)
			out, err := e.run(bindID)
			wantCode(t, err, c.want)
			if out != "" {
				t.Error("output written")
			}
			if c.check != nil {
				c.check(t, e)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Two processes, one binding.

type childSpec struct {
	Home, KV, Ghtkn, URL, CA, Binding, Out, Started string
}

func runChild(spec string) {
	var s childSpec
	if err := json.Unmarshal([]byte(spec), &s); err != nil {
		os.Exit(90)
	}
	pem, err := os.ReadFile(s.CA)
	if err != nil {
		os.Exit(91)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	hc := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	paths := config.MacPaths(s.Home, dom)
	store := kv.FileStore{Dir: s.KV}
	d := Deps{Cfg: testConfig(), Paths: paths, Records: record.Store{Dir: paths.Bindings}, KV: store,
		Ledger: ledger.Ledger{KV: store, LocksDir: paths.StateLocks}, Secrets: secrets.Store{KV: store},
		Parent: ghtkn.Runner{Bin: s.Ghtkn, Paths: paths}, GH: github.New(s.URL, hc), Log: logx.Open(paths.Log), Now: time.Now}
	var out bytes.Buffer
	os.WriteFile(s.Started, []byte(time.Now().Format(time.RFC3339Nano)), 0o600) // right before Run
	err = Run(context.Background(), d, dom, s.Binding, Opts{Out: &out})
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox-gh-token: "+err.Error()) // what token prints
	}
	os.WriteFile(s.Out, out.Bytes(), 0o600)
	os.Exit(int(exit.CodeOf(err)))
}

func TestTokenConcurrentSameBindingMintsOnce(t *testing.T) {
	if s := os.Getenv(childEnv); s != "" {
		runChild(s)
		return
	}
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.clk.Set(time.Now())
	e.deps.Now = time.Now
	e.w.now = time.Now
	e.w.mintSleep = time.Second
	ca := e.gh.WriteCA(t, t.TempDir())
	dir := t.TempDir()
	var cmds []*exec.Cmd
	var outs, starts []string
	var stderrs []*bytes.Buffer
	for i := range 2 {
		spec := childSpec{Home: e.home, KV: e.kvDir, Ghtkn: e.ghtkn, URL: e.gh.URL(), CA: ca, Binding: bindID,
			Out: filepath.Join(dir, fmt.Sprintf("out%d", i)), Started: filepath.Join(dir, fmt.Sprintf("started%d", i))}
		b, _ := json.Marshal(spec)
		cmd := exec.Command(os.Args[0], "-test.run=^TestTokenConcurrentSameBindingMintsOnce$")
		cmd.Env = append(os.Environ(), childEnv+"="+string(b))
		stderr := &bytes.Buffer{}
		cmd.Stdout, cmd.Stderr = stderr, stderr
		stderrs = append(stderrs, stderr)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, cmd)
		outs = append(outs, spec.Out)
		starts = append(starts, spec.Started)
	}
	for i, c := range cmds {
		if err := c.Wait(); err != nil {
			t.Errorf("child %d: %v", i, err)
		}
		testkit.AssertNoLeak(t, fmt.Sprintf("child %d stdout and stderr", i), stderrs[i].Bytes())
	}
	if e.mints() != 1 {
		t.Errorf("mints %d, want 1", e.mints())
	}
	for i, p := range outs {
		b, _ := os.ReadFile(p)
		if string(b) != testkit.CanaryChild(1) {
			t.Errorf("child %d wrote another token (len %d)", i, len(b))
		}
	}
	// Both processes were running before the one mint answered.
	for i, p := range starts {
		b, _ := os.ReadFile(p)
		st, err := time.Parse(time.RFC3339Nano, string(b))
		if err != nil || !st.Before(e.w.mintDoneAt) {
			t.Errorf("child %d started %v, mint answered %v", i, st, e.w.mintDoneAt)
		}
	}
	if en := e.only(bindID); en.Purpose != ledger.Emitted || en.State != ledger.Live {
		t.Errorf("entry %s/%s", en.Purpose, en.State)
	}
}

// Malformed tokens and expiries are ledgered as candidates like any child,
// then rejected and revoked (6.4 step 4): a newline in the token (7.3: no
// whitespace) and a NUL are exit 6 or 7; a zero expires_at or one whose year
// leaves JSON's range after conversion to UTC is ledgered without an expiry
// and rejected with exit 6.
func TestTokenMalformedTokenIsLedgered(t *testing.T) {
	perms := map[string]any{"permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}
	for _, c := range []struct {
		name, suffix, exp string
		want              []exit.Code
		noExpiry          bool
	}{
		{"newline in the token", "\nX", "", []exit.Code{exit.Verify}, false},
		{"NUL in the token", "\x00X", "", []exit.Code{exit.Verify, exit.Unavailable}, false},
		{"zero expires_at", "", "0001-01-01T00:00:00Z", []exit.Code{exit.Verify}, true},
		{"expires_at before year 1 in UTC", "", "0000-01-01T00:00:00+01:00", []exit.Code{exit.Verify}, true},
		{"expires_at after year 9999 in UTC", "", "9999-12-31T23:59:59-01:00", []exit.Code{exit.Verify}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			tok := testkit.CanaryChild(1) + c.suffix
			exp := c.exp
			if exp == "" {
				exp = t0.Add(8 * time.Hour).Format(time.RFC3339)
			}
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
				writeJSON(rw, 200, map[string]any{"token": tok, "expires_at": exp, "installation": perms})
				return true
			}
			out, err := e.run(bindID)
			if !slices.Contains(c.want, exit.CodeOf(err)) {
				t.Fatalf("exit %d (%v), want one of %v", exit.CodeOf(err), err, c.want)
			}
			if out != "" || !slices.Equal(e.deleted(), []string{tok}) {
				t.Errorf("deletion attempts %d", len(e.deleted()))
			}
			en := e.only(bindID)
			if en.Token != tok || en.Purpose != ledger.Rejected || en.State != ledger.Done || (en.ExpiresAt == nil) != c.noExpiry {
				t.Errorf("entry %s/%s expiry %v", en.Purpose, en.State, en.ExpiresAt)
			}
			if got := e.kv.writes(); !slices.Equal(got, []string{"candidate/live", "rejected/revoking", "rejected/done"}) {
				t.Errorf("ledger writes %v", got)
			}
			if e.mints() != 1 {
				t.Errorf("mints %d: a verification failure is not retried", e.mints())
			}
		})
	}
}

// A complete non-200 2xx response carrying a token: candidate, then
// rejected/revoking before the deletion, revoked, never verified.
func TestTokenNon200MintWithToken(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
		writeJSON(rw, 201, map[string]any{"token": testkit.CanaryChild(n), "expires_at": t0.Add(8 * time.Hour).Format(time.RFC3339)})
		return true
	}
	var atDelete []string
	e.w.onDelete = func() { atDelete = e.kv.writes() }
	out, err := e.run(bindID)
	wantCode(t, err, exit.Local)
	if out != "" || e.gh.Hits(uniPath) != 0 {
		t.Error("written or verified")
	}
	if !slices.Equal(atDelete, []string{"candidate/live", "rejected/revoking"}) {
		t.Errorf("ledger writes before the deletion: %v", atDelete)
	}
	if en := e.only(bindID); en.Purpose != ledger.Rejected || en.State != ledger.Done {
		t.Errorf("entry %s/%s", en.Purpose, en.State)
	}
}

// S-7, 8.3: the keychain locking after the candidate was written makes the
// rejection unrecordable: exit 4, not the verification's 6; the deletion is
// still attempted and the entry stays a candidate (treated like rejected).
func TestTokenKeychainLockedDuringRejection(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.childExtra = true
	n := 0
	e.kv.putErr = func(service string) error {
		if service != ledger.Service {
			return nil
		}
		switch n++; n {
		case 1:
			return nil
		case 2: // recording the rejection fails for another reason
			return exit.New(exit.Local, "file store: cannot write")
		}
		return exit.New(exit.Locked, "the keychain file is locked; run unlock")
	}
	out, err := e.run(bindID)
	wantCode(t, err, exit.Locked)
	if out != "" || !slices.Equal(e.deleted(), []string{testkit.CanaryChild(1)}) {
		t.Errorf("deleted %d", len(e.deleted()))
	}
	e.kv.putErr = nil
	if en := e.only(bindID); en.Purpose != ledger.Candidate {
		t.Errorf("entry %s/%s", en.Purpose, en.State)
	}
}

// A scoped 401 whose body cannot be read still re-checks the parent.
func TestTokenScoped401UnreadableBody(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool {
		conn, buf, _ := rw.(http.Hijacker).Hijack()
		fmt.Fprint(buf, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 500\r\n\r\n{\"mess")
		buf.Flush()
		conn.Close()
		return true
	}
	_, err := e.run(bindID)
	wantCode(t, err, exit.Rejected)
	if !strings.Contains(err.Error(), "client secret rejected: check the vault item and run `setup`") || e.w.userCalls != 2 {
		t.Errorf("%v; GET /user %d", err, e.w.userCalls)
	}
}

// A truncated body does not hide the parent's status: 401 means run auth,
// 200 means the client secret was refused (the recheck needs only the
// authentication result); also for the parent's GET /user, a truncated 401
// is auth.
func TestTokenParentStatusWithUnreadableBody(t *testing.T) {
	truncated := func(status string) func(rw http.ResponseWriter) {
		return func(rw http.ResponseWriter) {
			conn, buf, _ := rw.(http.Hijacker).Hijack()
			fmt.Fprint(buf, "HTTP/1.1 "+status+"\r\nContent-Length: 500\r\n\r\n{\"id")
			buf.Flush()
			conn.Close()
		}
	}
	for _, c := range []struct {
		name   string
		status string
		at     int // which parent GET /user is truncated
		msg    string
	}{
		{"recheck 401", "401 Unauthorized", 2, "run `auth"},
		{"recheck 200", "200 OK", 2, "client secret rejected: check the vault item and run `setup`"},
		{"parent user check 401", "401 Unauthorized", 1, "run `auth"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "active")
			e.w.mintAnswer = func(rw http.ResponseWriter, n int) bool { writeJSON(rw, 401, nil); return true }
			calls := 0
			wrap := e.w.serve
			e.gh.SetHandler(func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/user" && r.Header.Get("Authorization") == "Bearer "+parentTok {
					if calls++; calls == c.at {
						truncated(c.status)(rw)
						return
					}
				}
				wrap(rw, r)
			})
			_, err := e.run(bindID)
			wantCode(t, err, exit.Rejected)
			if !strings.Contains(err.Error(), c.msg) {
				t.Errorf("message %q", err)
			}
		})
	}
}
