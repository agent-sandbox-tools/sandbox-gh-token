package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

// Register tests run with a home under t.TempDir(), whose directory chain
// passes the real S-6 check (config.CheckProtected); /tmp is world-writable
// and would not. The ghtkn runner gets short paths of its own under /tmp
// (the agent socket path is limited to 103 bytes).

const (
	repoC      = "example-org/gamma"
	repoPublic = "example-org/zz-public" // sorts after the test repositories
	idC        = int64(103)
	idPublic   = int64(109)
	otherBox   = "b-other"
	otherBoxID = "7a2b8c9d-0e1f-4a2b-93c4-d5e6f7a8b9c0"
	// The verbatim parts of the public-repository hint (SPEC 7.2).
	hintPrivateOnly = "the GitHub App path covers private repositories only"
	hintPAT         = "use a fine-grained personal access token limited to " + repoPublic + " through the sandbox tool instead"
)

// ---------------------------------------------------------------------------
// Scripted GitHub for register: the parent's repository reads (public check
// and pinning), the parent's identity, the scoped mint and the verification
// of the child (universe and child listing {A, B}), and token deletion.

type repoAns struct {
	Status   int // 0: 200
	ID       int64
	FullName string
	Private  bool
}

func privateRepo(id int64, name string) repoAns {
	return repoAns{ID: id, FullName: name, Private: true}
}

type regWorld struct {
	mu          sync.Mutex
	parentRepo  map[string][]repoAns // parent's GET /repos/{o}/{n}; the last answer repeats
	parentCalls map[string]int
	userStatus  int // parent's GET /user; 0: 200
	badPerms    bool
	mintN       int
	delStatus   int // 0: 204
	ledgerLock  string
	violations  []string
}

func newRegWorld() *regWorld {
	return &regWorld{
		parentRepo: map[string][]repoAns{
			repoA:      {privateRepo(idA, repoA)},
			repoB:      {privateRepo(idB, repoB)},
			repoC:      {privateRepo(idC, repoC)},
			repoPublic: {{ID: idPublic, FullName: repoPublic, Private: false}},
		},
		parentCalls: map[string]int{},
	}
}

func repoMap(a repoAns) map[string]any {
	return map[string]any{"id": a.ID, "full_name": a.FullName, "private": a.Private}
}

func (w *regWorld) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if busy(w.ledgerLock) {
		w.violations = append(w.violations, "ledger lock held during GitHub "+r.Method+" "+r.URL.Path)
	}
	auth := r.Header.Get("Authorization")
	parent := auth == "Bearer "+parentTok
	child := strings.HasPrefix(auth, "Bearer ghu_CANARYCHILD")
	uni := fmt.Sprintf("/user/installations/%d/repositories", instID)
	switch {
	case r.Method == "GET" && r.URL.Path == "/user" && parent:
		if w.userStatus != 0 && w.userStatus != 200 {
			writeJSON(rw, w.userStatus, map[string]string{"message": "canary " + parentTok})
			return
		}
		writeJSON(rw, 200, map[string]any{"id": userID})
	case r.Method == "GET" && r.URL.Path == "/user" && child:
		writeJSON(rw, 200, map[string]any{"id": userID})
	case r.Method == "GET" && r.URL.Path == uni && parent:
		writeJSON(rw, 200, map[string]any{"total_count": 2, "repositories": []any{
			repoMap(privateRepo(idA, repoA)), repoMap(privateRepo(idB, repoB))}})
	case r.Method == "GET" && r.URL.Path == "/user/repos" && child:
		writeJSON(rw, 200, []any{repoMap(privateRepo(idA, repoA)), repoMap(privateRepo(idB, repoB))})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/repos/") && child:
		switch strings.ToLower(strings.TrimPrefix(r.URL.Path, "/repos/")) {
		case repoA:
			writeJSON(rw, 200, repoMap(privateRepo(idA, repoA)))
		case repoB:
			writeJSON(rw, 200, repoMap(privateRepo(idB, repoB)))
		default:
			writeJSON(rw, 404, nil)
		}
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/repos/") && parent:
		name := strings.ToLower(strings.TrimPrefix(r.URL.Path, "/repos/"))
		as := w.parentRepo[name]
		if len(as) == 0 {
			writeJSON(rw, 404, map[string]string{"message": "canary " + parentTok})
			return
		}
		n := w.parentCalls[name]
		w.parentCalls[name]++
		a := as[min(n, len(as)-1)]
		if a.Status != 0 && a.Status != 200 {
			writeJSON(rw, a.Status, map[string]string{"message": "canary " + parentTok})
			return
		}
		writeJSON(rw, 200, repoMap(a))
	case r.Method == "POST" && r.URL.Path == "/applications/"+clientID+"/token/scoped":
		if id, s, ok := r.BasicAuth(); !ok || id != clientID || s != testkit.CanaryClientSecret {
			writeJSON(rw, 401, nil)
			return
		}
		w.mintN++
		perms := map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}
		if w.badPerms {
			perms["administration"] = "write"
		}
		writeJSON(rw, 200, map[string]any{"token": testkit.CanaryChild(w.mintN),
			"expires_at":   time.Now().Add(8 * time.Hour).UTC().Format(time.RFC3339),
			"installation": map[string]any{"permissions": perms}})
	case r.Method == "DELETE" && r.URL.Path == "/applications/"+clientID+"/token":
		if w.delStatus != 0 && w.delStatus != 204 {
			writeJSON(rw, w.delStatus, nil)
			return
		}
		rw.WriteHeader(204)
	default:
		writeJSON(rw, 404, map[string]string{"message": "canary " + parentTok})
	}
}

// ---------------------------------------------------------------------------
// Fake sbx state with mounts.

type regBox struct {
	Name    string   `json:"name"`
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	Host    []string `json:"host_mounts,omitempty"`
	WorkDir string   `json:"working_dir"`
	EffWD   string   `json:"effective_working_dir"`
}

type regSbxState struct {
	Sandboxes []regBox                     `json:"sandboxes"`
	Global    []map[string]string          `json:"global"`
	Scoped    map[string]map[string]string `json:"scoped"`
	Fail      []map[string]any             `json:"fail,omitempty"`
	Stdout    map[string]string            `json:"stdout,omitempty"`
}

func box(name, id string) regBox {
	return regBox{Name: name, ID: id, Status: "running", WorkDir: "/home/agent/workspace", EffWD: "/home/agent/workspace"}
}

func defaultSbx() regSbxState {
	return regSbxState{
		Sandboxes: []regBox{box(sbName, sbxID), box(otherBox, otherBoxID)},
		Global:    []map[string]string{},
		Scoped:    map[string]map[string]string{},
	}
}

// ---------------------------------------------------------------------------
// The sbx client register gets: before every call no binding or ledger lock
// may be held (SPEC 6.4 Locks), and the lifecycle lock must be. SecretSet
// runs the helper's work in-process as fakesbx's verification callback would
// (the token routine under its own binding lock), then lets fakesbx store
// the secret (fakesbx then runs the stub at the helper path).

type regSbx struct {
	e *regEnv
	sbx.Exec
}

// check records a violation and reports false if a binding or ledger lock
// is held, or the lifecycle lock is not.
func (c regSbx) check(what string) bool {
	c.e.mu.Lock()
	defer c.e.mu.Unlock()
	n := len(c.e.violations)
	ents, _ := os.ReadDir(c.e.paths.StateLocks)
	for _, en := range ents {
		if strings.HasSuffix(en.Name(), ".lock") && busy(filepath.Join(c.e.paths.StateLocks, en.Name())) {
			c.e.violations = append(c.e.violations, "sbx "+what+": "+en.Name()+" held")
		}
	}
	if !busy(filepath.Join(c.e.paths.LifecycleLocks, sbName+".lock")) {
		c.e.violations = append(c.e.violations, "sbx "+what+": lifecycle lock not held")
	}
	return len(c.e.violations) == n
}

func (c regSbx) List(ctx context.Context) ([]sbx.Sandbox, error) {
	c.check("ls")
	return c.Exec.List(ctx)
}
func (c regSbx) Mounts(ctx context.Context, s string) ([]string, error) {
	c.check("inspect")
	return c.Exec.Mounts(ctx, s)
}
func (c regSbx) GlobalGitHubSecret(ctx context.Context) (bool, error) {
	c.check("secret ls -g")
	return c.Exec.GlobalGitHubSecret(ctx)
}
func (c regSbx) ScopedGitHubSecret(ctx context.Context, s string) (bool, error) {
	c.check("secret ls")
	return c.Exec.ScopedGitHubSecret(ctx, s)
}
func (c regSbx) SecretRm(ctx context.Context, s string) error {
	c.check("secret rm")
	return c.Exec.SecretRm(ctx, s)
}
func (c regSbx) Stop(ctx context.Context, s string) error {
	c.check("stop")
	return c.Exec.Stop(ctx, s)
}

func (c regSbx) SecretSet(ctx context.Context, s, command string) error {
	if !c.check("secret set") {
		// The callback would wait for the binding lock forever.
		return exit.New(exit.Local, "sbx secret set failed")
	}
	id, ok := strings.CutPrefix(command, c.e.paths.Binary+" token --domain "+dom+" --binding ")
	if !ok || names.BindingID(id) != nil || s != sbName {
		c.e.mu.Lock()
		c.e.violations = append(c.e.violations, "secret set with an unexpected command or sandbox")
		c.e.mu.Unlock()
		return exit.New(exit.Local, "sbx secret set failed")
	}
	if !c.e.noCallback {
		var out bytes.Buffer
		err := tokenflow.Run(ctx, c.e.deps, dom, id, tokenflow.Opts{Out: &out})
		c.e.mu.Lock()
		c.e.callbacks = append(c.e.callbacks, exit.CodeOf(err))
		c.e.mu.Unlock()
		if err != nil || out.Len() == 0 {
			return exit.New(exit.Local, "sbx secret set failed")
		}
	}
	return c.Exec.SecretSet(ctx, s, command)
}

// ---------------------------------------------------------------------------
// Environment.

type regEnv struct {
	t          *testing.T
	home       string
	paths      config.Paths
	kvDir      string
	kv         kv.FileStore
	gh         *testkit.FakeGitHub
	w          *regWorld
	sbxBin     string
	ghtkn      string
	deps       tokenflow.Deps
	protect    func(path, home string) error
	noCallback bool

	mu         sync.Mutex
	violations []string
	commits    []string // stage tags committed by register (each checked under its locks)
	callbacks  []exit.Code
	errs       []string
}

func regConfig(cid string) *config.Domain {
	c := testConfig(cid)
	c.Accounts[0].Interactive.InstallationID = instID
	return c
}

// newRegEnv: home under t.TempDir() (sub names a final path component, e.g.
// "jürgen"); the binary stub and the configuration file in place (0755/0600),
// the keychain store holds the client secret, the fakes are ready.
func newRegEnv(t *testing.T, sub string) *regEnv {
	t.Helper()
	// Not t.TempDir(): subtest names put characters outside the helper
	// grammar into its path.
	base, err := os.MkdirTemp("", "sgtr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	home := filepath.Join(base, sub)
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &regEnv{t: t, home: home, paths: config.MacPaths(home, dom)}
	if names.HelperPath(e.paths.Binary) == nil {
		for _, d := range []string{e.paths.StateDir, e.paths.StateLocks, filepath.Dir(e.paths.Binary), filepath.Dir(e.paths.Config)} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(e.paths.Binary, []byte("#!/bin/sh\nprintf stub\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(e.paths.Config, []byte("domain: work\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.kvDir = filepath.Join(t.TempDir(), "kc")
	if err := os.Mkdir(e.kvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.kv = kv.FileStore{Dir: e.kvDir}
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
	e.setSbx(defaultSbx())
	g, err := os.ReadFile(fakeGhtkn)
	if err != nil {
		t.Fatal(err)
	}
	short, err := os.MkdirTemp("/tmp", "sgtg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	e.ghtkn = filepath.Join(short, "fakeghtkn")
	if err := os.WriteFile(e.ghtkn, g, 0o755); err != nil {
		t.Fatal(err)
	}
	gp := e.paths
	gp.Home, gp.GhtknDir = short, filepath.Join(short, "g")
	if err := os.Mkdir(gp.GhtknDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.parentAnswers(okParent())
	e.w = newRegWorld()
	e.w.ledgerLock = filepath.Join(e.paths.StateLocks, "ledger.lock")
	e.gh = testkit.NewFakeGitHub(t)
	e.gh.SetHandler(e.w.serve)
	e.deps = tokenflow.Deps{
		Cfg:     regConfig(clientID),
		Paths:   e.paths,
		Records: record.Store{Dir: e.paths.Bindings},
		KV:      e.kv,
		Ledger:  ledger.Ledger{KV: e.kv, LocksDir: e.paths.StateLocks},
		Secrets: secrets.Store{KV: e.kv},
		Parent:  ghtkn.Runner{Bin: e.ghtkn, Paths: gp},
		GH:      github.New(e.gh.URL(), e.gh.Client()),
		Log:     logx.Open(e.paths.Log),
		Now:     time.Now,
	}
	prev := commitHook
	commitHook = e.onCommit
	t.Cleanup(func() { commitHook = prev })
	t.Cleanup(e.finish)
	return e
}

// onCommit runs right before register's record writes: the lifecycle lock
// of the sandbox and the binding lock of the record must be held.
func (e *regEnv) onCommit(tag, id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !busy(filepath.Join(e.paths.LifecycleLocks, sbName+".lock")) {
		e.violations = append(e.violations, "commit "+tag+": lifecycle lock not held")
	}
	if !busy(filepath.Join(e.paths.StateLocks, id+".lock")) {
		e.violations = append(e.violations, "commit "+tag+": binding lock not held")
	}
	// The domain's configuration lock is held
	// (shared) from reading the configuration until stage reserved is
	// committed, and not after.
	cfgLock := busy(filepath.Join(e.paths.LifecycleLocks, ".config."+dom+".lock"))
	if tag == "reserved" && !cfgLock {
		e.violations = append(e.violations, "commit reserved: configuration lock not held")
	}
	if tag != "reserved" && cfgLock {
		e.violations = append(e.violations, "commit "+tag+": configuration lock still held")
	}
	e.commits = append(e.commits, tag)
}

func (e *regEnv) finish() {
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
	testkit.AssertNoLeak(e.t, "sbx calls", testkit.CallsRaw(e.t, e.sbxBin))
	st, _ := os.ReadFile(e.sbxBin + ".script.json")
	var ss map[string]any
	json.Unmarshal(st, &ss)
	delete(ss, "fail") // scripted failures carry a canary on stderr
	sb, _ := json.Marshal(ss)
	testkit.AssertNoLeak(e.t, "sbx state", sb)
	e.mu.Lock()
	v := append([]string(nil), e.violations...)
	e.mu.Unlock()
	e.w.mu.Lock()
	v = append(v, e.w.violations...)
	e.w.mu.Unlock()
	if len(v) > 0 {
		e.t.Errorf("lock violations: %v", v)
	}
}

func (e *regEnv) setSbx(s regSbxState) {
	e.t.Helper()
	testkit.WriteScript(e.t, e.sbxBin, s)
	os.Remove(e.sbxBin + ".calls.jsonl")
}

func (e *regEnv) sbxState() regSbxState {
	e.t.Helper()
	b, err := os.ReadFile(e.sbxBin + ".script.json")
	if err != nil {
		e.t.Fatal(err)
	}
	var s regSbxState
	if err := json.Unmarshal(b, &s); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *regEnv) sbxKeys() []string {
	var ks []string
	for _, c := range testkit.Calls(e.t, e.sbxBin) {
		ks = append(ks, c.Key)
	}
	return ks
}

func (e *regEnv) parentAnswers(rs ...ghtknResp) {
	e.t.Helper()
	testkit.WriteScript(e.t, e.ghtkn, map[string]any{"responses": map[string][]ghtknResp{"get": rs}})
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

var (
	ghtknLocked = ghtknErr("get or create access token: the ghtkn agent is locked. Unlocking it requires a passphrase entered in an interactive terminal")
	ghtknNoAuth = ghtknErr("no valid GitHub App User access token is available, and none could be obtained without asking you: there is no usable refresh token either")
)

func (e *regEnv) client() sbx.Client { return regSbx{e: e, Exec: sbx.Exec{Bin: e.sbxBin}} }

func repos(ss ...string) []names.Repo {
	var out []names.Repo
	for _, s := range ss {
		r, err := names.ParseRepo(s)
		if err != nil {
			panic(s)
		}
		out = append(out, r)
	}
	return out
}

func stdReq() RegisterReq {
	return RegisterReq{Sandbox: sbName, Repos: repos(repoA, repoB), Kind: "user", Profile: config.PR}
}

func (e *regEnv) register(req RegisterReq) (string, error) {
	return e.registerAs(e.paths.Binary, req)
}

func (e *regEnv) registerAs(helper string, req RegisterReq) (string, error) {
	e.t.Helper()
	if req.Protect == nil {
		req.Protect = e.protect
	}
	if req.Reload == nil {
		req.Reload = func() (*config.Domain, error) { return e.deps.Cfg, nil }
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	id, err := Register(ctx, e.deps, e.client(), helper, req)
	if err != nil {
		e.errs = append(e.errs, err.Error())
	}
	return id, err
}

func (e *regEnv) mints() int { return e.gh.Hits("/applications/" + clientID + "/token/scoped") }

func (e *regEnv) records() []record.Record {
	e.t.Helper()
	os.MkdirAll(e.paths.Bindings, 0o700)
	rs, err := e.deps.Records.Scan()
	if err != nil {
		e.t.Fatal(err)
	}
	return rs
}

func (e *regEnv) load(id string) record.Record {
	e.t.Helper()
	r, err := e.deps.Records.Load(id)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *regEnv) ledgerAll() []ledger.Entry {
	e.t.Helper()
	es, err := e.deps.Ledger.All()
	if err != nil {
		e.t.Fatal(err)
	}
	return es
}

// snapshot is what a refused register must leave untouched: the record
// files, the ledger and fakesbx's sandboxes and secrets.
func (e *regEnv) snapshot() string {
	e.t.Helper()
	var b strings.Builder
	ents, _ := os.ReadDir(e.paths.Bindings)
	for _, en := range ents {
		c, _ := os.ReadFile(filepath.Join(e.paths.Bindings, en.Name()))
		fmt.Fprintf(&b, "record %s %x\n", en.Name(), c)
	}
	for _, en := range e.ledgerAll() {
		fmt.Fprintf(&b, "ledger %s %s %s\n", en.BindingID, en.ID, en.State)
	}
	s := e.sbxState()
	sb, _ := json.Marshal(struct {
		A any
		B any
		C any
	}{s.Sandboxes, s.Global, s.Scoped})
	b.Write(sb)
	return b.String()
}

// seed commits a record of domain for sbName up to target (reserved,
// pinned, attached, active, closed), with the given sbx ID and set.
func (e *regEnv) seed(id, domain, sbxid, target string, set ...string) record.Record {
	e.t.Helper()
	for _, d := range []string{e.paths.OwnerRoot, e.paths.Bindings, e.paths.LifecycleLocks} {
		os.MkdirAll(d, 0o700)
	}
	if len(set) == 0 {
		set = []string{repoA, repoB}
	}
	r := record.Record{Version: record.Version, BindingID: id, Domain: domain, Sandbox: sbName, SbxID: sbxid, Kind: "user", Profile: "pr",
		Repos:  set,
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: acctID, InstallationID: instID, ClientID: clientID, UserID: userID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: time.Now()}
	s := e.deps.Records
	if err := s.Create(r); err != nil {
		e.t.Fatal(err)
	}
	ids := map[string]int64{repoA: idA, repoB: idB, repoC: idC}
	steps := []struct {
		name string
		mut  func()
	}{
		{"pinned", func() {
			r.Stage, r.RepoIDs = record.Pinned, map[string]int64{}
			for _, n := range set {
				r.RepoIDs[n] = ids[n]
			}
		}},
		{"attached", func() { r.Stage = record.Attached }},
		{"active", func() { r.State = record.Active }},
		{"closing", func() { r.State, r.ClosingFrom = record.Closing, record.Active }},
		{"closed", func() { r.State = record.Closed }},
	}
	for _, st := range steps {
		if target == "reserved" {
			return r
		}
		st.mut()
		if err := s.Commit(r, st.name); err != nil {
			e.t.Fatalf("seed %s: %v", st.name, err)
		}
		if st.name == target {
			return r
		}
	}
	return r
}

// tree lists every path under dir with its mode and size.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, _ := d.Info()
		out = append(out, fmt.Sprintf("%s %v %d", p, fi.Mode(), fi.Size()))
		return nil
	})
	return out
}

// sameDirOrSkip skips the row unless variant names the same directory as
// dir on this volume.
func sameDirOrSkip(e *regEnv, variant, dir string) {
	a, err1 := os.Stat(variant)
	b, err2 := os.Stat(dir)
	if err1 != nil || err2 != nil || !os.SameFile(a, b) {
		e.t.Skip("case-sensitive volume")
	}
}

// mountTmp is a fresh directory outside the home for a reported mount
// (not t.TempDir(): see newRegEnv).
func mountTmp(e *regEnv) string {
	d, err := os.MkdirTemp("", "sgtm")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func wantMsg(t *testing.T, err error, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("message %q lacks %q", err, p)
		}
	}
}

// ---------------------------------------------------------------------------
// Step 1: the check order.

// TestRegisterCheckOrder sets every failure at once, then removes them one
// by one in check order: each run must exit with the code of the first
// failing check and write nothing (records, ledger, fakesbx's secrets).
// Within one sbx call the inventory failure precedes what it would show
// (ls failing before the sandbox's absence, secret ls failing before a
// global secret).
func TestRegisterCheckOrder(t *testing.T) {
	e := newRegEnv(t, "h")
	other := "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"
	type fault struct {
		name  string
		want  exit.Code
		msg   string
		set   func()
		unset func()
	}
	var (
		req    = stdReq()
		helper = e.paths.Binary
		cfg    = regConfig(clientID)
		on     = map[string]bool{}
	)
	cfg.Accounts[0].Interactive.Allow[names.Repo{Owner: "example-org", Name: "gamma"}] = config.Read // C allowed below pr only
	addRepo := func(s string) { req.Repos = append(req.Repos, repos(s)...) }
	dropRepo := func(s string) {
		req.Repos = slices.DeleteFunc(req.Repos, func(r names.Repo) bool { return r.String() == s })
	}
	flag := func(k string) (func(), func()) { return func() { on[k] = true }, func() { on[k] = false } }
	sbxState := func() regSbxState {
		st := defaultSbx()
		if on["ls"] {
			st.Fail = append(st.Fail, fail("ls", 0))
		}
		if on["absent"] {
			st.Sandboxes = st.Sandboxes[1:]
		}
		if on["secret ls"] {
			st.Fail = append(st.Fail, fail("secret ls", 0))
		}
		if on["global"] {
			st.Global = []map[string]string{{"name": "github", "type": "service"}}
		}
		for i := range st.Sandboxes {
			if on["mount"] && st.Sandboxes[i].Name == otherBox {
				st.Sandboxes[i].Host = []string{e.home}
			}
		}
		return st
	}
	applyGhtkn := func() {
		switch {
		case on["locked"]:
			e.parentAnswers(ghtknLocked)
		case on["auth"]:
			e.parentAnswers(ghtknNoAuth)
		default:
			e.parentAnswers(okParent())
		}
	}
	mk := func(name string, want exit.Code, msg, k string) fault {
		set, unset := flag(k)
		return fault{name, want, msg, set, unset}
	}
	faults := []fault{
		{"bad sandbox name", exit.Usage, "sandbox name", func() { req.Sandbox = "Bad_Name" }, func() { req.Sandbox = sbName }},
		{"bad kind", exit.Usage, "kind", func() { req.Kind = "both" }, func() { req.Kind = "user" }},
		{"role without interactive", exit.Usage, "interactive role", func() { cfg.Roles = []string{"jobs"} }, func() { cfg.Roles = []string{"interactive"} }},
		{"helper path is not the running executable", exit.Usage, "helper", func() { helper = e.paths.Binary + "-other" }, func() { helper = e.paths.Binary }},
		{"S-6 binary writable", exit.Usage, "S-6", func() { os.Chmod(e.paths.Binary, 0o775) }, func() { os.Chmod(e.paths.Binary, 0o755) }},
		{"S-6 configuration writable", exit.Usage, "S-6", func() { os.Chmod(e.paths.Config, 0o666) }, func() { os.Chmod(e.paths.Config, 0o600) }},
		{"member of another account", exit.State, "other/x", func() { addRepo("other/x") }, func() { dropRepo("other/x") }},
		mk("sbx ls fails", exit.Local, "sbx ls", "ls"),
		mk("sandbox absent", exit.State, "not found", "absent"),
		mk("secret ls fails", exit.Local, "secret ls", "secret ls"),
		mk("global secret", exit.GlobalSecret, "global github secret", "global"),
		mk("another sandbox mounts the home", exit.Usage, "S-6", "mount"),
		{"name held by another domain", exit.State, "held", func() { e.seed(other, otherDom, sbxID, "active") }, func() { os.Remove(filepath.Join(e.paths.Bindings, other+".json")) }},
		mk("ghtkn locked", exit.Locked, "unlock", "locked"),
		mk("ghtkn run auth", exit.Rejected, "auth", "auth"),
		{"GitHub 5xx in the public check", exit.Unavailable, "retry later", func() { e.w.parentRepo[repoA] = []repoAns{{Status: 502}} }, func() { e.w.parentRepo[repoA] = []repoAns{privateRepo(idA, repoA)} }},
		{"public member, not allowed", exit.State, hintPAT, func() { addRepo(repoPublic) }, func() { dropRepo(repoPublic) }},
		{"policy: C allowed only at read", exit.State, repoC, func() { addRepo(repoC) }, nil},
	}
	for _, f := range faults {
		f.set()
	}
	for _, f := range faults {
		e.deps.Cfg = cfg
		e.setSbx(sbxState())
		applyGhtkn()
		before := e.snapshot()
		_, err := e.registerAs(helper, req)
		if exit.CodeOf(err) != f.want {
			t.Fatalf("%s: exit %d (%v), want %d", f.name, exit.CodeOf(err), err, f.want)
		}
		wantMsg(t, err, f.msg)
		if after := e.snapshot(); after != before {
			t.Errorf("%s: something was written:\nbefore %s\nafter  %s", f.name, before, after)
		}
		if slices.Contains(e.sbxKeys(), "secret set") || e.mints() != 0 {
			t.Errorf("%s: secret set or a mint", f.name)
		}
		if f.unset != nil {
			f.unset()
		}
	}
}

// TestAtOrUnderIsExact: the lexical comparison of the mount check is exact
// (case variants count only through file identity, so a distinct directory
// on a case-sensitive volume is not refused).
func TestAtOrUnderIsExact(t *testing.T) {
	for _, c := range []struct {
		t, dir string
		want   bool
	}{
		{"/u/h/.config/x.yaml", "/u/h", true},
		{"/u/h/.config/x.yaml", "/u/h/.config/x.yaml", true},
		{"/u/h/.config/x.yaml", "/", true},
		{"/u/h/.config/x.yaml", "/u/h/.CONFIG", false},
		{"/u/h/.config/x.yaml", "/U/H", false},
		{"/u/h-sibling/x", "/u/h", false},
	} {
		if got := atOrUnder(c.t, c.dir); got != c.want {
			t.Errorf("atOrUnder(%q, %q) = %v", c.t, c.dir, got)
		}
	}
}

// TestRegisterPrintsUnderTheLock: the binding ID is written, and the final
// log line too, while the lifecycle lock is still held (SPEC 6.4: the lock
// serializes register for its whole run).
func TestRegisterPrintsUnderTheLock(t *testing.T) {
	e := newRegEnv(t, "h")
	req := stdReq()
	w := &lockProbe{path: filepath.Join(e.paths.LifecycleLocks, sbName+".lock")}
	req.Out = w
	id, err := e.register(req)
	if err != nil {
		t.Fatal(err)
	}
	if w.buf.String() != id+"\n" || !w.held {
		t.Errorf("out %q, lock held while writing: %v", w.buf.String(), w.held)
	}
	logb, _ := os.ReadFile(e.paths.Log)
	if !strings.Contains(string(logb), `"binding_id":"`+id+`","action":"register","outcome":"ok"`) {
		t.Error("no register line")
	}
	// A write failure is exit 9.
	req.Out = failingWriter{}
	_, err = e.register(req)
	wantCode(t, err, exit.Local)
}

type lockProbe struct {
	path string
	held bool
	buf  bytes.Buffer
}

func (p *lockProbe) Write(b []byte) (int, error) {
	p.held = busy(p.path)
	return p.buf.Write(b)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

// TestRegisterLocalChecksBeforeOwnerRoot: check (a) decides before the
// owner root is touched (an owner root of the wrong mode is exit 9 only
// once (a) passes).
func TestRegisterLocalChecksBeforeOwnerRoot(t *testing.T) {
	e := newRegEnv(t, "h")
	if err := os.MkdirAll(e.paths.OwnerRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	e.deps.Cfg.Roles = []string{"jobs"}
	_, err := e.register(stdReq())
	wantCode(t, err, exit.Usage)
	wantMsg(t, err, "interactive role")
	e.deps.Cfg.Roles = []string{"interactive"}
	_, err = e.register(stdReq())
	wantCode(t, err, exit.Local)
}

// TestRegisterPublicHint: the hint is shown in full for a public member,
// allowed or not, before the policy check (SPEC 7.2).
func TestRegisterPublicHint(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		e := newRegEnv(t, "h")
		if allowed {
			e.deps.Cfg.Accounts[0].Interactive.Allow[names.Repo{Owner: "example-org", Name: "zz-public"}] = config.PR
		}
		req := stdReq()
		req.Repos = repos(repoA, repoPublic)
		_, err := e.register(req)
		wantCode(t, err, exit.State)
		wantMsg(t, err, repoPublic+" is public", hintPrivateOnly, hintPAT)
		if len(e.records()) != 0 {
			t.Error("a record was written")
		}
	}
}

// TestRegisterHelperPathGrammar: a home outside the helper
// grammar is exit 2 before anything is written, naming the rule.
func TestRegisterHelperPathGrammar(t *testing.T) {
	for _, sub := range []string{"jürgen", "j rgen"} {
		t.Run(sub, func(t *testing.T) {
			e := newRegEnv(t, sub)
			// A configured home: the domain's state directory exists, so a
			// log line could be written.
			if err := os.MkdirAll(e.paths.StateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			before := tree(t, e.home)
			_, err := e.register(stdReq())
			wantCode(t, err, exit.Usage)
			wantMsg(t, err, "^/[A-Za-z0-9._/-]+$")
			if after := tree(t, e.home); !slices.Equal(before, after) {
				t.Errorf("written under the home:\nbefore %v\nafter  %v", before, after)
			}
			if len(e.sbxKeys()) != 0 || len(testkit.Calls(t, e.ghtkn)) != 0 || len(e.gh.Requests()) != 0 {
				t.Error("sbx, ghtkn or GitHub was called")
			}
		})
	}
}

// TestRegisterMountCheck is S-6: after check (b), every sandbox's mounts and
// working directories; the binary and the configuration must lie outside.
func TestRegisterMountCheck(t *testing.T) {
	link := filepath.Join(t.TempDir(), "homelink")
	cases := []struct {
		name string
		mut  func(e *regEnv, s *regSbxState)
		want exit.Code
	}{
		{"home mounted (ancestor)", func(e *regEnv, s *regSbxState) { s.Sandboxes[1].Host = []string{e.home} }, exit.Usage},
		{"~/.config mounted", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[1].Host = []string{filepath.Join(e.home, ".config")}
		}, exit.Usage},
		{"the binary itself mounted", func(e *regEnv, s *regSbxState) { s.Sandboxes[0].Host = []string{e.paths.Binary} }, exit.Usage},
		{"root mounted", func(e *regEnv, s *regSbxState) { s.Sandboxes[1].Host = []string{"/"} }, exit.Usage},
		{"working directory is the home", func(e *regEnv, s *regSbxState) { s.Sandboxes[1].WorkDir = e.home }, exit.Usage},
		{"effective working directory is the home", func(e *regEnv, s *regSbxState) { s.Sandboxes[1].EffWD = e.home }, exit.Usage},
		{"symlink resolving to the home", func(e *regEnv, s *regSbxState) {
			if err := os.Symlink(e.home, link); err != nil {
				e.t.Fatal(err)
			}
			s.Sandboxes[1].Host = []string{link}
		}, exit.Usage},
		// Case variants refuse where the volume resolves them to the same
		// directory (macOS default); a case-sensitive volume has no such
		// directory, and the variant is unrelated.
		{"home mounted in another letter case", func(e *regEnv, s *regSbxState) {
			v := filepath.Join(filepath.Dir(e.home), "H")
			sameDirOrSkip(e, v, e.home)
			s.Sandboxes[1].Host = []string{v}
		}, exit.Usage},
		{"~/.config mounted in another letter case", func(e *regEnv, s *regSbxState) {
			v := filepath.Join(e.home, ".CONFIG")
			sameDirOrSkip(e, v, filepath.Join(e.home, ".config"))
			s.Sandboxes[1].Host = []string{v}
		}, exit.Usage},
		{"a case variant that does not exist is unrelated", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[1].Host = []string{filepath.Join(e.home, ".CONFIG-gone")}
		}, exit.Success},
		{"a mounted directory holding a symlink hop of the configuration", func(e *regEnv, s *regSbxState) {
			// ~/.config/sandbox-gh-token/work.yaml → ~/shared/hop → ~/private/work.yaml
			shared, private := filepath.Join(e.home, "shared"), filepath.Join(e.home, "private")
			for _, d := range []string{shared, private} {
				if err := os.Mkdir(d, 0o700); err != nil {
					e.t.Fatal(err)
				}
			}
			if err := os.Rename(e.paths.Config, filepath.Join(private, "work.yaml")); err != nil {
				e.t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(private, "work.yaml"), filepath.Join(shared, "hop")); err != nil {
				e.t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(shared, "hop"), e.paths.Config); err != nil {
				e.t.Fatal(err)
			}
			s.Sandboxes[1].Host = []string{shared}
		}, exit.Usage},
		{"home mounted through the data volume's path (firmlink)", func(e *regEnv, s *regSbxState) {
			real, _ := filepath.EvalSymlinks(e.home)
			alias := "/System/Volumes/Data" + real
			if _, err := os.Stat(alias); err != nil {
				e.t.Skip("no data-volume path on this system")
			}
			s.Sandboxes[1].Host = []string{alias}
		}, exit.Usage},
		{"the data volume's root mounted (an ancestor through firmlinks)", func(e *regEnv, s *regSbxState) {
			if _, err := os.Stat("/System/Volumes/Data"); err != nil {
				e.t.Skip("no data volume path on this system")
			}
			s.Sandboxes[1].Host = []string{"/System/Volumes/Data"}
		}, exit.Usage},
		{"the data volume's home parent mounted", func(e *regEnv, s *regSbxState) {
			real, _ := filepath.EvalSymlinks(filepath.Dir(e.home))
			alias := "/System/Volumes/Data" + real
			if _, err := os.Stat(alias); err != nil {
				e.t.Skip("no data-volume path on this system")
			}
			s.Sandboxes[1].Host = []string{alias}
		}, exit.Usage},
		{"a mount match does not hide a later inspect failure", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[0].Host = []string{e.home}
			s.Fail = []map[string]any{fail("inspect", 2)}
		}, exit.Local},
		{"a link/.. spelling that resolves to a directory holding the binary", func(e *regEnv, s *regSbxState) {
			// x/link → the binary's directory; x/link/.. is its parent,
			// while the spelling cleans lexically to x.
			x := mountTmp(e)
			if err := os.Symlink(filepath.Dir(e.paths.Binary), filepath.Join(x, "link")); err != nil {
				e.t.Fatal(err)
			}
			s.Sandboxes[1].Host = []string{filepath.Join(x, "link") + "/.."}
		}, exit.Usage},
		{"a link/.. spelling of a directory reaching the binary under another name", func(e *regEnv, s *regSbxState) {
			// A stand-in for the data volume's root: vol/<binary's name> is
			// the binary; y/link → vol/sub, so y/link/.. is vol, while the
			// spelling cleans lexically to y.
			x := mountTmp(e)
			vol, y := filepath.Join(x, "vol"), filepath.Join(x, "y")
			for _, d := range []string{filepath.Join(vol, "sub"), y} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					e.t.Fatal(err)
				}
			}
			if err := os.Symlink(e.paths.Binary, filepath.Join(vol, filepath.Base(e.paths.Binary))); err != nil {
				e.t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(vol, "sub"), filepath.Join(y, "link")); err != nil {
				e.t.Fatal(err)
			}
			s.Sandboxes[1].Host = []string{filepath.Join(y, "link") + "/.."}
		}, exit.Usage},
		{"the data volume's root mounted through a link/.. spelling", func(e *regEnv, s *regSbxState) {
			if _, err := os.Stat("/System/Volumes/Data/Users"); err != nil {
				e.t.Skip("no data volume path on this system")
			}
			x := mountTmp(e)
			if err := os.Symlink("/System/Volumes/Data/Users", filepath.Join(x, "link")); err != nil {
				e.t.Fatal(err)
			}
			s.Sandboxes[1].Host = []string{filepath.Join(x, "link") + "/.."}
		}, exit.Usage},
		{"an existing unrelated directory", func(e *regEnv, s *regSbxState) {
			x := mountTmp(e)
			if err := os.Mkdir(filepath.Join(x, "src"), 0o700); err != nil {
				e.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(x, "src", "main.go"), []byte("package main\n"), 0o600); err != nil {
				e.t.Fatal(err)
			}
			s.Sandboxes[1].Host = []string{x}
			s.Sandboxes[1].WorkDir = filepath.Join(x, "src")
		}, exit.Success},
		{"a mount that cannot be inspected on the host", func(e *regEnv, s *regSbxState) {
			if os.Geteuid() == 0 {
				e.t.Skip("root reads a directory of mode 000")
			}
			locked := filepath.Join(mountTmp(e), "locked")
			if err := os.Mkdir(locked, 0o700); err != nil {
				e.t.Fatal(err)
			}
			if err := os.Chmod(locked, 0); err != nil {
				e.t.Fatal(err)
			}
			e.t.Cleanup(func() { os.Chmod(locked, 0o700) })
			s.Sandboxes[1].Host = []string{filepath.Join(locked, "sub")}
		}, exit.Local},
		{"unrelated path", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[1].Host = []string{filepath.Join(e.home, "work"), e.home + "-sibling"}
		}, exit.Success},
		{"inspect fails", func(e *regEnv, s *regSbxState) { s.Fail = []map[string]any{fail("inspect", 2)} }, exit.Local},
		{"inspect unparsable", func(e *regEnv, s *regSbxState) { s.Stdout = map[string]string{"inspect": "{\"name\": 1}"} }, exit.Local},
		{"global secret with a failing inspect", func(e *regEnv, s *regSbxState) {
			s.Global = []map[string]string{{"name": "github", "type": "service"}}
			s.Fail = []map[string]any{fail("inspect", 0)}
		}, exit.GlobalSecret},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newRegEnv(t, "h")
			os.Remove(link)
			s := defaultSbx()
			c.mut(e, &s)
			e.setSbx(s)
			_, err := e.register(stdReq())
			wantCode(t, err, c.want)
			if c.want == exit.Usage {
				wantMsg(t, err, "S-6")
			}
			for _, b := range s.Sandboxes {
				for _, m := range b.Host {
					if err != nil && strings.Contains(err.Error(), m) {
						t.Errorf("a reported mount reached the message: %q", err)
					}
				}
			}
			if c.want != exit.Success && len(e.records()) != 0 {
				t.Error("a record was written")
			}
			if c.want == exit.Success && !slices.Contains(e.sbxKeys(), "inspect") {
				t.Error("no inspect")
			}
			if c.want == exit.GlobalSecret && slices.Contains(e.sbxKeys(), "inspect") {
				t.Error("inspect ran although check (b) failed")
			}
		})
	}
	t.Run("every sandbox inspected", func(t *testing.T) {
		e := newRegEnv(t, "h")
		if _, err := e.register(stdReq()); err != nil {
			t.Fatal(err)
		}
		var inspected []string
		for _, c := range testkit.Calls(t, e.sbxBin) {
			if c.Key == "inspect" {
				inspected = append(inspected, c.Args[1])
			}
		}
		want := []string{sbName, otherBox}
		slices.Sort(inspected)
		slices.Sort(want)
		if !slices.Equal(inspected, want) {
			t.Errorf("inspected %v", inspected)
		}
	})
}

// TestRegisterStateDirectoryMounts is SPEC S-6 in step 1(b): a
// sandbox mounting an ancestor of the state root, or a
// descendant under owner/ (which a check of the domain directory alone would
// miss), is exit 2 before any credential is read, leaving no binding
// record, ledger entry or scoped secret; with missing evidence for another
// sandbox it is exit 9.
func TestRegisterStateDirectoryMounts(t *testing.T) {
	cases := []struct {
		name string
		mut  func(e *regEnv, s *regSbxState)
		want exit.Code
	}{
		{"~/Library mounted (ancestor)", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[1].Host = []string{filepath.Join(e.home, "Library")}
		}, exit.Usage},
		{"working directory in owner/bindings (descendant)", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[1].WorkDir = e.paths.Bindings
		}, exit.Usage},
		{"a descendant plus missing evidence for another sandbox", func(e *regEnv, s *regSbxState) {
			s.Sandboxes[0].Host = []string{e.paths.LifecycleLocks}
			s.Fail = []map[string]any{fail("inspect", 2)}
		}, exit.Local},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newRegEnv(t, "h")
			for _, d := range []string{e.paths.Bindings, e.paths.LifecycleLocks} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			reads := &readCountKV{Store: e.kv}
			e.deps.KV, e.deps.Secrets.KV, e.deps.Ledger.KV = reads, reads, reads
			s := defaultSbx()
			c.mut(e, &s)
			e.setSbx(s)
			before := e.snapshot()
			_, err := e.register(stdReq())
			wantCode(t, err, c.want)
			if c.want == exit.Usage {
				wantMsg(t, err, "S-6", "state directory", "register refuses")
			}
			if n := reads.secretReads(); n != 0 {
				t.Errorf("the client secret was read %d times", n)
			}
			if after := e.snapshot(); after != before {
				t.Errorf("register changed records, ledger or sbx secrets:\nbefore %s\nafter  %s", before, after)
			}
			if len(e.records()) != 0 || len(e.ledgerAll()) != 0 || len(e.sbxState().Scoped) != 0 {
				t.Error("a binding record, ledger entry or scoped secret exists")
			}
			if n := len(testkit.Calls(t, e.ghtkn)); n != 0 {
				t.Errorf("ghtkn ran %d times: a credential was read", n)
			}
			if n := len(e.gh.Requests()); n != 0 {
				t.Errorf("GitHub was asked %d times", n)
			}
			if slices.Contains(e.sbxKeys(), "secret set") {
				t.Error("sbx secret set ran")
			}
		})
	}
}

// TestReadCountKVSeesRegisterReads is the control for the read counter of
// TestRegisterStateDirectoryMounts: a register that passes reads the client
// secret through it.
func TestReadCountKVSeesRegisterReads(t *testing.T) {
	e := newRegEnv(t, "h")
	reads := &readCountKV{Store: e.kv}
	e.deps.KV, e.deps.Secrets.KV, e.deps.Ledger.KV = reads, reads, reads
	if _, err := e.register(stdReq()); err != nil {
		t.Fatal(err)
	}
	if reads.secretReads() == 0 {
		t.Error("the counter saw no client-secret read")
	}
}

// readCountKV counts reads of client secrets (secrets.Service) through it.
type readCountKV struct {
	kv.Store
	mu sync.Mutex
	n  int
}

func (k *readCountKV) Get(service, account string) ([]byte, bool, error) {
	if service == secrets.Service {
		k.mu.Lock()
		k.n++
		k.mu.Unlock()
	}
	return k.Store.Get(service, account)
}

func (k *readCountKV) secretReads() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.n
}

// ---------------------------------------------------------------------------
// Steps 2-6.

func TestRegisterHappyPath(t *testing.T) {
	e := newRegEnv(t, "h")
	// Check (a) runs before the owner root is touched and again under the
	// lifecycle lock: the S-6 checks under the lock are what register
	// relies on.
	var locked []string
	e.protect = func(path, home string) error {
		if busy(filepath.Join(e.paths.LifecycleLocks, sbName+".lock")) {
			locked = append(locked, path)
		}
		return config.CheckProtected(path, home)
	}
	defer func() {
		if !slices.Equal(locked, []string{e.paths.Binary, e.paths.Config}) {
			t.Errorf("S-6 checked under the lifecycle lock: %v", locked)
		}
	}()
	req := stdReq()
	req.Repos = repos("Example-Org/Beta", repoA) // canonical form everywhere
	id, err := e.register(req)
	if err != nil {
		t.Fatal(err)
	}
	if names.BindingID(id) != nil {
		t.Fatalf("binding ID %q", id)
	}
	r := e.load(id)
	if r.State != record.Active || r.Stage != record.Attached || r.Domain != dom || r.Sandbox != sbName || r.SbxID != sbxID ||
		r.Kind != "user" || r.Profile != "pr" || !slices.Equal(r.Repos, []string{repoA, repoB}) {
		t.Errorf("record %+v", r)
	}
	if len(r.RepoIDs) != 2 || r.RepoIDs[repoA] != idA || r.RepoIDs[repoB] != idB {
		t.Errorf("repo IDs %v", r.RepoIDs)
	}
	want := record.Issuer{AccountLogin: "example-org", AccountID: acctID, InstallationID: instID, ClientID: clientID, UserID: userID}
	if r.Issuer != want {
		t.Errorf("issuer %+v", r.Issuer)
	}
	if !slices.Equal(e.commits, []string{"reserved", "pinned", "attached", "active"}) {
		t.Errorf("commits %v", e.commits)
	}
	if e.mints() != 1 || !slices.Equal(e.callbacks, []exit.Code{exit.Success}) {
		t.Errorf("mints %d, callbacks %v", e.mints(), e.callbacks)
	}
	es := e.ledgerAll()
	if len(es) != 1 || es[0].Purpose != ledger.Emitted || es[0].BindingID != id {
		t.Errorf("ledger %+v", es)
	}
	keys := e.sbxKeys()
	i := slices.Index(keys, "secret set")
	if i < 1 || keys[i-1] != "ls" || slices.Index(keys[i+1:], "secret set") >= 0 {
		t.Errorf("sbx calls %v: secret set must follow ls directly, once", keys)
	}
	if got := e.sbxState().Scoped[sbName]["github"]; got != e.paths.Binary+" token --domain work --binding "+id {
		t.Errorf("stored command %q", got)
	}
	logb, _ := os.ReadFile(e.paths.Log)
	if !strings.Contains(string(logb), `"binding_id":"`+id+`","action":"register","outcome":"ok"`) {
		t.Errorf("no register line in the log:\n%s", logb)
	}
}

func TestRegisterPinFailures(t *testing.T) {
	cases := []struct {
		name string
		ans  []repoAns // the parent's answers for A: public check, then pinning
		user int
		want exit.Code
	}{
		{"404", []repoAns{privateRepo(idA, repoA), {Status: 404}}, 0, exit.State},
		{"second member 404", nil, 0, exit.State},
		{"403", []repoAns{privateRepo(idA, repoA), {Status: 403}}, 0, exit.State},
		{"not private", []repoAns{privateRepo(idA, repoA), {ID: idA, FullName: repoA}}, 0, exit.State},
		{"renamed", []repoAns{privateRepo(idA, repoA), privateRepo(idA, "example-org/renamed")}, 0, exit.State},
		{"mixed case accepted", []repoAns{privateRepo(idA, repoA), privateRepo(idA, "example-org/Alpha")}, 0, exit.Success},
		{"parent 401", []repoAns{privateRepo(idA, repoA), {Status: 401}}, 0, exit.Rejected},
		{"5xx", []repoAns{privateRepo(idA, repoA), {Status: 503}}, 0, exit.Unavailable},
		{"rate limited", []repoAns{privateRepo(idA, repoA), {Status: 429}}, 0, exit.Unavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newRegEnv(t, "h")
			if c.ans != nil {
				e.w.parentRepo[repoA] = c.ans
			} else { // A resolves, then B fails: no partial mapping
				e.w.parentRepo[repoB] = []repoAns{privateRepo(idB, repoB), {Status: 404}}
			}
			id, err := e.register(stdReq())
			wantCode(t, err, c.want)
			rs := e.records()
			if len(rs) != 1 {
				t.Fatalf("%d records", len(rs))
			}
			r := rs[0]
			if c.want == exit.Success {
				if r.State != record.Active || r.BindingID != id {
					t.Errorf("record %s", r.State)
				}
				return
			}
			if r.State != record.Closed || r.ClosingFrom != record.Registering || r.Stage != record.Reserved || len(r.RepoIDs) != 0 {
				t.Errorf("record %s/%s stage %s ids %v", r.State, r.ClosingFrom, r.Stage, r.RepoIDs)
			}
			if !slices.Equal(e.commits, []string{"reserved"}) {
				t.Errorf("commits %v", e.commits)
			}
			if e.mints() != 0 || slices.Contains(e.sbxKeys(), "secret set") {
				t.Error("minted or attached after a failed pin")
			}
		})
	}
}

func TestRegisterAttachFailure(t *testing.T) {
	t.Run("re-run fails with 4", func(t *testing.T) {
		e := newRegEnv(t, "h")
		s := defaultSbx()
		s.Fail = []map[string]any{fail("secret set", 0)}
		e.setSbx(s)
		// ghtkn: check (d), step 4, the callback, then the re-run.
		e.parentAnswers(okParent(), okParent(), okParent(), ghtknLocked)
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Locked)
		rs := e.records()
		if len(rs) != 1 || rs[0].State != record.Closed {
			t.Fatalf("records %+v", rs)
		}
		if n := len(testkit.Calls(t, e.ghtkn)); n != 4 {
			t.Errorf("ghtkn calls %d", n)
		}
	})
	t.Run("re-run succeeds", func(t *testing.T) {
		e := newRegEnv(t, "h")
		s := defaultSbx()
		s.Fail = []map[string]any{fail("secret set", 0)}
		e.setSbx(s)
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Local)
		wantMsg(t, err, "unclassified")
		if rs := e.records(); len(rs) != 1 || rs[0].State != record.Closed {
			t.Fatalf("records %+v", rs)
		}
		if e.mints() != 1 {
			t.Errorf("mints %d", e.mints())
		}
	})
	t.Run("callback fails in sbx", func(t *testing.T) {
		e := newRegEnv(t, "h")
		// The callback (third ghtkn call) is refused; the re-run works.
		e.parentAnswers(okParent(), okParent(), ghtknNoAuth, okParent())
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Local)
		if !slices.Equal(e.callbacks, []exit.Code{exit.Rejected}) {
			t.Errorf("callbacks %v", e.callbacks)
		}
	})
	t.Run("sandbox replaced before secret set", func(t *testing.T) {
		e := newRegEnv(t, "h")
		s := defaultSbx()
		e.setSbx(s)
		testkit.WriteScript(t, e.sbxBin, map[string]any{"sandboxes": s.Sandboxes, "global": s.Global, "scoped": s.Scoped,
			"recreate": []map[string]any{{"key": "ls", "nth": 2, "sandbox": sbName}}})
		_, err := e.register(stdReq())
		wantCode(t, err, exit.State)
		if slices.Contains(e.sbxKeys(), "secret set") {
			t.Error("secret set under a replaced sandbox")
		}
		if rs := e.records(); len(rs) != 1 || rs[0].State != record.Closed {
			t.Fatalf("records %+v", rs)
		}
	})
}

func TestRegisterRollback(t *testing.T) {
	t.Run("verification fails: closed, the child revoked", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.w.badPerms = true
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Verify)
		wantMsg(t, err, "rolled back")
		rs := e.records()
		if len(rs) != 1 || rs[0].State != record.Closed || rs[0].ClosingFrom != record.Registering {
			t.Fatalf("records %+v", rs)
		}
		if len(e.ledgerAll()) != 0 {
			t.Errorf("ledger %+v", e.ledgerAll())
		}
	})
	t.Run("incomplete rollback stays closing", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.w.badPerms = true
		e.w.delStatus = 502
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Verify) // the failure's code, not the rollback's (7)
		wantMsg(t, err, "rollback", "incomplete", "stays closing")
		rs := e.records()
		if len(rs) != 1 || rs[0].State != record.Closing || rs[0].ClosingFrom != record.Registering {
			t.Fatalf("records %+v", rs)
		}
		if es := e.ledgerAll(); len(es) != 1 || es[0].State != ledger.Revoking {
			t.Errorf("ledger %+v", es)
		}
	})
	t.Run("global secret appears before the rollback's detach", func(t *testing.T) {
		e := newRegEnv(t, "h")
		s := defaultSbx()
		s.Fail = []map[string]any{fail("secret set", 0)}
		e.setSbx(s)
		// The rollback's detach sees a global secret that appeared after
		// check (b): planted before the re-run's ghtkn get (check (d), step
		// 4, re-run; no callback here).
		e.noCallback = true
		e.deps.Parent = parentThen{e: e, inner: e.deps.Parent, at: 3, fn: func() {
			st := e.sbxState()
			st.Global = []map[string]string{{"name": "github", "type": "service"}}
			testkit.WriteScript(t, e.sbxBin, st)
		}}
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Local) // the failure: secret set failed, the re-run works
		wantMsg(t, err, "incomplete")
		if rs := e.records(); len(rs) != 1 || rs[0].State != record.Closing {
			t.Fatalf("records %+v", rs)
		}
	})
}

// TestRegisterRollbackMessageFits: a pin-time public refusal for a
// maximum-length owner (39) and name (100) is rolled back; the message as
// the CLI shows it (exit.Sanitize) keeps the rollback's outcome and the full
// PAT hint (SPEC 6.4: an incomplete rollback is reported in the message;
// 7.2: the hint is shown in full).
func TestRegisterRollbackMessageFits(t *testing.T) {
	owner := "o" + strings.Repeat("w", 37) + "n"
	repo := owner + "/" + "n" + strings.Repeat("a", 98) + "e"
	if len(owner) != 39 || len(repo) != 39+1+100 {
		t.Fatal("not maximum length")
	}
	hint := fmt.Sprintf(msgPublic, repo, repo)
	for _, c := range []struct {
		name    string
		fail    []map[string]any
		outcome string
		state   record.State
	}{
		{"rolled back", nil, "rolled back (closed)", record.Closed},
		// The rollback's detach: the second sbx ls (the first is check (b)).
		{"incomplete", []map[string]any{fail("ls", 2)}, "rollback incomplete, binding stays closing", record.Closing},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newRegEnv(t, "h")
			acc := &e.deps.Cfg.Accounts[0]
			acc.Login = owner
			r := repos(repo)[0]
			acc.Interactive.Allow[r] = config.PR
			// Check (d) sees a private repository; pinning sees it public.
			e.w.parentRepo[repo] = []repoAns{privateRepo(idPublic, repo), {ID: idPublic, FullName: repo}}
			s := defaultSbx()
			s.Fail = c.fail
			e.setSbx(s)
			req := stdReq()
			req.Repos = []names.Repo{r}
			_, err := e.register(req)
			wantCode(t, err, exit.State)
			var xe *exit.Error
			if !errors.As(err, &xe) {
				t.Fatalf("not an *exit.Error: %v", err)
			}
			shown := exit.Sanitize(xe.Msg)
			for _, p := range []string{c.outcome, hint} {
				if !strings.Contains(shown, p) {
					t.Errorf("shown message %q lacks %q", shown, p)
				}
			}
			if rs := e.records(); len(rs) != 1 || rs[0].State != c.state {
				t.Fatalf("records %+v", rs)
			}
		})
	}
}

// parentThen runs fn before the at-th ghtkn get (1-based).
type parentThen struct {
	e     *regEnv
	inner ghtkn.Parent
	at    int
	fn    func()
}

func (p parentThen) Get(ctx context.Context, app string) (string, error) {
	if len(testkit.Calls(p.e.t, p.e.ghtkn))+1 == p.at {
		p.fn()
	}
	return p.inner.Get(ctx, app)
}

func TestRegisterIdempotent(t *testing.T) {
	e := newRegEnv(t, "h")
	id, err := e.register(stdReq())
	if err != nil {
		t.Fatal(err)
	}
	commits := len(e.commits)
	e.setSbx(e.sbxState()) // clear the call log
	req := stdReq()
	req.Repos = repos(repoB, repoA)
	id2, err := e.register(req)
	if err != nil || id2 != id {
		t.Fatalf("second call: %q %v", id2, err)
	}
	if e.mints() != 1 || slices.Contains(e.sbxKeys(), "secret set") || len(e.commits) != commits {
		t.Errorf("mints %d, sbx %v, commits %v", e.mints(), e.sbxKeys(), e.commits)
	}

	// Other set or profile: 3, naming the holder.
	other := stdReq()
	other.Repos = repos(repoA)
	_, err = e.register(other)
	wantCode(t, err, exit.State)
	wantMsg(t, err, id)
	other = stdReq()
	other.Profile = config.Push
	_, err = e.register(other)
	wantCode(t, err, exit.State)
	wantMsg(t, err, id)

	// Issuer changed: 3 (close and re-register).
	e.deps.Cfg = regConfig(newClient)
	_, err = e.register(stdReq())
	wantCode(t, err, exit.State)
	wantMsg(t, err, "close")
	if r := e.load(id); r.State != record.Active {
		t.Errorf("record %s", r.State)
	}
}

func TestRegisterResume(t *testing.T) {
	for _, stage := range []string{"reserved", "pinned", "attached"} {
		t.Run(stage, func(t *testing.T) {
			e := newRegEnv(t, "h")
			r := e.seed(bindID, dom, sbxID, stage)
			if stage == "attached" {
				// A child minted earlier is reused by step 4's replay.
				if err := tokenflow.Run(context.Background(), e.deps, dom, bindID, tokenflow.Opts{}); err != nil {
					t.Fatal(err)
				}
			}
			mints := e.mints()
			id, err := e.register(stdReq())
			if err != nil || id != bindID {
				t.Fatalf("resume: %q %v", id, err)
			}
			got := e.load(bindID)
			if got.State != record.Active || !got.CreatedAt.Equal(r.CreatedAt) {
				t.Errorf("record %s", got.State)
			}
			want := map[string][]string{
				"reserved": {"pinned", "attached", "active"},
				"pinned":   {"attached", "active"},
				"attached": {"active"},
			}[stage]
			if !slices.Equal(e.commits, want) {
				t.Errorf("commits %v, want %v", e.commits, want)
			}
			wantMints := 1
			if stage == "attached" {
				wantMints = 0
			}
			if e.mints()-mints != wantMints {
				t.Errorf("mints %d", e.mints()-mints)
			}
			if !slices.Contains(e.sbxKeys(), "secret set") {
				t.Error("step 5 not repeated")
			}
		})
	}
	t.Run("different sbx ID", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.seed(bindID, dom, otherSbxID, "pinned")
		_, err := e.register(stdReq())
		wantCode(t, err, exit.State)
		wantMsg(t, err, bindID)
		if r := e.load(bindID); r.State != record.Registering || r.Stage != record.Pinned {
			t.Errorf("record %s/%s", r.State, r.Stage)
		}
		if e.mints() != 0 || slices.Contains(e.sbxKeys(), "secret set") {
			t.Error("minted or attached")
		}
	})
	t.Run("closed record of the name does not hold it", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.seed(bindID, dom, sbxID, "closed")
		id, err := e.register(stdReq())
		if err != nil || id == bindID {
			t.Fatalf("%q %v", id, err)
		}
	})
	t.Run("corrupt record in the scan", func(t *testing.T) {
		e := newRegEnv(t, "h")
		r := e.seed(bindID2, otherDom, sbxID, "pinned")
		r.RepoIDs = nil
		b, _ := json.Marshal(r)
		os.WriteFile(filepath.Join(e.paths.Bindings, bindID2+".json"), b, 0o600)
		_, err := e.register(stdReq())
		wantCode(t, err, exit.Local)
		if strings.Contains(err.Error(), bindID2) {
			t.Error("another domain's binding ID in the message")
		}
	})
}

// ---------------------------------------------------------------------------
// status

func TestStatus(t *testing.T) {
	ctx := context.Background()
	t.Run("owner root absent: created 0700, free", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "x", "owner")
		h, err := Status(ctx, root, sbName)
		if err != nil || h != nil {
			t.Fatalf("%v %v", h, err)
		}
		for _, d := range []string{root, filepath.Join(root, "bindings"), filepath.Join(root, "locks")} {
			fi, err := os.Stat(d)
			if err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v %v", d, fi, err)
			}
		}
	})
	t.Run("held by another domain", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.seed(bindID2, otherDom, sbxID, "active")
		h, err := Status(ctx, e.paths.OwnerRoot, sbName)
		if err != nil || h == nil || h.Domain != otherDom || h.BindingID != bindID2 || h.State != record.Active {
			t.Fatalf("%+v %v", h, err)
		}
		h, err = Status(ctx, e.paths.OwnerRoot, "sbx-test-2")
		if err != nil || h != nil {
			t.Errorf("other name: %+v %v", h, err)
		}
	})
	t.Run("closed is free", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.seed(bindID2, otherDom, sbxID, "closed")
		if h, err := Status(ctx, e.paths.OwnerRoot, sbName); err != nil || h != nil {
			t.Fatalf("%+v %v", h, err)
		}
	})
	t.Run("invalid name", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "owner")
		_, err := Status(ctx, root, "Bad_Name")
		wantCode(t, err, exit.Usage)
		if _, err := os.Stat(root); err == nil {
			t.Error("owner root created for an invalid name")
		}
	})
	t.Run("corrupt record", func(t *testing.T) {
		e := newRegEnv(t, "h")
		e.seed(bindID2, otherDom, sbxID, "active")
		os.WriteFile(filepath.Join(e.paths.Bindings, bindID2+".json"), []byte("{"), 0o600)
		_, err := Status(ctx, e.paths.OwnerRoot, sbName)
		wantCode(t, err, exit.Local)
	})
}

// Register works on the configuration it re-reads
// under the configuration lock, not on the caller's first read: the reserved
// record carries the reloaded issuer.
func TestRegisterUsesTheReloadedConfiguration(t *testing.T) {
	e := newRegEnv(t, "rl")
	const reloaded = "Iv23liRELOADED"
	req := stdReq()
	reloads := 0
	req.Reload = func() (*config.Domain, error) {
		reloads++
		return regConfig(reloaded), nil
	}
	e.register(req) // the mint may fail for the reloaded ID; the record stays
	if reloads != 1 {
		t.Errorf("Reload called %d times", reloads)
	}
	rs := e.records()
	if len(rs) != 1 {
		t.Fatalf("records %+v", rs)
	}
	if rs[0].Issuer.ClientID != reloaded {
		t.Errorf("reserved issuer client ID %q, want the reloaded %q", rs[0].Issuer.ClientID, reloaded)
	}
	if len(e.commits) == 0 || e.commits[0] != "reserved" {
		t.Errorf("commits %v", e.commits)
	}
}
