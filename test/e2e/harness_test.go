//go:build darwin && testhooks

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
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
	"unsafe"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

const (
	// RootVar names the base folder of the temporary homes.
	RootVar = "SGT_E2E_ROOT"
	// Domain is the test domain (at most 7 characters: the agent socket
	// path must stay within 103 bytes).
	Domain = "e2e"

	clientID   = "Iv23liE2EEXAMPLE"
	appName    = "example-sandboxes"
	account    = "example.1password.com"
	secretRef  = "op://vault/example-sandboxes/credential"
	kcPassRef  = "op://vault/sandbox-gh-token/keychain-password"
	userID     = 7654321
	accountID  = 1000001
	instID     = 11111111
	maxSocket  = 103
	runTimeout = 2 * time.Minute
)

// ---------------------------------------------------------------------------
// Process-wide: the built binaries and the temporary homes.
//
// Deletion rule: the harness removes only directories this
// process created, each through a guarded helper (removeHome, removeBuild)
// that checks the path is the one created (same parent, name pattern,
// device and inode, a real directory, not a symlink) before os.RemoveAll,
// which does not follow symlinks inside. Leftovers of an interrupted run
// are reported, never removed.

var (
	built struct {
		once                     sync.Once
		err                      error
		mu                       sync.Mutex // dir and id, for removeBuild
		dir, cli, sbx, ghtkn, op string
		id                       fileID
	}
)

// TestMain removes this process's temporary homes on every exit path it can
// see: the end of the run, SIGINT, SIGTERM, SIGHUP, and shortly before the
// test timeout (whose panic would skip t.Cleanup). A run killed outright
// leaves its home behind; the next run reports it (leftovers) for the developer
// to check and remove.
func TestMain(m *testing.M) {
	if spec := os.Getenv(probeVar); spec != "" {
		os.Exit(runProbe(spec)) // selfCheck's probe, under the profile
	}
	flag.Parse()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-sig
		endEarly(130)
	}()
	if f := flag.Lookup("test.timeout"); f != nil {
		if d, err := time.ParseDuration(f.Value.String()); err == nil && d > 0 {
			// Before Go's own timer panics (which skips every cleanup).
			time.AfterFunc(d-min(30*time.Second, d/10), func() {
				fmt.Fprintln(os.Stderr, "e2e: test timeout approaching: removing the temporary homes")
				endEarly(1)
			})
		}
	}
	code := m.Run()
	removeHomes()
	removeBuild()
	os.Exit(code)
}

// endEarly ends the process on a signal or before the test timeout: it
// removes the temporary homes and the build directory (guarded) and names
// the t.TempDir folders os.Exit leaves behind, removing nothing more.
func endEarly(code int) {
	removeHomes()
	removeBuild()
	reportTempDirs(os.Stderr)
	os.Exit(code)
}

// tempDirs are the folders testing created for trackedTempDir (each
// t.TempDir's parent); testing removes them in its cleanup, which os.Exit
// skips.
var tempDirs struct {
	sync.Mutex
	set map[string]bool
}

// trackedTempDir is t.TempDir, recorded for reportTempDirs.
func trackedTempDir(t testing.TB) string {
	d := t.TempDir()
	tempDirs.Lock()
	if tempDirs.set == nil {
		tempDirs.set = map[string]bool{}
	}
	tempDirs.set[filepath.Dir(d)] = true
	tempDirs.Unlock()
	return d
}

// reportTempDirs names every recorded folder that still exists.
func reportTempDirs(w io.Writer) {
	tempDirs.Lock()
	defer tempDirs.Unlock()
	for d := range tempDirs.set {
		if _, err := os.Lstat(d); err == nil {
			fmt.Fprintf(w, "e2e: left behind by the interrupted run (not removed): %s \u2014 check and remove it yourself\n", d)
		}
	}
}

const buildPrefix = "sgt-e2e-build-"

// removeBuild removes the build directory if it still is the one this
// process created: directly under os.TempDir(), named with buildPrefix, a
// real directory with the device and inode recorded at creation.
func removeBuild() {
	built.mu.Lock()
	defer built.mu.Unlock()
	dir := built.dir
	if dir == "" {
		return
	}
	if err := checkCreated(dir, filepath.Clean(os.TempDir()), func(n string) bool { return strings.HasPrefix(n, buildPrefix) }, built.id); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: not removing the build directory %s: %v\n", dir, err)
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: removing the build directory %s: %v\n", dir, err)
		return
	}
	built.dir = ""
}

// buildAll builds the binary (-race -tags testhooks) and the fakes once.
func buildAll() error {
	built.once.Do(func() {
		built.mu.Lock()
		dir, err := os.MkdirTemp("", buildPrefix)
		if err != nil {
			built.mu.Unlock()
			built.err = err
			return
		}
		id, err := lstatID(dir)
		if err != nil {
			built.mu.Unlock()
			built.err = err
			return
		}
		built.dir, built.id = dir, id
		built.mu.Unlock()
		const mod = "github.com/agent-sandbox-tools/sandbox-gh-token/"
		for _, b := range []struct {
			dst  *string
			name string
			args []string
		}{
			{&built.cli, "sandbox-gh-token", []string{"-race", "-tags", "testhooks", mod + "cmd/sandbox-gh-token"}},
			{&built.sbx, "fakesbx", []string{mod + "internal/testkit/cmd/fakesbx"}},
			{&built.ghtkn, "fakeghtkn", []string{mod + "internal/testkit/cmd/fakeghtkn"}},
			{&built.op, "fakeop", []string{mod + "internal/testkit/cmd/fakeop"}},
		} {
			out := filepath.Join(dir, b.name)
			args := append([]string{"build", "-o", out}, b.args...)
			if o, err := exec.Command("go", args...).CombinedOutput(); err != nil {
				built.err = fmt.Errorf("building %s: %v\n%s", b.name, err, o)
				return
			}
			*b.dst = out
		}
	})
	return built.err
}

// ---------------------------------------------------------------------------
// The base folder and the temporary home.

// baseRoot returns $SGT_E2E_ROOT after checking it: an absolute path to an
// existing directory (not a symlink) owned by the current user and not
// writable by group or others. Anything else fails the test at once; the
// harness never creates a folder elsewhere.
func baseRoot(t *testing.T) string {
	t.Helper()
	root := os.Getenv(RootVar)
	if root == "" {
		t.Fatalf("%s is not set: the e2e tests need a base folder created by the developer (mode 0700, owned by you, e.g. $HOME/sgt-e2e) named by %s", RootVar, RootVar)
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatalf("%s=%q must be a clean absolute path", RootVar, root)
	}
	fi, err := os.Lstat(root)
	if err != nil {
		t.Fatalf("%s=%q does not exist: create it (mode 0700) before running the e2e tests", RootVar, root)
	}
	if !fi.IsDir() {
		t.Fatalf("%s=%q is not a directory", RootVar, root)
	}
	st := fi.Sys().(*syscall.Stat_t)
	if int(st.Uid) != os.Getuid() {
		t.Fatalf("%s=%q is not owned by the current user", RootVar, root)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		t.Fatalf("%s=%q is writable by group or others (mode %o)", RootVar, root, fi.Mode().Perm())
	}
	if strings.ContainsAny(root, "\"\\") {
		t.Fatalf("%s=%q contains a quote or backslash", RootVar, root)
	}
	// No symlink on the way, so the comparisons below see the real path.
	if r, err := filepath.EvalSymlinks(root); err != nil || r != root {
		t.Fatalf("%s=%q must contain no symbolic link (it resolves to %q)", RootVar, root, r)
	}
	// Inside the home, never the home itself or an ancestor of it: nothing
	// is created directly in the home, and the self-check needs a folder
	// there.
	if err := rootProblem(realHome(t), root); err != nil {
		t.Fatalf("%s=%q: %v", RootVar, root, err)
	}
	checkTempDir(t)
	return root
}

// rootProblem checks root against the home h by device and inode (so an
// alias such as /System/Volumes/Data/Users/... counts): root must lie
// strictly inside h.
func rootProblem(h, root string) error {
	if under(h, root) || isAtOrAbove(root, h) {
		return fmt.Errorf("it is the home directory or an ancestor of it: use a folder inside it, e.g. $HOME/sgt-e2e")
	}
	if !isAtOrAbove(h, root) {
		return fmt.Errorf("%s must be inside your home: the self-check uses a folder there to prove the real-home rules", RootVar)
	}
	return nil
}

// isAtOrAbove reports whether dir is p or one of p's ancestors, by device
// and inode (so an alias such as /System/Volumes/Data/Users/... counts).
func isAtOrAbove(dir, p string) bool {
	d, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for q := p; ; q = filepath.Dir(q) {
		if fi, err := os.Stat(q); err == nil && os.SameFile(d, fi) {
			return true
		}
		if q == filepath.Dir(q) {
			return false
		}
	}
}

// realHome is the user database's home directory, symlinks resolved.
func realHome(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) {
		t.Fatalf("user database home: %v", err)
	}
	h, err := filepath.EvalSymlinks(u.HomeDir)
	if err != nil {
		t.Fatalf("resolving the home directory: %v", err)
	}
	return h
}

// checkTempDir: the build directory and every test's temporary directory
// (t.TempDir) live under os.TempDir(), and the go command (buildAll's
// builds, the test binary) works in GOTMPDIR when set, in the environment or
// in the go env file; none of them may be the home, inside it or above it.
func checkTempDir(t *testing.T) {
	t.Helper()
	if err := tempDirProblem(realHome(t)); err != nil {
		t.Fatal(err)
	}
}

// tempDirProblem is checkTempDir's check against the home h.
func tempDirProblem(h string) error {
	dirs := map[string]string{"TMPDIR": os.TempDir()}
	if g := os.Getenv("GOTMPDIR"); g != "" {
		dirs["GOTMPDIR"] = g
	}
	out, err := exec.Command("go", "env", "GOTMPDIR").Output()
	if err != nil {
		return fmt.Errorf("go env GOTMPDIR: %v", err)
	}
	if g := strings.TrimSpace(string(out)); g != "" {
		dirs["GOTMPDIR (go env)"] = g
	}
	for name, d := range dirs {
		tmp, err := filepath.EvalSymlinks(d)
		if err != nil {
			return fmt.Errorf("the temporary directory %q (%s) cannot be resolved: %v", d, name, err)
		}
		if under(tmp, h) || under(h, tmp) || isAtOrAbove(h, tmp) || isAtOrAbove(tmp, h) {
			return fmt.Errorf("the temporary directory %q (%s) is inside or above the home directory: point %s elsewhere", tmp, name, strings.Fields(name)[0])
		}
	}
	return nil
}

// leftovers lists every entry of root that is not a temporary home of this
// process; it touches nothing.
func leftovers(root string) ([]string, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	homesMu.Lock()
	defer homesMu.Unlock()
	var out []string
	for _, e := range ents {
		p := filepath.Join(root, e.Name())
		if _, ours := homes[p]; !ours {
			out = append(out, p)
		}
	}
	return out, nil
}

// leftoverMessage is New's refusal text for root's leftovers ("" if none).
func leftoverMessage(root string) (string, error) {
	left, err := leftovers(root)
	if err != nil || len(left) == 0 {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s=%q is not empty:", RootVar, root)
	for _, p := range left {
		fmt.Fprintf(&b, "\n  leftover from an interrupted e2e run: %s \u2014 check and remove it yourself, then rerun", p)
	}
	return b.String(), nil
}

// checkLeftovers fails the test if root holds anything but this process's
// temporary homes: the developer checks and removes leftovers by hand.
func checkLeftovers(t *testing.T, root string) {
	t.Helper()
	msg, err := leftoverMessage(root)
	if err != nil {
		t.Fatalf("listing %s=%q: %v", RootVar, root, err)
	}
	if msg != "" {
		t.Fatal(msg)
	}
}

// marker names the file in each temporary home that records the creating
// process (for the developer; nothing reads it).
const marker = ".sgt-e2e-pid"

var runName = regexp.MustCompile(`^r[0-9a-f]{5}$`)

// fileID identifies a directory by device and inode.
type fileID struct{ dev, ino uint64 }

func lstatID(p string) (fileID, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return fileID{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fileID{}, fmt.Errorf("not a real directory")
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fileID{uint64(st.Dev), uint64(st.Ino)}, nil
}

// homeRec is a temporary home this process created.
type homeRec struct {
	root string
	id   fileID
}

var (
	homesMu sync.Mutex
	homes   = map[string]homeRec{}
	closing bool // set by removeHomes: no home is created after it
)

// checkCreated is the deletion guard: p's parent is exactly parent, its name
// passes name, and it is a real directory (not a symlink) with the device
// and inode recorded when it was created.
func checkCreated(p, parent string, name func(string) bool, want fileID) error {
	if filepath.Dir(p) != parent {
		return fmt.Errorf("not directly under %s", parent)
	}
	if !name(filepath.Base(p)) {
		return fmt.Errorf("unexpected name")
	}
	id, err := lstatID(p)
	if err != nil {
		return fmt.Errorf("cannot confirm it: %v", err)
	}
	if id != want {
		return fmt.Errorf("it was replaced (another device or inode)")
	}
	return nil
}

// createHome creates root/r<5 hex> (0700) with os.Mkdir and records it.
func createHome(root string) (string, error) {
	for i := 0; i < 20; i++ {
		b := make([]byte, 3)
		rand.Read(b)
		p := filepath.Join(root, "r"+hex.EncodeToString(b)[:5])
		// Held from Mkdir until the home is recorded: removeHomes (signals,
		// timeout) waits for it, so no created home goes unrecorded.
		homesMu.Lock()
		if closing {
			homesMu.Unlock()
			return "", errors.New("the run is ending: no new temporary home")
		}
		if err := os.Mkdir(p, 0o700); errors.Is(err, fs.ErrExist) {
			homesMu.Unlock()
			continue
		} else if err != nil {
			homesMu.Unlock()
			return "", err
		}
		id, err := lstatID(p)
		if err != nil {
			homesMu.Unlock()
			return "", fmt.Errorf("%s was created but cannot be confirmed (not removed: check it yourself): %v", p, err)
		}
		homes[p] = homeRec{root: root, id: id}
		homesMu.Unlock()
		return p, nil
	}
	return "", errors.New("no free temporary home name")
}

// removeHome removes p only if this process created it (createHome) and it
// still is that directory; otherwise it removes nothing and says why.
func removeHome(p string) error {
	homesMu.Lock()
	defer homesMu.Unlock()
	return removeHomeLocked(p)
}

// removeHomeLocked is removeHome with homesMu held. A path it refuses is
// dropped from this process's set, so the next New reports it as a
// leftover instead of skipping it.
func removeHomeLocked(p string) error {
	rec, ok := homes[p]
	if !ok {
		return fmt.Errorf("%s was not created by this process", p)
	}
	if err := checkCreated(p, rec.root, runName.MatchString, rec.id); err != nil {
		delete(homes, p)
		return fmt.Errorf("%s: %v", p, err)
	}
	err := os.RemoveAll(p)
	delete(homes, p) // removed, or reported by the next New as a leftover
	if err != nil {
		return fmt.Errorf("%s: %v", p, err)
	}
	return nil
}

// removeHomes removes every temporary home of this process (signals,
// timeout, end of the run) under the lock, after which no home is created;
// refusals are reported on stderr.
func removeHomes() {
	homesMu.Lock()
	defer homesMu.Unlock()
	closing = true
	for p := range homes {
		if err := removeHomeLocked(p); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: not removing a temporary home: %v\n", err)
		}
	}
}

// newHome creates the test's temporary home, removed when the test ends.
func newHome(t *testing.T, root string) string {
	t.Helper()
	p, err := createHome(root)
	if err != nil {
		t.Fatalf("creating the temporary home in %s: %v", RootVar, err)
	}
	t.Cleanup(func() {
		if err := removeHome(p); err != nil {
			t.Errorf("not removing the temporary home: %v", err)
		}
	})
	if len(filepath.Base(p)) > 6 {
		t.Fatalf("temporary home name %q is longer than 6 characters", filepath.Base(p))
	}
	if err := os.WriteFile(filepath.Join(p, marker), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------------------------------------------------------------------------
// Env.

// Env is one end-to-end environment: a temporary home, the binary at the
// helper path inside it with its hooks file, the fakes with their scripts,
// the fake GitHub, and a decoy home with canary files that every process
// gets as $HOME.
type Env struct {
	t       testing.TB
	Real    string // the user's home from the user database
	Home    string // the temporary home
	Paths   config.Paths
	Bin     string // Home/.local/bin/sandbox-gh-token
	Build   string // fakes, CA file, decoy home, TMPDIR
	Sbx     string
	Ghtkn   string
	Op      string
	KV      string // the file keychain store (testhooks "file:" keychain)
	CA      string
	Decoy   string
	GH      *testkit.FakeGitHub
	W       *World
	profile string
	pathDir string
	tmpDir  string
	faults  []string // the hooks file's fault points
	// pauseDir is the hooks file's pause_dir ("" none); clockOffset its
	// "clock_offset" override ("" none): see SetPause and SetClock.
	pauseDir, clockOffset string
	// stores are the keychain stores whose items hold secrets by design:
	// New's KV and the store of every copy Snapshot made, used or not
	// (AssertNoLeak skips their items).
	stores []string
	// bins are the copies of the binary (New's and UseCopy's).
	bins []string

	mu      sync.Mutex
	outputs []output // every run's stderr and terminal screen
	archive []output // fake call logs replaced by a new script
	decoy   map[string]decoyFile
}

type output struct {
	label string
	data  []byte
}

type decoyFile struct {
	content      []byte
	atime, mtime time.Time
}

// New builds an Env; everything it creates is removed when the test ends.
func New(t *testing.T) *Env {
	t.Helper()
	root := baseRoot(t)
	checkLeftovers(t, root)
	if err := buildAll(); err != nil {
		t.Fatal(err)
	}
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) {
		t.Fatalf("user database home: %v", err)
	}
	e := &Env{t: t, Real: filepath.Clean(u.HomeDir), Build: trackedTempDir(t)}
	e.Home = newHome(t, root)
	e.Paths = config.MacPaths(e.Home, Domain)
	if sock := filepath.Join(e.Paths.GhtknDir, "agent.sock"); len(sock) > maxSocket {
		t.Fatalf("the agent socket path %q is %d bytes, over %d: use a shorter %s", sock, len(sock), maxSocket, RootVar)
	}
	if len(Domain) > 7 {
		t.Fatal("test domains are at most 7 characters")
	}

	// The binary at the helper path (register checks it is the
	// running executable) and the fakes, each a copy owned by this Env.
	e.Bin = e.Paths.Binary
	e.bins = []string{e.Bin}
	mkdir(t, filepath.Dir(e.Bin))
	copyFile(t, built.cli, e.Bin, 0o755)
	e.Sbx = filepath.Join(e.Build, "fakesbx")
	e.Ghtkn = filepath.Join(e.Build, "fakeghtkn")
	e.Op = filepath.Join(e.Build, "fakeop")
	copyFile(t, built.sbx, e.Sbx, 0o755)
	copyFile(t, built.ghtkn, e.Ghtkn, 0o755)
	copyFile(t, built.op, e.Op, 0o755)
	// PATH holds only the fakes (the tool does no PATH lookup; this makes
	// sure nothing it starts could find a real one either).
	e.pathDir = filepath.Join(e.Build, "path")
	e.tmpDir = filepath.Join(e.Build, "tmp")
	mkdir(t, e.pathDir)
	mkdir(t, e.tmpDir)
	for n, p := range map[string]string{"sbx": e.Sbx, "ghtkn": e.Ghtkn, "op": e.Op} {
		if err := os.Symlink(p, filepath.Join(e.pathDir, n)); err != nil {
			t.Fatal(err)
		}
	}

	e.W = newWorld()
	e.GH = testkit.NewFakeGitHub(t)
	e.GH.SetHandler(e.W.ServeHTTP)
	e.CA = e.GH.WriteCA(t, e.Build)
	e.KV = filepath.Join(e.Home, ".e2e-keychain")
	e.stores = []string{e.KV}

	e.writeHooks()

	e.WriteConfig(ConfigYAML(Domain, userID, "{ example-org/alpha: pr, example-org/beta: pr, example-org/gamma: push }"))
	e.SetOp(map[string]OpResp{secretRef: {Stdout: testkit.CanaryClientSecret}, kcPassRef: {Stdout: testkit.CanaryKeychainPassword}})
	e.SetGhtkn(map[string][]Resp{})
	e.WriteSbx(SbxState{
		Sandboxes: []Sandbox{
			{Name: "sbx-test-1", ID: "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7", Status: "running", WorkDir: "/home/agent/workspace", EffWorkDir: "/home/agent/workspace"},
			{Name: "sbx-test-2", ID: "6f1a7b8c-9d0e-4fa0-81c2-e3f4a5b6c7d8", Status: "running", WorkDir: "/home/agent/workspace", EffWorkDir: "/home/agent/workspace"},
			{Name: "other-box", ID: "7a2b8c9d-0e1f-4ab1-92d3-f4a5b6c7d8e9", Status: "running", Host: []string{filepath.Join(e.Build, "project")}},
		},
		Global: []Secret{}, Scoped: map[string]map[string]string{},
	})
	e.makeDecoy()
	e.writeProfile(root)
	e.selfCheck(root)
	// Also after a failed or fatal step: the checks run before the home is
	// removed (cleanups run last-registered first).
	t.Cleanup(func() {
		e.AssertNoLeak()
		e.AssertDecoyUntouched()
		for _, f := range helperFindings(e.Helpers()) {
			t.Error(f)
		}
	})
	return e
}

func mkdir(t testing.TB, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t testing.TB, src, dst string, mode os.FileMode) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, mode); err != nil {
		t.Fatal(err)
	}
}

// overrides are the hooks file's overrides: every binary, GitHub and the
// keychain store sent to this run's fakes, the home to the temporary home
// (or, after UseCopy, the copy inside it), and the clock offset if one is
// set.
func (e *Env) overrides() map[string]string {
	o := map[string]string{"home": e.Paths.Home, "sbx": e.Sbx, "ghtkn": e.Ghtkn, "op": e.Op, "github_base": e.GH.URL(), "github_ca": e.CA, "keychain": "file:" + e.KV}
	if e.clockOffset != "" {
		o["clock_offset"] = e.clockOffset
	}
	return o
}

// writeHooks writes the binary's hooks file: the overrides, e.faults and
// e.pauseDir.
func (e *Env) writeHooks() {
	e.t.Helper()
	h := map[string]any{"overrides": e.overrides()}
	if len(e.faults) > 0 {
		h["faults"] = e.faults
	}
	if e.pauseDir != "" {
		h["pause_dir"] = e.pauseDir
	}
	b, _ := json.Marshal(h)
	if err := os.WriteFile(e.Bin+".testhooks.json", b, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// SetFaults sets the hooks file's fault points (crash with exit 137 there);
// none clears them.
func (e *Env) SetFaults(points ...string) {
	e.faults = points
	e.writeHooks()
}

// ConfigYAML is a user-kind domain configuration with a keychain password
// reference (so the keychain password canary passes through op).
func ConfigYAML(domain string, uid int64, allow string) string {
	return fmt.Sprintf(`domain: %s
roles: [interactive]
secret_source:
  type: 1password
  account: %s
keychain_password_ref: %s
accounts:
  - login: example-org
    id: %d
    interactive:
      ghtkn_app: %s
      client_id: %s
      client_secret_ref: %s
      installation_id: %d
      user_id: %d
      allow: %s
`, domain, account, kcPassRef, accountID, appName, clientID, secretRef, instID, uid, allow)
}

// WriteConfig writes Domain's configuration file (0600, directories 0700).
func (e *Env) WriteConfig(content string) { e.WriteConfigFor(Domain, content) }

// WriteConfigFor writes domain's configuration file in the home the binary
// uses (the temporary home, or the copy UseCopy switched to).
func (e *Env) WriteConfigFor(domain, content string) {
	e.t.Helper()
	if len(domain) > 7 {
		e.t.Fatal("test domains are at most 7 characters")
	}
	p := config.MacPaths(e.Paths.Home, domain).Config
	mkdir(e.t, filepath.Dir(p))
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Guard: sandbox-exec profile and hooks file.

// writeProfile writes the sandbox-exec profile every run goes through (the
// tool, the fakes and the helper fakesbx starts inherit it). Every refusal
// kills the process that attempted it (SIGKILL), so a refused access can
// never pass unnoticed as an ordinary error:
//   - executing anything but what is in the temporary home (this run's
//     binary), this run's fakes, and /bin/sleep, /usr/bin/true and /bin/ls
//     (for the fakes and the self-check), so no real sbx, op, ghtkn or gh
//     can run, wherever it is installed;
//   - a TCP or UDP connection other than to this machine (the fake GitHub);
//   - a unix-socket connection under the real home outside the temporary
//     home (other unix sockets, such as the system's, stay allowed);
//   - reading (also metadata), writing or executing anything of the real
//     home outside the temporary home; only the metadata of the real home
//     itself and of the directories down to $SGT_E2E_ROOT stays readable,
//     for path resolution and the S-6 ancestor checks, and the file
//     ~/.CFUserTextEncoding, which CoreFoundation reads at process start.
func (e *Env) writeProfile(root string) {
	var execs []string
	for _, p := range []string{e.Bin, e.Sbx, e.Ghtkn, e.Op, "/bin/sleep", "/usr/bin/true", "/bin/ls"} {
		// The kernel matches the resolved path (/var is /private/var).
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			e.t.Fatal(err)
		}
		execs = append(execs, r)
	}
	text, err := profileText(e.Real, e.Home, root, execs)
	if err != nil {
		e.t.Fatal(err)
	}
	e.profile = filepath.Join(e.Build, "e2e.sb")
	if err := os.WriteFile(e.profile, []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// quote is a path as a profile string; a quote or backslash is refused.
func quote(s string) (string, error) {
	if strings.ContainsAny(s, "\"\\") {
		return "", fmt.Errorf("path %q cannot go into the sandbox profile", s)
	}
	return `"` + s + `"`, nil
}

// profileText is writeProfile's profile: real is the real home, home the
// temporary home, root $SGT_E2E_ROOT, execs the resolved executables allowed
// besides the temporary home's.
func profileText(real, home, root string, execs []string) (string, error) {
	var b strings.Builder
	var bad error
	q := func(s string) string {
		r, err := quote(s)
		if err != nil && bad == nil {
			bad = err
		}
		return r
	}
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(deny network-outbound (with send-signal SIGKILL))\n")
	b.WriteString(`(allow network-outbound (remote ip "localhost:*"))` + "\n")
	b.WriteString("(allow network-outbound (remote unix-socket))\n")
	// Except a unix socket under the real home outside the temporary home
	// (the ghtkn agent's socket lives in the temporary home). The kernel
	// matches the socket's resolved path, so an alias such as
	// /System/Volumes/Data/Users/... is refused as well.
	fmt.Fprintf(&b, "(deny network-outbound (require-all (subpath %s) (require-not (subpath %s))) (with send-signal SIGKILL))\n", q(real), q(home))
	// Inside the temporary home anything may be executed (only this run's
	// binary is there; the process also makes exec checks on its state
	// directories there, which are not real binaries).
	b.WriteString("(deny process-exec (with send-signal SIGKILL))\n(allow process-exec (subpath " + q(home) + ")")
	for _, r := range execs {
		b.WriteString(" (literal " + q(r) + ")")
	}
	b.WriteString(")\n")
	// One exception: CoreFoundation (loaded with the Security framework)
	// reads ~/.CFUserTextEncoding when a process starts; reading it is
	// allowed, nothing else of the real home.
	fmt.Fprintf(&b, "(deny file-write* process-exec (require-all (subpath %s) (require-not (subpath %s))) (with send-signal SIGKILL))\n", q(real), q(home))
	fmt.Fprintf(&b, "(deny file-read* (require-all (subpath %s) (require-not (subpath %s)) (require-not (literal %s))) (with send-signal SIGKILL))\n", q(real), q(home), q(filepath.Join(real, ".CFUserTextEncoding")))
	// The metadata of the folders from root up to the real home, for path
	// resolution and the S-6 ancestor checks. Emitted only with filters: a
	// bare rule would allow every path's metadata (profileText also accepts a
	// root outside the real home, for its unit test; baseRoot refuses one).
	var meta []string
	for p := root; under(p, real); p = filepath.Dir(p) {
		meta = append(meta, "(literal "+q(p)+")")
		if p == real {
			break
		}
	}
	if len(meta) > 0 {
		b.WriteString("(allow file-read-metadata file-read-xattr " + strings.Join(meta, " ") + ")\n")
	}
	return b.String(), bad
}

func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

// probeVar makes the test binary a probe (TestMain): "tcp:<host:port>" or
// "unix:<path>" connects, "write:<path>" opens an existing file for writing
// (no create, no truncate, nothing written, so nothing changes even where
// it is allowed). Exit 0 if it worked, 3 for ENOENT, 4 for another error.
const probeVar = "SGT_E2E_PROBE"

func runProbe(spec string) int {
	kind, arg, _ := strings.Cut(spec, ":")
	var err error
	switch kind {
	case "tcp", "unix":
		var c net.Conn
		if c, err = net.DialTimeout(kind, arg, 3*time.Second); err == nil {
			c.Close()
		}
	case "write":
		var f *os.File
		if f, err = os.OpenFile(arg, os.O_WRONLY, 0); err == nil {
			f.Close()
		}
	default:
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, fs.ErrNotExist):
		return 3
	}
	return 4
}

// selfCheck proves the profile is in force (nothing outside this run's own
// directories is changed): an allowed executable runs, any other is killed;
// reading the real home is killed; a connection to another machine is
// killed; and, through a second folder this process creates in the base
// folder (outside the temporary home, so the profile treats it as the real
// home; removed by removeHome), a write and a unix-socket connect there are
// killed while both work inside the temporary home.
//
// The connects and the write are made by this test binary as a probe, under
// the profile plus one allowance: executing the probe itself. A unix-socket
// connect needs a live socket: the kernel resolves the path before the
// profile is asked, so a missing path fails with ENOENT and proves nothing.
func (e *Env) selfCheck(root string) {
	e.t.Helper()
	run := func(args ...string) error {
		return exec.Command("/usr/bin/sandbox-exec", append([]string{"-f", e.profile}, args...)...).Run()
	}
	if err := run("/usr/bin/true"); err != nil {
		e.t.Fatalf("sandbox-exec cannot apply the e2e profile: %v", err)
	}
	if err := run("/bin/echo"); !killed(err) {
		e.t.Fatalf("guard: the profile does not kill an unlisted executable (%v)", err)
	}
	if err := run("/bin/ls", e.Real); !killed(err) {
		e.t.Fatalf("guard: the profile does not kill a read of the real home (%v)", err)
	}

	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		e.t.Fatalf("guard: locating the test binary: %v", err)
	}
	pb, err := os.ReadFile(e.profile)
	if err != nil {
		e.t.Fatal(err)
	}
	sq, err := quote(self)
	if err != nil {
		e.t.Fatal(err)
	}
	probeProfile := filepath.Join(e.Build, "probe.sb")
	if err := os.WriteFile(probeProfile, append(pb, "(allow process-exec (literal "+sq+"))\n"...), 0o600); err != nil {
		e.t.Fatal(err)
	}
	probe := func(spec string) error {
		cmd := exec.Command("/usr/bin/sandbox-exec", "-f", probeProfile, self)
		cmd.Env = append(e.env(), probeVar+"="+spec)
		cmd.Dir = e.tmpDir
		return cmd.Run()
	}
	mustWork := func(what, spec string) {
		if err := probe(spec); err != nil {
			e.t.Fatalf("guard: %s does not work under the profile (%v)", what, err)
		}
	}
	mustKill := func(what, spec string) {
		if err := probe(spec); !killed(err) {
			e.t.Fatalf("guard: the profile does not kill %s (%v)", what, err)
		}
	}

	mustWork("a connection to the fake GitHub", "tcp:"+strings.TrimPrefix(e.GH.URL(), "https://"))
	mustKill("a connection to another machine", "tcp:192.0.2.1:9") // TEST-NET-1, never routed

	inside := filepath.Join(e.Home, ".probe-w")
	if err := os.WriteFile(inside, nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
	mustWork("a write in the temporary home", "write:"+inside)
	os.Remove(inside)
	l, err := net.Listen("unix", filepath.Join(e.Home, ".probe.sock"))
	if err != nil {
		e.t.Fatal(err)
	}
	mustWork("a unix-socket connect in the temporary home", "unix:"+l.Addr().String())
	l.Close() // removes the socket file

	out, err := createHome(root)
	if err != nil {
		e.t.Fatalf("guard: creating the probe folder in %s: %v", RootVar, err)
	}
	defer func() {
		if err := removeHome(out); err != nil {
			e.t.Errorf("not removing the probe folder: %v", err)
		}
	}()
	w := filepath.Join(out, "w")
	if err := os.WriteFile(w, nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
	mustKill("a write under the real home", "write:"+w)
	l, err = net.Listen("unix", filepath.Join(out, "s.sock"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer l.Close()
	mustKill("a unix-socket connect under the real home", "unix:"+l.Addr().String())
	if alias := "/System/Volumes/Data" + l.Addr().String(); exists(e.t, alias) {
		mustKill("a unix-socket connect under the real home through its alias", "unix:"+alias)
	}
}

// helperFindings judges fakesbx's helper runs (its call log): a run ended by
// SIGKILL was killed by the sandbox profile (a refused access: a real
// binary, the network or the real home); another signal, or a helper that
// could not be started, is reported as what it is.
func helperFindings(hs []testkit.Call) []string {
	var out []string
	for _, h := range hs {
		switch {
		case h.Exit == nil:
			out = append(out, "a helper run by fakesbx has no exit status in its log")
		case *h.Exit == -1 && h.Signal == int(syscall.SIGKILL):
			out = append(out, "a helper run by fakesbx was killed: the sandbox profile refused an access (a real binary, the network or the real home)")
		case *h.Exit == -1:
			out = append(out, fmt.Sprintf("a helper run by fakesbx was ended by signal %d", h.Signal))
		case *h.Exit == -2:
			out = append(out, "fakesbx could not start a helper (a blank command or an unrunnable path), it was not killed by the profile")
		}
	}
	return out
}

// killed reports whether err is a process ended by SIGKILL (the profile's
// answer to a refused access).
func killed(err error) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}

func sha(t testing.TB, p string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return sha256.Sum256(b)
}

// guard fails the test unless the hooks file sends every binary and GitHub
// to this run's fakes (identical, byte for byte, to the fakes built from
// this repository) and the home to the temporary home.
func (e *Env) guard() {
	e.t.Helper()
	b, err := os.ReadFile(e.Bin + ".testhooks.json")
	if err != nil {
		e.t.Fatalf("guard: no hooks file: %v", err)
	}
	var h struct {
		Overrides map[string]string `json:"overrides"`
		Faults    []string          `json:"faults"`
		PauseDir  string            `json:"pause_dir"`
	}
	if json.Unmarshal(b, &h) != nil {
		e.t.Fatal("guard: unreadable hooks file")
	}
	if strings.Join(h.Faults, "\n") != strings.Join(e.faults, "\n") {
		e.t.Fatalf("guard: hooks faults %q, want %q", h.Faults, e.faults)
	}
	if h.PauseDir != e.pauseDir || (e.pauseDir != "" && !under(e.pauseDir, e.Home)) {
		e.t.Fatalf("guard: hooks pause_dir %q, want %q inside the temporary home", h.PauseDir, e.pauseDir)
	}
	if !under(e.Paths.Home, e.Home) || !under(e.KV, e.Home) || !under(e.Bin, e.Home) {
		e.t.Fatal("guard: the home, the keychain store or the binary is outside the temporary home")
	}
	want := e.overrides()
	if len(h.Overrides) != len(want) {
		e.t.Fatalf("guard: hooks overrides %d, want %d", len(h.Overrides), len(want))
	}
	for k, v := range want {
		if h.Overrides[k] != v {
			e.t.Fatalf("guard: hooks override %q is %q, want %q", k, h.Overrides[k], v)
		}
	}
	if !strings.HasPrefix(e.GH.URL(), "https://127.0.0.1:") {
		e.t.Fatalf("guard: the fake GitHub is not local: %s", e.GH.URL())
	}
	for p, src := range map[string]string{e.Sbx: built.sbx, e.Ghtkn: built.ghtkn, e.Op: built.op, e.Bin: built.cli} {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			e.t.Fatalf("guard: %s is not a regular file", p)
		}
		if sha(e.t, p) != sha(e.t, src) {
			e.t.Fatalf("guard: %s is not the binary built for this run", p)
		}
	}
}

// ---------------------------------------------------------------------------
// Running the binary.

func (e *Env) env() []string {
	return []string{"HOME=" + e.Decoy, "PATH=" + e.pathDir, "TMPDIR=" + e.tmpDir + "/"}
}

func (e *Env) command(ctx context.Context, args []string) *exec.Cmd {
	e.guard()
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", append([]string{"-f", e.profile, e.Bin}, args...)...)
	cmd.Env = e.env()
	cmd.Dir = e.tmpDir
	return cmd
}

func (e *Env) record(label string, data []byte) {
	e.mu.Lock()
	e.outputs = append(e.outputs, output{label, append([]byte(nil), data...)})
	e.mu.Unlock()
}

func exitCode(t testing.TB, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	if killed(err) {
		t.Fatal("the process was killed: the sandbox profile refused an access (a real binary, the network or the real home)")
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	t.Fatalf("run: %v", err)
	return -1
}

// Run runs the binary with args (stdin empty, stdout and stderr pipes).
func (e *Env) Run(args ...string) (stdout, stderr []byte, code int) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := e.command(ctx, args)
	var o, er bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &er
	err := cmd.Run()
	e.record(strings.Join(args, " ")+" (stderr)", er.Bytes())
	e.recordStdout(args, -1, o.Bytes()) // kept before the exit code is judged
	code = exitCode(e.t, err)
	if code == 0 && len(args) > 0 && args[0] == "token" {
		e.dropLast() // a successful token's stdout is the token (S-1)
	}
	return o.Bytes(), er.Bytes(), code
}

// dropLast forgets the last recorded output.
func (e *Env) dropLast() {
	e.mu.Lock()
	e.outputs = e.outputs[:len(e.outputs)-1]
	e.mu.Unlock()
}

// recordStdout keeps a run's stdout for AssertNoLeak, except the token a
// successful `token` prints (its one authorized path, S-1): that one must be
// exactly a child token, which the caller checks.
func (e *Env) recordStdout(args []string, code int, out []byte) {
	if len(args) > 0 && args[0] == "token" && code == 0 {
		return
	}
	e.record(strings.Join(args, " ")+" (stdout)", out)
}

// RunStdoutTerm runs the binary with a pseudo-terminal as stdout.
func (e *Env) RunStdoutTerm(args ...string) (stderr, screen []byte, code int) {
	e.t.Helper()
	m, s := openPTY(e.t)
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := e.command(ctx, args)
	var er bytes.Buffer
	cmd.Stdout, cmd.Stderr = s, &er
	scr := &syncBuf{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			scr.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	s.Close()
	err := cmd.Wait()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	e.record(strings.Join(args, " ")+" (stderr)", er.Bytes())
	e.record(strings.Join(args, " ")+" (terminal stdout)", scr.Bytes())
	code = exitCode(e.t, err)
	return er.Bytes(), scr.Bytes(), code
}

// RunSbx runs fakesbx under the same profile and environment, for its
// `credential` verb: the sbx daemon fetching a sandbox's stored secret runs
// the helper with an empty environment.
func (e *Env) RunSbx(args ...string) (stdout, stderr []byte, code int) {
	e.t.Helper()
	e.guard()
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", append([]string{"-f", e.profile, e.Sbx}, args...)...)
	cmd.Env = e.env()
	cmd.Dir = e.tmpDir
	var o, er bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &er
	err := cmd.Run()
	// fakesbx's own stderr is the fake's (its scripted noise), not the
	// tool's; the helper's stderr is in fakesbx's call log. Its stdout never
	// carries the helper's output.
	e.record("fakesbx "+strings.Join(args, " ")+" (stdout)", o.Bytes())
	code = exitCode(e.t, err)
	return o.Bytes(), er.Bytes(), code
}

// Answer types Text and a newline once Prompt appears on the terminal.
type Answer struct{ Prompt, Text string }

// RunTerm runs the binary with a pseudo-terminal as stdin (unlock and auth
// prompt there); stdout and stderr stay pipes. It returns the screen too.
func (e *Env) RunTerm(answers []Answer, args ...string) (stdout, stderr, screen []byte, code int) {
	e.t.Helper()
	m, s := openPTY(e.t)
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := e.command(ctx, args)
	var o, er bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, &o, &er
	scr := &syncBuf{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			scr.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	go func() {
		next := 0
		for _, a := range answers {
			for {
				if ctx.Err() != nil {
					return
				}
				if i := strings.Index(scr.String()[next:], a.Prompt); i >= 0 {
					next += i + len(a.Prompt)
					m.WriteString(a.Text + "\n")
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	s.Close()
	err := cmd.Wait()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	e.record(strings.Join(args, " ")+" (stderr)", er.Bytes())
	e.recordStdout(args, -1, o.Bytes())
	e.record(strings.Join(args, " ")+" (terminal)", scr.Bytes())
	code = exitCode(e.t, err)
	return o.Bytes(), er.Bytes(), scr.Bytes(), code
}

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

func (s *syncBuf) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

// darwin pseudo-terminal ioctls (sys/ttycom.h).
const (
	tiocPtyGrant = 0x20007454
	tiocPtyUnlk  = 0x20007452
	tiocPtyGName = 0x40807453
)

func ioctl(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func openPTY(t testing.TB) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ioctl(m.Fd(), tiocPtyGrant, nil); err != nil {
		t.Fatal(err)
	}
	if err := ioctl(m.Fd(), tiocPtyUnlk, nil); err != nil {
		t.Fatal(err)
	}
	var name [128]byte
	if err := ioctl(m.Fd(), tiocPtyGName, unsafe.Pointer(&name[0])); err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(strings.TrimRight(string(name[:]), "\x00"), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

// ---------------------------------------------------------------------------
// Fake scripts.

// Step and Resp are fakeghtkn's script entries.
type Step struct {
	Stdout   *string `json:"stdout,omitempty"`
	Stderr   *string `json:"stderr,omitempty"`
	ReadLine bool    `json:"read_line,omitempty"`
}

type Resp struct {
	Steps []Step `json:"steps,omitempty"`
	Exit  int    `json:"exit,omitempty"`
}

// OpResp is fakeop's answer for one reference.
type OpResp struct {
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit,omitempty"`
}

func Out(s string) Step { return Step{Stdout: &s} }
func Err(s string) Step { return Step{Stderr: &s} }

// archiveCalls keeps a fake's call log for AssertNoLeak and starts a new one
// (fakeghtkn counts calls per key from it).
func (e *Env) archiveCalls(bin string) {
	if (bin != e.Sbx && bin != e.Ghtkn && bin != e.Op) || filepath.Dir(bin) != e.Build {
		e.t.Fatalf("archiveCalls: %s is not one of this run's fakes", bin)
	}
	if b := testkit.CallsRaw(e.t, bin); len(b) > 0 {
		e.mu.Lock()
		e.archive = append(e.archive, output{filepath.Base(bin) + " calls", b})
		e.mu.Unlock()
	}
	os.Remove(bin + ".calls.jsonl")
}

// SetGhtkn replaces fakeghtkn's script and restarts its call counts.
func (e *Env) SetGhtkn(r map[string][]Resp) {
	e.archiveCalls(e.Ghtkn)
	testkit.WriteScript(e.t, e.Ghtkn, map[string]any{"responses": r})
}

// SetOp replaces fakeop's script.
func (e *Env) SetOp(r map[string]OpResp) {
	testkit.WriteScript(e.t, e.Op, map[string]any{"responses": r})
}

// GhtknCalls are fakeghtkn's calls since its last script.
func (e *Env) GhtknCalls() []testkit.Call { return testkit.Calls(e.t, e.Ghtkn) }

// CallCount is the number of calls with key in a fake's current call log.
func (e *Env) CallCount(bin, key string) int {
	n := 0
	for _, c := range testkit.Calls(e.t, bin) {
		if c.Key == key {
			n++
		}
	}
	return n
}

// SbxCalls are all of fakesbx's calls.
func (e *Env) SbxCalls() []testkit.Call { return testkit.Calls(e.t, e.Sbx) }

// Sandbox, Secret, Fail and SbxState mirror fakesbx's state file.
type Sandbox struct {
	Name       string   `json:"name"`
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	Agent      string   `json:"agent"`
	Host       []string `json:"host_mounts"`
	Runtime    []string `json:"runtime_mounts"`
	WorkDir    string   `json:"working_dir"`
	EffWorkDir string   `json:"effective_working_dir"`
}

type Secret struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Fail struct {
	Key    string `json:"key"`
	Nth    int    `json:"nth"`
	Exit   int    `json:"exit"`
	Stderr string `json:"stderr"`
}

type SbxState struct {
	Sandboxes []Sandbox                    `json:"sandboxes"`
	Global    []Secret                     `json:"global"`
	Scoped    map[string]map[string]string `json:"scoped"`
	Fail      []Fail                       `json:"fail"`
	Stdout    map[string]string            `json:"stdout"`
	Recreate  []Recreate                   `json:"recreate,omitempty"`
	Counts    map[string]int               `json:"counts"`
	Noise     string                       `json:"noise,omitempty"`
}

// Recreate gives sandbox a new sbx ID (status running, its scoped secrets
// gone) before the nth call of key is handled (fakesbx).
type Recreate struct {
	Key     string `json:"key"`
	Nth     int    `json:"nth"`
	Sandbox string `json:"sandbox"`
}

func (e *Env) WriteSbx(s SbxState) { testkit.WriteScript(e.t, e.Sbx, s) }

func (e *Env) ReadSbx() SbxState {
	e.t.Helper()
	var s SbxState
	b, err := os.ReadFile(e.Sbx + ".script.json")
	if err != nil || json.Unmarshal(b, &s) != nil {
		e.t.Fatalf("fakesbx state: %v", err)
	}
	return s
}

// UpdateSbx changes fakesbx's state in place.
func (e *Env) UpdateSbx(f func(*SbxState)) {
	s := e.ReadSbx()
	f(&s)
	e.WriteSbx(s)
}

// Helpers returns fakesbx's runs of stored commands (key "helper").
func (e *Env) Helpers() []testkit.Call {
	var out []testkit.Call
	for _, c := range e.SbxCalls() {
		if c.Key == "helper" {
			out = append(out, c)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// ghtkn 0.4.3 lines (docs/ghtkn-0.4.3-messages.md).

func Inf(msg string, attrs ...string) string {
	return "Nov 21 10:00:00.000 INF " + msg + " program=ghtkn version=0.4.3" + strings.Join(append([]string{""}, attrs...), " ") + "\n"
}

var (
	StNotRunning = Inf("ghtkn agent is not running")
	StLocked     = Inf("ghtkn agent is running but locked", "agent_version=0.4.3", "protocol_version=1", "socket=/x/agent.sock")
	StUnlocked   = Inf("ghtkn agent is running and unlocked", "agent_version=0.4.3", "protocol_version=1", "cached_tokens=0", "refresh_token_enabled=true", "socket=/x/agent.sock")
)

// Status is one `agent status` answer per line, in order (the last repeats).
func Status(lines ...string) []Resp {
	var rs []Resp
	for _, l := range lines {
		rs = append(rs, Resp{Steps: []Step{Err(l)}})
	}
	return rs
}

// Parent is a `ghtkn get` answer with parent token p.
func Parent(p string) []Resp { return []Resp{{Steps: []Step{Out(p + "\n")}}} }

// ---------------------------------------------------------------------------
// Decoy home: canary files outside the temporary home.

// makeDecoy builds a home outside the temporary home that every process gets
// as $HOME: the domain's configuration (a valid one with another user ID),
// keychain store, log, ghtkn configuration and binaries, each with an access
// time a year older than its modification time. Reading a file's content
// moves its access time (proven here for every decoy file: read once by this
// process, outside the profile, then reset), so a process that read one
// through $HOME is caught by AssertDecoyUntouched, as is a write, a removal
// or a new file. Opening without reading, a stat or a directory listing
// leaves no trace and is not detected.
func (e *Env) makeDecoy() {
	e.Decoy = filepath.Join(e.Build, "decoy-home")
	dp := config.MacPaths(e.Decoy, Domain)
	files := map[string]string{
		dp.Config:                                ConfigYAML(Domain, 1, "{ example-org/decoy: pr }"),
		dp.Keychain:                              "decoy keychain\n",
		dp.Log:                                   "decoy log\n",
		filepath.Join(dp.GhtknDir, "ghtkn.yaml"): "decoy ghtkn configuration\n",
		dp.Ghtkn:                                 "#!/bin/sh\nexit 97\n",
		dp.Binary:                                "#!/bin/sh\nexit 97\n",
		filepath.Join(dp.Bindings, "decoy.json"): "{}\n",
	}
	// APFS moves the access time on a read only while it is older than
	// the modification time, so atime is set a year before mtime.
	at := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	mt := at.AddDate(1, 0, 0)
	e.decoy = map[string]decoyFile{}
	for p, c := range files {
		mkdir(e.t, filepath.Dir(p))
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			e.t.Fatal(err)
		}
		set := func() {
			if err := os.Chtimes(p, at, mt); err != nil {
				e.t.Fatal(err)
			}
		}
		set()
		// Liveness: a read (here by this process, outside the profile)
		// must move the access time, or the check below proves nothing.
		if _, err := os.ReadFile(p); err != nil {
			e.t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			e.t.Fatal(err)
		}
		if !atime(fi).After(at) {
			e.t.Fatalf("decoy home: reading %s did not move its access time: the decoy check would prove nothing on this file system", p)
		}
		set()
		e.decoy[p] = decoyFile{[]byte(c), at, mt}
	}
}

func atime(fi os.FileInfo) time.Time {
	st := fi.Sys().(*syscall.Stat_t)
	return time.Unix(st.Atimespec.Sec, st.Atimespec.Nsec)
}

// AssertDecoyUntouched fails if any decoy file was read, written or removed,
// or a file was added to the decoy home.
func (e *Env) AssertDecoyUntouched() {
	e.t.Helper()
	n := 0
	filepath.WalkDir(e.Decoy, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			e.t.Errorf("decoy home: cannot walk %s: %v", p, err)
			return nil
		}
		if !d.IsDir() {
			n++
			if _, ok := e.decoy[p]; !ok {
				e.t.Errorf("decoy home: %s was created", Redact([]byte(p)))
			}
		}
		return nil
	})
	if n != len(e.decoy) {
		e.t.Errorf("decoy home: %d files, want %d", n, len(e.decoy))
	}
	for p, want := range e.decoy {
		fi, err := os.Stat(p)
		if err != nil {
			e.t.Errorf("decoy home: %s: %v", p, err)
			continue
		}
		if !atime(fi).Equal(want.atime) || !fi.ModTime().Equal(want.mtime) {
			e.t.Errorf("decoy home: %s was opened (atime %v, mtime %v)", p, atime(fi), fi.ModTime())
		}
	}
}

// ---------------------------------------------------------------------------
// Leak assertion.

// needles are the canaries as they could leak: verbatim, base64 (standard
// and URL alphabets, with and without padding) and as the Basic
// Authorization value of the client ID and secret.
func needles() []string {
	var out []string
	add := func(v string) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			out = append(out, enc.EncodeToString([]byte(v)))
		}
	}
	for _, c := range testkit.AllCanaries() {
		out = append(out, c)
		add(c)
	}
	add(clientID + ":" + testkit.CanaryClientSecret)
	return out
}

// Redact replaces every needle in b, for the test's own messages.
func Redact(b []byte) string {
	s := string(b)
	for _, n := range needles() {
		s = strings.ReplaceAll(s, n, "<canary>")
	}
	return s
}

func (e *Env) leak(label string, data []byte) {
	e.t.Helper()
	for _, n := range needles() {
		if bytes.Contains(data, []byte(n)) {
			e.t.Errorf("%s: a canary leaked (%d bytes checked)", label, len(data))
			return
		}
	}
}

// AssertNoLeak checks every canary (also encoded) against every place a
// diagnostic or non-secret state lands: each run's stdout (except a
// successful token's), stderr and terminal screen; the helper's runs by
// fakesbx (stderr and the files it left in its working directory, from
// fakesbx's call log); every file of the temporary home except the keychain
// store's items (log, records, ghtkn directory, locks, configuration, hooks
// file, the store's call log) and every path name; the working directory of
// the runs, failing on any walk error; fakesbx's state as raw bytes, every
// field but its scripted inputs (fail, stdout and noise hold canaries on
// purpose) and the fakes' call logs (stdin is never
// logged). New registers it as a cleanup, so it also runs after a failure.
func (e *Env) AssertNoLeak() {
	e.t.Helper()
	e.mu.Lock()
	outs := append(append([]output(nil), e.outputs...), e.archive...)
	e.mu.Unlock()
	for _, o := range outs {
		e.leak(o.label, o.data)
	}
	var names []string
	for _, dir := range []string{e.Home, e.tmpDir} {
		// Every walk error fails the check (no run is active at this point,
		// so nothing vanishes under the walk; a directory it cannot read
		// would otherwise go unchecked).
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				e.t.Errorf("leak check: cannot walk %s: %s", Redact([]byte(p)), Redact([]byte(err.Error())))
				return nil
			}
			names = append(names, p)
			if e.storeItem(p) {
				return nil // the store's items hold secrets by design
			}
			if d.Type().IsRegular() && p != e.Bin && !slices.Contains(e.bins, p) {
				b, err := os.ReadFile(p)
				if err != nil {
					e.t.Errorf("reading %s: %s", Redact([]byte(p)), Redact([]byte(err.Error())))
				}
				e.leak("file "+Redact([]byte(p)), b)
			}
			return nil
		})
	}
	e.leak("path names", []byte(strings.Join(names, "\n")))
	// fakesbx's state as raw bytes, every field (also one the typed mirror
	// SbxState does not know) except the scripted inputs fail, stdout and
	// noise, which hold canaries on purpose.
	raw, err := os.ReadFile(e.Sbx + ".script.json")
	if err != nil {
		e.t.Errorf("leak check: fakesbx state unreadable: %v", err)
	}
	e.leakSbxState("fakesbx state", raw)
	for _, bin := range []string{e.Sbx, e.Ghtkn, e.Op} {
		e.leak(filepath.Base(bin)+" calls", testkit.CallsRaw(e.t, bin))
	}
}

// leakSbxState checks fakesbx's state raw as raw bytes, every field (also
// one the typed mirror SbxState does not know) except the scripted inputs
// fail, stdout and noise, which hold canaries on purpose.
func (e *Env) leakSbxState(label string, raw []byte) {
	e.t.Helper()
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		e.t.Errorf("leak check: %s unreadable", label)
	}
	for k, v := range top {
		if k != "fail" && k != "stdout" && k != "noise" {
			e.leak(label+": "+k, v)
		}
	}
}

// storeItem reports whether p is an item of KV or of one of e.stores (a
// path under the store other than the store itself and its call log).
func (e *Env) storeItem(p string) bool {
	for _, s := range append([]string{e.KV}, e.stores...) {
		if under(p, s) && p != s && p != filepath.Join(s, kv.CallLog) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// The fake GitHub's world.

type repo struct {
	ID      int64
	Name    string
	Private bool
}

type child struct {
	repos   map[int64]bool
	revoked bool
}

// World is GitHub as the fake answers it. Faults are zero when healthy.
type World struct {
	mu       sync.Mutex
	Noise    bool // every answer carries every canary in headers and body
	UserID   int64
	Repos    []repo
	Inst     []int64 // repository IDs in the App's installation
	parents  map[string]bool
	next     int
	children map[string]*child

	UserStatus      int               // GET /user with a parent
	MintStatus      int               // POST .../token/scoped
	MintMessage     string            // its error message
	MintBadExpiry   bool              // a token with an unusable expires_at
	ExtraChildRepo  int64             // the child's private listing adds this repository
	ChildListStatus int               // GET /user/repos with a child
	InstStatus      int               // GET /user/installations/{id}/repositories
	RepoStatus      map[string]int    // GET /repos/{name} with a parent
	RepoSeq         map[string][]int  // GET /repos/{name} with a parent: the nth answers RepoSeq[name][n-1] (0: as usual, then RepoStatus)
	RevokeStatus    int               // DELETE .../token
	RevokeSeq       []int             // the nth DELETE answers RevokeSeq[n-1] (0: as usual)
	OnRevoke        func(n int)       // called with n before the nth DELETE is answered
	Renamed         map[string]string // GET /repos/{name}: full_name answered for name (lowercase)
	MintTTL         time.Duration     // a child's lifetime (0: 8 hours)
	ChildUserStatus int               // GET /user with a child
	MintPerms       map[string]string // the scoped mint answers these permissions (nil: the requested ones plus metadata: read)
	Mints           int
	Revoked         []string
	deletes         int
	repoHits        map[string]int // parent GET /repos/{name} requests so far, by lowercase name
}

func newWorld() *World {
	w := &World{UserID: userID, parents: map[string]bool{}, children: map[string]*child{}, next: 1, RepoStatus: map[string]int{}, RepoSeq: map[string][]int{}, repoHits: map[string]int{}}
	for i := 0; i < 30; i++ {
		w.parents[testkit.CanaryParentN(i)] = true
	}
	w.Repos = []repo{{1, "example-org/alpha", true}, {2, "example-org/beta", true}, {3, "example-org/gamma", true}, {4, "example-org/public-x", false}}
	w.Inst = []int64{1, 2, 3}
	return w
}

// Do changes the world under its lock.
func (w *World) Do(f func(w *World)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(w)
}

// Heal resets every fault.
func (w *World) Heal() {
	w.Do(func(w *World) {
		w.UserStatus, w.MintStatus, w.MintMessage, w.MintBadExpiry = 0, 0, "", false
		w.ExtraChildRepo, w.ChildListStatus, w.InstStatus, w.RevokeStatus, w.ChildUserStatus = 0, 0, 0, 0, 0
		w.RevokeSeq, w.OnRevoke, w.Renamed, w.MintTTL, w.deletes, w.MintPerms = nil, nil, nil, 0, 0, nil
		w.RepoStatus, w.RepoSeq, w.repoHits = map[string]int{}, map[string][]int{}, map[string]int{}
	})
}

// Snapshot is a deep copy of the world (UseCopy restores it).
func (w *World) Snapshot() *World {
	w.mu.Lock()
	defer w.mu.Unlock()
	c := &World{}
	copyWorld(c, w)
	return c
}

// Restore makes the world snap again (a deep copy of it).
func (w *World) Restore(snap *World) {
	w.mu.Lock()
	defer w.mu.Unlock()
	copyWorld(w, snap)
}

// copyWorld deep-copies every field of src but its lock into dst.
func copyWorld(dst, src *World) {
	cpInts := func(m map[string]int) map[string]int {
		if m == nil {
			return nil
		}
		o := make(map[string]int, len(m))
		for k, v := range m {
			o[k] = v
		}
		return o
	}
	cpStrs := func(m map[string]string) map[string]string {
		if m == nil {
			return nil
		}
		o := make(map[string]string, len(m))
		for k, v := range m {
			o[k] = v
		}
		return o
	}
	dst.Noise, dst.UserID, dst.next = src.Noise, src.UserID, src.next
	dst.Repos = append([]repo(nil), src.Repos...)
	dst.Inst = append([]int64(nil), src.Inst...)
	dst.parents = map[string]bool{}
	for k, v := range src.parents {
		dst.parents[k] = v
	}
	dst.children = map[string]*child{}
	for k, c := range src.children {
		rs := map[int64]bool{}
		for id, v := range c.repos {
			rs[id] = v
		}
		dst.children[k] = &child{repos: rs, revoked: c.revoked}
	}
	dst.UserStatus, dst.MintStatus, dst.MintMessage, dst.MintBadExpiry = src.UserStatus, src.MintStatus, src.MintMessage, src.MintBadExpiry
	dst.ExtraChildRepo, dst.ChildListStatus, dst.InstStatus = src.ExtraChildRepo, src.ChildListStatus, src.InstStatus
	dst.RepoStatus, dst.repoHits, dst.Renamed = cpInts(src.RepoStatus), cpInts(src.repoHits), cpStrs(src.Renamed)
	dst.RepoSeq = nil
	if src.RepoSeq != nil {
		dst.RepoSeq = map[string][]int{}
		for k, v := range src.RepoSeq {
			dst.RepoSeq[k] = append([]int(nil), v...)
		}
	}
	dst.RevokeStatus, dst.RevokeSeq, dst.OnRevoke = src.RevokeStatus, append([]int(nil), src.RevokeSeq...), src.OnRevoke
	dst.MintTTL, dst.ChildUserStatus, dst.MintPerms = src.MintTTL, src.ChildUserStatus, cpStrs(src.MintPerms)
	dst.Mints, dst.Revoked, dst.deletes = src.Mints, append([]string(nil), src.Revoked...), src.deletes
}

// Minted is the number of children minted so far.
func (w *World) Minted() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Mints
}

// IsRevoked reports whether tok was revoked.
func (w *World) IsRevoked(tok string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.children[tok]
	return c != nil && c.revoked
}

func (w *World) byName(name string) (repo, bool) {
	for _, r := range w.Repos {
		if strings.EqualFold(r.Name, name) {
			return r, true
		}
	}
	return repo{}, false
}

func (w *World) byID(id int64) (repo, bool) {
	for _, r := range w.Repos {
		if r.ID == id {
			return r, true
		}
	}
	return repo{}, false
}

// repoJSON is a repository object; with Noise it carries every canary.
func (w *World) repoJSON(r repo) map[string]any {
	m := map[string]any{"id": r.ID, "full_name": r.Name, "private": r.Private}
	if w.Noise {
		m["description"] = canaryText()
		m["message"] = canaryText()
	}
	return m
}

func canaryText() string { return strings.Join(testkit.AllCanaries(), " ") }

func (w *World) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if w.Noise {
		for i, c := range testkit.AllCanaries() {
			rw.Header().Add(fmt.Sprintf("X-Canary-%d", i), c)
		}
		rw.Header().Add("Link", "<https://api.github.com/"+testkit.CanaryParent+">; rel=\"other\"")
	}
	send := func(status int, v any) {
		if m, ok := v.(map[string]any); ok && w.Noise {
			msg, _ := m["message"].(string)
			m["message"] = strings.TrimSpace(msg + " " + canaryText())
			m["documentation_url"] = "https://docs.github.com/" + testkit.CanaryClientSecret
			m["canaries"] = testkit.AllCanaries()
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		if status == 204 {
			return
		}
		b, _ := json.Marshal(v)
		rw.Write(b)
	}
	fail := func(status int, msg string) { send(status, map[string]any{"message": msg}) }
	auth := r.Header.Get("Authorization")
	bearer, isBearer := strings.CutPrefix(auth, "Bearer ")
	isParent := isBearer && w.parents[bearer]
	ch := w.children[bearer]
	if isBearer && ch != nil && ch.revoked {
		fail(401, "Bad credentials")
		return
	}
	path := r.URL.Path
	switch {
	case path == "/user" && isParent:
		if w.UserStatus != 0 {
			fail(w.UserStatus, "user check fault")
			return
		}
		send(200, map[string]any{"id": w.UserID, "login": "e2e-user"})
	case path == "/user" && ch != nil:
		if w.ChildUserStatus != 0 {
			fail(w.ChildUserStatus, "child user fault")
			return
		}
		send(200, map[string]any{"id": w.UserID, "login": "e2e-user"})
	case path == "/applications/"+clientID+"/token/scoped" && r.Method == "POST":
		w.mint(send, fail, r, body)
	case path == "/applications/"+clientID+"/token" && r.Method == "DELETE":
		if id, s, ok := r.BasicAuth(); !ok || id != clientID || s != testkit.CanaryClientSecret {
			fail(401, "Bad credentials")
			return
		}
		var req struct {
			AccessToken string `json:"access_token"`
		}
		json.Unmarshal(body, &req)
		w.deletes++
		if w.OnRevoke != nil {
			w.OnRevoke(w.deletes)
		}
		st := w.RevokeStatus
		if w.deletes <= len(w.RevokeSeq) && w.RevokeSeq[w.deletes-1] != 0 {
			st = w.RevokeSeq[w.deletes-1]
		}
		if st != 0 {
			fail(st, "revoke fault")
			return
		}
		c := w.children[req.AccessToken]
		if c == nil || c.revoked {
			fail(404, "Not Found")
			return
		}
		c.revoked = true
		w.Revoked = append(w.Revoked, req.AccessToken)
		send(204, nil)
	case path == fmt.Sprintf("/user/installations/%d/repositories", instID) && isParent:
		if w.InstStatus != 0 {
			fail(w.InstStatus, "installation fault")
			return
		}
		var list []any
		for _, id := range w.Inst {
			r, _ := w.byID(id)
			list = append(list, w.repoJSON(r))
		}
		send(200, map[string]any{"total_count": len(list), "repositories": list})
	case path == "/user/repos" && ch != nil:
		if w.ChildListStatus != 0 {
			fail(w.ChildListStatus, "listing fault")
			return
		}
		list := []any{}
		for _, r := range w.Repos {
			if (ch.repos[r.ID] || r.ID == w.ExtraChildRepo) && r.Private {
				list = append(list, w.repoJSON(r))
			}
		}
		send(200, list)
	case strings.HasPrefix(path, "/repos/") && (isParent || ch != nil):
		name := strings.TrimPrefix(path, "/repos/")
		rp, ok := w.byName(name)
		if isParent {
			key := strings.ToLower(name)
			w.repoHits[key]++
			st := w.RepoStatus[key]
			if seq := w.RepoSeq[key]; w.repoHits[key] <= len(seq) {
				st = seq[w.repoHits[key]-1]
			}
			if st != 0 {
				fail(st, "repository fault")
				return
			}
		}
		if !ok || (ch != nil && !ch.repos[rp.ID] && rp.Private) {
			fail(404, "Not Found")
			return
		}
		if n, ok := w.Renamed[strings.ToLower(name)]; ok {
			rp.Name = n // renamed or transferred: GitHub answers the new name
		}
		send(200, w.repoJSON(rp))
	default:
		fail(404, "Not Found")
	}
}

func (w *World) mint(send func(int, any), fail func(int, string), r *http.Request, body []byte) {
	if id, s, ok := r.BasicAuth(); !ok || id != clientID || s != testkit.CanaryClientSecret {
		fail(401, "Bad credentials")
		return
	}
	var req struct {
		AccessToken   string            `json:"access_token"`
		TargetID      int64             `json:"target_id"`
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	if json.Unmarshal(body, &req) != nil || !w.parents[req.AccessToken] || req.TargetID != accountID {
		fail(422, "Unprocessable Entity")
		return
	}
	if w.MintStatus != 0 {
		fail(w.MintStatus, w.MintMessage)
		return
	}
	repos := map[int64]bool{}
	for _, id := range req.RepositoryIDs {
		in := false
		for _, i := range w.Inst {
			in = in || i == id
		}
		if !in {
			fail(403, "repository not accessible to the parent installation")
			return
		}
		repos[id] = true
	}
	if w.next > 99 {
		fail(500, "out of child canaries")
		return
	}
	tok := testkit.CanaryChild(w.next)
	w.next++
	w.Mints++
	w.children[tok] = &child{repos: repos}
	perms := map[string]any{"metadata": "read"}
	for k, v := range req.Permissions {
		perms[k] = v
	}
	if w.MintPerms != nil {
		perms = map[string]any{}
		for k, v := range w.MintPerms {
			perms[k] = v
		}
	}
	ttl := 8 * time.Hour
	if w.MintTTL != 0 {
		ttl = w.MintTTL
	}
	exp := time.Now().Add(ttl).UTC().Format(time.RFC3339)
	if w.MintBadExpiry {
		exp = "soon"
	}
	send(200, map[string]any{"token": tok, "expires_at": exp, "installation": map[string]any{"permissions": perms}})
}

// ---------------------------------------------------------------------------
// Background runs, pause points, the clock, copies of the state.

// Proc is a run of the binary started by Start; Wait ends it.
type Proc struct {
	e      *Env
	args   []string
	cmd    *exec.Cmd
	cancel context.CancelFunc
	limit  time.Duration // the run's time limit (runTimeout)
	pid    int
	start  procStamp // the process's start time, taken before it could be reaped
	timer  *time.Timer
	mu     sync.Mutex
	exited bool // cmd.Wait returned (under mu)
	late   bool // the time limit ended the run (under mu)
	o, er  bytes.Buffer
	done   chan error
	waited bool
}

// Start starts the binary with args (stdin empty, stdout and stderr pipes)
// and returns at once; Wait collects its outcome on the test goroutine. A
// run not waited for is killed when the test ends, before New's checks and
// the removal of the temporary home, and its output is kept for
// AssertNoLeak as Wait's is.
func (e *Env) Start(args ...string) *Proc {
	e.t.Helper()
	return e.StartAll(args)[0]
}

// StartAll starts one run per argument list as close together as it can:
// every command is prepared first (each with its own guard, as for every
// run), then all are started back to back. Each run's time limit
// (runTimeout) counts from its own start.
func (e *Env) StartAll(argLists ...[]string) []*Proc {
	e.t.Helper()
	var ps []*Proc
	for _, args := range argLists {
		ctx, cancel := context.WithCancel(context.Background())
		ps = append(ps, &Proc{e: e, args: args, cmd: e.command(ctx, args), cancel: cancel, limit: runTimeout})
	}
	e.launch(ps)
	return ps
}

// launch starts prepared runs back to back. Each run's time limit counts
// from its start and ends when cmd.Wait returns (a run collected late is
// not late). A run not waited for is killed in a cleanup that keeps its
// output for AssertNoLeak (New registered its checks first, so they run
// after this cleanup).
func (e *Env) launch(ps []*Proc) {
	e.t.Helper()
	for _, p := range ps {
		p.cmd.Stdout, p.cmd.Stderr = &p.o, &p.er
		p.done = make(chan error, 1)
		if err := p.cmd.Start(); err != nil {
			p.cancel()
			e.t.Fatal(err)
		}
		p.pid = p.cmd.Process.Pid
		// Before the goroutine below can reap the process: this PID is the
		// run's until then (a zombie at worst).
		st, _, ok, err := procStart(p.pid)
		if err != nil || !ok {
			p.cancel()
			p.cmd.Wait()
			e.t.Fatalf("reading the start time of %s's process: %v", p.args[0], err)
		}
		p.start = st
		p.timer = time.AfterFunc(p.limit, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if !p.exited {
				p.late = true
				p.cancel()
			}
		})
		go func() {
			err := p.cmd.Wait()
			p.mu.Lock()
			p.exited = true
			p.mu.Unlock()
			p.timer.Stop()
			p.done <- err
		}()
		e.t.Cleanup(func() {
			if !p.waited {
				p.cancel()
				err := <-p.done
				code := -1
				if err == nil {
					code = 0
				}
				p.keep(code)
			}
		})
	}
}

// keep records the run's stderr and stdout for AssertNoLeak (a successful
// token's stdout excepted, S-1; code -1: not known yet).
func (p *Proc) keep(code int) {
	p.e.record(strings.Join(p.args, " ")+" (stderr)", p.er.Bytes())
	p.e.recordStdout(p.args, code, p.o.Bytes())
}

// procStamp is a process's start time (kinfo_proc's p_starttime).
type procStamp struct{ sec, usec int64 }

// procStart reads the start time of process pid with sysctl
// kern.proc.pid.<pid>, and whether it is a zombie (ended, not reaped yet);
// ok false: there is no such process.
func procStart(pid int) (st procStamp, zombie, ok bool, err error) {
	// CTL_KERN, KERN_PROC, KERN_PROC_PID; struct kinfo_proc is 648 bytes,
	// kp_proc (struct extern_proc) at its start: p_starttime (struct
	// timeval) at 0, p_stat (char) at 36, p_pid at 40.
	const kinfoSize, offStat, offPid, sZomb = 648, 36, 40, 5
	mib := [4]int32{1, 14, 1, int32(pid)}
	var buf [kinfoSize]byte
	n := uintptr(len(buf))
	if _, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0); e != 0 {
		return st, false, false, e
	}
	if n == 0 {
		return st, false, false, nil
	}
	if n != kinfoSize || int(*(*int32)(unsafe.Pointer(&buf[offPid]))) != pid {
		return st, false, false, fmt.Errorf("sysctl kern.proc.pid.%d: unexpected answer (%d bytes)", pid, n)
	}
	st = procStamp{*(*int64)(unsafe.Pointer(&buf[0])), int64(*(*int32)(unsafe.Pointer(&buf[8])))}
	return st, buf[offStat] == sZomb, true, nil
}

// ours reports whether the run's PID still names the run's process (not
// ended: the same start time, not a zombie). Checked after an observation
// of the PID, it proves the observation was of the run: a process exists
// from its start until it is reaped, and its PID is reused only after that.
func (p *Proc) ours() (bool, error) {
	st, zombie, ok, err := procStart(p.pid)
	return ok && !zombie && st == p.start, err
}

// lsofBin is lsof (a variable for the harness's own tests).
var lsofBin = "/usr/sbin/lsof"

// WaitOpen waits until the run has the file path open (lsof). It observes
// only the open file, not what the run does with it: a run that holds a
// lock file open has opened it to take the lock (lock.acquire opens the
// file, checks it and calls flock, with no other wait in between), so it
// is waiting for that lock or holds it; the caller tells which from its
// lack of progress. Every lsof answer is accepted only once the PID is
// still the run's process afterwards (ours). It fails the test if lsof
// fails, if the run ends first, or within the run's time limit.
func (p *Proc) WaitOpen(path string) {
	p.e.t.Helper()
	deadline := time.Now().Add(p.limit)
	for {
		var stderr bytes.Buffer
		lsof := exec.Command(lsofBin, "-a", "-p", strconv.Itoa(p.pid), "-Fn")
		lsof.Stderr = &stderr
		out, lerr := lsof.Output()
		ours, err := p.ours()
		switch {
		case err != nil:
			p.e.t.Fatalf("%s: %v", p.args[0], err)
		case !ours && p.isLate():
			p.e.t.Fatalf("%s did not open %s within %v", p.args[0], path, p.limit)
		case !ours:
			p.e.t.Fatalf("%s ended before it was seen with %s open", p.args[0], path)
		case lerr != nil:
			p.e.t.Fatalf("%s: lsof for its process failed: %v (%q)", p.args[0], lerr, stderr.String())
		}
		for _, l := range strings.Split(string(out), "\n") {
			if l == "n"+path {
				return
			}
		}
		if time.Now().After(deadline) {
			p.e.t.Fatalf("%s did not open %s within %v", p.args[0], path, p.limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// isLate reports whether the run's time limit ended it.
func (p *Proc) isLate() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.late
}

// Running reports whether the run has not ended yet.
func (p *Proc) Running() bool {
	select {
	case err := <-p.done:
		p.done <- err
		return false
	default:
		return true
	}
}

// Wait waits for the run and returns what Run returns.
func (p *Proc) Wait() (stdout, stderr []byte, code int) {
	p.e.t.Helper()
	err := <-p.done
	p.waited = true
	p.cancel()
	e := p.e
	p.keep(-1)
	if p.isLate() {
		e.t.Fatalf("%s: the run was ended after %v (its time limit), not by the sandbox profile", p.args[0], p.limit)
	}
	code = exitCode(e.t, err)
	if code == 0 && len(p.args) > 0 && p.args[0] == "token" {
		e.dropLast() // a successful token's stdout is the token (S-1)
	}
	return p.o.Bytes(), p.er.Bytes(), code
}

// SetPause makes every run block at a pause point (hooks.Pause) until
// Release; it uses a fresh directory inside the temporary home, so a point
// released before blocks again. SetPause(false) turns pausing off.
func (e *Env) SetPause(on bool) {
	e.t.Helper()
	e.pauseDir = ""
	if on {
		for i := 0; ; i++ {
			d := filepath.Join(e.Home, fmt.Sprintf(".pause%d", i))
			if err := os.Mkdir(d, 0o700); err == nil {
				e.pauseDir = d
				break
			} else if !errors.Is(err, fs.ErrExist) {
				e.t.Fatal(err)
			}
		}
	}
	e.writeHooks()
}

// WaitReached waits until a run has reached pause point point.
func (e *Env) WaitReached(point string) {
	e.t.Helper()
	if e.pauseDir == "" {
		e.t.Fatal("WaitReached without SetPause")
	}
	deadline := time.Now().Add(runTimeout)
	for !exists(e.t, filepath.Join(e.pauseDir, point+".reached")) {
		if time.Now().After(deadline) {
			e.t.Fatalf("no run reached the pause point %s", point)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Release lets every run waiting at pause point point go on (and every
// later one pass it).
func (e *Env) Release(point string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.pauseDir, point+".go"), nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// SetClock shifts the clock of the token routine and the lifecycle commands
// (the hooks file's clock_offset, a Go duration; "" the real clock).
func (e *Env) SetClock(offset string) {
	e.clockOffset = offset
	e.writeHooks()
}

// Copy is the state of an Env at one moment: the binary's home (inside the
// temporary home), fakesbx's state and the fake GitHub's world.
type Copy struct {
	home string
	sbx  []byte
	w    *World
}

// stateTrees are the parts of a home a copy holds: the configuration
// files, the state directories (owner root, domain state, ledger lock,
// log) and the file keychain store.
var stateTrees = []string{".config", filepath.Join("Library", "Application Support"), ".e2e-keychain"}

// Snapshot copies the state as it is now, inside the temporary home (owner
// rule 1: nothing outside it): the configuration, the state directories and
// the keychain store of the current home into Home/c<n>, with the binary at
// its helper path there; fakesbx's state and the fake GitHub's world in
// memory. It never reads through a symbolic link: every folder from the
// temporary home down to a tree is checked first (realDir). The copy's
// keychain store holds secrets by design from the start (e.stores), also
// if the copy is never used. No run may be active.
func (e *Env) Snapshot() *Copy {
	e.t.Helper()
	var dst string
	for i := 1; ; i++ {
		dst = filepath.Join(e.Home, fmt.Sprintf("c%d", i))
		if err := os.Mkdir(dst, 0o700); err == nil {
			break
		} else if !errors.Is(err, fs.ErrExist) {
			e.t.Fatal(err)
		}
	}
	e.stores = append(e.stores, filepath.Join(dst, ".e2e-keychain"))
	for _, tree := range stateTrees {
		src := filepath.Join(e.Paths.Home, tree)
		if _, ok := e.realDir(src); !ok {
			continue
		}
		// The folder above the tree with its mode (stateTrees are at most
		// two levels deep; S-6 checks the folders up to the home).
		if up := filepath.Dir(tree); up != "." {
			fi, _ := e.realDir(filepath.Join(e.Paths.Home, up))
			if err := os.Mkdir(filepath.Join(dst, up), fi.Mode().Perm()); err != nil {
				e.t.Fatal(err)
			}
		}
		copyTree(e.t, src, filepath.Join(dst, tree))
	}
	bin := config.MacPaths(dst, Domain).Binary
	mkdir(e.t, filepath.Dir(bin))
	copyFile(e.t, built.cli, bin, 0o755)
	raw, err := os.ReadFile(e.Sbx + ".script.json")
	if err != nil {
		e.t.Fatal(err)
	}
	return &Copy{home: dst, sbx: raw, w: e.W.Snapshot()}
}

// realDir checks p, a path inside the temporary home, with Lstat on every
// component from the home down: each must be a directory, never a symbolic
// link or anything else (that fails the test). It returns p's information,
// or ok false if a component does not exist.
func (e *Env) realDir(p string) (fi fs.FileInfo, ok bool) {
	e.t.Helper()
	rel, err := filepath.Rel(e.Home, p)
	if err != nil || (rel != "." && !filepath.IsLocal(rel)) {
		e.t.Fatalf("copying the state: %s is not inside the temporary home %s", p, e.Home)
	}
	cur := e.Home
	parts := []string{""}
	if rel != "." {
		parts = append(parts, strings.Split(rel, string(filepath.Separator))...)
	}
	for _, c := range parts {
		cur = filepath.Join(cur, c)
		fi, err = os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false
		}
		if err != nil {
			e.t.Fatalf("copying the state: %s", Redact([]byte(err.Error())))
		}
		if !fi.IsDir() {
			e.t.Fatalf("copying the state: %s is not a directory (%v): a copy never reads through a link", cur, fi.Mode().Type())
		}
	}
	return fi, true
}

// copyTree copies the directory src to dst (which must not exist):
// directories and regular files with their modes; anything else (a socket,
// a symbolic link) fails the test.
func copyTree(t testing.TB, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.Mkdir(to, fi.Mode().Perm()); err != nil {
				return err
			}
			return os.Chmod(to, fi.Mode().Perm())
		case d.Type().IsRegular():
			copyFile(t, p, to, fi.Mode().Perm())
			return nil
		}
		return fmt.Errorf("%s is neither a directory nor a regular file", p)
	})
	if err != nil {
		t.Fatalf("copying the state: %s", Redact([]byte(err.Error())))
	}
}

// UseCopy makes the copy the state every later run sees: the binary at the
// copy's helper path with its own hooks file (home and keychain store sent
// to the copy), fakesbx's state and the fake GitHub's world as they were at
// Snapshot. The original home stays as it is (nothing is removed). No run
// may be active.
func (e *Env) UseCopy(c *Copy) {
	e.t.Helper()
	e.Paths = config.MacPaths(c.home, Domain)
	e.Bin = e.Paths.Binary
	e.bins = append(e.bins, e.Bin)
	e.KV = filepath.Join(c.home, ".e2e-keychain")
	if !slices.Contains(e.stores, e.KV) {
		e.stores = append(e.stores, e.KV)
	}
	e.writeHooks()
	// The state replaced here is checked now (AssertNoLeak sees only the
	// state left at the end).
	cur, err := os.ReadFile(e.Sbx + ".script.json")
	if err != nil {
		e.t.Fatal(err)
	}
	e.leakSbxState("fakesbx state replaced by UseCopy", cur)
	if err := os.WriteFile(e.Sbx+".script.json", c.sbx, 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.W.Restore(c.w)
}
