//go:build darwin && testhooks

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests use only directories under t.TempDir(), never the base folder.

// tempRoot is a stand-in for $SGT_E2E_ROOT.
func tempRoot(t *testing.T) string {
	t.Helper()
	checkTempDir(t)
	r, err := filepath.EvalSymlinks(trackedTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// precious is a directory with a file the guard must never remove.
func precious(t *testing.T) (dir, file string) {
	t.Helper()
	dir = filepath.Join(tempRoot(t), "precious")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(dir, "keep")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, file
}

func exists(t testing.TB, p string) bool {
	t.Helper()
	_, err := os.Lstat(p)
	return err == nil
}

// forget drops p from this process's homes (test bookkeeping only).
func forget(p string) {
	homesMu.Lock()
	delete(homes, p)
	homesMu.Unlock()
}

func TestRemoveHomeRemovesWhatItCreated(t *testing.T) {
	root := tempRoot(t)
	p, err := createHome(root)
	if err != nil {
		t.Fatal(err)
	}
	if !runName.MatchString(filepath.Base(p)) || len(filepath.Base(p)) > 6 {
		t.Fatalf("home name %q", filepath.Base(p))
	}
	if err := os.WriteFile(filepath.Join(p, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeHome(p); err != nil {
		t.Fatal(err)
	}
	if exists(t, p) {
		t.Error("the home was not removed")
	}
}

func TestRemoveHomeRefusesSymlink(t *testing.T) {
	root := tempRoot(t)
	p, err := createHome(root)
	if err != nil {
		t.Fatal(err)
	}
	defer forget(p)
	target, keep := precious(t)
	// The created home moved away, a symlink planted at its path.
	if err := os.Rename(p, p+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if err := removeHome(p); err == nil {
		t.Fatal("a symlink at the home path was accepted")
	}
	if !exists(t, p) || !exists(t, keep) || !exists(t, p+"-moved") {
		t.Error("something was removed")
	}
}

func TestRemoveHomeRefusesReplacedDirectory(t *testing.T) {
	root := tempRoot(t)
	p, err := createHome(root)
	if err != nil {
		t.Fatal(err)
	}
	defer forget(p)
	if err := os.Rename(p, p+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil { // same path, another inode
		t.Fatal(err)
	}
	keep := filepath.Join(p, "keep")
	if err := os.WriteFile(keep, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeHome(p); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("a replaced directory: %v", err)
	}
	if !exists(t, keep) {
		t.Error("the replacing directory was removed")
	}
	// The refused path is no longer this process's: New reports it.
	left, err := leftovers(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(left, ","), p+",") && !strings.HasSuffix(strings.Join(left, ","), p) {
		t.Errorf("leftovers %v do not name the refused %s", left, p)
	}
}

func TestRemoveHomeRefusesWhatItDidNotCreate(t *testing.T) {
	dir, keep := precious(t)
	// Not created by this process (also outside any root).
	if err := removeHome(dir); err == nil {
		t.Fatal("a directory this process did not create was accepted")
	}
	// A recorded path outside its root, and a name outside the pattern:
	// the guard refuses both even when recorded.
	id, err := lstatID(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		rec  homeRec
	}{
		{"outside root", homeRec{root: tempRoot(t), id: id}},
		{"name not matching", homeRec{root: filepath.Dir(dir), id: id}},
	} {
		homesMu.Lock()
		homes[dir] = c.rec
		homesMu.Unlock()
		if err := removeHome(dir); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
		forget(dir)
	}
	if !exists(t, keep) {
		t.Error("the directory was removed")
	}
}

func TestLeftoversReportedNotRemoved(t *testing.T) {
	root := tempRoot(t)
	left := filepath.Join(root, "r1a2b3")
	if err := os.Mkdir(left, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "notes.txt")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ours, err := createHome(root)
	if err != nil {
		t.Fatal(err)
	}
	defer removeHome(ours)
	got, err := leftovers(root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != left+","+other && strings.Join(got, ",") != other+","+left {
		t.Errorf("leftovers %v, want %s and %s (not this process's home)", got, left, other)
	}
	if !exists(t, left) || !exists(t, other) {
		t.Error("a leftover was removed")
	}
	// New's check names each leftover and asks the developer to remove it.
	msg, err := leftoverMessage(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{left, other} {
		if !strings.Contains(msg, "leftover from an interrupted e2e run: "+p+" \u2014 check and remove it yourself, then rerun") {
			t.Errorf("message %q does not name %s", msg, p)
		}
	}
	if strings.Contains(msg, ours) {
		t.Errorf("message names this process's home: %q", msg)
	}
	if !exists(t, left) || !exists(t, other) {
		t.Error("a leftover was removed")
	}
}

// GOTMPDIR set in the go env file (not in the environment) is checked too:
// the go command builds the binaries and the test binary there.
func TestTempDirCheckReadsGoEnvFile(t *testing.T) {
	home := realHome(t)
	envFile := filepath.Join(tempRoot(t), "go.env")
	if err := os.WriteFile(envFile, []byte("GOTMPDIR="+home+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOENV", envFile)
	t.Setenv("GOTMPDIR", "")
	os.Unsetenv("GOTMPDIR")
	err := tempDirProblem(home)
	if err == nil || !strings.Contains(err.Error(), "GOTMPDIR") {
		t.Errorf("GOTMPDIR=%s in the go env file: %v, want it refused", home, err)
	}
}

// The signal and timeout handlers end the process with os.Exit, which skips
// t.TempDir's removal: they name each such folder still there (and remove
// nothing more).
func TestInterruptReportsTempDirs(t *testing.T) {
	d := trackedTempDir(t)
	var b strings.Builder
	reportTempDirs(&b)
	if !strings.Contains(b.String(), filepath.Dir(d)) {
		t.Errorf("report %q does not name %s", b.String(), filepath.Dir(d))
	}
	if !exists(t, d) {
		t.Error("the report removed the folder")
	}
}

// The base folder must lie strictly inside the home (checked by device and
// inode): not elsewhere, not the home, not above it.
func TestRootMustBeInsideHome(t *testing.T) {
	top := tempRoot(t)
	home := filepath.Join(top, "home")
	inside := filepath.Join(home, "sgt-e2e")
	outside := filepath.Join(top, "elsewhere")
	for _, d := range []string{home, inside, outside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, root, want string // want: a part of the error, "" for none
	}{
		{"inside", inside, ""},
		{"outside", outside, "must be inside your home: the self-check uses a folder there to prove the real-home rules"},
		{"the home", home, "home directory or an ancestor"},
		{"above the home", top, "home directory or an ancestor"},
	} {
		err := rootProblem(home, c.root)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v, want it accepted", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}
