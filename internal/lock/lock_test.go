package lock

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// TestLifecycleLockExclusiveAcrossProcesses re-executes the test binary; the
// child takes the lifecycle lock for sbx-test-1, reports it, holds it, releases.
func TestLifecycleLockExclusiveAcrossProcesses(t *testing.T) {
	if dir := os.Getenv("LOCK_CHILD_DIR"); dir != "" {
		l, err := Lifecycle(dir, "sbx-test-1")
		if err != nil {
			os.Exit(3)
		}
		os.Stdout.WriteString("locked\n")
		time.Sleep(400 * time.Millisecond)
		l.Release()
		os.Exit(0)
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleLockExclusiveAcrossProcesses$")
	cmd.Env = append(os.Environ(), "LOCK_CHILD_DIR="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	sc := bufio.NewScanner(out)
	for sc.Scan() && sc.Text() != "locked" {
	}
	start := time.Now()
	other, err := Lifecycle(dir, "sbx-test-10")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("sbx-test-10 blocked %v", d)
	}
	other.Release()
	l, err := Lifecycle(dir, "sbx-test-1")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Errorf("sbx-test-1 acquired after %v while the child held it", d)
	}
	l.Release()
	for sc.Scan() {
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("child: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, "sbx-test-1.lock"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("lock file %v %v (must stay, 0600)", fi, err)
	}
}

func TestLockNamesAndKinds(t *testing.T) {
	dir := t.TempDir()
	id := "0b8f2c4e-1a2b-4c3d-8e9f-001122334455"
	lc, err := Lifecycle(dir, "sbx-test-1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Binding(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := Ledger(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		l    *Lock
		name string
		kind Kind
		file string
	}{{lc, "sbx-test-1", KindLifecycle, "sbx-test-1.lock"}, {b, id, KindBinding, id + ".lock"}, {lg, "ledger", KindLedger, "ledger.lock"}} {
		if c.l.Name() != c.name || c.l.Kind() != c.kind {
			t.Errorf("%q %v", c.l.Name(), c.l.Kind())
		}
		if _, err := os.Stat(filepath.Join(dir, c.file)); err != nil {
			t.Errorf("file %s: %v", c.file, err)
		}
		c.l.Release()
		c.l.Release() // idempotent
	}
	if KindLifecycle == KindBinding || KindBinding == KindLedger || KindLifecycle == KindLedger {
		t.Error("kinds not distinct")
	}
}

func TestLockRejectsBadNames(t *testing.T) {
	dir := t.TempDir()
	if _, err := Lifecycle(dir, "../x"); exit.CodeOf(err) != exit.Usage {
		t.Errorf("sandbox: %v", err)
	}
	if _, err := Binding(dir, "0B8F2C4E-1A2B-4C3D-8E9F-001122334455"); exit.CodeOf(err) != exit.Usage {
		t.Errorf("binding: %v", err)
	}
}

func TestLockExclusiveWithinProcess(t *testing.T) {
	dir := t.TempDir()
	l, err := Ledger(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan *Lock)
	go func() {
		l2, _ := Ledger(dir)
		got <- l2
	}()
	select {
	case <-got:
		t.Fatal("second holder acquired while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	l.Release()
	select {
	case l2 := <-got:
		l2.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("not acquired after release")
	}
}

func TestLockRefusesSymlinkAndMissingDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, nil, 0o600)
	os.Symlink(target, filepath.Join(dir, "ledger.lock"))
	if _, err := Ledger(dir); exit.CodeOf(err) != exit.Local {
		t.Errorf("symlink: %v", err)
	}
	if _, err := Ledger(filepath.Join(dir, "nope")); exit.CodeOf(err) != exit.Local {
		t.Errorf("missing dir: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sbx-test-3.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Lifecycle(dir, "sbx-test-3"); exit.CodeOf(err) != exit.Local {
		t.Errorf("directory: %v", err)
	}
}

// A lock file of the current user with another mode (e.g. left by a creator
// that died before its fchmod, under a umask without owner write) is repaired
// to 0600, so the stable path stays usable.
func TestLockRepairsModeOfOwnFile(t *testing.T) {
	dir := t.TempDir()
	for _, m := range []os.FileMode{0o400, 0o644, 0o604} {
		p := filepath.Join(dir, "sbx-test-2.lock")
		os.Remove(p)
		os.WriteFile(p, nil, 0o600)
		os.Chmod(p, m)
		l, err := Lifecycle(dir, "sbx-test-2")
		if err != nil {
			t.Fatalf("mode %v: %v", m, err)
		}
		l.Release()
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v left as %v", m, fi.Mode().Perm())
		}
	}
}

// Held lets the close routine check its lock precondition (SPEC 6.4 "Lock
// precondition"): true while held, false after Release and for nil.
func TestLockHeld(t *testing.T) {
	dir := t.TempDir()
	l, err := Lifecycle(dir, "sbx-test-1")
	if err != nil {
		t.Fatal(err)
	}
	if !l.Held() {
		t.Error("held lock reports not held")
	}
	if l.Path() != filepath.Join(dir, "sbx-test-1.lock") {
		t.Errorf("path %q", l.Path())
	}
	l.Release()
	if l.Held() {
		t.Error("released lock reports held")
	}
	var nilLock *Lock
	if nilLock.Held() {
		t.Error("nil lock reports held")
	}
}

// The configuration lock of a domain is
// shared among registers and exclusive for setup.
func TestConfigLockSharedAndExclusive(t *testing.T) {
	dir := t.TempDir()
	r1, err := Config(dir, "work", true)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Path() != filepath.Join(dir, ".config.work.lock") || r1.Kind() != KindConfig {
		t.Errorf("path %q kind %q", r1.Path(), r1.Kind())
	}
	done := make(chan *Lock, 1)
	go func() { r2, _ := Config(dir, "work", true); done <- r2 }()
	select {
	case r2 := <-done:
		r2.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("a second shared holder waited")
	}
	got := make(chan *Lock, 1)
	go func() { w, _ := Config(dir, "work", false); got <- w }()
	select {
	case <-got:
		t.Fatal("the exclusive holder did not wait for the shared one")
	case <-time.After(300 * time.Millisecond):
	}
	r1.Release()
	select {
	case w := <-got:
		w.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("the exclusive holder did not get the lock after the release")
	}
	if _, err := Config(dir, "../x", false); exit.CodeOf(err) != exit.Usage {
		t.Errorf("invalid domain: %v", err)
	}
}
