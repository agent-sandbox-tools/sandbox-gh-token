//go:build testhooks

package lock

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// A creator that dies while creating a lock file, under a umask that removes
// owner read (0400), must not leave the stable path unusable: the next
// acquirer gets the lock and the file is 0600.
func TestLockCreatorCrashLeavesPathUsable(t *testing.T) {
	if dir := os.Getenv("LOCK_FAULT_CHILD_DIR"); dir != "" {
		syscall.Umask(0o400)
		Lifecycle(dir, "sbx-test-1")
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	hf := exe + ".testhooks.json"
	t.Cleanup(func() { os.Remove(hf) })
	if err := os.WriteFile(hf, []byte(`{"faults":["lock-created"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockCreatorCrashLeavesPathUsable$")
	cmd.Env = append(os.Environ(), "LOCK_FAULT_CHILD_DIR="+dir)
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 137 {
		t.Fatalf("child: %v", err)
	}
	os.Remove(hf)
	l, err := Lifecycle(dir, "sbx-test-1")
	if err != nil {
		t.Fatalf("after the crash: %v", err)
	}
	l.Release()
	fi, err := os.Stat(filepath.Join(dir, "sbx-test-1.lock"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("lock file %v %v", fi, err)
	}
}
