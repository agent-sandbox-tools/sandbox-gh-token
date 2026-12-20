//go:build darwin && keychain && testhooks

package keychain

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

const pausePoint = "keychain:before-item-call"

// TestKeychainLockChild is the separate process that locks the file; it runs
// only when the race test starts it.
func TestKeychainLockChild(t *testing.T) {
	p := os.Getenv("KEYCHAIN_LOCK_CHILD")
	if p == "" {
		t.Skip("helper process only")
	}
	if err := (File{Path: p}).Lock(); err != nil {
		os.Exit(int(exit.CodeOf(err)))
	}
	os.Exit(0)
}

func lockFromAnotherProcess(t *testing.T, path string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeychainLockChild$")
	cmd.Env = append(os.Environ(), "KEYCHAIN_LOCK_CHILD="+path)
	if err := within(t, cmd.Run); err != nil {
		t.Fatalf("lock child: %v", err)
	}
}

func waitFor(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(watchdog)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the operation did not reach %s", filepath.Base(path))
}

// Each operation passes its status check (unlocked), pauses before its first
// item call, the file is locked by another process inside that window, and
// the operation resumes: exit 4 within the watchdog, never a dialog.
func TestKeychainNoPromptOnLockRace(t *testing.T) {
	f, pw := throwaway(t)
	if err := within(t, f.Configure); err != nil {
		t.Fatal(err)
	}
	hf := hooksFile(t)
	pauseDir := t.TempDir()
	reached := filepath.Join(pauseDir, pausePoint+".reached")
	release := filepath.Join(pauseDir, pausePoint+".go")
	// The re-check after a refusal is not paused here (released up front).
	recheck := filepath.Join(pauseDir, RecheckPoint+".go")

	ops := []struct {
		name string
		op   func() error
	}{
		{"Get", func() error { _, _, err := f.Get("sgt-test", "item"); return err }},
		{"Put", func() error { return f.Put("sgt-test", "item", []byte("new value")) }},
		{"Delete", func() error { return f.Delete("sgt-test", "item") }},
		{"Accounts", func() error { _, err := f.Accounts("sgt-test"); return err }},
	}
	for _, o := range ops {
		t.Run(o.name, func(t *testing.T) {
			// Setup without hooks: unlocked, the item present.
			os.Remove(hf)
			os.Remove(reached)
			os.Remove(release)
			os.Remove(recheck)
			if err := within(t, func() error { return f.Unlock(pw) }); err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			if err := within(t, func() error { return f.Put("sgt-test", "item", []byte("value")) }); err != nil {
				t.Fatalf("Put: %v", err)
			}
			if err := os.WriteFile(recheck, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hf, []byte(fmt.Sprintf(`{"pause_dir":%q}`, pauseDir)), 0o600); err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() { done <- o.op() }()
			waitFor(t, reached)
			select {
			case err := <-done:
				t.Fatalf("operation finished before the release: %v", err)
			default:
			}
			lockFromAnotherProcess(t, f.Path)
			if st := status(t, f); st != kv.Locked {
				t.Fatalf("not locked inside the window: %v", st)
			}
			start := time.Now()
			if err := os.WriteFile(release, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if exit.CodeOf(err) != exit.Locked {
					t.Errorf("resumed %s: %v (code %d), want exit 4", o.name, err, exit.CodeOf(err))
				}
				if d := time.Since(start); d > time.Second {
					t.Errorf("resumed %s took %v", o.name, d)
				}
			case <-time.After(watchdog):
				t.Fatalf("resumed %s blocked for %v (a dialog?)", o.name, watchdog)
			}
			// The refused operation changed nothing.
			os.Remove(hf)
			if err := within(t, func() error { return f.Unlock(pw) }); err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			var v []byte
			var ok bool
			if err := within(t, func() (err error) { v, ok, err = f.Get("sgt-test", "item"); return }); err != nil || !ok || string(v) != "value" {
				t.Errorf("after the refused %s the item is ok=%v err=%v", o.name, ok, err)
			}
		})
	}
}

// The item call is refused while the file is locked, and the file is unlocked
// again before the refusal is classified: the operation retries once and
// succeeds instead of reporting an access-list refusal (exit 9).
func TestKeychainUnlockBeforeRecheck(t *testing.T) {
	f, pw := throwaway(t)
	if err := within(t, f.Configure); err != nil {
		t.Fatal(err)
	}
	hf := hooksFile(t)
	pauseDir := t.TempDir()
	mark := func(point, suffix string) string { return filepath.Join(pauseDir, point+suffix) }

	value := func(want string, present bool) error {
		v, ok, err := f.Get("sgt-test", "item")
		if err != nil {
			return err
		}
		if ok != present || string(v) != want {
			return fmt.Errorf("item present=%v, want %v (value as expected: %v)", ok, present, string(v) == want)
		}
		return nil
	}
	ops := []struct {
		name  string
		op    func() error
		after func() error
	}{
		{"Get", func() error { return value("value", true) }, func() error { return value("value", true) }},
		{"Put", func() error { return f.Put("sgt-test", "item", []byte("value2")) }, func() error { return value("value2", true) }},
		{"Delete", func() error { return f.Delete("sgt-test", "item") }, func() error { return value("", false) }},
	}
	for _, o := range ops {
		t.Run(o.name, func(t *testing.T) {
			os.Remove(hf)
			for _, p := range []string{pausePoint, RecheckPoint} {
				os.Remove(mark(p, ".reached"))
				os.Remove(mark(p, ".go"))
			}
			if err := within(t, func() error { return f.Unlock(pw) }); err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			if err := within(t, func() error { return f.Put("sgt-test", "item", []byte("value")) }); err != nil {
				t.Fatalf("Put: %v", err)
			}
			if err := os.WriteFile(hf, []byte(fmt.Sprintf(`{"pause_dir":%q}`, pauseDir)), 0o600); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- o.op() }()
			select {
			case err := <-done:
				t.Fatalf("finished before the pause: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			waitFor(t, mark(pausePoint, ".reached"))
			lockFromAnotherProcess(t, f.Path)
			os.WriteFile(mark(pausePoint, ".go"), nil, 0o600)
			waitFor(t, mark(RecheckPoint, ".reached"))
			if err := within(t, func() error { return f.Unlock(pw) }); err != nil {
				t.Fatalf("Unlock inside the window: %v", err)
			}
			os.WriteFile(mark(RecheckPoint, ".go"), nil, 0o600)
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("%s after the unlock: %v (code %d), want success", o.name, err, exit.CodeOf(err))
				}
			case <-time.After(watchdog):
				t.Fatalf("%s blocked for %v (a dialog?)", o.name, watchdog)
			}
			os.Remove(hf)
			if err := within(t, o.after); err != nil {
				t.Errorf("%s had no effect: %v", o.name, err)
			}
		})
	}
}
