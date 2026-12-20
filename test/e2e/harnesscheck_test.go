//go:build darwin && testhooks

package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// These tests check the copies of the state and the background runs of the
// harness itself, on directories under t.TempDir() (no base folder; the
// background runs are harmless system commands, not the binary).

// fatalRecorder is a recorder whose Fatal and Fatalf are collected too and
// end the goroutine (as testing's do); run runs f on its own goroutine.
type fatalRecorder struct {
	*recorder
	fatals []string
}

func (r *fatalRecorder) Fatalf(format string, a ...any) {
	r.fatals = append(r.fatals, fmt.Sprintf(format, a...))
	runtime.Goexit()
}

func (r *fatalRecorder) Fatal(a ...any) {
	r.fatals = append(r.fatals, fmt.Sprint(a...))
	runtime.Goexit()
}

func (r *fatalRecorder) run(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	<-done
}

// copyFixture is a leakFixture with what Snapshot reads too: the paths of
// the home, the fake GitHub's world and the built binary.
func copyFixture(t *testing.T) (*Env, *fatalRecorder) {
	t.Helper()
	if err := buildAll(); err != nil {
		t.Fatal(err)
	}
	e, rec := leakFixture(t, `{}`)
	fr := &fatalRecorder{recorder: rec}
	e.t = fr
	e.Paths = config.MacPaths(e.Home, Domain)
	e.W = newWorld()
	e.stores = []string{e.KV}
	return e, fr
}

// Snapshot never reads through a symbolic link: not one at a tree's root,
// not one above it (Library -> elsewhere would copy elsewhere's
// "Application Support").
func TestSnapshotRefusesLinks(t *testing.T) {
	for _, c := range []struct{ name, link string }{
		{"folder above a tree", "Library"},
		{"tree", ".config"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, fr := copyFixture(t)
			elsewhere := filepath.Join(filepath.Dir(e.Home), "elsewhere")
			mkdir(t, filepath.Join(elsewhere, "Application Support", "sandbox-gh-token"))
			if err := os.WriteFile(filepath.Join(elsewhere, "Application Support", "sandbox-gh-token", "f"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, filepath.Join(e.Home, c.link)); err != nil {
				t.Fatal(err)
			}
			fr.run(func() { e.Snapshot() })
			if len(fr.fatals) != 1 || !strings.Contains(fr.fatals[0], filepath.Join(e.Home, c.link)+" is not a directory") {
				t.Errorf("Snapshot with %s a symbolic link: fatals %q, want one naming it", c.link, fr.fatals)
			}
			if exists(t, filepath.Join(e.Home, "c1", "Library", "Application Support")) {
				t.Error("Snapshot copied what the link points to")
			}
		})
	}
}

// A copy's keychain store holds secrets by design from the moment Snapshot
// makes it: a copy taken and never used (a fatal step between Snapshot and
// UseCopy) is not reported as a leak.
func TestSnapshotStoreNotALeak(t *testing.T) {
	e, fr := copyFixture(t)
	item := filepath.Join(e.KV, "svc", "item")
	mkdir(t, filepath.Dir(item))
	if err := os.WriteFile(item, []byte(testkit.CanaryParent), 0o600); err != nil {
		t.Fatal(err)
	}
	fr.run(func() { e.Snapshot() })
	if len(fr.fatals) != 0 {
		t.Fatalf("Snapshot: %q", fr.fatals)
	}
	if !exists(t, filepath.Join(e.Home, "c1", ".e2e-keychain", "svc", "item")) {
		t.Fatal("Snapshot did not copy the keychain store")
	}
	e.AssertNoLeak()
	if len(fr.errs) != 0 {
		t.Errorf("the copy's keychain store was reported: %q", fr.errs)
	}
}

// bgProc is a background run of /bin/sh -c script (not the binary) with
// time limit limit, for launch; script's $0 is arg.
func bgProc(e *Env, limit time.Duration, script, arg string) *Proc {
	ctx, cancel := context.WithCancel(context.Background())
	return &Proc{e: e, args: []string{"bg"}, cmd: exec.CommandContext(ctx, "/bin/sh", "-c", script, arg), cancel: cancel, limit: limit}
}

// waitFile waits (up to 10 seconds) until p exists.
func waitFile(t *testing.T, p string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !exists(t, p); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", p)
		}
	}
}

// A run the test never waited for (a fatal step before Wait) is killed in
// a cleanup that keeps its stdout and stderr for AssertNoLeak.
func TestUnwaitedRunOutputKept(t *testing.T) {
	e, _ := leakFixture(t, `{}`)
	mark := filepath.Join(e.Home, "written")
	t.Run("run", func(t *testing.T) {
		e.t = &recorder{TB: t}
		e.launch([]*Proc{bgProc(e, time.Minute, `printf out-mark; printf err-mark >&2; : > "$0"; exec sleep 30`, mark)})
		waitFile(t, mark)
	})
	got := map[string]string{}
	for _, o := range e.outputs {
		got[o.label] = string(o.data)
	}
	if got["bg (stdout)"] != "out-mark" || got["bg (stderr)"] != "err-mark" {
		t.Errorf("outputs kept for AssertNoLeak: %q, want the run's stdout and stderr", got)
	}
}

// A run that ended within its time limit and is collected after it is not
// reported as ended by the limit.
func TestLateCollectedRunNotLate(t *testing.T) {
	e, rec := leakFixture(t, `{}`)
	fr := &fatalRecorder{recorder: rec}
	e.t = fr
	p := bgProc(e, 200*time.Millisecond, "exit 0", "")
	e.launch([]*Proc{p})
	time.Sleep(700 * time.Millisecond)
	code := -1
	fr.run(func() { _, _, code = p.Wait() })
	if len(fr.fatals) != 0 || code != 0 {
		t.Errorf("Wait: exit %d, fatals %q; want 0 and none", code, fr.fatals)
	}
}

// lockFile is an empty file in e's home, by its path without links (as
// lsof names it).
func lockFile(t *testing.T, e *Env) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(e.Home)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(home, "lock")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// WaitOpen accepts a file open only in the run's own process, and fails on
// an lsof failure instead of waiting on.
func TestWaitOpen(t *testing.T) {
	hold := `exec 3<"$0"; exec sleep 30`
	t.Run("open", func(t *testing.T) {
		e, rec := leakFixture(t, `{}`)
		fr := &fatalRecorder{recorder: rec}
		e.t = fr
		f := lockFile(t, e)
		p := bgProc(e, 10*time.Second, hold, f)
		e.launch([]*Proc{p})
		fr.run(func() { p.WaitOpen(f) })
		if len(fr.fatals) != 0 {
			t.Errorf("WaitOpen: %q", fr.fatals)
		}
	})
	t.Run("lsof fails", func(t *testing.T) {
		e, rec := leakFixture(t, `{}`)
		fr := &fatalRecorder{recorder: rec}
		e.t = fr
		f := filepath.Join(e.Home, "lock")
		p := bgProc(e, 3*time.Second, "exec sleep 30", "")
		e.launch([]*Proc{p})
		lsofBin = "/usr/bin/false"
		defer func() { lsofBin = "/usr/sbin/lsof" }()
		fr.run(func() { p.WaitOpen(f) })
		if len(fr.fatals) != 1 || !strings.Contains(fr.fatals[0], "lsof for its process failed") {
			t.Errorf("WaitOpen with lsof failing: %q", fr.fatals)
		}
	})
	t.Run("PID of another process", func(t *testing.T) {
		e, rec := leakFixture(t, `{}`)
		fr := &fatalRecorder{recorder: rec}
		e.t = fr
		f := lockFile(t, e)
		p := bgProc(e, 3*time.Second, "exec sleep 30", "")
		e.launch([]*Proc{p})
		// Another process holding the file open; the run's PID made to name
		// it, as a reused PID would.
		other := exec.Command("/bin/sh", "-c", hold, f)
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Process.Kill(); other.Wait() })
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			out, _ := exec.Command(lsofBin, "-a", "-p", strconv.Itoa(other.Process.Pid), "-Fn").Output()
			if strings.Contains(string(out), "\nn"+f+"\n") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the other process never opened the file")
			}
		}
		p.pid = other.Process.Pid
		fr.run(func() { p.WaitOpen(f) })
		if len(fr.fatals) != 1 || !strings.Contains(fr.fatals[0], "ended before it was seen with") {
			t.Errorf("WaitOpen with the PID naming another process: %q", fr.fatals)
		}
	})
}
