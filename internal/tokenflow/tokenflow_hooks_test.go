//go:build testhooks

package tokenflow

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// A close that starts while token is paused at token:before-write (it takes
// the binding lock to commit closing, SPEC 6.4 close step 1) blocks until the
// token has been written.
func TestTokenWriteBlocksConcurrentClose(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	hf := exe + ".testhooks.json"
	pd := t.TempDir()
	// Only token:before-write holds: the verification window passes.
	if err := os.WriteFile(filepath.Join(pd, "token:verifying.go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hf, []byte(`{"pause_dir":"`+pd+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(hf) })

	var mu sync.Mutex
	var events []string
	add := func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }
	pw := &probeWriter{after: func() { add("written") }}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), e.deps, dom, bindID, Opts{Out: pw}) }()

	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(pd, "token:before-write.reached")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("token never reached token:before-write")
		}
		time.Sleep(10 * time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() {
		lk, err := lock.Binding(e.paths.StateLocks, bindID)
		if err != nil {
			closed <- err
			return
		}
		defer lk.Release()
		add("close-locked")
		r, err := e.deps.Records.Load(bindID)
		if err == nil {
			r.State, r.ClosingFrom = record.Closing, r.State
			err = e.deps.Records.Commit(r, "closing")
		}
		closed <- err
	}()
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	early := slices.Contains(events, "close-locked")
	mu.Unlock()
	if early {
		t.Fatal("close took the binding lock while token was paused before the write")
	}
	if err := os.WriteFile(filepath.Join(pd, "token:before-write.go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	os.Remove(hf)
	if !slices.Equal(events, []string{"written", "close-locked"}) {
		t.Errorf("events %v", events)
	}
	if pw.String() != testkit.CanaryChild(1) {
		t.Error("token not written")
	}
	// From now on token exits 3.
	_, err = e.run(bindID)
	wantCode(t, err, exit.State)
}
