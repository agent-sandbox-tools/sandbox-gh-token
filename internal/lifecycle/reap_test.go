package lifecycle

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// A third binding and a second sandbox for reap's multi-binding cases.
const (
	bindID3 = "2d6e3f40-5162-4c7d-8e9f-a0b1c2d3e4f5"
	sbName2 = "sbx-test-2"
	sbxID2  = "7a2b8c9d-aebf-4c01-92d3-f4a5b6c7d8e9"
)

// reap runs Reap and keeps its lines and error for the leak check.
func (e *env) reap() ([]string, error) {
	e.t.Helper()
	fs, err := Reap(e.ctx(), e.deps, e.client())
	e.errs = append(e.errs, fs...)
	return fs, e.note(err)
}

// setHook installs reapHook for one test.
func setHook(t *testing.T, h func(point, name string)) {
	t.Helper()
	prev := reapHook
	reapHook = h
	t.Cleanup(func() { reapHook = prev })
}

// sbox is a sandbox entry of the fake sbx.
func sbox(name, id, status string) sbxBox { return sbxBox{Name: name, ID: id, Status: status} }

// world is a fake sbx state with the given sandboxes, each with its scoped
// github secret, and no global secret.
func world(boxes ...sbxBox) sbxState {
	s := sbxState{Sandboxes: append([]sbxBox{}, boxes...), Global: []map[string]string{}, Scoped: map[string]map[string]string{}}
	for _, b := range boxes {
		s.Scoped[b.Name] = map[string]string{"github": helperCmd}
	}
	return s
}

func withGlobal(s sbxState) sbxState {
	s.Global = []map[string]string{{"name": "github", "type": "service"}}
	return s
}

// onSandbox2 puts a record on the second sandbox name.
func onSandbox2(r *record.Record) { r.Sandbox, r.SbxID = sbName2, sbxID2 }

func (e *env) hasEntry(binding string, n int) bool {
	e.t.Helper()
	_, ok, err := e.deps.Ledger.Get(binding, fmt.Sprintf("%016x", n))
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func hasLine(lines []string, sub string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, sub) })
}

func (e *env) wantDeleted(want ...string) {
	e.t.Helper()
	got := e.w.deleted()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		e.t.Errorf("GitHub deletions of %d tokens, want %d (%v)", len(got), len(want), slices.Equal(got, want))
	}
}

// writeRaw writes a binding record file directly, bypassing the store's
// checks (a corrupt record).
func (e *env) writeRaw(id, body string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.paths.Bindings, id+".json"), []byte(body), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) tempFile(name string) string {
	e.t.Helper()
	p := filepath.Join(e.paths.Bindings, name)
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// waitHook waits for a hook point; reap that never reaches it fails the
// test instead of hanging it.
func waitHook(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatal("reap never reached the hook point")
	}
}

// signal returns a channel closed at most once by its func.
func signal() (chan struct{}, func()) {
	ch := make(chan struct{})
	var once sync.Once
	return ch, func() { once.Do(func() { close(ch) }) }
}

// holdLock takes a lock for the test; it is released at cleanup at the latest.
func (e *env) hold(l *lock.Lock, err error) *lock.Lock {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(l.Release)
	return l
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return !errors.Is(err, fs.ErrNotExist)
}

// ---------------------------------------------------------------------------
// sbx ls or sbx secret ls failing: nothing is done, exit 9.

func TestReapInventoryFailure(t *testing.T) {
	for _, key := range []string{"ls", "secret ls"} {
		t.Run(key, func(t *testing.T) {
			e := newEnv(t)
			e.bind(bindID, dom, "closing")
			e.addEntry(bindID, 1, nil)
			e.addEntry(bindID2, 2, nil) // orphan
			tmp := e.tempFile(".tmp.work.sbx-test-1.00112233445566ff")
			st := gone()
			st.Fail = []map[string]any{fail(key, 0)}
			e.setSbx(st)
			lines, err := e.reap()
			wantCode(t, err, exit.Local)
			if len(lines) != 0 {
				t.Errorf("lines %q", lines)
			}
			if !strings.Contains(err.Error(), "nothing was done") || strings.Contains(err.Error(), "boom") {
				t.Errorf("message %q", err.Error())
			}
			wantState(t, e.load(bindID), record.Closing, record.Active)
			if !e.hasEntry(bindID, 1) || !e.hasEntry(bindID2, 2) || !exists(tmp) {
				t.Error("reap changed state after a failed inventory")
			}
			if n := len(e.gh.Requests()); n != 0 {
				t.Errorf("GitHub asked %d times", n)
			}
			for _, k := range e.sbxKeys() {
				if k != "ls" && k != "secret ls" {
					t.Errorf("sbx %s called", k)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Bindings: each under its lifecycle lock with the record re-read.

func TestReapBindings(t *testing.T) {
	type tc struct {
		name   string
		target string
		mut    func(*record.Record)
		sbx    sbxState
		age    time.Duration // the clock's distance from created_at
		closed bool
	}
	cases := []tc{
		{name: "closing is closed", target: "closing", sbx: world(sbox(sbName, sbxID, "stopped")), closed: true},
		{name: "registering older than 10 minutes is closed with its sandbox running", target: "attached",
			sbx: world(sbox(sbName, sbxID, "running")), age: 10*time.Minute + time.Second, closed: true},
		{name: "registering at stage reserved older than 10 minutes is closed", target: "reserved",
			sbx: world(sbox(sbName, sbxID, "running")), age: 11 * time.Minute, closed: true},
		{name: "registering 10 minutes old is untouched", target: "attached",
			sbx: world(sbox(sbName, sbxID, "running")), age: 10 * time.Minute},
		{name: "active with its sandbox gone is closed", target: "active", sbx: gone(), closed: true},
		{name: "active with another sbx ID under the name is closed", target: "active",
			sbx: world(sbox(sbName, otherSbxID, "running")), closed: true},
		{name: "active with its sandbox present is untouched", target: "active", sbx: world(sbox(sbName, sbxID, "running"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			before := e.bindWith(bindID, dom, c.target, c.mut)
			e.clk.t = t0.Add(c.age)
			en := e.addEntry(bindID, 1, nil)
			e.setSbx(c.sbx)
			lines, err := e.reap()
			if err != nil || len(lines) != 0 {
				t.Fatalf("lines %q err %v", lines, err)
			}
			after := e.load(bindID)
			if !c.closed {
				if after.State != before.State || after.ClosingFrom != before.ClosingFrom {
					t.Fatalf("record %s/%s, want untouched %s", after.State, after.ClosingFrom, before.State)
				}
				if !e.hasEntry(bindID, 1) {
					t.Error("the live entry was dropped")
				}
				e.wantDeleted()
				if ks := e.sbxKeys(); !slices.Equal(ks, []string{"ls", "secret ls"}) {
					t.Errorf("sbx calls %v", ks)
				}
				return
			}
			if after.State != record.Closed {
				t.Fatalf("record %s, want closed", after.State)
			}
			e.wantDeleted(en.Token)
			if e.hasEntry(bindID, 1) {
				t.Error("the revoked entry was not deleted")
			}
			// A replacement sandbox under the name keeps its secret.
			if len(c.sbx.Sandboxes) == 1 && c.sbx.Sandboxes[0].ID == otherSbxID && e.sbxState().Scoped[sbName]["github"] == "" {
				t.Error("the replacement sandbox's secret was removed")
			}
		})
	}
}

// The state changes between reap's scan and its lock: reap acts on the
// record it re-reads under the lock.
func TestReapStaleScan(t *testing.T) {
	t.Run("active and present at the scan, closing under the lock", func(t *testing.T) {
		e := newEnv(t)
		r := e.bind(bindID, dom, "active")
		en := e.addEntry(bindID, 1, nil)
		e.setSbx(world(sbox(sbName, sbxID, "stopped")))
		setHook(t, func(point, name string) {
			if point == "lifecycle" && name == bindID {
				r.State, r.ClosingFrom = record.Closing, record.Active
				if err := e.deps.Records.Commit(r, "closing"); err != nil {
					t.Error(err)
				}
			}
		})
		if lines, err := e.reap(); err != nil || len(lines) != 0 {
			t.Fatalf("lines %q err %v", lines, err)
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
		e.wantDeleted(en.Token)
	})
	t.Run("closing at the scan, closed under the lock", func(t *testing.T) {
		e := newEnv(t)
		r := e.bind(bindID, dom, "closing")
		e.setSbx(world(sbox(sbName, sbxID, "stopped")))
		setHook(t, func(point, name string) {
			if point == "lifecycle" && name == bindID {
				r.State = record.Closed
				if err := e.deps.Records.Commit(r, "closed"); err != nil {
					t.Error(err)
				}
			}
		})
		if lines, err := e.reap(); err != nil || len(lines) != 0 {
			t.Fatalf("lines %q err %v", lines, err)
		}
		if ks := e.sbxKeys(); !slices.Equal(ks, []string{"ls", "secret ls"}) {
			t.Errorf("sbx calls %v: reap acted on the stale scan", ks)
		}
	})
	t.Run("the lifecycle lock is taken before the re-read", func(t *testing.T) {
		e := newEnv(t)
		e.bind(bindID, dom, "closing")
		e.setSbx(world(sbox(sbName, sbxID, "stopped")))
		held := e.hold(lock.Lifecycle(e.paths.LifecycleLocks, sbName))
		reached, hit := signal()
		setHook(t, func(point, name string) {
			if point == "lifecycle" && name == bindID {
				hit()
			}
		})
		done := make(chan error, 1)
		go func() { _, err := e.reap(); done <- err }()
		waitHook(t, reached)
		select {
		case err := <-done:
			t.Fatalf("reap finished while the lifecycle lock was held: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		if got := e.load(bindID).State; got != record.Closing {
			t.Fatalf("record %s while the lifecycle lock was held", got)
		}
		held.Release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		wantState(t, e.load(bindID), record.Closed, record.Active)
	})
}

// ---------------------------------------------------------------------------
// Revocation retries of bindings that are not closing.

func TestReapRetriesRevocations(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.bindWith(bindID2, dom, "attached", onSandbox2) // registering, young
	e.setSbx(world(sbox(sbName, sbxID, "running"), sbox(sbName2, sbxID2, "running")))
	past := t0.Add(-time.Minute)
	revoking := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.State = ledger.Revoking; en.LastError = "unavailable" })
	rejected := e.addEntry(bindID, 2, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	candidate := e.addEntry(bindID, 3, func(en *ledger.Entry) { en.Purpose = ledger.Candidate })
	e.addEntry(bindID, 4, nil)                                                                                                       // emitted, live, valid: kept
	e.addEntry(bindID, 5, func(en *ledger.Entry) { en.ExpiresAt = &past })                                                           // emitted, expired
	e.addEntry(bindID, 6, func(en *ledger.Entry) { en.State = ledger.Done })                                                         // done
	e.addEntry(bindID, 7, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking; en.ExpiresAt = &past }) // expired rejected
	cand2 := e.addEntry(bindID2, 8, func(en *ledger.Entry) { en.Purpose = ledger.Candidate })
	e.addEntry(bindID2, 9, nil)                                                                // kept
	rejLive := e.addEntry(bindID, 10, func(en *ledger.Entry) { en.Purpose = ledger.Rejected }) // rejected, still live

	lines, err := e.reap()
	if err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(revoking.Token, rejected.Token, candidate.Token, cand2.Token, rejLive.Token)
	for n, want := range map[int]bool{1: false, 2: false, 3: false, 4: true, 5: false, 6: false, 7: false, 10: false} {
		if got := e.hasEntry(bindID, n); got != want {
			t.Errorf("entry %d present %v, want %v", n, got, want)
		}
	}
	if e.hasEntry(bindID2, 8) || !e.hasEntry(bindID2, 9) {
		t.Error("binding 2: the candidate must be dropped, the emitted entry kept")
	}
	if kept := e.entry(bindID, 4); kept.State != ledger.Live || kept.Purpose != ledger.Emitted {
		t.Errorf("the valid emitted entry changed: %s/%s", kept.Purpose, kept.State)
	}
	if r := e.load(bindID); r.State != record.Active {
		t.Errorf("binding 1 is %s", r.State)
	}
	if r := e.load(bindID2); r.State != record.Registering {
		t.Errorf("binding 2 is %s", r.State)
	}
}

// A transient failure keeps the entry; it is a finding, not an error.
func TestReapRetryUnavailableKeepsEntry(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	en := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	e.w.del[en.Token] = 503
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "GitHub is unavailable") {
		t.Fatalf("lines %q err %v", lines, err)
	}
	if got := e.entry(bindID, 1); got.State != ledger.Revoking || got.LastError != "unavailable" {
		t.Errorf("entry %s/%s", got.State, got.LastError)
	}
}

// A candidate is read under the binding lock: while a token routine holds
// it (verifying), reap waits, and then finds the candidate emitted.
func TestReapCandidateUnderVerification(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	cand := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Candidate })
	// The token routine takes the binding lock after reap's sbx inventory
	// (no lock may be held while sbx runs) and before reap's binding pass.
	var bl *lock.Lock
	reached, hit := signal()
	setHook(t, func(point, name string) {
		switch {
		case point == "lifecycle" && name == bindID:
			bl = e.hold(lock.Binding(e.paths.StateLocks, bindID))
		case point == "binding" && name == bindID:
			hit()
		}
	})
	done := make(chan error, 1)
	go func() { _, err := e.reap(); done <- err }()
	waitHook(t, reached)
	select {
	case err := <-done:
		t.Fatalf("reap finished while the binding lock was held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// The token routine passes verification and sets the entry emitted.
	cand.Purpose = ledger.Emitted
	if err := e.deps.Ledger.Update(cand); err != nil {
		t.Fatal(err)
	}
	bl.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	e.wantDeleted()
	if got := e.entry(bindID, 1); got.Purpose != ledger.Emitted || got.State != ledger.Live {
		t.Errorf("entry %s/%s", got.Purpose, got.State)
	}
}

// An entry is re-read under the binding lock: one finished between reap's
// ledger inventory and the lock is not revoked again, only dropped.
func TestReapRetryRereadsUnderBindingLock(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	rej := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	setHook(t, func(point, name string) {
		if point == "binding" && name == bindID {
			cur := e.entry(bindID, 1)
			cur.State = ledger.Done
			if err := e.deps.Ledger.Update(cur); err != nil {
				t.Error(err)
			}
		}
	})
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted()
	if e.hasEntry(bindID, 1) {
		t.Errorf("the done entry %s was not dropped", rej.ID)
	}
}

// A close that stops before its revocation step (here: the sandbox of an
// active binding still runs, exit 3) is a finding; the entries due for a
// retry are still revoked, under the binding lock.
func TestReapRetriesWhenCloseStopsEarly(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	rej := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	e.addEntry(bindID, 2, nil) // emitted, live: close step 4 revokes it later
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !hasLine(lines, "close of binding "+bindID) || !hasLine(lines, "still running") {
		t.Fatalf("lines %q err %v", lines, err)
	}
	wantState(t, e.load(bindID), record.Closing, record.Active)
	e.wantDeleted(rej.Token)
	if e.hasEntry(bindID, 1) || !e.hasEntry(bindID, 2) {
		t.Error("ledger entries")
	}
	if ks := e.sbxKeys(); slices.Contains(ks, "stop") || slices.Contains(ks, "secret rm") {
		t.Errorf("reap stopped or detached a running sandbox: %v", ks)
	}
}

// A close that reached its revocation step is not followed by a second
// attempt on the same entries.
func TestReapCloseRevocationNotRepeated(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(gone())
	en := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	e.w.del[en.Token] = 503
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !hasLine(lines, "close of binding "+bindID) || !hasLine(lines, "GitHub is unavailable") {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(en.Token)
	wantState(t, e.load(bindID), record.Closing, record.Active)
}

// The ledger cannot be read because the domain's keychain file is locked:
// exit 4 with the unlock remedy (not 9), even with
// findings; closes still run as far as they can, and no entry is revoked
// or dropped outside them. The locked file is reported once.
func TestReapLedgerUnreadable(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(gone())
	e.addEntry(bindID, 1, nil)
	e.addEntry(bindID2, 2, nil) // orphan
	e.lockKeychain()
	lines, err := e.reap()
	wantCode(t, err, exit.Locked)
	if !strings.Contains(err.Error(), "run `unlock` for this domain") {
		t.Errorf("message %q", err.Error())
	}
	if len(lines) != 2 || !hasLine(lines, "token ledger could not be listed") || !hasLine(lines, "close of binding "+bindID) {
		t.Errorf("lines %q", lines)
	}
	if n := len(e.gh.Requests()); n != 0 {
		t.Errorf("GitHub asked %d times", n)
	}
	wantState(t, e.load(bindID), record.Closing, record.Active)
	e.unlockKeychain()
	if !e.hasEntry(bindID, 1) || !e.hasEntry(bindID2, 2) {
		t.Error("an entry was dropped")
	}
}

// ---------------------------------------------------------------------------
// Ledger entries whose record is absent.

func TestReapOrphanEntries(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	past := t0.Add(-time.Minute)
	live := e.addEntry(bindID2, 1, nil)
	rej := e.addEntry(bindID2, 2, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	e.addEntry(bindID2, 3, func(en *ledger.Entry) { en.State = ledger.Done })
	e.addEntry(bindID2, 4, func(en *ledger.Entry) { en.ExpiresAt = &past })
	lines, err := e.reap()
	if err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(live.Token, rej.Token)
	if es := e.entries(bindID2); len(es) != 0 {
		t.Errorf("%d orphan entries left", len(es))
	}
	// The deletions used the entry's client ID and its stored secret.
	e.w.mu.Lock()
	defer e.w.mu.Unlock()
	for _, d := range e.w.deletes {
		if d.ClientID != clientID || d.Secret != testkit.CanaryClientSecret {
			t.Errorf("deletion with client %s", d.ClientID)
		}
	}
}

// The ledger lock is not held during the deletion, and the entry is re-read
// before the outcome is recorded: another reap finishing it meanwhile is no
// error.
func TestReapOrphanRereadBeforeOutcome(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	en := e.addEntry(bindID2, 1, nil)
	var once sync.Once
	e.w.onDelete = func(string) {
		once.Do(func() {
			cur := e.entry(bindID2, 1)
			cur.State = ledger.Done
			if err := e.deps.Ledger.Update(cur); err != nil {
				t.Error(err)
			}
			if err := e.deps.Ledger.Delete(cur); err != nil {
				t.Error(err)
			}
		})
	}
	e.w.del[en.Token] = 404
	e.w.user[en.Token] = 401
	lines, err := e.reap()
	if err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	if e.hasEntry(bindID2, 1) {
		t.Error("the entry came back")
	}
}

// An entry another reap finished during the deletion gives no reason: the
// line for the entry that remains names only that entry's reason.
func TestReapOrphanFinishedElsewhereGivesNoReason(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	en := e.addEntry(bindID2, 1, nil)
	e.addEntry(bindID2, 2, func(en *ledger.Entry) { en.Token = parentTok }) // a parent: never revoked, a local reason
	e.w.del[en.Token] = 503
	var once sync.Once
	e.w.onDelete = func(tok string) {
		if tok != en.Token {
			return
		}
		once.Do(func() {
			cur := e.entry(bindID2, 1)
			cur.State = ledger.Done
			if err := e.deps.Ledger.Update(cur); err != nil {
				t.Error(err)
			}
		})
	}
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || strings.Contains(lines[0], "unavailable") || !strings.Contains(lines[0], "1 ledger entry is not revoked") ||
		!strings.Contains(lines[0], "parent token") {
		t.Fatalf("lines %q err %v", lines, err)
	}
	if e.hasEntry(bindID2, 1) || !e.hasEntry(bindID2, 2) {
		t.Error("ledger entries")
	}
}

func TestReapOrphanTransientFailureKeepsEntry(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	en := e.addEntry(bindID2, 1, nil)
	e.w.del[en.Token] = 502
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "GitHub is unavailable") {
		t.Fatalf("lines %q err %v", lines, err)
	}
	if got := e.entry(bindID2, 1); got.State != ledger.Revoking || got.LastError != "unavailable" {
		t.Errorf("entry %s/%s", got.State, got.LastError)
	}
}

// A record read error is not absence: the binding's entries stay, and the
// unreadable record is reported (exit 9).
func TestReapRecordReadErrorIsNotAbsence(t *testing.T) {
	incomplete := `{"version":1,"binding_id":"` + bindID2 + `","domain":"work","sandbox":"sbx-test-2","sbx_id":"` + sbxID2 + `","kind":"user","profile":"pr","repos":["example-org/alpha","example-org/beta"],"repo_ids":{},"issuer":{"account_login":"example-org","account_id":1000001,"installation_id":2000002,"client_id":"` + clientID + `","user_id":3000003},"state":"active","stage":"attached","closing_from":"","created_at":"2026-11-21T12:00:00Z"}`
	for name, body := range map[string]string{
		"incomplete mapping": incomplete,
		"malformed":          "{not json",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.setSbx(gone())
			e.writeRaw(bindID2, body)
			e.addEntry(bindID2, 1, nil)
			// A closing binding: the scan of its name fails closed (the
			// unreadable record could hold the name), so it is left closing.
			e.bind(bindID, dom, "closing")
			// Everything else is still done: an orphan entry is revoked.
			orphan := e.addEntry(bindID3, 2, nil)
			lines, err := e.reap()
			wantCode(t, err, exit.Local)
			if !hasLine(lines, "binding record "+bindID2) || !hasLine(lines, "sandbox "+sbName) {
				t.Errorf("lines %q", lines)
			}
			e.wantDeleted(orphan.Token)
			if got := e.entry(bindID2, 1); got.State != ledger.Live {
				t.Errorf("entry %s", got.State)
			}
			wantState(t, e.load(bindID), record.Closing, record.Active)
		})
	}
}

// Two bindings that are not closed hold one sandbox name (here: another
// domain's active binding with the same sbx ID): the scan fails closed
// (SPEC 6.4 "Name ownership"), nothing is done under that name, exit 9.
func TestReapTwoHolders(t *testing.T) {
	e := newEnv(t)
	e.setSbx(stoppedWithSecret())
	e.bind(bindID, dom, "closing")
	e.bind(bindID2, otherDom, "active")
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "sandbox "+sbName) || hasLine(lines, bindID2) {
		t.Errorf("lines %q", lines)
	}
	wantState(t, e.load(bindID), record.Closing, record.Active)
	if ks := e.sbxKeys(); !slices.Equal(ks, []string{"ls", "secret ls"}) {
		t.Errorf("sbx calls %v", ks)
	}
	if e.sbxState().Scoped[sbName]["github"] == "" {
		t.Error("the scoped secret was removed")
	}
}

// The close routine reached step 4 and an entry stays: the entries that
// are done by now (before, or during that close) are still dropped.
func TestReapDropsDoneAfterCloseStep4(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(gone())
	past := t0.Add(-time.Minute)
	e.addEntry(bindID, 1, func(en *ledger.Entry) { en.State = ledger.Done })
	pend := e.addEntry(bindID, 2, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	e.addEntry(bindID, 3, func(en *ledger.Entry) { en.ExpiresAt = &past })
	ok := e.addEntry(bindID, 4, nil)
	e.w.del[pend.Token] = 503
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !hasLine(lines, "close of binding "+bindID) {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(pend.Token, ok.Token)
	for n, want := range map[int]bool{1: false, 2: true, 3: false, 4: false} {
		if got := e.hasEntry(bindID, n); got != want {
			t.Errorf("entry %d present %v, want %v", n, got, want)
		}
	}
	wantState(t, e.load(bindID), record.Closing, record.Active)
}

// An entry that becomes due after reap's ledger inventory (the token
// routine rejected it) is found: the binding's entries are listed again
// under the binding lock.
func TestReapEntryDueAfterInventory(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	en := e.addEntry(bindID, 1, nil)
	setHook(t, func(point, name string) {
		if point == "lifecycle" && name == bindID {
			cur := e.entry(bindID, 1)
			cur.Purpose, cur.State = ledger.Rejected, ledger.Revoking
			if err := e.deps.Ledger.Update(cur); err != nil {
				t.Error(err)
			}
		}
	})
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(en.Token)
	if e.hasEntry(bindID, 1) {
		t.Error("the revoked entry was not dropped")
	}
}

// The close routine fails reading the ledger at its step 4 (no entry was
// tried): reap still retries the binding's due entries.
func TestReapRetriesWhenCloseCannotReadLedger(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(gone())
	rej := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	setHook(t, func(point, name string) {
		switch {
		case point == "lifecycle" && name == bindID:
			e.lockKeychain() // close step 4's ledger read fails
		case point == "binding" && name == bindID:
			e.unlockKeychain()
		}
	})
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !hasLine(lines, "close of binding "+bindID) {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(rej.Token)
	if e.hasEntry(bindID, 1) {
		t.Error("the revoked entry was not dropped")
	}
	wantState(t, e.load(bindID), record.Closing, record.Active)
}

// No bindings directory (nothing was ever registered on this host, or it
// was removed): every record is confirmed absent, so ledger entries are
// orphans and are revoked and dropped.
func TestReapOrphanWithoutBindingsDir(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	en := e.addEntry(bindID2, 1, nil)
	if err := os.Remove(e.paths.Bindings); err != nil {
		t.Fatal(err)
	}
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(en.Token)
	if e.hasEntry(bindID2, 1) {
		t.Error("the orphan entry was not dropped")
	}
}

// A record found absent when it is re-read under its lifecycle lock is
// confirmed absent: its entries are revoked and dropped like any orphan's.
func TestReapRecordGoneUnderLock(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	en := e.addEntry(bindID, 1, nil)
	setHook(t, func(point, name string) {
		if point == "lifecycle" && name == bindID {
			if err := os.Remove(filepath.Join(e.paths.Bindings, bindID+".json")); err != nil {
				t.Error(err)
			}
		}
	})
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(en.Token)
	if e.hasEntry(bindID, 1) {
		t.Error("the orphan entry was not dropped")
	}
}

// The keychain file locks before the binding pass reads the binding's
// entries: exit 4 with the unlock remedy, nothing revoked or dropped.
func TestReapLedgerUnreadableUnderBindingLock(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	setHook(t, func(point, name string) {
		if point == "binding" && name == bindID {
			e.lockKeychain()
		}
	})
	lines, err := e.reap()
	wantCode(t, err, exit.Locked)
	if len(lines) != 1 || !hasLine(lines, "binding "+bindID+": the token ledger could not be read") || !strings.Contains(err.Error(), "run `unlock`") {
		t.Errorf("lines %q err %v", lines, err)
	}
	e.wantDeleted()
	e.unlockKeychain()
	if !e.hasEntry(bindID, 1) {
		t.Error("the entry was dropped")
	}
}

// The binding records cannot be listed: 9, nothing is done, and a global
// github secret is still reported (S-5).
func TestReapRecordsUnlistable(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(withGlobal(gone()))
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 000")
	}
	if err := os.Chmod(e.paths.Bindings, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.paths.Bindings, 0o700) })
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if !strings.Contains(err.Error(), "nothing was done") || len(lines) != 1 || !hasLine(lines, "a global github secret exists in sbx (S-5)") {
		t.Errorf("lines %q err %v", lines, err)
	}
	os.Chmod(e.paths.Bindings, 0o700)
	wantState(t, e.load(bindID), record.Closing, record.Active)
	if n := len(e.gh.Requests()); n != 0 {
		t.Errorf("GitHub asked %d times", n)
	}
}

// A name held twice at reap's scan, held once by the time reap holds its
// lifecycle lock: the scan under the lock decides, and the binding is
// closed; the scan's finding still stands (9).
func TestReapTwoHoldersResolvedBeforeLock(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	e.bind(bindID, dom, "closing")
	en := e.addEntry(bindID, 1, nil)
	other := e.bind(bindID2, otherDom, "active")
	setHook(t, func(point, name string) {
		if point == "lifecycle" && name == bindID {
			other.State, other.ClosingFrom = record.Closing, record.Active
			if err := e.deps.Records.Commit(other, "closing"); err != nil {
				t.Error(err)
			}
			other.State = record.Closed
			if err := e.deps.Records.Commit(other, "closed"); err != nil {
				t.Error(err)
			}
		}
	})
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "sandbox "+sbName) || hasLine(lines, bindID2) {
		t.Errorf("lines %q", lines)
	}
	wantState(t, e.load(bindID), record.Closed, record.Active)
	e.wantDeleted(en.Token)
}

// Two bindings that are not closed hold one name even though reap acts on
// neither (both active, the sandbox present): the scan fails closed, 9.
func TestReapTwoHoldersUntouched(t *testing.T) {
	e := newEnv(t)
	e.setSbx(stoppedWithSecret())
	e.bind(bindID, dom, "active")
	e.bind(bindID2, otherDom, "active")
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "sandbox "+sbName) || hasLine(lines, bindID2) {
		t.Errorf("lines %q", lines)
	}
	if strings.Contains(lines[0], "2 bindings") {
		t.Errorf("the line counts another domain's bindings: %q", lines[0])
	}
	wantState(t, e.load(bindID), record.Active, "")
	if ks := e.sbxKeys(); !slices.Equal(ks, []string{"ls", "secret ls"}) {
		t.Errorf("sbx calls %v", ks)
	}
}

// A name held twice by other domains' bindings only: reap acts on neither
// and passes on nothing about them (SPEC 6.4 "Name ownership").
func TestReapOtherDomainsHoldersNotReported(t *testing.T) {
	e := newEnv(t)
	e.setSbx(stoppedWithSecret())
	e.bind(bindID, otherDom, "active")
	e.bind(bindID2, otherDom, "active")
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
}

// One unreadable ledger item (of a binding without a record) does not keep
// another binding's orphan entries from being revoked and dropped; the
// unreadable one is an inventory failure (9).
func TestReapCorruptItemOrphansStillCleaned(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	en := e.addEntry(bindID2, 1, nil)
	if err := e.kv.Put(ledger.Service, bindID3+"/00000000000000ff", []byte("{corrupt")); err != nil {
		t.Fatal(err)
	}
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "binding "+bindID3) {
		t.Errorf("lines %q", lines)
	}
	e.wantDeleted(en.Token)
	if e.hasEntry(bindID2, 1) {
		t.Error("the orphan entry was not dropped")
	}
}

// Expiry is decided once, under the binding lock: an expired emitted entry
// is marked done there, so a clock that goes back afterwards cannot turn
// it into a deletion request (or set it revoking outside the lock).
func TestReapExpiryDecidedUnderBindingLock(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	exp := t0.Add(time.Hour)
	e.addEntry(bindID, 1, func(en *ledger.Entry) { en.ExpiresAt = &exp })
	var mu sync.Mutex
	armed, calls := false, 0
	e.deps.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if !armed {
			return t0
		}
		calls++
		if calls == 1 {
			return exp.Add(time.Minute) // expired when reap looks
		}
		return t0 // the clock went back
	}
	setHook(t, func(point, name string) {
		if point == "binding" && name == bindID {
			mu.Lock()
			armed = true
			mu.Unlock()
		}
	})
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted()
	if e.hasEntry(bindID, 1) {
		t.Error("the expired entry was not dropped")
	}
}

// A clock that crosses an emitted entry's expiry while reap decides, then
// steps back: the entry is not expired at the one reading taken under the
// binding lock, so it is neither set revoking nor revoked (it is a live
// token of an active binding).
func TestReapExpiryOneClockReading(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	exp := t0.Add(time.Hour)
	e.addEntry(bindID, 1, func(en *ledger.Entry) { en.ExpiresAt = &exp })
	var mu sync.Mutex
	armed, calls := false, 0
	e.deps.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if !armed {
			return t0
		}
		calls++
		switch calls {
		case 1:
			return exp.Add(-time.Minute) // not expired yet
		case 2:
			return exp.Add(time.Minute) // expired
		}
		return t0 // the clock went back
	}
	setHook(t, func(point, name string) {
		if point == "binding" && name == bindID {
			mu.Lock()
			armed = true
			mu.Unlock()
		}
	})
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted()
	if got := e.entry(bindID, 1); got.State != ledger.Live || got.Purpose != ledger.Emitted {
		t.Errorf("entry %s/%s, want emitted/live", got.Purpose, got.State)
	}
}

// One unreadable ledger item (of a binding without a record): the ledger
// inventory lists bindings by item names and succeeds; the orphan pass
// cannot read that binding's entries (9), and every other binding's own
// entries are still listed and retried.
func TestReapCorruptLedgerItem(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	rej := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.Purpose = ledger.Rejected; en.State = ledger.Revoking })
	if err := e.kv.Put(ledger.Service, bindID3+"/00000000000000ff", []byte("{corrupt")); err != nil {
		t.Fatal(err)
	}
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "token ledger could not be read") {
		t.Errorf("lines %q", lines)
	}
	e.wantDeleted(rej.Token)
	if e.hasEntry(bindID, 1) {
		t.Error("the revoked entry was not dropped")
	}
}

// An emitted entry expires while close's step 4 is waiting for GitHub, and
// the deletion fails: its expiry is confirmed afterwards and it is dropped,
// without a second deletion request.
func TestReapDropsEntryExpiredDuringClose(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")
	e.setSbx(gone())
	exp := t0.Add(time.Hour)
	en := e.addEntry(bindID, 1, func(en *ledger.Entry) { en.ExpiresAt = &exp })
	e.w.del[en.Token] = 503
	e.w.onDelete = func(string) {
		e.clk.mu.Lock()
		e.clk.t = exp.Add(time.Minute)
		e.clk.mu.Unlock()
	}
	lines, err := e.reap()
	if err != nil || len(lines) != 1 || !hasLine(lines, "close of binding "+bindID) {
		t.Fatalf("lines %q err %v", lines, err)
	}
	e.wantDeleted(en.Token)
	if e.hasEntry(bindID, 1) {
		t.Error("the expired entry was not dropped")
	}
}

// The temporary files cannot be listed: an inventory failure, 9.
func TestReapTempFilesUnlistable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 000")
	}
	e := newEnv(t)
	e.setSbx(gone())
	t.Cleanup(func() { os.Chmod(e.paths.Bindings, 0o700) })
	setHook(t, func(point, name string) {
		if point == "tempfiles" {
			if err := os.Chmod(e.paths.Bindings, 0o000); err != nil {
				t.Error(err)
			}
		}
	})
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "leftover temporary files") {
		t.Errorf("lines %q", lines)
	}
}

// The ledger cannot be listed (here: an item with an unexpected account
// name, which fails every listing): one line for it, closed bindings are
// not locked for it, and a binding whose own listing fails the same way
// adds no second line; exit 9 names the ledger.
func TestReapLedgerListingFailureReportedOnce(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active")
	e.bindWith(bindID2, dom, "closed", onSandbox2)
	e.bindWith(bindID3, dom, "closed", onSandbox2)
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	if err := e.kv.Put(ledger.Service, "not-an-entry", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var locked []string
	setHook(t, func(point, name string) {
		if point == "lifecycle" {
			mu.Lock()
			locked = append(locked, name)
			mu.Unlock()
		}
	})
	lines, err := e.reap()
	wantCode(t, err, exit.Local)
	if len(lines) != 1 || !hasLine(lines, "token ledger could not be listed") {
		t.Errorf("lines %q", lines)
	}
	if !strings.Contains(err.Error(), "token ledger") || strings.Contains(err.Error(), "binding record") {
		t.Errorf("message %q", err.Error())
	}
	if !slices.Equal(locked, []string{bindID}) {
		t.Errorf("lifecycle locks taken for %v, want only the active binding's", locked)
	}
}

// The final exit-9 message names the inventory failures that happened, and
// only those.
func TestReapInventoryFailureNamed(t *testing.T) {
	const (
		rec  = "a binding record could not be read"
		led  = "the token ledger could not be read completely"
		tmp  = "the leftover temporary files could not be listed"
		dup  = "a sandbox name is held by more than one binding that is not closed"
		cons = "the binding records for a sandbox name could not be read consistently"
	)
	all := []string{rec, led, tmp, dup, cons}
	cases := []struct {
		name  string
		setup func(e *env)
		want  []string
	}{
		{"record", func(e *env) { e.writeRaw(bindID2, "{not json") }, []string{rec}},
		{"record and the scan under the lock", func(e *env) {
			e.writeRaw(bindID2, "{not json")
			e.bind(bindID, dom, "closing")
		}, []string{rec, cons}},
		{"ledger", func(e *env) {
			e.bind(bindID, dom, "active")
			e.setSbx(world(sbox(sbName, sbxID, "running")))
			if err := e.kv.Put(ledger.Service, bindID+"/00000000000000ff", []byte("{corrupt")); err != nil {
				t.Fatal(err)
			}
		}, []string{led}},
		{"name held twice", func(e *env) {
			e.bind(bindID, dom, "active")
			e.bind(bindID2, otherDom, "active")
			e.setSbx(world(sbox(sbName, sbxID, "running")))
		}, []string{dup}},
		{"temporary files", func(e *env) {
			t.Cleanup(func() { os.Chmod(e.paths.Bindings, 0o700) })
			setHook(t, func(point, name string) {
				if point == "tempfiles" {
					if err := os.Chmod(e.paths.Bindings, 0o000); err != nil {
						t.Error(err)
					}
				}
			})
		}, []string{tmp}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if os.Geteuid() == 0 && c.name == "temporary files" {
				t.Skip("root reads a directory of mode 000")
			}
			e := newEnv(t)
			e.setSbx(gone())
			c.setup(e)
			_, err := e.reap()
			wantCode(t, err, exit.Local)
			for _, k := range all {
				if got, want := strings.Contains(err.Error(), k), slices.Contains(c.want, k); got != want {
					t.Errorf("message %q: names %q %v, want %v", err.Error(), k, got, want)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Leftover temporary files.

func TestReapTempFiles(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	// Another domain's binding whose sandbox is gone: never touched.
	e.bindWith(bindID2, otherDom, "closing", onSandbox2)
	mine := e.tempFile(".tmp.work.sbx-test-1.00112233445566ff")
	keep := []string{
		e.tempFile(".tmp.personal.sbx-test-1.00112233445566ff"), // another domain's
		e.tempFile(".tmp.work.SBX-TEST.00112233445566ff"),       // malformed sandbox
		e.tempFile(".tmp.work.sbx-test-1.0011"),                 // malformed nonce
		e.tempFile(".tmp.work.sbx-test-1.x.00112233445566ff"),
	}
	held := e.hold(lock.Lifecycle(e.paths.LifecycleLocks, sbName))
	reached, hit := signal()
	setHook(t, func(point, name string) {
		if point == "tempfile" && name == filepath.Base(mine) {
			hit()
		}
	})
	done := make(chan []string, 1)
	go func() { l, _ := e.reap(); done <- l }()
	waitHook(t, reached)
	time.Sleep(300 * time.Millisecond)
	if !exists(mine) {
		t.Fatal("the temporary file was removed without the lifecycle lock")
	}
	held.Release()
	if lines := <-done; len(lines) != 0 {
		t.Fatalf("lines %q", lines)
	}
	if exists(mine) {
		t.Error("this domain's temporary file is still there")
	}
	for _, p := range keep {
		if !exists(p) {
			t.Errorf("%s was removed", filepath.Base(p))
		}
	}
	wantState(t, e.load(bindID2), record.Closing, record.Active)
}

// A temporary file gone by the time reap holds the lock is no error: reap
// finds it gone (Lstat) and removes nothing.
func TestReapTempFileGoneUnderLock(t *testing.T) {
	e := newEnv(t)
	e.setSbx(gone())
	p := e.tempFile(".tmp.work.sbx-test-1.00112233445566ff")
	var mu sync.Mutex
	var points []string
	setHook(t, func(point, name string) {
		if name != filepath.Base(p) {
			return
		}
		mu.Lock()
		points = append(points, point)
		mu.Unlock()
		if point == "tempfile" {
			if err := os.Remove(p); err != nil {
				t.Error(err)
			}
		}
	})
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	if !slices.Equal(points, []string{"tempfile", "tempfile-gone"}) {
		t.Errorf("hook points %v, want the file removed before the lock and found gone under it", points)
	}
}

// A close that reap runs writes the close command's log line (S-2): the
// binding, action close, its outcome and exit code.
func TestReapLogsClose(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closing")                  // its sandbox is gone: closed
	e.bindWith(bindID3, dom, "closing", onSandbox2) // its sandbox runs: refused, 3
	e.setSbx(world(sbox(sbName2, sbxID2, "running")))
	lines, err := e.reap()
	if err != nil || len(lines) != 1 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	logb, err := os.ReadFile(e.paths.Log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"binding_id":"` + bindID + `","action":"close","outcome":"ok","exit_code":0`,
		`"binding_id":"` + bindID3 + `","action":"close","outcome":"refused","exit_code":3`,
	} {
		if !strings.Contains(string(logb), want) {
			t.Errorf("log has no %s line", want)
		}
	}
}

// ---------------------------------------------------------------------------
// The global github secret.

func TestReapGlobalSecret(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "active") // its sandbox is gone
	enA := e.addEntry(bindID, 1, nil)
	e.bindWith(bindID3, dom, "closing", onSandbox2) // its sandbox is present
	e.addEntry(bindID3, 2, nil)
	orphan := e.addEntry(bindID2, 3, nil)
	e.setSbx(withGlobal(world(sbox(sbName2, sbxID2, "stopped"))))

	lines, err := e.reap()
	if err != nil {
		t.Fatalf("err %v (lines %q)", err, lines)
	}
	if len(lines) != 2 || !hasLine(lines, "a global github secret exists in sbx (S-5)") || !hasLine(lines, "close of binding "+bindID3) {
		t.Fatalf("lines %q", lines)
	}
	wantState(t, e.load(bindID), record.Closed, record.Active)
	wantState(t, e.load(bindID3), record.Closing, record.Active)
	e.wantDeleted(enA.Token, orphan.Token)
	if !e.hasEntry(bindID3, 2) || e.hasEntry(bindID2, 3) {
		t.Error("ledger entries")
	}
	if st := e.sbxState(); st.Scoped[sbName2]["github"] == "" || len(st.Global) != 1 {
		t.Error("reap changed sbx secrets")
	}
}

func TestReapNothingToDo(t *testing.T) {
	e := newEnv(t)
	e.bind(bindID, dom, "closed")
	e.setSbx(world(sbox(sbName, sbxID, "running")))
	if lines, err := e.reap(); err != nil || len(lines) != 0 {
		t.Fatalf("lines %q err %v", lines, err)
	}
	if n := len(e.gh.Requests()); n != 0 {
		t.Errorf("GitHub asked %d times", n)
	}
}
