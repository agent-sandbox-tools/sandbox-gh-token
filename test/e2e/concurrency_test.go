//go:build darwin && testhooks

package e2e

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// The concurrency cases of SPEC 13, also run with
// -race -count=10 -run 'Concurrent|Races|During'. Runs that must overlap
// are started together (Env.Start) or held at a pause point (hooks.Pause)
// until the other side is seen with the lock file it has to wait for open
// (Proc.WaitOpen; the wait itself is inferred from its lack of progress).

// settle is how long a run gets to act on a window it must not act in: a
// run that does not wait would have made its requests by then.
const settle = 700 * time.Millisecond

// TestReapDuringVerification: reap overlapping a live token verification
// never revokes its candidate (SPEC 6.4 Reap). token is held at
// token:verifying with its child ledgered as candidate and the binding
// lock held; reap runs meanwhile and waits for that lock (its retry of
// candidate entries re-reads them under it), so it sees the child only
// after the token routine emitted it. No retry or copy: nothing failed or
// crashed, and reap is the command under test.
func TestReapDuringVerification(t *testing.T) {
	e, id := activeBinding(t)
	cmd := helperCmd(e.Bin, Domain, id)
	// A new parent: no cached child fits, so token mints child 2.
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParentN(2))})
	e.SetPause(true)
	e.Release("token:before-write")
	tok := e.Start("token", "--domain", Domain, "--binding", id)
	e.WaitReached("token:verifying")
	cand := false
	for _, en := range ledgerOf(t, e, id) {
		if en.Token == testkit.CanaryChild(2) {
			cand = en.Purpose == ledger.Candidate && en.State == ledger.Live
		}
	}
	if !cand {
		t.Fatal("token is not holding child 2 as a live candidate at token:verifying")
	}
	wantRecord(t, e, "token verifying", id, record.Active, record.Attached, "")
	wantSbx(t, e, "token verifying", "sbx-test-1", "running", cmd)

	// reap is seen with the binding's lock file open (WaitOpen observes
	// the open file, not the flock wait: reap opens it only to take the
	// lock, which the verifying token holds). After settle, the keychain
	// store, which logs every call (never a value), shows only reap's
	// ledger listing and reap is still running: it has not read the
	// binding's entries, so it is waiting for the lock.
	calls := filepath.Join(e.KV, kv.CallLog)
	reqs, seen := len(e.GH.Requests()), len(storeCalls(t, calls))
	rp := e.Start("reap", "--domain", Domain)
	rp.WaitOpen(filepath.Join(e.Paths.StateLocks, id+".lock"))
	time.Sleep(settle)
	if got := storeCalls(t, calls)[seen:]; len(got) != 1 || got[0] != "accounts "+ledger.Service {
		t.Errorf("reap's keychain store calls while the candidate was being verified: %q, want only the ledger listing", got)
	}
	if deleted(e, reqs) || e.W.IsRevoked(testkit.CanaryChild(2)) {
		t.Error("reap sent a revocation while the candidate was being verified")
	}
	if !rp.Running() {
		t.Error("reap ended while token held the binding lock: it did not wait for the verification")
	}
	e.Release("token:verifying")

	out, errb, code := tok.Wait()
	want(t, "token", code, 0, nil, errb)
	if string(out) != testkit.CanaryChild(2) {
		t.Errorf("token printed something else than child 2 (%d bytes)", len(out))
	}
	_, errb, code = rp.Wait()
	want(t, "reap", code, 0, nil, errb)
	if deleted(e, reqs) {
		t.Error("reap revoked a token")
	}
	wantRevoked(t, e, "after both", false, 1, 2)
	wantLedger(t, e, "after both", id, ledger.Emitted, ledger.Live, 1, 2)
	wantRecord(t, e, "after both", id, record.Active, record.Attached, "")
	wantSbx(t, e, "after both", "sbx-test-1", "running", cmd)
}

// TestConcurrentRegisterSameName: two register calls for one name at once
// leave exactly one binding that is not closed; the other call prints the
// same binding ID (identical request: the second finds it active) or exits
// 3 (another request: the name is held), and creates nothing (SPEC 6.4
// "Name ownership", 13): no record, no ledger entry. No retry or copy:
// nothing failed or crashed; in "identical" the second call is the
// identical retry, and reap has nothing to do for an active binding.
func TestConcurrentRegisterSameName(t *testing.T) {
	e := matrixEnv(t)
	t.Run("identical", func(t *testing.T) {
		ps := e.StartAll(regAB, regAB)
		p1, p2 := ps[0], ps[1]
		o1, er1, c1 := p1.Wait()
		o2, er2, c2 := p2.Wait()
		want(t, "first register", c1, 0, o1, er1)
		want(t, "second register", c2, 0, o2, er2)
		if !uuidLine.Match(o1) || string(o1) != string(o2) {
			t.Fatalf("the two registers printed %q and %q, want one binding ID", Redact(o1), Redact(o2))
		}
		id := strings.TrimSuffix(string(o1), "\n")
		holders(t, e, "sbx-test-1", 1, id)
		if e.W.Minted() != 1 {
			t.Errorf("%d children minted, want 1", e.W.Minted())
		}
		if n := e.CallCount(e.Sbx, "secret set"); n != 1 {
			t.Errorf("%d sbx secret set calls, want 1", n)
		}
		wantLedger(t, e, "after both", id, ledger.Emitted, ledger.Live, 1)
		ledgerBindings(t, e, "after both", id)
		wantStatus(t, e, "after both", "sbx-test-1", "held "+Domain+" "+id+" active\n")
	})
	t.Run("different sets", func(t *testing.T) {
		mints := e.W.Minted()
		ab := regArgs(Domain, "sbx-test-2", "pr", "example-org/alpha", "example-org/beta")
		c := regArgs(Domain, "sbx-test-2", "push", "example-org/gamma")
		ps := e.StartAll(ab, c)
		p1, p2 := ps[0], ps[1]
		o1, er1, c1 := p1.Wait()
		o2, er2, c2 := p2.Wait()
		win, lose, loseErr := o1, o2, er2
		if c1 != 0 {
			win, lose, loseErr = o2, o1, er1
		}
		if !(c1 == 0 && c2 == 3 || c1 == 3 && c2 == 0) {
			t.Fatalf("exit codes %d and %d, want one 0 and one 3 (stderr %q, %q)", c1, c2, Redact(er1), Redact(er2))
		}
		if !uuidLine.Match(win) || len(lose) != 0 || !strings.Contains(string(loseErr), "held by binding") {
			t.Errorf("winner stdout %q, loser stdout %d bytes, loser stderr %q", Redact(win), len(lose), Redact(loseErr))
		}
		wid := strings.TrimSuffix(string(win), "\n")
		holders(t, e, "sbx-test-2", 1, wid)
		if got := e.W.Minted() - mints; got != 1 {
			t.Errorf("%d children minted, want 1", got)
		}
		wantLedger(t, e, "after both", wid, ledger.Emitted, ledger.Live, mints+1)
		ledgerBindings(t, e, "after both", onlyRecordFor(t, e, "sbx-test-1"), wid)
	})
}

// ledgerBindings fails unless the ledger has entries for exactly the
// bindings ids.
func ledgerBindings(t *testing.T, e *Env, step string, ids ...string) {
	t.Helper()
	l := ledger.Ledger{KV: kv.FileStore{Dir: e.KV}, LocksDir: e.Paths.StateLocks}
	got, err := l.Bindings()
	if err != nil {
		t.Fatalf("%s: listing the ledger: %v", step, err)
	}
	slices.Sort(got)
	want := slices.Sorted(slices.Values(ids))
	if !slices.Equal(got, want) {
		t.Errorf("%s: the ledger has entries for %v, want %v", step, got, want)
	}
}

// onlyRecordFor is the binding ID of sandbox's one record.
func onlyRecordFor(t *testing.T, e *Env, sandbox string) string {
	t.Helper()
	var ids []string
	for _, r := range allRecords(t, e) {
		if r.Sandbox == sandbox {
			ids = append(ids, r.BindingID)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("sandbox %s has %d binding records, want 1", sandbox, len(ids))
	}
	return ids[0]
}

// storeCalls are the lines of the keychain store's call log.
func storeCalls(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// holders fails unless sandbox has exactly n binding records, the one not
// closed being id ("": every one closed).
func holders(t *testing.T, e *Env, sandbox string, n int, id string) {
	t.Helper()
	var all, open []string
	for _, r := range allRecords(t, e) {
		if r.Sandbox != sandbox {
			continue
		}
		all = append(all, r.BindingID)
		if r.State != record.Closed {
			open = append(open, r.BindingID)
		}
	}
	if len(all) != n || (id == "" && len(open) != 0) || (id != "" && (len(open) != 1 || open[0] != id)) {
		t.Errorf("sandbox %s: records %v, not closed %v; want %d records, %s the one not closed", sandbox, all, open, n, id)
	}
}

// TestRegisterRacesClose: a close of the name started while register is
// between its first token and attaching (it holds the lifecycle lock)
// waits for register to finish, then closes the binding it activated:
// exactly one consistent outcome (SPEC 6.4 "Locks", 13), the binding
// closed from active, its secret removed, its child revoked, the sandbox
// stopped (--stop) and the name free. The identical retry of the close
// exits 0 and does nothing more; reap on a copy taken before it does
// nothing either.
func TestRegisterRacesClose(t *testing.T) {
	e := matrixEnv(t)
	e.SetPause(true)
	e.Release("token:verifying")
	e.Release("token:before-write")
	reg := e.Start(regAB...)
	e.WaitReached("register:before-attach")
	rec := onlyRecord(t, e)
	id := rec.BindingID
	wantRecord(t, e, "register paused", id, record.Registering, record.Pinned, "")

	// close is seen with the name's lifecycle lock file open (WaitOpen
	// observes the open file, not the flock wait: close opens it only to
	// take the lock, which register holds). After settle, close is still
	// running and has not called sbx: it is waiting for the lock.
	calls := len(e.SbxCalls())
	cl := e.Start("close", "--domain", Domain, "--sandbox", "sbx-test-1", "--stop")
	cl.WaitOpen(filepath.Join(e.Paths.LifecycleLocks, "sbx-test-1.lock"))
	time.Sleep(settle)
	if !cl.Running() {
		t.Error("close ended while register held the lifecycle lock")
	}
	if len(e.SbxCalls()) != calls {
		t.Error("close called sbx while register held the lifecycle lock")
	}
	e.Release("register:before-attach")

	out, errb, code := reg.Wait()
	want(t, "register", code, 0, out, errb)
	if string(out) != id+"\n" {
		t.Errorf("register printed %q, want %s", Redact(out), id)
	}
	_, errb, code = cl.Wait()
	want(t, "close", code, 0, nil, errb)
	holders(t, e, "sbx-test-1", 1, "")
	wantRecord(t, e, "after both", id, record.Closed, "", record.Active)
	wantSbx(t, e, "after both", "sbx-test-1", "stopped", "")
	wantLedger(t, e, "after both", id, "", "")
	wantRevoked(t, e, "after both", true, 1)
	wantStatus(t, e, "after both", "sbx-test-1", "free\n")
	snap := e.Snapshot()

	// The identical retry of the close: exit 0, nothing more done.
	local(t, e, "retry of the close", func() {
		fails(t, e, "retry of the close", 0, "close", "--domain", Domain, "--sandbox", "sbx-test-1", "--stop")
	})
	wantRecord(t, e, "retry of the close", id, record.Closed, "", record.Active)
	wantStatus(t, e, "retry of the close", "sbx-test-1", "free\n")

	// reap on the copy taken before the retry: the binding is closed and
	// has no entries left, so reap does nothing for it.
	e.UseCopy(snap)
	reqs, sets := len(e.GH.Requests()), e.CallCount(e.Sbx, "secret set")
	rms, stops := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop")
	runReap(t, e, "reap of the copy", 0)
	if len(e.GH.Requests()) != reqs || e.CallCount(e.Sbx, "secret set") != sets || e.CallCount(e.Sbx, "secret rm") != rms || e.CallCount(e.Sbx, "stop") != stops {
		t.Error("reap of the copy: GitHub was used, or a secret set, removed or a sandbox stopped")
	}
	wantRecord(t, e, "reap of the copy", id, record.Closed, "", record.Active)
	wantSbx(t, e, "reap of the copy", "sbx-test-1", "stopped", "")
	wantLedger(t, e, "reap of the copy", id, "", "")
	wantStatus(t, e, "reap of the copy", "sbx-test-1", "free\n")
}

// TestTwoBindingsConcurrentTokens: two sandboxes refreshing at once, 20
// token runs each in parallel after the parent changed: each binding mints
// exactly one new child (the binding lock serializes its runs; the others
// reuse it), every run prints its own binding's child, and the bindings'
// children differ (SPEC 6.4 "Token": never shared between bindings; 13).
// No retry or copy: nothing failed or crashed, the 20 runs per binding are
// the repeats, and reap has nothing to do for two active bindings.
func TestTwoBindingsConcurrentTokens(t *testing.T) {
	e := matrixEnv(t)
	b1 := registered(t, e, regAB)
	b2 := registered(t, e, regArgs(Domain, "sbx-test-2", "push", "example-org/gamma"))
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParentN(2))})
	ids := []string{b1, b2}
	var runs [][]string
	for i := 0; i < 20; i++ {
		for _, id := range ids {
			runs = append(runs, []string{"token", "--domain", Domain, "--binding", id})
		}
	}
	var procs [2][]*Proc
	for i, p := range e.StartAll(runs...) {
		procs[i%2] = append(procs[i%2], p)
	}
	var printed [2]map[string]int
	for b := range ids {
		printed[b] = map[string]int{}
		for _, p := range procs[b] {
			out, errb, code := p.Wait()
			want(t, "token", code, 0, nil, errb)
			printed[b][string(out)]++
		}
	}
	if e.W.Minted() != 4 {
		t.Errorf("%d children minted in all, want 4 (one per binding at register, one per binding after the parent changed)", e.W.Minted())
	}
	fresh := map[string]int{testkit.CanaryChild(3): 3, testkit.CanaryChild(4): 4}
	var got [2]int
	for b := range ids {
		if len(printed[b]) != 1 {
			t.Errorf("binding %d: its runs printed %d different tokens, want 1", b+1, len(printed[b]))
		}
		for tok, n := range printed[b] {
			got[b] = fresh[tok]
			if got[b] == 0 || n != 20 {
				t.Errorf("binding %d: printed a token that is not a fresh child (%d runs)", b+1, n)
			}
		}
	}
	if got[0] == got[1] {
		t.Error("both bindings printed the same child")
	}
	for b, id := range ids {
		wantLedger(t, e, "after the runs", id, ledger.Emitted, ledger.Live, b+1, got[b])
	}
	wantRevoked(t, e, "after the runs", false, 1, 2, 3, 4)
}
