//go:build darwin && testhooks

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// The crash cases of SPEC 13: each runs the real binary with a
// fault point in its hooks file (exit 137 there), asserts the record, the
// ledger, fakesbx's state and the fake GitHub's, takes a copy of the state
// (Snapshot), runs the identical retry and then, on the copy, reap (with the
// clock past register's 10 minutes where a binding is still registering).
// New's cleanup runs AssertNoLeak and AssertDecoyUntouched.

// matrixEnv is an Env with Domain set up and ghtkn answering every get with
// the parent.
func matrixEnv(t *testing.T) *Env {
	t.Helper()
	e := New(t)
	out, errb, code := e.Run("setup", "--domain", Domain)
	want(t, "setup", code, 0, out, errb)
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParent)})
	return e
}

// regArgs is register for sandbox with repos at profile, in domain.
func regArgs(domain, sandbox, profile string, repos ...string) []string {
	args := []string{"register", "--domain", domain, "--sandbox", sandbox}
	for _, r := range repos {
		args = append(args, "--repo", r)
	}
	return append(args, "--kind", "user", "--profile", profile)
}

// regAB is the matrix's usual register: sbx-test-1 with {A,B} at pr.
var regAB = regArgs(Domain, "sbx-test-1", "pr", "example-org/alpha", "example-org/beta")

// registered runs args (exit 0) and returns the binding ID it printed.
func registered(t *testing.T, e *Env, args []string) string {
	t.Helper()
	out, errb, code := e.Run(args...)
	want(t, "register", code, 0, out, errb)
	if !uuidLine.Match(out) {
		t.Fatalf("register stdout is not a binding ID (%d bytes)", len(out))
	}
	return strings.TrimSuffix(string(out), "\n")
}

// recordOf reads binding id's record. The test only looks: it never syncs
// the bindings directory (Store.Read, not Load), so after a crash between
// the rename and the directory sync the command under test is the first to
// sync it (SPEC 6.4 "Durable writes").
func recordOf(t *testing.T, e *Env, id string) record.Record {
	t.Helper()
	r, err := record.Store{Dir: e.Paths.Bindings}.Read(id)
	if err != nil {
		t.Fatalf("binding record %s: %v", id, err)
	}
	return r
}

// allRecords are the binding records (each must be readable), read like
// recordOf, without a directory sync.
func allRecords(t *testing.T, e *Env) []record.Record {
	t.Helper()
	ents, err := os.ReadDir(e.Paths.Bindings)
	if err != nil {
		t.Fatalf("listing the binding records: %v", err)
	}
	var rs []record.Record
	for _, d := range ents {
		if record.IsRecordName(d.Name()) {
			rs = append(rs, recordOf(t, e, strings.TrimSuffix(d.Name(), ".json")))
		}
	}
	return rs
}

// onlyRecord is the one binding record there is.
func onlyRecord(t *testing.T, e *Env) record.Record {
	t.Helper()
	rs := allRecords(t, e)
	if len(rs) != 1 {
		t.Fatalf("%d binding records, want 1", len(rs))
	}
	return rs[0]
}

// wantRecord fails unless binding id is in state st (stage sg unless "")
// with closing_from from.
func wantRecord(t *testing.T, e *Env, step, id string, st record.State, sg record.Stage, from record.State) {
	t.Helper()
	r := recordOf(t, e, id)
	if r.State != st || (sg != "" && r.Stage != sg) || r.ClosingFrom != from {
		t.Errorf("%s: binding %s is %s at stage %s (closing_from %q), want %s at stage %s (closing_from %q)", step, id, r.State, r.Stage, r.ClosingFrom, st, sg, from)
	}
}

// ledgerOf is binding id's ledger entries, read in-process from the file
// keychain store (the tokens stay in memory and are only compared).
func ledgerOf(t *testing.T, e *Env, id string) []ledger.Entry {
	t.Helper()
	l := ledger.Ledger{KV: kv.FileStore{Dir: e.KV}, LocksDir: e.Paths.StateLocks}
	es, err := l.ForBinding(id)
	if err != nil {
		t.Fatalf("reading the ledger of %s: %v", id, err)
	}
	return es
}

// wantLedger fails unless binding id's ledger holds exactly the children
// numbered n (testkit.CanaryChild), each with purpose p and state st.
func wantLedger(t *testing.T, e *Env, step, id string, p ledger.Purpose, st ledger.RevState, n ...int) {
	t.Helper()
	es := ledgerOf(t, e, id)
	got := map[string]bool{}
	for _, en := range es {
		got[en.Token] = true
		if en.Purpose != p || en.State != st {
			t.Errorf("%s: a ledger entry of %s is %s/%s, want %s/%s", step, id, en.Purpose, en.State, p, st)
		}
	}
	if len(es) != len(n) {
		t.Errorf("%s: %d ledger entries for %s, want %d", step, len(es), id, len(n))
	}
	for _, i := range n {
		if !got[testkit.CanaryChild(i)] {
			t.Errorf("%s: child %d is not in the ledger of %s", step, i, id)
		}
	}
}

// sandboxOf is fakesbx's sandbox name.
func sandboxOf(t *testing.T, e *Env, name string) Sandbox {
	t.Helper()
	for _, s := range e.ReadSbx().Sandboxes {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("fakesbx has no sandbox %s", name)
	return Sandbox{}
}

// secretOf is the command of sandbox's scoped github secret, if any.
func secretOf(e *Env, sandbox string) (string, bool) {
	c, ok := e.ReadSbx().Scoped[sandbox]["github"]
	return c, ok
}

// helperCmd is the command register stores for binding id (SPEC 8.2), with
// the binary at bin.
func helperCmd(bin, domain, id string) string {
	return bin + " token --domain " + domain + " --binding " + id
}

// wantSbx fails unless sandbox name has status st and its scoped github
// secret is cmd ("" none).
func wantSbx(t *testing.T, e *Env, step, name, st, cmd string) {
	t.Helper()
	if s := sandboxOf(t, e, name); s.Status != st {
		t.Errorf("%s: sandbox %s is %s, want %s", step, name, s.Status, st)
	}
	got, ok := secretOf(e, name)
	switch {
	case cmd == "" && ok:
		t.Errorf("%s: sandbox %s still has a scoped github secret", step, name)
	case cmd != "" && got != cmd:
		t.Errorf("%s: sandbox %s's github secret is %q, want %q", step, name, Redact([]byte(got)), cmd)
	}
}

// wantRevoked fails unless child n's revocation at the fake GitHub is rev.
func wantRevoked(t *testing.T, e *Env, step string, rev bool, n ...int) {
	t.Helper()
	for _, i := range n {
		if e.W.IsRevoked(testkit.CanaryChild(i)) != rev {
			t.Errorf("%s: child %d revoked: %v, want %v", step, i, !rev, rev)
		}
	}
}

// wantStatus fails unless `status --sandbox name` prints line (exit 0 for
// "free\n", 3 otherwise).
func wantStatus(t *testing.T, e *Env, step, name, line string) {
	t.Helper()
	out, errb, code := e.Run("status", "--sandbox", name)
	wc := 3
	if line == "free\n" {
		wc = 0
	}
	if code != wc || string(out) != line {
		t.Errorf("%s: status %s: exit %d %q (stderr %q), want %d %q", step, name, code, Redact(out), Redact(errb), wc, line)
	}
}

// runReap runs reap of Domain and requires exit code wc and an empty
// stdout.
func runReap(t *testing.T, e *Env, step string, wc int) []byte {
	t.Helper()
	return runReapFor(t, e, step, Domain, wc)
}

// runReapFor is runReap of domain.
func runReapFor(t *testing.T, e *Env, step, domain string, wc int) []byte {
	t.Helper()
	out, errb, code := e.Run("reap", "--domain", domain)
	if code != wc || len(out) != 0 {
		t.Errorf("%s: reap exit %d, stdout %d bytes (stderr %q), want %d", step, code, len(out), Redact(errb), wc)
	}
	return errb
}

// crashes runs args with the fault point point and requires exit 137 and
// nothing on stdout (the crash is before any success output).
func crashes(t *testing.T, e *Env, point string, args ...string) {
	t.Helper()
	e.SetFaults(point)
	out, errb, code := e.Run(args...)
	e.SetFaults()
	if code != 137 || len(out) != 0 {
		t.Fatalf("crash at %s: exit %d, stdout %d bytes (stderr %q), want 137 and nothing", point, code, len(out), Redact(errb))
	}
}

// regCrash is what a crashed register left: the record's state and stage,
// whether the first child was minted and ledgered, whether the scoped
// secret was set.
type regCrash struct {
	point   string
	state   record.State
	stage   record.Stage
	minted  bool
	secret  bool
	helpers int // fakesbx's helper runs before the crash
}

// registerCrash is one register crash case of SPEC 13: crash at c.point,
// assert the state, copy it, retry (resume, SPEC 6.4: same binding ID,
// active, the first child reused), then reap on the copy: a binding still
// registering is untouched while it is younger than 10 minutes and closed
// (its sandbox kept running, its secret removed, its child revoked) once
// the clock is past them; an active one stays as it is.
func registerCrash(t *testing.T, c regCrash) {
	e := matrixEnv(t)
	crashes(t, e, c.point, regAB...)
	rec := onlyRecord(t, e)
	id := rec.BindingID
	cmd := helperCmd(e.Bin, Domain, id)
	wantRecord(t, e, "after the crash", id, c.state, c.stage, "")
	children, mints := []int{}, 0
	if c.minted {
		children, mints = []int{1}, 1
	}
	wantLedger(t, e, "after the crash", id, ledger.Emitted, ledger.Live, children...)
	if e.W.Minted() != mints {
		t.Errorf("after the crash: %d children minted, want %d", e.W.Minted(), mints)
	}
	secret := ""
	if c.secret {
		secret = cmd
	}
	wantSbx(t, e, "after the crash", "sbx-test-1", "running", secret)
	if n := len(e.Helpers()); n != c.helpers {
		t.Errorf("after the crash: fakesbx ran the helper %d times, want %d", n, c.helpers)
	}

	snap := e.Snapshot()

	// The identical retry resumes the binding; from stage pinned on it
	// repeats step 5 (`sbx secret set --force`, its callback the helper),
	// also when the crash came after attaching (SPEC 6.4 step 5); an active binding
	// is only reported.
	sets, helpers := e.CallCount(e.Sbx, "secret set"), len(e.Helpers())
	if got := registered(t, e, regAB); got != id {
		t.Errorf("retry: binding %s, want the crashed binding %s", got, id)
	}
	wantSets := 1
	if c.state == record.Active {
		wantSets = 0
	}
	if n := e.CallCount(e.Sbx, "secret set") - sets; n != wantSets {
		t.Errorf("retry: %d sbx secret set calls, want %d", n, wantSets)
	}
	if n := len(e.Helpers()) - helpers; n != wantSets {
		t.Errorf("retry: fakesbx ran the helper %d times, want %d", n, wantSets)
	}
	wantRecord(t, e, "retry", id, record.Active, record.Attached, "")
	wantLedger(t, e, "retry", id, ledger.Emitted, ledger.Live, 1)
	if e.W.Minted() != 1 {
		t.Errorf("retry: %d children minted in all, want 1 (the first child reused)", e.W.Minted())
	}
	wantSbx(t, e, "retry", "sbx-test-1", "running", cmd)
	for _, h := range e.Helpers() {
		checkHelper(t, e, h, id, testkit.CanaryChild(1))
	}
	wantStatus(t, e, "retry", "sbx-test-1", "held "+Domain+" "+id+" active\n")

	// reap on the copy taken before the retry.
	e.UseCopy(snap)
	if c.state == record.Active {
		e.SetClock("11m")
		runReap(t, e, "reap of the copy", 0)
		wantRecord(t, e, "reap of the copy", id, record.Active, record.Attached, "")
		wantLedger(t, e, "reap of the copy", id, ledger.Emitted, ledger.Live, 1)
		wantRevoked(t, e, "reap of the copy", false, 1)
		wantSbx(t, e, "reap of the copy", "sbx-test-1", "running", cmd)
		return
	}
	runReap(t, e, "reap of the copy, binding younger than 10 minutes", 0)
	wantRecord(t, e, "reap of the copy, binding younger than 10 minutes", id, c.state, c.stage, "")
	wantLedger(t, e, "reap of the copy, binding younger than 10 minutes", id, ledger.Emitted, ledger.Live, children...)
	wantRevoked(t, e, "reap of the copy, binding younger than 10 minutes", false, children...)
	wantSbx(t, e, "reap of the copy, binding younger than 10 minutes", "sbx-test-1", "running", secret)
	e.SetClock("11m")
	runReap(t, e, "reap of the copy, 11 minutes later", 0)
	wantRecord(t, e, "reap of the copy, 11 minutes later", id, record.Closed, "", record.Registering)
	wantLedger(t, e, "reap of the copy, 11 minutes later", id, "", "")
	wantRevoked(t, e, "reap of the copy, 11 minutes later", true, children...)
	// Never active: the running sandbox is not stopped (close step 2).
	wantSbx(t, e, "reap of the copy, 11 minutes later", "sbx-test-1", "running", "")
	if n := e.CallCount(e.Sbx, "stop"); n != 0 {
		t.Errorf("reap of the copy: %d sbx stop calls, want none", n)
	}
	wantStatus(t, e, "reap of the copy, 11 minutes later", "sbx-test-1", "free\n")
}

// TestCrashRegisterStage: a crash after the rename and before the
// directory fsync, and one after the commit, at each durable stage of
// register (SPEC 6.4 "Durable writes", "Register"; 13).
func TestCrashRegisterStage(t *testing.T) {
	for _, c := range []regCrash{
		{state: record.Registering, stage: record.Reserved},
		{state: record.Registering, stage: record.Pinned},
		{state: record.Registering, stage: record.Attached, minted: true, secret: true, helpers: 1},
		{state: record.Active, stage: record.Attached, minted: true, secret: true, helpers: 1},
	} {
		tag := string(c.stage)
		if c.state == record.Active {
			tag = "active"
		}
		for _, at := range []string{"after-rename", "after-commit"} {
			c := c
			c.point = at + ":" + tag
			t.Run(tag+"/"+at, func(t *testing.T) {
				t.Parallel()
				registerCrash(t, c)
			})
		}
	}
}

// TestCrashAfterFirstTokenLedger: a crash after step 4's ledger commit
// (the first child emitted, stage pinned, nothing attached).
func TestCrashAfterFirstTokenLedger(t *testing.T) {
	t.Parallel()
	registerCrash(t, regCrash{point: "register:after-first-token", state: record.Registering, stage: record.Pinned, minted: true})
}

// TestCrashAfterSecretSet: a crash after `sbx secret set` succeeded and
// before stage attached was committed; the retry repeats step 5.
func TestCrashAfterSecretSet(t *testing.T) {
	t.Parallel()
	registerCrash(t, regCrash{point: "register:after-secret-set", state: record.Registering, stage: record.Pinned, minted: true, secret: true, helpers: 1})
}

// activeBinding is matrixEnv with sbx-test-1 registered ({A,B} pr, child 1).
func activeBinding(t *testing.T) (*Env, string) {
	t.Helper()
	e := matrixEnv(t)
	return e, registered(t, e, regAB)
}

// TestCrashCloseCommit: a crash after the rename and after the commit of
// close's closing and closed records (SPEC 6.4 close steps 1 and 5; 13),
// each followed by the identical retry and, on a copy, reap.
func TestCrashCloseCommit(t *testing.T) {
	for _, tag := range []string{"closing", "closed"} {
		for _, at := range []string{"after-rename", "after-commit"} {
			tag, point := tag, at+":"+tag
			t.Run(tag+"/"+at, func(t *testing.T) {
				t.Parallel()
				e, id := activeBinding(t)
				cmd := helperCmd(e.Bin, Domain, id)
				cl := []string{"close", "--domain", Domain, "--binding", id, "--stop"}
				crashes(t, e, point, cl...)
				if tag == "closing" {
					// Step 1 committed, nothing else done.
					wantRecord(t, e, "after the crash", id, record.Closing, "", record.Active)
					wantSbx(t, e, "after the crash", "sbx-test-1", "running", cmd)
					wantLedger(t, e, "after the crash", id, ledger.Emitted, ledger.Live, 1)
					wantRevoked(t, e, "after the crash", false, 1)
				} else {
					// Everything done, closed renamed into place.
					wantRecord(t, e, "after the crash", id, record.Closed, "", record.Active)
					wantSbx(t, e, "after the crash", "sbx-test-1", "stopped", "")
					wantLedger(t, e, "after the crash", id, "", "")
					wantRevoked(t, e, "after the crash", true, 1)
				}
				snap := e.Snapshot()

				// The identical retry finishes (or finds closed: exit 0).
				reqs, stops, rms := len(e.GH.Requests()), e.CallCount(e.Sbx, "stop"), e.CallCount(e.Sbx, "secret rm")
				fails(t, e, "retry", 0, cl...)
				wantRecord(t, e, "retry", id, record.Closed, "", record.Active)
				wantSbx(t, e, "retry", "sbx-test-1", "stopped", "")
				wantLedger(t, e, "retry", id, "", "")
				wantRevoked(t, e, "retry", true, 1)
				if tag == "closed" && (len(e.GH.Requests()) != reqs || e.CallCount(e.Sbx, "stop") != stops || e.CallCount(e.Sbx, "secret rm") != rms) {
					t.Error("retry of a closed binding: GitHub or a name-based sbx call was used")
				}
				wantStatus(t, e, "retry", "sbx-test-1", "free\n")

				// reap on the copy.
				e.UseCopy(snap)
				if tag == "closed" {
					reqs, stops, rms = len(e.GH.Requests()), e.CallCount(e.Sbx, "stop"), e.CallCount(e.Sbx, "secret rm")
					runReap(t, e, "reap of the copy", 0)
					wantRecord(t, e, "reap of the copy", id, record.Closed, "", record.Active)
					if len(e.GH.Requests()) != reqs || e.CallCount(e.Sbx, "stop") != stops || e.CallCount(e.Sbx, "secret rm") != rms {
						t.Error("reap of a closed binding: GitHub or a name-based sbx call was used")
					}
					return
				}
				// reap never stops a sandbox: the binding, entered from
				// active, stays closing while it runs (a finding, exit 1).
				if msg := runReap(t, e, "reap of the copy, sandbox running", 1); !strings.Contains(string(msg), "still running") {
					t.Errorf("reap of the copy, sandbox running: stderr %q does not say so", Redact(msg))
				}
				wantRecord(t, e, "reap of the copy, sandbox running", id, record.Closing, "", record.Active)
				wantSbx(t, e, "reap of the copy, sandbox running", "sbx-test-1", "running", cmd)
				wantRevoked(t, e, "reap of the copy, sandbox running", false, 1)
				stopSandbox(t, e, "sbx-test-1")
				runReap(t, e, "reap of the copy, sandbox stopped", 0)
				wantRecord(t, e, "reap of the copy, sandbox stopped", id, record.Closed, "", record.Active)
				wantSbx(t, e, "reap of the copy, sandbox stopped", "sbx-test-1", "stopped", "")
				wantLedger(t, e, "reap of the copy, sandbox stopped", id, "", "")
				wantRevoked(t, e, "reap of the copy, sandbox stopped", true, 1)
			})
		}
	}
}

// stopSandbox stops sandbox name in fakesbx (the person stops it).
func stopSandbox(t *testing.T, e *Env, name string) {
	t.Helper()
	e.UpdateSbx(func(s *SbxState) {
		for i := range s.Sandboxes {
			if s.Sandboxes[i].Name == name {
				s.Sandboxes[i].Status = "stopped"
			}
		}
	})
}

// TestCloseRetryAfterCleanup: close crashes after its ledger cleanup and
// before closed is committed (SPEC 6.4 close step 5); the retry commits
// closed without touching GitHub, and so does reap on a copy.
func TestCloseRetryAfterCleanup(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	cl := []string{"close", "--domain", Domain, "--binding", id, "--stop"}
	crashes(t, e, "close:after-ledger-cleanup", cl...)
	wantRecord(t, e, "after the crash", id, record.Closing, "", record.Active)
	wantSbx(t, e, "after the crash", "sbx-test-1", "stopped", "")
	wantLedger(t, e, "after the crash", id, "", "")
	wantRevoked(t, e, "after the crash", true, 1)
	snap := e.Snapshot()

	for _, step := range []string{"retry", "reap of the copy"} {
		if step == "reap of the copy" {
			e.UseCopy(snap)
		}
		reqs, stops, rms := len(e.GH.Requests()), e.CallCount(e.Sbx, "stop"), e.CallCount(e.Sbx, "secret rm")
		if step == "retry" {
			fails(t, e, step, 0, cl...)
		} else {
			runReap(t, e, step, 0)
		}
		wantRecord(t, e, step, id, record.Closed, "", record.Active)
		wantLedger(t, e, step, id, "", "")
		if len(e.GH.Requests()) != reqs || e.CallCount(e.Sbx, "stop") != stops || e.CallCount(e.Sbx, "secret rm") != rms {
			t.Errorf("%s: GitHub or a name-based sbx call was used after the cleanup had finished", step)
		}
		wantStatus(t, e, step, "sbx-test-1", "free\n")
	}
}

// TestCloseRetryKeepsClosingFrom: a close of an active binding whose
// sandbox runs, without --stop, exits 3 and leaves it closing from active;
// the identical retry does the same (closing_from is written only on the
// first entry, so the retry never mistakes it for a binding that never
// became active and detaches the running sandbox); --stop then finishes it.
// reap on a copy never stops it either.
func TestCloseRetryKeepsClosingFrom(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	cmd := helperCmd(e.Bin, Domain, id)
	cl := []string{"close", "--domain", Domain, "--binding", id}
	check := func(step string) {
		t.Helper()
		wantRecord(t, e, step, id, record.Closing, "", record.Active)
		wantSbx(t, e, step, "sbx-test-1", "running", cmd)
		wantLedger(t, e, step, id, ledger.Emitted, ledger.Live, 1)
		wantRevoked(t, e, step, false, 1)
	}
	fails(t, e, "close without --stop", 3, cl...)
	check("close without --stop")
	snap := e.Snapshot()

	rms, stops := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop")
	if msg := fails(t, e, "retry without --stop", 3, cl...); !strings.Contains(string(msg), "still running") {
		t.Errorf("retry without --stop: stderr %q", Redact(msg))
	}
	check("retry without --stop")
	if e.CallCount(e.Sbx, "secret rm") != rms || e.CallCount(e.Sbx, "stop") != stops {
		t.Error("retry without --stop: the sandbox was detached or stopped")
	}
	fails(t, e, "close --stop", 0, append(cl, "--stop")...)
	wantRecord(t, e, "close --stop", id, record.Closed, "", record.Active)
	wantSbx(t, e, "close --stop", "sbx-test-1", "stopped", "")
	wantRevoked(t, e, "close --stop", true, 1)

	e.UseCopy(snap)
	if msg := runReap(t, e, "reap of the copy", 1); !strings.Contains(string(msg), "close of binding "+id+": sandbox sbx-test-1 is still running") {
		t.Errorf("reap of the copy: stderr %q does not name the cause", Redact(msg))
	}
	check("reap of the copy")
	stopSandbox(t, e, "sbx-test-1")
	runReap(t, e, "reap of the copy, sandbox stopped", 0)
	wantRecord(t, e, "reap of the copy, sandbox stopped", id, record.Closed, "", record.Active)
	wantRevoked(t, e, "reap of the copy, sandbox stopped", true, 1)
}

// rawRecord is binding id's record file as a JSON object (for a test that
// derives a second record from it).
func rawRecord(t *testing.T, e *Env, id string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.Paths.Bindings, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestMalformedClockOffset: a malformed clock_offset in the hooks file ends
// every command that reads the clock (register, token, close, reap) with 9
// and the hooks file's fixed line, before any fake or GitHub is used and
// before anything changes (internal/cli/clock.go).
func TestMalformedClockOffset(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	e.SetClock("eleven minutes")
	for _, args := range [][]string{
		regAB,
		{"token", "--domain", Domain, "--binding", id},
		{"close", "--domain", Domain, "--binding", id, "--stop"},
		{"reap", "--domain", Domain},
	} {
		name := args[0] + " with a malformed clock_offset"
		local(t, e, name, func() {
			if msg := fails(t, e, name, 9, args...); string(msg) != "sandbox-gh-token: test hooks file: malformed clock_offset\n" {
				t.Errorf("%s: stderr %q", name, Redact(msg))
			}
		})
	}
	e.SetClock("")
	wantRecord(t, e, "after the refusals", id, record.Active, record.Attached, "")
	wantLedger(t, e, "after the refusals", id, ledger.Emitted, ledger.Live, 1)
	wantRevoked(t, e, "after the refusals", false, 1)
	wantSbx(t, e, "after the refusals", "sbx-test-1", "running", helperCmd(e.Bin, Domain, id))
}
