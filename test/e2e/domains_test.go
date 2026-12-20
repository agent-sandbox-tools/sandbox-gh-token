//go:build darwin && testhooks

package e2e

import (
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
)

// The cross-domain and replacement cases of SPEC 13. Other (leak
// test) is the throwaway second domain; in the e2e environment both domains
// share the file keychain store.

// setupOther writes Other's configuration ({A,B} at pr) and runs its setup.
func setupOther(t *testing.T, e *Env) {
	t.Helper()
	e.WriteConfigFor(Other, ConfigYAML(Other, userID, "{ example-org/alpha: pr, example-org/beta: pr }"))
	out, errb, code := e.Run("setup", "--domain", Other)
	want(t, "setup "+Other, code, 0, out, errb)
}

// regOther is Other's register of sbx-test-1 with {A,B} at pr.
var regOther = regArgs(Other, "sbx-test-1", "pr", "example-org/alpha", "example-org/beta")

// otherRefused: Other's register of sbx-test-1 is refused with 3 at the name
// check (after sbx's inventory, before ghtkn and GitHub), names neither
// the holder's binding ID nor writes anything; held is the holder's ID.
func otherRefused(t *testing.T, e *Env, step, held string) {
	t.Helper()
	reqs, gets, recs := len(e.GH.Requests()), e.CallCount(e.Ghtkn, "get"), len(allRecords(t, e))
	viaFake(t, e, e.Sbx, "ls", step, func() {
		msg := fails(t, e, step, 3, regOther...)
		if !strings.Contains(string(msg), "held by a binding of another domain") || strings.Contains(string(msg), held) {
			t.Errorf("%s: stderr %q", step, Redact(msg))
		}
	})
	if len(e.GH.Requests()) != reqs || e.CallCount(e.Ghtkn, "get") != gets {
		t.Errorf("%s: the refused register reached ghtkn or GitHub", step)
	}
	if n := len(allRecords(t, e)); n != recs {
		t.Errorf("%s: %d binding records, want %d (nothing written)", step, n, recs)
	}
}

// otherTakes: Other's register of sbx-test-1 succeeds; it returns the binding.
func otherTakes(t *testing.T, e *Env, step string) string {
	t.Helper()
	id := registered(t, e, regOther)
	wantStatus(t, e, step, "sbx-test-1", "held "+Other+" "+id+" active\n")
	return id
}

// TestOtherDomainHeldName: a binding of another domain cannot take a held
// name (SPEC 6.4 "Name ownership", 13): the identical repeat is refused the
// same way, and reap of either domain, on a copy taken before the repeat,
// leaves the holder as it is.
func TestOtherDomainHeldName(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	setupOther(t, e)
	cmd := helperCmd(e.Bin, Domain, id) // the copy keeps the stored command
	holderKept := func(step string) {
		t.Helper()
		wantRecord(t, e, step, id, record.Active, record.Attached, "")
		wantLedger(t, e, step, id, ledger.Emitted, ledger.Live, 1)
		wantRevoked(t, e, step, false, 1)
		wantSbx(t, e, step, "sbx-test-1", "running", cmd)
		wantStatus(t, e, step, "sbx-test-1", "held "+Domain+" "+id+" active\n")
	}
	otherRefused(t, e, "register from the other domain", id)
	holderKept("register from the other domain")
	snap := e.Snapshot()

	otherRefused(t, e, "the identical repeat", id)
	holderKept("the identical repeat")

	e.UseCopy(snap)
	for _, d := range []string{Other, Domain} {
		step := "reap of the copy, domain " + d
		reqs, sets := len(e.GH.Requests()), e.CallCount(e.Sbx, "secret set")
		rms, stops := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop")
		viaFake(t, e, e.Sbx, "ls", step, func() { runReapFor(t, e, step, d, 0) })
		if len(e.GH.Requests()) != reqs || e.CallCount(e.Sbx, "secret set") != sets || e.CallCount(e.Sbx, "secret rm") != rms || e.CallCount(e.Sbx, "stop") != stops {
			t.Errorf("%s: GitHub was used, or a secret set, removed or a sandbox stopped", step)
		}
		holderKept(step)
	}
}

// TestOtherDomainAfterRegisterCrash: after register crashed right after
// the rename of reserved (before the directory sync) or after pinned was
// committed, the crashed binding holds the name against the other domain;
// the retry finishes it, and the name stays held. On a copy, reap closes
// it 10 minutes later and the other domain takes the name.
func TestOtherDomainAfterRegisterCrash(t *testing.T) {
	for _, point := range []string{"after-rename:reserved", "after-commit:pinned"} {
		point := point
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			e := matrixEnv(t)
			setupOther(t, e)
			crashes(t, e, point, regAB...)
			id := onlyRecord(t, e).BindingID
			stage := record.Reserved
			if strings.HasSuffix(point, "pinned") {
				stage = record.Pinned
			}
			otherRefused(t, e, "after the crash", id)
			wantRecord(t, e, "after the crash", id, record.Registering, stage, "")
			wantLedger(t, e, "after the crash", id, "", "")
			wantSbx(t, e, "after the crash", "sbx-test-1", "running", "")
			if e.W.Minted() != 0 {
				t.Errorf("after the crash: %d children minted, want none", e.W.Minted())
			}
			snap := e.Snapshot()

			if got := registered(t, e, regAB); got != id {
				t.Errorf("retry: binding %s, want %s", got, id)
			}
			otherRefused(t, e, "after the retry", id)
			wantRecord(t, e, "after the retry", id, record.Active, record.Attached, "")
			wantLedger(t, e, "after the retry", id, ledger.Emitted, ledger.Live, 1)
			wantSbx(t, e, "after the retry", "sbx-test-1", "running", helperCmd(e.Bin, Domain, id))

			e.UseCopy(snap)
			e.SetClock("11m")
			runReap(t, e, "reap of the copy", 0)
			wantRecord(t, e, "reap of the copy", id, record.Closed, "", record.Registering)
			wantLedger(t, e, "reap of the copy", id, "", "")
			oid := otherTakes(t, e, "the other domain on the copy")
			wantSbx(t, e, "the other domain on the copy", "sbx-test-1", "running", helperCmd(e.Bin, Other, oid))
			// The copy's world never minted before: Other's first child is 1.
			wantLedger(t, e, "the other domain on the copy", oid, ledger.Emitted, ledger.Live, 1)
		})
	}
}

// TestOtherDomainAfterCloseCrash: after close crashed right after the
// rename of closing, the binding still holds the name against the other
// domain until a retry (or, on a copy, reap once the sandbox is stopped)
// finishes it; after a crash right after the rename of closed, the name is
// free at once, and the delayed retry of the old close leaves the other
// domain's binding alone.
func TestOtherDomainAfterCloseCrash(t *testing.T) {
	for _, tag := range []string{"closing", "closed"} {
		tag := tag
		t.Run("after-rename:"+tag, func(t *testing.T) {
			t.Parallel()
			e, id := activeBinding(t)
			setupOther(t, e)
			cl := []string{"close", "--domain", Domain, "--binding", id, "--stop"}
			crashes(t, e, "after-rename:"+tag, cl...)
			if tag == "closing" {
				wantRecord(t, e, "after the crash", id, record.Closing, "", record.Active)
				wantLedger(t, e, "after the crash", id, ledger.Emitted, ledger.Live, 1)
				wantRevoked(t, e, "after the crash", false, 1)
				wantSbx(t, e, "after the crash", "sbx-test-1", "running", helperCmd(e.Bin, Domain, id))
			} else {
				wantRecord(t, e, "after the crash", id, record.Closed, "", record.Active)
				wantLedger(t, e, "after the crash", id, "", "")
				wantRevoked(t, e, "after the crash", true, 1)
				wantSbx(t, e, "after the crash", "sbx-test-1", "stopped", "")
			}
			snap := e.Snapshot()
			if tag == "closing" {
				otherRefused(t, e, "after the crash", id)
				fails(t, e, "retry", 0, cl...)
				wantRecord(t, e, "retry", id, record.Closed, "", record.Active)
				wantLedger(t, e, "retry", id, "", "")
				wantRevoked(t, e, "retry", true, 1)
				oid := otherTakes(t, e, "the other domain after the retry")
				wantLedger(t, e, "the other domain after the retry", oid, ledger.Emitted, ledger.Live, 2)
			} else {
				oid := otherTakes(t, e, "the other domain after the crash")
				wantLedger(t, e, "the other domain after the crash", oid, ledger.Emitted, ledger.Live, 2)
				cmd := helperCmd(e.Bin, Other, oid)
				rms, stops, reqs := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop"), len(e.GH.Requests())
				fails(t, e, "delayed retry", 0, cl...)
				if e.CallCount(e.Sbx, "secret rm") != rms || e.CallCount(e.Sbx, "stop") != stops || len(e.GH.Requests()) != reqs {
					t.Error("delayed retry: a name-based sbx call or GitHub was used")
				}
				wantSbx(t, e, "delayed retry", "sbx-test-1", "stopped", cmd)
				wantRecord(t, e, "delayed retry", oid, record.Active, record.Attached, "")
				wantLedger(t, e, "delayed retry", oid, ledger.Emitted, ledger.Live, 2)
				wantRevoked(t, e, "delayed retry", false, 2)
			}

			e.UseCopy(snap)
			if tag == "closing" {
				if msg := runReap(t, e, "reap of the copy, sandbox running", 1); !strings.Contains(string(msg), "close of binding "+id+": sandbox sbx-test-1 is still running") {
					t.Errorf("reap of the copy, sandbox running: stderr %q does not name the cause", Redact(msg))
				}
				otherRefused(t, e, "reap of the copy, sandbox running", id)
				wantLedger(t, e, "reap of the copy, sandbox running", id, ledger.Emitted, ledger.Live, 1)
				wantRevoked(t, e, "reap of the copy, sandbox running", false, 1)
				stopSandbox(t, e, "sbx-test-1")
				runReap(t, e, "reap of the copy, sandbox stopped", 0)
			} else {
				runReap(t, e, "reap of the copy", 0)
			}
			wantRecord(t, e, "reap of the copy", id, record.Closed, "", record.Active)
			wantLedger(t, e, "reap of the copy", id, "", "")
			wantRevoked(t, e, "reap of the copy", true, 1)
			oid := otherTakes(t, e, "the other domain on the copy")
			wantLedger(t, e, "the other domain on the copy", oid, ledger.Emitted, ledger.Live, 2)
		})
	}
}

// replaceSandbox gives fakesbx's sandbox name a new sbx ID (running), as
// `sbx rm` and a new `sbx create` under the same name would, with its own
// scoped github secret cmd ("" none).
func replaceSandbox(t *testing.T, e *Env, name, id, cmd string) {
	t.Helper()
	e.UpdateSbx(func(s *SbxState) {
		for i := range s.Sandboxes {
			if s.Sandboxes[i].Name == name {
				s.Sandboxes[i].ID, s.Sandboxes[i].Status = id, "running"
			}
		}
		delete(s.Scoped, name)
		if cmd != "" {
			s.Scoped[name] = map[string]string{"github": cmd}
		}
	})
}

// TestDelayedCloseReplacement: a delayed close of an old binding never
// touches a replacement sandbox under the same name (SPEC 6.4 close steps
// 2-3: another sbx ID counts as gone; every name-based call is preceded by
// the ID check): replaced before the close, replaced between the close's
// inventory and its stop, replaced between the stop and the secret's
// removal (fakesbx recreates the name), and replaced and bound again
// before a close of the old, closed binding.
func TestDelayedCloseReplacement(t *testing.T) {
	t.Parallel()
	e, b1 := activeBinding(t)
	const replID = "0d1e2f3a-4b5c-4d6e-8f7a-8b9c0d1e2f3a"
	const replCmd = "/opt/replacement/helper token"
	untouched := func(step, name string, f func()) {
		t.Helper()
		rms, stops := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop")
		f()
		if e.CallCount(e.Sbx, "secret rm") != rms || e.CallCount(e.Sbx, "stop") != stops {
			t.Errorf("%s: the close removed a secret from or stopped sandbox %s's replacement", step, name)
		}
	}

	// Replaced before the close. The copy is taken before the close (the
	// identical retry of this close is the last step: b1 is closed by then).
	replaceSandbox(t, e, "sbx-test-1", replID, replCmd)
	snap := e.Snapshot()
	untouched("replaced before the close", "sbx-test-1", func() {
		fails(t, e, "replaced before the close", 0, "close", "--domain", Domain, "--binding", b1, "--stop")
	})
	if s := sandboxOf(t, e, "sbx-test-1"); s.ID != replID {
		t.Errorf("replaced before the close: the replacement's ID changed")
	}
	wantSbx(t, e, "replaced before the close", "sbx-test-1", "running", replCmd)
	wantRecord(t, e, "replaced before the close", b1, record.Closed, "", record.Active)
	wantRevoked(t, e, "replaced before the close", true, 1)

	// Replaced between the close's inventory and its stop: close's first
	// sbx ls shows the old ID running, the ID check right before `sbx stop`
	// (its second ls) finds the replacement.
	b2 := registered(t, e, regArgs(Domain, "sbx-test-2", "push", "example-org/gamma"))
	old := sandboxOf(t, e, "sbx-test-2").ID
	e.UpdateSbx(func(s *SbxState) {
		s.Recreate = []Recreate{{Key: "ls", Nth: s.Counts["ls"] + 2, Sandbox: "sbx-test-2"}}
	})
	untouched("replaced before the stop", "sbx-test-2", func() {
		fails(t, e, "replaced before the stop", 0, "close", "--domain", Domain, "--binding", b2, "--stop")
	})
	if s := sandboxOf(t, e, "sbx-test-2"); s.ID == old || s.Status != "running" {
		t.Errorf("replaced before the stop: fakesbx did not recreate the sandbox, or it was stopped (%s)", s.Status)
	}
	wantRecord(t, e, "replaced before the stop", b2, record.Closed, "", record.Active)
	wantRevoked(t, e, "replaced before the stop", true, 2)

	// Replaced between the stop and the secret's removal: close stops the
	// binding's own sandbox (the ID check before `sbx stop`, the second ls),
	// then the ID check before `sbx secret rm` (the third ls) finds the
	// replacement, so nothing is removed under the name.
	e.UpdateSbx(func(s *SbxState) {
		s.Recreate = nil
		s.Sandboxes = append(s.Sandboxes, Sandbox{Name: "sbx-test-3", ID: "8b3c9d0e-1f2a-4bc2-a3e4-a5b6c7d8e9f0", Status: "running", WorkDir: "/home/agent/workspace", EffWorkDir: "/home/agent/workspace"})
	})
	b4 := registered(t, e, regArgs(Domain, "sbx-test-3", "pr", "example-org/alpha"))
	old = sandboxOf(t, e, "sbx-test-3").ID
	e.UpdateSbx(func(s *SbxState) {
		s.Recreate = []Recreate{{Key: "ls", Nth: s.Counts["ls"] + 3, Sandbox: "sbx-test-3"}}
	})
	rms, stops := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop")
	fails(t, e, "replaced before the secret's removal", 0, "close", "--domain", Domain, "--binding", b4, "--stop")
	if e.CallCount(e.Sbx, "stop") != stops+1 || e.CallCount(e.Sbx, "secret rm") != rms {
		t.Errorf("replaced before the secret's removal: %d stop and %d secret rm calls, want 1 and 0", e.CallCount(e.Sbx, "stop")-stops, e.CallCount(e.Sbx, "secret rm")-rms)
	}
	if s := sandboxOf(t, e, "sbx-test-3"); s.ID == old || s.Status != "running" {
		t.Errorf("replaced before the secret's removal: fakesbx did not recreate the sandbox after the stop (%s)", s.Status)
	}
	wantRecord(t, e, "replaced before the secret's removal", b4, record.Closed, "", record.Active)
	wantRevoked(t, e, "replaced before the secret's removal", true, 3)

	// The replacement of sbx-test-1 bound again; a close of the old, closed
	// binding exits 0 and touches nothing.
	e.UpdateSbx(func(s *SbxState) { s.Recreate = nil; delete(s.Scoped, "sbx-test-1") })
	b3 := registered(t, e, regAB)
	reqs := len(e.GH.Requests())
	untouched("delayed close of the old binding", "sbx-test-1", func() {
		fails(t, e, "delayed close of the old binding", 0, "close", "--domain", Domain, "--binding", b1, "--stop")
	})
	if len(e.GH.Requests()) != reqs {
		t.Error("delayed close of the old binding: GitHub was used")
	}
	wantSbx(t, e, "delayed close of the old binding", "sbx-test-1", "running", helperCmd(e.Bin, Domain, b3))
	wantRecord(t, e, "delayed close of the old binding", b3, record.Active, record.Attached, "")
	wantLedger(t, e, "delayed close of the old binding", b3, ledger.Emitted, ledger.Live, 4)
	wantRevoked(t, e, "delayed close of the old binding", false, 4)

	// reap on the copy taken before the first close: b1 is active and its
	// name shows the replacement's sbx ID, so reap closes it as gone (SPEC
	// 6.4 Reap, close step 3: another sbx ID counts as gone) and never
	// touches the replacement.
	e.UseCopy(snap)
	untouched("reap of the copy", "sbx-test-1", func() {
		reaches(t, e, "reap of the copy", func() { runReap(t, e, "reap of the copy", 0) })
	})
	if s := sandboxOf(t, e, "sbx-test-1"); s.ID != replID {
		t.Errorf("reap of the copy: the replacement's ID changed")
	}
	wantSbx(t, e, "reap of the copy", "sbx-test-1", "running", replCmd)
	wantRecord(t, e, "reap of the copy", b1, record.Closed, "", record.Active)
	wantLedger(t, e, "reap of the copy", b1, "", "")
	wantRevoked(t, e, "reap of the copy", true, 1)
}

// TestCloseClosed: close of a closed binding exits 0, by binding and by
// sandbox name, with and without --stop, and uses neither sbx nor GitHub
// (SPEC 6.4 close step 1; 13). No retry or reap step: the case is itself
// the identical retry of a finished close, and reap of a closed binding is
// TestCrashCloseCommit/closed's reap of the copy.
func TestCloseClosed(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	fails(t, e, "close", 0, "close", "--domain", Domain, "--binding", id, "--stop")
	for _, args := range [][]string{
		{"close", "--domain", Domain, "--binding", id, "--stop"},
		{"close", "--domain", Domain, "--binding", id},
		{"close", "--domain", Domain, "--sandbox", "sbx-test-1", "--stop"},
	} {
		name := "again: " + strings.Join(args[3:], " ")
		local(t, e, name, func() { fails(t, e, name, 0, args...) })
	}
	wantRecord(t, e, "again", id, record.Closed, "", record.Active)
	if e.W.Minted() != 1 {
		t.Errorf("%d children minted, want 1", e.W.Minted())
	}
}
