//go:build darwin && testhooks

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// The record, ledger, rejection and issuer cases of SPEC 13.

// matrixAllow is New's allow list.
const matrixAllow = "{ example-org/alpha: pr, example-org/beta: pr, example-org/gamma: push }"

// msgScan is the scans' fixed refusal (lifecycle scanErr).
const msgScan = "the binding records for sandbox sbx-test-1 cannot be read consistently"

// failClosed: with the binding records unreadable as a whole for
// sbx-test-1 (an unreadable record, two records holding the name), every
// command that scans them for the name ends with 9 from that scan and
// changes nothing: status, register (after sbx's inventory), close by
// sandbox name (before any sbx call), and reap, also when the binding's
// sandbox was replaced, so reap would close it otherwise (SPEC 6.4 "Name
// ownership": scans fail closed). reapLine is a
// distinctive part of reap's line for the cause.
func failClosed(t *testing.T, e *Env, id, reapLine string) {
	t.Helper()
	recs, _ := os.ReadDir(e.Paths.Bindings)
	reqs, sets := len(e.GH.Requests()), e.CallCount(e.Sbx, "secret set")
	rms, stops := e.CallCount(e.Sbx, "secret rm"), e.CallCount(e.Sbx, "stop")
	scan := func(name string, args ...string) {
		t.Helper()
		if msg := fails(t, e, name, 9, args...); !strings.Contains(string(msg), msgScan) {
			t.Errorf("%s: stderr %q, want the scan's refusal", name, Redact(msg))
		}
	}
	local(t, e, "status", func() { scan("status", "status", "--sandbox", "sbx-test-1") })
	viaFake(t, e, e.Sbx, "ls", "register", func() { scan("register", regAB...) })
	local(t, e, "close by sandbox name", func() {
		scan("close by sandbox name", "close", "--domain", Domain, "--sandbox", "sbx-test-1", "--stop")
	})
	wantSbx(t, e, "after the refusals", "sbx-test-1", "running", helperCmd(e.Bin, Domain, id))

	// The sandbox replaced (another sbx ID): reap would close the binding.
	const replID = "1e2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b"
	replaceSandbox(t, e, "sbx-test-1", replID, "")
	// Both sbx inventories answered by the fake (reap reports the records'
	// state before them, and an inventory failure is 9 as well).
	viaFake(t, e, e.Sbx, "ls", "reap", func() {
		viaFake(t, e, e.Sbx, "secret ls", "reap", func() {
			msg := string(runReap(t, e, "reap", 9))
			if !strings.Contains(msg, reapLine) || strings.Contains(msg, "nothing was done") || !strings.Contains(msg, "everything else was done") {
				t.Errorf("reap: stderr %q, want a line with %q and reap's work done", Redact([]byte(msg)), reapLine)
			}
		})
	})
	if len(e.GH.Requests()) != reqs || e.CallCount(e.Sbx, "secret set") != sets || e.CallCount(e.Sbx, "secret rm") != rms || e.CallCount(e.Sbx, "stop") != stops {
		t.Error("a command that failed closed minted, revoked, attached, detached or stopped")
	}
	if now, _ := os.ReadDir(e.Paths.Bindings); len(now) != len(recs) {
		t.Errorf("%d entries in the bindings directory, want %d (nothing written)", len(now), len(recs))
	}
	wantRecord(t, e, "after the refusals", id, record.Active, record.Attached, "")
	if s := sandboxOf(t, e, "sbx-test-1"); s.ID != replID || s.Status != "running" {
		t.Errorf("after the refusals: the replacement sandbox is %s with another ID", s.Status)
	}
	wantLedger(t, e, "after the refusals", id, ledger.Emitted, ledger.Live, 1)
	wantRevoked(t, e, "after the refusals", false, 1)
}

// TestUnreadableRecord: one unreadable binding record in the owner root
// makes every scan fail closed (exit 9). No retry or copy: every command
// refused changes nothing, so a repeat meets the same state, and reap is
// one of the refused commands (failClosed).
func TestUnreadableRecord(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	bad := filepath.Join(e.Paths.Bindings, "3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7.json")
	if err := os.WriteFile(bad, []byte("{ not a record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	failClosed(t, e, id, "binding record 3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7 is unreadable or invalid")
}

// TestTwoOpenRecords: two records holding one name (neither closed) make
// every scan for that name fail closed (exit 9). No retry or copy, as in
// TestUnreadableRecord.
func TestTwoOpenRecords(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	const second = "4f5a6b7c-8d9e-4fa0-b1c2-d3e4f5a6b7c8"
	m := rawRecord(t, e, id)
	m["binding_id"] = second
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.Paths.Bindings, second+".json"), append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := recordOf(t, e, second); r.State != record.Active || r.Sandbox != "sbx-test-1" {
		t.Fatalf("the second record is %s for %s, want active for sbx-test-1", r.State, r.Sandbox)
	}
	failClosed(t, e, id, "sandbox sbx-test-1 is held by more than one binding that is not closed")
}

// TestReapOrphanEntry: a ledger entry whose binding record is gone is
// revoked and dropped by reap; while the record is only unreadable, its
// entries stay (a read error is not absence; SPEC 6.4 Reap). The record is
// moved aside (renamed, never removed). No retry or copy: reap is the
// command under test, and its second run is the retry.
func TestReapOrphanEntry(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	cmd := helperCmd(e.Bin, Domain, id)
	aside := filepath.Join(e.Home, "aside")
	mkdir(t, aside)
	rec := filepath.Join(e.Paths.Bindings, id+".json")
	if err := os.Rename(rec, filepath.Join(aside, id+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rec, []byte("{ unreadable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reqs := len(e.GH.Requests())
	// Both sbx inventories answered by the fake, reap's work done, and the
	// cause named (an inventory failure would be 9 as well).
	viaFake(t, e, e.Sbx, "ls", "reap, record unreadable", func() {
		viaFake(t, e, e.Sbx, "secret ls", "reap, record unreadable", func() {
			msg := string(runReap(t, e, "reap, record unreadable", 9))
			if !strings.Contains(msg, "binding record "+id+" is unreadable or invalid: its ledger entries are kept") ||
				strings.Contains(msg, "nothing was done") || !strings.Contains(msg, "everything else was done") {
				t.Errorf("reap, record unreadable: stderr %q", Redact([]byte(msg)))
			}
		})
	})
	if deleted(e, reqs) {
		t.Error("reap, record unreadable: a revocation was sent")
	}
	wantLedger(t, e, "reap, record unreadable", id, ledger.Emitted, ledger.Live, 1)

	if err := os.Rename(rec, filepath.Join(aside, id+".unreadable")); err != nil {
		t.Fatal(err)
	}
	reaches(t, e, "reap, record gone", func() { runReap(t, e, "reap, record gone", 0) })
	wantRevoked(t, e, "reap, record gone", true, 1)
	wantLedger(t, e, "reap, record gone", id, "", "")
	// An orphan's entries are revoked by token alone: no sbx call under
	// the name it once held.
	wantSbx(t, e, "reap, record gone", "sbx-test-1", "running", cmd)
}

// TestRejectedNotReprinted: a forced verification mismatch whose
// revocation fails (DELETE 502) exits 6 and prints nothing; the rejected
// child stays rejected/revoking in the ledger, and no later token prints
// it: not while minting fails (7), not when a fresh child is minted, not
// from the cache. reap then revokes it, close the rest (SPEC 6.4 token
// steps 2 and 4, 7.3; 13).
func TestRejectedNotReprinted(t *testing.T) {
	t.Parallel()
	e, id := activeBinding(t)
	cmd := helperCmd(e.Bin, Domain, id)
	tok := []string{"token", "--domain", Domain, "--binding", id}
	rejected := testkit.CanaryChild(2)
	// A new parent: child 1 (minted from the first) is not reused.
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParentN(2))})
	e.W.Do(func(w *World) { w.ExtraChildRepo, w.RevokeStatus = 3, 502 })
	reqs := len(e.GH.Requests())
	fails(t, e, "verification mismatch, revocation 502", 6, tok...)
	if !deleted(e, reqs) || e.W.IsRevoked(rejected) {
		t.Error("verification mismatch, revocation 502: no revocation attempted, or it succeeded")
	}
	var rej *ledger.Entry
	for _, en := range ledgerOf(t, e, id) {
		if en.Token == rejected {
			rej = &en
		}
	}
	if rej == nil || rej.Purpose != ledger.Rejected || rej.State != ledger.Revoking {
		t.Fatalf("the rejected child is not rejected/revoking in the ledger: %+v", rej != nil)
	}
	snap := e.Snapshot()

	e.W.Heal()
	e.W.Do(func(w *World) { w.MintStatus = 503 })
	reaches(t, e, "mint unavailable", func() { fails(t, e, "mint unavailable", 7, tok...) })
	e.W.Heal()
	for _, step := range []string{"fresh child", "cached child"} {
		out, errb, code := e.Run(tok...)
		want(t, step, code, 0, out, errb)
		if string(out) == rejected || string(out) != testkit.CanaryChild(3) {
			t.Errorf("%s: token printed something else than child 3 (the rejected child: %v)", step, string(out) == rejected)
		}
	}
	if e.W.Minted() != 3 {
		t.Errorf("%d children minted, want 3", e.W.Minted())
	}

	runReap(t, e, "reap", 0)
	wantRevoked(t, e, "reap", true, 2)
	wantRevoked(t, e, "reap", false, 1, 3)
	wantLedger(t, e, "reap", id, ledger.Emitted, ledger.Live, 1, 3)
	fails(t, e, "close", 0, "close", "--domain", Domain, "--binding", id, "--stop")
	wantRevoked(t, e, "close", true, 1, 3)

	// reap on a copy of the state right after the rejection (GitHub still
	// answering DELETE with 502): the entry stays (a finding), then, with
	// GitHub healthy, reap revokes it; the emitted child 1 is untouched.
	e.UseCopy(snap)
	if msg := runReap(t, e, "reap of the copy, revocation 502", 1); !strings.Contains(string(msg), "not revoked yet") {
		t.Errorf("reap of the copy, revocation 502: stderr %q", Redact(msg))
	}
	wantRevoked(t, e, "reap of the copy, revocation 502", false, 1, 2)
	e.W.Heal()
	runReap(t, e, "reap of the copy", 0)
	wantRevoked(t, e, "reap of the copy", true, 2)
	wantRevoked(t, e, "reap of the copy", false, 1)
	wantLedger(t, e, "reap of the copy", id, ledger.Emitted, ledger.Live, 1)
	wantRecord(t, e, "reap of the copy", id, record.Active, record.Attached, "")
	wantSbx(t, e, "reap of the copy", "sbx-test-1", "running", cmd)
}

// TestIssuerChange: once the configured issuer identity (App, installation
// or account) differs from a binding's, token exits 3 from the tool's own
// checks and prints nothing, while close still revokes the binding's
// children with its stored client ID and that App's client secret, removes
// its scoped secret and empties its ledger entries (SPEC 6.4 token step 1,
// close steps 3-5; 13); the identical retry exits 0 and does nothing more.
// On a copy taken before the close, still under the changed issuer, reap
// finishes a close left closing (without --stop, the sandbox running) once
// the sandbox is stopped, with the same result. The configuration is
// rewritten between the calls.
func TestIssuerChange(t *testing.T) {
	for _, c := range issuerChanges {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, id := activeBinding(t)
			cmd := helperCmd(e.Bin, Domain, id)
			changed := strings.Replace(ConfigYAML(Domain, userID, matrixAllow), c.from, c.to, 1)
			if changed == ConfigYAML(Domain, userID, matrixAllow) {
				t.Fatalf("%s: the configuration did not change", c.name)
			}
			e.WriteConfig(changed)
			local(t, e, "token, issuer changed", func() { fails(t, e, "token, issuer changed", 3, "token", "--domain", Domain, "--binding", id) })
			wantLedger(t, e, "token, issuer changed", id, ledger.Emitted, ledger.Live, 1)
			snap := e.Snapshot()

			closed := func(step string) {
				t.Helper()
				wantRecord(t, e, step, id, record.Closed, "", record.Active)
				wantRevoked(t, e, step, true, 1)
				wantLedger(t, e, step, id, "", "")
				wantSbx(t, e, step, "sbx-test-1", "stopped", "")
			}
			cl := []string{"close", "--domain", Domain, "--binding", id, "--stop"}
			reaches(t, e, "close, issuer changed", func() { fails(t, e, "close, issuer changed", 0, cl...) })
			closed("close, issuer changed")
			local(t, e, "retry", func() { fails(t, e, "retry", 0, cl...) })
			closed("retry")

			// reap closes only a binding that is closing (or registering too
			// long, or whose sandbox is gone): the copy's close is left
			// closing first, and reap never stops a sandbox.
			e.UseCopy(snap)
			fails(t, e, "close of the copy without --stop", 3, "close", "--domain", Domain, "--binding", id)
			wantRecord(t, e, "close of the copy without --stop", id, record.Closing, "", record.Active)
			wantSbx(t, e, "close of the copy without --stop", "sbx-test-1", "running", cmd)
			wantRevoked(t, e, "close of the copy without --stop", false, 1)
			stopSandbox(t, e, "sbx-test-1")
			reaches(t, e, "reap of the copy", func() { runReap(t, e, "reap of the copy", 0) })
			closed("reap of the copy")
		})
	}
}

// TestReadBindingPermissions: a read binding's mint asks for exactly
// contents: read, and verification compares the answered permissions with
// it: a child granted contents: write is rejected (6) and never printed
// (SPEC 7.1, 7.3 user kind 2; 13). No copy for reap: the rejected child is
// revoked at once and nothing is left for reap; the token run after the
// rejection is the retry.
func TestReadBindingPermissions(t *testing.T) {
	t.Parallel()
	e := matrixEnv(t)
	reqs := len(e.GH.Requests())
	id := registered(t, e, regArgs(Domain, "sbx-test-1", "read", "example-org/alpha"))
	var asked []map[string]string
	for _, r := range e.GH.Requests()[reqs:] {
		if r.Method == "POST" && r.Path == "/applications/"+clientID+"/token/scoped" {
			var body struct {
				Permissions map[string]string `json:"permissions"`
			}
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatalf("the scoped mint's body: %v", err)
			}
			asked = append(asked, body.Permissions)
		}
	}
	if len(asked) != 1 || !reflect.DeepEqual(asked[0], map[string]string{"contents": "read"}) {
		t.Errorf("register's mints asked for %v, want one with exactly contents: read", asked)
	}
	wantLedger(t, e, "register", id, ledger.Emitted, ledger.Live, 1)

	tok := []string{"token", "--domain", Domain, "--binding", id}
	e.SetGhtkn(map[string][]Resp{"get": Parent(testkit.CanaryParentN(2))})
	e.W.Do(func(w *World) { w.MintPerms = map[string]string{"metadata": "read", "contents": "write"} })
	reaches(t, e, "granted contents: write", func() {
		if msg := fails(t, e, "granted contents: write", 6, tok...); !strings.Contains(string(msg), "verification failed") {
			t.Errorf("granted contents: write: stderr %q", Redact(msg))
		}
	})
	wantRevoked(t, e, "granted contents: write", true, 2)
	e.W.Heal()
	out, errb, code := e.Run(tok...)
	want(t, "granted contents: read", code, 0, out, errb)
	if string(out) != testkit.CanaryChild(3) {
		t.Errorf("granted contents: read: token printed something else than child 3 (%d bytes)", len(out))
	}
}
