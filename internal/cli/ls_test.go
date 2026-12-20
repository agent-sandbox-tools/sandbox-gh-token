package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

const lsSbxID = "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7"

// plantBinding commits a binding record of domain for sandbox in state
// (registering at stage reserved; the other states from stage pinned on).
func plantBinding(t *testing.T, f *fx, id, domain, sandbox, clientID string, state record.State) record.Record {
	t.Helper()
	s := record.Store{Dir: f.paths.Bindings}
	r := record.Record{Version: record.Version, BindingID: id, Domain: domain, Sandbox: sandbox, SbxID: lsSbxID,
		Kind: "user", Profile: "pr", Repos: []string{"example-org/alpha", "example-org/beta"},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: 1000001, InstallationID: tokInst, ClientID: clientID, UserID: testUserID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: time.Now()}
	commit := func(tag string) {
		t.Helper()
		if err := s.Commit(r, tag); err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
	}
	if err := s.Create(r); err != nil {
		t.Fatal(err)
	}
	if state == record.Registering {
		return r
	}
	r.Stage, r.RepoIDs = record.Pinned, map[string]int64{"example-org/alpha": 1, "example-org/beta": 2}
	commit("pinned")
	switch state {
	case record.Active:
		r.Stage = record.Attached
		commit("attached")
		r.State = record.Active
		commit("active")
	case record.Closing, record.Closed:
		r.State, r.ClosingFrom = record.Closing, record.Registering
		commit("closing")
		if state == record.Closed {
			r.State = record.Closed
			commit("closed")
		}
	}
	return r
}

// addEntry ledgers a user-kind token of binding.
func addEntry(t *testing.T, f *fx, binding, id, token string, p ledger.Purpose, created time.Time, exp time.Time) {
	t.Helper()
	l := ledger.Ledger{KV: f.kc, LocksDir: f.paths.StateLocks}
	if err := l.Add(ledger.Entry{ID: id, Token: token, Kind: "user", BindingID: binding, Purpose: p, ClientID: testClientID,
		ParentSHA256: strings.Repeat("ab", 32), CreatedAt: created.UTC(), ExpiresAt: &exp, State: ledger.Live}); err != nil {
		t.Fatal(err)
	}
}

// lsFx is a domain after setup: state directories, an unlocked keychain
// file, the owner root.
func lsFx(t *testing.T) *fx {
	f := newFx(t, fxOpts{})
	f.writeConfig(tokenConfig())
	for _, p := range []string{f.paths.StateDir, f.paths.GhtknDir, f.paths.StateLocks, f.paths.OwnerRoot, f.paths.Bindings, f.paths.LifecycleLocks} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.kc.Create(nil); err != nil {
		t.Fatal(err)
	}
	return f
}

const (
	lsMine   = "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
	lsMine2  = "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"
	lsOther  = "2d6e3f40-5162-4c7d-8e9f-90a1b2c3d4e5"
	lsHeader = "BINDING STATE SANDBOX SBX-ID KIND PROFILE REPOS EXPIRES FP"
)

// lsRows returns ls's stdout as whitespace-separated fields per line.
func lsRows(out string) [][]string {
	var rows [][]string
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		rows = append(rows, strings.Fields(l))
	}
	return rows
}

// TestLsNeverPrintsTokens: the bindings of this domain with the newest
// emitted entry's expiry and display fingerprint; no token anywhere (canary).
func TestLsNeverPrintsTokens(t *testing.T) {
	f := lsFx(t)
	plantBinding(t, f, lsMine, testDomain, "sbx-test-1", testClientID, record.Active)
	plantBinding(t, f, lsMine2, testDomain, "sbx-test-2", testClientID, record.Closed)
	plantBinding(t, f, lsOther, "personal", "sbx-test-3", testClientID, record.Active)
	now := time.Now().Truncate(time.Second)
	older, newer := now.Add(-time.Hour), now.Add(-time.Minute)
	addEntry(t, f, lsMine, "00000000000000a1", testkit.CanaryChild(1), ledger.Emitted, older, older.Add(8*time.Hour))
	addEntry(t, f, lsMine, "00000000000000a2", testkit.CanaryChild(2), ledger.Emitted, newer, newer.Add(8*time.Hour))
	// Newer, but not emitted: never shown.
	addEntry(t, f, lsMine, "00000000000000a3", testkit.CanaryChild(3), ledger.Rejected, now, now.Add(8*time.Hour))
	addEntry(t, f, lsMine, "00000000000000a4", testkit.CanaryChild(4), ledger.Candidate, now, now.Add(8*time.Hour))

	code, out, errs := f.run("ls", "--domain", testDomain)
	if code != 0 || errs != "" {
		t.Fatalf("ls: code %d out %q err %q", code, out, errs)
	}
	rows := lsRows(out)
	if len(rows) != 3 || strings.Join(rows[0], " ") != lsHeader {
		t.Fatalf("ls output %q", out)
	}
	want := []string{lsMine, "active", "sbx-test-1", lsSbxID, "user", "pr", "example-org/alpha,example-org/beta",
		newer.Add(8 * time.Hour).UTC().Format(time.RFC3339), exit.Fingerprint(testkit.CanaryChild(2))}
	if strings.Join(rows[1], " ") != strings.Join(want, " ") {
		t.Errorf("row 1 %q, want %q", rows[1], want)
	}
	want2 := []string{lsMine2, "closed", "sbx-test-2", lsSbxID, "user", "pr", "example-org/alpha,example-org/beta", "-", "-"}
	if strings.Join(rows[2], " ") != strings.Join(want2, " ") {
		t.Errorf("row 2 %q, want %q", rows[2], want2)
	}
	if strings.Contains(out, lsOther) || strings.Contains(out, "sbx-test-3") {
		t.Errorf("another domain's binding listed: %q", out)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

// TestLsLockedKeychain: a locked keychain file lists the
// bindings with `token: locked` and exits 4, without reading the ledger;
// only this domain's records.
func TestLsLockedKeychain(t *testing.T) {
	for _, c := range []struct {
		name string
		prep func(f *fx)
	}{
		{"locked before the read", func(f *fx) {
			if err := f.kc.Lock(); err != nil {
				t.Fatal(err)
			}
		}},
		{"locked during the ledger read", func(f *fx) {
			f.kc.accountsErr = exit.New(exit.Locked, "keychain: the keychain file is locked")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := lsFx(t)
			plantBinding(t, f, lsMine, testDomain, "sbx-test-1", testClientID, record.Active)
			plantBinding(t, f, lsOther, "personal", "sbx-test-3", testClientID, record.Active)
			now := time.Now()
			addEntry(t, f, lsMine, "00000000000000a1", testkit.CanaryChild(1), ledger.Emitted, now, now.Add(8*time.Hour))
			c.prep(f)
			code, out, errs := f.run("ls", "--domain", testDomain)
			if code != 4 || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "locked") {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
			rows := lsRows(out)
			if len(rows) != 2 || strings.Join(rows[0], " ") != lsHeader {
				t.Fatalf("ls output %q", out)
			}
			want := lsMine + " active sbx-test-1 " + lsSbxID + " user pr example-org/alpha,example-org/beta token: locked"
			if strings.Join(rows[1], " ") != want {
				t.Errorf("row %q, want %q", strings.Join(rows[1], " "), want)
			}
			if strings.Contains(out, lsOther) {
				t.Errorf("another domain's binding listed: %q", out)
			}
			f.assertNoSecretsOutsideStore(out, errs)
		})
	}
}

// TestLsNothingRegistered: no owner root yet, or no binding of this domain
// → only the header, exit 0, also with the keychain file locked (nothing is
// hidden).
func TestLsNothingRegistered(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.writeConfig(tokenConfig())
	if err := f.kc.Create(nil); err != nil {
		t.Fatal(err)
	}
	code, out, errs := f.run("ls", "--domain", testDomain)
	if code != 0 || errs != "" || strings.Join(strings.Fields(out), " ") != lsHeader {
		t.Fatalf("no owner root: code %d out %q err %q", code, out, errs)
	}
	f = lsFx(t)
	plantBinding(t, f, lsOther, "personal", "sbx-test-3", testClientID, record.Active)
	if err := f.kc.Lock(); err != nil {
		t.Fatal(err)
	}
	code, out, errs = f.run("ls", "--domain", testDomain)
	if code != 0 || errs != "" || strings.Join(strings.Fields(out), " ") != lsHeader {
		t.Fatalf("only another domain's binding: code %d out %q err %q", code, out, errs)
	}
}

// A failed Scan keeps its own controlled message: a directory that cannot be
// synced is not "an unreadable record"; a corrupt record is named.
func TestLsScanErrorKeepsItsMessage(t *testing.T) {
	t.Run("directory cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root opens a directory of mode 300")
		}
		f := lsFx(t)
		if err := os.Chmod(f.paths.Bindings, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(f.paths.Bindings, 0o700) })
		code, _, errs := f.run("ls", "--domain", testDomain)
		if code != 9 || strings.Contains(errs, "an unreadable record") || !strings.Contains(errs, "doctor") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("corrupt record", func(t *testing.T) {
		f := lsFx(t)
		if err := os.WriteFile(filepath.Join(f.paths.Bindings, lsMine+".json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, errs := f.run("ls", "--domain", testDomain)
		if code != 9 || !strings.Contains(errs, "binding record "+lsMine+" is unreadable") || !strings.Contains(errs, "doctor") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
}
