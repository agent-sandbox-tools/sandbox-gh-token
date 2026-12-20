package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

func TestCloseCommand(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.writeConfig(tokenConfig())
	for _, p := range []string{f.paths.StateDir, f.paths.StateLocks, f.paths.OwnerRoot, f.paths.Bindings, f.paths.LifecycleLocks} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.kc.Create(nil); err != nil {
		t.Fatal(err)
	}
	if err := (secrets.Store{KV: f.kc}).Put(testClientID, []byte(testkit.CanaryClientSecret)); err != nil {
		t.Fatal(err)
	}
	s := record.Store{Dir: f.paths.Bindings}
	r := record.Record{Version: record.Version, BindingID: tokBinding, Domain: testDomain, Sandbox: "sbx-test-1", SbxID: "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7",
		Kind: "user", Profile: "pr", Repos: []string{"example-org/alpha", "example-org/beta"},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: 1000001, InstallationID: tokInst, ClientID: testClientID, UserID: testUserID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: time.Now()}
	if err := s.Create(r); err != nil {
		t.Fatal(err)
	}
	r.Stage, r.RepoIDs = record.Pinned, map[string]int64{"example-org/alpha": 1, "example-org/beta": 2}
	if err := s.Commit(r, "pinned"); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(8 * time.Hour).UTC()
	l := ledger.Ledger{KV: f.kc, LocksDir: f.paths.StateLocks}
	if err := l.Add(ledger.Entry{ID: "00000000000000a1", Token: testkit.CanaryChild(1), Kind: "user", BindingID: tokBinding, Purpose: ledger.Emitted,
		ClientID: testClientID, ParentSHA256: strings.Repeat("ab", 32), CreatedAt: time.Now().UTC(), ExpiresAt: &exp, State: ledger.Live}); err != nil {
		t.Fatal(err)
	}
	sbxBin := testkit.BuildFake(t, "fakesbx")
	testkit.WriteScript(t, sbxBin, map[string]any{"sandboxes": []any{}, "global": []any{}, "scoped": map[string]any{}})
	f.env.SbxBin = sbxBin
	f.gh.SetHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	f.env.GitHub = github.New(f.gh.URL(), f.gh.Client())

	// sbx missing: step 1 still runs first (3 for an unknown binding; the
	// binding becomes closing), then the inventory fails with 9.
	f.env.SbxBin = ""
	f.env.SbxFind = func() (string, error) { return "", exit.New(exit.Local, "sbx not found") }
	if code, _, errs := f.run("close", "--domain", testDomain, "--binding", "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"); code != 3 {
		t.Errorf("sbx missing, unknown binding: code %d err %q", code, errs)
	}
	if code, _, errs := f.run("close", "--domain", testDomain, "--binding", tokBinding); code != 9 {
		t.Errorf("sbx missing: code %d err %q", code, errs)
	}
	if got, _ := s.Load(tokBinding); got.State != record.Closing || got.ClosingFrom != record.Registering {
		t.Errorf("sbx missing: record %s/%s", got.State, got.ClosingFrom)
	}
	f.env.SbxBin = sbxBin

	var stderrs []string
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"close", "--domain", testDomain}, 2},
		{[]string{"close", "--domain", testDomain, "--binding", tokBinding, "--sandbox", "sbx-test-1"}, 2},
		{[]string{"close", "--domain", testDomain, "--binding", "NOT-A-UUID"}, 2},
		{[]string{"close", "--domain", testDomain, "--sandbox", "Bad_Name"}, 2},
		{[]string{"close", "--binding", tokBinding}, 2},
		{[]string{"close", "--domain", testDomain, "--binding", "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"}, 3},
	} {
		code, out, errs := f.run(c.args...)
		if code != c.want || out != "" || strings.Count(errs, "\n") != 1 {
			t.Errorf("%v: code %d out %q err %q", c.args, code, out, errs)
		}
		stderrs = append(stderrs, errs)
	}
	// A locked keychain: the binding is closing, the entry stays, exit 4.
	os.WriteFile(filepath.Join(f.kcDir, kv.LockedMarker), nil, 0o600)
	code, out, errs := f.run("close", "--domain", testDomain, "--binding", tokBinding)
	if code != 4 || out != "" || strings.Count(errs, "\n") != 1 {
		t.Errorf("locked: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)
	os.Remove(filepath.Join(f.kcDir, kv.LockedMarker))
	code, out, errs = f.run("close", "--domain", testDomain, "--binding", tokBinding)
	if code != 0 || out != "" || errs != "" {
		t.Errorf("close: code %d out %q err %q", code, out, errs)
	}
	if got, _ := s.Load(tokBinding); got.State != record.Closed {
		t.Errorf("record %s", got.State)
	}
	if f.gh.Hits("/applications/"+testClientID+"/token") != 1 {
		t.Error("the entry was not revoked")
	}
	code, _, errs = f.run("close", "--domain", testDomain, "--sandbox", "sbx-test-1", "--stop")
	if code != 0 {
		t.Errorf("by sandbox after close: code %d err %q", code, errs)
	}
	// A closed binding is 0 even when sbx cannot be found (step 1 first).
	f.env.SbxBin = ""
	f.env.SbxFind = func() (string, error) { return "", exit.New(exit.Local, "sbx not found") }
	if code, _, errs := f.run("close", "--domain", testDomain, "--binding", tokBinding); code != 0 {
		t.Errorf("closed, sbx missing: code %d err %q", code, errs)
	}
	testkit.AssertNoLeak(t, "stderr", []byte(strings.Join(stderrs, "")))
	logb, _ := os.ReadFile(f.paths.Log)
	testkit.AssertNoLeak(t, "log", logb)
	if !strings.Contains(string(logb), `"binding_id":"`+tokBinding+`","action":"close","outcome":"ok"`) {
		t.Error("no close line with the binding ID in the log")
	}
}
