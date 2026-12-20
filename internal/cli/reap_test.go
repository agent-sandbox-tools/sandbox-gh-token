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

// TestReapCommand: reap's exit codes (SPEC 8.3) and output: nothing on
// stdout; 0 with nothing to report, 1 with findings (one line each on
// stderr), 9 for an sbx inventory failure even when findings exist, 2
// for a usage error. Fixture home, fake sbx, file keychain, fake GitHub.
func TestReapCommand(t *testing.T) {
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
	// A binding still registering (stage pinned) for more than 10 minutes,
	// its sandbox gone, with an emitted child.
	s := record.Store{Dir: f.paths.Bindings}
	r := record.Record{Version: record.Version, BindingID: tokBinding, Domain: testDomain, Sandbox: "sbx-test-1", SbxID: "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7",
		Kind: "user", Profile: "pr", Repos: []string{"example-org/alpha", "example-org/beta"},
		Issuer: record.Issuer{AccountLogin: "example-org", AccountID: 1000001, InstallationID: tokInst, ClientID: testClientID, UserID: testUserID},
		State:  record.Registering, Stage: record.Reserved, CreatedAt: time.Now().Add(-11 * time.Minute)}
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
	f.gh.SetHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	f.env.GitHub = github.New(f.gh.URL(), f.gh.Client())
	f.env.SbxBin = sbxBin
	var stderrs []string

	// sbx secret ls fails: 9, nothing done (the binding stays registering).
	testkit.WriteScript(t, sbxBin, map[string]any{"sandboxes": []any{}, "global": []any{}, "scoped": map[string]any{},
		"fail": []any{map[string]any{"key": "secret ls", "nth": 0, "exit": 1, "stderr": "boom " + testkit.CanaryParent}}})
	code, out, errs := f.run("reap", "--domain", testDomain)
	if code != 9 || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "nothing was done") {
		t.Errorf("inventory failure: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)
	if got, _ := s.Load(tokBinding); got.State != record.Registering {
		t.Errorf("inventory failure: record %s", got.State)
	}

	// A global github secret: reported (1); the binding is still closed
	// (its sandbox is gone, so close does not check the secret).
	testkit.WriteScript(t, sbxBin, map[string]any{"sandboxes": []any{}, "global": []any{map[string]string{"name": "github", "type": "service"}}, "scoped": map[string]any{}})
	code, out, errs = f.run("reap", "--domain", testDomain)
	if code != 1 || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "sandbox-gh-token: reap: a global github secret exists in sbx") {
		t.Errorf("global secret: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)
	if got, _ := s.Load(tokBinding); got.State != record.Closed || got.ClosingFrom != record.Registering {
		t.Errorf("record %s/%s", got.State, got.ClosingFrom)
	}
	if f.gh.Hits("/applications/"+testClientID+"/token") != 1 {
		t.Error("the entry was not revoked")
	}

	// An unreadable record and a global secret: 9 wins over the findings,
	// and every line is shown, the inventory failure last.
	bad := "2d6e3f40-5162-4c7d-8e9f-a0b1c2d3e4f5"
	if err := os.WriteFile(f.paths.Bindings+"/"+bad+".json", []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = f.run("reap", "--domain", testDomain)
	if code != 9 || out != "" || strings.Count(errs, "\n") != 3 || !strings.Contains(errs, "a global github secret exists in sbx") ||
		!strings.Contains(errs, "binding record "+bad) || !strings.Contains(errs[strings.LastIndex(strings.TrimSuffix(errs, "\n"), "\n")+1:], "a binding record could not be read") {
		t.Errorf("findings and inventory failure: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)
	if err := os.Remove(f.paths.Bindings + "/" + bad + ".json"); err != nil {
		t.Fatal(err)
	}

	// Nothing left to do: 0, silent.
	testkit.WriteScript(t, sbxBin, map[string]any{"sandboxes": []any{}, "global": []any{}, "scoped": map[string]any{}})
	if code, out, errs := f.run("reap", "--domain", testDomain); code != 0 || out != "" || errs != "" {
		t.Errorf("nothing to do: code %d out %q err %q", code, out, errs)
	}

	// The domain's keychain file is locked during the ledger inventory: 4
	// with the unlock remedy, not 9.
	if err := os.WriteFile(filepath.Join(f.kcDir, kv.LockedMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = f.run("reap", "--domain", testDomain)
	if code != int(exit.Locked) || out != "" || !strings.Contains(errs[strings.LastIndex(strings.TrimSuffix(errs, "\n"), "\n")+1:], "run `unlock` for this domain") {
		t.Errorf("locked keychain file: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)
	if err := os.Remove(filepath.Join(f.kcDir, kv.LockedMarker)); err != nil {
		t.Fatal(err)
	}

	// Usage errors.
	for _, args := range [][]string{{"reap"}, {"reap", "--domain", "Bad_Domain"}, {"reap", "--domain", "nodomain"}} {
		code, out, errs := f.run(args...)
		if code != int(exit.Usage) || out != "" || strings.Count(errs, "\n") != 1 {
			t.Errorf("%v: code %d out %q err %q", args, code, out, errs)
		}
	}

	testkit.AssertNoLeak(t, "stderr", []byte(strings.Join(stderrs, "")))
	logb, _ := os.ReadFile(f.paths.Log)
	testkit.AssertNoLeak(t, "log", logb)
	for _, want := range []string{`"action":"reap","outcome":"failed","exit_code":9`, `"action":"reap","outcome":"ok","exit_code":1`, `"action":"reap","outcome":"ok","exit_code":0`, `"action":"reap","outcome":"failed","exit_code":4`} {
		if !strings.Contains(string(logb), want) {
			t.Errorf("log has no %s line", want)
		}
	}
}
