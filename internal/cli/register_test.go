package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// registerWorld is tokenWorld plus the parent's reads of the test
// repositories (check (d) and pinning).
func registerWorld(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "Bearer "+testkit.CanaryParent && strings.HasPrefix(r.URL.Path, "/repos/") {
		ids := map[string]int{"example-org/alpha": 1, "example-org/beta": 2}
		name := strings.TrimPrefix(r.URL.Path, "/repos/")
		if id, ok := ids[name]; ok {
			b, _ := json.Marshal(map[string]any{"id": id, "full_name": name, "private": true})
			w.Write(b)
			return
		}
		w.WriteHeader(404)
		return
	}
	tokenWorld(w, r)
}

// registerFx prepares stores, the binary stub at the helper path (fakesbx
// runs it as the verification callback) and a fakesbx with sbx-test-1.
func registerFx(t *testing.T) (*fx, string) {
	f := newFx(t, fxOpts{})
	f.writeConfig(tokenConfig())
	for _, p := range []string{f.paths.StateDir, f.paths.GhtknDir, f.paths.StateLocks, filepath.Dir(f.paths.Binary)} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f.paths.Binary, []byte("#!/bin/sh\nprintf stub\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.kc.Create(nil); err != nil {
		t.Fatal(err)
	}
	if err := (secrets.Store{KV: f.kc}).Put(testClientID, []byte(testkit.CanaryClientSecret)); err != nil {
		t.Fatal(err)
	}
	parentOut := testkit.CanaryParent + "\n"
	f.setGhtkn(map[string][]resp{"get": {{Steps: []step{{Stdout: &parentOut}}}}})
	f.gh.SetHandler(registerWorld)
	sbxBin := testkit.BuildFake(t, "fakesbx")
	testkit.WriteScript(t, sbxBin, map[string]any{
		"sandboxes": []any{map[string]any{"name": "sbx-test-1", "id": "5e0f6a7b-8c9d-4eaf-b0c1-d2e3f4a5b6c7", "status": "running",
			"working_dir": "/home/agent/workspace", "effective_working_dir": "/home/agent/workspace"}},
		"global": []any{}, "scoped": map[string]any{}})
	return f, sbxBin
}

var uuidLine = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n$`)

func TestRegisterAndStatusCommands(t *testing.T) {
	f, sbxBin := registerFx(t)
	reg := []string{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--repo", "Example-Org/Beta", "--kind", "user", "--profile", "pr"}
	var stderrs []string

	// sbx not injected: the test default refuses it after check (a): exit 9.
	if code, out, errs := f.run(reg...); code != 9 || out != "" || strings.Count(errs, "\n") != 1 {
		t.Errorf("sbx missing: code %d out %q err %q", code, out, errs)
	}
	f.env.SbxBin = sbxBin

	// Status before: free.
	if code, out, errs := f.run("status", "--sandbox", "sbx-test-1"); code != 0 || out != "free\n" || errs != "" {
		t.Errorf("status free: %d %q %q", code, out, errs)
	}

	code, out, errs := f.run(reg...)
	if code != 0 || !uuidLine.MatchString(out) || errs != "" {
		t.Fatalf("register: code %d out %q err %q", code, out, errs)
	}
	id := strings.TrimSuffix(out, "\n")
	r, err := record.Store{Dir: f.paths.Bindings}.Load(id)
	if err != nil || r.State != record.Active || !slices.Equal(r.Repos, []string{"example-org/alpha", "example-org/beta"}) {
		t.Fatalf("record %+v %v", r, err)
	}
	var stored string
	for _, c := range testkit.Calls(t, sbxBin) {
		if c.Key == "secret set" {
			stored = strings.Join(c.Args, " ")
		}
	}
	if !strings.Contains(stored, "--command "+f.paths.Binary+" token --domain "+testDomain+" --binding "+id+" --refresh 20m --force") {
		t.Errorf("secret set %q", stored)
	}

	// The identical call (another order and case) prints the same ID.
	code, out, errs = f.run("register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/beta", "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr")
	if code != 0 || out != id+"\n" || errs != "" {
		t.Errorf("identical call: code %d out %q err %q", code, out, errs)
	}

	// Status: held, then other names and invalid input.
	if code, out, errs := f.run("status", "--sandbox", "sbx-test-1"); code != 3 || out != "held work "+id+" active\n" || errs != "" {
		t.Errorf("status held: %d %q %q", code, out, errs)
	}
	if code, out, _ := f.run("status", "--sandbox", "sbx-test-2"); code != 0 || out != "free\n" {
		t.Errorf("status other: %d %q", code, out)
	}
	for _, args := range [][]string{
		{"status", "--sandbox", "Bad_Name"},
		{"status"},
		{"status", "--sandbox", "sbx-test-1", "--domain", testDomain},
	} {
		code, out, errs := f.run(args...)
		if code != 2 || out != "" || strings.Count(errs, "\n") != 1 {
			t.Errorf("%v: code %d out %q err %q", args, code, out, errs)
		}
		stderrs = append(stderrs, errs)
	}

	// Usage errors: exit 2, one line, nothing on stdout.
	for _, args := range [][]string{
		{"register", "--domain", testDomain, "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr"},
		{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--kind", "user", "--profile", "pr"},
		{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--profile", "pr"},
		{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--kind", "user"},
		{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--kind", "user", "--profile", "none"},
		{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "not a repo", "--kind", "user", "--profile", "pr"},
		{"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--kind", "jobs", "--profile", "pr"},
		{"register", "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr"},
	} {
		code, out, errs := f.run(args...)
		if code != 2 || out != "" || strings.Count(errs, "\n") != 1 {
			t.Errorf("%v: code %d out %q err %q", args, code, out, errs)
		}
		stderrs = append(stderrs, errs)
	}

	// Another set on the held name: 3, naming the holder.
	code, out, errs = f.run("register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr")
	if code != 3 || out != "" || !strings.Contains(errs, id) {
		t.Errorf("other set: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)

	// The running executable is not the installed helper: 2.
	f.env.Executable = func() (string, error) { return "/usr/local/bin/sandbox-gh-token", nil }
	code, _, errs = f.run(reg...)
	if code != 2 || !strings.Contains(errs, "running executable") {
		t.Errorf("executable: code %d err %q", code, errs)
	}
	f.env.Executable = func() (string, error) { return "", exit.New(exit.Local, "x") }
	if code, _, _ := f.run(reg...); code != 2 {
		t.Errorf("executable unknown: code %d", code)
	}
	stderrs = append(stderrs, errs)

	testkit.AssertNoLeak(t, "stderr", []byte(strings.Join(stderrs, "")))
	logb, _ := os.ReadFile(f.paths.Log)
	testkit.AssertNoLeak(t, "log", logb)
	if !strings.Contains(string(logb), `"binding_id":"`+id+`","action":"register","outcome":"ok"`) {
		t.Error("no register line with the binding ID in the log")
	}
	recb, _ := os.ReadFile(filepath.Join(f.paths.Bindings, id+".json"))
	testkit.AssertNoLeak(t, "record", recb)
	testkit.AssertNoLeak(t, "sbx calls", testkit.CallsRaw(t, sbxBin))
}

// TestStatusCreatesOwnerRoot: status on a fresh home creates the owner root
// (0700) and answers free; it reads no domain and touches no domain store.
func TestStatusCreatesOwnerRoot(t *testing.T) {
	f := newFx(t, fxOpts{})
	os.Remove(f.paths.Config)
	code, out, errs := f.run("status", "--sandbox", "sbx-test-1")
	if code != 0 || out != "free\n" || errs != "" {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
	for _, d := range []string{f.paths.OwnerRoot, f.paths.Bindings, f.paths.LifecycleLocks} {
		if m := mode(t, d); m != 0o700 {
			t.Errorf("%s: mode %o", d, m)
		}
	}
	if _, err := os.Stat(f.paths.StateDir); err == nil {
		t.Error("the domain state directory was created")
	}
	if _, err := os.Stat(f.kcDir); err == nil {
		t.Error("the keychain store was created")
	}
}
