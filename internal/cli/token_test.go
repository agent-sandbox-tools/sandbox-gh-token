package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

const (
	tokBinding = "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
	tokInst    = 11111111
)

// tokenConfig is configYAML with the test repositories allowed.
func tokenConfig() string {
	return strings.Replace(configYAML(fxOpts{}), "allow: { example-org/backend: pr }", "allow: { example-org/alpha: pr, example-org/beta: pr }", 1)
}

// tree lists every path under dir with its mode and size.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, _ := d.Info()
		out = append(out, fmt.Sprintf("%s %v %d", p, fi.Mode(), fi.Size()))
		return nil
	})
	return out
}

func TestTokenRefusesTerminal(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.writeConfig(tokenConfig())
	before := tree(t, f.home)
	var out, errb bytes.Buffer
	code := RunWith(context.Background(), []string{"token", "--domain", testDomain, "--binding", tokBinding},
		IO{Stdout: &out, Stderr: &errb, StdoutIsTerminal: func() bool { return true }}, f.env)
	if code != 2 || out.Len() != 0 || strings.Count(errb.String(), "\n") != 1 || !strings.Contains(errb.String(), "terminal") {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
	if after := tree(t, f.home); !slices.Equal(before, after) {
		t.Errorf("files touched:\nbefore %v\nafter  %v", before, after)
	}
	if _, err := os.Stat(f.kcDir); err == nil {
		t.Error("keychain store created")
	}
	if len(f.ghtknKeys()) != 0 {
		t.Error("ghtkn called")
	}
	// Even with invalid flags, a terminal is refused first.
	errb.Reset()
	code = RunWith(context.Background(), []string{"token", "--bogus=" + testkit.CanaryParent},
		IO{Stdout: &out, Stderr: &errb, StdoutIsTerminal: func() bool { return true }}, f.env)
	if code != 2 || !strings.Contains(errb.String(), "terminal") {
		t.Errorf("code %d err %q", code, errb.String())
	}
	testkit.AssertNoLeak(t, "stderr", errb.Bytes())
}

// tokenWorld answers the happy path of one mint and its verification.
func tokenWorld(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	child := testkit.CanaryChild(1)
	repo := func(id int64, n string) map[string]any {
		return map[string]any{"id": id, "full_name": n, "private": true}
	}
	js := func(status int, v any) {
		b, _ := json.Marshal(v)
		w.WriteHeader(status)
		w.Write(b)
	}
	switch {
	case r.URL.Path == "/user" && auth == "Bearer "+testkit.CanaryParent:
		js(200, map[string]any{"id": testUserID})
	case r.URL.Path == "/applications/"+testClientID+"/token/scoped":
		if id, s, ok := r.BasicAuth(); !ok || id != testClientID || s != testkit.CanaryClientSecret {
			js(401, nil)
			return
		}
		js(200, map[string]any{"token": child, "expires_at": time.Now().Add(8 * time.Hour).UTC().Format(time.RFC3339),
			"installation": map[string]any{"permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}})
	case r.URL.Path == fmt.Sprintf("/user/installations/%d/repositories", tokInst) && auth == "Bearer "+testkit.CanaryParent:
		js(200, map[string]any{"total_count": 2, "repositories": []any{repo(1, "example-org/alpha"), repo(2, "example-org/beta")}})
	case r.URL.Path == "/user/repos" && auth == "Bearer "+child:
		js(200, []any{repo(1, "example-org/alpha"), repo(2, "example-org/beta")})
	case r.URL.Path == "/repos/example-org/alpha" && auth == "Bearer "+child:
		js(200, repo(1, "example-org/alpha"))
	case r.URL.Path == "/repos/example-org/beta" && auth == "Bearer "+child:
		js(200, repo(2, "example-org/beta"))
	default:
		js(404, map[string]string{"message": testkit.CanaryParent})
	}
}

func TestTokenCommand(t *testing.T) {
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
	parentOut := testkit.CanaryParent + "\n"
	f.setGhtkn(map[string][]resp{"get": {{Steps: []step{{Stdout: &parentOut}}}}})
	f.gh.SetHandler(tokenWorld)
	f.env.GitHub = github.New(f.gh.URL(), f.gh.Client())

	code, out, errs := f.run("token", "--domain", testDomain, "--binding", tokBinding)
	if code != 0 || out != testkit.CanaryChild(1) || errs != "" {
		t.Fatalf("code %d, exact token on stdout %v, stderr %q", code, out == testkit.CanaryChild(1), errs)
	}
	// Reused on the next call.
	stderrs := []string{errs}
	code, out, errs = f.run("token", "--domain", testDomain, "--binding", tokBinding)
	if code != 0 || out != testkit.CanaryChild(1) || errs != "" || f.gh.Hits("/applications/"+testClientID+"/token/scoped") != 1 {
		t.Fatalf("second call: code %d stderr %q", code, errs)
	}
	stderrs = append(stderrs, errs)
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"token", "--domain", testDomain, "--binding", "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"}, 3},
		{[]string{"token", "--domain", testDomain, "--binding", "NOT-A-UUID"}, 2},
		{[]string{"token", "--domain", testDomain}, 2},
		{[]string{"token", "--domain", "nodomain", "--binding", tokBinding}, 2},
		{[]string{"token", "--binding", tokBinding}, 2},
	} {
		code, out, errs := f.run(c.args...)
		if code != c.want || out != "" || strings.Count(errs, "\n") != 1 {
			t.Errorf("%v: code %d out %q err %q", c.args, code, out, errs)
		}
		stderrs = append(stderrs, errs)
	}
	// A locked keychain: exit 4, stdout empty.
	os.WriteFile(filepath.Join(f.kcDir, kv.LockedMarker), nil, 0o600)
	code, out, errs = f.run("token", "--domain", testDomain, "--binding", tokBinding)
	if code != 4 || out != "" || strings.Count(errs, "\n") != 1 {
		t.Errorf("locked: code %d out %q err %q", code, out, errs)
	}
	stderrs = append(stderrs, errs)
	testkit.AssertNoLeak(t, "stderr", []byte(strings.Join(stderrs, "")))
	logb, _ := os.ReadFile(f.paths.Log)
	testkit.AssertNoLeak(t, "log", logb)
	recb, _ := os.ReadFile(filepath.Join(f.paths.Bindings, tokBinding+".json"))
	if len(recb) == 0 {
		t.Error("binding record not read")
	}
	testkit.AssertNoLeak(t, "record", recb)
	if !strings.Contains(string(logb), `"binding_id":"`+tokBinding+`","action":"token"`) {
		t.Error("no token line with the binding ID in the log")
	}
}
