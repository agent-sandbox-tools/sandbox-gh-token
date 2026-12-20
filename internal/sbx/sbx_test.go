package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

const (
	idA = "5a6b7c8d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"
	idB = "6e4a1d52-0a54-4b7c-9d8e-3c1f2a9b7d10"
	ws  = "/work/space"
)

var (
	buildOnce sync.Once
	builtBin  string
	buildDir  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

// fake returns a fresh copy of the fake sbx with the given state.
func fake(t *testing.T, st map[string]any) Exec {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fakesbx-build-")
		if err != nil {
			t.Fatal(err)
		}
		buildDir = dir
		cmd := testkit.BuildFake(t, "fakesbx")
		b, err := os.ReadFile(cmd)
		if err != nil {
			t.Fatal(err)
		}
		builtBin = filepath.Join(dir, "fakesbx")
		if err := os.WriteFile(builtBin, b, 0o755); err != nil {
			t.Fatal(err)
		}
	})
	b, err := os.ReadFile(builtBin)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "sbx")
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if st == nil {
		st = map[string]any{}
	}
	testkit.WriteScript(t, bin, st)
	return Exec{Bin: bin}
}

func sb(name, id, status string) map[string]any {
	return map[string]any{
		"name": name, "id": id, "status": status, "agent": "shell",
		"host_mounts": []string{ws}, "runtime_mounts": []string{},
		"working_dir": "", "effective_working_dir": ws,
	}
}

func state(t *testing.T, c Exec) map[string]any {
	t.Helper()
	b, err := os.ReadFile(c.Bin + ".script.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func wantCode(t *testing.T, err error, c exit.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("want exit %d, got nil", c)
	}
	if got := exit.CodeOf(err); got != c {
		t.Fatalf("want exit %d, got %d (%v)", c, got, err)
	}
}

func TestListParses(t *testing.T) {
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running"), sb("p-two", idB, "stopped")}})
	got, err := c.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Sandbox{{Name: "a-one", ID: idA, Status: "running"}, {Name: "p-two", ID: idB, Status: "stopped"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	c = fake(t, nil)
	got, err = c.List(context.Background())
	if err != nil || len(got) != 0 {
		t.Fatalf("empty inventory: %v %v", got, err)
	}
	// JSON whitespace around the value is fine.
	c = fake(t, map[string]any{"stdout": map[string]string{"ls": " \t\r\n" + `[{"name":"a-one","id":"` + idA + `","status":"running"}]` + "\r\n\t "}})
	got, err = c.List(context.Background())
	if err != nil || len(got) != 1 || got[0].Name != "a-one" {
		t.Fatalf("JSON whitespace: %v %v", got, err)
	}
	// The v0.57.0 shape (docs/sbx-0.57.0-shapes.md): indented, with
	// effective_working_dir on every sandbox, mounts and workspaces on one with
	// a workspace, cpus and memory on older ones; fields the adapter ignores.
	c = fake(t, map[string]any{"stdout": map[string]string{"ls": `[
  {
    "name": "a-one",
    "id": "` + idA + `",
    "agent": "shell",
    "status": "running",
    "last_used_at": "2026-12-19T14:22:35.514781Z",
    "mounts": [
      "/work/space:/work/space"
    ],
    "workspaces": [
      "/work/space"
    ],
    "created_at": "2026-12-19T14:22:34Z",
    "effective_working_dir": "/work/space"
  },
  {
    "name": "p-two",
    "id": "` + idB + `",
    "agent": "shell",
    "status": "stopped",
    "last_used_at": "2026-12-13T10:31:49.654556Z",
    "cpus": 6,
    "memory": "16g",
    "memory_mib": 16384,
    "created_at": "2026-11-17T11:04:09Z",
    "detached": true,
    "effective_working_dir": "/home/agent/workspace"
  }
]
`}})
	got, err = c.List(context.Background())
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("v0.57.0 shape: %+v %v", got, err)
	}
}

func TestMountsParses(t *testing.T) {
	s := sb("a-one", idA, "running")
	s["host_mounts"] = []string{"/work/space", "/work/docs"}
	s["working_dir"] = "/work/wd"
	c := fake(t, map[string]any{"sandboxes": []any{s}})
	got, err := c.Mounts(context.Background(), "a-one")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/work/space", "/work/docs", "/work/wd"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// no workspace: empty working dirs, no mounts
	s2 := sb("a-two", idB, "running")
	s2["host_mounts"], s2["effective_working_dir"] = []string{}, ""
	c = fake(t, map[string]any{"sandboxes": []any{s2}})
	got, err = c.Mounts(context.Background(), "a-two")
	if err != nil || len(got) != 0 {
		t.Fatalf("no workspace: %v %v", got, err)
	}
	// effective_working_dir distinct from the mounts is reported too
	s3 := sb("a-three", idB, "running")
	s3["effective_working_dir"] = "/work/eff"
	c = fake(t, map[string]any{"sandboxes": []any{s3}})
	got, _ = c.Mounts(context.Background(), "a-three")
	if !reflect.DeepEqual(got, []string{"/work/space", "/work/eff"}) {
		t.Fatalf("got %v", got)
	}
}

// Names other sandboxes may have (sbx allows letters, digits, hyphens, periods).
func TestMountsAcceptsSbxNameGrammar(t *testing.T) {
	ctx := context.Background()
	c := fake(t, map[string]any{"sandboxes": []any{sb("My.Box-1", idA, "running"), sb("a.b", idB, "stopped")}})
	if l, err := c.List(ctx); err != nil || len(l) != 2 {
		t.Fatalf("list: %v %v", l, err)
	}
	for _, n := range []string{"My.Box-1", "a.b"} {
		if got, err := c.Mounts(ctx, n); err != nil || len(got) == 0 {
			t.Fatalf("%s: %v %v", n, got, err)
		}
	}
	for _, n := range []string{"", "a", "-ab", "a b", "a/b", "a;b", "a\nb", strings.Repeat("a", 64), "ä-x"} {
		if _, err := c.Mounts(ctx, n); exit.CodeOf(err) != exit.Usage {
			t.Fatalf("name %q: %v", n, err)
		}
	}
	// mutating calls keep this tool's grammar
	wantCode(t, c.Stop(ctx, "My.Box-1"), exit.Usage)
}

func TestSbxUnknownShapeFailsClosed(t *testing.T) {
	ctx := context.Background()
	lsCases := map[string]string{
		"renamed field":      `[{"sandbox_name":"a-one","id":"` + idA + `","status":"running"}]`,
		"missing id":         `[{"name":"a-one","status":"running"}]`,
		"empty id":           `[{"name":"a-one","id":"","status":"running"}]`,
		"missing status":     `[{"name":"a-one","id":"` + idA + `"}]`,
		"not json":           `Sandboxes: none`,
		"null":               `null`,
		"object":             `{"sandboxes":[]}`,
		"non-object":         `["a-one"]`,
		"id not string":      `[{"name":"a-one","id":5,"status":"running"}]`,
		"name with NUL":      `[{"name":"a-one\u0000","id":"` + idA + `","status":"running"}]`,
		"name replaced byte": `[{"name":"a-one\ufffd","id":"` + idA + `","status":"running"}]`,
		"status with NUL":    `[{"name":"a-one","id":"` + idA + `","status":"running\u0000"}]`,
		"name with blank":    `[{"name":"a one","id":"` + idA + `","status":"running"}]`,
		"id not a uuid":      `[{"name":"a-one","id":"unknown","status":"running"}]`,
		"null status":        `[{"name":"a-one","id":"` + idA + `","status":null}]`,
		"duplicate key":      `[{"name":"a-one","id":"` + idA + `","id":"` + idB + `","status":"running"}]`,
		"duplicate name":     `[{"name":"a-one","id":"` + idA + `","status":"running"},{"name":"a-one","id":"` + idB + `","status":"running"}]`,
		"trailing":           `[] []`,
		"empty output":       ``,
		// Only JSON whitespace (space, tab, CR, LF) may surround the value.
		"nbsp prefix": "\u00a0" + `[{"name":"a-one","id":"` + idA + `","status":"running"}]`,
		"nbsp suffix": `[{"name":"a-one","id":"` + idA + `","status":"running"}]` + "\u00a0",
		"nel prefix":  "\u0085" + `[{"name":"a-one","id":"` + idA + `","status":"running"}]`,
	}
	for name, raw := range lsCases {
		t.Run("ls/"+name, func(t *testing.T) {
			c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "stdout": map[string]string{"ls": raw}})
			_, err := c.List(ctx)
			wantCode(t, err, exit.Local)
		})
	}
	inspect := map[string]string{
		"missing host_mounts":           `{"id":"` + idA + `","name":"a-one","runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"renamed host_mounts":           `{"id":"` + idA + `","name":"a-one","mounts":[],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"missing working_dir":           `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":[],"effective_working_dir":""}`,
		"missing effective":             `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":[],"working_dir":""}`,
		"entry no host_path":            `{"id":"` + idA + `","name":"a-one","host_mounts":[{"path":"/x"}],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"runtime string":                `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":["/var/rt"],"working_dir":"","effective_working_dir":""}`,
		"runtime string NUL":            `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":["/x\u0000y"],"working_dir":"","effective_working_dir":""}`,
		"runtime string NL":             `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":["/x\ny"],"working_dir":"","effective_working_dir":""}`,
		"runtime string FFFD":           `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":["/x\ufffdy"],"working_dir":"","effective_working_dir":""}`,
		"runtime object with host_path": `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":[{"host_path":"/x"}],"working_dir":"","effective_working_dir":""}`,
		"runtime object":                `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":[{"src":"/x"}],"working_dir":"","effective_working_dir":""}`,
		"runtime host:target":           `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":["/Users/alice:/workspace"],"working_dir":"","effective_working_dir":""}`,
		"host_path NUL":                 `{"id":"` + idA + `","name":"a-one","host_mounts":[{"host_path":"/Users/alice\u0000"}],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"relative path":                 `{"id":"` + idA + `","name":"a-one","host_mounts":[{"host_path":"rel"}],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"other name":                    `{"id":"` + idA + `","name":"p-other","host_mounts":[],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"not json":                      `no`,
		"array":                         `[]`,
		"null working_dir":              `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":[],"working_dir":null,"effective_working_dir":""}`,
		"null host_mounts":              `{"id":"` + idA + `","name":"a-one","host_mounts":null,"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"duplicate host_mounts":         `{"id":"` + idA + `","name":"a-one","host_mounts":[{"host_path":"/x"}],"host_mounts":[],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"duplicate entry key":           `{"id":"` + idA + `","name":"a-one","host_mounts":[{"host_path":"/x","host_path":"/y"}],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
		"nbsp prefix":                   "\u00a0" + `{"id":"` + idA + `","name":"a-one","host_mounts":[],"runtime_mounts":[],"working_dir":"","effective_working_dir":""}`,
	}
	for name, raw := range inspect {
		t.Run("inspect/"+name, func(t *testing.T) {
			c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "stdout": map[string]string{"inspect": raw}})
			_, err := c.Mounts(ctx, "a-one")
			wantCode(t, err, exit.Local)
		})
	}
	secrets := map[string]string{
		"no secrets key":        `{"custom_secrets":[],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"bare secrets":          `{"secrets":[]}`,
		"no custom_secrets":     `{"secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"no shadowed":           `{"secrets":[],"custom_secrets":[],"env_only_count":0}`,
		"no env_only_count":     `{"secrets":[],"custom_secrets":[],"shadowed_services":[]}`,
		"env_only_count string": `{"secrets":[],"custom_secrets":[],"shadowed_services":[],"env_only_count":"0"}`,
		"custom_secrets object": `{"secrets":[],"custom_secrets":{},"shadowed_services":[],"env_only_count":0}`,
		"not json":              `nothing`,
		"entry no name":         `{"secrets":[{"scope":"a-one","type":"service"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"entry no type":         `{"secrets":[{"scope":"a-one","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"entry no scope":        `{"secrets":[{"type":"service","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"array":                 `[]`,
		"null scope":            `{"secrets":[{"scope":null,"type":"service","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"empty scope":           `{"secrets":[{"scope":"","type":"service","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"duplicate key":         `{"secrets":[{"scope":"a-one","type":"service","name":"github"}],"secrets":[],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"other scope":           `{"secrets":[{"scope":"a-two","type":"service","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"name with NUL":         `{"secrets":[{"scope":"a-one","type":"service","name":"github\u0000"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"unknown type":          `{"secrets":[{"scope":"a-one","type":"Service","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"custom type":           `{"secrets":[{"scope":"a-one","type":"custom","name":"github"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
		"nbsp prefix":           "\u00a0" + `{"secrets":[],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}`,
	}
	for name, raw := range secrets {
		t.Run("secret/"+name, func(t *testing.T) {
			c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "stdout": map[string]string{"secret ls": raw}})
			if name != "other scope" {
				_, err := c.GlobalGitHubSecret(ctx)
				wantCode(t, err, exit.Local)
			}
			_, err := c.ScopedGitHubSecret(ctx, "a-one")
			wantCode(t, err, exit.Local)
		})
	}
	// A non-zero exit of a read is also 9, never "absent" or "no secret".
	c := fake(t, map[string]any{"fail": []any{map[string]any{"key": "ls", "exit": 1}, map[string]any{"key": "secret ls", "exit": 1}, map[string]any{"key": "inspect", "exit": 1}}})
	_, err := c.List(ctx)
	wantCode(t, err, exit.Local)
	_, err = c.GlobalGitHubSecret(ctx)
	wantCode(t, err, exit.Local)
	_, err = c.Mounts(ctx, "a-one")
	wantCode(t, err, exit.Local)
}

func TestGlobalSecretDetection(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		st   map[string]any
		want bool
	}{
		{"none", map[string]any{}, false},
		{"global github", map[string]any{"global": []any{map[string]any{"name": "github", "type": "service"}}}, true},
		{"only scoped", map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "scoped": map[string]any{"a-one": map[string]any{"github": "/x"}}}, false},
		{"global other service", map[string]any{"global": []any{map[string]any{"name": "openai", "type": "service"}}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fake(t, tc.st)
			got, err := c.GlobalGitHubSecret(ctx)
			if err != nil || got != tc.want {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "scoped": map[string]any{"a-one": map[string]any{"github": "/x"}}})
	if got, err := c.ScopedGitHubSecret(ctx, "a-one"); err != nil || !got {
		t.Fatalf("scoped: %v %v", got, err)
	}
	if got, err := c.ScopedGitHubSecret(ctx, "a-two"); err != nil || got {
		t.Fatalf("scoped other: %v %v", got, err)
	}
}

func TestSecretSetArgs(t *testing.T) {
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}})
	t.Setenv("SBX_TEST_CANARY_ENV", "present")
	report := filepath.Join(t.TempDir(), "report")
	helper := filepath.Join(t.TempDir(), "helper.sh")
	os.WriteFile(helper, []byte("#!/bin/sh\npwd > "+report+"\n/usr/bin/env | /usr/bin/sed 's/=.*//' >> "+report+"\nprintf tok"), 0o755)
	cmd := helper + " token --domain work --binding 6e4a1d52-0a54-4b7c-9d8e-3c1f2a9b7d10"
	if err := c.SecretSet(context.Background(), "a-one", cmd); err != nil {
		t.Fatal(err)
	}
	var set *testkit.Call
	calls := testkit.Calls(t, c.Bin)
	for i := range calls {
		if calls[i].Key == "secret set" {
			set = &calls[i]
		}
	}
	if set == nil {
		t.Fatal("no secret set call")
	}
	want := []string{"secret", "set", "github", "--sandbox", "a-one", "--command", cmd, "--refresh", "20m", "--force"}
	if !reflect.DeepEqual(set.Args, want) {
		t.Fatalf("args %v", set.Args)
	}
	for _, a := range set.Args {
		if a == "--no-verify" {
			t.Fatal("--no-verify passed")
		}
	}
	// the helper ran once, with an empty environment in a fresh directory
	var helpers []testkit.Call
	for _, cl := range calls {
		if cl.Key == "helper" {
			helpers = append(helpers, cl)
		}
	}
	if len(helpers) != 1 {
		t.Fatalf("helper runs: %d", len(helpers))
	}
	if len(helpers[0].Env) != 0 {
		t.Fatalf("helper environment %v", helpers[0].Env)
	}
	rep, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rep)), "\n")
	if !strings.Contains(lines[0], "sbx-credential-command-") {
		t.Fatalf("helper cwd %q", lines[0])
	}
	if cwd, _ := os.Getwd(); lines[0] == cwd {
		t.Fatal("helper ran in the caller's directory")
	}
	if _, err := os.Stat(lines[0]); err == nil {
		t.Fatal("temporary directory left behind")
	}
	if strings.Contains(string(rep), "SBX_TEST_CANARY_ENV") || strings.Contains(string(rep), "HOME=") || strings.Contains(string(rep), "PATH=") {
		t.Fatalf("helper inherited environment: %q", rep)
	}
	// replacing an existing secret works (--force)
	if err := c.SecretSet(context.Background(), "a-one", cmd); err != nil {
		t.Fatalf("second set: %v", err)
	}
	if ok, err := c.ScopedGitHubSecret(context.Background(), "a-one"); err != nil || !ok {
		t.Fatalf("secret missing: %v %v", ok, err)
	}
}

func TestSecretSetFailingHelperFails(t *testing.T) {
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}})
	helper := filepath.Join(t.TempDir(), "helper.sh")
	os.WriteFile(helper, []byte("#!/bin/sh\nexit 3"), 0o755)
	err := c.SecretSet(context.Background(), "a-one", helper+" token")
	wantCode(t, err, exit.Local)
	if ok, err := c.ScopedGitHubSecret(context.Background(), "a-one"); err != nil || ok {
		t.Fatalf("secret stored for a failing helper: %v %v", ok, err)
	}
}

func TestSecretSetEmptyOutputFails(t *testing.T) {
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}})
	helper := filepath.Join(t.TempDir(), "helper.sh")
	os.WriteFile(helper, []byte("#!/bin/sh\nexit 0"), 0o755)
	wantCode(t, c.SecretSet(context.Background(), "a-one", helper+" token"), exit.Local)
	if ok, err := c.ScopedGitHubSecret(context.Background(), "a-one"); err != nil || ok {
		t.Fatalf("secret stored for a helper that printed nothing: %v %v", ok, err)
	}
}

func TestFakeSecretInventoryAndRecreation(t *testing.T) {
	ctx := context.Background()
	c := fake(t, map[string]any{
		"sandboxes": []any{sb("a-one", idA, "running")},
		"scoped":    map[string]any{"a-one": map[string]any{"github": "/x"}},
		"global":    []any{map[string]any{"name": "openai", "type": "service"}},
		"recreate":  []any{map[string]any{"key": "ls", "nth": 2, "sandbox": "a-one"}},
	})
	out, err := c.run(ctx, "secret ls", "secret", "ls", "--json")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseSecrets(out)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unfiltered listing: %v %v", entries, err)
	}
	if _, err := c.List(ctx); err != nil {
		t.Fatal(err)
	}
	l, _ := c.List(ctx) // recreated before this call
	if l[0].ID == idA {
		t.Fatal("ID unchanged")
	}
	if ok, err := c.ScopedGitHubSecret(ctx, "a-one"); err != nil || ok {
		t.Fatalf("recreated sandbox kept the old sandbox's secret: %v %v", ok, err)
	}
}

func TestSecretSetRefusesBadInput(t *testing.T) {
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}})
	ctx := context.Background()
	for _, cmd := range []string{"", "relative token", "/bin/x; rm -rf /", "/bin/x $(id)", "/bin/x 'a b'", "/bin/x\ttoken", "/bin/x\ntoken", "/bin/x  token", "/bin/x token ", "/bin/x --domain=a|b"} {
		wantCode(t, c.SecretSet(ctx, "a-one", cmd), exit.Usage)
	}
	wantCode(t, c.SecretSet(ctx, "A_bad", "/bin/x token"), exit.Usage)
	wantCode(t, c.SecretRm(ctx, "../x"), exit.Usage)
	wantCode(t, c.Stop(ctx, "-x y"), exit.Usage)
	if _, err := c.ScopedGitHubSecret(ctx, "A"); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("scoped bad name: %v", err)
	}
	if _, err := c.Mounts(ctx, "A"); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("mounts bad name: %v", err)
	}
	for _, cl := range testkit.Calls(t, c.Bin) {
		t.Fatalf("sbx was called: %v", cl.Args)
	}
}

func TestSecretRmAndStopArgs(t *testing.T) {
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "scoped": map[string]any{"a-one": map[string]any{"github": "/x"}}})
	ctx := context.Background()
	if err := c.SecretRm(ctx, "a-one"); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(ctx, "a-one"); err != nil {
		t.Fatal(err)
	}
	var got [][]string
	for _, cl := range testkit.Calls(t, c.Bin) {
		got = append(got, cl.Args)
	}
	want := [][]string{{"secret", "rm", "github", "--sandbox", "a-one", "--force"}, {"stop", "a-one"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %v", got)
	}
	// scripted failure is exit 9
	c = fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "fail": []any{map[string]any{"key": "stop", "exit": 1}}})
	wantCode(t, c.Stop(ctx, "a-one"), exit.Local)
}

func TestIfSameID(t *testing.T) {
	ctx := context.Background()
	run := func(c Client, sandbox, id string) (ran bool, gone bool, err error) {
		gone, err = IfSameID(ctx, c, sandbox, id, func() error { ran = true; return nil })
		return
	}
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}})
	if ran, gone, err := run(c, "a-one", idA); !ran || gone || err != nil {
		t.Fatalf("same ID: ran=%v gone=%v err=%v", ran, gone, err)
	}
	if ran, gone, err := run(c, "a-two", idA); ran || !gone || err != nil {
		t.Fatalf("absent: ran=%v gone=%v err=%v", ran, gone, err)
	}
	if ran, gone, err := run(c, "a-one", idB); ran || !gone || err != nil {
		t.Fatalf("other ID: ran=%v gone=%v err=%v", ran, gone, err)
	}
	// a recorded ID in upper case is the same ID
	if ran, gone, err := run(c, "a-one", strings.ToUpper(idA)); !ran || gone || err != nil {
		t.Fatalf("upper-case ID: ran=%v gone=%v err=%v", ran, gone, err)
	}
	// op's own error comes back, gone false
	want := exit.New(exit.Local, "boom")
	gone, err := IfSameID(ctx, c, "a-one", idA, func() error { return want })
	if gone || err != want {
		t.Fatalf("op error: gone=%v err=%v", gone, err)
	}
	// ls fails: 9, op not run
	c = fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "fail": []any{map[string]any{"key": "ls", "exit": 1}}})
	ran, gone, err := run(c, "a-one", idA)
	if ran || gone {
		t.Fatalf("ls failure ran op: ran=%v gone=%v", ran, gone)
	}
	wantCode(t, err, exit.Local)
	// unparsable ls: 9, op not run
	c = fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "stdout": map[string]string{"ls": "garbage"}})
	ran, _, err = run(c, "a-one", idA)
	if ran {
		t.Fatal("unparsable ls ran op")
	}
	wantCode(t, err, exit.Local)
	// empty recorded ID or bad name: refused before any call
	c = fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}})
	if ran, _, err := run(c, "a-one", ""); ran || exit.CodeOf(err) != exit.Local {
		t.Fatalf("empty id: %v %v", ran, err)
	}
	if ran, _, err := run(c, "A one", idA); ran || exit.CodeOf(err) != exit.Usage {
		t.Fatalf("bad name: %v %v", ran, err)
	}
	if n := len(testkit.Calls(t, c.Bin)); n != 0 {
		t.Fatalf("sbx called %d times", n)
	}
}

// The sandbox was recreated under the same name before the inventory: IfSameID
// reports it gone and does not run op.
func TestIfSameIDRecreatedBeforeCheck(t *testing.T) {
	ctx := context.Background()
	c := fake(t, map[string]any{
		"sandboxes": []any{sb("a-one", idA, "running")},
		"recreate":  []any{map[string]any{"key": "ls", "nth": 1, "sandbox": "a-one"}},
	})
	ran := false
	gone, err := IfSameID(ctx, c, "a-one", idA, func() error { ran = true; return c.Stop(ctx, "a-one") })
	if err != nil || ran || !gone {
		t.Fatalf("recreated sandbox acted on: ran=%v gone=%v err=%v", ran, gone, err)
	}
	for _, cl := range testkit.Calls(t, c.Bin) {
		if cl.Key == "stop" {
			t.Fatal("stop issued")
		}
	}
}

func TestSbxTextNeverSurfaces(t *testing.T) {
	ctx := context.Background()
	canary := testkit.CanaryChild(1) + " " + testkit.CanaryClientSecret
	var fails []any
	for _, k := range []string{"ls", "inspect", "secret ls", "secret set", "secret rm", "stop"} {
		fails = append(fails, map[string]any{"key": k, "exit": 1, "stderr": canary})
	}
	c := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "fail": fails})
	var errs []error
	_, err := c.List(ctx)
	errs = append(errs, err)
	_, err = c.Mounts(ctx, "a-one")
	errs = append(errs, err)
	_, err = c.GlobalGitHubSecret(ctx)
	errs = append(errs, err)
	_, err = c.ScopedGitHubSecret(ctx, "a-one")
	errs = append(errs, err)
	errs = append(errs, c.SecretSet(ctx, "a-one", "/bin/true x"), c.SecretRm(ctx, "a-one"), c.Stop(ctx, "a-one"))
	_, err = IfSameID(ctx, c, "a-one", idA, func() error { return nil })
	errs = append(errs, err)

	// canaries on stdout of a parse failure
	garbage := map[string]string{"ls": canary, "inspect": canary, "secret ls": canary}
	c2 := fake(t, map[string]any{"sandboxes": []any{sb("a-one", idA, "running")}, "stdout": garbage})
	_, err = c2.List(ctx)
	errs = append(errs, err)
	_, err = c2.Mounts(ctx, "a-one")
	errs = append(errs, err)
	_, err = c2.GlobalGitHubSecret(ctx)
	errs = append(errs, err)
	// a missing binary
	_, err = Exec{Bin: "/nonexistent/" + testkit.CanaryChild(3)}.List(ctx)
	errs = append(errs, err)

	for i, e := range errs {
		if e == nil {
			t.Fatalf("error %d is nil", i)
		}
		testkit.AssertNoLeak(t, "error", []byte(e.Error()))
		if strings.Contains(e.Error(), "CANARY") {
			t.Fatalf("error %d contains subprocess text: %v", i, e)
		}
		if exit.CodeOf(e) != exit.Local {
			t.Fatalf("error %d: code %d", i, exit.CodeOf(e))
		}
	}
}

func TestFindIn(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "sbx")
	os.WriteFile(exe, []byte("x"), 0o755)
	plain := filepath.Join(dir, "plain")
	os.WriteFile(plain, []byte("x"), 0o644)
	sub := filepath.Join(dir, "d")
	os.Mkdir(sub, 0o755)
	if got, err := findIn([]string{filepath.Join(dir, "none"), plain, sub, exe}); err != nil || got != exe {
		t.Fatalf("got %q %v", got, err)
	}
	_, err := findIn([]string{filepath.Join(dir, "none"), plain, sub})
	wantCode(t, err, exit.Local)
	if !reflect.DeepEqual(candidates, []string{"/opt/homebrew/bin/sbx", "/usr/local/bin/sbx"}) {
		t.Fatalf("candidates %v", candidates)
	}
}

// TestVersion: `sbx version`'s "vX.Y.Z" tokens, deduplicated; output without
// one, or a failing call, is exit 9; nothing of the output beyond the
// version grammar is returned.
func TestVersion(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		st   map[string]any
		want []string
		code exit.Code
	}{
		{"default", map[string]any{}, []string{"v0.57.0"}, 0},
		{"recorded v0.57.0 shape", map[string]any{"stdout": map[string]string{"version": "sbx version v0.57.0 9d19048e5ee8fb0caeefbb564ec858260a6ce6dc (build 49776327632.1)\n"}}, []string{"v0.57.0"}, 0},
		{"recorded v0.55.0 shape (build ID)", map[string]any{"stdout": map[string]string{"version": "sbx version v0.55.0 4e3a1998da25c1634f14e4c6ddc6ccefc9904449 (build 46438929366.1)\n"}}, []string{"v0.55.0"}, 0},
		{"recorded v0.54.1 shape", map[string]any{"stdout": map[string]string{"version": "sbx version v0.54.1 3df896d5784200e8dfe6dca28ebd7102fe064169\n"}}, []string{"v0.54.1"}, 0},
		{"client and server equal", map[string]any{"stdout": map[string]string{"version": "Client: v0.54.0 (abc)\nServer: v0.54.0 (abc)\n"}}, []string{"v0.54.0"}, 0},
		{"client and server differ", map[string]any{"stdout": map[string]string{"version": "Client: v0.54.0\nServer: v0.55.1\n"}}, []string{"v0.54.0", "v0.55.1"}, 0},
		{"prerelease", map[string]any{"stdout": map[string]string{"version": "sbx v0.54.0-rc.1\n"}}, []string{"v0.54.0-rc.1"}, 0},
		{"build metadata", map[string]any{"stdout": map[string]string{"version": "sbx v0.54.0+dirty.2\n"}}, []string{"v0.54.0+dirty.2"}, 0},
		{"trailing letters", map[string]any{"stdout": map[string]string{"version": "sbx v0.54.0dev\n"}}, []string{"v0.54.0dev"}, 0},
		{"trailing dash", map[string]any{"stdout": map[string]string{"version": "sbx v0.54.0-\n"}}, []string{"v0.54.0-"}, 0},
		{"end of a sentence", map[string]any{"stdout": map[string]string{"version": "sbx is v0.54.0.\n"}}, []string{"v0.54.0"}, 0},
		{"no version", map[string]any{"stdout": map[string]string{"version": "sbx 0.54.0 ghp_secretvalue\n"}}, nil, exit.Local},
		{"fails", map[string]any{"fail": []any{map[string]any{"key": "version", "exit": 1, "stderr": "v0.54.0"}}}, nil, exit.Local},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := fake(t, tc.st).Version(ctx)
			if exit.CodeOf(err) != tc.code || strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v, %v", got, err)
			}
			if err != nil && strings.Contains(err.Error(), "ghp_") {
				t.Errorf("message carries output: %v", err)
			}
		})
	}
}
