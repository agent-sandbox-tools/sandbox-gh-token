package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// These tests run the fake itself: what it logs about a helper run is what
// the e2e harness judges the helper by (SPEC 8.2: exit 0 with the token, or
// non-zero; F4: a failing helper fails the call).

const sbID = "5a6b7c8d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"

var built string

// TestMain builds the fake once into a directory it creates and removes.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fakesbx-test-")
	if err != nil {
		panic(err)
	}
	built = filepath.Join(dir, "fakesbx")
	out, err := exec.Command("go", "build", "-o", built, "github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit/cmd/fakesbx").CombinedOutput()
	code := 1
	if err == nil {
		code = m.Run()
	} else {
		os.Stderr.Write(out)
	}
	os.RemoveAll(dir)
	os.Exit(code)
}

func fakeBin(t *testing.T, scoped map[string]string) string {
	t.Helper()
	b, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "sbx")
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	st := map[string]any{"sandboxes": []any{map[string]any{"name": "a-one", "id": sbID, "status": "running"}}}
	if scoped != nil {
		st["scoped"] = map[string]any{"a-one": scoped}
	}
	testkit.WriteScript(t, bin, st)
	return bin
}

// helperScript writes a shell script helper (run by fakesbx without a shell:
// the stored command is split on spaces and its first field executed).
func helperScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "helper.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t *testing.T, bin string, args ...string) (code int, stderr string) {
	t.Helper()
	c := exec.Command(bin, args...)
	var eb strings.Builder
	c.Stderr = &eb
	err := c.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, eb.String()
	case errors.As(err, &ee) && ee.Exited():
		return ee.ExitCode(), eb.String()
	}
	t.Fatalf("fakesbx did not exit normally: %v", err)
	return -1, ""
}

func helperRuns(t *testing.T, bin string) []testkit.Call {
	t.Helper()
	var out []testkit.Call
	for _, c := range testkit.Calls(t, bin) {
		if c.Key == "helper" {
			out = append(out, c)
		}
	}
	return out
}

func stored(t *testing.T, bin string) bool {
	t.Helper()
	var st struct {
		Scoped map[string]map[string]string `json:"scoped"`
	}
	b, err := os.ReadFile(bin + ".script.json")
	if err != nil || json.Unmarshal(b, &st) != nil {
		t.Fatalf("state: %v", err)
	}
	_, ok := st.Scoped["a-one"]["github"]
	return ok
}

func TestHelperExitStatusIsKept(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		cmd      string // overrides "<helper> token"
		wantCall int    // fakesbx's exit code
		exit     int    // logged exit code
		signal   int    // logged signal
	}{
		{"prints and exits 0", "printf tok", "", 0, 0, 0},
		{"prints, then exits 3", "printf tok\nexit 3", "", 1, 3, 0},
		{"prints nothing", "exit 0", "", 1, 0, 0},
		{"killed after printing", "printf tok\nkill -9 $$", "", 1, -1, 9},
		{"cannot be started", "", "/nonexistent/sgt-helper token", 1, -2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd
			if cmd == "" {
				cmd = helperScript(t, tc.body) + " token"
			}
			for _, verb := range []string{"secret set", "credential"} {
				var bin string
				var args []string
				if verb == "secret set" {
					bin = fakeBin(t, nil)
					args = []string{"secret", "set", "github", "--sandbox", "a-one", "--command", cmd, "--refresh", "20m", "--force"}
				} else {
					bin = fakeBin(t, map[string]string{"github": cmd})
					args = []string{"credential", "--sandbox", "a-one"}
				}
				code, stderr := run(t, bin, args...)
				if code != tc.wantCall {
					t.Errorf("%s: fakesbx exit %d (stderr %q), want %d", verb, code, stderr, tc.wantCall)
				}
				if verb == "secret set" && stored(t, bin) != (tc.wantCall == 0) {
					t.Errorf("%s: secret stored %v after a helper run with exit %d", verb, stored(t, bin), tc.exit)
				}
				hs := helperRuns(t, bin)
				if len(hs) != 1 {
					t.Fatalf("%s: %d helper runs logged, want 1", verb, len(hs))
				}
				if hs[0].Exit == nil || *hs[0].Exit != tc.exit || hs[0].Signal != tc.signal {
					t.Errorf("%s: helper logged exit %v signal %d, want %d and %d", verb, deref(hs[0].Exit), hs[0].Signal, tc.exit, tc.signal)
				}
			}
		})
	}
}

// A stored command of spaces only is not run (no panic): the call fails like
// any other failing helper.
func TestWhitespaceCommand(t *testing.T) {
	bin := fakeBin(t, map[string]string{"github": "   "})
	if code, stderr := run(t, bin, "credential", "--sandbox", "a-one"); code != 1 || !strings.Contains(stderr, "credential command failed") {
		t.Errorf("credential with a blank stored command: exit %d, stderr %q", code, stderr)
	}
	hs := helperRuns(t, bin)
	if len(hs) != 1 || hs[0].Exit == nil || *hs[0].Exit != -2 {
		t.Errorf("helper runs %+v, want one that could not be started (-2)", hs)
	}
	bin = fakeBin(t, nil)
	if code, stderr := run(t, bin, "secret", "set", "github", "--sandbox", "a-one", "--command", "   ", "--refresh", "20m"); code != 1 || stored(t, bin) {
		t.Errorf("secret set with a blank command: exit %d, stderr %q, stored %v", code, stderr, stored(t, bin))
	}
}

func deref(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}
