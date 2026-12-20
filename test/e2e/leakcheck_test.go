//go:build darwin && testhooks

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// These tests check the leak assertion itself, on directories under
// t.TempDir() (no base folder, no binary).

// recorder is a testing.TB whose Errorf is collected, not reported.
type recorder struct {
	testing.TB
	errs []string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, a ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, a...))
}

// leakFixture is an Env with only what AssertNoLeak reads: a home, a
// working directory, and fakes' state and call logs (no binaries).
func leakFixture(t *testing.T, sbxState string) (*Env, *recorder) {
	t.Helper()
	dir := trackedTempDir(t)
	rec := &recorder{TB: t}
	e := &Env{t: rec, Home: filepath.Join(dir, "home"), tmpDir: filepath.Join(dir, "tmp"), Build: dir}
	e.KV = filepath.Join(e.Home, ".e2e-keychain")
	e.Bin = filepath.Join(e.Home, "bin")
	e.Sbx, e.Ghtkn, e.Op = filepath.Join(dir, "fakesbx"), filepath.Join(dir, "fakeghtkn"), filepath.Join(dir, "fakeop")
	for _, d := range []string{e.Home, e.tmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(e.Sbx+".script.json", []byte(sbxState), 0o600); err != nil {
		t.Fatal(err)
	}
	return e, rec
}

func TestAssertNoLeakFailsOnWalkErrors(t *testing.T) {
	e, rec := leakFixture(t, `{}`)
	closed := filepath.Join(e.Home, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(closed, "f"), []byte(testkit.CanaryParent), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(closed, 0o000)
	t.Cleanup(func() { os.Chmod(closed, 0o700) })
	e.AssertNoLeak()
	if !strings.Contains(strings.Join(rec.errs, "\n"), "cannot walk") {
		t.Errorf("an unreadable directory was skipped silently: %q", rec.errs)
	}
}

// The fakesbx state is scanned as raw bytes minus its scripted inputs, so a
// field the harness's typed mirror does not know is checked too.
func TestAssertNoLeakScansRawSbxState(t *testing.T) {
	scripted := fmt.Sprintf(`"fail":[{"key":"ls","stderr":%q}],"stdout":{"ls":%q},"noise":%q`, testkit.CanaryParent, testkit.CanaryParent, testkit.CanaryParent)
	for _, c := range []struct {
		name, state string
		leak        bool
	}{
		{"unknown field", fmt.Sprintf(`{"recreate":[{"key":"ls","sandbox":%q}],%s}`, testkit.CanaryChild(3), scripted), true},
		{"scripted inputs only", "{" + scripted + "}", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, rec := leakFixture(t, c.state)
			e.AssertNoLeak()
			all := strings.Join(rec.errs, "\n")
			got := strings.Contains(all, "fakesbx state: ") && strings.Contains(all, "a canary leaked")
			if got != c.leak {
				t.Errorf("leak reported %v, want %v (%q)", got, c.leak, rec.errs)
			}
		})
	}
}

// noisy puts the canaries on stdout too when `get` fails (a failing get's
// stdout must not reach a diagnostic either); a successful get's stdout stays
// exactly the parent token.
func TestNoisyFailingGet(t *testing.T) {
	m := noisy(map[string][]Resp{"get": {
		{Steps: []Step{Out(testkit.CanaryParent + "\n")}},
		{Steps: []Step{Err(ghtknLocked)}, Exit: 1},
	}})
	outs := func(r Resp) (n int) {
		for _, s := range r.Steps {
			if s.Stdout != nil {
				n++
			}
		}
		return n
	}
	if n := outs(m["get"][0]); n != 1 {
		t.Errorf("successful get: %d stdout steps, want only the token", n)
	}
	if n := outs(m["get"][1]); n != 1 {
		t.Errorf("failing get: %d stdout steps, want the canaries", n)
	}
}

// checkHelper's failure messages show the helper's arguments and environment
// with the canaries redacted.
func TestCheckHelperMessagesRedacted(t *testing.T) {
	e := &Env{Bin: "/x/sandbox-gh-token"}
	exit := 0
	h := testkit.Call{Key: "helper", Args: []string{"/x/sandbox-gh-token", "token", testkit.CanaryChild(7)}, Env: []string{"T=" + testkit.CanaryParent}, Exit: &exit}
	rec := &recorder{TB: t}
	checkHelper(rec, e, h, "2d6e3f40-5162-4c7d-8e9f-a0b1c2d3e4f5", testkit.CanaryChild(1))
	all := strings.Join(rec.errs, "\n")
	if len(rec.errs) < 2 {
		t.Fatalf("expected messages about the arguments and the environment, got %q", rec.errs)
	}
	for _, c := range testkit.AllCanaries() {
		if strings.Contains(all, c) {
			t.Fatalf("a canary in checkHelper's messages: %s", Redact([]byte(all)))
		}
	}
}
