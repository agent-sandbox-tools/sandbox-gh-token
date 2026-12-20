package opread

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

type resp struct {
	Stdout  string `json:"stdout,omitempty"`
	Stderr  string `json:"stderr,omitempty"`
	Exit    int    `json:"exit,omitempty"`
	SleepMS int    `json:"sleep_ms,omitempty"`
}

const (
	acct = "example.1password.com"
	ref  = "op://Example-Vault/example-sandboxes/credential"
)

func fake(t *testing.T, rs map[string]resp) Reader {
	t.Helper()
	bin := testkit.BuildFake(t, "fakeop")
	testkit.WriteScript(t, bin, map[string]any{"responses": rs})
	return Reader{Bin: bin}
}

func TestReadArgsAndValue(t *testing.T) {
	r := fake(t, map[string]resp{ref: {Stdout: testkit.CanaryClientSecret}})
	got, err := r.Read(context.Background(), acct, ref)
	if err != nil || string(got) != testkit.CanaryClientSecret {
		t.Fatalf("got %q, %v", got, err)
	}
	calls := testkit.Calls(t, r.Bin)
	want := []string{"read", "--no-newline", "--account", acct, ref}
	if len(calls) != 1 || !reflect.DeepEqual(calls[0].Args, want) {
		t.Fatalf("calls %+v", calls)
	}
	// The value is never on argv.
	testkit.AssertNoLeak(t, "call log", testkit.CallsRaw(t, r.Bin))
}

func TestReadFailureIsFixedText(t *testing.T) {
	canary := testkit.CanaryClientSecret
	r := fake(t, map[string]resp{ref: {Stderr: "[ERROR] boom " + canary + "\n", Exit: 1, Stdout: canary}})
	got, err := r.Read(context.Background(), acct, ref)
	if got != nil || exit.CodeOf(err) != exit.Local {
		t.Fatalf("got %q, %v", got, err)
	}
	if strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), canary[:8]) {
		t.Errorf("subprocess text surfaced: %q", err)
	}
	if !strings.Contains(err.Error(), "op read") {
		t.Errorf("message does not name the step: %q", err)
	}
}

func TestReadEmptyOutputFails(t *testing.T) {
	r := fake(t, map[string]resp{ref: {}})
	if _, err := r.Read(context.Background(), acct, ref); exit.CodeOf(err) != exit.Local {
		t.Fatalf("err %v", err)
	}
}

func TestReadOversizeFails(t *testing.T) {
	r := fake(t, map[string]resp{ref: {Stdout: strings.Repeat("x", maxValue+1)}})
	if _, err := r.Read(context.Background(), acct, ref); exit.CodeOf(err) != exit.Local {
		t.Fatalf("err %v", err)
	}
}

func TestReadMissingBinary(t *testing.T) {
	r := Reader{Bin: filepath.Join(t.TempDir(), "nope")}
	if _, err := r.Read(context.Background(), acct, ref); exit.CodeOf(err) != exit.Local {
		t.Fatalf("err %v", err)
	}
	if _, err := (Reader{Bin: "relative/op"}).Read(context.Background(), acct, ref); exit.CodeOf(err) != exit.Local {
		t.Fatalf("relative path: %v", err)
	}
}

func TestReadRefusesBadArguments(t *testing.T) {
	r := fake(t, map[string]resp{ref: {Stdout: "x"}})
	for _, tc := range []struct{ account, ref string }{
		{"-evil", ref},
		{"", ref},
		{"a b", ref},
		{acct, "--evil"},
		{acct, "http://x/y/z"},
		{acct, ""},
		{acct, "op://a/b"},
	} {
		if _, err := r.Read(context.Background(), tc.account, tc.ref); exit.CodeOf(err) != exit.Usage {
			t.Errorf("%q %q: %v", tc.account, tc.ref, err)
		}
	}
	if n := len(testkit.Calls(t, r.Bin)); n != 0 {
		t.Errorf("op ran %d times for refused arguments", n)
	}
}

// Check is Read's argument check on its own,
// so a caller can validate every reference before the first read.
func TestCheckWithoutReading(t *testing.T) {
	long := "op://vault/" + strings.Repeat("a", 520) + "/credential"
	if err := Check(acct, ref); err != nil {
		t.Errorf("valid reference refused: %v", err)
	}
	for _, tc := range []struct{ account, ref string }{
		{"-evil", ref},
		{strings.Repeat("a", 101), ref},
		{acct, long},
		{acct, "op://a/b"},
	} {
		if err := Check(tc.account, tc.ref); exit.CodeOf(err) != exit.Usage {
			t.Errorf("%q %q: %v", tc.account, tc.ref, err)
		}
	}
}

func TestReadTimeout(t *testing.T) {
	old := readTimeout
	readTimeout = 300 * time.Millisecond
	defer func() { readTimeout = old }()
	r := fake(t, map[string]resp{ref: {Stdout: "x", SleepMS: 5000}})
	start := time.Now()
	_, err := r.Read(context.Background(), acct, ref)
	if exit.CodeOf(err) != exit.Unavailable || time.Since(start) > 3*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

func TestDefaultBinaryIsFixedPath(t *testing.T) {
	exe, _ := os.Executable()
	_ = exe
	b := New().Bin
	if b != "/opt/homebrew/bin/op" && b != "/usr/local/bin/op" {
		t.Errorf("default binary %q", b)
	}
}
