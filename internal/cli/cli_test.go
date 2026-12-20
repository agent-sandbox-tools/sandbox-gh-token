package cli

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
)

// run uses the production Env. Only arguments that fail before a command's
// body, and version, belong here; anything else stops at the home guard of
// TestMain (guard_test.go).
func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, IO{Stdout: &out, Stderr: &errb, StdoutIsTerminal: func() bool { return false }})
	return code, out.String(), errb.String()
}

func TestUnknownCommandIsUsage(t *testing.T) {
	code, out, errs := run("frobnicate", "--secret=ghp_abc123")
	if code != 2 || out != "" {
		t.Fatalf("code %d out %q", code, out)
	}
	if strings.Count(errs, "\n") != 1 || strings.Contains(errs, "ghp_") {
		t.Errorf("stderr %q", errs)
	}
	if c, _, _ := run(); c != 2 {
		t.Errorf("no args: %d", c)
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != 0 || !regexp.MustCompile(`^sandbox-gh-token \S+ \S+\n$`).MatchString(out) {
		t.Fatalf("code %d out %q", code, out)
	}
}

// TestFlagErrors runs only arguments that fail at parsing, before any
// command's body; every command's body is covered with the guarded
// production Env by TestProductionEnvNeverReachesTheHome.
func TestFlagErrors(t *testing.T) {
	const bad = "invalid flags or arguments"
	for _, args := range [][]string{
		{"ls", "--bogus=ghp_secretvalue"},
		{"ls", "extra"},
		{"version", "--bogus=ghp_secretvalue"},
		{"version", "extra"},
		{"register", "--stop"},
	} {
		code, out, errs := run(args...)
		if code != 2 || out != "" || strings.Contains(errs, "ghp_") || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, bad) {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	if c, _, errs := run("agent", "bogus"); c != 2 || !strings.Contains(errs, "expected start") {
		t.Errorf("agent %d %q", c, errs)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("boom") }

func TestVersionWriteFailureIsLocal(t *testing.T) {
	var errb bytes.Buffer
	code := Run(context.Background(), []string{"version"}, IO{Stdout: failWriter{}, Stderr: &errb})
	if code != 9 {
		t.Errorf("code %d", code)
	}
}
