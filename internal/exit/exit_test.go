package exit

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	for _, tok := range []string{"ghu_abc123XYZ", "ghs_abc123XYZ", "gho_abc123XYZ", "ghp_abc123XYZ", "ghr_abc123XYZ", "github_pat_11AAA_bbbCCC"} {
		got := Sanitize("failed with " + tok + " here")
		if strings.Contains(got, tok) || !strings.Contains(got, "[redacted]") {
			t.Errorf("token %q not redacted: %q", tok[:4], got)
		}
	}
	if got := Sanitize("\x1b[31merr\x1b[0m\nline2\r"); got != "err line2" {
		t.Errorf("got %q", got)
	}
	for in, want := range map[string]string{
		"a\x1b[>0cb":               "ab",
		"a\x1b[?25lb":              "ab",
		"a\x1b]0;title\x07b":       "ab",
		"a\x1b]8;;http://x\x1b\\b": "ab",
		"a\x1bP1;2|text\x1b\\b":    "ab",
		"a\u009b31mb":              "ab",
		"a\u009d0;t\u009cb":        "ab",
		"a\x1bcb":                  "ab",
	} {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	long := Sanitize(strings.Repeat("é", 1000))
	if len(long) > 500 {
		t.Errorf("len %d", len(long))
	}
}

func TestCodeOf(t *testing.T) {
	if CodeOf(nil) != 0 {
		t.Error("nil")
	}
	if CodeOf(New(State, "x")) != 3 {
		t.Error("state")
	}
	if CodeOf(errors.New("x")) != 9 {
		t.Error("plain")
	}
	if CodeOf(fmt.Errorf("wrap: %w", New(Locked, "x"))) != 4 {
		t.Error("wrapped")
	}
}

func TestFingerprint(t *testing.T) {
	if got := Fingerprint("abc"); got != "ba7816bf" {
		t.Errorf("got %s", got)
	}
}
