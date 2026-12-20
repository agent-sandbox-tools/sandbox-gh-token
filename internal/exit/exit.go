// Package exit defines the tool's exit codes (SPEC 8.3), the error type that
// carries them, and helpers for composing safe diagnostics.
package exit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Code is a process exit code.
type Code int

const (
	Success      Code = 0
	Findings     Code = 1
	Usage        Code = 2
	State        Code = 3
	Locked       Code = 4
	Rejected     Code = 5
	Verify       Code = 6
	Unavailable  Code = 7
	GlobalSecret Code = 8
	Local        Code = 9
)

// Error is an error with an exit code. Msg is composed from fixed text only.
type Error struct {
	Code Code
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// New builds an *Error; callers must pass fixed text and non-secret values.
func New(c Code, format string, a ...any) *Error {
	return &Error{Code: c, Msg: fmt.Sprintf(format, a...)}
}

// CodeOf maps nil to 0, an *Error (possibly wrapped) to its code, anything else to Local.
func CodeOf(err error) Code {
	if err == nil {
		return Success
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return Local
}

var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b[\]P^_X][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[ -/]*[0-~]`)
	// C1 introducers rewritten to their 7-bit forms so one regexp handles both.
	c1      = strings.NewReplacer("\u009b", "\x1b[", "\u009d", "\x1b]", "\u0090", "\x1bP", "\u0098", "\x1bX", "\u009e", "\x1b^", "\u009f", "\x1b_", "\u009c", "\x1b\\")
	tokenRe = regexp.MustCompile(`(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]+`)
)

const maxSanitized = 500

// Sanitize is defense in depth: ANSI and control characters removed, one line,
// token shapes redacted, at most 500 bytes.
func Sanitize(s string) string {
	s = c1.Replace(s)
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
	s = tokenRe.ReplaceAllString(s, "[redacted]")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxSanitized {
		s = s[:maxSanitized]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// Fingerprint is the 8-hex display fingerprint (SHA-256) of a secret.
func Fingerprint(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])[:8]
}
