// Package opread reads one secret with `op read` (the 1Password CLI): the
// value passes through the child's stdout pipe into memory, the only
// authorized path for it (S-1). The reference and the account are not
// secrets; they are validated before they reach argv.
//
// Every message is fixed text. The child's stderr is discarded: no text of
// it reaches an error, a log or the terminal.
package opread

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
)

// readTimeout bounds one `op read` (a variable for tests). It leaves room for
// the person to approve the 1Password prompt.
var readTimeout = 60 * time.Second

// maxValue bounds a secret's size.
const maxValue = 64 << 10

var accountRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,99}$`)

// Reader runs the op binary at Bin.
type Reader struct{ Bin string }

// Fixed locations of op; no PATH lookup.
var fixedBins = []string{"/opt/homebrew/bin/op", "/usr/local/bin/op"}

// New returns the Reader for the fixed op path, or for the fake named by the
// "op" override of a -tags testhooks build.
func New() Reader {
	if v, ok := hooks.Override("op"); ok {
		return Reader{Bin: v}
	}
	for _, p := range fixedBins {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return Reader{Bin: p}
		}
	}
	return Reader{Bin: fixedBins[0]}
}

// Read is New().Read.
func Read(ctx context.Context, account, ref string) ([]byte, error) {
	return New().Read(ctx, account, ref)
}

func checkRef(ref string) bool {
	rest, ok := strings.CutPrefix(ref, "op://")
	if !ok || len(ref) > 512 || len(strings.Split(rest, "/")) < 3 {
		return false
	}
	for _, r := range ref {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return !strings.Contains(rest, "//") && !strings.HasPrefix(rest, "/") && !strings.HasSuffix(rest, "/")
}

// Check is Read's check of the account and the reference, without reading:
// a caller validates every reference with it before its first read (SPEC
// 9.1). Violations are exit 2.
func Check(account, ref string) error {
	if !accountRe.MatchString(account) {
		return exit.New(exit.Usage, "op read: the 1Password account is missing or malformed (secret_source.account)")
	}
	return CheckRef(ref)
}

// CheckRef is Check's check of the reference alone, for a caller that
// validates references it will not read now (SPEC 9.1). Violations are
// exit 2.
func CheckRef(ref string) error {
	if !checkRef(ref) {
		return exit.New(exit.Usage, "op read: the secret reference is malformed")
	}
	return nil
}

// limited keeps at most maxValue bytes and notes an overflow.
type limited struct {
	b        bytes.Buffer
	overflow bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > maxValue {
		l.overflow = true
		return len(p), nil
	}
	return l.b.Write(p)
}

// Read runs `op read --no-newline --account <account> <ref>` and returns its
// stdout. Failure of any kind is exit 9 with fixed text, a timeout exit 7.
func (r Reader) Read(ctx context.Context, account, ref string) ([]byte, error) {
	if err := Check(account, ref); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(r.Bin) {
		return nil, exit.New(exit.Local, "op read: the op binary path must be absolute")
	}
	c, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	cmd := exec.CommandContext(c, r.Bin, "read", "--no-newline", "--account", account, ref)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = nil
	var out limited
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	runErr := cmd.Run()
	if c.Err() != nil && ctx.Err() == nil {
		return nil, exit.New(exit.Unavailable, "op read: 1Password did not answer in time")
	}
	var ee *exec.ExitError
	switch {
	case runErr == nil && !out.overflow && out.b.Len() > 0:
		return append([]byte(nil), out.b.Bytes()...), nil
	case runErr == nil && out.overflow:
		return nil, exit.New(exit.Local, "op read: the value is larger than %d bytes", maxValue)
	case runErr == nil:
		return nil, exit.New(exit.Local, "op read: the value is empty")
	case errors.As(runErr, &ee):
		return nil, exit.New(exit.Local, "op read failed: check that 1Password is unlocked and that the account and the reference are right")
	}
	return nil, exit.New(exit.Local, "op read: op could not be run")
}
