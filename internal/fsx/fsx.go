// Package fsx holds the crash-safe file primitives (SPEC 6.4 "Durable
// writes", "Path components"): directories with an exact owner and mode, and
// atomic writes whose commit point is the directory fsync.
//
// Syncs use (*os.File).Sync, which on darwin issues fcntl(F_FULLFSYNC) and
// falls back to fsync(2) only where the file system does not support it
// (ENOTSUP, e.g. some network volumes). Plain fsync(2) on macOS may stop at
// the drive's cache; F_FULLFSYNC asks the drive to flush it too.
package fsx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// EnsureDir creates path (and missing parents) with mode, then requires that
// path is a directory, not a symlink, owned by the current user, with exactly
// mode. An existing directory is never changed: any mismatch is exit 9.
func EnsureDir(path string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), mode); err != nil {
		return exit.New(exit.Local, "cannot create a state directory")
	}
	if err := os.Mkdir(path, mode); err == nil {
		// Mkdir applies the umask; set the exact mode on what we just created.
		if err := os.Chmod(path, mode); err != nil {
			return exit.New(exit.Local, "cannot set the mode of a state directory")
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return exit.New(exit.Local, "cannot create a state directory")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return exit.New(exit.Local, "cannot inspect a state directory")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return exit.New(exit.Local, "a state directory is not a plain directory")
	}
	if int(st.Uid) != os.Getuid() {
		return exit.New(exit.Local, "a state directory is not owned by the current user")
	}
	if fi.Mode().Perm() != mode.Perm() || fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return exit.New(exit.Local, "a state directory has mode %04o, required %04o", uint32(fi.Mode().Perm()), uint32(mode.Perm()))
	}
	return nil
}

func plainName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsRune(n, '/') && !strings.ContainsRune(n, 0)
}

// AtomicWrite durably replaces dir/final with data: it writes dir/tmp (created
// exclusively, 0600, never through a symlink), syncs it, renames it to
// dir/final and syncs dir. The directory sync is the commit point; tag names
// the fault points before-rename:<tag>, after-rename:<tag>, after-commit:<tag>.
// final and tmp are plain names inside dir. On an error before the rename the
// temporary file is removed; a crash leaves it for reap (SPEC 6.4).
func AtomicWrite(dir, final, tmp string, data []byte, tag string) error {
	if !plainName(final) || !plainName(tmp) || final == tmp {
		return exit.New(exit.Local, "internal error: atomic write names must be plain file names")
	}
	tp := filepath.Join(dir, tmp)
	f, err := os.OpenFile(tp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return exit.New(exit.Local, "cannot create a temporary file in a state directory")
	}
	fail := func(msg string) error {
		f.Close()
		os.Remove(tp)
		return exit.New(exit.Local, "%s", msg)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail("cannot set the mode of a temporary file")
	}
	if _, err := f.Write(data); err != nil {
		return fail("cannot write a temporary file")
	}
	if err := f.Sync(); err != nil {
		return fail("cannot sync a temporary file")
	}
	if err := f.Close(); err != nil {
		os.Remove(tp)
		return exit.New(exit.Local, "cannot close a temporary file")
	}
	hooks.Fault("before-rename:" + tag)
	if err := os.Rename(tp, filepath.Join(dir, final)); err != nil {
		os.Remove(tp)
		return exit.New(exit.Local, "cannot rename a temporary file into place")
	}
	hooks.Fault("after-rename:" + tag)
	if err := SyncDir(dir); err != nil {
		return err
	}
	hooks.Fault("after-commit:" + tag)
	return nil
}

// SyncDir fsyncs a directory; any failure is exit 9.
func SyncDir(dir string) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return exit.New(exit.Local, "cannot open a state directory to sync it")
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return exit.New(exit.Local, "cannot sync a state directory")
	}
	return nil
}

// TempName is ".tmp.<domain>.<sandbox>.<16 hex>"; both names must be valid
// (neither grammar allows a dot, so the fields are unambiguous).
func TempName(domain, sandbox string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed")
	}
	return ".tmp." + domain + "." + sandbox + "." + hex.EncodeToString(b[:])
}

var nonceRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ParseTempName parses a TempName; anything else (other shapes, invalid
// domain or sandbox names) is reported as not ok.
func ParseTempName(n string) (domain, sandbox string, ok bool) {
	p := strings.Split(n, ".")
	if len(p) != 5 || p[0] != "" || p[1] != "tmp" || !nonceRe.MatchString(p[4]) {
		return "", "", false
	}
	if names.Domain(p[2]) != nil || names.Sandbox(p[3]) != nil {
		return "", "", false
	}
	return p[2], p[3], true
}
