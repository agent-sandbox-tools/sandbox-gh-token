//go:build darwin

package config

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// spySource wraps the native ACL source, records what each call returned and
// can replace one call's result by an error.
type spySource struct {
	aclSource
	failAt    string // "load", "first", "next" or "grant"
	err       error
	loadErr   error
	entryErrs []error
}

func (s *spySource) load(p string) error {
	if s.failAt == "load" {
		s.loadErr = s.err
	} else {
		s.loadErr = s.aclSource.load(p)
	}
	return s.loadErr
}

func (s *spySource) entry(first bool) error {
	var err error
	if (first && s.failAt == "first") || (!first && s.failAt == "next") {
		err = s.err
	} else {
		err = s.aclSource.entry(first)
	}
	s.entryErrs = append(s.entryErrs, err)
	return err
}

func (s *spySource) grant() (bool, bool, error) {
	if s.failAt == "grant" {
		return false, false, s.err
	}
	return s.aclSource.grant()
}

func spy(t *testing.T, failAt string, err error) *spySource {
	t.Helper()
	s := &spySource{aclSource: newACLSource(), failAt: failAt, err: err}
	old := newACLSource
	newACLSource = func() aclSource { return s }
	t.Cleanup(func() { newACLSource = old })
	return s
}

func chmodACL(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("/bin/chmod", args...).CombinedOutput(); err != nil {
		t.Fatalf("chmod %v: %v %s", args, err, out)
	}
}

func tempFile(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

// A file without an extended ACL: acl_get_link_np reports ENOENT on an
// existing path, which passes.
func TestACLNoExtendedACLPasses(t *testing.T) {
	f := tempFile(t)
	chmodACL(t, "-N", f)
	s := spy(t, "", nil)
	w, err := aclGrantsWrite(f)
	if w || err != nil {
		t.Fatalf("got %v, %v", w, err)
	}
	if !errors.Is(s.loadErr, syscall.ENOENT) || len(s.entryErrs) != 0 {
		t.Fatalf("load %v, entries %v", s.loadErr, s.entryErrs)
	}
}

// Each write-like right in an allow entry is refused, on a file and on a
// directory; read-like rights pass.
func TestACLAllowEntries(t *testing.T) {
	for _, c := range []struct {
		dir   bool
		right string
		write bool
	}{
		{false, "write", true}, {false, "append", true}, {false, "delete", true},
		{false, "writeattr", true}, {false, "writeextattr", true}, {false, "writesecurity", true}, {false, "chown", true},
		{true, "add_file", true}, {true, "add_subdirectory", true}, {true, "delete_child", true},
		{false, "read", false}, {false, "readattr", false}, {false, "readextattr", false}, {false, "readsecurity", false},
		{false, "execute", false}, {true, "list", false}, {true, "search", false},
	} {
		t.Run(c.right, func(t *testing.T) {
			p := tempFile(t)
			if c.dir {
				p = t.TempDir()
			}
			chmodACL(t, "+a", "everyone allow "+c.right, p)
			s := spy(t, "", nil)
			w, err := aclGrantsWrite(p)
			if err != nil || w != c.write {
				t.Fatalf("got %v, %v; want %v", w, err, c.write)
			}
			if !c.write && !errors.Is(s.entryErrs[len(s.entryErrs)-1], syscall.EINVAL) {
				t.Fatalf("iteration did not reach its end: %v", s.entryErrs)
			}
		})
	}
}

// An ACL entry inherited from the parent counts like a direct entry.
func TestACLInheritedWriteGrant(t *testing.T) {
	dir := t.TempDir()
	chmodACL(t, "+a", "everyone allow write,file_inherit", dir)
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/bin/ls", "-lde", f).Output()
	if err != nil || !strings.Contains(string(out), "inherited allow") {
		t.Fatalf("fixture has no inherited entry: %v\n%s", err, out)
	}
	if w, err := aclGrantsWrite(f); !w || err != nil {
		t.Fatalf("inherited allow-write entry: %v, %v", w, err)
	}
}

// A deny-only ACL passes, and only after the iterator ran through its final
// call: every entry read, then -1 with EINVAL, the end of the list on macOS.
func TestACLDenyOnlyIteratesToEnd(t *testing.T) {
	f := tempFile(t)
	chmodACL(t, "+a", "everyone deny write", f)
	chmodACL(t, "+a", "user:root deny delete", f)
	s := spy(t, "", nil)
	w, err := aclGrantsWrite(f)
	if w || err != nil {
		t.Fatalf("got %v, %v", w, err)
	}
	if s.loadErr != nil || len(s.entryErrs) != 3 || s.entryErrs[0] != nil || s.entryErrs[1] != nil || !errors.Is(s.entryErrs[2], syscall.EINVAL) {
		t.Fatalf("load %v, entries %v; want nil, [nil nil EINVAL]", s.loadErr, s.entryErrs)
	}
}

// Any other error of an ACL call fails: the path cannot pass S-6.
func TestACLInspectionErrorRefused(t *testing.T) {
	t.Run("missing path", func(t *testing.T) {
		s := spy(t, "", nil)
		if _, err := aclGrantsWrite(filepath.Join(t.TempDir(), "absent")); err == nil {
			t.Fatal("no error")
		}
		if !errors.Is(s.loadErr, syscall.ENOENT) {
			t.Fatalf("load %v", s.loadErr)
		}
	})
	t.Run("unsearchable directory", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "f")
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		s := spy(t, "", nil)
		if _, err := aclGrantsWrite(f); err == nil {
			t.Fatal("no error")
		}
		if !errors.Is(s.loadErr, syscall.EACCES) {
			t.Fatalf("load %v", s.loadErr)
		}
	})
	for _, c := range []struct {
		at  string
		err error
	}{
		{"load", syscall.EIO},
		{"first", syscall.ENOMEM},
		{"first", syscall.EINVAL}, // no first entry: not the end of a list
		{"next", syscall.ENOMEM},
		{"grant", syscall.EINVAL},
	} {
		t.Run(c.at+"/"+c.err.Error(), func(t *testing.T) {
			f := tempFile(t)
			chmodACL(t, "+a", "everyone deny write", f)
			spy(t, c.at, c.err)
			if w, err := aclGrantsWrite(f); err == nil {
				t.Fatalf("no error (write %v)", w)
			}
		})
	}
	t.Run("through CheckProtected", func(t *testing.T) {
		home, file := tree(t)
		spy(t, "load", syscall.EIO)
		err := CheckProtected(file, home)
		if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "cannot inspect ACL") {
			t.Fatalf("got %v", err)
		}
	})
}
