//go:build darwin

package keychain

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

// Without a terminal, `security` would read an empty password from stdin
// (getpass falls back): the typed-password paths refuse before running it.
func TestTypedPasswordNeedsTerminal(t *testing.T) {
	old := ttyPath
	ttyPath = filepath.Join(t.TempDir(), "no-tty")
	t.Cleanup(func() { ttyPath = old })
	f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
	if err := f.Create(nil); exit.CodeOf(err) != exit.Usage {
		t.Errorf("Create(nil) without a terminal: %v (code %d), want exit 2", err, exit.CodeOf(err))
	}
	if _, err := os.Stat(f.Path); err == nil {
		t.Error("a keychain file was created")
	}
}

// `security list-keychains` reports an entry it cannot resolve on stderr and
// omits it from stdout: such a list is never used (it would be written back
// without that entry).
func TestParseSearchList(t *testing.T) {
	ok := []byte("    \"/Users/x/Library/Keychains/login.keychain-db\"\n    \"/Library/Keychains/System.keychain\"\n")
	l, err := parseSearchList(ok, nil)
	if err != nil || len(l) != 2 || l[1] != "/Library/Keychains/System.keychain" {
		t.Fatalf("parse = %v %v", l, err)
	}
	if _, err := parseSearchList(ok, []byte("security: SecKeychainGetPath: something\n")); exit.CodeOf(err) != exit.Local {
		t.Errorf("stderr output accepted: %v", err)
	}
	for _, bad := range []string{"/no/quotes\n", "\"unterminated\n", "\"\n"} {
		if _, err := parseSearchList([]byte(bad), nil); exit.CodeOf(err) != exit.Local {
			t.Errorf("%q accepted", bad)
		}
	}
	if l, err := parseSearchList(nil, nil); err != nil || len(l) != 0 {
		t.Errorf("empty list: %v %v", l, err)
	}
}

// The default keychain the framework could fall back to must be the
// root-owned System keychain (or none), whatever its lock state: the framework
// reports "unlocked" and "writable" together for any unlocked keychain, so the
// status bits say nothing about whether this user can write the file.
func TestFallbackDecision(t *testing.T) {
	root := fileFacts{exists: true, regular: true, uid: 0, perm: 0o644}
	ok := func(name, p string, status uint32, f fileFacts) {
		if err := fallbackDecision(p, status, f); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	refused := func(name, p string, status uint32, f fileFacts) {
		if err := fallbackDecision(p, status, f); exit.CodeOf(err) != exit.Local {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	ok("no default", "", statusUnlocked|statusWritable, fileFacts{})
	ok("locked System keychain", systemKeychain, 0, root)
	ok("unlocked System keychain, root-owned 0644", systemKeychain, statusUnlocked|statusWritable, root)
	refused("not root-owned", systemKeychain, 0, fileFacts{exists: true, regular: true, uid: 501, perm: 0o644})
	refused("group-writable", systemKeychain, 0, fileFacts{exists: true, regular: true, uid: 0, perm: 0o664})
	refused("other-writable", systemKeychain, 0, fileFacts{exists: true, regular: true, uid: 0, perm: 0o646})
	refused("not a regular file", systemKeychain, 0, fileFacts{exists: true, uid: 0, perm: 0o644})
	refused("missing", systemKeychain, 0, fileFacts{})
	refused("another path", "/Users/x/Library/Keychains/login.keychain-db", 0, root)
}

// The search-list comparison never follows a symlink at the domain path
// (only its parent directory is resolved, as t.TempDir() is under the /var
// symlink): a link at the domain path does not match its target's entry.
func TestIsDoesNotResolveDomainPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sandbox-gh-token-target.keychain-db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sandbox-gh-token-link.keychain-db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if (File{Path: link}).is(target) {
		t.Error("a symlink at the domain path matches its target's search-list entry")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{target, filepath.Join(resolved, filepath.Base(target)), link} {
		if !(File{Path: target}).is(p) {
			t.Errorf("the file does not match the entry %s", p)
		}
	}
}

// On this host the real check passes for the real default.
func TestCheckFallbackDefaultHere(t *testing.T) {
	if err := checkFallbackDefault(systemKeychain, statusUnlocked|statusWritable); err != nil {
		t.Errorf("System keychain refused: %v", err)
	}
	own := filepath.Join(t.TempDir(), "x.keychain-db")
	os.WriteFile(own, nil, 0o600)
	if err := checkFallbackDefault(own, 0); exit.CodeOf(err) != exit.Local {
		t.Errorf("own file accepted: %v", err)
	}
}

// guardedPaths are otherwise valid domain keychain paths containing the
// substring /Library/Keychains (SPEC 9.2), as a whole component and as
// the prefix of one. Nothing is created at them.
func guardedPaths(t *testing.T) []File {
	t.Helper()
	tmp := t.TempDir()
	return []File{
		{Path: filepath.Join(tmp, "Library", "Keychains", "sandbox-gh-token-test.keychain-db")},
		{Path: filepath.Join(tmp, "Library", "Keychains-backup", "sandbox-gh-token-test.keychain-db")},
	}
}

// The guard: a domain keychain path containing /Library/Keychains
// is refused with exit 9 and the guard's own message by every operation that
// can run without a terminal; the production path is accepted. Create is
// covered by TestKeychainsPathGuardBeforeSecurity (-tags testhooks), where a
// missing guard cannot create a file. Nothing exists at these paths, so
// without the guard Status would report Missing and the others exit 4.
func TestKeychainsPathGuard(t *testing.T) {
	for _, f := range guardedPaths(t) {
		pw := []byte("disposable")
		ops := []struct {
			name string
			op   func() error
		}{
			{"Status", func() error { _, err := f.Status(); return err }},
			{"Get", func() error { _, _, err := f.Get("sgt-test", "a"); return err }},
			{"Put", func() error { return f.Put("sgt-test", "a", []byte("x")) }},
			{"Delete", func() error { return f.Delete("sgt-test", "a") }},
			{"Accounts", func() error { _, err := f.Accounts("sgt-test"); return err }},
			{"Configure", f.Configure},
			{"InSearchList", func() error { _, err := f.InSearchList(); return err }},
			{"Unlock", func() error { return f.Unlock(pw) }},
			{"Lock", f.Lock},
		}
		for _, o := range ops {
			err := o.op()
			if exit.CodeOf(err) != exit.Local || msgOfErr(err) != msgKeychainsPath {
				t.Errorf("%s at %s: %v (code %d), want exit 9 %q", o.name, f.Path, err, exit.CodeOf(err), msgKeychainsPath)
			}
		}
		if _, err := os.Lstat(f.Path); err == nil {
			t.Errorf("a file appeared at %s", f.Path)
		}
	}
	accepted := File{Path: config.MacPaths(t.TempDir(), "test").Keychain}
	if st, err := accepted.Status(); err != nil || st != kv.Missing {
		t.Errorf("the production path: Status = %v, %v; want Missing, nil", st, err)
	}
}

// TestHardLinkRefusedBeforeSecurity is SPEC 9.2: a
// file at the domain path with more than one hard link is refused like a
// symlink, by the path check that runs before any Security framework call.
// Plain files only: nothing here is a keychain.
func TestHardLinkRefusedBeforeSecurity(t *testing.T) {
	dir := t.TempDir()
	f := File{Path: filepath.Join(dir, "sandbox-gh-token-test.keychain-db")}
	if err := os.WriteFile(f.Path, []byte("not a keychain"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Link(f.Path, other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.check(); exit.CodeOf(err) != exit.Local || msgOfErr(err) != msgHardLink {
		t.Errorf("two links: %v (code %d), want exit 9 %q", err, exit.CodeOf(err), msgHardLink)
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.check(); err != nil && msgOfErr(err) == msgHardLink {
		t.Errorf("one link refused as a hard link: %v", err)
	}
}

// msgOfErr is the fixed text of an *exit.Error, or "" for any other error.
func msgOfErr(err error) string {
	var e *exit.Error
	if errors.As(err, &e) {
		return e.Msg
	}
	return ""
}

// An OSStatus in Apple's POSIX range carries the errno's text (macOS 27.3
// answers an absent keychain file with 100003, ESRCH); other codes are the
// number alone.
func TestOSStatusText(t *testing.T) {
	for rc, want := range map[int]string{
		100003:               "OSStatus 100003: no such process",
		100002:               "OSStatus 100002: no such file or directory",
		errSecErrnoBase:      "OSStatus 100000",
		errSecErrnoLimit + 1: "OSStatus 100256",
		errSecNoSuchKeychain: "OSStatus -25294",
		0:                    "OSStatus 0",
	} {
		if got := osStatus(rc); got != want {
			t.Errorf("osStatus(%d) = %q, want %q", rc, got, want)
		}
	}
	err := osErr("read the lock state of the keychain file", 100003)
	if want := "keychain: cannot read the lock state of the keychain file (OSStatus 100003: no such process)"; msgOfErr(err) != want || exit.CodeOf(err) != exit.Local {
		t.Errorf("osErr = %q (code %d), want exit 9 %q", msgOfErr(err), exit.CodeOf(err), want)
	}
}
