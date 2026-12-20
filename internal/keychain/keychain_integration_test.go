//go:build darwin && keychain

// Integration tests against real keychain files. Safety (binding): only
// throwaway keychain files created in t.TempDir() with a random password that
// is never printed; the user's keychain search list is snapshotted before each
// test and restored exactly afterwards; the throwaway file is deleted.
package keychain

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

const watchdog = 5 * time.Second

// searchList reads the user search list with the production parser, which
// refuses any stderr output (security reports an entry it cannot resolve
// there and leaves it out of stdout) or another line shape. A list that is
// not clean is never used to write the list back.
func searchList(t *testing.T) []string {
	t.Helper()
	l, err := userSearchList()
	if err != nil {
		t.Fatalf("the user keychain search list cannot be read cleanly: %v", err)
	}
	return l
}

// guardSearchList snapshots the user search list before the test changes
// anything (a snapshot that is not clean fails the test right here) and
// restores it in cleanup, also on failure: the restore is attempted before
// anything is reported, and the result is read back and compared.
func guardSearchList(t *testing.T) {
	t.Helper()
	before := searchList(t)
	t.Cleanup(func() {
		if err := restoreSearchList(before, userSearchList, writeSearchList); err != nil {
			t.Errorf("restoring the keychain search list: %v", err)
		}
	})
}

func randomPassword(t *testing.T) []byte {
	t.Helper()
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return []byte(hex.EncodeToString(b[:]))
}

// throwaway creates a keychain file in t.TempDir() and deletes it in cleanup.
func throwaway(t *testing.T) (File, []byte) {
	t.Helper()
	guardSearchList(t)
	f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
	pw := randomPassword(t)
	t.Cleanup(func() {
		exec.Command("/usr/bin/security", "delete-keychain", f.Path).Run()
		os.Remove(f.Path)
	})
	if err := within(t, func() error { return f.Create(pw) }); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return f, pw
}

// within runs fn and fails the test if it blocks longer than the watchdog (a
// dialog would block).
func within(t *testing.T, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(watchdog):
		// The worker may still run (it cannot be cancelled). This cleanup is
		// registered after the test's guardSearchList, so it runs before the
		// search list is restored and gives the worker one more watchdog to
		// finish; a worker still blocked then is reported, not waited for.
		t.Cleanup(func() {
			select {
			case <-done:
			case <-time.After(watchdog):
				t.Errorf("a keychain call is still running after its test failed; the search list restore may race it")
			}
		})
		t.Fatalf("keychain call blocked for %v (a dialog?)", watchdog)
		return nil
	}
}

func status(t *testing.T, f File) kv.Status {
	t.Helper()
	var st kv.Status
	err := within(t, func() (err error) { st, err = f.Status(); return })
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return st
}

func roundTrip(t *testing.T, f File) {
	t.Helper()
	val := []byte("CANARY-" + hex.EncodeToString(randomPassword(t)[:8]))
	if err := within(t, func() error { return f.Put("sgt-test", "b/1", val) }); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := within(t, func() error { return f.Put("sgt-test", "b/2", []byte("two")) }); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := within(t, func() error { return f.Put("sgt-other", "b/3", []byte("three")) }); err != nil {
		t.Fatalf("Put: %v", err)
	}
	var got []byte
	var ok bool
	if err := within(t, func() (err error) { got, ok, err = f.Get("sgt-test", "b/1"); return }); err != nil || !ok || !bytes.Equal(got, val) {
		t.Fatalf("Get after Put: ok=%v err=%v equal=%v", ok, err, bytes.Equal(got, val))
	}
	val2 := []byte("replaced")
	if err := within(t, func() error { return f.Put("sgt-test", "b/1", val2) }); err != nil {
		t.Fatalf("Put (replace): %v", err)
	}
	if err := within(t, func() (err error) { got, ok, err = f.Get("sgt-test", "b/1"); return }); err != nil || !ok || !bytes.Equal(got, val2) {
		t.Fatalf("Get after replace: ok=%v err=%v", ok, err)
	}
	var acc []string
	if err := within(t, func() (err error) { acc, err = f.Accounts("sgt-test"); return }); err != nil || !reflect.DeepEqual(acc, []string{"b/1", "b/2"}) {
		t.Fatalf("Accounts = %v %v", acc, err)
	}
	if err := within(t, func() (err error) { acc, err = f.Accounts("sgt-none"); return }); err != nil || len(acc) != 0 {
		t.Fatalf("Accounts (none) = %v %v", acc, err)
	}
	if err := within(t, func() (err error) { _, ok, err = f.Get("sgt-test", "b/9"); return }); err != nil || ok {
		t.Fatalf("Get absent: ok=%v err=%v", ok, err)
	}
	for _, a := range []string{"b/1", "b/2"} {
		if err := within(t, func() error { return f.Delete("sgt-test", a) }); err != nil {
			t.Fatalf("Delete: %v", err)
		}
	}
	if err := within(t, func() error { return f.Delete("sgt-test", "b/1") }); err != nil {
		t.Fatalf("Delete absent: %v", err)
	}
	if err := within(t, func() (err error) { acc, err = f.Accounts("sgt-test"); return }); err != nil || len(acc) != 0 {
		t.Fatalf("Accounts after delete = %v %v", acc, err)
	}
	if err := within(t, func() error { return f.Delete("sgt-other", "b/3") }); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestKeychainLifecycle(t *testing.T) {
	f, pw := throwaway(t)
	if st := status(t, f); st != kv.Unlocked {
		t.Fatalf("after Create: %v", st)
	}
	// Put the file into the user search list (as `security create-keychain`
	// does), so Configure has something to remove; guardSearchList restores
	// the list.
	args := append([]string{"list-keychains", "-d", "user", "-s"}, searchList(t)...)
	if err := exec.Command("/usr/bin/security", append(args, f.Path)...).Run(); err != nil {
		t.Fatalf("adding the throwaway to the search list: %v", err)
	}
	var in bool
	if err := within(t, func() (err error) { in, err = f.InSearchList(); return }); err != nil || !in {
		t.Fatalf("InSearchList before Configure = %v %v, want true", in, err)
	}
	if err := within(t, f.Configure); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if err := within(t, func() (err error) { in, err = f.InSearchList(); return }); err != nil || in {
		t.Fatalf("InSearchList = %v %v", in, err)
	}
	for _, p := range searchList(t) {
		if samePath(p, f.Path) {
			t.Fatal("keychain file in the user search list")
		}
	}
	info, err := exec.Command("/usr/bin/security", "show-keychain-info", f.Path).CombinedOutput()
	if err != nil {
		t.Fatalf("show-keychain-info: %v", err)
	}
	if !strings.Contains(string(info), "no-timeout") || strings.Contains(string(info), "lock-on-sleep") {
		t.Errorf("settings: %q", info)
	}
	roundTrip(t, f)

	if err := within(t, func() error { return f.Put("sgt-test", "kept", []byte("kept")) }); err != nil {
		t.Fatal(err)
	}
	if err := within(t, f.Lock); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if st := status(t, f); st != kv.Locked {
		t.Fatalf("after Lock: %v", st)
	}
	timed := func(name string, fn func() error) {
		start := time.Now()
		err := within(t, fn)
		if exit.CodeOf(err) != exit.Locked {
			t.Errorf("%s on a locked file: %v (code %d), want exit 4", name, err, exit.CodeOf(err))
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
	timed("Get", func() error { _, _, err := f.Get("sgt-test", "kept"); return err })
	timed("Put", func() error { return f.Put("sgt-test", "new", []byte("x")) })
	timed("Delete", func() error { return f.Delete("sgt-test", "kept") })
	timed("Accounts", func() error { _, err := f.Accounts("sgt-test"); return err })

	wrong := randomPassword(t)
	if err := within(t, func() error { return f.Unlock(wrong) }); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Unlock with a wrong password: %v", err)
	}
	if st := status(t, f); st != kv.Locked {
		t.Fatalf("after a failed unlock: %v", st)
	}
	if err := within(t, func() error { return f.Unlock(pw) }); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if st := status(t, f); st != kv.Unlocked {
		t.Fatalf("after Unlock: %v", st)
	}
	var got []byte
	if err := within(t, func() (err error) { got, _, err = f.Get("sgt-test", "kept"); return }); err != nil || string(got) != "kept" {
		t.Fatalf("item after unlock: %v", err)
	}
	if err := within(t, func() error { return f.Delete("sgt-test", "kept") }); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, f)
}

func TestKeychainMissingAndBadPath(t *testing.T) {
	f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
	if st := status(t, f); st != kv.Missing {
		t.Errorf("Status = %v, want Missing", st)
	}
	if err := within(t, func() error { _, _, err := f.Get("s", "a"); return err }); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Get on a missing file: %v", err)
	}
	if err := within(t, func() error { return f.Put("s", "a", []byte("x")) }); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Put on a missing file: %v", err)
	}
	// Missing is decided by the path check, not by the framework's code (on
	// macOS 27.3 an absent file's lock state, unlock and lock answer OSStatus
	// 100003): every operation that needs the file is exit 4.
	for name, op := range map[string]func() error{
		"Delete":    func() error { return f.Delete("s", "a") },
		"Accounts":  func() error { _, err := f.Accounts("s"); return err },
		"Unlock":    func() error { return f.Unlock([]byte("disposable")) },
		"Lock":      f.Lock,
		"Configure": f.Configure,
	} {
		if err := within(t, op); exit.CodeOf(err) != exit.Locked || msgOfErr(err) != "the keychain file is missing; run setup" {
			t.Errorf("%s on a missing file: %v (code %d), want exit 4 missing", name, err, exit.CodeOf(err))
		}
	}
	if _, err := os.Stat(f.Path); err == nil {
		t.Error("Put created a keychain file")
	}
	for _, p := range []string{"login.keychain-db", "sandbox-gh-token-test.keychain-db", "/tmp/login.keychain-db", "/tmp/x/sandbox-gh-token-Test.keychain-db", "/tmp/x/sandbox-gh-token-owner.keychain-db", "/tmp/x/../sandbox-gh-token-a.keychain-db", ""} {
		if _, err := (File{Path: p}).Status(); exit.CodeOf(err) != exit.Local {
			t.Errorf("path %q accepted: %v", p, err)
		}
	}
}

func buildHelper(t *testing.T, pkg string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("building %s: %v", pkg, err)
	}
	return out
}

// runHelper runs a helper binary with the value on stdin and returns its exit code.
func runHelper(t *testing.T, bin string, value []byte, args ...string) int {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Stdin = bytes.NewReader(value)
	var code int
	within(t, func() error {
		err := cmd.Run()
		code = cmd.ProcessState.ExitCode()
		return err
	})
	return code
}

// An item written by this test binary is read by a separately built binary
// without a prompt (any-application access list). The control: an item
// written by another binary with the default access list (creator only) is
// refused to this binary without a prompt (exit 9, not 4: the file is
// unlocked), so the positive case depends on the access list.
func TestKeychainItemsReadableByAnotherBinary(t *testing.T) {
	f, _ := throwaway(t)
	if err := within(t, f.Configure); err != nil {
		t.Fatal(err)
	}
	val := []byte("CANARY-" + hex.EncodeToString(randomPassword(t)[:8]))
	if err := within(t, func() error { return f.Put("sgt-test", "shared", val) }); err != nil {
		t.Fatal(err)
	}
	reader := buildHelper(t, "./testdata/kcread")
	if code := runHelper(t, reader, val, f.Path, "sgt-test", "shared"); code != 0 {
		t.Fatalf("another binary could not read the item: exit %d", code)
	}
	if code := runHelper(t, reader, []byte("different"), f.Path, "sgt-test", "shared"); code != 1 {
		t.Fatalf("reader compare is not effective: exit %d", code)
	}

	writer := buildHelper(t, "./testdata/kcwritedefault")
	if code := runHelper(t, writer, val, f.Path, "sgt-test", "creator-only"); code != 0 {
		t.Fatalf("control writer: exit %d", code)
	}
	err := within(t, func() error { _, _, err := f.Get("sgt-test", "creator-only"); return err })
	if exit.CodeOf(err) != exit.Local {
		t.Fatalf("control: reading a creator-only item from another binary: %v (code %d), want exit 9", err, exit.CodeOf(err))
	}
	// SPEC S-1 exception: two refusals with two unlocked
	// rechecks end with exactly this message.
	if m := msgOfErr(err); m != "item access refused, cause could not be determined" {
		t.Errorf("control: message %q", m)
	}
}

// A symlink at the domain path is refused (exit 9) before any Security
// framework call, so nothing reaches its target: the target keychain (here a
// throwaway, in reality possibly the login keychain) keeps its lock state and
// items, and the user search list is unchanged, Configure included. A
// dangling symlink and a directory at the path are refused the same way
// (SPEC 9.2: the domain's keychain *file*).
func TestKeychainSymlinkRefused(t *testing.T) {
	target, pw := throwaway(t)
	if err := within(t, func() error { return target.Put("sgt-test", "kept", []byte("value")) }); err != nil {
		t.Fatal(err)
	}
	// The target in the search list, so a Configure that followed the link
	// would remove it; guardSearchList restores the list.
	args := append([]string{"list-keychains", "-d", "user", "-s"}, searchList(t)...)
	if err := exec.Command("/usr/bin/security", append(args, target.Path)...).Run(); err != nil {
		t.Fatalf("adding the throwaway to the search list: %v", err)
	}
	before := searchList(t)
	inList := false
	for _, p := range before {
		inList = inList || samePath(p, target.Path)
	}
	if !inList {
		t.Fatalf("the target is not in the search list before the refused operations")
	}

	dir := t.TempDir()
	link := File{Path: filepath.Join(dir, "sandbox-gh-token-link.keychain-db")}
	if err := os.Symlink(target.Path, link.Path); err != nil {
		t.Fatal(err)
	}
	dangling := File{Path: filepath.Join(dir, "sandbox-gh-token-dangling.keychain-db")}
	if err := os.Symlink(filepath.Join(dir, "absent.keychain-db"), dangling.Path); err != nil {
		t.Fatal(err)
	}
	directory := File{Path: filepath.Join(dir, "sandbox-gh-token-dir.keychain-db")}
	if err := os.Mkdir(directory.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []File{link, dangling, directory} {
		ops := []struct {
			name string
			op   func() error
		}{
			{"Status", func() error { _, err := f.Status(); return err }},
			{"Get", func() error { _, _, err := f.Get("sgt-test", "kept"); return err }},
			{"Put", func() error { return f.Put("sgt-test", "new", []byte("x")) }},
			{"Delete", func() error { return f.Delete("sgt-test", "kept") }},
			{"Accounts", func() error { _, err := f.Accounts("sgt-test"); return err }},
			{"Configure", f.Configure},
			{"InSearchList", func() error { _, err := f.InSearchList(); return err }},
			{"Unlock", func() error { return f.Unlock(pw) }},
			{"Create", func() error { return f.Create(randomPassword(t)) }},
			{"Lock", f.Lock},
		}
		for _, o := range ops {
			err := within(t, o.op)
			if exit.CodeOf(err) != exit.Local || msgOfErr(err) != msgNotRegular {
				t.Errorf("%s via %s: %v (code %d), want exit 9 %q", o.name, filepath.Base(f.Path), err, exit.CodeOf(err), msgNotRegular)
			}
		}
	}
	if st := status(t, target); st != kv.Unlocked {
		t.Errorf("the target is %v after the refused operations, want unlocked", st)
	}
	var got []byte
	var ok bool
	if err := within(t, func() (err error) { got, ok, err = target.Get("sgt-test", "kept"); return }); err != nil || !ok || string(got) != "value" {
		t.Errorf("the target's item after the refused operations: ok=%v err=%v", ok, err)
	}
	var acc []string
	if err := within(t, func() (err error) { acc, err = target.Accounts("sgt-test"); return }); err != nil || !reflect.DeepEqual(acc, []string{"kept"}) {
		t.Errorf("the target's items after the refused operations: %v %v", acc, err)
	}
	if after := searchList(t); !reflect.DeepEqual(after, before) {
		t.Errorf("the user search list changed: %d entries, want %d", len(after), len(before))
	}
}

// TestKeychainHardLinkRefused is SPEC 9.2: a
// throwaway keychain file with a second hard link is refused by every
// operation, through either name, without touching it; once the second
// link is gone it works again.
func TestKeychainHardLinkRefused(t *testing.T) {
	target, pw := throwaway(t)
	if err := within(t, func() error { return target.Put("sgt-test", "kept", []byte("value")) }); err != nil {
		t.Fatal(err)
	}
	link := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-hardlink.keychain-db")}
	if err := os.Link(target.Path, link.Path); err != nil {
		t.Fatal(err)
	}
	for _, f := range []File{link, target} {
		ops := []struct {
			name string
			op   func() error
		}{
			{"Status", func() error { _, err := f.Status(); return err }},
			{"Get", func() error { _, _, err := f.Get("sgt-test", "kept"); return err }},
			{"Put", func() error { return f.Put("sgt-test", "new", []byte("x")) }},
			{"Delete", func() error { return f.Delete("sgt-test", "kept") }},
			{"Accounts", func() error { _, err := f.Accounts("sgt-test"); return err }},
			{"Configure", f.Configure},
			{"InSearchList", func() error { _, err := f.InSearchList(); return err }},
			{"Unlock", func() error { return f.Unlock(pw) }},
			{"Create", func() error { return f.Create(randomPassword(t)) }},
			{"Lock", f.Lock},
		}
		for _, o := range ops {
			err := within(t, o.op)
			if exit.CodeOf(err) != exit.Local || msgOfErr(err) != msgHardLink {
				t.Errorf("%s via %s: %v (code %d), want exit 9 %q", o.name, filepath.Base(f.Path), err, exit.CodeOf(err), msgHardLink)
			}
		}
	}
	if err := os.Remove(link.Path); err != nil {
		t.Fatal(err)
	}
	if st := status(t, target); st != kv.Unlocked {
		t.Errorf("the target is %v after the refused operations, want unlocked", st)
	}
	var acc []string
	if err := within(t, func() (err error) { acc, err = target.Accounts("sgt-test"); return }); err != nil || !reflect.DeepEqual(acc, []string{"kept"}) {
		t.Errorf("the target's items after the refused operations: %v %v", acc, err)
	}
}

// measureRefusal returns the OSStatus of each item call made directly (no
// status check before or after it), user interaction disabled, on a fresh
// throwaway file holding one item: written by this binary (any-application
// access) or by another binary with the default access (creator only), the
// file locked or unlocked. "enumerate-count" is the number of accounts the
// enumeration returned.
func measureRefusal(t *testing.T, locked, creatorOnly bool) map[string]int {
	t.Helper()
	f, _ := throwaway(t)
	if err := within(t, f.Configure); err != nil {
		t.Fatal(err)
	}
	if creatorOnly {
		writer := buildHelper(t, "./testdata/kcwritedefault")
		if code := runHelper(t, writer, []byte("value"), f.Path, "sgt-test", "item"); code != 0 {
			t.Fatalf("writer: exit %d", code)
		}
	} else if err := within(t, func() error { return f.Put("sgt-test", "item", []byte("value")) }); err != nil {
		t.Fatal(err)
	}
	if locked {
		if err := within(t, f.Lock); err != nil {
			t.Fatal(err)
		}
	}
	want := kv.Unlocked
	if locked {
		want = kv.Locked
	}
	if st := status(t, f); st != want {
		t.Fatalf("state before the measurement: %v, want %v", st, want)
	}
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	// The keychain reference is opened and released inside the closure that
	// uses it: if the watchdog fires, the worker still owns it.
	m := map[string]int{}
	openRC := 0
	within(t, func() error {
		kc, rc := cOpen(f.Path)
		if rc != 0 {
			openRC = rc
			return nil
		}
		defer cRelease(kc)
		_, m["read"] = cGet(kc, "sgt-test", "item")
		var accs []string
		accs, m["enumerate"] = cAccounts(kc, "sgt-test")
		m["enumerate-count"] = len(accs)
		m["write"] = cPut(kc, "sgt-test", "item", []byte("changed"))
		m["write-new"] = cPut(kc, "sgt-test", "item-new", []byte("new"))
		m["delete"] = cDelete(kc, "sgt-test", "item")
		return nil
	})
	if openRC != 0 {
		t.Fatalf("open: %d", openRC)
	}
	if st := status(t, f); st != want {
		t.Fatalf("state after the measurement: %v, want %v", st, want)
	}
	return m
}

// Step 0 of the exit-4 classification: the OSStatus of an item
// call (a) on a locked file and (b) on an unlocked file with a creator-only
// item of another binary, user interaction disabled; (c) is a locked file
// with a creator-only item. Observed on macOS 27.2.1 (2026-11-21): a refused
// read or delete is errSecAuthFailed in (a), (b) and (c) alike, so the status
// does not tell the lock from the access list; a write is refused only by the
// lock (the access list admits modifying a creator-only item); enumeration
// succeeds while locked (attributes only). The test fails if that changes.
func TestKeychainRefusalStatuses(t *testing.T) {
	cases := []struct {
		name                string
		locked, creatorOnly bool
		want                map[string]int
	}{
		{"a locked", true, false, map[string]int{"read": errSecAuthFailed, "enumerate": 0, "enumerate-count": 1, "write": errSecAuthFailed, "write-new": errSecAuthFailed, "delete": errSecAuthFailed}},
		{"b unlocked, creator-only", false, true, map[string]int{"read": errSecAuthFailed, "enumerate": 0, "enumerate-count": 1, "write": 0, "write-new": 0, "delete": errSecAuthFailed}},
		{"c locked, creator-only", true, true, map[string]int{"read": errSecAuthFailed, "enumerate": 0, "enumerate-count": 1, "write": errSecAuthFailed, "write-new": errSecAuthFailed, "delete": errSecAuthFailed}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := measureRefusal(t, c.locked, c.creatorOnly)
			for _, op := range []string{"read", "enumerate", "enumerate-count", "write", "write-new", "delete"} {
				t.Logf("%-25s %-16s %d", c.name, op, got[op])
				if got[op] != c.want[op] {
					t.Errorf("%s: %d, want %d", op, got[op], c.want[op])
				}
			}
		})
	}
}

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	return ra == rb
}
