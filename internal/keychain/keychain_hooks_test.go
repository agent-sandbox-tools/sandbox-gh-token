//go:build darwin && testhooks

package keychain

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// hooksFile is <test executable>.testhooks.json, removed in cleanup.
func hooksFile(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	f := exe + ".testhooks.json"
	os.Remove(f)
	t.Cleanup(func() { os.Remove(f) })
	return f
}

// If disabling user interaction reports an error (forced by a hook), every
// operation is exit 9 and touches no keychain file.
func TestKeychainInteractionDisableFails(t *testing.T) {
	hf := hooksFile(t)
	if err := os.WriteFile(hf, []byte(`{"overrides":{"keychain_interaction":"fail"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
	// Random, as for every keychain a test might create (a regression here
	// would create one).
	var rb [24]byte
	if _, err := rand.Read(rb[:]); err != nil {
		t.Fatal(err)
	}
	pw := []byte(hex.EncodeToString(rb[:]))
	ops := map[string]func() error{
		"Status":       func() error { _, err := f.Status(); return err },
		"Get":          func() error { _, _, err := f.Get("s", "a"); return err },
		"Put":          func() error { return f.Put("s", "a", []byte("v")) },
		"Delete":       func() error { return f.Delete("s", "a") },
		"Accounts":     func() error { _, err := f.Accounts("s"); return err },
		"Create":       func() error { return f.Create(pw) },
		"CreatePrompt": func() error { return f.Create(nil) },
		"Configure":    f.Configure,
		"Unlock":       func() error { return f.Unlock(pw) },
		"UnlockPrompt": func() error { return f.Unlock(nil) },
		"Lock":         f.Lock,
		"InSearchList": func() error { _, err := f.InSearchList(); return err },
	}
	for name, op := range ops {
		if err := op(); exit.CodeOf(err) != exit.Local {
			t.Errorf("%s: %v (code %d), want exit 9", name, err, exit.CodeOf(err))
		}
	}
	if _, err := os.Stat(f.Path); err == nil {
		t.Error("a keychain file was created")
	}
}

// The guard comes before any Security framework call: with the
// first such call (disabling user interaction) forced to fail, every
// operation still ends with the guard's own message, Create included (with a
// password and typed), and no file appears. Without the guard the forced
// failure stops everything first, so nothing is created either way.
func TestKeychainsPathGuardBeforeSecurity(t *testing.T) {
	hf := hooksFile(t)
	if err := os.WriteFile(hf, []byte(`{"overrides":{"keychain_interaction":"fail"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pw := []byte("disposable")
	for _, f := range guardedPaths(t) {
		ops := map[string]func() error{
			"Status":       func() error { _, err := f.Status(); return err },
			"Get":          func() error { _, _, err := f.Get("s", "a"); return err },
			"Put":          func() error { return f.Put("s", "a", []byte("v")) },
			"Delete":       func() error { return f.Delete("s", "a") },
			"Accounts":     func() error { _, err := f.Accounts("s"); return err },
			"Create":       func() error { return f.Create(pw) },
			"CreatePrompt": func() error { return f.Create(nil) },
			"Configure":    f.Configure,
			"Unlock":       func() error { return f.Unlock(pw) },
			"UnlockPrompt": func() error { return f.Unlock(nil) },
			"Lock":         f.Lock,
			"InSearchList": func() error { _, err := f.InSearchList(); return err },
		}
		for name, op := range ops {
			if err := op(); exit.CodeOf(err) != exit.Local || msgOfErr(err) != msgKeychainsPath {
				t.Errorf("%s at %s: %v (code %d), want exit 9 %q", name, f.Path, err, exit.CodeOf(err), msgKeychainsPath)
			}
		}
		if _, err := os.Lstat(f.Path); err == nil {
			t.Errorf("a file appeared at %s", f.Path)
		}
	}
}
