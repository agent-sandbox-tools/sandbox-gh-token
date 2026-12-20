//go:build !testhooks

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

// A release build never selects a file store, whatever a hooks file next to
// the executable says.
func TestReleaseSelectsNoFileStore(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	hf := exe + ".testhooks.json"
	if err := os.WriteFile(hf, []byte(`{"overrides":{"keychain":"file:`+t.TempDir()+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(hf) })
	kc, err := defaultKeychain(config.MacPaths(t.TempDir(), "work"))
	if err != nil {
		t.Fatal(err)
	}
	switch kc.(type) {
	case kv.FileKeychain, *kv.FileKeychain:
		t.Fatalf("a release build selected a file store")
	}
	checkPlatformKeychain(t, kc)
}
