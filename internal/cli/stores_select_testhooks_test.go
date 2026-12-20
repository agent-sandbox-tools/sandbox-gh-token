//go:build testhooks

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

func TestTesthooksSelectsFileStore(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	hf := exe + ".testhooks.json"
	t.Cleanup(func() { os.Remove(hf) })
	dir := filepath.Join(t.TempDir(), "kc")
	if err := os.WriteFile(hf, []byte(`{"overrides":{"keychain":"file:`+dir+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	kc, err := defaultKeychain(config.MacPaths(t.TempDir(), "work"))
	if err != nil {
		t.Fatal(err)
	}
	fk, ok := kc.(kv.FileKeychain)
	if !ok || fk.Dir != dir {
		t.Fatalf("got %#v", kc)
	}
	for _, bad := range []string{`"nofile"`, `"file:"`} {
		os.WriteFile(hf, []byte(`{"overrides":{"keychain":`+bad+`}}`), 0o600)
		if _, err := defaultKeychain(config.MacPaths(t.TempDir(), "work")); exit.CodeOf(err) != exit.Local {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
