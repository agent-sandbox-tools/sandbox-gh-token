//go:build !testhooks

package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseBuildHasNoHooks(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	file := exe + ".testhooks.json"
	// Every fault and pause point the e2e matrix uses, a pause
	// directory and the clock override: a release build ignores them all.
	var faults []string
	for _, tag := range []string{"reserved", "pinned", "attached", "active", "closing", "closed"} {
		faults = append(faults, "after-rename:"+tag, "after-commit:"+tag)
	}
	faults = append(faults, "register:after-first-token", "register:after-secret-set", "close:after-ledger-cleanup")
	pauses := []string{"token:verifying", "token:before-write", "register:before-attach"}
	quoted := `"` + strings.Join(faults, `","`) + `"`
	dir := t.TempDir()
	hooks := `{"faults":[` + quoted + `],` +
		`"pause_dir":"` + dir + `","overrides":{"home":"/x","clock_offset":"11m"}}`
	if err := os.WriteFile(file, []byte(hooks), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(file) })
	for _, p := range faults {
		Fault(p) // must return
	}
	for _, p := range pauses {
		Pause(p) // must return at once, leaving no trace
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Errorf("a pause point touched the pause directory: %v %d entries", err, len(ents))
	}
	for _, k := range []string{"home", "clock_offset"} {
		if v, ok := Override(k); v != "" || ok {
			t.Errorf("%s: got %q %v", k, v, ok)
		}
	}
}
