//go:build testhooks

package fsx

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestAtomicWriteFaults re-executes the test binary; the child calls
// AtomicWrite with tag "reserved" while the hooks file next to the binary
// names one fault point.
func TestAtomicWriteFaults(t *testing.T) {
	if dir := os.Getenv("FSX_FAULT_CHILD_DIR"); dir != "" {
		if err := AtomicWrite(dir, "rec.json", TempName("dom", "sbx-test-1"), []byte("data"), "reserved"); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	hf := exe + ".testhooks.json"
	t.Cleanup(func() { os.Remove(hf) })

	for _, c := range []struct {
		point      string
		finalThere bool
	}{
		{"before-rename:reserved", false},
		{"after-rename:reserved", true},
		{"after-commit:reserved", true},
	} {
		t.Run(c.point, func(t *testing.T) {
			if err := os.WriteFile(hf, []byte(`{"faults":["`+c.point+`"]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestAtomicWriteFaults$")
			cmd.Env = append(os.Environ(), "FSX_FAULT_CHILD_DIR="+dir)
			err := cmd.Run()
			ee, ok := err.(*exec.ExitError)
			if !ok || ee.ExitCode() != 137 {
				t.Fatalf("child exit: %v", err)
			}
			_, serr := os.Stat(filepath.Join(dir, "rec.json"))
			if c.finalThere != (serr == nil) {
				t.Fatalf("final present=%v, want %v", serr == nil, c.finalThere)
			}
			ents, _ := os.ReadDir(dir)
			var temps []string
			for _, e := range ents {
				if e.Name() != "rec.json" {
					temps = append(temps, e.Name())
				}
			}
			if c.finalThere {
				if len(temps) != 0 {
					t.Errorf("temps left: %v", temps)
				}
				if b, _ := os.ReadFile(filepath.Join(dir, "rec.json")); string(b) != "data" {
					t.Errorf("content %q", b)
				}
				return
			}
			if len(temps) != 1 {
				t.Fatalf("temps: %v", temps)
			}
			d, s, ok := ParseTempName(temps[0])
			if !ok || d != "dom" || s != "sbx-test-1" {
				t.Errorf("temp %q parsed %q %q %v", temps[0], d, s, ok)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, temps[0])); string(b) != "data" {
				t.Errorf("temp content %q", b)
			}
		})
	}
}
