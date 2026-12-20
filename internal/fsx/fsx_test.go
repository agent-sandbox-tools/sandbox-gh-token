package fsx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

func TestAtomicWriteCommits(t *testing.T) {
	dir := t.TempDir()
	tmp := TempName("dom", "sbx-test-1")
	data := []byte(`{"x":1}`)
	if err := AtomicWrite(dir, "f.json", tmp, data, "reserved"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "f.json"))
	if err != nil || string(got) != string(data) {
		t.Fatalf("content %q err %v", got, err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "f.json"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}
	// Overwrite replaces the content.
	if err := AtomicWrite(dir, "f.json", TempName("dom", "sbx-test-1"), []byte("2"), "x"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "f.json")); string(got) != "2" {
		t.Errorf("overwrite %q", got)
	}
}

func TestAtomicWriteRejectsPathNames(t *testing.T) {
	dir := t.TempDir()
	for _, c := range [][2]string{{"../f.json", TempName("d", "s")}, {"f.json", "../" + TempName("d", "s")}, {"", TempName("d", "s")}, {"f.json", "."}} {
		if err := AtomicWrite(dir, c[0], c[1], nil, "t"); exit.CodeOf(err) != exit.Local {
			t.Errorf("%q %q: %v", c[0], c[1], err)
		}
	}
}

func TestAtomicWriteRefusesExistingTemp(t *testing.T) {
	dir := t.TempDir()
	tmp := TempName("d", "s")
	os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, tmp))
	if err := AtomicWrite(dir, "f.json", tmp, []byte("x"), "t"); exit.CodeOf(err) != exit.Local {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "target")); err == nil {
		t.Error("wrote through a symlink")
	}
}

func TestTempNameRoundTrip(t *testing.T) {
	n := TempName("dom-1", "sbx-test-1")
	if !strings.HasPrefix(n, ".tmp.dom-1.sbx-test-1.") || len(n) != len(".tmp.dom-1.sbx-test-1.")+16 {
		t.Fatalf("name %q", n)
	}
	d, s, ok := ParseTempName(n)
	if !ok || d != "dom-1" || s != "sbx-test-1" {
		t.Errorf("parse %q %q %v", d, s, ok)
	}
	if TempName("d", "s") == TempName("d", "s") {
		t.Error("nonce not random")
	}
}

func TestParseTempNameRejects(t *testing.T) {
	for _, n := range []string{
		".tmp.a.b",
		".tmp.A.b.0011223344556677",
		"x.json",
		".tmp.a.b.00112233445566",       // short nonce
		".tmp.a.b.00112233445566778",    // long nonce
		".tmp.a.b.001122334455667G",     // non-hex
		".tmp.a.b.00112233445566AA",     // uppercase hex
		".tmp.owner.b.0011223344556677", // reserved domain
		".tmp.a.-b.0011223344556677",    // bad sandbox
		".tmp.a.b.c.0011223344556677",   // extra field
		"tmp.a.b.0011223344556677",
		".tmp..b.0011223344556677",
	} {
		if d, s, ok := ParseTempName(n); ok {
			t.Errorf("%q accepted as %q %q", n, d, s)
		}
	}
}

func TestEnsureDirRejectsWrongMode(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "d")
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o755)
	if err := EnsureDir(p, 0o700); exit.CodeOf(err) != exit.Local {
		t.Fatalf("err %v", err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o755 {
		t.Error("EnsureDir changed an existing directory's mode")
	}
}

func TestEnsureDirCreatesExactMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a", "b")
	if err := EnsureDir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("fi %v err %v", fi, err)
	}
	if err := EnsureDir(p, 0o700); err != nil {
		t.Errorf("second call: %v", err)
	}
}

func TestEnsureDirRejectsSymlinkAndFile(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	os.Mkdir(real, 0o700)
	os.Chmod(real, 0o700)
	link := filepath.Join(base, "link")
	os.Symlink(real, link)
	if err := EnsureDir(link, 0o700); exit.CodeOf(err) != exit.Local {
		t.Errorf("symlink: %v", err)
	}
	f := filepath.Join(base, "file")
	os.WriteFile(f, nil, 0o700)
	if err := EnsureDir(f, 0o700); exit.CodeOf(err) != exit.Local {
		t.Errorf("file: %v", err)
	}
}

func TestSyncDirMissing(t *testing.T) {
	if err := SyncDir(filepath.Join(t.TempDir(), "nope")); exit.CodeOf(err) != exit.Local {
		t.Errorf("err %v", err)
	}
	if err := SyncDir(t.TempDir()); err != nil {
		t.Error(err)
	}
}
