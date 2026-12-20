package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

func tree(t *testing.T) (home, file string) {
	t.Helper()
	home = t.TempDir()
	// t.TempDir may be 0700 or similar; normalize everything we own.
	dir := filepath.Join(home, ".config", "x")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{home, filepath.Join(home, ".config"), dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file = filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return
}

func TestCheckProtected(t *testing.T) {
	home, file := tree(t)
	if err := CheckProtected(file, home); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o664); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("0664: %v", err)
	}
	if err := os.Chmod(file, 0o602); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("0602: %v", err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(file)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("0777 dir: %v", err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("0775 dir: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("0777 home: %v", err)
	}
}

func TestCheckProtectedSymlinks(t *testing.T) {
	home, file := tree(t)
	// A link inside home to a protected file passes.
	good := filepath.Join(home, "good")
	if err := os.Symlink(file, good); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(good, home); err != nil {
		t.Fatalf("link to protected file: %v", err)
	}
	// A link whose target lies in a world-writable directory fails.
	other := t.TempDir()
	if err := os.Chmod(other, 0o777); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "t")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	err := CheckProtected(link, home)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("symlink into world-writable dir: %v", err)
	}
}

func TestCheckProtectedLinkInWritableDirectory(t *testing.T) {
	home, file := tree(t)
	// The link sits in a group-writable directory but points to a protected file.
	d := filepath.Join(home, "shared")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "cfg")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(link, home); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := os.Chmod(d, 0o775); err != nil {
		t.Fatal(err)
	}
	err := CheckProtected(link, home)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("link in group-writable directory: %v", err)
	}
}

func TestCheckProtectedACL(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("ACLs are checked on the Mac")
	}
	home, file := tree(t)
	// Deny entries (the macOS default on home directories) are harmless.
	if out, err := exec.Command("/bin/chmod", "+a", "everyone deny delete", file).CombinedOutput(); err != nil {
		t.Skipf("chmod +a unavailable: %v %s", err, out)
	}
	if err := CheckProtected(file, home); err != nil {
		t.Fatalf("deny ACL: %v", err)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow write", file).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("allow-write ACL on file: %v", err)
	}
	if out, err := exec.Command("/bin/chmod", "-N", file).CombinedOutput(); err != nil {
		t.Fatalf("chmod -N: %v %s", err, out)
	}
	if err := CheckProtected(file, home); err != nil {
		t.Fatalf("after clearing the file ACL: %v", err)
	}
	dir := filepath.Dir(file)
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow add_file,delete_child", dir).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	if err := CheckProtected(file, home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("allow ACL on parent: %v", err)
	}
}

func TestCheckProtectedIntermediateHop(t *testing.T) {
	home, file := tree(t)
	shared := filepath.Join(home, "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	hop := filepath.Join(shared, "hop")
	if err := os.Symlink(file, hop); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(home, "cfg")
	if err := os.Symlink(hop, cfg); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(cfg, home); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := os.Chmod(shared, 0o775); err != nil {
		t.Fatal(err)
	}
	err := CheckProtected(cfg, home)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("hop in a group-writable directory: %v", err)
	}
}

func TestCheckProtectedDotDotHop(t *testing.T) {
	home, file := tree(t)
	if err := CheckProtected(filepath.Dir(file)+"/../x/f", home); exit.CodeOf(err) != exit.Usage {
		t.Fatalf("path with ..: %v", err)
	}
	// The real attack: lexically "d/../.config/x/f" is the protected file under
	// home, but the kernel resolves d (a link to a world-writable directory W)
	// first, so ".." leaves W.
	w := t.TempDir()
	if err := os.Chmod(w, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(w, "sub"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w, "sub"), filepath.Join(home, "d")); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(home, "cfg")
	if err := os.Symlink("d/../.config/x/f", cfg); err != nil {
		t.Fatal(err)
	}
	err := CheckProtected(cfg, home)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), `".."`) {
		t.Fatalf("link target with .. after a hop: %v", err)
	}
}

func TestCheckProtectedAncestorsAboveHome(t *testing.T) {
	home, file := tree(t)
	above := filepath.Dir(home)
	if err := CheckProtected(file, home); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	fi, err := os.Stat(above)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(above, fi.Mode().Perm()) })
	if err := os.Chmod(above, 0o777); err != nil {
		t.Fatal(err)
	}
	err = CheckProtected(file, home)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("writable directory holding the home: %v", err)
	}
}

func TestCheckProtectedSymlinkedHome(t *testing.T) {
	home, file := tree(t)
	// Resolve the fixture's own system links (macOS /var) so the only symlink
	// on the way is the home itself.
	var err error
	if home, err = filepath.EvalSymlinks(home); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(home, ".config", "x", filepath.Base(file))
	holder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(holder, 0o755); err != nil {
		t.Fatal(err)
	}
	linkHome := filepath.Join(holder, "h")
	if err := os.Symlink(home, linkHome); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(linkHome, ".config", "x", filepath.Base(file))
	if err := CheckProtected(cfg, linkHome); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := os.Chmod(holder, 0o777); err != nil {
		t.Fatal(err)
	}
	err = CheckProtected(cfg, linkHome)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("writable directory holding a symlinked home: %v", err)
	}
}

func TestCheckProtectedDiagnosticsNeverShowLinkTargets(t *testing.T) {
	home, _ := tree(t)
	target := "/nonexistent-\x1b[31mEVIL"
	link := filepath.Join(home, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, mk := range []func() error{
		func() error { return CheckProtected(link, home) }, // target missing
		func() error { // target in a world-writable directory
			w := t.TempDir()
			os.Chmod(w, 0o777)
			l2 := filepath.Join(home, "l2")
			os.Symlink(filepath.Join(w, "f\x1b[31mEVIL"), l2)
			os.WriteFile(filepath.Join(w, "f\x1b[31mEVIL"), []byte("x"), 0o644)
			return CheckProtected(l2, home)
		},
	} {
		err := mk()
		if exit.CodeOf(err) != exit.Usage {
			t.Fatalf("want exit 2: %v", err)
		}
		if strings.Contains(err.Error(), "EVIL") || strings.Contains(err.Error(), "\x1b") {
			t.Fatalf("diagnostic shows symlink target text: %q", err)
		}
	}
}

func TestCheckProtectedSymlinkLoop(t *testing.T) {
	home, _ := tree(t)
	a, b := filepath.Join(home, "a"), filepath.Join(home, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(a, home); exit.CodeOf(err) != exit.Usage {
		t.Fatal(err)
	}
}

func TestCheckProtectedMissingAndRelative(t *testing.T) {
	home, _ := tree(t)
	if err := CheckProtected(filepath.Join(home, "nope"), home); exit.CodeOf(err) != exit.Usage {
		t.Fatal(err)
	}
	if err := CheckProtected("rel/x", home); exit.CodeOf(err) != exit.Usage {
		t.Fatal(err)
	}
}

func TestCheckProtectedFileOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a non-root user")
	}
	home, _ := tree(t)
	// A root-owned, otherwise well-protected file reached through a link in
	// home: only the file-owner rule can refuse it.
	link := filepath.Join(home, "hosts")
	if err := os.Symlink("/etc/hosts", link); err != nil {
		t.Fatal(err)
	}
	err := CheckProtected(link, home)
	if exit.CodeOf(err) != exit.Usage || !strings.Contains(err.Error(), "not owned by the user") {
		t.Fatalf("root-owned file: %v", err)
	}
}
