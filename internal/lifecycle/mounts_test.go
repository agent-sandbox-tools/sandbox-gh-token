package lifecycle

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
)

// mountsSbx answers Mounts from a fixed map; a sandbox without an entry has
// no evidence (sbx inspect failed: exit 9).
type mountsSbx struct {
	sbx.Client
	mounts map[string][]string
}

func (m mountsSbx) Mounts(_ context.Context, name string) ([]string, error) {
	ms, ok := m.mounts[name]
	if !ok {
		return nil, exit.New(exit.Local, "sbx inspect failed")
	}
	return ms, nil
}

// stateHome is a home under the system temp directory (not t.TempDir(),
// whose path carries the subtest name) with the tool's state laid out as
// setup and register leave it: the domain directory with its keychain file,
// the owner root with bindings/ and locks/.
func stateHome(t *testing.T) config.Paths {
	t.Helper()
	base, err := os.MkdirTemp("", "sgts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	p := config.MacPaths(filepath.Join(base, "h"), dom)
	for _, d := range []string{p.StateDir, p.StateLocks, p.Bindings, p.LifecycleLocks, filepath.Join(filepath.Dir(p.StateRoot), "other")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p.Keychain, []byte("not a keychain"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestCheckMountsStateDirectory is SPEC S-6 for the tool's state
// directory: a host mount or working directory at
// or above the state root, or at or under it (a single file included), is
// exit 2; a sibling passes. The binary and the configuration are not passed
// here, so only the state root decides.
func TestCheckMountsStateDirectory(t *testing.T) {
	cases := []struct {
		name  string
		mount func(t *testing.T, p config.Paths) string
		want  exit.Code
	}{
		{"~/Library (ancestor)", func(t *testing.T, p config.Paths) string { return filepath.Join(p.Home, "Library") }, exit.Usage},
		{"~/Library/Application Support (ancestor)", func(t *testing.T, p config.Paths) string { return filepath.Dir(p.StateRoot) }, exit.Usage},
		{"the home (ancestor)", func(t *testing.T, p config.Paths) string { return p.Home }, exit.Usage},
		{"the state root itself", func(t *testing.T, p config.Paths) string { return p.StateRoot }, exit.Usage},
		{"the state root with a trailing slash", func(t *testing.T, p config.Paths) string { return p.StateRoot + "/" }, exit.Usage},
		{"a domain directory", func(t *testing.T, p config.Paths) string { return p.StateDir }, exit.Usage},
		{"a descendant under owner/", func(t *testing.T, p config.Paths) string { return p.Bindings }, exit.Usage},
		{"a single-file mount of the keychain file", func(t *testing.T, p config.Paths) string { return p.Keychain }, exit.Usage},
		{"a path under the root that does not exist yet", func(t *testing.T, p config.Paths) string {
			return filepath.Join(p.StateRoot, "newdomain", "x")
		}, exit.Usage},
		{"a symlinked directory source resolving into the root", func(t *testing.T, p config.Paths) string {
			link := filepath.Join(mountDir(t), "link")
			if err := os.Symlink(p.OwnerRoot, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, exit.Usage},
		{"a symlinked file source resolving to the keychain file", func(t *testing.T, p config.Paths) string {
			link := filepath.Join(mountDir(t), "kc")
			if err := os.Symlink(p.Keychain, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, exit.Usage},
		{"a symlinked directory source resolving to an ancestor", func(t *testing.T, p config.Paths) string {
			link := filepath.Join(mountDir(t), "lib")
			if err := os.Symlink(filepath.Join(p.Home, "Library"), link); err != nil {
				t.Fatal(err)
			}
			return link
		}, exit.Usage},
		{"a descendant in another letter case", func(t *testing.T, p config.Paths) string {
			v := filepath.Join(filepath.Dir(p.StateRoot), "SANDBOX-GH-TOKEN", "owner")
			sameOrSkip(t, v, p.OwnerRoot)
			return v
		}, exit.Usage},
		{"an ancestor in another letter case", func(t *testing.T, p config.Paths) string {
			v := filepath.Join(p.Home, "LIBRARY")
			sameOrSkip(t, v, filepath.Join(p.Home, "Library"))
			return v
		}, exit.Usage},
		{"a descendant through the data volume's path (firmlink)", func(t *testing.T, p config.Paths) string {
			real, _ := filepath.EvalSymlinks(p.OwnerRoot)
			alias := "/System/Volumes/Data" + real
			if _, err := os.Stat(alias); err != nil {
				t.Skip("no data-volume path on this system")
			}
			return alias
		}, exit.Usage},
		{"the data volume's root (an ancestor through firmlinks)", func(t *testing.T, p config.Paths) string {
			if _, err := os.Stat("/System/Volumes/Data"); err != nil {
				t.Skip("no data volume path on this system")
			}
			return "/System/Volumes/Data"
		}, exit.Usage},
		{"a sibling ~/Library/Application Support/other", func(t *testing.T, p config.Paths) string {
			return filepath.Join(filepath.Dir(p.StateRoot), "other")
		}, exit.Success},
		{"a sibling sharing the root's name as a prefix", func(t *testing.T, p config.Paths) string {
			d := p.StateRoot + "-other"
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			return d
		}, exit.Success},
		{"an unrelated directory", func(t *testing.T, p config.Paths) string { return mountDir(t) }, exit.Success},
		{"a container path", func(t *testing.T, p config.Paths) string { return "/home/agent/workspace" }, exit.Success},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := stateHome(t)
			m := c.mount(t, p)
			s := mountsSbx{mounts: map[string][]string{"a": {"/home/agent/workspace"}, "b": {m}}}
			err := CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "a"}, {Name: "b"}}, "register refuses", p.StateRoot)
			if exit.CodeOf(err) != c.want {
				t.Fatalf("exit %d (%v), want %d", exit.CodeOf(err), err, c.want)
			}
			if c.want == exit.Usage {
				wantMsg(t, err, "S-6", "state directory", "register refuses")
				if strings.Contains(err.Error(), m) || strings.Contains(err.Error(), p.Home) {
					t.Errorf("a path reached the message: %q", err)
				}
			}
		})
	}
}

// TestCheckMountsStateRootAbsent: before setup the state root does not exist;
// a mount above where it will be is still refused, an unrelated one passes.
func TestCheckMountsStateRootAbsent(t *testing.T) {
	for _, c := range []struct {
		name  string
		mount func(p config.Paths) string
		want  exit.Code
	}{
		{"~/Library/Application Support (existing ancestor)", func(p config.Paths) string { return filepath.Dir(p.StateRoot) }, exit.Usage},
		{"~/Library in another letter case", func(p config.Paths) string { return filepath.Join(p.Home, "LIBRARY") }, exit.Usage},
		{"the root's future path", func(p config.Paths) string { return p.StateRoot }, exit.Usage},
		{"a sibling", func(p config.Paths) string { return filepath.Join(filepath.Dir(p.StateRoot), "other") }, exit.Success},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := stateHome(t)
			if err := os.RemoveAll(p.StateRoot); err != nil {
				t.Fatal(err)
			}
			m := c.mount(p)
			if strings.Contains(c.name, "letter case") {
				sameOrSkip(t, m, filepath.Join(p.Home, "Library"))
			}
			s := mountsSbx{mounts: map[string][]string{"b": {m}}}
			err := CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "doctor reports this", p.StateRoot)
			if exit.CodeOf(err) != c.want {
				t.Fatalf("exit %d (%v), want %d", exit.CodeOf(err), err, c.want)
			}
		})
	}
}

// TestCheckMountsStateEvidenceFirst: a state-directory violation in one
// sandbox and missing evidence for another is exit 9 (SPEC 6.4 step 1(b)),
// whichever is inspected first.
func TestCheckMountsStateEvidenceFirst(t *testing.T) {
	for _, order := range [][]string{{"bad", "blind"}, {"blind", "bad"}} {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			p := stateHome(t)
			s := mountsSbx{mounts: map[string][]string{"bad": {p.Bindings}}}
			var list []sbx.Sandbox
			for _, n := range order {
				list = append(list, sbx.Sandbox{Name: n})
			}
			err := CheckMounts(context.Background(), s, list, "register refuses", p.StateRoot)
			if exit.CodeOf(err) != exit.Local {
				t.Fatalf("exit %d (%v), want 9", exit.CodeOf(err), err)
			}
		})
	}
}

// TestCheckMountsBinaryRuleUnchanged: the binary and the configuration keep
// their rule (at or under a mount); a mount inside their directories that
// holds neither still passes, unlike one inside the state directory.
func TestCheckMountsBinaryRuleUnchanged(t *testing.T) {
	p := stateHome(t)
	for _, f := range []string{p.Binary, p.Config} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sub := filepath.Join(filepath.Dir(p.Binary), "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(m string) error {
		s := mountsSbx{mounts: map[string][]string{"b": {m}}}
		return CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "register refuses", p.StateRoot, p.Binary, p.Config)
	}
	if err := run(sub); err != nil {
		t.Errorf("a directory beside the binary: %v", err)
	}
	err := run(filepath.Dir(p.Config))
	if exit.CodeOf(err) != exit.Usage {
		t.Fatalf("the configuration's directory: %v", err)
	}
	wantMsg(t, err, "binary or the configuration file")
}

// mountDir is a fresh directory outside the home for a reported mount.
func mountDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sgtm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// sameOrSkip skips on a case-sensitive volume, where a case variant is
// another (absent) path.
func sameOrSkip(t *testing.T, variant, dir string) {
	t.Helper()
	a, err1 := os.Stat(variant)
	b, err2 := os.Stat(dir)
	if err1 != nil || err2 != nil || !os.SameFile(a, b) {
		t.Skip("case-sensitive volume")
	}
}

// TestCheckMountsStatePathThroughLinkDotDot: a symlink on the state root's
// path whose target passes through another link and then "..", which the
// host resolves physically (a lexical clean would make this exit 9).
// ~/Library → X/A/link/../Library, X/A/link → X/B/sub: the state root lies
// in X/B/Library, and X/A/Library does not exist.
func TestCheckMountsStatePathThroughLinkDotDot(t *testing.T) {
	setup := func(t *testing.T) (config.Paths, string) {
		p := stateHome(t)
		x := mountDir(t)
		for _, d := range []string{filepath.Join(x, "A"), filepath.Join(x, "B", "sub")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join(x, "B", "sub"), filepath.Join(x, "A", "link")); err != nil {
			t.Fatal(err)
		}
		lib := filepath.Join(p.Home, "Library")
		if err := os.Rename(lib, filepath.Join(x, "B", "Library")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(x, "A", "link")+"/../Library", lib); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(p.OwnerRoot); err != nil {
			t.Fatalf("the fixture does not resolve: %v", err)
		}
		return p, x
	}
	for _, c := range []struct {
		name  string
		mount func(p config.Paths, x string) string
		want  exit.Code
	}{
		{"the owner root at its physical path", func(p config.Paths, x string) string {
			return filepath.Join(x, "B", "Library", "Application Support", "sandbox-gh-token", "owner")
		}, exit.Usage},
		{"the directory holding the intermediate link", func(p config.Paths, x string) string { return filepath.Join(x, "A") }, exit.Usage},
		{"the owner root through the home's spelling", func(p config.Paths, x string) string { return p.OwnerRoot }, exit.Usage},
		{"an unrelated directory", func(p config.Paths, x string) string { return mountDir(t) }, exit.Success},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, x := setup(t)
			s := mountsSbx{mounts: map[string][]string{"b": {c.mount(p, x)}}}
			err := CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "register refuses", p.StateRoot)
			if exit.CodeOf(err) != c.want {
				t.Fatalf("exit %d (%v), want %d", exit.CodeOf(err), err, c.want)
			}
		})
	}
}

// TestCheckMountsStateRawSpellings: spellings of the state root
// through a symlink stage keep "link/.." as the host resolves it, so a real
// sibling is not refused; and a reported path whose leaf is absent is
// resolved physically up to its existing prefix, so a descendant is found.
func TestCheckMountsStateRawSpellings(t *testing.T) {
	t.Run("a sibling behind link/.. passes", func(t *testing.T) {
		// Application Support → R/link/../other, R/link → Q/sub, Q/other → R:
		// the state root is R/sandbox-gh-token; R/other is unrelated.
		p := stateHome(t)
		x := mountDir(t)
		r, q := filepath.Join(x, "R"), filepath.Join(x, "Q")
		for _, d := range []string{filepath.Join(r, "other"), filepath.Join(q, "sub")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join(q, "sub"), filepath.Join(r, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(r, filepath.Join(q, "other")); err != nil {
			t.Fatal(err)
		}
		as := filepath.Dir(p.StateRoot)
		if err := os.Rename(p.StateRoot, filepath.Join(r, "sandbox-gh-token")); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(as); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(r, "link")+"/../other", as); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(p.OwnerRoot); err != nil {
			t.Fatalf("the fixture does not resolve: %v", err)
		}
		run := func(m string) error {
			s := mountsSbx{mounts: map[string][]string{"b": {m}}}
			return CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "register refuses", p.StateRoot)
		}
		if err := run(filepath.Join(r, "other")); err != nil {
			t.Errorf("the real sibling R/other: %v", err)
		}
		if err := run(filepath.Join(r, "sandbox-gh-token", "owner")); exit.CodeOf(err) != exit.Usage {
			t.Errorf("the owner root at its physical path: %v", err)
		}
	})
	t.Run("a link whose absent target lies in the root", func(t *testing.T) {
		// /outside/link → <root>/owner/future, future absent.
		p := stateHome(t)
		out := mountDir(t)
		if err := os.Symlink(filepath.Join(p.OwnerRoot, "future"), filepath.Join(out, "link")); err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{filepath.Join(out, "link"), filepath.Join(out, "link", "deeper")} {
			s := mountsSbx{mounts: map[string][]string{"b": {m}}}
			err := CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "register refuses", p.StateRoot)
			if exit.CodeOf(err) != exit.Usage {
				t.Errorf("%s: exit %d (%v), want 2", filepath.Base(m), exit.CodeOf(err), err)
			}
		}
	})
	t.Run("a link loop is missing evidence", func(t *testing.T) {
		p := stateHome(t)
		out := mountDir(t)
		if err := os.Symlink(filepath.Join(out, "b"), filepath.Join(out, "a")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(out, "a"), filepath.Join(out, "b")); err != nil {
			t.Fatal(err)
		}
		s := mountsSbx{mounts: map[string][]string{"b": {filepath.Join(out, "a")}}}
		err := CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "register refuses", p.StateRoot)
		if exit.CodeOf(err) != exit.Local {
			t.Errorf("exit %d (%v), want 9", exit.CodeOf(err), err)
		}
	})
	t.Run("an absent leaf below link/..", func(t *testing.T) {
		// /outside/link → <root>/owner/locks; /outside/link/../future lies in
		// <root>/owner although future does not exist.
		p := stateHome(t)
		out := mountDir(t)
		if err := os.Symlink(p.LifecycleLocks, filepath.Join(out, "link")); err != nil {
			t.Fatal(err)
		}
		s := mountsSbx{mounts: map[string][]string{"b": {filepath.Join(out, "link") + "/../future"}}}
		err := CheckMounts(context.Background(), s, []sbx.Sandbox{{Name: "b"}}, "register refuses", p.StateRoot)
		if exit.CodeOf(err) != exit.Usage {
			t.Fatalf("exit %d (%v), want 2", exit.CodeOf(err), err)
		}
	})
}

// firmDotDot reaches "/" from the data volume through a firmlinked
// directory and "..": the kernel resolves /System/Volumes/Data/private/..
// to "/", while Go's walk applies ".." lexically and gets
// /System/Volumes/Data.
const firmDotDot = "/System/Volumes/Data/private/../System/Volumes/Data"

// firmOrSkip returns firmDotDot+real(dir), after checking that the kernel
// resolves it to dir and Go's walk does not find it; it skips where the
// system has no such firmlink.
func firmOrSkip(t *testing.T, dir string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := firmDotDot + real
	a, err1 := os.Stat(v)
	b, err2 := os.Stat(dir)
	if err1 != nil || err2 != nil || !os.SameFile(a, b) {
		t.Skip("the kernel does not resolve the data volume's private/.. to /")
	}
	if _, err := filepath.EvalSymlinks(v); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Go's walk finds the spelling (%v): the fixture shows no disagreement", err)
	}
	return v
}

// TestCheckMountsGoKernelDisagree (SPEC 6.4 step 1(b)): a
// reported path that Go's walk and the kernel resolve differently, and
// that shows no violation itself, is missing evidence: exit 9, whatever
// another report shows and in either order. One agreeing report with a
// violation stays exit 2.
func TestCheckMountsGoKernelDisagree(t *testing.T) {
	run := func(p config.Paths, reports ...string) error {
		s := mountsSbx{mounts: map[string][]string{}}
		var list []sbx.Sandbox
		for i, m := range reports {
			n := strconv.Itoa(i)
			s.mounts[n] = []string{m}
			list = append(list, sbx.Sandbox{Name: n})
		}
		return CheckMounts(context.Background(), s, list, "register refuses", p.StateRoot)
	}
	t.Run("the owner root through a firmlink and ..", func(t *testing.T) {
		p := stateHome(t)
		if err := run(p, firmOrSkip(t, p.OwnerRoot)); exit.CodeOf(err) != exit.Local {
			t.Fatalf("exit %d (%v), want 9", exit.CodeOf(err), err)
		}
	})
	t.Run("a violation and a disagreement, both orders", func(t *testing.T) {
		p := stateHome(t)
		odd := firmOrSkip(t, mountDir(t))
		for _, order := range [][]string{{p.Bindings, odd}, {odd, p.Bindings}} {
			if err := run(p, order...); exit.CodeOf(err) != exit.Local {
				t.Errorf("%d reports: exit %d (%v), want 9", len(order), exit.CodeOf(err), err)
			}
		}
	})
	t.Run("one agreeing report with a violation", func(t *testing.T) {
		p := stateHome(t)
		err := run(p, p.Bindings)
		if exit.CodeOf(err) != exit.Usage {
			t.Fatalf("exit %d (%v), want 2", exit.CodeOf(err), err)
		}
		wantMsg(t, err, "S-6", "state directory")
	})
}
