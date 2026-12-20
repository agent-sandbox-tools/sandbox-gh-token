package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// CheckProtected enforces S-6 for path: the file is owned by the current user;
// it, every directory above it up to home and home itself are owned by the
// user; every directory above home, up to "/", is owned by the user or root.
// None may be group- or world-writable or carry an ACL entry that grants write
// access (macOS). Every symlink hop on the way is followed and the chain of
// directories above each stage is checked (to "/" each time). Any failure is
// exit 2.
//
// Diagnostics name only the path argument (composed by the caller) and a fixed
// role; text read from a symlink never reaches a message.
func CheckProtected(path, home string) error {
	if !filepath.IsAbs(path) || !filepath.IsAbs(home) {
		return exit.New(exit.Usage, "S-6: paths must be absolute")
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return exit.New(exit.Usage, "S-6: cannot resolve the home directory")
	}
	if path != filepath.Clean(path) || strings.Contains(path, "..") {
		return exit.New(exit.Usage, "S-6: the path must be clean and free of \"..\" components")
	}
	home = filepath.Clean(home)
	root := func(p string) string {
		if under(p, realHome) && !under(p, home) {
			return realHome
		}
		return home
	}
	// Follow the symlinks one hop at a time and check the lexical chain of every
	// stage, so a link planted anywhere along the way (in a directory someone
	// else can write) is noticed even when the final target is protected.
	p := path
	for hops := 0; ; hops++ {
		if hops > 40 {
			return exit.New(exit.Usage, "S-6: too many symbolic links in %s", path)
		}
		if err := checkChain(p, root(p), false, path, hops); err != nil {
			return err
		}
		next, linked, err := oneHop(p)
		if err != nil {
			return err
		}
		if !linked {
			break
		}
		p = next
	}
	// p has no symlink left; it is the file itself.
	return checkChain(p, root(p), true, path, -1)
}

// oneHop replaces the first symlink component of p by its target.
func oneHop(p string) (string, bool, error) {
	cur := "/"
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, c := range parts {
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", false, exit.New(exit.Usage, "S-6: cannot inspect a component of the path")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t, err := os.Readlink(next)
			if err != nil {
				return "", false, exit.New(exit.Usage, "S-6: cannot read a symbolic link on the path")
			}
			// ".." after a later hop would resolve differently from filepath.Join.
			for _, e := range strings.Split(t, "/") {
				if e == ".." {
					return "", false, exit.New(exit.Usage, "S-6: a symbolic link target on the path contains \"..\"")
				}
			}
			if !filepath.IsAbs(t) {
				t = filepath.Join(cur, t)
			}
			return filepath.Join(append([]string{t}, parts[i+1:]...)...), true, nil
		}
		cur = next
	}
	return p, false, nil
}

func under(p, root string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// checkChain walks from p all the way up to "/". Entries at or below root (the
// home) must be owned by the user; entries above it by the user or root. The
// file (fileIsFirst) must be owned by the user. Symlink components are checked
// for ownership only (their mode bits are meaningless); the directories holding
// them are fully checked. orig and hop only label messages.
func checkChain(p, root string, fileIsFirst bool, orig string, hop int) error {
	uid := uint32(os.Geteuid())
	for first := true; ; first = false {
		role := "a directory above it"
		switch {
		case first && fileIsFirst:
			role = "the target file"
		case first:
			role = "a path component"
		}
		fail := func(what string) error {
			return exit.New(exit.Usage, "S-6: for %s (symlink stage %d), %s %s", orig, hop+1, role, what)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return fail("cannot be inspected")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return exit.New(exit.Local, "S-6: no ownership information for %s", orig)
		}
		isFile := first && fileIsFirst
		switch {
		case st.Uid == uid:
		case st.Uid == 0 && !isFile && !under(p, root):
		default:
			return fail("is not owned by the user")
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if fi.Mode().Perm()&0o022 != 0 {
				return fail("is group- or world-writable")
			}
			w, err := aclGrantsWrite(p)
			if err != nil {
				return exit.New(exit.Usage, "S-6: for %s (symlink stage %d), cannot inspect ACL of %s", orig, hop+1, role)
			}
			if w {
				return fail("has an ACL entry that grants write access")
			}
		}
		if p == "/" {
			return nil
		}
		p = filepath.Dir(p)
	}
}
