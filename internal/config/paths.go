package config

import (
	"os/user"
	"path/filepath"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
)

// Paths are the fixed Mac locations (SPEC 9.1, 9.2). StateRoot is
// the tool's state directory, which holds every domain's StateDir and the
// owner root (SPEC S-6: outside every sandbox mount, both ways).
type Paths struct {
	Home, Config, Keychain, StateRoot, StateDir, GhtknDir, StateLocks, Log, OwnerRoot, Bindings, LifecycleLocks, Ghtkn, Binary string
}

// Home returns the user database's home directory, never $HOME (the helper
// inherits the sbx daemon's environment). Only a -tags testhooks build can
// substitute it (hooks.Override is a no-op in release builds).
func Home() (string, error) {
	if h, ok := hooks.Override("home"); ok {
		return h, nil
	}
	u, err := user.Current()
	if err != nil {
		return "", exit.New(exit.Local, "cannot determine the home directory from the user database")
	}
	if !filepath.IsAbs(u.HomeDir) {
		return "", exit.New(exit.Local, "the user database has no absolute home directory")
	}
	return u.HomeDir, nil
}

// MacPaths builds every path for home and domain. Both must be validated by the caller.
// The keychain file lives in the domain's state directory, never under a path
// containing /Library/Keychains, where macOS was measured to pin the tested
// builds' items to the program that wrote them (SPEC 9.2).
func MacPaths(home, domain string) Paths {
	state := filepath.Join(home, "Library", "Application Support", "sandbox-gh-token")
	dom := filepath.Join(state, domain)
	owner := filepath.Join(state, "owner")
	return Paths{
		Home:           home,
		Config:         filepath.Join(home, ".config", "sandbox-gh-token", domain+".yaml"),
		Keychain:       filepath.Join(dom, "sandbox-gh-token-"+domain+".keychain-db"),
		StateRoot:      state,
		StateDir:       dom,
		GhtknDir:       filepath.Join(dom, "ghtkn"),
		StateLocks:     filepath.Join(dom, "locks"),
		Log:            filepath.Join(dom, "sandbox-gh-token.log"),
		OwnerRoot:      owner,
		Bindings:       filepath.Join(owner, "bindings"),
		LifecycleLocks: filepath.Join(owner, "locks"),
		Ghtkn:          filepath.Join(home, ".local", "bin", "ghtkn"),
		Binary:         filepath.Join(home, ".local", "bin", "sandbox-gh-token"),
	}
}
