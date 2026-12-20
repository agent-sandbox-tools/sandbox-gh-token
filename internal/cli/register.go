package cli

import (
	"context"
	"os"
	"path/filepath"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lifecycle"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

// runRegister is `register --domain D --sandbox S --repo owner/name …
// --kind user|installation --profile read|push|pr` (SPEC 6.4, 8.1): the
// binding ID and a newline on stdout; on failure one line on stderr. The
// arguments are checked before the configuration is read (check (a)); the
// command logs its own outcome line (lifecycle.Register).
func runRegister(ctx context.Context, io IO, env Env, domain, sandbox string, repos []string, kind, profile string) int {
	if sandbox == "" {
		return fail(io, exit.Usage, "register: --sandbox is required")
	}
	if err := names.Sandbox(sandbox); err != nil {
		return failErr(io, err)
	}
	set, err := names.CanonicalSet(repos)
	if err != nil {
		return failErr(io, err)
	}
	if kind != "user" && kind != "installation" {
		return fail(io, exit.Usage, "register: --kind must be user or installation")
	}
	p, err := config.ParseProfile(profile)
	if err != nil {
		return failErr(io, err)
	}
	// The domain's configuration is read here (openDomain) for check (a)
	// before anything is written, and again by Register under the
	// configuration lock; Register works on
	// the second copy.
	d, err := openDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	// Register writes the binding ID to stdout itself, under the lifecycle
	// lock.
	if _, err := d.register(ctx, lifecycle.RegisterReq{Sandbox: sandbox, Repos: set, Kind: kind, Profile: p, Protect: env.Protect, Reload: d.loadConfig, Out: io.Stdout}); err != nil {
		return failErr(io, err)
	}
	return 0
}

// executable is the running binary with symlinks resolved.
func (d *dom) executable() (string, error) {
	if d.env.Executable != nil {
		return d.env.Executable()
	}
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// flowDeps are the token routine's collaborators for this domain.
func (d *dom) flowDeps(kc Keychain) tokenflow.Deps {
	return tokenflow.Deps{
		Cfg:     d.cfg,
		Paths:   d.paths,
		Records: record.Store{Dir: d.paths.Bindings},
		KV:      kc,
		Ledger:  ledger.Ledger{KV: kc, LocksDir: d.paths.StateLocks},
		Secrets: secrets.Store{KV: kc},
		Parent:  d.ghtkn(),
		GH:      d.github(),
		Log:     d.log,
		Now:     clock(),
	}
}

func (d *dom) register(ctx context.Context, req lifecycle.RegisterReq) (string, error) {
	exe, err := d.executable()
	if err != nil {
		// Not provably the installed helper: refused like any other.
		exe = ""
	}
	kc, err := d.keychain()
	if err != nil {
		return "", err
	}
	if kc == nil {
		return "", exit.New(exit.Usage, "this host keeps no keychain file for the domain")
	}
	return lifecycle.Register(ctx, d.flowDeps(kc), d.sbx(), exe, req)
}
