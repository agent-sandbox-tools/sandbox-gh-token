package cli

import (
	"context"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lifecycle"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
)

// runClose is `close --domain D (--binding B | --sandbox S) [--stop]`
// (SPEC 6.4): nothing on stdout; on failure one line on stderr. The command
// logs its own outcome line (lifecycle.Close).
func runClose(ctx context.Context, io IO, env Env, domain, binding, sandbox string, stop bool) int {
	if (binding == "") == (sandbox == "") {
		return fail(io, exit.Usage, "close: give exactly one of --binding and --sandbox")
	}
	if binding != "" {
		if err := names.BindingID(binding); err != nil {
			return failErr(io, err)
		}
	} else if err := names.Sandbox(sandbox); err != nil {
		return failErr(io, err)
	}
	d, err := openDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	if err := d.close(ctx, binding, sandbox, stop); err != nil {
		return failErr(io, err)
	}
	return 0
}

// lazySbx finds the sbx binary at its first call, so a missing sbx fails
// close at its inventory (step 2, exit 9), after step 1.
type lazySbx struct {
	find func() (string, error)
	bin  string
}

func (l *lazySbx) client() (sbx.Exec, error) {
	if l.bin == "" {
		b, err := l.find()
		if err != nil {
			return sbx.Exec{}, err
		}
		l.bin = b
	}
	return sbx.Exec{Bin: l.bin}, nil
}

func (l *lazySbx) List(ctx context.Context) ([]sbx.Sandbox, error) {
	c, err := l.client()
	if err != nil {
		return nil, err
	}
	return c.List(ctx)
}

func (l *lazySbx) Mounts(ctx context.Context, sandbox string) ([]string, error) {
	c, err := l.client()
	if err != nil {
		return nil, err
	}
	return c.Mounts(ctx, sandbox)
}

func (l *lazySbx) Version(ctx context.Context) ([]string, error) {
	c, err := l.client()
	if err != nil {
		return nil, err
	}
	return c.Version(ctx)
}

func (l *lazySbx) GlobalGitHubSecret(ctx context.Context) (bool, error) {
	c, err := l.client()
	if err != nil {
		return false, err
	}
	return c.GlobalGitHubSecret(ctx)
}

func (l *lazySbx) ScopedGitHubSecret(ctx context.Context, sandbox string) (bool, error) {
	c, err := l.client()
	if err != nil {
		return false, err
	}
	return c.ScopedGitHubSecret(ctx, sandbox)
}

func (l *lazySbx) SecretSet(ctx context.Context, sandbox, command string) error {
	c, err := l.client()
	if err != nil {
		return err
	}
	return c.SecretSet(ctx, sandbox, command)
}

func (l *lazySbx) SecretRm(ctx context.Context, sandbox string) error {
	c, err := l.client()
	if err != nil {
		return err
	}
	return c.SecretRm(ctx, sandbox)
}

func (l *lazySbx) Stop(ctx context.Context, sandbox string) error {
	c, err := l.client()
	if err != nil {
		return err
	}
	return c.Stop(ctx, sandbox)
}

// sbx is the sbx client: Env.SbxBin, else Env.SbxFind, else sbx.Find, the
// binary located at the first call.
func (d *dom) sbx() sbx.Client {
	if d.env.SbxBin != "" {
		return sbx.Exec{Bin: d.env.SbxBin}
	}
	find := d.env.SbxFind
	if find == nil {
		find = sbx.Find
	}
	return &lazySbx{find: find}
}

func (d *dom) close(ctx context.Context, binding, sandbox string, stop bool) error {
	kc, err := d.keychain()
	if err != nil {
		return err
	}
	if kc == nil {
		return exit.New(exit.Usage, "this host keeps no keychain file for the domain")
	}
	s := d.sbx()
	deps := d.flowDeps(kc)
	return lifecycle.Close(ctx, deps, s, d.name, binding, sandbox, lifecycle.CloseOpts{Stop: stop})
}
