package cli

import (
	"context"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

const msgTokenTerminal = "token: stdout is a terminal; token prints a credential and runs only as the sbx helper"

// refuseTerminal is SPEC 8.2: token refuses a terminal stdout (exit 2)
// before anything else.
func refuseTerminal(io IO) bool {
	return io.StdoutIsTerminal != nil && io.StdoutIsTerminal()
}

// runToken is the sbx helper (SPEC 8.2): exactly the token on stdout, no
// newline; on failure empty stdout and one line on stderr.
func runToken(ctx context.Context, io IO, env Env, domain, binding string) int {
	if binding == "" {
		return fail(io, exit.Usage, "--binding is required")
	}
	if err := names.BindingID(binding); err != nil {
		return failErr(io, err)
	}
	d, err := openDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	err = d.token(ctx, binding)
	d.logBinding("token", binding, err)
	if err != nil {
		return failErr(io, err)
	}
	return 0
}

func (d *dom) token(ctx context.Context, binding string) error {
	kc, err := d.keychain()
	if err != nil {
		return err
	}
	if kc == nil {
		return exit.New(exit.Usage, "this host keeps no keychain file for the domain")
	}
	deps := d.flowDeps(kc)
	return tokenflow.Run(ctx, deps, d.name, binding, tokenflow.Opts{Out: d.io.Stdout})
}

// logBinding writes the command's outcome line with its binding ID (S-2).
func (d *dom) logBinding(action, binding string, err error) {
	code := exit.CodeOf(err)
	out := logx.OK
	switch {
	case err == nil:
	case code == exit.Usage:
		out = logx.Refused
	default:
		out = logx.Failed
	}
	d.log.Write(logx.Entry{Domain: d.name, BindingID: binding, Action: action, Outcome: out, Exit: int(code)})
}
