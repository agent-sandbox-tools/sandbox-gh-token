package cli

import (
	"context"
	"fmt"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lifecycle"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// runStatus is `status --sandbox S` (SPEC 8.1): daemon-wide, no domain. It
// prints `free` (exit 0) or `held <domain> <binding-id> <state>` (exit 3);
// it reads only the binding records of the owner root and no domain store.
func runStatus(ctx context.Context, io IO, env Env, sandbox string) int {
	if sandbox == "" {
		return fail(io, exit.Usage, "status: --sandbox is required")
	}
	if err := names.Sandbox(sandbox); err != nil {
		return failErr(io, err)
	}
	home, err := env.home()
	if err != nil {
		return failErr(io, err)
	}
	// The owner root does not depend on the domain.
	h, err := lifecycle.Status(ctx, config.MacPaths(home, "").OwnerRoot, sandbox)
	if err != nil {
		return failErr(io, err)
	}
	if h == nil {
		if _, err := fmt.Fprintln(io.Stdout, "free"); err != nil {
			return fail(io, exit.Local, "cannot write to stdout")
		}
		return 0
	}
	if _, err := fmt.Fprintf(io.Stdout, "held %s %s %s\n", h.Domain, h.BindingID, h.State); err != nil {
		return fail(io, exit.Local, "cannot write to stdout")
	}
	return int(exit.State)
}
