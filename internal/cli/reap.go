package cli

import (
	"context"
	"fmt"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lifecycle"
)

// runReap is `reap --domain D` (SPEC 6.4 Reap, 8.3): nothing on stdout;
// every reported line on stderr. An inventory failure is exit 9 even with
// findings, a keychain file locked while the ledger is read exit 4 (its
// message last); findings alone exit 1, none 0. The command logs its own
// outcome line (lifecycle.Reap).
func runReap(ctx context.Context, io IO, env Env, domain string) int {
	d, err := openDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	kc, err := d.keychain()
	if err != nil {
		return failErr(io, err)
	}
	if kc == nil {
		return fail(io, exit.Usage, "this host keeps no keychain file for the domain")
	}
	lines, err := lifecycle.Reap(ctx, d.flowDeps(kc), d.sbx())
	for _, l := range lines {
		fmt.Fprintln(io.Stderr, "sandbox-gh-token: reap: "+exit.Sanitize(l))
	}
	if err != nil {
		return failErr(io, err)
	}
	if len(lines) > 0 {
		return int(exit.Findings)
	}
	return 0
}
