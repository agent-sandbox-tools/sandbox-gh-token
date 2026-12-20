package lifecycle

import (
	"context"
	"path/filepath"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
)

// Status answers whether a binding of any domain holds sandbox (SPEC 8.1
// `status`): the holding record, or nil if the name is free. It reads only
// the binding records of the owner root, under the name's lifecycle lock;
// the owner root and its directories are created (0700) if absent. The name
// is validated before any path is built (exit 2); an unreadable record or
// two holders is exit 9 with fixed text.
func Status(ctx context.Context, ownerRoot, sandbox string) (*record.Record, error) {
	if err := names.Sandbox(sandbox); err != nil {
		return nil, err
	}
	bindings, locks := filepath.Join(ownerRoot, "bindings"), filepath.Join(ownerRoot, "locks")
	for _, p := range []string{ownerRoot, bindings, locks} {
		if err := fsx.EnsureDir(p, 0o700); err != nil {
			return nil, err
		}
	}
	lk, err := lock.Lifecycle(locks, sandbox)
	if err != nil {
		return nil, err
	}
	defer lk.Release()
	h, err := record.Store{Dir: bindings}.Holder(sandbox)
	if err != nil {
		return nil, scanErr(err, sandbox)
	}
	return h, nil
}
