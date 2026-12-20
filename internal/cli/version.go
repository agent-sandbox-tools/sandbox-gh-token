package cli

import (
	"fmt"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// Set from main (ldflags -X main.version / main.commit).
var (
	Version = "dev"
	Commit  = "dev"
)

func runVersion(io IO) int {
	if _, err := fmt.Fprintf(io.Stdout, "sandbox-gh-token %s %s\n", Version, Commit); err != nil {
		return fail(io, exit.Local, "version: cannot write to stdout")
	}
	return 0
}
