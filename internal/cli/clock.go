package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
)

// clock is the token routine's and the lifecycle's clock: time.Now. A
// -tags testhooks build shifts it by the hooks file's "clock_offset"
// override (a Go duration; the e2e tests reap past register's 10 minutes); a
// release build has no override (hooks.Override reports none). A malformed
// offset ends the process like a malformed hooks file.
func clock() func() time.Time {
	v, ok := hooks.Override("clock_offset")
	if !ok {
		return time.Now
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox-gh-token: test hooks file: malformed clock_offset")
		os.Exit(9)
	}
	return func() time.Time { return time.Now().Add(d) }
}
