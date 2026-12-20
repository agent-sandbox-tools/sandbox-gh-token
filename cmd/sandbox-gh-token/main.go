package main

import (
	"context"
	"io"
	"log"
	"os"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/cli"
)

var (
	version = "dev"
	commit  = "dev"
)

// init discards the standard logger for the whole process: Go's HTTP
// transport logs through it (for example the raw bytes of unsolicited data on
// a fresh connection), and every diagnostic must be composed by this tool.
func init() { log.SetOutput(io.Discard) }

func main() {
	cli.Version, cli.Commit = version, commit
	os.Exit(cli.Run(context.Background(), os.Args[1:], cli.StdIO()))
}
