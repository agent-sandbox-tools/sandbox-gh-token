//go:build darwin

// kcread is a test helper built as a separate binary: it reads one item with
// keychain.File.Get and compares it with stdin. Exit 0 equal, 1 different or
// absent, otherwise the error's exit code. It prints nothing.
package main

import (
	"bytes"
	"io"
	"os"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/keychain"
)

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	want, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	got, ok, err := keychain.File{Path: os.Args[1]}.Get(os.Args[2], os.Args[3])
	if err != nil {
		os.Exit(int(exit.CodeOf(err)))
	}
	if !ok || !bytes.Equal(got, want) {
		os.Exit(1)
	}
}
