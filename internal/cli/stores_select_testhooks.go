//go:build testhooks

package cli

import (
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

// defaultKeychain honours the "keychain" override "file:<dir>": a
// kv.FileKeychain in <dir> instead of the keychain file.
func defaultKeychain(p config.Paths) (Keychain, error) {
	if v, ok := hooks.Override("keychain"); ok {
		dir, isFile := strings.CutPrefix(v, "file:")
		if !isFile || dir == "" {
			return nil, exit.New(exit.Local, "test hooks: the keychain override must be file:<dir>")
		}
		return kv.FileKeychain{FileStore: kv.FileStore{Dir: dir}}, nil
	}
	return platformKeychain(p)
}
