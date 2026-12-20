//go:build darwin

package cli

import (
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/keychain"
)

// platformKeychain is the domain's keychain file.
func platformKeychain(p config.Paths) (Keychain, error) {
	return keychain.File{Path: p.Keychain}, nil
}
