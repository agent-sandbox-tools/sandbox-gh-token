//go:build !testhooks

package cli

import "github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"

// defaultKeychain is the production selection: the real keychain file only.
func defaultKeychain(p config.Paths) (Keychain, error) { return platformKeychain(p) }
