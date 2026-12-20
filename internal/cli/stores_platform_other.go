//go:build !darwin

package cli

import "github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"

// platformKeychain: hosts other than the Mac keep no keychain file.
func platformKeychain(config.Paths) (Keychain, error) { return nil, nil }
