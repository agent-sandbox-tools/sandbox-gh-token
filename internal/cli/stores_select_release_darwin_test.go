//go:build darwin && !testhooks

package cli

import (
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/keychain"
)

func checkPlatformKeychain(t *testing.T, kc Keychain) {
	if _, ok := kc.(keychain.File); !ok {
		t.Fatalf("the release selection is %T, want keychain.File", kc)
	}
}
