//go:build !darwin && !testhooks

package cli

import "testing"

func checkPlatformKeychain(t *testing.T, kc Keychain) {
	if kc != nil {
		t.Fatalf("a host other than the Mac has no keychain file, got %T", kc)
	}
}
