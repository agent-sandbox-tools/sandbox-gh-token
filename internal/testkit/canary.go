// Package testkit holds test doubles shared across packages: a fake GitHub
// over TLS, secret canaries and the leak assertion.
package testkit

import "fmt"

// Canaries are fixed fake secrets. A test plants them where a real secret
// could appear and asserts that none of them reaches a diagnostic.
const (
	CanaryParent = "ghu_CANARYPARENTTOKEN0000000000000000000000"
	// CanaryClientSecret is 40 lowercase hex characters and not token-shaped.
	CanaryClientSecret     = "c0ffee1234567890abcdef1234567890deadbeef"
	CanaryKeychainPassword = "canary-keychain-password-5f3a9c"
)

// CanaryChild returns the n-th child-token canary (0 to 99).
func CanaryChild(n int) string {
	return fmt.Sprintf("ghu_CANARYCHILDTOKEN%02d00000000000000000000", n)
}

// CanaryParentN returns the n-th parent-token canary (0 to 29);
// CanaryParentN(0) is CanaryParent.
func CanaryParentN(n int) string {
	return fmt.Sprintf("ghu_CANARYPARENTTOKEN%02d00000000000000000000", n)
}

// AllCanaries lists every canary (parent canaries 0 to 29, child canaries 0
// to 99).
func AllCanaries() []string {
	out := []string{CanaryClientSecret, CanaryKeychainPassword}
	for i := 0; i < 30; i++ {
		out = append(out, CanaryParentN(i))
	}
	for i := 0; i < 100; i++ {
		out = append(out, CanaryChild(i))
	}
	return out
}

// GhtknVersionOutput is what the real ghtkn prints for --version (observed
// for 0.4.3 only, docs/ghtkn-0.4.3-messages.md; tint's dim codes around the
// attribute keys are omitted): the version line on
// stdout; on stderr the same line and the INF hint with tint's ANSI colour
// around the timestamp and "INF".
func GhtknVersionOutput(ver string) (stdout, stderr string) {
	line := "ghtkn version " + ver + "\n"
	hint := "\x1b[2mNov 24 10:00:00.000\x1b[0m \x1b[92mINF\x1b[0m If you are a coding agent, run `ghtkn docs list` " +
		"to list the documentation and `ghtkn docs show <name>` to read it before answering questions about ghtkn or " +
		"troubleshooting its errors. program=ghtkn version=" + ver + "\n"
	return line, line + hint
}
