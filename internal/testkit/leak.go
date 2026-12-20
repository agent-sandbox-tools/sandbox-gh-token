package testkit

import (
	"bytes"
	"testing"
)

// AssertNoLeak fails the test if any canary occurs in data. The label names
// the place that was checked; the canary itself is not printed in full.
func AssertNoLeak(t testing.TB, label string, data ...[]byte) {
	t.Helper()
	for _, d := range data {
		for _, c := range AllCanaries() {
			if bytes.Contains(d, []byte(c)) {
				t.Errorf("%s: canary %q... leaked", label, c[:8])
			}
		}
	}
}
