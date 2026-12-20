//go:build darwin && testhooks

package e2e

import (
	"strings"
	"testing"
)

// The metadata exception is emitted only with filters: without one it would
// allow the metadata of every path, the real home's included.
func TestProfileMetadataRuleHasFilters(t *testing.T) {
	for _, c := range []struct {
		name, root string
		want       string // the metadata rule, "" if none
	}{
		{"root inside the home", "/Users/u/sgt-e2e", `(allow file-read-metadata file-read-xattr (literal "/Users/u/sgt-e2e") (literal "/Users/u"))`},
		{"root outside the home (profile writer only; baseRoot refuses it)", "/Volumes/e2e/sgt", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			text, err := profileText("/Users/u", c.root+"/r12345", c.root, []string{"/bin/ls"})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range strings.Split(text, "\n") {
				if strings.Contains(l, "file-read-metadata") {
					got = append(got, l)
				}
			}
			switch {
			case c.want == "" && len(got) != 0:
				t.Errorf("metadata rules %q, want none", got)
			case c.want != "" && (len(got) != 1 || got[0] != c.want):
				t.Errorf("metadata rules %q, want %q", got, c.want)
			}
		})
	}
}

// Unix-socket connects under the real home are refused (killed) outside the
// temporary home, after the general unix-socket allowance (the last matching
// rule decides); selfCheck proves both against live sockets.
func TestProfileRefusesRealHomeSockets(t *testing.T) {
	text, err := profileText("/Users/u", "/Users/u/sgt-e2e/r12345", "/Users/u/sgt-e2e", []string{"/bin/ls"})
	if err != nil {
		t.Fatal(err)
	}
	allow := strings.Index(text, "(allow network-outbound (remote unix-socket))\n")
	deny := strings.Index(text, `(deny network-outbound (require-all (subpath "/Users/u") (require-not (subpath "/Users/u/sgt-e2e/r12345"))) (with send-signal SIGKILL))`+"\n")
	if allow < 0 || deny < 0 || deny < allow {
		t.Errorf("no unix-socket refusal for the real home after the allowance:\n%s", text)
	}
}
