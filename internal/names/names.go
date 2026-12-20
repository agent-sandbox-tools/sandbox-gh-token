// Package names holds the grammars for every identifier the tool turns into a
// path, a command line argument or a map key (SPEC 6.4 "Path components", 8.2).
package names

import (
	"regexp"
	"sort"
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

var (
	sandboxRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	domainRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	helperRe  = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	ownerRe   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// Sandbox validates a sandbox name. Messages never echo the input.
func Sandbox(s string) error {
	if !sandboxRe.MatchString(s) {
		return exit.New(exit.Usage, "invalid sandbox name: must match ^[a-z0-9][a-z0-9-]{0,62}$")
	}
	return nil
}

// Domain validates a domain name; "owner" is reserved.
func Domain(s string) error {
	if !domainRe.MatchString(s) || s == "owner" {
		return exit.New(exit.Usage, "invalid domain name: must match ^[a-z][a-z0-9-]{0,30}$ and not be \"owner\"")
	}
	return nil
}

// BindingID validates a binding ID (a lowercase UUID).
func BindingID(s string) error {
	if !uuidRe.MatchString(s) {
		return exit.New(exit.Usage, "invalid binding ID: must be a lowercase UUID")
	}
	return nil
}

// HelperPath validates the absolute helper path registered with sbx.
func HelperPath(s string) error {
	if !helperRe.MatchString(s) {
		return exit.New(exit.Usage, "invalid helper path: must match ^/[A-Za-z0-9._/-]+$")
	}
	return nil
}

// Repo is a repository in canonical (lowercase) form.
type Repo struct{ Owner, Name string }

func (r Repo) String() string { return r.Owner + "/" + r.Name }

// ParseRepo parses "owner/name" and lowercases it.
func ParseRepo(s string) (Repo, error) {
	owner, name, ok := strings.Cut(s, "/")
	if !ok || !ownerRe.MatchString(owner) || !repoRe.MatchString(name) || name == "." || name == ".." {
		return Repo{}, exit.New(exit.Usage, "invalid repository: must be owner/name")
	}
	return Repo{strings.ToLower(owner), strings.ToLower(name)}, nil
}

// CanonicalSet parses, lowercases, sorts and deduplicates; empty is an error.
func CanonicalSet(in []string) ([]Repo, error) {
	if len(in) == 0 {
		return nil, exit.New(exit.Usage, "repository set is empty")
	}
	seen := map[Repo]bool{}
	var out []Repo
	for _, s := range in {
		r, err := ParseRepo(s)
		if err != nil {
			return nil, err
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}
