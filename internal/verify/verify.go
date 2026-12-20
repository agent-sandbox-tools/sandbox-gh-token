// Package verify proves, before a user-kind child token is emitted, that it
// reaches exactly the pinned repositories with exactly the profile's
// permissions (SPEC 7.3, user kind). It only reads: it never mints, revokes or
// writes; the caller withholds and revokes a child that does not pass.
//
// Order (SPEC 7.3): local checks on the scoped response, then the parent's
// universe, then the child's private listing, then the child's behaviour on
// every universe repository.
//
// Precedence: a conclusive mismatch ends verification at once and wins over
// an inconclusive answer found before it. An inconclusive answer is recorded
// (the first one is reported) and verification goes on, so a later mismatch
// can still win. Affirmative evidence counts from every item actually observed,
// also in an incomplete listing or one with a duplicate ID (a public repository
// in the universe, an unpinned repository in the child's listing, the child's
// answers on the observed universe repositories); conclusions from absence (a
// pinned ID missing from a listing) need a complete, duplicate-free listing.
// A repository of the universe seen as public in any answer is a mismatch
// (S-11). A universe ID listed under two names, or a name (lowercased) listed
// for two IDs, makes a refusal under that name no evidence.
// When GitHub did not answer usably (transport error, timeout, unusable or
// unreadable body, 5xx, 429, rate-limited 403), verification stops at once as
// inconclusive, after judging what was already observed: further requests
// would most likely fail the same way, and each may take the full timeout.
//
// A Result carries a fixed check name and a repository name (lowercase) or a
// numeric ID; never a token or response text.
package verify

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Outcome of a verification. The zero value is not a pass.
type Outcome int

const (
	_ Outcome = iota
	Pass
	Mismatch     // conclusive (exit 6)
	Inconclusive // exit 7
)

func (o Outcome) String() string {
	switch o {
	case Pass:
		return "pass"
	case Mismatch:
		return "mismatch"
	case Inconclusive:
		return "inconclusive"
	}
	return "invalid"
}

// Input is everything one verification needs. Pinned maps the binding's
// repository IDs to their canonical names (used only to name a repository in
// a Result). Child must equal Scoped.Token.
type Input struct {
	Parent, Child string
	// ClientSecret is used only to keep it out of repository labels (S-1);
	// it is never stored or sent.
	ClientSecret   []byte
	InstallationID int64
	Pinned         map[int64]string
	Profile        config.Profile
	Scoped         github.Scoped
	Now            func() time.Time
}

// Result names the first failing check (empty on Pass) and, where one is
// involved, the repository (lowercase name or numeric ID).
type Result struct {
	Outcome Outcome
	Check   string
	Repo    string
}

// Floor is the minimum remaining lifetime of an emitted child.
const Floor = 30 * time.Minute

// ExpectedPermissions is the scoped response's installation.permissions for a
// profile: the profile's permissions plus metadata: read (SPEC 7.1). It returns
// a fresh map, or nil for an invalid profile.
func ExpectedPermissions(p config.Profile) map[string]string {
	switch p {
	case config.Read:
		return map[string]string{"contents": "read", "metadata": "read"}
	case config.Push:
		return map[string]string{"contents": "write", "metadata": "read"}
	case config.PR:
		return map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}
	}
	return nil
}

func mismatch(check, repo string) Result     { return Result{Mismatch, check, repo} }
func inconclusive(check, repo string) Result { return Result{Inconclusive, check, repo} }

// Child verifies a freshly minted child token (SPEC 7.3, user kind).
func Child(ctx context.Context, gh *github.Client, in Input) Result {
	if gh == nil {
		return mismatch("input", "")
	}
	if r := local(in); r.Outcome != 0 {
		return r
	}
	v := &verifier{ctx: ctx, gh: gh, in: in}
	var first Result // first inconclusive answer
	// take folds one step's answer in; it reports whether verification ends.
	take := func(r Result, halt bool) bool {
		switch r.Outcome {
		case Mismatch:
			first = r
			return true
		case Inconclusive:
			if first.Outcome == 0 {
				first = r
			}
			return halt
		}
		return false
	}

	universe, r, halt := v.universe()
	if take(r, halt) {
		return first
	}
	if take(v.childListing()) {
		return first
	}
	for _, repo := range universe { // the observed universe, each ID once
		if take(v.behaviour(repo)) {
			return first
		}
	}
	if first.Outcome != 0 {
		return first
	}
	return Result{Outcome: Pass}
}

// local runs the checks that need no request: the input itself, the token's
// shape (always-checks), the response metadata, expires_at (step 1) and the
// permission map as a whole (step 2).
func local(in Input) Result {
	want := ExpectedPermissions(in.Profile)
	// Child == Parent: the parent credential must never pass as a child (S-4).
	if want == nil || len(in.Pinned) == 0 || in.InstallationID <= 0 || in.Parent == "" ||
		in.Child != in.Scoped.Token || in.Child == in.Parent {
		return mismatch("input", "")
	}
	for id := range in.Pinned {
		if id <= 0 {
			return mismatch("input", "")
		}
	}
	tok := in.Child
	switch {
	case tok == "":
		return mismatch("token-empty", "")
	case !strings.HasPrefix(tok, "ghu_"):
		return mismatch("token-prefix", "")
	case strings.IndexFunc(tok, unicode.IsSpace) >= 0:
		return mismatch("token-whitespace", "")
	case !in.Scoped.MetadataOK:
		return mismatch("metadata", "")
	}
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}
	if in.Scoped.ExpiresAt == nil || in.Scoped.ExpiresAt.Before(now().Add(Floor)) {
		return mismatch("expires-at", "")
	}
	got := in.Scoped.Permissions
	if len(got) != len(want) {
		return mismatch("permissions", "")
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			return mismatch("permissions", "")
		}
	}
	return Result{}
}

type verifier struct {
	ctx   context.Context
	gh    *github.Client
	in    Input
	byID  map[int64]github.Repo // the observed universe
	ambig map[int64]bool        // universe IDs whose name is not unique
}

func (v *verifier) pinned(id int64) bool { _, ok := v.in.Pinned[id]; return ok }

// noAnswer reports whether GitHub did not answer usably: transport error,
// timeout, unusable body, 5xx, 429 or a rate-limited 403.
func noAnswer(res github.Result, err error) bool {
	return err != nil || res.Class == github.Unavailable || res.Class == github.RateLimited
}

func idLabel(id int64) string { return strconv.FormatInt(id, 10) }

// tokenShape matches the start of any GitHub credential, in any case.
var tokenShape = regexp.MustCompile(`(?i)gh[pousr]_|github_pat_`)

// label names a repository: its full_name lowercased (the github package
// admits only names of the repository grammar), or its numeric ID when the
// name could carry a credential (token-shaped, or containing an input token
// or the client secret, S-1).
func (v *verifier) label(r github.Repo) string { return v.safeName(r.FullName, r.ID) }

func (v *verifier) safeName(name string, id int64) string {
	return RepoLabel(name, id, []string{v.in.Parent, v.in.Child}, v.in.ClientSecret)
}

// RepoLabel names a repository in a diagnostic (S-1): name lowercased when
// it is a well-formed owner/name that is not token-shaped and contains
// none of tokens and not clientSecret (case-insensitively), else its
// numeric ID. A caller that holds a credential but cannot pass it must not
// print a name at all.
func RepoLabel(name string, id int64, tokens []string, clientSecret []byte) string {
	n, err := names.ParseRepo(name)
	if err != nil {
		return idLabel(id)
	}
	s := n.String()
	if tokenShape.MatchString(s) || containsFoldBytes(s, clientSecret) {
		return idLabel(id)
	}
	for _, t := range tokens {
		if containsFold(s, t) {
			return idLabel(id)
		}
	}
	return s
}

func containsFold(s, sub string) bool {
	return sub != "" && strings.Contains(s, strings.ToLower(sub))
}

// containsFoldBytes is containsFold for a secret held as bytes; its
// lowercased copy is zeroed after the comparison.
func containsFoldBytes(s string, sub []byte) bool {
	if len(sub) == 0 {
		return false
	}
	low := bytes.ToLower(sub)
	defer clear(low)
	return bytes.Contains([]byte(s), low)
}

// pinnedLabel names a pinned repository by its configured name, under the same
// rule.
func (v *verifier) pinnedLabel(id int64) string { return v.safeName(v.in.Pinned[id], id) }

// listingIncomplete is the inconclusive answer for an incomplete listing. It
// halts when GitHub did not answer usably, including a page that failed with a
// 200 status (unusable or unreadable body).
func listingIncomplete(step string, l github.Listing, res github.Result, err error) (Result, bool) {
	why := l.Why
	if why == "" {
		why = "page-failed"
	}
	halt := noAnswer(res, err) || (why == "page-failed" && res.Class == github.OK)
	return inconclusive(step+"-incomplete/"+why, ""), halt
}

// dedup returns the observed repositories, each ID once (first occurrence),
// the first ID that occurred twice, and the IDs whose name is ambiguous: an
// ID listed under two names, or a name (compared lowercased) listed for two
// IDs.
func dedup(rs []github.Repo) (out []github.Repo, dupID int64, dup bool, ambig map[int64]bool) {
	seen := make(map[int64]string, len(rs))
	byName := make(map[string]int64, len(rs))
	ambig = map[int64]bool{}
	for _, r := range rs {
		name := strings.ToLower(r.FullName)
		if other, ok := byName[name]; ok && other != r.ID {
			ambig[other], ambig[r.ID] = true, true
		}
		byName[name] = r.ID
		if first, ok := seen[r.ID]; ok {
			if first != name {
				ambig[r.ID] = true
			}
			if !dup {
				dupID, dup = r.ID, true
			}
			continue
		}
		seen[r.ID] = name
		out = append(out, r)
	}
	return out, dupID, dup, ambig
}

// universe is step 3: the parent's listing of the installation, complete,
// without duplicate IDs, private only, containing every pinned ID. It returns
// the observed repositories (each ID once) for the behaviour step, also when
// the listing is inconclusive.
func (v *verifier) universe() ([]github.Repo, Result, bool) {
	repos, l, res, err := v.gh.InstallationRepos(v.ctx, v.in.Parent, v.in.InstallationID)
	for _, r := range repos { // every row, duplicates included
		if !r.Private {
			return nil, mismatch("universe-public", v.label(r)), false
		}
	}
	observed, dupID, dup, ambig := dedup(repos)
	v.ambig = ambig
	v.byID = make(map[int64]github.Repo, len(observed))
	for _, r := range observed {
		v.byID[r.ID] = r
	}
	if err != nil || !l.Complete {
		r, halt := listingIncomplete("universe", l, res, err)
		return observed, r, halt
	}
	if dup {
		return observed, inconclusive("universe-duplicate", idLabel(dupID)), false
	}
	for _, id := range sortedPinned(v.in.Pinned) {
		if _, ok := v.byID[id]; !ok {
			return nil, mismatch("universe-pinned-missing", v.pinnedLabel(id)), false
		}
	}
	return observed, Result{}, false
}

// childListing is step 4: the child's private listing is exactly the pinned
// IDs (same count, same IDs, no duplicates).
func (v *verifier) childListing() (Result, bool) {
	repos, l, res, err := v.gh.PrivateUserRepos(v.ctx, v.in.Child)
	observed, dupID, dup, _ := dedup(repos)
	listed := make(map[int64]bool, len(observed))
	for _, r := range repos { // every row, duplicates included
		if !r.Private {
			// a pinned or universe repository is public (S-11); any other
			// public row differs from the pinned set anyway
			return mismatch("child-listing-public", v.label(r)), false
		}
	}
	for _, r := range observed {
		if !v.pinned(r.ID) {
			return mismatch("child-listing-differs", v.label(r)), false
		}
		listed[r.ID] = true
	}
	if err != nil || !l.Complete {
		return listingIncomplete("child-listing", l, res, err)
	}
	if dup {
		return inconclusive("child-listing-duplicate", idLabel(dupID)), false
	}
	for _, id := range sortedPinned(v.in.Pinned) {
		if !listed[id] {
			return mismatch("child-listing-differs", v.pinnedLabel(id)), false
		}
	}
	return Result{}, false
}

// behaviour is step 5 for one universe repository, addressed by the name
// exactly as the parent's listing returned it: a pinned one answers 200 with
// the same ID; any other answers 403 or 404, and that refusal counts only if
// the parent resolves the same name to the same ID now.
func (v *verifier) behaviour(u github.Repo) (Result, bool) {
	owner, name, _ := strings.Cut(u.FullName, "/")
	lbl := v.label(u)
	pinned := v.pinned(u.ID)
	got, res, err := v.gh.GetRepo(v.ctx, v.in.Child, owner, name)
	if noAnswer(res, err) {
		return inconclusive("behaviour-no-answer", lbl), true
	}
	switch res.Class {
	case github.OK:
		if !got.Private {
			// A universe repository answered as public (S-11); a public
			// repository GitHub did not list for us proves nothing.
			if o, ok := v.byID[got.ID]; ok {
				return mismatch("behaviour-public", v.label(o)), false
			}
			return inconclusive("behaviour-other-id", lbl), false
		}
		switch {
		case got.ID != u.ID:
			// The name now addresses another repository. A private 200 for
			// an unpinned ID proves the child reads a repository outside
			// its set (SPEC 7.3), whether or not the parent listed it;
			// a pinned ID is name drift.
			if v.pinned(got.ID) {
				return inconclusive("behaviour-other-id", lbl), false
			}
			if o, ok := v.byID[got.ID]; ok {
				return mismatch("behaviour-outside-readable", v.label(o)), false
			}
			return mismatch("behaviour-outside-readable", v.safeName(got.FullName, got.ID)), false
		case pinned:
			return Result{}, false
		default:
			return mismatch("behaviour-outside-readable", lbl), false
		}
	case github.Forbidden, github.NotFound:
		if v.ambig[u.ID] {
			return inconclusive("behaviour-name-ambiguous", lbl), false
		}
		if pinned {
			return mismatch("behaviour-pinned-refused", lbl), false
		}
		pg, pres, perr := v.gh.GetRepo(v.ctx, v.in.Parent, owner, name)
		if noAnswer(pres, perr) {
			return inconclusive("behaviour-no-answer", lbl), true
		}
		if pres.Class == github.OK && !pg.Private {
			if o, ok := v.byID[pg.ID]; ok { // a universe repository is public (S-11)
				return mismatch("behaviour-public", v.label(o)), false
			}
		}
		if pres.Class != github.OK || pg.ID != u.ID {
			return inconclusive("behaviour-refusal-unconfirmed", lbl), false
		}
		return Result{}, false
	}
	// 401, a redirect or any other status is neither evidence nor a refusal.
	return inconclusive("behaviour-unexpected-status", lbl), false
}

// sortedPinned returns the pinned IDs in ascending order, so the reported
// repository does not depend on map iteration order.
func sortedPinned(m map[int64]string) []int64 {
	ids := make([]int64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
