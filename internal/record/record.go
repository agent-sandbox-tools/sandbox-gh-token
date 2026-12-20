// Package record holds the binding record (SPEC 6.4 "Binding record") and
// its store in the owner root's bindings directory.
package record

import (
	"regexp"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// State is a binding's state.
type State string

const (
	Registering State = "registering"
	Active      State = "active"
	Closing     State = "closing"
	Closed      State = "closed"
)

// Stage is register's durable stage (meaningful while registering).
type Stage string

const (
	Reserved Stage = "reserved"
	Pinned   Stage = "pinned"
	Attached Stage = "attached"
)

var stageOrder = map[Stage]int{Reserved: 1, Pinned: 2, Attached: 3}

// Issuer is the identity that issues the binding's tokens. User kind: the
// interactive App's client ID and the expected user ID.
type Issuer struct {
	AccountLogin   string `json:"account_login"`
	AccountID      int64  `json:"account_id"`
	InstallationID int64  `json:"installation_id"`
	ClientID       string `json:"client_id"`
	UserID         int64  `json:"user_id"`
}

// Record is one binding. Everything but State, Stage, ClosingFrom and RepoIDs
// is fixed at creation; RepoIDs is written once, completely, with stage
// pinned; ClosingFrom is written once, on entering closing. Repos is the
// canonical (lowercase, sorted, unique) repository set.
type Record struct {
	Version     int              `json:"version"`
	BindingID   string           `json:"binding_id"`
	Domain      string           `json:"domain"`
	Sandbox     string           `json:"sandbox"`
	SbxID       string           `json:"sbx_id"`
	Kind        string           `json:"kind"`
	Profile     string           `json:"profile"`
	Repos       []string         `json:"repos"`
	RepoIDs     map[string]int64 `json:"repo_ids"`
	Issuer      Issuer           `json:"issuer"`
	State       State            `json:"state"`
	Stage       Stage            `json:"stage"`
	ClosingFrom State            `json:"closing_from"`
	CreatedAt   time.Time        `json:"created_at"`
}

// Version is the record format version.
const Version = 1

var (
	sbxIDRe    = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	clientIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`) // as config accepts it
)

func bad(field string) error {
	return exit.New(exit.Local, "invalid binding record: %s", field)
}

// validate checks a record on its own: grammars, enums and the invariants
// between state, stage, closing_from and the name → ID mapping.
func (r Record) validate() error {
	if err := r.validateBase(); err != nil {
		return err
	}
	return r.validateMapping()
}

// validateBase is validate without the completeness of the mapping from
// stage pinned on (validateMapping).
func (r Record) validateBase() error {
	if r.Version != Version {
		return bad("version")
	}
	if names.BindingID(r.BindingID) != nil {
		return bad("binding_id")
	}
	if names.Domain(r.Domain) != nil {
		return bad("domain")
	}
	if names.Sandbox(r.Sandbox) != nil {
		return bad("sandbox")
	}
	if !sbxIDRe.MatchString(r.SbxID) {
		return bad("sbx_id")
	}
	if _, err := config.ParseProfile(r.Profile); err != nil {
		return bad("profile")
	}
	if r.CreatedAt.IsZero() {
		return bad("created_at")
	}
	if len(r.Repos) == 0 {
		return bad("repos")
	}
	for i, s := range r.Repos {
		p, err := names.ParseRepo(s)
		if err != nil || p.String() != s || (i > 0 && r.Repos[i-1] >= s) {
			return bad("repos")
		}
		if p.Owner != strings.ToLower(r.Issuer.AccountLogin) {
			return bad("repos")
		}
	}
	is := r.Issuer
	if is.AccountID <= 0 || is.InstallationID <= 0 {
		return bad("issuer")
	}
	switch r.Kind {
	case "user":
		if !clientIDRe.MatchString(is.ClientID) || is.UserID <= 0 {
			return bad("issuer")
		}
	case "installation":
		if is.ClientID != "" || is.UserID != 0 {
			return bad("issuer")
		}
	default:
		return bad("kind")
	}
	stage, ok := stageOrder[r.Stage]
	if !ok {
		return bad("stage")
	}
	switch r.State {
	case Registering, Active:
		if r.ClosingFrom != "" {
			return bad("closing_from")
		}
	case Closing, Closed:
		if r.ClosingFrom != Registering && r.ClosingFrom != Active {
			return bad("closing_from")
		}
	default:
		return bad("state")
	}
	if (r.State == Active || r.ClosingFrom == Active) && r.Stage != Attached {
		return bad("stage")
	}
	// No mapping before stage pinned.
	if stage < stageOrder[Pinned] && len(r.RepoIDs) > 0 {
		return bad("repo_ids")
	}
	return nil
}

// validateMapping checks that from stage pinned on the name → ID mapping is
// complete and exact: one positive ID for every member, nothing else.
func (r Record) validateMapping() error {
	if stageOrder[r.Stage] < stageOrder[Pinned] {
		return nil
	}
	if len(r.RepoIDs) == 0 || len(r.RepoIDs) != len(r.Repos) {
		return bad("repo_ids")
	}
	for _, s := range r.Repos {
		if r.RepoIDs[s] <= 0 {
			return bad("repo_ids")
		}
	}
	return nil
}

// transition checks a commit of next over the committed prev.
func transition(prev, next Record) error {
	if next.Version != prev.Version || next.BindingID != prev.BindingID || next.Domain != prev.Domain ||
		next.Sandbox != prev.Sandbox || next.SbxID != prev.SbxID || next.Kind != prev.Kind ||
		next.Profile != prev.Profile || next.Issuer != prev.Issuer || !next.CreatedAt.Equal(prev.CreatedAt) ||
		!sameStrings(next.Repos, prev.Repos) {
		return exit.New(exit.Local, "internal error: a fixed field of a binding record would change")
	}
	if len(prev.RepoIDs) > 0 && !sameIDs(next.RepoIDs, prev.RepoIDs) {
		return exit.New(exit.Local, "internal error: the pinned repository IDs of a binding record would change")
	}
	if prev.ClosingFrom != "" && next.ClosingFrom != prev.ClosingFrom {
		return exit.New(exit.Local, "internal error: closing_from of a binding record would change")
	}
	ok := false
	switch prev.State {
	case Registering:
		ok = next.State == Registering || next.State == Active || next.State == Closing
	case Active:
		ok = next.State == Active || next.State == Closing
	case Closing:
		ok = next.State == Closing || next.State == Closed
	}
	if !ok {
		return exit.New(exit.Local, "internal error: binding state %s cannot become %s", prev.State, next.State)
	}
	if next.State == Closing && prev.State != Closing && next.ClosingFrom != prev.State {
		return exit.New(exit.Local, "internal error: closing_from must be the state left")
	}
	// register's stages are committed one at a time, each while the record
	// stays registering: the mapping arrives exactly with pinned, and only a
	// committed attached record can become active.
	if next.Stage != prev.Stage && (prev.State != Registering || next.State != Registering ||
		stageOrder[next.Stage] != stageOrder[prev.Stage]+1) {
		return exit.New(exit.Local, "internal error: register stage %s cannot become %s", prev.Stage, next.Stage)
	}
	if next.State == Active && prev.State == Registering && prev.Stage != Attached {
		return exit.New(exit.Local, "internal error: only a record at stage attached can become active")
	}
	return nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameIDs(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range b {
		if w, ok := a[k]; !ok || w != v {
			return false
		}
	}
	return true
}
