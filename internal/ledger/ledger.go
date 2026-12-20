// Package ledger keeps the token ledger (SPEC 9.2 "Ledger entry") in a
// kv.Store: service "sandbox-gh-token-ledger", account
// "<binding-id>/<entry-id>" (the entry ID is 16 random hex, never derived from
// the token), value the entry's JSON.
//
// Every operation holds the domain's ledger lock (lock.Ledger) around one
// ledger read or write and nothing else; callers never hold it during GitHub
// I/O. Errors are composed from fixed text and identifiers; the token and the
// store's error text never appear in them.
package ledger

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Service is the kv service of ledger items.
const Service = "sandbox-gh-token-ledger"

// Purpose is what a ledgered token was minted for.
type Purpose string

const (
	Candidate Purpose = "candidate"
	Emitted   Purpose = "emitted"
	Lookup    Purpose = "lookup"
	Rejected  Purpose = "rejected"
)

// RevState is an entry's revocation state.
type RevState string

const (
	Live     RevState = "live"
	Revoking RevState = "revoking"
	Done     RevState = "done"
)

// Entry is one ledgered token. LastError is a fixed enum string ("http-404",
// "unavailable", ...), never response text.
type Entry struct {
	ID           string     `json:"id"`
	Token        string     `json:"token"`
	Kind         string     `json:"kind"`
	BindingID    string     `json:"binding_id"`
	Purpose      Purpose    `json:"purpose"`
	ClientID     string     `json:"client_id"`
	ParentSHA256 string     `json:"parent_sha256"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at"`
	State        RevState   `json:"state"`
	LastError    string     `json:"last_error"`
}

// Ledger is a domain's ledger: its items in KV, its lock in LocksDir.
type Ledger struct {
	KV       kv.Store
	LocksDir string
}

var (
	idRe       = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sha256Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	clientIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	httpErrRe  = regexp.MustCompile(`^http-[1-5][0-9][0-9]$`)
)

// lastErrors are the fixed LastError values besides "" and http-<status>.
var lastErrors = map[string]bool{
	"unavailable": true, // network error, timeout, 5xx, rate limit
	"rejected":    true, // credentials confirmed rejected
	"locked":      true, // a store was locked
	"local":       true, // local operational error
}

// NewID returns a fresh entry ID: 16 random lowercase hex digits.
func NewID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", exit.New(exit.Local, "token ledger: no randomness for an entry ID")
	}
	return hex.EncodeToString(b[:]), nil
}

func invalid(field string) error {
	return exit.New(exit.Local, "token ledger: invalid entry (%s)", field)
}

func (e Entry) validate() error {
	if !idRe.MatchString(e.ID) {
		return invalid("id")
	}
	if names.BindingID(e.BindingID) != nil {
		return invalid("binding_id")
	}
	// The token is opaque: any non-empty value (JSON escapes it), so even a
	// malformed mint's token can be held for revocation.
	if e.Token == "" {
		return invalid("token")
	}
	sum := sha256.Sum256([]byte(e.Token))
	if strings.Contains(e.ID, hex.EncodeToString(sum[:])[:8]) {
		return invalid("id derived from the token")
	}
	switch e.Kind {
	case "user":
		if !clientIDRe.MatchString(e.ClientID) {
			return invalid("client_id")
		}
		if !sha256Re.MatchString(e.ParentSHA256) {
			return invalid("parent_sha256")
		}
	case "installation":
		if e.ClientID != "" || e.ParentSHA256 != "" {
			return invalid("client_id")
		}
	default:
		return invalid("kind")
	}
	switch e.Purpose {
	case Candidate, Emitted, Lookup, Rejected:
	default:
		return invalid("purpose")
	}
	switch e.State {
	case Live, Revoking, Done:
	default:
		return invalid("state")
	}
	if e.CreatedAt.IsZero() {
		return invalid("created_at")
	}
	if e.ExpiresAt != nil && e.ExpiresAt.IsZero() {
		return invalid("expires_at")
	}
	if e.LastError != "" && !lastErrors[e.LastError] && !httpErrRe.MatchString(e.LastError) {
		return invalid("last_error")
	}
	return nil
}

func account(bindingID, id string) string { return bindingID + "/" + id }

func marshal(e Entry) ([]byte, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return nil, exit.New(exit.Local, "token ledger: cannot encode an entry")
	}
	return b, nil
}

func unmarshal(b []byte) (Entry, error) {
	var e Entry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || dec.More() {
		return Entry{}, exit.New(exit.Local, "token ledger: an entry is not valid JSON of the expected shape")
	}
	if err := e.validate(); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// storeErr replaces a store error by fixed text, keeping its exit code; the
// refusal of undetermined cause keeps its exact message (SPEC S-1).
func storeErr(err error, what string) error {
	if kv.IsRefusedUnknown(err) {
		return kv.RefusedUnknown()
	}
	if exit.CodeOf(err) == exit.Locked {
		return exit.New(exit.Locked, "token ledger: cannot %s: the keychain file is locked or missing (run unlock, or setup)", what)
	}
	return exit.New(exit.CodeOf(err), "token ledger: cannot %s", what)
}

func (l Ledger) locked(fn func() error) error {
	lk, err := lock.Ledger(l.LocksDir)
	if err != nil {
		return err
	}
	defer lk.Release()
	return fn()
}

// get reads one entry; the caller holds the lock.
func (l Ledger) get(bindingID, id string) (Entry, bool, error) {
	if names.BindingID(bindingID) != nil || !idRe.MatchString(id) {
		return Entry{}, false, exit.New(exit.Local, "token ledger: invalid entry reference")
	}
	b, ok, err := l.KV.Get(Service, account(bindingID, id))
	if err != nil {
		return Entry{}, false, storeErr(err, "read an entry")
	}
	if !ok {
		return Entry{}, false, nil
	}
	e, err := unmarshal(b)
	if err != nil {
		return Entry{}, false, err
	}
	if e.BindingID != bindingID || e.ID != id {
		return Entry{}, false, exit.New(exit.Local, "token ledger: entry %s/%s holds another entry", bindingID, id)
	}
	return e, true, nil
}

func (l Ledger) put(e Entry) error {
	b, err := marshal(e)
	if err != nil {
		return err
	}
	if err := l.KV.Put(Service, account(e.BindingID, e.ID), b); err != nil {
		if kv.IsStranded(err) {
			return exit.New(exit.Local, "token ledger: cannot write entry %s: it landed in another keychain and could not be removed there; remove item %s/%s from the default keychain", account(e.BindingID, e.ID), Service, account(e.BindingID, e.ID))
		}
		return storeErr(err, "write an entry")
	}
	return nil
}

// Add stores a new entry; an existing entry with the same ID is an error.
func (l Ledger) Add(e Entry) error {
	if err := e.validate(); err != nil {
		return err
	}
	return l.locked(func() error {
		_, ok, err := l.get(e.BindingID, e.ID)
		if err != nil {
			return err
		}
		if ok {
			return exit.New(exit.Local, "token ledger: entry %s/%s exists already", e.BindingID, e.ID)
		}
		return l.put(e)
	})
}

var purposeNext = map[Purpose][]Purpose{
	Candidate: {Emitted, Rejected},
	Emitted:   {Rejected},
}

var stateNext = map[RevState][]RevState{
	Live:     {Revoking, Done},
	Revoking: {Done},
}

func allowed[T comparable](next map[T][]T, from, to T) bool {
	if from == to {
		return true
	}
	for _, n := range next[from] {
		if n == to {
			return true
		}
	}
	return false
}

// checkUpdate allows changes to purpose, state, last error and a first
// expires_at only; purpose and state move only forward.
func checkUpdate(old, e Entry) error {
	if old.Token != e.Token || old.Kind != e.Kind || old.ClientID != e.ClientID ||
		old.ParentSHA256 != e.ParentSHA256 || !old.CreatedAt.Equal(e.CreatedAt) {
		return exit.New(exit.Local, "token ledger: entry %s/%s: only purpose, state, last error and a first expiry may change", e.BindingID, e.ID)
	}
	if old.ExpiresAt != nil && (e.ExpiresAt == nil || !old.ExpiresAt.Equal(*e.ExpiresAt)) {
		return exit.New(exit.Local, "token ledger: entry %s/%s: the expiry is fixed once set", e.BindingID, e.ID)
	}
	if !allowed(purposeNext, old.Purpose, e.Purpose) {
		return exit.New(exit.Local, "token ledger: entry %s/%s: purpose %s cannot become %s", e.BindingID, e.ID, old.Purpose, e.Purpose)
	}
	if !allowed(stateNext, old.State, e.State) {
		return exit.New(exit.Local, "token ledger: entry %s/%s: state %s cannot become %s", e.BindingID, e.ID, old.State, e.State)
	}
	return nil
}

// Update replaces an existing entry, enforcing the allowed transitions.
func (l Ledger) Update(e Entry) error {
	if err := e.validate(); err != nil {
		return err
	}
	return l.locked(func() error {
		old, ok, err := l.get(e.BindingID, e.ID)
		if err != nil {
			return err
		}
		if !ok {
			return exit.New(exit.Local, "token ledger: entry %s/%s does not exist", e.BindingID, e.ID)
		}
		if err := checkUpdate(old, e); err != nil {
			return err
		}
		return l.put(e)
	})
}

// Get returns one entry, or ok=false if absent.
func (l Ledger) Get(bindingID, id string) (e Entry, ok bool, err error) {
	err = l.locked(func() error {
		e, ok, err = l.get(bindingID, id)
		return err
	})
	return e, ok, err
}

// list reads every entry whose binding matches keep; the caller holds the lock.
// An item whose account is not "<binding-id>/<entry-id>" is an error.
func (l Ledger) list(keep func(bindingID string) bool) ([]Entry, error) {
	accs, err := l.KV.Accounts(Service)
	if err != nil {
		return nil, storeErr(err, "list entries")
	}
	var out []Entry
	for _, a := range accs {
		b, id, ok := strings.Cut(a, "/")
		if !ok || names.BindingID(b) != nil || !idRe.MatchString(id) {
			return nil, exit.New(exit.Local, "token ledger: an item has an unexpected account name")
		}
		if !keep(b) {
			continue
		}
		e, found, err := l.get(b, id)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, e)
		}
	}
	return out, nil
}

// ForBinding returns the entries of one binding.
func (l Ledger) ForBinding(id string) (out []Entry, err error) {
	if names.BindingID(id) != nil {
		return nil, exit.New(exit.Local, "token ledger: invalid binding ID")
	}
	err = l.locked(func() error {
		out, err = l.list(func(b string) bool { return b == id })
		return err
	})
	return out, err
}

// Bindings returns the IDs of the bindings that have entries, sorted,
// from the item names alone: no value is decoded, so an unreadable item
// of one binding hides no other (reap's inventory). An item whose account
// is not "<binding-id>/<entry-id>" is an error, as for every listing.
func (l Ledger) Bindings() (ids []string, err error) {
	err = l.locked(func() error {
		accs, err := l.KV.Accounts(Service)
		if err != nil {
			return storeErr(err, "list entries")
		}
		seen := map[string]bool{}
		for _, a := range accs {
			b, id, ok := strings.Cut(a, "/")
			if !ok || names.BindingID(b) != nil || !idRe.MatchString(id) {
				return exit.New(exit.Local, "token ledger: an item has an unexpected account name")
			}
			if !seen[b] {
				seen[b] = true
				ids = append(ids, b)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return ids, nil
}

// All returns every entry of the domain.
func (l Ledger) All() (out []Entry, err error) {
	err = l.locked(func() error {
		out, err = l.list(func(string) bool { return true })
		return err
	})
	return out, err
}

// WithAll reads every entry of the domain and calls fn with them while the
// ledger lock is still held, so nothing changes the ledger between the read
// and what fn does (setup's retention deletes a client secret there). fn
// must not take another lock or do network I/O.
func (l Ledger) WithAll(fn func([]Entry) error) error {
	return l.locked(func() error {
		out, err := l.list(func(string) bool { return true })
		if err != nil {
			return err
		}
		return fn(out)
	})
}

// Delete removes an entry whose stored state is done; deleting a live or
// revoking entry would lose a token that still needs revocation.
func (l Ledger) Delete(e Entry) error {
	return l.locked(func() error {
		old, ok, err := l.get(e.BindingID, e.ID)
		if err != nil || !ok {
			return err
		}
		if old.State != Done {
			return exit.New(exit.Local, "token ledger: entry %s/%s is not done and cannot be deleted", e.BindingID, e.ID)
		}
		if err := l.KV.Delete(Service, account(e.BindingID, e.ID)); err != nil {
			return storeErr(err, "delete an entry")
		}
		return nil
	})
}
