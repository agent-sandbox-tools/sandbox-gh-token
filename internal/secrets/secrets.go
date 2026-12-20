// Package secrets keeps the interactive Apps' client secrets per client ID
// (SPEC 9.2 "Client secrets") in a kv.Store: service
// "sandbox-gh-token-client-secret", account = client ID.
//
// Errors are composed from fixed text and the client ID; neither the secret
// nor the store's error text ever appears in them.
package secrets

import (
	"regexp"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
)

// Service is the kv service of client secret items.
const Service = "sandbox-gh-token-client-secret"

// Store holds client secrets in KV.
type Store struct{ KV kv.Store }

var clientIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`) // as config accepts it

func checkID(clientID string) error {
	if !clientIDRe.MatchString(clientID) {
		return exit.New(exit.Usage, "client secrets: invalid client ID")
	}
	return nil
}

// storeErr replaces a store error by fixed text, keeping its exit code; the
// refusal of undetermined cause keeps its exact message (SPEC S-1).
func storeErr(err error, what string) error {
	if kv.IsRefusedUnknown(err) {
		return kv.RefusedUnknown()
	}
	if exit.CodeOf(err) == exit.Locked {
		return exit.New(exit.Locked, "client secrets: cannot %s: the keychain file is locked or missing (run unlock, or setup)", what)
	}
	return exit.New(exit.CodeOf(err), "client secrets: cannot %s", what)
}

// Put stores the secret of clientID (confirmed by the store's read-back).
func (s Store) Put(clientID string, secret []byte) error {
	if err := checkID(clientID); err != nil {
		return err
	}
	if len(secret) == 0 {
		return exit.New(exit.Usage, "client secrets: the secret of client ID %s is empty", clientID)
	}
	if err := s.KV.Put(Service, clientID, secret); err != nil {
		if kv.IsStranded(err) {
			return exit.New(exit.Local, "client secrets: cannot store the secret of client ID %s: it landed in another keychain and could not be removed there; remove item %s/%s from the default keychain", clientID, Service, clientID)
		}
		return storeErr(err, "store the secret of client ID "+clientID)
	}
	return nil
}

// Get returns the secret of clientID; an absent secret is exit 2 (run setup).
func (s Store) Get(clientID string) ([]byte, error) {
	if err := checkID(clientID); err != nil {
		return nil, err
	}
	v, ok, err := s.KV.Get(Service, clientID)
	if err != nil {
		return nil, storeErr(err, "read the secret of client ID "+clientID)
	}
	if !ok || len(v) == 0 {
		return nil, exit.New(exit.Usage, "client secrets: no secret stored for client ID %s; run setup", clientID)
	}
	return v, nil
}

// Delete removes the secret of clientID; an absent secret is not an error.
func (s Store) Delete(clientID string) error {
	if err := checkID(clientID); err != nil {
		return err
	}
	if err := s.KV.Delete(Service, clientID); err != nil {
		return storeErr(err, "delete the secret of client ID "+clientID)
	}
	return nil
}

// List returns the client IDs that have a stored secret, sorted.
func (s Store) List() ([]string, error) {
	ids, err := s.KV.Accounts(Service)
	if err != nil {
		return nil, storeErr(err, "list the stored secrets")
	}
	for _, id := range ids {
		if !clientIDRe.MatchString(id) {
			return nil, exit.New(exit.Local, "client secrets: an item has an unexpected account name")
		}
	}
	return ids, nil
}

// Referenced returns the client IDs that keep their secret (SPEC 9.2): those
// of bindings that are not closed and of ledger entries not yet done, also
// when the entry's binding record is gone.
func Referenced(recs []record.Record, entries []ledger.Entry) map[string]bool {
	ref := map[string]bool{}
	for _, r := range recs {
		if r.State != record.Closed && r.Issuer.ClientID != "" {
			ref[r.Issuer.ClientID] = true
		}
	}
	for _, e := range entries {
		if e.State != ledger.Done && e.ClientID != "" {
			ref[e.ClientID] = true
		}
	}
	return ref
}
