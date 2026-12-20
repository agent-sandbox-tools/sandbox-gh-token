// Package kv is the secret item store behind the ledger and the client
// secrets: the domain's keychain file on the Mac (internal/keychain) or, in
// unit tests and -tags testhooks builds, a FileStore.
package kv

import (
	"errors"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// Status is a store's lock state. The zero value is not a valid status.
type Status int

const (
	Unlocked Status = iota + 1
	Locked
	Missing
)

func (s Status) String() string {
	switch s {
	case Unlocked:
		return "unlocked"
	case Locked:
		return "locked"
	case Missing:
		return "missing"
	}
	return "unknown"
}

// Store holds values under (service, account). Errors are *exit.Error with
// fixed text; a locked or missing store is exit 4 and never prompts.
type Store interface {
	Status() (Status, error)                           // never prompts
	Get(service, account string) ([]byte, bool, error) // Locked → exit 4
	Put(service, account string, value []byte) error   // confirmed by a read-back compare
	Delete(service, account string) error              // an absent item is not an error
	Accounts(service string) ([]string, error)         // sorted
}

var errStranded = errors.New("an item landed in another store and could not be removed")

type strandedError struct{ err error }

func (e strandedError) Error() string   { return e.err.Error() }
func (e strandedError) Unwrap() []error { return []error{e.err, errStranded} }

// Stranded marks a Put error after which the value may remain outside the
// store (the keychain's default-keychain fallback, cleanup failed); wrappers
// that replace error text keep this warning.
func Stranded(err error) error { return strandedError{err} }

// IsStranded reports whether err was marked by Stranded.
func IsStranded(err error) bool { return errors.Is(err, errStranded) }

// MsgRefusedUnknown is the exit-9 message of SPEC S-1's exception: an
// item call refused twice, with the file seen unlocked by the recheck after
// each refusal (the lock and the access list refuse with the same status, and
// a lock toggled around both attempts looks the same). A command that returns
// this error ends with exactly this message, so wrappers that replace error
// text keep it; close and register's rollback embed it in their own text
// instead.
const MsgRefusedUnknown = "item access refused, cause could not be determined"

// RefusedUnknown is the error with MsgRefusedUnknown (exit 9).
func RefusedUnknown() error { return exit.New(exit.Local, "%s", MsgRefusedUnknown) }

// IsRefusedUnknown reports whether err is RefusedUnknown's error.
func IsRefusedUnknown(err error) bool {
	var e *exit.Error
	return errors.As(err, &e) && e.Code == exit.Local && e.Msg == MsgRefusedUnknown
}
