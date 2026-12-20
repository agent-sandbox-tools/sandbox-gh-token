package kv

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// FileKeychain is a FileStore with the lifecycle of a keychain file (create,
// configure, unlock, lock), for unit tests and -tags testhooks builds. It
// checks no password: the lock is the marker file only. It is never selected
// in a release build (the selection code carries the testhooks tag).
type FileKeychain struct{ FileStore }

// Create makes the store directory (0700), unlocked.
func (k FileKeychain) Create(password []byte) error {
	if password != nil && len(password) == 0 {
		return exit.New(exit.Usage, "keychain: the keychain password is empty")
	}
	if _, err := os.Lstat(k.Dir); !errors.Is(err, fs.ErrNotExist) {
		return exit.New(exit.Local, "keychain: the keychain file exists already")
	}
	if err := os.Mkdir(k.Dir, 0o700); err != nil {
		return exit.New(exit.Local, "keychain: cannot create the store directory")
	}
	return nil
}

// Configure needs an unlocked store and changes nothing.
func (k FileKeychain) Configure() error {
	st, err := k.status()
	if err != nil {
		return err
	}
	if st != Unlocked {
		return exit.New(exit.Locked, "keychain: the keychain file is locked or missing")
	}
	return nil
}

// Unlock removes the lock marker.
func (k FileKeychain) Unlock(password []byte) error {
	st, err := k.status()
	if err != nil {
		return err
	}
	switch st {
	case Missing:
		return exit.New(exit.Locked, "keychain: the keychain file is missing")
	case Unlocked:
		return nil
	}
	if password != nil && len(password) == 0 {
		return exit.New(exit.Usage, "keychain: the keychain password is empty")
	}
	if err := os.Remove(filepath.Join(k.Dir, LockedMarker)); err != nil {
		return exit.New(exit.Locked, "keychain: cannot unlock the store")
	}
	return nil
}

// Lock creates the lock marker.
func (k FileKeychain) Lock() error {
	st, err := k.status()
	if err != nil {
		return err
	}
	if st == Missing {
		return exit.New(exit.Locked, "keychain: the keychain file is missing")
	}
	f, err := os.OpenFile(filepath.Join(k.Dir, LockedMarker), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return exit.New(exit.Local, "keychain: cannot lock the store")
	}
	return f.Close()
}
