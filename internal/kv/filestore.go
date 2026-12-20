package kv

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
)

// FileStore is a Store in a directory, for unit tests and -tags testhooks
// builds (the e2e "file:" keychain store). It is not a secret store: values
// are plain 0600 files. Dir absent → Missing; Dir/.locked present → Locked.
// Items live at Dir/<escaped service>/<escaped account>. Every call appends
// "<op> [service [account]]" to Dir/.calls (never a value).
type FileStore struct{ Dir string }

const (
	// LockedMarker is the file whose presence makes the store Locked.
	LockedMarker = ".locked"
	// CallLog is the file every call is appended to.
	CallLog = ".calls"
)

func (s FileStore) log(fields ...string) {
	f, err := os.OpenFile(filepath.Join(s.Dir, CallLog), os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	f.WriteString(strings.Join(fields, " ") + "\n")
	f.Close()
}

// Status reports Missing, Locked or Unlocked.
func (s FileStore) Status() (Status, error) {
	s.log("status")
	return s.status()
}

func (s FileStore) status() (Status, error) {
	fi, err := os.Stat(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return Missing, nil
	}
	if err != nil || !fi.IsDir() {
		return 0, exit.New(exit.Local, "file store: cannot inspect the store directory")
	}
	if _, err := os.Lstat(filepath.Join(s.Dir, LockedMarker)); err == nil {
		return Locked, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, exit.New(exit.Local, "file store: cannot inspect the lock marker")
	}
	return Unlocked, nil
}

func (s FileStore) ready() error {
	st, err := s.status()
	if err != nil {
		return err
	}
	switch st {
	case Locked:
		return exit.New(exit.Locked, "the keychain file is locked; run unlock")
	case Missing:
		return exit.New(exit.Locked, "the keychain file is missing; run setup")
	}
	return nil
}

func (s FileStore) itemDir(service string) string {
	return filepath.Join(s.Dir, escape(service))
}

// escape maps every byte outside [a-z0-9_-] to %XX, so an escaped name never
// contains '.' or '/' (no collision with the marker files) and names that
// differ only in case stay distinct on a case-insensitive volume.
func escape(n string) string {
	var b strings.Builder
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func unescape(n string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(n); i++ {
		if n[i] != '%' {
			b.WriteByte(n[i])
			continue
		}
		if i+2 >= len(n) {
			return "", errors.New("bad escape")
		}
		v, err := hex.DecodeString(n[i+1 : i+3])
		if err != nil {
			return "", err
		}
		b.Write(v)
		i += 2
	}
	return b.String(), nil
}

func validName(n string) bool {
	return n != "" && !strings.ContainsRune(n, 0)
}

// Get returns the value, or ok=false if absent.
func (s FileStore) Get(service, account string) ([]byte, bool, error) {
	s.log("get", service, account)
	return s.get(service, account)
}

func (s FileStore) get(service, account string) ([]byte, bool, error) {
	if !validName(service) || !validName(account) {
		return nil, false, exit.New(exit.Local, "file store: invalid item name")
	}
	if err := s.ready(); err != nil {
		return nil, false, err
	}
	b, err := os.ReadFile(filepath.Join(s.itemDir(service), escape(account)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, exit.New(exit.Local, "file store: cannot read an item")
	}
	return b, true, nil
}

// Put writes the value durably and confirms it by reading it back.
func (s FileStore) Put(service, account string, value []byte) error {
	s.log("put", service, account)
	if !validName(service) || !validName(account) {
		return exit.New(exit.Local, "file store: invalid item name")
	}
	if err := s.ready(); err != nil {
		return err
	}
	dir := s.itemDir(service)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return exit.New(exit.Local, "file store: cannot create a service directory")
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return exit.New(exit.Local, "file store: no randomness")
	}
	if err := fsx.AtomicWrite(dir, escape(account), ".tmp.kv."+hex.EncodeToString(nonce[:]), value, "kv"); err != nil {
		return err
	}
	got, ok, err := s.get(service, account)
	if err != nil {
		return err
	}
	if !ok || !bytes.Equal(got, value) {
		return exit.New(exit.Local, "file store: the value read back differs from the value written")
	}
	return nil
}

// Delete removes the item; an absent item is not an error.
func (s FileStore) Delete(service, account string) error {
	s.log("delete", service, account)
	if !validName(service) || !validName(account) {
		return exit.New(exit.Local, "file store: invalid item name")
	}
	if err := s.ready(); err != nil {
		return err
	}
	dir := s.itemDir(service)
	if err := os.Remove(filepath.Join(dir, escape(account))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return exit.New(exit.Local, "file store: cannot delete an item")
	}
	if _, err := os.Stat(dir); err == nil {
		return fsx.SyncDir(dir)
	}
	return nil
}

// Accounts lists the accounts of service, sorted.
func (s FileStore) Accounts(service string) ([]string, error) {
	s.log("accounts", service)
	if !validName(service) {
		return nil, exit.New(exit.Local, "file store: invalid item name")
	}
	if err := s.ready(); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.itemDir(service))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, exit.New(exit.Local, "file store: cannot list a service directory")
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		a, err := unescape(e.Name())
		if err != nil {
			return nil, exit.New(exit.Local, "file store: an item has an unexpected name")
		}
		out = append(out, a)
	}
	sort.Strings(out)
	return out, nil
}
