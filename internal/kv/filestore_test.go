package kv

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

func newStore(t *testing.T) FileStore {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "kv")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return FileStore{Dir: dir}
}

func TestFileStoreLocked(t *testing.T) {
	s := newStore(t)
	if err := s.Put("svc", "acct", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, LockedMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := s.Status(); err != nil || st != Locked {
		t.Fatalf("Status = %v, %v; want Locked", st, err)
	}
	if _, _, err := s.Get("svc", "acct"); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Get: %v (code %d), want exit 4", err, exit.CodeOf(err))
	}
	if err := s.Put("svc", "acct", []byte("w")); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Put: %v, want exit 4", err)
	}
	if err := s.Delete("svc", "acct"); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Delete: %v, want exit 4", err)
	}
	if _, err := s.Accounts("svc"); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Accounts: %v, want exit 4", err)
	}
}

func TestFileStoreMissing(t *testing.T) {
	s := FileStore{Dir: filepath.Join(t.TempDir(), "absent")}
	if st, err := s.Status(); err != nil || st != Missing {
		t.Fatalf("Status = %v, %v; want Missing", st, err)
	}
	if _, _, err := s.Get("svc", "acct"); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Get on a missing store: %v, want exit 4", err)
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	s := newStore(t)
	if st, err := s.Status(); err != nil || st != Unlocked {
		t.Fatalf("Status = %v, %v", st, err)
	}
	if _, ok, err := s.Get("svc", "a/b"); err != nil || ok {
		t.Fatalf("absent item: ok=%v err=%v", ok, err)
	}
	for _, a := range []string{"a/b", "a/c", "x"} {
		if err := s.Put("svc", a, []byte("value-"+a)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put("other", "a/b", []byte("o")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("svc", "a/b", []byte("replaced")); err != nil {
		t.Fatal(err)
	}
	v, ok, err := s.Get("svc", "a/b")
	if err != nil || !ok || string(v) != "replaced" {
		t.Fatalf("Get = %q %v %v", v, ok, err)
	}
	acc, err := s.Accounts("svc")
	if err != nil || !reflect.DeepEqual(acc, []string{"a/b", "a/c", "x"}) {
		t.Fatalf("Accounts = %v %v", acc, err)
	}
	if err := s.Delete("svc", "a/b"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("svc", "a/b"); err != nil {
		t.Errorf("deleting an absent item: %v", err)
	}
	if _, ok, _ := s.Get("svc", "a/b"); ok {
		t.Error("deleted item still present")
	}
	if v, ok, _ := s.Get("other", "a/b"); !ok || string(v) != "o" {
		t.Error("other service affected")
	}
	if fi, err := os.Stat(filepath.Join(s.Dir, "svc", "a%2Fc")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("item file: %v %v", fi, err)
	}
}

func TestFileStoreCallLogHasNoValues(t *testing.T) {
	s := newStore(t)
	s.Put("svc", "acct", []byte("CANARY-VALUE"))
	s.Get("svc", "acct")
	s.Accounts("svc")
	s.Delete("svc", "acct")
	s.Status()
	b, err := os.ReadFile(filepath.Join(s.Dir, CallLog))
	if err != nil {
		t.Fatal(err)
	}
	want := "put svc acct\nget svc acct\naccounts svc\ndelete svc acct\nstatus\n"
	if string(b) != want {
		t.Errorf("call log %q, want %q", b, want)
	}
	if strings.Contains(string(b), "CANARY") {
		t.Error("value in the call log")
	}
}

// Accounts differing only in case stay distinct, also on a case-insensitive
// volume.
func TestFileStoreCaseDistinctAccounts(t *testing.T) {
	s := newStore(t)
	if err := s.Put("svc", "Iv23ABC", []byte("upper")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("svc", "iv23abc", []byte("lower")); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := s.Get("svc", "Iv23ABC"); string(v) != "upper" {
		t.Errorf("Iv23ABC = %q", v)
	}
	if acc, _ := s.Accounts("svc"); !reflect.DeepEqual(acc, []string{"Iv23ABC", "iv23abc"}) {
		t.Errorf("Accounts = %v", acc)
	}
}
