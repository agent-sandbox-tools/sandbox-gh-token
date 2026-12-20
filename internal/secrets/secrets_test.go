package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
)

const canary = "CANARY-client-secret-0123456789abcdef"

// failing is a kv.Store whose errors quote the value and the account.
type failing struct{ code exit.Code }

func (f failing) err() error {
	if f.code == 0 {
		return errors.New("backend says: " + canary)
	}
	return exit.New(f.code, "backend says: %s", canary)
}
func (f failing) Status() (kv.Status, error)            { return kv.Unlocked, nil }
func (f failing) Get(_, _ string) ([]byte, bool, error) { return nil, false, f.err() }
func (f failing) Put(_, _ string, _ []byte) error       { return f.err() }
func (f failing) Delete(_, _ string) error              { return f.err() }
func (f failing) Accounts(_ string) ([]string, error)   { return nil, f.err() }

func TestSecretsErrorsCarryNoValue(t *testing.T) {
	for _, code := range []exit.Code{0, exit.Locked, exit.Local} {
		s := Store{KV: failing{code}}
		want := code
		if want == 0 {
			want = exit.Local
		}
		check := func(op string, err error) {
			if err == nil {
				t.Fatalf("%s: no error", op)
			}
			if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "backend") {
				t.Errorf("%s: error carries backend text: %q", op, err)
			}
			if exit.CodeOf(err) != want {
				t.Errorf("%s: code %d, want %d", op, exit.CodeOf(err), want)
			}
		}
		check("Put", s.Put("Iv23EXAMPLE", []byte(canary)))
		_, err := s.Get("Iv23EXAMPLE")
		check("Get", err)
		check("Delete", s.Delete("Iv23EXAMPLE"))
		_, err = s.List()
		check("List", err)
	}
}

func TestSecretsRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kv")
	os.Mkdir(dir, 0o700)
	s := Store{KV: kv.FileStore{Dir: dir}}
	if _, err := s.Get("Iv23EXAMPLE"); err == nil {
		t.Error("absent secret: no error")
	} else if exit.CodeOf(err) != exit.Usage {
		t.Errorf("absent secret: %v (code %d), want 2", err, exit.CodeOf(err))
	}
	if err := s.Put("Iv23EXAMPLE", []byte(canary)); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("Iv23OTHER", []byte("x")); err != nil {
		t.Fatal(err)
	}
	v, err := s.Get("Iv23EXAMPLE")
	if err != nil || string(v) != canary {
		t.Fatalf("Get %v", err)
	}
	l, err := s.List()
	if err != nil || !reflect.DeepEqual(l, []string{"Iv23EXAMPLE", "Iv23OTHER"}) {
		t.Fatalf("List %v %v", l, err)
	}
	if err := s.Delete("Iv23OTHER"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List(); !reflect.DeepEqual(l, []string{"Iv23EXAMPLE"}) {
		t.Errorf("after delete %v", l)
	}
	for _, bad := range []string{"", "a/b", "a b", strings.Repeat("x", 101)} {
		if err := s.Put(bad, []byte("x")); exit.CodeOf(err) != exit.Usage {
			t.Errorf("client ID %q accepted: %v", bad, err)
		}
	}
	if err := s.Put("Iv23EXAMPLE", nil); err == nil {
		t.Error("empty secret accepted")
	}
}

func TestReferencedKeepsOrphanEntryClientID(t *testing.T) {
	rec := func(id string, st record.State) record.Record {
		return record.Record{Kind: "user", State: st, Issuer: record.Issuer{ClientID: id}}
	}
	recs := []record.Record{rec("Iv23ACTIVE", record.Active), rec("Iv23CLOSED", record.Closed), rec("Iv23CLOSING", record.Closing)}
	entries := []ledger.Entry{
		{ClientID: "Iv23ORPHAN", State: ledger.Revoking, BindingID: "11111111-2222-4333-8444-555555555555"},
		{ClientID: "Iv23LIVE", State: ledger.Live},
		{ClientID: "Iv23DONE", State: ledger.Done},
		{ClientID: "", State: ledger.Live},
	}
	got := Referenced(recs, entries)
	want := map[string]bool{"Iv23ACTIVE": true, "Iv23CLOSING": true, "Iv23ORPHAN": true, "Iv23LIVE": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Referenced = %v, want %v", got, want)
	}
}

type strandedKV struct{ failing }

func (strandedKV) Put(_, _ string, _ []byte) error {
	return kv.Stranded(exit.New(exit.Local, "backend says: %s", canary))
}

func TestSecretsKeepsStrandedWarning(t *testing.T) {
	err := Store{KV: strandedKV{}}.Put("Iv23EXAMPLE", []byte(canary))
	if exit.CodeOf(err) != exit.Local || !strings.Contains(err.Error(), "another keychain") || !strings.Contains(err.Error(), "Iv23EXAMPLE") {
		t.Errorf("Put: %v", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Errorf("error carries the value: %v", err)
	}
}

// refusedKV refuses every item call with SPEC S-1's undetermined cause.
type refusedKV struct{ failing }

func (refusedKV) Get(_, _ string) ([]byte, bool, error) { return nil, false, kv.RefusedUnknown() }
func (refusedKV) Put(_, _ string, _ []byte) error       { return kv.RefusedUnknown() }
func (refusedKV) Delete(_, _ string) error              { return kv.RefusedUnknown() }
func (refusedKV) Accounts(_ string) ([]string, error)   { return nil, kv.RefusedUnknown() }

// SPEC S-1: the command ends with exactly
// "item access refused, cause could not be determined", so this layer keeps it.
func TestSecretsKeepsRefusedUnknownMessage(t *testing.T) {
	s := Store{KV: refusedKV{}}
	_, gerr := s.Get("Iv23EXAMPLE")
	_, lerr := s.List()
	for op, err := range map[string]error{"Put": s.Put("Iv23EXAMPLE", []byte(canary)), "Get": gerr, "Delete": s.Delete("Iv23EXAMPLE"), "List": lerr} {
		var e *exit.Error
		if !errors.As(err, &e) || e.Code != exit.Local || e.Msg != kv.MsgRefusedUnknown {
			t.Errorf("%s: %v", op, err)
		}
	}
}
