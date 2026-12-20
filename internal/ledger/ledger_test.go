package ledger

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

const (
	bindA  = "11111111-2222-4333-8444-555555555555"
	bindB  = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	canary = "ghu_CANARYledgerTOKEN0123456789abcdef"
	parent = "0000000000000000000000000000000000000000000000000000000000000001"
)

func newLedger(t *testing.T) (Ledger, kv.FileStore) {
	t.Helper()
	root := t.TempDir()
	s := kv.FileStore{Dir: filepath.Join(root, "kv")}
	if err := os.Mkdir(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	locks := filepath.Join(root, "locks")
	if err := os.Mkdir(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	return Ledger{KV: s, LocksDir: locks}, s
}

func entry(t *testing.T, binding, token string, p Purpose, st RevState) Entry {
	t.Helper()
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return Entry{
		ID: id, Token: token, Kind: "user", BindingID: binding, Purpose: p,
		ClientID: "Iv23EXAMPLE", ParentSHA256: parent,
		CreatedAt: time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC), ExpiresAt: &exp,
		State: st,
	}
}

func TestLedgerTransitions(t *testing.T) {
	cases := []struct {
		name       string
		fromP, toP Purpose
		fromS, toS RevState
		ok         bool
	}{
		{"candidate→emitted", Candidate, Emitted, Live, Live, true},
		{"candidate→rejected", Candidate, Rejected, Live, Live, true},
		{"emitted→rejected (floor)", Emitted, Rejected, Live, Live, true},
		{"emitted→candidate", Emitted, Candidate, Live, Live, false},
		{"rejected→emitted", Rejected, Emitted, Live, Live, false},
		{"rejected→candidate", Rejected, Candidate, Live, Live, false},
		{"lookup→emitted", Lookup, Emitted, Live, Live, false},
		{"live→revoking", Emitted, Emitted, Live, Revoking, true},
		{"revoking→done", Emitted, Emitted, Revoking, Done, true},
		{"live→done (expired)", Emitted, Emitted, Live, Done, true},
		{"done→live", Emitted, Emitted, Done, Live, false},
		{"done→revoking", Emitted, Emitted, Done, Revoking, false},
		{"revoking→live", Emitted, Emitted, Revoking, Live, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, _ := newLedger(t)
			e := entry(t, bindA, canary, c.fromP, c.fromS)
			if err := l.Add(e); err != nil {
				t.Fatal(err)
			}
			e.Purpose, e.State = c.toP, c.toS
			err := l.Update(e)
			if (err == nil) != c.ok {
				t.Fatalf("Update: %v, want ok=%v", err, c.ok)
			}
			got, ok, gerr := l.Get(bindA, e.ID)
			if gerr != nil || !ok {
				t.Fatalf("Get: %v %v", ok, gerr)
			}
			if c.ok && (got.Purpose != c.toP || got.State != c.toS) {
				t.Errorf("stored %s/%s", got.Purpose, got.State)
			}
			if !c.ok && (got.Purpose != c.fromP || got.State != c.fromS) {
				t.Errorf("refused update changed the entry to %s/%s", got.Purpose, got.State)
			}
			if err != nil && strings.Contains(err.Error(), canary) {
				t.Error("token in error")
			}
		})
	}
}

func TestLedgerImmutableFields(t *testing.T) {
	l, _ := newLedger(t)
	e := entry(t, bindA, canary, Candidate, Live)
	if err := l.Add(e); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Entry){
		"token":     func(x *Entry) { x.Token = "ghu_other" },
		"client":    func(x *Entry) { x.ClientID = "Iv23OTHER" },
		"parent":    func(x *Entry) { x.ParentSHA256 = strings.Repeat("f", 64) },
		"created":   func(x *Entry) { x.CreatedAt = x.CreatedAt.Add(time.Second) },
		"kind":      func(x *Entry) { x.Kind = "installation" },
		"expires":   func(x *Entry) { t := x.ExpiresAt.Add(time.Hour); x.ExpiresAt = &t },
		"unexpired": func(x *Entry) { x.ExpiresAt = nil },
	} {
		x := e
		mut(&x)
		if err := l.Update(x); err == nil {
			t.Errorf("%s changed", name)
		}
	}
	x := e
	x.LastError = "http-404"
	if err := l.Update(x); err != nil {
		t.Errorf("last error: %v", err)
	}
	x.LastError = "Bad credentials from GitHub"
	if err := l.Update(x); err == nil {
		t.Error("free-text last error accepted")
	}
}

func TestLedgerAccountShape(t *testing.T) {
	l, s := newLedger(t)
	e := entry(t, bindA, canary, Candidate, Live)
	if err := l.Add(e); err != nil {
		t.Fatal(err)
	}
	acc, err := s.Accounts(Service)
	if err != nil || len(acc) != 1 {
		t.Fatalf("accounts %v %v", acc, err)
	}
	if !regexp.MustCompile(`^` + bindA + `/[0-9a-f]{16}$`).MatchString(acc[0]) {
		t.Errorf("account %q", acc[0])
	}
	if strings.Contains(acc[0], exit.Fingerprint(canary)) {
		t.Error("account contains the token fingerprint")
	}
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id, err := NewID()
		if err != nil || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) || seen[id] {
			t.Fatalf("NewID %q %v", id, err)
		}
		seen[id] = true
	}
	// An ID derived from the token is refused.
	bad := entry(t, bindA, canary, Candidate, Live)
	bad.ID = exit.Fingerprint(canary) + exit.Fingerprint(canary)
	if err := l.Add(bad); err == nil {
		t.Error("fingerprint-derived ID accepted")
	}
	bad.ID = "ABCDEF0123456789"
	if err := l.Add(bad); err == nil {
		t.Error("uppercase ID accepted")
	}
}

func TestLedgerRoundTrip(t *testing.T) {
	l, s := newLedger(t)
	a1 := entry(t, bindA, canary, Candidate, Live)
	a1.ExpiresAt = nil
	a2 := entry(t, bindA, canary+"2", Emitted, Live)
	b1 := entry(t, bindB, canary+"3", Lookup, Revoking)
	b1.LastError = "unavailable"
	for _, e := range []Entry{a1, a2, b1} {
		if err := l.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Add(a1); err == nil {
		t.Error("duplicate Add accepted")
	}
	got, ok, err := l.Get(bindA, a1.ID)
	if err != nil || !ok || got.Token != canary || got.ExpiresAt != nil || !got.CreatedAt.Equal(a1.CreatedAt) {
		t.Fatalf("Get = %+v %v %v", got.ID, ok, err)
	}
	if _, ok, err := l.Get(bindB, a1.ID); err != nil || ok {
		t.Errorf("entry found under another binding: %v %v", ok, err)
	}
	fa, err := l.ForBinding(bindA)
	if err != nil || len(fa) != 2 {
		t.Fatalf("ForBinding(A) = %d %v", len(fa), err)
	}
	for _, e := range fa {
		if e.BindingID != bindA {
			t.Errorf("ForBinding(A) returned %s", e.BindingID)
		}
	}
	fb, err := l.ForBinding(bindB)
	if err != nil || len(fb) != 1 || fb[0].ID != b1.ID || fb[0].LastError != "unavailable" {
		t.Fatalf("ForBinding(B) = %v %v", fb, err)
	}
	all, err := l.All()
	if err != nil || len(all) != 3 {
		t.Fatalf("All = %d %v", len(all), err)
	}
	if err := l.Delete(a2); err == nil {
		t.Error("deleting a live entry accepted")
	}
	a2.State = Done
	if err := l.Update(a2); err != nil {
		t.Fatal(err)
	}
	if err := l.Delete(a2); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.Get(bindA, a2.ID); ok {
		t.Error("deleted entry still present")
	}
	// The stored value is the entry's JSON; the token is inside it, nowhere else.
	raw, ok, _ := s.Get(Service, bindA+"/"+a1.ID)
	if !ok || !strings.Contains(string(raw), canary) {
		t.Error("stored value lacks the token")
	}
}

func TestLedgerRejectsForeignItems(t *testing.T) {
	l, s := newLedger(t)
	if err := s.Put(Service, "not-an-entry", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.All(); exit.CodeOf(err) != exit.Local {
		t.Errorf("All with a foreign item: %v", err)
	}
	l2, s2 := newLedger(t)
	e := entry(t, bindA, canary, Candidate, Live)
	other := entry(t, bindA, canary, Candidate, Live)
	if err := s2.Put(Service, bindA+"/"+e.ID, mustJSON(t, other)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l2.Get(bindA, e.ID); err == nil {
		t.Error("entry stored under another ID accepted")
	} else if strings.Contains(err.Error(), canary) {
		t.Error("token in error")
	}
}

func TestLedgerLockedStore(t *testing.T) {
	l, s := newLedger(t)
	e := entry(t, bindA, canary, Candidate, Live)
	if err := l.Add(e); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(s.Dir, kv.LockedMarker), nil, 0o600)
	if _, _, err := l.Get(bindA, e.ID); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Get: %v", err)
	}
	if _, err := l.All(); exit.CodeOf(err) != exit.Locked {
		t.Errorf("All: %v", err)
	}
	if err := l.Add(entry(t, bindA, canary, Candidate, Live)); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Add: %v", err)
	}
}

func mustJSON(t *testing.T, e Entry) []byte {
	t.Helper()
	b, err := marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// strandedKV fails every Put as a keychain would when an item landed in
// another keychain and could not be removed.
type strandedKV struct{ kv.FileStore }

func (s strandedKV) Put(_, _ string, _ []byte) error {
	return kv.Stranded(exit.New(exit.Local, "backend text"))
}

func TestLedgerKeepsStrandedWarning(t *testing.T) {
	l, s := newLedger(t)
	l.KV = strandedKV{s}
	e := entry(t, bindA, canary, Candidate, Live)
	err := l.Add(e)
	if exit.CodeOf(err) != exit.Local || !strings.Contains(err.Error(), "another keychain") || !strings.Contains(err.Error(), bindA+"/"+e.ID) {
		t.Errorf("Add: %v", err)
	}
	if strings.Contains(err.Error(), "backend text") || strings.Contains(err.Error(), canary) {
		t.Errorf("error carries backend text or the token: %v", err)
	}
}

// A token is opaque to the ledger: one with a newline or NUL (a malformed
// mint) is held like any other, so it can be revoked (SPEC 6.4 token step 4).
func TestLedgerHoldsAnyNonEmptyToken(t *testing.T) {
	l, _ := newLedger(t)
	const b = "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
	for i, tok := range []string{"ghu_a\nb", "ghu_a\x00b"} {
		e := entry(t, b, tok, Candidate, Live)
		if err := l.Add(e); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
		got, ok, err := l.Get(e.BindingID, e.ID)
		if err != nil || !ok || got.Token != tok {
			t.Errorf("token %d read back: %v %v", i, ok, err)
		}
	}
	if err := l.Add(entry(t, b, "", Candidate, Live)); err == nil {
		t.Error("empty token accepted")
	}
}

// refusedKV refuses every item call with SPEC S-1's undetermined cause.
type refusedKV struct{ kv.FileStore }

func (refusedKV) Get(_, _ string) ([]byte, bool, error) { return nil, false, kv.RefusedUnknown() }
func (refusedKV) Put(_, _ string, _ []byte) error       { return kv.RefusedUnknown() }
func (refusedKV) Delete(_, _ string) error              { return kv.RefusedUnknown() }
func (refusedKV) Accounts(_ string) ([]string, error)   { return nil, kv.RefusedUnknown() }

// SPEC S-1: the command ends with exactly
// "item access refused, cause could not be determined", so this layer keeps it.
func TestLedgerKeepsRefusedUnknownMessage(t *testing.T) {
	l, s := newLedger(t)
	e := entry(t, bindA, canary, Candidate, Live)
	if err := l.Add(e); err != nil {
		t.Fatal(err)
	}
	l.KV = refusedKV{s}
	_, _, gerr := l.Get(bindA, e.ID)
	_, aerr := l.All()
	for op, err := range map[string]error{"Get": gerr, "All": aerr, "Add": l.Add(entry(t, bindA, canary, Candidate, Live))} {
		if exit.CodeOf(err) != exit.Local || !strings.Contains(err.Error(), kv.MsgRefusedUnknown) || err.Error() != kv.MsgRefusedUnknown {
			t.Errorf("%s: %v", op, err)
		}
	}
}

// Bindings lists the binding IDs that have entries without decoding any
// value: an unreadable item of one binding does not hide the others.
func TestLedgerBindings(t *testing.T) {
	l, s := newLedger(t)
	if ids, err := l.Bindings(); err != nil || len(ids) != 0 {
		t.Fatalf("empty ledger: %v %v", ids, err)
	}
	for _, e := range []Entry{entry(t, bindA, canary, Emitted, Live), entry(t, bindA, canary+"2", Emitted, Live)} {
		if err := l.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(Service, bindB+"/00000000000000ff", []byte("{corrupt")); err != nil {
		t.Fatal(err)
	}
	ids, err := l.Bindings()
	if err != nil || strings.Join(ids, ",") != strings.Join([]string{bindA, bindB}, ",") {
		t.Fatalf("Bindings %v %v", ids, err)
	}
	if es, err := l.ForBinding(bindA); err != nil || len(es) != 2 {
		t.Errorf("ForBinding(A) next to a corrupt item of B: %d %v", len(es), err)
	}
	if _, err := l.ForBinding(bindB); err == nil {
		t.Error("ForBinding(B) read a corrupt item")
	}
	if err := s.Put(Service, "not-an-entry", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Bindings(); exit.CodeOf(err) != exit.Local {
		t.Errorf("Bindings with a foreign item: %v", err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, kv.LockedMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Bindings(); exit.CodeOf(err) != exit.Locked {
		t.Errorf("Bindings, store locked: %v", err)
	}
}
