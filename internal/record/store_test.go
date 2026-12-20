package record

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
)

const (
	id1 = "0b8f2c4e-1a2b-4c3d-8e9f-001122334455"
	id2 = "1b8f2c4e-1a2b-4c3d-8e9f-001122334455"
	id3 = "2b8f2c4e-1a2b-4c3d-8e9f-001122334455"
)

func newRec(id, sandbox string) Record {
	return Record{
		Version: 1, BindingID: id, Domain: "dom", Sandbox: sandbox,
		SbxID: "5d1c7a0e-3f2b-4b8a-9c6d-0e1f2a3b4c5d", Kind: "user", Profile: "pr",
		Repos:  []string{"example-org/alpha", "example-org/beta"},
		Issuer: Issuer{AccountLogin: "example-org", AccountID: 1000001, InstallationID: 2000002, ClientID: "Iv23abc", UserID: 3000003},
		State:  Registering, Stage: Reserved,
		CreatedAt: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC),
	}
}

func newStore(t *testing.T) Store {
	d := filepath.Join(t.TempDir(), "bindings")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return Store{Dir: d}
}

func mustCreate(t *testing.T, s Store, r Record) {
	t.Helper()
	if err := s.Create(r); err != nil {
		t.Fatal(err)
	}
}

func TestCreateLoadRoundTrip(t *testing.T) {
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	mustCreate(t, s, r)
	got, err := s.Load(id1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.BindingID != id1 || got.Sandbox != "sbx-test-1" || got.State != Registering || got.Stage != Reserved ||
		!got.CreatedAt.Equal(r.CreatedAt) || got.Issuer != r.Issuer || len(got.Repos) != 2 {
		t.Errorf("got %+v", got)
	}
	fi, _ := os.Stat(filepath.Join(s.Dir, id1+".json"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if err := s.Create(r); exit.CodeOf(err) != exit.Local {
		t.Errorf("second create: %v", err)
	}
}

func TestCreateRequiresRegisteringReserved(t *testing.T) {
	s := newStore(t)
	for i, mut := range []func(*Record){
		func(r *Record) { r.State = Active },
		func(r *Record) { r.Stage = Pinned },
		func(r *Record) { r.ClosingFrom = Registering },
		func(r *Record) { r.RepoIDs = map[string]int64{"example-org/alpha": 1, "example-org/beta": 2} },
		func(r *Record) { r.BindingID = "0B8F2C4E-1A2B-4C3D-8E9F-001122334455" },
		func(r *Record) { r.Sandbox = "Bad" },
		func(r *Record) { r.Domain = "owner" },
		func(r *Record) { r.Repos = nil },
		func(r *Record) { r.Repos = []string{"Example-Org/alpha"} },
		func(r *Record) { r.Repos = []string{"example-org/b", "example-org/a"} },
		func(r *Record) { r.Repos = []string{"example-org/a", "example-org/a"} },
		func(r *Record) { r.Kind = "robot" },
		func(r *Record) { r.Profile = "admin" },
		func(r *Record) { r.SbxID = "" },
		func(r *Record) { r.CreatedAt = time.Time{} },
		func(r *Record) { r.Issuer.UserID = 0 },
	} {
		r := newRec(id1, "sbx-test-1")
		mut(&r)
		if err := s.Create(r); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 0 {
		t.Errorf("files written: %v", ents)
	}
}

func pinned(r Record) Record {
	r.Stage = Pinned
	r.RepoIDs = map[string]int64{"example-org/alpha": 11, "example-org/beta": 22}
	return r
}

func TestCommitLifecycle(t *testing.T) {
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	mustCreate(t, s, r)
	r = pinned(r)
	if err := s.Commit(r, "pinned"); err != nil {
		t.Fatal(err)
	}
	r.Stage = Attached
	if err := s.Commit(r, "attached"); err != nil {
		t.Fatal(err)
	}
	r.State = Active
	if err := s.Commit(r, "active"); err != nil {
		t.Fatal(err)
	}
	r.State, r.ClosingFrom = Closing, Active
	if err := s.Commit(r, "closing"); err != nil {
		t.Fatal(err)
	}
	r.State = Closed
	if err := s.Commit(r, "closed"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(id1)
	if err != nil || got.State != Closed || got.ClosingFrom != Active || got.RepoIDs["example-org/beta"] != 22 {
		t.Fatalf("got %+v %v", got, err)
	}
	// closed is final
	r.State = Closing
	if err := s.Commit(r, "x"); err == nil {
		t.Error("reopened a closed record")
	}
	if err := s.Commit(newRec(id2, "sbx-test-2"), "x"); err == nil {
		t.Error("commit of an unknown record")
	}
}

func TestRecordImmutableFields(t *testing.T) {
	s := newStore(t)
	base := newRec(id1, "sbx-test-1")
	mustCreate(t, s, base)
	for name, mut := range map[string]func(*Record){
		"Repos":     func(r *Record) { r.Repos = []string{"example-org/alpha"} },
		"Issuer":    func(r *Record) { r.Issuer.ClientID = "Iv23other" },
		"IssuerID":  func(r *Record) { r.Issuer.InstallationID++ },
		"Domain":    func(r *Record) { r.Domain = "other" },
		"Sandbox":   func(r *Record) { r.Sandbox = "sbx-test-2" },
		"SbxID":     func(r *Record) { r.SbxID = "6d1c7a0e-3f2b-4b8a-9c6d-0e1f2a3b4c5d" },
		"Kind":      func(r *Record) { r.Kind = "installation" },
		"Profile":   func(r *Record) { r.Profile = "push" },
		"CreatedAt": func(r *Record) { r.CreatedAt = r.CreatedAt.Add(time.Second) },
		"Version":   func(r *Record) { r.Version = 2 },
	} {
		r := base
		mut(&r)
		if err := s.Commit(r, "x"); err == nil {
			t.Errorf("%s change accepted", name)
		}
	}
	// RepoIDs set without every member
	r := base
	r.Stage = Pinned
	r.RepoIDs = map[string]int64{"example-org/alpha": 11}
	if err := s.Commit(r, "pinned"); err == nil {
		t.Error("incomplete RepoIDs accepted")
	}
	r.RepoIDs = map[string]int64{"example-org/alpha": 11, "example-org/beta": 22, "example-org/gamma": 33}
	if err := s.Commit(r, "pinned"); err == nil {
		t.Error("RepoIDs with an extra member accepted")
	}
	r.RepoIDs = map[string]int64{"example-org/alpha": 11, "example-org/beta": 0}
	if err := s.Commit(r, "pinned"); err == nil {
		t.Error("RepoIDs with a zero ID accepted")
	}
	r = base
	r.Stage = Pinned
	if err := s.Commit(r, "pinned"); err == nil {
		t.Error("stage pinned without RepoIDs accepted")
	}
	r = pinned(base)
	if err := s.Commit(r, "pinned"); err != nil {
		t.Fatal(err)
	}
	// RepoIDs changed once set
	for _, ids := range []map[string]int64{
		{"example-org/alpha": 11, "example-org/beta": 23},
		nil,
	} {
		r2 := r
		r2.RepoIDs = ids
		if err := s.Commit(r2, "x"); err == nil {
			t.Errorf("RepoIDs change to %v accepted", ids)
		}
	}
	// stage does not go back
	r2 := r
	r2.Stage = Reserved
	if err := s.Commit(r2, "x"); err == nil {
		t.Error("stage regression accepted")
	}
	// ClosingFrom changed once set (at stage attached, so that both values
	// would be valid on their own)
	r.Stage = Attached
	if err := s.Commit(r, "attached"); err != nil {
		t.Fatal(err)
	}
	r.State, r.ClosingFrom = Closing, Registering
	if err := s.Commit(r, "closing"); err != nil {
		t.Fatal(err)
	}
	r.ClosingFrom = Active
	if err := s.Commit(r, "closing"); err == nil {
		t.Error("ClosingFrom change accepted")
	}
	r.ClosingFrom = ""
	if err := s.Commit(r, "closing"); err == nil {
		t.Error("ClosingFrom cleared")
	}
	// the stored record is unchanged by the refused commits
	got, err := s.Load(id1)
	if err != nil || got.ClosingFrom != Registering || got.RepoIDs["example-org/beta"] != 22 {
		t.Errorf("got %+v %v", got, err)
	}
}

func TestCommitRequiresClosingFromOnClosing(t *testing.T) {
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	mustCreate(t, s, r)
	r.State = Closing
	if err := s.Commit(r, "closing"); err == nil {
		t.Error("closing without ClosingFrom accepted")
	}
	r.ClosingFrom = Closed
	if err := s.Commit(r, "closing"); err == nil {
		t.Error("ClosingFrom closed accepted")
	}
	r = newRec(id1, "sbx-test-1")
	r.ClosingFrom = Registering
	if err := s.Commit(r, "x"); err == nil {
		t.Error("ClosingFrom on a registering record accepted")
	}
	r = newRec(id1, "sbx-test-1")
	r.State = Active
	if err := s.Commit(r, "active"); err == nil {
		t.Error("active before stage attached accepted")
	}
}

func TestLoad(t *testing.T) {
	s := newStore(t)
	// close (6.4 step 1) tells an unknown binding (3) from a corrupt record
	// whose mapping is incomplete (9): only the latter is IsIncompleteMapping.
	if _, err := s.Load(id1); exit.CodeOf(err) != exit.State || IsIncompleteMapping(err) {
		t.Errorf("unknown: %v", err)
	}
	if _, err := s.Load("../x"); exit.CodeOf(err) != exit.Usage {
		t.Errorf("bad id: %v", err)
	}
	// a record whose content names another ID is corrupt
	mustCreate(t, s, newRec(id1, "sbx-test-1"))
	b, _ := os.ReadFile(filepath.Join(s.Dir, id1+".json"))
	os.WriteFile(filepath.Join(s.Dir, id2+".json"), b, 0o600)
	if _, err := s.Load(id2); exit.CodeOf(err) != exit.Local {
		t.Errorf("mismatched id: %v", err)
	}
	if _, err := (Store{Dir: filepath.Join(s.Dir, "missing")}).Load(id1); exit.CodeOf(err) != exit.Local {
		t.Errorf("missing dir (sync fails): %v", err)
	}
}

func TestLoadRejectsUnknownFieldsAndSymlink(t *testing.T) {
	s := newStore(t)
	mustCreate(t, s, newRec(id1, "sbx-test-1"))
	if _, err := s.Load(id1); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.Dir, id1+".json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "{", `{"extra":1,`, 1)), 0o600)
	if _, err := s.Load(id1); exit.CodeOf(err) != exit.Local {
		t.Errorf("unknown field: %v", err)
	}
	os.WriteFile(p, append(b, []byte("{}")...), 0o600)
	if _, err := s.Load(id1); exit.CodeOf(err) != exit.Local {
		t.Errorf("trailing value: %v", err)
	}
	mustCreate(t, s, newRec(id2, "sbx-test-2"))
	os.Rename(filepath.Join(s.Dir, id2+".json"), filepath.Join(s.Dir, "real"))
	os.Symlink(filepath.Join(s.Dir, "real"), filepath.Join(s.Dir, id2+".json"))
	if _, err := s.Load(id2); exit.CodeOf(err) != exit.Local {
		t.Errorf("symlink: %v", err)
	}
}

func TestHolder(t *testing.T) {
	s := newStore(t)
	if h, err := s.Holder("sbx-test-1"); err != nil || h != nil {
		t.Fatalf("free: %v %v", h, err)
	}
	// closed + registering for one name → the registering one
	r := newRec(id1, "sbx-test-1")
	mustCreate(t, s, r)
	r.State, r.ClosingFrom = Closing, Registering
	if err := s.Commit(r, "closing"); err != nil {
		t.Fatal(err)
	}
	r.State = Closed
	if err := s.Commit(r, "closed"); err != nil {
		t.Fatal(err)
	}
	if h, err := s.Holder("sbx-test-1"); err != nil || h != nil {
		t.Fatalf("closed only: %v %v", h, err)
	}
	other := newRec(id2, "sbx-test-1")
	other.Domain = "personal" // ownership is across domains
	mustCreate(t, s, other)
	h, err := s.Holder("sbx-test-1")
	if err != nil || h == nil || h.BindingID != id2 {
		t.Fatalf("holder %v %v", h, err)
	}
	if h, err := s.Holder("sbx-test-10"); err != nil || h != nil {
		t.Errorf("other name: %v %v", h, err)
	}
	// notes.json and non-UUID names are ignored
	os.WriteFile(filepath.Join(s.Dir, "notes.json"), []byte("garbage"), 0o600)
	os.WriteFile(filepath.Join(s.Dir, "x"+id2+".json"), []byte("garbage"), 0o600)
	os.WriteFile(filepath.Join(s.Dir, id2+".json.bak"), []byte("garbage"), 0o600)
	os.WriteFile(filepath.Join(s.Dir, fsx.TempName("dom", "sbx-test-1")), []byte("garbage"), 0o600)
	if h, err := s.Holder("sbx-test-1"); err != nil || h == nil || h.BindingID != id2 {
		t.Fatalf("with ignored files: %v %v", h, err)
	}
	// two registering → exit 9
	mustCreate(t, s, newRec(id3, "sbx-test-1"))
	if _, err := s.Holder("sbx-test-1"); exit.CodeOf(err) != exit.Local {
		t.Errorf("two holders: %v", err)
	}
	if _, err := s.Holder("Bad"); exit.CodeOf(err) != exit.Usage {
		t.Errorf("bad name: %v", err)
	}
}

func TestScanUnreadableRecord(t *testing.T) {
	s := newStore(t)
	mustCreate(t, s, newRec(id1, "sbx-test-1"))
	if rs, err := s.Scan(); err != nil || len(rs) != 1 {
		t.Fatalf("scan %v %v", rs, err)
	}
	os.WriteFile(filepath.Join(s.Dir, id2+".json"), []byte("{"), 0o600)
	if _, err := s.Scan(); exit.CodeOf(err) != exit.Local {
		t.Errorf("scan: %v", err)
	}
	if _, err := s.Holder("sbx-test-1"); exit.CodeOf(err) != exit.Local {
		t.Errorf("holder: %v", err)
	}
	os.Remove(filepath.Join(s.Dir, id2+".json"))
	os.Mkdir(filepath.Join(s.Dir, id2+".json"), 0o700)
	if _, err := s.Scan(); exit.CodeOf(err) != exit.Local {
		t.Errorf("directory named like a record: %v", err)
	}
}

func TestTempFiles(t *testing.T) {
	s := newStore(t)
	a := fsx.TempName("dom", "sbx-test-1")
	b := fsx.TempName("other", "sbx-test-1")
	for _, n := range []string{a, b, ".tmp.dom.x", "notes.json"} {
		os.WriteFile(filepath.Join(s.Dir, n), nil, 0o600)
	}
	got, err := s.TempFiles("dom")
	if err != nil || len(got) != 1 || got[0] != a {
		t.Errorf("got %v %v", got, err)
	}
	if _, err := s.TempFiles("Bad"); exit.CodeOf(err) != exit.Usage {
		t.Errorf("bad domain: %v", err)
	}
}

// transition itself rejects every fixed-field change, independent of validate.
func TestTransitionFixedFields(t *testing.T) {
	base := newRec(id1, "sbx-test-1")
	for name, mut := range map[string]func(*Record){
		"Version":   func(r *Record) { r.Version = 2 },
		"BindingID": func(r *Record) { r.BindingID = id2 },
		"Domain":    func(r *Record) { r.Domain = "other" },
		"Sandbox":   func(r *Record) { r.Sandbox = "sbx-test-2" },
		"SbxID":     func(r *Record) { r.SbxID = "x" },
		"Kind":      func(r *Record) { r.Kind = "installation" },
		"Profile":   func(r *Record) { r.Profile = "push" },
		"Repos":     func(r *Record) { r.Repos = []string{"example-org/alpha", "example-org/gamma"} },
		"Issuer":    func(r *Record) { r.Issuer.UserID++ },
		"CreatedAt": func(r *Record) { r.CreatedAt = r.CreatedAt.Add(time.Nanosecond) },
	} {
		r := base
		r.Repos = append([]string(nil), base.Repos...)
		mut(&r)
		err := transition(base, r)
		if err == nil || !strings.Contains(err.Error(), "fixed field") {
			t.Errorf("%s: %v", name, err)
		}
	}
	same := base
	same.CreatedAt = base.CreatedAt.In(time.FixedZone("x", 3600))
	if err := transition(base, same); err != nil {
		t.Errorf("same instant in another zone: %v", err)
	}
}

// register's durable stages are committed one at a time: no stage is skipped,
// the mapping arrives exactly with pinned, and activation needs attached.
func TestCommitNoStageSkipping(t *testing.T) {
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	mustCreate(t, s, r)
	jump := pinned(r)
	jump.Stage, jump.State = Attached, Active
	if err := s.Commit(jump, "x"); err == nil {
		t.Error("reserved → active/attached accepted")
	}
	jump.State = Registering
	if err := s.Commit(jump, "x"); err == nil {
		t.Error("reserved → attached accepted")
	}
	cl := pinned(r)
	cl.State, cl.ClosingFrom = Closing, Registering
	if err := s.Commit(cl, "x"); err == nil {
		t.Error("mapping first written while entering closing")
	}
	p := pinned(r)
	if err := s.Commit(p, "pinned"); err != nil {
		t.Fatal(err)
	}
	act := p
	act.Stage, act.State = Attached, Active
	if err := s.Commit(act, "x"); err == nil {
		t.Error("pinned → active/attached accepted")
	}
	cl = p
	cl.Stage, cl.State, cl.ClosingFrom = Attached, Closing, Registering
	if err := s.Commit(cl, "x"); err == nil {
		t.Error("stage changed while entering closing")
	}
	got, err := s.Load(id1)
	if err != nil || got.Stage != Pinned || got.State != Registering {
		t.Errorf("got %+v %v", got, err)
	}
}

// A record too large to read back is never written.
func TestCommitRefusesOversizeRecord(t *testing.T) {
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	r.Repos = nil
	for i := 0; i < 12000; i++ {
		r.Repos = append(r.Repos, fmt.Sprintf("example-org/%05d-%s", i, strings.Repeat("x", 90)))
	}
	if err := s.Create(r); exit.CodeOf(err) != exit.Local {
		t.Fatalf("create: %v", err)
	}
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 0 {
		t.Errorf("files left: %v", ents)
	}
	// a large but legal set still round-trips through pinned
	r.Repos = r.Repos[:250]
	mustCreate(t, s, r)
	p := r
	p.Stage = Pinned
	p.RepoIDs = map[string]int64{}
	for i, n := range r.Repos {
		p.RepoIDs[n] = int64(1000000000 + i)
	}
	if err := s.Commit(p, "pinned"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(id1); err != nil {
		t.Fatal(err)
	}
}

// A commit too large to read back is refused and the committed record stays.
func TestCommitOversizeKeepsCommittedRecord(t *testing.T) {
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	r.Repos = nil
	for i := 0; i < 6000; i++ {
		r.Repos = append(r.Repos, fmt.Sprintf("example-org/%05d-%s", i, strings.Repeat("x", 94)))
	}
	mustCreate(t, s, r)
	p := r
	p.Stage = Pinned
	p.RepoIDs = map[string]int64{}
	for i, n := range r.Repos {
		p.RepoIDs[n] = int64(1000000000 + i)
	}
	if err := s.Commit(p, "pinned"); exit.CodeOf(err) != exit.Local {
		t.Fatalf("commit: %v", err)
	}
	got, err := s.Load(id1)
	if err != nil || got.Stage != Reserved || len(got.RepoIDs) != 0 {
		t.Fatalf("got stage %v ids %d err %v", got.Stage, len(got.RepoIDs), err)
	}
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 1 {
		t.Errorf("files: %d", len(ents))
	}
}

// Non-record names, non-ASCII ones included, are ignored by Scan.
func TestScanIgnoresUnrelatedNonASCII(t *testing.T) {
	s := newStore(t)
	mustCreate(t, s, newRec(id1, "sbx-test-1"))
	for _, n := range []string{"notiz-\u00e9.txt", id2 + ".j\u00e9on", "\u00fcber.json"} {
		os.WriteFile(filepath.Join(s.Dir, n), nil, 0o600)
	}
	if h, err := s.Holder("sbx-test-1"); err != nil || h == nil || h.BindingID != id1 {
		t.Errorf("holder: %v %v", h, err)
	}
}

// caseInsensitive reports whether dir's volume maps "X" and "x" to one file.
func caseInsensitive(t *testing.T, dir string) bool {
	t.Helper()
	p := filepath.Join(dir, "CaseProbe")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p)
	_, err := os.Stat(filepath.Join(dir, "caseprobe"))
	return err == nil
}

// Only byte-exact <lowercase UUID>.json names are records. A file stored
// under another name that the volume folds to a record name (U+FB00 "\ufb00"
// for "ff", or plain case variants) is ignored by Scan and Holder, and Load
// of the canonical ID refuses it (exit 9) instead of reading it through the
// volume's folding. Create of that ID refuses too.
func TestRecordAliasNamesRefused(t *testing.T) {
	const canonical = "0b8f2c4e-1a2b-4c3d-8e9f-0011223344ff"
	for _, alias := range []string{
		"0b8f2c4e-1a2b-4c3d-8e9f-0011223344\ufb00.json",
		"0B8F2C4E-1A2B-4C3D-8E9F-0011223344FF.json",
		canonical + ".JSON",
	} {
		t.Run(alias, func(t *testing.T) {
			s := newStore(t)
			if !caseInsensitive(t, s.Dir) {
				t.Skip("test volume is case-sensitive: aliases cannot occur")
			}
			mustCreate(t, s, newRec(canonical, "sbx-test-1"))
			if err := os.Rename(filepath.Join(s.Dir, canonical+".json"), filepath.Join(s.Dir, alias)); err != nil {
				t.Fatal(err)
			}
			ents, _ := os.ReadDir(s.Dir)
			if len(ents) != 1 || ents[0].Name() == canonical+".json" {
				t.Fatalf("volume did not keep the alias name: %v", ents)
			}
			if _, err := os.Stat(filepath.Join(s.Dir, canonical+".json")); err != nil {
				t.Skip("volume does not fold this alias to the canonical name")
			}
			if rs, err := s.Scan(); err != nil || len(rs) != 0 {
				t.Errorf("scan: %v %v", rs, err)
			}
			if h, err := s.Holder("sbx-test-1"); err != nil || h != nil {
				t.Errorf("holder: %v %v", h, err)
			}
			if _, err := s.Load(canonical); exit.CodeOf(err) != exit.Local {
				t.Errorf("load: %v", err)
			}
			if err := s.Create(newRec(canonical, "sbx-test-1")); exit.CodeOf(err) != exit.Local {
				t.Errorf("create: %v", err)
			}
			if ents, _ := os.ReadDir(s.Dir); len(ents) != 1 || ents[0].Name() != alias {
				t.Errorf("directory changed: %v", ents)
			}
		})
	}
}

// SPEC 6.4 token step 1: a record from stage pinned on without a complete,
// non-empty name → ID mapping is exit 3 for Load (no token is minted for an
// unpinned set); a scan still fails closed (9); a mapping before stage pinned
// is corrupt (9).
func TestLoadIncompleteMapping(t *testing.T) {
	for name, ids := range map[string]map[string]int64{
		"missing a member": {"example-org/alpha": 11},
		"empty":            nil,
		"zero ID":          {"example-org/alpha": 11, "example-org/beta": 0},
		"extra member":     {"example-org/alpha": 11, "example-org/beta": 22, "example-org/gamma": 33},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			r := pinned(newRec(id1, "sbx-test-1"))
			mustCreate(t, s, newRec(id1, "sbx-test-1"))
			if err := s.Commit(r, "pinned"); err != nil {
				t.Fatal(err)
			}
			r.RepoIDs = ids
			b, _ := json.Marshal(r)
			os.WriteFile(filepath.Join(s.Dir, id1+".json"), b, 0o600)
			if _, err := s.Load(id1); exit.CodeOf(err) != exit.State || !strings.Contains(err.Error(), "repository mapping") || !IsIncompleteMapping(err) {
				t.Errorf("Load: %v", err)
			}
			if _, err := s.Scan(); exit.CodeOf(err) != exit.Local {
				t.Errorf("Scan: %v", err)
			}
			next := pinned(newRec(id1, "sbx-test-1"))
			next.Stage = Attached
			if err := s.Commit(next, "x"); exit.CodeOf(err) != exit.Local {
				t.Errorf("Commit over it: %v", err)
			}
		})
	}
	s := newStore(t)
	r := newRec(id1, "sbx-test-1")
	mustCreate(t, s, r)
	r.RepoIDs = map[string]int64{"example-org/alpha": 11, "example-org/beta": 22}
	b, _ := json.Marshal(r)
	os.WriteFile(filepath.Join(s.Dir, id1+".json"), b, 0o600)
	if _, err := s.Load(id1); exit.CodeOf(err) != exit.Local {
		t.Errorf("mapping at stage reserved: %v", err)
	}
}
