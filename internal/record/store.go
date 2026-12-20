package record

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Store is the bindings directory of the owner root (config.Paths.Bindings).
// Only files named <lowercase UUID>.json are records; records are never
// deleted. The store takes no locks: callers hold the lifecycle lock of the
// record's sandbox name (or, for token, the binding lock) around every read
// they rely on, and the binding lock (inside the lifecycle lock) around every
// write.
type Store struct{ Dir string }

var recordNameRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$`)

// maxRecordSize bounds reads and writes alike, so every committed record
// can be read back (250 members with IDs need about 60 KiB).
const maxRecordSize = 1 << 20

func (s Store) path(id string) string { return filepath.Join(s.Dir, id+".json") }

// IsRecordName reports whether a directory entry name is a record's: exactly
// <lowercase UUID>.json (doctor reports every other name that is not a
// temporary file).
func IsRecordName(name string) bool { return recordNameRe.MatchString(name) }

// Create durably writes a new record in state registering, stage reserved
// (fault tag "reserved"). Version is set to 1 and CreatedAt to UTC. An
// existing record with that ID is exit 9. The caller holds the lifecycle lock
// of r.Sandbox and the binding lock of r.BindingID.
func (s Store) Create(r Record) error {
	r.Version = Version
	r.CreatedAt = r.CreatedAt.UTC()
	if err := r.validate(); err != nil {
		return err
	}
	if r.State != Registering || r.Stage != Reserved {
		return exit.New(exit.Local, "internal error: a new binding record must be registering at stage reserved")
	}
	if err := fsx.SyncDir(s.Dir); err != nil {
		return err
	}
	// Any entry the volume resolves for this path, an alias stored under
	// another name included, means the ID is taken: exit 9.
	if _, err := os.Lstat(s.path(r.BindingID)); !errors.Is(err, os.ErrNotExist) {
		return exit.New(exit.Local, "a binding record with this ID already exists: %s", r.BindingID)
	}
	return s.write(r, "reserved")
}

// Commit durably replaces the committed record r.BindingID with r, after
// checking that the fixed fields are unchanged, RepoIDs is written once and
// completely, ClosingFrom is written once, and the state and stage move only
// forward. tag names the fault points (fsx.AtomicWrite). The caller holds the
// lifecycle lock of the record's sandbox name and the binding lock of its ID.
func (s Store) Commit(r Record, tag string) error {
	r.CreatedAt = r.CreatedAt.UTC()
	if err := r.validate(); err != nil {
		return err
	}
	prev, err := s.Load(r.BindingID)
	if exit.CodeOf(err) == exit.State {
		return exit.New(exit.Local, "internal error: commit over a binding record that is unknown or has no complete repository mapping: %s", r.BindingID)
	}
	if err != nil {
		return err
	}
	if err := transition(prev, r); err != nil {
		return err
	}
	return s.write(r, tag)
}

func (s Store) write(r Record, tag string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return exit.New(exit.Local, "cannot encode a binding record")
	}
	b = append(b, '\n')
	if len(b) > maxRecordSize {
		return exit.New(exit.Local, "binding record %s would exceed the record size limit", r.BindingID)
	}
	return fsx.AtomicWrite(s.Dir, r.BindingID+".json", fsx.TempName(r.Domain, r.Sandbox), b, tag)
}

// Load syncs the directory, then reads and validates record id. An invalid
// ID is exit 2, an unknown binding exit 3, a record from stage pinned on
// without a complete name → ID mapping exit 3, anything else unreadable or
// invalid 9.
func (s Store) Load(id string) (Record, error) {
	if err := names.BindingID(id); err != nil {
		return Record{}, err
	}
	if err := fsx.SyncDir(s.Dir); err != nil {
		return Record{}, err
	}
	return s.read(id)
}

// Read is Load without the directory sync, for a caller that synced the
// directory itself (doctor: one sync before and one after reading every
// record, so a failed sync is told apart from an unreadable record).
func (s Store) Read(id string) (Record, error) {
	if err := names.BindingID(id); err != nil {
		return Record{}, err
	}
	return s.read(id)
}

func (s Store) read(id string) (Record, error) {
	f, err := os.OpenFile(s.path(id), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, Unknown(id)
	}
	if err != nil {
		return Record{}, exit.New(exit.Local, "cannot read binding record %s", id)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return Record{}, exit.New(exit.Local, "binding record %s is not a regular file", id)
	}
	// A case-insensitive volume opens a file stored as, e.g., <..ﬀ>.json or
	// <ID>.JSON through the canonical path; Scan ignores such a name, so Load
	// must refuse it too, or a record could be live for token but invisible
	// to Holder.
	if n, err := storedName(f, s.Dir, id+".json"); err != nil || n != id+".json" {
		return Record{}, exit.New(exit.Local, "binding record %s is not stored under its exact name", id)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecordSize+1))
	if err != nil || len(b) > maxRecordSize {
		return Record{}, exit.New(exit.Local, "cannot read binding record %s", id)
	}
	var r Record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || dec.More() {
		return Record{}, exit.New(exit.Local, "binding record %s is malformed", id)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Record{}, exit.New(exit.Local, "binding record %s is malformed", id)
	}
	if err := r.validateBase(); err != nil || r.BindingID != id {
		return Record{}, exit.New(exit.Local, "binding record %s is invalid", id)
	}
	// SPEC 6.4 token step 1: from stage pinned on, a record without a
	// complete, non-empty name → ID mapping is exit 3 (never minted for);
	// Scan still treats it as unreadable (9).
	if err := r.validateMapping(); err != nil {
		return Record{Domain: r.Domain}, incompleteMapping{exit.New(exit.State, "binding %s has no complete repository mapping: close it and register again", id)}
	}
	return r, nil
}

// Unknown is the answer for a binding ID without a record, and for another
// domain's binding (SPEC 6.4 "Name ownership": a command of domain D passes
// on nothing about another domain's records but whether a name is held).
func Unknown(id string) error {
	return exit.New(exit.State, "unknown binding %s", id)
}

// LoadOwn is Load for a command of domain: another domain's record, also
// one whose mapping is incomplete, is answered exactly like an unknown
// binding. A record that cannot be read at all fails as in Load (exit 9):
// its domain cannot be told.
func (s Store) LoadOwn(id, domain string) (Record, error) {
	r, err := s.Load(id)
	if (err == nil || IsIncompleteMapping(err)) && r.Domain != domain {
		return Record{}, Unknown(id)
	}
	if err != nil {
		return Record{}, err
	}
	return r, nil
}

var errIncompleteMapping = errors.New("incomplete repository mapping")

// incompleteMapping is Load's exit-3 error for a record from stage pinned on
// without a complete mapping; IsIncompleteMapping tells it from an unknown
// binding.
type incompleteMapping struct{ e *exit.Error }

func (m incompleteMapping) Error() string   { return m.e.Error() }
func (m incompleteMapping) Unwrap() []error { return []error{m.e, errIncompleteMapping} }

// IsIncompleteMapping reports whether err is Load's error for a record whose
// name → ID mapping is incomplete from stage pinned on: a corrupt record,
// which close reports as exit 9, unlike an unknown binding (exit 3).
func IsIncompleteMapping(err error) bool { return errors.Is(err, errIncompleteMapping) }

// Scan syncs the directory and returns every record, ordered by binding ID.
// Only byte-exact <lowercase UUID>.json names are records; every other name
// (temporary files, notes.json, a case or Unicode variant of a record name)
// is ignored. An unreadable or invalid record is exit 9 (scans fail closed).
func (s Store) Scan() ([]Record, error) {
	if err := fsx.SyncDir(s.Dir); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, exit.New(exit.Local, "cannot list the binding records")
	}
	var out []Record
	for _, e := range ents {
		if !recordNameRe.MatchString(e.Name()) {
			continue
		}
		id := e.Name()[:len(e.Name())-len(".json")]
		r, err := s.read(id)
		if err != nil {
			return nil, exit.New(exit.Local, "binding record %s is unreadable", id)
		}
		out = append(out, r)
	}
	return out, nil
}

// Holder returns the record holding sandbox name S (any domain): the one
// record for S that is not closed, or nil if S is free. Two or more such
// records are exit 9. The caller holds the lifecycle lock of S.
func (s Store) Holder(sandbox string) (*Record, error) {
	if err := names.Sandbox(sandbox); err != nil {
		return nil, err
	}
	rs, err := s.Scan()
	if err != nil {
		return nil, err
	}
	var h *Record
	for i := range rs {
		if rs[i].Sandbox != sandbox || rs[i].State == Closed {
			continue
		}
		if h != nil {
			return nil, exit.New(exit.Local, "two binding records hold sandbox %s: %s and %s", sandbox, h.BindingID, rs[i].BindingID)
		}
		h = &rs[i]
	}
	return h, nil
}

// TempFiles lists the names (not paths) of domain's leftover temporary files
// in the bindings directory; malformed names and other domains' are skipped.
func (s Store) TempFiles(domain string) ([]string, error) {
	if err := names.Domain(domain); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, exit.New(exit.Local, "cannot list the binding records")
	}
	var out []string
	for _, e := range ents {
		if d, _, ok := fsx.ParseTempName(e.Name()); ok && d == domain {
			out = append(out, e.Name())
		}
	}
	return out, nil
}
