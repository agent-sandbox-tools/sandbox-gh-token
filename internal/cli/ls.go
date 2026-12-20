package cli

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
)

const lsColumns = "BINDING\tSTATE\tSANDBOX\tSBX-ID\tKIND\tPROFILE\tREPOS\tEXPIRES\tFP"

// runLs is `ls --domain D` (SPEC 8.1): the domain's bindings with state,
// sandbox name and sbx ID, kind, profile, repository set, and the newest
// emitted token's expiry and display fingerprint; never a token. With the
// keychain file locked the token columns read `token: locked` and ls exits
// 4. Other domains' records are not shown.
func runLs(io IO, env Env, domain string) int {
	d, err := openDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	recs, err := d.domainRecordsIfAny()
	if err != nil {
		return failErr(io, err)
	}
	kc, err := d.keychain()
	if err != nil {
		return failErr(io, err)
	}
	if kc == nil {
		return fail(io, exit.Usage, "this host keeps no keychain file for the domain")
	}
	var newest map[string]ledger.Entry
	var lockErr error
	if len(recs) > 0 {
		if newest, lockErr, err = newestEmitted(kc, d.paths.StateLocks); err != nil {
			return failErr(io, err)
		}
	}
	tw := tabwriter.NewWriter(io.Stdout, 0, 0, 2, ' ', 0)
	tw.Write([]byte(lsColumns + "\n"))
	for _, r := range recs {
		row := []string{r.BindingID, string(r.State), r.Sandbox, r.SbxID, r.Kind, r.Profile, strings.Join(r.Repos, ",")}
		e, ok := newest[r.BindingID]
		switch {
		case lockErr != nil:
			row = append(row, "token: locked")
		case !ok:
			row = append(row, "-", "-")
		default:
			exp := "-"
			if e.ExpiresAt != nil {
				exp = e.ExpiresAt.UTC().Format(time.RFC3339)
			}
			row = append(row, exp, exit.Fingerprint(e.Token))
		}
		tw.Write([]byte(strings.Join(row, "\t") + "\n"))
	}
	if tw.Flush() != nil {
		return fail(io, exit.Local, "cannot write to stdout")
	}
	if lockErr != nil {
		return failErr(io, lockErr)
	}
	return 0
}

// domainRecordsIfAny is every committed record of this domain, ordered by
// binding ID; none if nothing was ever registered on this Mac (no bindings
// directory). A failed scan (an unreadable record, a failed directory sync)
// keeps its own controlled message; doctor names the record.
func (d *dom) domainRecordsIfAny() ([]record.Record, error) {
	if _, err := os.Lstat(d.paths.Bindings); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	all, err := record.Store{Dir: d.paths.Bindings}.Scan()
	if err != nil {
		return nil, exit.New(exit.CodeOf(err), "the binding records cannot be read consistently (%s): run `doctor`", msgOf(err))
	}
	// Scan synced before reading; ls takes no lifecycle lock, so a record
	// renamed in between is committed by syncing once more before it is
	// shown (SPEC 6.4: nothing relies on an uncommitted record).
	if err := fsx.SyncDir(d.paths.Bindings); err != nil {
		return nil, err
	}
	var out []record.Record
	for _, r := range all {
		if r.Domain == d.name {
			out = append(out, r)
		}
	}
	return out, nil
}

// newestEmitted maps each binding to its newest emitted ledger entry. A
// locked or missing keychain file is lockErr (exit 4), also when
// the lock comes between the status check and the read.
func newestEmitted(kc kv.Store, locks string) (newest map[string]ledger.Entry, lockErr, err error) {
	st, err := kc.Status()
	if err != nil {
		return nil, nil, err
	}
	switch st {
	case kv.Locked:
		return nil, exit.New(exit.Locked, "the keychain file is locked: token columns not shown; run `unlock`"), nil
	case kv.Missing:
		return nil, exit.New(exit.Locked, "the keychain file is missing: token columns not shown; run `setup`"), nil
	}
	entries, err := ledger.Ledger{KV: kc, LocksDir: locks}.All()
	if exit.CodeOf(err) == exit.Locked {
		return nil, exit.New(exit.Locked, "the keychain file is locked: token columns not shown; run `unlock`"), nil
	}
	if err != nil {
		return nil, nil, err
	}
	newest = map[string]ledger.Entry{}
	for _, e := range entries {
		if e.Purpose != ledger.Emitted {
			continue
		}
		if n, ok := newest[e.BindingID]; !ok || e.CreatedAt.After(n.CreatedAt) {
			newest[e.BindingID] = e
		}
	}
	return newest, nil, nil
}
