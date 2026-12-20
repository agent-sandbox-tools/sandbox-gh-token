package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

// reapHook runs right before reap waits for a lock: "lifecycle" (binding
// ID) before a binding's lifecycle lock, "binding" (binding ID) before its
// binding lock, "tempfile" (file name) before a temporary file's lifecycle
// lock; "tempfiles" before the temporary files are listed; and
// "tempfile-gone" (file name) when a temporary file is found gone under its
// lock. Tests only.
var reapHook = func(point, name string) {}

// RegisterTimeout: reap closes a binding still registering this long after
// its created_at (SPEC 6.4 Reap).
const RegisterTimeout = 10 * time.Minute

// Reap is SPEC 6.4 "Reap" for the domain of d.Cfg. It returns the lines it
// reports (findings; the command exits 1 if there are any) and an error for
// an inventory failure (exit 9 even with findings, SPEC 8.3): sbx ls or sbx
// secret ls failing (nothing is done), a binding record, the token ledger
// or the temporary files that cannot be read or listed, or a sandbox name
// held twice (everything else is still done; the message names which). A
// domain keychain file found locked while the ledger is read is exit 4 with
// the unlock remedy instead, also when other inventory
// failures happened (close step 5's order: 4 before 9).
//
// Every binding of the domain is handled under the lifecycle lock of its
// sandbox name with the record re-read: closing, registering for more than
// RegisterTimeout, and active with its sandbox gone or replaced → the close
// routine (never --stop). Then, unless the close routine reached its
// revocation step, the binding's entries due for a retry (revoking,
// rejected, candidate) are re-read under the binding lock and revoked, and
// its done and expired emitted entries are dropped. Entries of a binding
// whose record is confirmed absent are revoked and dropped with the ledger
// lock only around each read and write. This domain's leftover temporary
// files are removed under their sandbox name's lifecycle lock. A global
// github secret is reported, never deleted.
func Reap(ctx context.Context, d tokenflow.Deps, s sbx.Client) ([]string, error) {
	if d.Cfg == nil {
		return nil, exit.New(exit.Local, "internal error: no domain configuration")
	}
	r := &reaper{ctx: ctx, d: d, s: s, domain: d.Cfg.Name, now: d.Now}
	if r.now == nil {
		r.now = time.Now
	}
	err := r.run()
	code := exit.CodeOf(err)
	o := logx.OK
	if err != nil {
		o = logx.Failed
	} else if len(r.lines) > 0 {
		code = exit.Findings
	}
	logLine(d, r.domain, "", "reap", o, code, "", nil)
	return r.lines, err
}

type reaper struct {
	ctx    context.Context
	d      tokenflow.Deps
	s      sbx.Client
	domain string
	now    func() time.Time
	lines  []string
	// known: binding IDs whose record is not confirmed absent.
	known map[string]bool
	// dup: sandbox names held by two or more bindings that are not closed
	// in reap's first scan (reported once; the scan under the lifecycle
	// lock decides whether a binding under the name is closed).
	dup map[string]bool
	// failed: the inventory failures, each named once in the final message.
	failed []string
	// locked: a ledger read found the domain's keychain file locked (exit 4).
	locked bool
	// listErr: the text of the ledger listing's failure; a binding's own
	// listing failing with the same text adds no second line.
	listErr string
}

// The inventory failures the final exit-9 message names.
const (
	failRecord     = "a binding record could not be read"
	failConsistent = "the binding records for a sandbox name could not be read consistently"
	failDup        = "a sandbox name is held by more than one binding that is not closed"
	failLedger     = "the token ledger could not be read completely"
	failTemp       = "the leftover temporary files could not be listed"
)

// inventoryFailed notes an inventory failure (exit 9).
func (r *reaper) inventoryFailed(what string) {
	if !slices.Contains(r.failed, what) {
		r.failed = append(r.failed, what)
	}
}

// ledgerUnreadable notes a failed read of the token ledger and reports the
// line format gives, unless the same failure was reported already: a
// locked keychain file once, any other failure of the ledger listing once.
func (r *reaper) ledgerUnreadable(err error, format string, a ...any) {
	if exit.CodeOf(err) == exit.Locked {
		if r.locked {
			return
		}
		r.locked = true
	} else {
		r.inventoryFailed(failLedger)
		if r.listErr != "" && errText(err) == r.listErr {
			return
		}
	}
	r.report(format, a...)
}

// result is the error the inventory failures make (nil without any).
func (r *reaper) result() error {
	var parts []string
	if r.locked {
		parts = append(parts, "the domain's keychain file is locked, so the token ledger could not be read")
	}
	parts = append(parts, r.failed...)
	if len(parts) == 0 {
		return nil
	}
	msg := "reap: " + strings.Join(parts, "; ") + " (see the lines above); everything else was done"
	if r.locked {
		return exit.New(exit.Locked, "%s: run `unlock` for this domain, then run reap again", msg)
	}
	return exit.New(exit.Local, "%s", msg)
}

func (r *reaper) report(format string, a ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, a...))
}

func (r *reaper) run() error {
	// The records are read before the sbx inventory: a record seen here was
	// created after its sandbox existed (register step 1), so a sandbox the
	// later inventory does not show under its ID is gone for it. Records are
	// only read here; each is re-read under its lifecycle lock.
	mine, noDir, rerr := r.records()
	list, lerr := r.s.List(r.ctx)
	// The global secret is reported (S-5) whenever sbx can list it, also
	// when nothing else can be done.
	global, gerr := r.s.GlobalGitHubSecret(r.ctx)
	if gerr == nil && global {
		r.report("a global github secret exists in sbx (S-5): register refuses, and close refuses whenever it has to detach a sandbox, while it exists; report it to whoever set it (it is never deleted automatically)")
	}
	switch {
	case rerr != nil:
		return exit.New(exit.Local, "reap: %s; nothing was done", errText(rerr))
	case lerr != nil:
		return exit.New(exit.Local, "reap: the sbx inventory failed (%s); nothing was done", errText(lerr))
	case gerr != nil:
		return exit.New(exit.Local, "reap: listing the sbx secrets failed (%s); nothing was done", errText(gerr))
	}

	// The ledger's inventory is the bindings that have entries, from the
	// item names alone; each binding's entries are read on their own later,
	// so an unreadable item hides no other binding's entries.
	// A listing that fails is reported once: closed bindings are not
	// locked for it (closed is final; close step 5 deleted their entries).
	ids, lerr := r.d.Ledger.Bindings()
	if lerr != nil {
		r.ledgerUnreadable(lerr, "the token ledger could not be listed (%s): the entries of bindings without a record, or closed, were not revoked or dropped", errText(lerr))
		r.listErr = errText(lerr)
	}
	withEntries := map[string]bool{}
	for _, id := range ids {
		withEntries[id] = true
	}
	for _, rec := range mine {
		r.binding(rec, list, withEntries[rec.BindingID])
	}
	for _, id := range ids {
		if !r.known[id] {
			r.orphan(id)
		}
	}
	if !noDir {
		r.tempFiles()
	}
	return r.result()
}

// errText is an error's fixed text.
func errText(err error) string {
	var e *exit.Error
	if errors.As(err, &e) {
		return e.Msg
	}
	return "an unexpected internal error occurred"
}

// records reads every record of the owner root once: this domain's
// readable records, and in r.known the IDs that are not confirmed absent
// (readable records of any domain and unreadable ones: a read error is not
// absence). noDir: the bindings directory does not exist (nothing was ever
// registered on this host).
func (r *reaper) records() (mine []record.Record, noDir bool, err error) {
	dir := r.d.Records.Dir
	r.known, r.dup = map[string]bool{}, map[string]bool{}
	if r.noBindingsDir() {
		return nil, true, nil
	}
	if err := fsx.SyncDir(dir); err != nil {
		return nil, false, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, exit.New(exit.Local, "cannot list the binding records")
	}
	holders := map[string]int{}   // sandbox name → records that are not closed, any domain
	ours := map[string][]string{} // sandbox name → this domain's bindings among them
	for _, e := range ents {
		if !record.IsRecordName(e.Name()) {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		rec, err := r.d.Records.Read(id)
		switch {
		case err == nil:
			r.known[id] = true
			if rec.State != record.Closed {
				holders[rec.Sandbox]++
				if rec.Domain == r.domain {
					ours[rec.Sandbox] = append(ours[rec.Sandbox], rec.BindingID)
				}
			}
			if rec.Domain == r.domain {
				mine = append(mine, rec)
			}
		case exit.CodeOf(err) == exit.State && !record.IsIncompleteMapping(err):
			// Gone since the listing: absence is confirmed again later.
		default:
			r.known[id] = true
			r.inventoryFailed(failRecord)
			r.report("binding record %s is unreadable or invalid: its ledger entries are kept (a read error is not absence); run `doctor`", id)
		}
	}
	// SPEC 6.4 "Name ownership": two records for a name that are not closed
	// fail the scan closed (9). Reap acts only under names this domain
	// holds, and passes on nothing about other domains' records: a name
	// held twice counts here only if a binding of this domain holds it, and
	// the line names only this domain's bindings.
	var held []string
	for name, n := range holders {
		if n > 1 && len(ours[name]) > 0 {
			held = append(held, name)
		}
	}
	slices.Sort(held)
	for _, name := range held {
		r.dup[name] = true
		r.inventoryFailed(failDup)
		r.report("sandbox %s is held by more than one binding that is not closed (this domain's: %s): no binding is closed under that name while it is; run `doctor`", name, strings.Join(ours[name], ", "))
	}
	return mine, false, nil
}

// sandboxGone: the inventory shows no sandbox under rec's name, or one with
// another sbx ID (SPEC 6.4 "Name ownership": the binding's sandbox is gone).
func sandboxGone(list []sbx.Sandbox, rec record.Record) bool {
	for _, sb := range list {
		if sb.Name == rec.Sandbox {
			return !strings.EqualFold(sb.ID, rec.SbxID)
		}
	}
	return true
}

// binding handles one binding of this domain under the lifecycle lock of
// its sandbox name, with the record re-read after acquiring it. A record
// confirmed absent there is left to the orphan pass.
func (r *reaper) binding(seen record.Record, list []sbx.Sandbox, hasEntries bool) {
	if seen.State == record.Closed && !hasEntries {
		return // closed is final, and no token runs for it
	}
	if err := fsx.EnsureDir(r.d.Paths.LifecycleLocks, 0o700); err != nil {
		r.report("binding %s: %s", seen.BindingID, errText(err))
		return
	}
	reapHook("lifecycle", seen.BindingID)
	lk, err := lock.Lifecycle(r.d.Paths.LifecycleLocks, seen.Sandbox)
	if err != nil {
		r.report("binding %s: %s", seen.BindingID, errText(err))
		return
	}
	defer lk.Release()
	rec, err := r.d.Records.Load(seen.BindingID)
	if exit.CodeOf(err) == exit.State && !record.IsIncompleteMapping(err) {
		delete(r.known, seen.BindingID) // confirmed absent: an orphan now
		return
	}
	if err != nil {
		r.inventoryFailed(failRecord)
		r.report("binding record %s cannot be read under its lifecycle lock (%s): the binding and its ledger entries are left as they are", seen.BindingID, errText(err))
		return
	}
	if rec.Domain != r.domain || rec.Sandbox != seen.Sandbox {
		r.report("binding record %s changed fixed fields since it was read: it is left as it is; run `doctor`", seen.BindingID)
		return
	}
	var closeIt bool
	switch rec.State {
	case record.Closing:
		closeIt = true
	case record.Registering:
		closeIt = r.now().Sub(rec.CreatedAt) > RegisterTimeout
	case record.Active:
		closeIt = sandboxGone(list, rec)
	}
	revokeDue := true
	if closeIt && r.holds(rec) {
		revoking, err := closeRoutine(r.ctx, r.d, r.s, lk, rec, CloseOpts{})
		// The close command's log line (S-2), for the close reap ran.
		logLine(r.d, r.domain, rec.BindingID, "close", outcome(err), exit.CodeOf(err), "", nil)
		if err == nil {
			return
		}
		r.report("%s", errText(err))
		// Step 4 tried every entry not done: no second request; the
		// entries done by now, or past their expiry, are dropped.
		revokeDue = !revoking
	}
	r.retry(rec, revokeDue)
}

// holds: rec is the one binding that is not closed holding its sandbox
// name. Before the close routine acts on sbx under the name, the records
// are scanned again under its lifecycle lock, and that scan decides (a
// name held twice at reap's first scan may be held once by now): an
// unreadable record, or two bindings holding the name, fail closed (SPEC
// 6.4 "Name ownership", exit 9) and nothing is done under the name.
func (r *reaper) holds(rec record.Record) bool {
	h, err := r.d.Records.Holder(rec.Sandbox)
	if err == nil && h != nil && h.BindingID == rec.BindingID {
		return true
	}
	if r.dup[rec.Sandbox] {
		return false // the first scan's line names the name already
	}
	r.inventoryFailed(failConsistent)
	r.report("the binding records for sandbox %s cannot be read consistently (an unreadable record, or two bindings holding the name): binding %s is not closed; run `doctor`", rec.Sandbox, rec.BindingID)
	return false
}

// due: an entry whose revocation reap retries (SPEC 6.4 Reap: revoking,
// rejected and candidate entries of any binding).
func due(en ledger.Entry) bool {
	return en.State != ledger.Done &&
		(en.State == ledger.Revoking || en.Purpose == ledger.Rejected || en.Purpose == ledger.Candidate)
}

// pastExpiry: an entry not done whose expiry has passed at now; close step
// 4 counts it done on that evidence, without a request to GitHub.
func pastExpiry(en ledger.Entry, now time.Time) bool {
	return en.State != ledger.Done && en.ExpiresAt != nil && now.After(*en.ExpiresAt)
}

// expired: an emitted entry past its expiry at now (dropped once that is
// confirmed).
func expired(en ledger.Entry, now time.Time) bool {
	return en.Purpose == ledger.Emitted && pastExpiry(en, now)
}

func parentsOf(entries []ledger.Entry) map[string]bool {
	p := map[string]bool{}
	for _, en := range entries {
		if en.ParentSHA256 != "" {
			p[en.ParentSHA256] = true
		}
	}
	return p
}

// retry revokes rec's entries due for a retry and drops its done and
// expired emitted entries; with revokeDue false (the close routine has just
// tried them) it sends no request: it drops the entries that are done, and
// those whose expiry has passed by now once that is confirmed. The binding's
// entries are listed again under the binding lock, so a candidate a running
// token routine is verifying (it holds the binding lock) is seen only after
// that routine has emitted or rejected it, and an entry that became due
// since reap's inventory is found; a due entry still live is set revoking
// there. The binding lock is released before any GitHub I/O. The caller
// holds the lifecycle lock.
func (r *reaper) retry(rec record.Record, revokeDue bool) {
	c := &closer{d: r.d, s: r.s, domain: r.domain, id: rec.BindingID, sandbox: rec.Sandbox, rec: rec, clientID: rec.Issuer.ClientID}
	var v revocation
	defer v.zero()
	reapHook("binding", rec.BindingID)
	bl, err := lock.Binding(r.d.Paths.StateLocks, rec.BindingID)
	if err != nil {
		r.report("binding %s: %s; its ledger entries are left for the next reap", rec.BindingID, errText(err))
		return
	}
	entries, err := r.d.Ledger.ForBinding(rec.BindingID)
	if err != nil {
		bl.Release()
		r.ledgerUnreadable(err, "binding %s: the token ledger could not be read (%s); its ledger entries are left as they are", rec.BindingID, errText(err))
		return
	}
	// The clock is read once, here under the binding lock, and that reading
	// decides every entry's expiry, also in the revocation below (close
	// step 4 reads c.now again): a clock crossing an expiry or stepping
	// back between readings cannot send a live emitted entry to GitHub.
	now := r.now()
	c.now = func() time.Time { return now }
	parents := parentsOf(entries)
	var revoke, drop []ledger.Entry
	for _, cur := range entries {
		parent := parents[digest(cur.Token)]
		switch {
		case cur.State == ledger.Done:
			drop = append(drop, cur)
		case (expired(cur, now) || (!revokeDue && pastExpiry(cur, now))) && !parent:
			// Expiry is close step 4's evidence: done without a request to
			// GitHub. (An entry holding a parent token is never marked
			// done: in a retry it goes to revoke below, which reports it
			// and never revokes it; after a close, the close routine
			// reported it.)
			if _, err := c.markDone(cur, logx.OK); err != nil {
				ledgerFailed(&v.t, err)
				v.t.remain++
				continue
			}
			cur.State = ledger.Done
			drop = append(drop, cur)
		case !revokeDue:
		case due(cur):
			if cur.State == ledger.Live {
				cur.State = ledger.Revoking
				if err := r.d.Ledger.Update(cur); err != nil {
					ledgerFailed(&v.t, err)
					v.t.remain++
					continue
				}
			}
			revoke = append(revoke, cur)
		case parent && expired(cur, now): // reported, never revoked (revokeOne)
			revoke = append(revoke, cur)
		}
	}
	bl.Release()
	r.revokeAndDrop(c, &v, revoke, drop, parents,
		fmt.Sprintf("binding %s", rec.BindingID))
}

// orphan revokes and drops the entries of a binding whose record is
// confirmed absent: no token routine can run without a record, so no
// binding lock is taken; the ledger lock is held only around each read and
// write, and the outcome of a revocation is written only if the entry is
// not gone or done by then (another reap).
func (r *reaper) orphan(id string) {
	_, err := r.d.Records.Load(id)
	switch {
	case err == nil:
		return // created since the scan: the next reap handles it
	case r.noBindingsDir():
		// No bindings directory: no record exists (Load fails on its sync).
	case exit.CodeOf(err) != exit.State || record.IsIncompleteMapping(err):
		r.inventoryFailed(failRecord)
		r.report("binding record %s cannot be read (%s): its ledger entries are kept (a read error is not absence)", id, errText(err))
		return
	}
	entries, err := r.d.Ledger.ForBinding(id)
	if err != nil {
		r.ledgerUnreadable(err, "binding %s (no binding record): the token ledger could not be read (%s); its ledger entries are left as they are", id, errText(err))
		return
	}
	parents := parentsOf(entries)
	byClient := map[string][]ledger.Entry{}
	var clients []string
	for _, en := range entries {
		if byClient[en.ClientID] == nil {
			clients = append(clients, en.ClientID)
		}
		byClient[en.ClientID] = append(byClient[en.ClientID], en)
	}
	slices.Sort(clients)
	for _, cid := range clients {
		c := &closer{d: r.d, s: r.s, domain: r.domain, id: id, now: r.now, clientID: cid, settle: true}
		var v revocation
		var revoke, drop []ledger.Entry
		for _, en := range byClient[cid] {
			if en.State == ledger.Done {
				drop = append(drop, en)
			} else {
				revoke = append(revoke, en)
			}
		}
		r.revokeAndDrop(c, &v, revoke, drop, parents,
			fmt.Sprintf("binding %s (no binding record)", id))
		v.zero()
	}
}

// noBindingsDir: the bindings directory is confirmed absent (ENOENT; any
// other error confirms nothing).
func (r *reaper) noBindingsDir() bool {
	_, err := os.Lstat(r.d.Records.Dir)
	return errors.Is(err, fs.ErrNotExist)
}

// revokeAndDrop runs close step 4 on revoke (the close routine's per-entry
// revocation), then deletes the entries that are done; what remains is one
// line in close step 5's aggregate order.
func (r *reaper) revokeAndDrop(c *closer, v *revocation, revoke, drop []ledger.Entry, parents map[string]bool, what string) {
	for _, en := range revoke {
		if c.revoke(r.ctx, en, parents, v) {
			drop = append(drop, en)
		}
	}
	dropped := 0
	var dropErr error
	for _, en := range drop {
		if err := r.d.Ledger.Delete(en); err != nil {
			if dropErr == nil {
				dropErr = err
			}
			continue
		}
		dropped++
	}
	if v.t.remain > 0 {
		head := fmt.Sprintf("%s: %d ledger entr%s not revoked yet", what, v.t.remain, entryWord(v.t.remain))
		r.report("%s", errText(v.t.err(head, "then run reap again", "run reap again")))
	}
	if dropErr != nil {
		r.report("%s: %d revoked or expired ledger entr%s could not be dropped (%s): run reap again", what, len(drop)-dropped, entryWord(len(drop)-dropped), errText(dropErr))
	}
}

// ledgerFailed is a failed ledger read or write in t (the reasons close's
// step 4 uses for a failed ledger write).
func ledgerFailed(t *tally, err error) {
	switch {
	case exit.CodeOf(err) == exit.Locked:
		t.locked = true
	case kv.IsRefusedUnknown(err):
		t.addLocal(kv.MsgRefusedUnknown) // SPEC S-1
	default:
		t.addLocal("the token ledger could not be read or written")
	}
}

// tempFiles removes this domain's leftover temporary files (SPEC 6.4
// "Durable writes"): each only under the lifecycle lock of the sandbox name
// it carries and only if it is still there; other domains' files and
// malformed names are skipped (Store.TempFiles).
func (r *reaper) tempFiles() {
	reapHook("tempfiles", "")
	names, err := r.d.Records.TempFiles(r.domain)
	if err != nil {
		r.inventoryFailed(failTemp)
		r.report("leftover temporary files: %s", errText(err))
		return
	}
	if len(names) == 0 {
		return
	}
	if err := fsx.EnsureDir(r.d.Paths.LifecycleLocks, 0o700); err != nil {
		r.report("leftover temporary files: %s", errText(err))
		return
	}
	for _, n := range names {
		r.tempFile(n)
	}
}

func (r *reaper) tempFile(name string) {
	_, sandbox, ok := fsx.ParseTempName(name)
	if !ok {
		return
	}
	reapHook("tempfile", name)
	lk, err := lock.Lifecycle(r.d.Paths.LifecycleLocks, sandbox)
	if err != nil {
		r.report("leftover temporary file %s: %s", name, errText(err))
		return
	}
	defer lk.Release()
	p := filepath.Join(r.d.Records.Dir, name)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		reapHook("tempfile-gone", name)
		return
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.report("leftover temporary file %s could not be removed", name)
	}
}
