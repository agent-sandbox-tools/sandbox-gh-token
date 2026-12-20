// Package lifecycle holds the binding lifecycle (SPEC 6.4): the close
// routine and the close command, register, status and reap.
//
// Messages are fixed text with binding IDs, sandbox names, client IDs and
// status codes; never a token, a secret or text from GitHub or sbx.
package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

// CloseOpts: Stop lets close stop a running sandbox of a binding that
// became active (close --stop).
type CloseOpts struct{ Stop bool }

// msgSecretRejected is SPEC 8.3's text for a rejected client secret.
const msgSecretRejected = "client secret rejected: check the vault item and run `setup`"

// Close is the close command (SPEC 6.4 "Close"): it finds the binding by ID,
// or this domain's binding holding sandbox, takes the lifecycle lock of its
// sandbox name and runs CloseRoutine. Exactly one of bindingID and sandbox
// is given.
func Close(ctx context.Context, d tokenflow.Deps, s sbx.Client, domain, bindingID, sandbox string, o CloseOpts) error {
	if err := names.Domain(domain); err != nil {
		return err
	}
	if (bindingID == "") == (sandbox == "") {
		return exit.New(exit.Usage, "close: give exactly one of --binding and --sandbox")
	}
	if d.Cfg == nil || d.Cfg.Name != domain {
		return exit.New(exit.Local, "internal error: the configuration is not domain %s's", domain)
	}
	var (
		lk  *lock.Lock
		rec record.Record
		err error
	)
	if bindingID != "" {
		lk, rec, err = byBinding(d, domain, bindingID)
	} else {
		lk, rec, err = bySandbox(d, domain, sandbox)
	}
	defer lk.Release()
	if err == nil && rec.BindingID != "" {
		err = CloseRoutine(ctx, d, s, lk, rec, o)
	}
	id := rec.BindingID
	if id == "" {
		id = bindingID
	}
	logLine(d, domain, id, "close", outcome(err), exit.CodeOf(err), "", nil)
	return err
}

func outcome(err error) logx.Outcome {
	switch exit.CodeOf(err) {
	case exit.Success:
		return logx.OK
	case exit.Usage, exit.State, exit.GlobalSecret:
		return logx.Refused
	}
	return logx.Failed
}

// loadErr maps a record that Load finds incomplete from stage pinned on to
// exit 9: it is corrupt, not unknown, and close cannot fix it.
func loadErr(err error, id string) error {
	if record.IsIncompleteMapping(err) {
		return exit.New(exit.Local, "binding record %s is corrupt (its repository mapping is incomplete): close cannot run on it; the record is kept for inspection", id)
	}
	return err
}

// byBinding reads the record to learn its sandbox name (fixed at creation),
// then takes that name's lifecycle lock; CloseRoutine re-reads it.
func byBinding(d tokenflow.Deps, domain, id string) (*lock.Lock, record.Record, error) {
	if err := names.BindingID(id); err != nil {
		return nil, record.Record{}, err
	}
	rec, err := d.Records.LoadOwn(id, domain)
	if err != nil {
		return nil, record.Record{}, loadErr(err, id)
	}
	lk, err := lock.Lifecycle(d.Paths.LifecycleLocks, rec.Sandbox)
	if err != nil {
		return nil, record.Record{}, err
	}
	return lk, rec, nil
}

// bySandbox finds, under the lifecycle lock of sandbox, the binding that
// holds the name. Not held: exit 0 if this domain has a closed binding for
// the name (close is idempotent), else exit 3.
func bySandbox(d tokenflow.Deps, domain, sandbox string) (*lock.Lock, record.Record, error) {
	if err := names.Sandbox(sandbox); err != nil {
		return nil, record.Record{}, err
	}
	lk, err := lock.Lifecycle(d.Paths.LifecycleLocks, sandbox)
	if err != nil {
		return nil, record.Record{}, err
	}
	h, err := d.Records.Holder(sandbox)
	if err != nil {
		return lk, record.Record{}, scanErr(err, sandbox)
	}
	if h != nil {
		if h.Domain != domain {
			return lk, record.Record{}, exit.New(exit.State, "sandbox %s is held by a binding of another domain", sandbox)
		}
		return lk, *h, nil
	}
	rs, err := d.Records.Scan()
	if err != nil {
		return lk, record.Record{}, scanErr(err, sandbox)
	}
	for _, r := range rs {
		if r.Sandbox == sandbox && r.Domain == domain {
			return lk, record.Record{}, nil // closed already
		}
	}
	return lk, record.Record{}, exit.New(exit.State, "no binding of domain %s holds sandbox %s", domain, sandbox)
}

// scanErr replaces a scan's error, which can name other domains' binding
// IDs, by fixed text with its code (SPEC 6.4 "Name ownership": another
// domain's records answer only "is S held?").
func scanErr(err error, sandbox string) error {
	return exit.New(exit.CodeOf(err), "the binding records for sandbox %s cannot be read consistently (an unreadable record, or two bindings holding the name): run `doctor`", sandbox)
}

// CloseRoutine runs SPEC 6.4's close steps 1-5 for rec's binding. held must
// be the caller's lifecycle lock of rec.Sandbox (SPEC 6.4 "Lock
// precondition"): the close command, register's rollback and reap all hold
// it already; the routine never takes it. A violated precondition panics in
// tests and is exit 9 otherwise. The routine re-reads the record under the
// binding lock, so rec only names the binding.
func CloseRoutine(ctx context.Context, d tokenflow.Deps, s sbx.Client, held *lock.Lock, rec record.Record, o CloseOpts) error {
	_, err := closeRoutine(ctx, d, s, held, rec, o)
	return err
}

// closeRoutine is CloseRoutine; revoking reports whether step 4 tried the
// binding's entries (it read the ledger), so reap knows whether they were
// already tried.
func closeRoutine(ctx context.Context, d tokenflow.Deps, s sbx.Client, held *lock.Lock, rec record.Record, o CloseOpts) (revoking bool, err error) {
	if !held.Held() || held.Kind() != lock.KindLifecycle || held.Name() != rec.Sandbox ||
		held.Path() != filepath.Join(d.Paths.LifecycleLocks, rec.Sandbox+".lock") {
		const msg = "internal error: the close routine runs only under the lifecycle lock of the binding's sandbox name"
		if testing.Testing() {
			panic(msg)
		}
		return false, exit.New(exit.Local, msg)
	}
	if d.Cfg == nil {
		return false, exit.New(exit.Local, "internal error: no domain configuration")
	}
	c := &closer{d: d, s: s, domain: d.Cfg.Name, id: rec.BindingID, sandbox: rec.Sandbox, now: d.Now}
	if c.now == nil {
		c.now = time.Now
	}
	if rec.Domain != c.domain {
		return false, record.Unknown(c.id)
	}
	done, err := c.enter()
	if err != nil || done {
		return false, err
	}
	if err := c.detach(ctx, o); err != nil {
		return false, err
	}
	return c.revokeAll(ctx)
}

type closer struct {
	d       tokenflow.Deps
	s       sbx.Client
	domain  string
	id      string
	sandbox string
	now     func() time.Time
	rec     record.Record
	// clientID is the client ID the binding's children are revoked with:
	// the record's (set with rec), or an orphan entry's own (reap).
	clientID string
	// settle: another process may finish the same entries meanwhile (reap's
	// entries without a record, which no lock serializes): an entry found
	// gone or done when an outcome is written counts as done.
	settle bool
}

// update writes en (Ledger.Update re-reads the entry under the ledger lock
// and allows only forward transitions). finished: c.settle is set and the
// write was refused because the entry is gone or done by now.
func (c *closer) update(en ledger.Entry) (finished bool, err error) {
	err = c.d.Ledger.Update(en)
	if err == nil || !c.settle {
		return false, err
	}
	cur, ok, gerr := c.d.Ledger.Get(en.BindingID, en.ID)
	if gerr == nil && (!ok || cur.State == ledger.Done) {
		return true, nil
	}
	return false, err
}

// underBinding runs fn with the record re-read under the binding lock.
func (c *closer) underBinding(fn func(r record.Record) error) error {
	lk, err := lock.Binding(c.d.Paths.StateLocks, c.id)
	if err != nil {
		return err
	}
	defer lk.Release()
	r, err := c.d.Records.LoadOwn(c.id, c.domain)
	if err != nil {
		return loadErr(err, c.id)
	}
	if r.Sandbox != c.sandbox {
		return exit.New(exit.Local, "internal error: binding %s names another sandbox than its lock", c.id)
	}
	return fn(r)
}

// enter is step 1. It reports done for a closed binding.
func (c *closer) enter() (done bool, err error) {
	err = c.underBinding(func(r record.Record) error {
		switch r.State {
		case record.Closed:
			done = true
			return nil
		case record.Closing:
		default:
			r.ClosingFrom, r.State = r.State, record.Closing
			if err := c.d.Records.Commit(r, "closing"); err != nil {
				return err
			}
		}
		c.rec, c.clientID = r, r.Issuer.ClientID
		return nil
	})
	return done, err
}

// stays wraps a step's error: its code, its fixed text, and that the
// binding stays closing.
func (c *closer) stays(err error, what string) error {
	var e *exit.Error
	msg := "an unexpected internal error occurred"
	if errors.As(err, &e) {
		msg = e.Msg
	}
	return exit.New(exit.CodeOf(err), "close of binding %s: %s (%s); the binding stays closing", c.id, what, msg)
}

// detach is steps 2 and 3. Every name-based sbx call is preceded by the ID
// check (sbx.IfSameID); a sandbox replaced in between counts as gone.
func (c *closer) detach(ctx context.Context, o CloseOpts) error {
	list, err := c.s.List(ctx)
	if err != nil {
		return c.stays(err, "the sbx inventory failed")
	}
	var cur *sbx.Sandbox
	for i := range list {
		if list[i].Name == c.sandbox {
			cur = &list[i]
		}
	}
	if cur == nil || !strings.EqualFold(cur.ID, c.rec.SbxID) {
		return nil // gone or replaced: step 4
	}
	if cur.Status != "stopped" && c.rec.ClosingFrom != record.Registering {
		if !o.Stop {
			return exit.New(exit.State, "close of binding %s: sandbox %s is still running: stop it first, or pass --stop; the binding stays closing", c.id, c.sandbox)
		}
		gone, err := sbx.IfSameID(ctx, c.s, c.sandbox, c.rec.SbxID, func() error { return c.s.Stop(ctx, c.sandbox) })
		if err != nil {
			return c.stays(err, "stopping the sandbox failed")
		}
		if gone {
			return nil
		}
		c.log("stop", logx.OK, exit.Success, "", nil)
	}
	global, err := c.s.GlobalGitHubSecret(ctx)
	if err != nil {
		return c.stays(err, "listing the sbx secrets failed")
	}
	if global {
		c.log("detach", logx.Refused, exit.GlobalSecret, "", nil)
		return exit.New(exit.GlobalSecret, "close of binding %s: a global github secret exists in sbx: report it to whoever set it (it is never deleted automatically); the binding stays closing and sandbox %s stays as it was", c.id, c.sandbox)
	}
	scoped, err := c.s.ScopedGitHubSecret(ctx, c.sandbox)
	if err != nil {
		return c.stays(err, "listing the sandbox's sbx secrets failed")
	}
	if !scoped {
		return nil // already detached
	}
	gone, err := sbx.IfSameID(ctx, c.s, c.sandbox, c.rec.SbxID, func() error { return c.s.SecretRm(ctx, c.sandbox) })
	if err != nil {
		return c.stays(err, "removing the sandbox's github secret failed")
	}
	if !gone {
		c.log("detach", logx.OK, exit.Success, "", nil)
	}
	return nil
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// tally collects why entries remain (step 5's aggregation).
type tally struct {
	remain                        int
	locked, rejected, unavailable bool
	local                         []string
}

func (t *tally) addLocal(msg string) {
	for _, m := range t.local {
		if m == msg {
			return
		}
	}
	t.local = append(t.local, msg)
}

// revokeAll is steps 4 and 5. tried: the ledger was read, so step 4 tried
// every entry not done.
func (c *closer) revokeAll(ctx context.Context) (tried bool, err error) {
	entries, err := c.d.Ledger.ForBinding(c.id)
	if err != nil {
		return false, c.stays(err, "the token ledger could not be read")
	}
	return true, c.revokeEntries(ctx, entries)
}

// revokeEntries is steps 4 and 5 on the binding's entries.
func (c *closer) revokeEntries(ctx context.Context, entries []ledger.Entry) error {
	// The parents this binding's children were minted from: an entry
	// holding one is never revoked (SPEC 6.4: the parent is never revoked).
	parents := map[string]bool{}
	for _, en := range entries {
		if en.ParentSHA256 != "" {
			parents[en.ParentSHA256] = true
		}
	}
	var v revocation
	defer v.zero()
	for i, en := range entries {
		if en.State == ledger.Done {
			continue
		}
		if c.revoke(ctx, en, parents, &v) {
			entries[i].State = ledger.Done
		}
	}
	if v.t.remain > 0 {
		return c.incomplete(v.t)
	}
	// Step 5: every entry is done: delete them, then commit closed.
	for _, en := range entries {
		if err := c.d.Ledger.Delete(en); err != nil {
			return c.stays(err, "deleting the revoked ledger entries failed")
		}
	}
	hooks.Fault("close:after-ledger-cleanup")
	return c.underBinding(func(r record.Record) error {
		if r.State != record.Closing {
			return exit.New(exit.Local, "internal error: binding %s is %s, not closing, at the end of close", c.id, r.State)
		}
		r.State = record.Closed
		return c.d.Records.Commit(r, "closed")
	})
}

// revocation is step 4's state across the entries of one binding: the
// client secret, read once, and the tally.
type revocation struct {
	secret    []byte
	secretErr error
	t         tally
}

func (v *revocation) zero() {
	for i := range v.secret {
		v.secret[i] = 0
	}
}

// revoke is step 4 for one entry not yet done: it reports whether the entry
// is durably done; otherwise the entry is counted as remaining, with its
// reason in v.t. After a locked keychain file the rest only count.
func (c *closer) revoke(ctx context.Context, en ledger.Entry, parents map[string]bool, v *revocation) bool {
	if v.t.locked {
		v.t.remain++
		return false
	}
	before := v.t
	done, err := c.revokeOne(ctx, en, parents, &v.secret, &v.secretErr, &v.t)
	if err != nil { // a failed ledger write
		switch {
		case exit.CodeOf(err) == exit.Locked:
			v.t.locked = true
		case kv.IsRefusedUnknown(err):
			// SPEC S-1: this exact message reaches the command.
			v.t.addLocal(kv.MsgRefusedUnknown)
		default:
			v.t.addLocal("the token ledger could not record a revocation")
		}
	}
	if done && err == nil {
		// A done entry gives no reason (an orphan's outcome write can find
		// it finished by another reap after a reason was noted).
		v.t = before
		return true
	}
	v.t.remain++
	return false
}

func (c *closer) incomplete(t tally) error {
	head := fmt.Sprintf("close of binding %s: %d ledger entr%s not revoked yet; the binding stays closing", c.id, t.remain, entryWord(t.remain))
	return t.err(head, "then close again", "retry close or run reap")
}

func entryWord(n int) string { return map[bool]string{true: "y is", false: "ies are"}[n == 1] }

// err is step 5's aggregation of the entries that remain: exit 4 if the
// keychain file was locked, else 5 if the client secret was rejected, else
// 7 if GitHub was unavailable, else 9. head leads the message; again is how
// to continue after unlock; retry closes the plain exit-9 message.
func (t tally) err(head, again, retry string) error {
	// SPEC 6.4 close step 5: an undeterminable refusal counts as 9,
	// but its message is shown whatever code the order selects; right after
	// the head, so the 500-byte cap of exit.Sanitize cuts a longer detail first.
	selected := head
	if slices.Contains(t.local, kv.MsgRefusedUnknown) {
		selected += ": " + kv.MsgRefusedUnknown
	}
	switch {
	case t.locked:
		return exit.New(exit.Locked, "%s: the domain's keychain file is locked: run `unlock` for this domain, %s", selected, again)
	case t.rejected:
		return exit.New(exit.Rejected, "%s: %s", selected, msgSecretRejected)
	case t.unavailable:
		return exit.New(exit.Unavailable, "%s: GitHub is unavailable or rate-limited: retry later", selected)
	}
	// Exit 9: the refusal message first (already in selected), then the other
	// local reasons in the order the entries met them.
	var others []string
	for _, m := range t.local {
		if m != kv.MsgRefusedUnknown {
			others = append(others, m)
		}
	}
	switch {
	case len(others) > 0:
		return exit.New(exit.Local, "%s: %s", selected, strings.Join(others, "; "))
	case selected != head:
		return exit.New(exit.Local, "%s", selected)
	}
	return exit.New(exit.Local, "%s: %s", head, retry)
}

// revokeOne is step 4 for one entry not yet done. It reports done once the
// entry is durably done; the error is a failed ledger write. Reasons for an
// entry that stays go to t.
func (c *closer) revokeOne(ctx context.Context, en ledger.Entry, parents map[string]bool, secret *[]byte, secretErr *error, t *tally) (bool, error) {
	if parents[digest(en.Token)] {
		c.log("revoke", logx.Refused, exit.Local, en.Token, en.ExpiresAt)
		t.addLocal("a ledger entry holds a parent token, which close never revokes")
		return false, nil
	}
	if en.ExpiresAt != nil && c.now().After(*en.ExpiresAt) {
		return c.markDone(en, logx.OK)
	}
	if en.Kind != "user" {
		t.addLocal("an installation token entry cannot be revoked by this version")
		return false, nil
	}
	if en.ClientID != c.clientID {
		t.addLocal("a ledger entry names another client ID than the binding")
		return false, nil
	}
	if *secret == nil && *secretErr == nil {
		*secret, *secretErr = c.d.Secrets.Get(c.clientID)
	}
	if *secretErr != nil {
		switch exit.CodeOf(*secretErr) {
		case exit.Locked:
			t.locked = true
		case exit.Usage:
			t.addLocal(fmt.Sprintf("no client secret is stored for client ID %s: run `setup`", c.clientID))
		default:
			if kv.IsRefusedUnknown(*secretErr) {
				t.addLocal(kv.MsgRefusedUnknown) // SPEC S-1
				break
			}
			t.addLocal(fmt.Sprintf("the client secret of client ID %s could not be read", c.clientID))
		}
		return false, nil
	}
	if en.State == ledger.Live {
		en.State = ledger.Revoking
		if finished, err := c.update(en); err != nil || finished {
			return finished, err
		}
	}
	res, err := c.d.GH.DeleteToken(ctx, en.ClientID, *secret, en.Token)
	switch {
	case res.Status == 204:
		return c.markDone(en, logx.Revoked)
	case res.Status == 401:
		// Basic authentication refused: the client secret's state, not the
		// token's.
		t.rejected = true
		return c.pending(en, exit.Rejected, "rejected")
	case res.Status == 404 || res.Status == 422:
		// Ambiguous: only the child's own 401 on GET /user is evidence.
		_, pres, perr := c.d.GH.GetUserID(ctx, en.Token)
		switch {
		case pres.Status == 401:
			return c.markDone(en, logx.Revoked)
		case unavailable(pres, perr), unavailable(github.Result{}, err):
			// The probe, or the deletion's own response, timed out or broke off.
			t.unavailable = true
			return c.pending(en, exit.Unavailable, "unavailable")
		}
		if pres.Status == 200 {
			t.addLocal(fmt.Sprintf("GitHub answered the deletion with status %d and the token still authenticates", res.Status))
		} else {
			t.addLocal(fmt.Sprintf("GitHub answered the deletion with status %d and the token's state could not be confirmed (GET /user status %d)", res.Status, pres.Status))
		}
		return c.pending(en, exit.Local, fmt.Sprintf("http-%d", res.Status))
	case unavailable(res, err):
		t.unavailable = true
		return c.pending(en, exit.Unavailable, "unavailable")
	case err != nil:
		t.addLocal("a deletion request failed locally")
		return c.pending(en, exit.Local, "local")
	}
	t.addLocal(fmt.Sprintf("GitHub answered a deletion with status %d", res.Status))
	last := "local"
	if res.Status >= 100 && res.Status <= 599 {
		last = fmt.Sprintf("http-%d", res.Status)
	}
	return c.pending(en, exit.Local, last)
}

// unavailable: a network error, a timeout (also while reading a body after
// the status line), a 5xx or a rate limit.
func unavailable(res github.Result, err error) bool {
	return (err != nil && exit.CodeOf(err) == exit.Unavailable) ||
		res.Class == github.Unavailable || res.Class == github.RateLimited
}

func (c *closer) markDone(en ledger.Entry, o logx.Outcome) (bool, error) {
	en.State, en.LastError = ledger.Done, ""
	if _, err := c.update(en); err != nil {
		return false, err
	}
	c.log("revoke", o, exit.Success, en.Token, en.ExpiresAt)
	return true, nil
}

func (c *closer) pending(en ledger.Entry, code exit.Code, last string) (bool, error) {
	en.LastError = last
	c.log("revoke", logx.RevokePending, code, en.Token, en.ExpiresAt)
	return c.update(en)
}

func (c *closer) log(action string, o logx.Outcome, code exit.Code, token string, exp *time.Time) {
	fp := ""
	if token != "" {
		fp = exit.Fingerprint(token)
	}
	logLine(c.d, c.domain, c.id, action, o, code, fp, exp)
}

func logLine(d tokenflow.Deps, domain, id, action string, o logx.Outcome, code exit.Code, fp string, exp *time.Time) {
	d.Log.Write(logx.Entry{Domain: domain, BindingID: id, Action: action, Outcome: o, Exit: int(code), FP: fp, ExpiresAt: exp})
}
