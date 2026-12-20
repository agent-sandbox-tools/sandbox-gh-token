// Package tokenflow is the token routine (SPEC 6.4 "Token", 7.3, 8.2), user
// kind. Under the binding lock it loads the committed record, checks its
// domain and state, re-checks policy and issuer against the configuration,
// then reuses an eligible cached child or mints one, ledgers it as candidate,
// verifies it, sets it emitted and, after the last 30-minute floor check,
// writes it to Opts.Out, all before the lock is released.
//
// Order of access: the record (owner root) and its domain check come before
// any store; the keychain file's status before ghtkn; the ledger lock only
// around single ledger reads and writes (package ledger), never during
// GitHub I/O. Every message is fixed text with binding IDs, repository names,
// numeric IDs and status codes; no token, secret or response text.
package tokenflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/verify"
)

// Deps are the routine's collaborators for one domain.
type Deps struct {
	Cfg     *config.Domain
	Paths   config.Paths
	Records record.Store
	KV      kv.Store
	Ledger  ledger.Ledger
	Secrets secrets.Store
	Parent  ghtkn.Parent
	GH      *github.Client
	Log     *logx.Logger
	Now     func() time.Time
}

// Opts: the token is written to Out under the binding lock after the last
// floor check; register passes io.Discard.
type Opts struct{ Out io.Writer }

// Floor is the minimum remaining lifetime of an emitted token.
const Floor = verify.Floor

// emitHook runs right before the last floor check; tests move their clock
// there.
var emitHook = func() {}

// Run is the token routine for one binding of domain: exit codes 3, 4, 5, 6,
// 7, 9 (and 2 for invalid names).
func Run(ctx context.Context, d Deps, domain, bindingID string, o Opts) error {
	if err := names.Domain(domain); err != nil {
		return err
	}
	if err := names.BindingID(bindingID); err != nil {
		return err
	}
	if d.Cfg == nil || d.Cfg.Name != domain {
		return exit.New(exit.Local, "internal error: the configuration is not domain %s's", domain)
	}
	rt := &routine{d: d, domain: domain, id: bindingID, out: o.Out, now: d.Now}
	if rt.out == nil {
		rt.out = io.Discard
	}
	if rt.now == nil {
		rt.now = time.Now
	}
	lk, err := lock.Binding(d.Paths.StateLocks, bindingID)
	if err != nil {
		return err
	}
	defer lk.Release()
	defer rt.zero()
	return rt.run(ctx)
}

type routine struct {
	d       Deps
	domain  string
	id      string
	out     io.Writer
	now     func() time.Time
	rec     record.Record
	acc     *config.Account
	profile config.Profile
	parent  string
	digest  string
	secret  []byte
}

func (rt *routine) zero() {
	for i := range rt.secret {
		rt.secret[i] = 0
	}
}

func (rt *routine) run(ctx context.Context) error {
	// Step 1: the committed record (Load syncs the directory first), its
	// domain before any store, its state, then policy and issuer.
	rec, err := rt.d.Records.LoadOwn(rt.id, rt.domain)
	if err != nil {
		return err
	}
	rt.rec = rec
	if err := rt.gate(); err != nil {
		return err
	}
	if err := rt.recheck(); err != nil {
		return err
	}

	// Stores: the keychain file's status first, so a locked file is exit 4
	// before ghtkn runs (S-7: never a prompt).
	st, err := rt.d.KV.Status()
	if err != nil {
		return err
	}
	if st != kv.Unlocked {
		return exit.New(exit.Locked, "the domain's keychain file is %s: run `unlock` for this domain (`setup` if it is missing)", st)
	}
	rt.parent, err = rt.d.Parent.Get(ctx, rt.acc.Interactive.GhtknApp)
	if err != nil {
		return err
	}
	rt.digest = digest(rt.parent)

	// Step 2: reuse.
	entries, err := rt.d.Ledger.ForBinding(rt.id)
	if err != nil {
		return err
	}
	if c := rt.cached(entries); c != nil {
		if done, err := rt.emit(ctx, *c, true); done || err != nil {
			return err
		}
	}

	// Steps 3-5: mint, ledger, verify, emit; a fresh token under the floor
	// at emission is rejected and replaced once.
	for attempt := 1; ; attempt++ {
		en, err := rt.mint(ctx)
		if err != nil {
			return err
		}
		if done, err := rt.emit(ctx, en, false); done || err != nil {
			return err
		}
		if attempt == 2 {
			return exit.New(exit.Verify, "binding %s: two fresh tokens in a row had less than 30 minutes left at emission; none was emitted", rt.id)
		}
	}
}

// gate is step 1's state check.
func (rt *routine) gate() error {
	r := rt.rec
	if r.State != record.Registering && r.State != record.Active {
		return exit.New(exit.State, "binding %s is %s: it emits no tokens", rt.id, r.State)
	}
	if r.Stage == record.Reserved {
		return exit.New(exit.State, "binding %s is registering and its repositories are not pinned yet: no token is minted for an unpinned set", rt.id)
	}
	if len(r.RepoIDs) == 0 || len(r.RepoIDs) != len(r.Repos) {
		return exit.New(exit.State, "binding %s has no complete repository mapping", rt.id)
	}
	for _, s := range r.Repos {
		if r.RepoIDs[s] <= 0 {
			return exit.New(exit.State, "binding %s has no complete repository mapping", rt.id)
		}
	}
	if r.Kind != "user" {
		return exit.New(exit.Usage, "binding %s is of installation kind, which this version does not serve", rt.id)
	}
	p, err := config.ParseProfile(r.Profile)
	if err != nil {
		return exit.New(exit.Local, "binding record %s has an invalid profile", rt.id)
	}
	rt.profile = p
	return nil
}

// recheck is step 1's re-check against the current configuration, also
// before a cached token is reused.
func (rt *routine) recheck() error {
	is := rt.rec.Issuer
	for i := range rt.d.Cfg.Accounts {
		if strings.EqualFold(rt.d.Cfg.Accounts[i].Login, is.AccountLogin) {
			rt.acc = &rt.d.Cfg.Accounts[i]
		}
	}
	a := rt.acc
	if a == nil || a.ID != is.AccountID || a.Interactive == nil || a.Interactive.ClientID != is.ClientID ||
		a.Interactive.InstallationID != is.InstallationID || a.Interactive.UserID != is.UserID {
		return exit.New(exit.State, "binding %s: the configured issuer (App, installation, account or user) differs from the binding's: close the binding and register again", rt.id)
	}
	for _, s := range rt.rec.Repos {
		r, err := names.ParseRepo(s)
		if err != nil {
			return exit.New(exit.Local, "binding record %s has an invalid repository", rt.id)
		}
		if !a.Allowed(r, rt.profile) {
			return exit.New(exit.State, "binding %s: %s is no longer allowed at profile %s by the configuration: close the binding and register again", rt.id, r, rt.rec.Profile)
		}
	}
	return nil
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// cached returns the longest-lived eligible cached child (step 2): this
// binding's, emitted, live, at least the floor left, minted from the parent
// ghtkn returns now.
func (rt *routine) cached(entries []ledger.Entry) *ledger.Entry {
	min := rt.now().Add(Floor)
	var best *ledger.Entry
	for i := range entries {
		e := &entries[i]
		if e.BindingID != rt.id || e.Kind != "user" || e.Purpose != ledger.Emitted || e.State != ledger.Live ||
			e.ExpiresAt == nil || e.ExpiresAt.Before(min) || e.ParentSHA256 != rt.digest ||
			e.ClientID != rt.rec.Issuer.ClientID || e.Token == rt.parent {
			continue
		}
		if best == nil || e.ExpiresAt.After(*best.ExpiresAt) {
			best = e
		}
	}
	return best
}

// emit is step 5 for one emitted token: the last floor check, then the
// write. It reports whether the token was written. A cached token under the
// floor is skipped and stays emitted; a fresh one is set rejected/revoking
// durably, then revoked best-effort.
func (rt *routine) emit(ctx context.Context, en ledger.Entry, cached bool) (bool, error) {
	hooks.Pause("token:before-write")
	emitHook()
	if en.ExpiresAt == nil || en.ExpiresAt.Before(rt.now().Add(Floor)) {
		if cached {
			rt.log("floor", logx.Refused, exit.Success, en.Token, en.ExpiresAt)
			return false, nil
		}
		en.Purpose, en.State = ledger.Rejected, ledger.Revoking
		if err := rt.d.Ledger.Update(en); err != nil {
			return false, err
		}
		rt.log("floor", logx.Rejected, exit.Verify, en.Token, en.ExpiresAt)
		if err := rt.revoke(ctx, en); err != nil {
			return false, err
		}
		return false, nil
	}
	if _, err := io.WriteString(rt.out, en.Token); err != nil {
		return false, exit.New(exit.Local, "cannot write the token to stdout")
	}
	o := logx.OK
	if cached {
		o = logx.Reused
	}
	rt.log("emit", o, exit.Success, en.Token, en.ExpiresAt)
	return true, nil
}

// mint is steps 3 and 4: the parent's identity (GET /user before every
// mint), the scoped mint, the
// candidate entry and the verification. It returns the entry, set emitted.
func (rt *routine) mint(ctx context.Context) (ledger.Entry, error) {
	is := rt.rec.Issuer
	uid, res, err := rt.d.GH.GetUserID(ctx, rt.parent)
	if err := rt.parentAnswer(res, err); err != nil {
		rt.log("mint", logx.Failed, exit.CodeOf(err), "", nil)
		return ledger.Entry{}, err
	}
	if uid != is.UserID {
		rt.log("mint", logx.Refused, exit.State, "", nil)
		return ledger.Entry{}, exit.New(exit.State, "the parent token belongs to GitHub user %d, not to the binding's user %d: run `auth --domain %s --account %s` as that user", uid, is.UserID, rt.domain, rt.acc.Login)
	}
	if rt.secret == nil {
		s, err := rt.d.Secrets.Get(is.ClientID)
		if err != nil {
			return ledger.Entry{}, err
		}
		rt.secret = s
	}
	perms := verify.ExpectedPermissions(rt.profile)
	delete(perms, "metadata") // implicit; SPEC 7.1 sends the profile's permissions
	pinned := make(map[int64]string, len(rt.rec.RepoIDs))
	ids := make([]int64, 0, len(rt.rec.RepoIDs))
	for name, id := range rt.rec.RepoIDs {
		pinned[id] = name
		ids = append(ids, id)
	}
	slices.Sort(ids)

	sc, res, mintErr := rt.d.GH.MintScoped(ctx, is.ClientID, rt.secret, rt.parent, is.AccountID, ids, perms)
	if sc.Token == "" {
		ferr := rt.mintRefused(ctx, res, mintErr)
		rt.log("mint", logx.Failed, exit.CodeOf(ferr), "", nil)
		return ledger.Entry{}, ferr
	}
	if sc.Token == rt.parent {
		// Never a child: not ledgered, never revoked (6.4: the parent is never revoked).
		rt.log("mint", logx.Refused, exit.Verify, "", nil)
		return ledger.Entry{}, exit.New(exit.Verify, "GitHub returned the parent token instead of a child: refused; it is neither emitted nor revoked")
	}
	id, err := entryID(sc.Token)
	if err != nil {
		rt.deleteUnledgered(ctx, sc.Token)
		return ledger.Entry{}, err
	}
	en := ledger.Entry{ID: id, Token: sc.Token, Kind: "user", BindingID: rt.id, Purpose: ledger.Candidate,
		ClientID: is.ClientID, ParentSHA256: rt.digest, CreatedAt: rt.now().UTC(), State: ledger.Live}
	if sc.ExpiresAt != nil {
		// Kept only if the ledger can hold it (not zero, a year JSON can
		// encode); otherwise the entry has no expiry, and verification
		// rejects the child anyway (7.3 step 1).
		if t := sc.ExpiresAt.UTC(); !t.IsZero() && t.Year() >= 1 && t.Year() <= 9999 {
			en.ExpiresAt = &t
		}
	}
	sc.ExpiresAt = en.ExpiresAt // verification judges the expiry the ledger holds
	if err := rt.d.Ledger.Add(en); err != nil {
		// Not ledgered: this process still holds the child, so it revokes it.
		rt.log("mint", logx.Failed, exit.CodeOf(err), en.Token, en.ExpiresAt)
		rt.deleteUnledgered(ctx, en.Token)
		return ledger.Entry{}, err
	}
	rt.log("mint", logx.OK, exit.Success, en.Token, en.ExpiresAt)
	// A token with a read error or a non-200 status is revoked unverified.
	if mintErr != nil || res.Class != github.OK {
		if mintErr != nil {
			return ledger.Entry{}, rt.reject(ctx, en, exit.CodeOf(mintErr), "the scoped mint's response could not be read completely: the token was not emitted and is being revoked")
		}
		return ledger.Entry{}, rt.reject(ctx, en, exit.Local, "GitHub answered the scoped mint with status %d: the token was not emitted and is being revoked", res.Status)
	}

	// The candidate is ledgered and not yet verified (the e2e tests pause
	// here to reap overlapping a live verification).
	hooks.Pause("token:verifying")
	v := verify.Child(ctx, rt.d.GH, verify.Input{Parent: rt.parent, Child: sc.Token, ClientSecret: rt.secret, InstallationID: is.InstallationID,
		Pinned: pinned, Profile: rt.profile, Scoped: sc, Now: rt.now})
	where := v.Check
	if v.Repo != "" {
		where += ", repository " + v.Repo
	}
	switch v.Outcome {
	case verify.Pass:
		en.Purpose = ledger.Emitted
		if err := rt.d.Ledger.Update(en); err != nil {
			return ledger.Entry{}, err
		}
		rt.log("verify", logx.Verified, exit.Success, en.Token, en.ExpiresAt)
		return en, nil
	case verify.Inconclusive:
		rt.log("verify", logx.Inconclusive, exit.Unavailable, en.Token, en.ExpiresAt)
		return ledger.Entry{}, rt.reject(ctx, en, exit.Unavailable, "verification was inconclusive (%s): the token was not emitted and is being revoked; retry later", where)
	}
	rt.log("verify", logx.Rejected, exit.Verify, en.Token, en.ExpiresAt)
	return ledger.Entry{}, rt.reject(ctx, en, exit.Verify, "verification failed (%s): the token was not emitted and is being revoked", where)
}

// entryID is a fresh ledger entry ID that does not contain the token's
// display fingerprint (the ledger refuses such an ID).
func entryID(token string) (string, error) {
	fp := exit.Fingerprint(token)
	for range 8 {
		id, err := ledger.NewID()
		if err != nil {
			return "", err
		}
		if !strings.Contains(id, fp) {
			return id, nil
		}
	}
	return "", exit.New(exit.Local, "token ledger: no usable entry ID")
}

// parentAnswer maps GET /user with the parent. A 401 is the parent's
// rejection even when its body could not be read.
func (rt *routine) parentAnswer(res github.Result, err error) error {
	if res.Status == 401 {
		return rt.authNeeded()
	}
	if err != nil && exit.CodeOf(err) != exit.Unavailable {
		return err
	}
	switch {
	case err != nil, res.Class == github.Unavailable, res.Class == github.RateLimited:
		return exit.New(exit.Unavailable, "GitHub is unavailable or rate-limited (GET /user): retry later")
	case res.Class == github.OK:
		return nil
	case res.Class == github.Unauthorized:
		return rt.authNeeded()
	}
	return exit.New(exit.Local, "GitHub answered GET /user with status %d", res.Status)
}

func (rt *routine) authNeeded() error {
	return exit.New(exit.Rejected, "the parent token was rejected by GitHub: run `auth --domain %s --account %s`", rt.domain, rt.acc.Login)
}

// mintRefused maps a scoped mint that returned no token.
func (rt *routine) mintRefused(ctx context.Context, res github.Result, err error) error {
	if res.Class == github.Unauthorized && res.Status == 401 {
		return rt.scoped401(ctx) // also when the 401's body could not be read
	}
	if err != nil {
		return err
	}
	switch res.Class {
	case github.Forbidden:
		if res.NotInParentInstallation {
			return exit.New(exit.State, "binding %s: a pinned repository is no longer accessible to the App's installation: close the binding and register again", rt.id)
		}
	case github.Unavailable, github.RateLimited:
		return exit.New(exit.Unavailable, "GitHub is unavailable or rate-limited (scoped mint, status %d): retry later", res.Status)
	}
	return exit.New(exit.Local, "GitHub answered the scoped mint with status %d", res.Status)
}

// scoped401 re-checks the parent after the scoped endpoint answered 401: a
// valid parent means the client secret was refused. Only the parent's
// status counts here, so a body that could not be read does not matter.
func (rt *routine) scoped401(ctx context.Context) error {
	_, res, err := rt.d.GH.GetUserID(ctx, rt.parent)
	switch {
	case res.Status == 200:
		return exit.New(exit.Rejected, "client secret rejected: check the vault item and run `setup`")
	case res.Status == 401:
		return rt.authNeeded()
	case err != nil && exit.CodeOf(err) != exit.Unavailable:
		return err
	case err != nil, res.Class == github.Unavailable, res.Class == github.RateLimited:
		return exit.New(exit.Unavailable, "the scoped mint answered 401 and the parent could not be checked (GitHub unavailable or rate-limited): retry later")
	}
	return exit.New(exit.Local, "the scoped mint answered 401 and GET /user answered status %d", res.Status)
}

// reject is step 4's failure path: purpose rejected, state revoking,
// durably, then a best-effort revocation. The routine's exit code is code,
// unless a ledger write of this path fails: then that write's code (4 for a
// locked keychain file, S-7), and the entry may stay a candidate, which is
// treated like a rejected one (6.4 step 5).
func (rt *routine) reject(ctx context.Context, en ledger.Entry, code exit.Code, format string, a ...any) error {
	e := exit.New(code, format, a...)
	en.Purpose, en.State = ledger.Rejected, ledger.Revoking
	lerr := rt.d.Ledger.Update(en)
	if err := rt.revoke(ctx, en); err != nil && (lerr == nil || exit.CodeOf(err) == exit.Locked) {
		lerr = err // a locked keychain file wins (S-7)
	}
	if lerr != nil {
		return exit.New(exit.CodeOf(lerr), "%s; the ledger could not record it: %s", e.Msg, lerr.Error())
	}
	return e
}

// revoke deletes a token best-effort: only a 204 makes it done; otherwise
// it stays revoking (with its last error) for close and reap. The error is
// a failed ledger write only; a failed deletion is not an error here.
func (rt *routine) revoke(ctx context.Context, en ledger.Entry) error {
	res, err := rt.d.GH.DeleteToken(ctx, en.ClientID, rt.secret, en.Token)
	if err == nil && res.Class == github.OK {
		en.State, en.LastError = ledger.Done, ""
		rt.log("revoke", logx.Revoked, exit.Success, en.Token, en.ExpiresAt)
		return rt.d.Ledger.Update(en)
	}
	code, last := deleteFailure(res, err)
	en.LastError = last
	rt.log("revoke", logx.RevokePending, code, en.Token, en.ExpiresAt)
	return rt.d.Ledger.Update(en)
}

// deleteUnledgered revokes, best-effort, a child this process holds but
// could not ledger.
func (rt *routine) deleteUnledgered(ctx context.Context, token string) {
	res, err := rt.d.GH.DeleteToken(ctx, rt.rec.Issuer.ClientID, rt.secret, token)
	if err == nil && res.Class == github.OK {
		rt.log("revoke", logx.Revoked, exit.Success, token, nil)
		return
	}
	// Normally not ledgered, so close and reap cannot retry it: failed, not
	// revoke-pending (a write that landed but failed its read-back can still
	// leave a candidate for reap).
	code, _ := deleteFailure(res, err)
	rt.log("revoke", logx.Failed, code, token, nil)
}

// deleteFailure classifies a deletion that did not answer 204: an exit code
// for the log and the ledger's last-error value.
func deleteFailure(res github.Result, err error) (exit.Code, string) {
	switch {
	case err != nil && exit.CodeOf(err) == exit.Unavailable:
		return exit.Unavailable, "unavailable"
	case err != nil:
		return exit.CodeOf(err), "local"
	case res.Class == github.Unavailable || res.Class == github.RateLimited:
		return exit.Unavailable, "unavailable"
	case res.Status >= 100 && res.Status <= 599:
		return exit.Local, "http-" + strconv.Itoa(res.Status)
	}
	return exit.Local, "local"
}

func (rt *routine) log(action string, o logx.Outcome, code exit.Code, token string, exp *time.Time) {
	fp := ""
	if token != "" {
		fp = exit.Fingerprint(token)
	}
	rt.d.Log.Write(logx.Entry{Domain: rt.domain, BindingID: rt.id, Action: action, Outcome: o, Exit: int(code), FP: fp, ExpiresAt: exp})
}
