package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lifecycle"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/verify"
)

// The versions doctor pins (SPEC 12, S-9) and the SHA-256 of the ghtkn
// 0.4.3 darwin/arm64 executable: the executable in the release's
// ghtkn_darwin_arm64.tar.gz, whose provenance attestation and release
// attestation were verified (docs/INSTALL.md). sbx is not pinned (SPEC
// A7): recordedSbxVersion is the last version whose output shapes
// were recorded (docs/sbx-0.57.0-shapes.md), and another version is a note.
const (
	pinnedGhtknVersion = "0.4.3"
	pinnedGhtknSHA256  = "a956c262ed31751f0043b2ec88f7ddac5925b963ae149d066f0776ea2eacb2b1"
	recordedSbxVersion = "v0.57.0"
)

// sbxVersioner is the sbx client's `sbx version` (sbx.Exec and the lazy
// client have it).
type sbxVersioner interface {
	Version(ctx context.Context) ([]string, error)
}

// searchLister is a keychain file that can tell whether it is in the user's
// keychain search list (keychain.File).
type searchLister interface {
	InSearchList() (bool, error)
}

// checkup collects doctor's results: findings (exit 1) and local
// operational errors (exit 9, which wins over findings: SPEC 8.3). Every
// line is composed by this tool (controlled diagnostics).
type checkup struct {
	d          *dom
	findings   []string
	errs       []string
	unreadable []string  // binding IDs of records that could not be read
	recsFailed bool      // the binding records could not be read at all
	kcStatus   kv.Status // the keychain file as the keychain check saw it
	notes      []string  // information that is not a finding (SPEC A7)
}

func (c *checkup) find(format string, a ...any) {
	c.findings = append(c.findings, fmt.Sprintf(format, a...))
}

// check records err under what: a local operational error (exit 9) stays
// an error; any other code (a locked store, a rejected credential, GitHub
// unavailable, an S-6 refusal) is a finding.
func (c *checkup) check(what string, err error) {
	if err == nil {
		return
	}
	line := what + ": " + msgOf(err)
	if exit.CodeOf(err) == exit.Local {
		c.errs = append(c.errs, line)
		return
	}
	c.findings = append(c.findings, line)
}

// runDoctor is `doctor --domain D` (SPEC 8.1): an invalid configuration is
// exit 2 and nothing else is checked; otherwise every check runs and each
// result is one line on stderr; a local operational error (an sbx inventory
// failure among them) is exit 9 even with findings, findings alone exit 1,
// none exit 0.
func runDoctor(ctx context.Context, io IO, env Env, domain string) int {
	d, err := prepareDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	// The configuration is validated without the S-6 check, which doctor
	// reports as a finding instead of stopping.
	cfg, err := config.Load(d.paths.Home, d.name)
	if err != nil {
		return failErr(io, err)
	}
	d.cfg, d.log = cfg, logx.Open(d.paths.Log)
	// What ghtkn requires of the interactive Apps (unique names and client
	// IDs, App names it accepts) is configuration too; setup checks the same
	// before writing ghtkn's configuration. secret_source stays optional
	// (SPEC 9.1): doctor imports nothing.
	apps, err := d.interactiveApps()
	if err == nil && len(apps) > 0 {
		err = ghtkn.ValidateApps(d.ghtknApps(apps))
	}
	if err != nil {
		return failErr(io, err)
	}
	c := &checkup{d: d}
	c.run(ctx)
	for _, l := range c.notes {
		fmt.Fprintln(io.Stderr, "sandbox-gh-token: doctor: note: "+exit.Sanitize(l))
	}
	for _, l := range append(c.findings, c.errs...) {
		fmt.Fprintln(io.Stderr, "sandbox-gh-token: doctor: "+exit.Sanitize(l))
	}
	switch {
	case len(c.errs) > 0:
		return int(exit.Local)
	case len(c.findings) > 0:
		return int(exit.Findings)
	}
	if _, err := fmt.Fprintln(io.Stdout, "doctor: no findings"); err != nil {
		return fail(io, exit.Local, "cannot write to stdout")
	}
	return 0
}

func (c *checkup) run(ctx context.Context) {
	d := c.d
	for _, w := range d.cfg.Warnings {
		c.find("configuration: %s", w)
	}
	if slices.Contains(d.cfg.Roles, "jobs") {
		c.find("the jobs role is configured, but this version serves user kind only: its Apps are not checked")
	}
	c.protected()
	c.hooksFile()
	c.sbx(ctx)
	kcStatus := c.keychain()
	c.kcStatus = kcStatus
	if d.hasInteractive() {
		c.ghtkn(ctx)
	}
	recs := c.records()
	if kcStatus == kv.Unlocked {
		c.retention(recs)
	}
}

// protected is S-6 for the installed binary and the configuration file.
func (c *checkup) protected() {
	protect := c.d.env.Protect
	if protect == nil {
		protect = config.CheckProtected
	}
	c.check("S-6 (the installed binary)", protect(c.d.paths.Binary, c.d.paths.Home))
	c.check("S-6 (the configuration file)", protect(c.d.paths.Config, c.d.paths.Home))
}

// hooksFile checks that no test hooks file lies next to the installed binary
// (under its own name or its resolved name, where a testhooks build would
// look for it).
func (c *checkup) hooksFile() {
	bins := []string{c.d.paths.Binary}
	if r, err := filepath.EvalSymlinks(c.d.paths.Binary); err == nil && r != c.d.paths.Binary {
		bins = append(bins, r)
	}
	for _, b := range bins {
		_, err := os.Lstat(b + ".testhooks.json")
		switch {
		case err == nil:
			c.find("a test hooks file lies next to the installed binary: remove it and reinstall the release binary")
			return
		case !errors.Is(err, fs.ErrNotExist):
			c.errs = append(c.errs, "cannot check for a test hooks file next to the installed binary")
			return
		}
	}
}

// sbx: the pinned version, the inventory, no global github secret (S-5),
// and S-6's mount exclusion for the binary, the configuration and the
// tool's state directory (SPEC S-6).
func (c *checkup) sbx(ctx context.Context) {
	s := c.d.sbx()
	if v, ok := s.(sbxVersioner); ok {
		vs, err := v.Version(ctx)
		c.check("sbx version", err)
		// SPEC A7: sbx is not pinned. Another version is a note, not a
		// finding; output the adapter cannot parse still fails closed where
		// it is read.
		switch {
		case err != nil:
		case len(vs) != 1:
			c.notes = append(c.notes, fmt.Sprintf("cannot tell the sbx version; output shapes were last recorded for %s (SPEC A7)", recordedSbxVersion))
		case vs[0] != recordedSbxVersion:
			c.notes = append(c.notes, fmt.Sprintf("sbx %s differs from %s, the last version whose output shapes were recorded (SPEC A7); re-check the shapes when convenient", vs[0], recordedSbxVersion))
		}
	} else {
		c.errs = append(c.errs, "internal error: the sbx client cannot report its version")
	}
	list, lerr := s.List(ctx)
	c.check("sbx inventory", lerr)
	global, err := s.GlobalGitHubSecret(ctx)
	c.check("sbx secrets", err)
	if global {
		c.find("a global github secret exists in sbx (S-5): register refuses, and close refuses whenever it has to detach a sandbox, while it exists; report it to whoever set it (it is never deleted automatically)")
	}
	if lerr != nil {
		return // no inventory, no mount evidence: already exit 9
	}
	// Every sandbox is inspected (missing evidence is exit 9); a binary or
	// configuration file that does not exist is S-6's finding and is left
	// out of the paths compared, the other one is still checked. A path that
	// cannot be inspected otherwise is a local error (exit 9).
	var paths []string
	for _, p := range []string{c.d.paths.Binary, c.d.paths.Config} {
		_, err := os.Stat(p)
		switch {
		case err == nil:
			paths = append(paths, p)
		case !errors.Is(err, fs.ErrNotExist):
			c.errs = append(c.errs, "S-6 mount check: the installed binary or the configuration file cannot be inspected on the host")
		}
	}
	c.check("S-6 mount check", lifecycle.CheckMounts(ctx, s, list, "doctor reports this", c.d.paths.StateRoot, paths...))
}

// keychain: the file unlocked and not in the user's search list (SPEC A6);
// its status is returned for the checks that read it.
func (c *checkup) keychain() kv.Status {
	kc, err := c.d.keychain()
	if err != nil {
		c.check("keychain file", err)
		return 0
	}
	if kc == nil {
		return 0
	}
	st, err := kc.Status()
	if err != nil {
		c.check("keychain file", err)
		return 0
	}
	switch st {
	case kv.Locked:
		c.find("the keychain file of domain %s is locked: run `unlock --domain %s`", c.d.name, c.d.name)
	case kv.Missing:
		c.find("the keychain file of domain %s is missing: run `setup --domain %s`", c.d.name, c.d.name)
		return st
	}
	if sl, ok := kc.(searchLister); ok {
		in, err := sl.InSearchList()
		c.check("keychain search list", err)
		if in {
			c.find("the keychain file of domain %s is in the user's keychain search list (SPEC A6): run `setup --domain %s` again, which removes it", c.d.name, c.d.name)
		}
	}
	return st
}

// ghtkn: version and executable hash pinned, the agent running
// and unlocked, then per interactive App GET /user with the parent and the
// installation's repositories as the parent sees them.
func (c *checkup) ghtkn(ctx context.Context) {
	g := c.d.ghtkn()
	v, err := g.Version(ctx)
	c.check("ghtkn", err)
	if err == nil && v != pinnedGhtknVersion {
		c.find("ghtkn (~/.local/bin/ghtkn) is not version %s, the version this tool is pinned to", pinnedGhtknVersion)
	}
	want := c.d.env.GhtknSHA256
	if want == "" {
		want = pinnedGhtknSHA256
	}
	if sum, err := fileSHA256(g.Bin); err != nil {
		c.errs = append(c.errs, "cannot read the ghtkn executable (~/.local/bin/ghtkn) to check its SHA-256")
	} else if sum != want {
		c.find("the ghtkn executable (~/.local/bin/ghtkn) does not have the pinned SHA-256 of ghtkn %s: reinstall the verified release", pinnedGhtknVersion)
	}
	// A file that is missing or does not match is a finding (setup writes
	// it); one that exists but cannot be read is a local error (exit 9).
	// Either way the GitHub checks are skipped.
	stale := c.d.checkGhtknConfig()
	switch {
	case stale == nil:
	case exit.CodeOf(stale) == exit.Local:
		c.check("ghtkn configuration", stale)
	default:
		c.find("ghtkn configuration: %s (GitHub checks skipped: ghtkn would fetch the parent of an App the configuration no longer names)", msgOf(stale))
	}
	st, err := g.AgentStatus(ctx)
	switch {
	case err != nil:
		c.check("ghtkn agent", err)
		return
	case st == ghtkn.Stopped:
		c.find("the ghtkn agent of domain %s is not running: run `agent start --domain %s`, then `unlock` (GitHub checks skipped)", c.d.name, c.d.name)
		return
	case st == ghtkn.Locked:
		c.find("the ghtkn agent of domain %s is locked: run `unlock --domain %s` (GitHub checks skipped)", c.d.name, c.d.name)
		return
	}
	if stale != nil {
		return
	}
	for i := range c.d.cfg.Accounts {
		if acc := &c.d.cfg.Accounts[i]; acc.Interactive != nil {
			c.app(ctx, g, acc)
		}
	}
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// app checks one interactive App: reachable with the parent, the parent's
// user the configured one, no public repository in its installation (as the
// parent sees it; S-11).
func (c *checkup) app(ctx context.Context, g ghtkn.Runner, acc *config.Account) {
	in := acc.Interactive
	what := "account " + acc.Login
	parent, err := g.Get(ctx, in.GhtknApp)
	if err != nil {
		c.check(what+": the parent token", err)
		return
	}
	gh := c.d.github()
	id, res, err := gh.GetUserID(ctx, parent)
	switch {
	case res.Status == 401:
		c.find("%s: GitHub rejected the parent token (GET /user, status 401): run `auth --domain %s --account %s`", what, c.d.name, acc.Login)
	case err != nil:
		c.check(what+": GET /user", err)
	case res.Class != github.OK:
		c.find("%s: the interactive App is not reachable: GET /user answered status %d", what, res.Status)
	case id != in.UserID:
		c.find("%s: GET /user with the parent returns user ID %d, but the configuration's user_id is %d", what, id, in.UserID)
	}
	repos, listing, res, err := gh.InstallationRepos(ctx, parent, in.InstallationID)
	switch {
	case err != nil:
		c.check(fmt.Sprintf("%s: the repositories of installation %d", what, in.InstallationID), err)
	case res.Class != github.OK:
		c.find("%s: the repositories of installation %d cannot be listed with the parent: status %d", what, in.InstallationID, res.Status)
	case !listing.Complete:
		c.find("%s: the listing of installation %d's repositories is incomplete (%s): public repositories could not be ruled out", what, in.InstallationID, listing.Why)
	}
	// Names are filtered against the parent and the client secret (S-1);
	// the secret is read only when a public repository is to be named, and
	// if it cannot be read every repository is named by its numeric ID.
	var secret []byte
	read, byID := false, false
	defer func() { clear(secret) }()
	for _, r := range repos {
		if r.Private {
			continue
		}
		if !read {
			read, byID = true, true
			// Read only from a file the keychain check saw unlocked (a
			// locked one is its finding already). Every error but a missing
			// item is reported: a refusal whose cause cannot be determined
			// is exit 9 with S-1's message, a lock since the check is a
			// finding.
			if c.kcStatus == kv.Unlocked {
				var err error
				secret, err = c.clientSecret(in.ClientID)
				byID = secret == nil
				if err != nil && exit.CodeOf(err) != exit.Usage {
					c.check(what+": the client secret (read to keep it out of repository names)", err)
				}
			}
		}
		label := strconv.FormatInt(r.ID, 10)
		if !byID {
			label = verify.RepoLabel(r.FullName, r.ID, []string{parent}, secret)
		}
		c.find("%s: repository %s in installation %d is public (S-11): every new child fails verification until it is removed from the installation", what, label, in.InstallationID)
	}
}

// clientSecret reads the interactive App's client secret only to keep it out
// of repository names in findings (S-1). It returns nil when the secret
// cannot be read (the caller then names repositories by their numeric IDs),
// with the read's error, if any.
func (c *checkup) clientSecret(clientID string) ([]byte, error) {
	kc, err := c.d.keychain()
	if err != nil || kc == nil {
		return nil, err
	}
	s, err := secrets.Store{KV: kc}.Get(clientID)
	if err != nil || len(s) == 0 {
		return nil, err
	}
	return s, nil
}

// records reads the owner root's bindings directory, synced before the
// reads (a failed sync is exit 9, SPEC 6.4) and again after them, so what it
// relies on is committed even if a writer renamed a record in between:
// every record readable
// (SPEC 6.4: an unreadable one fails every scan), at most one open record
// per sandbox name, no entry that is not a record (alias spellings are
// invisible to scans and refused when opened), and no leftover
// temporary file of this domain. It returns the readable records of this
// domain. Other domains' records are used only to answer whether a name is
// held twice; their binding IDs are not shown.
func (c *checkup) records() []record.Record {
	dir := c.d.paths.Bindings
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		c.recsFailed = true
		c.errs = append(c.errs, "cannot list the binding records in the owner root")
		return nil
	}
	if err := fsx.SyncDir(dir); err != nil {
		c.recsFailed = true
		c.check("binding records", err)
		return nil
	}
	store := record.Store{Dir: dir}
	var all []record.Record
	var temps []string
	foreign := 0
	for _, e := range ents {
		n := e.Name()
		if record.IsRecordName(n) {
			id := strings.TrimSuffix(n, ".json")
			r, err := store.Read(id)
			switch {
			case err == nil:
				all = append(all, r)
			case exit.CodeOf(err) == exit.State && !record.IsIncompleteMapping(err):
				// Gone since the listing.
			default:
				c.unreadable = append(c.unreadable, id)
				c.find("binding record %s is unreadable or invalid: every scan of the binding records fails (exit 9) until it is repaired or moved out of the owner root", id)
			}
			continue
		}
		if dom, _, ok := fsx.ParseTempName(n); ok {
			if dom == c.d.name {
				temps = append(temps, n)
			}
			continue
		}
		foreign++
	}
	if err := fsx.SyncDir(dir); err != nil {
		c.recsFailed = true
		c.check("binding records", err)
		return nil
	}
	if foreign > 0 {
		c.find("the owner root's bindings directory holds entries that are not binding records (%d; only <lowercase UUID>.json names are records, scans ignore the others and opening them is refused): inspect and remove them", foreign)
	}
	held := map[string][]record.Record{}
	var names []string
	for _, r := range all {
		if r.State == record.Closed {
			continue
		}
		if held[r.Sandbox] == nil {
			names = append(names, r.Sandbox)
		}
		held[r.Sandbox] = append(held[r.Sandbox], r)
	}
	for _, s := range names {
		if len(held[s]) < 2 {
			continue
		}
		var mine []string
		for _, r := range held[s] {
			if r.Domain == c.d.name {
				mine = append(mine, r.BindingID)
			}
		}
		desc := strings.Join(mine, ", ")
		if others := len(held[s]) - len(mine); others > 0 {
			if desc != "" {
				desc += ", and "
			}
			desc += fmt.Sprintf("%d of another domain", others)
		}
		c.find("sandbox %s is held by %d bindings that are not closed (%s): every command for that name fails (exit 9) until one is closed", s, len(held[s]), desc)
	}
	for _, n := range temps {
		c.leftover(n)
	}
	var mine []record.Record
	for _, r := range all {
		if r.Domain == c.d.name {
			mine = append(mine, r)
		}
	}
	return mine
}

// leftover reports a temporary file of this domain that is still there
// under its sandbox name's lifecycle lock (record writes happen under it,
// so it is not a write in progress; SPEC 6.4 "Durable writes").
func (c *checkup) leftover(name string) {
	_, sandbox, _ := fsx.ParseTempName(name)
	if err := fsx.EnsureDir(c.d.paths.LifecycleLocks, 0o700); err != nil {
		c.check("leftover temporary files", err)
		return
	}
	lk, err := lock.Lifecycle(c.d.paths.LifecycleLocks, sandbox)
	if err != nil {
		c.check("leftover temporary files", err)
		return
	}
	defer lk.Release()
	_, err = os.Lstat(filepath.Join(c.d.paths.Bindings, name))
	switch {
	case err == nil:
		c.find("leftover temporary file %s in the owner root's bindings directory (a record write for sandbox %s did not finish): `reap --domain %s` removes it", name, sandbox, c.d.name)
	case !errors.Is(err, fs.ErrNotExist):
		c.errs = append(c.errs, "cannot inspect a temporary file in the owner root's bindings directory")
	}
}

// retention is SPEC 9.2: a client secret stored for a client ID that is no
// longer configured is kept only while a binding that is not closed or a
// token not yet revoked references it; doctor reports each such secret.
func (c *checkup) retention(recs []record.Record) {
	kc, err := c.d.keychain()
	if err != nil || kc == nil {
		return // reported by the keychain check
	}
	stored, err := secrets.Store{KV: kc}.List()
	if err != nil {
		c.check("client secrets", err)
		return
	}
	current := map[string]bool{}
	for _, a := range c.d.cfg.Accounts {
		if a.Interactive != nil {
			current[a.Interactive.ClientID] = true
		}
	}
	var retired []string
	for _, id := range stored {
		if !current[id] {
			retired = append(retired, id)
		}
	}
	if len(retired) == 0 {
		return
	}
	entries, err := ledger.Ledger{KV: kc, LocksDir: c.d.paths.StateLocks}.All()
	// A failed ledger read is still reported (exit unchanged), after the
	// retired client IDs that the open binding records alone establish.
	ledgerErr := err
	ref := secrets.Referenced(recs, entries)
	for _, id := range retired {
		if ledgerErr != nil {
			if ref[id] {
				c.find("the client secret of retired client ID %s is kept only because a binding that is not closed references it (SPEC 9.2): close those bindings", id)
			}
			continue
		}
		if ref[id] {
			c.find("the client secret of retired client ID %s is kept only because a binding that is not closed or a token not yet revoked references it (SPEC 9.2): close those bindings; `setup` removes it afterwards", id)
		} else if c.recsFailed {
			c.find("the client secret of retired client ID %s is kept: whether a binding references it cannot be told, the binding records could not be read", id)
		} else if len(c.unreadable) > 0 {
			c.find("the client secret of retired client ID %s is kept: no readable binding record or ledger entry references it, but binding records %s are unreadable, so `setup` keeps it until they are repaired", id, strings.Join(c.unreadable, ", "))
		} else {
			c.find("the client secret of retired client ID %s is kept although nothing references it: `setup --domain %s` removes it", id, c.d.name)
		}
	}
	if ledgerErr != nil {
		c.check("client secrets (token ledger)", ledgerErr)
	}
}
