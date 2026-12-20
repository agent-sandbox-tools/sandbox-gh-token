package lifecycle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/sbx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/tokenflow"
)

// RegisterReq is one register call. Repos is the set (any order and case;
// Register canonicalizes it). Protect is the S-6 check (nil:
// config.CheckProtected); the CLI passes its environment's.
type RegisterReq struct {
	Sandbox string
	Repos   []names.Repo
	Kind    string
	Profile config.Profile
	Protect func(path, home string) error
	// Reload reads the domain's configuration again (S-6 check, strict
	// load); Register calls it under the configuration lock, held shared
	// from that read until stage reserved is committed, and works on what
	// it returns. Required.
	Reload func() (*config.Domain, error)
	// Out receives the binding ID and a newline on success, written while
	// the lifecycle lock is still held; nil writes nothing.
	Out io.Writer
}

// commitHook runs right before each record write of register (tag: the
// stage or state committed); tests check the locks there.
var commitHook = func(tag, id string) {}

// msgPublic is SPEC 7.2's public-repository refusal, shown in full.
const msgPublic = "repository %s is public: the GitHub App path covers private repositories only; use a fine-grained personal access token limited to %s through the sandbox tool instead"

// Register is SPEC 6.4 "Register" for one sandbox of domain d.Cfg.Name:
// step 1's checks (a)-(e) in order, writing nothing; then, under the
// lifecycle lock held for the whole call, the durable stages reserved →
// pinned → (first token) → attached → active, each record write under the
// binding lock; a failure in steps 3-5 runs the close routine under the
// held lifecycle lock and keeps the failure's exit code. A binding of this
// domain holding the name with the same sbx ID, set, kind and profile is
// resumed (registering) or reported (active, issuer unchanged).
// helperPath is the running executable, symlinks resolved; it must be the
// installed binary at the fixed helper path. d.Cfg, read by the caller,
// decides check (a)
// before the owner root is touched; from then on Register works on the
// configuration req.Reload reads under the configuration lock.
func Register(ctx context.Context, d tokenflow.Deps, s sbx.Client, helperPath string, req RegisterReq) (string, error) {
	if d.Cfg == nil || req.Reload == nil {
		return "", exit.New(exit.Local, "internal error: no domain configuration")
	}
	g := &registrar{d: d, s: s, helper: helperPath, req: req, domain: d.Cfg.Name}
	if err := g.run(ctx); err != nil {
		return "", err
	}
	return g.id, nil
}

type registrar struct {
	d      tokenflow.Deps
	s      sbx.Client
	helper string
	req    RegisterReq
	domain string

	acc     *config.Account
	repos   []string // canonical set
	sbxID   string
	parent  string
	id      string
	profile string
}

// finish runs while the lifecycle lock is still held: on success the
// binding ID goes to req.Out, then the command's log line is written. A
// refusal before the lock writes nothing, not even a log line.
func (g *registrar) finish(err error) error {
	if err == nil && g.req.Out != nil {
		if _, werr := fmt.Fprintln(g.req.Out, g.id); werr != nil {
			err = exit.New(exit.Local, "cannot write the binding ID %s to stdout", g.id)
		}
	}
	logLine(g.d, g.domain, g.id, "register", outcome(err), exit.CodeOf(err), "", nil)
	return err
}

func (g *registrar) run(ctx context.Context) (err error) {
	// Before the lifecycle lock only what building its path needs: the
	// sandbox name, and the home within the helper grammar (a home outside
	// it is refused before anything is written under it).
	if err := names.Sandbox(g.req.Sandbox); err != nil {
		return err
	}
	if err := g.checkHelperGrammar(); err != nil {
		return err
	}
	// Check (a) decides before the owner root is touched (its exit code
	// must not be masked by a directory error) and runs again under the
	// lock, so what it checks holds while register works.
	if err := g.checkLocal(); err != nil {
		return err
	}
	for _, p := range []string{g.d.Paths.OwnerRoot, g.d.Paths.Bindings, g.d.Paths.LifecycleLocks} {
		if err := fsx.EnsureDir(p, 0o700); err != nil {
			return err
		}
	}
	// The configuration lock, shared, from reading the configuration until
	// stage reserved is committed: setup takes
	// it exclusively, so its retention never retires the client ID this
	// register read before the record referencing it exists. Lock order:
	// configuration → lifecycle → binding → ledger.
	cl, err := lock.Config(g.d.Paths.LifecycleLocks, g.domain, true)
	if err != nil {
		return err
	}
	defer cl.Release()
	cfg, err := g.req.Reload()
	if err != nil {
		return err
	}
	g.d.Cfg = cfg
	lk, err := lock.Lifecycle(g.d.Paths.LifecycleLocks, g.req.Sandbox)
	if err != nil {
		return err
	}
	defer lk.Release()
	defer func() { err = g.finish(err) }() // before the release

	// Check (a): local, nothing read but the configuration and the file
	// system's ownership and modes; nothing written.
	if err := g.checkLocal(); err != nil {
		return err
	}
	// Check (b), then S-6's mount check.
	if err := g.checkSbx(ctx); err != nil {
		return err
	}
	// Check (c): name ownership (step 2's scan, read-only).
	h, err := g.holder()
	if err != nil {
		return err
	}
	// Checks (d) and (e).
	if err := g.checkPublic(ctx); err != nil {
		return err
	}
	if err := g.checkPolicy(); err != nil {
		return err
	}

	// Step 2.
	var rec record.Record
	switch {
	case h != nil && h.State == record.Active:
		g.id = h.BindingID
		if !sameIssuer(h.Issuer, g.issuer()) {
			return exit.New(exit.State, "binding %s holds sandbox %s, but the configured issuer (App, installation, account or user) differs from the binding's: close the binding and register again", h.BindingID, g.req.Sandbox)
		}
		return nil
	case h != nil:
		rec, g.id = *h, h.BindingID
	}
	for _, p := range []string{g.d.Paths.StateDir, g.d.Paths.StateLocks} {
		if err := fsx.EnsureDir(p, 0o700); err != nil {
			return err
		}
	}
	if h == nil {
		if rec, err = g.reserve(); err != nil {
			return err
		}
	}
	// Stage reserved is committed (now or by an earlier run): the record
	// references the client ID, so retention keeps its secret.
	cl.Release()

	// Steps 3-5; a failure rolls the binding back.
	if err := g.steps(ctx, rec); err != nil {
		return g.rollback(ctx, lk, rec, err)
	}

	// Step 6.
	err = g.commit("active", func(r *record.Record) error {
		if r.State != record.Registering {
			return exit.New(exit.State, "binding %s is %s, not registering: it was not activated", g.id, r.State)
		}
		r.State = record.Active
		return nil
	})
	if err != nil {
		return err
	}
	logLine(g.d, g.domain, g.id, "activate", logx.OK, exit.Success, "", nil)
	return nil
}

func profileName(p config.Profile) string {
	switch p {
	case config.Read:
		return "read"
	case config.Push:
		return "push"
	case config.PR:
		return "pr"
	}
	return ""
}

func (g *registrar) hasRole(role string) bool { return slices.Contains(g.d.Cfg.Roles, role) }

// checkLocal is check (a): arguments, role, the helper path and S-6, and
// one configured account boundary for every member.
func (g *registrar) checkLocal() error {
	if err := names.Sandbox(g.req.Sandbox); err != nil {
		return err
	}
	if len(g.req.Repos) == 0 {
		return exit.New(exit.Usage, "repository set is empty: give at least one --repo")
	}
	g.repos, g.acc = nil, nil
	in := make([]string, len(g.req.Repos))
	for i, r := range g.req.Repos {
		in[i] = r.String()
	}
	set, err := names.CanonicalSet(in)
	if err != nil {
		return err
	}
	for _, r := range set {
		g.repos = append(g.repos, r.String())
	}
	if g.req.Kind != "user" && g.req.Kind != "installation" {
		return exit.New(exit.Usage, "invalid kind: must be user or installation")
	}
	if g.profile = profileName(g.req.Profile); g.profile == "" {
		return exit.New(exit.Usage, "invalid profile: must be read, push or pr")
	}
	if g.req.Kind == "user" && !g.hasRole("interactive") {
		return exit.New(exit.Usage, "this host has no interactive role in the domain configuration: user-kind registration is refused")
	}
	if g.req.Kind == "installation" {
		if !g.hasRole("jobs") {
			return exit.New(exit.Usage, "this host has no jobs role in the domain configuration: installation-kind registration is refused")
		}
		return exit.New(exit.Usage, "installation-kind registration is not served by this version")
	}
	if err := g.checkHelper(); err != nil {
		return err
	}
	for i, s := range set {
		acc, ok := g.d.Cfg.AccountFor(s)
		switch {
		case !ok:
			return exit.New(exit.State, "repository %s is not of a configured account boundary", s)
		case i > 0 && acc != g.acc:
			return exit.New(exit.State, "repository %s is of another account boundary than %s: one binding serves one account boundary", s, set[0])
		}
		g.acc = acc
	}
	if g.acc.Interactive == nil {
		return exit.New(exit.Usage, "the configuration has no interactive App for account %s", g.acc.Login)
	}
	return nil
}

// checkHelper is the helper-path part of check (a): the installed binary's path
// is within the helper grammar (SPEC 8.2), the running executable is that
// binary, and the binary and the configuration file pass S-6.
func (g *registrar) checkHelperGrammar() error {
	if err := names.HelperPath(g.d.Paths.Binary); err != nil {
		return exit.New(exit.Usage, "the installed binary's path (the sbx helper path, under the home directory) is refused: %s", errMsg(err))
	}
	return nil
}

func (g *registrar) checkHelper() error {
	if err := g.checkHelperGrammar(); err != nil {
		return err
	}
	if g.helper != g.d.Paths.Binary {
		return exit.New(exit.Usage, "the running executable is not the installed helper %s: register runs only from there", g.d.Paths.Binary)
	}
	protect := g.req.Protect
	if protect == nil {
		protect = config.CheckProtected
	}
	if err := protect(g.d.Paths.Binary, g.d.Paths.Home); err != nil {
		return err
	}
	return protect(g.d.Paths.Config, g.d.Paths.Home)
}

// checkSbx is check (b) and S-6's mount check, which runs after
// (b)'s own results.
func (g *registrar) checkSbx(ctx context.Context) error {
	list, err := g.s.List(ctx)
	if err != nil {
		return err
	}
	for _, b := range list {
		if b.Name == g.req.Sandbox {
			g.sbxID = b.ID
		}
	}
	if g.sbxID == "" {
		return exit.New(exit.State, "sandbox %s not found in sbx: create it (with GitHub hosts blocked) before register", g.req.Sandbox)
	}
	global, err := g.s.GlobalGitHubSecret(ctx)
	if err != nil {
		return err
	}
	if global {
		return exit.New(exit.GlobalSecret, "a global github secret exists in sbx: report it to whoever set it (it is never deleted automatically); register refuses")
	}
	return CheckMounts(ctx, g.s, list, "register refuses", g.d.Paths.StateRoot, g.d.Paths.Binary, g.d.Paths.Config)
}

// CheckMounts is S-6's mount check, run by register after check (b) and
// repeated by doctor (SPEC 6.4 step 1(b), 8.1; S-6). It is exit 2 when
//   - a path the helper binary or its configuration file (paths; doctor
//     leaves out one that does not exist) depends on lies at or under a host
//     mount or working directory of any sandbox in list, or
//   - the tool's state directory (stateRoot, SPEC S-6) lies at or under
//     one, or one lies at or under the state directory (a single file in it
//     included).
//
// verdict names the consequence in the messages ("register refuses").
// Evidence comes first: every sandbox is inspected, and missing or
// unparsable evidence for any of them is exit 9, whatever another sandbox
// shows. The paths depended on are every symlink stage of the binary's and
// the configuration's paths (a mounted directory holding an intermediate link
// could redirect them) and the final targets; the state directory's are its
// own stages and target, also before it exists (then those of its deepest
// existing ancestor, with the rest of its path). A reported path counts when
// it, raw or with symlinks resolved, equals or is an ancestor of one of them,
// or is the same file as one of their ancestors (a case variant on a
// case-insensitive volume, a firmlink such as /System/Volumes/Data/..., a
// hard link); for the state directory also when it lies under one of its
// spellings or a directory on its path is the state directory itself. A
// reported path the host cannot inspect, other than one that does not exist,
// is missing evidence (exit 9). No sandbox name or path from sbx reaches a
// message.
func CheckMounts(ctx context.Context, s sbx.Client, list []sbx.Sandbox, verdict, stateRoot string, paths ...string) error {
	var evidence []string
	for _, b := range list {
		mounts, err := s.Mounts(ctx, b.Name)
		if err != nil {
			return exit.New(exit.Local, "the mounts of a sandbox of the sbx daemon could not be inspected (sbx inspect failed or its output has an unexpected shape): %s (S-6)", verdict)
		}
		evidence = append(evidence, mounts...)
	}
	var targets []string
	var targetInfo, ancestors []os.FileInfo
	for _, p := range paths {
		stages, err := symlinkStages(p)
		if err != nil {
			return err
		}
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			return exit.New(exit.Local, "cannot resolve the path of the binary or the configuration file")
		}
		for _, st := range append(stages, r) {
			ti, err := os.Stat(st)
			if err != nil {
				return exit.New(exit.Local, "cannot inspect the binary or the configuration file")
			}
			targets, targetInfo = append(targets, st), append(targetInfo, ti)
			ups, err := upward(st)
			if err != nil {
				return exit.New(exit.Local, "cannot inspect a directory above the binary or the configuration file")
			}
			ancestors = append(ancestors, ups...)
		}
	}
	state, err := guardState(stateRoot)
	if err != nil {
		return err
	}
	// The host side of every reported path, before any refusal: only
	// absence (ENOENT) means nothing is on the host there; any other
	// failure to inspect it is missing evidence.
	unseen := exit.New(exit.Local, "a host mount or working directory of a sandbox of the sbx daemon could not be inspected on the host: %s (S-6)", verdict)
	var hosts []hostPath
	for _, m := range evidence {
		// The spelling as reported and its lexical clean are both judged:
		// how the daemon shares a path holding "link/.." is not recorded
		// (it may clean it, the host resolves it physically), so either
		// one refuses; this fails closed, like the handling of container
		// paths.
		h := hostPath{cands: []string{filepath.Clean(m)}}
		r, err := filepath.EvalSymlinks(m)
		// The kernel's lookup of the spelling as reported: Go's walk
		// applies ".." after a firmlinked directory lexically, the kernel
		// does not. Where they disagree on existence or identity, the
		// report is missing evidence unless it shows a violation itself.
		km, kerr := os.Stat(m)
		if kerr != nil && !errors.Is(kerr, fs.ErrNotExist) {
			return unseen
		}
		h.disagree = (err == nil) != (kerr == nil) || (err == nil && kerr == nil && !sameFileAs(r, km))
		switch {
		case err == nil:
			h.cands, h.base = append(h.cands, r), r
			for _, p := range []string{m, r} {
				fi, err := os.Stat(p)
				switch {
				case err == nil:
					h.ids = append(h.ids, fi)
				case !errors.Is(err, fs.ErrNotExist):
					return unseen
				}
			}
			if h.up, err = upward(r); err != nil {
				return unseen
			}
		case errors.Is(err, fs.ErrNotExist):
			// Nothing there yet: its spelling with the existing part's
			// symlinks resolved, for the state directory's descendants.
			r, err := resolveExisting(m)
			if err != nil {
				return unseen
			}
			h.cands = append(h.cands, r)
		default:
			return unseen
		}
		hosts = append(hosts, h)
	}
	refuse := exit.New(exit.Usage, "S-6: a sandbox of the sbx daemon mounts or works in a directory that contains the binary or the configuration file, or a symbolic link on their paths: %s until no sandbox does", verdict)
	refuseState := exit.New(exit.Usage, "S-6: a sandbox of the sbx daemon mounts or works in the tool's state directory (~/Library/Application Support/sandbox-gh-token), in a directory above it or in anything inside it: %s until no sandbox does", verdict)
	// Every report is judged before the verdict: missing evidence in any
	// of them is exit 9 whatever another shows (SPEC 6.4 step 1(b)).
	var found error
	for _, h := range hosts {
		var v error
		if h.reaches(targets, targetInfo, ancestors) {
			v = refuse
		} else if state.hit(h) {
			v = refuseState
		}
		if v == nil && h.disagree {
			return unseen
		}
		if found == nil {
			found = v
		}
	}
	return found
}

// sameFileAs reports whether path p exists and is the file fi.
func sameFileAs(p string, fi os.FileInfo) bool {
	pi, err := os.Stat(p)
	return err == nil && os.SameFile(pi, fi)
}

// hostPath is the host side of one reported mount or working directory.
type hostPath struct {
	cands []string      // the path cleaned, and with symlinks resolved
	base  string        // resolved; "" when absent on the host
	ids   []os.FileInfo // the file at the path, as given and resolved
	up    []os.FileInfo // the resolved path and every directory above it
	// Go's walk and the kernel's lookup of the reported spelling disagree
	// on whether it exists or which file it is.
	disagree bool
}

// reaches reports whether h is at or above one of targets (whose files are
// targetInfo) or the same file as one of their ancestors.
func (h hostPath) reaches(targets []string, targetInfo, ancestors []os.FileInfo) bool {
	for _, c := range h.cands {
		for _, t := range targets {
			if atOrUnder(t, c) {
				return true
			}
		}
	}
	if h.base == "" {
		return false // nothing on the host at that path
	}
	for _, fi := range h.ids {
		for _, a := range ancestors {
			if os.SameFile(fi, a) {
				return true
			}
		}
	}
	for i, t := range targets {
		if h.tailReaches(t, targetInfo[i]) {
			return true
		}
	}
	return false
}

// tailReaches reports whether the mount reaches t under another name: the
// mount, symlinks resolved, joined with a tail of t's path is that same file
// (the data volume's root reaches /Users/... through firmlinks). The
// resolved path, not the reported spelling: Join cleans "link/.." lexically,
// the host does not. A symlink inside an unrelated mount (a sibling of the
// state root, say) that points at t is refused too, although the guest
// resolves that link inside the VM, not on the host: a false refusal that
// fails closed, as for the binary and the configuration.
func (h hostPath) tailReaches(t string, ti os.FileInfo) bool {
	parts := strings.Split(strings.TrimPrefix(t, "/"), "/")
	for j := range parts {
		if c, err := os.Stat(filepath.Join(append([]string{h.base}, parts[j:]...)...)); err == nil && os.SameFile(c, ti) {
			return true
		}
	}
	return false
}

// stateGuard is the tool's state directory as CheckMounts compares it (SPEC
// S-6, both directions).
type stateGuard struct {
	spellings []string      // the root as given, through each symlink stage (as written), and resolved
	ups       []os.FileInfo // the deepest existing ancestor-or-self and every directory above it, for each spelling
	anchor    string        // that ancestor-or-self, symlinks resolved
	anchorFI  os.FileInfo
	root      os.FileInfo // the state directory itself; nil while it does not exist
}

// guardState inspects the state root and its path. A root that does not
// exist yet is judged by its deepest existing ancestor and the rest of its
// path; any other failure to inspect is exit 9.
func guardState(root string) (*stateGuard, error) {
	unseen := exit.New(exit.Local, "cannot inspect the tool's state directory or a directory above it (S-6)")
	if !filepath.IsAbs(root) {
		return nil, exit.New(exit.Local, "internal error: the state directory's path is not absolute")
	}
	root = filepath.Clean(root)
	anchor, tail := root, ""
	for {
		_, err := os.Stat(anchor)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) || anchor == "/" {
			return nil, unseen
		}
		tail = filepath.Join(filepath.Base(anchor), tail)
		anchor = filepath.Dir(anchor)
	}
	stages, err := symlinkStages(anchor)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(anchor)
	if err != nil {
		return nil, unseen
	}
	g := &stateGuard{anchor: resolved}
	for _, st := range append(stages, resolved) {
		// As written: a stage may hold "link/..", which a lexical clean
		// would turn into another directory than the host's.
		sp := st
		if tail != "" {
			sp = strings.TrimSuffix(st, "/") + "/" + tail
		}
		g.spellings = append(g.spellings, sp)
		ups, err := upward(st)
		if err != nil {
			return nil, unseen
		}
		g.ups = append(g.ups, ups...)
	}
	if g.anchorFI, err = os.Stat(resolved); err != nil {
		return nil, unseen
	}
	if tail == "" {
		g.root = g.anchorFI
	}
	return g, nil
}

// hit reports whether h is at or above the state directory, or at or under
// it.
func (g *stateGuard) hit(h hostPath) bool {
	for _, c := range h.cands {
		for _, r := range g.spellings {
			if atOrUnder(r, c) || atOrUnder(c, r) {
				return true
			}
		}
	}
	if h.base == "" {
		return false
	}
	for _, fi := range h.ids {
		for _, a := range g.ups {
			if os.SameFile(fi, a) {
				return true // above it under another name
			}
		}
	}
	if g.root != nil {
		for _, fi := range h.up {
			if os.SameFile(fi, g.root) {
				return true // inside it under another name
			}
		}
	}
	return h.tailReaches(g.anchor, g.anchorFI)
}

// upward stats p and every directory on its way from "/", each prefix of p
// as written (a stage of a symlink walk may hold "link/..", which the host
// resolves physically and filepath.Dir would clean lexically).
func upward(p string) ([]os.FileInfo, error) {
	fi, err := os.Stat("/")
	if err != nil {
		return nil, err
	}
	out := []os.FileInfo{fi}
	prefix := ""
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." {
			continue
		}
		prefix += "/" + c
		fi, err := os.Stat(prefix)
		if err != nil {
			return nil, err
		}
		out = append(out, fi)
	}
	return out, nil
}

// resolveExisting resolves p physically, one component at a time, as far as
// it exists, and appends the rest of p: ".." steps up from the resolved part
// (never a lexical clean of "link/.."), and a symlink whose target is absent
// is followed to that target (a dangling link names where the path will
// be). Only absence is tolerated: any other failure, or more than 40
// symlinks, is returned.
func resolveExisting(p string) (string, error) {
	for hops := 0; hops <= 40; hops++ {
		r, next, err := resolveStep(p)
		if err != nil || next == "" {
			return r, err
		}
		p = next
	}
	return "", exit.New(exit.Local, "too many symbolic links")
}

// resolveStep is one walk of resolveExisting: the resolved spelling, or the
// path to walk next when it met a dangling symlink.
func resolveStep(p string) (resolved, next string, err error) {
	if !filepath.IsAbs(p) {
		return filepath.Clean(p), "", nil
	}
	cur := "/"
	parts := strings.Split(p, "/")
	for i, c := range parts {
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur) // cur is resolved: its parent is physical
			continue
		}
		comp := filepath.Join(cur, c)
		r, err := filepath.EvalSymlinks(comp)
		if err == nil {
			cur = r
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", "", err
		}
		if fi, lerr := os.Lstat(comp); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			t, err := os.Readlink(comp)
			if err != nil {
				return "", "", err
			}
			if !filepath.IsAbs(t) {
				t = strings.TrimSuffix(cur, "/") + "/" + t
			}
			if rest := strings.Join(parts[i+1:], "/"); rest != "" {
				t = strings.TrimSuffix(t, "/") + "/" + rest
			}
			return "", t, nil
		} else if lerr != nil && !errors.Is(lerr, fs.ErrNotExist) {
			return "", "", lerr
		}
		return filepath.Join(append([]string{cur}, parts[i:]...)...), "", nil
	}
	return cur, "", nil
}

// atOrUnder reports whether path t is dir or lies under it.
func atOrUnder(t, dir string) bool {
	return dir == "/" || t == dir || strings.HasPrefix(t, dir+"/")
}

// symlinkStages returns p and, one symbolic link at a time, every path it
// passes through on the way to its target (as config.CheckProtected follows
// them).
func symlinkStages(p string) ([]string, error) {
	out := []string{p}
	for hops := 0; ; hops++ {
		if hops > 40 {
			return nil, exit.New(exit.Usage, "S-6: too many symbolic links on the path of the binary, the configuration file or the tool's state directory")
		}
		next, linked, err := firstHop(p)
		if err != nil {
			return nil, err
		}
		if !linked {
			return out, nil
		}
		p = next
		out = append(out, p)
	}
}

// firstHop replaces the first symlink component of the absolute path p by
// its target. It walks p as the host resolves it: ".." steps up from the
// symlink-free part walked so far, and nothing is cleaned lexically (a
// lexical clean of "link/.." names another directory than the host's). The
// result keeps the rest of p as written; when p has no symlink it is the
// symlink-free path the walk reached.
func firstHop(p string) (string, bool, error) {
	if !filepath.IsAbs(p) {
		return "", false, exit.New(exit.Local, "internal error: a path S-6 protects is not absolute")
	}
	cur := "/"
	parts := strings.Split(p, "/")
	for i, c := range parts {
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur) // cur has no symlink: its parent is physical
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", false, exit.New(exit.Local, "cannot inspect a component of the path of the binary, the configuration file or the tool's state directory")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t, err := os.Readlink(next)
			if err != nil {
				return "", false, exit.New(exit.Local, "cannot read a symbolic link on the path of the binary, the configuration file or the tool's state directory")
			}
			if !filepath.IsAbs(t) {
				t = strings.TrimSuffix(cur, "/") + "/" + t
			}
			if rest := strings.Join(parts[i+1:], "/"); rest != "" {
				t = strings.TrimSuffix(t, "/") + "/" + rest
			}
			return t, true, nil
		}
		cur = next
	}
	return cur, false, nil
}

// holder is check (c): the binding holding the name, if it is this
// domain's binding for the identical request (resumed or reported in step
// 2); any other holder is exit 3.
func (g *registrar) holder() (*record.Record, error) {
	h, err := g.d.Records.Holder(g.req.Sandbox)
	if err != nil {
		return nil, scanErr(err, g.req.Sandbox)
	}
	if h == nil {
		return nil, nil
	}
	if h.Domain != g.domain {
		return nil, exit.New(exit.State, "sandbox %s is held by a binding of another domain: pick another name or close the holder", g.req.Sandbox)
	}
	if !strings.EqualFold(h.SbxID, g.sbxID) || h.Kind != g.req.Kind || h.Profile != g.profile || !slices.Equal(h.Repos, g.repos) {
		return nil, exit.New(exit.State, "sandbox %s is held by binding %s (%s) of this domain with another sbx sandbox, repository set, kind or profile: close it first, or pick another name", g.req.Sandbox, h.BindingID, h.State)
	}
	if h.State != record.Registering && h.State != record.Active {
		return nil, exit.New(exit.State, "sandbox %s is held by binding %s, which is %s: finish its close first", g.req.Sandbox, h.BindingID, h.State)
	}
	return h, nil
}

func (g *registrar) authNeeded(what string) error {
	return exit.New(exit.Rejected, "the parent token was rejected by GitHub (%s): run `auth --domain %s --account %s`", what, g.domain, g.acc.Login)
}

func unavailableAnswer(res github.Result, err error) bool {
	return (err != nil && exit.CodeOf(err) == exit.Unavailable) || res.Class == github.Unavailable || res.Class == github.RateLimited
}

// checkPublic is check (d), user kind: the parent, then every member read
// with it; a public member is refused with the PAT hint (SPEC 7.2).
func (g *registrar) checkPublic(ctx context.Context) error {
	p, err := g.d.Parent.Get(ctx, g.acc.Interactive.GhtknApp)
	if err != nil {
		return err
	}
	g.parent = p
	for _, s := range g.repos {
		r, _ := names.ParseRepo(s)
		repo, res, err := g.d.GH.GetRepo(ctx, g.parent, r.Owner, r.Name)
		switch {
		case res.Status == 401:
			return g.authNeeded("GET /repos/" + s)
		case unavailableAnswer(res, err):
			return exit.New(exit.Unavailable, "GitHub is unavailable or rate-limited (GET /repos/%s): retry later", s)
		case err != nil:
			return err
		case res.Class == github.OK && !repo.Private:
			return exit.New(exit.State, msgPublic, s, s)
		}
		// A private 200, a 403 or 404 (or another answer) passes; pinning
		// decides about an unreachable member.
	}
	return nil
}

// checkPolicy is check (e).
func (g *registrar) checkPolicy() error {
	for _, s := range g.repos {
		r, _ := names.ParseRepo(s)
		if !g.acc.Allowed(r, g.req.Profile) {
			return exit.New(exit.State, "repository %s is not allowed at profile %s for user kind by the domain configuration", s, g.profile)
		}
	}
	return nil
}

func (g *registrar) issuer() record.Issuer {
	in := g.acc.Interactive
	return record.Issuer{AccountLogin: g.acc.Login, AccountID: g.acc.ID, InstallationID: in.InstallationID, ClientID: in.ClientID, UserID: in.UserID}
}

func sameIssuer(a, b record.Issuer) bool {
	return strings.EqualFold(a.AccountLogin, b.AccountLogin) && a.AccountID == b.AccountID &&
		a.InstallationID == b.InstallationID && a.ClientID == b.ClientID && a.UserID == b.UserID
}

// newBindingID is a random (version 4) UUID in lowercase.
func newBindingID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", exit.New(exit.Local, "cannot generate a binding ID")
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// reserve is step 2's creation: the record, registering at stage reserved,
// under the binding lock.
func (g *registrar) reserve() (record.Record, error) {
	id, err := newBindingID()
	if err != nil {
		return record.Record{}, err
	}
	now := time.Now
	if g.d.Now != nil {
		now = g.d.Now
	}
	rec := record.Record{Version: record.Version, BindingID: id, Domain: g.domain, Sandbox: g.req.Sandbox, SbxID: g.sbxID,
		Kind: g.req.Kind, Profile: g.profile, Repos: g.repos, Issuer: g.issuer(),
		State: record.Registering, Stage: record.Reserved, CreatedAt: now().UTC()}
	lk, err := lock.Binding(g.d.Paths.StateLocks, id)
	if err != nil {
		return record.Record{}, err
	}
	defer lk.Release()
	commitHook("reserved", id)
	if err := g.d.Records.Create(rec); err != nil {
		return record.Record{}, err
	}
	g.id = id
	logLine(g.d, g.domain, id, "reserve", logx.OK, exit.Success, "", nil)
	return rec, nil
}

// commit re-reads the binding's record under its binding lock, applies mut
// and commits it with tag.
func (g *registrar) commit(tag string, mut func(*record.Record) error) error {
	lk, err := lock.Binding(g.d.Paths.StateLocks, g.id)
	if err != nil {
		return err
	}
	defer lk.Release()
	r, err := g.d.Records.Load(g.id)
	if err != nil {
		return loadErr(err, g.id)
	}
	if r.Domain != g.domain || r.Sandbox != g.req.Sandbox {
		return exit.New(exit.Local, "internal error: binding %s is not this register's", g.id)
	}
	if err := mut(&r); err != nil {
		return err
	}
	commitHook(tag, g.id)
	return g.d.Records.Commit(r, tag)
}

// steps runs steps 3-5 from the record's stage (SPEC 6.4: from reserved,
// step 3; from pinned or attached, step 4 replayed and step 5 repeated).
func (g *registrar) steps(ctx context.Context, rec record.Record) error {
	if rec.Stage == record.Reserved {
		if err := g.pin(ctx); err != nil {
			logLine(g.d, g.domain, g.id, "pin", logx.Failed, exit.CodeOf(err), "", nil)
			return err
		}
		logLine(g.d, g.domain, g.id, "pin", logx.OK, exit.Success, "", nil)
	}
	// Step 4: the first token, in-process, not printed (the routine takes
	// the binding lock itself).
	if err := tokenflow.Run(ctx, g.d, g.domain, g.id, tokenflow.Opts{Out: io.Discard}); err != nil {
		return err
	}
	hooks.Fault("register:after-first-token")
	if err := g.attach(ctx); err != nil {
		logLine(g.d, g.domain, g.id, "attach", logx.Failed, exit.CodeOf(err), "", nil)
		return err
	}
	logLine(g.d, g.domain, g.id, "attach", logx.OK, exit.Success, "", nil)
	return nil
}

// pin is step 3, user kind: every member resolved with the parent; the
// complete mapping is committed in one write.
func (g *registrar) pin(ctx context.Context) error {
	ids := make(map[string]int64, len(g.repos))
	for _, s := range g.repos {
		r, _ := names.ParseRepo(s)
		repo, res, err := g.d.GH.GetRepo(ctx, g.parent, r.Owner, r.Name)
		switch {
		case res.Status == 401:
			return g.authNeeded("GET /repos/" + s)
		case unavailableAnswer(res, err):
			return exit.New(exit.Unavailable, "GitHub is unavailable or rate-limited while pinning %s: retry later", s)
		case err != nil:
			return err
		case res.Class != github.OK:
			return exit.New(exit.State, "repository %s cannot be pinned: GitHub answered status %d (not accessible with the parent token, or not found)", s, res.Status)
		case !repo.Private:
			return exit.New(exit.State, msgPublic, s, s)
		case strings.ToLower(repo.FullName) != s:
			return exit.New(exit.State, "repository %s cannot be pinned: GitHub resolves it to another name (renamed or transferred)", s)
		}
		ids[s] = repo.ID
	}
	return g.commit("pinned", func(r *record.Record) error {
		if r.State != record.Registering || r.Stage != record.Reserved {
			return exit.New(exit.Local, "internal error: binding %s is not registering at stage reserved", g.id)
		}
		r.Stage, r.RepoIDs = record.Pinned, ids
		return nil
	})
}

// attach is step 5: the ID check immediately before `sbx secret set`, no
// binding lock held (the callback takes it); then stage attached.
func (g *registrar) attach(ctx context.Context) error {
	hooks.Pause("register:before-attach")
	r, err := g.d.Records.Load(g.id)
	if err != nil {
		return loadErr(err, g.id)
	}
	command := g.helper + " token --domain " + g.domain + " --binding " + g.id
	setFailed := false
	gone, err := sbx.IfSameID(ctx, g.s, g.req.Sandbox, r.SbxID, func() error {
		if err := g.s.SecretSet(ctx, g.req.Sandbox, command); err != nil {
			setFailed = true
			return err
		}
		return nil
	})
	switch {
	case gone:
		return exit.New(exit.State, "sandbox %s is gone or was replaced (another sbx ID) before its github secret could be set", g.req.Sandbox)
	case setFailed:
		if rerr := tokenflow.Run(ctx, g.d, g.domain, g.id, tokenflow.Opts{Out: io.Discard}); rerr != nil {
			return exit.New(exit.CodeOf(rerr), "sbx secret set failed; the token routine run again in-process failed too: %s", errMsg(rerr))
		}
		return exit.New(exit.Local, "sbx secret set failed, but the token routine run again in-process succeeded: the failure is unclassified (a transient callback failure or the sbx daemon's different environment are possible causes)")
	case err != nil:
		return err
	}
	hooks.Fault("register:after-secret-set")
	if r.Stage == record.Attached {
		return nil // resumed at attached: step 5 repeated, the stage stands
	}
	return g.commit("attached", func(r *record.Record) error {
		if r.State != record.Registering || r.Stage != record.Pinned {
			return exit.New(exit.Local, "internal error: binding %s is not registering at stage pinned", g.id)
		}
		r.Stage = record.Attached
		return nil
	})
}

func errMsg(err error) string {
	var e *exit.Error
	if errors.As(err, &e) {
		return e.Msg
	}
	return "an unexpected internal error occurred"
}

// rollback runs the close routine for the binding under the lifecycle lock
// register holds; the exit code stays the failure's. The message leads with
// the rollback's outcome, then the failure's text in full (SPEC 7.2's hint
// among them); the binding ID and the close routine's detail follow only as
// far as the message as shown (exit.Sanitize) is not cut.
func (g *registrar) rollback(ctx context.Context, lk *lock.Lock, rec record.Record, failure error) error {
	code := exit.CodeOf(failure)
	rerr := CloseRoutine(ctx, g.d, g.s, lk, rec, CloseOpts{})
	if rerr == nil {
		return exit.New(code, "%s", fitMsg("register rolled back (closed): "+errMsg(failure), "; binding "+g.id))
	}
	outcome := "binding state unknown"
	if r, err := g.d.Records.Load(g.id); err == nil {
		outcome = "binding stays " + string(r.State)
	}
	return exit.New(code, "%s", fitMsg("register rollback incomplete, "+outcome+": "+errMsg(failure),
		"; binding "+g.id+", `close` or `reap` finish it", ": "+errMsg(rerr)))
}

// msgLimit is the length exit.Sanitize keeps of a message.
var msgLimit = len(exit.Sanitize(strings.Repeat("x", 4096)))

// fitMsg is head with the optional parts appended in order, up to the first
// that would get the message cut when shown.
func fitMsg(head string, opt ...string) string {
	for _, o := range opt {
		if len(exit.Sanitize(head+o)) >= msgLimit {
			break
		}
		head += o
	}
	return head
}
