package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/logx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/opread"
)

// Keychain is the domain's keychain file: the item store plus its lifecycle
// (internal/keychain.File on the Mac; kv.FileKeychain in tests and -tags
// testhooks builds).
type Keychain interface {
	kv.Store
	Create(password []byte) error
	Configure() error
	Unlock(password []byte) error
	Lock() error
}

// Env holds the collaborators of the store commands. The zero value is the
// production environment (fixed paths, the real keychain, api.github.com);
// tests fill the fields. Test-only overrides of a production binary come
// through hooks.Override, which a release build cannot read.
type Env struct {
	Home     func() (string, error)               // default config.Home (through productionHome)
	OpBin    string                               // default opread.New
	GhtknBin string                               // default ghtkn.New
	Keychain func(config.Paths) (Keychain, error) // default defaultKeychain; nil Keychain, nil error: the host keeps none
	GitHub   *github.Client                       // default github.NewDefault
	Term     *os.File                             // default: stdin if it is a terminal
	Protect  func(path, home string) error        // default config.CheckProtected
	SbxBin   string                               // default sbx.Find
	SbxFind  func() (string, error)               // default sbx.Find (used when SbxBin is empty)
	// Executable is the running binary, symlinks resolved (register's
	// helper identity check); default os.Executable with filepath.EvalSymlinks.
	Executable func() (string, error)
	// GhtknSHA256 is the SHA-256 (hex) doctor expects of the ghtkn
	// executable; default pinnedGhtknSHA256.
	GhtknSHA256 string
}

// productionHome is the zero Env's home directory: config.Home, the user
// database's. It is the only reference to config.Home in this package, so
// the package's tests can replace it with a guard (TestMain) that stops any
// command the production Env sends towards the real home.
var productionHome = config.Home

// home is Env.Home, else the production home.
func (e Env) home() (string, error) {
	if e.Home != nil {
		return e.Home()
	}
	return productionHome()
}

// dom is one opened domain.
type dom struct {
	io    IO
	env   Env
	name  string
	cfg   *config.Domain
	paths config.Paths
	log   *logx.Logger
	wrote bool // setup: stores were touched, so the outcome is logged
}

func (d *dom) say(format string, a ...any) { fmt.Fprintf(d.io.Stdout, format+"\n", a...) }

func (d *dom) warn(err error) {
	fmt.Fprintln(d.io.Stderr, "sandbox-gh-token: "+msgOf(err))
}

// msgOf is the text of an error: only *exit.Error carries fixed text.
func msgOf(err error) string {
	var e *exit.Error
	if errors.As(err, &e) {
		return exit.Sanitize(e.Msg)
	}
	return "an unexpected internal error occurred"
}

func (d *dom) keychain() (Keychain, error) {
	if d.env.Keychain != nil {
		return d.env.Keychain(d.paths)
	}
	return defaultKeychain(d.paths)
}

func (d *dom) ghtkn() ghtkn.Runner {
	r := ghtkn.New(d.paths)
	if d.env.GhtknBin != "" {
		r.Bin = d.env.GhtknBin
	}
	return r
}

func (d *dom) op() opread.Reader {
	if d.env.OpBin != "" {
		return opread.Reader{Bin: d.env.OpBin}
	}
	return opread.New()
}

func (d *dom) github() *github.Client {
	if d.env.GitHub != nil {
		return d.env.GitHub
	}
	return github.NewDefault()
}

// term is the terminal ghtkn prompts on, or nil.
func (d *dom) term() *os.File {
	if d.env.Term != nil {
		return d.env.Term
	}
	if f, ok := d.io.Stdin.(*os.File); ok && f != nil && isTTY(f.Fd()) {
		return f
	}
	return nil
}

func (d *dom) hasInteractive() bool {
	for _, r := range d.cfg.Roles {
		if r == "interactive" {
			return true
		}
	}
	return false
}

func (d *dom) requireInteractive() error {
	if !d.hasInteractive() {
		return exit.New(exit.Usage, "this host has no interactive role in the domain configuration")
	}
	return nil
}

// openDomain validates the domain name, checks the configuration file (S-6)
// and loads it, before any store or credential is touched.
func openDomain(io IO, env Env, domain string) (*dom, error) {
	d, err := prepareDomain(io, env, domain)
	if err != nil {
		return nil, err
	}
	cfg, err := d.loadConfig()
	if err != nil {
		return nil, err
	}
	d.cfg, d.log = cfg, logx.Open(d.paths.Log)
	return d, nil
}

// prepareDomain validates the domain name and finds its configuration file;
// nothing is read yet.
func prepareDomain(io IO, env Env, domain string) (*dom, error) {
	if domain == "" {
		return nil, exit.New(exit.Usage, "--domain is required")
	}
	if err := names.Domain(domain); err != nil {
		return nil, err
	}
	home, err := env.home()
	if err != nil {
		return nil, err
	}
	paths := config.MacPaths(home, domain)
	if _, err := os.Lstat(paths.Config); err != nil {
		return nil, exit.New(exit.Usage, "the domain %s has no configuration file", domain)
	}
	return &dom{io: io, env: env, name: domain, paths: paths}, nil
}

// loadConfig checks the domain's configuration file (S-6) and reads and
// validates it; setup and register read it again under the configuration
// lock.
func (d *dom) loadConfig() (*config.Domain, error) {
	protect := d.env.Protect
	if protect == nil {
		protect = config.CheckProtected
	}
	if err := protect(d.paths.Config, d.paths.Home); err != nil {
		return nil, err
	}
	return config.Load(d.paths.Home, d.name)
}

func (d *dom) logEntry(action string, err error, fp string) {
	code := int(exit.CodeOf(err))
	out := logx.OK
	switch {
	case err == nil:
	case code == int(exit.Usage):
		out = logx.Refused
	default:
		out = logx.Failed
	}
	d.log.Write(logx.Entry{Domain: d.name, Action: action, Outcome: out, Exit: code, FP: fp})
}

func failErr(io IO, err error) int {
	return fail(io, exit.CodeOf(err), msgOf(err))
}

// runStores runs setup, unlock, lock, agent or auth.
func runStores(ctx context.Context, io IO, env Env, name, sub, domain, account string) int {
	d, err := openDomain(io, env, domain)
	if err != nil {
		return failErr(io, err)
	}
	action := name
	switch name {
	case "setup":
		err = d.setup(ctx)
	case "unlock":
		err = d.unlock(ctx)
	case "lock":
		err = d.lock(ctx)
	case "agent":
		err = d.agent(ctx, sub)
	case "auth":
		err = d.auth(ctx, account)
	}
	if name != "setup" || d.wrote {
		d.logEntry(action, err, "")
	}
	if err != nil {
		return failErr(io, err)
	}
	return 0
}

// interruptible returns ctx cancelled by SIGINT or SIGTERM: the commands that
// prompt (unlock, auth) end their child, restore the terminal and report.
func interruptible(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
