package cli

import (
	"context"
	"os"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

const (
	msgRefreshUnknown  = "the ghtkn agent is unlocked but its refresh setting could not be read from `agent status`"
	msgInterrupted     = "unlock was interrupted; the terminal is restored: run `unlock` again"
	msgRefreshDisabled = "the domain's ghtkn agent is unlocked without refresh (ghtkn fixes that at the first unlock): run `lock`, then `unlock`"
	msgAgentNotRunning = "the domain's ghtkn agent is not running: run `agent start`, then `unlock`"
)

// unlock unlocks the domain's keychain file (the vault password read in
// memory when keychain_password_ref is set, else typed to `security` itself),
// then the domain's ghtkn agent (`agent unlock --enable-refresh
// --refresh-token-ttl 30d`, whose passphrase prompt is relayed on the
// terminal). A failing keychain unlock stops before ghtkn. Every reference in the configuration is checked first,
// as setup checks them, before the password is read or typed (SPEC 9.1).
func (d *dom) unlock(ctx context.Context) error {
	apps, err := d.interactiveApps()
	if err != nil {
		return err
	}
	if err := d.checkConfig(d.cfg, apps, false); err != nil {
		return err
	}
	ctx, stop := interruptible(ctx)
	defer stop()
	kc, err := d.keychain()
	if err != nil {
		return err
	}
	if kc != nil {
		if err := d.unlockKeychain(ctx, kc); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return exit.New(exit.Locked, "%s", msgInterrupted)
		}
	}
	if !d.hasInteractive() {
		return nil
	}
	return d.unlockAgent(ctx)
}

func (d *dom) unlockKeychain(ctx context.Context, kc Keychain) error {
	st, err := kc.Status()
	if err != nil {
		return err
	}
	switch st {
	case kv.Missing:
		return exit.New(exit.Locked, "the keychain file does not exist: run `setup`")
	case kv.Unlocked:
		d.say("keychain file already unlocked")
		return nil
	}
	var password []byte
	if ref := d.cfg.KeychainPasswordRef; ref != "" {
		if d.cfg.SecretSource == nil {
			return exit.New(exit.Usage, "the configuration needs secret_source: keychain_password_ref is read with op")
		}
		password, err = d.op().Read(ctx, d.cfg.SecretSource.Account, ref)
		if err != nil {
			return err
		}
		defer zero(password)
	}
	if err := kc.Unlock(password); err != nil {
		return err
	}
	d.say("keychain file unlocked")
	return nil
}

func (d *dom) unlockAgent(ctx context.Context) error {
	r := d.ghtkn()
	info, err := r.AgentInfo(ctx)
	if err != nil {
		return err
	}
	switch info.State {
	case ghtkn.Stopped:
		return exit.New(exit.Locked, "%s", msgAgentNotRunning)
	case ghtkn.Unlocked:
		if !info.RefreshKnown {
			return exit.New(exit.Local, "%s", msgRefreshUnknown)
		}
		if !info.Refresh {
			return exit.New(exit.Locked, "%s", msgRefreshDisabled)
		}
		d.say("ghtkn agent already unlocked")
		return nil
	}
	var term *os.File = d.term()
	err = r.Unlock(ctx, term)
	if ctx.Err() != nil {
		return exit.New(exit.Locked, "%s", msgInterrupted)
	}
	if err != nil {
		return err
	}
	after, err := r.AgentInfo(ctx)
	if err != nil {
		return err
	}
	if after.State != ghtkn.Unlocked {
		return exit.New(exit.Local, "the ghtkn agent is not unlocked after `agent unlock`")
	}
	if !after.RefreshKnown {
		return exit.New(exit.Local, "%s", msgRefreshUnknown)
	}
	if !after.Refresh {
		return exit.New(exit.Locked, "%s", msgRefreshDisabled)
	}
	d.say("ghtkn agent unlocked (refresh enabled)")
	return nil
}

// lock locks the keychain file and the agent (the off switch, A6). Both are
// attempted; the first failure decides the exit code and the others are
// reported too. The agent is locked through Runner.AgentLock, under the
// adapter lock.
func (d *dom) lock(ctx context.Context) error {
	var errs []error
	if kc, err := d.keychain(); err != nil {
		errs = append(errs, err)
	} else if kc != nil {
		if err := d.lockKeychain(kc); err != nil {
			errs = append(errs, err)
		}
	}
	if d.hasInteractive() {
		if err := d.lockAgent(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	for _, e := range errs[min(1, len(errs)):] {
		d.warn(e)
	}
	if len(errs) > 0 {
		return errs[0]
	}
	return nil
}

func (d *dom) lockKeychain(kc Keychain) error {
	st, err := kc.Status()
	if err != nil {
		return err
	}
	if st == kv.Missing {
		d.say("keychain file does not exist: nothing to lock")
		return nil
	}
	if err := kc.Lock(); err != nil {
		return err
	}
	d.say("keychain file locked")
	return nil
}

func (d *dom) lockAgent(ctx context.Context) error {
	if !dirExists(d.paths.GhtknDir) {
		d.say("ghtkn agent not running: nothing to lock")
		return nil
	}
	r := d.ghtkn()
	st, err := r.AgentStatus(ctx)
	if err != nil {
		return err
	}
	if st == ghtkn.Stopped {
		d.say("ghtkn agent not running: nothing to lock")
		return nil
	}
	if err := r.AgentLock(ctx); err != nil {
		return err
	}
	d.say("ghtkn agent locked")
	return nil
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
