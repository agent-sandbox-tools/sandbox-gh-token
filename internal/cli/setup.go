package cli

import (
	"context"
	"path/filepath"
	"reflect"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/opread"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
)

// msgConfigChanged is setup's answer to a configuration edited while it ran.
const msgConfigChanged = "the configuration changed during setup: run `setup` again"

// Seams of setup for the tests: the scan of the binding records, the sync of
// the bindings directory, and the moment right before setup takes the
// configuration lock.
var (
	scanRecords      = func(dir string) ([]record.Record, error) { return record.Store{Dir: dir}.Scan() }
	syncRecords      = fsx.SyncDir
	beforeConfigLock = func() {}
	writeGhtknConfig = ghtkn.WriteConfig
)

// interactiveApp is one interactive App of the configuration.
type interactiveApp struct {
	name, clientID, secretRef string
}

func (d *dom) interactiveApps() ([]interactiveApp, error) { return appsOf(d.cfg) }

func appsOf(cfg *config.Domain) ([]interactiveApp, error) {
	var out []interactiveApp
	names, ids := map[string]bool{}, map[string]bool{}
	for _, a := range cfg.Accounts {
		in := a.Interactive
		if in == nil {
			continue
		}
		if names[in.GhtknApp] || ids[in.ClientID] {
			return nil, exit.New(exit.Usage, "ghtkn App names and client IDs must be unique across the accounts")
		}
		names[in.GhtknApp], ids[in.ClientID] = true, true
		out = append(out, interactiveApp{in.GhtknApp, in.ClientID, in.ClientSecretRef})
	}
	return out, nil
}

func (d *dom) ghtknConfigPath() string { return filepath.Join(d.paths.GhtknDir, "ghtkn.yaml") }

func (d *dom) ghtknApps(apps []interactiveApp) []ghtkn.App {
	var ga []ghtkn.App
	for _, a := range apps {
		ga = append(ga, ghtkn.App{Name: a.name, ClientID: a.clientID})
	}
	return ga
}

// checkGhtknConfig requires ghtkn's generated configuration to match the
// domain configuration: ghtkn selects an App by name from that file, so a
// stale file would act on an App the configuration no longer names.
func (d *dom) checkGhtknConfig() error {
	apps, err := d.interactiveApps()
	if err != nil {
		return err
	}
	have, err := ghtkn.ReadConfig(d.ghtknConfigPath())
	if exit.CodeOf(err) == exit.Local {
		return err // unreadable: local I/O (SPEC 8.3), not a stale file
	}
	if err != nil || len(have) != len(apps) {
		return exit.New(exit.Usage, "the domain's ghtkn configuration is missing or does not match the domain configuration: run `setup`")
	}
	for i, a := range d.ghtknApps(apps) {
		if have[i] != a {
			return exit.New(exit.Usage, "the domain's ghtkn configuration is missing or does not match the domain configuration: run `setup`")
		}
	}
	return nil
}

// checkConfig validates cfg's interactive Apps (apps) and every reference in
// it (the keychain password reference whenever it is set, the interactive
// Apps' secret references, each account's jobs private key reference) before
// any of them is read (SPEC 9.1). setup and reimport both go through it with
// read set: they read the references with op, so secret_source is required.
// unlock checks without read: secret_source stays optional (SPEC 9.1), and
// without it only each reference's form is checked.
func (d *dom) checkConfig(cfg *config.Domain, apps []interactiveApp, read bool) error {
	if len(apps) > 0 {
		if err := ghtkn.ValidateApps(d.ghtknApps(apps)); err != nil {
			return err
		}
	}
	var refs []string
	if cfg.KeychainPasswordRef != "" {
		refs = append(refs, cfg.KeychainPasswordRef)
	}
	for _, a := range apps {
		refs = append(refs, a.secretRef)
	}
	for _, acc := range cfg.Accounts {
		if acc.Jobs != nil {
			refs = append(refs, acc.Jobs.PrivateKeyRef)
		}
	}
	if len(refs) > 0 && cfg.SecretSource == nil {
		if read {
			return exit.New(exit.Usage, "the configuration needs secret_source: its references are read with op")
		}
		for _, ref := range refs {
			if err := opread.CheckRef(ref); err != nil {
				return err
			}
		}
		return nil
	}
	for _, ref := range refs {
		if err := opread.Check(cfg.SecretSource.Account, ref); err != nil {
			return err
		}
	}
	return nil
}

// setup prepares the domain's stores (SPEC 8.1): state directories, the
// keychain file, the interactive Apps' client secrets (S-1 paths: `op read`
// into memory into the keychain, only the 8-hex fingerprint printed), the
// retention of retired client secrets (9.2) and ghtkn's configuration. It is
// re-runnable; a rerun rotates the secrets.
//
// The configuration is validated and every vault value read into memory
// first, writing nothing, so a failing `op` leaves nothing written. Then
// setup takes the domain's configuration lock exclusively (register holds
// it shared from reading the configuration
// until its stage reserved is committed) and re-reads the configuration: if
// it changed, setup exits 9, having written only the owner root and the
// lock file.
func (d *dom) setup(ctx context.Context) error {
	apps, err := d.interactiveApps()
	if err != nil {
		return err
	}
	// The configuration is judged before any credential is read (SPEC 9.1):
	// the Apps, their references and the keychain password reference
	// whenever it is set, read or not.
	if err := d.checkConfig(d.cfg, apps, true); err != nil {
		return err
	}
	kc, err := d.keychain()
	if err != nil {
		return err
	}
	if kc == nil {
		return exit.New(exit.Usage, "setup keeps its secrets in a keychain file and runs on a Mac only")
	}
	st, err := kc.Status()
	if err != nil {
		return err
	}

	// 1. Read from the vault; nothing is written yet.
	needPassword := st != kv.Unlocked && d.cfg.KeychainPasswordRef != ""
	var password []byte
	if needPassword {
		password, err = d.op().Read(ctx, d.cfg.SecretSource.Account, d.cfg.KeychainPasswordRef)
		if err != nil {
			return err
		}
		defer zero(password)
	}
	values := make([][]byte, len(apps))
	for i, a := range apps {
		values[i], err = d.op().Read(ctx, d.cfg.SecretSource.Account, a.secretRef)
		if err != nil {
			return err
		}
		defer zero(values[i])
	}

	// 2. The configuration lock, then the configuration once more: only the
	// owner root and the lock file are written before it is confirmed.
	for _, p := range []string{d.paths.OwnerRoot, d.paths.LifecycleLocks} {
		if err := fsx.EnsureDir(p, 0o700); err != nil {
			return err
		}
	}
	beforeConfigLock()
	cl, err := lock.Config(d.paths.LifecycleLocks, d.name, false)
	if err != nil {
		return err
	}
	defer cl.Release()
	now, err := d.loadConfig()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(now, d.cfg) {
		return exit.New(exit.Local, "%s", msgConfigChanged)
	}

	// 3. State directories. From here on setup has written (and logs).
	d.wrote = true
	for _, p := range []string{d.paths.StateDir, d.paths.GhtknDir, d.paths.StateLocks, d.paths.OwnerRoot, d.paths.Bindings, d.paths.LifecycleLocks} {
		if err := fsx.EnsureDir(p, 0o700); err != nil {
			return err
		}
	}
	d.say("state directories ready")

	// 4. The keychain file.
	switch st {
	case kv.Missing:
		if err := kc.Create(password); err != nil {
			return err
		}
		d.say("keychain file created")
	case kv.Locked:
		if err := kc.Unlock(password); err != nil {
			return err
		}
		d.say("keychain file unlocked")
	}
	if err := kc.Configure(); err != nil {
		return err
	}
	d.say("keychain file configured: no auto-lock, no lock on sleep, not in the search list")

	// 5. Client secrets.
	ss := secrets.Store{KV: kc}
	current := map[string]bool{}
	for i, a := range apps {
		current[a.clientID] = true
		if err := ss.Put(a.clientID, values[i]); err != nil {
			return err
		}
		fp := exit.Fingerprint(string(values[i]))
		d.say("client secret of App %s (client ID %s) stored, fingerprint %s", a.name, a.clientID, fp)
		d.logEntry("setup", nil, fp)
	}

	// 6. Retention (9.2).
	deleted, err := d.retain(kc, ss, current)

	// 7. ghtkn's configuration, after a complete retention.
	if err == nil && len(apps) > 0 {
		if err = writeGhtknConfig(d.ghtknConfigPath(), d.ghtknApps(apps)); err == nil {
			d.say("ghtkn configuration written")
		}
	}

	// 8. The configuration once more, also when step 6 or 7 failed: an edit
	// by hand (which cannot take the lock) may have made a deleted client ID
	// current again. The first failure is setup's answer; a configuration
	// that differs from the one setup worked with is exit 9, as ghtkn's
	// configuration and the stored secrets follow the older one.
	changed, rerr := d.reimport(ctx, ss, deleted)
	if err != nil {
		return err
	}
	if rerr != nil {
		return rerr
	}
	if changed {
		return exit.New(exit.Local, "%s", msgConfigChanged)
	}
	d.say("setup of domain %s is complete", d.name)
	return nil
}

// domainRecords scans the owner root's records of this domain: the owner
// root is shared by all domains, and another domain keeps its own secret in
// its own keychain, so only this domain's bindings count.
//
// The scan syncs the directory before reading; the sync after reading makes
// what was read durable: a close commits closed by a rename and syncs the
// directory afterwards (SPEC 6.4: the sync is the commit point), outside
// every lock retention holds, so a closed seen before that sync could still
// be undone by a crash, and the secret of a binding that is not closed would
// be gone (9.2).
func (d *dom) domainRecords() ([]record.Record, error) {
	all, err := scanRecords(d.paths.Bindings)
	if err != nil {
		return nil, err
	}
	if err := syncRecords(d.paths.Bindings); err != nil {
		return nil, err
	}
	var recs []record.Record
	for _, r := range all {
		if r.Domain == d.name {
			recs = append(recs, r)
		}
	}
	return recs, nil
}

// retain is SPEC 9.2's retention: a retired client ID's secret stays while
// a binding that is not closed or a ledger entry not yet done references
// it; the current ones always stay. The references are read once for the
// report and again under the ledger lock immediately before each deletion.
// It returns the client IDs whose secret it deleted, also those deleted
// before an error.
func (d *dom) retain(kc Keychain, ss secrets.Store, current map[string]bool) ([]string, error) {
	stored, err := ss.List()
	if err != nil {
		return nil, err
	}
	recs, err := d.domainRecords()
	if err != nil {
		return nil, err
	}
	led := ledger.Ledger{KV: kc, LocksDir: d.paths.StateLocks}
	entries, err := led.All()
	if err != nil {
		return nil, err
	}
	ref := secrets.Referenced(recs, entries)
	var deleted []string
	for _, id := range stored {
		if current[id] {
			continue
		}
		removed := false
		if !ref[id] {
			err := led.WithAll(func(entries []ledger.Entry) error {
				recs, err := d.domainRecords()
				if err != nil {
					return err
				}
				if secrets.Referenced(recs, entries)[id] {
					return nil
				}
				if err := ss.Delete(id); err != nil {
					return err
				}
				removed = true
				return nil
			})
			if err != nil {
				return deleted, err
			}
		}
		if !removed {
			d.say("kept: client secret of client ID %s is still referenced by a binding that is not closed or by a token not yet revoked", id)
			continue
		}
		deleted = append(deleted, id)
		d.say("removed: client secret of client ID %s (retired, nothing references it)", id)
	}
	return deleted, nil
}

// reimport reads the configuration once more after the deletions: a deleted
// client ID that is current again (an edit by hand during setup) gets its
// secret imported again from the reference in that configuration, after the
// whole configuration has been validated (SPEC 9.1). It reports whether the
// configuration differs from the one setup worked with.
func (d *dom) reimport(ctx context.Context, ss secrets.Store, deleted []string) (bool, error) {
	final, err := d.loadConfig()
	if err != nil {
		return false, err
	}
	if reflect.DeepEqual(final, d.cfg) {
		return false, nil
	}
	gone := map[string]bool{}
	for _, id := range deleted {
		gone[id] = true
	}
	apps, err := appsOf(final)
	if err != nil {
		return true, err
	}
	if err := d.checkConfig(final, apps, true); err != nil {
		return true, err
	}
	for _, a := range apps {
		if !gone[a.clientID] {
			continue
		}
		v, err := d.op().Read(ctx, final.SecretSource.Account, a.secretRef)
		if err != nil {
			return true, err
		}
		err = ss.Put(a.clientID, v)
		fp := exit.Fingerprint(string(v))
		zero(v)
		if err != nil {
			return true, err
		}
		d.say("restored: client secret of client ID %s (current again after an edit during setup), fingerprint %s", a.clientID, fp)
		d.logEntry("setup", nil, fp)
	}
	return true, nil
}
