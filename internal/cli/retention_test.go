package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// Retention under concurrent setup, register
// and configuration edits (SPEC 9.2: the current client ID's secret is
// always kept; a retired one while referenced; a failed first setup
// writes nothing).

const (
	newClientID = "Iv23liNEWCLIENT"
	newRef      = "op://vault/item-new/credential"
	newSecret   = "new-secret-0123456789abcdef0123456789abcd"
)

// configWith is configYAML for clientID whose secret is read from ref.
func configWith(o fxOpts, ref string) string {
	return strings.Replace(configYAML(o), "client_secret_ref: "+secretRef, "client_secret_ref: "+ref, 1)
}

// plainKC points the commands at a keychain without recKC's event slice, so
// commands can run concurrently without a data race in the test fixture.
func (f *fx) plainKC() {
	k := kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
}

// waitCall waits until the fake's call log contains s.
func waitCall(t *testing.T, bin, s string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !bytes.Contains(testkit.CallsRaw(t, bin), []byte(s)) {
		if time.Now().After(deadline) {
			t.Fatalf("%s was not called with %q", filepath.Base(bin), s)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type result struct {
	code      int
	out, errs string
}

func (f *fx) runAsync(args ...string) <-chan result {
	ch := make(chan result, 1)
	go func() {
		var r result
		r.code, r.out, r.errs = f.run(args...)
		ch <- r
	}()
	return ch
}

func (f *fx) secretIDs() []string {
	f.t.Helper()
	ids, err := secrets.Store{KV: kv.FileStore{Dir: f.kcDir}}.List()
	if err != nil {
		f.t.Fatal(err)
	}
	return ids
}

// A first setup whose vault read fails leaves no owner root and no state
// directory (and no lock file).
func TestSetupFirstRunVaultFailureLeavesNothing(t *testing.T) {
	f := newFx(t, fxOpts{passwordRef: true})
	f.setOp(map[string]opResp{secretRef: {Exit: 1}, passwordRef: {Stdout: testkit.CanaryKeychainPassword}})
	if code, _, errs := f.run("setup", "--domain", testDomain); code != 9 {
		t.Fatalf("code %d %q", code, errs)
	}
	base := filepath.Dir(f.paths.StateDir)
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Errorf("%s exists after a failed first setup: %v", base, tree(t, base))
	}
}

// Two overlapping setups with a configuration edit between them: the one
// that read the older configuration finds it changed under the lock, exits 9
// and writes nothing; the new client ID's secret stays.
func TestSetupOverlappingRunsKeepNewClientSecret(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.plainKC()
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret, SleepMS: 1500}, newRef: {Stdout: newSecret}})
	a := f.runAsync("setup", "--domain", testDomain)
	waitCall(t, f.op, secretRef)
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	if code, out, errs := f.run("setup", "--domain", testDomain); code != 0 {
		t.Fatalf("setup B: %d %s %s", code, out, errs)
	}
	ra := <-a
	if ra.code != 9 || !strings.Contains(ra.errs, "the configuration changed during setup: run `setup` again") {
		t.Errorf("setup A: code %d out %q err %q", ra.code, ra.out, ra.errs)
	}
	if ids := f.secretIDs(); !slices.Contains(ids, newClientID) {
		t.Errorf("stored secrets %v: the current client ID's secret is gone", ids)
	}
	if f.storedSecretIn(newClientID) != newSecret {
		t.Errorf("the current client ID's secret was overwritten")
	}
	f.assertNoSecretsOutsideStore(ra.out, ra.errs)
}

// A first setup whose configuration changes during its vault read: exit 9,
// and nothing but the owner root and the configuration lock file exists.
func TestSetupConfigChangedWritesOnlyTheLock(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.plainKC()
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret, SleepMS: 1000}, newRef: {Stdout: newSecret}})
	a := f.runAsync("setup", "--domain", testDomain)
	waitCall(t, f.op, secretRef)
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	r := <-a
	if r.code != 9 || !strings.Contains(r.errs, "the configuration changed during setup: run `setup` again") || strings.Count(r.errs, "\n") != 1 {
		t.Fatalf("code %d out %q err %q", r.code, r.out, r.errs)
	}
	base := filepath.Dir(f.paths.StateDir)
	var got []string
	filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err == nil {
			got = append(got, strings.TrimPrefix(p, base))
		}
		return nil
	})
	want := []string{"", "/owner", "/owner/locks", "/owner/locks/.config." + testDomain + ".lock"}
	if !slices.Equal(got, want) {
		t.Errorf("written: %v, want %v", got, want)
	}
	if _, err := os.Stat(f.kcDir); !os.IsNotExist(err) {
		t.Errorf("the keychain file was created")
	}
	f.assertNoSecretsOutsideStore(r.out, r.errs)
}

// A register paused after reading the configuration keeps the client ID it
// read referenced: setup cannot retire that ID's secret before register has
// committed stage reserved.
func TestRegisterPausedKeepsRetiredClientSecret(t *testing.T) {
	f, sbxBin := registerFx(t)
	f.env.SbxBin = sbxBin
	f.plainKC()
	parentOut := testkit.CanaryParent + "\n"
	// Register pauses in check (d), after it has read the configuration,
	// until go exists; go is created only when setup is at the configuration
	// lock and register holds it (deterministic, no sleep).
	gofile := filepath.Join(t.TempDir(), "go")
	f.setGhtkn(map[string][]resp{"get": {{Steps: []step{{WaitFile: gofile}, {Stdout: &parentOut}}}, {Steps: []step{{Stdout: &parentOut}}}}})
	f.setOp(map[string]opResp{newRef: {Stdout: newSecret}})
	reg := f.runAsync("register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/alpha", "--repo", "example-org/beta", "--kind", "user", "--profile", "pr")
	waitCall(t, f.ghtkn, `"get"`)
	atLock := false
	cfgLock := filepath.Join(f.paths.LifecycleLocks, ".config."+testDomain+".lock")
	prev := beforeConfigLock
	t.Cleanup(func() { beforeConfigLock = prev })
	beforeConfigLock = func() {
		atLock = true
		if !lockBusy(cfgLock) {
			t.Error("register does not hold the configuration lock while it is paused")
		}
		if err := os.WriteFile(gofile, nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	// The configuration moves to another client ID; setup retires the old one.
	f.writeConfig(strings.Replace(strings.Replace(tokenConfig(), testClientID, newClientID, 1), "client_secret_ref: "+secretRef, "client_secret_ref: "+newRef, 1))
	code, out, errs := f.run("setup", "--domain", testDomain)
	if !atLock {
		t.Error("setup did not reach the configuration lock")
		os.WriteFile(gofile, nil, 0o600)
	}
	r := <-reg
	if code != 0 {
		t.Fatalf("setup: %d %s %s", code, out, errs)
	}
	if ids := f.secretIDs(); !slices.Contains(ids, testClientID) {
		t.Errorf("stored secrets %v: the retired client ID's secret was removed although register was about to reference it (register: %d %q)", ids, r.code, r.errs)
	}
	if r.code != 0 {
		t.Errorf("register: %d %q %q", r.code, r.out, r.errs)
	}
}

// hookKC calls onDelete right before a client secret is deleted.
type hookKC struct {
	kv.FileKeychain
	onDelete func(account string)
}

func (k hookKC) Delete(service, account string) error {
	if service == secrets.Service && k.onDelete != nil {
		k.onDelete(account)
	}
	return k.FileKeychain.Delete(service, account)
}

// An edit by hand making a retired client ID current again, made after
// setup's final read of the references before that ID's deletion: when
// setup completes, the ID's secret is present again (imported from the vault
// reference of the configuration it read last).
func TestSetupReimportsSecretMadeCurrentDuringDeletion(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores() // testClientID stored
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, newRef: {Stdout: newSecret}})
	k := hookKC{FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	k.onDelete = func(account string) {
		if account == testClientID {
			f.writeConfig(configYAML(fxOpts{}))
		}
	}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
	code, out, errs := f.run("setup", "--domain", testDomain)
	ids := f.secretIDs()
	if !slices.Contains(ids, testClientID) {
		t.Errorf("stored secrets %v: the client ID made current again has no secret (setup: %d %q %q)", ids, code, out, errs)
	}
	if got := f.storedSecretIn(testClientID); got != testkit.CanaryClientSecret {
		t.Errorf("re-imported secret differs")
	}
	if code != 9 || !strings.Contains(errs, "the configuration changed during setup: run `setup` again") {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

// scanKC calls onLedgerScan after each listing of the ledger.
type scanKC struct {
	kv.FileKeychain
	onLedgerScan func()
}

func (k scanKC) Accounts(service string) ([]string, error) {
	a, err := k.FileKeychain.Accounts(service)
	if service == ledger.Service && k.onLedgerScan != nil {
		k.onLedgerScan()
	}
	return a, err
}

// Retention reads the references again immediately before a deletion: a
// reference that appears after setup's first read keeps the secret.
func TestSetupRetentionRereadsReferencesBeforeDeleting(t *testing.T) {
	const retired = "Iv23liRETIRED"
	f := newFx(t, fxOpts{})
	f.readyStores()
	if err := (secrets.Store{KV: f.kc}).Put(retired, []byte("secret-of-retired")); err != nil {
		t.Fatal(err)
	}
	scans := 0
	k := scanKC{FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	k.onLedgerScan = func() {
		if scans++; scans == 1 {
			// After the first read: a binding referencing the retired ID.
			if err := (record.Store{Dir: f.paths.Bindings}).Create(newBinding(testDomain, retired, 1)); err != nil {
				t.Error(err)
			}
		}
	}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if ids := f.secretIDs(); !slices.Contains(ids, retired) {
		t.Errorf("stored secrets %v: deleted although a binding referenced it before the deletion", ids)
	}
	if scans < 2 {
		t.Errorf("the ledger was read %d times: no read before the deletion", scans)
	}
}

func (f *fx) storedSecretIn(clientID string) string {
	f.t.Helper()
	b, err := secrets.Store{KV: kv.FileStore{Dir: f.kcDir}}.Get(clientID)
	if err != nil {
		return ""
	}
	return string(b)
}

// lockBusy reports whether another open file holds a lock on path.
func lockBusy(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// SPEC 6.4: the directory sync is the commit point; 9.2: a
// binding that is not closed keeps its client ID's secret. A close commits
// closed by a rename and a directory sync after it; retention must not
// delete on a closed it read before that sync. So it reads the records,
// syncs the bindings directory, and only then deletes.
func TestRetentionSyncsTheRecordsItReadBeforeDeleting(t *testing.T) {
	const retired = "Iv23liRETIRED"
	f := newFx(t, fxOpts{})
	f.readyStores()
	if err := (secrets.Store{KV: f.kc}).Put(retired, []byte("secret-of-retired")); err != nil {
		t.Fatal(err)
	}
	rs := record.Store{Dir: f.paths.Bindings}
	r := newBinding(testDomain, retired, 1)
	if err := rs.Create(r); err != nil {
		t.Fatal(err)
	}
	r.Version, r.State, r.ClosingFrom = record.Version, record.Closing, record.Registering
	if err := rs.Commit(r, "closing"); err != nil {
		t.Fatal(err)
	}
	r.State = record.Closed
	if err := rs.Commit(r, "closed"); err != nil {
		t.Fatal(err)
	}
	var events []string
	prevScan, prevSync := scanRecords, syncRecords
	t.Cleanup(func() { scanRecords, syncRecords = prevScan, prevSync })
	scanRecords = func(dir string) ([]record.Record, error) {
		events = append(events, "read")
		return prevScan(dir)
	}
	syncRecords = func(dir string) error {
		if dir == f.paths.Bindings {
			events = append(events, "sync")
		}
		return prevSync(dir)
	}
	k := hookKC{FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	k.onDelete = func(account string) {
		if account == retired {
			events = append(events, "delete")
		}
	}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if ids := f.secretIDs(); slices.Contains(ids, retired) {
		t.Fatalf("stored secrets %v: the retired secret of a closed binding was kept", ids)
	}
	i := slices.Index(events, "delete")
	if i < 2 || events[i-1] != "sync" || events[i-2] != "read" {
		t.Errorf("events %v: the deletion must directly follow a read of the records and then a sync of the bindings directory", events)
	}
}

// The configuration is read once more and a deleted
// client ID that is current again is re-imported even when writing ghtkn's
// configuration fails afterwards.
func TestSetupReimportsWhenTheGhtknConfigurationCannotBeWritten(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores() // testClientID stored
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, newRef: {Stdout: newSecret}})
	k := hookKC{FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	k.onDelete = func(account string) {
		if account != testClientID {
			return
		}
		f.writeConfig(configYAML(fxOpts{}))
		// ghtkn's configuration cannot be replaced: a non-empty directory.
		p := filepath.Join(f.paths.GhtknDir, "ghtkn.yaml")
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil {
			t.Error(err)
		}
	}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
	code, out, errs := f.run("setup", "--domain", testDomain)
	if got := f.storedSecretIn(testClientID); got != testkit.CanaryClientSecret {
		t.Errorf("stored secrets %v: the client ID made current again has no secret (setup: %d %q %q)", f.secretIDs(), code, out, errs)
	}
	// The write's own error, not swallowed by the configuration change.
	if code != 9 || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "cannot rename a temporary file into place") {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

// An edit by hand made while ghtkn's configuration is
// written, making a deleted client ID current again, is still caught: the
// configuration is read once more after that write.
func TestSetupReimportsSecretMadeCurrentDuringGhtknConfigWrite(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores() // testClientID stored
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, newRef: {Stdout: newSecret}})
	f.plainKC()
	prev := writeGhtknConfig
	t.Cleanup(func() { writeGhtknConfig = prev })
	writeGhtknConfig = func(path string, apps []ghtkn.App) error {
		err := prev(path, apps)
		f.writeConfig(configYAML(fxOpts{})) // testClientID current again
		return err
	}
	code, out, errs := f.run("setup", "--domain", testDomain)
	if got := f.storedSecretIn(testClientID); got != testkit.CanaryClientSecret {
		t.Errorf("stored secrets %v: the client ID made current again has no secret (setup: %d %q %q)", f.secretIDs(), code, out, errs)
	}
	if code != 9 || !strings.Contains(errs, "the configuration changed during setup: run `setup` again") {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

// failKC fails the deletion of one client secret.
type failKC struct {
	kv.FileKeychain
	onDelete func(account string) error
}

func (k failKC) Delete(service, account string) error {
	if service == secrets.Service && k.onDelete != nil {
		if err := k.onDelete(account); err != nil {
			return err
		}
	}
	return k.FileKeychain.Delete(service, account)
}

// A deleted client ID made current again is
// re-imported even when a later deletion of the same retention fails.
func TestSetupReimportsWhenALaterDeletionFails(t *testing.T) {
	const retired = "Iv23liRETIRED"
	f := newFx(t, fxOpts{})
	f.readyStores() // testClientID stored
	if err := (secrets.Store{KV: f.kc}).Put(retired, []byte("secret-of-retired")); err != nil {
		t.Fatal(err)
	}
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, newRef: {Stdout: newSecret}})
	var order []string
	k := failKC{FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	k.onDelete = func(account string) error {
		order = append(order, account)
		switch account {
		case testClientID:
			f.writeConfig(configYAML(fxOpts{})) // current again
		case retired:
			if slices.Contains(order, testClientID) {
				return exit.New(exit.Local, "injected deletion failure")
			}
		}
		return nil
	}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
	code, out, errs := f.run("setup", "--domain", testDomain)
	if !slices.Equal(order, []string{testClientID, retired}) {
		t.Fatalf("deletions %v: the test needs %s deleted before %s fails", order, testClientID, retired)
	}
	if got := f.storedSecretIn(testClientID); got != testkit.CanaryClientSecret {
		t.Errorf("stored secrets %v: the client ID made current again has no secret (setup: %d %q %q)", f.secretIDs(), code, out, errs)
	}
	if code != 9 || strings.Count(errs, "\n") != 1 {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

// SPEC 9.1: before the re-import reads a secret, every
// App and reference of the configuration just read is validated, not only
// the re-imported ones.
func TestSetupReimportValidatesTheWholeConfiguration(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores() // testClientID stored
	f.writeConfig(configWith(fxOpts{clientID: newClientID}, newRef))
	f.setOp(map[string]opResp{secretRef: {Stdout: testkit.CanaryClientSecret}, newRef: {Stdout: newSecret}})
	other := `  - login: other
    id: 999
    interactive:
      ghtkn_app: ` + testApp + `
      client_id: Iv23liOTHER
      client_secret_ref: ` + newRef + `
      installation_id: 2222
      user_id: 7654321
      allow: { other/repo: pr }
`
	k := hookKC{FileKeychain: kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}
	k.onDelete = func(account string) {
		if account != testClientID {
			return
		}
		// testClientID current again, next to a second App under the same
		// ghtkn App name (only setup's ghtkn checks refuse that; a client ID
		// . or .. is refused by config.Load itself).
		f.writeConfig(configYAML(fxOpts{}) + other)
		os.Remove(f.op + ".calls.jsonl")
	}
	f.env.Keychain = func(config.Paths) (Keychain, error) { return k, nil }
	code, out, errs := f.run("setup", "--domain", testDomain)
	if c, err := config.Load(f.home, testDomain); err != nil || len(c.Accounts) != 2 {
		t.Fatalf("the edited configuration must load (only setup's checks refuse it): %v", err)
	}
	if code != 2 || strings.Count(errs, "\n") != 1 {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
	if n := len(testkit.Calls(t, f.op)); n != 0 {
		t.Errorf("the vault was read %d times after the edit, before the configuration was found invalid", n)
	}
	f.assertNoSecretsOutsideStore(out, errs)
}

// refusingKC refuses client-secret writes as the keychain does after two
// refusals with two unlocked rechecks.
type refusingKC struct{ kv.FileKeychain }

func (k refusingKC) Put(service, account string, value []byte) error {
	if service == secrets.Service {
		return kv.RefusedUnknown()
	}
	return k.FileKeychain.Put(service, account, value)
}

// SPEC S-1: the command ends with exit 9 and
// exactly the message "item access refused, cause could not be determined".
func TestSetupEndsWithRefusedUnknownMessage(t *testing.T) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.env.Keychain = func(config.Paths) (Keychain, error) {
		return refusingKC{kv.FileKeychain{FileStore: kv.FileStore{Dir: f.kcDir}}}, nil
	}
	code, out, errs := f.run("setup", "--domain", testDomain)
	if code != 9 || errs != "sandbox-gh-token: item access refused, cause could not be determined\n" {
		t.Errorf("code %d out %q err %q", code, out, errs)
	}
}
