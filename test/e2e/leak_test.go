//go:build darwin && testhooks

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// Other is a second domain (set up, sharing the test keychain store): a
// binding of Domain addressed through it is refused.
const Other = "alt"

// allowAll is the leak test's allow list: the public repository is allowed,
// so only the public check (SPEC 7.2) can refuse it.
const allowAll = "{ example-org/alpha: pr, example-org/beta: pr, example-org/gamma: push, example-org/public-x: pr }"

// ghtkn 0.4.3 failure texts (docs/ghtkn-0.4.3-messages.md).
const (
	ghtknLocked   = "Error: the ghtkn agent is locked. Unlocking it requires a passphrase\n"
	ghtknNoAuth   = "Error: no valid GitHub App user access token is available, and none could be obtained without asking you\n"
	ghtknIncident = "WARNING: ghtkn agent: a still-valid refresh token failed to refresh for GitHub App " + appName + ". This can happen if the refresh token was leaked and used from elsewhere, or the app's authorization was revoked. If you did not expect this, treat it as a possible security incident: revoke this app's tokens, or suspend or uninstall the GitHub App.\n"
)

// ghtknNotRunning is ghtkn 0.4.3's get against a stopped agent.
const ghtknNotRunning = "Error: the ghtkn agent is not running; run 'ghtkn agent start'\n"

// issuerChanges change one part of the configured issuer identity (SPEC 6.4:
// App, installation, account): a binding registered before must be refused.
var issuerChanges = []struct{ name, from, to string }{
	{"client ID", "client_id: " + clientID, "client_id: Iv23liE2EOTHER"},
	{"installation", fmt.Sprintf("installation_id: %d", instID), "installation_id: 22222222"},
	{"account", fmt.Sprintf("id: %d", accountID), fmt.Sprintf("id: %d", accountID+1)},
}

// jobsOnly is the leak test's configuration with the jobs role only: the
// user kind is not available on this host.
func jobsOnly() string {
	return strings.Replace(ConfigYAML(Domain, userID, allowAll), "roles: [interactive]", "roles: [jobs]", 1) +
		"    jobs:\n      app_id: 123456\n      private_key_ref: op://vault/jobs-app/private-key\n      installation_id: 22222222\n      allow: { example-org/alpha: pr }\n"
}

// noisy makes every response of a ghtkn script start with a stderr line
// and, except a successful `get` (whose stdout is exactly the parent token),
// a stdout line holding every canary.
func noisy(m map[string][]Resp) map[string][]Resp {
	for k, rs := range m {
		for i := range rs {
			pre := []Step{Err(canaryText() + "\n")}
			if k != "get" || rs[i].Exit != 0 {
				pre = append(pre, Out(canaryText()+"\n"))
			}
			rs[i].Steps = append(pre, rs[i].Steps...)
		}
		m[k] = rs
	}
	return m
}

// leakEnv is an Env in which every fake echoes every canary: GitHub in
// headers, bodies and message, op on stderr, sbx on stderr and in extra
// JSON fields, ghtkn on stderr and stdout.
func leakEnv(t *testing.T) *Env {
	e := New(t)
	e.W.Do(func(w *World) { w.Noise = true })
	e.SetOp(map[string]OpResp{
		secretRef: {Stdout: testkit.CanaryClientSecret, Stderr: canaryText()},
		kcPassRef: {Stdout: testkit.CanaryKeychainPassword, Stderr: canaryText()},
	})
	e.UpdateSbx(func(s *SbxState) {
		s.Noise = canaryText() + "\n"
		s.Sandboxes = append(s.Sandboxes, Sandbox{Name: "sbx-test-3", ID: "8b3c9d0e-1f2a-4bc2-a3e4-a5b6c7d8e9f0", Status: "running", WorkDir: "/home/agent/workspace", EffWorkDir: "/home/agent/workspace"})
	})
	return e
}

// fails runs args and requires exit code wantCode, an empty stdout and, for
// a failure, exactly one line on stderr (SPEC 8.2 for token; every command
// reports one line).
func fails(t *testing.T, e *Env, name string, wantCode int, args ...string) (stderr []byte) {
	t.Helper()
	out, errb, code := e.Run(args...)
	if code != wantCode {
		t.Errorf("%s: exit %d, want %d (stderr %q)", name, code, wantCode, Redact(errb))
	}
	if len(out) != 0 {
		t.Errorf("%s: stdout not empty (%d bytes)", name, len(out))
	}
	if wantCode != 0 && (strings.Count(string(errb), "\n") != 1 || !strings.HasSuffix(string(errb), "\n")) {
		t.Errorf("%s: stderr is not one line: %q", name, Redact(errb))
	}
	return errb
}

// local runs f and requires that no fake was called and the fake GitHub
// received no request meanwhile: the path ends in the tool's own checks, so
// no subprocess (real or fake) and no connection took part in its outcome.
func local(t *testing.T, e *Env, name string, f func()) {
	t.Helper()
	count := func() int {
		n := len(e.GH.Requests())
		for _, bin := range []string{e.Sbx, e.Ghtkn, e.Op} {
			n += len(testkit.Calls(t, bin))
		}
		return n
	}
	before := count()
	f()
	if count() != before {
		t.Errorf("%s: a fake or the fake GitHub was called (the path must end in the tool's own checks)", name)
	}
}

// records maps each binding record file to its state.
func records(t *testing.T, e *Env) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(e.Paths.Bindings)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, d := range ents {
		if !strings.HasSuffix(d.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.Paths.Bindings, d.Name()))
		var r struct {
			State string `json:"state"`
		}
		if err != nil || json.Unmarshal(b, &r) != nil {
			t.Fatalf("binding record %s: %v", d.Name(), err)
		}
		out[d.Name()] = r.State
	}
	return out
}

// newRecord runs f and requires that it created exactly one binding record,
// in state want.
func newRecord(t *testing.T, e *Env, name, want string, f func()) {
	t.Helper()
	before := records(t, e)
	f()
	var added []string
	for n, st := range records(t, e) {
		if _, ok := before[n]; !ok {
			added = append(added, st)
		}
	}
	if len(added) != 1 || added[0] != want {
		t.Errorf("%s: new binding records in states %v, want one %s", name, added, want)
	}
}

// lockStoreAt makes the fake GitHub lock the keychain store (its lock
// marker) just before it answers the nth revocation; the returned function
// removes the marker if this test created it.
func lockStoreAt(t *testing.T, e *Env, n int) (unlock func()) {
	t.Helper()
	marker := filepath.Join(e.KV, kv.LockedMarker)
	var created bool
	e.W.Do(func(w *World) {
		w.OnRevoke = func(i int) {
			if i != n {
				return
			}
			if f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
				f.Close()
				created = true
			}
		}
	})
	return func() {
		e.W.Do(func(w *World) { w.OnRevoke = nil })
		if !created {
			t.Errorf("the fake GitHub did not lock the keychain store at revocation %d", n)
			return
		}
		if err := os.Remove(marker); err != nil {
			t.Errorf("removing the lock marker this test created: %v", err)
		}
	}
}

// reaches runs f and requires that the fake GitHub received a request
// meanwhile (a fault path that ends in 7 must not pass by a request that
// went nowhere).
func reaches(t *testing.T, e *Env, name string, f func()) {
	t.Helper()
	before := len(e.GH.Requests())
	f()
	if len(e.GH.Requests()) == before {
		t.Errorf("%s: the fake GitHub received no request", name)
	}
}

// deleted reports whether the fake GitHub received a revocation (DELETE of a
// child) since request number before.
func deleted(e *Env, before int) bool {
	for _, r := range e.GH.Requests()[before:] {
		if r.Method == "DELETE" && r.Path == "/applications/"+clientID+"/token" {
			return true
		}
	}
	return false
}

// relock locks the keychain file and the agent with `lock`.
func relock(t *testing.T, e *Env) {
	t.Helper()
	e.SetGhtkn(noisy(map[string][]Resp{"agent status": Status(StUnlocked), "agent lock": {{Steps: []Step{Err(Inf("ghtkn agent locked"))}}}}))
	out, errb, code := e.Run("lock", "--domain", Domain)
	want(t, "lock", code, 0, out, errb)
}

// reunlock unlocks both again (the keychain password read through op).
func reunlock(t *testing.T, e *Env) {
	t.Helper()
	e.SetGhtkn(noisy(unlockScript()))
	out, errb, _, code := e.RunTerm([]Answer{{promptLine, passphrase}}, "unlock", "--domain", Domain)
	want(t, "unlock", code, 0, out, errb)
	if !strings.Contains(string(out), "keychain file unlocked") {
		t.Errorf("unlock did not unlock the keychain file: %q", Redact(out))
	}
}

// TestLeakCanariesEverywhere runs the main path and the failing paths of
// token, register and close through the CLI with every fake echoing every
// canary. Each failing
// row proves where its outcome came from: viaFake (a fake received the
// call), reaches (the fake GitHub received a request) or local (no fake and
// no request: the tool's own checks decided), so a killed real binary or a
// connection that went nowhere cannot pass as the expected failure.
//
// Not run end to end; covered by the unit tests named. Reachable in
// principle but not built: the emission-floor paths. A fresh child that
// passes verification but has under 30 minutes left at emission (the
// re-mint), a second one under the floor (exit 6) and a cached child under
// the floor skipped. The CLI has a pause (hooks file pause_dir, point
// "token:before-write", right before the floor check), so the window exists;
// what is missing is per-mint timing in the fake GitHub: World.MintTTL is one
// lifetime for every mint, but the re-mint needs a short first child and a
// long second one, and exit 6 needs two short ones with the pause re-armed
// for the second emission; either way the short lifetime must be just over
// the floor and the test must wait it out in real time (the CLI's clock is
// not controllable). Today a short lifetime is refused by verification
// already (row "child under the floor"). Unit test: TestTokenFloorAtEmission
// (internal/tokenflow).
//
// Omitted only for runtime: ghtkn timeouts (get 7, agent commands 4,
// TestTimeouts in internal/ghtkn; 15-30 s each) and a GitHub request timeout
// (15 s, exit 7; TestClassify/timeout and TestHTTPClient in internal/github).
//
// Unreachable here: the helper-path grammar refusal (a home outside
// [A-Za-z0-9._/-], e.g. non-ASCII, exit 2 before anything is written):
// TestRegisterHelperPathGrammar (internal/lifecycle); the temporary home is
// fixed under $SGT_E2E_ROOT, so its path is always inside the grammar.
//
// Unreachable here (they need access lists or a lock race the `file:` store
// does not have):
//   - a keychain item refusal whose cause cannot be determined (S-1, exit 9
//     and its message, also under close's aggregate order, SPEC 6.4 close step 5): the
//     `file:` store has no access lists. TestKeychainItemsReadableByAnotherBinary,
//     TestKeychainRefusalStatuses, TestKeychainUnlockBeforeRecheck
//     (internal/keychain, make keychain-test); TestCloseKeepsRefusedUnknownMessage,
//     TestCloseRefusedUnknownUnderAggregate (internal/lifecycle);
//     TestLedgerKeepsRefusedUnknownMessage (internal/ledger).
//   - the keychain file locking between the status check and an item access
//     (S-7, never a dialog): TestKeychainNoPromptOnLockRace (make keychain-test).
func TestLeakCanariesEverywhere(t *testing.T) {
	e := leakEnv(t)
	e.WriteConfig(ConfigYAML(Domain, userID, allowAll))
	e.WriteConfigFor(Other, ConfigYAML(Other, userID, "{ example-org/alpha: pr }"))
	out, errb, code := e.Run("setup", "--domain", Other)
	want(t, "setup "+Other, code, 0, out, errb)

	// The slice.
	prepare(t, e, func(m map[string][]Resp) { noisy(m) })
	e.SetGhtkn(noisy(map[string][]Resp{"get": Parent(testkit.CanaryParent)}))
	slice(t, e, "sbx-test-1")

	// A binding for the token and close paths.
	out, errb, code = e.Run("register", "--domain", Domain, "--sandbox", "sbx-test-2", "--repo", "example-org/alpha", "--repo", "example-org/beta", "--kind", "user", "--profile", "pr")
	want(t, "register sbx-test-2", code, 0, out, errb)
	if !uuidLine.Match(out) {
		t.Fatalf("register sbx-test-2: stdout is not a binding ID (%d bytes)", len(out))
	}
	b := strings.TrimSuffix(string(out), "\n")
	tok := []string{"token", "--domain", Domain, "--binding", b}

	// parent gives each token path its own parent token, so no cached child
	// (whose parent digest differs) is reused.
	n := 1
	parent := func(extra ...Resp) {
		n++
		e.SetGhtkn(noisy(map[string][]Resp{"get": append(Parent(testkit.CanaryParentN(n)), extra...)}))
	}
	world := func(f func(w *World)) { e.W.Heal(); e.W.Do(f) }
	getFails := func(stderr string) {
		e.SetGhtkn(noisy(map[string][]Resp{"get": {{Steps: []Step{Err(stderr)}, Exit: 1}}}))
	}

	// The token routine.
	t.Run("token", func(t *testing.T) {
		fails(t, e, "unknown binding", 3, "token", "--domain", Domain, "--binding", "1c5d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4")
		fails(t, e, "another domain's binding", 3, "token", "--domain", Other, "--binding", b)
		errb, scr, code := e.RunStdoutTerm(tok...)
		if code != 2 || len(scr) != 0 || strings.Count(string(errb), "\n") != 1 {
			t.Errorf("terminal stdout: exit %d, %d bytes on the terminal, stderr %q", code, len(scr), Redact(errb))
		}
		relock(t, e)
		fails(t, e, "keychain locked", 4, tok...)
		reunlock(t, e)
		getFails(ghtknLocked)
		viaFake(t, e, e.Ghtkn, "get", "ghtkn agent locked", func() { fails(t, e, "ghtkn agent locked", 4, tok...) })
		getFails(ghtknNoAuth)
		viaFake(t, e, e.Ghtkn, "get", "ghtkn run auth", func() { fails(t, e, "ghtkn run auth", 5, tok...) })
		getFails(ghtknIncident + ghtknNoAuth)
		viaFake(t, e, e.Ghtkn, "get", "ghtkn incident", func() { fails(t, e, "ghtkn incident", 7, tok...) })
		getFails(ghtknNotRunning)
		viaFake(t, e, e.Ghtkn, "get", "ghtkn agent not running", func() { fails(t, e, "ghtkn agent not running", 4, tok...) })
		e.WriteConfig(ConfigYAML(Domain, userID, strings.Replace(allowAll, "alpha: pr", "alpha: push", 1)))
		parent()
		fails(t, e, "policy now push", 3, tok...)
		e.WriteConfig(ConfigYAML(Domain, userID, allowAll))
		parent()
		world(func(w *World) { w.UserID = 1 })
		fails(t, e, "another user", 3, tok...)
		e.W.Do(func(w *World) { w.UserID = userID })
		for _, c := range issuerChanges {
			e.WriteConfig(strings.Replace(ConfigYAML(Domain, userID, allowAll), c.from, c.to, 1))
			local(t, e, "issuer changed: "+c.name, func() { fails(t, e, "issuer changed: "+c.name, 3, tok...) })
		}
		e.WriteConfig(ConfigYAML(Domain, userID, allowAll))
		for _, c := range []struct {
			name string
			code int
			f    func(w *World)
		}{
			{"parent rejected", 5, func(w *World) { w.UserStatus = 401 }},
			{"user check 5xx", 7, func(w *World) { w.UserStatus = 502 }},
			{"client secret rejected", 5, func(w *World) { w.MintStatus = 401 }},
			{"not in the installation", 3, func(w *World) {
				w.MintStatus, w.MintMessage = 403, "Repository not accessible to the parent installation"
			}},
			{"mint 5xx", 7, func(w *World) { w.MintStatus = 503 }},
			{"mint rate limit", 7, func(w *World) { w.MintStatus = 429 }},
			{"malformed mint", 6, func(w *World) { w.MintBadExpiry = true }},
			{"verification mismatch", 6, func(w *World) { w.ExtraChildRepo = 3 }},
			{"verification inconclusive", 7, func(w *World) { w.ChildListStatus = 502 }},
		} {
			parent()
			world(c.f)
			reaches(t, e, c.name, func() { fails(t, e, c.name, c.code, tok...) })
		}
		e.W.Heal()
		// A child with under 30 minutes left fails verification (SPEC 7.3).
		parent()
		world(func(w *World) { w.MintTTL = 20 * time.Minute })
		mints := e.W.Minted()
		reaches(t, e, "child under the floor", func() { fails(t, e, "child under the floor", 6, tok...) })
		if got := e.W.Minted() - mints; got != 1 {
			t.Errorf("child under the floor: %d mints, want 1", got)
		}
		// A rejected child whose revocation fails: still 6, the deletion
		// attempted (the entry stays for close).
		parent()
		world(func(w *World) { w.ExtraChildRepo, w.RevokeStatus = 3, 502 })
		before := len(e.GH.Requests())
		fails(t, e, "rejected, revocation 5xx", 6, tok...)
		if !deleted(e, before) {
			t.Error("rejected, revocation 5xx: no revocation attempted")
		}
		// A rejected child while the keychain file locks during its
		// revocation: the rejection cannot be recorded, 4 (S-7).
		parent()
		world(func(w *World) { w.ExtraChildRepo = 3 })
		unlock := lockStoreAt(t, e, 1)
		reaches(t, e, "rejected, keychain locked during the revocation", func() {
			fails(t, e, "rejected, keychain locked during the revocation", 4, tok...)
		})
		unlock()
		e.W.Heal()
		// A ledger write fails (the store's ledger directory read-only):
		// the minted child cannot be recorded, exit 9.
		parent()
		ro := ledgerDirs(t, e)
		for _, d := range ro {
			os.Chmod(d, 0o500)
		}
		reaches(t, e, "ledger write fails", func() { fails(t, e, "ledger write fails", 9, tok...) })
		for _, d := range ro {
			os.Chmod(d, 0o700)
		}
	})

	// Register (on sbx-test-3; sbx-test-2 is held by b).
	t.Run("register", func(t *testing.T) {
		reg := func(sandbox string, repos ...string) []string {
			args := []string{"register", "--domain", Domain, "--sandbox", sandbox}
			for _, r := range repos {
				args = append(args, "--repo", r)
			}
			return append(args, "--kind", "user", "--profile", "pr")
		}
		ok := reg("sbx-test-3", "example-org/alpha", "example-org/beta")
		sbxFault := func(f ...Fail) { e.UpdateSbx(func(s *SbxState) { s.Fail = f }) }
		parent()
		for _, c := range []struct {
			name string
			args []string
		}{
			{"no sandbox", []string{"register", "--domain", Domain, "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr"}},
			{"no repository", []string{"register", "--domain", Domain, "--sandbox", "sbx-test-3", "--kind", "user", "--profile", "pr"}},
			{"bad repository", []string{"register", "--domain", Domain, "--sandbox", "sbx-test-3", "--repo", "not a repo", "--kind", "user", "--profile", "pr"}},
			{"bad kind", []string{"register", "--domain", Domain, "--sandbox", "sbx-test-3", "--repo", "example-org/alpha", "--kind", "jobs", "--profile", "pr"}},
			{"bad profile", []string{"register", "--domain", Domain, "--sandbox", "sbx-test-3", "--repo", "example-org/alpha", "--kind", "user", "--profile", "none"}},
			{"bad sandbox name", reg("Bad_Name", "example-org/alpha")},
			{"unknown domain", []string{"register", "--domain", "nodom", "--sandbox", "sbx-test-3", "--repo", "example-org/alpha", "--kind", "user", "--profile", "pr"}},
		} {
			fails(t, e, c.name, 2, c.args...)
		}
		fails(t, e, "another account's repository", 3, reg("sbx-test-3", "other/repo")...)
		fails(t, e, "sandbox absent", 3, reg("sbx-test-9", "example-org/alpha")...)
		fails(t, e, "name held", 3, reg("sbx-test-2", "example-org/alpha")...)
		fails(t, e, "policy refusal", 3, reg("sbx-test-3", "example-org/alpha", "example-org/gamma")...)
		fails(t, e, "public member", 3, reg("sbx-test-3", "example-org/public-x")...)
		e.WriteConfig(jobsOnly())
		local(t, e, "role without interactive", func() { fails(t, e, "role without interactive", 2, ok...) })
		e.WriteConfig(ConfigYAML(Domain, userID, allowAll))
		if err := os.Chmod(e.Paths.Config, 0o620); err != nil {
			t.Fatal(err)
		}
		local(t, e, "configuration group-writable (S-6)", func() { fails(t, e, "configuration group-writable (S-6)", 2, ok...) })
		if err := os.Chmod(e.Paths.Config, 0o600); err != nil {
			t.Fatal(err)
		}
		sbxFault(Fail{Key: "ls", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "ls", "sbx ls fails", func() { fails(t, e, "sbx ls fails", 9, ok...) })
		sbxFault(Fail{Key: "secret ls", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "secret ls", "sbx secret ls fails", func() { fails(t, e, "sbx secret ls fails", 9, ok...) })
		sbxFault(Fail{Key: "inspect", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "inspect", "sbx inspect fails", func() { fails(t, e, "sbx inspect fails", 9, ok...) })
		sbxFault()
		e.UpdateSbx(func(s *SbxState) { s.Stdout = map[string]string{"inspect": "not json " + canaryText()} })
		viaFake(t, e, e.Sbx, "inspect", "sbx inspect unparsable", func() { fails(t, e, "sbx inspect unparsable", 9, ok...) })
		e.UpdateSbx(func(s *SbxState) { s.Stdout = nil })
		sbxFault()
		e.UpdateSbx(func(s *SbxState) { s.Global = []Secret{{Name: "github", Type: "service"}} })
		fails(t, e, "global secret", 8, ok...)
		e.UpdateSbx(func(s *SbxState) {
			s.Global = []Secret{}
			for i := range s.Sandboxes {
				if s.Sandboxes[i].Name == "other-box" {
					s.Sandboxes[i].Host = []string{e.Home}
				}
			}
		})
		fails(t, e, "a sandbox mounts the home", 2, ok...)
		e.UpdateSbx(func(s *SbxState) {
			for i := range s.Sandboxes {
				if s.Sandboxes[i].Name == "other-box" {
					s.Sandboxes[i].Host = nil
				}
			}
		})
		getFails(ghtknLocked)
		viaFake(t, e, e.Ghtkn, "get", "ghtkn agent locked", func() { fails(t, e, "ghtkn agent locked", 4, ok...) })
		getFails(ghtknNoAuth)
		viaFake(t, e, e.Ghtkn, "get", "ghtkn run auth", func() { fails(t, e, "ghtkn run auth", 5, ok...) })
		// A pin row answers the public check (the first parent GET of the
		// member) as usual and the pin request (the second) with its fault;
		// world() heals first, which resets the counters.
		pinFault := func(st int) func(w *World) {
			return func(w *World) { w.RepoSeq["example-org/beta"] = []int{0, st} }
		}
		for _, c := range []struct {
			name string
			code int
			msg  string // a distinctive part of the message: the intended check failed
			f    func(w *World)
		}{
			{"public check 5xx", 7, "unavailable or rate-limited (GET /repos/example-org/alpha)", func(w *World) { w.RepoStatus["example-org/alpha"] = 502 }},
			{"public check parent rejected", 5, "rejected by GitHub (GET /repos/example-org/alpha)", func(w *World) { w.RepoStatus["example-org/alpha"] = 401 }},
			{"pin refused (404)", 3, "cannot be pinned: GitHub answered status 404", pinFault(404)},
			{"pin refused (403)", 3, "cannot be pinned: GitHub answered status 403", pinFault(403)},
			{"pin: renamed repository", 3, "GitHub resolves it to another name", func(w *World) {
				w.Renamed = map[string]string{"example-org/beta": "example-org/beta-renamed"}
			}},
			{"pin: parent rejected (401)", 5, "rejected by GitHub (GET /repos/example-org/beta)", pinFault(401)},
			{"pin: GitHub unavailable (5xx)", 7, "unavailable or rate-limited while pinning example-org/beta", pinFault(502)},
			{"first token verification mismatch", 6, "", func(w *World) { w.ExtraChildRepo = 3 }},
		} {
			parent()
			world(c.f)
			run := func() {
				reaches(t, e, c.name, func() {
					errb := fails(t, e, c.name, c.code, ok...)
					if c.msg != "" && !strings.Contains(string(errb), c.msg) {
						t.Errorf("%s: message lacks %q: %q", c.name, c.msg, Redact(errb))
					}
				})
			}
			if strings.HasPrefix(c.name, "pin") {
				// Reserved, then rolled back: the record ends closed.
				newRecord(t, e, c.name, "closed", run)
			} else {
				run()
			}
		}
		e.W.Heal()
		parent()
		sbxFault(Fail{Key: "secret set", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "secret set", "secret set fails, the rerun succeeds", func() { fails(t, e, "secret set fails, the rerun succeeds", 9, ok...) })
		// The rerun in-process fails with 4: ghtkn's third get (after the
		// public check and the first token) finds the agent locked.
		n++
		e.SetGhtkn(noisy(map[string][]Resp{"get": {
			{Steps: []Step{Out(testkit.CanaryParentN(n) + "\n")}},
			{Steps: []Step{Out(testkit.CanaryParentN(n) + "\n")}},
			{Steps: []Step{Err(ghtknLocked)}, Exit: 1},
		}}))
		viaFake(t, e, e.Sbx, "secret set", "secret set fails, the rerun fails with 4", func() {
			fails(t, e, "secret set fails, the rerun fails with 4", 4, ok...)
		})
		sbxFault()
		parent() // the script above ends with a locked agent

		// The binding of sbx-test-2 again: idempotent while the issuer is
		// unchanged, refused (3) once the configured issuer differs.
		again := reg("sbx-test-2", "example-org/alpha", "example-org/beta")
		out, errb, code := e.Run(again...)
		if code != 0 || string(out) != b+"\n" {
			t.Errorf("register again: exit %d, stdout %q, stderr %q", code, Redact(out), Redact(errb))
		}
		for _, c := range issuerChanges {
			e.WriteConfig(strings.Replace(ConfigYAML(Domain, userID, allowAll), c.from, c.to, 1))
			reaches(t, e, "register again, issuer changed: "+c.name, func() { fails(t, e, "register again, issuer changed: "+c.name, 3, again...) })
		}
		e.WriteConfig(ConfigYAML(Domain, userID, allowAll))

		// An incomplete rollback: the first child is rejected and cannot be
		// revoked, the binding stays closing (the failure's code, 6; the
		// message reports the rollback), and close finishes it later.
		world(func(w *World) { w.ExtraChildRepo, w.RevokeStatus = 3, 502 })
		newRecord(t, e, "incomplete rollback", "closing", func() {
			reaches(t, e, "incomplete rollback", func() {
				if msg := fails(t, e, "incomplete rollback", 6, ok...); !strings.Contains(string(msg), "register rollback incomplete") {
					t.Errorf("incomplete rollback: stderr %q does not report it", Redact(msg))
				}
			})
		})
		e.W.Heal()
		out, _, code = e.Run("status", "--sandbox", "sbx-test-3")
		if code != 3 || !strings.HasSuffix(string(out), " closing\n") {
			t.Errorf("sbx-test-3 after the incomplete rollback: exit %d %q", code, Redact(out))
		}
		viaFake(t, e, e.Sbx, "ls", "close after the incomplete rollback", func() {
			fails(t, e, "close after the incomplete rollback", 0, "close", "--domain", Domain, "--sandbox", "sbx-test-3")
		})

		// A register that crashed after pinning, and a retry once the
		// sandbox was recreated (another sbx ID): no resume, the name is
		// held (3); close releases it.
		e.SetFaults("after-commit:pinned")
		newRecord(t, e, "crash after pinning", "registering", func() {
			_, errb, code := e.Run(ok...)
			if code != 137 {
				t.Errorf("crash after pinning: exit %d, want 137 (stderr %q)", code, Redact(errb))
			}
		})
		e.SetFaults()
		e.UpdateSbx(func(s *SbxState) {
			for i := range s.Sandboxes {
				if s.Sandboxes[i].Name == "sbx-test-3" {
					s.Sandboxes[i].ID = "9c4d0e1f-2a3b-4cd3-b4f5-b6c7d8e9f0a1"
				}
			}
		})
		viaFake(t, e, e.Sbx, "ls", "retry with another sbx ID", func() { fails(t, e, "retry with another sbx ID", 3, ok...) })
		viaFake(t, e, e.Sbx, "ls", "close of the crashed registration", func() {
			fails(t, e, "close of the crashed registration", 0, "close", "--domain", Domain, "--sandbox", "sbx-test-3")
		})

		out, errb, code = e.Run("status", "--sandbox", "sbx-test-3")
		if code != 0 || string(out) != "free\n" {
			t.Errorf("sbx-test-3 after the failed registrations: exit %d %q %q", code, Redact(out), Redact(errb))
		}
	})

	// Close of b.
	t.Run("close", func(t *testing.T) {
		sbxFault := func(f ...Fail) { e.UpdateSbx(func(s *SbxState) { s.Fail = f }) }
		cl := []string{"close", "--domain", Domain, "--binding", b, "--stop"}
		fails(t, e, "another domain", 3, "close", "--domain", Other, "--binding", b, "--stop")
		local(t, e, "another domain by sandbox", func() {
			fails(t, e, "another domain by sandbox", 3, "close", "--domain", Other, "--sandbox", "sbx-test-2", "--stop")
		})
		fails(t, e, "running without --stop", 3, "close", "--domain", Domain, "--binding", b)
		parent()
		fails(t, e, "token of a closing binding", 3, tok...)
		sbxFault(Fail{Key: "secret ls", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "secret ls", "sbx secret ls fails", func() { fails(t, e, "sbx secret ls fails", 9, cl...) })
		sbxFault()
		sbxFault(Fail{Key: "ls", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "ls", "sbx ls fails", func() { fails(t, e, "sbx ls fails", 9, cl...) })
		sbxFault()
		e.UpdateSbx(func(s *SbxState) { s.Global = []Secret{{Name: "github", Type: "service"}} })
		fails(t, e, "global secret", 8, cl...)
		e.UpdateSbx(func(s *SbxState) { s.Global = []Secret{} })
		sbxFault(Fail{Key: "secret rm", Exit: 1, Stderr: canaryText()})
		viaFake(t, e, e.Sbx, "secret rm", "secret rm fails", func() { fails(t, e, "secret rm fails", 9, cl...) })
		sbxFault()
		world(func(w *World) { w.RevokeStatus = 502 })
		reaches(t, e, "revocation 5xx", func() { fails(t, e, "revocation 5xx", 7, cl...) })
		world(func(w *World) { w.RevokeStatus = 401 })
		reaches(t, e, "revocation Basic auth refused", func() { fails(t, e, "revocation Basic auth refused", 5, cl...) })
		// An ambiguous deletion (404) while the child still authenticates:
		// the entry stays, exit 9.
		world(func(w *World) { w.RevokeStatus = 404 })
		before := len(e.GH.Requests())
		fails(t, e, "ambiguous deletion, child still valid", 9, cl...)
		probed, deleted := false, false
		for _, r := range e.GH.Requests()[before:] {
			if r.Method == "DELETE" && r.Path == "/applications/"+clientID+"/token" {
				deleted = true
			}
			if deleted && r.Method == "GET" && r.Path == "/user" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ghu_CANARYCHILDTOKEN") {
				probed = true
			}
		}
		if !probed {
			t.Error("ambiguous deletion: close did not probe the child with GET /user")
		}
		// Mixed outcomes over the binding's entries (SPEC 6.4 close step 5:
		// 4 over 5 over 7 over 9); the first two entries fail, the rest are
		// revoked.
		for _, c := range []struct {
			name string
			seq  []int
			lock bool // the keychain store locks at the second revocation
			code int
		}{
			{"5 over 7", []int{502, 401}, false, 5},
			{"7 over 9", []int{404, 502}, false, 7},
			{"5 over 9", []int{401, 404}, false, 5},
			{"4 over 5", []int{401}, true, 4},
		} {
			world(func(w *World) { w.RevokeSeq = c.seq })
			var unlock func()
			if c.lock {
				unlock = lockStoreAt(t, e, 2)
			}
			reaches(t, e, c.name, func() { fails(t, e, c.name, c.code, cl...) })
			if unlock != nil {
				unlock()
			}
		}
		e.W.Heal()
		relock(t, e)
		fails(t, e, "keychain locked", 4, cl...)
		reunlock(t, e)
		fails(t, e, "close completes", 0, cl...)
		out, errb, code := e.Run("status", "--sandbox", "sbx-test-2")
		if code != 0 || string(out) != "free\n" {
			t.Errorf("sbx-test-2 after close: exit %d %q %q", code, Redact(out), Redact(errb))
		}
		fails(t, e, "close again (closed)", 0, cl...)
		parent()
		fails(t, e, "token of a closed binding", 3, tok...)
		fails(t, e, "close of an unknown binding", 3, "close", "--domain", Domain, "--binding", "2d6e3f40-5162-4c7d-8e9f-a0b1c2d3e4f5")
		fails(t, e, "close of a sandbox name no binding held", 3, "close", "--domain", Domain, "--sandbox", "sbx-test-9")
		fails(t, e, "close with both selectors", 2, "close", "--domain", Domain, "--binding", b, "--sandbox", "sbx-test-2")
	})

	// New's cleanup runs AssertNoLeak and AssertDecoyUntouched.
}

// viaFake runs f and requires that the fake bin received a call with key
// meanwhile: an expected failure must come from the fake, not from a real
// binary the profile killed (the tool would report that as a failure too).
func viaFake(t *testing.T, e *Env, bin, key, name string, f func()) {
	t.Helper()
	before := e.CallCount(bin, key)
	f()
	if e.CallCount(bin, key) == before {
		t.Errorf("%s: %s received no %q call", name, filepath.Base(bin), key)
	}
}

// ledgerDirs are the keychain store's directories of the ledger service.
func ledgerDirs(t *testing.T, e *Env) []string {
	t.Helper()
	ents, err := os.ReadDir(e.KV)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range ents {
		if d.IsDir() && strings.Contains(d.Name(), "ledger") {
			out = append(out, filepath.Join(e.KV, d.Name()))
		}
	}
	if len(out) == 0 {
		t.Fatal("no ledger directory in the keychain store")
	}
	t.Cleanup(func() {
		for _, d := range out {
			os.Chmod(d, 0o700)
		}
	})
	return out
}
