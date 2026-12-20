package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// darwin pseudo-terminal ioctls (sys/ttycom.h).
const (
	tiocPtyGrant = 0x20007454
	tiocPtyUnlk  = 0x20007452
	tiocPtyGName = 0x40807453
)

func ioctl(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// openPTY returns a pseudo-terminal pair; the slave is what the commands get
// as their terminal, the master is the test's keyboard and screen.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ioctl(m.Fd(), tiocPtyGrant, nil); err != nil {
		t.Fatal(err)
	}
	if err := ioctl(m.Fd(), tiocPtyUnlk, nil); err != nil {
		t.Fatal(err)
	}
	var name [128]byte
	if err := ioctl(m.Fd(), tiocPtyGName, unsafe.Pointer(&name[0])); err != nil {
		t.Fatal(err)
	}
	n := strings.TrimRight(string(name[:]), "\x00")
	s, err := os.OpenFile(n, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

func echoOn(t *testing.T, tty *os.File) bool {
	t.Helper()
	var tio syscall.Termios
	if err := ioctl(tty.Fd(), syscall.TIOCGETA, unsafe.Pointer(&tio)); err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&syscall.ECHO != 0
}

// screen starts reading the master into a buffer.
func screen(m *os.File) *syncBuf {
	b := &syncBuf{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	return b
}

func waitFor(t *testing.T, get func() string, sub string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(get(), sub) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never saw %q; got %q", sub, get())
}

const (
	passphrase = "typed-agent-passphrase-77aa"
	promptLine = "Enter the agent passphrase: "
)

func unlockScript(statusLines ...string) map[string][]resp {
	return map[string][]resp{
		"agent status": status(statusLines...),
		"agent unlock": {{Steps: []step{
			errw(promptLine), {ReadLine: true},
			errw("\n" + inf("ghtkn agent unlocked", "refresh_token_enabled=true")),
		}}},
	}
}

// preparedForUnlock returns a fixture whose stores are set up, the keychain
// locked, and a terminal attached; the passphrase is typed at the prompt.
func preparedForUnlock(t *testing.T, o fxOpts) (*fx, *syncBuf) {
	f := newFx(t, o)
	f.readyStores()
	if err := f.kc.FileKeychain.Lock(); err != nil {
		t.Fatal(err)
	}
	f.events = nil
	m, s := openPTY(t)
	f.term = s
	scr := screen(m)
	// The passphrase is typed once the prompt is up (echo is off by then).
	go func() {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(scr.String(), promptLine) {
				m.WriteString(passphrase + "\n")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return f, scr
}

func TestUnlockOrder(t *testing.T) {
	t.Run("vault password", func(t *testing.T) {
		f, scr := preparedForUnlock(t, fxOpts{passwordRef: true})
		f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
		code, out, errs := f.run("unlock", "--domain", testDomain)
		if code != 0 {
			t.Fatalf("code %d\nstdout %s\nstderr %s\nterminal %s", code, out, errs, scr.String())
		}
		// The keychain first, with the vault password in-process; only then ghtkn.
		if !eq(f.events, []string{"kc-unlock"}) || string(f.kc.unlockPW) != testkit.CanaryKeychainPassword {
			t.Errorf("events %v, password %q", f.events, f.kc.unlockPW)
		}
		if f.kc.ghtknAtUnl != 0 {
			t.Errorf("ghtkn ran %d times before the keychain unlock", f.kc.ghtknAtUnl)
		}
		if ks := f.ghtknKeys(); !eq(ks, []string{"agent status", "agent unlock", "agent status"}) {
			t.Errorf("ghtkn calls %v", ks)
		}
		for _, c := range testkit.Calls(t, f.ghtkn) {
			if c.Key == "agent unlock" && !eq(c.Args, []string{"agent", "unlock", "--enable-refresh", "--refresh-token-ttl", "30d"}) {
				t.Errorf("unlock args %v", c.Args)
			}
		}
		if st, _ := f.kc.Status(); st != kv.Unlocked {
			t.Errorf("keychain %v", st)
		}
		// The prompt was relayed to the terminal; the passphrase never echoed.
		waitFor(t, scr.String, promptLine)
		if strings.Contains(scr.String()+out+errs, passphrase) {
			t.Errorf("the passphrase appeared")
		}
		if !echoOn(t, f.term) {
			t.Errorf("terminal echo not restored")
		}
		f.assertNoSecretsOutsideStore(out, errs, scr.String())
	})
	t.Run("typed password", func(t *testing.T) {
		f, _ := preparedForUnlock(t, fxOpts{})
		f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
		if code, out, errs := f.run("unlock", "--domain", testDomain); code != 0 {
			t.Fatalf("%d %s %s", code, out, errs)
		}
		if !f.kc.unlockSet || f.kc.unlockPW != nil {
			t.Errorf("typed path got a password: set=%v %q", f.kc.unlockSet, f.kc.unlockPW)
		}
		for _, c := range testkit.Calls(t, f.op) {
			t.Errorf("op ran without a configured reference: %v", c.Args)
		}
	})
	t.Run("keychain failure stops before ghtkn", func(t *testing.T) {
		f, scr := preparedForUnlock(t, fxOpts{passwordRef: true})
		f.kc.unlockErr = exit.New(exit.Locked, "keychain: the keychain password was not accepted; the file stays locked")
		f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
		code, out, errs := f.run("unlock", "--domain", testDomain)
		if code != 4 {
			t.Fatalf("code %d %q", code, errs)
		}
		if n := len(f.ghtknKeys()); n != 0 {
			t.Errorf("ghtkn ran %d times after a failed keychain unlock", n)
		}
		f.assertNoSecretsOutsideStore(out, errs, scr.String())
	})
	t.Run("unlocked keychain needs no password", func(t *testing.T) {
		f, _ := preparedForUnlock(t, fxOpts{passwordRef: true})
		f.kc.FileKeychain.Unlock(nil)
		f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
		if code, out, errs := f.run("unlock", "--domain", testDomain); code != 0 {
			t.Fatalf("%d %s %s", code, out, errs)
		}
		if n := len(testkit.Calls(t, f.op)); n != 0 {
			t.Errorf("the vault was read for an unlocked file")
		}
	})
}

func TestUnlockRefreshDisabledAgent(t *testing.T) {
	f, _ := preparedForUnlock(t, fxOpts{})
	f.setGhtkn(unlockScript(stUnlockedNo))
	code, _, errs := f.run("unlock", "--domain", testDomain)
	if code != 4 || !strings.Contains(errs, "run `lock`, then `unlock`") {
		t.Fatalf("code %d %q", code, errs)
	}
	for _, k := range f.ghtknKeys() {
		if k == "agent unlock" {
			t.Errorf("ghtkn unlock ran against an agent that has refresh disabled")
		}
	}
}

func TestUnlockUnverifiedRefreshStateFails(t *testing.T) {
	f, _ := preparedForUnlock(t, fxOpts{})
	f.setGhtkn(unlockScript(inf("ghtkn agent is running and unlocked", "cached_tokens=0")))
	code, _, errs := f.run("unlock", "--domain", testDomain)
	if code != 9 || !strings.Contains(errs, "refresh setting") {
		t.Fatalf("code %d %q", code, errs)
	}
	for _, k := range f.ghtknKeys() {
		if k == "agent unlock" {
			t.Errorf("unlock ran")
		}
	}
}

func TestUnlockAgentAlreadyUnlockedWithRefresh(t *testing.T) {
	f, _ := preparedForUnlock(t, fxOpts{})
	f.setGhtkn(unlockScript(stUnlockedOn))
	code, out, errs := f.run("unlock", "--domain", testDomain)
	if code != 0 || !strings.Contains(out, "already unlocked") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	for _, k := range f.ghtknKeys() {
		if k == "agent unlock" {
			t.Errorf("unlock ran for an unlocked agent")
		}
	}
}

func TestUnlockAgentNotRunning(t *testing.T) {
	f, _ := preparedForUnlock(t, fxOpts{})
	f.setGhtkn(unlockScript(stNotRunning))
	code, _, errs := f.run("unlock", "--domain", testDomain)
	if code != 4 || !strings.Contains(errs, "agent start") {
		t.Fatalf("%d %q", code, errs)
	}
}

func TestUnlockWithoutTerminal(t *testing.T) {
	f, _ := preparedForUnlock(t, fxOpts{})
	f.term = nil
	f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
	if code, _, errs := f.run("unlock", "--domain", testDomain); code != 2 || !strings.Contains(errs, "terminal") {
		t.Fatalf("%d %q", code, errs)
	}
}

func TestUnlockInterruptRestoresTerminal(t *testing.T) {
	f, scr := preparedForUnlock(t, fxOpts{})
	f.setGhtkn(map[string][]resp{
		"agent status": status(stLocked),
		"agent unlock": {{Steps: []step{errw(promptLine)}, Block: true}},
	})
	done := make(chan [3]any, 1)
	go func() {
		code, out, errs := f.run("unlock", "--domain", testDomain)
		done <- [3]any{code, out, errs}
	}()
	waitFor(t, scr.String, promptLine)
	if echoOn(t, f.term) {
		t.Fatalf("echo is on while the prompt is active")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r[0].(int) != 4 || !strings.Contains(r[2].(string), "interrupted") {
			t.Errorf("code %v stderr %q", r[0], r[2])
		}
	case <-time.After(20 * time.Second):
		t.Fatal("unlock did not return after SIGINT")
	}
	if !echoOn(t, f.term) {
		t.Errorf("terminal echo not restored after the interrupt")
	}
}

// ---------------------------------------------------------------------------
// auth

func authFixture(t *testing.T, userID int64) (*fx, *syncBuf) {
	f := newFx(t, fxOpts{})
	f.readyStores()
	f.gh.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"id":` + itoa(userID) + `,"login":"someone"}`))
			return
		}
		http.NotFound(w, r)
	})
	f.env.GitHub = github.New(f.gh.URL(), f.gh.Client())
	m, s := openPTY(t)
	f.term = s
	f.setGhtkn(map[string][]resp{
		"auth": {{Steps: []step{
			errw("The application uses the device flow to generate your GitHub User Access Token.\n"),
			errw("Copy your one-time code: ABCD-1234\n"),
			errw("App Name: " + testApp + "\n"),
			errw("This code is valid until 2026-11-21T10:15:00Z\n"),
			errw("Open the following URL in your browser and enter the one-time code above:\n"),
			errw("https://github.com/login/device?skip_account_picker=true\n"),
		}}},
		"get": {{Steps: []step{{Stdout: ptr(testkit.CanaryParent + "\n")}}}},
	})
	return f, screen(m)
}

func ptr(s string) *string { return &s }
func itoa(n int64) string  { return strconv.FormatInt(n, 10) }

func TestAuthChecksUser(t *testing.T) {
	t.Run("match", func(t *testing.T) {
		f, scr := authFixture(t, testUserID)
		code, out, errs := f.run("auth", "--domain", testDomain, "--account", "example-org")
		if code != 0 {
			t.Fatalf("code %d %s %s", code, out, errs)
		}
		if ks := f.ghtknKeys(); !eq(ks, []string{"auth", "get"}) {
			t.Errorf("ghtkn calls %v", ks)
		}
		for _, c := range testkit.Calls(t, f.ghtkn) {
			if c.Key == "auth" && !eq(c.Args, []string{"auth", testApp}) {
				t.Errorf("auth args %v", c.Args)
			}
			if c.Key == "get" && !eq(c.Args, []string{"get", testApp, "-m", "2h"}) {
				t.Errorf("get args %v", c.Args)
			}
		}
		reqs := f.gh.Requests()
		if len(reqs) != 1 || reqs[0].Path != "/user" || reqs[0].Header.Get("Authorization") != "Bearer "+testkit.CanaryParent {
			t.Errorf("GitHub requests %+v", reqs)
		}
		waitFor(t, scr.String, "ABCD-1234")
		if !strings.Contains(out, "7654321") {
			t.Errorf("stdout %q", out)
		}
		for i, s := range []string{out, errs, scr.String()} {
			if strings.Contains(s, testkit.CanaryParent) {
				t.Errorf("output %d holds the parent token", i)
			}
		}
		f.assertNoSecretsOutsideStore(out, errs)
	})
	t.Run("mismatch", func(t *testing.T) {
		f, _ := authFixture(t, 99)
		code, _, errs := f.run("auth", "--domain", testDomain, "--account", "example-org")
		if code != 3 || !strings.Contains(errs, "authorized as user 99, configuration expects 7654321") || !strings.Contains(errs, "reuses a valid stored authorization") ||
			!strings.Contains(errs, `remove the file "`+filepath.Join(f.paths.GhtknDir, "tokens", testClientID)+`"`) ||
			strings.Contains(errs, "agent stop") || strings.Contains(errs, "agent start") {
			t.Fatalf("code %d %q", code, errs)
		}
		f.assertNoSecretsOutsideStore(errs)
	})
	t.Run("auth failure skips the check", func(t *testing.T) {
		f, _ := authFixture(t, testUserID)
		f.setGhtkn(map[string][]resp{"auth": {{Steps: []step{errw("start the device flow: send a request for device code: x\n")}, Exit: 1}}})
		code, _, errs := f.run("auth", "--domain", testDomain, "--account", "example-org")
		if code != 7 {
			t.Fatalf("code %d %q", code, errs)
		}
		if n := len(f.gh.Requests()); n != 0 {
			t.Errorf("GitHub was asked after a failed auth")
		}
	})
	t.Run("GitHub unavailable", func(t *testing.T) {
		f, _ := authFixture(t, testUserID)
		f.gh.SetHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
		if code, _, errs := f.run("auth", "--domain", testDomain, "--account", "example-org"); code != 7 {
			t.Fatalf("code %d %q", code, errs)
		}
	})
	t.Run("stale ghtkn configuration", func(t *testing.T) {
		f, _ := authFixture(t, testUserID)
		f.writeConfig(configYAML(fxOpts{clientID: "Iv23liCHANGED"}))
		code, _, errs := f.run("auth", "--domain", testDomain, "--account", "example-org")
		if code != 2 || !strings.Contains(errs, "run `setup`") || len(f.ghtknKeys()) != 0 {
			t.Fatalf("code %d %q %v", code, errs, f.ghtknKeys())
		}
	})
	t.Run("arguments", func(t *testing.T) {
		f, _ := authFixture(t, testUserID)
		for _, args := range [][]string{
			{"auth", "--domain", testDomain},
			{"auth", "--domain", testDomain, "--account", "someoneelse"},
			{"auth", "--domain", testDomain, "--account", "../x"},
		} {
			if code, _, _ := f.run(args...); code != 2 {
				t.Errorf("%v: %d", args, code)
			}
		}
		if n := len(f.ghtknKeys()); n != 0 {
			t.Errorf("ghtkn ran for a refused account")
		}
	})
}

// TestUnlockValidatesEveryReferenceFirst is SPEC 9.1: unlock checks every
// reference in the configuration, not only the
// keychain password's, before it reads the password from the vault or lets
// `security` prompt for it; a malformed one is exit 2 and the file stays
// locked.
func TestUnlockValidatesEveryReferenceFirst(t *testing.T) {
	long := "op://vault/" + strings.Repeat("a", 520) + "/credential"
	for name, o := range map[string]fxOpts{"vault password": {passwordRef: true}, "typed password": {}} {
		t.Run(name, func(t *testing.T) {
			f, _ := preparedForUnlock(t, o)
			f.writeConfig(strings.Replace(configYAML(o), "client_secret_ref: "+secretRef, "client_secret_ref: "+long, 1))
			f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
			code, out, errs := f.run("unlock", "--domain", testDomain)
			if code != 2 || strings.Count(errs, "\n") != 1 {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
			if n := len(testkit.Calls(t, f.op)); n != 0 {
				t.Errorf("the vault was read %d times before the references were checked", n)
			}
			if f.kc.unlocks != 0 {
				t.Errorf("the keychain unlock ran %d times", f.kc.unlocks)
			}
			if st, _ := f.kc.Status(); st != kv.Locked {
				t.Errorf("keychain %v", st)
			}
			if ks := f.ghtknKeys(); len(ks) != 0 {
				t.Errorf("ghtkn ran: %v", ks)
			}
		})
	}
}

// TestUnlockTypedWithoutSecretSource: SPEC 9.1
// keeps secret_source optional; a typed-password unlock of a configuration
// without it still runs, and its references are still checked first.
func TestUnlockTypedWithoutSecretSource(t *testing.T) {
	noSource := func(y string) string {
		return strings.Replace(y, "secret_source:\n  type: 1password\n  account: "+testAccount+"\n", "", 1)
	}
	t.Run("well-formed references", func(t *testing.T) {
		f, _ := preparedForUnlock(t, fxOpts{})
		f.writeConfig(noSource(configYAML(fxOpts{})))
		f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
		if code, out, errs := f.run("unlock", "--domain", testDomain); code != 0 {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
		if !f.kc.unlockSet || f.kc.unlockPW != nil {
			t.Errorf("typed path got a password: set=%v", f.kc.unlockSet)
		}
	})
	t.Run("a malformed reference", func(t *testing.T) {
		f, _ := preparedForUnlock(t, fxOpts{})
		long := "op://vault/" + strings.Repeat("a", 520) + "/credential"
		f.writeConfig(noSource(strings.Replace(configYAML(fxOpts{}), "client_secret_ref: "+secretRef, "client_secret_ref: "+long, 1)))
		f.setGhtkn(unlockScript(stLocked, stUnlockedOn))
		code, out, errs := f.run("unlock", "--domain", testDomain)
		if code != 2 || f.kc.unlocks != 0 {
			t.Fatalf("code %d out %q err %q, %d unlocks", code, out, errs, f.kc.unlocks)
		}
	})
}
