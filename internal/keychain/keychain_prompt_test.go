//go:build darwin && keychain

package keychain

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
)

// darwin <sys/ttycom.h>
const (
	tiocptygrant = 0x20007454 // _IO('t', 84)
	tiocptyunlk  = 0x20007452 // _IO('t', 82)
	tiocptygname = 0x40807453 // _IOC(IOC_OUT, 't', 83, 128)
)

func ioctl(fd uintptr, req uintptr, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

// terminal is a pseudoterminal whose output is collected (never printed: it
// may contain prompts only, as echo is off while passwords are typed).
type terminal struct {
	master *os.File
	slave  *os.File
	mu     sync.Mutex
	out    bytes.Buffer
}

func newTerminal(t *testing.T) *terminal {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	var name [128]byte
	if ioctl(m.Fd(), tiocptygrant, 0) != nil || ioctl(m.Fd(), tiocptyunlk, 0) != nil ||
		ioctl(m.Fd(), tiocptygname, uintptr(unsafe.Pointer(&name[0]))) != nil {
		t.Fatal("cannot set up a pseudoterminal")
	}
	s, err := os.OpenFile(string(name[:bytes.IndexByte(name[:], 0)]), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	term := &terminal{master: m, slave: s}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := m.Read(buf)
			term.mu.Lock()
			term.out.Write(buf[:n])
			term.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { m.Close(); s.Close() })
	return term
}

// waitPrompts waits until the terminal has shown n password prompts.
func (term *terminal) waitPrompts(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(watchdog)
	for time.Now().Before(deadline) {
		term.mu.Lock()
		c := strings.Count(term.out.String(), "password")
		term.mu.Unlock()
		if c >= n {
			time.Sleep(50 * time.Millisecond) // let getpass finish setting up the terminal
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no password prompt %d on the terminal", n)
}

// TestKeychainPromptChild runs Create(nil) or Unlock(nil) with the
// pseudoterminal as its controlling terminal; only the prompt test starts it.
func TestKeychainPromptChild(t *testing.T) {
	op, p := os.Getenv("KEYCHAIN_PROMPT_CHILD"), os.Getenv("KEYCHAIN_PROMPT_PATH")
	if op == "" {
		t.Skip("helper process only")
	}
	var err error
	if op == "create" {
		err = File{Path: p}.Create(nil)
	} else {
		err = File{Path: p}.Unlock(nil)
	}
	os.Exit(int(exit.CodeOf(err)))
}

// startSession starts name in a new session with term as its controlling
// terminal and returns the command and a function waiting for its exit code.
// A cleanup registered right here kills the whole session's process group
// (the child and anything it started, such as `security`) and reaps the child
// on every path, also when no prompt ever appears or the test fails early.
func startSession(t *testing.T, term *terminal, env []string, name string, args ...string) (*exec.Cmd, func() int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = term.slave, term.slave, term.slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	kill := func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // the session's process group
		cmd.Process.Kill()
	}
	t.Cleanup(func() {
		kill()
		select {
		case <-done:
		case <-time.After(watchdog):
			t.Errorf("%s could not be reaped after being killed", filepath.Base(name))
		}
	})
	return cmd, func() int {
		select {
		case <-done:
			return cmd.ProcessState.ExitCode()
		case <-time.After(watchdog):
			kill()
			t.Fatalf("%s child blocked", filepath.Base(name))
			return -1
		}
	}
}

// startPromptChild starts the prompt child (this test binary, helper test
// above) and returns a function waiting for its exit code.
func startPromptChild(t *testing.T, term *terminal, op, path string) func() int {
	t.Helper()
	_, wait := startSession(t, term, []string{"KEYCHAIN_PROMPT_CHILD=" + op, "KEYCHAIN_PROMPT_PATH=" + path},
		os.Args[0], "-test.run=^TestKeychainPromptChild$")
	return wait
}

// A child that never shows a prompt is still killed and reaped when the test
// ends (a harmless sleep stands in; it runs no keychain code).
func TestSessionChildKilledWithoutPrompt(t *testing.T) {
	var pid int
	t.Run("never prompts", func(t *testing.T) {
		term := newTerminal(t)
		cmd, _ := startSession(t, term, nil, "/bin/sleep", "60")
		pid = cmd.Process.Pid
		if err := syscall.Kill(pid, 0); err != nil {
			t.Fatalf("the child is not running: %v", err)
		}
		// no prompt, no wait(): the test just ends
	})
	if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
		t.Errorf("the child still exists after its test ended: %v", err)
	}
}

// The typed-password paths: `security` prompts on the terminal and the
// password never passes through this tool. Ending both prompts with EOF must
// not leave a keychain with an empty password.
func TestKeychainTypedPassword(t *testing.T) {
	guardSearchList(t)
	t.Run("EOF", func(t *testing.T) {
		f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
		t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", f.Path).Run() })
		term := newTerminal(t)
		wait := startPromptChild(t, term, "create", f.Path)
		term.waitPrompts(t, 1)
		term.master.Write([]byte{4})
		term.waitPrompts(t, 2)
		term.master.Write([]byte{4})
		if code := wait(); code != int(exit.Usage) {
			t.Errorf("Create(nil) with EOF at both prompts: exit %d, want 2", code)
		}
		if _, err := os.Stat(f.Path); err == nil {
			t.Error("a keychain file with an empty password was left")
		}
	})
	t.Run("typed", func(t *testing.T) {
		f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
		t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", f.Path).Run() })
		pw := randomPassword(t)
		line := append(append([]byte{}, pw...), '\n')
		term := newTerminal(t)
		wait := startPromptChild(t, term, "create", f.Path)
		term.waitPrompts(t, 1)
		term.master.Write(line)
		term.waitPrompts(t, 2)
		term.master.Write(line)
		if code := wait(); code != 0 {
			t.Fatalf("Create(nil): exit %d", code)
		}
		if st := status(t, f); st != kv.Unlocked {
			t.Fatalf("after Create(nil): %v", st)
		}
		if err := within(t, func() error { return f.Put("sgt-test", "a", []byte("v")) }); err != nil {
			t.Fatal(err)
		}
		if err := within(t, f.Lock); err != nil {
			t.Fatal(err)
		}
		term2 := newTerminal(t)
		wait = startPromptChild(t, term2, "unlock", f.Path)
		term2.waitPrompts(t, 1)
		term2.master.Write(line)
		if code := wait(); code != 0 {
			t.Fatalf("Unlock(nil): exit %d", code)
		}
		if v, ok, err := f.Get("sgt-test", "a"); err != nil || !ok || string(v) != "v" {
			t.Fatalf("after Unlock(nil): %v %v", ok, err)
		}
	})
}

// Every operation pins the process to a preference domain whose default
// keychain is the root-owned System keychain, which this user cannot write,
// so the framework's fallback for a vanished keychain file
// (SecKeychainItemCreateFromContent → default keychain) cannot reach the login
// keychain. The test resets the process to the user domain, runs an
// operation, and checks the operation pinned it. Only the default's path and
// status are read.
func TestNoWritableDefaultKeychain(t *testing.T) {
	cSetUserDomain()
	if cIsCommonDomain() {
		t.Fatal("could not reset the preference domain")
	}
	f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
	if _, err := f.Status(); err != nil {
		t.Fatal(err)
	}
	if !cIsCommonDomain() {
		t.Error("the operation did not pin the common preference domain")
	}
}

// A keychain file with an empty password (left by an interrupted typed
// create) is refused by Configure, which every setup runs, before anything is
// imported into it.
func TestConfigureRefusesEmptyPassword(t *testing.T) {
	guardSearchList(t)
	f := File{Path: filepath.Join(t.TempDir(), "sandbox-gh-token-test.keychain-db")}
	t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", f.Path).Run() })
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	if rc := cCreate(f.Path, []byte{}); rc != 0 {
		t.Fatalf("creating an empty-password throwaway: %d", rc)
	}
	if err := within(t, f.Configure); exit.CodeOf(err) != exit.Usage {
		t.Errorf("Configure on an empty-password file: %v (code %d), want exit 2", err, exit.CodeOf(err))
	}
}
