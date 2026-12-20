//go:build darwin && keychain

// SPEC 9.2: the gate test and the diagnostic. Safety
// (binding): throwaway keychain files under t.TempDir() only, a random
// disposable password and dummy values that are never printed or put on a
// command line; user interaction is disabled in this test's processes and its
// helper binaries before any keychain call, and throwaways are deleted
// in-process; the only `security` runs are the typed route's
// `create-keychain`, which prompts on the test's pseudoterminal (the existing
// harness), and `list-keychains` reads and writes of the user search list (by
// production Configure and by guardSearchList, which snapshots the list and
// restores it); no access list is ever changed. Helper processes are killed
// at the watchdog, and the terminal child also when its test ends.
package keychain

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/fsx"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
)

var cdhashRe = regexp.MustCompile(`(?m)^CDHash=([0-9a-f]{40})$`)

// cdhash is the code directory hash of the binary at path, as codesign
// reports it (read only: `codesign -d`).
func cdhash(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("/usr/bin/codesign", "-d", "--verbose=4", path).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign -d %s: %v", filepath.Base(path), err)
	}
	m := cdhashRe.FindSubmatch(out)
	if m == nil {
		t.Fatalf("codesign -d %s reported no CDHash", filepath.Base(path))
	}
	return string(m[1])
}

func testBinary(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// blobVersion is the keychain file's database blob version (0x100 without
// partition lists, 0x200 with them), read
// from the file's bytes, or "unknown".
func blobVersion(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	i := bytes.Index(b, []byte{0xfa, 0xde, 0x07, 0x11})
	if i < 0 || i+8 > len(b) {
		return "unknown"
	}
	return "0x" + strings.TrimLeft(hex.EncodeToString(b[i+4:i+8]), "0")
}

// deleteThrowaway removes a throwaway keychain file in this process, user
// interaction disabled (no `security` subprocess), and reports a cleanup that
// fails. A file that was never created is not a failure and is not handed to
// the framework (on macOS 27.3 deleting an absent file answers OSStatus
// 100002 when its directory is absent too, not errSecNoSuchKeychain).
func deleteThrowaway(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return
	}
	var problem string
	within(t, func() error {
		if prepare() != nil {
			problem = "the keychain precondition failed (user interaction or fallback default)"
			return nil
		}
		kc, rc := cOpen(path)
		if rc != 0 {
			problem = "open: " + strconv.Itoa(rc)
			return nil
		}
		defer cRelease(kc)
		if rc := cDeleteKeychain(kc); rc != 0 {
			problem = "delete: " + strconv.Itoa(rc)
		}
		return nil
	})
	if problem != "" {
		t.Errorf("deleting the throwaway keychain %s: %s", filepath.Base(path), problem)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("removing the throwaway keychain file %s: %v", filepath.Base(path), err)
	}
}

func dummy(t *testing.T, prefix string) string {
	return prefix + "-" + hex.EncodeToString(randomPassword(t)[:8])
}

// createTyped creates the file with the typed-password route: Create(nil) in
// a child process whose controlling terminal is a pseudoterminal, where
// `security create-keychain` prompts twice and the test types the password.
func createTyped(t *testing.T, f File, pw []byte) {
	t.Helper()
	line := append(append([]byte{}, pw...), '\n')
	term := newTerminal(t)
	wait := startPromptChild(t, term, "create", f.Path)
	term.waitPrompts(t, 1)
	term.master.Write(line)
	term.waitPrompts(t, 2)
	term.master.Write(line)
	if code := wait(); code != 0 {
		t.Fatalf("Create(nil) through the terminal: exit %d", code)
	}
}

// The gate (SPEC 9.2: items admit any application of the
// user while the file is unlocked; binary upgrades must not prompt). Through
// the real path builder under a temporary home, the file is created by both
// creation routes, a client secret and a ledger entry are stored with the
// production code, and the file is locked. A second binary with another code
// hash, built here, then unlocks it with the password, reads and updates the
// client secret, reads and deletes the ledger entry, and locks it, all
// through the production code with user interaction disabled (a refusal,
// -25293, ends its step with exit 9, and a dialog would trip the watchdog).
// Back in this binary, the update and the deletion are seen. At the path
// SPEC replaced (~/Library/Keychains) the second binary is refused.
func TestKeychainGateProductionPathAcrossBinaries(t *testing.T) {
	peer := buildHelper(t, "./testdata/kcpeer")
	self := testBinary(t)
	if a, b := cdhash(t, self), cdhash(t, peer); a == b {
		t.Fatalf("the second binary has the test binary's code hash")
	}
	for _, route := range []string{"vault password", "typed password"} {
		t.Run(route, func(t *testing.T) {
			guardSearchList(t)
			p := config.MacPaths(t.TempDir(), "test")
			f := File{Path: p.Keychain}
			t.Cleanup(func() {
				deleteThrowaway(t, f.Path)
			})
			// setup reads the state before it creates the state directory.
			if st := status(t, f); st != kv.Missing {
				t.Fatalf("before setup: %v, want Missing", st)
			}
			for _, d := range []string{p.StateDir, p.StateLocks} {
				if err := fsx.EnsureDir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			pw := randomPassword(t)
			if route == "vault password" {
				if err := within(t, func() error { return f.Create(pw) }); err != nil {
					t.Fatalf("Create: %v", err)
				}
			} else {
				createTyped(t, f, pw)
			}
			if err := within(t, f.Configure); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			t.Logf("blob version of the new file: %s", blobVersion(f.Path))

			clientID := "Iv23gatetest"
			secret, newSecret, token := dummy(t, "CANARY-secret"), dummy(t, "CANARY-secret2"), dummy(t, "CANARY-token")
			ss := secrets.Store{KV: f}
			if err := within(t, func() error { return ss.Put(clientID, []byte(secret)) }); err != nil {
				t.Fatalf("storing the client secret: %v", err)
			}
			entryID, err := ledger.NewID()
			if err != nil {
				t.Fatal(err)
			}
			bindingID := "0b7d2c4e-1f3a-4b5c-8d9e-0a1b2c3d4e5f"
			led := ledger.Ledger{KV: f, LocksDir: p.StateLocks}
			parent := strings.Repeat("ab", 32)
			e := ledger.Entry{ID: entryID, Token: token, Kind: "user", BindingID: bindingID, Purpose: ledger.Emitted,
				ClientID: clientID, ParentSHA256: parent, CreatedAt: time.Now().UTC(), State: ledger.Done}
			if err := within(t, func() error { return led.Add(e) }); err != nil {
				t.Fatalf("storing the ledger entry: %v", err)
			}
			if err := within(t, f.Lock); err != nil {
				t.Fatalf("Lock: %v", err)
			}
			if st := status(t, f); st != kv.Locked {
				t.Fatalf("after Lock: %v, want Locked", st)
			}

			ctx, cancel := context.WithTimeout(context.Background(), watchdog)
			defer cancel()
			cmd := exec.CommandContext(ctx, peer, f.Path, p.StateLocks, clientID, bindingID, entryID)
			cmd.Stdin = strings.NewReader(string(pw) + "\n" + secret + "\n" + newSecret + "\n" + token + "\n")
			var out bytes.Buffer
			cmd.Stdout = &out
			code := -1
			var runErr error
			within(t, func() error {
				runErr = cmd.Run()
				code = cmd.ProcessState.ExitCode()
				return runErr
			})
			if code != 0 {
				t.Fatalf("the second binary at %s: exit %d (%v): %s", f.Path, code, runErr, strings.TrimSpace(out.String()))
			}

			if st := status(t, f); st != kv.Locked {
				t.Fatalf("after the second binary: %v, want Locked", st)
			}
			if err := within(t, func() error { return f.Unlock(pw) }); err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			var got []byte
			if err := within(t, func() (err error) { got, err = ss.Get(clientID); return }); err != nil || string(got) != newSecret {
				t.Fatalf("this binary reading the client secret the second binary wrote: err=%v equal=%v", err, string(got) == newSecret)
			}
			var accs []string
			if err := within(t, func() (err error) { accs, err = f.Accounts(ledger.Service); return }); err != nil || len(accs) != 0 {
				t.Fatalf("ledger items after the second binary deleted its entry: %v %v", accs, err)
			}
		})
	}
}

// Diagnostic, not a gate (macOS may change it): a low-level probe outside
// the production guard creates a throwaway file under <tmp>/Library/Keychains/,
// writes an item with this binary (the production item call, any-application
// access list) and reads it with a separately built binary. It records the
// file's blob version, the item's partition list and the reader's status.
// It fails only if the probe itself cannot run.
func TestKeychainOldPathDiagnostic(t *testing.T) {
	guardSearchList(t)
	probe := buildHelper(t, "./testdata/kcrawprobe")
	dir := filepath.Join(t.TempDir(), "Library", "Keychains")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sandbox-gh-token-test.keychain-db")
	t.Cleanup(func() {
		deleteThrowaway(t, path)
	})
	pw := randomPassword(t)
	val := []byte(dummy(t, "CANARY-diag"))
	var setupErr string
	within(t, func() error {
		if prepare() != nil {
			setupErr = "the keychain precondition failed (user interaction or fallback default)"
			return nil
		}
		if rc := cCreate(path, pw); rc != 0 {
			setupErr = "create: " + strconv.Itoa(rc)
			return nil
		}
		kc, rc := cOpen(path)
		if rc != 0 {
			setupErr = "open: " + strconv.Itoa(rc)
			return nil
		}
		defer cRelease(kc)
		if rc := cPut(kc, "sgt-test", "item", val); rc != 0 {
			setupErr = "write: " + strconv.Itoa(rc)
			return nil
		}
		if v, rc := cGet(kc, "sgt-test", "item"); rc != 0 || !bytes.Equal(v, val) {
			setupErr = "read back by the writer: " + strconv.Itoa(rc)
		}
		return nil
	})
	if setupErr != "" {
		t.Fatalf("diagnostic probe: %s", setupErr)
	}
	run := func(args ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		cmd := exec.CommandContext(ctx, probe, args...)
		var out bytes.Buffer
		cmd.Stdout = &out
		var err error
		within(t, func() error { err = cmd.Run(); return nil })
		if err != nil {
			t.Fatalf("probe %s: %v", args[0], err)
		}
		return strings.TrimSpace(out.String())
	}
	parts := run("partitions", path, "sgt-test", "item")
	read := run("read", path, "sgt-test", "item")
	writer := cdhash(t, testBinary(t))
	t.Logf("old-path diagnostic: blob version %s", blobVersion(path))
	t.Logf("old-path diagnostic: writer cdhash %s, reader cdhash %s", writer, cdhash(t, probe))
	t.Logf("old-path diagnostic: item partition list: %s", strings.ReplaceAll(parts, "\n", "; "))
	t.Logf("old-path diagnostic: item carries cdhash:<writer>: %v", strings.Contains(parts, "partition cdhash:"+writer))
	t.Logf("old-path diagnostic: second binary's read: %s (refused: %v)", read, read == "status "+strconv.Itoa(errSecAuthFailed))
}
