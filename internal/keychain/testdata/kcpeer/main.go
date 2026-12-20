//go:build darwin

// kcpeer is a test helper built as a separate binary (another code hash than
// the test binary): the second program of the keychain gate test. Through the
// production code (keychain.File, secrets.Store, ledger.Ledger) it expects
// the domain keychain file locked, unlocks it with the vault-password route,
// reads and updates a client secret, reads and deletes a ledger entry, and
// locks the file again.
//
// Arguments: <keychain path> <ledger locks dir> <client ID> <binding ID>
// <entry ID>. Stdin, one value per line: the disposable keychain password,
// the client secret expected, the client secret to write, the ledger entry's
// token expected. Values never go on the command line.
//
// Exit 0 when every step passed. Otherwise it prints one line on stdout
// naming the step, the exit code of the error and its fixed text (never a
// value), and exits 10 + the step number.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/keychain"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ledger"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
)

func fail(step int, name string, err error) {
	msg := ""
	var e *exit.Error
	if errors.As(err, &e) {
		msg = e.Msg
	} else if err != nil {
		msg = "(not an exit error)"
	}
	fmt.Printf("step %d %s: exit %d: %s\n", step, name, exit.CodeOf(err), msg)
	os.Exit(10 + step)
}

func main() {
	if len(os.Args) != 6 {
		os.Exit(2)
	}
	path, locks, clientID, bindingID, entryID := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5]
	in := bufio.NewScanner(os.Stdin)
	var lines []string
	for in.Scan() {
		lines = append(lines, in.Text())
	}
	if in.Err() != nil || len(lines) != 4 {
		os.Exit(2)
	}
	password, secret, newSecret, token := lines[0], lines[1], lines[2], lines[3]

	f := keychain.File{Path: path}
	ss := secrets.Store{KV: f}
	led := ledger.Ledger{KV: f, LocksDir: locks}

	if st, err := f.Status(); err != nil || st != kv.Locked {
		fail(1, "status before unlock is locked", err)
	}
	if err := f.Unlock([]byte(password)); err != nil {
		fail(2, "unlock with the password", err)
	}
	if v, err := ss.Get(clientID); err != nil || string(v) != secret {
		fail(3, "read the client secret", err)
	}
	if err := ss.Put(clientID, []byte(newSecret)); err != nil {
		fail(4, "update the client secret", err)
	}
	if v, err := ss.Get(clientID); err != nil || string(v) != newSecret {
		fail(5, "read the updated client secret", err)
	}
	e, ok, err := led.Get(bindingID, entryID)
	if err != nil || !ok || e.Token != token {
		fail(6, "read the ledger entry", err)
	}
	if err := led.Delete(e); err != nil {
		fail(7, "delete the ledger entry", err)
	}
	if _, ok, err := led.Get(bindingID, entryID); err != nil || ok {
		fail(8, "the ledger entry is gone", err)
	}
	if err := f.Lock(); err != nil {
		fail(9, "lock", err)
	}
	if st, err := f.Status(); err != nil || st != kv.Locked {
		fail(10, "status after lock is locked", err)
	}
}
