//go:build darwin

// Package keychain is the domain's keychain file (SPEC 9.2). Every
// item read, write, delete and enumeration goes through the Security framework
// in-process, after user interaction has been disabled for the process, so an
// operation the lock blocks ends with exit 4, never a dialog (S-7), also when
// the file is locked between the status check and the item call. Items are
// created with an access list that admits any application of the user (A5:
// the file's lock is the boundary). Every Put is confirmed by reading the
// value back.
//
// /usr/bin/security runs only where the person types a password (Create and
// Unlock with a nil password: it prompts on the terminal itself) and for the
// user's keychain search list (list-keychains); its output is discarded or
// parsed, never printed. Messages are fixed text, identifiers and OSStatus
// numbers; no system description string is ever used.
package keychain

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// File is a keychain file at an absolute path whose name is
// sandbox-gh-token-<domain>.keychain-db.
type File struct{ Path string }

var _ kv.Store = File{}

// PausePoint is the test pause between an operation's status check and its
// first item call (-tags testhooks only).
const PausePoint = "keychain:before-item-call"

// RecheckPoint is the test pause between a refused item call and the status
// re-check that classifies the refusal (-tags testhooks only).
const RecheckPoint = "keychain:before-recheck"

const securityTool = "/usr/bin/security"

// ttyPath is the terminal `security` prompts on (a variable for tests).
var ttyPath = "/dev/tty"

var baseRe = regexp.MustCompile(`^sandbox-gh-token-[a-z][a-z0-9-]{0,30}\.keychain-db$`)

var errInteraction = exit.New(exit.Local, "keychain: cannot disable user interaction for this process; refusing to touch the keychain file")

// prepare is the precondition of every operation (exit 9 if it fails): user
// interaction disabled, and the default keychain the framework could fall back
// to is none or the root-owned System keychain (cPinDomain, fallbackDecision). A -tags testhooks build can force the
// interaction failure.
func prepare() error {
	if v, ok := hooks.Override("keychain_interaction"); ok && v == "fail" {
		return errInteraction
	}
	if cDisableInteraction() != 0 {
		return errInteraction
	}
	def, status, rc := cPinDomain()
	if rc != 0 {
		return exit.New(exit.Local, "keychain: cannot rule out a writable default keychain for this process (code %d); refusing to touch the keychain file", rc)
	}
	return checkFallbackDefault(def, status)
}

// systemKeychain is the only default keychain accepted for the framework's
// fallback: root-owned, not writable by group or others.
const systemKeychain = "/Library/Keychains/System.keychain"

// fileFacts are the stat results fallbackDecision needs.
type fileFacts struct {
	exists, regular bool
	uid             uint32
	perm            os.FileMode
}

func statFacts(p string) fileFacts {
	fi, err := os.Lstat(p)
	if err != nil {
		return fileFacts{}
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFacts{exists: true}
	}
	return fileFacts{exists: true, regular: fi.Mode().IsRegular(), uid: st.Uid, perm: fi.Mode().Perm()}
}

// checkFallbackDefault accepts no default keychain or the root-owned System
// keychain; a Common-domain default can be configured, and a user-writable
// one could receive an item through the fallback once unlocked.
func checkFallbackDefault(p string, status uint32) error {
	return fallbackDecision(p, status, statFacts(p))
}

// fallbackDecision accepts no default, or the System keychain path as a
// root-owned regular file without group or other write permission. The lock
// state (status) is deliberately not a criterion: the framework reports
// "unlocked" and "writable" together for any unlocked keychain without
// checking file permissions, and the System keychain can be unlocked in the
// user's session; refusing then would stop every operation until logout. What
// keeps the fallback from writing is that this user process cannot write a
// root-owned 0644 file, locked or not.
func fallbackDecision(p string, _ uint32, f fileFacts) error {
	if p == "" {
		return nil
	}
	refuse := exit.New(exit.Local, "keychain: this process's fallback default keychain is not the root-owned System keychain; refusing to touch the keychain file")
	if p != systemKeychain || !f.exists || !f.regular || f.uid != 0 || f.perm&0o022 != 0 {
		return refuse
	}
	return nil
}

// SecKeychainStatus bits (kSecUnlockStateStatus, kSecWritePermStatus).
const (
	statusUnlocked = 1
	statusWritable = 4
)

// msgKeychainsPath is the refusal of a domain keychain path containing
// /Library/Keychains (SPEC 9.2).
const msgKeychainsPath = "keychain: the keychain file path contains /Library/Keychains, where macOS can pin items to the program that wrote them; refusing to touch it"

// msgNotRegular is the refusal of anything at the domain path but a regular
// file.
const msgNotRegular = "keychain: the keychain file path is a symlink or not a regular file; refusing to touch it"

// msgHardLink is the refusal of a file at the domain path with more than one
// hard link (SPEC 9.2): the tool creates the file
// itself, and another name for it could be another domain's keychain file or
// lie in a place this tool does not protect.
const msgHardLink = "keychain: the keychain file has more than one hard link; refusing to touch it"

// check validates the path, refuses a path containing /Library/Keychains
// (SPEC 9.2) and anything at it but a regular file with one link (SPEC
// 9.2: the domain's keychain file; a symlink could lead the framework to
// another keychain, such as the login keychain, and a hard link gives the
// file another name) before any Security framework call,
// and disables user interaction. An absent path passes and is reported
// (absent): the callers treat it as Missing without asking the framework.
func (f File) check() (absent bool, err error) {
	base := filepath.Base(f.Path)
	if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path || strings.ContainsRune(f.Path, 0) || !baseRe.MatchString(base) ||
		names.Domain(strings.TrimSuffix(strings.TrimPrefix(base, "sandbox-gh-token-"), ".keychain-db")) != nil {
		return false, exit.New(exit.Local, "keychain: the keychain file path must be absolute and name a sandbox-gh-token-<domain>.keychain-db file")
	}
	// SPEC 9.2: in a keychain file created under a path containing this
	// substring (not only as a whole component), the tested builds' items
	// were pinned to the writing program and another build was refused.
	if strings.Contains(f.Path, "/Library/Keychains") {
		return false, exit.New(exit.Local, "%s", msgKeychainsPath)
	}
	fi, err := os.Lstat(f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		absent = true
	case err != nil:
		return false, exit.New(exit.Local, "keychain: cannot inspect the keychain file path")
	case !fi.Mode().IsRegular():
		return false, exit.New(exit.Local, "%s", msgNotRegular)
	case linkCount(fi) != 1:
		return false, exit.New(exit.Local, "%s", msgHardLink)
	}
	return absent, prepare()
}

// linkCount is the file's number of hard links; 0 when it cannot be told,
// which check refuses too.
func linkCount(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 0
}

func checkItem(service, account string) error {
	for _, s := range []string{service, account} {
		if s == "" || len(s) > 1024 || strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return exit.New(exit.Local, "keychain: invalid item name")
		}
	}
	return nil
}

func lockedErr(st kv.Status) error {
	if st == kv.Missing {
		return exit.New(exit.Locked, "the keychain file is missing; run setup")
	}
	return exit.New(exit.Locked, "the keychain file is locked; run unlock")
}

// Apple's embedding of errno values in OSStatus (cssmapple.h:
// errSecErrnoBase, errSecErrnoLimit).
const (
	errSecErrnoBase  = 100000
	errSecErrnoLimit = 100255
)

// osStatus is "OSStatus <n>", with the errno's text from Go's own table (not
// a system description string) for a code in Apple's POSIX range, e.g.
// "OSStatus 100003: no such process".
func osStatus(rc int) string {
	if rc > errSecErrnoBase && rc <= errSecErrnoLimit {
		return fmt.Sprintf("OSStatus %d: %s", rc, syscall.Errno(rc-errSecErrnoBase).Error())
	}
	return fmt.Sprintf("OSStatus %d", rc)
}

func osErr(what string, rc int) error {
	return exit.New(exit.Local, "keychain: cannot %s (%s)", what, osStatus(rc))
}

// open checks the path, disables interaction and opens a reference (no I/O).
// Nothing at the path is exit 4 (missing; run setup).
func (f File) open() (ref, error) {
	kc, absent, err := f.openOrAbsent()
	if err == nil && absent {
		err = lockedErr(kv.Missing)
	}
	return kc, err
}

// openOrAbsent is open that reports nothing at the path (check's Lstat) as
// absent, without a reference. The framework is not asked: on macOS 27.3
// (26C62) SecKeychainGetStatus, SecKeychainUnlock and SecKeychainLock answer
// an absent file with OSStatus 100003 (ESRCH in the POSIX range), no longer
// errSecNoSuchKeychain.
func (f File) openOrAbsent() (ref, bool, error) {
	absent, err := f.check()
	if err != nil || absent {
		return 0, absent, err
	}
	kc, rc := cOpen(f.Path)
	if rc != 0 {
		return 0, false, osErr("open the keychain file", rc)
	}
	return kc, false, nil
}

func statusOf(kc ref) (kv.Status, error) {
	unlocked, rc := cStatus(kc)
	switch {
	case rc == errSecNoSuchKeychain:
		return kv.Missing, nil
	case rc != 0:
		return 0, osErr("read the lock state of the keychain file", rc)
	case unlocked:
		return kv.Unlocked, nil
	}
	return kv.Locked, nil
}

// ready opens the file and requires it unlocked, then pauses at PausePoint.
func (f File) ready() (ref, error) {
	kc, err := f.open()
	if err != nil {
		return 0, err
	}
	st, err := statusOf(kc)
	if err == nil && st != kv.Unlocked {
		err = lockedErr(st)
	}
	if err != nil {
		cRelease(kc)
		return 0, err
	}
	hooks.Pause(PausePoint)
	return kc, nil
}

// refusal reports the codes of a refused item call: the file is locked, or
// the item's access list refuses this program. Measured
// (TestKeychainRefusalStatuses): a refused read or delete is errSecAuthFailed
// in both cases, so the status does not tell them apart, and the state read
// afterwards is only the state at that moment (an unlocked file fits an
// access-list refusal and a lock that cleared since); errSecInteractionNotAllowed
// is kept as a refusal too.
func refusal(rc int) bool { return rc == errSecAuthFailed || rc == errSecInteractionNotAllowed }

// call runs an item call and classifies a refusal with the state read right
// after it: locked or missing → exit 4 (decided by that one read). If the
// file is unlocked, it may have been unlocked in between, so the call is
// retried once; a second refusal is classified the same way, and while still
// unlocked its cause cannot be determined (exit 9). Other codes go back to
// the caller.
func call(kc ref, fn func() int) (int, error) {
	rc := fn()
	for attempt := 0; refusal(rc); attempt++ {
		hooks.Pause(RecheckPoint)
		st, err := statusOf(kc)
		if err != nil {
			return rc, err
		}
		if st != kv.Unlocked {
			return rc, lockedErr(st)
		}
		if attempt == 1 {
			// The cause cannot be determined: the lock and the access
			// list refuse with the same status (SPEC S-1 exception:
			// kv.MsgRefusedUnknown).
			return rc, kv.RefusedUnknown()
		}
		rc = fn()
	}
	return rc, nil
}

// failure maps another failed item call: if the file is (now) locked or
// missing it is exit 4; otherwise exit 9 with the OSStatus number.
func failure(kc ref, what string, rc int) error {
	if st, err := statusOf(kc); err == nil && st != kv.Unlocked {
		return lockedErr(st)
	}
	return osErr(what, rc)
}

// unlockedAfter re-checks the state after a call that reported nothing found:
// a store that locked meanwhile is exit 4, not "absent".
func unlockedAfter(kc ref) error {
	st, err := statusOf(kc)
	if err != nil {
		return err
	}
	if st != kv.Unlocked {
		return lockedErr(st)
	}
	return nil
}

// Status reports the lock state without unlocking or prompting; nothing at
// the path is Missing.
func (f File) Status() (kv.Status, error) {
	kc, absent, err := f.openOrAbsent()
	if err != nil {
		return 0, err
	}
	if absent {
		return kv.Missing, nil
	}
	defer cRelease(kc)
	return statusOf(kc)
}

// Get returns the item's value, or ok=false if absent.
func (f File) Get(service, account string) ([]byte, bool, error) {
	if err := checkItem(service, account); err != nil {
		return nil, false, err
	}
	kc, err := f.ready()
	if err != nil {
		return nil, false, err
	}
	defer cRelease(kc)
	return get(kc, service, account)
}

func get(kc ref, service, account string) ([]byte, bool, error) {
	var v []byte
	rc, err := call(kc, func() (rc int) { v, rc = cGet(kc, service, account); return })
	if err != nil {
		return nil, false, err
	}
	switch rc {
	case 0:
		return v, true, nil
	case errSecItemNotFound:
		if err := unlockedAfter(kc); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	return nil, false, failure(kc, "read an item", rc)
}

// Put creates or replaces the item and confirms the value by reading it back.
func (f File) Put(service, account string, value []byte) error {
	if err := checkItem(service, account); err != nil {
		return err
	}
	kc, err := f.ready()
	if err != nil {
		return err
	}
	defer cRelease(kc)
	rc, err := call(kc, func() int { return cPut(kc, service, account, value) })
	if err != nil {
		return err
	}
	switch rc {
	case 0:
	case kcWrongKeychain:
		return exit.New(exit.Local, "keychain: the keychain file vanished during a write; the item landed in another keychain and was deleted again")
	case kcWrongKeychainLeft:
		return kv.Stranded(exit.New(exit.Local, "keychain: the keychain file vanished during a write; the item landed in another keychain and could NOT be deleted: remove the item of service %s, account %s from the default keychain", service, account))
	default:
		return failure(kc, "write an item", rc)
	}
	got, ok, err := get(kc, service, account)
	if err != nil {
		return err
	}
	if !ok || !bytes.Equal(got, value) {
		return exit.New(exit.Local, "keychain: the value read back differs from the value written")
	}
	return nil
}

// Delete removes the item; an absent item is not an error.
func (f File) Delete(service, account string) error {
	if err := checkItem(service, account); err != nil {
		return err
	}
	kc, err := f.ready()
	if err != nil {
		return err
	}
	defer cRelease(kc)
	rc, err := call(kc, func() int { return cDelete(kc, service, account) })
	if err != nil {
		return err
	}
	switch rc {
	case 0:
		return nil
	case errSecItemNotFound:
		return unlockedAfter(kc)
	default:
		return failure(kc, "delete an item", rc)
	}
}

// Accounts lists the accounts of service in this file, sorted. The state is
// re-checked afterwards, so a list taken while the file locked is exit 4.
func (f File) Accounts(service string) ([]string, error) {
	if err := checkItem(service, "-"); err != nil {
		return nil, err
	}
	kc, err := f.ready()
	if err != nil {
		return nil, err
	}
	defer cRelease(kc)
	accs, rc := cAccounts(kc, service)
	if rc != 0 {
		return nil, failure(kc, "list items", rc)
	}
	if err := unlockedAfter(kc); err != nil {
		return nil, err
	}
	for _, a := range accs {
		if checkItem(service, a) != nil {
			return nil, exit.New(exit.Local, "keychain: an item has an invalid account name")
		}
	}
	sort.Strings(accs)
	return accs, nil
}

// needTerminal refuses a typed-password path without a terminal: getpass(3)
// would fall back to stdin (/dev/null) and return an empty password.
func needTerminal() error {
	t, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return exit.New(exit.Usage, "keychain: typing the keychain password needs a terminal")
	}
	t.Close()
	return nil
}

// runSecurity runs /usr/bin/security for a typed password: getpass(3)
// prompts on and reads from /dev/tty (needTerminal checked that it exists);
// stdin is /dev/null and output is discarded.
func runSecurity(args ...string) error {
	cmd := exec.Command(securityTool, args...)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run()
}

// Create creates the keychain file. With a password (from the vault) it uses
// SecKeychainCreate; with nil, `security create-keychain <path>` prompts the
// person on the terminal. The new file is unlocked; call Configure next.
func (f File) Create(password []byte) error {
	absent, err := f.check()
	if err != nil {
		return err
	}
	if !absent {
		return exit.New(exit.Local, "keychain: the keychain file exists already")
	}
	if password == nil {
		if err := needTerminal(); err != nil {
			return err
		}
		if err := runSecurity("create-keychain", f.Path); err != nil {
			return exit.New(exit.Local, "keychain: creating the keychain file failed (security create-keychain)")
		}
		if err := f.refuseEmptyPassword(); err != nil {
			return err
		}
	} else {
		if len(password) == 0 {
			return exit.New(exit.Usage, "keychain: the keychain password is empty")
		}
		switch rc := cCreate(f.Path, password); rc {
		case 0:
		case errSecDuplicateKeychain:
			return exit.New(exit.Local, "keychain: the keychain file exists already")
		default:
			return osErr("create the keychain file", rc)
		}
	}
	st, err := f.Status()
	if err != nil {
		return err
	}
	if st != kv.Unlocked {
		return exit.New(exit.Local, "keychain: the new keychain file is not unlocked")
	}
	return nil
}

// emptyPassword reports whether the unlocked file's password is empty: an
// unlock attempt with the empty password on the unlocked file verifies it
// without locking (observed: errSecAuthFailed for any other password, and the
// file stays unlocked). getpass returns "" at EOF, and `security
// create-keychain` accepts two empty entries.
func emptyPassword(kc ref) (bool, error) {
	switch rc := cUnlock(kc, []byte{}); rc {
	case errSecAuthFailed:
		return false, nil
	case 0:
		return true, nil
	default:
		return false, osErr("verify that the keychain password is not empty", rc)
	}
}

// refuseEmptyPassword deletes a just-created file whose password is empty or
// cannot be verified.
func (f File) refuseEmptyPassword() error {
	kc, err := f.open()
	if err != nil {
		return err
	}
	defer cRelease(kc)
	empty, verr := emptyPassword(kc)
	if verr == nil && !empty {
		return nil
	}
	if rc := cDeleteKeychain(kc); rc != 0 {
		return exit.New(exit.Local, "keychain: the new keychain file has an empty or unverifiable password and could NOT be removed (%s); remove it with security delete-keychain before running setup again", osStatus(rc))
	}
	if verr != nil {
		return exit.New(exit.Local, "keychain: cannot verify that the keychain password is not empty; the new keychain file was removed")
	}
	return exit.New(exit.Usage, "keychain: the keychain password is empty; the keychain file was removed, run setup again")
}

// Configure sets no auto-lock interval and no lock on sleep (SPEC A6),
// confirmed by reading the settings back, and removes the file from the
// user's keychain search list. The file must be unlocked.
func (f File) Configure() error {
	kc, err := f.open()
	if err != nil {
		return err
	}
	defer cRelease(kc)
	st, err := statusOf(kc)
	if err != nil {
		return err
	}
	if st != kv.Unlocked {
		return lockedErr(st)
	}
	// A file left with an empty password (an interrupted typed create) is
	// refused before setup imports anything into it.
	if empty, err := emptyPassword(kc); err != nil {
		return err
	} else if empty {
		return exit.New(exit.Usage, "keychain: the keychain file has an empty password; remove it with security delete-keychain and run setup again")
	}
	switch rc := cConfigure(kc); rc {
	case 0:
	case kcMismatch:
		return exit.New(exit.Local, "keychain: the keychain file's settings read back differ from the settings written")
	default:
		return failure(kc, "set the keychain file's settings", rc)
	}
	list, err := userSearchList()
	if err != nil {
		return err
	}
	var keep []string
	for _, p := range list {
		if !f.is(p) {
			keep = append(keep, p)
		}
	}
	if len(keep) == len(list) {
		return nil
	}
	args := append([]string{"list-keychains", "-d", "user", "-s"}, keep...)
	if exec.Command(securityTool, args...).Run() != nil {
		return exit.New(exit.Local, "keychain: cannot remove the keychain file from the user's search list")
	}
	after, err := userSearchList()
	if err != nil {
		return err
	}
	if len(after) != len(keep) {
		return exit.New(exit.Local, "keychain: the user's search list read back differs from the list written")
	}
	for i := range keep {
		if after[i] != keep[i] {
			return exit.New(exit.Local, "keychain: the user's search list read back differs from the list written")
		}
	}
	return nil
}

// is reports whether the search-list entry p names this file. The domain path
// itself is never resolved (a symlink there would match its target); only its
// parent directory is, and p is resolved through symlinks.
func (f File) is(p string) bool {
	if p == f.Path {
		return true
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(f.Path))
	if err != nil {
		return false
	}
	own := filepath.Join(dir, filepath.Base(f.Path))
	a, err := filepath.EvalSymlinks(p)
	return p == own || (err == nil && a == own)
}

// userSearchList reads `security list-keychains -d user` (one quoted path per
// line). The framework's in-process copy of the list is cached for the
// process's lifetime and misses changes by other processes (observed), so
// the list is read and written with /usr/bin/security. Any other output
// shape is exit 9, so an unparsed list is never written back.
func userSearchList() ([]string, error) {
	cmd := exec.Command(securityTool, "list-keychains", "-d", "user")
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, &stdout, &stderr
	if cmd.Run() != nil {
		return nil, exit.New(exit.Local, "keychain: cannot read the user's keychain search list")
	}
	return parseSearchList(stdout.Bytes(), stderr.Bytes())
}

// parseSearchList parses list-keychains output. Anything on stderr (security
// reports an entry it cannot resolve there and omits it from stdout) or any
// other shape is exit 9, so a partial list is never written back.
func parseSearchList(stdout, stderr []byte) ([]string, error) {
	if len(bytes.TrimSpace(stderr)) != 0 {
		return nil, exit.New(exit.Local, "keychain: security reported a problem with the user's keychain search list")
	}
	var list []string
	for _, line := range strings.Split(string(stdout), "\n") {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			continue
		}
		if len(line) < 2 || line[0] != '"' || line[len(line)-1] != '"' {
			return nil, exit.New(exit.Local, "keychain: the user's keychain search list has an unexpected shape")
		}
		list = append(list, line[1:len(line)-1])
	}
	return list, nil
}

// InSearchList reports whether the file is in the user's keychain search list.
func (f File) InSearchList() (bool, error) {
	if _, err := f.check(); err != nil {
		return false, err
	}
	list, err := userSearchList()
	if err != nil {
		return false, err
	}
	for _, p := range list {
		if f.is(p) {
			return true, nil
		}
	}
	return false, nil
}

// Unlock unlocks the file: with a password (from the vault) in-process; with
// nil, `security unlock-keychain <path>` prompts the person on the terminal.
// A refused password is exit 4 (the file stays locked).
func (f File) Unlock(password []byte) error {
	kc, err := f.open()
	if err != nil {
		return err
	}
	defer cRelease(kc)
	st, err := statusOf(kc)
	if err != nil {
		return err
	}
	switch st {
	case kv.Missing:
		return lockedErr(st)
	case kv.Unlocked:
		return nil // nothing to do; never prompt needlessly
	}
	if password == nil {
		if err := needTerminal(); err != nil {
			return err
		}
		if runSecurity("unlock-keychain", f.Path) != nil {
			return exit.New(exit.Locked, "keychain: unlocking the keychain file failed; it stays locked")
		}
	} else {
		if len(password) == 0 {
			return exit.New(exit.Usage, "keychain: the keychain password is empty")
		}
		switch rc := cUnlock(kc, password); rc {
		case 0:
		case errSecAuthFailed:
			return exit.New(exit.Locked, "keychain: the keychain password was not accepted; the file stays locked")
		default:
			return failure(kc, "unlock the keychain file", rc)
		}
	}
	if err := unlockedAfter(kc); err != nil {
		return exit.New(exit.Locked, "keychain: the keychain file is not unlocked after unlocking it")
	}
	return nil
}

// Lock locks the file.
func (f File) Lock() error {
	kc, err := f.open()
	if err != nil {
		return err
	}
	defer cRelease(kc)
	st, err := statusOf(kc)
	if err != nil {
		return err
	}
	if st == kv.Missing {
		return lockedErr(st)
	}
	if rc := cLock(kc); rc != 0 {
		return osErr("lock the keychain file", rc)
	}
	return nil
}
