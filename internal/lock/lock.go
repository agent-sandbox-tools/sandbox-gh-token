// Package lock holds the flock(2) locks of SPEC 6.4 and 9.2.
//
// Order (a contract, tested where the locks are taken): configuration →
// lifecycle → binding → ledger. The configuration lock of a domain is
// taken exclusively by setup and shared by
// register from reading the configuration until stage reserved is
// committed, so setup's retention never runs between the two. A lifecycle lock per sandbox name serializes register, close, reap
// and status for that name; a binding lock serializes token and the state
// changes of one binding and is never held while waiting for sbx; the ledger
// lock of a domain is held only around one ledger read or write, never during
// GitHub I/O.
//
// Lock files are regular files of the current user, kept at 0600 (another mode
// is repaired), and never deleted (a stable path is what makes flock
// exclusive). Acquisition blocks until the lock is
// free. Locks are per open file, so two holders in one process exclude each
// other too. The directory must already exist (fsx.EnsureDir).
package lock

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Kind says which lock a Lock is.
type Kind string

const (
	KindLifecycle Kind = "lifecycle"
	KindBinding   Kind = "binding"
	KindLedger    Kind = "ledger"
	KindConfig    Kind = "configuration"
)

// Lock is a held lock.
type Lock struct {
	f    *os.File
	name string
	kind Kind
	path string
}

// Name is the sandbox name (lifecycle), the binding ID (binding) or "ledger".
func (l *Lock) Name() string { return l.name }

// Kind is the lock's kind.
func (l *Lock) Kind() Kind { return l.kind }

// Lifecycle takes dir/<sandbox>.lock (dir: the owner root's locks directory).
func Lifecycle(dir, sandbox string) (*Lock, error) {
	if err := names.Sandbox(sandbox); err != nil {
		return nil, err
	}
	return acquire(dir, sandbox, KindLifecycle)
}

// Binding takes dir/<binding ID>.lock (dir: the domain's locks directory).
func Binding(dir, id string) (*Lock, error) {
	if err := names.BindingID(id); err != nil {
		return nil, err
	}
	return acquire(dir, id, KindBinding)
}

// Ledger takes dir/ledger.lock (dir: the domain's locks directory).
func Ledger(dir string) (*Lock, error) {
	return acquire(dir, "ledger", KindLedger)
}

// Config takes dir/.config.<domain>.lock (dir: the owner root's locks
// directory; the leading dot keeps it apart from every sandbox name),
// shared or exclusive.
func Config(dir, domain string, shared bool) (*Lock, error) {
	if err := names.Domain(domain); err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if shared {
		how = syscall.LOCK_SH
	}
	return acquireAs(dir, ".config."+domain, KindConfig, how)
}

// create publishes a new lock file atomically: it is created under a
// temporary name, set to 0600 and only then linked to its stable path, so the
// stable path never shows a file with another mode, whatever the umask, even
// if the creator dies. A creator that dies before the link leaves a stray
// ".tmp-lock.*" file, which nothing uses.
func create(path string) error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".tmp-lock."+hex.EncodeToString(b[:]))
	f, err := os.OpenFile(tmp, os.O_RDONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	err = f.Chmod(0o600)
	f.Close()
	if err != nil {
		return err
	}
	hooks.Fault("lock-created")
	if err := os.Link(tmp, path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// open opens the lock file, creating it first if absent. flock(2) needs no
// write access, so it is opened read-only. An existing regular file of the
// current user with another mode is repaired to 0600.
func open(path string) (*os.File, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := create(path); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || int(st.Uid) != os.Getuid() {
		f.Close()
		return nil, errors.New("not a regular file of the current user")
	}
	if fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}

func acquire(dir, name string, kind Kind) (*Lock, error) {
	return acquireAs(dir, name, kind, syscall.LOCK_EX)
}

func acquireAs(dir, name string, kind Kind, how int) (*Lock, error) {
	f, err := open(filepath.Join(dir, name+".lock"))
	if err != nil {
		return nil, exit.New(exit.Local, "cannot open the %s lock (it must be a regular file of the current user)", kind)
	}
	for {
		err = syscall.Flock(int(f.Fd()), how)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, exit.New(exit.Local, "cannot take the %s lock", kind)
	}
	return &Lock{f: f, name: name, kind: kind, path: filepath.Join(dir, name+".lock")}, nil
}

// Path is the lock file's path.
func (l *Lock) Path() string { return l.path }

// Held reports whether l is a lock that has not been released.
func (l *Lock) Held() bool { return l != nil && l.f != nil }

// Release unlocks; calling it again is a no-op. The lock file stays.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	l.f.Close()
	l.f = nil
}
