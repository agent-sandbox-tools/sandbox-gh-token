// Package logx writes the S-2 log: one JSON object per line with exactly the
// fields timestamp, domain, binding ID, action, outcome, exit code, display
// fingerprint and expires_at. Nothing else, and no free text: every field is
// checked against its grammar or closed set (see Write).
package logx

import (
	"encoding/json"
	"os"
	"regexp"
	"syscall"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Outcome is the S-2 outcome, a closed set.
type Outcome string

const (
	OK            Outcome = "ok"
	Verified      Outcome = "verified"
	Reused        Outcome = "reused"
	Rejected      Outcome = "rejected"
	Inconclusive  Outcome = "inconclusive"
	Revoked       Outcome = "revoked"
	RevokePending Outcome = "revoke-pending"
	Refused       Outcome = "refused"
	Failed        Outcome = "failed"
)

func (o Outcome) valid() bool {
	switch o {
	case OK, Verified, Reused, Rejected, Inconclusive, Revoked, RevokePending, Refused, Failed:
		return true
	}
	return false
}

// Entry is one log line. Action is one of the actions below; FP is an 8-hex display
// fingerprint or empty; Exit is an exit code (0-9).
type Entry struct {
	Domain, BindingID, Action string
	Outcome                   Outcome
	Exit                      int
	FP                        string
	ExpiresAt                 *time.Time
}

// actions is the closed set of log actions: the commands of SPEC 8.1 and the
// lifecycle steps of 6.4. "log" is reserved for the refused-entry line.
var actions = map[string]bool{
	"setup": true, "unlock": true, "lock": true, "agent": true, "auth": true,
	"register": true, "token": true, "close": true, "reap": true, "status": true,
	"ls": true, "doctor": true,
	"reserve": true, "pin": true, "mint": true, "verify": true, "emit": true,
	"attach": true, "activate": true, "detach": true, "stop": true, "revoke": true,
	"floor": true, // the 30-minute floor right before emission (6.4 token step 5)
}

type line struct {
	Timestamp   string  `json:"timestamp"`
	Domain      string  `json:"domain"`
	BindingID   string  `json:"binding_id"`
	Action      string  `json:"action"`
	Outcome     Outcome `json:"outcome"`
	ExitCode    int     `json:"exit_code"`
	Fingerprint string  `json:"fingerprint"`
	ExpiresAt   *string `json:"expires_at"`
}

var fpRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

// Logger appends to one log file. The zero value and a nil *Logger discard.
type Logger struct{ path string }

// Open returns a logger for path; the file is created 0600 on the first Write.
func Open(path string) *Logger { return &Logger{path: path} }

// Write appends e. It never fails the command: errors are ignored. An entry
// with any field outside its grammar or closed set is a programming error and
// is replaced by a fixed line (action "log", outcome "refused", exit code 9,
// keeping only a valid domain and binding ID), so caller-supplied free text
// never reaches the log and every line holds only S-2 values.
func (l *Logger) Write(e Entry) {
	if l == nil || l.path == "" {
		return
	}
	ln := line{Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	domainOK, idOK := names.Domain(e.Domain) == nil, names.BindingID(e.BindingID) == nil
	if domainOK {
		ln.Domain = e.Domain
	}
	if idOK {
		ln.BindingID = e.BindingID
	}
	if (domainOK || e.Domain == "") && (idOK || e.BindingID == "") && actions[e.Action] && e.Outcome.valid() &&
		e.Exit >= 0 && e.Exit <= 9 && (e.FP == "" || fpRe.MatchString(e.FP)) {
		ln.Action, ln.Outcome, ln.ExitCode, ln.Fingerprint = e.Action, e.Outcome, e.Exit, e.FP
		if e.ExpiresAt != nil {
			s := e.ExpiresAt.UTC().Format(time.RFC3339)
			ln.ExpiresAt = &s
		}
	} else {
		ln.Action, ln.Outcome, ln.ExitCode = "log", Refused, 9
	}
	b, err := json.Marshal(ln)
	if err != nil {
		return
	}
	b = append(b, '\n')
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return
	}
	if fi.Mode().Perm() != 0o600 && f.Chmod(0o600) != nil {
		return
	}
	f.Write(b) // one write per line: O_APPEND keeps lines whole across processes
}
