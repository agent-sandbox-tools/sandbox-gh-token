package ghtkn

import (
	"regexp"
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// ANSI and C1 control sequences, as in exit.Sanitize: ghtkn 0.4.3 colours its
// log lines even into a pipe (docs/ghtkn-0.4.3-messages.md, "Output format").
var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b[\]P^_X][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[ -/]*[0-~]`)
	c1     = strings.NewReplacer("\u009b", "\x1b[", "\u009d", "\x1b]", "\u0090", "\x1bP", "\u0098", "\x1bX", "\u009e", "\x1b^", "\u009f", "\x1b_", "\u009c", "\x1b\\")
)

// stripANSI removes terminal escape sequences; other control characters stay.
func stripANSI(s string) string {
	return ansiRe.ReplaceAllString(c1.Replace(s), "")
}

// rule is one exact phrase of ghtkn 0.4.3 (lower case) and what it means.
type rule struct {
	phrase string
	re     *regexp.Regexp // used instead of phrase when set
	code   exit.Code
	msg    string
}

// Messages: fixed text only; ghtkn's own text never reaches them.
const (
	msgAgentDown      = "the domain's ghtkn agent is not running or not reachable: run `agent start` and `unlock` for this domain"
	msgAgentLocked    = "the domain's ghtkn agent is locked: run `unlock` for this domain"
	msgWrongPass      = "wrong passphrase: the domain's ghtkn agent stays locked"
	msgNoAuth         = "ghtkn has no usable token for this App and no usable refresh token. If an `auth` is pending or was aborted in the last 15 minutes, finish it or wait up to 15 minutes; if refresh is disabled in the agent, run `lock`, then `unlock`; otherwise run `auth` for this account"
	msgIncident       = "ghtkn could not refresh the parent token (GitHub unavailable, or the authorization was revoked): retry later, and run `auth` for this account if it persists"
	msgGitHubDown     = "ghtkn could not reach GitHub: retry later"
	msgPassMismatch   = "the two passphrases differ: run `unlock` again"
	msgUnclassified   = "ghtkn returned an error this tool does not classify"
	msgTimeout        = "ghtkn did not answer in time"
	msgNotToken       = "ghtkn get returned output that is not a single user token"
	msgNotRunnable    = "ghtkn could not be run"
	msgStatusUnknown  = "the ghtkn agent's status could not be read"
	msgVersionUnknown = "the ghtkn version could not be read (ghtkn --version)"
	msgStartFailed    = "the ghtkn agent did not start"
	msgStopFailed     = "the ghtkn agent did not stop"
	msgBadApp         = "the ghtkn App name must not be empty, start with '-', or contain whitespace or control characters"
	msgSocketLong     = "the ghtkn agent socket path is longer than 103 bytes (the macOS limit for a Unix socket)"
	msgBadPaths       = "the ghtkn paths must be absolute"
	msgNoTerminal     = "this command needs a terminal"
	msgAuthPending    = "the device code shown stays pending in the agent until it expires (about 15 minutes); until then `token` may report \"run auth\""
	msgAuthBusy       = "an `auth` (or another ghtkn call) of this domain is in progress: finish or cancel it first"
	msgBusy           = "another ghtkn call of this domain (auth, a refresh or a lock) is still running: retry later"
)

// rules in precedence order: the incident warning comes before the
// no-authorization text that follows it (SPEC 8.3: incident warnings are 7).
// Sources are in docs/ghtkn-0.4.3-messages.md.
// Each phrase includes the context ghtkn wraps it in, so a path or other text
// that merely contains a key word does not match.
var rules = []rule{
	{phrase: "warning: ghtkn agent: a still-valid refresh token failed to refresh for github app", code: exit.Unavailable, msg: msgIncident},
	{phrase: "start the device flow: send a request for device code", code: exit.Unavailable, msg: msgGitHubDown},
	{phrase: "start the device flow: read response body", code: exit.Unavailable, msg: msgGitHubDown},
	{re: regexp.MustCompile(`start the device flow: status code isn't 200 \((?:5[0-9][0-9]|429)\)`), code: exit.Unavailable, msg: msgGitHubDown},
	{phrase: "the ghtkn agent is locked. unlocking it requires a passphrase", code: exit.Locked, msg: msgAgentLocked},
	{phrase: "the ghtkn agent is not running; run 'ghtkn agent start'", code: exit.Locked, msg: msgAgentDown},
	{phrase: "connect to the ghtkn agent: ", code: exit.Locked, msg: msgAgentDown},
	{phrase: "unlock the agent: incorrect passphrase", code: exit.Locked, msg: msgWrongPass},
	{phrase: "no valid github app user access token is available, and none could be obtained without asking you", code: exit.Rejected, msg: msgNoAuth},
	{phrase: "passphrases do not match", code: exit.Local, msg: msgPassMismatch},
}

// classify maps ghtkn's stderr to an exit code and a fixed message, using only
// the exact phrases of ghtkn 0.4.3 (case-insensitive, ANSI stripped). Anything
// else is exit 9; nothing ambiguous is ever 5.
func classify(stderr string) (exit.Code, string) {
	s := strings.ToLower(stripANSI(stderr))
	for _, r := range rules {
		if r.re != nil {
			if r.re.MatchString(s) {
				return r.code, r.msg
			}
		} else if strings.Contains(s, r.phrase) {
			return r.code, r.msg
		}
	}
	return exit.Local, msgUnclassified
}

// Classify maps ghtkn 0.4.3's stderr to an exit code (SPEC 8.3).
func Classify(stderr string) exit.Code {
	c, _ := classify(stderr)
	return c
}

// failure builds the error for a failed ghtkn command from its stderr.
func failure(op, stderr string) *exit.Error {
	c, m := classify(stderr)
	return exit.New(c, "ghtkn %s: %s", op, m)
}

// fixedMessages lists every message the adapter can return (for tests).
func fixedMessages() []string {
	var out []string
	for _, op := range []string{"get", "agent start", "agent stop", "agent status", "agent lock", "agent unlock", "auth", "--version"} {
		for _, m := range []string{msgAgentDown, msgAgentLocked, msgWrongPass, msgNoAuth, msgIncident, msgGitHubDown, msgPassMismatch, msgUnclassified, msgTimeout, msgNotRunnable, msgBusy, msgAuthBusy} {
			out = append(out, "ghtkn "+op+": "+m)
		}
	}
	return append(out, msgNotToken, msgStatusUnknown, msgVersionUnknown, msgStartFailed, msgStopFailed, msgBadApp, msgSocketLong, msgBadPaths, msgNoTerminal, msgBusy)
}
