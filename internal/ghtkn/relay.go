package ghtkn

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"sync"
)

// withheldLine replaces every line of ghtkn output that is not on the
// allowlist (a run of such lines gives one).
const withheldLine = "ghtkn output withheld\n"

// maxRelayLine bounds a buffered line; a longer one is withheld.
const maxRelayLine = 4096

// tint's line in ghtkn 0.4.3: "<Mon> <day> hh:mm:ss.mmm INF <message>
// program=ghtkn version=0.4.3 <record attributes>" (the logger's own
// attributes come before the record's, tint/handler.go:276-285).
const infPrefix = `^[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} INF `
const infTail = ` program=ghtkn version=0\.4\.3`

// Allowlists from docs/ghtkn-0.4.3-messages.md ("Prompts and the relay
// allowlist"). Every entry is anchored and matched after ANSI stripping.
var (
	unlockAllow = []*regexp.Regexp{
		regexp.MustCompile(`^Enter the agent passphrase: $`),
		regexp.MustCompile(`^Enter a new agent passphrase: $`),
		regexp.MustCompile(`^Confirm the agent passphrase: $`),
		regexp.MustCompile(infPrefix + `refresh tokens will be enabled for this agent` + infTail + `$`),
		regexp.MustCompile(infPrefix + `ghtkn agent unlocked` + infTail + ` refresh_token_enabled=(?:true|false)$`),
		regexp.MustCompile(infPrefix + `ghtkn agent is already unlocked` + infTail + ` refresh_token_enabled=(?:true|false)$`),
	}
	authCommon = []*regexp.Regexp{
		regexp.MustCompile(`^The application uses the device flow to generate your GitHub User Access Token\.$`),
		regexp.MustCompile(`^Copy your one-time code: [A-Z0-9]{4}-[A-Z0-9]{4}$`),
		regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`),
		regexp.MustCompile(`^This code is valid until [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})$`),
		regexp.MustCompile(`^Open the following URL in your browser and enter the one-time code above:$`),
		regexp.MustCompile(`^https://github\.com/login/device(?:\?skip_account_picker=true)?$`),
		regexp.MustCompile(`^WARNING: ghtkn agent: a still-valid refresh token failed to refresh for GitHub App [A-Za-z0-9._-]{1,100}\. ` +
			`This can happen if the refresh token was leaked and used from elsewhere, or the app's authorization was revoked\. ` +
			`If you did not expect this, treat it as a possible security incident: revoke this app's tokens, or suspend or uninstall the GitHub App\.$`),
	}
)

// authAllow is the auth allowlist; the "App Name:" line must name app exactly.
func authAllow(app string) []*regexp.Regexp {
	return append([]*regexp.Regexp{regexp.MustCompile(`^App Name: ` + regexp.QuoteMeta(app) + `$`)}, authCommon...)
}

// lockedWriter serializes the stdout and stderr relays onto one terminal.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func allowed(allow []*regexp.Regexp, s string) bool {
	for _, re := range allow {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// relay forwards ghtkn output from src to dst: only lines that match an
// allowlist entry after ANSI stripping, and only their stripped text. A
// partial line that ends in ": " and matches (a prompt waiting for input) is
// forwarded at once, without waiting for its newline. Every other line is
// replaced by one withheldLine (consecutive ones by a single one). Write
// errors on dst are ignored; src is read to EOF.
func relay(src io.Reader, dst io.Writer, allow []*regexp.Regexp) {
	var (
		pend         []byte
		lastWithheld bool
		skipToEOL    bool // inside an over-long line, already withheld
		promptOpen   bool // a prompt was forwarded; its line is still open
		buf          = make([]byte, 4096)
	)
	withhold := func() {
		if !lastWithheld {
			io.WriteString(dst, withheldLine)
			lastWithheld = true
		}
	}
	emit := func(line []byte) {
		if promptOpen {
			// The rest of a prompt's line: normally empty (ghtkn prints the
			// newline after reading the passphrase).
			promptOpen = false
			io.WriteString(dst, "\n")
			if len(bytes.TrimSuffix(line, []byte("\r"))) == 0 {
				return
			}
		}
		s := stripANSI(strings.TrimSuffix(string(line), "\r"))
		if s == "" || allowed(allow, s) {
			io.WriteString(dst, s+"\n")
			lastWithheld = false
			return
		}
		withhold()
	}
	for {
		n, err := src.Read(buf)
		data := buf[:n]
		for len(data) > 0 {
			if skipToEOL {
				i := bytes.IndexByte(data, '\n')
				if i < 0 {
					data = nil
					break
				}
				data = data[i+1:]
				skipToEOL = false
				continue
			}
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				pend = append(pend, data...)
				data = nil
				break
			}
			line := append(pend, data[:i]...)
			pend = nil
			data = data[i+1:]
			emit(line)
		}
		if len(pend) > maxRelayLine {
			pend = nil
			promptOpen = false
			skipToEOL = true
			withhold()
		} else if len(pend) > 0 && !promptOpen {
			if s := stripANSI(string(pend)); strings.HasSuffix(s, ": ") && allowed(allow, s) {
				io.WriteString(dst, s)
				lastWithheld = false
				promptOpen = true
				pend = nil
			}
		}
		if err != nil {
			break
		}
	}
	if len(pend) > 0 && !skipToEOL {
		emit(pend)
	} else if promptOpen {
		io.WriteString(dst, "\n")
	}
}
