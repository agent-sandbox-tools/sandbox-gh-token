// Package github is the pinned REST client: the only place the tool talks to
// GitHub (S-3). Response text (bodies, headers, messages) is used for
// classification only and never leaves the package.
package github

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
)

// APIBase is the only GitHub API origin; there is no configuration key.
const APIBase = "https://api.github.com"

const (
	maxBody = 10 << 20
	timeout = 15 * time.Second
)

// Client talks to one base URL. Production uses APIBase; tests inject a fake.
type Client struct {
	base string
	hc   *http.Client
}

// New builds a client for base (no trailing slash) using hc.
func New(base string, hc *http.Client) *Client {
	return &Client{base: strings.TrimRight(base, "/"), hc: hc}
}

// NewDefault is the production client. A testhooks build may override the base
// URL (github_base) and add a trusted CA (github_ca); release builds cannot.
func NewDefault() *Client {
	base := APIBase
	if v, ok := hooks.Override("github_base"); ok && v != "" {
		base = v
	}
	return New(base, HTTPClient())
}

// HTTPClient has a 15 s timeout, follows no redirects and verifies TLS against
// the system roots (plus the github_ca hook file in testhooks builds).
func HTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// HTTP/1.1 only: Go's HTTP/2 debug logging (GODEBUG=http2debug) would print
	// Authorization values and frames, and the daemon's environment is not ours.
	// No proxy: an environment variable must not act as a configuration key (S-3).
	tr.Proxy = nil
	tr.ForceAttemptHTTP2 = false
	// No idle connections: net/http logs raw bytes of unsolicited data on one.
	tr.DisableKeepAlives = true
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if p, ok := hooks.Override("github_ca"); ok && p != "" {
		if pemBytes, err := os.ReadFile(p); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pemBytes) {
				cfg.RootCAs = pool
			}
		}
		if cfg.RootCAs == nil {
			cfg.RootCAs = x509.NewCertPool() // unusable CA file: trust nothing
		}
	}
	tr.TLSClientConfig = cfg
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type reply struct {
	res  Result
	hdr  http.Header
	body []byte // possibly partial when err != nil
}

// do performs one request; want is the one status that counts as OK (any other
// 2xx is Other). The returned error is fixed text; it carries no text from the
// transport or the response. On a body read failure the bytes read so far are
// returned with the class of the status line, so a caller can still recover a
// credential it already received.
func (c *Client) do(ctx context.Context, method, target string, setAuth func(*http.Request), body []byte, want int) (reply, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return reply{res: Result{Class: Other}}, exit.New(exit.Local, "github: cannot build request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	setAuth(req)
	resp, err := c.hc.Do(req)
	if err != nil {
		return reply{res: Result{Class: Unavailable}}, exit.New(exit.Unavailable, "github: request failed (transport error or timeout)")
	}
	defer resp.Body.Close()
	b, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	over := len(b) > maxBody
	if over {
		b = b[:maxBody]
	}
	res := classify(resp.StatusCode, resp.Header, b)
	if res.Class == OK && resp.StatusCode != want {
		res.Class = Other
	}
	rp := reply{res: res, hdr: resp.Header, body: b}
	switch {
	case rerr != nil:
		return rp, exit.New(exit.Unavailable, "github: response read failed (status %d)", resp.StatusCode)
	case over:
		return rp, exit.New(exit.Unavailable, "github: response exceeds 10 MiB (status %d)", resp.StatusCode)
	}
	return rp, nil
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func basic(clientID string, secret []byte) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(clientID, string(secret)) }
}

func esc(s string) string { return url.PathEscape(s) }
