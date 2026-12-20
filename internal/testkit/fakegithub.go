package testkit

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Request is one request the fake received.
type Request struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   []byte
}

// FakeGitHub is a TLS server standing in for api.github.com. Tests install a
// handler per scenario; every request is counted and recorded.
type FakeGitHub struct {
	srv  *httptest.Server
	mu   sync.Mutex
	h    http.Handler
	hits map[string]int
	reqs []Request
}

// NewFakeGitHub starts the fake; it is closed when the test ends. Unknown
// requests answer 404 until SetHandler is called.
func NewFakeGitHub(t testing.TB) *FakeGitHub {
	f := &FakeGitHub{hits: map[string]int{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *FakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
	}
	r.Body = io.NopCloser(bytes.NewReader(body)) // the handler reads it again
	f.mu.Lock()
	f.hits[r.URL.Path]++
	f.reqs = append(f.reqs, Request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body})
	h := f.h
	f.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

// SetHandler replaces the scenario handler.
func (f *FakeGitHub) SetHandler(h http.HandlerFunc) {
	f.mu.Lock()
	f.h = h
	f.mu.Unlock()
}

// URL is the base URL (https://127.0.0.1:port), without trailing slash.
func (f *FakeGitHub) URL() string { return f.srv.URL }

// Client trusts the fake's certificate, has a 15 s timeout and does not follow
// redirects, like the production client.
func (f *FakeGitHub) Client() *http.Client {
	return &http.Client{
		Transport: f.srv.Client().Transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Hits is the number of requests seen for an exact path.
func (f *FakeGitHub) Hits(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

// Requests returns a copy of the request log.
func (f *FakeGitHub) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.reqs...)
}

// WriteCA writes the fake's certificate as a PEM file in dir and returns its
// path (for the github_ca test hook).
func (f *FakeGitHub) WriteCA(t testing.TB, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "ca.pem")
	var pool []byte
	for _, c := range f.srv.TLS.Certificates {
		for _, der := range c.Certificate {
			if _, err := x509.ParseCertificate(der); err == nil {
				pool = append(pool, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
			}
		}
	}
	if err := os.WriteFile(p, pool, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
