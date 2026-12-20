package github_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

func setup(t *testing.T, h http.HandlerFunc) (*testkit.FakeGitHub, *github.Client) {
	f := testkit.NewFakeGitHub(t)
	f.SetHandler(h)
	return f, github.New(f.URL(), f.Client())
}

func status(code int, hdr map[string]string, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}
}

func TestClassify(t *testing.T) {
	const notInParent = `{"message":"There is at least one repository that does not exist or is not accessible to the parent installation."}`
	cases := []struct {
		name   string
		h      http.HandlerFunc
		class  github.Class
		notIn  bool
		status int
	}{
		{"500", status(500, nil, ""), github.Unavailable, false, 500},
		{"502", status(502, nil, ""), github.Unavailable, false, 502},
		{"429", status(429, nil, ""), github.RateLimited, false, 429},
		{"403 remaining 0", status(403, map[string]string{"X-RateLimit-Remaining": "0"}, `{"message":"x"}`), github.RateLimited, false, 403},
		{"403 retry-after", status(403, map[string]string{"Retry-After": "30"}, `{"message":"x"}`), github.RateLimited, false, 403},
		{"403 message", status(403, nil, `{"message":"You have exceeded a secondary rate limit."}`), github.RateLimited, false, 403},
		{"403 plain", status(403, nil, `{"message":"Resource not accessible"}`), github.Forbidden, false, 403},
		{"403 not in parent", status(403, nil, notInParent), github.Forbidden, true, 403},
		{"401", status(401, nil, `{"message":"Bad credentials"}`), github.Unauthorized, false, 401},
		{"404", status(404, nil, `{"message":"Not Found"}`), github.NotFound, false, 404},
		{"200 remaining 0", status(200, map[string]string{"X-RateLimit-Remaining": "0"}, `{"id":7}`), github.OK, false, 200},
		{"418", status(418, nil, ""), github.Other, false, 418},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := setup(t, tc.h)
			_, res, _ := c.GetUserID(context.Background(), testkit.CanaryParent)
			if res.Class != tc.class || res.NotInParentInstallation != tc.notIn || res.Status != tc.status {
				t.Fatalf("got %+v, want class %v notIn %v status %d", res, tc.class, tc.notIn, tc.status)
			}
		})
	}
	t.Run("not-in-parent via mint", func(t *testing.T) {
		_, c := setup(t, status(403, nil, notInParent))
		_, res, _ := c.MintScoped(context.Background(), "Iv1", []byte(testkit.CanaryClientSecret), testkit.CanaryParent, 1, []int64{1}, nil)
		if res.Class != github.Forbidden || !res.NotInParentInstallation {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("transport error", func(t *testing.T) {
		f := testkit.NewFakeGitHub(t)
		_, res, err := github.New("https://127.0.0.1:1", f.Client()).GetUserID(context.Background(), "t")
		if res.Class != github.Unavailable || err == nil {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) })
		hc := f.Client()
		hc.Timeout = 50 * time.Millisecond
		_, res, err := github.New(f.URL(), hc).GetUserID(context.Background(), "t")
		if res.Class != github.Unavailable || err == nil {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("redirect not followed", func(t *testing.T) {
		other := testkit.NewFakeGitHub(t)
		_, c := setup(t, status(301, map[string]string{"Location": other.URL() + "/user"}, ""))
		_, res, _ := c.GetUserID(context.Background(), "t")
		if res.Class != github.Redirect || res.Status != 301 {
			t.Fatalf("%+v", res)
		}
		if n := len(other.Requests()); n != 0 {
			t.Fatalf("target contacted %d times", n)
		}
	})
}

func TestHTTPClient(t *testing.T) {
	hc := github.HTTPClient()
	if hc.Timeout != 15*time.Second {
		t.Fatalf("timeout %v", hc.Timeout)
	}
	tr := hc.Transport.(*http.Transport)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("https_proxy", "http://127.0.0.1:9")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:9")
	if tr.Proxy != nil {
		preq, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
		pu, perr := tr.Proxy(preq)
		t.Fatalf("a proxy function is set (env must not choose the route): %v %v", pu, perr)
	}
	if !tr.DisableKeepAlives {
		t.Fatal("keep-alives must be off (unsolicited idle-connection data is logged raw by net/http)")
	}
	if tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 || tr.ForceAttemptHTTP2 || tr.Protocols == nil || tr.Protocols.HTTP2() {
		t.Fatal("HTTP/2 must be disabled (its debug logging would print credentials)")
	}
	req, _ := http.NewRequest("GET", "https://x/", nil)
	if err := hc.CheckRedirect(req, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirects followed: %v", err)
	}
	f := testkit.NewFakeGitHub(t) // certificate not in the system roots: verification must fail
	resp, err := hc.Get(f.URL())
	if err == nil {
		resp.Body.Close()
		t.Fatal("untrusted certificate accepted")
	}
}

type page struct {
	items []int64
	total int
	next  string
}

func pagesHandler(key string, pages []page, omitTotalAt int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := 1
		fmt.Sscan(r.URL.Query().Get("page"), &p)
		pg := pages[p-1]
		if pg.next != "" {
			w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="next"`, pg.next))
		}
		var items []map[string]any
		for _, id := range pg.items {
			items = append(items, map[string]any{"id": id, "full_name": fmt.Sprintf("o/r%d", id), "private": true})
		}
		if key == "" {
			json.NewEncoder(w).Encode(items)
			return
		}
		m := map[string]any{key: items}
		if omitTotalAt != p {
			m["total_count"] = pg.total
		}
		json.NewEncoder(w).Encode(m)
	}
}

func ids(from, n int) []int64 {
	var o []int64
	for i := 0; i < n; i++ {
		o = append(o, int64(from+i))
	}
	return o
}

func threePages(f *testkit.FakeGitHub, total [3]int, counts [3]int) []page {
	nx := func(p int) string {
		return fmt.Sprintf("%s/user/installations/5/repositories?per_page=100&page=%d", f.URL(), p)
	}
	return []page{
		{ids(1, counts[0]), total[0], nx(2)},
		{ids(101, counts[1]), total[1], nx(3)},
		{ids(201, counts[2]), total[2], ""},
	}
}

func TestPagination(t *testing.T) {
	ctx := context.Background()
	run := func(t *testing.T, mk func(f *testkit.FakeGitHub) http.HandlerFunc) ([]github.Repo, github.Listing, github.Result, *testkit.FakeGitHub) {
		f := testkit.NewFakeGitHub(t)
		f.SetHandler(mk(f))
		repos, l, res, err := github.New(f.URL(), f.Client()).InstallationRepos(ctx, "p", 5)
		if err != nil {
			t.Fatal(err)
		}
		return repos, l, res, f
	}
	t.Run("complete", func(t *testing.T) {
		repos, l, res, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			return pagesHandler("repositories", threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 50}), 0)
		})
		if !l.Complete || l.Why != "" || len(repos) != 250 || res.Class != github.OK {
			t.Fatalf("%+v %d %+v", l, len(repos), res)
		}
		if !repos[0].Private || repos[0].FullName != "o/r1" || repos[0].ID != 1 {
			t.Fatalf("%+v", repos[0])
		}
	})
	t.Run("off-origin", func(t *testing.T) {
		other := testkit.NewFakeGitHub(t)
		_, l, _, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			pg := threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 50})
			pg[0].next = other.URL() + "/user/installations/5/repositories?page=2"
			return pagesHandler("repositories", pg, 0)
		})
		if l.Complete || l.Why != "off-origin" || len(other.Requests()) != 0 {
			t.Fatalf("%+v hits %d", l, len(other.Requests()))
		}
	})
	t.Run("prefix trick is off-origin", func(t *testing.T) {
		_, l, _, f := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			pg := threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 50})
			pg[0].next = f.URL() + ".evil.example/x"
			return pagesHandler("repositories", pg, 0)
		})
		if l.Why != "off-origin" || len(f.Requests()) != 1 {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("total changed", func(t *testing.T) {
		_, l, _, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			return pagesHandler("repositories", threePages(f, [3]int{250, 250, 251}, [3]int{100, 100, 50}), 0)
		})
		if l.Complete || l.Why != "total-count-changed" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("count mismatch", func(t *testing.T) {
		_, l, _, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			return pagesHandler("repositories", threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 49}), 0)
		})
		if l.Complete || l.Why != "count-mismatch" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("page failed", func(t *testing.T) {
		_, l, res, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			ok := pagesHandler("repositories", threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 50}), 0)
			return func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") == "2" {
					w.WriteHeader(502)
					return
				}
				ok(w, r)
			}
		})
		if l.Complete || l.Why != "page-failed" || res.Class != github.Unavailable {
			t.Fatalf("%+v %+v", l, res)
		}
	})
	t.Run("total missing", func(t *testing.T) {
		_, l, _, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			return pagesHandler("repositories", threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 50}), 2)
		})
		if l.Complete || l.Why != "total-count-missing" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("next loop", func(t *testing.T) {
		_, l, _, _ := run(t, func(f *testkit.FakeGitHub) http.HandlerFunc {
			pg := threePages(f, [3]int{250, 250, 250}, [3]int{100, 100, 50})
			pg[1].next = pg[0].next
			return pagesHandler("repositories", pg, 0)
		})
		if l.Complete || l.Why != "page-failed" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("private repos bare array needs no total", func(t *testing.T) {
		f := testkit.NewFakeGitHub(t)
		pg := []page{{ids(1, 100), 0, f.URL() + "/user/repos?visibility=private&per_page=100&page=2"}, {ids(101, 3), 0, ""}}
		f.SetHandler(pagesHandler("", pg, 0))
		repos, l, _, err := github.New(f.URL(), f.Client()).PrivateUserRepos(context.Background(), "c")
		if err != nil || !l.Complete || len(repos) != 103 {
			t.Fatalf("%v %+v %d", err, l, len(repos))
		}
		q := f.Requests()[0]
		if q.Path != "/user/repos" || !strings.Contains(q.Query, "visibility=private") || !strings.Contains(q.Query, "per_page=100") {
			t.Fatalf("%+v", q)
		}
		if got := q.Header.Get("Authorization"); got != "Bearer c" {
			t.Fatalf("auth %q", got)
		}
	})
}

func TestRequestHeaders(t *testing.T) {
	f, c := setup(t, status(200, nil, `{"id":42,"full_name":"o/r","private":true}`))
	r, res, err := c.GetRepo(context.Background(), "tok", "O", "R")
	if err != nil || res.Class != github.OK || r.ID != 42 || !r.Private || r.FullName != "o/r" {
		t.Fatalf("%v %+v %+v", err, res, r)
	}
	q := f.Requests()[0]
	if q.Path != "/repos/O/R" || q.Header.Get("Accept") != "application/vnd.github+json" ||
		q.Header.Get("X-GitHub-Api-Version") != "2022-11-28" || q.Header.Get("Authorization") != "Bearer tok" {
		t.Fatalf("%+v", q)
	}
}

func TestGetUserID(t *testing.T) {
	_, c := setup(t, status(200, nil, `{"id":3000003,"login":"x"}`))
	id, res, err := c.GetUserID(context.Background(), "t")
	if err != nil || id != 3000003 || res.Class != github.OK {
		t.Fatalf("%v %d %+v", err, id, res)
	}
}

func TestMintScopedRequest(t *testing.T) {
	f, c := setup(t, status(200, nil, fmt.Sprintf(`{"token":%q,"expires_at":"2030-01-02T03:04:05Z","installation":{"permissions":{"contents":"write","metadata":"read"}}}`, testkit.CanaryChild(1))))
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	s, res, err := c.MintScoped(context.Background(), "Iv23abc", []byte(testkit.CanaryClientSecret), testkit.CanaryParent, 1000001, []int64{11, 22, 33}, map[string]string{"contents": "write"})
	if err != nil || res.Class != github.OK {
		t.Fatalf("%v %+v", err, res)
	}
	if s.Token != testkit.CanaryChild(1) || !s.MetadataOK || s.ExpiresAt == nil || !s.ExpiresAt.Equal(exp) || s.Permissions["metadata"] != "read" || s.Permissions["contents"] != "write" {
		t.Fatalf("%+v", s)
	}
	q := f.Requests()[0]
	if q.Method != "POST" || q.Path != "/applications/Iv23abc/token/scoped" {
		t.Fatalf("%s %s", q.Method, q.Path)
	}
	req, _ := http.NewRequest("GET", "/", nil)
	req.Header = q.Header
	u, p, ok := req.BasicAuth()
	if !ok || u != "Iv23abc" || p != testkit.CanaryClientSecret {
		t.Fatalf("basic auth %q %v", u, ok)
	}
	var body struct {
		AccessToken   string            `json:"access_token"`
		TargetID      int64             `json:"target_id"`
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	dec := json.NewDecoder(bytes.NewReader(q.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.AccessToken != testkit.CanaryParent || body.TargetID != 1000001 || fmt.Sprint(body.RepositoryIDs) != "[11 22 33]" ||
		len(body.Permissions) != 1 || body.Permissions["contents"] != "write" {
		t.Fatalf("%+v", body)
	}
	if strings.Contains(q.Query, "ghu_") || strings.Contains(q.Path, testkit.CanaryClientSecret) {
		t.Fatal("secret in URL")
	}
}

func TestMintScopedMalformedMetadataKeepsToken(t *testing.T) {
	for name, body := range map[string]string{
		"garbage expiry":   `{"token":"%s","expires_at":"garbage","installation":{"permissions":{"metadata":"read"}}}`,
		"no expiry":        `{"token":"%s","installation":{"permissions":{"metadata":"read"}}}`,
		"no permissions":   `{"token":"%s","expires_at":"2030-01-02T03:04:05Z"}`,
		"bad permissions":  `{"token":"%s","expires_at":"2030-01-02T03:04:05Z","installation":{"permissions":[1]}}`,
		"non-string perms": `{"token":"%s","expires_at":"2030-01-02T03:04:05Z","installation":{"permissions":{"metadata":1}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, c := setup(t, status(200, nil, fmt.Sprintf(body, testkit.CanaryChild(2))))
			s, res, err := c.MintScoped(context.Background(), "Iv", []byte("s"), "p", 1, []int64{1}, nil)
			if err != nil || res.Class != github.OK || s.Token != testkit.CanaryChild(2) || s.MetadataOK {
				t.Fatalf("%v %+v %+v", err, res, s)
			}
		})
	}
	t.Run("no token", func(t *testing.T) {
		_, c := setup(t, status(200, nil, `{"expires_at":"2030-01-02T03:04:05Z"}`))
		s, _, err := c.MintScoped(context.Background(), "Iv", []byte("s"), "p", 1, []int64{1}, nil)
		if err == nil || s.Token != "" {
			t.Fatalf("%v %+v", err, s)
		}
	})
}

func TestDeleteToken(t *testing.T) {
	f, c := setup(t, status(204, nil, ""))
	res, err := c.DeleteToken(context.Background(), "Iv9", []byte(testkit.CanaryClientSecret), testkit.CanaryChild(3))
	if err != nil || res.Class != github.OK || res.Status != 204 {
		t.Fatalf("%v %+v", err, res)
	}
	q := f.Requests()[0]
	req, _ := http.NewRequest("GET", "/", nil)
	req.Header = q.Header
	u, p, _ := req.BasicAuth()
	var b struct {
		AccessToken string `json:"access_token"`
	}
	json.Unmarshal(q.Body, &b)
	if q.Method != "DELETE" || q.Path != "/applications/Iv9/token" || u != "Iv9" || p != testkit.CanaryClientSecret || b.AccessToken != testkit.CanaryChild(3) {
		t.Fatalf("%+v", q)
	}
}

func TestNoTextLeavesPackage(t *testing.T) {
	all := strings.Join(testkit.AllCanaries(), " ")
	noisy := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for i, c := range testkit.AllCanaries() {
				w.Header().Set(fmt.Sprintf("X-Echo-%d", i), c)
			}
			w.Header().Set("Location", "https://evil.example/"+testkit.CanaryParent)
			w.WriteHeader(code)
			fmt.Fprint(w, body)
		}
	}
	bodies := map[string]string{
		"json message": fmt.Sprintf(`{"message":%q,"errors":[%q]}`, all, all),
		"garbage":      "<<<" + all,
		"typed":        fmt.Sprintf(`{"id":%q,"repositories":%q,"token":1,"total_count":%q}`, all, all, all),
		"array":        fmt.Sprintf(`[%q]`, all),
	}
	codes := []int{200, 301, 401, 403, 404, 429, 500, 502, 418}
	ctx := context.Background()
	for bn, body := range bodies {
		for _, code := range codes {
			_, c := setup(t, noisy(code, body))
			label := fmt.Sprintf("%s/%d", bn, code)
			check := func(ep string, res github.Result, l *github.Listing, err error) {
				var data [][]byte
				data = append(data, []byte(fmt.Sprintf("%+v", res)))
				if err != nil {
					data = append(data, []byte(err.Error()), []byte(fmt.Sprintf("%+v %#v", err, err)))
				}
				if l != nil {
					data = append(data, []byte(fmt.Sprintf("%+v", *l)))
				}
				testkit.AssertNoLeak(t, label+" "+ep, data...)
			}
			_, res, err := c.GetRepo(ctx, testkit.CanaryParent, "o", "n")
			check("GetRepo", res, nil, err)
			_, res, err = c.GetUserID(ctx, testkit.CanaryParent)
			check("GetUserID", res, nil, err)
			_, l, res, err := c.InstallationRepos(ctx, testkit.CanaryParent, 1)
			check("InstallationRepos", res, &l, err)
			_, l, res, err = c.PrivateUserRepos(ctx, testkit.CanaryChild(1))
			check("PrivateUserRepos", res, &l, err)
			s, res, err := c.MintScoped(ctx, "Iv", []byte(testkit.CanaryClientSecret), testkit.CanaryParent, 1, []int64{1}, nil)
			check("MintScoped", res, nil, err)
			testkit.AssertNoLeak(t, label+" MintScoped permissions", []byte(fmt.Sprint(s.Permissions, s.ExpiresAt)))
			res, err = c.DeleteToken(ctx, "Iv", []byte(testkit.CanaryClientSecret), testkit.CanaryChild(1))
			check("DeleteToken", res, nil, err)
		}
	}
	t.Run("transport error", func(t *testing.T) {
		f := testkit.NewFakeGitHub(t)
		c := github.New("https://127.0.0.1:1/"+testkit.CanaryParent, f.Client())
		_, _, err := c.GetUserID(ctx, testkit.CanaryParent)
		if err == nil {
			t.Fatal("expected error")
		}
		testkit.AssertNoLeak(t, "transport", []byte(err.Error()))
	})
}

func TestLinkHeaderVariants(t *testing.T) {
	ctx := context.Background()
	mk := func(t *testing.T, links func(base string) []string) (github.Listing, int) {
		f := testkit.NewFakeGitHub(t)
		f.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") == "2" {
				fmt.Fprint(w, `[{"id":2,"full_name":"o/b","private":true}]`)
				return
			}
			for _, l := range links(f.URL()) {
				w.Header().Add("Link", l)
			}
			fmt.Fprint(w, `[{"id":1,"full_name":"o/a","private":true}]`)
		})
		repos, l, _, err := github.New(f.URL(), f.Client()).PrivateUserRepos(ctx, "c")
		if err != nil {
			t.Fatal(err)
		}
		return l, len(repos)
	}
	t.Run("next on a second Link field", func(t *testing.T) {
		l, n := mk(t, func(b string) []string {
			return []string{`<` + b + `/user/repos?page=1>; rel="prev"`, `<` + b + `/user/repos?page=2>; rel="next"`}
		})
		if !l.Complete || n != 2 {
			t.Fatalf("%+v %d", l, n)
		}
	})
	t.Run("off-origin next on a second Link field", func(t *testing.T) {
		l, _ := mk(t, func(b string) []string {
			return []string{`<` + b + `/x>; rel="last"`, `<https://evil.example/y>; rel="next"`}
		})
		if l.Why != "off-origin" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("comma and semicolon inside the URL", func(t *testing.T) {
		l, n := mk(t, func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2&x=a,b;c>; rel="next"`}
		})
		if !l.Complete || n != 2 {
			t.Fatalf("%+v %d", l, n)
		}
	})
	t.Run("quoted parameter containing < , ; and >", func(t *testing.T) {
		l, n := mk(t, func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2>; title="a < b, c; d > e"; rel="next"`}
		})
		if !l.Complete || n != 2 {
			t.Fatalf("%+v %d", l, n)
		}
	})
	t.Run("quoted rel value is not a link", func(t *testing.T) {
		l, n := mk(t, func(b string) []string {
			return []string{`<` + b + `/x>; title="<https://evil.example/y>; rel=next"`}
		})
		if !l.Complete || n != 1 {
			t.Fatalf("%+v %d", l, n)
		}
	})
	for name, mkl := range map[string]func(b string) []string{
		"missing >":                 func(b string) []string { return []string{`<` + b + `/x; rel="next"`} },
		"unclosed quote hides next": func(b string) []string { return []string{`<` + b + `/user/repos?page=2>; title="x; rel="next"`} },
		"unclosed quote in 1st field": func(b string) []string {
			return []string{`<a>; title="x; rel="next"`, `<` + b + `/user/repos?page=2>; rel="next"`}
		},
		"text before <":          func(b string) []string { return []string{`junk <` + b + `/user/repos?page=2>; rel="next"`} },
		"text after > without ;": func(b string) []string { return []string{`<` + b + `/user/repos?page=2> junk rel="next"`} },
	} {
		t.Run("malformed: "+name, func(t *testing.T) {
			l, _ := mk(t, mkl)
			if l.Complete || l.Why != "page-failed" {
				t.Fatalf("%+v", l)
			}
		})
	}
	t.Run("several rel tokens", func(t *testing.T) {
		l, n := mk(t, func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2>; rel="foo next"`}
		})
		if !l.Complete || n != 2 {
			t.Fatalf("%+v %d", l, n)
		}
	})
	t.Run("unquoted rel", func(t *testing.T) {
		l, n := mk(t, func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2>; rel=next`}
		})
		if !l.Complete || n != 2 {
			t.Fatalf("%+v %d", l, n)
		}
	})
	for name, mkl := range map[string]func(b string) []string{
		"next then last, one field": func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2>; rel="next", <` + b + `/user/repos?page=9>; rel="last"`}
		},
		"next then last, unquoted": func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2>; rel=next, <` + b + `/user/repos?page=9>; rel=last`}
		},
		"next then last, two fields": func(b string) []string {
			return []string{`<` + b + `/user/repos?page=2>; rel="next"`, `<` + b + `/user/repos?page=9>; rel="last"`}
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, n := mk(t, mkl)
			if !l.Complete || n != 2 {
				t.Fatalf("%+v %d", l, n)
			}
		})
	}
}

func TestInvalidEvidenceIsNotComplete(t *testing.T) {
	ctx := context.Background()
	list := func(t *testing.T, h http.HandlerFunc) github.Listing {
		_, c := setup(t, h)
		_, l, _, err := c.PrivateUserRepos(ctx, "c")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	t.Run("null page", func(t *testing.T) {
		if l := list(t, status(200, nil, `null`)); l.Complete {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("empty array page is complete", func(t *testing.T) {
		if l := list(t, status(200, nil, `[]`)); !l.Complete {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("206 page", func(t *testing.T) {
		if l := list(t, status(206, nil, `[]`)); l.Complete || l.Why != "page-failed" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("hostile full_name", func(t *testing.T) {
		if l := list(t, status(200, nil, `[{"id":1,"full_name":"o/r ghu_CANARYCHILDTOKEN0100","private":true}]`)); l.Complete {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("zero id", func(t *testing.T) {
		if l := list(t, status(200, nil, `[{"id":0,"full_name":"o/r","private":true}]`)); l.Complete {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("negative first total_count then another", func(t *testing.T) {
		f := testkit.NewFakeGitHub(t)
		pg := []page{{ids(1, 1), -1, f.URL() + "/user/installations/5/repositories?page=2"}, {ids(2, 1), 2, ""}}
		f.SetHandler(pagesHandler("repositories", pg, 0))
		_, l, _, _ := github.New(f.URL(), f.Client()).InstallationRepos(ctx, "p", 5)
		if l.Complete || l.Why != "total-count-changed" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("page body read fails after the status line", func(t *testing.T) {
		// 404 headers, then the body stalls past the client timeout: the
		// read failure is returned as an error, never as a clean 404.
		f := testkit.NewFakeGitHub(t)
		f.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"mess`)
			w.(http.Flusher).Flush()
			time.Sleep(time.Second)
		})
		hc := f.Client()
		hc.Timeout = 200 * time.Millisecond
		c := github.New(f.URL(), hc)
		_, l, res, err := c.PrivateUserRepos(ctx, "c")
		if err == nil || l.Complete || l.Why != "page-failed" || res.Status != 404 {
			t.Fatalf("%+v %+v %v", l, res, err)
		}
		_, l, res, err = c.InstallationRepos(ctx, "p", 5)
		if err == nil || l.Complete || l.Why != "page-failed" || res.Status != 404 {
			t.Fatalf("%+v %+v %v", l, res, err)
		}
	})
	t.Run("GetRepo 206 is not 200", func(t *testing.T) {
		_, c := setup(t, status(206, nil, `{"id":1,"full_name":"o/r","private":true}`))
		_, res, _ := c.GetRepo(ctx, "t", "o", "r")
		if res.Class == github.OK {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("GetRepo hostile full_name", func(t *testing.T) {
		_, c := setup(t, status(200, nil, `{"id":1,"full_name":"o/r\nx","private":true}`))
		_, _, err := c.GetRepo(ctx, "t", "o", "r")
		if err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("403 with empty Retry-After is rate-limited", func(t *testing.T) {
		_, c := setup(t, status(403, map[string]string{"Retry-After": ""}, `{"message":"x"}`))
		_, res, _ := c.GetUserID(ctx, "t")
		if res.Class != github.RateLimited {
			t.Fatalf("%+v", res)
		}
	})
}

func TestMintScopedHostileMetadata(t *testing.T) {
	ctx := context.Background()
	tok := testkit.CanaryChild(4)
	for name, perms := range map[string]string{
		"null value":    `{"metadata":null}`,
		"text value":    `{"metadata":"` + testkit.CanaryParent + `"}`,
		"text key":      `{"` + testkit.CanaryClientSecret + `":"read"}`,
		"empty value":   `{"metadata":""}`,
		"uppercase key": `{"Metadata":"read"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, c := setup(t, status(200, nil, fmt.Sprintf(`{"token":%q,"expires_at":"2030-01-02T03:04:05Z","installation":{"permissions":%s}}`, tok, perms)))
			s, _, err := c.MintScoped(ctx, "Iv", []byte("s"), "p", 1, []int64{1}, nil)
			if err != nil || s.Token != tok || s.MetadataOK || s.Permissions != nil {
				t.Fatalf("%v %+v", err, s)
			}
			testkit.AssertNoLeak(t, name, []byte(fmt.Sprint(s.Permissions)))
		})
	}
}

func TestMintScopedKeepsTokenOnBrokenBody(t *testing.T) {
	ctx := context.Background()
	tok := testkit.CanaryChild(5)
	t.Run("oversized tail", func(t *testing.T) {
		_, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"token":%q,"pad":"`, tok)
			chunk := strings.Repeat("a", 1<<20)
			for i := 0; i < 11; i++ {
				fmt.Fprint(w, chunk)
			}
			fmt.Fprint(w, `"}`)
		})
		s, res, err := c.MintScoped(ctx, "Iv", []byte("s"), "p", 1, []int64{1}, nil)
		if exit.CodeOf(err) != exit.Unavailable || res.Class != github.OK || s.Token != tok || s.MetadataOK {
			t.Fatalf("%v %+v %+v", err, res, s.MetadataOK)
		}
	})
	t.Run("connection cut after token", func(t *testing.T) {
		_, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "5000")
			fmt.Fprintf(w, `{"token":%q,"expires_at":"20`, tok)
		})
		s, res, err := c.MintScoped(ctx, "Iv", []byte("s"), "p", 1, []int64{1}, nil)
		if exit.CodeOf(err) != exit.Unavailable || res.Class != github.OK || s.Token != tok || s.MetadataOK {
			t.Fatalf("%v %+v %+v", err, res, s.MetadataOK)
		}
	})
}

func TestMalformedAndIncompleteGitHubResponses(t *testing.T) {
	ctx := context.Background()
	t.Run("malformed total_count", func(t *testing.T) {
		_, c := setup(t, status(200, nil, `{"total_count":"invalid","repositories":[]}`))
		_, l, _, _ := c.InstallationRepos(ctx, "p", 1)
		if l.Complete || l.Why != "total-count-missing" {
			t.Fatalf("%+v", l)
		}
	})
	for name, body := range map[string]string{
		"missing private": `[{"id":1,"full_name":"o/r"}]`,
		"null private":    `[{"id":1,"full_name":"o/r","private":null}]`,
		"dotdot name":     `[{"id":1,"full_name":"o/..","private":true}]`,
		"bad owner":       `[{"id":1,"full_name":"_o/r","private":true}]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, c := setup(t, status(200, nil, body))
			_, l, _, _ := c.PrivateUserRepos(ctx, "c")
			if l.Complete {
				t.Fatalf("%+v", l)
			}
		})
	}
	t.Run("GetRepo missing private", func(t *testing.T) {
		_, c := setup(t, status(200, nil, `{"id":1,"full_name":"o/r"}`))
		if _, _, err := c.GetRepo(ctx, "t", "o", "r"); err == nil {
			t.Fatal("accepted")
		}
	})
	complete := `{"token":"` + testkit.CanaryChild(6) + `","expires_at":"2030-01-02T03:04:05Z","installation":{"permissions":{"metadata":"read"}}}`
	t.Run("complete object then oversize whitespace", func(t *testing.T) {
		_, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, complete)
			chunk := strings.Repeat(" ", 1<<20)
			for i := 0; i < 11; i++ {
				fmt.Fprint(w, chunk)
			}
		})
		s, _, err := c.MintScoped(ctx, "Iv", []byte("s"), "p", 1, []int64{1}, nil)
		if exit.CodeOf(err) != exit.Unavailable || s.Token != testkit.CanaryChild(6) || s.MetadataOK || s.ExpiresAt != nil || s.Permissions != nil {
			t.Fatalf("%v %+v", err, s)
		}
	})
	t.Run("complete object then cut connection", func(t *testing.T) {
		_, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "9000")
			fmt.Fprint(w, complete)
		})
		s, _, err := c.MintScoped(ctx, "Iv", []byte("s"), "p", 1, []int64{1}, nil)
		if exit.CodeOf(err) != exit.Unavailable || s.Token != testkit.CanaryChild(6) || s.MetadataOK {
			t.Fatalf("%v %+v", err, s)
		}
	})
	t.Run("201 keeps the token", func(t *testing.T) {
		_, c := setup(t, status(201, nil, complete))
		s, res, err := c.MintScoped(ctx, "Iv", []byte("s"), "p", 1, []int64{1}, nil)
		if err != nil || s.Token != testkit.CanaryChild(6) || s.MetadataOK || res.Class != github.Other || res.Status != 201 {
			t.Fatalf("%v %+v %+v", err, res, s)
		}
	})
}
