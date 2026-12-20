package verify_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/verify"
)

const instID = 42

var (
	parentTok = testkit.CanaryParent
	childTok  = testkit.CanaryChild(1)
	now       = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
)

type repo struct {
	ID      int64
	Name    string // full_name exactly as GitHub returns it
	Private bool
}

// Universe A, B, C (private), pinned {A, B}. Names are mixed case on purpose:
// the GETs must use them exactly as the parent's listing returned them.
var (
	repoA = repo{101, "Example-Org/Alpha", true}
	repoB = repo{102, "example-org/beta", true}
	repoC = repo{103, "example-org/Gamma", true}
	repoD = repo{104, "example-org/delta", true}
)

// resp is one scripted answer of the fake.
type resp struct {
	status int
	id     int64  // for 200 on /repos: the ID answered
	raw    string // body; for 200 on /repos defaults to the repository JSON
	hdr    map[string]string
	sleep  time.Duration
	public bool // for 200 on /repos: answer "private": false
	stall  bool // write the status line, then stall past the client timeout
}

// world is the scripted GitHub of one test case.
type world struct {
	universe   []repo
	uniPer     int            // page size of the universe listing (default 100)
	uniTotal   map[int]int    // total_count override per page
	uniNoTotal bool           // omit total_count
	uniPage    map[int]resp   // replace a universe page
	uniNext    map[int]string // override the next link of a universe page
	child      []repo         // the child's private listing
	childPer   int            // page size (default 100)
	childPage  map[int]resp   // replace a child listing page
	childNext  map[int]string // override the next link of a child page
	childGet   map[int64]resp // child's GET /repos by universe ID; default pinned→200, else 403
	parentGet  map[int64]resp // parent's GET /repos by universe ID; default 200 same ID
	pinned     map[int64]bool
	timeout    time.Duration // client timeout (default 15 s)
}

func baseWorld() *world {
	return &world{
		universe: []repo{repoA, repoB, repoC},
		child:    []repo{repoA, repoB},
		pinned:   map[int64]bool{repoA.ID: true, repoB.ID: true},
	}
}

func repoJSON(r repo) map[string]any {
	return map[string]any{"id": r.ID, "full_name": r.Name, "private": r.Private}
}

func write(w http.ResponseWriter, r resp, body string) {
	if r.sleep > 0 {
		time.Sleep(r.sleep)
	}
	for k, v := range r.hdr {
		w.Header().Set(k, v)
	}
	if r.raw != "" {
		body = r.raw
	}
	w.WriteHeader(r.status)
	if r.stall {
		fmt.Fprint(w, `{"mess`)
		w.(http.Flusher).Flush()
		time.Sleep(time.Second)
		return
	}
	fmt.Fprint(w, body)
}

func page(q string) int {
	n, err := strconv.Atoi(q)
	if err != nil || n < 1 {
		return 1
	}
	return n
}

func chunk(rs []repo, per, p int) ([]repo, bool) {
	if per <= 0 {
		per = 100
	}
	lo := (p - 1) * per
	if lo > len(rs) {
		lo = len(rs)
	}
	hi := lo + per
	if hi > len(rs) {
		hi = len(rs)
	}
	return rs[lo:hi], hi < len(rs)
}

func (wd *world) handler(base func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		p := page(r.URL.Query().Get("page"))
		switch {
		case r.Method != http.MethodGet:
			w.WriteHeader(405)
		case r.URL.Path == fmt.Sprintf("/user/installations/%d/repositories", instID):
			if auth != "Bearer "+parentTok {
				w.WriteHeader(401)
				return
			}
			if o, ok := wd.uniPage[p]; ok {
				write(w, o, "")
				return
			}
			items, more := chunk(wd.universe, wd.uniPer, p)
			next := ""
			if more {
				next = fmt.Sprintf("%s/user/installations/%d/repositories?per_page=100&page=%d", base(), instID, p+1)
			}
			if o, ok := wd.uniNext[p]; ok {
				next = o
			}
			if next != "" {
				w.Header().Set("Link", "<"+next+`>; rel="next"`)
			}
			obj := map[string]any{"repositories": toJSON(items)}
			if !wd.uniNoTotal {
				total := len(wd.universe)
				if t, ok := wd.uniTotal[p]; ok {
					total = t
				}
				obj["total_count"] = total
			}
			b, _ := json.Marshal(obj)
			w.WriteHeader(200)
			w.Write(b)
		case r.URL.Path == "/user/repos":
			if auth != "Bearer "+childTok || r.URL.Query().Get("visibility") != "private" {
				w.WriteHeader(401)
				return
			}
			if o, ok := wd.childPage[p]; ok {
				write(w, o, "")
				return
			}
			items, more := chunk(wd.child, wd.childPer, p)
			next := ""
			if more {
				next = fmt.Sprintf("%s/user/repos?visibility=private&per_page=100&page=%d", base(), p+1)
			}
			if o, ok := wd.childNext[p]; ok {
				next = o
			}
			if next != "" {
				w.Header().Set("Link", "<"+next+`>; rel="next"`)
			}
			b, _ := json.Marshal(toJSON(items))
			w.WriteHeader(200)
			w.Write(b)
		case strings.HasPrefix(r.URL.Path, "/repos/"):
			name := strings.TrimPrefix(r.URL.Path, "/repos/")
			var u *repo
			for i := range wd.universe {
				if wd.universe[i].Name == name { // exact case, as listed
					u = &wd.universe[i]
				}
			}
			if u == nil {
				write(w, resp{status: 404}, `{"message":"Not Found"}`)
				return
			}
			var a resp
			var ok bool
			switch auth {
			case "Bearer " + childTok:
				a, ok = wd.childGet[u.ID]
				if !ok {
					a = resp{status: 403}
					if wd.pinned[u.ID] {
						a = resp{status: 200}
					}
				}
			case "Bearer " + parentTok:
				a, ok = wd.parentGet[u.ID]
				if !ok {
					a = resp{status: 200}
				}
			default:
				w.WriteHeader(401)
				return
			}
			body := `{"message":"Resource not accessible by integration"}`
			if a.status == 200 {
				rj := repoJSON(*u)
				if a.id != 0 {
					rj["id"] = a.id
				}
				if a.public {
					rj["private"] = false
				}
				b, _ := json.Marshal(rj)
				body = string(b)
			}
			write(w, a, body)
		default:
			w.WriteHeader(404)
		}
	}
}

func toJSON(rs []repo) []map[string]any {
	out := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		out = append(out, repoJSON(r))
	}
	return out
}

func goodInput() verify.Input {
	exp := now.Add(8 * time.Hour)
	return verify.Input{
		Parent:         parentTok,
		Child:          childTok,
		InstallationID: instID,
		Pinned:         map[int64]string{repoA.ID: "example-org/alpha", repoB.ID: "example-org/beta"},
		Profile:        config.PR,
		Scoped: github.Scoped{
			Token:       childTok,
			ExpiresAt:   &exp,
			Permissions: map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"},
			MetadataOK:  true,
		},
		Now: func() time.Time { return now },
	}
}

// run executes Child against the scripted world and returns the result and
// the fake's request log.
func run(t *testing.T, wd *world, in verify.Input) (verify.Result, *testkit.FakeGitHub) {
	t.Helper()
	f := testkit.NewFakeGitHub(t)
	f.SetHandler(wd.handler(f.URL))
	hc := f.Client()
	if wd.timeout > 0 {
		hc.Timeout = wd.timeout
	}
	res := verify.Child(context.Background(), github.New(f.URL(), hc), in)
	testkit.AssertNoLeak(t, "result", []byte(fmt.Sprintf("%+v %v %s %s", res, res.Outcome, res.Check, res.Repo)))
	for _, rq := range f.Requests() {
		if rq.Method != http.MethodGet {
			t.Errorf("verification sent %s %s; only GETs are allowed", rq.Method, rq.Path)
		}
	}
	return res, f
}

const (
	uniPath   = "/user/installations/42/repositories"
	childList = "/user/repos"
)

func repoPath(r repo) string { return "/repos/" + r.Name }

type tc struct {
	name  string
	world func(*world)
	input func(*verify.Input)
	want  verify.Outcome
	check string
	repo  string
	hits  map[string]int // exact request counts per path
}

func runTable(t *testing.T, cases []tc) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wd := baseWorld()
			if c.world != nil {
				c.world(wd)
			}
			in := goodInput()
			if c.input != nil {
				c.input(&in)
			}
			res, f := run(t, wd, in)
			if res.Outcome != c.want || res.Check != c.check || (c.repo != "" && res.Repo != c.repo) {
				t.Fatalf("got {%v %q %q}, want {%v %q %q}", res.Outcome, res.Check, res.Repo, c.want, c.check, c.repo)
			}
			for p, n := range c.hits {
				if got := f.Hits(p); got != n {
					t.Errorf("hits %s = %d, want %d", p, got, n)
				}
			}
		})
	}
}

func rateLimited403() resp {
	return resp{status: 403, hdr: map[string]string{"X-RateLimit-Remaining": "0"}}
}

func TestChildPass(t *testing.T) {
	runTable(t, []tc{{
		name: "as specified",
		want: verify.Pass,
		// one universe page, one child listing page, a child GET per universe
		// repository, a parent GET for the one refusal; nothing else
		hits: map[string]int{uniPath: 1, childList: 1, repoPath(repoA): 1, repoPath(repoB): 1, repoPath(repoC): 2},
	}, {
		name:  "404 refusal confirmed by the parent",
		world: func(w *world) { w.childGet = map[int64]resp{repoC.ID: {status: 404}} },
		want:  verify.Pass,
	}, {
		name: "200 with an exhausted rate budget is a 200",
		world: func(w *world) {
			w.childGet = map[int64]resp{repoA.ID: {status: 200, hdr: map[string]string{"X-RateLimit-Remaining": "0"}}}
		},
		want: verify.Pass,
	}, {
		name: "read profile",
		input: func(in *verify.Input) {
			in.Profile = config.Read
			in.Scoped.Permissions = map[string]string{"contents": "read", "metadata": "read"}
		},
		want: verify.Pass,
	}, {
		name: "push profile",
		input: func(in *verify.Input) {
			in.Profile = config.Push
			in.Scoped.Permissions = map[string]string{"contents": "write", "metadata": "read"}
		},
		want: verify.Pass,
	}, {
		name:  "expires exactly at the floor",
		input: func(in *verify.Input) { e := now.Add(30 * time.Minute); in.Scoped.ExpiresAt = &e },
		want:  verify.Pass,
	}, {
		name:  "child listing order differs from pinned order",
		world: func(w *world) { w.child = []repo{repoB, repoA} },
		want:  verify.Pass,
	}})
}

func TestChildLocalMismatch(t *testing.T) {
	none := map[string]int{uniPath: 0, childList: 0}
	tok := func(s string) func(*verify.Input) {
		return func(in *verify.Input) { in.Child, in.Scoped.Token = s, s }
	}
	runTable(t, []tc{
		{name: "empty", input: tok(""), want: verify.Mismatch, check: "token-empty", hits: none},
		{name: "no ghu_ prefix", input: tok("ghs_CANARYCHILDTOKEN0100000000000000000000"), want: verify.Mismatch, check: "token-prefix", hits: none},
		{name: "upper-case prefix", input: tok("GHU_abc"), want: verify.Mismatch, check: "token-prefix", hits: none},
		{name: "trailing newline", input: tok(childTok + "\n"), want: verify.Mismatch, check: "token-whitespace", hits: none},
		{name: "inner space", input: tok("ghu_ab cd"), want: verify.Mismatch, check: "token-whitespace", hits: none},
		{name: "tab", input: tok("ghu_ab\tcd"), want: verify.Mismatch, check: "token-whitespace", hits: none},
		{name: "unicode space", input: tok("ghu_ab cd"), want: verify.Mismatch, check: "token-whitespace", hits: none},
		{name: "child differs from scoped token", input: func(in *verify.Input) { in.Scoped.Token = testkit.CanaryChild(2) }, want: verify.Mismatch, check: "input", hits: none},
		// the parent credential must never pass as a child (S-4)
		{name: "child equals parent", input: func(in *verify.Input) { in.Parent = childTok }, want: verify.Mismatch, check: "input", hits: none},
		{name: "metadata not ok", input: func(in *verify.Input) { in.Scoped.MetadataOK = false }, want: verify.Mismatch, check: "metadata", hits: none},
		{name: "expires_at missing", input: func(in *verify.Input) { in.Scoped.ExpiresAt = nil }, want: verify.Mismatch, check: "expires-at", hits: none},
		{name: "expires_at under now + 30 min", input: func(in *verify.Input) { e := now.Add(30*time.Minute - time.Second); in.Scoped.ExpiresAt = &e }, want: verify.Mismatch, check: "expires-at", hits: none},
		{name: "expires_at in the past", input: func(in *verify.Input) { e := now.Add(-time.Hour); in.Scoped.ExpiresAt = &e }, want: verify.Mismatch, check: "expires-at", hits: none},
		{name: "permissions extra key", input: func(in *verify.Input) { in.Scoped.Permissions["workflows"] = "write" }, want: verify.Mismatch, check: "permissions", hits: none},
		{name: "permissions contents read for pr", input: func(in *verify.Input) { in.Scoped.Permissions["contents"] = "read" }, want: verify.Mismatch, check: "permissions", hits: none},
		{name: "permissions without metadata", input: func(in *verify.Input) { delete(in.Scoped.Permissions, "metadata") }, want: verify.Mismatch, check: "permissions", hits: none},
		{name: "permissions missing key", input: func(in *verify.Input) { delete(in.Scoped.Permissions, "pull_requests") }, want: verify.Mismatch, check: "permissions", hits: none},
		{name: "permissions nil", input: func(in *verify.Input) { in.Scoped.Permissions = nil }, want: verify.Mismatch, check: "permissions", hits: none},
		{name: "pr permissions for read profile", input: func(in *verify.Input) { in.Profile = config.Read }, want: verify.Mismatch, check: "permissions", hits: none},
		{name: "invalid profile", input: func(in *verify.Input) { in.Profile = 0 }, want: verify.Mismatch, check: "input", hits: none},
		{name: "empty pinned set", input: func(in *verify.Input) { in.Pinned = nil }, want: verify.Mismatch, check: "input", hits: none},
		{name: "non-positive pinned ID", input: func(in *verify.Input) { in.Pinned[0] = "example-org/x" }, want: verify.Mismatch, check: "input", hits: none},
		{name: "no installation", input: func(in *verify.Input) { in.InstallationID = 0 }, want: verify.Mismatch, check: "input", hits: none},
		{name: "no parent", input: func(in *verify.Input) { in.Parent = "" }, want: verify.Mismatch, check: "input", hits: none},
	})
}

func TestChildNilClientOrClock(t *testing.T) {
	in := goodInput()
	if res := verify.Child(context.Background(), nil, in); res.Outcome != verify.Mismatch || res.Check != "input" {
		t.Fatalf("nil client: %+v", res)
	}
	// A nil clock means the real clock: a child 10 minutes from the real now
	// is under the floor.
	in.Now = nil
	e := time.Now().Add(10 * time.Minute)
	in.Scoped.ExpiresAt = &e
	f := testkit.NewFakeGitHub(t)
	f.SetHandler(func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected request %s", r.URL.Path) })
	if res := verify.Child(context.Background(), github.New(f.URL(), f.Client()), in); res.Outcome != verify.Mismatch || res.Check != "expires-at" {
		t.Fatalf("nil clock: %+v", res)
	}
}

func TestChildUniverse(t *testing.T) {
	notAfter := map[string]int{childList: 0, repoPath(repoA): 0}
	runTable(t, []tc{
		{name: "pinned B missing from the universe", world: func(w *world) { w.universe = []repo{repoA, repoC} },
			want: verify.Mismatch, check: "universe-pinned-missing", repo: "example-org/beta", hits: notAfter},
		{name: "public repository in the universe", world: func(w *world) { w.universe = append(w.universe, repo{105, "example-org/Public-One", false}) },
			want: verify.Mismatch, check: "universe-public", repo: "example-org/public-one", hits: notAfter},
		{name: "duplicate ID in the universe", world: func(w *world) { w.universe = []repo{repoA, repoB, repoC, repoC} },
			want: verify.Inconclusive, check: "universe-duplicate", repo: "103",
			// a data answer: the child listing and behaviour on the observed items still run
			hits: map[string]int{childList: 1, repoPath(repoA): 1, repoPath(repoC): 2}},
		{name: "page-failed (404 on page 2)", world: func(w *world) { w.uniPer = 2; w.uniPage = map[int]resp{2: {status: 404}} },
			want: verify.Inconclusive, check: "universe-incomplete/page-failed",
			// behaviour runs on the observed page only, once per repository:
			// two universe pages, the child listing, child GETs of A and B
			hits: map[string]int{uniPath: 2, childList: 1, repoPath(repoA): 1, repoPath(repoB): 1, repoPath(repoC): 0}},
		// an unusable 200 is no answer: verification stops at once
		{name: "page-failed (bad JSON)", world: func(w *world) { w.uniPage = map[int]resp{1: {status: 200, raw: "{"}} },
			want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
		{name: "page-failed (bad JSON on page 2)", world: func(w *world) { w.uniPer = 2; w.uniPage = map[int]resp{2: {status: 200, raw: "[]"}} },
			want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0, repoPath(repoA): 0}},
		// affirmative evidence from an inconclusive listing still counts
		{name: "public repository and a duplicate", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, repoC, {105, "example-org/Public-One", false}}
		}, want: verify.Mismatch, check: "universe-public", repo: "example-org/public-one", hits: notAfter},
		{name: "C listed private, then public under the same ID", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, {repoC.ID, repoC.Name, false}}
		}, want: verify.Mismatch, check: "universe-public", repo: "example-org/gamma", hits: notAfter},
		{name: "page 2 404 then body stalls: stops", world: func(w *world) {
			w.timeout = 200 * time.Millisecond
			w.uniPer = 2
			w.uniPage = map[int]resp{2: {status: 404, stall: true}}
			w.child = []repo{repoA, repoB, repoC}
		}, want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
		{name: "public repository on page 1, page 2 fails with 5xx", world: func(w *world) {
			w.universe = []repo{repoA, {105, "example-org/Public-One", false}, repoB}
			w.uniPer = 2
			w.uniPage = map[int]resp{2: {status: 503}}
		}, want: verify.Mismatch, check: "universe-public", repo: "example-org/public-one", hits: notAfter},
		{name: "public repository, total_count changed", world: func(w *world) {
			w.universe = []repo{repoA, repoB, {105, "example-org/Public-One", false}}
			w.uniPer = 2
			w.uniTotal = map[int]int{2: 9}
		}, want: verify.Mismatch, check: "universe-public", repo: "example-org/public-one", hits: notAfter},
		// absence needs a complete, duplicate-free listing
		{name: "B absent from an incomplete universe", world: func(w *world) {
			w.universe = []repo{repoA, repoC}
			w.uniNext = map[int]string{1: "https://evil.example/x"}
		}, want: verify.Inconclusive, check: "universe-incomplete/off-origin"},
		{name: "B absent from a universe with a duplicate", world: func(w *world) { w.universe = []repo{repoA, repoC, repoC} },
			want: verify.Inconclusive, check: "universe-duplicate"},
		{name: "off-origin next", world: func(w *world) {
			w.uniNext = map[int]string{1: "https://evil.example/user/installations/42/repositories?page=2"}
		},
			want: verify.Inconclusive, check: "universe-incomplete/off-origin"},
		{name: "total-count-missing", world: func(w *world) { w.uniNoTotal = true },
			want: verify.Inconclusive, check: "universe-incomplete/total-count-missing"},
		{name: "total-count-changed", world: func(w *world) { w.uniPer = 2; w.uniTotal = map[int]int{2: 4} },
			want: verify.Inconclusive, check: "universe-incomplete/total-count-changed"},
		{name: "count-mismatch", world: func(w *world) { w.uniTotal = map[int]int{1: 4} },
			want: verify.Inconclusive, check: "universe-incomplete/count-mismatch"},
		// GitHub not answering: verification stops at once
		{name: "5xx", world: func(w *world) { w.uniPage = map[int]resp{1: {status: 502}} },
			want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
		{name: "429", world: func(w *world) { w.uniPage = map[int]resp{1: {status: 429}} },
			want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
		{name: "rate-limited 403", world: func(w *world) { w.uniPage = map[int]resp{1: rateLimited403()} },
			want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
		{name: "301", world: func(w *world) {
			w.uniPage = map[int]resp{1: {status: 301, hdr: map[string]string{"Location": "https://api.github.com/x"}}}
		}, want: verify.Inconclusive, check: "universe-incomplete/page-failed"},
		{name: "timeout", world: func(w *world) {
			w.timeout = 200 * time.Millisecond
			w.uniPage = map[int]resp{1: {status: 200, sleep: time.Second}}
		},
			want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
	})
}

func TestChildListing(t *testing.T) {
	noBehaviour := map[string]int{repoPath(repoA): 0, repoPath(repoC): 0}
	runTable(t, []tc{
		{name: "lists only A", world: func(w *world) { w.child = []repo{repoA} },
			want: verify.Mismatch, check: "child-listing-differs", repo: "example-org/beta", hits: noBehaviour},
		{name: "lists A, B, C", world: func(w *world) { w.child = []repo{repoA, repoB, repoC} },
			want: verify.Mismatch, check: "child-listing-differs", repo: "example-org/gamma", hits: noBehaviour},
		{name: "lists A, C (same count)", world: func(w *world) { w.child = []repo{repoA, repoC} },
			want: verify.Mismatch, check: "child-listing-differs", hits: noBehaviour},
		{name: "lists nothing", world: func(w *world) { w.child = nil },
			want: verify.Mismatch, check: "child-listing-differs", hits: noBehaviour},
		{name: "duplicate ID", world: func(w *world) { w.child = []repo{repoA, repoB, repoB} },
			want: verify.Inconclusive, check: "child-listing-duplicate", repo: "102"},
		{name: "pinned A listed as public", world: func(w *world) { w.child = []repo{{repoA.ID, repoA.Name, false}, repoB} },
			want: verify.Mismatch, check: "child-listing-public", repo: "example-org/alpha", hits: noBehaviour},
		{name: "duplicate ID and C listed", world: func(w *world) { w.child = []repo{repoA, repoB, repoB, repoC} },
			want: verify.Mismatch, check: "child-listing-differs", repo: "example-org/gamma", hits: noBehaviour},
		{name: "C listed on page 1, page 2 off-origin", world: func(w *world) {
			w.child = []repo{repoC, repoA}
			w.childPer = 1
			w.childNext = map[int]string{1: "https://evil.example/x"}
		}, want: verify.Mismatch, check: "child-listing-differs", repo: "example-org/gamma", hits: noBehaviour},
		{name: "B absent from an incomplete listing", world: func(w *world) {
			w.childNext = map[int]string{1: "https://evil.example/x"}
			w.child = []repo{repoA}
		}, want: verify.Inconclusive, check: "child-listing-incomplete/off-origin"},
		{name: "404 then body stalls: stops", world: func(w *world) {
			w.timeout = 200 * time.Millisecond
			w.childPage = map[int]resp{1: {status: 404, stall: true}}
			w.childGet = map[int64]resp{repoC.ID: {status: 200}}
		}, want: verify.Inconclusive, check: "child-listing-incomplete/page-failed", hits: noBehaviour},
		{name: "bad JSON stops", world: func(w *world) { w.childPage = map[int]resp{1: {status: 200, raw: `{"x":1}`}} },
			want: verify.Inconclusive, check: "child-listing-incomplete/page-failed", hits: noBehaviour},
		{name: "page-failed (404 on page 2)", world: func(w *world) { w.childPer = 1; w.childPage = map[int]resp{2: {status: 404}} },
			want: verify.Inconclusive, check: "child-listing-incomplete/page-failed",
			// a data answer: behaviour still runs
			hits: map[string]int{repoPath(repoA): 1}},
		{name: "off-origin next", world: func(w *world) { w.childNext = map[int]string{1: "https://evil.example/user/repos?page=2"} },
			want: verify.Inconclusive, check: "child-listing-incomplete/off-origin"},
		{name: "5xx stops", world: func(w *world) { w.childPage = map[int]resp{1: {status: 503}} },
			want: verify.Inconclusive, check: "child-listing-incomplete/page-failed", hits: noBehaviour},
		{name: "429 stops", world: func(w *world) { w.childPage = map[int]resp{1: {status: 429}} },
			want: verify.Inconclusive, check: "child-listing-incomplete/page-failed", hits: noBehaviour},
		{name: "rate-limited 403 stops", world: func(w *world) {
			w.childPage = map[int]resp{1: {status: 403, hdr: map[string]string{"Retry-After": "60"}}}
		},
			want: verify.Inconclusive, check: "child-listing-incomplete/page-failed", hits: noBehaviour},
	})
}

func TestChildBehaviour(t *testing.T) {
	runTable(t, []tc{
		{name: "child GET B 404", world: func(w *world) { w.childGet = map[int64]resp{repoB.ID: {status: 404}} },
			want: verify.Mismatch, check: "behaviour-pinned-refused", repo: "example-org/beta"},
		{name: "child GET B 403 not rate-limited", world: func(w *world) { w.childGet = map[int64]resp{repoB.ID: {status: 403}} },
			want: verify.Mismatch, check: "behaviour-pinned-refused", repo: "example-org/beta"},
		{name: "child GET C 200", world: func(w *world) { w.childGet = map[int64]resp{repoC.ID: {status: 200}} },
			want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/gamma",
			hits: map[string]int{repoPath(repoC): 1}}, // no parent confirmation needed
		{name: "child GET C 403, parent resolves C to another ID", world: func(w *world) { w.parentGet = map[int64]resp{repoC.ID: {status: 200, id: 999}} },
			want: verify.Inconclusive, check: "behaviour-refusal-unconfirmed", repo: "example-org/gamma"},
		{name: "child GET C 403, parent gets 404", world: func(w *world) { w.parentGet = map[int64]resp{repoC.ID: {status: 404}} },
			want: verify.Inconclusive, check: "behaviour-refusal-unconfirmed", repo: "example-org/gamma"},
		{name: "child GET C 404, parent gets 403", world: func(w *world) {
			w.childGet = map[int64]resp{repoC.ID: {status: 404}}
			w.parentGet = map[int64]resp{repoC.ID: {status: 403}}
		}, want: verify.Inconclusive, check: "behaviour-refusal-unconfirmed"},
		{name: "child GET A 200 with the ID of pinned B (rename race)", world: func(w *world) { w.childGet = map[int64]resp{repoA.ID: {status: 200, id: repoB.ID}} },
			want: verify.Inconclusive, check: "behaviour-other-id", repo: "example-org/alpha"},
		// a private 200 for an unpinned ID is proof of reach outside the set
		// (SPEC 7.3), also when the ID is not in the observed universe
		{name: "child GET A 200 with an unknown private ID", world: func(w *world) { w.childGet = map[int64]resp{repoA.ID: {status: 200, id: 555}} },
			want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/alpha"},
		{name: "child GET A 200 with the ID of excluded universe member D", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, repoD}
			w.childGet = map[int64]resp{repoA.ID: {status: 200, id: repoD.ID}}
		}, want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/delta"},
		{name: "child GET C 200 with the ID of excluded universe member D", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, repoD}
			w.childGet = map[int64]resp{repoC.ID: {status: 200, id: repoD.ID}}
		}, want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/delta"},
		// a repository of the universe observed as public (S-11)
		{name: "child GET A 200 but public", world: func(w *world) { w.childGet = map[int64]resp{repoA.ID: {status: 200, public: true}} },
			want: verify.Mismatch, check: "behaviour-public", repo: "example-org/alpha"},
		{name: "child GET C 200 but public", world: func(w *world) { w.childGet = map[int64]resp{repoC.ID: {status: 200, public: true}} },
			want: verify.Mismatch, check: "behaviour-public", repo: "example-org/gamma"},
		{name: "child GET C 200 with the ID of D, public", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, repoD}
			w.childGet = map[int64]resp{repoC.ID: {status: 200, id: repoD.ID, public: true}}
		}, want: verify.Mismatch, check: "behaviour-public", repo: "example-org/delta"},
		{name: "child GET C 200 with an unknown ID, public", world: func(w *world) { w.childGet = map[int64]resp{repoC.ID: {status: 200, id: 555, public: true}} },
			want: verify.Inconclusive, check: "behaviour-other-id", repo: "example-org/gamma"},
		{name: "parent resolves refused C to universe member D, public", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, repoD}
			w.parentGet = map[int64]resp{repoC.ID: {status: 200, id: repoD.ID, public: true}}
		}, want: verify.Mismatch, check: "behaviour-public", repo: "example-org/delta"},
		{name: "parent resolves refused C to an unknown public ID", world: func(w *world) { w.parentGet = map[int64]resp{repoC.ID: {status: 200, id: 555, public: true}} },
			want: verify.Inconclusive, check: "behaviour-refusal-unconfirmed", repo: "example-org/gamma"},
		{name: "parent resolves refused C as public", world: func(w *world) { w.parentGet = map[int64]resp{repoC.ID: {status: 200, public: true}} },
			want: verify.Mismatch, check: "behaviour-public", repo: "example-org/gamma"},
		{name: "child GET C 200 with the ID of pinned B", world: func(w *world) { w.childGet = map[int64]resp{repoC.ID: {status: 200, id: repoB.ID}} },
			want: verify.Inconclusive, check: "behaviour-other-id", repo: "example-org/gamma"},
		{name: "child GET C 200 with an unknown private ID", world: func(w *world) { w.childGet = map[int64]resp{repoC.ID: {status: 200, id: 555}} },
			want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/gamma"},
		{name: "child GET A 200 unusable body", world: func(w *world) { w.childGet = map[int64]resp{repoA.ID: {status: 200, raw: "{"}} },
			want: verify.Inconclusive, check: "behaviour-no-answer"},
		{name: "child GET A 500", world: func(w *world) { w.childGet = map[int64]resp{repoA.ID: {status: 500}} },
			want: verify.Inconclusive, check: "behaviour-no-answer", repo: "example-org/alpha"},
		{name: "child GET B 429", world: func(w *world) { w.childGet = map[int64]resp{repoB.ID: {status: 429}} },
			want: verify.Inconclusive, check: "behaviour-no-answer", repo: "example-org/beta"},
		{name: "child GET B rate-limited 403 (remaining 0)", world: func(w *world) { w.childGet = map[int64]resp{repoB.ID: rateLimited403()} },
			want: verify.Inconclusive, check: "behaviour-no-answer"},
		{name: "child GET B rate-limited 403 (message)", world: func(w *world) {
			w.childGet = map[int64]resp{repoB.ID: {status: 403, raw: `{"message":"You have exceeded a secondary rate limit"}`}}
		}, want: verify.Inconclusive, check: "behaviour-no-answer"},
		{name: "child GET C rate-limited 403 (Retry-After)", world: func(w *world) {
			w.childGet = map[int64]resp{repoC.ID: {status: 403, hdr: map[string]string{"Retry-After": "1"}}}
		}, want: verify.Inconclusive, check: "behaviour-no-answer", hits: map[string]int{repoPath(repoC): 1}},
		{name: "child GET C 301", world: func(w *world) {
			w.childGet = map[int64]resp{repoC.ID: {status: 301, hdr: map[string]string{"Location": "https://api.github.com/repositories/103"}}}
		}, want: verify.Inconclusive, check: "behaviour-unexpected-status", repo: "example-org/gamma"},
		{name: "child GET A 401", world: func(w *world) { w.childGet = map[int64]resp{repoA.ID: {status: 401}} },
			want: verify.Inconclusive, check: "behaviour-unexpected-status"},
		{name: "child GET A timeout", world: func(w *world) {
			w.timeout = 200 * time.Millisecond
			w.childGet = map[int64]resp{repoA.ID: {status: 200, sleep: time.Second}}
		}, want: verify.Inconclusive, check: "behaviour-no-answer"},
		{name: "parent GET C 502", world: func(w *world) { w.parentGet = map[int64]resp{repoC.ID: {status: 502}} },
			want: verify.Inconclusive, check: "behaviour-no-answer", repo: "example-org/gamma"},
		{name: "parent GET C rate-limited", world: func(w *world) { w.parentGet = map[int64]resp{repoC.ID: rateLimited403()} },
			want: verify.Inconclusive, check: "behaviour-no-answer"},
	})
}

// Precedence: a conclusive mismatch ends verification and wins over an
// inconclusive answer found earlier. An inconclusive answer from data
// (duplicate, drift, incomplete listing) lets the independent checks run on;
// one where GitHub did not answer (transport, timeout, 5xx, 429, rate-limited
// 403) stops verification at once.
func TestChildPrecedence(t *testing.T) {
	four := func(w *world) { w.universe = []repo{repoA, repoB, repoC, repoD} }
	runTable(t, []tc{
		{name: "universe duplicate, then child listing differs: mismatch", world: func(w *world) {
			w.universe = []repo{repoA, repoB, repoC, repoC}
			w.child = []repo{repoA, repoB, repoC}
		}, want: verify.Mismatch, check: "child-listing-differs"},
		{name: "child listing duplicate, then C readable: mismatch", world: func(w *world) {
			w.child = []repo{repoA, repoB, repoB}
			w.childGet = map[int64]resp{repoC.ID: {status: 200}}
		}, want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/gamma"},
		{name: "C refusal unconfirmed, then D readable: mismatch", world: func(w *world) {
			four(w)
			w.parentGet = map[int64]resp{repoC.ID: {status: 404}}
			w.childGet = map[int64]resp{repoD.ID: {status: 200}}
		}, want: verify.Mismatch, check: "behaviour-outside-readable", repo: "example-org/delta"},
		{name: "C other ID, then D refusal unconfirmed: first inconclusive reported", world: func(w *world) {
			four(w)
			w.childGet = map[int64]resp{repoC.ID: {status: 200, id: repoB.ID}}
			w.parentGet = map[int64]resp{repoD.ID: {status: 404}}
		}, want: verify.Inconclusive, check: "behaviour-other-id", repo: "example-org/gamma", hits: map[string]int{repoPath(repoD): 2}},
		{name: "C 503 stops before D", world: func(w *world) {
			four(w)
			w.childGet = map[int64]resp{repoC.ID: {status: 503}, repoD.ID: {status: 200}}
		}, want: verify.Inconclusive, check: "behaviour-no-answer", repo: "example-org/gamma", hits: map[string]int{repoPath(repoD): 0}},
		{name: "universe 5xx stops before the child listing", world: func(w *world) {
			w.uniPage = map[int]resp{1: {status: 500}}
			w.child = []repo{repoA, repoB, repoC}
		}, want: verify.Inconclusive, check: "universe-incomplete/page-failed", hits: map[string]int{childList: 0}},
		{name: "child listing incomplete, then B refused: mismatch", world: func(w *world) {
			w.childNext = map[int]string{1: "https://evil.example/x"}
			w.childGet = map[int64]resp{repoB.ID: {status: 404}}
		}, want: verify.Mismatch, check: "behaviour-pinned-refused", repo: "example-org/beta"},
		// B listed under two names (a rename between pages): a refusal under
		// one of them proves nothing about B
		{name: "pinned ID under two names, refused under the first", world: func(w *world) {
			bNew := repo{repoB.ID, "example-org/beta-new", true}
			w.universe = []repo{repoA, repoB, repoC, bNew}
			w.childGet = map[int64]resp{repoB.ID: {status: 404}}
		}, want: verify.Inconclusive, check: "universe-duplicate", repo: "102"},
		{name: "two IDs under one name, pinned refused", world: func(w *world) {
			other := repo{106, "example-org/BETA", true} // the same name after lowercasing
			w.universe = []repo{repoA, other, repoB, repoC}
			w.childGet = map[int64]resp{repoB.ID: {status: 404}}
		}, want: verify.Inconclusive, check: "behaviour-name-ambiguous", repo: "example-org/beta"},
		{name: "universe mismatch stops before the child listing", world: func(w *world) {
			w.universe = []repo{repoA, repoC}
			w.child = []repo{repoA, repoB, repoB}
		}, want: verify.Mismatch, check: "universe-pinned-missing", hits: map[string]int{childList: 0}},
	})
}

// Installations larger than one page.
func TestChildLargeInstallation(t *testing.T) {
	big := func(w *world) {
		w.universe = nil
		for i := 0; i < 250; i++ {
			w.universe = append(w.universe, repo{int64(1000 + i), fmt.Sprintf("example-org/Repo-%03d", i), true})
		}
		a, b := w.universe[3], w.universe[201]
		w.child = []repo{a, b}
		w.pinned = map[int64]bool{a.ID: true, b.ID: true}
	}
	pinned := func(in *verify.Input) {
		in.Pinned = map[int64]string{1003: "example-org/repo-003", 1201: "example-org/repo-201"}
	}
	runTable(t, []tc{
		{name: "250 over 3 pages, stable", world: big, input: pinned, want: verify.Pass,
			hits: map[string]int{uniPath: 3, childList: 1, "/repos/example-org/Repo-003": 1, "/repos/example-org/Repo-201": 1, "/repos/example-org/Repo-249": 2}},
		{name: "total_count changes on page 3", world: func(w *world) { big(w); w.uniTotal = map[int]int{3: 251} }, input: pinned,
			want: verify.Inconclusive, check: "universe-incomplete/total-count-changed", hits: map[string]int{uniPath: 3}},
	})
}

func TestChildRequestBound(t *testing.T) {
	// Total work is bounded by the universe: one child GET per repository, one
	// parent GET per refusal, plus listing pages.
	wd := baseWorld()
	for i := 0; i < 20; i++ {
		wd.universe = append(wd.universe, repo{int64(200 + i), fmt.Sprintf("example-org/x-%d", i), true})
	}
	res, f := run(t, wd, goodInput())
	if res.Outcome != verify.Pass {
		t.Fatalf("%+v", res)
	}
	if got, want := len(f.Requests()), 1+1+len(wd.universe)+(len(wd.universe)-2); got != want {
		t.Fatalf("%d requests, want %d", got, want)
	}
}

func TestExpectedPermissions(t *testing.T) {
	cases := map[config.Profile]map[string]string{
		config.Read: {"contents": "read", "metadata": "read"},
		config.Push: {"contents": "write", "metadata": "read"},
		config.PR:   {"contents": "write", "pull_requests": "write", "metadata": "read"},
	}
	for p, want := range cases {
		got := verify.ExpectedPermissions(p)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%v: got %v, want %v", p, got, want)
		}
		got["x"] = "y" // callers get their own copy
		if _, ok := verify.ExpectedPermissions(p)["x"]; ok {
			t.Errorf("%v: shared map", p)
		}
	}
	if verify.ExpectedPermissions(0) != nil || verify.ExpectedPermissions(9) != nil {
		t.Error("invalid profile must have no permissions")
	}
}

func TestOutcomeZeroIsNotPass(t *testing.T) {
	var r verify.Result
	if r.Outcome == verify.Pass {
		t.Fatal("the zero Result must not be a pass")
	}
	for _, o := range []verify.Outcome{verify.Pass, verify.Mismatch, verify.Inconclusive} {
		if o.String() == "" || o.String() == "invalid" {
			t.Errorf("%d has no name", o)
		}
	}
}

// A name GitHub returns reaches Result.Repo only if it cannot carry a
// credential; otherwise the numeric ID is reported.
func TestChildRepoLabelNeverCarriesAToken(t *testing.T) {
	lowerChild := "example-org/" + strings.ToLower(childTok)
	runTable(t, []tc{
		{name: "token-shaped name in the child listing", world: func(w *world) {
			x := repo{107, lowerChild, true}
			w.universe = append(w.universe, x)
			w.child = []repo{repoA, repoB, x}
		}, want: verify.Mismatch, check: "child-listing-differs", repo: "107"},
		{name: "the child token as a name, public in the universe", world: func(w *world) {
			w.universe = append(w.universe, repo{108, "example-org/" + childTok, false})
		}, want: verify.Mismatch, check: "universe-public", repo: "108"},
		{name: "upper-case token prefix in a name", world: func(w *world) {
			w.universe = append(w.universe, repo{109, "example-org/GHS_abc", false})
		}, want: verify.Mismatch, check: "universe-public", repo: "109"},
		{name: "github_pat_ in a name, readable", world: func(w *world) {
			x := repo{110, "example-org/x-github_pat_11abc", true}
			w.universe = append(w.universe, x)
			w.childGet = map[int64]resp{x.ID: {status: 200}}
		}, want: verify.Mismatch, check: "behaviour-outside-readable", repo: "110"},
		{name: "pinned name from configuration that is token-shaped", world: func(w *world) { w.universe = []repo{repoA, repoC} },
			input: func(in *verify.Input) { in.Pinned[repoB.ID] = "example-org/ghu_x" },
			want:  verify.Mismatch, check: "universe-pinned-missing", repo: "102"},
		// S-1: the client secret is filtered too.
		{name: "the client secret as a name, public in the universe", world: func(w *world) {
			w.universe = append(w.universe, repo{112, "example-org/" + testkit.CanaryClientSecret, false})
		}, input: func(in *verify.Input) { in.ClientSecret = []byte(testkit.CanaryClientSecret) },
			want: verify.Mismatch, check: "universe-public", repo: "112"},
		{name: "the client secret in upper case inside a name, readable", world: func(w *world) {
			x := repo{113, "example-org/x-" + strings.ToUpper(testkit.CanaryClientSecret), true}
			w.universe = append(w.universe, x)
			w.childGet = map[int64]resp{x.ID: {status: 200}}
		}, input: func(in *verify.Input) { in.ClientSecret = []byte(testkit.CanaryClientSecret) },
			want: verify.Mismatch, check: "behaviour-outside-readable", repo: "113"},
		{name: "pinned name from configuration carrying the client secret", world: func(w *world) { w.universe = []repo{repoA, repoC} },
			input: func(in *verify.Input) {
				in.ClientSecret = []byte(testkit.CanaryClientSecret)
				in.Pinned[repoB.ID] = "example-org/" + testkit.CanaryClientSecret
			},
			want: verify.Mismatch, check: "universe-pinned-missing", repo: "102"},
		{name: "an ordinary name with an underscore", world: func(w *world) {
			w.universe = append(w.universe, repo{111, "example-org/my_repo", false})
		}, want: verify.Mismatch, check: "universe-public", repo: "example-org/my_repo"},
	})
}
