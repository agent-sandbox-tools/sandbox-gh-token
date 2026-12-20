package github

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Repo is the subset of a repository the verification needs.
type Repo struct {
	ID       int64
	FullName string
	Private  bool
}

// Listing says whether a paginated listing is complete (SPEC 7.3). Why is a
// fixed enum: page-failed, off-origin, total-count-missing,
// total-count-changed, count-mismatch.
type Listing struct {
	Complete bool
	Why      string
}

const maxPages = 1000

type repoJSON struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
	Private  *bool  `json:"private"`
}

// toRepos validates every item: response text only crosses the package as a
// well-formed repository name and a positive ID.
func toRepos(in []repoJSON) ([]Repo, bool) {
	out := make([]Repo, len(in))
	for i, r := range in {
		if _, err := names.ParseRepo(r.FullName); err != nil || r.ID <= 0 || r.Private == nil {
			return nil, false
		}
		out[i] = Repo{r.ID, r.FullName, *r.Private}
	}
	return out, true
}

// nextLink returns the rel="next" URL across all Link header fields. ok is
// false when there is none; dup is true when several different ones exist; bad
// is true when a field does not tokenize cleanly (a missing '>', an unbalanced
// quote, text outside <...> and parameters): the caller must then treat the
// listing as unreadable, never as "no next". A link is <...>, its parameters
// follow up to a comma outside quotes, and quoted values may contain , ; < >.
func nextLink(values []string) (url string, ok, dup, bad bool) {
	for _, v := range values {
		rest := strings.TrimLeft(v, " \t,")
		for rest != "" {
			if rest[0] != '<' {
				return "", false, false, true
			}
			gt := strings.IndexByte(rest, '>')
			if gt < 0 {
				return "", false, false, true
			}
			target := rest[1:gt]
			rest = rest[gt+1:]
			end, inq := len(rest), false
		scan:
			for i := 0; i < len(rest); i++ {
				switch c := rest[i]; {
				case c == '\\' && inq:
					i++
				case c == '"':
					inq = !inq
				case c == ',' && !inq:
					end = i
					break scan
				}
			}
			if inq {
				return "", false, false, true
			}
			params := rest[:end]
			if t := strings.TrimLeft(params, " \t"); t != "" && t[0] != ';' {
				return "", false, false, true
			}
			rest = strings.TrimLeft(rest[min(end+1, len(rest)):], " \t,")
			if hasNextRel(params) {
				if ok && url != target {
					dup = true
				}
				url, ok = target, true
			}
		}
	}
	return
}

// hasNextRel reports whether a parameter list has rel with the token "next".
func hasNextRel(params string) bool {
	for len(params) > 0 {
		// split at the next ';' outside quotes
		end, inq := len(params), false
	scan:
		for i := 0; i < len(params); i++ {
			switch c := params[i]; {
			case c == '\\' && inq:
				i++
			case c == '"':
				inq = !inq
			case c == ';' && !inq:
				end = i
				break scan
			}
		}
		k, v, found := strings.Cut(strings.TrimSpace(params[:end]), "=")
		params = params[min(end+1, len(params)):]
		if !found || strings.ToLower(strings.TrimSpace(k)) != "rel" {
			continue
		}
		for _, rel := range strings.Fields(strings.ToLower(strings.Trim(strings.TrimSpace(v), `"`))) {
			if rel == "next" {
				return true
			}
		}
	}
	return false
}

// listRepos fetches every page. key names the array in the response object
// ("" = the response is a bare array without total_count); with a key,
// total_count is required and checked. The error is nil for every classified
// outcome; it is set only when a page could not be obtained at all (transport
// error, timeout, unreadable or oversized body), with Why "page-failed".
func (c *Client) listRepos(ctx context.Context, token, first, key string) ([]Repo, Listing, Result, error) {
	var all []Repo
	var last Result
	total, haveTotal := 0, false
	seen := map[string]bool{}
	next := first
	fail := func(why string) ([]Repo, Listing, Result, error) { return all, Listing{Why: why}, last, nil }
	for pages := 0; ; pages++ {
		if pages >= maxPages || seen[next] {
			return fail("page-failed")
		}
		seen[next] = true
		rp, err := c.do(ctx, "GET", next, bearer(token), nil, 200)
		last = rp.res
		if err != nil {
			// transport error, timeout or a body that could not be read:
			// returned as an error so it is never taken for a clean status
			return all, Listing{Why: "page-failed"}, last, err
		}
		if rp.res.Class != OK {
			return fail("page-failed")
		}
		var items []repoJSON
		var pageTotal *int
		if key == "" {
			if json.Unmarshal(rp.body, &items) != nil {
				return fail("page-failed")
			}
		} else {
			var raw map[string]json.RawMessage
			if json.Unmarshal(rp.body, &raw) != nil || json.Unmarshal(raw[key], &items) != nil {
				return fail("page-failed")
			}
			if tc, ok := raw["total_count"]; ok {
				if json.Unmarshal(tc, &pageTotal) != nil {
					pageTotal = nil
				}
			}
		}
		if items == nil { // JSON null or a missing array
			return fail("page-failed")
		}
		repos, ok := toRepos(items)
		if !ok {
			return fail("page-failed")
		}
		all = append(all, repos...)
		if key != "" {
			switch {
			case pageTotal == nil:
				return fail("total-count-missing")
			case !haveTotal:
				total, haveTotal = *pageTotal, true
			case total != *pageTotal:
				return fail("total-count-changed")
			}
		}
		link, ok, dup, bad := nextLink(rp.hdr.Values("Link"))
		if dup || bad {
			return fail("page-failed")
		}
		if !ok {
			break
		}
		if !strings.HasPrefix(link, c.base+"/") {
			return fail("off-origin")
		}
		next = link
	}
	if key != "" && total != len(all) {
		return fail("count-mismatch")
	}
	return all, Listing{Complete: true}, last, nil
}
