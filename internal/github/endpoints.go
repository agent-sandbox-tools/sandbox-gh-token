package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// GetRepo reads GET /repos/{owner}/{name} with a user token.
func (c *Client) GetRepo(ctx context.Context, token, owner, name string) (Repo, Result, error) {
	rp, err := c.do(ctx, "GET", c.base+"/repos/"+esc(owner)+"/"+esc(name), bearer(token), nil, 200)
	if err != nil || rp.res.Class != OK {
		return Repo{}, rp.res, err
	}
	var r repoJSON
	if json.Unmarshal(rp.body, &r) != nil {
		return Repo{}, rp.res, exit.New(exit.Unavailable, "github: unusable repository response")
	}
	repos, ok := toRepos([]repoJSON{r})
	if !ok {
		return Repo{}, rp.res, exit.New(exit.Unavailable, "github: unusable repository response")
	}
	return repos[0], rp.res, nil
}

// GetUserID reads GET /user with a user token and returns the account ID.
func (c *Client) GetUserID(ctx context.Context, token string) (int64, Result, error) {
	rp, err := c.do(ctx, "GET", c.base+"/user", bearer(token), nil, 200)
	if err != nil || rp.res.Class != OK {
		return 0, rp.res, err
	}
	var u struct {
		ID int64 `json:"id"`
	}
	if json.Unmarshal(rp.body, &u) != nil || u.ID == 0 {
		return 0, rp.res, exit.New(exit.Unavailable, "github: unusable user response")
	}
	return u.ID, rp.res, nil
}

// InstallationRepos lists GET /user/installations/{id}/repositories (all pages).
func (c *Client) InstallationRepos(ctx context.Context, parent string, installationID int64) ([]Repo, Listing, Result, error) {
	return c.listRepos(ctx, parent, fmt.Sprintf("%s/user/installations/%d/repositories?per_page=100", c.base, installationID), "repositories")
}

// PrivateUserRepos lists GET /user/repos?visibility=private (all pages); the
// endpoint returns a bare array without total_count.
func (c *Client) PrivateUserRepos(ctx context.Context, child string) ([]Repo, Listing, Result, error) {
	return c.listRepos(ctx, child, c.base+"/user/repos?visibility=private&per_page=100", "")
}

// Scoped is a scoped-token response. Token is set whenever the response carried
// one, so the caller can revoke it even if the metadata is unusable.
type Scoped struct {
	Token       string
	ExpiresAt   *time.Time
	Permissions map[string]string
	MetadataOK  bool
}

// MintScoped calls POST /applications/{client_id}/token/scoped (Basic auth with
// the client ID and secret; the parent user token goes in the JSON body).
// A 2xx without a token returns an error. When the body was cut off or
// oversized, or the status is not 200, a token found in it is returned together
// with the error or a non-OK class (revoke it); MetadataOK is then false.
func (c *Client) MintScoped(ctx context.Context, clientID string, secret []byte, parent string, targetID int64, repoIDs []int64, perms map[string]string) (Scoped, Result, error) {
	body, err := json.Marshal(map[string]any{
		"access_token":   parent,
		"target_id":      targetID,
		"repository_ids": repoIDs,
		"permissions":    perms,
	})
	if err != nil {
		return Scoped{}, Result{Class: Other}, exit.New(exit.Local, "github: cannot encode request")
	}
	rp, err := c.do(ctx, "POST", c.base+"/applications/"+esc(clientID)+"/token/scoped", basic(clientID, secret), body, 200)
	if rp.res.Status < 200 || rp.res.Status > 299 {
		return Scoped{}, rp.res, err
	}
	// Custody: any 2xx body (also cut off, oversized or with an unexpected
	// status) may carry a token the caller must be able to revoke; it is
	// returned together with the read error (exit 7) in that case. Metadata is
	// trusted only from a complete 200 response.
	tok := scanToken(rp.body)
	if tok == "" {
		if err == nil {
			err = exit.New(exit.Unavailable, "github: scoped response carries no token")
		}
		return Scoped{}, rp.res, err
	}
	if err != nil || rp.res.Class != OK {
		return Scoped{Token: tok}, rp.res, err
	}
	return parseScoped(tok, rp.body), rp.res, nil
}

var (
	permKeyRe = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
	permVals  = map[string]bool{"read": true, "write": true, "admin": true}
)

// parseScoped extracts the metadata from a complete body if it parses.
func parseScoped(token string, b []byte) Scoped {
	s := Scoped{Token: token}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return s
	}
	expOK := false
	var es string
	if json.Unmarshal(raw["expires_at"], &es) == nil {
		if t, err := time.Parse(time.RFC3339, es); err == nil {
			s.ExpiresAt = &t
			expOK = true
		}
	}
	permOK := false
	var inst struct {
		Permissions map[string]*string `json:"permissions"`
	}
	if json.Unmarshal(raw["installation"], &inst) == nil && inst.Permissions != nil {
		perms := make(map[string]string, len(inst.Permissions))
		permOK = true
		for k, v := range inst.Permissions {
			if v == nil || !permKeyRe.MatchString(k) || !permVals[*v] {
				permOK = false
				break
			}
			perms[k] = *v
		}
		if permOK {
			s.Permissions = perms
		}
	}
	s.MetadataOK = expOK && permOK
	return s
}

// scanToken returns the top-level string field "token" of a possibly truncated
// JSON object, or "".
func scanToken(b []byte) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return ""
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return ""
		}
		if k, _ := kt.(string); k == "token" {
			var tok string
			if dec.Decode(&tok) != nil {
				return ""
			}
			return tok
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return ""
		}
	}
	return ""
}

// DeleteToken revokes a token: DELETE /applications/{client_id}/token.
func (c *Client) DeleteToken(ctx context.Context, clientID string, secret []byte, token string) (Result, error) {
	body, err := json.Marshal(map[string]string{"access_token": token})
	if err != nil {
		return Result{Class: Other}, exit.New(exit.Local, "github: cannot encode request")
	}
	rp, err := c.do(ctx, "DELETE", c.base+"/applications/"+esc(clientID)+"/token", basic(clientID, secret), body, 204)
	return rp.res, err
}
