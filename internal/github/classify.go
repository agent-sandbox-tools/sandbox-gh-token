package github

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Class is the result class of one response.
type Class int

const (
	OK Class = iota
	NotFound
	Forbidden
	Unauthorized
	RateLimited
	Unavailable
	Redirect
	Other
)

func (c Class) String() string {
	return [...]string{"ok", "not-found", "forbidden", "unauthorized", "rate-limited", "unavailable", "redirect", "other"}[c]
}

// Result holds derived flags only; no response text leaves the package.
type Result struct {
	Status                  int
	Class                   Class
	NotInParentInstallation bool
}

// message extracts the JSON "message" field, else the raw body, lowercased.
func message(body []byte) string {
	var m struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &m) == nil && m.Message != "" {
		return strings.ToLower(m.Message)
	}
	return strings.ToLower(string(body))
}

func classify(status int, h http.Header, body []byte) Result {
	r := Result{Status: status}
	switch {
	case status >= 200 && status < 300:
		r.Class = OK
	case status >= 300 && status < 400:
		r.Class = Redirect
	case status == 401:
		r.Class = Unauthorized
	case status == 403:
		msg := message(body)
		if remainingZero(h) || len(h.Values("Retry-After")) > 0 || strings.Contains(msg, "rate limit") {
			r.Class = RateLimited
			break
		}
		r.Class = Forbidden
		r.NotInParentInstallation = strings.Contains(msg, "not accessible to the parent installation")
	case status == 404:
		r.Class = NotFound
	case status == 429:
		r.Class = RateLimited
	case status >= 500:
		r.Class = Unavailable
	default:
		r.Class = Other
	}
	return r
}

func remainingZero(h http.Header) bool {
	for _, v := range h.Values("X-RateLimit-Remaining") {
		if strings.TrimSpace(v) == "0" {
			return true
		}
	}
	return false
}
