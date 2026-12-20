// Package config loads and validates a domain's configuration file (SPEC 9.1).
//
// Diagnostics are composed from fixed text, key names, identifiers that passed
// their grammar and line numbers. A value from the file is never echoed, since
// it could be a mistakenly pasted secret.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Profile is a token permission profile. There is no "none" in configuration.
type Profile int

const (
	Read Profile = iota + 1
	Push
	PR
)

// ParseProfile parses "read", "push" or "pr".
func ParseProfile(s string) (Profile, error) {
	switch s {
	case "read":
		return Read, nil
	case "push":
		return Push, nil
	case "pr":
		return PR, nil
	}
	return 0, exit.New(exit.Usage, "invalid profile: must be read, push or pr")
}

// SecretSource says where static secrets are read from.
type SecretSource struct{ Type, Account string }

// Interactive is the interactive (user kind) App block of an account.
type Interactive struct {
	GhtknApp, ClientID, ClientSecretRef string
	InstallationID, UserID              int64
	Allow                               map[names.Repo]Profile
}

// Jobs is the jobs (installation kind) App block of an account.
type Jobs struct {
	AppID, InstallationID int64
	PrivateKeyRef         string
	Allow                 map[names.Repo]Profile
}

// Account is one account boundary.
type Account struct {
	Login       string
	ID          int64
	Interactive *Interactive
	Jobs        *Jobs
}

// Domain is a validated domain configuration.
type Domain struct {
	Name                string
	Roles               []string
	SecretSource        *SecretSource
	KeychainPasswordRef string
	Accounts            []Account
	Warnings            []string
}

// AccountFor returns the account whose login owns r.
func (d *Domain) AccountFor(r names.Repo) (*Account, bool) {
	for i := range d.Accounts {
		if strings.EqualFold(d.Accounts[i].Login, r.Owner) {
			return &d.Accounts[i], true
		}
	}
	return nil, false
}

// Allowed reports whether the account's interactive allow-list permits r at
// profile p or above.
func (a *Account) Allowed(r names.Repo, p Profile) bool {
	if a.Interactive == nil {
		return false
	}
	have, ok := a.Interactive.Allow[r]
	return ok && have >= p
}

type rawDomain struct {
	Domain              string       `yaml:"domain"`
	Roles               []string     `yaml:"roles"`
	SecretSource        *rawSource   `yaml:"secret_source"`
	KeychainPasswordRef string       `yaml:"keychain_password_ref"`
	Accounts            []rawAccount `yaml:"accounts"`
}

type rawSource struct {
	Type    string `yaml:"type"`
	Account string `yaml:"account"`
}

type rawAccount struct {
	Login       string          `yaml:"login"`
	ID          int64           `yaml:"id"`
	Interactive *rawInteractive `yaml:"interactive"`
	Jobs        *rawJobs        `yaml:"jobs"`
}

type rawInteractive struct {
	GhtknApp        string            `yaml:"ghtkn_app"`
	ClientID        string            `yaml:"client_id"`
	ClientSecretRef string            `yaml:"client_secret_ref"`
	InstallationID  int64             `yaml:"installation_id"`
	UserID          int64             `yaml:"user_id"`
	Allow           map[string]string `yaml:"allow"`
}

type rawJobs struct {
	AppID          int64             `yaml:"app_id"`
	PrivateKeyRef  string            `yaml:"private_key_ref"`
	InstallationID int64             `yaml:"installation_id"`
	Allow          map[string]string `yaml:"allow"`
}

const maxConfigSize = 1 << 20

var (
	identRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	acctRe  = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	// Anchored: decoder messages may embed text from the file after the prefix.
	lineRe  = regexp.MustCompile(`^(?:yaml: )?line (\d+):`)
	fieldRe = regexp.MustCompile(`^line \d+: field (.+) not found in type `)
	intRe   = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,17})$`)
)

func bad(format string, a ...any) error { return exit.New(exit.Usage, "configuration: "+format, a...) }

// namedKeys are the only key names that appear in diagnostics: the schema's
// own keys and the keys people plausibly add by mistake (a host or URL
// setting). Any other key could be a pasted secret and is reported by line
// number only.
var namedKeys = map[string]bool{
	"domain": true, "roles": true, "secret_source": true, "keychain_password_ref": true, "accounts": true,
	"type": true, "account": true, "login": true, "id": true, "interactive": true, "jobs": true,
	"ghtkn_app": true, "client_id": true, "client_secret_ref": true, "installation_id": true,
	"user_id": true, "allow": true, "app_id": true, "private_key_ref": true,
	"host": true, "hostname": true, "url": true, "api_url": true, "base_url": true, "server": true,
}

func safeKey(k string) string {
	if namedKeys[k] {
		return k
	}
	return "(not a schema key)"
}

// yamlErr converts a yaml.v3 error without echoing any value from the file.
func yamlErr(err error) error {
	var te *yaml.TypeError
	if errors.As(err, &te) && len(te.Errors) > 0 {
		e := te.Errors[0]
		ln := "?"
		if m := lineRe.FindStringSubmatch(e); m != nil {
			ln = m[1]
		}
		if m := fieldRe.FindStringSubmatch(e); m != nil {
			return bad("unknown key %s at line %s", safeKey(m[1]), ln)
		}
		return bad("value of the wrong type at line %s", ln)
	}
	ln := "?"
	if m := lineRe.FindStringSubmatch(err.Error()); m != nil {
		ln = m[1]
	}
	return bad("syntax error at line %s", ln)
}

func checkRef(key, v string) error {
	rest, ok := strings.CutPrefix(v, "op://")
	if !ok {
		return bad("%s must be an op:// reference", key)
	}
	segs := strings.Split(rest, "/")
	if len(segs) < 3 || len(segs) > 4 {
		return bad("%s must be op://vault/item/field or op://vault/item/section/field", key)
	}
	for _, sg := range segs {
		if strings.TrimSpace(sg) == "" {
			return bad("%s has an empty segment", key)
		}
		// 1Password names: ASCII letters, digits, space, - _ . (use IDs otherwise).
		// No query part: the tool reads plain values only.
		for _, r := range sg {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == ' ' || r == '-' || r == '_' || r == '.') {
				return bad("%s has a character outside ASCII letters, digits, space, - _ . in a segment", key)
			}
		}
	}
	return nil
}

func checkIdent(key, v string) error {
	if !identRe.MatchString(v) {
		return bad("%s is missing or contains characters outside [A-Za-z0-9._-]", key)
	}
	return nil
}

func positive(key string, v int64) error {
	if v <= 0 {
		return bad("%s is required and must be a positive number", key)
	}
	return nil
}

func parseAllow(where, login string, in map[string]string) (map[names.Repo]Profile, error) {
	if len(in) == 0 {
		return nil, bad("%s.allow must list at least one repository", where)
	}
	out := make(map[names.Repo]Profile, len(in))
	for k, v := range in {
		r, err := names.ParseRepo(k)
		if err != nil {
			return nil, bad("%s.allow has a key that is not owner/name", where)
		}
		if r.Owner != strings.ToLower(login) {
			return nil, bad("%s.allow names a repository whose owner is not the account's login", where)
		}
		p, err := ParseProfile(v)
		if err != nil {
			return nil, bad("%s.allow has an invalid profile (must be read, push or pr)", where)
		}
		if _, dup := out[r]; dup {
			return nil, bad("%s.allow lists a duplicate repository (after lowercasing)", where)
		}
		out[r] = p
	}
	return out, nil
}

// Load reads and validates <home>/.config/sandbox-gh-token/<domain>.yaml. It
// reads no store and no credential; every problem is exit 2.
func Load(home, domain string) (d *Domain, err error) {
	// yaml.v3 can panic on adversarial input; that is a configuration error.
	defer func() {
		if r := recover(); r != nil {
			d, err = nil, bad("the file is not a valid YAML document")
		}
	}()
	if err := names.Domain(domain); err != nil {
		return nil, err
	}
	path := MacPaths(home, domain).Config
	fi, err := os.Stat(path)
	if err != nil {
		return nil, bad("cannot read %s", path)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxConfigSize {
		return nil, bad("%s is not a regular file of at most 1 MiB", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, bad("cannot read %s", path)
	}
	// First pass over the syntax tree: reject constructs that would let the
	// typed decode coerce, drop or merge entries silently.
	nd := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := nd.Decode(&root); err != nil && !errors.Is(err, io.EOF) {
		return nil, yamlErr(err)
	}
	var extra yaml.Node
	if err := nd.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, bad("the file must hold exactly one YAML document")
	}
	if err := walk(&root, data); err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw rawDomain
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, yamlErr(err)
	}
	return validate(&raw, domain)
}

func validate(raw *rawDomain, domain string) (*Domain, error) {
	if raw.Domain == "" {
		return nil, bad("domain is required")
	}
	if raw.Domain != domain {
		return nil, bad("domain does not equal the file name's domain %s", domain)
	}
	d := &Domain{Name: domain, KeychainPasswordRef: raw.KeychainPasswordRef}
	if len(raw.Roles) == 0 {
		return nil, bad("roles is required (interactive, jobs)")
	}
	has := map[string]bool{}
	for _, r := range raw.Roles {
		if r != "interactive" && r != "jobs" {
			return nil, bad("roles contains an unknown role (allowed: interactive, jobs)")
		}
		if has[r] {
			return nil, bad("roles lists a role twice")
		}
		has[r] = true
	}
	d.Roles = append(d.Roles, raw.Roles...)
	if s := raw.SecretSource; s != nil {
		if s.Type != "1password" {
			return nil, bad("secret_source.type must be 1password")
		}
		if !acctRe.MatchString(s.Account) {
			return nil, bad("secret_source.account is required (a 1Password account domain)")
		}
		d.SecretSource = &SecretSource{Type: s.Type, Account: s.Account}
	}
	if d.KeychainPasswordRef != "" {
		if err := checkRef("keychain_password_ref", d.KeychainPasswordRef); err != nil {
			return nil, err
		}
	}
	if len(raw.Accounts) == 0 {
		return nil, bad("accounts is required and must not be empty")
	}
	logins := map[string]bool{}
	ids := map[int64]bool{}
	for i, ra := range raw.Accounts {
		where := "accounts[" + strconv.Itoa(i) + "]"
		if !ownerRe(ra.Login) {
			return nil, bad("%s.login is missing or not a valid GitHub login", where)
		}
		if err := positive(where+".id", ra.ID); err != nil {
			return nil, err
		}
		if logins[strings.ToLower(ra.Login)] || ids[ra.ID] {
			return nil, bad("%s is a duplicate account entry (same login or id)", where)
		}
		logins[strings.ToLower(ra.Login)] = true
		ids[ra.ID] = true
		acc := Account{Login: ra.Login, ID: ra.ID}
		if has["interactive"] {
			if ra.Interactive == nil {
				return nil, bad("%s.interactive is required for the interactive role", where)
			}
			in, err := validateInteractive(where+".interactive", ra.Login, ra.Interactive)
			if err != nil {
				return nil, err
			}
			acc.Interactive = in
		} else if ra.Interactive != nil {
			d.Warnings = append(d.Warnings, fmt.Sprintf("%s: interactive block ignored (the host has no interactive role)", where))
		}
		if has["jobs"] {
			if ra.Jobs == nil {
				return nil, bad("%s.jobs is required for the jobs role", where)
			}
			j, err := validateJobs(where+".jobs", ra.Login, ra.Jobs)
			if err != nil {
				return nil, err
			}
			acc.Jobs = j
		} else if ra.Jobs != nil {
			d.Warnings = append(d.Warnings, fmt.Sprintf("%s: jobs block ignored (the host has no jobs role)", where))
		}
		d.Accounts = append(d.Accounts, acc)
	}
	return d, nil
}

func ownerRe(s string) bool { _, err := names.ParseRepo(s + "/x"); return err == nil }

func validateInteractive(where, login string, r *rawInteractive) (*Interactive, error) {
	if err := checkIdent(where+".ghtkn_app", r.GhtknApp); err != nil {
		return nil, err
	}
	if err := checkIdent(where+".client_id", r.ClientID); err != nil {
		return nil, err
	}
	// The client ID names a keychain item and a ghtkn App's client: . and ..
	// are refused here, so every command finds them before its first
	// credential read (SPEC 9.1).
	if r.ClientID == "." || r.ClientID == ".." {
		return nil, bad("%s.client_id must not be . or ..", where)
	}
	if r.ClientSecretRef == "" {
		return nil, bad("%s.client_secret_ref is required", where)
	}
	if err := checkRef(where+".client_secret_ref", r.ClientSecretRef); err != nil {
		return nil, err
	}
	if err := positive(where+".installation_id", r.InstallationID); err != nil {
		return nil, err
	}
	if err := positive(where+".user_id", r.UserID); err != nil {
		return nil, err
	}
	allow, err := parseAllow(where, login, r.Allow)
	if err != nil {
		return nil, err
	}
	return &Interactive{GhtknApp: r.GhtknApp, ClientID: r.ClientID, ClientSecretRef: r.ClientSecretRef,
		InstallationID: r.InstallationID, UserID: r.UserID, Allow: allow}, nil
}

func validateJobs(where, login string, r *rawJobs) (*Jobs, error) {
	if err := positive(where+".app_id", r.AppID); err != nil {
		return nil, err
	}
	if r.PrivateKeyRef == "" {
		return nil, bad("%s.private_key_ref is required", where)
	}
	if err := checkRef(where+".private_key_ref", r.PrivateKeyRef); err != nil {
		return nil, err
	}
	if err := positive(where+".installation_id", r.InstallationID); err != nil {
		return nil, err
	}
	allow, err := parseAllow(where, login, r.Allow)
	if err != nil {
		return nil, err
	}
	return &Jobs{AppID: r.AppID, PrivateKeyRef: r.PrivateKeyRef, InstallationID: r.InstallationID, Allow: allow}, nil
}

// intKeys are the schema keys whose values are numbers; every other scalar
// value must be a string. A YAML boolean, timestamp or number where a string
// belongs would otherwise be coerced silently.
var intKeys = map[string]bool{"id": true, "installation_id": true, "user_id": true, "app_id": true}

// walk rejects anchors, aliases, merge keys, explicit tags, null and float
// values, non-string keys, duplicate keys and scalars of the wrong YAML type
// anywhere in the document. The schema uses none of them, and each can change
// what the typed decode sees without any error. src is the file's text.
func walk(n *yaml.Node, src []byte) error {
	lines, ok := sourceLines(src)
	if !ok {
		return bad("the file is not valid UTF-8 or UTF-16 text")
	}
	return walker{lines}.walkAs(n, "")
}

type walker struct{ lines [][]rune }

// sourceLines splits src into lines of characters the way yaml.v3 counts a
// node's Line and Column: a leading byte order mark is not counted, CR LF, CR,
// LF, NEL, LS and PS each end a line, every other character is one column.
// UTF-16 text (which yaml.v3 accepts after a byte order mark) is decoded first.
// The empty line appended last holds the end of the stream.
func sourceLines(src []byte) ([][]rune, bool) {
	var text []rune
	switch {
	case bytes.HasPrefix(src, []byte{0xFF, 0xFE}), bytes.HasPrefix(src, []byte{0xFE, 0xFF}):
		if len(src)%2 != 0 {
			return nil, false
		}
		u := make([]uint16, 0, len(src)/2-1)
		for i := 2; i < len(src); i += 2 {
			if src[0] == 0xFF {
				u = append(u, uint16(src[i])|uint16(src[i+1])<<8)
			} else {
				u = append(u, uint16(src[i])<<8|uint16(src[i+1]))
			}
		}
		text = utf16.Decode(u)
	default:
		src = bytes.TrimPrefix(src, []byte("\xEF\xBB\xBF"))
		if !utf8.Valid(src) {
			return nil, false
		}
		text = []rune(string(src))
	}
	var lines [][]rune
	start := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\r', '\n', '\u0085', '\u2028', '\u2029':
			lines = append(lines, text[start:i])
			if text[i] == '\r' && i+1 < len(text) && text[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	return append(lines, text[start:], nil), true
}

// bareTag reports whether n carries a tag in the source. yaml.v3 drops the
// non-specific tag "!" from the node (only other tags set TaggedStyle), but a
// node's position is that of its first property: an anchor (refused before
// this check) or a tag. Without one, the position holds the content, which
// never starts with "!" (a plain scalar cannot; quoted, block and flow content
// start with their own indicator). A position outside the text fails closed.
func (w walker) bareTag(n *yaml.Node) error {
	l, c := n.Line-1, n.Column-1
	if l < 0 || l >= len(w.lines) || c < 0 || c > len(w.lines[l]) {
		return bad("cannot locate a YAML node in the file (line %d)", n.Line)
	}
	if c < len(w.lines[l]) && w.lines[l][c] == '!' {
		return bad("explicit YAML tags are not allowed (line %d)", n.Line)
	}
	return nil
}

func (w walker) walkAs(n *yaml.Node, key string) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return bad("anchors and aliases are not allowed (line %d)", n.Line)
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return bad("explicit YAML tags are not allowed (line %d)", n.Line)
	}
	if n.Kind == yaml.ScalarNode || n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
		if err := w.bareTag(n); err != nil {
			return err
		}
	}
	switch n.Kind {
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return bad("null values are not allowed (line %d)", n.Line)
		case "!!float":
			return bad("non-integer numbers are not allowed (line %d)", n.Line)
		case "!!merge":
			return bad("merge keys are not allowed (line %d)", n.Line)
		}
		if intKeys[key] {
			if n.Tag != "!!int" || !intRe.MatchString(n.Value) {
				return bad("a plain decimal number is required (line %d)", n.Line)
			}
		} else if n.Tag != "!!str" {
			return bad("a string is required here; quote it (line %d)", n.Line)
		}
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Anchor != "" || k.Kind == yaml.AliasNode {
				return bad("anchors and aliases are not allowed (line %d)", k.Line)
			}
			if k.Kind == yaml.ScalarNode {
				if err := w.bareTag(k); err != nil {
					return err
				}
			}
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Style&yaml.TaggedStyle != 0 {
				return bad("keys must be plain strings (line %d)", k.Line)
			}
			if seen[k.Value] {
				return bad("duplicate key %s at line %d", safeKey(k.Value), k.Line)
			}
			seen[k.Value] = true
			if err := w.walkAs(n.Content[i+1], k.Value); err != nil {
				return err
			}
		}
		return nil
	}
	for _, c := range n.Content {
		if err := w.walkAs(c, ""); err != nil {
			return err
		}
	}
	return nil
}
