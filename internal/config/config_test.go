package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

const validYAML = `domain: work
roles: [interactive]
secret_source:
  type: 1password
  account: example.1password.com
keychain_password_ref: op://vault/item/keychain-password
accounts:
  - login: example-org
    id: 1000001
    interactive:
      ghtkn_app: example-sandboxes
      client_id: Iv23liEXAMPLE
      client_secret_ref: op://Example-Vault/example-sandboxes/credential
      installation_id: 11111111
      user_id: 7654321
      allow: { example-org/backend: pr, example-org/ios: pr, example-org/Alpha: read, example-org/beta: push }
`

func write(t *testing.T, home, domain, content string) {
	t.Helper()
	p := MacPaths(home, domain).Config
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func repo(t *testing.T, s string) names.Repo {
	t.Helper()
	r, err := names.ParseRepo(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLoadValid(t *testing.T) {
	home := t.TempDir()
	write(t, home, "work", validYAML)
	d, err := Load(home, "work")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "work" || len(d.Roles) != 1 || d.KeychainPasswordRef == "" || d.SecretSource == nil || len(d.Warnings) != 0 {
		t.Fatalf("%+v", d)
	}
	a, ok := d.AccountFor(repo(t, "Example-Org/Backend"))
	if !ok || a.ID != 1000001 || a.Interactive == nil || a.Interactive.UserID != 7654321 || a.Interactive.InstallationID != 11111111 {
		t.Fatalf("%+v", a)
	}
	if _, ok := d.AccountFor(repo(t, "other/x")); ok {
		t.Fatal("other account found")
	}
	if !a.Allowed(repo(t, "example-org/backend"), PR) || !a.Allowed(repo(t, "example-org/backend"), Read) {
		t.Fatal("pr allows all")
	}
	b := repo(t, "example-org/beta")
	if !a.Allowed(b, Push) || a.Allowed(b, PR) {
		t.Fatal("push entry")
	}
	if !a.Allowed(repo(t, "example-org/alpha"), Read) || a.Allowed(repo(t, "example-org/alpha"), Push) {
		t.Fatal("read entry (mixed case key)")
	}
	if a.Allowed(repo(t, "example-org/gamma"), Read) {
		t.Fatal("unlisted repository allowed")
	}
}

// A "!" in a comment is not a tag (a quoted value starting with "!" is
// covered in TestLoadRejects: it fails its own validation, not as a tag).
func TestLoadAcceptsBangOutsideTags(t *testing.T) {
	home := t.TempDir()
	y := "\uFEFF# Careful! ! not a tag\n" + strings.Replace(validYAML, "id: 1000001", "id: 1000001 # ! here", 1)
	y = strings.Replace(y, "account: example.1password.com", `account: "example.1password.com" # "!"`, 1)
	write(t, home, "work", y)
	if _, err := Load(home, "work"); err != nil {
		t.Fatal(err)
	}
}

// The bare-tag check reads node positions the way yaml.v3 counts them, in
// every encoding and with every line break yaml.v3 accepts: the valid file
// loads and the same file with "! " before the account id is refused.
func TestLoadBareTagAcrossEncodingsAndLineBreaks(t *testing.T) {
	utf16 := func(s string, le bool) string {
		var b []byte
		if le {
			b = append(b, 0xFF, 0xFE)
		} else {
			b = append(b, 0xFE, 0xFF)
		}
		for _, r := range s {
			if r > 0xFFFF {
				t.Fatal("fixture outside the BMP")
			}
			if le {
				b = append(b, byte(r), byte(r>>8))
			} else {
				b = append(b, byte(r>>8), byte(r))
			}
		}
		return string(b)
	}
	forms := map[string]func(string) string{
		"utf-16le":                func(s string) string { return utf16("# ü\n"+s, true) },
		"utf-16be":                func(s string) string { return utf16("# ü\n"+s, false) },
		"crlf":                    func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") },
		"cr":                      func(s string) string { return strings.ReplaceAll(s, "\n", "\r") },
		"nel and ls in a comment": func(s string) string { return "# a\u0085# b\u2028# c\n" + s },
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			write(t, home, "work", form(validYAML))
			if _, err := Load(home, "work"); err != nil {
				t.Fatalf("valid file refused: %v", err)
			}
			write(t, home, "work", form(strings.Replace(validYAML, "id: 1000001", "id: ! 1000001", 1)))
			_, err := Load(home, "work")
			if exit.CodeOf(err) != exit.Usage || !strings.Contains(fmt.Sprint(err), "tags") {
				t.Fatalf("bare tag not refused: %v", err)
			}
		})
	}
}

func TestLoadJobsBlockOnInteractiveHostWarns(t *testing.T) {
	home := t.TempDir()
	y := validYAML + `    jobs: { app_id: 99, private_key_ref: "op://v/i/key", installation_id: 22, allow: { example-org/backend: pr } }
`
	write(t, home, "work", y)
	d, err := Load(home, "work")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "jobs") {
		t.Fatalf("%v", d.Warnings)
	}
	if d.Accounts[0].Jobs != nil {
		t.Fatal("ignored jobs block was retained")
	}
}

func TestLoadRejects(t *testing.T) {
	rep := func(old, new string) string { return strings.Replace(validYAML, old, new, 1) }
	acct2 := `  - login: example-org
    id: 1
    interactive: { ghtkn_app: a, client_id: c, client_secret_ref: "op://a/b/c", installation_id: 1, user_id: 1, allow: { example-org/x: pr } }
`
	cases := []struct{ name, yaml, key string }{
		{"unknown host key", "host: example.com\n" + validYAML, "host"},
		{"unknown nested key", rep("user_id: 7654321", "user_id: 7654321\n      extra: a"), "unknown key"},
		{"duplicate account", validYAML + acct2, "duplicate account"},
		{"duplicate account id", validYAML + strings.Replace(strings.Replace(acct2, "login: example-org", "login: other", 1), "id: 1", "id: 1000001", 1), "duplicate account"},
		{"duplicate repo after lowercasing", rep("example-org/ios: pr", "example-org/Backend: pr"), "duplicate repository"},
		{"duplicate repo exact", rep("example-org/ios: pr", "example-org/backend: push"), "duplicate key"},
		{"owner mismatch", rep("example-org/ios: pr", "someoneelse/ios: pr"), "owner"},
		{"unknown key", "x: a\n" + validYAML, "unknown key"},
		{"domain mismatch", rep("domain: work", "domain: other"), "domain"},
		{"missing user_id", rep("      user_id: 7654321\n", ""), "user_id"},
		{"missing client_secret_ref", rep("      client_secret_ref: op://Example-Vault/example-sandboxes/credential\n", ""), "client_secret_ref"},
		{"missing installation_id", rep("      installation_id: 11111111\n", ""), "installation_id"},
		{"profile admin", rep("example-org/ios: pr", "example-org/ios: admin"), "profile"},
		{"profile none", rep("example-org/ios: pr", "example-org/ios: none"), "profile"},
		{"account id zero", rep("id: 1000001", "id: 0"), "id"},
		{"missing roles", rep("roles: [interactive]\n", ""), "roles"},
		{"bad role", rep("[interactive]", "[admin]"), "roles"},
		{"missing interactive block", "domain: work\nroles: [interactive]\naccounts:\n  - login: example-org\n    id: 5\n", "interactive"},
		{"no accounts", "domain: work\nroles: [interactive]\naccounts: []\n", "accounts"},
		{"duplicate yaml key", rep("domain: work\n", "domain: work\ndomain: work\n"), "domain"},
		{"wrong type", rep("installation_id: 11111111", "installation_id: notanumber"), "line"},
		{"bad secret_source type", rep("type: 1password", "type: file"), "secret_source"},
		{"bad ref", rep("op://vault/item/keychain-password", "plaintext-password"), "keychain_password_ref"},
		{"empty file", "", "domain"},
		{"alias on a repository key", rep("{ example-org/backend: pr,", "{ &k example-org/backend: pr, *k : push,"), "anchors"},
		{"alias on a value", rep("example-org/ios: pr", "example-org/ios: &p pr, example-org/android2: *p"), "anchors"},
		{"bool where a string belongs", rep("client_id: Iv23liEXAMPLE", "client_id: true"), "string"},
		{"number where a string belongs", rep("client_id: Iv23liEXAMPLE", "client_id: 123"), "string"},
		{"tagged sequence", rep("roles: [interactive]", "roles: !!map [interactive]"), "tags"},
		{"octal-looking id", rep("id: 1000001", "id: 077"), "decimal"},
		{"non-ascii op ref", rep("op://vault/item/keychain-password", "op://vault/item/sécret"), "keychain_password_ref"},
		{"hex id", rep("id: 1000001", "id: 0x10"), "decimal"},
		{"quoted id", rep("id: 1000001", `id: "1000001"`), "decimal"},
		{"op ref with query", rep("op://vault/item/keychain-password", "op://vault/item/field?attribute=otp"), "keychain_password_ref"},
		{"op ref odd character", rep("op://vault/item/keychain-password", "op://vault/item/pass#word"), "keychain_password_ref"},
		{"crafted key text", "\"mapping key \\\"host\\\" already defined at line 123456\": a\n" + validYAML, "unknown key"},
		{"anchor", rep("domain: work", "domain: &a work"), "anchors"},
		{"merge key", rep("interactive:\n", "interactive:\n      <<: {client_id: x}\n"), "plain strings"},
		{"sequence key with merge", "? [a]\n: 1\n<<: {b: 1}\n", "keys"},
		{"float id", rep("id: 1000001", "id: 1000001.9"), "non-integer"},
		{"null role", rep("[interactive]", "[interactive, null]"), "null"},
		{"null top-level key", "null: anything\n" + validYAML, "keys"},
		{"empty value", rep("keychain_password_ref: op://vault/item/keychain-password", "keychain_password_ref:"), "null"},
		{"explicit tag", rep("domain: work", "domain: !!str work"), "tags"},
		// yaml.v3 drops the non-specific tag "!" from the node; it is refused too.
		{"bare tag on a number", rep("id: 1000001", "id: ! 1000001"), "tags"},
		{"bare tag on an empty value", rep("id: 1000001", "id: !"), "tags"},
		{"bare tag on a key", rep("domain: work", "! domain: work"), "tags"},
		{"bare tag on a block mapping", rep("secret_source:\n", "secret_source: !\n"), "tags"},
		{"bare tag on a flow sequence", rep("roles: [interactive]", "roles: ! [interactive]"), "tags"},
		{"bare tag after non-ASCII on the line", rep("{ example-org/backend: pr, example-org/ios: pr,", `{ "example-org/bäckend": pr, example-org/ios: ! pr,`), "tags"},
		{"bare tag after a byte order mark", "\uFEFF" + rep("id: 1000001", "id: ! 1000001"), "tags"},
		{"quoted value starting with !", rep("client_id: Iv23liEXAMPLE", `client_id: "!Iv23liEXAMPLE"`), "client_id"},
		{"single-quoted value starting with !", rep("ghtkn_app: example-sandboxes", "ghtkn_app: '!x'"), "ghtkn_app"},
		{"two documents", validYAML + "---\n" + validYAML, "exactly one"},
		{"op ref without item", rep("op://vault/item/keychain-password", "op://vault"), "keychain_password_ref"},
		{"op ref empty segment", rep("op://vault/item/keychain-password", "op://vault//password"), "keychain_password_ref"},
		// SPEC 9.1 in every command: the client ID
		// names a keychain item and a ghtkn App's client.
		{"client ID .", rep("client_id: Iv23liEXAMPLE", `client_id: "."`), "client_id"},
		{"client ID ..", rep("client_id: Iv23liEXAMPLE", `client_id: ".."`), "client_id"},
		{"not yaml", "a: [", "syntax"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			write(t, home, "work", c.yaml)
			_, err := Load(home, "work")
			if err == nil || exit.CodeOf(err) != exit.Usage {
				t.Fatalf("err=%v", err)
			}
			if !strings.Contains(err.Error(), c.key) {
				t.Fatalf("message %q does not name %q", err, c.key)
			}
			if c.name == "crafted key text" && strings.Contains(err.Error(), "123456") {
				t.Fatalf("digits from a key were echoed: %q", err)
			}
		})
	}
}

func TestLoadDoesNotEchoValues(t *testing.T) {
	home := t.TempDir()
	secret := "ghp_SECRETSECRETSECRET1234"
	lower := "secretpassword" // a short lowercase password pasted as a key or login
	for _, y := range []string{
		strings.Replace(validYAML, "installation_id: 11111111", "installation_id: "+secret, 1),
		strings.Replace(validYAML, "example-org/ios: pr", "example-org/ios: "+secret, 1),
		strings.Replace(validYAML, "roles: [interactive]", "roles: ["+secret+"]", 1),
		strings.Replace(validYAML, "domain: work", "domain: work\n"+secret+": 1", 1),
		strings.Replace(validYAML, "keychain_password_ref: op://vault/item/keychain-password", "keychain_password_ref: "+secret, 1),
		strings.Replace(validYAML, "login: example-org", "login: "+secret, 1),
		strings.Replace(validYAML, "example-org/ios: pr", secret+": pr", 1),
		strings.Replace(validYAML, "domain: work", "domain: "+secret, 1),
		strings.Replace(validYAML, "domain: work", "domain: work\n"+lower+": 1", 1),
		strings.Replace(strings.Replace(validYAML, "login: example-org", "login: "+lower, 1), "ghtkn_app: example-sandboxes", "ghtkn_app: bad name", 1),
		strings.Replace(validYAML, "example-org/ios: pr", lower+"/ios: pr", 1),
		strings.Replace(validYAML, "example-org/ios: pr", "example-org/"+lower+": zzz", 1),
		strings.Replace(validYAML, "example-org/ios: pr", lower+": pr", 1),
	} {
		write(t, home, "work", y)
		_, err := Load(home, "work")
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), lower) {
			t.Fatalf("value echoed: %v", err)
		}
	}
}

func TestLoadAcceptsOpReferenceWithSpaceInSection(t *testing.T) {
	home := t.TempDir()
	y := strings.Replace(validYAML, "op://vault/item/keychain-password", `"op://vault/item/my section/password"`, 1)
	write(t, home, "work", y)
	if _, err := Load(home, "work"); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMissingFileAndBadDomain(t *testing.T) {
	home := t.TempDir()
	_, err := Load(home, "work")
	if exit.CodeOf(err) != exit.Usage {
		t.Fatal(err)
	}
	_, err = Load(home, "../x")
	if exit.CodeOf(err) != exit.Usage {
		t.Fatal(err)
	}
	_, err = Load(home, "owner")
	if exit.CodeOf(err) != exit.Usage {
		t.Fatal(err)
	}
}

func TestParseProfile(t *testing.T) {
	for s, want := range map[string]Profile{"read": Read, "push": Push, "pr": PR} {
		p, err := ParseProfile(s)
		if err != nil || p != want {
			t.Fatal(s, p, err)
		}
	}
	if !(Read < Push && Push < PR) {
		t.Fatal("order")
	}
	for _, bad := range []string{"none", "admin", "", "PR"} {
		if _, err := ParseProfile(bad); exit.CodeOf(err) != exit.Usage {
			t.Fatal(bad, err)
		}
	}
}

func TestMacPaths(t *testing.T) {
	p := MacPaths("/Users/x", "work")
	state := "/Users/x/Library/Application Support/sandbox-gh-token"
	want := Paths{
		Home:           "/Users/x",
		Config:         "/Users/x/.config/sandbox-gh-token/work.yaml",
		Keychain:       state + "/work/sandbox-gh-token-work.keychain-db",
		StateRoot:      state,
		StateDir:       state + "/work",
		GhtknDir:       state + "/work/ghtkn",
		StateLocks:     state + "/work/locks",
		Log:            state + "/work/sandbox-gh-token.log",
		OwnerRoot:      state + "/owner",
		Bindings:       state + "/owner/bindings",
		LifecycleLocks: state + "/owner/locks",
		Ghtkn:          "/Users/x/.local/bin/ghtkn",
		Binary:         "/Users/x/.local/bin/sandbox-gh-token",
	}
	if p != want {
		t.Fatalf("got %+v\nwant %+v", p, want)
	}
}

func TestHomeIgnoresEnv(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("HOME", "/tmp/x")
	h, err := Home()
	if err != nil || h != u.HomeDir {
		t.Fatalf("Home()=%q,%v want %q", h, err, u.HomeDir)
	}
}
