package names

import (
	"reflect"
	"strings"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

func wantUsage(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: want error", what)
	}
	if exit.CodeOf(err) != exit.Usage {
		t.Fatalf("%s: code %d, want 2", what, exit.CodeOf(err))
	}
}

func TestSandboxGrammar(t *testing.T) {
	for _, ok := range []string{"sbx-test-1", strings.Repeat("a", 63), "0abc"} {
		if err := Sandbox(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"Sbx-1", "-x", "a.b", strings.Repeat("a", 64), "", "a\n", "a/b"} {
		wantUsage(t, bad, Sandbox(bad))
	}
}

func TestDomainGrammar(t *testing.T) {
	for _, ok := range []string{"work", "personal", strings.Repeat("a", 31)} {
		if err := Domain(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"owner", "1x", "a_b", strings.Repeat("a", 32), "", "A", "a\n"} {
		wantUsage(t, bad, Domain(bad))
	}
}

func TestBindingID(t *testing.T) {
	if err := BindingID("123e4567-e89b-12d3-a456-426614174000"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "x", "123E4567-e89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456-42661417400", "123e4567e89b12d3a456426614174000", "../123e4567-e89b-12d3-a456-426614174000"} {
		wantUsage(t, bad, BindingID(bad))
	}
}

func TestHelperPathGrammar(t *testing.T) {
	if err := HelperPath("/Users/example-user/.local/bin/sandbox-gh-token"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"/Users/j rgen/x", "/Users/jürgen/x", "rel/x", "/x;y", "", "/x\n", "/"} {
		wantUsage(t, bad, HelperPath(bad))
	}
}

func TestCanonicalSet(t *testing.T) {
	got, err := CanonicalSet([]string{"example-org/Beta", "example-org/alpha", "example-org/beta"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Repo{{"example-org", "alpha"}, {"example-org", "beta"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if s := got[0].String(); s != "example-org/alpha" {
		t.Fatal(s)
	}
	for _, bad := range [][]string{{"a"}, {"a/b/c"}, {}, nil, {"a/"}, {"/b"}, {"a/b c"}, {"a/b", "x"}} {
		_, err := CanonicalSet(bad)
		wantUsage(t, strings.Join(bad, ","), err)
	}
}

func TestParseRepoRejects(t *testing.T) {
	for _, bad := range []string{"", "a", "a/b/c", "a/", "/b", "a/..", "a/.", "-a/b", "a/b;c", "a b/c", "ö/x", "a/b\n"} {
		_, err := ParseRepo(bad)
		wantUsage(t, bad, err)
	}
	r, err := ParseRepo("Example-Org/Foo.bar_baz")
	if err != nil || r.String() != "example-org/foo.bar_baz" {
		t.Fatal(r, err)
	}
}
