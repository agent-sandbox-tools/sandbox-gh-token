package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// homeGuard is the panic value of the guarded production home.
type homeGuard struct{}

// TestMain replaces the production Env's home with a guard: a command run
// with the zero Env (Run, the run helper) stops with a homeGuard panic before
// it reaches any path under the real home. Live state may exist on the developer's
// Mac (bindings, a keychain file, a ghtkn agent); no test of this package may
// reach it.
func TestMain(m *testing.M) {
	productionHome = func() (string, error) { panic(homeGuard{}) }
	os.Exit(m.Run())
}

// commandProbes are arguments that pass each command's own argument checks,
// so a command run with them reaches the home if anything does.
var commandProbes = map[string][]string{
	"setup":    {"setup", "--domain", testDomain},
	"unlock":   {"unlock", "--domain", testDomain},
	"lock":     {"lock", "--domain", testDomain},
	"agent":    {"agent", "start", "--domain", testDomain},
	"auth":     {"auth", "--domain", testDomain, "--account", "example-org"},
	"register": {"register", "--domain", testDomain, "--sandbox", "sbx-test-1", "--repo", "example-org/backend", "--kind", "user", "--profile", "pr"},
	"token":    {"token", "--domain", testDomain, "--binding", "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"},
	"close":    {"close", "--domain", testDomain, "--binding", "0b4c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"},
	"reap":     {"reap", "--domain", testDomain},
	"status":   {"status", "--sandbox", "sbx-test-1"},
	"ls":       {"ls", "--domain", testDomain},
	"doctor":   {"doctor", "--domain", testDomain},
}

// reachesHome runs args with the production Env and reports whether the
// command reached the (guarded) home.
func reachesHome(args []string) (reached bool, code int, errs string) {
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(homeGuard); !ok {
				panic(v)
			}
			reached = true
		}
	}()
	code, _, errs = run(args...)
	return false, code, errs
}

// TestProductionEnvNeverReachesTheHome proves the guard of TestMain: the
// production home is reached only through productionHome (no other
// reference to config.Home in the package), and every implemented command
// run with the production Env stops at that guard before its body touches
// anything under the home.
func TestProductionEnvNeverReachesTheHome(t *testing.T) {
	// Static: config.Home appears exactly once in the package's production
	// files, as productionHome's value. This runs first, so the dynamic part
	// below cannot reach the real home through another reference.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Home" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "config" {
					refs = append(refs, fset.Position(sel.Pos()).String())
				}
			}
			return true
		})
	}
	if len(refs) != 1 || !strings.HasPrefix(refs[0], "domain.go:") {
		t.Fatalf("config.Home must be referenced only by productionHome in domain.go; found %v", refs)
	}

	// Dynamic: every command but version has a probe, and with the
	// production Env each implemented one stops at the guard.
	var names []string
	for name := range commands {
		if name == "version" {
			continue
		}
		names = append(names, name)
		if commandProbes[name] == nil {
			t.Errorf("command %s has no probe in commandProbes", name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		args := commandProbes[name]
		if args == nil {
			continue
		}
		reached, code, errs := reachesHome(args)
		if !reached {
			t.Errorf("%s with the production Env did not stop at the home guard (code %d, stderr %q)", name, code, errs)
		}
	}
}
