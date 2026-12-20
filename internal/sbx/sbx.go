// Package sbx is the only place the tool talks to Docker Sandboxes' `sbx`
// (output shapes of v0.57.0 in docs/sbx-0.57.0-shapes.md). The binary is at
// a fixed path (no PATH
// lookup). Subprocess output is used only for parsing; every error message is
// fixed text plus a verb name, never subprocess text.
package sbx

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/hooks"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"
)

// Sandbox is one entry of `sbx ls --json`.
type Sandbox struct{ Name, ID, Status string }

// Client is the tool's view of `sbx`.
type Client interface {
	List(ctx context.Context) ([]Sandbox, error)
	// Mounts returns host paths from `sbx inspect --format json`: host_mounts,
	// runtime_mounts, working_dir and effective_working_dir. Unparsable → exit 9.
	Mounts(ctx context.Context, sandbox string) ([]string, error)
	GlobalGitHubSecret(ctx context.Context) (bool, error)
	ScopedGitHubSecret(ctx context.Context, sandbox string) (bool, error)
	SecretSet(ctx context.Context, sandbox, command string) error // refresh fixed at 20m
	SecretRm(ctx context.Context, sandbox string) error
	Stop(ctx context.Context, sandbox string) error
}

// Refresh is the fixed refresh interval of the registered helper (SPEC 8.2).
const Refresh = "20m"

var candidates = []string{"/opt/homebrew/bin/sbx", "/usr/local/bin/sbx"}

// commandRe: an absolute helper path followed by single-space-separated
// arguments of plain characters, so the command is free of shell syntax (F3).
var commandRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]+( [A-Za-z0-9._-]+)*$`)

// callTimeout bounds every `sbx` call (secret set runs the helper once).
const callTimeout = 2 * time.Minute

// Find returns the `sbx` binary: a testhooks override, else the first of the
// fixed paths that is an executable regular file. No PATH lookup.
func Find() (string, error) {
	if p, ok := hooks.Override("sbx"); ok {
		return p, nil
	}
	return findIn(candidates)
}

func findIn(paths []string) (string, error) {
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exit.New(exit.Local, "sbx not found at %s or %s", paths[0], paths[len(paths)-1])
}

// Exec runs the real (or fake) `sbx` binary.
type Exec struct{ Bin string }

var _ Client = Exec{}

// run executes sbx and returns stdout. Failure is exit 9 with fixed text.
func (e Exec) run(ctx context.Context, verb string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.Bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = nil // discarded; never read
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, exit.New(exit.Local, "sbx %s failed", verb)
		}
		return nil, exit.New(exit.Local, "sbx %s: not runnable", verb)
	}
	return out.Bytes(), nil
}

func (e Exec) List(ctx context.Context) ([]Sandbox, error) {
	out, err := e.run(ctx, "ls", "ls", "--json")
	if err != nil {
		return nil, err
	}
	return parseList(out)
}

// inspectNameRe is sbx's documented sandbox name grammar (`sbx create --help`,
// v0.54.0): 2-63 ASCII letters, digits, hyphens or periods, no leading hyphen.
// v0.54.1's help adds that each dot-separated part starts and ends with a
// letter or digit and that "default" is reserved (v0.55.0's help is the same
// and adds reserved Windows device names; v0.57.0's is unchanged); this check
// stays the wider superset, so every name sbx accepts passes it.
// Inspect is read-only and runs for every sandbox of the daemon too, whose names
// need not fit this tool's own grammar.
var inspectNameRe = regexp.MustCompile(`^[A-Za-z0-9.][A-Za-z0-9.-]{1,62}$`)

func (e Exec) Mounts(ctx context.Context, sandbox string) ([]string, error) {
	if !inspectNameRe.MatchString(sandbox) {
		return nil, exit.New(exit.Usage, "invalid sandbox name for inspect: must be 2-63 ASCII letters, digits, hyphens or periods, not starting with a hyphen")
	}
	out, err := e.run(ctx, "inspect", "inspect", sandbox, "--format", "json")
	if err != nil {
		return nil, err
	}
	return parseMounts(out, sandbox)
}

// versionRe is a "v"-prefixed version as sbx prints it ("sbx version v0.57.0
// <commit> (build <id>)" in v0.57.0 and v0.55.0, without the build part in
// v0.54.1; the hex commit and the numeric build ID have no "v"), taken
// whole: further numeric fields and any suffix of letters, digits, '-',
// '+', '_' or '.' stay part of it (only trailing dots, the end of a
// sentence, are dropped), so v0.54.0-rc.1 and v0.54.0dev are not v0.54.0.
var versionRe = regexp.MustCompile(`\bv[0-9]+(?:\.[0-9]+)+[-+0-9A-Za-z_.]*`)

// Version runs `sbx version` and returns every distinct version it prints,
// in order. Output without one is unparsable (exit 9). The output itself is
// never returned: only versions matching the grammar.
func (e Exec) Version(ctx context.Context) ([]string, error) {
	out, err := e.run(ctx, "version", "version")
	if err != nil {
		return nil, err
	}
	var vs []string
	for _, v := range versionRe.FindAllString(string(out), -1) {
		if v = strings.TrimRight(v, "."); !slices.Contains(vs, v) {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 {
		return nil, unparsable("version")
	}
	return vs, nil
}

func (e Exec) GlobalGitHubSecret(ctx context.Context) (bool, error) {
	out, err := e.run(ctx, "secret ls", "secret", "ls", "-g", "--json")
	if err != nil {
		return false, err
	}
	entries, err := parseSecrets(out)
	if err != nil {
		return false, err
	}
	for _, s := range entries {
		if strings.EqualFold(s.Name, "github") {
			return true, nil
		}
	}
	return false, nil
}

func (e Exec) ScopedGitHubSecret(ctx context.Context, sandbox string) (bool, error) {
	if err := names.Sandbox(sandbox); err != nil {
		return false, err
	}
	out, err := e.run(ctx, "secret ls", "secret", "ls", "--sandbox", sandbox, "--json")
	if err != nil {
		return false, err
	}
	entries, err := parseSecrets(out)
	if err != nil {
		return false, err
	}
	found := false
	for _, s := range entries {
		if s.Scope != sandbox {
			return false, unparsable("secret ls") // a listing for one sandbox shows another scope
		}
		if strings.EqualFold(s.Name, "github") {
			found = true
		}
	}
	return found, nil
}

// SecretSet registers command as the sandbox's github helper with the fixed
// refresh and --force; verification stays on (F4), so a failing helper fails.
func (e Exec) SecretSet(ctx context.Context, sandbox, command string) error {
	if err := names.Sandbox(sandbox); err != nil {
		return err
	}
	if !commandRe.MatchString(command) {
		return exit.New(exit.Usage, "invalid helper command: an absolute path and plain arguments only")
	}
	_, err := e.run(ctx, "secret set", "secret", "set", "github", "--sandbox", sandbox, "--command", command, "--refresh", Refresh, "--force")
	return err
}

func (e Exec) SecretRm(ctx context.Context, sandbox string) error {
	if err := names.Sandbox(sandbox); err != nil {
		return err
	}
	_, err := e.run(ctx, "secret rm", "secret", "rm", "github", "--sandbox", sandbox, "--force")
	return err
}

func (e Exec) Stop(ctx context.Context, sandbox string) error {
	if err := names.Sandbox(sandbox); err != nil {
		return err
	}
	_, err := e.run(ctx, "stop", "stop", sandbox)
	return err
}

// IfSameID runs op only if `sbx ls --json` shows a sandbox called sandbox with
// the recorded ID, immediately beforehand (SPEC 6.4). gone is true, and op is
// not run, when the name is absent or carries another ID. Any failure of the
// inventory is exit 9 and op is not run.
func IfSameID(ctx context.Context, c Client, sandbox, id string, op func() error) (gone bool, err error) {
	if err := names.Sandbox(sandbox); err != nil {
		return false, err
	}
	if id == "" {
		return false, exit.New(exit.Local, "no recorded sbx ID for %s", sandbox)
	}
	list, err := c.List(ctx)
	if err != nil {
		return false, err
	}
	for _, s := range list {
		if s.Name == sandbox {
			if !strings.EqualFold(s.ID, id) { // UUIDs compare without regard to case
				return true, nil
			}
			return false, op()
		}
	}
	return true, nil
}
