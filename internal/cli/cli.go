// Package cli parses and dispatches commands (SPEC 8.1).
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// IO bundles the process streams so tests can substitute them.
type IO struct {
	Stdin            io.Reader
	Stdout, Stderr   io.Writer
	StdoutIsTerminal func() bool
}

// StdIO is the real process IO.
func StdIO() IO {
	return IO{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		StdoutIsTerminal: func() bool {
			fi, err := os.Stdout.Stat()
			if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
				return false
			}
			return isTTY(os.Stdout.Fd())
		},
	}
}

type repoList []string

func (r *repoList) String() string     { return strings.Join(*r, ",") }
func (r *repoList) Set(v string) error { *r = append(*r, v); return nil }

// flagSpec declares one command's flags: string flags, boolean flags, repeatable --repo.
type flagSpec struct {
	strs  []string
	bools []string
	repo  bool
}

var commands = map[string]flagSpec{
	"setup":    {strs: []string{"domain"}},
	"unlock":   {strs: []string{"domain"}},
	"lock":     {strs: []string{"domain"}},
	"agent":    {strs: []string{"domain"}},
	"auth":     {strs: []string{"domain", "account"}},
	"register": {strs: []string{"domain", "sandbox", "kind", "profile"}, repo: true},
	"token":    {strs: []string{"domain", "binding"}},
	"close":    {strs: []string{"domain", "binding", "sandbox"}, bools: []string{"stop"}},
	"reap":     {strs: []string{"domain"}},
	"version":  {},
	"status":   {strs: []string{"sandbox"}},
	"ls":       {strs: []string{"domain"}},
	"doctor":   {strs: []string{"domain"}},
}

func fail(io IO, code exit.Code, msg string) int {
	fmt.Fprintln(io.Stderr, "sandbox-gh-token: "+msg)
	return int(code)
}

// Run executes one command and returns the process exit code.
func Run(ctx context.Context, args []string, io IO) int {
	return RunWith(ctx, args, io, Env{})
}

// RunWith is Run with its collaborators supplied: the zero Env is the
// production environment.
func RunWith(ctx context.Context, args []string, io IO, env Env) int {
	if len(args) == 0 {
		return fail(io, exit.Usage, "usage: sandbox-gh-token <command> [flags]")
	}
	name, rest := args[0], args[1:]
	spec, ok := commands[name]
	if !ok {
		return fail(io, exit.Usage, "unknown command")
	}
	if name == "token" && refuseTerminal(io) {
		return fail(io, exit.Usage, msgTokenTerminal)
	}
	sub := ""
	if name == "agent" {
		if len(rest) == 0 || (rest[0] != "start" && rest[0] != "stop" && rest[0] != "status") {
			return fail(io, exit.Usage, "agent: expected start, stop or status")
		}
		sub, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(discard{})
	for _, s := range spec.strs {
		fs.String(s, "", "")
	}
	for _, b := range spec.bools {
		fs.Bool(b, false, "")
	}
	var repos repoList
	if spec.repo {
		fs.Var(&repos, "repo", "")
	}
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		// Fixed text only: flag errors can echo argument values.
		return fail(io, exit.Usage, name+": invalid flags or arguments")
	}
	if name == "version" {
		return runVersion(io)
	}
	switch name {
	case "setup", "unlock", "lock", "agent", "auth":
		return runStores(ctx, io, env, name, sub, flagValue(fs, "domain"), flagValue(fs, "account"))
	case "token":
		return runToken(ctx, io, env, flagValue(fs, "domain"), flagValue(fs, "binding"))
	case "register":
		return runRegister(ctx, io, env, flagValue(fs, "domain"), flagValue(fs, "sandbox"), repos, flagValue(fs, "kind"), flagValue(fs, "profile"))
	case "status":
		return runStatus(ctx, io, env, flagValue(fs, "sandbox"))
	case "close":
		return runClose(ctx, io, env, flagValue(fs, "domain"), flagValue(fs, "binding"), flagValue(fs, "sandbox"), flagValue(fs, "stop") == "true")
	case "ls":
		return runLs(io, env, flagValue(fs, "domain"))
	case "doctor":
		return runDoctor(ctx, io, env, flagValue(fs, "domain"))
	case "reap":
		return runReap(ctx, io, env, flagValue(fs, "domain"))
	}
	return fail(io, exit.Usage, name+": not implemented yet")
}

func flagValue(fs *flag.FlagSet, name string) string {
	if f := fs.Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
