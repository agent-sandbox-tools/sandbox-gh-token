// Command fakesbx stands in for `sbx` (0.57.0) in tests. Its state and its
// scripted failures live in <executable>.script.json and are rewritten by every
// call; each call is appended to <executable>.calls.jsonl.
//
// File: {"sandboxes": [{"name","id","status","agent","host_mounts":[paths],
// "runtime_mounts":[paths],"working_dir","effective_working_dir"}],
// "global": [{"name","type"}], "scoped": {"<sandbox>": {"<service>": "<command>"}},
// "fail": [{"key","nth","exit","stderr"}], "stdout": {"<key>": "<raw output>"},
// "recreate": [{"key","nth","sandbox"}], "counts": {"<key>": N}, "noise": "<text>"}.
// "noise" is also added as an extra field "noise" to the JSON objects of
// ls, inspect and secret ls.
//
// key is "ls", "inspect", "secret ls", "secret set", "secret rm", "stop",
// "version" (prints "sbx version v0.57.0 <commit> (build <id>)", the recorded
// shape, unless "stdout" replaces it) or "credential". "noise" is written to
// stderr at the start of every call.
// "fail" makes the nth call (1-based; 0 = every call) of key exit with stderr
// and no change; "stdout" replaces the output of key; "recreate" gives the
// sandbox a new ID (status running) before the nth call of key is handled.
// `secret set` without --no-verify runs the command once, split on spaces, with
// an empty environment in a fresh temporary directory (F3) and fails if it
// fails or prints nothing (F4). `credential --sandbox S` (not an sbx verb)
// stands in for the daemon fetching the sandbox's stored github secret: it
// runs the stored command the same way and exits 0 if it succeeded and
// printed something. Neither prints the command's output: each run is logged
// as key "helper" with its exit code (-1 and "signal" if a signal ended it,
// -2 if it could not be started), the SHA-256 display fingerprint of its
// stdout and its stderr. A helper that printed and then exited non-zero
// failed (SPEC 8.2; F4).
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type sandbox struct {
	Name      string   `json:"name"`
	ID        string   `json:"id"`
	Status    string   `json:"status"`
	Agent     string   `json:"agent"`
	Host      []string `json:"host_mounts"`
	Runtime   []string `json:"runtime_mounts"`
	WorkDir   string   `json:"working_dir"`
	EffWorkDr string   `json:"effective_working_dir"`
}

type secret struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type failure struct {
	Key    string `json:"key"`
	Nth    int    `json:"nth"`
	Exit   int    `json:"exit"`
	Stderr string `json:"stderr"`
}

type recreate struct {
	Key     string `json:"key"`
	Nth     int    `json:"nth"`
	Sandbox string `json:"sandbox"`
}

type state struct {
	Sandboxes []sandbox                    `json:"sandboxes"`
	Global    []secret                     `json:"global"`
	Scoped    map[string]map[string]string `json:"scoped"`
	Fail      []failure                    `json:"fail"`
	Stdout    map[string]string            `json:"stdout"`
	Recreate  []recreate                   `json:"recreate"`
	Counts    map[string]int               `json:"counts"`
	Noise     string                       `json:"noise,omitempty"`
}

type call struct {
	Key    string            `json:"key"`
	Args   []string          `json:"args"`
	Env    []string          `json:"env"`
	Exit   *int              `json:"exit,omitempty"`
	Signal int               `json:"signal,omitempty"`
	OutFP  string            `json:"out_fp,omitempty"`
	Stderr string            `json:"stderr,omitempty"`
	Files  map[string]string `json:"files,omitempty"`
}

func die(code int, msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(code)
}

func logCall(exe string, c call) {
	b, _ := json.Marshal(c)
	f, err := os.OpenFile(exe+".calls.jsonl", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(98)
	}
	f.Write(append(b, '\n'))
	f.Close()
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

func key(args []string) string {
	if len(args) >= 2 && args[0] == "secret" {
		return "secret " + args[1]
	}
	if len(args) >= 1 {
		return args[0]
	}
	return ""
}

func flagVal(args []string, name string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1], true
		}
	}
	return "", false
}

func has(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// runHelper runs a stored command the way sbx does: split on spaces, an empty
// environment, a fresh temporary directory. It logs the run (never the
// output) and reports whether it succeeded and printed something. Logged
// exit codes: the helper's own; -1 if a signal ended it (the signal number
// in "signal": the e2e profile kills a refused access with SIGKILL); -2 if it
// could not be started (a blank command, a missing or unrunnable path).
func runHelper(exe, cmdStr string) bool {
	fields := strings.Fields(cmdStr)
	if len(fields) == 0 {
		code := -2
		logCall(exe, call{Key: "helper", Args: []string{}, Env: []string{}, Exit: &code})
		return false
	}
	dir, err := os.MkdirTemp("", "sbx-credential-command-")
	if err != nil {
		os.Exit(98)
	}
	before, err := os.Lstat(dir)
	if err != nil {
		os.Exit(98)
	}
	c := exec.Command(fields[0], fields[1:]...)
	c.Env = []string{}
	c.Dir = dir
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	runErr := c.Run()
	// What the command left in its working directory is logged (it must
	// hold no secret), then the directory is removed.
	// Only the directory created above is read and removed: a replacement
	// is neither read nor removed. Regular files only (WalkDir does not
	// follow symlinks; a link is logged by name, never read through).
	files := map[string]string{}
	after, lerr := os.Lstat(dir)
	same := lerr == nil && after.IsDir() && os.SameFile(before, after)
	if !same {
		files["(replaced)"] = ""
	}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if !same {
			return filepath.SkipAll
		}
		if err != nil || p == dir {
			return nil
		}
		v := ""
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			v = string(b)
		}
		files[strings.TrimPrefix(p, dir)] = v
		return nil
	})
	if same {
		os.RemoveAll(dir)
	}
	code, sig := 0, 0
	if runErr != nil {
		code = -2 // not started (or not waited for)
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code, sig = -1, int(ws.Signal())
			}
		}
	}
	sum := sha256.Sum256(out.Bytes())
	logCall(exe, call{Key: "helper", Args: fields, Env: c.Env, Exit: &code, Signal: sig, OutFP: hex.EncodeToString(sum[:])[:8], Stderr: errb.String(), Files: files})
	return runErr == nil && out.Len() > 0
}

func (s *state) find(name string) *sandbox {
	for i := range s.Sandboxes {
		if s.Sandboxes[i].Name == name {
			return &s.Sandboxes[i]
		}
	}
	return nil
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(98)
	}
	args := os.Args[1:]
	var envNames []string // names only: values may be credentials
	for _, kv := range os.Environ() {
		envNames = append(envNames, strings.SplitN(kv, "=", 2)[0])
	}
	logCall(exe, call{Key: key(args), Args: args, Env: envNames})

	path := exe + ".script.json"
	lock, err := os.OpenFile(path+".lock", os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX) != nil {
		os.Exit(98)
	}
	var st state
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &st) != nil {
		os.Exit(98)
	}
	if st.Counts == nil {
		st.Counts = map[string]int{}
	}
	k := key(args)
	if st.Noise != "" {
		os.Stderr.WriteString(st.Noise)
	}
	st.Counts[k]++
	n := st.Counts[k]
	save := func() {
		out, _ := json.Marshal(&st)
		if os.WriteFile(path, out, 0o600) != nil {
			os.Exit(98)
		}
	}

	for _, r := range st.Recreate {
		if r.Key == k && (r.Nth == 0 || r.Nth == n) {
			if sb := st.find(r.Sandbox); sb != nil {
				sb.ID, sb.Status = newID(), "running"
				delete(st.Scoped, r.Sandbox) // sbx rm removes the sandbox's scoped secrets (F5)
			}
		}
	}
	for _, f := range st.Fail {
		if f.Key == k && (f.Nth == 0 || f.Nth == n) {
			save()
			die(f.Exit, f.Stderr)
		}
	}
	finish := func(out string) {
		save()
		if raw, ok := st.Stdout[k]; ok {
			out = raw
		}
		os.Stdout.WriteString(out)
		os.Exit(0)
	}

	switch k {
	case "ls":
		list := []map[string]any{}
		for _, s := range st.Sandboxes {
			e := map[string]any{"name": s.Name, "id": s.ID, "agent": s.Agent, "status": s.Status, "created_at": "2026-11-21T10:06:55Z"}
			if st.Noise != "" {
				e["noise"] = st.Noise
			}
			list = append(list, e)
		}
		o, _ := json.Marshal(list)
		finish(string(o) + "\n")
	case "inspect":
		if len(args) < 2 || st.find(args[1]) == nil {
			save()
			die(1, "no such sandbox")
		}
		s := st.find(args[1])
		hm := []map[string]any{}
		for _, p := range s.Host {
			hm = append(hm, map[string]any{"container_target": p, "host_path": p, "read_only": false})
		}
		rm := s.Runtime
		if rm == nil {
			rm = []string{}
		}
		obj := map[string]any{
			"id": s.ID, "name": s.Name, "agent": s.Agent, "state": s.Status,
			"runtime_mounts": rm, "host_mounts": hm,
			"working_dir": s.WorkDir, "effective_working_dir": s.EffWorkDr,
		}
		if st.Noise != "" {
			obj["noise"] = st.Noise
		}
		o, _ := json.MarshalIndent(obj, "", "  ")
		finish(string(o) + "\n")
	case "secret ls":
		entries := []map[string]any{}
		sbName, scoped := flagVal(args, "--sandbox")
		if has(args, "-g") || has(args, "--global") {
			for _, g := range st.Global {
				entries = append(entries, map[string]any{"scope": "global", "type": g.Type, "name": g.Name, "secret": "(stored)"})
			}
		} else {
			for _, sbn := range sortedKeys(st.Scoped) {
				if scoped && sbn != sbName {
					continue
				}
				for svc := range st.Scoped[sbn] {
					entries = append(entries, map[string]any{"scope": sbn, "type": "service", "name": svc, "secret": "(stored)"})
				}
			}
			if !scoped {
				for _, g := range st.Global {
					entries = append(entries, map[string]any{"scope": "global", "type": g.Type, "name": g.Name, "secret": "(stored)"})
				}
			}
		}
		top := map[string]any{"secrets": entries, "custom_secrets": []any{}, "shadowed_services": []any{}, "env_only_count": 0}
		if st.Noise != "" {
			top["noise"] = st.Noise
		}
		o, _ := json.Marshal(top)
		finish(string(o) + "\n")
	case "secret set":
		name, _ := flagVal(args, "--sandbox")
		cmdStr, _ := flagVal(args, "--command")
		if len(args) < 3 || args[2] != "github" || st.find(name) == nil || strings.TrimSpace(cmdStr) == "" {
			save()
			die(1, "bad secret set")
		}
		if _, exists := st.Scoped[name]["github"]; exists && !has(args, "--force") {
			save()
			die(1, "secret exists")
		}
		if !has(args, "--no-verify") && !runHelper(exe, cmdStr) {
			save()
			die(1, "credential command failed")
		}
		if st.Scoped == nil {
			st.Scoped = map[string]map[string]string{}
		}
		if st.Scoped[name] == nil {
			st.Scoped[name] = map[string]string{}
		}
		st.Scoped[name]["github"] = cmdStr
		finish("Applied secret to sandbox " + name + "\n")
	case "secret rm":
		name, _ := flagVal(args, "--sandbox")
		if _, ok := st.Scoped[name]["github"]; !ok || len(args) < 3 || args[2] != "github" {
			save()
			die(1, "no such secret")
		}
		delete(st.Scoped[name], "github")
		finish("Removed secret github (" + name + ")\n")
	case "credential":
		name, _ := flagVal(args, "--sandbox")
		cmdStr, ok := st.Scoped[name]["github"]
		if !ok || st.find(name) == nil {
			save()
			die(1, "no such secret")
		}
		save()
		if !runHelper(exe, cmdStr) {
			die(1, "credential command failed")
		}
		os.Exit(0)
	case "version":
		finish("sbx version v0.57.0 9d19048e5ee8fb0caeefbb564ec858260a6ce6dc (build 49776327632.1)\n")
	case "stop":
		if len(args) < 2 || st.find(args[1]) == nil {
			save()
			die(1, "no such sandbox")
		}
		st.find(args[1]).Status = "stopped"
		finish("Stopped sandbox " + args[1] + "\n")
	default:
		save()
		die(2, "unsupported")
	}
}
