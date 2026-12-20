// Command fakeop stands in for the 1Password CLI in tests. It reads its script
// from <executable>.script.json and appends one JSON line per call to
// <executable>.calls.jsonl.
//
// Script: {"responses": {"<ref>": {"stdout": "...", "stderr": "...", "exit": N,
// "sleep_ms": N}}} where <ref> is the last argument of `op read` (the secret
// reference). A reference without a response exits 97.
package main

import (
	"encoding/json"
	"os"
	"time"
)

type response struct {
	Stdout  string `json:"stdout"`
	Stderr  string `json:"stderr"`
	Exit    int    `json:"exit"`
	SleepMS int    `json:"sleep_ms"`
}

type call struct {
	Args []string `json:"args"`
	PID  int      `json:"pid"`
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(98)
	}
	args := os.Args[1:]
	rec, _ := json.Marshal(call{Args: args, PID: os.Getpid()})
	f, err := os.OpenFile(exe+".calls.jsonl", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(98)
	}
	f.Write(append(rec, '\n'))
	f.Close()

	var s struct {
		Responses map[string]response `json:"responses"`
	}
	b, err := os.ReadFile(exe + ".script.json")
	if err != nil || json.Unmarshal(b, &s) != nil || len(args) == 0 {
		os.Exit(98)
	}
	r, ok := s.Responses[args[len(args)-1]]
	if !ok {
		os.Exit(97)
	}
	if r.SleepMS > 0 {
		time.Sleep(time.Duration(r.SleepMS) * time.Millisecond)
	}
	os.Stdout.WriteString(r.Stdout)
	os.Stderr.WriteString(r.Stderr)
	os.Exit(r.Exit)
}
