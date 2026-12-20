// Command fakeghtkn stands in for ghtkn in tests. It reads its script from
// <executable>.script.json and appends one JSON line per call to
// <executable>.calls.jsonl, so no test setting has to pass through the pinned
// environment the adapter gives it.
//
// Script: {"responses": {"<key>": [<response>, ...]}} where <key> is the first
// argument, or "agent <sub>" for agent subcommands. The n-th call with a key
// uses the n-th response; the last one repeats. A key without responses exits 97.
//
// Response: {"steps": [{"stdout": "..."} | {"stderr": "..."} | {"read_line": true} |
// {"sleep_ms": N} | {"wait_file": "<path>"} | {"hold_ms": N}], "exit": N, "block": bool}.
// read_line reads one line from stdin and discards it. wait_file waits until
// the file exists (at most 60 s, then exit 96). hold_ms starts a detached
// /bin/sleep that inherits stdout and stderr, so the pipes stay open for N ms
// after this process exits. block waits for SIGINT or SIGTERM before exiting.
package main

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type step struct {
	Stdout   *string `json:"stdout"`
	Stderr   *string `json:"stderr"`
	ReadLine bool    `json:"read_line"`
	SleepMS  int     `json:"sleep_ms"`
	WaitFile string  `json:"wait_file"`
	HoldMS   int     `json:"hold_ms"`
}

type response struct {
	Steps []step `json:"steps"`
	Exit  int    `json:"exit"`
	Block bool   `json:"block"`
}

type script struct {
	Responses map[string][]response `json:"responses"`
}

type call struct {
	Key  string   `json:"key"`
	Args []string `json:"args"`
	Env  []string `json:"env"`
	PID  int      `json:"pid"`
}

func key(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if args[0] == "agent" && len(args) > 1 {
		return "agent " + args[1]
	}
	return args[0]
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(98)
	}
	args := os.Args[1:]
	k := key(args)

	// Count earlier calls with this key before logging this one.
	n := 0
	if b, err := os.ReadFile(exe + ".calls.jsonl"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			var c call
			if json.Unmarshal([]byte(line), &c) == nil && c.Key == k {
				n++
			}
		}
	}
	rec, _ := json.Marshal(call{Key: k, Args: args, Env: os.Environ(), PID: os.Getpid()})
	f, err := os.OpenFile(exe+".calls.jsonl", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(98)
	}
	f.Write(append(rec, '\n'))
	f.Close()

	var s script
	b, err := os.ReadFile(exe + ".script.json")
	if err != nil || json.Unmarshal(b, &s) != nil {
		os.Exit(98)
	}
	rs := s.Responses[k]
	if len(rs) == 0 {
		os.Exit(97)
	}
	if n >= len(rs) {
		n = len(rs) - 1
	}
	r := rs[n]

	sig := make(chan os.Signal, 1)
	if r.Block {
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	}
	in := bufio.NewReader(os.Stdin)
	for _, st := range r.Steps {
		switch {
		case st.Stdout != nil:
			os.Stdout.WriteString(*st.Stdout)
		case st.Stderr != nil:
			os.Stderr.WriteString(*st.Stderr)
		case st.ReadLine:
			in.ReadString('\n')
		case st.SleepMS > 0:
			time.Sleep(time.Duration(st.SleepMS) * time.Millisecond)
		case st.WaitFile != "":
			waitFile(st.WaitFile)
		case st.HoldMS > 0:
			hold(st.HoldMS)
		}
	}
	if r.Block {
		<-sig
	}
	os.Exit(r.Exit)
}

func waitFile(p string) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(p); err == nil {
			return
		}
		if time.Now().After(deadline) {
			os.Exit(96)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// hold starts a descendant that keeps this process's stdout and stderr open.
func hold(ms int) {
	c := exec.Command("/bin/sleep", strconv.FormatFloat(float64(ms)/1000, 'f', 3, 64))
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if c.Start() != nil {
		os.Exit(95)
	}
}
