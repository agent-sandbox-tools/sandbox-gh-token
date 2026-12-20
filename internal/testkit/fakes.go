package testkit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// BuildFake builds the fake binary cmd/<name> (fakeop, fakeghtkn, ...) into a
// fresh directory of this test and returns its path. The fake reads its script
// from <path>.script.json and logs its calls to <path>.calls.jsonl.
func BuildFake(t testing.TB, name string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", dst, "github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit/cmd/"+name)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("building %s: %v\n%s", name, err, out.String())
	}
	return dst
}

// WriteScript writes v as the fake's script.
func WriteScript(t testing.TB, bin string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin+".script.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Call is one logged call of a fake.
type Call struct {
	Key  string   `json:"key"`
	Args []string `json:"args"`
	Env  []string `json:"env"`
	PID  int      `json:"pid"` // fakeghtkn only
	// fakesbx "helper" entries (one run of a stored command): its exit
	// code (-1 ended by a signal, named in Signal; -2 could not be started),
	// the display fingerprint of its stdout, its stderr.
	Exit   *int   `json:"exit"`
	Signal int    `json:"signal"`
	OutFP  string `json:"out_fp"`
	Stderr string `json:"stderr"`
}

// Calls returns the fake's logged calls in order.
func Calls(t testing.TB, bin string) []Call {
	t.Helper()
	f, err := os.Open(bin + ".calls.jsonl")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Call
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<22)
	for sc.Scan() {
		var c Call
		if json.Unmarshal(sc.Bytes(), &c) == nil {
			out = append(out, c)
		}
	}
	return out
}

// CallsRaw returns the fake's call log as written (for leak checks).
func CallsRaw(t testing.TB, bin string) []byte {
	t.Helper()
	b, err := os.ReadFile(bin + ".calls.jsonl")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b
}
