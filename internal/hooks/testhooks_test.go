//go:build testhooks

package hooks

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func hooksFile(t *testing.T) string {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	f := exe + ".testhooks.json"
	t.Cleanup(func() { os.Remove(f) })
	return f
}

func TestTesthooksReadsFileNotEnv(t *testing.T) {
	t.Setenv("SGT_TEST_HOME", "/from/env")
	t.Setenv("SGT_TEST_OVERRIDE_HOME", "/from/env")
	if v, ok := Override("home"); ok {
		t.Fatalf("no file but got %q", v)
	}
	f := hooksFile(t)
	if err := os.WriteFile(f, []byte(`{"overrides":{"home":"/from/file"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, ok := Override("home"); !ok || v != "/from/file" {
		t.Errorf("got %q %v", v, ok)
	}
	if _, ok := Override("other"); ok {
		t.Error("unset key reported")
	}
}

func TestPauseBlocksUntilFile(t *testing.T) {
	dir := t.TempDir()
	f := hooksFile(t)
	os.WriteFile(f, []byte(`{"pause_dir":"`+dir+`"}`), 0o600)
	done := make(chan struct{})
	go func() { Pause("pt"); close(done) }()
	select {
	case <-done:
		t.Fatal("returned early")
	case <-time.After(100 * time.Millisecond):
	}
	os.WriteFile(filepath.Join(dir, "pt.go"), nil, 0o600)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("did not resume")
	}
}

// Subprocess: the test binary re-executes itself to observe os.Exit.
func TestFaultAndBadFileExit(t *testing.T) {
	if p := os.Getenv("HOOKS_CHILD"); p != "" {
		if p == "fault" {
			Fault("boom")
		} else {
			Override("x")
		}
		os.Exit(0)
	}
	f := hooksFile(t)
	run := func(mode string) int {
		cmd := exec.Command(os.Args[0], "-test.run=TestFaultAndBadFileExit")
		cmd.Env = append(os.Environ(), "HOOKS_CHILD="+mode)
		err := cmd.Run()
		if err == nil {
			return 0
		}
		return err.(*exec.ExitError).ExitCode()
	}
	os.WriteFile(f, []byte(`{"faults":["boom"]}`), 0o600)
	if c := run("fault"); c != 137 {
		t.Errorf("fault exit %d", c)
	}
	os.WriteFile(f, []byte(`{"faults":["other"]}`), 0o600)
	if c := run("fault"); c != 0 {
		t.Errorf("unlisted fault exit %d", c)
	}
	if err := os.WriteFile(f, []byte(" {\"faults\":[\"other\"],\n\t\"pause_dir\":\"\",\"overrides\":{\"x\":\"ü\",\"y\":\"\"}}\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := run("override"); c != 0 {
		t.Errorf("well-formed file with every key exit %d", c)
	}
	// U+FFFD is a valid character (literal or escaped), and so is a
	// surrogate pair; only invalid text is malformed.
	for _, good := range []string{"{\"overrides\":{\"x\":\"\xef\xbf\xbd\"}}", `{"overrides":{"\ufffd":"\uFFFD"}}`, `{"faults":["\ud83d\ude00"]}`, `{"faults":["\\ud800"]}`} {
		if err := os.WriteFile(f, []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
		if c := run("override"); c != 0 {
			t.Errorf("valid %q exit %d", good, c)
		}
	}
	for _, bad := range []string{`{not json`, `null`, `[]`, `{"overrides":{"x":null}}`, `{"pause_dir":null}`, `{"faults":[null]}`, `{"bogus":1}`,
		// Keys match exactly (encoding/json alone folds case).
		`{"FAULTS":["boom"]}`, `{"Overrides":{"x":"y"}}`, `{"Pause_Dir":"/tmp"}`,
		// A duplicate key is malformed at every level (a later value could hide a null).
		`{"pause_dir":null,"pause_dir":"/tmp"}`, `{"faults":[],"faults":["boom"]}`, `{"overrides":{"x":"a","x":"b"}}`,
		// Invalid UTF-8 in a string, raw or as a lone surrogate escape, is malformed, not U+FFFD.
		"{\"overrides\":{\"x\":\"a\xffb\"}}", "{\"overrides\":{\"\xff\":\"a\"}}", "{\"faults\":[\"\xc3\"]}", `{"overrides":{"x":"\udc00"}}`,
		`{"overrides":{"x":"\ud800x"}}`, `{"overrides":{"x":"\uD800\u0041"}}`, `{"overrides":{"\ud800":"a"}}`, `{"faults":["a\\\ud800"]}`,
	} {
		if err := os.WriteFile(f, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if c := run("override"); c != 9 {
			t.Errorf("malformed %q exit %d", bad, c)
		}
	}
}

func TestPauseWithoutFileReturnsImmediately(t *testing.T) {
	hooksFile(t) // registers cleanup; ensures no file is left behind
	done := make(chan struct{})
	go func() { Pause("x"); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Pause blocked without a hooks file")
	}
}

// Pause marks <pause_dir>/<point>.reached before it waits, so a test can act
// inside the window deterministically.
func TestPauseMarksReached(t *testing.T) {
	dir := t.TempDir()
	f := hooksFile(t)
	os.WriteFile(f, []byte(`{"pause_dir":"`+dir+`"}`), 0o600)
	done := make(chan struct{})
	go func() { Pause("pt"); close(done) }()
	reached := filepath.Join(dir, "pt.reached")
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(reached); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no reached marker")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("returned before the release")
	default:
	}
	os.WriteFile(filepath.Join(dir, "pt.go"), nil, 0o600)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("did not resume")
	}
}
