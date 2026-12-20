package main

import (
	"io"
	"log"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVersionLdflags(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sgt")
	if out, err := exec.Command("go", "build", "-ldflags", "-X main.version=1.2.3 -X main.commit=abc1234", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil || string(out) != "sandbox-gh-token 1.2.3 abc1234\n" {
		t.Errorf("%v %q", err, out)
	}
	plain := filepath.Join(t.TempDir(), "sgt")
	if out, err := exec.Command("go", "build", "-o", plain, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, _ = exec.Command(plain, "version").Output()
	if string(out) != "sandbox-gh-token dev dev\n" {
		t.Errorf("%q", out)
	}
}

// TestStdLoggerDiscarded: the process's standard logger writes nowhere. Go's
// HTTP transport logs through it (for example the raw bytes of unsolicited
// data on a fresh connection), and nothing may reach stderr that this tool
// did not compose (controlled diagnostics, S-2). The test binary runs this
// package's initialisation as the real binary does.
func TestStdLoggerDiscarded(t *testing.T) {
	if log.Writer() != io.Discard {
		t.Fatal("the standard logger is not discarded for the whole process")
	}
}
