package logx

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func readLines(t *testing.T, p string) []map[string]any {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		out = append(out, m)
	}
	return out
}

func keys(m map[string]any) string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return strings.Join(k, ",")
}

const s2Keys = "action,binding_id,domain,exit_code,expires_at,fingerprint,outcome,timestamp"

func TestLogShape(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	l := Open(p)
	exp := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	l.Write(Entry{Domain: "dom", BindingID: "0b8f2c4e-1a2b-4c3d-8e9f-001122334455", Action: "token", Outcome: OK, Exit: 0, FP: "0123abcd", ExpiresAt: &exp})
	l.Write(Entry{Domain: "dom", Action: "reap", Outcome: Failed, Exit: 9})
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", fi, err)
	}
	ls := readLines(t, p)
	if len(ls) != 2 {
		t.Fatalf("lines %d", len(ls))
	}
	for _, m := range ls {
		if keys(m) != s2Keys {
			t.Errorf("keys %s", keys(m))
		}
		ts, ok := m["timestamp"].(string)
		if _, err := time.Parse(time.RFC3339Nano, ts); !ok || err != nil {
			t.Errorf("timestamp %v", m["timestamp"])
		}
	}
	a := ls[0]
	if a["domain"] != "dom" || a["binding_id"] != "0b8f2c4e-1a2b-4c3d-8e9f-001122334455" || a["action"] != "token" ||
		a["outcome"] != "ok" || a["exit_code"] != float64(0) || a["fingerprint"] != "0123abcd" || a["expires_at"] != "2026-11-20T12:00:00Z" {
		t.Errorf("entry %v", a)
	}
	b := ls[1]
	if b["expires_at"] != nil || b["binding_id"] != "" || b["fingerprint"] != "" || b["exit_code"] != float64(9) || b["outcome"] != "failed" {
		t.Errorf("entry %v", b)
	}
}

func TestLogOutcomesClosedSet(t *testing.T) {
	want := []Outcome{OK, Verified, Reused, Rejected, Inconclusive, Revoked, RevokePending, Refused, Failed}
	got := []string{}
	for _, o := range want {
		got = append(got, string(o))
	}
	if strings.Join(got, ",") != "ok,verified,reused,rejected,inconclusive,revoked,revoke-pending,refused,failed" {
		t.Errorf("outcomes %v", got)
	}
}

// Free text never reaches the log: an entry with any field outside its
// grammar or closed set is replaced by a fixed "log refused" line.
func TestLogRejectsFreeText(t *testing.T) {
	id := "0b8f2c4e-1a2b-4c3d-8e9f-001122334455"
	for i, e := range []Entry{
		{Domain: "Bad Domain", BindingID: "not-a-uuid", Action: "token\nINJECT", Outcome: Outcome("ghs_secretlooking text"), Exit: 3, FP: "zz"},
		{Domain: "dom", BindingID: id, Action: "server-rejected-request", Outcome: OK},
		{Domain: "dom", BindingID: id, Action: "token", Outcome: Outcome("worked-fine"), Exit: 0},
		{Domain: "dom", BindingID: id, Action: "token", Outcome: OK, Exit: 137},
		{Domain: "dom", BindingID: id, Action: "token", Outcome: OK, Exit: -1},
		{Domain: "dom", BindingID: id, Action: "token", Outcome: OK, FP: "0123abcde"},
		{Domain: "dom", BindingID: "0B8F2C4E-1A2B-4C3D-8E9F-001122334455", Action: "token", Outcome: OK},
	} {
		p := filepath.Join(t.TempDir(), "x.log")
		Open(p).Write(e)
		raw, _ := os.ReadFile(p)
		for _, bad := range []string{"Bad Domain", "not-a-uuid", "INJECT", "ghs_", "zz", "server-rejected", "worked-fine", "0123abcde", "0B8F"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("case %d: log contains %q: %s", i, bad, raw)
			}
		}
		ls := readLines(t, p)
		if len(ls) != 1 || keys(ls[0]) != s2Keys || ls[0]["action"] != "log" || ls[0]["outcome"] != "refused" ||
			ls[0]["exit_code"] != float64(9) || ls[0]["fingerprint"] != "" || ls[0]["expires_at"] != nil {
			t.Errorf("case %d: lines %v", i, ls)
		}
		if i > 0 && ls[0]["domain"] != "dom" {
			t.Errorf("case %d: valid domain dropped: %v", i, ls[0])
		}
	}
}

func TestLogActionsClosedSet(t *testing.T) {
	for _, a := range []string{"setup", "unlock", "lock", "agent", "auth", "register", "token", "close", "reap", "status", "ls", "doctor"} {
		p := filepath.Join(t.TempDir(), "x.log")
		Open(p).Write(Entry{Domain: "dom", Action: a, Outcome: OK})
		if ls := readLines(t, p); len(ls) != 1 || ls[0]["action"] != a || ls[0]["outcome"] != "ok" {
			t.Errorf("action %q: %v", a, ls)
		}
	}
}

func TestLogNeverFails(t *testing.T) {
	// Unwritable location: Write must not panic and must not create anything.
	l := Open(filepath.Join(t.TempDir(), "missing", "x.log"))
	l.Write(Entry{Domain: "dom", Action: "token", Outcome: OK})
	var nl *Logger
	nl.Write(Entry{Domain: "dom", Action: "token", Outcome: OK})
}

func TestLogTightensMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	os.WriteFile(p, nil, 0o644)
	os.Chmod(p, 0o644)
	Open(p).Write(Entry{Domain: "dom", Action: "token", Outcome: OK})
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}

func TestLogRefusesSymlink(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "target")
	os.WriteFile(target, nil, 0o600)
	p := filepath.Join(d, "x.log")
	os.Symlink(target, p)
	Open(p).Write(Entry{Domain: "dom", Action: "token", Outcome: OK})
	if b, _ := os.ReadFile(target); len(b) != 0 {
		t.Errorf("wrote through symlink: %q", b)
	}
}
