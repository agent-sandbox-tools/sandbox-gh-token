package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/config"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/ghtkn"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/kv"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/lock"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/record"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/secrets"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

// searchKC is the fixture's keychain file with a scripted answer to the
// search-list question (keychain.File asks `security list-keychains`).
type searchKC struct {
	*recKC
	in  bool
	err error
}

func (k *searchKC) InSearchList() (bool, error) { return k.in, k.err }

type doctorEnv struct {
	f   *fx
	sbx string
	kc  *searchKC
}

func sbxSandbox(host ...string) map[string]any {
	return map[string]any{"name": "sbx-test-1", "id": lsSbxID, "status": "running", "host_mounts": host,
		"working_dir": "/home/agent/workspace", "effective_working_dir": "/home/agent/workspace"}
}

// writeSbx sets the fake sbx: one sandbox, no secret, plus extra keys.
func (e *doctorEnv) writeSbx(t *testing.T, sandboxes []any, extra map[string]any) {
	t.Helper()
	s := map[string]any{"sandboxes": sandboxes, "global": []any{}, "scoped": map[string]any{}}
	for k, v := range extra {
		s[k] = v
	}
	testkit.WriteScript(t, e.sbx, s)
}

// ghtknScript's version is the number only, answered in the real ghtkn
// shape (testkit.GhtknVersionOutput).
func ghtknScript(agentStatus, version string) map[string][]resp {
	vout, verr := testkit.GhtknVersionOutput(version)
	parentOut := testkit.CanaryParent + "\n"
	return map[string][]resp{
		"--version":    {{Steps: []step{{Stdout: &vout}, {Stderr: &verr}}}},
		"agent status": status(agentStatus),
		"get":          {{Steps: []step{{Stdout: &parentOut}}}},
	}
}

// doctorFx is a healthy domain: installed binary, protected paths (the
// fixture's Protect passes), an unlocked keychain file out of the search
// list with the current client secret, an unlocked agent, ghtkn 0.4.3 with
// the expected hash, sbx v0.57.0 with one sandbox mounting nothing of ours,
// GitHub answering for the configured user with private repositories only.
func doctorFx(t *testing.T) *doctorEnv {
	f := lsFx(t)
	if err := os.MkdirAll(filepath.Dir(f.paths.Binary), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.paths.Binary, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (secrets.Store{KV: f.kc}).Put(testClientID, []byte(testkit.CanaryClientSecret)); err != nil {
		t.Fatal(err)
	}
	if err := ghtkn.WriteConfig(filepath.Join(f.paths.GhtknDir, "ghtkn.yaml"), []ghtkn.App{{Name: testApp, ClientID: testClientID}}); err != nil {
		t.Fatal(err)
	}
	f.setGhtkn(ghtknScript(stUnlockedOn, "0.4.3"))
	b, err := os.ReadFile(f.ghtkn)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	f.env.GhtknSHA256 = hex.EncodeToString(sum[:])
	f.gh.SetHandler(tokenWorld)
	e := &doctorEnv{f: f, sbx: testkit.BuildFake(t, "fakesbx"), kc: &searchKC{recKC: f.kc}}
	e.writeSbx(t, []any{sbxSandbox()}, nil)
	f.env.SbxBin = e.sbx
	f.env.Keychain = func(config.Paths) (Keychain, error) { return e.kc, nil }
	return e
}

func (e *doctorEnv) doctor() (int, string, string) {
	return e.f.run("doctor", "--domain", testDomain)
}

// withUser answers GET /user with id, everything else as tokenWorld.
func withUser(id int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" {
			b, _ := json.Marshal(map[string]any{"id": id})
			w.Write(b)
			return
		}
		tokenWorld(w, r)
	}
}

// withPublicMember lists beta as public in the installation.
func withPublicMember(w http.ResponseWriter, r *http.Request) {
	withPublicNamed("example-org/beta")(w, r)
}

// withPublicNamed lists a public repository (ID 2) named name in the
// installation.
func withPublicNamed(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/user/installations/") {
			b, _ := json.Marshal(map[string]any{"total_count": 2, "repositories": []any{
				map[string]any{"id": 1, "full_name": "example-org/alpha", "private": true},
				map[string]any{"id": 2, "full_name": name, "private": false}}})
			w.Write(b)
			return
		}
		tokenWorld(w, r)
	}
}

func TestDoctorClean(t *testing.T) {
	e := doctorFx(t)
	code, out, errs := e.doctor()
	if code != 0 || errs != "" || out != "doctor: no findings\n" {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
	// Every check ran: sbx, ghtkn and GitHub were asked.
	keys := map[string]bool{}
	for _, c := range testkit.Calls(t, e.sbx) {
		keys[c.Key] = true
	}
	for _, k := range []string{"version", "ls", "secret ls", "inspect"} {
		if !keys[k] {
			t.Errorf("sbx %s not called", k)
		}
	}
	if !eq(e.f.ghtknKeys(), []string{"--version", "agent status", "get"}) {
		t.Errorf("ghtkn calls %v", e.f.ghtknKeys())
	}
	if e.f.gh.Hits("/user") != 1 || e.f.gh.Hits("/user/installations/11111111/repositories") != 1 {
		t.Errorf("GitHub hits: /user %d, listing %d", e.f.gh.Hits("/user"), e.f.gh.Hits("/user/installations/11111111/repositories"))
	}
	e.f.assertNoSecretsOutsideStore(out, errs)
}

// TestDoctorSbxVersionIsANote: sbx is not pinned (SPEC A7). Another
// version, a prerelease or an earlier pin is a note on stderr, not a
// finding: exit 0 and "no findings" when nothing else is wrong.
func TestDoctorSbxVersionIsANote(t *testing.T) {
	for _, tc := range []struct{ name, version string }{
		{"a newer version v0.57.1", "sbx v0.57.1 (0123abc)\n"},
		{"sbx v0.55.0, the previous pin", "sbx version v0.55.0 4e3a1998da25c1634f14e4c6ddc6ccefc9904449 (build 46438929366.1)\n"},
		{"sbx v0.54.1, a pin before that", "sbx version v0.54.1 3df896d5784200e8dfe6dca28ebd7102fe064169\n"},
		{"sbx v0.54.0, the first pin", "sbx version v0.54.0 4bec4a5ce093466e54b034146965b143d065dc09\n"},
		{"sbx prerelease of v0.57.0", "sbx version v0.57.0-rc.1 0123abc (build 1.1)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := doctorFx(t)
			e.writeSbx(t, []any{sbxSandbox()}, map[string]any{"stdout": map[string]string{"version": tc.version}})
			code, out, errs := e.doctor()
			if code != 0 || out != "doctor: no findings\n" {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
			if !strings.Contains(errs, "doctor: note: sbx v") || !strings.Contains(errs, "differs from "+recordedSbxVersion) {
				t.Errorf("no version note: %q", errs)
			}
		})
	}
	t.Run("the recorded version", func(t *testing.T) {
		e := doctorFx(t)
		code, out, errs := e.doctor()
		if code != 0 || errs != "" || out != "doctor: no findings\n" {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
	})
}

// TestDoctorFindings: each problem alone is one finding on stderr, exit 1.
func TestDoctorFindings(t *testing.T) {
	const otherBinding = "3e7f4051-6273-4d8e-9fa0-a1b2c3d4e5f6"
	cases := []struct {
		name   string
		prep   func(t *testing.T, e *doctorEnv)
		want   []string
		absent []string
		lines  int // stderr lines; 0 means 1
	}{
		{"global github secret (S-5)", func(t *testing.T, e *doctorEnv) {
			e.writeSbx(t, []any{sbxSandbox()}, map[string]any{"global": []any{map[string]string{"name": "github", "type": "service"}}})
		}, []string{"global github secret"}, nil, 0},
		{"agent stopped", func(t *testing.T, e *doctorEnv) {
			e.f.setGhtkn(ghtknScript(stNotRunning, "0.4.3"))
		}, []string{"not running", "agent start"}, nil, 0},
		{"agent locked", func(t *testing.T, e *doctorEnv) {
			e.f.setGhtkn(ghtknScript(stLocked, "0.4.3"))
		}, []string{"agent", "locked", "unlock"}, nil, 0},
		{"keychain file locked", func(t *testing.T, e *doctorEnv) {
			if err := e.f.kc.Lock(); err != nil {
				t.Fatal(err)
			}
		}, []string{"keychain file", "locked", "unlock"}, nil, 0},
		{"keychain file in the search list", func(t *testing.T, e *doctorEnv) { e.kc.in = true }, []string{"search list"}, nil, 0},
		{"GET /user is another user", func(t *testing.T, e *doctorEnv) { e.f.gh.SetHandler(withUser(999)) },
			[]string{"user ID 999", "7654321"}, nil, 0},
		{"a public repository in the installation", func(t *testing.T, e *doctorEnv) { e.f.gh.SetHandler(withPublicMember) },
			[]string{"example-org/beta", "public", "11111111"}, []string{"alpha"}, 0},
		// S-1: a name that carries the client secret,
		// the parent or a token shape is named by its numeric ID.
		{"a public repository named like the client secret", func(t *testing.T, e *doctorEnv) {
			e.f.gh.SetHandler(withPublicNamed("example-org/x-" + strings.ToUpper(testkit.CanaryClientSecret)))
		}, []string{"repository 2 in installation 11111111 is public"}, []string{"example-org/x-"}, 0},
		{"a public repository named like the parent token", func(t *testing.T, e *doctorEnv) {
			e.f.gh.SetHandler(withPublicNamed("example-org/" + strings.ToLower(testkit.CanaryParent)))
		}, []string{"repository 2 in installation 11111111 is public"}, []string{"example-org/ghu"}, 0},
		{"a public repository while the client secret cannot be read", func(t *testing.T, e *doctorEnv) {
			if err := (secrets.Store{KV: e.f.kc}).Delete(testClientID); err != nil {
				t.Fatal(err)
			}
			e.f.gh.SetHandler(withPublicMember)
		}, []string{"repository 2 in installation 11111111 is public"}, []string{"beta"}, 0},
		{"a public repository with a token-shaped name", func(t *testing.T, e *doctorEnv) {
			e.f.gh.SetHandler(withPublicNamed("example-org/github_pat_x"))
		}, []string{"repository 2 in installation 11111111 is public"}, []string{"github_pat"}, 0},
		{"ghtkn version is not 0.4.3", func(t *testing.T, e *doctorEnv) {
			e.f.setGhtkn(ghtknScript(stUnlockedOn, "0.4.4"))
		}, []string{"ghtkn", "0.4.3"}, nil, 0},
		{"ghtkn hash is not the pinned one", func(t *testing.T, e *doctorEnv) { e.f.env.GhtknSHA256 = strings.Repeat("0", 64) },
			[]string{"ghtkn", "SHA-256"}, nil, 0},
		{"S-6 failure for the binary", func(t *testing.T, e *doctorEnv) {
			bin := e.f.paths.Binary
			e.f.env.Protect = func(p, _ string) error {
				if p == bin {
					return exit.New(exit.Usage, "S-6: %s is writable by others", p)
				}
				return nil
			}
		}, []string{"S-6", "installed binary"}, nil, 0},
		{"S-6 failure for the configuration", func(t *testing.T, e *doctorEnv) {
			cfg := e.f.paths.Config
			e.f.env.Protect = func(p, _ string) error {
				if p == cfg {
					return exit.New(exit.Usage, "S-6: %s is writable by others", p)
				}
				return nil
			}
		}, []string{"S-6", "configuration file"}, nil, 0},
		{"binary under a sandbox mount", func(t *testing.T, e *doctorEnv) {
			e.writeSbx(t, []any{sbxSandbox(filepath.Dir(e.f.paths.Binary))}, nil)
		}, []string{"S-6", "S-6 mount check"}, nil, 0},
		{"configuration under a sandbox mount", func(t *testing.T, e *doctorEnv) {
			e.writeSbx(t, []any{sbxSandbox(filepath.Dir(e.f.paths.Config))}, nil)
		}, []string{"S-6", "S-6 mount check"}, nil, 0},
		{"~/Library under a sandbox mount: an ancestor of the state directory (SPEC S-6)", func(t *testing.T, e *doctorEnv) {
			e.writeSbx(t, []any{sbxSandbox(filepath.Join(e.f.paths.Home, "Library"))}, nil)
		}, []string{"S-6", "state directory", "doctor reports this"}, nil, 0},
		{"a working directory under owner/: a descendant of the state directory (SPEC S-6)", func(t *testing.T, e *doctorEnv) {
			s := sbxSandbox()
			s["working_dir"] = e.f.paths.Bindings
			e.writeSbx(t, []any{s}, nil)
		}, []string{"S-6", "state directory", "doctor reports this"}, nil, 0},
		{"hooks file next to the binary", func(t *testing.T, e *doctorEnv) {
			if err := os.WriteFile(e.f.paths.Binary+".testhooks.json", []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"hooks file"}, nil, 0},
		{"client secret kept only for a retired client ID", func(t *testing.T, e *doctorEnv) {
			if err := (secrets.Store{KV: e.f.kc}).Put("Iv23liRETIRED", []byte(testkit.CanaryClientSecret)); err != nil {
				t.Fatal(err)
			}
			plantBinding(t, e.f, lsMine, testDomain, "sbx-test-2", "Iv23liRETIRED", record.Active)
		}, []string{"retired client ID Iv23liRETIRED", "kept only because"}, nil, 0},
		{"client secret of a retired client ID nothing references", func(t *testing.T, e *doctorEnv) {
			if err := (secrets.Store{KV: e.f.kc}).Put("Iv23liRETIRED", []byte(testkit.CanaryClientSecret)); err != nil {
				t.Fatal(err)
			}
		}, []string{"retired client ID Iv23liRETIRED", "nothing references it"}, nil, 0},
		{"client secret of a retired client ID with an unreadable record", func(t *testing.T, e *doctorEnv) {
			if err := (secrets.Store{KV: e.f.kc}).Put("Iv23liRETIRED", []byte(testkit.CanaryClientSecret)); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(e.f.paths.Bindings, lsMine+".json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"retired client ID Iv23liRETIRED", "no readable binding record", lsMine}, []string{"nothing references it"}, 2},
		{"ghtkn configuration stale (another client ID)", func(t *testing.T, e *doctorEnv) {
			if err := ghtkn.WriteConfig(filepath.Join(e.f.paths.GhtknDir, "ghtkn.yaml"), []ghtkn.App{{Name: testApp, ClientID: "Iv23liOLDAPP"}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				// The parent of the App ghtkn knows under that name is never
				// fetched, so GitHub is not asked with it.
				if ks := e.f.ghtknKeys(); slices.Contains(ks, "get") {
					t.Errorf("ghtkn get ran with a stale ghtkn configuration: %v", ks)
				}
				if n := len(e.f.gh.Requests()); n != 0 {
					t.Errorf("GitHub asked %d times", n)
				}
			})
		}, []string{"ghtkn configuration", "setup", "GitHub checks skipped"}, nil, 0},
		{"configuration under a sandbox mount, binary missing", func(t *testing.T, e *doctorEnv) {
			if err := os.Remove(e.f.paths.Binary); err != nil {
				t.Fatal(err)
			}
			e.f.env.Protect = func(p, _ string) error {
				if _, err := os.Stat(p); err != nil {
					return exit.New(exit.Usage, "S-6: cannot inspect %s", p)
				}
				return nil
			}
			e.writeSbx(t, []any{sbxSandbox(filepath.Dir(e.f.paths.Config))}, nil)
		}, []string{"installed binary", "S-6 mount check"}, nil, 2},
		{"an unreadable record", func(t *testing.T, e *doctorEnv) {
			if err := os.WriteFile(filepath.Join(e.f.paths.Bindings, lsMine+".json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{lsMine, "unreadable"}, nil, 0},
		{"two open records for one name", func(t *testing.T, e *doctorEnv) {
			plantBinding(t, e.f, lsMine, testDomain, "sbx-test-1", testClientID, record.Active)
			plantBinding(t, e.f, lsMine2, testDomain, "sbx-test-1", testClientID, record.Registering)
		}, []string{"sbx-test-1", lsMine, lsMine2}, nil, 0},
		{"two open records for one name, one of another domain", func(t *testing.T, e *doctorEnv) {
			plantBinding(t, e.f, lsMine, testDomain, "sbx-test-1", testClientID, record.Active)
			plantBinding(t, e.f, otherBinding, "personal", "sbx-test-1", testClientID, record.Active)
		}, []string{"sbx-test-1", lsMine, "1 of another domain"}, []string{otherBinding, "personal"}, 0},
		{"a leftover temporary file", func(t *testing.T, e *doctorEnv) {
			if err := os.WriteFile(filepath.Join(e.f.paths.Bindings, ".tmp.work.sbx-test-1.0123456789abcdef"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"leftover temporary file", ".tmp.work.sbx-test-1.0123456789abcdef"}, nil, 0},
		{"an entry that is not a record", func(t *testing.T, e *doctorEnv) {
			if err := os.WriteFile(filepath.Join(e.f.paths.Bindings, strings.ToUpper(lsMine)+".json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"not binding records (1;"}, nil, 0},
		{"an App block for a role the host does not have (SPEC 9.1)", func(t *testing.T, e *doctorEnv) {
			e.f.writeConfig(tokenConfig() + "    jobs:\n      app_id: 123\n      private_key_ref: op://vault/item/key\n      installation_id: 456\n      allow: { example-org/alpha: pr }\n")
		}, []string{"jobs block ignored"}, nil, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := doctorFx(t)
			c.prep(t, e)
			code, out, errs := e.doctor()
			lines := c.lines
			if lines == 0 {
				lines = 1
			}
			if code != 1 || out != "" || strings.Count(errs, "\n") != lines {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
			for _, w := range c.want {
				if !strings.Contains(errs, w) {
					t.Errorf("stderr %q lacks %q", errs, w)
				}
			}
			for _, a := range c.absent {
				if strings.Contains(errs, a) {
					t.Errorf("stderr %q names %q", errs, a)
				}
			}
			e.f.assertNoSecretsOutsideStore(out, errs)
		})
	}
}

// TestDoctorExitPrecedence: an invalid configuration is 2 and stops doctor;
// an inventory failure is 9 even with findings; all clean is 0.
func TestDoctorExitPrecedence(t *testing.T) {
	t.Run("invalid configuration", func(t *testing.T) {
		e := doctorFx(t)
		e.f.writeConfig(tokenConfig() + "bogus: 1\n")
		e.writeSbx(t, []any{sbxSandbox()}, map[string]any{"global": []any{map[string]string{"name": "github", "type": "service"}}})
		code, out, errs := e.doctor()
		if code != 2 || out != "" || strings.Count(errs, "\n") != 1 {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
		if n := len(testkit.Calls(t, e.sbx)); n != 0 {
			t.Errorf("sbx called %d times", n)
		}
		if ks := e.f.ghtknKeys(); len(ks) != 0 {
			t.Errorf("ghtkn called: %v", ks)
		}
		if n := len(e.f.gh.Requests()); n != 0 {
			t.Errorf("GitHub asked %d times", n)
		}
	})
	t.Run("invalid ghtkn App name", func(t *testing.T) {
		e := doctorFx(t)
		e.f.writeConfig(strings.Replace(tokenConfig(), "ghtkn_app: "+testApp, "ghtkn_app: \"-bad\"", 1))
		code, out, errs := e.doctor()
		if code != 2 || out != "" || strings.Count(errs, "\n") != 1 {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
		if n := len(testkit.Calls(t, e.sbx)); n != 0 {
			t.Errorf("sbx called %d times", n)
		}
		if ks := e.f.ghtknKeys(); len(ks) != 0 {
			t.Errorf("ghtkn called: %v", ks)
		}
	})
	t.Run("sbx inspect fails, binary missing", func(t *testing.T) {
		e := doctorFx(t)
		if err := os.Remove(e.f.paths.Binary); err != nil {
			t.Fatal(err)
		}
		e.writeSbx(t, []any{sbxSandbox()}, map[string]any{"fail": []any{map[string]any{"key": "inspect", "nth": 0, "exit": 1}}})
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "could not be inspected") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("a state-directory violation plus missing mount evidence for another sandbox", func(t *testing.T) {
		e := doctorFx(t)
		second := sbxSandbox()
		second["name"], second["id"] = "sbx-test-2", "6f1a7b8c-9d0e-4fa0-81c2-e3f4a5b6c7d8"
		e.writeSbx(t, []any{sbxSandbox(e.f.paths.LifecycleLocks), second}, map[string]any{"fail": []any{map[string]any{"key": "inspect", "nth": 2, "exit": 1}}})
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "could not be inspected") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	// S-1: the client secret read only to
	// filter repository names is refused twice while the file is seen
	// unlocked: exit 9 with S-1's message, and the repository is still named
	// by its ID.
	t.Run("client secret refused while naming a public repository", func(t *testing.T) {
		e := doctorFx(t)
		e.f.gh.SetHandler(withPublicMember)
		e.f.env.Keychain = func(config.Paths) (Keychain, error) { return refusingSecretKC{e.kc, kv.RefusedUnknown()}, nil }
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "item access refused, cause could not be determined") ||
			!strings.Contains(errs, "repository 2 in installation 11111111 is public") || strings.Contains(errs, "beta") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	// The file locks between doctor's keychain check and the read
	// of the client secret for the repository names: a finding, not
	// silence, and the repository is named by its ID.
	t.Run("keychain locked at the client secret read", func(t *testing.T) {
		e := doctorFx(t)
		e.f.gh.SetHandler(withPublicMember)
		e.f.env.Keychain = func(config.Paths) (Keychain, error) {
			return refusingSecretKC{e.kc, exit.New(exit.Locked, "the keychain file is locked; run unlock")}, nil
		}
		code, _, errs := e.doctor()
		if code != 1 || !strings.Contains(errs, "the keychain file is locked") ||
			!strings.Contains(errs, "repository 2 in installation 11111111 is public") || strings.Contains(errs, "beta") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("installed binary path not inspectable", func(t *testing.T) {
		e := doctorFx(t)
		if err := os.Remove(e.f.paths.Binary); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(e.f.paths.Binary, e.f.paths.Binary); err != nil { // a loop: ELOOP
			t.Fatal(err)
		}
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "S-6 mount check") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("no secret_source (SPEC 9.1: optional)", func(t *testing.T) {
		e := doctorFx(t)
		e.f.writeConfig(strings.Replace(tokenConfig(), "secret_source:\n  type: 1password\n  account: "+testAccount+"\n", "", 1))
		if code, out, errs := e.doctor(); code != 0 || errs != "" || out != "doctor: no findings\n" {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
	})
	t.Run("retired secret with the binding records unreadable", func(t *testing.T) {
		e := doctorFx(t)
		if err := (secrets.Store{KV: e.f.kc}).Put("Iv23liRETIRED", []byte(testkit.CanaryClientSecret)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(e.f.paths.Bindings, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(e.f.paths.Bindings, 0o700) })
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "retired client ID Iv23liRETIRED") || !strings.Contains(errs, "cannot be told") || strings.Contains(errs, "nothing references it") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("ghtkn configuration unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a file of mode 000")
		}
		e := doctorFx(t)
		p := filepath.Join(e.f.paths.GhtknDir, "ghtkn.yaml")
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p, 0o600) })
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "cannot read the ghtkn configuration") || slices.Contains(e.f.ghtknKeys(), "get") {
			t.Fatalf("code %d err %q ghtkn %v", code, errs, e.f.ghtknKeys())
		}
	})
	t.Run("ghtkn configuration opens but cannot be read (SPEC 8.3: local I/O is 9)", func(t *testing.T) {
		e := doctorFx(t)
		p := filepath.Join(e.f.paths.GhtknDir, "ghtkn.yaml")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(p, 0o700); err != nil { // opens, but ReadFile fails (EISDIR)
			t.Fatal(err)
		}
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "cannot read the ghtkn configuration") || strings.Contains(errs, "run `setup`") || slices.Contains(e.f.ghtknKeys(), "get") {
			t.Fatalf("code %d err %q ghtkn %v", code, errs, e.f.ghtknKeys())
		}
	})
	t.Run("retired secret, token ledger unreadable: records still establish the reference", func(t *testing.T) {
		e := doctorFx(t)
		if err := (secrets.Store{KV: e.f.kc}).Put("Iv23liRETIRED", []byte(testkit.CanaryClientSecret)); err != nil {
			t.Fatal(err)
		}
		plantBinding(t, e.f, lsMine, testDomain, "sbx-test-1", "Iv23liRETIRED", record.Active)
		e.f.kc.accountsErr = exit.New(exit.Local, "boom")
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "retired client ID Iv23liRETIRED is kept only because a binding") || !strings.Contains(errs, "token ledger") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("ghtkn configuration missing", func(t *testing.T) {
		e := doctorFx(t)
		if err := os.Remove(filepath.Join(e.f.paths.GhtknDir, "ghtkn.yaml")); err != nil {
			t.Fatal(err)
		}
		code, _, errs := e.doctor()
		if code != 1 || !strings.Contains(errs, "run `setup`") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("sbx ls fails", func(t *testing.T) {
		e := doctorFx(t)
		e.writeSbx(t, []any{sbxSandbox()}, map[string]any{
			"global": []any{map[string]string{"name": "github", "type": "service"}},
			"fail":   []any{map[string]any{"key": "ls", "nth": 0, "exit": 1, "stderr": testkit.CanaryParent}}})
		e.kc.in = true
		code, out, errs := e.doctor()
		if code != 9 || out != "" {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
		for _, w := range []string{"sbx ls failed", "global github secret", "search list"} {
			if !strings.Contains(errs, w) {
				t.Errorf("stderr %q lacks %q", errs, w)
			}
		}
		e.f.assertNoSecretsOutsideStore(out, errs)
	})
	t.Run("sbx missing", func(t *testing.T) {
		e := doctorFx(t)
		e.f.env.SbxBin = ""
		code, _, errs := e.doctor()
		if code != 9 || !strings.Contains(errs, "sbx not found") {
			t.Fatalf("code %d err %q", code, errs)
		}
	})
	t.Run("all clean", func(t *testing.T) {
		e := doctorFx(t)
		if code, out, errs := e.doctor(); code != 0 || errs != "" || out != "doctor: no findings\n" {
			t.Fatalf("code %d out %q err %q", code, out, errs)
		}
	})
}

// The leftover-temporary-file check runs under the sandbox name's lifecycle
// lock (SPEC 6.4 "Durable writes"): a record write in progress holds it, so a
// temporary file that goes away while the lock is held is no finding.
func TestDoctorLeftoverWaitsForLifecycleLock(t *testing.T) {
	e := doctorFx(t)
	tmp := filepath.Join(e.f.paths.Bindings, ".tmp.work.sbx-test-1.0123456789abcdef")
	if err := os.WriteFile(tmp, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.f.paths.LifecycleLocks, 0o700); err != nil {
		t.Fatal(err)
	}
	lk, err := lock.Lifecycle(e.f.paths.LifecycleLocks, "sbx-test-1")
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	done := e.f.runAsync("doctor", "--domain", testDomain)
	select {
	case r := <-done:
		t.Fatalf("doctor did not wait for the lifecycle lock: code %d out %q err %q", r.code, r.out, r.errs)
	case <-time.After(1500 * time.Millisecond):
	}
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	lk.Release()
	r := <-done
	if r.code != 0 || r.errs != "" || r.out != "doctor: no findings\n" {
		t.Fatalf("code %d out %q err %q", r.code, r.out, r.errs)
	}
}

// refusingSecretKC fails client-secret reads with err (kv.RefusedUnknown: as
// the keychain does after two refusals with two unlocked rechecks).
type refusingSecretKC struct {
	*searchKC
	err error
}

func (k refusingSecretKC) Get(service, account string) ([]byte, bool, error) {
	if service == secrets.Service {
		return nil, false, k.err
	}
	return k.searchKC.Get(service, account)
}
