//go:build testhooks

package github_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/github"
	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/testkit"
)

func TestNewDefaultHonoursBaseAndCAHooks(t *testing.T) {
	f := testkit.NewFakeGitHub(t)
	f.SetHandler(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"id":9}`) })
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	hf := exe + ".testhooks.json"
	t.Cleanup(func() { os.Remove(hf) })
	b, _ := json.Marshal(map[string]any{"overrides": map[string]string{"github_base": f.URL(), "github_ca": f.WriteCA(t, t.TempDir())}})
	if err := os.WriteFile(hf, b, 0o600); err != nil {
		t.Fatal(err)
	}
	id, res, err := github.NewDefault().GetUserID(context.Background(), "t")
	if err != nil || id != 9 || res.Class != github.OK {
		t.Fatalf("%v %d %+v", err, id, res)
	}
}
