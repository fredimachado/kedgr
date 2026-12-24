package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore/credtest"
)

func linkFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}
func linkBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func linkCLI(t *testing.T, code int, args ...string) string {
	t.Helper()
	got, out, err := runCLI(append([]string{"context"}, args...)...)
	if got != code {
		t.Fatalf("%v: exit %d, want %d; stdout %q stderr %q", args, got, code, out, err)
	}
	return out + err
}

func TestContextLinkIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("KEDGR_CONFIG", cfg)
	t.Setenv("KEDGR_ENV", "invalid env")
	linkFile(t, filepath.Join(dir, "kedgr.yml"), "project: demo\n")
	linkCLI(t, 0, "link", "--manifest-dir", dir)
	path := filepath.Join(filepath.Dir(cfg), "config.links.json")
	before := linkBytes(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Resolve native file identity before a replacement can change the path.
	if !os.SameFile(info, info) {
		t.Fatal("cannot establish file identity")
	}
	t.Chdir(dir)
	if out := linkCLI(t, 0, "link", "--manifest-dir", "."); !strings.Contains(out, "already linked") {
		t.Fatal(out)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, linkBytes(t, path)) || !os.SameFile(info, after) {
		t.Fatal("idempotent link rewrote file")
	}
	links, err := agentclient.ReadProjectLinks(cfg)
	if err != nil || links["demo"] != dir {
		t.Fatalf("links %v, %v", links, err)
	}
	upper := filepath.Join(t.TempDir(), "Case")
	if err := os.Mkdir(upper, 0700); err != nil {
		t.Fatal(err)
	}
	lower := filepath.Join(filepath.Dir(upper), "case")
	if _, err := os.Stat(lower); os.IsNotExist(err) {
		if err := os.Mkdir(lower, 0700); err != nil {
			t.Fatal(err)
		}
		if sameLinkDirectory(upper, lower) {
			t.Fatal("distinct case-sensitive directories compare equal")
		}
	} else if err != nil {
		t.Fatal(err)
	} else if !sameLinkDirectory(upper, lower) {
		t.Fatal("equivalent native names compare unequal")
	}
}

func TestContextLinkReplacementIsDeliberate(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("KEDGR_CONFIG", cfg)
	a, b := t.TempDir(), t.TempDir()
	for _, dir := range []string{a, b} {
		linkFile(t, filepath.Join(dir, "kedgr.yml"), "project: demo\n")
	}
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": a, "other": a}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(cfg), "config.links.json")
	before := linkBytes(t, path)
	out := linkCLI(t, 1, "link", "--manifest-dir", b)
	for _, want := range []string{a, b, "--replace"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q omits %q", out, want)
		}
	}
	if !bytes.Equal(before, linkBytes(t, path)) {
		t.Fatal("refusal changed links")
	}
	linkCLI(t, 0, "link", "--manifest-dir", b, "--replace")
	links, err := agentclient.ReadProjectLinks(cfg)
	if err != nil || len(links) != 2 || links["demo"] != b || links["other"] != a {
		t.Fatalf("links %v %v", links, err)
	}
	before = linkBytes(t, path)
	linkFile(t, filepath.Join(a, "kedgr.yml"), "project: [")
	linkCLI(t, 1, "link", "--manifest-dir", a, "--replace")
	if !bytes.Equal(before, linkBytes(t, path)) {
		t.Fatal("invalid source changed links")
	}
}

func TestContextUnlinkKeepsContextsAndTokens(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("KEDGR_CONFIG", cfg)
	body := `{"projects":{"demo":{"environments":{"dev":{"url":"http://localhost:9000","token_env":"LINK_TOKEN"}}}}}`
	linkFile(t, cfg, body)
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": t.TempDir(), "other": t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	linkCLI(t, 0, "unlink", "--project", "demo")
	path := filepath.Join(filepath.Dir(cfg), "config.links.json")
	before := linkBytes(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(info, info) {
		t.Fatal("cannot establish file identity")
	}
	if out := linkCLI(t, 0, "unlink", "--project", "demo"); !strings.Contains(out, "already unlinked") {
		t.Fatal(out)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	links, err := agentclient.ReadProjectLinks(cfg)
	if err != nil || len(links) != 1 || links["other"] == "" {
		t.Fatalf("links %v %v", links, err)
	}
	if string(linkBytes(t, cfg)) != body || s.Calls() != 0 || !bytes.Equal(before, linkBytes(t, path)) || !os.SameFile(info, after) {
		t.Fatal("unlink touched contexts, tokens or rewrote absent link")
	}
}

func TestContextLinkUsagePrecedesDiscovery(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	for _, path := range []string{cfg, filepath.Join(dir, "config.links.json")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("KEDGR_CONFIG", cfg)
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"link", "extra"}, {"link", "--", "tail"}, {"link", "-e", "dev"}, {"link", "--project", "demo"}, {"link", "--manifest-dir", ""}, {"unlink"}, {"unlink", "--project", "bad name"}, {"unlink", "--project", "demo", "--", "tail"}, {"unlink", "--project", "demo", "--replace"}} {
		out := linkCLI(t, 2, args...)
		if !strings.Contains(out, "usage:") {
			t.Fatalf("%v missing usage: %s", args, out)
		}
	}
	// Valid syntax reaches the inaccessible links location, so this fixture detects premature access.
	linkCLI(t, 1, "unlink", "--project", "demo")
}

// Link reads the manifest without loading it, and takes an unquoted date as the text written, as a load does.
func TestContextLinkTakesAnUnquotedDateAsWritten(t *testing.T) {
	for _, tc := range []struct{ name, project, body string }{
		{"project", "2026-01-01", "project: 2026-01-01\n"},
		{"server and placement labels", "demo", `project: demo
servers:
  edge:
    labels:
      since: 2026-01-01
apps:
  api:
    placement:
      labels:
        since: 2026-01-01
    roles:
      web:
        placement:
          labels:
            since: 2026-01-01T10:20:30Z
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(t.TempDir(), "config.json")
			t.Setenv("KEDGR_CONFIG", cfg)
			linkFile(t, filepath.Join(dir, "kedgr.yml"), tc.body)
			linkCLI(t, 0, "link", "--manifest-dir", dir)
			links, err := agentclient.ReadProjectLinks(cfg)
			if err != nil || links[tc.project] != dir {
				t.Fatalf("links %v, %v; want %s", links, err, tc.project)
			}
		})
	}
}

func TestContextLinkRefusesADateAsAKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	linkFile(t, filepath.Join(dir, "kedgr.yml"), "project: demo\nservers:\n  2026-01-01:\n    ssh: op@edge\n")
	if out := linkCLI(t, 1, "link", "--manifest-dir", dir); !strings.Contains(out, `invalid or duplicate key "2026-01-01"`) {
		t.Fatal(out)
	}
}
