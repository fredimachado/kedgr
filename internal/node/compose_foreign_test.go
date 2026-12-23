package node

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/dirtest"
	"kedgr/internal/fsretry"
	"kedgr/internal/nodeproto"
)

// foreignNode is a node with project shop deployed, and a function that sends it an up or an install.
func foreignNode(t *testing.T) (dir string, send func(kind string) nodeproto.ComposeResult) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "compose")
	h := composeHandler(t, newFakeDocker(t), root)
	send = func(kind string) nodeproto.ComposeResult {
		t.Helper()
		command := nodeproto.ComposeCommand{Kind: kind}
		if kind == nodeproto.ComposeKindUp {
			command.Mode = "replace"
		}
		code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles()})
		if code != http.StatusOK {
			t.Fatalf("%s: status %d, %s", kind, code, body)
		}
		return result
	}
	if r := send(nodeproto.ComposeKindUp); r.Exit != 0 {
		t.Fatalf("first up: %+v", r)
	}
	return filepath.Join(root, "shop"), send
}

// An up or an install is refused, before the node changes anything or runs Compose, when the project's directory holds
// something Kedgr did not write (#529). The files stay, the project stays committed, and it deploys again once they are
// moved out.
func TestComposeUpRefusesForeignFiles(t *testing.T) {
	for _, kind := range []string{nodeproto.ComposeKindUp, nodeproto.ComposeKindInstall} {
		for _, name := range []string{"notes.txt", "data/rows.db"} {
			t.Run(kind+" "+name, func(t *testing.T) {
				dir, send := foreignNode(t)
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("keep me"), 0600); err != nil {
					t.Fatal(err)
				}
				ran := len(calls(t, filepath.Dir(dir)))
				if r := send(kind); r.Exit != 1 || string(r.Stderr) != nodeproto.ComposeForeignFiles || len(r.Stdout) != 0 {
					t.Fatalf("%s = %+v %q, want the refusal", kind, r, r.Stderr)
				}
				if n := len(calls(t, filepath.Dir(dir))); n != ran {
					t.Errorf("the refused %s ran Compose %d times", kind, n-ran)
				}
				if b, err := os.ReadFile(p); err != nil || string(b) != "keep me" {
					t.Errorf("the file holds %q, %v", b, err)
				}
				if ok, err := committed(dir); !ok || err != nil {
					t.Errorf("committed = %v, %v; want the previous deploy", ok, err)
				}
				top, _, _ := strings.Cut(name, "/")
				if err := fsretry.Rename(filepath.Join(dir, top), filepath.Join(t.TempDir(), top)); err != nil {
					t.Fatal(err)
				}
				if r := send(kind); r.Exit != 0 {
					t.Fatalf("%s after the files were moved out: %+v %q", kind, r, r.Stderr)
				}
			})
		}
	}
}

// A directory the node cannot list may hold anything, so it is refused with its own answer.
func TestComposeUpRefusesAnUnlistableDirectory(t *testing.T) {
	dir, send := foreignNode(t)
	t.Run("refused", func(t *testing.T) {
		dirtest.Unlistable(t, dir)
		if r := send(nodeproto.ComposeKindUp); r.Exit != 1 || string(r.Stderr) != nodeproto.ComposeDirUnread {
			t.Fatalf("up = %+v %q, want the refusal", r, r.Stderr)
		}
	})
	if ok, err := committed(dir); !ok || err != nil {
		t.Errorf("committed = %v, %v; want the previous deploy", ok, err)
	}
	if r := send(nodeproto.ComposeKindUp); r.Exit != 0 {
		t.Fatalf("once the directory can be listed: %+v %q", r, r.Stderr)
	}
}

// Compose keeps its cache and provider metadata in its home, the project's directory. They do not stop the next up.
func TestComposeUpReplacesComposesOwnFiles(t *testing.T) {
	dir, send := foreignNode(t)
	for _, name := range []string{".cache/docker-compose/oci/a", ".docker/compose/providers"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(name)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if r := send(nodeproto.ComposeKindUp); r.Exit != 0 {
		t.Fatalf("up: %+v %q", r, r.Stderr)
	}
}

// A directory someone made before the app's first deploy has no commit marker. The node leaves it alone, at its start and
// at any request, so the deploy that would replace it is refused. It makes nothing Kedgr's. An uncommitted directory of
// Kedgr's own files is still removed, and a committed P.prev still replaces whatever is at P.
func TestComposeRecoveryKeepsForeignFiles(t *testing.T) {
	foreign := func(t *testing.T, root string) {
		seedProject(t, root, "shop", false, "data/rows.db", "notes.txt")
	}
	for _, tc := range []struct {
		name string
		seed func(t *testing.T, root string)
		want []string
		kept bool
	}{
		{"foreign files", foreign, []string{".env", "compose.yaml", "data", "notes.txt"}, true},
		{"foreign files beside an uncommitted P.prev", func(t *testing.T, root string) {
			foreign(t, root)
			seedProject(t, root, "shop.prev", false)
		}, []string{".env", "compose.yaml", "data", "notes.txt"}, true},
		{"foreign files beside a committed P.prev", func(t *testing.T, root string) {
			foreign(t, root)
			seedProject(t, root, "shop.prev", true)
		}, []string{".env", nodeproto.ComposeCommitMarker, "compose.yaml"}, false},
		{"only Kedgr's files", func(t *testing.T, root string) { seedProject(t, root, "shop", false, ".cache/x") }, nil, false},
	} {
		for _, when := range []string{"start", "request"} {
			t.Run(tc.name+", "+when, func(t *testing.T) {
				root := t.TempDir()
				docker := newFakeDocker(t)
				docker.addContainer(committedContainer, map[string]string{"com.docker.compose.project": "shop"})
				h := composeHandler(t, docker, root)
				tc.seed(t, root)
				if when == "start" {
					h = composeHandler(t, docker, root)
				}
				send := func(command nodeproto.ComposeCommand) nodeproto.ComposeResult {
					t.Helper()
					code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles()})
					if code != http.StatusOK {
						t.Fatalf("%s: status %d, %s", command.Kind, code, body)
					}
					return result
				}
				check := func(after string) {
					t.Helper()
					owned := http.StatusOK
					if tc.kept || tc.want == nil {
						owned = http.StatusForbidden
					}
					if files, code := projectState(t, h, root); !slices.Equal(files, tc.want) || code != owned {
						t.Fatalf("after %s the project holds %q, owned %d; want %q, %d", after, files, code, tc.want, owned)
					}
					if ok, err := ComposeCommitted(root)("shop"); ok != (owned == http.StatusOK) || err != nil {
						t.Fatalf("after %s ComposeCommitted = %v, %v", after, ok, err)
					}
				}
				if when == "start" {
					check("the start")
				}
				send(nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindConfig})
				check("a config")
				if !tc.kept {
					return
				}
				for _, command := range []nodeproto.ComposeCommand{{Kind: nodeproto.ComposeKindUp, Mode: "replace"}, {Kind: nodeproto.ComposeKindInstall}} {
					if r := send(command); r.Exit != 1 || string(r.Stderr) != nodeproto.ComposeForeignFiles {
						t.Errorf("%s = %+v %q, want the refusal", command.Kind, r, r.Stderr)
					}
					check(command.Kind)
				}
				send(nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindDown, Forget: true})
				check("a removal")
				for _, name := range []string{"data/rows.db", "notes.txt"} {
					if _, err := os.Stat(filepath.Join(root, "shop", filepath.FromSlash(name))); err != nil {
						t.Error(err)
					}
				}
			})
		}
	}
}

// Recovery cannot tell what an uncommitted directory it cannot list holds, so it leaves that alone too.
func TestComposeRecoveryKeepsAnUnlistableDirectory(t *testing.T) {
	root := t.TempDir()
	seedProject(t, root, "shop", false)
	t.Run("refused", func(t *testing.T) {
		dirtest.Unlistable(t, filepath.Join(root, "shop"))
		h := composeHandler(t, newFakeDocker(t), root)
		code, r, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}, Files: composeFiles()})
		if code != http.StatusOK || r.Exit != 1 || string(r.Stderr) != nodeproto.ComposeDirUnread {
			t.Fatalf("up: status %d, %+v %q %s; want the refusal", code, r, r.Stderr, body)
		}
	})
	if _, err := os.Stat(filepath.Join(root, "shop", "compose.yaml")); err != nil {
		t.Error(err)
	}
}
