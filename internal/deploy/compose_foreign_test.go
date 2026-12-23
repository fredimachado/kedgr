package deploy

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/dirtest"
	"kedgr/internal/engine"
	"kedgr/internal/fsretry"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// putFile writes a file under dir, by its "/"-separated name.
func putFile(t *testing.T, dir, name string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("keep "+name), 0600); err != nil {
		t.Fatal(err)
	}
}

// contents is every file under root by its relative name.
func contents(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		files[p] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// foreignController deployed composeFileOne and then composeFileTwo as app db, whose container matches both.
func foreignController(t *testing.T) (*Controller, *state.Store, *fakeCompose, string) {
	t.Helper()
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001")))
	for _, seed := range []struct{ id, file string }{{"seed-one", composeFileOne}, {"seed-two", composeFileTwo}} {
		if got := admitAdmin(t, c, composeReq(seed.id, seed.file, composeApp(false))); got.State != "succeeded" {
			t.Fatalf("seed deploy: %s %q", got.State, got.Err)
		}
	}
	return c, s, runner, c.composeDir("shop-test-db")
}

func admitAdmin(t *testing.T, c *Controller, req Request) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	return waitOperation(t, c, op.ID)
}

// Every operation that replaces the project's directory is refused, before it changes anything, when the directory holds
// something Kedgr did not write (#529). Nothing runs, every file stays, the release stays, and once the files are moved out
// the same request is accepted, so the refusal left no lock.
func TestComposeReplacementRefusesForeignFiles(t *testing.T) {
	adopt := composeReq("", composeFileOne, composeApp(false))
	adopt.Adopt = true
	for name, req := range map[string]Request{
		"deploy":   composeReq("", composeFileOne, composeApp(false)),
		"adoption": adopt,
		"rollback": {DeployRequest: api.DeployRequest{App: "db", Kind: "rollback", Manifest: composeApp(false)}},
	} {
		for _, file := range []string{"notes.txt", "data/rows.db"} {
			t.Run(name+" "+file, func(t *testing.T) {
				c, s, runner, dir := foreignController(t)
				putFile(t, dir, file)
				before, ups := contents(t, c.composeRoot()), runner.upRuns()

				want := "project directory " + dir + " holds files Kedgr did not write; move them out, then deploy again"
				req.RequestID = "refused"
				got := admitAdmin(t, c, req)
				if got.State != "failed" || got.Err != want {
					t.Fatalf("operation %s %q, want %q", got.State, got.Err, want)
				}
				unchanged(t, c, s, got.ID, before)
				if runner.upRuns() != ups {
					t.Error("the refused operation ran up")
				}

				top, _, _ := strings.Cut(file, "/")
				if err := fsretry.Rename(filepath.Join(dir, top), filepath.Join(t.TempDir(), top)); err != nil {
					t.Fatal(err)
				}
				req.RequestID = "again"
				if got := admitAdmin(t, c, req); got.State != "succeeded" {
					t.Fatalf("after the files were moved out: %s %q", got.State, got.Err)
				}
			})
		}
	}
}

// unchanged checks that the refused operation id journaled no source, left the Compose root as before and kept the release.
func unchanged(t *testing.T, c *Controller, s *state.Store, id string, before map[string]string) {
	t.Helper()
	ctx := context.Background()
	if after := contents(t, c.composeRoot()); !maps.Equal(after, before) {
		t.Errorf("the Compose root holds %q, want %q", slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)))
	}
	if intents, err := s.Intents(ctx, id); err != nil || len(intents) != 0 {
		t.Errorf("the refused operation journaled %+v, %v", intents, err)
	}
	if rel, err := s.Applied(ctx, "db"); err != nil || rel.Digest != digestOf(composeFileTwo) {
		t.Errorf("applied release %+v, %v; want the previous one", rel, err)
	}
}

// A directory the agent cannot list may hold anything, so it is refused as well, before the replacement would fail.
func TestComposeReplacementRefusesAnUnlistableDirectory(t *testing.T) {
	c, s, runner, dir := foreignController(t)
	before, ups := contents(t, c.composeRoot()), runner.upRuns()
	var got state.Operation
	t.Run("refused", func(t *testing.T) {
		dirtest.Unlistable(t, dir)
		got = admitAdmin(t, c, composeReq("unlistable", composeFileOne, composeApp(false)))
		if got.State != "failed" || got.Err != errComposeFiles.Text() || runner.upRuns() != ups {
			t.Fatalf("operation %s %q after %d ups, want %q and no up", got.State, got.Err, runner.upRuns()-ups, errComposeFiles.Text())
		}
	})
	if got.ID == "" {
		t.Skip("the directory could not be made unlistable")
	}
	unchanged(t, c, s, got.ID, before)
	if got := admitAdmin(t, c, composeReq("again", composeFileOne, composeApp(false))); got.State != "succeeded" {
		t.Fatalf("once the directory can be listed: %s %q", got.State, got.Err)
	}
}

// What Kedgr itself and Compose leave is not foreign: an earlier release's files, Compose's cache in its home, and the
// state of a replacement that stopped at any of its steps.
func TestComposeReplacementAcceptsItsOwnFiles(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, dir string){
		"compose.yaml and .env": func(*testing.T, string) {},
		"with Compose's cache under HOME": func(t *testing.T, dir string) {
			putFile(t, dir, ".cache/docker-compose/oci/a/compose.yaml")
			putFile(t, dir, ".docker/compose/providers/p.json")
		},
		"stopped before the old directory went": func(t *testing.T, dir string) {
			putFile(t, dir+".next", "compose.yaml")
		},
		"stopped while the old directory went": func(t *testing.T, dir string) {
			putFile(t, dir+".next", "compose.yaml")
			if err := os.Remove(filepath.Join(dir, "compose.yaml")); err != nil {
				t.Fatal(err)
			}
		},
		"stopped before the new directory came": func(t *testing.T, dir string) {
			putFile(t, dir+".next", "compose.yaml")
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, dir := foreignController(t)
			prepare(t, dir)
			if got := admitAdmin(t, c, composeReq("again", composeFileOne, composeApp(false))); got.State != "succeeded" {
				t.Fatalf("deploy: %s %q", got.State, got.Err)
			}
		})
	}
}

// A dry run on the agent's server lists the refusal, changes nothing and records no operation.
func TestComposeDryRunReportsForeignFiles(t *testing.T) {
	c, s, _, dir := foreignController(t)
	putFile(t, dir, "data/rows.db")
	before := contents(t, c.composeRoot())
	req := composeReq("dry", composeFileOne, composeApp(false))
	req.DryRun = true
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	if want := reason.ComposeForeignFiles(dir).Text(); !slices.Equal(plan.Compose.Blockers, []string{want}) {
		t.Errorf("blockers %q, want %q", plan.Compose.Blockers, want)
	}
	if after := contents(t, c.composeRoot()); !maps.Equal(after, before) {
		t.Errorf("the dry run left %q", slices.Sorted(maps.Keys(after)))
	}
	if op, err := s.OperationForRequest(context.Background(), req.RequestID); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the dry run recorded %+v, %v", op, err)
	}
}

// nodeAnswers is b's node, which answers an up or install with exit status and stderr while refuse is set.
type nodeAnswers struct {
	inner  ComposeRunner
	refuse *bool
	stderr string
	exit   int
}

func (n nodeAnswers) Run(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	switch r.Command.(type) {
	case engine.ComposeUp, engine.ComposeInstall:
		if *n.refuse {
			return nil, []byte(n.stderr), &engine.ComposeExitError{Code: n.exit}
		}
	}
	return n.inner.Run(ctx, r)
}

// The node's two fixed refusals of an up or an install become their reasons. Any other answer stays a failed up, as does
// the same text from a run with another status. The previous release stays, and the next deploy finds no lock.
func TestComposeNodeRefusalsBecomeReasons(t *testing.T) {
	foreign := reason.ComposeForeignFiles(nodeproto.ComposeDir("shop-test-db")).Text()
	for _, tc := range []struct {
		name, stderr string
		exit         int
		up, adopt    string
	}{
		{"foreign files", nodeproto.ComposeForeignFiles, 1, foreign, foreign},
		{"an unlistable directory", nodeproto.ComposeDirUnread, 1, errComposeFiles.Text(), errComposeFiles.Text()},
		{"another failure", "some other text", 1, errComposeUp.Text(), errComposeFiles.Text()},
		{"the text with another status", nodeproto.ComposeForeignFiles, 2, errComposeUp.Text(), errComposeFiles.Text()},
	} {
		for _, adopt := range []bool{false, true} {
			name, want := tc.name+", up", tc.up
			if adopt {
				name, want = tc.name+", install", tc.adopt
			}
			t.Run(name, func(t *testing.T) {
				c, calls, m := remoteComposeController(t, &fakeCompose{config: configOne, hashes: hashOne})
				hs := c.Hosts.(networkHosts)
				b := hs.by["b"].(networkHost)
				b.composeDocker = newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
				refuse := false
				b.runner = nodeAnswers{b.runner, &refuse, tc.stderr, tc.exit}
				hs.by["b"] = b
				if got := admitAdmin(t, c, composeReq("first", composeFileOne, m)); got.State != "succeeded" {
					t.Fatalf("first deploy: %s %q", got.State, got.Err)
				}
				ran := len(calls.taken())
				refuse = true
				req := composeReq("refused", composeFileTwo, m)
				req.Adopt = adopt
				if got := admitAdmin(t, c, req); got.State != "failed" || got.Err != want {
					t.Fatalf("operation %s %q, want %q", got.State, got.Err, want)
				}
				if runs := calls.taken()[ran:]; !slices.Equal(runs, []string{"b config", "b hash"}) {
					t.Errorf("Compose ran %q after the refusal, want the plan alone", runs)
				}
				if rel, err := c.Store.Applied(context.Background(), "db"); err != nil || rel.Digest != digestOf(composeFileOne) {
					t.Errorf("applied release %+v, %v; want the previous one", rel, err)
				}
				refuse = false
				req.RequestID = "again"
				if got := admitAdmin(t, c, req); got.State != "succeeded" {
					t.Fatalf("after the refusal: %s %q", got.State, got.Err)
				}
			})
		}
	}
}

// A move stops the apps before it can start them again on this server, which replaces the directory too, so a park is
// refused before it records or stops anything.
func TestParkRefusesForeignComposeFiles(t *testing.T) {
	f := newParkFixture(t)
	putFile(t, f.ctrl.composeDir(f.project), "data/rows.db")
	f.refusedPark("app db: " + reasonForeignFiles)
}
