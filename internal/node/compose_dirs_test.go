package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/fsretry"
	"kedgr/internal/nodeproto"
)

// secretSentinel is a value the tests ship as a secret and then look for under the whole Compose root.
const secretSentinel = "sentinel-secret-5d1f0c"

// holdsSentinel names the files under root whose bytes hold secretSentinel.
func holdsSentinel(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(secretSentinel)) {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// secretFiles is a project's files with the sentinel in its .env and in a file secret, and the names given after them.
func secretFiles(names ...string) []nodeproto.ComposeFile {
	files := []nodeproto.ComposeFile{
		{Name: "compose.yaml", Data: []byte("services: {}\n")},
		{Name: ".env", Data: []byte("TOKEN='" + secretSentinel + "'\n")},
		{Name: "secrets/token", Data: []byte(secretSentinel)},
	}
	for _, n := range names {
		files = append(files, nodeproto.ComposeFile{Name: n, Data: []byte(n)})
	}
	return files
}

// The secrets a request ships do not outlive it anywhere under the Compose root (4d review F2, F3): not after a dry run's
// config and hash, which stage the files and write override files and registry auth for the run; not after an app's
// removal, whose config stages the files before its forget down; not after a write that fails partway, in the stage or
// in the run's directory; and not after a node stopped during a request, which a fresh handler clears before it serves.
func TestComposeLeavesNoSecretUnderTheRoot(t *testing.T) {
	auth := []byte(`{"auths":{"r.example":{"auth":"` + secretSentinel + `"}}}`)
	extra := []nodeproto.ComposeFile{{Name: "pins.yaml", Data: []byte("# " + secretSentinel + "\n")}}
	request := func(kind string, files []nodeproto.ComposeFile) nodeproto.ComposeRequest {
		return nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: kind}, Files: files, Extra: extra, DockerConfig: auth}
	}
	t.Run("dry run", func(t *testing.T) {
		root := t.TempDir()
		h := composeHandler(t, newFakeDocker(t), root)
		for _, kind := range []string{"config", "hash"} {
			if code, result, body := runCompose(t, h, request(kind, secretFiles())); code != http.StatusOK || result.Exit != 0 {
				t.Fatalf("%s: %d %s", kind, code, body)
			}
		}
		if found := holdsSentinel(t, root); len(found) > 0 {
			t.Errorf("after a dry run the root holds the secret in %q", found)
		}
	})
	t.Run("removal", func(t *testing.T) {
		root := t.TempDir()
		h := composeHandler(t, newFakeDocker(t), root)
		for _, r := range []nodeproto.ComposeRequest{
			request("up", secretFiles()), request("config", secretFiles()),
			{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "down", Forget: true}, Files: secretFiles(), DockerConfig: auth},
		} {
			r.Command.Mode = map[string]string{"up": "replace"}[r.Command.Kind]
			if code, result, body := runCompose(t, h, r); code != http.StatusOK || result.Exit != 0 {
				t.Fatalf("%s: %d %s", r.Command.Kind, code, body)
			}
		}
		if found := holdsSentinel(t, root); len(found) > 0 {
			t.Errorf("after the app's removal the root holds the secret in %q", found)
		}
	})
	t.Run("a write that fails partway", func(t *testing.T) {
		root := t.TempDir()
		h := composeHandler(t, newFakeDocker(t), root)
		// The second file needs secrets/token to be a directory, which the first made a file: its write fails.
		broken := append(secretFiles(), nodeproto.ComposeFile{Name: "secrets/token/x", Data: []byte("x")})
		brokenExtra := append(slices.Clone(extra), nodeproto.ComposeFile{Name: "pins.yaml/x", Data: []byte("x")})
		for _, r := range []nodeproto.ComposeRequest{
			request("config", broken), request("up", broken),
			{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "config"}, Files: secretFiles(), Extra: brokenExtra, DockerConfig: auth},
		} {
			r.Command.Mode = map[string]string{"up": "replace"}[r.Command.Kind]
			if code, _, body := runCompose(t, h, r); code != http.StatusInternalServerError {
				t.Fatalf("%s with a broken file: %d %s, want 500", r.Command.Kind, code, body)
			}
		}
		if c := calls(t, root); len(c) != 0 {
			t.Errorf("Compose ran %q", c)
		}
		if found := holdsSentinel(t, root); len(found) > 0 {
			t.Errorf("after failed writes the root holds the secret in %q", found)
		}
	})
	t.Run("a node stopped during a request", func(t *testing.T) {
		root := t.TempDir()
		for _, dir := range []string{"shop.stage", "shop.run/auth", "shop.run/extra", "shop.next", "shop.trash", "cart"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range []string{"shop.stage/.env", "shop.run/auth/config.json", "shop.run/extra/pins.yaml", "shop.next/.env", "shop.trash/.env"} {
			if err := os.WriteFile(filepath.Join(root, f), []byte(secretSentinel), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := commit(filepath.Join(root, "cart")); err != nil {
			t.Fatal(err)
		}
		composeHandler(t, newFakeDocker(t), root)
		if found := holdsSentinel(t, root); len(found) > 0 {
			t.Errorf("a fresh handler left the secret in %q", found)
		}
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 1 || entries[0].Name() != "cart" {
			t.Errorf("the root holds %v %v, want the deployed project cart only", entries, err)
		}
	})
}

// An up keeps the project's previous directory until Compose up exits 0 (4d review F4). A failed up puts it back, with
// the project still Kedgr's; a failed first up leaves no directory, so the project is not Kedgr's. A node stopped during
// an up comes back with the previous directory.
func TestComposeFailedUpKeepsThePreviousFiles(t *testing.T) {
	root := t.TempDir()
	docker := newFakeDocker(t)
	const container = "c0ffee0000000000000000000000000000000000000000000000000000000001"
	docker.addContainer(container, map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)
	dir := filepath.Join(root, "shop")
	owned := func(h http.Handler) int {
		return serve(h, http.MethodGet, "/v1.44/containers/"+container+"/json", authorized()).Code
	}
	up := func(files ...string) nodeproto.ComposeResult {
		t.Helper()
		code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}, Files: composeFiles(files...)})
		if code != http.StatusOK {
			t.Fatalf("up: %d %s", code, body)
		}
		return result
	}
	if r := up("fail-up"); r.Exit != 4 {
		t.Fatalf("a failing first up: %+v, want exit 4", r)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 || owned(h) != http.StatusForbidden { //nolint:errcheck // The listing is what the test reads.
		t.Fatalf("a failed first up left %v, owned %d; want the call log only and no ownership", entries, owned(h))
	}
	if r := up(".old.txt"); r.Exit != 0 {
		t.Fatalf("up: %+v", r)
	}
	if r := up(".new.txt", "fail-up"); r.Exit != 4 {
		t.Fatalf("a failing up: %+v, want exit 4", r)
	}
	files := func() []string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
	if got := files(); !slices.Equal(got, []string{".env", nodeproto.ComposeCommitMarker, ".old.txt", "compose.yaml"}) || owned(h) != http.StatusOK {
		t.Fatalf("after a failed up the project holds %q, owned %d; want the previous up's files, still Kedgr's", got, owned(h))
	}
	if entries, _ := os.ReadDir(root); len(entries) != 2 { //nolint:errcheck // The listing is what the test reads.
		t.Errorf("after a failed up the root holds %v, want the project and the call log", entries)
	}
	// A node stopped after the candidate replaced the project, before Compose answered.
	if err := fsretry.Rename(dir, dir+".prev"); err != nil {
		t.Fatal(err)
	}
	if err := writeDir(dir, composeFiles("candidate.txt")); err != nil {
		t.Fatal(err)
	}
	fresh := composeHandler(t, docker, root)
	if got := files(); !slices.Equal(got, []string{".env", nodeproto.ComposeCommitMarker, ".old.txt", "compose.yaml"}) || owned(fresh) != http.StatusOK {
		t.Fatalf("after an interrupted up the project holds %q, owned %d; want the previous files", got, owned(fresh))
	}
	// A node stopped between moving the project aside and installing the candidate.
	if err := fsretry.Rename(dir, dir+".prev"); err != nil {
		t.Fatal(err)
	}
	composeHandler(t, docker, root)
	if got := files(); !slices.Equal(got, []string{".env", nodeproto.ComposeCommitMarker, ".old.txt", "compose.yaml"}) {
		t.Fatalf("after an up interrupted before its candidate the project holds %q, want the previous files", got)
	}
	// An up that succeeds keeps nothing of the directory it replaced.
	if r := up(".new.txt"); r.Exit != 0 {
		t.Fatalf("up: %+v", r)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 2 || !slices.Equal(files(), []string{".env", nodeproto.ComposeCommitMarker, ".new.txt", "compose.yaml"}) { //nolint:errcheck // The listing is what the test reads.
		t.Errorf("after a successful up the root holds %v and the project %q, want the project with the new files and the call log", entries, files())
	}
}

// A deployed project's entry must be a real directory (4d review F6): a symlink, even to a directory of the right shape,
// or a file there is refused before Compose runs, for every command, and nothing is written.
func TestComposeRefusesAProjectEntryThatIsNotADirectory(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, p string)
	}{
		{"a symlink", func(t *testing.T, p string) {
			target := t.TempDir()
			if err := writeDir(filepath.Join(target, "shop"), composeFiles()); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(target, "shop"), p); err != nil {
				t.Skipf("cannot make a symlink here: %v", err)
			}
		}},
		{"a file", func(t *testing.T, p string) {
			if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.make(t, filepath.Join(root, "shop"))
			h := composeHandler(t, newFakeDocker(t), root)
			for _, kind := range []string{"config", "hash", "up", "restart", "ps", "down"} {
				mode := map[string]string{"up": "replace"}[kind]
				code, _, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: kind, Mode: mode}, Files: composeFiles()})
				if code != http.StatusInternalServerError {
					t.Errorf("%s: %d %s, want 500", kind, code, body)
				}
			}
			if c := calls(t, root); len(c) != 0 {
				t.Errorf("Compose ran %q", c)
			}
			if entries, _ := os.ReadDir(root); len(entries) != 1 { //nolint:errcheck // The listing is what the test reads.
				t.Errorf("the root holds %v, want the entry only", entries)
			}
		})
	}
}

// An install makes the request's files the project's directory, as an up does, after a Compose validation that starts
// nothing: the project is Kedgr's afterwards and a restart runs in it. It replaces a previous directory whole (4d review
// F7, r2 F14).
func TestComposeInstallMakesTheProjectRestartable(t *testing.T) {
	checkComposeInstallMakesTheProjectRestartable(t, t.TempDir())
}

func checkComposeInstallMakesTheProjectRestartable(t *testing.T, root string) {
	t.Helper()
	docker := newFakeDocker(t)
	const container = "c0ffee0000000000000000000000000000000000000000000000000000000001"
	docker.addContainer(container, map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)
	dir := filepath.Join(root, "shop")
	install := func(files ...string) {
		t.Helper()
		code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "install"}, Files: composeFiles(files...)})
		if code != http.StatusOK || result.Exit != 0 {
			t.Fatalf("install: %d %s", code, body)
		}
	}
	install(".old.txt")
	install(".new.txt")
	// An install checks each candidate with config and starts nothing (4d review r2 F14).
	if c := calls(t, root); len(c) != 2 || !isConfig(c[0]) || !isConfig(c[1]) {
		t.Errorf("an install ran %q, want config twice", c)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{".env", nodeproto.ComposeCommitMarker, ".new.txt", "compose.yaml"}) {
		t.Errorf("the project holds %q, want the second install's files", names)
	}
	if code := serve(h, http.MethodGet, "/v1.44/containers/"+container+"/json", authorized()).Code; code != http.StatusOK {
		t.Errorf("the installed project's container: %d, want Kedgr's", code)
	}
	code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "restart"}, Files: composeFiles()})
	var c composeCall
	if code != http.StatusOK || result.Exit != 0 || json.Unmarshal(result.Stdout, &c) != nil || !sameComposeDir(t, c.Dir, dir) {
		t.Fatalf("restart after install: %d %s, want a run in the project's directory", code, body)
	}
}

// projectState is a project's directory under root as the tests compare it: its file names, sorted, and whether the
// project's container is Kedgr's through h. A missing directory has no names.
func projectState(t *testing.T, h http.Handler, root string) ([]string, int) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "shop"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, serve(h, http.MethodGet, "/v1.44/containers/"+committedContainer+"/json", authorized()).Code
}

// committedContainer is a container of the Compose project shop.
const committedContainer = "c0ffee0000000000000000000000000000000000000000000000000000000002"

// seedProject writes dir under root with the request files of names and, when committed, the commit marker.
func seedProject(t *testing.T, root, dir string, committed bool, names ...string) {
	t.Helper()
	if err := writeDir(filepath.Join(root, dir), composeFiles(names...)); err != nil {
		t.Fatal(err)
	}
	if committed {
		if err := commit(filepath.Join(root, dir)); err != nil {
			t.Fatal(err)
		}
	}
}

// Ownership and commit come from the commit marker, never from a directory's name or presence (4d review r2 F4, F13). A
// node restarted in each state an interrupted up, install, removal or recovery can leave comes back with the project
// committed or absent: an uncommitted first candidate gives no ownership; a committed P keeps its files whatever is left
// of the P it replaced, as P.prev, a P.prev partly removed by an earlier recovery, or a P.trash removal cut short; and a
// candidate with a committed P.prev comes back as P.prev, also when an earlier recovery had partly deleted the candidate
// or deleted it and stopped before the restore (r3 F17).
func TestComposeCommitMarkerSettlesOwnership(t *testing.T) {
	committedFiles := func(names ...string) []string {
		return append(append([]string{".env", nodeproto.ComposeCommitMarker}, names...), "compose.yaml")
	}
	for _, tc := range []struct {
		name  string
		seed  func(t *testing.T, root string)
		files []string // nil: no project directory
		owned int
	}{
		{"an interrupted first up", func(t *testing.T, root string) {
			seedProject(t, root, "shop", false, ".candidate.txt")
		}, nil, http.StatusForbidden},
		{"a P.prev with no candidate and no marker", func(t *testing.T, root string) {
			seedProject(t, root, "shop.prev", false, ".old.txt")
		}, nil, http.StatusForbidden},
		{"a candidate over a committed P.prev", func(t *testing.T, root string) {
			seedProject(t, root, "shop.prev", true, ".old.txt")
			seedProject(t, root, "shop", false, "candidate.txt")
		}, committedFiles(".old.txt"), http.StatusOK},
		{"a commit before P.prev became P.trash", func(t *testing.T, root string) {
			seedProject(t, root, "shop.prev", true, ".old.txt")
			seedProject(t, root, "shop", true, ".new.txt")
		}, committedFiles(".new.txt"), http.StatusOK},
		{"a P.trash removal cut short", func(t *testing.T, root string) {
			seedProject(t, root, "shop", true, ".new.txt")
			// What a recursive removal of the old directory left: its marker and its .env are gone.
			if err := writeDir(filepath.Join(root, "shop.trash"), []nodeproto.ComposeFile{{Name: ".old.txt", Data: []byte("old")}}); err != nil {
				t.Fatal(err)
			}
		}, committedFiles(".new.txt"), http.StatusOK},
		{"a removal of a forgotten project cut short", func(t *testing.T, root string) {
			seedProject(t, root, "shop.trash", true, ".old.txt")
		}, nil, http.StatusForbidden},
		{"a recovery stopped while deleting the candidate", func(t *testing.T, root string) {
			seedProject(t, root, "shop.prev", true, ".old.txt")
			// What a recursive removal of the candidate left: one file, no compose.yaml and no marker.
			if err := writeDir(filepath.Join(root, "shop"), []nodeproto.ComposeFile{{Name: "candidate.txt", Data: []byte("new")}}); err != nil {
				t.Fatal(err)
			}
		}, committedFiles(".old.txt"), http.StatusOK},
		{"a recovery stopped after deleting the candidate, before the restore", func(t *testing.T, root string) {
			seedProject(t, root, "shop.prev", true, ".old.txt")
		}, committedFiles(".old.txt"), http.StatusOK},
		{"a recovery stopped while removing a P.prev beside a committed P", func(t *testing.T, root string) {
			seedProject(t, root, "shop", true, ".new.txt")
			// The removal took the marker first: what is left is no project.
			if err := writeDir(filepath.Join(root, "shop.prev"), []nodeproto.ComposeFile{{Name: ".old.txt", Data: []byte("old")}}); err != nil {
				t.Fatal(err)
			}
		}, committedFiles(".new.txt"), http.StatusOK},
		{"a recovery stopped with only P.prev's marker left beside a committed P", func(t *testing.T, root string) {
			seedProject(t, root, "shop", true, ".new.txt")
			if err := writeDir(filepath.Join(root, "shop.prev"), []nodeproto.ComposeFile{{Name: nodeproto.ComposeCommitMarker, Data: []byte("committed\n")}}); err != nil {
				t.Fatal(err)
			}
		}, committedFiles(".new.txt"), http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			docker := newFakeDocker(t)
			docker.addContainer(committedContainer, map[string]string{"com.docker.compose.project": "shop"})
			// Before the node restarts, ownership already needs the marker.
			tc.seed(t, root)
			check := func(h http.Handler, when string) {
				t.Helper()
				files, owned := projectState(t, h, root)
				if !slices.Equal(files, tc.files) || owned != tc.owned {
					t.Errorf("%s: the project holds %q, owned %d; want %q, %d", when, files, owned, tc.files, tc.owned)
				}
				entries, err := os.ReadDir(root)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					if e.Name() != "shop" {
						t.Errorf("%s: the root also holds %s", when, e.Name())
					}
				}
			}
			check(composeHandler(t, docker, root), "after a restart")
			// A settled root stays as it is at the next start.
			check(composeHandler(t, docker, root), "after a second restart")
		})
	}
}

// A node whose Compose root cannot be recovered does not start: Handler returns errComposeSweep and no handler, so the
// node never serves with ownership a directory recovery did not settle (4d review r2 F13).
func TestComposeRootThatCannotBeRecoveredStopsTheNode(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	if err := os.WriteFile(root, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Listen: "127.0.0.1:7711", DockerSocket: DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(testToken)}
	h, err := Handler(f, allow, newFakeDocker(t).dial, fakeHost{}, engine.Compose{}, root, nil)
	if h != nil || !errors.Is(err, errComposeSweep) || err.Error() == "" {
		t.Fatalf("Handler: %v %v, want no handler and errComposeSweep", h, err)
	}
}

// The commit marker's name, and the name it is written under first, are no request file's name, nor the first component
// of one, in any case: a project could otherwise ship a candidate that looks committed on a file system that ignores
// case, or make the marker's path a directory the commit cannot rename onto (4d review r2 F4, r3 F4).
func TestComposeFileCannotBeTheCommitMarker(t *testing.T) {
	root := t.TempDir()
	h := composeHandler(t, newFakeDocker(t), root)
	for _, name := range []string{
		nodeproto.ComposeCommitMarker, nodeproto.ComposeCommitMarker + ".tmp",
		nodeproto.ComposeCommitMarker + "/x", nodeproto.ComposeCommitMarker + ".tmp/x",
		".KEDGR-Committed", ".Kedgr-Committed.TMP", ".KEDGR-COMMITTED/x",
	} {
		files := append(composeFiles(), nodeproto.ComposeFile{Name: name, Data: []byte("committed\n")})
		code, _, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}, Files: files})
		if code != http.StatusBadRequest {
			t.Errorf("a file named %s: %d %s, want 400", name, code, body)
		}
	}
	if c := calls(t, root); len(c) != 0 {
		t.Errorf("Compose ran %q", c)
	}
}

// An install commits its files only once Compose config accepts them as a project, so a restart can run there (4d review
// r2 F14): a request with no compose.yaml, or with one Compose rejects, answers config's exit status, and the previous
// directory stays committed, or, for a first install, there is none.
func TestComposeInstallRefusesWhatComposeRejects(t *testing.T) {
	invalid := []nodeproto.ComposeFile{{Name: "compose.yaml", Data: []byte("invalid\n")}, {Name: ".env", Data: []byte("A='1'\n")}}
	missing := []nodeproto.ComposeFile{{Name: "other.yaml", Data: []byte("services: {}\n")}, {Name: ".env", Data: []byte("A='1'\n")}}
	for _, tc := range []struct {
		name  string
		files []nodeproto.ComposeFile
	}{{"no compose.yaml", missing}, {"an invalid compose.yaml", invalid}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			docker := newFakeDocker(t)
			docker.addContainer(committedContainer, map[string]string{"com.docker.compose.project": "shop"})
			h := composeHandler(t, docker, root)
			install := func(files []nodeproto.ComposeFile) nodeproto.ComposeResult {
				t.Helper()
				code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "install"}, Files: files})
				if code != http.StatusOK {
					t.Fatalf("install: %d %s", code, body)
				}
				return result
			}
			if r := install(tc.files); r.Exit != 15 {
				t.Fatalf("a first install Compose rejects: %+v, want exit 15", r)
			}
			if files, owned := projectState(t, h, root); files != nil || owned != http.StatusForbidden {
				t.Fatalf("after a rejected first install the project holds %q, owned %d; want nothing", files, owned)
			}
			if r := install(composeFiles(".old.txt")); r.Exit != 0 {
				t.Fatalf("install: %+v", r)
			}
			if r := install(tc.files); r.Exit != 15 {
				t.Fatalf("an install Compose rejects: %+v, want exit 15", r)
			}
			want := []string{".env", nodeproto.ComposeCommitMarker, ".old.txt", "compose.yaml"}
			if files, owned := projectState(t, h, root); !slices.Equal(files, want) || owned != http.StatusOK {
				t.Fatalf("after a rejected install the project holds %q, owned %d; want %q, still Kedgr's", files, owned, want)
			}
			for _, c := range calls(t, root) {
				if !isConfig(c) {
					t.Errorf("an install ran %q", c)
				}
			}
		})
	}
}

// isConfig reports whether call, a line of the helper's call log, is a compose config.
func isConfig(call string) bool {
	return slices.Contains(strings.Fields(call), "config") && !slices.Contains(strings.Fields(call), "up")
}

// An entry at P that is not a directory, standing alone, is no project of Kedgr's: the node starts and refuses each
// request for it. When that entry stands in the way of putting a committed P.prev back, the node keeps both and does not
// start, for the project's last good files would otherwise stay out of reach while it served (4d review r3 F13).
func TestComposeRootWithAnEntryBlockingTheRestoreStopsTheNode(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "shop"), []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	composeHandler(t, newFakeDocker(t), root)
	seedProject(t, root, "shop.prev", true, ".old.txt")
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Listen: "127.0.0.1:7711", DockerSocket: DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(testToken)}
	h, err := Handler(f, allow, newFakeDocker(t).dial, fakeHost{}, engine.Compose{}, root, nil)
	if h != nil || !errors.Is(err, errComposeSweep) {
		t.Fatalf("Handler: %v %v, want no handler and errComposeSweep", h, err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "shop")); err != nil || string(b) != "foreign" {
		t.Errorf("the entry at shop: %q %v, want it kept", b, err)
	}
	if ok, err := committed(filepath.Join(root, "shop.prev")); !ok || err != nil {
		t.Errorf("shop.prev committed %t %v, want it kept whole", ok, err)
	}
}

// An install commits only the files it keeps, checked by themselves with env files resolved (4d review r3 F14). An
// install with override files is refused before anything runs, since they would leave with the run: here a base service
// whose image only an override gives. A project whose required env_file is missing is rejected by the check. Either way
// the previous project, its marker and its ownership stay.
func TestComposeInstallChecksTheFilesItKeeps(t *testing.T) {
	root := t.TempDir()
	docker := newFakeDocker(t)
	docker.addContainer(committedContainer, map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)
	install := func(files, extra []nodeproto.ComposeFile) (int, nodeproto.ComposeResult) {
		t.Helper()
		code, result, _ := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "install"}, Files: files, Extra: extra})
		return code, result
	}
	if code, r := install(composeFiles(".old.txt"), nil); code != http.StatusOK || r.Exit != 0 {
		t.Fatalf("install: %d %+v", code, r)
	}
	before := calls(t, root)
	base := []nodeproto.ComposeFile{{Name: "compose.yaml", Data: []byte("services:\n  db: {}\n")}}
	override := []nodeproto.ComposeFile{{Name: "image.yaml", Data: []byte("services:\n  db:\n    image: alpine:3.20\n")}}
	if code, _ := install(base, override); code != http.StatusBadRequest {
		t.Errorf("an install with override files: %d, want 400", code)
	}
	if c := calls(t, root); len(c) != len(before) {
		t.Errorf("the refused install ran %q", c[len(before):])
	}
	missingEnv := []nodeproto.ComposeFile{{Name: "compose.yaml", Data: []byte("services:\n  db:\n    image: alpine:3.20\n    env_file: runtime.env\n")}}
	if code, r := install(missingEnv, nil); code != http.StatusOK || r.Exit == 0 {
		t.Errorf("an install whose env_file is missing: %d %+v, want Compose's rejection", code, r)
	}
	want := []string{".env", nodeproto.ComposeCommitMarker, ".old.txt", "compose.yaml"}
	if files, owned := projectState(t, h, root); !slices.Equal(files, want) || owned != http.StatusOK {
		t.Errorf("after the rejected installs the project holds %q, owned %d; want %q, still Kedgr's", files, owned, want)
	}
}

// A Compose root sitting under a symlinked parent (such as macOS's /var -> /private/var or an operator-symlinked parent
// directory on Linux) works for staging, commit, ownership, restart, ps, down, and install, while a symlink at a project's
// own entry under that root is still refused.
func TestComposeUnderSymlinkedRootParent(t *testing.T) {
	base := t.TempDir()
	realParent := filepath.Join(base, "real")
	if err := os.Mkdir(realParent, 0700); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(base, "link")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Skipf("cannot make a symlink here: %v", err)
	}
	makeRoot := func(t *testing.T, name string) string {
		t.Helper()
		if err := os.Mkdir(filepath.Join(realParent, name), 0700); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(linkParent, name)
	}
	t.Run("dirs and ownership", func(t *testing.T) {
		checkComposeDirsAndOwnership(t, makeRoot(t, "dirs"))
	})
	t.Run("install and restart", func(t *testing.T) {
		checkComposeInstallMakesTheProjectRestartable(t, makeRoot(t, "install"))
	})
	t.Run("absent root", func(t *testing.T) {
		root := filepath.Join(linkParent, "absent")
		checkComposeInstallMakesTheProjectRestartable(t, root)
	})
	t.Run("symlinked project entry still refused", func(t *testing.T) {
		root := makeRoot(t, "refuse")
		target := filepath.Join(base, "foreign")
		if err := writeDir(target, composeFiles()); err != nil {
			t.Fatal(err)
		}
		if err := commit(target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, "shop")); err != nil {
			t.Fatal(err)
		}
		docker := newFakeDocker(t)
		docker.addContainer(committedContainer, map[string]string{"com.docker.compose.project": "shop"})
		h := composeHandler(t, docker, root)
		if code, _, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "restart"}, Files: composeFiles()}); code != http.StatusInternalServerError {
			t.Fatalf("restart on symlinked project under symlinked parent: %d %s, want 500", code, body)
		}
		if code := serve(h, http.MethodGet, "/v1.44/containers/"+committedContainer+"/json", authorized()).Code; code != http.StatusForbidden {
			t.Fatalf("container of symlinked project under symlinked parent: %d, want 403", code)
		}
	})
}
