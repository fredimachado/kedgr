package node

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/strictjson"
)

// TestNodeComposeHelperProcess is the fake Compose CLI the node's Compose tests run. It runs only with the sentinel
// argument. It records each call in calls.log beside its working directory, inside the Compose root, and prints its
// arguments, its working directory and the regular files there. It fails a down with status 3 when the directory holds
// .fail-down, an up with status 4 when it holds fail-up, and a config with status 15, as Compose rejects a project, when
// the directory has no compose.yaml or its compose.yaml says "invalid". A config that resolves env files, one without
// --no-env-resolution, fails with status 16 when compose.yaml names an env_file the directory does not hold.
func TestNodeComposeHelperProcess(t *testing.T) {
	if slices.Contains(os.Args, "node-compose-no-plugin") {
		// A docker binary without its Compose plugin: every Compose command, version included, fails.
		os.Stderr.WriteString("docker: 'compose' is not a docker command.")
		os.Exit(1)
	}
	at := slices.Index(os.Args, "node-compose-sentinel")
	if at < 0 {
		return
	}
	args := os.Args[at+1:]
	if slices.Equal(args, []string{"version"}) {
		// The node's check that its Compose command runs, which is no call a test counts.
		os.Stdout.WriteString("Docker Compose version v0-test\n")
		os.Exit(0)
	}
	dir, err := os.Getwd()
	if err != nil {
		os.Exit(2)
	}
	log, err := os.OpenFile(filepath.Join(filepath.Dir(dir), "calls.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		os.Exit(2)
	}
	fmt.Fprintln(log, strings.Join(args, " "))
	log.Close()
	var files []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:errcheck // The listing is what the test reads.
		if err == nil && d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, p) //nolint:errcheck // p is under dir.
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if _, err := os.Stat(filepath.Join(dir, ".fail-down")); err == nil && slices.Contains(args, "down") {
		os.Stderr.WriteString("down failed")
		os.Exit(3)
	}
	if _, err := os.Stat(filepath.Join(dir, "fail-up")); err == nil && slices.Contains(args, "up") {
		os.Stderr.WriteString("up failed")
		os.Exit(4)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "compose.yaml")); (err != nil || strings.Contains(string(b), "invalid")) && slices.Contains(args, "config") {
		os.Stderr.WriteString("compose.yaml is not a valid project")
		os.Exit(15)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "compose.yaml")); err == nil && slices.Contains(args, "config") && !slices.Contains(args, "--no-env-resolution") {
		for _, line := range strings.Split(string(b), "\n") {
			if _, file, ok := strings.Cut(line, "env_file:"); ok {
				if _, err := os.Stat(filepath.Join(dir, strings.TrimSpace(file))); err != nil {
					os.Stderr.WriteString("env file not found")
					os.Exit(16)
				}
			}
		}
	}
	c := composeCall{Args: args, Dir: dir, Files: files}
	if config := os.Getenv("DOCKER_CONFIG"); config != "" {
		b, err := os.ReadFile(filepath.Join(config, "config.json"))
		info, _ := os.Stat(filepath.Join(config, "config.json")) //nolint:errcheck // A missing file has no mode.
		c.DockerConfig, c.AuthRead = config, err == nil && string(b) == `{"auths":{}}`
		if info != nil {
			c.AuthMode = info.Mode().Perm()
		}
	}
	json.NewEncoder(os.Stdout).Encode(c) //nolint:errcheck // The test reads the output.
	os.Exit(0)
}

// composeCall is what the helper prints.
type composeCall struct {
	Args         []string    `json:"args"`
	Dir          string      `json:"dir"`
	Files        []string    `json:"files"`
	DockerConfig string      `json:"docker_config"`
	AuthRead     bool        `json:"auth_read"`
	AuthMode     fs.FileMode `json:"auth_mode"`
}

// sameComposeDir reports whether got and want name the same directory under a Compose root. It resolves symlinks in
// their parent directories so a root under a symlinked parent (such as macOS's /var -> /private/var) matches the child
// process's os.Getwd() even after a transient directory such as P.stage has been removed.
func sameComposeDir(t *testing.T, got, want string) bool {
	t.Helper()
	got, want = filepath.Clean(got), filepath.Clean(want)
	gotParent, err := filepath.EvalSymlinks(filepath.Dir(got))
	if err != nil {
		return false
	}
	wantParent, err := filepath.EvalSymlinks(filepath.Dir(want))
	if err != nil {
		t.Fatalf("resolve %s: %v", filepath.Dir(want), err)
	}
	return filepath.Join(gotParent, filepath.Base(got)) == filepath.Join(wantParent, filepath.Base(want))
}

// composeHandler is a node whose Compose CLI is the helper and whose Compose root is root.
func composeHandler(t *testing.T, docker *fakeDocker, root string) http.Handler {
	t.Helper()
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Listen: "127.0.0.1:7711", DockerSocket: DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(testToken)}
	helper := engine.Compose{Command: []string{os.Args[0], "-test.run=^TestNodeComposeHelperProcess$", "--", "node-compose-sentinel"}}
	h, err := Handler(f, allow, docker.dial, fakeHost{}, helper, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// calls is the helper's call log in root.
func calls(t *testing.T, root string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "calls.log"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// composeFiles is the files of a request: compose.yaml and .env, and the names given with their own content.
func composeFiles(names ...string) []nodeproto.ComposeFile {
	files := []nodeproto.ComposeFile{{Name: "compose.yaml", Data: []byte("services: {}\n")}, {Name: ".env", Data: []byte("A='1'\n")}}
	for _, n := range names {
		files = append(files, nodeproto.ComposeFile{Name: n, Data: []byte(n)})
	}
	return files
}

// runCompose sends req and answers the response.
func runCompose(t *testing.T, h http.Handler, req any) (int, nodeproto.ComposeResult, []byte) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	w := serveBody(h, http.MethodPost, nodeproto.ComposePath, authorized(), body)
	var result nodeproto.ComposeResult
	if w.Code == http.StatusOK {
		if err := strictjson.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatalf("result %q: %v", w.Body.String(), err)
		}
	}
	return w.Code, result, w.Body.Bytes()
}

// Every invalid request is refused with 400 body before anything runs or is written: the fake Compose records no call,
// and the Compose root stays empty (4d).
func TestComposeRequestIsStrict(t *testing.T) {
	file := `{"name":"compose.yaml","data":"c2VydmljZXM6IHt9Cg=="}`
	body := func(project, command, files, extra, rest string) string {
		return fmt.Sprintf(`{"project":%q,"command":%s,"files":[%s],"extra":[%s]%s}`, project, command, files, extra, rest)
	}
	var many []string
	for i := range 65 {
		many = append(many, fmt.Sprintf(`{"name":"f%d","data":""}`, i))
	}
	big := fmt.Sprintf(`{"name":"big","data":%q}`, strings.Repeat("A", (nodeproto.MaxComposeBytes/3+1)*4))
	for _, tc := range []struct{ name, body string }{
		{"mode on a down", body("shop", `{"kind":"down","mode":"replace"}`, file, "", "")},
		{"volumes on an up", body("shop", `{"kind":"up","mode":"replace","volumes":true}`, file, "", "")},
		{"forget on a ps", body("shop", `{"kind":"ps","forget":true}`, file, "", "")},
		{"services on a ps", body("shop", `{"kind":"ps","services":["web"]}`, file, "", "")},
		// A field the command's kind does not take is refused even with its zero value (4d review F12).
		{"volumes false on a ps", body("shop", `{"kind":"ps","volumes":false}`, file, "", "")},
		{"forget false on an up", body("shop", `{"kind":"up","mode":"replace","forget":false}`, file, "", "")},
		{"empty services on a config", body("shop", `{"kind":"config","services":[]}`, file, "", "")},
		{"empty services on a restart", body("shop", `{"kind":"restart","services":null}`, file, "", "")},
		{"an empty mode on a ps", body("shop", `{"kind":"ps","mode":""}`, file, "", "")},
		{"an empty mode on a down", body("shop", `{"kind":"down","mode":""}`, file, "", "")},
		{"volumes false on a hash", body("shop", `{"kind":"hash","volumes":false}`, file, "", "")},
		{"services on an install", body("shop", `{"kind":"install","services":["web"]}`, file, "", "")},
		{"forget false on an install", body("shop", `{"kind":"install","forget":false}`, file, "", "")},
		{"no_files on an install", body("shop", `{"kind":"install"}`, "", "", `,"no_files":true`)},
		{"an unknown kind", body("shop", `{"kind":"build"}`, file, "", "")},
		{"an up with no mode", body("shop", `{"kind":"up"}`, file, "", "")},
		{"an unknown mode", body("shop", `{"kind":"up","mode":"force"}`, file, "", "")},
		{"a handoff up with no service", body("shop", `{"kind":"up","mode":"handoff"}`, file, "", "")},
		{"a service that is an option", body("shop", `{"kind":"hash","services":["--all"]}`, file, "", "")},
		{"no_files with files", body("shop", `{"kind":"down"}`, file, "", `,"no_files":true`)},
		{"no_files on a ps", body("shop", `{"kind":"ps"}`, "", "", `,"no_files":true`)},
		{"no files without no_files", body("shop", `{"kind":"config"}`, "", "", "")},
		{"an absolute file name", body("shop", `{"kind":"config"}`, file+`,{"name":"/etc/x","data":""}`, "", "")},
		{"a backslash", body("shop", `{"kind":"config"}`, file+`,{"name":"a\\b","data":""}`, "", "")},
		{"a dot-dot", body("shop", `{"kind":"config"}`, file+`,{"name":"a/../b","data":""}`, "", "")},
		{"a drive letter", body("shop", `{"kind":"config"}`, file+`,{"name":"C:x","data":""}`, "", "")},
		{"a file twice", body("shop", `{"kind":"config"}`, file+","+file, "", "")},
		{"an extra file twice", body("shop", `{"kind":"config"}`, file, `{"name":"o.yaml","data":""},{"name":"o.yaml","data":""}`, "")},
		{"an invalid extra name", body("shop", `{"kind":"config"}`, file, `{"name":"../o.yaml","data":""}`, "")},
		{"too many files", body("shop", `{"kind":"config"}`, file+","+strings.Join(many, ","), "", "")},
		{"too much data", body("shop", `{"kind":"config"}`, file+","+big, "", "")},
		{"a project with a dot", body("shop.stage", `{"kind":"config"}`, file, "", "")},
		{"a project with a slash", body("../shop", `{"kind":"config"}`, file, "", "")},
		{"an upper-case project", body("Shop", `{"kind":"config"}`, file, "", "")},
		{"an unknown key", body("shop", `{"kind":"config"}`, file, "", `,"user":"root"`)},
		{"a key twice", body("shop", `{"kind":"config","kind":"ps"}`, file, "", "")},
		{"not JSON", "{"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			h := composeHandler(t, newFakeDocker(t), root)
			w := serveBody(h, http.MethodPost, nodeproto.ComposePath, authorized(), []byte(tc.body))
			if w.Code != http.StatusBadRequest || fault(t, w) != nodeproto.FaultBody {
				t.Fatalf("answer %d %s, want 400 body", w.Code, w.Body)
			}
			if got := calls(t, root); len(got) != 0 {
				t.Errorf("Compose ran: %q", got)
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
				t.Errorf("the Compose root holds %v %v", entries, err)
			}
		})
	}
	t.Run("the valid request runs", func(t *testing.T) {
		root := t.TempDir()
		h := composeHandler(t, newFakeDocker(t), root)
		w := serveBody(h, http.MethodPost, nodeproto.ComposePath, authorized(), []byte(body("shop", `{"kind":"config"}`, file, "", "")))
		if w.Code != http.StatusOK || len(calls(t, root)) != 1 {
			t.Fatalf("answer %d %s, calls %q", w.Code, w.Body, calls(t, root))
		}
	})
}

// A node without the Compose CLI answers 503 compose, and runs nothing.
func TestComposeWithoutTheCLIIs503(t *testing.T) {
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Listen: "127.0.0.1:7711", DockerSocket: DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(testToken)}
	root := t.TempDir()
	h, err := Handler(f, allow, newFakeDocker(t).dial, fakeHost{}, engine.Compose{Command: []string{filepath.Join(root, "no-compose")}}, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	code, _, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "config"}, Files: composeFiles()})
	if code != http.StatusServiceUnavailable || !strings.Contains(string(body), `"compose"`) {
		t.Fatalf("answer %d %s, want 503 compose", code, body)
	}
	// A docker binary whose Compose plugin is missing is found on the path, but the whole configured command does not
	// run: every Compose request is 503 compose before the node writes anything (4d review F10).
	noPlugin, err := Handler(f, allow, newFakeDocker(t).dial, fakeHost{}, engine.Compose{Command: []string{os.Args[0], "-test.run=^TestNodeComposeHelperProcess$", "--", "node-compose-no-plugin"}}, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"config", "up", "down"} {
		mode := map[string]string{"up": "replace"}[kind]
		code, _, body := runCompose(t, noPlugin, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: kind, Mode: mode}, Files: composeFiles()})
		if code != http.StatusServiceUnavailable || !strings.Contains(string(body), `"compose"`) {
			t.Errorf("%s without the plugin: %d %s, want 503 compose", kind, code, body)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Errorf("the Compose root holds %v %v, want nothing", entries, err)
	}
}

// config and hash run in the stage directory and never make the project's directory, so planning claims nothing. up makes
// it, mode 0700, from the request's files, and it stays after the request; the next up replaces it. A down keeps it; a down
// --volumes, or the forget down of an app's removal, that exits 0 removes it, which ends the project's ownership: the node
// then refuses a container of that project. A failed one keeps it. restart and ps run in it, and answer "not deployed"
// without it (4d).
func TestComposeDirsAndOwnership(t *testing.T) {
	checkComposeDirsAndOwnership(t, t.TempDir())
}

func checkComposeDirsAndOwnership(t *testing.T, root string) {
	t.Helper()
	docker := newFakeDocker(t)
	const container = "c0ffee0000000000000000000000000000000000000000000000000000000001"
	docker.addContainer(container, map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)
	dir, stage := filepath.Join(root, "shop"), filepath.Join(root, "shop.stage")
	owned := func() int {
		return serve(h, http.MethodGet, "/v1.44/containers/"+container+"/json", authorized()).Code
	}
	run := func(command nodeproto.ComposeCommand, files ...string) nodeproto.ComposeResult {
		t.Helper()
		code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles(files...)})
		if code != http.StatusOK {
			t.Fatalf("%s: answer %d %s", command.Kind, code, body)
		}
		return result
	}
	call := func(r nodeproto.ComposeResult) composeCall {
		t.Helper()
		var c composeCall
		if r.Exit != 0 || json.Unmarshal(r.Stdout, &c) != nil {
			t.Fatalf("result %+v", r)
		}
		return c
	}
	exists := func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}

	for _, kind := range []string{"restart", "ps"} {
		if r := run(nodeproto.ComposeCommand{Kind: kind}); r.Exit != 1 || string(r.Stderr) != nodeproto.ComposeNotDeployed {
			t.Errorf("%s before up: %+v, want not deployed", kind, r)
		}
	}
	if c := call(run(nodeproto.ComposeCommand{Kind: "config"}, "s.txt")); !sameComposeDir(t, c.Dir, stage) || !slices.Equal(c.Files, []string{".env", "compose.yaml", "s.txt"}) {
		t.Errorf("config ran in %s with %q, want the stage directory with the request's files", c.Dir, c.Files)
	}
	if exists(dir) || owned() != http.StatusForbidden {
		t.Fatal("config made the project's directory")
	}
	// The override files and the registry auth are written for the run alone, the auth mode 0600, and removed after it,
	// with the stage.
	code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "hash"}, Files: composeFiles(),
		Extra: []nodeproto.ComposeFile{{Name: "pins.yaml", Data: []byte("services: {}\n")}}, DockerConfig: []byte(`{"auths":{}}`)})
	if code != http.StatusOK {
		t.Fatalf("hash: %d %s", code, body)
	}
	c := call(result)
	at := slices.Index(c.Args, "-f")
	if !slices.ContainsFunc(c.Args, func(a string) bool {
		return filepath.Base(a) == "pins.yaml" && !strings.HasPrefix(a, stage) && strings.HasPrefix(a, root)
	}) || at < 0 {
		t.Errorf("hash args %q, want pins.yaml as an override file outside the stage directory", c.Args)
	}
	if !c.AuthRead || !strings.HasPrefix(c.DockerConfig, root) || runtime.GOOS != "windows" && c.AuthMode != 0600 {
		t.Errorf("auth %s read %t mode %v, want config.json, mode 0600, under the root", c.DockerConfig, c.AuthRead, c.AuthMode)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 { //nolint:errcheck // The listing is what the test reads.
		t.Errorf("the root after hash holds %v, want the call log only", entries)
	}
	if c := call(run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}, ".s.txt", ".fail-down")); !sameComposeDir(t, c.Dir, dir) || !slices.Equal(c.Files, []string{".env", ".fail-down", ".s.txt", "compose.yaml"}) {
		t.Errorf("up ran in %s with %q, want the project's directory with the request's files", c.Dir, c.Files)
	}
	if info, err := os.Stat(dir); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		t.Fatalf("project directory %v %v, want mode 0700", info, err)
	}
	if owned() != http.StatusOK {
		t.Fatal("the deployed project's container is not Kedgr's")
	}
	for _, kind := range []string{"restart", "ps"} {
		if c := call(run(nodeproto.ComposeCommand{Kind: kind})); !sameComposeDir(t, c.Dir, dir) {
			t.Errorf("%s ran in %s, want the project's directory", kind, c.Dir)
		}
	}
	if r := run(nodeproto.ComposeCommand{Kind: "down", Volumes: true}); r.Exit != 3 || !exists(dir) {
		t.Fatalf("failed down --volumes: %+v, directory kept %t", r, exists(dir))
	}
	if r := run(nodeproto.ComposeCommand{Kind: "down", Forget: true}); r.Exit != 3 || !exists(dir) {
		t.Fatalf("failed forget down: %+v, directory kept %t", r, exists(dir))
	}
	if c := call(run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"})); !slices.Equal(c.Files, []string{".env", "compose.yaml"}) {
		t.Errorf("the second up ran with %q, want its own files only", c.Files)
	}
	if exists(filepath.Join(dir, ".fail-down")) {
		t.Fatal("the second up kept the first up's file")
	}
	call(run(nodeproto.ComposeCommand{Kind: "down"}))
	if !exists(dir) {
		t.Fatal("a down without volumes removed the project's directory")
	}
	call(run(nodeproto.ComposeCommand{Kind: "down", Volumes: true}))
	if exists(dir) || owned() != http.StatusForbidden {
		t.Fatalf("down --volumes kept the directory (%t) or the container (%d)", exists(dir), owned())
	}
	// Removing an app keeps its volumes and still deletes its files, .env included.
	call(run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}))
	if c := call(run(nodeproto.ComposeCommand{Kind: "down", Forget: true})); slices.Contains(c.Args, "--volumes") {
		t.Errorf("a forget down ran %q, want no --volumes", c.Args)
	}
	if exists(dir) || owned() != http.StatusForbidden {
		t.Fatalf("a forget down kept the directory (%t) or the container (%d)", exists(dir), owned())
	}
	if code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "down"}, NoFiles: true}); code != http.StatusOK || result.Exit != 0 || exists(dir) {
		t.Fatalf("a down with no files: %d %s, directory %t", code, body, exists(dir))
	}
}

// Removing a remote Compose app without --volumes (down with Forget: true) deletes .env and project files and ends
// container ownership, while retaining durable ownership for the specific Compose-labelled volumes kept by removal so
// a redeploy on the same worker can inspect and reuse them (L5).
func TestComposeForgetKeepsRetainedVolumeOwnership(t *testing.T) {
	root := t.TempDir()
	docker := newFakeDocker(t)
	const container = "c0ffee0000000000000000000000000000000000000000000000000000000002"
	docker.addContainer(container, map[string]string{"com.docker.compose.project": "shop"})
	docker.addVolume("shop_data", map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)
	dir := filepath.Join(root, "shop")

	run := func(command nodeproto.ComposeCommand) {
		t.Helper()
		code, result, body := runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles()})
		if code != http.StatusOK || result.Exit != 0 {
			t.Fatalf("%s: answer %d %+v %s", command.Kind, code, result, body)
		}
	}
	containerStatus := func() int {
		return serve(h, http.MethodGet, "/v1.44/containers/"+container+"/json", authorized()).Code
	}
	volumeStatus := func(name string) int {
		return serve(h, http.MethodGet, "/v1.44/volumes/"+name, authorized()).Code
	}

	// 1. Initial deploy commits project directory; container and Compose volume are owned.
	run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"})
	if containerStatus() != http.StatusOK || volumeStatus("shop_data") != http.StatusOK {
		t.Fatalf("after up: container=%d volume=%d, want 200/200", containerStatus(), volumeStatus("shop_data"))
	}

	// 2. Remove without --volumes (Forget: true): project dir (.env, compose.yaml) is deleted and container ownership
	// ends, but the kept volume shop_data remains owned so redeploy's InspectVolume succeeds.
	run(nodeproto.ComposeCommand{Kind: "down", Forget: true})
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("forget down left project dir %s: err=%v", dir, err)
	}
	if got := containerStatus(); got != http.StatusForbidden {
		t.Fatalf("after forget down: container status = %d, want 403", got)
	}
	if got := volumeStatus("shop_data"); got != http.StatusOK {
		t.Fatalf("after forget down: kept volume shop_data status = %d, want 200", got)
	}

	// 3. A different volume created after removal with the same project label is NOT owned.
	docker.addVolume("shop_untracked", map[string]string{"com.docker.compose.project": "shop"})
	if got := volumeStatus("shop_untracked"); got != http.StatusForbidden {
		t.Fatalf("untracked volume after forget down status = %d, want 403", got)
	}

	// 4. Restarting the node (new Handler with sweepComposeRoot) keeps retained volume ownership durable.
	h2 := composeHandler(t, docker, root)
	if got := serve(h2, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
		t.Fatalf("after node restart: kept volume shop_data status = %d, want 200", got)
	}

	// 5. Redeploy on the same worker succeeds and re-establishes project ownership, clearing the retained-volume record.
	code, result, body := runCompose(t, h2, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}, Files: composeFiles()})
	if code != http.StatusOK || result.Exit != 0 {
		t.Fatalf("redeploy up: %d %+v %s", code, result, body)
	}
	if got := serve(h2, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
		t.Fatalf("after redeploy: shop_data status = %d, want 200", got)
	}

	// 6. Remove WITH --volumes ends ownership of both container and volume once all project volumes are gone.
	docker.mu.Lock()
	delete(docker.objects, "volumes/shop_data")
	delete(docker.objects, "volumes/shop_untracked")
	docker.mu.Unlock()
	code, result, body = runCompose(t, h2, nodeproto.ComposeRequest{Project: "shop", Command: nodeproto.ComposeCommand{Kind: "down", Volumes: true, Forget: true}, Files: composeFiles()})
	if code != http.StatusOK || result.Exit != 0 {
		t.Fatalf("down --volumes: %d %+v %s", code, result, body)
	}
	docker.addVolume("shop_data", map[string]string{"com.docker.compose.project": "shop"})
	if got := serve(h2, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusForbidden {
		t.Fatalf("after down --volumes: shop_data status = %d, want 403", got)
	}
}

func TestComposeDownVolumesKeepsOwnershipWhileVolumeRemains(t *testing.T) {
	root := t.TempDir()
	docker := newFakeDocker(t)
	docker.addVolume("shop_data", map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)

	run := func(command nodeproto.ComposeCommand) (int, nodeproto.ComposeResult, []byte) {
		t.Helper()
		return runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles()})
	}

	// Deploy then forget-down so shop.volumes holds shop_data.
	if code, res, body := run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}); code != http.StatusOK || res.Exit != 0 {
		t.Fatalf("up: %d %+v %s", code, res, body)
	}
	if code, res, body := run(nodeproto.ComposeCommand{Kind: "down", Forget: true}); code != http.StatusOK || res.Exit != 0 {
		t.Fatalf("forget down: %d %+v %s", code, res, body)
	}
	if got := serve(h, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
		t.Fatalf("after forget down: shop_data status = %d, want 200", got)
	}

	// down --volumes while shop_data still exists in Docker MUST keep shop.volumes ownership intact.
	if code, res, body := run(nodeproto.ComposeCommand{Kind: "down", Volumes: true, Forget: true}); code != http.StatusOK || res.Exit != 0 {
		t.Fatalf("down --volumes with surviving volume: %d %+v %s", code, res, body)
	}
	if got := serve(h, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
		t.Fatalf("after down --volumes with surviving volume: shop_data status = %d, want 200", got)
	}

	// down --volumes when Docker volume listing fails MUST fail closed and keep shop.volumes intact.
	docker.mu.Lock()
	docker.broken["volumes"] = true
	docker.mu.Unlock()
	if code, _, _ := run(nodeproto.ComposeCommand{Kind: "down", Volumes: true, Forget: true}); code == http.StatusOK {
		t.Fatalf("down --volumes with broken volume list: code = %d, want non-200 failure", code)
	}
	docker.mu.Lock()
	delete(docker.broken, "volumes")
	docker.mu.Unlock()
	if got := serve(h, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
		t.Fatalf("after broken volume list: shop_data status = %d, want 200", got)
	}

	// Once shop_data is actually gone, down --volumes clears shop.volumes ownership.
	docker.mu.Lock()
	delete(docker.objects, "volumes/shop_data")
	docker.mu.Unlock()
	if code, res, body := run(nodeproto.ComposeCommand{Kind: "down", Volumes: true, Forget: true}); code != http.StatusOK || res.Exit != 0 {
		t.Fatalf("down --volumes after volume removed: %d %+v %s", code, res, body)
	}
	docker.addVolume("shop_data", map[string]string{"com.docker.compose.project": "shop"})
	if got := serve(h, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusForbidden {
		t.Fatalf("after confirmed down --volumes: shop_data status = %d, want 403", got)
	}
}

func TestComposeRemovalRefusesEmptyObjectVolumeInventory(t *testing.T) {
	root := t.TempDir()
	docker := newFakeDocker(t)
	docker.addVolume("shop_data", map[string]string{"com.docker.compose.project": "shop"})
	h := composeHandler(t, docker, root)
	dir := filepath.Join(root, "shop")

	run := func(command nodeproto.ComposeCommand) (int, nodeproto.ComposeResult, []byte) {
		t.Helper()
		return runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles()})
	}

	if code, res, body := run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}); code != http.StatusOK || res.Exit != 0 {
		t.Fatalf("up: %d %+v %s", code, res, body)
	}

	// Path 1: down Forget:true (ordinary removal without --volumes) must fail closed on {} and keep project ownership.
	docker.mu.Lock()
	docker.volumesRaw = `{}`
	docker.mu.Unlock()
	if code, _, _ := run(nodeproto.ComposeCommand{Kind: "down", Forget: true}); code == http.StatusOK {
		t.Fatalf("forget down with {} volume inventory: code = %d, want non-200 failure", code)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("forget down with {} removed project dir: %v", err)
	}

	// Establish retained .volumes via normal forget-down.
	docker.mu.Lock()
	docker.volumesRaw = ""
	docker.mu.Unlock()
	if code, res, body := run(nodeproto.ComposeCommand{Kind: "down", Forget: true}); code != http.StatusOK || res.Exit != 0 {
		t.Fatalf("normal forget down: %d %+v %s", code, res, body)
	}

	// Path 2: down --volumes with {} volume inventory must fail closed and preserve .volumes ownership.
	docker.mu.Lock()
	docker.volumesRaw = `{}`
	docker.mu.Unlock()
	if code, _, _ := run(nodeproto.ComposeCommand{Kind: "down", Volumes: true, Forget: true}); code == http.StatusOK {
		t.Fatalf("down --volumes with {} volume inventory: code = %d, want non-200 failure", code)
	}
	docker.mu.Lock()
	docker.volumesRaw = ""
	docker.mu.Unlock()
	if got := serve(h, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
		t.Fatalf("after down --volumes with {}: shop_data status = %d, want 200 (ownership preserved)", got)
	}
}

func TestComposeRemovalRefusesIncompleteVolumeEntries(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty entry object", `{"Volumes":[{}]}`},
		{"null entry", `{"Volumes":[null]}`},
		{"missing labels", `{"Volumes":[{"Name":"shop_data"}]}`},
		{"wrong project label", `{"Volumes":[{"Name":"shop_data","Labels":{"com.docker.compose.project":"other"}}]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			docker := newFakeDocker(t)
			docker.addVolume("shop_data", map[string]string{"com.docker.compose.project": "shop"})
			h := composeHandler(t, docker, root)
			dir := filepath.Join(root, "shop")

			run := func(command nodeproto.ComposeCommand) (int, nodeproto.ComposeResult, []byte) {
				t.Helper()
				return runCompose(t, h, nodeproto.ComposeRequest{Project: "shop", Command: command, Files: composeFiles()})
			}

			if code, res, body := run(nodeproto.ComposeCommand{Kind: "up", Mode: "replace"}); code != http.StatusOK || res.Exit != 0 {
				t.Fatalf("up: %d %+v %s", code, res, body)
			}

			// Path 1: down Forget:true must refuse incomplete entry before changing project dir or .volumes.
			docker.mu.Lock()
			docker.volumesRaw = tc.raw
			docker.mu.Unlock()
			if code, _, _ := run(nodeproto.ComposeCommand{Kind: "down", Forget: true}); code == http.StatusOK {
				t.Fatalf("forget down with %s: code = %d, want non-200 failure", tc.name, code)
			}
			if _, err := os.Stat(dir); err != nil {
				t.Fatalf("forget down with %s removed project dir: %v", tc.name, err)
			}

			// Establish retained .volumes via normal forget-down.
			docker.mu.Lock()
			docker.volumesRaw = ""
			docker.mu.Unlock()
			if code, res, body := run(nodeproto.ComposeCommand{Kind: "down", Forget: true}); code != http.StatusOK || res.Exit != 0 {
				t.Fatalf("normal forget down: %d %+v %s", code, res, body)
			}

			// Path 2: down --volumes must refuse incomplete entry and preserve retained .volumes ownership.
			docker.mu.Lock()
			docker.volumesRaw = tc.raw
			docker.mu.Unlock()
			if code, _, _ := run(nodeproto.ComposeCommand{Kind: "down", Volumes: true, Forget: true}); code == http.StatusOK {
				t.Fatalf("down --volumes with %s: code = %d, want non-200 failure", tc.name, code)
			}
			docker.mu.Lock()
			docker.volumesRaw = ""
			docker.mu.Unlock()
			if got := serve(h, http.MethodGet, "/v1.44/volumes/shop_data", authorized()).Code; got != http.StatusOK {
				t.Fatalf("after down --volumes with %s: shop_data status = %d, want 200 (ownership preserved)", tc.name, got)
			}
		})
	}
}
