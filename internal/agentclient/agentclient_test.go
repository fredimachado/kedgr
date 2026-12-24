package agentclient

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/dirtest"
	"kedgr/internal/manifest"
)

const composeManifest = `project: demo
network: demo
apps:
  db:
    kind: compose
    file: compose.yaml
    stateful: true
`
const imageManifest = `project: demo
network: demo
apps:
  api:
    kind: image
    image: alpine
    roles:
      web: {}
`

func writeComposeProject(t *testing.T, manifestText, file string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(manifestText), 0600); err != nil {
		t.Fatal(err)
	}
	if file != "" {
		if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(file), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// cfgDev is the CLI configuration of one project with one environment, dev, whose token is in KEDGR_TEST_TOKEN.
const cfgDev = `{"projects":{"demo":{"environments":{"dev":{"url":"http://127.0.0.1:9000/base/","token_env":"KEDGR_TEST_TOKEN"}}}}}`

func TestResolveReadsTargetAndToken(t *testing.T) {
	t.Setenv("KEDGR_TEST_TOKEN", "secret-token")
	got, err := Resolve(writeConfig(t, cfgDev), Selector{Environment: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Token != "secret-token" || got.Prefix != "/base/v1/projects/demo/environments/dev/" || got.Base.Host != "127.0.0.1:9000" || got.Env != "dev" || got.Project != "demo" {
		t.Fatalf("target %+v", got)
	}
}

func TestResolveBuildsTheProjectPath(t *testing.T) {
	t.Setenv("KEDGR_TEST_TOKEN", "secret-token")
	cfg := writeConfig(t, `{"projects":{"demo":{"environments":{"dev":{"url":"http://127.0.0.1:9000/base/","token_env":"KEDGR_TEST_TOKEN"}}},"other-app":{"environments":{"dev":{"url":"http://127.0.0.1:9000","token_env":"KEDGR_TEST_TOKEN"}}}}}`)
	for project, want := range map[string]string{"demo": "/base/v1/projects/demo/environments/dev/", "other-app": "/v1/projects/other-app/environments/dev/"} {
		got, err := Resolve(cfg, Selector{Project: project, Environment: "dev"})
		if err != nil || got.Prefix != want {
			t.Errorf("project %s: prefix %q, %v, want %q", project, got.Prefix, err, want)
		}
	}
}

func TestResolveRefusesWithoutEchoingValues(t *testing.T) {
	t.Setenv("KEDGR_TEST_TOKEN", "secret-token")
	t.Setenv("KEDGR_EMPTY_TOKEN", "")
	one := func(entry string) string {
		return `{"projects":{"demo":{"environments":{"dev":` + entry + `}}}}`
	}
	good := one(`{"url":"http://127.0.0.1:9000","token_env":"KEDGR_TEST_TOKEN"}`)
	for _, tc := range []struct{ name, body, env, want string }{
		{"unknown env", good, "prod", "unknown environment or missing token_env"},
		{"no token_env", one(`{"url":"http://127.0.0.1:9000"}`), "dev", "unknown environment or missing token_env"},
		{"empty token", one(`{"url":"http://127.0.0.1:9000","token_env":"KEDGR_EMPTY_TOKEN"}`), "dev", "no token for demo/dev: its token variable is empty"},
		{"https", one(`{"url":"https://127.0.0.1:9000","token_env":"KEDGR_TEST_TOKEN"}`), "dev", "invalid agent URL"},
		{"credentials in URL", one(`{"url":"http://user:pw@127.0.0.1:9000","token_env":"KEDGR_TEST_TOKEN"}`), "dev", "invalid agent URL"},
		{"unknown field", `{"projects":{},"extra":1}`, "dev", "invalid config"},
		{"trailing JSON", good + `{}`, "dev", "invalid trailing JSON"},
	} {
		_, err := Resolve(writeConfig(t, tc.body), Selector{Environment: tc.env})
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "pw") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	wantMissing := "no context for demo/dev in " + missing + ": kedgr setup writes one, or add it with kedgr context add"
	if _, err := Resolve(missing, Selector{Project: "demo", Environment: "dev"}); err == nil || err.Error() != wantMissing {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Resolve(missing, Selector{Environment: "prod"}); err == nil || err.Error() != "no context for prod in "+missing+": kedgr setup writes one, or add it with kedgr context add" {
		t.Errorf("missing file without a project: %v", err)
	}
	dir := t.TempDir()
	if _, err := Resolve(dir, Selector{Project: "demo", Environment: "dev"}); err == nil || err.Error() != "cannot read config "+dir {
		t.Errorf("unreadable path: %v", err)
	}
}

func TestMissingContextEscapesThePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing\n\x1b[31m.json")
	err := missingContext(path, Selector{Project: "notes", Environment: "prod"})
	want := "no context for notes/prod in " + filepath.Join(dir, "missing") + ` \x1b[31m.json` + ": kedgr setup writes one, or add it with kedgr context add"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestResolveEscapesAnUnreadableControlPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing\n\x1b[31m.json")
	if _, err := os.ReadFile(path); errors.Is(err, fs.ErrNotExist) {
		t.Skip("OS treats this name as missing rather than unreadable")
	}
	_, err := Resolve(path, Selector{Project: "notes", Environment: "prod"})
	want := "cannot read config " + filepath.Join(dir, "missing") + ` \x1b[31m.json`
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestResolveMissingConfigUsesManifestProject(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	dir := writeComposeProject(t, strings.Replace(imageManifest, "project: demo", "project: notes", 1), "")
	want := "no context for notes/prod in " + missing + ": kedgr setup writes one, or add it with kedgr context add"
	if _, err := Resolve(missing, Selector{Environment: "prod", ManifestDir: dir}); err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestResolveMissingConfigIgnoresABadManifest(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	bad := writeComposeProject(t, "network: demo\n", "")
	want := "no context for prod in " + missing + ": kedgr setup writes one, or add it with kedgr context add"
	if _, err := Resolve(missing, Selector{Environment: "prod", ManifestDir: bad}); err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// twoProjects is a CLI configuration where CardioTennis and SliceUp both have prod, and only SliceUp has dev.
const twoProjects = `{"projects":{
  "cardiotennis":{"environments":{"prod":{"url":"http://10.0.0.1:7710","token_env":"CT_TOKEN"}}},
  "sliceup":{"environments":{"prod":{"url":"http://10.0.0.2:7710","token_env":"SU_TOKEN"},"dev":{"url":"http://10.0.0.3:7710","token_env":"SU_DEV_TOKEN"}}}}}`

func TestResolvePicksTheProjectOfTheFlag(t *testing.T) {
	t.Setenv("CT_TOKEN", "ct")
	t.Setenv("SU_TOKEN", "su")
	cfg := writeConfig(t, twoProjects)
	for project, want := range map[string]string{"cardiotennis": "10.0.0.1:7710", "sliceup": "10.0.0.2:7710"} {
		got, err := Resolve(cfg, Selector{Project: project, Environment: "prod"})
		if err != nil || got.Base.Host != want || got.Project != project {
			t.Errorf("%s: %+v, %v", project, got, err)
		}
	}
	// The flag wins over the manifest directory.
	dir := writeComposeProject(t, imageManifest, "")
	got, err := Resolve(cfg, Selector{Project: "sliceup", Environment: "prod", ManifestDir: dir})
	if err != nil || got.Project != "sliceup" {
		t.Errorf("the flag and a manifest of another project: %+v, %v", got, err)
	}
	_, err = Resolve(cfg, Selector{Project: "cardiotennis", Environment: "dev"})
	if err == nil || err.Error() != "no environment dev for project cardiotennis in the CLI configuration" {
		t.Errorf("an environment the project does not have: %v", err)
	}
	_, err = Resolve(cfg, Selector{Project: "nobody", Environment: "prod"})
	if err == nil || err.Error() != "no environment prod for project nobody in the CLI configuration" {
		t.Errorf("a project the file does not have: %v", err)
	}
}

func TestResolveReadsTheProjectOfTheManifestDirectory(t *testing.T) {
	t.Setenv("CT_TOKEN", "ct")
	t.Setenv("SU_TOKEN", "su")
	cfg := writeConfig(t, twoProjects)
	dir := writeComposeProject(t, strings.Replace(imageManifest, "project: demo", "project: sliceup", 1), "")
	got, err := Resolve(cfg, Selector{Environment: "prod", ManifestDir: dir})
	if err != nil || got.Project != "sliceup" || got.Base.Host != "10.0.0.2:7710" {
		t.Fatalf("%+v, %v", got, err)
	}
	// A manifest of a project the file has no environment for is not guessed around.
	other := writeComposeProject(t, imageManifest, "")
	if _, err := Resolve(cfg, Selector{Environment: "prod", ManifestDir: other}); err == nil || err.Error() != "no environment prod for project demo in the CLI configuration" {
		t.Errorf("a manifest of another project: %v", err)
	}
	// A directory without a manifest falls back to the only match.
	t.Setenv("SU_DEV_TOKEN", "su-dev")
	got, err = Resolve(cfg, Selector{Environment: "dev", ManifestDir: t.TempDir()})
	if err != nil || got.Project != "sliceup" {
		t.Errorf("a directory without a manifest: %+v, %v", got, err)
	}
	// A manifest without a valid project is an error, whatever the file holds.
	bad := writeComposeProject(t, "network: demo\n", "")
	_, err = Resolve(cfg, Selector{Environment: "dev", ManifestDir: bad})
	if want := "cannot read the project of " + filepath.Join(bad, "kedgr.yml") + ": give --project"; err == nil || err.Error() != want {
		t.Errorf("a manifest without a project: %v, want %q", err, want)
	}
}

func TestResolveWithoutAProjectTakesTheOnlyOneThatHasTheEnvironment(t *testing.T) {
	t.Setenv("SU_DEV_TOKEN", "su-dev")
	got, err := Resolve(writeConfig(t, twoProjects), Selector{Environment: "dev"})
	if err != nil || got.Project != "sliceup" || got.Token != "su-dev" {
		t.Fatalf("%+v, %v", got, err)
	}
	// An environment that no project has is unknown.
	if _, err := Resolve(writeConfig(t, twoProjects), Selector{Environment: "staging"}); err == nil || err.Error() != "unknown environment or missing token_env" {
		t.Errorf("an environment no project has: %v", err)
	}
}

func TestResolveRefusesAnEnvironmentThatSeveralProjectsHave(t *testing.T) {
	t.Setenv("CT_TOKEN", "ct")
	t.Setenv("SU_TOKEN", "su")
	_, err := Resolve(writeConfig(t, twoProjects), Selector{Environment: "prod"})
	want := "environment prod exists in several projects (cardiotennis, sliceup): give --project, or run the command in the project's directory"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
	for _, leaked := range []string{"10.0.0", "CT_TOKEN", "SU_TOKEN"} {
		if strings.Contains(err.Error(), leaked) {
			t.Errorf("the refusal repeats %q", leaked)
		}
	}
}

func TestParseConfigRefusesTheLayoutOfAnEarlierRelease(t *testing.T) {
	_, err := ParseConfig([]byte(`{"environments":{"dev":{"url":"http://127.0.0.1:9000","token_env":"SECRET_VAR"}}}`))
	want := "the CLI configuration is in the layout of an earlier release: run kedgr setup again, or write it as projects.<project>.environments.<environment>"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
	if _, err := Resolve(writeConfig(t, `{"environments":{}}`), Selector{Environment: "dev"}); err == nil || err.Error() != want {
		t.Errorf("Resolve: %v", err)
	}
}

func TestConfigLocationRefusesEmptyFlag(t *testing.T) {
	t.Setenv(ConfigEnv, "/from/env.json")
	got, err := ConfigLocation("", true)
	var usage UsageError
	if !errors.As(err, &usage) || got != (ChoiceValue{}) {
		t.Fatalf("ConfigLocation(\"\", true): got %+v err %v, want UsageError", got, err)
	}
	got, err = ConfigLocation("", false)
	if err != nil || got != (ChoiceValue{Value: "/from/env.json", From: "KEDGR_CONFIG"}) {
		t.Fatalf("ConfigLocation(\"\", false): got %+v err %v, want KEDGR_CONFIG", got, err)
	}
	got, err = ConfigLocation("/from/flag.json", true)
	if err != nil || got != (ChoiceValue{Value: "/from/flag.json", From: "--config"}) {
		t.Fatalf("ConfigLocation(\"/from/flag.json\", true): got %+v err %v, want --config", got, err)
	}
}

func TestConfigPathFlagWins(t *testing.T) {
	t.Setenv(ConfigEnv, "/from/env.json")
	got, err := ConfigPath("/from/flag.json", true)
	if err != nil || got != "/from/flag.json" {
		t.Fatalf("ConfigPath with a flag: %q %v", got, err)
	}
}

func TestConfigPathReadsTheEnvironmentVariable(t *testing.T) {
	t.Setenv(ConfigEnv, "/from/env.json")
	got, err := ConfigPath("", false)
	if err != nil || got != "/from/env.json" {
		t.Fatalf("ConfigPath with %s: %q %v", ConfigEnv, got, err)
	}
}

func TestConfigPathDefaultsToTheUserConfigDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the XDG_CONFIG_HOME default is Linux")
	}
	t.Setenv(ConfigEnv, "")
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	got, err := ConfigPath("", false)
	if want := filepath.Join(dir, "kedgr", "config.json"); err != nil || got != want {
		t.Fatalf("ConfigPath: %q %v, want %s", got, err, want)
	}
}

func TestConfigPathFailsWithoutAnyLocation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the HOME and XDG_CONFIG_HOME case is Linux")
	}
	t.Setenv(ConfigEnv, "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if got, err := ConfigPath("", false); err == nil || got != "" || !strings.Contains(err.Error(), "--config") {
		t.Fatalf("ConfigPath: %q %v", got, err)
	}
}

func TestPreparedRequestCarriesTheFilesOfTheManifestDirectory(t *testing.T) {
	image := writeComposeProject(t, imageManifest, "")
	req := api.DeployRequest{App: "api", Version: "1.0"}
	if _, err := prepare(t, image, &req); err != nil || req.Manifest.Project != "demo" || req.ComposeFile != "" {
		t.Fatalf("image: %v %+v", err, req)
	}
	compose := writeComposeProject(t, composeManifest, "services: {}\n")
	req = api.DeployRequest{App: "db"}
	if _, err := prepare(t, compose, &req); err != nil || req.ComposeFile != "services: {}\n" {
		t.Fatalf("compose: %v %+v", err, req)
	}
	req = api.DeployRequest{}
	if _, err := prepare(t, compose, &req); err != nil || req.Manifest.Project != "demo" || req.ComposeFile != "" {
		t.Fatalf("manifest alone: %v %+v", err, req)
	}
}

func TestCheckDeployVersion(t *testing.T) {
	m := &manifest.Manifest{Apps: map[string]manifest.App{"api": {Kind: "image", Image: "alpine"}, "db": {Kind: "compose"}}}
	for _, tc := range []struct {
		req  api.DeployRequest
		want error
	}{
		{api.DeployRequest{App: "api", Version: "1.0"}, nil},
		{api.DeployRequest{App: "api", KeepVersion: true}, nil},
		{api.DeployRequest{App: "api"}, ErrVersionRequired},
		{api.DeployRequest{App: "db"}, nil},
		{api.DeployRequest{App: "db", Version: "1"}, ErrVersionNotAllowed},
	} {
		if err := CheckDeployVersion(m, &tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s version %q: %v, want %v", tc.req.App, tc.req.Version, err, tc.want)
		}
	}
	var usage UsageError
	if err := CheckDeployVersion(m, &api.DeployRequest{App: "api", Version: "other/image:1"}); err == nil || errors.As(err, &usage) {
		t.Errorf("another image: %v", err)
	}
}

func TestDoSendsTheTokenAndBoundsTheAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/p/v1/x" || r.URL.RawQuery != "a=b" {
			t.Errorf("request %s %s", r.URL, r.Header.Get("Authorization"))
		}
		w.Write([]byte(strings.Repeat("x", (1<<20)+1)))
	}))
	defer srv.Close()
	target := &Target{Base: mustParse(t, srv.URL), Prefix: "/p/", Token: "tok"}
	if _, _, err := Do(t.Context(), NewHTTPClient(), target.Base, target.Prefix, target.Token, "GET", "v1/x", "a=b", nil); err == nil {
		t.Fatal("oversize answer accepted")
	}
}

func TestReadComposeFileStaysInsideAndWithinLimit(t *testing.T) {
	dir := writeComposeProject(t, composeManifest, "services: {}\n")
	if got, err := ReadComposeFile(dir, "compose.yaml"); err != nil || got != "services: {}\n" {
		t.Fatalf("read: %q %v", got, err)
	}
	for _, file := range []string{"..", "missing.yaml", "sub/../../escape.yaml"} {
		if _, err := ReadComposeFile(dir, file); err == nil {
			t.Errorf("%s accepted", file)
		}
	}
	outside := filepath.Join(filepath.Dir(dir), "outside.yaml")
	if err := os.WriteFile(outside, []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.yaml")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need developer mode on Windows")
		}
		t.Fatal(err)
	}
	if _, err := ReadComposeFile(dir, "link.yaml"); err == nil || !strings.Contains(err.Error(), "inside the manifest directory") {
		t.Fatalf("symlink out of the directory: %v", err)
	}
	big := writeComposeProject(t, composeManifest, strings.Repeat("x", manifest.MaxComposeFile+1))
	if _, err := ReadComposeFile(big, "compose.yaml"); err == nil {
		t.Fatal("file over the limit accepted")
	}
	binary := writeComposeProject(t, composeManifest, "services:\x00\n")
	if _, err := ReadComposeFile(binary, "compose.yaml"); err == nil {
		t.Fatal("NUL in compose file accepted")
	}
}

func TestReadComposeFileThroughDirectoryJunctions(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "dev", "app")
	for dir, content := range map[string]string{
		project:                          "services: {}\n",
		filepath.Join(project, "deploy"): "services: {a: {}}\n",
		filepath.Join(root, "outside"):   "services: {b: {}}\n",
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dirtest.Junction(t, filepath.Join(root, "projects"), filepath.Join(root, "dev"))
	dirtest.Junction(t, filepath.Join(root, "current"), project)
	dirtest.Junction(t, filepath.Join(project, "inner"), filepath.Join(project, "deploy"))
	dirtest.Junction(t, filepath.Join(project, "leads-out"), filepath.Join(root, "outside"))
	dirtest.Junction(t, filepath.Join(project, "back"), project)

	for _, tc := range []struct{ name, dir string }{
		{"no junction", project},
		{"below a junction", filepath.Join(root, "projects", "app")},
		{"a junction", filepath.Join(root, "current")},
		{"a path with a volume prefix", `\\?\` + project},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for file, want := range map[string]string{"compose.yaml": "services: {}\n", "inner/compose.yaml": "services: {a: {}}\n"} {
				if got, err := ReadComposeFile(tc.dir, file); err != nil || got != want {
					t.Errorf("ReadComposeFile(%s) = %q, %v, want %q", file, got, err, want)
				}
			}
			for file, want := range map[string]string{
				"leads-out/compose.yaml": "compose file must be inside the manifest directory",
				"back":                   "compose file must be inside the manifest directory",
				"missing.yaml":           "compose file not found",
				"inner/missing.yaml":     "compose file not found",
			} {
				if got, err := ReadComposeFile(tc.dir, file); err == nil || err.Error() != want {
					t.Errorf("ReadComposeFile(%s) = %q, %v, want %q", file, got, err, want)
				}
			}
		})
	}
}

func TestReadComposeFileThroughSymlinks(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "app")
	writeFiles(t, root, map[string]string{
		"app/deploy/compose.yaml": "services: {a: {}}\n",
		"outside/compose.yaml":    "services: {b: {}}\n",
	})
	for link, target := range map[string]string{
		"linked":        "app",
		"app/file.yaml": "deploy/compose.yaml",
		"app/folder":    "deploy",
		"app/out.yaml":  "../outside/compose.yaml",
		"app/out":       "../outside",
	} {
		symlinkOrSkip(t, filepath.FromSlash(target), filepath.Join(root, link))
	}
	for _, dir := range []string{project, filepath.Join(root, "linked")} {
		for _, file := range []string{"deploy/compose.yaml", "file.yaml", "folder/compose.yaml"} {
			if got, err := ReadComposeFile(dir, file); err != nil || got != "services: {a: {}}\n" {
				t.Errorf("ReadComposeFile(%s, %s) = %q, %v", filepath.Base(dir), file, got, err)
			}
		}
		for _, file := range []string{"out.yaml", "out/compose.yaml", "../outside/missing.yaml"} {
			if got, err := ReadComposeFile(dir, file); err == nil || err.Error() != "compose file must be inside the manifest directory" {
				t.Errorf("ReadComposeFile(%s, %s) = %q, %v, want a refusal", filepath.Base(dir), file, got, err)
			}
		}
	}
}

// Windows takes ".." in a link below a junction from the path as written, so that is the file to judge and to read.
func TestReadComposeFileFollowsALinkFromThePathAsWritten(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"work/real/compose.yaml":  "services: {written: {}}\n",
		"store/real/compose.yaml": "services: {target: {}}\n",
	})
	current := filepath.Join(root, "work", "current")
	dirtest.Junction(t, current, filepath.Join(root, "store", "real"))
	symlinkOrSkip(t, `..\real\compose.yaml`, filepath.Join(root, "store", "real", "link.yaml"))
	if got, err := os.ReadFile(filepath.Join(current, "link.yaml")); err != nil || string(got) != "services: {written: {}}\n" {
		t.Fatalf("Windows opens %q, %v", got, err)
	}
	if got, err := ReadComposeFile(current, "link.yaml"); err == nil || err.Error() != "compose file must be inside the manifest directory" {
		t.Errorf("ReadComposeFile = %q, %v, want a refusal", got, err)
	}
}

// filepath.Rel takes the Kelvin sign for a k, and NTFS keeps two such folders apart.
func TestReadComposeFileTellsFoldersApartThatFoldTheSame(t *testing.T) {
	const kelvin = "\u212Aing"
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"King/compose.yaml":      "services: {a: {}}\n",
		kelvin + "/compose.yaml": "services: {b: {}}\n",
	})
	project := filepath.Join(root, "King")
	dirtest.Junction(t, filepath.Join(project, "inner"), filepath.Join(root, kelvin))
	if got, err := ReadComposeFile(project, "compose.yaml"); err != nil || got != "services: {a: {}}\n" {
		t.Fatalf("the two folders are one: %q, %v", got, err)
	}
	for _, file := range []string{"inner/compose.yaml", "../" + kelvin + "/compose.yaml"} {
		if got, err := ReadComposeFile(project, file); err == nil || err.Error() != "compose file must be inside the manifest directory" {
			t.Errorf("ReadComposeFile(%q) = %q, %v, want a refusal", file, got, err)
		}
	}
}

func TestAFolderThatCannotBeReadOnTheWayCountsAsOutside(t *testing.T) {
	root := t.TempDir()
	if below(filepath.Join(root, "gone", "compose.yaml"), root) {
		t.Error("below = true")
	}
}

// writeFiles writes each file at its slash path below root, making the folders it needs.
func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A backslash in a manifest's file is a separator on every OS, as the manifest check reads it.
func TestReadComposeFileTakesABackslashAsASeparator(t *testing.T) {
	dir := writeComposeProject(t, composeManifest, "services: {}\n")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "compose.yaml"), []byte("services: {a: {}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadComposeFile(dir, `sub\compose.yaml`); err != nil || got != "services: {a: {}}\n" {
		t.Fatalf("read: %q %v", got, err)
	}
}

func TestAgentErrorShowsOnlySafeMessages(t *testing.T) {
	long := strings.Repeat("x", 300)
	for _, tc := range []struct{ name, body, want string }{
		{"short", `{"message":"use --to"}`, "agent returned HTTP 409: use --to"},
		{"300 bytes", `{"message":"` + long + `"}`, "agent returned HTTP 409: " + long},
		{"301 bytes", `{"message":"` + long + `x"}`, "agent returned HTTP 409"},
		{"nul", `{"message":"a\u0000b"}`, "agent returned HTTP 409"},
		{"newline", `{"message":"a\nb"}`, "agent returned HTTP 409"},
		{"empty", `{"message":""}`, "agent returned HTTP 409"},
		{"no message", `{"code":"x"}`, "agent returned HTTP 409"},
		{"not json", `<html>`, "agent returned HTTP 409"},
	} {
		if got := Message(409, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	if PrintableMessage("bad\xffbyte") {
		t.Error("invalid UTF-8 accepted")
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// preProjectsAgent is an agent of a release before projects: it serves /v1/environments/dev/ for the token "tok" and answers 404
// to everything else, as the agent of that release does.
func preProjectsAgent(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/base/v1/environments/dev/agent" && r.Header.Get("Authorization") == "Bearer tok" {
			w.Write([]byte(`{"environment":"dev","version":"v0.8.0"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"code":"not_found","message":"not found"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestARequestToAnAgentWithoutProjectsSaysToUpgradeIt(t *testing.T) {
	srv := preProjectsAgent(t)
	base := mustParse(t, srv.URL)
	const hint = "agent returned HTTP 404: the agent runs an older release than this CLI; upgrade it with kedgr setup"
	data, status, err := Do(t.Context(), NewHTTPClient(), base, "/base/v1/projects/demo/environments/dev/", "tok", "GET", "apps", "", nil)
	if err != nil || status != http.StatusNotFound || Message(status, data) != hint {
		t.Fatalf("Do: %d %s %v", status, data, err)
	}
	resp, err := Send(t.Context(), NewHTTPClient(), "POST", srv.URL+"/base/v1/projects/demo/environments/dev/deploys", "tok", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !IsOlderAgent(resp) {
		t.Fatal("successful legacy probe was not marked")
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound || Message(resp.StatusCode, body) != hint {
		t.Fatalf("Send: %d %s", resp.StatusCode, body)
	}
}

func TestA404FromAnAgentWithProjectsIsLeftAlone(t *testing.T) {
	var probes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/v1/environments/") {
			probes++
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"code":"not_found","message":"app not found"}`))
	}))
	defer srv.Close()
	data, status, err := Do(t.Context(), NewHTTPClient(), mustParse(t, srv.URL), "/v1/projects/demo/environments/dev/", "tok", "GET", "apps/web", "", nil)
	if err != nil || status != http.StatusNotFound || Message(status, data) != "agent returned HTTP 404: app not found" {
		t.Fatalf("Do: %d %s %v", status, data, err)
	}
	// An agent that does not answer the probe, or refuses its token, is not told to upgrade either.
	older := preProjectsAgent(t)
	data, status, _ = Do(t.Context(), NewHTTPClient(), mustParse(t, older.URL), "/base/v1/projects/demo/environments/dev/", "wrong", "GET", "apps", "", nil)
	if Message(status, data) != "agent returned HTTP 404: not found" {
		t.Fatalf("a refused probe: %d %s", status, data)
	}
}

// A CLI configuration edited by hand can hold a pair the agent would refuse; Resolve refuses it too.
func TestResolveRefusesAPairOverTheLengthBound(t *testing.T) {
	t.Setenv("KEDGR_TEST_TOKEN", "secret-token")
	project, env := strings.Repeat("p", 30), strings.Repeat("e", 30)
	cfg := writeConfig(t, `{"projects":{"`+project+`":{"environments":{"`+env+`":{"url":"http://127.0.0.1:9000","token_env":"KEDGR_TEST_TOKEN"}}}}}`)
	for _, sel := range []Selector{{Environment: env}, {Project: project, Environment: env}} {
		_, err := Resolve(cfg, sel)
		if err == nil || !strings.Contains(err.Error(), "longer than 59 characters; shorten the project or environment") {
			t.Errorf("selector %+v: %v", sel, err)
		}
	}
}

func TestAgentClientExpiresIdleConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := WithTimeout(NewHTTPClient(), 0)
		transport := client.Transport.(*http.Transport)
		peers := make([]net.Conn, 0, 2)
		results := make([]chan error, 0, 2)
		transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
			c, peer := net.Pipe()
			peers = append(peers, peer)
			result := make(chan error, 1)
			results = append(results, result)
			go func() {
				req, err := http.ReadRequest(bufio.NewReader(peer))
				if err == nil {
					err = req.Body.Close()
				}
				if err == nil {
					_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}
				if err == nil {
					var b [1]byte
					_, err = peer.Read(b[:])
				}
				result <- err
				close(result)
			}()
			return c, nil
		}
		defer func() {
			client.CloseIdleConnections()
			for _, peer := range peers {
				peer.Close()
			}
			for _, result := range results {
				if result != nil {
					<-result
				}
			}
		}()
		request := func() {
			resp, err := client.Get("http://agent/")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != "ok" {
				t.Fatalf("response %q: %v", body, err)
			}
		}
		request()
		synctest.Wait()
		start := time.Now()
		before := make(chan bool, 1)
		time.AfterFunc(60*time.Second-time.Nanosecond, func() {
			select {
			case <-results[0]:
				before <- true
			default:
				before <- false
			}
		})
		if <-before {
			t.Fatal("peer closed before expiry")
		}
		select {
		case err := <-results[0]:
			if err != io.EOF {
				t.Fatalf("peer read: %v, want EOF", err)
			}
			if elapsed := time.Since(start); elapsed != 60*time.Second {
				t.Fatalf("peer closed at %s, want 1m0s", elapsed)
			}
			results[0] = nil
		case <-time.After(time.Nanosecond * 2):
			t.Fatal("peer remained open at idle expiry")
		}
		request()
		if len(peers) != 2 {
			t.Fatalf("dialed %d connections, want 2", len(peers))
		}
	})
}
