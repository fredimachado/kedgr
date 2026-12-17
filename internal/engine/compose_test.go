package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const composeStderrEnd = "final stderr error\xff\n"

// exitHelper ends the fake Compose process without Go's exit hooks. Under
// go test -cover, os.Exit would print a GOCOVERDIR warning on stderr after
// the output these tests compare byte for byte; Compose strips GOCOVERDIR
// from the child's environment on purpose.
func exitHelper(code int) {
	syscall.Exit(code)
}

// TestComposeHelperProcess is the fake Compose CLI the runner tests execute. It runs only when the sentinel argument is
// present, and reports the arguments and environment it received as JSON.
func TestComposeHelperProcess(t *testing.T) {
	at := -1
	for i, a := range os.Args {
		if a == "helper-sentinel" {
			at = i
			break
		}
	}
	if at < 0 {
		return
	}
	rest := os.Args[at+1:]
	switch {
	case len(rest) > 0 && rest[len(rest)-1] == "version":
		os.Stdout.WriteString("Docker Compose version v9.9.9\nsecond line\n")
	case contains(rest, "fail"):
		os.Stderr.WriteString("password=SECRET-VALUE")
		exitHelper(3)
	case contains(rest, "fail-with-stderr"):
		size, err := strconv.Atoi(rest[len(rest)-1])
		if err != nil || size < len(composeStderrEnd) {
			exitHelper(2)
		}
		os.Stdout.WriteString("stdout marker\n")
		os.Stderr.WriteString(strings.Repeat("ab", size/2)[:size-len(composeStderrEnd)])
		os.Stderr.WriteString(composeStderrEnd)
		exitHelper(3)
	case contains(rest, "flood"):
		os.Stdout.Write([]byte(strings.Repeat("a", 2<<20)))
	default:
		json.NewEncoder(os.Stdout).Encode(struct {
			Args []string `json:"args"`
			Env  []string `json:"env"`
		}{rest, os.Environ()})
	}
	exitHelper(0)
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// helperCompose runs this test binary as the Compose CLI.
func helperCompose() Compose {
	return Compose{Command: []string{os.Args[0], "-test.run=^TestComposeHelperProcess$", "--", "helper-sentinel"}, Host: "unix:///run/docker.sock"}
}

func TestComposeRunArgumentsAndMinimalEnvironment(t *testing.T) {
	t.Setenv("KEDGR_TEST_LEAK", "must-not-pass")
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth")
	out, _, err := helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: dir, Command: rawCommand{"config", "--format", "json"}, DockerConfig: auth})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Args []string `json:"args"`
		Env  []string `json:"env"`
	}
	if err = json.Unmarshal(out, &got); err != nil {
		t.Fatalf("helper output %q: %v", out, err)
	}
	want := []string{"-p", "shop-db", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "--env-file", filepath.Join(dir, ".env"), "config", "--format", "json"}
	if strings.Join(got.Args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("args %q", got.Args)
	}
	for _, entry := range []string{"HOME=" + dir, "DOCKER_HOST=unix:///run/docker.sock", "COMPOSE_STATUS_STDOUT=1", "DOCKER_CONFIG=" + auth} {
		if !contains(got.Env, entry) {
			t.Fatalf("environment lacks %s: %q", entry, got.Env)
		}
	}
	for _, entry := range got.Env {
		if strings.HasPrefix(entry, "KEDGR_TEST_LEAK=") {
			t.Fatal("parent environment leaked into the Compose command")
		}
	}
}

func TestComposeRunOmitsDockerConfigWhenNotGiven(t *testing.T) {
	out, _, err := helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: t.TempDir(), Command: rawCommand{"restart"}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Env []string `json:"env"`
	}
	if json.Unmarshal(out, &got) != nil {
		t.Fatalf("helper output %q", out)
	}
	for _, entry := range got.Env {
		if strings.HasPrefix(entry, "DOCKER_CONFIG=") {
			t.Fatalf("DOCKER_CONFIG set without auths: %s", entry)
		}
	}
}

func TestComposeRunErrorNeverCarriesOutput(t *testing.T) {
	_, stderr, err := helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: t.TempDir(), Command: rawCommand{"fail"}})
	if err == nil || err.Error() != "compose exited with status 3" {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), "SECRET-VALUE") {
		t.Fatal("error carries command output")
	}
	if !strings.Contains(string(stderr), "SECRET-VALUE") {
		t.Fatal("stderr not captured for the caller")
	}
}

func TestComposeRunKeepsFinalStderrOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		keep int
	}{
		{"at_limit", MaxComposeOutput, MaxComposeOutput},
		{"one_over", MaxComposeOutput + 1, MaxComposeOutput + 1},
		{"more_than_two_windows", 2*MaxComposeOutput + 6, MaxComposeOutput + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, stderr, err := helperCompose().Run(context.Background(), ComposeRun{
				Project: "shop-db", Dir: t.TempDir(), Command: rawCommand{"fail-with-stderr", strconv.Itoa(tc.size)},
			})
			if err == nil || err.Error() != "compose exited with status 3" {
				t.Fatalf("error %v", err)
			}
			if string(out) != "stdout marker\n" {
				t.Fatalf("stdout %q", out)
			}
			if len(stderr) != tc.keep {
				t.Errorf("stderr kept %d bytes, want %d", len(stderr), tc.keep)
			}
			raw := strings.Repeat("ab", tc.size/2)[:tc.size-len(composeStderrEnd)] + composeStderrEnd
			if !bytes.Equal(stderr, []byte(raw[tc.size-tc.keep:])) {
				t.Error("stderr does not match the raw suffix ending in the final error")
			}
		})
	}
}

func TestBoundedBufferConsumesWriteAcrossLimit(t *testing.T) {
	b := boundedBuffer{max: 2}
	b.Write([]byte("a"))
	n, err := b.Write([]byte("bcd"))
	if n != 3 || err != nil || b.buf.String() != "ab" {
		t.Fatalf("write returned %d, %v and kept %q, want 3, nil and ab", n, err, b.buf.String())
	}
}

func TestComposeRunCapsEachStream(t *testing.T) {
	out, _, err := helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: t.TempDir(), Command: rawCommand{"flood"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != MaxComposeOutput {
		t.Fatalf("stdout kept %d bytes, want %d", len(out), MaxComposeOutput)
	}
}

func TestComposeRunPassesExtraFilesAfterTheComposeFile(t *testing.T) {
	dir := t.TempDir()
	extra := filepath.Join(t.TempDir(), "refs.yaml")
	out, _, err := helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: dir, Files: []string{extra}, Command: rawCommand{"config", "--hash", "web"}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Args []string `json:"args"`
	}
	if err = json.Unmarshal(out, &got); err != nil {
		t.Fatalf("helper output %q: %v", out, err)
	}
	want := []string{"-p", "shop-db", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "-f", extra, "--env-file", filepath.Join(dir, ".env"), "config", "--hash", "web"}
	if strings.Join(got.Args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("args %q", got.Args)
	}
	// A command without files cannot take extra ones.
	if _, _, err = helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: dir, NoFiles: true, Files: []string{extra}, Command: rawCommand{"down"}}); err == nil {
		t.Fatal("extra files accepted with NoFiles")
	}
}

func TestComposeContainersReportTheCanonicalName(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		return response(200, `[{"Id":"abc123","Names":["/shop-db-web-1/db","/shop-db-db-1"],"Labels":{"com.docker.compose.service":"db"}},`+
			`{"Id":"def456","Names":["/a/b"],"Labels":{"com.docker.compose.service":"db"}},`+
			`{"Id":"0123456789abcdef","Labels":{"com.docker.compose.service":"db"}}]`), nil
	})
	got, err := e.ComposeContainers(context.Background(), "shop-db")
	if err != nil || len(got) != 3 {
		t.Fatalf("containers %+v: %v", got, err)
	}
	// Compose's getCanonicalContainerName: the name with one leading slash, else the first name, else the short ID.
	if got[0].Name != "shop-db-db-1" || got[1].Name != "a/b" || got[2].Name != "0123456789ab" {
		t.Fatalf("names %q %q %q", got[0].Name, got[1].Name, got[2].Name)
	}
}

func TestComposeRunRejectsInvalidCommands(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		c    Compose
		r    ComposeRun
	}{
		{"no command", Compose{Host: "unix:///x"}, ComposeRun{Project: "shop-db", Dir: dir, Command: rawCommand{"up"}}},
		{"no host", Compose{Command: []string{"docker", "compose"}}, ComposeRun{Project: "shop-db", Dir: dir, Command: rawCommand{"up"}}},
		{"bad project", Compose{Command: []string{"docker", "compose"}, Host: "unix:///x"}, ComposeRun{Project: "Shop DB", Dir: dir, Command: rawCommand{"up"}}},
		{"no directory", Compose{Command: []string{"docker", "compose"}, Host: "unix:///x"}, ComposeRun{Project: "shop-db", Command: rawCommand{"up"}}},
		{"no arguments", Compose{Command: []string{"docker", "compose"}, Host: "unix:///x"}, ComposeRun{Project: "shop-db", Dir: dir}},
	} {
		if _, _, err := tc.c.Run(context.Background(), tc.r); err == nil {
			t.Errorf("%s accepted", tc.name)
		}
	}
}

func TestComposeVersionIsFirstLine(t *testing.T) {
	got, err := helperCompose().Version(context.Background(), t.TempDir())
	if err != nil || got != "Docker Compose version v9.9.9" {
		t.Fatalf("version %q: %v", got, err)
	}
	if _, err = (Compose{Command: []string{"/nonexistent/compose"}, Host: "unix:///x"}).Version(context.Background(), t.TempDir()); err == nil {
		t.Fatal("missing command reported as available")
	}
}

func TestComposeContainersQueryTheProjectLabel(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1.44/containers/json" || r.URL.Query().Get("all") != "1" || !strings.Contains(r.URL.Query().Get("filters"), "com.docker.compose.project=shop-db") {
			t.Errorf("request %s %s", r.URL.Path, r.URL.RawQuery)
		}
		return response(200, `[{"Id":"abc123","ImageID":"sha256:0123","Labels":{"com.docker.compose.service":"db","com.docker.compose.config-hash":"hash-1","com.docker.compose.oneoff":"False"}},{"Id":"def456","Labels":{"com.docker.compose.service":"db","com.docker.compose.oneoff":"True"}}]`), nil
	})
	got, err := e.ComposeContainers(context.Background(), "shop-db")
	if err != nil || len(got) != 2 {
		t.Fatalf("containers %+v: %v", got, err)
	}
	if got[0].ImageID != "sha256:0123" || got[1].ImageID != "" {
		t.Fatalf("image ids %q %q", got[0].ImageID, got[1].ImageID)
	}
	if got[0].ID != "abc123" || got[0].Service != "db" || got[0].ConfigHash != "hash-1" || got[0].OneOff {
		t.Fatalf("first container %+v", got[0])
	}
	if !got[1].OneOff {
		t.Fatalf("one-off container not marked: %+v", got[1])
	}
	if _, err = e.ComposeContainers(context.Background(), "Shop DB"); err == nil {
		t.Fatal("invalid project accepted")
	}
}

func TestVolumeExistsTreatsNotFoundAsAbsent(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1.44/volumes/shop-db_data" {
			return response(200, `{"Name":"shop-db_data"}`), nil
		}
		if r.URL.Path == "/v1.44/volumes/shop-db_new" {
			return response(404, `{"message":"no such volume"}`), nil
		}
		return response(500, `{}`), nil
	})
	if ok, err := e.VolumeExists(context.Background(), "shop-db_data"); err != nil || !ok {
		t.Fatalf("existing volume: %v %v", ok, err)
	}
	if ok, err := e.VolumeExists(context.Background(), "shop-db_new"); err != nil || ok {
		t.Fatalf("missing volume: %v %v", ok, err)
	}
	if _, err := e.VolumeExists(context.Background(), "shop-db_broken"); err == nil {
		t.Fatal("server error reported as absent")
	}
}

func TestInspectVolumeReadsDriverOptionsAndLabels(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1.44/volumes/shop-db_data":
			return response(200, `{"Name":"shop-db_data","Driver":"local","CreatedAt":"2026-12-01T10:00:00Z","Options":{"type":"tmpfs"},"Labels":{"backup.retention":"weekly","com.docker.compose.project":"shop-db"}}`), nil
		case "/v1.44/volumes/shop-db_new":
			return response(404, `{"message":"no such volume"}`), nil
		}
		return response(500, `{}`), nil
	})
	got, err := e.InspectVolume(context.Background(), "shop-db_data")
	if err != nil || got.Driver != "local" || got.Options["type"] != "tmpfs" || len(got.Options) != 1 ||
		got.Labels["backup.retention"] != "weekly" || got.Labels["com.docker.compose.project"] != "shop-db" || len(got.Labels) != 2 ||
		got.CreatedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("volume %+v: %v", got, err)
	}
	var status *StatusError
	if _, err = e.InspectVolume(context.Background(), "shop-db_new"); !errors.As(err, &status) || status.Code != 404 {
		t.Fatalf("missing volume: %v", err)
	}
}

func TestInspectVolumeRefusesIncompleteResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"empty object", `{}`, true},
		{"null body", `null`, true},
		{"wrong volume name", `{"Name":"other","Driver":"local","Options":null}`, true},
		{"missing driver", `{"Name":"shop-db_data","Options":null}`, true},
		{"empty driver", `{"Name":"shop-db_data","Driver":"","Options":null}`, true},
		{"missing options", `{"Name":"shop-db_data","Driver":"local"}`, true},
		{"malformed options", `{"Name":"shop-db_data","Driver":"local","Options":"bad"}`, true},
		{"null device option", `{"Name":"shop-db_data","Driver":"local","Options":{"o":"bind","device":null}}`, true},
		{"number option value", `{"Name":"shop-db_data","Driver":"local","Options":{"o":"bind","device":123}}`, true},
		{"malformed labels", `{"Name":"shop-db_data","Driver":"local","Options":null,"Labels":"bad"}`, true},
		{"null label value", `{"Name":"shop-db_data","Driver":"local","Options":null,"Labels":{"com.docker.compose.project":null}}`, true},
		{"valid plain volume with null options", `{"Name":"shop-db_data","Driver":"local","Options":null,"Labels":null}`, false},
		{"valid empty options object", `{"Name":"shop-db_data","Driver":"local","Options":{},"Labels":{}}`, false},
		{"valid bind volume", `{"Name":"shop-db_data","Driver":"local","Options":{"o":"bind","device":"/srv/data"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) {
				return response(200, tc.body), nil
			})
			got, err := e.InspectVolume(context.Background(), "shop-db_data")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got (%+v, nil), want error", got)
				}
				return
			}
			if err != nil || got.Driver != "local" {
				t.Fatalf("got (%+v, %v), want local volume", got, err)
			}
		})
	}
}

func TestComposeContainersReportStateAndNumber(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		return response(200, `[{"Id":"abc123","State":"running","Labels":{"com.docker.compose.service":"db","com.docker.compose.container-number":"2"}},{"Id":"def456","State":"exited","Labels":{"com.docker.compose.service":"db"}}]`), nil
	})
	got, err := e.ComposeContainers(context.Background(), "shop-db")
	if err != nil || len(got) != 2 {
		t.Fatalf("containers %+v: %v", got, err)
	}
	if got[0].State != "running" || got[0].Number != 2 || got[1].State != "exited" || got[1].Number != 0 {
		t.Fatalf("state and number: %+v", got)
	}
}

func TestNodeIDIsThisNodesSwarmID(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1.44/info" {
			t.Errorf("request %s", r.URL.Path)
		}
		return response(200, `{"Swarm":{"NodeID":"node-1","LocalNodeState":"active"}}`), nil
	})
	if id, err := e.NodeID(context.Background()); err != nil || id != "node-1" {
		t.Fatalf("node id %q: %v", id, err)
	}
	inactive := fakeEngine(func(r *http.Request) (*http.Response, error) {
		return response(200, `{"Swarm":{"NodeID":"","LocalNodeState":"inactive"}}`), nil
	})
	if _, err := inactive.NodeID(context.Background()); err == nil {
		t.Fatal("node id of a node outside a swarm")
	}
}

func TestComposeRunWithoutFilesNamesOnlyTheProject(t *testing.T) {
	dir := t.TempDir()
	out, _, err := helperCompose().Run(context.Background(), ComposeRun{Project: "shop-db", Dir: dir, NoFiles: true, Command: ComposeDown{}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Args []string `json:"args"`
		Env  []string `json:"env"`
	}
	if err = json.Unmarshal(out, &got); err != nil {
		t.Fatalf("helper output %q: %v", out, err)
	}
	want := []string{"-p", "shop-db", "down", "--remove-orphans"}
	if strings.Join(got.Args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("a project without files must not be told to read any: %q", got.Args)
	}
	if !contains(got.Env, "HOME="+dir) {
		t.Fatalf("environment lacks the private home: %q", got.Env)
	}
}

func TestProjectVolumesQueryTheProjectLabel(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1.44/volumes" || !strings.Contains(r.URL.Query().Get("filters"), "com.docker.compose.project=shop-db") {
			t.Errorf("request %s %s", r.URL.Path, r.URL.RawQuery)
		}
		return response(200, `{"Volumes":[{"Name":"shop-db_data","Labels":{"com.docker.compose.project":"shop-db"}},{"Name":"shop-db_cache","Labels":{"com.docker.compose.project":"shop-db"}}],"Warnings":null}`), nil
	})
	got, err := e.ProjectVolumes(context.Background(), "shop-db")
	if err != nil || len(got) != 2 || got[0] != "shop-db_cache" || got[1] != "shop-db_data" {
		t.Fatalf("volumes %v: %v", got, err)
	}
	if _, err = e.ProjectVolumes(context.Background(), "Shop DB"); err == nil {
		t.Fatal("invalid project accepted")
	}
}

func TestVolumeLabelsReadsTheLabelsOfAnExistingVolume(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1.44/volumes/restored-1":
			return response(200, `{"Name":"restored-1","Labels":{"kedgr.restore-operation":"op1"}}`), nil
		case "/v1.44/volumes/plain":
			return response(200, `{"Name":"plain","Labels":null}`), nil
		case "/v1.44/volumes/gone":
			return response(404, `{"message":"no such volume"}`), nil
		}
		return response(500, `{}`), nil
	})
	labels, ok, err := e.VolumeLabels(context.Background(), "restored-1")
	if err != nil || !ok || labels["kedgr.restore-operation"] != "op1" {
		t.Fatalf("labelled volume: %v %v %v", labels, ok, err)
	}
	if labels, ok, err = e.VolumeLabels(context.Background(), "plain"); err != nil || !ok || len(labels) != 0 {
		t.Fatalf("volume without labels: %v %v %v", labels, ok, err)
	}
	if _, ok, err = e.VolumeLabels(context.Background(), "gone"); err != nil || ok {
		t.Fatalf("missing volume: %v %v", ok, err)
	}
	if _, _, err = e.VolumeLabels(context.Background(), "broken"); err == nil {
		t.Fatal("server error reported as absent")
	}
}

func TestProjectVolumesRefusesPartialInventoryWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"warning with no volumes", `{"Volumes":[],"Warnings":["driver private detail"]}`, true},
		{"warning with volumes", `{"Volumes":[{"Name":"present"}],"Warnings":["driver private detail"]}`, true},
		{"empty warning string", `{"Volumes":[],"Warnings":[""]}`, true},
		{"empty warnings", `{"Volumes":[{"Name":"present","Labels":{"com.docker.compose.project":"shop-db"}}],"Warnings":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) { return response(200, tc.body), nil })
			got, err := e.ProjectVolumes(context.Background(), "shop-db")
			if tc.wantErr {
				if err == nil || err.Error() != "volume inventory unavailable" || got != nil {
					t.Fatalf("partial inventory accepted: %v %v", got, err)
				}
			} else if err != nil || len(got) != 1 || got[0] != "present" {
				t.Fatalf("complete inventory: %v %v", got, err)
			}
		})
	}
}

func TestProjectVolumesRequiresVolumesMember(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"empty object", `{}`, true},
		{"warnings only", `{"Warnings":[]}`, true},
		{"wrong case key", `{"volumes":[]}`, true},
		{"empty array", `{"Volumes":[]}`, false},
		{"null volumes", `{"Volumes":null,"Warnings":null}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) { return response(200, tc.body), nil })
			got, err := e.ProjectVolumes(context.Background(), "shop-db")
			if tc.wantErr {
				if err == nil || err.Error() != "volume inventory unavailable" || got != nil {
					t.Fatalf("%s: got (%v, %v), want volume inventory unavailable", tc.name, got, err)
				}
			} else if err != nil || len(got) != 0 {
				t.Fatalf("%s: got (%v, %v), want empty slice and nil error", tc.name, got, err)
			}
		})
	}
}

func TestProjectVolumesRefusesIncompleteVolumeEntries(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"empty entry object", `{"Volumes":[{}]}`},
		{"null entry", `{"Volumes":[null]}`},
		{"empty name", `{"Volumes":[{"Name":"","Labels":{"com.docker.compose.project":"shop-db"}}]}`},
		{"invalid name", `{"Volumes":[{"Name":"../bad","Labels":{"com.docker.compose.project":"shop-db"}}]}`},
		{"missing labels", `{"Volumes":[{"Name":"shop-db_data"}]}`},
		{"wrong project label", `{"Volumes":[{"Name":"shop-db_data","Labels":{"com.docker.compose.project":"other"}}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) { return response(200, tc.body), nil })
			got, err := e.ProjectVolumes(context.Background(), "shop-db")
			if err == nil || err.Error() != "volume inventory unavailable" || got != nil {
				t.Fatalf("%s: got (%v, %v), want volume inventory unavailable", tc.name, got, err)
			}
		})
	}
}

func TestComposeContainersReportLabelsMountsAndNetworks(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		return response(200, `[{"Id":"abc123","State":"running","Labels":{"com.docker.compose.service":"db","com.docker.compose.image":"sha256:img","com.docker.compose.image-volume-digest":"/seed=sha256:seed"},`+
			`"Mounts":[{"Type":"volume","Name":"shop-db_z"},{"Type":"bind","Source":"/srv/conf","Name":""},{"Type":"volume","Name":"shop-db_a"}],`+
			`"NetworkSettings":{"Networks":{"shop-test":{"NetworkID":"net-2"},"shop-db_default":{"NetworkID":"net-1"}}}}]`), nil
	})
	got, err := e.ComposeContainers(context.Background(), "shop-db")
	if err != nil || len(got) != 1 {
		t.Fatalf("containers %+v: %v", got, err)
	}
	c := got[0]
	if c.ImageLabel != "sha256:img" || c.ImageVolumeLabel != "/seed=sha256:seed" {
		t.Fatalf("image labels %q %q", c.ImageLabel, c.ImageVolumeLabel)
	}
	if strings.Join(c.Volumes, ",") != "shop-db_a,shop-db_z" {
		t.Fatalf("named volumes %q, want the volume mounts only, sorted", c.Volumes)
	}
	if strings.Join(c.Networks, ",") != "net-1,net-2" {
		t.Fatalf("networks %q, want the network IDs, sorted", c.Networks)
	}
}

func TestInspectImageContentAsksForManifestsFromAPI148(t *testing.T) {
	const withManifests = `{"Id":"sha256:index","Os":"linux","Architecture":"amd64","Manifests":[` +
		`{"ID":"sha256:att","Kind":"attestation","Available":true},` +
		`{"ID":"sha256:arm","Kind":"image","Available":false,"ImageData":{"Platform":{"os":"linux","architecture":"arm64","variant":"v8"}}}]}`
	const classic = `{"Id":"sha256:plain","Os":"linux","Architecture":"arm64","Variant":"v8"}`
	for _, tc := range []struct {
		name, api, body, wantPath, wantQuery string
		check                                func(t *testing.T, got ImageContent)
	}{
		{"containerd store", "1.48", withManifests, "/v1.48/images/registry.local:5000/web:1/json", "manifests=1", func(t *testing.T, got ImageContent) {
			if got.ID != "sha256:index" || got.OS != "linux" || got.Architecture != "amd64" || len(got.Manifests) != 2 {
				t.Fatalf("content %+v", got)
			}
			att, arm := got.Manifests[0], got.Manifests[1]
			if att.ID != "sha256:att" || att.Kind != "attestation" || !att.Available || att.Platform != nil {
				t.Fatalf("attestation %+v", att)
			}
			if arm.ID != "sha256:arm" || arm.Kind != "image" || arm.Available || arm.Platform == nil || *arm.Platform != (Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}) {
				t.Fatalf("image manifest %+v", arm)
			}
		}},
		{"classic store on 1.48", "1.48", classic, "/v1.48/images/registry.local:5000/web:1/json", "manifests=1", func(t *testing.T, got ImageContent) {
			if got.ID != "sha256:plain" || got.OS != "linux" || got.Architecture != "arm64" || got.Variant != "v8" || got.Manifests != nil {
				t.Fatalf("content %+v", got)
			}
		}},
		{"before 1.48", "1.47", withManifests, "/v1.44/images/registry.local:5000/web:1/json", "", func(t *testing.T, got ImageContent) {
			if got.ID != "sha256:index" || got.Manifests != nil {
				t.Fatalf("content %+v: no manifests are read below 1.48", got)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/version" {
					return response(200, `{"ApiVersion":"`+tc.api+`","MinAPIVersion":"1.24"}`), nil
				}
				asked = append(asked, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
				return response(200, tc.body), nil
			})
			got, err := e.InspectImageContent(context.Background(), "registry.local:5000/web:1")
			if err != nil {
				t.Fatal(err)
			}
			if want := "GET " + tc.wantPath + "?" + tc.wantQuery; len(asked) != 1 || asked[0] != want {
				t.Fatalf("requests %q, want %q", asked, want)
			}
			tc.check(t, got)
		})
	}
	missing := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/version" {
			return response(200, `{"ApiVersion":"1.48"}`), nil
		}
		return response(404, `{"message":"no such image"}`), nil
	})
	var status *StatusError
	if _, err := missing.InspectImageContent(context.Background(), "gone:1"); !errors.As(err, &status) || status.Code != 404 {
		t.Fatalf("missing image: %v, want the 404", err)
	}
}

// The image a Compose container was created with is read from each container's inspect, Config.Image, never from the
// container list, whose Image can be an image ID or a shortened name (amendments A6-3, A7-n). A container that is gone by
// the time it is inspected counts as having no container.
func TestComposeContainerImagesReadConfigImage(t *testing.T) {
	const pin = "registry.example/shop/notes@sha256:" + "20f8000000000000000000000000000000000000000000000000000000a411"
	var paths []string
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/v1.44/containers/abc123/json":
			return response(200, `{"Id":"abc123","Image":"sha256:0123","Config":{"Image":"`+pin+`"}}`), nil
		case "/v1.44/containers/def456/json":
			return response(404, `{"message":"No such container"}`), nil
		}
		return response(500, `{}`), nil
	})
	in := []ComposeContainer{{ID: "abc123", Service: "notes"}, {ID: "def456", Service: "keep"}}
	got, err := e.ComposeContainerImages(context.Background(), in)
	if err != nil || len(got) != 1 || got[0].ID != "abc123" || got[0].Service != "notes" || got[0].Image != pin {
		t.Fatalf("containers %+v: %v, want only abc123 with its pin", got, err)
	}
	if in[0].Image != "" {
		t.Fatal("the caller's list was changed")
	}
	if want := []string{"/v1.44/containers/abc123/json", "/v1.44/containers/def456/json"}; !slices.Equal(paths, want) {
		t.Fatalf("requests %v, want one inspect per container", paths)
	}
	failing := fakeEngine(func(*http.Request) (*http.Response, error) { return response(500, `{}`), nil })
	if _, err = failing.ComposeContainerImages(context.Background(), in); err == nil {
		t.Fatal("a failed inspect counted as a container that is gone")
	}
}
