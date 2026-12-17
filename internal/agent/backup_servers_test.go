package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/backup"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// archiveCluster is a cluster whose nodes are n-SERVER, one for each server, ready and active.
type archiveCluster struct {
	engine.Cluster
	servers []string
}

func (c archiveCluster) Nodes(context.Context) ([]engine.Node, error) {
	var nodes []engine.Node
	for _, s := range c.servers {
		nodes = append(nodes, engine.Node{ID: "n-" + s, Hostname: s, State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": s}})
	}
	return nodes, nil
}

// archiveServer is one server's Docker for the archiver: a fakeArchiveEngine, and the deploy Host methods it never uses.
// It runs Compose commands with compose, as a node does, and records each as "SERVER COMMAND" in composed.
type archiveServer struct {
	*fakeArchiveEngine
	server   string
	compose  deploy.ComposeRunner
	composed *[]string
	mu       *sync.Mutex
}

func (h archiveServer) ComposeContainers(_ context.Context, project string) ([]engine.ComposeContainer, error) {
	h.fakeArchiveEngine.mu.Lock()
	defer h.fakeArchiveEngine.mu.Unlock()
	return slices.Clone(h.composeContainers[project]), nil
}

func (h archiveServer) RunCompose(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	h.mu.Lock()
	*h.composed = append(*h.composed, h.server+" "+r.Args()[0])
	h.mu.Unlock()
	if h.compose == nil {
		return nil, nil, errors.New("no Compose")
	}
	return h.compose.Run(ctx, r)
}

func (archiveServer) ResolveImage(context.Context, string, *engine.RegistryAuth) (string, error) {
	return "", nil
}
func (archiveServer) PullImage(context.Context, string, *engine.RegistryAuth) error { return nil }
func (archiveServer) InspectImage(context.Context, string) (engine.Image, error) {
	return engine.Image{}, nil
}
func (archiveServer) InspectContainerHealth(context.Context, string) (string, error) { return "", nil }

// Version reports the server's CPU architecture: the fake's archSeq or arch, or the agent's own when it sets none.
func (h archiveServer) Version(context.Context) (engine.DaemonVersion, error) {
	h.fakeArchiveEngine.mu.Lock()
	defer h.fakeArchiveEngine.mu.Unlock()
	switch {
	case h.versionErr != nil:
		return engine.DaemonVersion{}, h.versionErr
	case h.noArch:
		return engine.DaemonVersion{}, nil
	}
	if len(h.archSeq) > 0 {
		h.arch, h.archSeq = h.archSeq[0], h.archSeq[1:]
	}
	arch := h.arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	return engine.DaemonVersion{Arch: arch}, nil
}

// LoggingDriver is the server's default log driver, which the doctor's log check reads on the app's server.
func (archiveServer) LoggingDriver(context.Context) (string, error)                       { return "json-file", nil }
func (archiveServer) ImportImage(context.Context, string, string, []string, []byte) error { return nil }

// archiveServers is the Hosts of servers by name, the agent's first; a server in down cannot be reached. Each server runs
// Compose with compose and records it in composed.
type archiveServers struct {
	agent    string
	by       map[string]*fakeArchiveEngine
	mu       *sync.Mutex
	down     map[string]bool
	compose  deploy.ComposeRunner
	composed *[]string
}

func (h archiveServers) Host(_ context.Context, server string) (deploy.Host, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.down[server] {
		return nil, &engine.ServerError{Server: server, Fault: engine.ServerUnreachable}
	}
	f, ok := h.by[server]
	if !ok {
		return nil, &engine.UnknownServerError{Server: server}
	}
	return archiveServer{fakeArchiveEngine: f, server: server, compose: h.compose, composed: h.composed, mu: h.mu}, nil
}
func (h archiveServers) Servers(context.Context) ([]string, error) {
	return slices.Sorted(func(yield func(string) bool) {
		for s := range h.by {
			if !yield(s) {
				return
			}
		}
	}), nil
}
func (h archiveServers) AgentServer() string { return h.agent }
func (h archiveServers) ServerOf(_ context.Context, node string) (string, error) {
	return strings.TrimPrefix(node, "n-"), nil
}

// useServers gives ctrl a cluster of the servers in by, a the agent's, each with its fake Docker.
func useServers(ctrl *deploy.Controller, by map[string]*fakeArchiveEngine, down map[string]bool) {
	servers := slices.Sorted(func(yield func(string) bool) {
		for s := range by {
			if !yield(s) {
				return
			}
		}
	})
	ctrl.Engine = archiveCluster{servers: servers}
	ctrl.Hosts = archiveServers{agent: "a", by: by, mu: &sync.Mutex{}, down: down, compose: ctrl.Compose, composed: &[]string{}}
}

// composedOn is the Compose commands ctrl's servers ran, as "SERVER COMMAND".
func composedOn(ctrl *deploy.Controller) []string {
	h := ctrl.Hosts.(archiveServers)
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(*h.composed)
}

// placedBackupManifest is backupManifest with servers a and b, the Compose app files and api's web role placed on b.
func placedBackupManifest(endpoint string) string {
	m := strings.Replace(backupManifest(endpoint), `"project":"demo",`, `"project":"demo","servers":{"a":{"ssh":"ops@a","address":"10.0.0.5","agent":true},"b":{"ssh":"ops@b","address":"10.0.0.6"}},`, 1)
	m = strings.Replace(m, `"roles":{"web":{"volumes":["uploads:/data","cache:/cache:ro"]}}`, `"roles":{"web":{"placement":{"server":"b"},"volumes":["uploads:/data","cache:/cache:ro"]}}`, 1)
	return strings.Replace(m, `"files":{"kind":"compose","file":"files/compose.yaml"}`, `"files":{"kind":"compose","file":"files/compose.yaml","placement":{"server":"b"}}`, 1)
}

// A backup reads its volume on the server that holds it, and a restore fills its new volume there: the Compose app's
// server for a Compose volume, the role's server for an image app's volume (4d, S35-11). The agent's own server gets no
// archiver call. When that server cannot be reached, the backup of either app is refused with its text and nothing runs
// anywhere.
func TestBackupArchivesOnTheVolumesServer(t *testing.T) {
	g := newBackupRig(t)
	a, b := g.docker, newFakeArchiveEngine()
	b.volumes["demo-lab_uploads"] = "uploads-on-b"
	b.volumes["files_docs"] = "docs-on-b"
	down := map[string]bool{}
	useServers(g.ctrl, map[string]*fakeArchiveEngine{"a": a, "b": b}, down)
	placed := placedBackupManifest(g.url)
	recordAppRelease(t, g.store, "r-api-b", "api", placed)
	recordAppRelease(t, g.store, "r-files-b", "files", placed)
	// The helper image is imported on the server the helper runs on.
	var imported []*fakeArchiveEngine
	g.backups.imageOn = func(_ context.Context, h helperImageHost) (string, error) {
		imported = append(imported, h.(archiveServer).fakeArchiveEngine)
		return "kedgr-helper:aabbccddeeff", nil
	}
	keys := map[string]string{}
	for _, name := range []string{"uploads", "docs"} {
		run := g.run(name)
		if run.Status != "succeeded" {
			t.Fatalf("backup %s: %+v", name, run)
		}
		keys[name] = run.Key
	}
	// The Compose app's volume names are read with config on b (ComposeVolumeNames).
	if got := composedOn(g.ctrl); len(got) == 0 || slices.ContainsFunc(got, func(c string) bool { return c != "b config" }) {
		t.Errorf("Compose ran %q, want config on b only", got)
	}
	if got := slices.Sorted(slices.Values(b.archived)); !slices.Equal(got, []string{"demo-lab_uploads", "files_docs"}) {
		t.Errorf("b archived %q, want both volumes", got)
	}
	if len(a.archived) != 0 || len(a.containers) != 0 {
		t.Errorf("the agent's server archived %q with containers %v", a.archived, a.containers)
	}
	for _, f := range imported {
		if f != b {
			t.Error("the helper image was imported on a server other than b")
		}
	}
	var m manifest.Manifest
	if err := json.Unmarshal([]byte(placed), &m); err != nil {
		t.Fatal(err)
	}
	for name, into := range map[string]string{"uploads": "restored-uploads", "docs": "restored-docs"} {
		if err := g.backups.Runner.Restore(context.Background(), m, keys[name], into, "op-"+name); err != nil {
			t.Fatalf("restore %s: %v", name, err)
		}
		if !b.has(into) || a.has(into) {
			t.Errorf("restore %s made its volume on b %t, on the agent's server %t; want b only", name, b.has(into), a.has(into))
		}
		if fed := b.fed[into]; fed == "" {
			t.Errorf("restore %s fed nothing on b", name)
		}
	}
	if len(imported) != 4 {
		t.Errorf("the helper image was asked for %d times, want once for each of 2 backups and 2 restores", len(imported))
	}
	if _, err := g.backups.Runner.Check(context.Background(), m, keys["uploads"], "demo-lab_uploads"); err != backup.ErrVolumeExists {
		t.Errorf("check into a volume b holds: %v, want %v", err, backup.ErrVolumeExists)
	}

	down["b"] = true
	before := len(b.archived) + len(a.archived)
	w := g.call("POST", "/v1/projects/demo/environments/lab/backups/uploads/run", deployToken, "")
	if w.Code == 202 || !strings.Contains(w.Body.String(), "backup uploads: server b is unreachable") {
		t.Errorf("backup with b down: %d %s, want the server's refusal", w.Code, w.Body.String())
	}
	// A Compose app's volume names are read on its server first, and that read keeps b's refusal too (4d review F6).
	w = g.call("POST", "/v1/projects/demo/environments/lab/backups/docs/run", deployToken, "")
	if w.Code == 202 || !strings.Contains(w.Body.String(), "backup docs: server b is unreachable") {
		t.Errorf("Compose backup with b down: %d %s, want the server's refusal", w.Code, w.Body.String())
	}
	if _, err := g.backups.Runner.Check(context.Background(), m, keys["uploads"], "restored-2"); err == nil || err.Error() != "server b is unreachable" {
		t.Errorf("check with b down: %v, want the server's text", err)
	}
	if after := len(b.archived) + len(a.archived); after != before || a.has("restored-2") || b.has("restored-2") {
		t.Errorf("with b down a call ran: %d archives, was %d", after, before)
	}
}

// Start removes the leftover helper containers of a killed agent on every server, not only the agent's own (4d,
// S35-11): a killed archive on b leaves its helper on b. A server that cannot be reached gets one fixed log line and is
// skipped; the others are still swept.
func TestBackupCleanupSweepsEveryHost(t *testing.T) {
	leftover := func(id string) []engine.InventoryContainer {
		return []engine.InventoryContainer{{ID: id, State: "running", Labels: map[string]string{"kedgr.project": "demo", "kedgr.environment": "lab", "kedgr.helper": "archive"}}}
	}
	for _, tc := range []struct {
		name  string
		down  map[string]bool
		swept map[string][]string // removed containers by server
		logs  []string
	}{
		{"every server answers", nil, map[string][]string{"a": {"left-a"}, "b": {"left-b"}}, nil},
		{"b cannot be reached", map[string]bool{"b": true}, map[string][]string{"a": {"left-a"}, "b": nil},
			[]string{"backups: server b is unreachable; its leftover helper containers stay"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openIngressStoreWithOpener(t, state.OpenForTest)
			a, b := newFakeArchiveEngine(), newFakeArchiveEngine()
			a.inventory, b.inventory = leftover("left-a"), leftover("left-b")
			ctrl := &deploy.Controller{Store: s, Project: "demo", Environment: "lab", StateDir: t.TempDir()}
			useServers(ctrl, map[string]*fakeArchiveEngine{"a": a, "b": b}, tc.down)
			var mu sync.Mutex
			var logged []string
			bk := newBackups("lab", ctrl, &backup.Archiver{Engine: a, Project: "demo", Env: "lab"}, nil, nil)
			bk.log = func(s string) {
				mu.Lock()
				defer mu.Unlock()
				logged = append(logged, s)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a failure-only watchdog
			defer cancel()
			bk.cleanup(ctx)
			for server, f := range map[string]*fakeArchiveEngine{"a": a, "b": b} {
				f.mu.Lock()
				removed := slices.Clone(f.removedC)
				f.mu.Unlock()
				if !slices.Equal(removed, tc.swept[server]) {
					t.Errorf("removed on %s: %q, want %q", server, removed, tc.swept[server])
				}
			}
			mu.Lock()
			defer mu.Unlock()
			var servers []string
			for _, l := range logged {
				if strings.Contains(l, "server") || strings.Contains(l, "helper") {
					servers = append(servers, l)
				}
			}
			if !slices.Equal(servers, tc.logs) {
				t.Errorf("logged %q, want %q", servers, tc.logs)
			}
		})
	}
}

// The helper image holds the agent's own binary, so a volume server whose Docker runs on another CPU architecture is
// refused with a fixed text before any helper image, volume or container there: here an amd64 agent and an arm64 b. A
// server whose Docker answers /version without an architecture, or fails the read with an answer, is refused the same
// way with its own text: its architecture is unknown, so it is not treated as compatible. Mixed architectures are not
// supported yet (4d review F5, review r2 F11).
func TestBackupRefusesAServerOfAnotherArchitecture(t *testing.T) {
	g := newBackupRig(t)
	a, b := g.docker, newFakeArchiveEngine()
	b.volumes["demo-lab_uploads"] = "uploads-on-b"
	useServers(g.ctrl, map[string]*fakeArchiveEngine{"a": a, "b": b}, nil)
	placed := placedBackupManifest(g.url)
	recordAppRelease(t, g.store, "r-api-b", "api", placed)
	recordAppRelease(t, g.store, "r-files-b", "files", placed)
	imported := 0
	g.backups.imageOn = func(context.Context, helperImageHost) (string, error) {
		imported++
		return "kedgr-helper:aabbccddeeff", nil
	}
	g.backups.arch = "amd64"
	b.mu.Lock()
	b.arch = "amd64"
	b.mu.Unlock()
	run := g.run("uploads")
	if run.Status != "succeeded" {
		t.Fatalf("backup on an amd64 b: %+v", run)
	}
	var m manifest.Manifest
	if err := json.Unmarshal([]byte(placed), &m); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		set  func(*fakeArchiveEngine)
		want string
	}{
		{"an arm64 b", func(f *fakeArchiveEngine) { f.arch = "arm64" },
			"server b runs a different CPU architecture; backups there are not supported yet"},
		{"no architecture reported", func(f *fakeArchiveEngine) { f.noArch = true },
			"server b did not report its CPU architecture"},
		// A read that got an answer, here a proxy's 502, is not a transport fault: b answered, but not with its version.
		{"a refused version read", func(f *fakeArchiveEngine) { f.versionErr = &engine.StatusError{Code: 502} },
			"server b did not report its CPU architecture"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.mu.Lock()
			b.arch, b.noArch, b.versionErr = "amd64", false, nil
			tc.set(b)
			archived, containers, volumes := len(b.archived), b.n, b.createdVolumes
			b.mu.Unlock()
			asked := imported
			w := g.call("POST", "/v1/projects/demo/environments/lab/backups/uploads/run", deployToken, "")
			if w.Code == 202 || !strings.Contains(w.Body.String(), "backup uploads: "+tc.want) {
				t.Errorf("backup: %d %s, want %q", w.Code, w.Body.String(), tc.want)
			}
			if err := g.backups.Runner.Restore(context.Background(), m, run.Key, "restored-1", "op-"+tc.name); err == nil || err.Error() != tc.want {
				t.Errorf("restore: %v, want %q", err, tc.want)
			}
			if !deploy.PublicMessage(tc.want) {
				t.Errorf("%q is not a public refusal, so a restore operation would hide it", tc.want)
			}
			restored := b.has("restored-1")
			b.mu.Lock()
			defer b.mu.Unlock()
			if imported != asked || len(b.archived) != archived || b.n != containers || b.createdVolumes != volumes || restored {
				t.Errorf("a refused server got %d helper images, %d archives, %d containers, %d volumes, restored volume %t",
					imported-asked, len(b.archived)-archived, b.n-containers, b.createdVolumes-volumes, restored)
			}
		})
	}
}

// A restore keeps b's refusal from the architecture check as its public reason, both when the request arrives and when
// the operation runs (review r2 F10): a /version read of b that got no answer refuses the request with "server b is
// unreachable", and a mismatch first seen when the operation runs fails it with the mismatch text, not "restore failed".
func TestRestoreKeepsTheServersArchitectureRefusal(t *testing.T) {
	g := newBackupRig(t)
	a, b := g.docker, newFakeArchiveEngine()
	b.volumes["demo-lab_uploads"] = "uploads-on-b"
	useServers(g.ctrl, map[string]*fakeArchiveEngine{"a": a, "b": b}, nil)
	placed := placedBackupManifest(g.url)
	recordAppRelease(t, g.store, "r-api-b", "api", placed)
	recordAppRelease(t, g.store, "r-files-b", "files", placed)
	g.backups.imageOn = func(context.Context, helperImageHost) (string, error) { return "kedgr-helper:aabbccddeeff", nil }
	g.backups.arch = "amd64"
	b.mu.Lock()
	b.arch = "amd64"
	b.mu.Unlock()
	run := g.run("uploads")
	if run.Status != "succeeded" {
		t.Fatalf("backup on an amd64 b: %+v", run)
	}
	const path = "/v1/projects/demo/environments/lab/restore"
	body := fmt.Sprintf(`{"key":%q,"into":"restored-1"}`, run.Key)
	message := func(raw []byte) string {
		var e struct{ Message string }
		if json.Unmarshal(raw, &e) != nil {
			return ""
		}
		return e.Message
	}

	b.mu.Lock()
	b.versionErr = fmt.Errorf("read /version: %w", engine.ErrTransport)
	b.mu.Unlock()
	const unreachable = "server b is unreachable"
	if w := g.call("POST", path, adminToken, body); w.Code != 400 || message(w.Body.Bytes()) != unreachable {
		if w.Code == 202 {
			var adm struct {
				ID string `json:"operation_id"`
			}
			if json.Unmarshal(w.Body.Bytes(), &adm) == nil && adm.ID != "" {
				g.waitOperation(adm.ID)
			}
		}
		t.Errorf("restore admission with b's /version unanswered: %d %s, want 400 %q", w.Code, w.Body.String(), unreachable)
	}

	// b reports amd64 when the request is admitted and arm64 when the operation checks again.
	b.mu.Lock()
	b.versionErr, b.archSeq = nil, []string{"amd64", "arm64"}
	b.mu.Unlock()
	w := g.call("POST", path, adminToken, body)
	var accepted struct {
		ID string `json:"operation_id"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &accepted) != nil {
		t.Fatalf("restore admitted on an amd64 b: %d %s", w.Code, w.Body.String())
	}
	const mismatch = "server b runs a different CPU architecture; backups there are not supported yet"
	if op := g.waitOperation(accepted.ID); op.State != "failed" || safeOperationError(op) != mismatch {
		t.Errorf("restore run on an arm64 b: %+v (%q), want %q", op, safeOperationError(op), mismatch)
	}
	if b.has("restored-1") {
		t.Error("the restore left a volume on b")
	}
}
