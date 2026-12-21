package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

type toggleBackupServers struct {
	archiveServers
	mu        sync.Mutex
	downAfter int // fail Host("b") once calls > downAfter when downAfter >= 0
	calls     int
}

func (h *toggleBackupServers) Host(ctx context.Context, server string) (deploy.Host, error) {
	if server == "b" {
		h.mu.Lock()
		h.calls++
		fail := h.downAfter >= 0 && h.calls > h.downAfter
		h.mu.Unlock()
		if fail {
			return nil, &engine.ServerError{Server: server, Fault: engine.ServerUnreachable}
		}
	}
	return h.archiveServers.Host(ctx, server)
}

func TestRestoreUnreachableRegisteredServerViaBackupHost(t *testing.T) {
	g := newBackupRig(t)
	a, b := g.docker, newFakeArchiveEngine()
	b.volumes["demo-lab_uploads"] = "uploads-on-b"
	hosts := &toggleBackupServers{
		archiveServers: archiveServers{
			agent:    "a",
			by:       map[string]*fakeArchiveEngine{"a": a, "b": b},
			mu:       &sync.Mutex{},
			down:     map[string]bool{},
			compose:  g.ctrl.Compose,
			composed: &[]string{},
		},
		downAfter: -1,
	}
	g.ctrl.Engine = archiveCluster{servers: []string{"a", "b"}}
	g.ctrl.Hosts = hosts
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
		t.Fatalf("seed backup on b: %+v", run)
	}

	const restorePath = "/v1/projects/demo/environments/lab/restore"
	body := fmt.Sprintf(`{"key":%q,"into":"restored-1"}`, run.Key)
	const want = "server b is unreachable"
	readMsg := func(raw []byte) string {
		var e struct{ Message string }
		_ = json.Unmarshal(raw, &e)
		return e.Message
	}

	// Admission: server b is unreachable through the real BackupHost lookup.
	t.Run("admission", func(t *testing.T) {
		hosts.mu.Lock()
		hosts.calls, hosts.downAfter = 0, 0
		hosts.mu.Unlock()
		w := g.call("POST", restorePath, adminToken, body)
		if w.Code != http.StatusBadRequest || readMsg(w.Body.Bytes()) != want {
			if w.Code == http.StatusAccepted {
				var adm struct {
					ID string `json:"operation_id"`
				}
				if json.Unmarshal(w.Body.Bytes(), &adm) == nil && adm.ID != "" {
					g.waitOperation(adm.ID)
				}
			}
			t.Fatalf("restore admission via BackupHost = %d %s, want 400 %q", w.Code, w.Body.String(), want)
		}
	})

	// Execution: server b answers during admission, then becomes unreachable on execution's BackupHost lookup.
	t.Run("execution", func(t *testing.T) {
		hosts.mu.Lock()
		hosts.calls, hosts.downAfter = 0, 1
		hosts.mu.Unlock()
		w := g.call("POST", restorePath, adminToken, body)
		var accepted struct {
			ID string `json:"operation_id"`
		}
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &accepted) != nil {
			t.Fatalf("restore admit = %d %s, want 202", w.Code, w.Body.String())
		}
		op := g.waitOperation(accepted.ID)
		if op.State != "failed" || op.Err != want || safeOperationError(op) != want {
			t.Fatalf("restore execution via BackupHost = state:%q err:%q safe:%q, want failed %q", op.State, op.Err, safeOperationError(op), want)
		}
		if op.Public.Category().Code() != reason.ServerUnreachable {
			t.Fatalf("restore execution Public category = %s, want %s", op.Public.Category().Code(), reason.ServerUnreachable)
		}
	})
}

type failingComposeRunner struct {
	err error
}

func (f failingComposeRunner) Run(context.Context, engine.ComposeRun) ([]byte, []byte, error) {
	return nil, nil, f.err
}

func TestManualBackupPreservesComposeLookupRefusals(t *testing.T) {
	readMsg := func(raw []byte) string {
		var e struct{ Message string }
		_ = json.Unmarshal(raw, &e)
		return e.Message
	}

	composeManifest := func(endpoint string) string {
		raw, err := json.Marshal(manifest.Manifest{
			Project: "demo",
			Network: "demo-net",
			Destinations: map[string]manifest.Destination{
				"s3": {Type: "s3", Bucket: "bkt", Endpoint: endpoint, AccessKeySecret: "S3_KEY", SecretKeySecret: "S3_SEC"},
			},
			Apps: map[string]manifest.App{
				"db": {Kind: "compose", File: "compose.yaml"},
			},
			Backups: map[string]manifest.Backup{
				"db": {App: "db", Volume: "pgdata", Destination: "s3"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	t.Run("compose_configuration_invalid", func(t *testing.T) {
		g := newBackupRig(t)
		g.ctrl.StateDir = t.TempDir()
		g.ctrl.Compose = failingComposeRunner{err: errors.New("bad yaml")}
		m := composeManifest(g.url)
		recordAppRelease(t, g.store, "r-db-cfg", "db", m)

		w := g.call("POST", "/v1/projects/demo/environments/lab/backups/db/run", deployToken, "")
		const want = "backup db: compose configuration invalid"
		if w.Code != http.StatusBadRequest || readMsg(w.Body.Bytes()) != want {
			t.Fatalf("manual backup (compose config invalid) = %d %s, want 400 %q", w.Code, w.Body.String(), want)
		}
	})

	t.Run("compose_unavailable", func(t *testing.T) {
		g := newBackupRig(t)
		g.ctrl.StateDir = ""
		m := composeManifest(g.url)
		recordAppRelease(t, g.store, "r-db-unavail", "db", m)

		w := g.call("POST", "/v1/projects/demo/environments/lab/backups/db/run", deployToken, "")
		const want = "backup db: Compose unavailable"
		if w.Code != http.StatusBadRequest || readMsg(w.Body.Bytes()) != want {
			t.Fatalf("manual backup (compose unavailable) = %d %s, want 400 %q", w.Code, w.Body.String(), want)
		}
	})
}

type failingServiceInventoryEngine struct {
	engine.Cluster
	err error
}

func (e failingServiceInventoryEngine) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	return nil, e.err
}

type stubPruneHost struct {
	deploy.Host
}

func (stubPruneHost) InventoryImages(context.Context) ([]engine.InventoryImage, error) {
	return nil, nil
}
func (stubPruneHost) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	return nil, nil
}
func (stubPruneHost) RemoveImageRef(context.Context, string) error { return nil }

type stubPruneHosts struct {
	host deploy.Host
}

func (h stubPruneHosts) Host(context.Context, string) (deploy.Host, error) { return h.host, nil }
func (h stubPruneHosts) Servers(context.Context) ([]string, error)         { return []string{"a"}, nil }
func (h stubPruneHosts) AgentServer() string                               { return "a" }
func (h stubPruneHosts) ServerOf(context.Context, string) (string, error)  { return "a", nil }

func TestPruneDryRunHidesInternalInventoryCategory(t *testing.T) {
	g := newBackupRig(t)
	g.ctrl.Engine = failingServiceInventoryEngine{
		Cluster: archiveCluster{servers: []string{"a"}},
		err:     errors.New("500 internal docker daemon error"),
	}
	g.ctrl.Hosts = stubPruneHosts{host: stubPruneHost{Host: archiveServer{fakeArchiveEngine: g.docker, server: "a"}}}

	w := g.call("POST", "/v1/projects/demo/environments/lab/prune", adminToken, `{"dry_run":true}`)
	assertErrorResponse(t, w, http.StatusBadRequest, "operation_failed", "operation unavailable or invalid")
}
