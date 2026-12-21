package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

// commandEngine is the Docker side of a Compose service's exec: it plays the dump and the restore commands.
type commandEngine struct {
	deployEngineHost
	mu         sync.Mutex
	containers []engine.ComposeContainer
	noDefault  bool
	dump       string // what the command writes to its standard output
	exit       int
	stderr     string
	fed        string   // what a restore command was given
	ran        []string // the commands run, joined
}

func (e *commandEngine) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.noDefault {
		return e.containers, nil
	}
	return []engine.ComposeContainer{{ID: "db-1", Service: "db", State: "running", Number: 1}}, nil
}

func (e *commandEngine) ExecStream(_ context.Context, _ string, command []string, stdin io.Reader, stdout io.Writer, _ int) (int, string, string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ran = append(e.ran, strings.Join(command, " "))
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		e.fed = string(b)
	}
	if stdout != nil {
		io.WriteString(stdout, e.dump)
	}
	return e.exit, e.stderr, "exec-1", nil
}

// commandArchiveHost is the commandEngine's server, whose volume archives and restores the rig's fake Docker runs.
type commandArchiveHost struct {
	*commandEngine
	arch *fakeArchiveEngine
}

func (h commandArchiveHost) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	return h.arch.CreateContainer(ctx, name, spec)
}
func (h commandArchiveHost) Attach(ctx context.Context, id string, stdin bool) (io.ReadCloser, io.WriteCloser, *engine.BoundedBuffer, error) {
	return h.arch.Attach(ctx, id, stdin)
}
func (h commandArchiveHost) StartContainer(ctx context.Context, id string) error {
	return h.arch.StartContainer(ctx, id)
}
func (h commandArchiveHost) WaitContainer(ctx context.Context, id string) (int, error) {
	return h.arch.WaitContainer(ctx, id)
}
func (h commandArchiveHost) RemoveContainer(ctx context.Context, id string) error {
	return h.arch.RemoveContainer(ctx, id)
}
func (h commandArchiveHost) InventoryContainers(ctx context.Context) ([]engine.InventoryContainer, error) {
	return h.arch.InventoryContainers(ctx)
}
func (h commandArchiveHost) VolumeExists(ctx context.Context, name string) (bool, error) {
	return h.arch.VolumeExists(ctx, name)
}
func (h commandArchiveHost) CreateVolume(ctx context.Context, name string, labels map[string]string) error {
	return h.arch.CreateVolume(ctx, name, labels)
}
func (h commandArchiveHost) RemoveVolume(ctx context.Context, name string) error {
	return h.arch.RemoveVolume(ctx, name)
}

func commandRig(t *testing.T) (*backupRig, *commandEngine) {
	t.Helper()
	g := newBackupRig(t)
	e := &commandEngine{dump: "PGDMP the dump"}
	g.ctrl.Engine = e
	g.ctrl.Hosts = hostOf(commandArchiveHost{e, g.docker})
	withDump := strings.Replace(backupManifest(g.url), `"backups":{`, `"backups":{"dump":{"app":"files","service":"db","command":["pg_dump","-Fc"],"destination":"offsite"},`, 1)
	recordAppRelease(t, g.store, "r-files-2", "files", withDump)
	return g, e
}

func TestACommandBackupRunsListsAndRestoresIntoACommandThroughTheAPI(t *testing.T) {
	g, e := commandRig(t)
	run := g.run("dump")
	if run.Status != "succeeded" || run.Volume != "" || run.Size == 0 || len(run.SHA256) != 64 || !strings.HasPrefix(run.Key, "demo/lab/files/command/dump/") || !strings.HasSuffix(run.Key, fmt.Sprintf("-%d.gz", run.ID)) {
		t.Fatalf("run: %+v", run)
	}
	if len(e.ran) != 1 || e.ran[0] != "pg_dump -Fc" {
		t.Fatalf("commands run: %v", e.ran)
	}
	entries := g.list("?backup=dump")
	if len(entries) != 1 || entries[0].Key != run.Key || entries[0].Volume != "" || entries[0].Format != "berthy-command-gzip-1" || entries[0].SHA256 != run.SHA256 {
		t.Fatalf("entries: %+v", entries)
	}
	// What is stored is the gzip of the dump, with nothing staged by the agent.
	body, _, err := g.s3.Get(context.Background(), run.Key)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := io.ReadAll(body)
	body.Close()
	zr, err := gzip.NewReader(bytes.NewReader(stored))
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := io.ReadAll(zr); string(text) != "PGDMP the dump" {
		t.Fatalf("stored %q", text)
	}

	// A restore into a volume refuses it, and a restore into a command takes it.
	w := g.call("POST", "/v1/projects/demo/environments/lab/restore", adminToken, fmt.Sprintf(`{"key":%q,"into":"restored-1"}`, run.Key))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "command backup") {
		t.Fatalf("restore into a volume: %d %s", w.Code, w.Body.String())
	}
	body2 := fmt.Sprintf(`{"key":%q,"app":"files","service":"db","command":["pg_restore","-d","scratch"],"dry_run":true}`, run.Key)
	w = g.call("POST", "/v1/projects/demo/environments/lab/restore", adminToken, body2)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"target":"files service db"`) || !strings.Contains(w.Body.String(), `"command":["pg_restore","-d","scratch"]`) {
		t.Fatalf("dry run: %d %s", w.Code, w.Body.String())
	}
	if len(e.ran) != 1 {
		t.Fatalf("a dry run ran a command: %v", e.ran)
	}
	if w = g.call("POST", "/v1/projects/demo/environments/lab/restore", deployToken, strings.Replace(body2, `"dry_run":true`, `"dry_run":false`, 1)); w.Code != 403 {
		t.Fatalf("restore with a deploy token: %d %s", w.Code, w.Body.String())
	}
	w = g.call("POST", "/v1/projects/demo/environments/lab/restore", adminToken, strings.Replace(body2, `"dry_run":true`, `"dry_run":false`, 1))
	var accepted struct {
		ID string `json:"operation_id"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &accepted) != nil {
		t.Fatalf("restore: %d %s", w.Code, w.Body.String())
	}
	if op := g.waitOperation(accepted.ID); op.State != "succeeded" || op.Kind != "restore" {
		t.Fatalf("operation: %+v", op)
	}
	if e.fed != "PGDMP the dump" || e.ran[len(e.ran)-1] != "pg_restore -d scratch" {
		t.Fatalf("the restore command was given %q (ran %v)", e.fed, e.ran)
	}
	// A volume backup is refused by restore --exec.
	vol := g.run("uploads")
	w = g.call("POST", "/v1/projects/demo/environments/lab/restore", adminToken, fmt.Sprintf(`{"key":%q,"app":"files","service":"db","command":["pg_restore"]}`, vol.Key))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "volume backup") {
		t.Fatalf("restore --exec of a volume backup: %d %s", w.Code, w.Body.String())
	}
}

func TestACommandThatFailsLeavesNoBackupAndItsCheckShowsTheError(t *testing.T) {
	g, e := commandRig(t)
	e.exit, e.stderr = 3, "pg_dump: error: server closed the connection\n"
	run := g.run("dump")
	want := "command failed: exited with code 3: pg_dump: error: server closed the connection"
	if run.Status != "failed" || run.Detail != want || run.SHA256 != "" {
		t.Fatalf("run: %+v", run)
	}
	if entries := g.list("?backup=dump"); len(entries) != 0 {
		t.Fatalf("a failed command left a listed backup: %+v", entries)
	}
	objects, err := g.s3.List(context.Background(), "demo/lab/files/command/dump/")
	if err != nil || len(objects) != 0 {
		t.Fatalf("a failed command left objects: %+v %v", objects, err)
	}
	m, _ := runningManifest(context.Background(), g.store)
	statuses, err := backupStatuses(context.Background(), g.store, m, "files", time.Now())
	var got *api.BackupStatus
	for i := range statuses {
		if statuses[i].Name == "dump" {
			got = &statuses[i]
		}
	}
	if err != nil || got == nil || got.Volume != "" || got.LastStatus != "failed" || got.Detail != want {
		t.Fatalf("status: %+v %v", got, err)
	}
	// The same command with empty output is a failure too.
	e.exit, e.stderr, e.dump = 0, "", ""
	if run = g.run("dump"); run.Status != "failed" || run.Detail != "command failed: wrote no output" {
		t.Fatalf("empty output: %+v", run)
	}
}

func TestRestoreCommandCarriesProducerReason(t *testing.T) {
	g := newBackupRig(t)
	e := &commandEngine{
		noDefault:  true,
		containers: []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}},
		dump:       "PGDMP the dump",
	}
	g.ctrl.Engine = e
	g.ctrl.Hosts = hostOf(commandArchiveHost{e, g.docker})
	composeManifest := strings.Replace(
		backupManifest(g.url),
		`"files":{"kind":"compose","file":"files/compose.yaml"},`,
		`"files":{"kind":"compose","file":"files/compose.yaml"},"db":{"kind":"compose","file":"db/compose.yaml"},`,
		1,
	)
	composeManifest = strings.Replace(
		composeManifest,
		`"backups":{`,
		`"backups":{"dump":{"app":"db","service":"postgres","command":["pg_dump","-Fc"],"destination":"offsite"},`,
		1,
	)
	recordAppRelease(t, g.store, "r-db-1", "db", composeManifest)

	// Take a real command backup so object and sidecar exist in the isolated object store.
	run := g.run("dump")
	if run.Status != "succeeded" || run.Key == "" {
		t.Fatalf("seed backup failed: %+v", run)
	}

	// Empty the live Compose inventory at restore execution time so runComposeCommand refuses without running exec.
	e.mu.Lock()
	e.containers = nil
	e.ran = nil
	e.mu.Unlock()

	m, err := runningManifest(context.Background(), g.store)
	if err != nil {
		t.Fatal(err)
	}
	restoreJob := manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore", "-d", "scratch"}, Timeout: "1m"}
	out, err := g.backups.Runner.RestoreCommand(context.Background(), m, run.Key, restoreJob, "op-direct")
	var failure *backup.CommandError
	if !errors.As(err, &failure) {
		t.Fatalf("RestoreCommand err = %v (out=%+v), want *backup.CommandError", err, out)
	}
	want := reason.ComposeNoRunningContainer("db", "postgres")
	if failure.Outcome.Exit != nil || failure.Outcome.TimedOut {
		t.Fatalf("unexpected exit/timeout on refusal: %+v", failure.Outcome)
	}
	if failure.Outcome.Refusal != want || failure.Outcome.Detail != want.Text() || !failure.Outcome.Excerpt.IsZero() {
		t.Fatalf("CommandError outcome = %+v, want Refusal=%+v Detail=%q", failure.Outcome, want, want.Text())
	}
	e.mu.Lock()
	ran := len(e.ran)
	e.mu.Unlock()
	if ran != 0 {
		t.Fatalf("exec ran %d times when container was missing", ran)
	}
}
