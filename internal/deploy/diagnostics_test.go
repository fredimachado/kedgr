package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// diagFake is positiveEngine with the tasks, containers and one-off commands of a failing deploy. Its tasks follow the
// service spec that is live, like Swarm's, so evidence read after the service was deleted is gone.
type diagFake struct {
	*positiveEngine
	fmu           sync.Mutex
	calls         []string
	tasksFor      func(generation, image string) []engine.ServiceTask
	diagnose      map[string]engine.ContainerDiagnosis
	tails         map[string]string
	exits         []int
	versions      []string
	waitErr       error
	diagnoseError func(context.Context) error
	tailError     func(context.Context) error
}

func (f *diagFake) record(call string) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	f.calls = append(f.calls, call)
}
func (f *diagFake) callIndex(call string) int {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	for i, c := range f.calls {
		if c == call {
			return i
		}
	}
	return -1
}
func (f *diagFake) lastIndexWithPrefix(prefix string) int {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	n := -1
	for i, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n = i
		}
	}
	return n
}
func (f *diagFake) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	spec := append(json.RawMessage(nil), f.spec...)
	f.mu.Unlock()
	if spec == nil {
		return nil, nil
	}
	var s struct {
		TaskTemplate struct {
			ContainerSpec struct {
				Image  string
				Labels map[string]string
			}
		}
	}
	_ = json.Unmarshal(spec, &s)
	generation := s.TaskTemplate.ContainerSpec.Labels["kedgr.operation"]
	f.record("ServiceTasks")
	if f.tasksFor == nil {
		return []engine.ServiceTask{{ID: "healthy", ServiceID: "id", ContainerID: "healthy-c", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}, Image: s.TaskTemplate.ContainerSpec.Image}}, nil
	}
	tasks := f.tasksFor(generation, s.TaskTemplate.ContainerSpec.Image)
	for i := range tasks {
		if tasks[i].ServiceID == "" {
			tasks[i].ServiceID = "id"
		}
	}
	return tasks, nil
}
func (f *diagFake) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *diagFake) InspectContainerHealth(_ context.Context, id string) (string, error) {
	if d, ok := f.diagnose[id]; ok && d.Health != "" {
		return d.Health, nil
	}
	return "healthy", nil
}
func (f *diagFake) DeleteService(ctx context.Context, id string) error {
	f.record("DeleteService")
	return f.positiveEngine.DeleteService(ctx, id)
}
func (f *diagFake) DiagnoseContainer(ctx context.Context, id string) (engine.ContainerDiagnosis, error) {
	f.record("Diagnose:" + id)
	if f.diagnoseError != nil {
		return engine.ContainerDiagnosis{}, f.diagnoseError(ctx)
	}
	d, ok := f.diagnose[id]
	if !ok {
		return engine.ContainerDiagnosis{}, errors.New("no such container")
	}
	return d, nil
}
func (f *diagFake) LogTail(ctx context.Context, id string, lines, maxBytes int) (string, bool, error) {
	f.record("LogTail:" + id)
	if lines != 200 || maxBytes != 64<<10 {
		return "", false, errors.New("unexpected tail bounds")
	}
	if f.tailError != nil {
		return "", false, f.tailError(ctx)
	}
	text, ok := f.tails[id]
	if !ok {
		return "", false, errors.New("no logs")
	}
	return text, false, nil
}
func (f *diagFake) CreateContainer(_ context.Context, name string, _ json.RawMessage) (string, error) {
	f.record("CreateContainer:" + name)
	return name, nil
}
func (f *diagFake) StartContainer(context.Context, string) error { return nil }
func (f *diagFake) WaitContainer(context.Context, string) (int, error) {
	if f.waitErr != nil {
		return 0, f.waitErr
	}
	f.fmu.Lock()
	defer f.fmu.Unlock()
	n := f.exits[0]
	f.exits = f.exits[1:]
	return n, nil
}
func (f *diagFake) ContainerLogs(context.Context, string) ([]byte, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	v := f.versions[0]
	f.versions = f.versions[1:]
	return []byte(v), nil
}
func (f *diagFake) InspectContainer(context.Context, string) (engine.ContainerSnapshot, error) {
	return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
}
func (f *diagFake) StopContainer(_ context.Context, id string, _ int) error {
	f.record("StopContainer:" + id)
	return nil
}

func exitCode(n int) *int { return &n }

// failedTasks returns n failed tasks of the generation, newest last in list order: t1 is the oldest.
func failedTasks(generation string, n int) []engine.ServiceTask {
	var out []engine.ServiceTask
	base := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		out = append(out, engine.ServiceTask{ID: fmt.Sprintf("t%d", i), ContainerID: fmt.Sprintf("c%d", i), State: "failed", DesiredState: "shutdown", Slot: uint64(i), Version: uint64(i), Timestamp: base.Add(time.Duration(i) * time.Second), Err: "task: non-zero exit (1)", Message: "started", ExitCode: exitCode(1), Labels: map[string]string{"kedgr.operation": generation}})
	}
	// A task of another generation is no evidence of this operation.
	out = append(out, engine.ServiceTask{ID: "other", ContainerID: "c-other", State: "failed", Timestamp: base.Add(time.Hour), Labels: map[string]string{"kedgr.operation": "someone-else"}})
	return out
}

func exitedContainers(n int, health string) map[string]engine.ContainerDiagnosis {
	out := map[string]engine.ContainerDiagnosis{}
	for i := 1; i <= n; i++ {
		out[fmt.Sprintf("c%d", i)] = engine.ContainerDiagnosis{State: "exited", ExitCode: 1, Health: health}
	}
	return out
}

func diagController(t *testing.T, f *diagFake) (*Controller, *state.Store) {
	t.Helper()
	return diagControllerWithStore(f, openStore(t))
}

func diagControllerWithStore(f *diagFake, s *state.Store) (*Controller, *state.Store) {
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: new(time.Duration)}
	return c, s
}

func newDiagFake() *diagFake { return &diagFake{positiveEngine: &positiveEngine{}} }

func webManifest(timeout string, hooks func(*manifest.App)) manifest.Manifest {
	m := dockerManifest(nil)
	app := m.Apps["web"]
	app.Deploy.DeployTimeout = timeout
	if hooks != nil {
		hooks(&app)
	}
	m.Apps["web"] = app
	return m
}

func deployWeb(t *testing.T, c *Controller, s *state.Store, request, digest string, m manifest.Manifest) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: request, App: "web", Version: "sha256:" + strings.Repeat(digest, 64), Manifest: m}})
	if err != nil {
		t.Fatal(err)
	}
	return waitOperation(t, c, op.ID)
}

// deployWebAfterTasks waits until the fake has observed the target tasks before draining.
func deployWebAfterTasks(t *testing.T, c *Controller, request, digest string, m manifest.Manifest, observed <-chan struct{}) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: request, App: "web", Version: "sha256:" + strings.Repeat(digest, 64), Manifest: m}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-observed:
		synctest.Wait()
	case <-time.After(testWait):
		t.Fatal("target tasks were not observed")
	}
	return waitOperation(t, c, op.ID)
}

func storedDiagnostics(t *testing.T, s *state.Store, id string) []Diagnostic {
	t.Helper()
	raw, err := s.Diagnostics(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var out []Diagnostic
	for _, r := range raw {
		var d Diagnostic
		if err = json.Unmarshal(r, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func TestFailedCreatedRoleKeepsTaskEvidenceBeforeTheServiceIsDeleted(t *testing.T) {
	f := newDiagFake()
	f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 3) }
	f.diagnose = exitedContainers(3, "starting")
	f.tails = map[string]string{
		"c1": "2026-11-16T10:00:01Z stderr config: DATABASE_URL is required\n",
		"c2": "2026-11-16T10:00:02Z stderr config: DATABASE_URL is required\n",
		"c3": "2026-11-16T10:00:03Z stderr config: DATABASE_URL is required password=hunter2-secret\n",
	}
	c, s := diagController(t, f)
	if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "DB_PASSWORD"}, []byte("hunter2-secret")); err != nil {
		t.Fatal(err)
	}
	op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil))
	want := "role web: task exited with code 1 (gave up after 3 failed starts)"
	if op.State != "failed" || op.Err != "rollout failed and was cleaned up" || op.Reason != want {
		t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
	}
	got := storedDiagnostics(t, s, op.ID)
	if len(got) != 3 || got[0].TaskID != "t3" || got[1].TaskID != "t2" || got[2].TaskID != "t1" {
		t.Fatalf("diagnostics are not the three tasks of the operation, newest first: %+v", got)
	}
	d := got[0]
	if d.Kind != "task" || d.Role != "web" || d.Name != "proj-test-web-web" || d.State != "failed" || d.ExitCode == nil || *d.ExitCode != 1 || d.Container != "c3" || d.Captured.IsZero() {
		t.Fatalf("diagnostic %+v", d)
	}
	if !strings.Contains(d.Logs, "DATABASE_URL is required") || strings.Contains(d.Logs, "hunter2-secret") || !strings.Contains(d.Logs, "[redacted]") {
		t.Fatalf("logs were not redacted: %q", d.Logs)
	}
	deleted, lastRead := f.callIndex("DeleteService"), f.lastIndexWithPrefix("LogTail:")
	if deleted < 0 || lastRead < 0 || lastRead > deleted {
		t.Fatalf("evidence was read after the service was deleted: delete at %d, last log read at %d, calls %v", deleted, lastRead, f.calls)
	}
	if strings.Contains(op.Reason, "DATABASE_URL") {
		t.Fatal("log text leaked into the public reason")
	}
	events, err := s.EventsAfter(context.Background(), op.ID, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	last := events[len(events)-1]
	var data map[string]string
	if err = json.Unmarshal(last.Data, &data); err != nil || last.Kind != "failed" || data["reason"] != want || data["state"] != "failed" {
		t.Fatalf("final event %s %s", last.Kind, last.Data)
	}
}

func TestEvidenceKeepsFiveNewestTasksPerRole(t *testing.T) {
	f := newDiagFake()
	f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 8) }
	f.diagnose = exitedContainers(8, "starting")
	f.tails = map[string]string{}
	for i := 1; i <= 8; i++ {
		f.tails[fmt.Sprintf("c%d", i)] = fmt.Sprintf("line %d\n", i)
	}
	c, s := diagController(t, f)
	op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil))
	got := storedDiagnostics(t, s, op.ID)
	if len(got) != 5 || got[0].TaskID != "t8" || got[4].TaskID != "t4" {
		t.Fatalf("kept %d diagnostics: %+v", len(got), got)
	}
}

func TestUpdatedRoleThatNeverBecameHealthyRecordsItsHealthLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observed := make(chan struct{}, 1)
		f := newDiagFake()
		f.tasksFor = func(generation, image string) []engine.ServiceTask {
			labels := map[string]string{"kedgr.operation": generation}
			if strings.Contains(image, strings.Repeat("b", 64)) {
				select {
				case observed <- struct{}{}:
				default:
				}
				return []engine.ServiceTask{{ID: "bad", ContainerID: "c-bad", State: "failed", DesiredState: "shutdown", Slot: 1, Labels: labels, Image: image, Timestamp: time.Now()}}
			}
			return []engine.ServiceTask{{ID: "good", ContainerID: "c-good", State: "running", DesiredState: "running", Slot: 1, Labels: labels, Image: image}}
		}
		probe := func(sec int) engine.HealthProbe {
			return engine.HealthProbe{Start: time.Date(2026, 11, 16, 10, 0, sec, 0, time.UTC), ExitCode: 1, Output: "cannot connect to hunter2-secret@db"}
		}
		f.diagnose = map[string]engine.ContainerDiagnosis{"c-good": {State: "running", Running: true, Health: "healthy"}, "c-bad": {State: "exited", Health: "unhealthy", HealthLog: []engine.HealthProbe{probe(1), probe(2), probe(3)}}}
		f.tails = map[string]string{"c-bad": "2026-11-16T10:00:01Z stdout waiting for the database\n"}
		c, s := diagController(t, f)
		if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "DB_PASSWORD"}, []byte("hunter2-secret")); err != nil {
			t.Fatal(err)
		}
		if op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil)); op.State != "succeeded" {
			t.Fatalf("first deploy %s %s", op.State, op.Err)
		}
		op := deployWebAfterTasks(t, c, "second", "b", webManifest("1m", withStartAttempts(1)), observed)
		if op.State != "rolled_back" || op.Reason != "role web: container never became healthy (last check: exit 1) (gave up after 1 failed starts)" {
			t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
		}
		got := storedDiagnostics(t, s, op.ID)
		if len(got) != 1 || got[0].TaskID != "bad" || got[0].Health != "unhealthy" || len(got[0].HealthLog) != 3 {
			t.Fatalf("diagnostics %+v", got)
		}
		if strings.Contains(got[0].HealthLog[0].Output, "hunter2-secret") || !strings.Contains(got[0].HealthLog[0].Output, "[redacted]") {
			t.Fatalf("health output was not redacted: %q", got[0].HealthLog[0].Output)
		}
		if strings.Contains(op.Reason, "cannot connect") {
			t.Fatal("health-check output leaked into the public reason")
		}
	})
}

func TestReasonForOutOfMemoryAndForATaskStillStarting(t *testing.T) {
	const probeOutput = "cannot connect to "
	const secret = "hunter2-secret"
	probe := engine.HealthProbe{Start: time.Unix(1, 0).UTC(), ExitCode: 1, Output: probeOutput + secret}
	startingTasks := func(g string) []engine.ServiceTask {
		return []engine.ServiceTask{{ID: "s1", ContainerID: "cs", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": g}}}
	}
	for _, tc := range []struct {
		name, timeout, reason string
		tasks                 func(string) []engine.ServiceTask
		diagnose              map[string]engine.ContainerDiagnosis
	}{
		{"oom", "1m", "role web: task was killed: out of memory (gave up after 1 failed starts)", func(g string) []engine.ServiceTask { return failedTasks(g, 1)[:1] }, map[string]engine.ContainerDiagnosis{"c1": {State: "exited", ExitCode: 137, OOMKilled: true}}},
		{"starting", "200ms", "role web: deploy deadline exceeded before the task was healthy", startingTasks, map[string]engine.ContainerDiagnosis{"cs": {State: "running", Running: true, Health: "starting"}}},
		{"starting-with-probe", "200ms", "role web: container never became healthy (last check: exit 1)", startingTasks, map[string]engine.ContainerDiagnosis{"cs": {State: "running", Running: true, Health: "starting", HealthLog: []engine.HealthProbe{probe}}}},
		{"rejected", "1m", "role web: task failed: No such image: example/web (gave up after 1 failed starts)", func(g string) []engine.ServiceTask {
			return []engine.ServiceTask{{ID: "r1", State: "rejected", DesiredState: "shutdown", Slot: 1, Err: "No such image: example/web", Labels: map[string]string{"kedgr.operation": g}}}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observed := make(chan struct{}, 1)
				f := newDiagFake()
				f.tasksFor = func(generation, _ string) []engine.ServiceTask {
					select {
					case observed <- struct{}{}:
					default:
					}
					return tc.tasks(generation)
				}
				f.diagnose = tc.diagnose
				f.tails = map[string]string{"c1": "Killed\n", "cs": "booting\n"}
				c, s := diagController(t, f)
				if tc.name == "starting-with-probe" {
					if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "DB_PASSWORD"}, []byte(secret)); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				op := deployWebAfterTasks(t, c, "first", "a", webManifest(tc.timeout, withStartAttempts(1)), observed)
				if (tc.name == "starting" || tc.name == "starting-with-probe") && time.Since(start) != 200*time.Millisecond {
					t.Fatalf("starting deploy ended after %v", time.Since(start))
				}
				got := storedDiagnostics(t, s, op.ID)
				if len(got) != 1 {
					t.Fatal("evidence not stored")
				}
				if tc.name == "starting-with-probe" {
					if got[0].Health != "starting" {
						t.Fatalf("diagnostic health %q, want starting", got[0].Health)
					}
					want := probe
					want.Output = probeOutput + "[redacted]"
					if len(got[0].HealthLog) != 1 || got[0].HealthLog[0] != want {
						t.Fatalf("starting health log %+v, want [%+v]", got[0].HealthLog, want)
					}
				}
				if op.State != "failed" || op.Reason != tc.reason {
					t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
				}
			})
		})
	}
}

func TestDeployReasonAndNotesWhenContainerEvidenceIsUnreadable(t *testing.T) {
	waitForDeadline := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	notFound := func(context.Context) error { return &engine.StatusError{Code: 404} }
	unavailable := func(context.Context) error { return errors.New("private Docker error") }
	const deadline = "role second: deploy deadline exceeded before the task was healthy"
	for _, tc := range []struct {
		name, state, swarmError, reason string
		inspectErr, logsErr             func(context.Context) error
		publicError                     string
	}{
		// A server whose inspect timed out gets no log read in the same capture.
		{"deadline", "starting", "", deadline, waitForDeadline, waitForDeadline, "container inspect timed out; server timed out"},
		{"not found", "starting", "", deadline, notFound, notFound, "container not found"},
		{"logs not found", "starting", "", deadline, nil, notFound, "container not found"},
		{"unavailable", "starting", "", deadline, unavailable, unavailable, "container unavailable; logs unavailable"},
		{"rejected", "rejected", "no suitable node", "role second: task failed: no suitable node", unavailable, unavailable, "no suitable node; container unavailable; logs unavailable"},
		{"failed without a Swarm error", "failed", "", "role second: task failed", unavailable, unavailable, "container unavailable; logs unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observed := make(chan struct{}, 1)
				f := newDiagFake()
				f.diagnoseError, f.tailError = tc.inspectErr, tc.logsErr
				f.diagnose = map[string]engine.ContainerDiagnosis{"c2": {State: "starting"}}
				f.tasksFor = func(generation, _ string) []engine.ServiceTask {
					select {
					case observed <- struct{}{}:
					default:
					}
					return []engine.ServiceTask{{
						ID: "t2", State: tc.state, DesiredState: "running", Slot: 1, ContainerID: "c2", Err: tc.swarmError,
						Labels: map[string]string{"kedgr.operation": generation},
					}}
				}
				c, s := diagController(t, f)
				m := webManifest("200ms", nil)
				roles := m.Apps["web"].Roles
				roles["second"] = roles["web"]
				delete(roles, "web")
				op := deployWebAfterTasks(t, c, "first", "a", m, observed)
				if op.State != "failed" || op.Reason != tc.reason {
					t.Errorf("operation %s reason %q, want failed with reason %q", op.State, op.Reason, tc.reason)
				}
				got := storedDiagnostics(t, s, op.ID)
				if len(got) != 1 {
					t.Fatalf("diagnostics %+v, want one task", got)
				}
				if got[0].Error != tc.publicError {
					t.Errorf("stored diagnostic error %q, want %q", got[0].Error, tc.publicError)
				}
			})
		})
	}
}

func TestUnreadableEvidenceIsNotedNotFatal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observed := make(chan struct{}, 1)
		f := newDiagFake()
		f.tasksFor = func(generation, _ string) []engine.ServiceTask {
			select {
			case observed <- struct{}{}:
			default:
			}
			return failedTasks(generation, 1)[:1]
		}
		f.diagnose = exitedContainers(1, "starting") // no log tail for c1
		c, s := diagController(t, f)
		op := deployWebAfterTasks(t, c, "first", "a", webManifest("1m", withStartAttempts(1)), observed)
		got := storedDiagnostics(t, s, op.ID)
		if len(got) != 1 || got[0].Logs != "" || !strings.Contains(got[0].Error, "logs unavailable") || got[0].ExitCode == nil {
			t.Fatalf("diagnostics %+v", got)
		}
		if op.Reason != "role web: task exited with code 1 (gave up after 1 failed starts)" {
			t.Fatalf("reason %q", op.Reason)
		}
	})
}

func TestDiagnosticsTotalStaysWithinOneMiB(t *testing.T) {
	var d []Diagnostic
	for i := 0; i < 20; i++ {
		d = append(d, Diagnostic{Kind: "task", TaskID: fmt.Sprintf("t%d", i), Logs: strings.Repeat("x", 64<<10)})
	}
	d = capDiagnostics(d)
	total := 0
	for i, item := range d {
		b, _ := json.Marshal(item)
		total += len(b)
		if (item.Logs == "") != item.Truncated {
			t.Fatalf("diagnostic %d: logs %d bytes, truncated %v", i, len(item.Logs), item.Truncated)
		}
	}
	if total > diagnosticTotalBytes || d[0].Logs == "" || d[19].Logs != "" || !d[19].Truncated {
		t.Fatalf("total %d, newest keeps logs %v, oldest dropped %v", total, d[0].Logs != "", d[19].Logs == "")
	}
}

func TestFailureReasonIsPublicAndBounded(t *testing.T) {
	two := 2
	for _, tc := range []struct {
		name     string
		d        []Diagnostic
		fallback reason.Reason
		want     string
	}{
		{"fallback", nil, reason.Fixed(reason.RolloutFailed), "rollout failed"},
		{"two roles", []Diagnostic{
			{Kind: "task", Role: "web", State: "failed", ExitCode: &two},
			{Kind: "task", Role: "worker", State: "failed", OOMKilled: true},
		}, reason.Fixed(reason.RolloutFailed), "role web: task exited with code 2; role worker: task was killed: out of memory"},
		{"unhealthy exit wins over the kill exit code", []Diagnostic{{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(137), Health: "unhealthy", HealthLog: []engine.HealthProbe{{ExitCode: 7, Output: "SECRET"}}}}, reason.Fixed(reason.RolloutFailed), "role web: container never became healthy (last check: exit 7)"},
		{"a crash before any check ran is an exit, though Docker calls it unhealthy", []Diagnostic{{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(1), Health: "unhealthy"}}, reason.Fixed(reason.RolloutFailed), "role web: task exited with code 1"},
		{"checks that passed before a crash are not a failed start", []Diagnostic{{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(1), Health: "healthy", HealthLog: []engine.HealthProbe{{ExitCode: 0}}}}, reason.Fixed(reason.RolloutFailed), "role web: task exited with code 1"},
		{"swarm error is sanitized", []Diagnostic{{Kind: "task", Role: "web", State: "rejected", Error: "bad\x00image Ã© \n" + strings.Repeat("e", 300)}}, reason.Fixed(reason.RolloutFailed), "role web: task failed"},
		{"pre hook", []Diagnostic{{Kind: "oneoff", Name: "pre_hook", Index: 2, ExitCode: exitCode(3), Logs: "SECRET"}}, reason.Fixed(reason.RolloutFailed), "pre-deploy command 2 exited with code 3"},
		{"post hook", []Diagnostic{{Kind: "oneoff", Name: "post_hook", Index: 1, ExitCode: exitCode(1)}}, reason.Fixed(reason.RolloutFailed), "post-deploy command 1 exited with code 1"},
		{"migration", []Diagnostic{{Kind: "oneoff", Name: "migration_apply", ExitCode: exitCode(2)}}, reason.Fixed(reason.RolloutFailed), "migration apply exited with code 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := failureReason(tc.d, tc.fallback).Text()
			if tc.want != "" && got != tc.want {
				t.Fatalf("reason %q, want %q", got, tc.want)
			}
			if len(got) > maxReasonBytes || strings.Contains(got, "SECRET") || strings.IndexFunc(got, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
				t.Fatalf("reason is not public: %q", got)
			}
		})
	}
	t.Run("timeout", func(t *testing.T) {
		got := summarizeEvidence([]rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "oneoff", Name: "pre_hook", Index: 1}, timedOut: true}}, reason.Fixed(reason.RolloutFailed)).Text()
		if got != "pre-deploy command 1 timed out" {
			t.Fatalf("reason %q, want %q", got, "pre-deploy command 1 timed out")
		}
	})
}

func TestFailedPreDeployCommandStoresItsOutputAndReason(t *testing.T) {
	f := newDiagFake()
	f.exits = []int{3}
	f.diagnose = map[string]engine.ContainerDiagnosis{}
	c, s := diagController(t, f)
	op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"/bin/migrate"}}}
	}))
	f.fmu.Lock()
	name := ""
	for _, call := range f.calls {
		if strings.HasPrefix(call, "CreateContainer:") {
			name = strings.TrimPrefix(call, "CreateContainer:")
		}
	}
	f.fmu.Unlock()
	if name == "" {
		t.Fatal("no one-off ran")
	}
	// The container is only known after it ran; a second deploy attempt reuses the fake with output in place.
	if op.State != "failed" || op.Err != "pre-deploy command failed" || op.Reason != "pre-deploy command 1 exited with code 3" {
		t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
	}
	if got := storedDiagnostics(t, s, op.ID); len(got) != 1 || got[0].Kind != "oneoff" || got[0].Name != "pre_hook" || got[0].Index != 1 || got[0].Container != name {
		t.Fatalf("diagnostics %+v", got)
	}
}

func TestFailedHookDiagnosticCarriesExitCodeAndOutput(t *testing.T) {
	f := newDiagFake()
	f.exits = []int{3}
	c, s := diagController(t, f)
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "r", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	p := preparedPlan{Image: "registry/app@sha256:pinned", NetworkID: "overlay", Request: Request{DeployRequest: api.DeployRequest{App: "web", Manifest: webManifest(testDeployTimeout, nil)}}}
	name := fmt.Sprintf("kedgr-pre_hook-.test-%s-10000", op.ID)
	f.diagnose = map[string]engine.ContainerDiagnosis{name: {State: "exited", ExitCode: 3}}
	f.tails = map[string]string{name: "2026-11-16T10:00:01Z stderr migration 0042 failed: column exists\n"}
	_, err = c.runOneOff(context.Background(), op.ID, p, oneOff{Ordinal: 10000, Kind: "pre_hook", Argv: []string{"migrate"}, Timeout: time.Minute})
	d := failureDiagnostics(err)
	if err == nil || len(d) != 1 || d[0].ExitCode == nil || *d[0].ExitCode != 3 || !strings.Contains(d[0].Logs, "migration 0042 failed") || d[0].Index != 1 {
		t.Fatalf("error %v diagnostics %+v", err, d)
	}
	if d[0].State != "exited" {
		t.Fatalf("a one-off has no task state, so it shows its container state: %q", d[0].State)
	}
	if err.Error() != "pre_hook failed with exit code 3" {
		t.Fatalf("error text changed: %v", err)
	}
}

func TestFailedMigrationApplyStoresOutputAndNamesTheMigration(t *testing.T) {
	f := newDiagFake()
	f.exits = []int{0, 2, 0}
	f.versions = []string{"v41\n", "v41\n"}
	c, s := diagController(t, f)
	op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
	}))
	if op.State != "failed" || op.Err != "pre-deploy command failed" || op.Reason != "migration apply exited with code 2" {
		t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
	}
	if op.SchemaBefore != "v41" {
		t.Fatalf("schema states changed: %q %q", op.SchemaBefore, op.SchemaAfter)
	}
	got := storedDiagnostics(t, s, op.ID)
	if len(got) != 1 || got[0].Name != "migration_apply" || got[0].ExitCode == nil || *got[0].ExitCode != 2 {
		t.Fatalf("diagnostics %+v", got)
	}
}

func TestTimedOutOneOffKeepsItsOutputAndIsNotStopped(t *testing.T) {
	f := newDiagFake()
	f.waitErr = context.DeadlineExceeded
	c, s := diagControllerWithStore(f, openDurableStore(t))
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "r", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	p := preparedPlan{Image: "registry/app@sha256:pinned", NetworkID: "overlay", Request: Request{DeployRequest: api.DeployRequest{App: "web", Manifest: webManifest(testDeployTimeout, nil)}}}
	name := fmt.Sprintf("kedgr-migration_apply-.test-%s-10001", op.ID)
	f.diagnose = map[string]engine.ContainerDiagnosis{name: {State: "running"}}
	f.tails = map[string]string{name: "2026-11-16T10:00:01Z stdout still migrating\n"}
	_, err = c.runOneOff(context.Background(), op.ID, p, oneOff{Ordinal: 10001, Kind: "migration_apply", Argv: []string{"apply"}, Timeout: 5 * time.Minute})
	d := failureDiagnostics(err)
	if !errors.Is(err, ErrOneOffUncertain) || len(d) != 1 || !strings.HasPrefix(d[0].Error, errTimedOut) || !strings.Contains(d[0].Logs, "still migrating") || d[0].ExitCode != nil {
		t.Fatalf("error %v diagnostics %+v", err, d)
	}
	if got := c.recordOneOffFailure(context.Background(), op.ID, err).Text(); got != "migration apply timed out" {
		t.Fatalf("reason %q", got)
	}
	if f.callIndex("StopContainer:"+name) >= 0 {
		t.Fatal("capture stopped the container; recovery owns that")
	}
}

func TestRecoveryCapturesEvidenceBeforeCompensating(t *testing.T) {
	f := newDiagFake()
	f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 2) }
	f.diagnose = exitedContainers(2, "starting")
	f.tails = map[string]string{"c1": "boom one\n", "c2": "boom two\n"}
	c, s := diagControllerWithStore(f, openDurableStore(t))
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "r", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec := json.RawMessage(fmt.Sprintf(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"example/web","Labels":{"kedgr.operation":%q}}}}`, op.ID))
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "create", Role: "web", Name: "svc", Generation: op.ID, Desired: spec}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, 0, "observed", json.RawMessage(fmt.Sprintf(`{"id":"id","spec":%s}`, spec))); err != nil {
		t.Fatal(err)
	}
	f.spec = spec
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" || got.Reason != "role web: task exited with code 1 (2 failed tasks)" {
		t.Fatalf("operation %s reason %q: %v", got.State, got.Reason, err)
	}
	if d := storedDiagnostics(t, s, op.ID); len(d) != 2 {
		t.Fatalf("diagnostics %+v", d)
	}
	if f.lastIndexWithPrefix("LogTail:") > f.callIndex("DeleteService") {
		t.Fatalf("recovery read evidence after deleting: %v", f.calls)
	}
}

func TestRecoveryKeepsDiagnosticsAnOperationAlreadyHas(t *testing.T) {
	f := newDiagFake()
	f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 2) }
	f.diagnose = exitedContainers(2, "starting")
	f.tails = map[string]string{"c1": "x\n", "c2": "y\n"}
	c, s := diagControllerWithStore(f, openDurableStore(t))
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "r", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec := json.RawMessage(fmt.Sprintf(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"example/web","Labels":{"kedgr.operation":%q}}}}`, op.ID))
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "create", Role: "web", Name: "svc", Generation: op.ID, Desired: spec}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, 0, "observed", json.RawMessage(fmt.Sprintf(`{"id":"id","spec":%s}`, spec))); err != nil {
		t.Fatal(err)
	}
	if err = s.PutDiagnostics(ctx, op.ID, []json.RawMessage{json.RawMessage(`{"kind":"oneoff","name":"pre_hook","captured":"2026-11-16T10:00:00Z"}`)}); err != nil {
		t.Fatal(err)
	}
	f.spec = spec
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if d := storedDiagnostics(t, s, op.ID); len(d) != 1 || d[0].Kind != "oneoff" {
		t.Fatalf("diagnostics %+v", d)
	}
}

func TestPruneIncludesFinishedMigrationAndTimedOutOneOffs(t *testing.T) {
	s := openDurableStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "p", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range []struct{ role, phase, receipt string }{
		{"schema_before", "finished", `{"id":"c-before","exit":0,"version":"v1"}`},
		{"migration_apply", "finished", `{"id":"c-apply","exit":2}`},
		{"pre_hook", "started", `{"id":"c-slow"}`},
	} {
		if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 10000 + i, Kind: "oneoff", Role: step.role, Name: "task", Desired: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if err = s.MarkStep(ctx, op.ID, 10000+i, step.phase, json.RawMessage(step.receipt)); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	f := &perContainerPrune{op: op.ID, running: map[string]bool{"c-slow": true}, roles: map[string]string{"c-before": "schema_before", "c-apply": "migration_apply", "c-slow": "pre_hook"}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
	hooks, err := c.prunableHooks(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, h := range hooks {
		ids = append(ids, h.ID)
	}
	if strings.Join(ids, ",") != "c-before,c-apply" {
		t.Fatalf("prunable %v: finished migration containers qualify, a running one does not", ids)
	}
}

type perContainerPrune struct {
	engineAndHost
	op      string
	running map[string]bool
	roles   map[string]string
}

func (p *perContainerPrune) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	return engine.ContainerSnapshot{ID: id, Running: p.running[id], Labels: map[string]string{"kedgr.environment": "stage", "kedgr.operation": p.op, "kedgr.oneoff": p.roles[id]}}, nil
}
func (p *perContainerPrune) RemoveContainer(context.Context, string) error { return nil }

func withStartAttempts(n int) func(*manifest.App) {
	return func(a *manifest.App) { a.Deploy.StartAttempts = &n }
}

func TestCreatedRoleGivesUpAfterItsStartAttempts(t *testing.T) {
	f := newDiagFake()
	f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 2) }
	f.diagnose = exitedContainers(2, "starting")
	f.tails = map[string]string{"c1": "boom\n", "c2": "boom\n"}
	c, s := diagController(t, f)
	start := time.Now()
	// A long deadline: the deploy must end because the attempts are used up, not because the time is.
	op := deployWeb(t, c, s, "first", "a", webManifest("1m", withStartAttempts(2)))
	if time.Since(start) > 20*time.Second {
		t.Fatalf("took %v: waited for the deploy timeout", time.Since(start))
	}
	if op.State != "failed" || op.Err != "rollout failed and was cleaned up" || op.Reason != "role web: task exited with code 1 (gave up after 2 failed starts)" {
		t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
	}
	if f.callIndex("DeleteService") < 0 {
		t.Fatal("the service was not removed")
	}
	if got := storedDiagnostics(t, s, op.ID); len(got) != 2 || got[0].GaveUpAfter != 2 {
		t.Fatalf("diagnostics %+v", got)
	}
}

func TestUpdatedRoleGivesUpAfterFirstFailedStartAndKeepsThePreviousVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newDiagFake()
		f.tasksFor = func(generation, image string) []engine.ServiceTask {
			if strings.Contains(image, strings.Repeat("b", 64)) {
				return failedTasks(generation, 1)
			}
			return []engine.ServiceTask{{ID: "good", ContainerID: "c-good", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}, Image: image}}
		}
		f.diagnose = exitedContainers(1, "starting")
		f.tails = map[string]string{"c1": "boom\n"}
		c, s := diagController(t, f)
		if op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil)); op.State != "succeeded" {
			t.Fatalf("first deploy %s %s", op.State, op.Err)
		}
		start := time.Now()
		op := deployWeb(t, c, s, "second", "b", webManifest("1m", withStartAttempts(3)))
		if time.Since(start) > 20*time.Second {
			t.Fatalf("took %v: waited for the deploy timeout", time.Since(start))
		}
		if op.State != "rolled_back" || op.Reason != "role web: task exited with code 1 (gave up after 1 failed starts)" {
			t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
		}
		f.mu.Lock()
		live := string(f.spec)
		f.mu.Unlock()
		if !strings.Contains(live, strings.Repeat("a", 64)) || strings.Contains(live, strings.Repeat("b", 64)) {
			t.Fatalf("the previous version was not restored: %s", live)
		}
	})
}

func TestRoleThatStartsOnItsLastAttemptSucceeds(t *testing.T) {
	for _, tc := range []struct {
		attempts int
		state    string
	}{{3, "succeeded"}, {2, "failed"}} {
		t.Run(fmt.Sprint(tc.attempts), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newDiagFake()
				var polls atomic.Int32
				f.tasksFor = func(generation, image string) []engine.ServiceTask {
					// The role fails twice, then runs: Swarm replaced the failed task, and the third one is healthy.
					if polls.Add(1) <= 2 {
						return failedTasks(generation, int(polls.Load()))
					}
					tasks := failedTasks(generation, 2)
					return append(tasks, engine.ServiceTask{ID: "good", ContainerID: "c-good", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}, Image: image})
				}
				f.diagnose = exitedContainers(2, "starting")
				c, s := diagController(t, f)
				op := deployWeb(t, c, s, "first", "a", webManifest("1m", withStartAttempts(tc.attempts)))
				if op.State != tc.state {
					t.Fatalf("operation %s %q reason %q", op.State, op.Err, op.Reason)
				}
			})
		})
	}
}

func TestRecoveryRestoresTheSpecOfAnUpdateThatKedgrWasWatching(t *testing.T) {
	s := openDurableStore(t)
	ctx := context.Background()
	prior, _, err := s.Admit(ctx, state.Admission{RequestID: "prior", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, prior.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: "docker.io/example/web@sha256:" + strings.Repeat("a", 64), Manifest: testReleaseManifest(t)}}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "update", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	before := withDockerDefaults(json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"old"},"TaskTemplate":{"ContainerSpec":{"Image":"docker.io/example/web@sha256:` + strings.Repeat("a", 64) + `","Labels":{"kedgr.operation":"old"}}},"Mode":{"Replicated":{"Replicas":1}},"UpdateConfig":{"FailureAction":"rollback","Order":"start-first"}}`))
	desired := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"new"},"TaskTemplate":{"ContainerSpec":{"Image":"docker.io/example/web@sha256:` + strings.Repeat("b", 64) + `","Labels":{"kedgr.operation":"new"}},"RestartPolicy":{"Condition":"any","Delay":5000000000}},"Mode":{"Replicated":{"Replicas":1}},"UpdateConfig":{"FailureAction":"continue","Order":"start-first"}}`)
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "new", Before: before, Desired: desired}); err != nil {
		t.Fatal(err)
	}
	// The agent stopped while the update ran and Kedgr was still waiting for the new version: Swarm keeps replacing its
	// failing tasks, and the service carries the journaled target.
	e := dockerSpecs{&positiveEngine{spec: withDockerDefaults(storedAsDocker(desired))}}
	c := Controller{Engine: e, Hosts: hostOf(e), Store: s}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !sameSpec(e.spec, before) {
		t.Fatalf("service not restored: %s", e.spec)
	}
}

func TestStartAttemptWordingOfTheReason(t *testing.T) {
	if got := rolloutFallback(&errStartAttempts{Role: "web", Failed: 3, Limit: 3}); got.Code() != reason.RolloutStartAttemptsExhausted || got.Text() != "role web: gave up after 3 failed starts" {
		t.Fatalf("fallback %+v", got)
	}
	if got := rolloutFallback(fmt.Errorf("wrapped: %w", &errStartAttempts{Role: "web", Limit: 2})); got.Code() != reason.RolloutStartAttemptsExhausted || got.Text() != "role web: gave up after 2 failed starts" {
		t.Fatalf("wrapped fallback %+v", got)
	}
	tasks := []Diagnostic{{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(1), GaveUpAfter: 3}, {Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(1), GaveUpAfter: 3}}
	if got := failureReason(tasks, reason.Fixed(reason.RolloutFailed)).Text(); got != "role web: task exited with code 1 (gave up after 3 failed starts)" {
		t.Fatalf("reason %q", got)
	}
	retried := []Diagnostic{{Kind: "oneoff", Name: "migration_apply", ExitCode: exitCode(2), Attempts: 3}}
	if got := failureReason(retried, reason.Fixed(reason.RolloutFailed)).Text(); got != "migration apply exited with code 2 (after 3 attempts)" {
		t.Fatalf("reason %q", got)
	}
}

func TestFinalRolloutFallbackIsPublic(t *testing.T) {
	positive := []struct {
		name  string
		cause error
		code  reason.Code
		text  string
	}{
		{"finalInspection", finalRolloutFailure{kind: finalInspection}, reason.RolloutFinalVerificationUnavailable, "final verification unavailable"},
		{"finalIdentityChanged", finalRolloutFailure{kind: finalIdentityChanged}, reason.RolloutServiceIdentityChanged, "service identity changed during rollout"},
		{"finalSpecChanged", finalRolloutFailure{kind: finalSpecChanged}, reason.RolloutVerifiedServiceChanged, "service changed after verification"},
		{"finalHealth", finalRolloutFailure{kind: finalHealth}, reason.RolloutFinalHealthFailed, "final health verification failed"},
		{"finalDrain", finalRolloutFailure{kind: finalDrain}, reason.RolloutFinalDrainFailed, "final drain verification failed"},
		{"finalUpdateIncomplete", finalRolloutFailure{kind: finalUpdateIncomplete}, reason.RolloutUpdateIncomplete, "service update did not complete"},
		{"errServiceHealthDeadline", errServiceHealthDeadline, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy"},
		{"errUpdateDeadline", errUpdateDeadline, reason.RolloutUpdateDeadline, "deploy deadline exceeded before the service update completed"},
		{"errNativeUpdateIncomplete", errNativeUpdateIncomplete, reason.RolloutUpdateIncomplete, "service update did not complete"},
		{"errUpdatedServiceInspect", errUpdatedServiceInspect, reason.RolloutUpdatedInspectFailed, "updated service cannot be verified"},
		{"errUpdateStatus", errUpdateStatus, reason.RolloutUpdateStatusUnavailable, "update status unavailable"},
		{"errServiceInspectBeforeUpdate", errServiceInspectBeforeUpdate, reason.RolloutServiceInspectBeforeUpdate, "service inspection failed before update"},
		{"errServiceChangedBeforeUpdate", errServiceChangedBeforeUpdate, reason.RolloutServiceChangedBeforeUpdate, "service changed before update"},
		{"errPreviousUpdateUnsettled", errPreviousUpdateUnsettled, reason.RolloutPreviousUpdateUnsettled, "deploy deadline exceeded before the previous service update settled"},
		{"errServiceUpdateUncertain", errServiceUpdateUncertain, reason.RolloutServiceUpdateUncertain, "service update outcome is uncertain"},
		{"errServiceStatusUnavailable", errServiceStatusUnavailable, reason.RolloutServiceStatusUnavailable, "service status unavailable"},
		{"errServiceIdentityChanged", errServiceIdentityChanged, reason.RolloutServiceIdentityChanged, "service identity changed during rollout"},
		{"errVerifiedServiceChanged", errVerifiedServiceChanged, reason.RolloutVerifiedServiceChanged, "service changed after verification"},
		{"readiness unavailable", &readinessFailure{role: "web", unavailable: true}, reason.RolloutReadinessCheckUnavailable, "role web: readiness could not be checked on the network"},
		{"readiness wrong status", &readinessFailure{role: "web", port: 8080, want: 200, got: 503}, reason.RolloutReadinessWrongStatus, "role web: not ready: HTTP 503, want 200"},
		{"readiness no http", &readinessFailure{role: "web", port: 8080, want: 200}, reason.RolloutReadinessPortNoHTTP, "role web: not ready: port 8080 did not answer HTTP"},
	}
	for _, tc := range positive {
		t.Run(tc.name, func(t *testing.T) {
			for _, err := range []error{tc.cause, fmt.Errorf("wrapped: %w", tc.cause)} {
				got := rolloutFallback(err)
				if got.Code() != tc.code || got.Text() != tc.text {
					t.Errorf("fallback for %v = (%q, %q), want (%q, %q)", err, got.Code(), got.Text(), tc.code, tc.text)
				}
			}
		})
	}
	if got := rolloutFallback(errServiceHealthDeadline); got.Code() != reason.RolloutHealthDeadline || got.Text() != "deploy deadline exceeded before the task was healthy" {
		t.Fatalf("startup deadline fallback = %+v", got)
	}

	// Raw drain deadline, surplus, invalid final kind, and plain text lookalikes must fall back to RolloutFailed.
	generic := reason.Fixed(reason.RolloutFailed)
	for _, cause := range []error{
		nil,
		errServiceDrainDeadline,
		errSurplusRunning,
		finalRolloutFailure{},
		finalRolloutFailure{kind: 99},
		errors.New("service health deadline exceeded"),
		errors.New("update completion deadline exceeded"),
		errors.New("native update did not complete"),
		errors.New("updated service cannot be verified"),
		errors.New("update status unavailable"),
		errors.New("service drain deadline exceeded"),
		errors.New("service inspection failed before update"),
		errors.New("service changed before update"),
		errors.New("deploy deadline exceeded before the previous service update settled"),
		errors.New("service update outcome is uncertain"),
		errors.New("service status unavailable"),
		errors.New("service identity changed during rollout"),
		errors.New("service changed after verification"),
		errors.New("final verification unavailable"),
		errors.New("final health verification failed"),
		errors.New("final drain verification failed"),
		errors.New("service update did not complete"),
	} {
		if got := rolloutFallback(cause); got != generic {
			t.Errorf("rolloutFallback(%v) = %+v, want generic %+v", cause, got, generic)
		}
	}
	if got := (finalRolloutFailure{kind: 99}).Reason(); got != generic {
		t.Errorf("invalid finalRolloutFailure.Reason() = %+v, want %+v", got, generic)
	}
}

type failingCompensationEngine struct {
	*diagFake
	fail    func(context.Context) error
	inspect string
	mutated bool
}

func (f *failingCompensationEngine) InspectService(ctx context.Context, id string) (engine.ServiceSnapshot, error) {
	// Only compensation gets a longer budget than the candidate's one-minute rollout.
	if cutoff, ok := ctx.Deadline(); ok && time.Until(cutoff) > time.Minute {
		if f.inspect == "initial" || f.inspect == "confirmation" && f.mutated {
			return engine.ServiceSnapshot{}, f.fail(ctx)
		}
	}
	return f.diagFake.InspectService(ctx, id)
}

func (f *failingCompensationEngine) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	if strings.Contains(string(spec), strings.Repeat("a", 64)) {
		if f.inspect == "" {
			return f.fail(ctx)
		}
		f.mutated = true
	}
	return f.diagFake.UpdateService(ctx, id, version, spec, auth)
}

func (f *failingCompensationEngine) DeleteService(ctx context.Context, id string) error {
	if f.inspect == "" {
		return f.fail(ctx)
	}
	f.mutated = true
	return f.diagFake.DeleteService(ctx, id)
}

func TestFailedCompensationRecordsCategoryAndKeepsLock(t *testing.T) {
	for _, tc := range []struct {
		name     string
		category string
		status   int
		restore  bool
		fail     func(context.Context) error
	}{
		{"restore timeout", "timeout", 0, true, func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			<-ctx.Done()
			return ctx.Err()
		}},
		{"restore status", "status", http.StatusInternalServerError, true, func(context.Context) error {
			return fmt.Errorf("private docker error: %w", &engine.StatusError{Code: http.StatusInternalServerError})
		}},
		{"restore transport", "transport", 0, true, func(context.Context) error {
			return &net.OpError{Op: "dial", Err: errors.New("private docker error: connection refused")}
		}},
		{"remove status", "status", http.StatusInternalServerError, false, func(context.Context) error {
			return &engine.StatusError{Code: http.StatusInternalServerError}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				assertFailedCompensation(t, tc.restore, "", tc.fail, tc.category, tc.status)
			})
		})
	}
}

func TestFailedCompensationInspectionRecordsCategory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restore bool
		inspect string
	}{
		{"restore initial", true, "initial"},
		{"restore confirmation", true, "confirmation"},
		{"remove initial", false, "initial"},
		{"remove confirmation", false, "confirmation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if tc.inspect == "initial" {
					assertFailedCompensation(t, tc.restore, tc.inspect, func(ctx context.Context) error {
						ctx, cancel := context.WithTimeout(ctx, time.Second)
						defer cancel()
						<-ctx.Done()
						return ctx.Err()
					}, "timeout", 0)
					return
				}
				assertFailedCompensation(t, tc.restore, tc.inspect, func(context.Context) error {
					return fmt.Errorf("private docker error: %w", &engine.StatusError{Code: http.StatusInternalServerError})
				}, "status", http.StatusInternalServerError)
			})
		})
	}
}

func assertFailedCompensation(t *testing.T, restore bool, inspect string, fail func(context.Context) error, category string, status int) {
	t.Helper()
	f := newDiagFake()
	f.tasksFor = func(generation, image string) []engine.ServiceTask {
		if strings.Contains(image, strings.Repeat("b", 64)) {
			return failedTasks(generation, 2)
		}
		return []engine.ServiceTask{{ID: "good", ContainerID: "c-good", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}, Image: image}}
	}
	f.diagnose = exitedContainers(2, "starting")
	c, s := diagControllerWithStore(f, openDurableStore(t))
	want := "compensation: created service could not be removed"
	if restore {
		first := Request{DeployRequest: api.DeployRequest{RequestID: "first", App: "web", Version: "sha256:" + strings.Repeat("a", 64), Manifest: webManifest(testDeployTimeout, nil)}}
		if op := admitAndDrain(t, c, first); op.State != "succeeded" {
			t.Fatalf("first: %+v", op)
		}
		want = "compensation: restore update failed"
		if inspect != "" {
			want = "compensation: failed"
		}
	}
	var deadlineMS int64
	engine1 := &failingCompensationEngine{diagFake: f, inspect: inspect, fail: func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok {
			return errors.New("compensation has no recovery deadline")
		}
		deadlineMS = time.Until(deadline).Milliseconds()
		return fail(ctx)
	}}
	c.Engine = engine1
	c.Hosts = hostOf(engine1)
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil)).With("project", "proj", "environment", "test")
	c.Log = logger
	second := Request{DeployRequest: api.DeployRequest{RequestID: "second", App: "web", Version: "sha256:" + strings.Repeat("b", 64), Manifest: webManifest("1m", withStartAttempts(2))}}
	op := admitAndDrain(t, c, second)
	wantReason := "role web: task exited with code 1 (gave up after 2 failed starts)"
	if restore {
		wantReason = "role web: task exited with code 1 (gave up after 1 failed starts)"
	}
	if op.State != "recovery_required" || op.Reason != wantReason {
		t.Fatalf("operation: %+v", op)
	}
	lock, err := s.Lock(context.Background())
	if err != nil || lock.OperationID != op.ID {
		t.Fatalf("lock: %+v, %v", lock, err)
	}
	logged := output.String()
	diagnostics := storedDiagnostics(t, s, op.ID)
	public, err := json.Marshal(struct {
		Operation   state.Operation
		Diagnostics []Diagnostic
	}{op, diagnostics})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logged, "private docker error") || strings.Contains(string(public), "private docker error") {
		t.Fatalf("private Docker error leaked: log %q, public %s", logged, public)
	}
	records := localLogs(t, &output, want)
	if len(records) != 1 {
		t.Fatalf("want one compensation record, got %q", logged)
	}
	assertLocalOperation(t, records[0], op, "proj", "test", "admin", "")
	var wantStatus any
	if status != 0 {
		wantStatus = float64(status)
	}
	if record := records[0].attr; record["failure"] != category || record["status"] != wantStatus ||
		deadlineMS <= 0 || record["deadline_ms"] != float64(deadlineMS) {
		t.Errorf("compensation record = %v, want failure=%s status=%d (omitted if zero) deadline_ms=%d", record, category, status, deadlineMS)
	}
	found := false
	for _, d := range diagnostics {
		if d.Error == want {
			found = true
		}
	}
	if !found || !PublicMessage(want) {
		t.Fatalf("missing public compensation category in diagnostics: %+v", storedDiagnostics(t, s, op.ID))
	}
}

func TestCompensationReportsPreviousHealthDeadline(t *testing.T) {
	before := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":"old"}}}}`)
	s := openStore(t)
	seedUptimeRelease(t, s, dockerManifest(nil))
	engine2 := &positiveEngine{spec: before, unhealthy: true}
	c := Controller{Engine: engine2, Hosts: hostOf(engine2), Store: s}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		err := c.restoreUpdate(ctx, "web", state.Intent{Role: "web", Name: "svc", ServiceID: "id", Before: before})
		if got := compensationMessages(err); len(got) != 1 || got[0] != "compensation: previous release did not become healthy before the deadline" {
			t.Fatalf("category %v, error %v", got, err)
		}
	})
}

func TestCompensationReportsReplacedService(t *testing.T) {
	live := json.RawMessage(`{"Name":"svc","version":"replacement"}`)
	e := &positiveEngine{spec: live}
	c := Controller{Engine: e, Hosts: hostOf(e)}
	err := c.restoreUpdate(context.Background(), "web", state.Intent{Name: "svc", ServiceID: "old-id", Before: json.RawMessage(`{"Name":"svc","version":"old"}`)})
	if got := compensationMessages(err); len(got) != 1 || got[0] != "compensation: service changed outside Kedgr" {
		t.Fatalf("category %v, error %v", got, err)
	}
	if attrs := compensationAttributes(err); len(attrs) != 0 {
		t.Fatalf("replaced service reported a Docker request failure: %v", attrs)
	}
	if string(e.spec) != string(live) {
		t.Fatalf("replaced service was modified: %s", e.spec)
	}
}

func TestRolloutFailureOmitsReadyUptimeSibling(t *testing.T) {
	f := newDiagFake()
	c, s := diagController(t, f)
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "uptime-failure", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
		if err != nil {
			t.Fatal(err)
		}
		f.spec, err = json.Marshal(map[string]any{"TaskTemplate": map[string]any{"ContainerSpec": map[string]any{"Labels": map[string]string{"kedgr.operation": op.ID}}}})
		if err != nil {
			t.Fatal(err)
		}
		const threshold = 20 * time.Second
		ready := runningTask("ready", op.ID)
		ready.RunningSince = time.Now().Add(-threshold)
		failed := failedTasks(op.ID, 1)[0]
		failed.ServiceID = "id"
		f.tasksFor = func(_, _ string) []engine.ServiceTask { return []engine.ServiceTask{ready, failed} }
		f.diagnose = exitedContainers(1, "none")
		f.diagnose[ready.ContainerID] = engine.ContainerDiagnosis{State: "running", Health: "none"}
		f.tails = map[string]string{ready.ContainerID: "worker running", failed.ContainerID: "worker exited"}
		work := []roleWork{
			{intent: state.Intent{Role: "ready", Name: "ready", ServiceID: ready.ServiceID, Uptime: threshold}},
			{intent: state.Intent{Role: "failed", Name: "failed", ServiceID: failed.ServiceID, Uptime: threshold}},
		}
		r := c.recordRolloutFailure(ctx, op.ID, work, reason.Fixed(reason.RolloutFailed), nil)
		evidence := storedDiagnostics(t, s, op.ID)
		if r.Text() != "role failed: task exited with code 1" || len(evidence) != 1 || evidence[0].Role != "failed" ||
			f.callIndex("Diagnose:"+ready.ContainerID) != -1 || f.callIndex("LogTail:"+ready.ContainerID) != -1 {
			t.Fatalf("reason %q, evidence %+v, calls %v", r.Text(), evidence, f.calls)
		}
	})
}

type interruptedDiagnosticsEngine struct {
	*boundFake
	diagnostics *diagFake
	tasks       map[string][]engine.ServiceTask
}

func (f *interruptedDiagnosticsEngine) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	return f.tasks[id], nil
}
func (f *interruptedDiagnosticsEngine) DiagnoseContainer(ctx context.Context, id string) (engine.ContainerDiagnosis, error) {
	return f.diagnostics.DiagnoseContainer(ctx, id)
}
func (f *interruptedDiagnosticsEngine) LogTail(ctx context.Context, id string, lines, maxBytes int) (string, bool, error) {
	return f.diagnostics.LogTail(ctx, id, lines, maxBytes)
}

func TestInterruptedRolloutOmitsReadyUptimeSibling(t *testing.T) {
	s := openDurableStore(t)
	docker := &interruptedDiagnosticsEngine{boundFake: &boundFake{}, diagnostics: newDiagFake()}
	c := Controller{Engine: docker, Hosts: hostOf(docker), Store: s, Environment: "test"}
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "interrupted", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
		if err != nil {
			t.Fatal(err)
		}
		m := uptimeManifest("20s", "1m")
		m.Apps["web"].Roles["worker"] = m.Apps["web"].Roles["web"]
		req := Request{DeployRequest: api.DeployRequest{App: "web", Manifest: m}}
		d := deployRun{opID: op.ID, prepared: preparedPlan{Request: req}}
		for ordinal, role := range []string{"worker", "web"} {
			if !c.planRoleWork(ctx, &d, engine.Image{}, nil, ordinal, role, 1) {
				t.Fatalf("plan %s: %s", role, d.outcome.Public.Category().Text())
			}
			intent := d.work[ordinal].intent
			if err := s.RecordIntent(ctx, op.ID, intent); err != nil {
				t.Fatal(err)
			}
			docker.add(role, intent.Desired)
			receipt := json.RawMessage(fmt.Sprintf(`{"id":%q,"spec":%s}`, role, intent.Desired))
			phase := "observed"
			if role == "worker" {
				phase = "verified"
			}
			if err := s.MarkStep(ctx, op.ID, ordinal, phase, receipt); err != nil {
				t.Fatal(err)
			}
		}
		worker := runningTask("worker", op.ID)
		worker.RunningSince = time.Now().Add(-20 * time.Second)
		failed := failedTasks(op.ID, 1)[0]
		docker.tasks = map[string][]engine.ServiceTask{
			"worker": onService("worker", worker),
			"web":    onService("web", failed),
		}
		logs := docker.diagnostics
		logs.diagnose = exitedContainers(1, "none")
		logs.diagnose[worker.ContainerID] = engine.ContainerDiagnosis{State: "running", Health: "none"}
		logs.tails = map[string]string{worker.ContainerID: "worker running", failed.ContainerID: "failed sibling output"}

		if err := c.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := s.Operation(ctx, op.ID)
		evidence := storedDiagnostics(t, s, op.ID)
		if err != nil || got.State != "interrupted" || got.Reason != "role web: task exited with code 1" ||
			len(evidence) != 1 || evidence[0].Role != "web" || evidence[0].Logs != "failed sibling output" ||
			logs.callIndex("LogTail:"+failed.ContainerID) < 0 || logs.callIndex("LogTail:"+worker.ContainerID) >= 0 {
			t.Fatalf("recovery %s reason %q (%v), evidence %+v, calls %v", got.State, got.Reason, err, evidence, logs.calls)
		}
	})
}

func TestRolloutDiagnosticsKeepExitedContainerWithRetainedHealth(t *testing.T) {
	f := newDiagFake()
	c, s := diagController(t, f)
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "retained-health", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
		if err != nil {
			t.Fatal(err)
		}
		f.spec = json.RawMessage(fmt.Sprintf(`{"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":%q}}}}`, op.ID))
		task := runningTask("web", op.ID)
		f.tasksFor = func(_, _ string) []engine.ServiceTask { return onService("id", task) }
		f.diagnose = map[string]engine.ContainerDiagnosis{task.ContainerID: {State: "exited", Health: "healthy", ExitCode: 1}}
		f.tails = map[string]string{task.ContainerID: "exited after passing its check"}

		work := []roleWork{{intent: state.Intent{Role: "web", Name: "web", ServiceID: "id"}}}
		r := c.recordRolloutFailure(ctx, op.ID, work, reason.Fixed(reason.RolloutFailed), nil)
		evidence := storedDiagnostics(t, s, op.ID)
		if r.Text() != "role web: task exited with code 1" || len(evidence) != 1 || evidence[0].Logs != f.tails[task.ContainerID] ||
			evidence[0].ExitCode == nil || *evidence[0].ExitCode != 1 {
			t.Fatalf("reason %q, evidence %+v, calls %v", r.Text(), evidence, f.calls)
		}
	})
}

func TestRolloutFailureKeepsHistoryWithoutBlamingRecoveredRole(t *testing.T) {
	for _, tc := range []struct {
		name   string
		slot   uint64
		gaveUp *errStartAttempts
		want   string
	}{
		{"full coverage", 7, nil, "role web: task exited with code 1"},
		{"only one distinct slot", 2, nil, "role worker: task exited with code 1; role web: task exited with code 1"},
		{"attempts exhausted with full coverage", 7, &errStartAttempts{Role: "worker", Failed: 1, Limit: 1},
			"role worker: task exited with code 1 (gave up after 1 failed starts); role web: task exited with code 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDiagFake()
			c, s := diagControllerWithStore(f, openDurableStore(t))
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				op, _, err := s.Admit(ctx, state.Admission{RequestID: "recovered", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
				if err != nil {
					t.Fatal(err)
				}
				f.spec = json.RawMessage(fmt.Sprintf(`{"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":%q}}}}`, op.ID))
				const threshold = 20 * time.Second
				first, second := runningTask("replacement", op.ID), runningTask("second", op.ID)
				first.Slot, second.Slot = 2, tc.slot
				first.RunningSince = time.Now().Add(-threshold)
				second.RunningSince = first.RunningSince
				exits := failedTasks(op.ID, 2)
				exits[0].Slot = first.Slot
				f.tasksFor = func(_, _ string) []engine.ServiceTask {
					return append(onService("worker", first, second, exits[0]), onService("web", exits[1])...)
				}
				f.diagnose = exitedContainers(2, "none")
				f.tails = map[string]string{"c1": "worker's earlier exit", "c2": "failing sibling output"}
				work := []roleWork{
					{intent: state.Intent{Role: "worker", Name: "worker", ServiceID: "worker", Uptime: threshold, Desired: json.RawMessage(`{"Mode":{"Replicated":{"Replicas":2}}}`)}, replicas: 2},
					{intent: state.Intent{Role: "web", Name: "web", ServiceID: "web", Uptime: threshold, Desired: json.RawMessage(`{"Mode":{"Replicated":{"Replicas":1}}}`)}, replicas: 1},
				}

				fallback := reason.Fixed(reason.RolloutFailed)
				if tc.gaveUp != nil {
					fallback = rolloutFallback(tc.gaveUp)
				}
				r := c.recordRolloutFailure(ctx, op.ID, work, fallback, tc.gaveUp)
				evidence := storedDiagnostics(t, s, op.ID)
				if len(evidence) != 2 || evidence[0].Role != "worker" || evidence[0].Logs != f.tails["c1"] ||
					evidence[0].ExitCode == nil || *evidence[0].ExitCode != 1 || evidence[1].Role != "web" || evidence[1].Logs != f.tails["c2"] {
					t.Fatalf("missing exit evidence: %+v", evidence)
				}
				if r.Text() != tc.want {
					t.Fatalf("reason %q, want %q", r.Text(), tc.want)
				}
			})
		})
	}
}

// The store has one connection, so a write that holds it past diagnosticStoreTimeout loses the evidence.
func TestLostDiagnosticsAreLogged(t *testing.T) {
	for _, tc := range []struct {
		name        string
		busy        time.Duration
		unencodable bool
		category    string
		stored      int
	}{
		{name: "stored", stored: 1},
		{name: "store busy", busy: diagnosticStoreTimeout + time.Second, category: "deadline_exceeded"},
		{name: "unencodable item", unencodable: true, category: "encoding_failed", stored: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openStore(t)
				ctx := context.Background()
				op, _, err := s.Admit(ctx, state.Admission{RequestID: "deploy", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				actor := state.Actor{ID: "admin"}
				if err = s.CreateToken(ctx, actor, state.Token{Name: "ci", Digest: strings.Repeat("a", 64), Scope: "admin", Created: time.Now()}); err != nil {
					t.Fatal(err)
				}
				// A revoke's guard runs inside its transaction, so it holds the connection.
				held, released := make(chan struct{}), make(chan error, 1)
				keep := errors.New("keep the token")
				go func() {
					released <- s.RevokeToken(ctx, actor, "ci", func([]state.Token) error {
						close(held)
						<-time.After(tc.busy)
						return keep
					})
				}()
				<-held
				var log lockedBuffer
				c := &Controller{Store: s, Environment: "test", Log: slog.New(slog.NewJSONHandler(&log, nil))}
				d := []Diagnostic{{Kind: "oneoff", Name: "pre_hook", Error: "canary-error", Logs: "canary-logs", Captured: time.Now().UTC()}}
				if tc.unencodable {
					// encoding/json refuses a year past 9999.
					d = append(d, Diagnostic{Kind: "oneoff", Name: "canary-name", Captured: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)})
				}

				c.storeDiagnostics(logctx.With(ctx, c.OperationLogger(op)), op.ID, d)

				if err := <-released; !errors.Is(err, keep) {
					t.Fatalf("revoke: %v", err)
				}
				if got := storedDiagnostics(t, s, op.ID); len(got) != tc.stored {
					t.Fatalf("stored %d diagnostics, want %d", len(got), tc.stored)
				}
				out := strings.TrimSpace(log.String())
				if tc.category == "" {
					if out != "" {
						t.Fatalf("log %q, want none", out)
					}
					return
				}
				var line struct {
					Level       string `json:"level"`
					OperationID string `json:"operation_id"`
					Category    string `json:"error_category"`
					Unencodable int    `json:"unencodable_items"`
				}
				if strings.Count(out, "\n") != 0 || json.Unmarshal([]byte(out), &line) != nil {
					t.Fatalf("log %q, want one line", out)
				}
				wantUnencodable := 0
				if tc.unencodable {
					wantUnencodable = 1
				}
				if line.Level != "WARN" || line.OperationID != op.ID || line.Category != tc.category || line.Unencodable != wantUnencodable {
					t.Errorf("log line %+v", line)
				}
				if strings.Contains(out, "canary") {
					t.Errorf("log carries evidence: %s", out)
				}
			})
		})
	}
}
