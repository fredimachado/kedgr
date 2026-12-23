package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/dialtest"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

func runtimeConfig(t *testing.T) (Shared, Config) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	c := Config{Project: "demo", Environment: "lab", Listen: "127.0.0.1:19501", StateDir: dir, KeyFile: key,
		Tokens: []Token{{Name: "reader", Digest: Digest(apReadToken), Scope: "read"}}}
	return Shared{Engine: engine.New(filepath.Join(dir, "missing.sock"), "test", nil)}, c
}

func TestARuntimeServesItsEnvironmentAndCloseReleasesTheState(t *testing.T) {
	sh, c := runtimeConfig(t)
	r, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background()); err != nil {
		r.Close()
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r.Handler.ServeHTTP(w, newGet("/v1/projects/demo/environments/lab/agent", apReadToken))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"environment":"lab"`) {
		t.Errorf("agent: %d %s", w.Code, w.Body.String())
	}
	r.Close()
	s, err := state.Open(c.StateDir, c.KeyFile, c.Environment)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// closedRuntime closes r and fails the test if Close does not return: a Close that waits for a worker that was never
// started would hang the agent's exit.
func closedRuntime(t *testing.T, r *Runtime) {
	t.Helper()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		r.Close()
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
}

func openableState(t *testing.T, c Config) {
	t.Helper()
	s, err := state.Open(c.StateDir, c.KeyFile, c.Environment)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestCloseWithoutStartReleasesTheState(t *testing.T) {
	sh, c := runtimeConfig(t)
	r, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	closedRuntime(t, r)
	openableState(t, c)
}

func TestCloseAfterAFailedStartReleasesTheState(t *testing.T) {
	sh, c := runtimeConfig(t)
	r, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Start(ctx); err == nil || err.Error() != "deployment recovery failed" {
		t.Fatalf("start with a cancelled context: %v", err)
	}
	closedRuntime(t, r)
	openableState(t, c)
}

func TestDeployFinishingAfterRuntimeCloseCannotStartAlert(t *testing.T) {
	testDeployAlertDuringDrain(t, false)
}

func TestDeployFinishingWithinShutdownGraceSendsOneAlert(t *testing.T) {
	testDeployAlertDuringDrain(t, true)
}

type heldReportObserver struct {
	deploy.Observer
	mayReturn <-chan struct{}
}

func (o heldReportObserver) OperationEnded(ctx context.Context, e deploy.OperationEvent) {
	o.Observer.OperationEnded(ctx, e)
	<-o.mayReturn
}

func testDeployAlertDuringDrain(t *testing.T, withinGrace bool) {
	t.Helper()
	s := openIngressStore(t)
	if err := s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "TELEGRAM_BOT_TOKEN"}, []byte(reportsBotToken)); err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{
		Project: "demo", Network: "overlay",
		Apps: map[string]manifest.App{
			"web": {Kind: "image", Image: "example/web", Roles: map[string]manifest.Role{"main": {Health: &manifest.Health{Test: []string{"CMD", "true"}}}}},
		},
		Alerts: &manifest.Alerts{Deploys: "all", Telegram: &manifest.Telegram{BotTokenSecret: "TELEGRAM_BOT_TOKEN", ChatID: "1"}},
	}
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		attemptMayFinish := make(chan struct{})
		finishAttempt := sync.OnceFunc(func() { close(attemptMayFinish) })
		attemptStarted := make(chan time.Time, 1)
		cfg := monitoringConfig("http://telegram.invalid")
		cfg.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			attempts.Add(1)
			if withinGrace {
				select {
				case attemptStarted <- time.Now():
				default:
				}
				<-attemptMayFinish
			}
			return dialtest.Dial(ctx, network, dialtest.Refused)
		}
		created, finish := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(finish) })
		reports := NewReports(cfg, s, nil)
		engine1 := &monitorDeployEngine{created: created, finish: finish}
		c := &deploy.Controller{Store: s, Environment: "lab", Observer: reports, Engine: engine1, Hosts: hostOf(engine1)}
		operationMayReturn := make(chan struct{})
		finishOperation := sync.OnceFunc(func() { close(operationMayReturn) })
		if withinGrace {
			// Hold Drain until the sender is known to be blocked inside its attempt.
			c.Observer = heldReportObserver{Observer: reports, mayReturn: operationMayReturn}
		}
		rt := &Runtime{deployment: c, reports: reports}
		runtimeCtx := rt.startContext(t.Context())
		var closed chan struct{}
		defer func() {
			release()
			finishOperation()
			finishAttempt()
			if closed != nil {
				<-closed
			}
			if err := c.Drain(context.Background()); err != nil {
				t.Error(err)
			}
			reports.Wait()
		}()
		op, admitted, err := c.Admit(t.Context(), deploy.Actor{ID: "ci", Admin: true}, deploy.Request{DeployRequest: api.DeployRequest{
			RequestID: "late-deploy", App: "web", Version: "sha256:" + strings.Repeat("a", 64), Manifest: m,
		}})
		if err != nil || !admitted {
			t.Fatalf("admit deploy: admitted %v, error %v", admitted, err)
		}
		select {
		case <-created:
		case <-time.After(time.Minute):
			t.Fatal("deploy did not reach the blocked service creation")
		}
		started := time.Now()
		if withinGrace {
			closed = make(chan struct{})
			go func() {
				defer close(closed)
				rt.Close()
			}()
			synctest.Wait()
			if runtimeCtx.Err() == nil {
				t.Fatal("shutdown did not start")
			}
			release()
			var attemptAt time.Time
			select {
			case attemptAt = <-attemptStarted:
				if elapsed := attemptAt.Sub(started); elapsed >= operationGrace {
					t.Fatalf("alert attempt started after %s, want it during the shutdown grace", elapsed)
				}
			case <-closed:
				t.Fatalf("alert connection attempts during shutdown grace = %d, want 1", attempts.Load())
			case <-time.After(time.Minute):
				t.Fatal("deploy did not reach the alert attempt during shutdown")
			}
			finishOperation()
			synctest.Wait()
			select {
			case <-closed:
				t.Fatal("Close returned before the alert attempt finished")
			default:
			}
			finishAttempt()
			select {
			case <-closed:
			case <-time.After(time.Minute):
				t.Fatal("Close did not join the alert sender")
			}
			if n, elapsed := attempts.Load(), time.Since(attemptAt); n != 1 || !rt.opsEnded || elapsed != 0 {
				t.Errorf("Close returned %s after the first attempt with attempts = %d and operations ended = %v, want 0s, 1 and true", elapsed, n, rt.opsEnded)
			}
			return
		}
		rt.Close()
		if elapsed := time.Since(started); elapsed != operationGrace || rt.opsEnded {
			t.Fatalf("Close returned after %s with operations ended = %v, want %s and a running deploy", elapsed, rt.opsEnded, operationGrace)
		}
		release()
		if err := c.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		reports.Wait()
		got, err := s.Operation(t.Context(), op.ID)
		if err != nil || got.State != "succeeded" {
			t.Fatalf("deploy state after release = %q, error %v, want succeeded", got.State, err)
		}
		if n := attempts.Load(); n != 0 {
			t.Errorf("alert connection attempts after Close = %d, want 0", n)
		}
	})
}

func TestOpenRuntimeRefusesAConfigWithoutState(t *testing.T) {
	sh, c := runtimeConfig(t)
	for _, paths := range [][2]string{{"", ""}, {c.StateDir, ""}, {"", c.KeyFile}} {
		cfg := c
		cfg.StateDir, cfg.KeyFile = paths[0], paths[1]
		if r, err := OpenRuntime(sh, cfg); err == nil || err.Error() != "a hosted environment needs state_dir and key_file" {
			if r != nil {
				r.Close()
			}
			t.Fatalf("state paths %q: %v", paths, err)
		}
	}
}

type runtimeCheck struct{}

func (runtimeCheck) Name() string            { return "runtime-test" }
func (runtimeCheck) Interval() time.Duration { return time.Hour }
func (runtimeCheck) Failures() int           { return 1 }
func (runtimeCheck) Successes() int          { return 1 }
func (runtimeCheck) Run(context.Context) monitor.Result {
	return monitor.Result{State: monitor.Warning}
}

func TestOpenRuntimeStartsNothing(t *testing.T) {
	sh, c := runtimeConfig(t)
	var mu sync.Mutex
	var lines []string
	sh.Log = testMessageLogger(func(line string) { mu.Lock(); defer mu.Unlock(); lines = append(lines, line) })
	var requestLogger *slog.Logger
	c.clusterCheckRows = func(ctx context.Context) ([]clusterCheckRow, error) {
		requestLogger = logctx.From(ctx, nil)
		return nil, nil
	}
	r, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.deployment.Store.Checks(context.Background())
	if err != nil || len(rows) != 0 {
		t.Fatalf("checks before start: %+v %v", rows, err)
	}
	mu.Lock()
	if len(lines) != 0 {
		t.Errorf("log before start: %v", lines)
	}
	mu.Unlock()
	// The notifier runs only after the monitor has recorded this check's warning.
	recorded := make(chan struct{})
	var once sync.Once
	var workerLogger *slog.Logger
	r.monitoring.mon.Checks = func(context.Context) []monitor.Check { return []monitor.Check{runtimeCheck{}} }
	r.monitoring.mon.Notifier = func(ctx context.Context) (monitor.Notifier, time.Duration, error) {
		once.Do(func() {
			workerLogger = logctx.From(ctx, nil)
			close(recorded)
		})
		return nil, 0, nil
	}
	ctx := logctx.With(t.Context(), sh.Log)
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	<-recorded
	if workerLogger != r.log {
		t.Error("standalone worker did not inherit the environment logger")
	}
	w := httptest.NewRecorder()
	req := newGet(c.ID().APIPath()+"cluster/checks", apReadToken)
	r.Handler.ServeHTTP(w, req.WithContext(ctx))
	if w.Code != http.StatusOK || requestLogger != r.log {
		t.Errorf("runtime request did not receive the environment logger, status %d", w.Code)
	}
	rows, err = r.deployment.Store.Checks(context.Background())
	if err != nil || len(rows) != 1 || rows[0].Name != "runtime-test" {
		t.Fatalf("checks after start: %+v %v", rows, err)
	}
}

func TestOpenRuntimeFailsOnAWrongKeyAndHoldsNoLock(t *testing.T) {
	sh, c := runtimeConfig(t)
	s, err := state.Open(c.StateDir, c.KeyFile, c.Environment)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	wrong := filepath.Join(c.StateDir, "wrong")
	if err := os.WriteFile(wrong, []byte(strings.Repeat("x", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := c
	cfg.KeyFile = wrong
	if r, err := OpenRuntime(sh, cfg); !errors.Is(err, state.ErrWrongKey) {
		if r != nil {
			r.Close()
		}
		t.Fatalf("wrong key: %v", err)
	}
	s, err = state.Open(c.StateDir, c.KeyFile, c.Environment)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestRecoveryRetryOnlyForRequired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var calls, recovered atomic.Int32
		active := func(context.Context) (state.Operation, error) {
			if calls.Add(1) == 1 {
				return state.Operation{State: "running"}, nil
			}
			return state.Operation{State: "recovery_required"}, nil
		}
		recover := func(context.Context) error {
			recovered.Add(1)
			cancel()
			// Let another virtual ticker interval pass before recovery returns.
			ready := make(chan time.Time, 1)
			time.AfterFunc(5*time.Millisecond, func() { ready <- time.Now() })
			<-ready
			return nil
		}
		retryRecovery(ctx, time.Millisecond, active, recover)
		if calls.Load() < 2 {
			t.Fatal("retried a running operation")
		}
		if n := recovered.Load(); n != 1 {
			t.Fatalf("recovered %d times, want once", n)
		}
	})
}

func TestRecoveryNoticeNamesResolveCommand(t *testing.T) {
	if got := recoveryNotice("op1"); !strings.Contains(got, "kedgr recovery resolve op1 -m REASON") {
		t.Fatalf("notice with id: %q", got)
	}
	if got := recoveryNotice(""); !strings.Contains(got, "kedgr recovery resolve OPERATION_ID -m REASON") || strings.Contains(got, "\n") {
		t.Fatalf("notice without id: %q", got)
	}
}

type stalledStartupService struct {
	deployEngineHost
	live     json.RawMessage
	timedOut atomic.Bool
}

func (f *stalledStartupService) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	return engine.ServiceSnapshot{ID: "id", Spec: f.live}, nil
}

func (f *stalledStartupService) UpdateService(ctx context.Context, _ string, _ uint64, _ json.RawMessage, _ *engine.RegistryAuth) error {
	return f.waitForDeadline(ctx)
}

func (f *stalledStartupService) DeleteService(ctx context.Context, _ string) error {
	return f.waitForDeadline(ctx)
}

func (f *stalledStartupService) waitForDeadline(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("service mutation has no deadline")
	}
	<-ctx.Done()
	f.timedOut.Store(errors.Is(ctx.Err(), context.DeadlineExceeded))
	return ctx.Err()
}

func TestStartupRecordsRecoveryRequiredAfterRestoreDeadline(t *testing.T) {
	sh, cfg := runtimeConfig(t)
	synctest.Test(t, func(t *testing.T) {
		rt, err := OpenRuntime(sh, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		ctx := t.Context()
		s := rt.deployment.Store
		prior, _, err := s.Admit(ctx, state.Admission{RequestID: "prior", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		const oldImage = "docker.io/example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		if err := s.Finish(ctx, prior.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: oldImage, Manifest: json.RawMessage(`{}`)}}); err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "interrupted", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		before := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"` + oldImage + `"}}}`)
		desired := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"candidate"}}`)
		if err := s.RecordIntent(ctx, op.ID, state.Intent{Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Before: before, Desired: desired}); err != nil {
			t.Fatal(err)
		}
		f := &stalledStartupService{deployEngineHost: bothOf(sh.Engine), live: desired}
		rt.deployment.Engine = f
		rt.deployment.Hosts = hostOf(f)
		startErr := rt.Start(ctx)
		if !f.timedOut.Load() {
			t.Fatal("restore update did not exhaust the startup deadline")
		}
		got, readErr := s.Operation(ctx, op.ID)
		if startErr != nil || readErr != nil || got.State != "recovery_required" {
			t.Fatalf("Start error = %v, operation state = %q (%v), want successful start with recovery_required", startErr, got.State, readErr)
		}
	})
}

// slowStopService is a service whose surplus task keeps running for grace after the replica count is restored.
type slowStopService struct {
	deployEngineHost
	mu       sync.Mutex
	live     engine.ServiceSnapshot
	grace    time.Duration
	restored time.Time
	restores int
}

func (f *slowStopService) InspectService(_ context.Context, service string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if service != "svc" && service != f.live.ID {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: http.StatusNotFound}
	}
	return f.live, nil
}

func (f *slowStopService) UpdateService(_ context.Context, id string, version uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.live.ID {
		return &engine.StatusError{Code: http.StatusNotFound}
	}
	if version != f.live.Version {
		return engine.ErrServiceVersionConflict
	}
	f.live.Version++
	f.live.Spec = spec
	f.restored = time.Now()
	f.restores++
	return nil
}

func (f *slowStopService) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.live.ID {
		return nil, &engine.StatusError{Code: http.StatusNotFound}
	}
	task := func(id string, slot uint64) engine.ServiceTask {
		return engine.ServiceTask{ID: id, ServiceID: "id", ContainerID: "c-" + id, Slot: slot, State: "running", DesiredState: "running", Labels: map[string]string{"kedgr.operation": "deploy1"}}
	}
	surplus := task("added", 2)
	if !f.restored.IsZero() {
		surplus.DesiredState = "remove"
		if time.Since(f.restored) >= f.grace {
			surplus.State = "shutdown"
		}
	}
	return []engine.ServiceTask{task("kept", 1), surplus}, nil
}

func (f *slowStopService) InspectContainerHealth(context.Context, string) (string, error) {
	return "healthy", nil
}

func TestInterruptedScaleRecoversWhileTheAgentRuns(t *testing.T) {
	sh, cfg := runtimeConfig(t)
	synctest.Test(t, func(t *testing.T) {
		rt, err := OpenRuntime(sh, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		ctx := t.Context()
		s := rt.deployment.Store
		const image = "docker.io/example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		prior, _, err := s.Admit(ctx, state.Admission{RequestID: "prior", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, prior.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: image, Manifest: json.RawMessage(`{}`)}}); err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "interrupted", ActorID: "a", Kind: "scale", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		spec := func(replicas int) json.RawMessage {
			return json.RawMessage(fmt.Sprintf(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"%s","Labels":{"kedgr.operation":"deploy1"}}},"Mode":{"Replicated":{"Replicas":%d}}}`, image, replicas))
		}
		if err := s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 1, Kind: "update", Role: "web", Name: "svc", ServiceID: "id", SeenVersion: 9, Generation: op.ID, Before: spec(1), Desired: spec(2)}); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkStep(ctx, op.ID, 1, "issued", json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
		f := &slowStopService{deployEngineHost: bothOf(sh.Engine), live: engine.ServiceSnapshot{ID: "id", Version: 10, Spec: spec(2)}, grace: 45 * time.Second}
		rt.deployment.Engine = f
		rt.deployment.Hosts = hostOf(f)

		if err := rt.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Operation(ctx, op.ID); err != nil || got.State != "recovery_required" {
			t.Fatalf("after the startup recovery = %q (%v), want recovery_required while the surplus task stops", got.State, err)
		}
		<-time.After(time.Minute)
		if got, err := s.Operation(ctx, op.ID); err != nil || got.State != "interrupted" {
			t.Errorf("a minute later = %q (%v), want interrupted", got.State, err)
		}
		if lock, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("lock = %+v (%v), want none", lock, err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.restores != 1 {
			t.Errorf("restores = %d, want 1", f.restores)
		}
	})
}

func TestStartupRecordsInterruptedAfterServiceDeleteDeadline(t *testing.T) {
	for _, kind := range []string{"remove", "destroy"} {
		t.Run(kind, func(t *testing.T) {
			sh, cfg := runtimeConfig(t)
			synctest.Test(t, func(t *testing.T) {
				rt, err := OpenRuntime(sh, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer rt.Close()
				ctx := t.Context()
				s := rt.deployment.Store
				op, _, err := s.Admit(ctx, state.Admission{RequestID: "interrupted", ActorID: "a", Kind: kind, App: "web", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				live := json.RawMessage(`{"Name":"svc"}`)
				intent := state.Intent{Kind: "remove_service", Role: "web", Name: "svc", ServiceID: "id", Before: live, Desired: json.RawMessage(`{}`)}
				if err := s.RecordIntent(ctx, op.ID, intent); err != nil {
					t.Fatal(err)
				}
				f := &stalledStartupService{deployEngineHost: bothOf(sh.Engine), live: live}
				rt.deployment.Engine = f
				rt.deployment.Hosts = hostOf(f)
				startErr := rt.Start(ctx)
				if !f.timedOut.Load() {
					t.Fatal("service delete did not exhaust the startup deadline")
				}
				got, readErr := s.Operation(ctx, op.ID)
				if startErr != nil || readErr != nil || got.State != "interrupted" {
					t.Fatalf("Start error = %v, operation state = %q (%v), want successful start with interrupted", startErr, got.State, readErr)
				}
			})
		})
	}
}

func TestRestartScopesPendingRecoveryNotice(t *testing.T) {
	sh, c := runtimeConfig(t)
	ctx := t.Context()
	s, err := state.Open(c.StateDir, c.KeyFile, c.Environment)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "pending", ActorID: "id-ci", ActorName: "ci", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIntent(ctx, op.ID, state.Intent{Kind: "fixture-unresolved", Desired: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, state.Outcome{State: "recovery_required"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	var output bytes.Buffer
	sh.Log = slog.New(slog.NewJSONHandler(&output, nil)).With("fixture", true, "attempt", 1)
	rt, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	startErr := rt.Start(ctx)
	rt.Close()
	if startErr != nil {
		t.Fatal(startErr)
	}
	var notices int
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["msg"] != recoveryNotice(op.ID) {
			continue
		}
		notices++
		for key, want := range map[string]string{
			"project": c.Project, "environment": c.Environment, "operation_id": op.ID,
			"operation_kind": op.Kind, "actor": op.ActorName,
		} {
			if record[key] != want || bytes.Count(line, []byte(`"`+key+`":`)) != 1 {
				t.Errorf("recovery instruction needs one %s=%q: %s", key, want, line)
			}
		}
	}
	if notices != 1 {
		t.Errorf("got %d recovery instructions, want one: %s", notices, output.String())
	}
}
