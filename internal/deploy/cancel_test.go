package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// cancelFake is the diagnostics fake with the waits a cancel interrupts: a pull that never ends, a command that runs until it is
// released or its container is stopped, and tasks of the new version that never become healthy.
type cancelFake struct {
	*diagFake
	pullBlocks  bool
	pulling     chan struct{}
	pullOnce    sync.Once
	waiting     chan string   // the name of each container whose wait began
	release     chan struct{} // closed to let the commands exit
	releaseOnce sync.Once
}

func newCancelFake() *cancelFake {
	return &cancelFake{diagFake: newDiagFake(), pulling: make(chan struct{}), waiting: make(chan string, 16), release: make(chan struct{})}
}
func (f *cancelFake) releaseCommands() { f.releaseOnce.Do(func() { close(f.release) }) }
func (f *cancelFake) RemoveContainer(_ context.Context, id string) error {
	f.record("RemoveContainer:" + id)
	return nil
}
func (f *cancelFake) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	if f.pullBlocks {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return f.diagFake.InspectImage(ctx, ref)
}
func (f *cancelFake) PullImage(ctx context.Context, _ string, _ *engine.RegistryAuth) error {
	f.pullOnce.Do(func() { close(f.pulling) })
	<-ctx.Done()
	return ctx.Err()
}
func (f *cancelFake) WaitContainer(ctx context.Context, id string) (int, error) {
	f.waiting <- id
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-f.release:
	}
	return f.diagFake.WaitContainer(ctx, id)
}

func cancelController(t *testing.T, f *cancelFake) (*Controller, *state.Store) {
	t.Helper()
	return cancelControllerWithStore(f, openStore(t))
}

func cancelControllerWithStore(f *cancelFake, s *state.Store) (*Controller, *state.Store) {
	return &Controller{rolloutHold: zeroTestRolloutHold(), Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}, s
}

var cancelAdmin = Actor{ID: "tok-id", Name: "tok", Admin: true}

// deployCancellable admits a deploy of web at the digest made of the character d.
func deployCancellable(t *testing.T, c *Controller, id, d string, m manifest.Manifest) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: id, App: "web", Version: "sha256:" + strings.Repeat(d, 64), Manifest: m}})
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := c.Engine.(*cancelFake); ok {
		t.Cleanup(func() { f.releaseCommands(); _, _ = c.Cancel(context.Background(), cancelAdmin, op.ID, false) })
	}
	return op
}

func receive(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testWait):
		t.Fatal("the awaited step never began")
	}
	return ""
}

func requireRefused(t *testing.T, c *Controller, id, want string) {
	t.Helper()
	plan, err := c.Cancel(context.Background(), cancelAdmin, id, false)
	var refused CancelRefused
	if !errors.As(err, &refused) || string(refused) != want || plan.Accepted {
		t.Fatalf("cancel: plan %+v, error %v; want a refusal %q", plan, err, want)
	}
}

func requireNothingDeployed(t *testing.T, f *cancelFake, s *state.Store) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.spec != nil {
		t.Error("a service exists")
	}
	if _, err := s.Applied(context.Background(), "web"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("a release is applied: %v", err)
	}
	if _, err := s.Active(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the deploy lock is held: %v", err)
	}
}

func requireCancelled(t *testing.T, got state.Operation, state string) {
	t.Helper()
	if got.State != state || got.Reason != "cancelled by tok" || got.Err != "operation cancelled" || !PublicMessage(got.Err) {
		t.Fatalf("operation %s %q %q, want %s cancelled by tok", got.State, got.Err, got.Reason, state)
	}
	if got.NoReturn != "" {
		t.Errorf("a cancelled operation crossed its point of no return: %q", got.NoReturn)
	}
}

func TestCancelWhilePullingStopsAndChangesNothing(t *testing.T) {
	f := newCancelFake()
	f.pullBlocks = true
	c, s := cancelControllerWithStore(f, openDurableStore(t))
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, nil))
	select {
	case <-f.pulling:
	case <-time.After(testWait):
		t.Fatal("the pull never began")
	}
	plan, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false)
	if err != nil || !plan.Accepted || plan.Kind != "deploy" || plan.App != "web" {
		t.Fatalf("cancel: %+v, %v", plan, err)
	}
	requireCancelled(t, waitOperation(t, c, op.ID), "failed")
	requireNothingDeployed(t, f, s)
}

func TestCancelDuringAPreDeployCommandRemovesItsContainer(t *testing.T) {
	f := newCancelFake()
	c, s := cancelControllerWithStore(f, openDurableStore(t))
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"sleep", "60"}}}
	}))
	name := receive(t, f.waiting)
	if _, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, waitOperation(t, c, op.ID), "failed")
	stop, remove := f.callIndex("StopContainer:"+name), f.callIndex("RemoveContainer:"+name)
	if stop < 0 || remove <= stop {
		t.Errorf("the command's container %s was not stopped and then removed: %v", name, f.calls)
	}
	requireNothingDeployed(t, f, s)
}

type preHookStartingFake struct {
	*cancelFake
	starting     chan string
	releaseStart chan struct{}
	removeErr    error
}

func (f *preHookStartingFake) CreateContainer(context.Context, string, json.RawMessage) (string, error) {
	return "hook-container-id", nil
}

func (f *preHookStartingFake) StartContainer(ctx context.Context, id string) error {
	f.starting <- id
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.releaseStart:
		return errors.New("test released the container start")
	}
}

func (f *preHookStartingFake) StopContainer(context.Context, string, int) error {
	// Docker returns 304 when the container exists but has never started.
	return &engine.StatusError{Code: http.StatusNotModified}
}

func (f *preHookStartingFake) RemoveContainer(_ context.Context, id string) error {
	f.record("RemoveContainer:" + id)
	return f.removeErr
}

func TestCancelWhileStartingAPreDeployCommandReleasesTheLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		got, s, f := cancelStartingPreDeployCommand(t, nil, "finished")
		requireNothingDeployed(t, f, s)
		requireCancelled(t, got, "failed")
	})
}

func TestCancelWhileStartingAPreDeployCommandKeepsTheLockIfRemovalFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		got, s, _ := cancelStartingPreDeployCommand(t, errors.New("private Docker diagnostic"), "start_pending")
		if got.State != "recovery_required" || got.Err != "one-off outcome uncertain" || got.Reason != "cancelled by tok" {
			t.Errorf("operation %s %q %q, want recovery_required with one-off outcome uncertain and cancelled by tok", got.State, got.Err, got.Reason)
		}
		if active, err := s.Active(context.Background()); err != nil || active.ID != got.ID {
			t.Errorf("active operation %q, %v, want %q", active.ID, err, got.ID)
		}
	})
}

func cancelStartingPreDeployCommand(t *testing.T, removeErr error, wantPhase string) (state.Operation, *state.Store, *cancelFake) {
	t.Helper()
	f := &preHookStartingFake{
		cancelFake:   newCancelFake(),
		starting:     make(chan string, 1),
		releaseStart: make(chan struct{}),
		removeErr:    removeErr,
	}
	s := openDurableStore(t)
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"sleep", "60"}}}
	}))
	t.Cleanup(func() {
		close(f.releaseStart)
		f.releaseCommands()
	})

	id := receive(t, f.starting)
	plan, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false)
	if err != nil || !plan.Accepted {
		t.Fatalf("cancel: %+v, %v", plan, err)
	}
	got := waitOperation(t, c, op.ID)
	if f.callIndex("RemoveContainer:"+id) < 0 {
		t.Errorf("force-remove was not called for container %q", id)
	}
	intents, err := s.Intents(context.Background(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("got %d intents, want one hook intent", len(intents))
	}
	if gotPhase := intents[0].Phase; gotPhase != wantPhase {
		t.Errorf("hook intent phase %q, want %q", gotPhase, wantPhase)
	}
	return got, s, f.cancelFake
}

type preHookCancelFake struct {
	*cancelFake
	createError error
	stopError   error
	goneOnStop  bool
	pauseAt     string
	reached     chan string
	releaseHook chan struct{}
	createCtx   context.Context
	startCtx    context.Context
	name        string
	exists      bool
	running     bool
}

const preHookContainerID = "hook-container-id"

func newPreHookCancelFake(phase string) *preHookCancelFake {
	base := newCancelFake()
	base.exits = []int{0}
	return &preHookCancelFake{
		cancelFake: base, pauseAt: phase,
		reached: make(chan string), releaseHook: make(chan struct{}),
	}
}

func (f *preHookCancelFake) pause(phase string) {
	if phase == f.pauseAt {
		close(f.reached)
		<-f.releaseHook
	}
}

func (f *preHookCancelFake) CreateContainer(ctx context.Context, name string, _ json.RawMessage) (string, error) {
	f.createCtx = ctx
	f.name = name
	f.pause("create")
	if f.createError != nil {
		return "", f.createError
	}
	f.exists = true
	return preHookContainerID, nil
}

func (f *preHookCancelFake) StartContainer(ctx context.Context, id string) error {
	f.startCtx = ctx
	f.record("StartContainer:" + id)
	f.running = true
	f.pause("start")
	if f.goneOnStop {
		f.exists, f.running = false, false
	}
	return ctx.Err()
}

func (f *preHookCancelFake) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	if !f.exists || (id != f.name && id != preHookContainerID) {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: http.StatusNotFound}
	}
	return engine.ContainerSnapshot{ID: preHookContainerID, Running: f.running}, nil
}

func (f *preHookCancelFake) StopContainer(ctx context.Context, id string, _ int) error {
	f.record("StopContainer:" + id)
	ctr, err := f.InspectContainer(ctx, id)
	if err != nil {
		return err
	}
	if f.stopError != nil {
		return f.stopError
	}
	if !ctr.Running {
		return &engine.StatusError{Code: http.StatusNotModified}
	}
	f.running = false
	return nil
}

func (f *preHookCancelFake) RemoveContainer(ctx context.Context, id string) error {
	if _, err := f.InspectContainer(ctx, id); err != nil {
		return err
	}
	f.exists, f.running = false, false
	return nil
}

func TestCancelDuringPreHookCreateWithNoContainerReleasesTheLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPreHookCancelFake("create")
		f.createError = &engine.StatusError{Code: http.StatusBadRequest}
		got, lock, s := cancelPreHookAtDockerCall(t, f, "intent")
		requirePreHookCancelled(t, f, got, lock)
		// The step is finished without a container ID, which a prune has to get past.
		if hooks, err := s.CompletedOneOffs(context.Background()); err != nil || len(hooks) != 0 {
			t.Errorf("command containers %v, %v, want none", hooks, err)
		}
	})
}

func TestCancelDuringPreHookCreateWithLostReplyKeepsTheLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPreHookCancelFake("create")
		f.createError = context.DeadlineExceeded
		got, lock, s := cancelPreHookAtDockerCall(t, f, "intent")
		if f.callIndex("StopContainer:"+f.name) < 0 {
			t.Errorf("no stop by the reserved name %q", f.name)
		}
		steps, err := s.Intents(context.Background(), got.ID)
		if err != nil || len(steps) != 1 {
			t.Fatalf("got %d hook intents, %v, want one", len(steps), err)
		}
		if steps[0].Phase != "intent" {
			t.Errorf("hook phase %q, want intent", steps[0].Phase)
		}
		if got.State != "recovery_required" || got.Err != "one-off outcome uncertain" || got.Reason != "cancelled by tok" || lock != got.ID {
			t.Errorf("operation %s %q %q, lock owner %q, want recovery_required with uncertain outcome and lock owner %q", got.State, got.Err, got.Reason, lock, got.ID)
		}
	})
}

func TestCancelDuringPreHookStartWithMissingContainerReleasesTheLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPreHookCancelFake("start")
		f.goneOnStop = true
		got, lock, _ := cancelPreHookAtDockerCall(t, f, "start_pending")
		requirePreHookCancelled(t, f, got, lock)
	})
}

func TestCancelDuringPreHookStartKeepsTheLockIfStopFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPreHookCancelFake("start")
		f.stopError = errors.New("Docker transport failed")
		got, lock, _ := cancelPreHookAtDockerCall(t, f, "start_pending")
		if got.State != "recovery_required" || got.Err != "one-off outcome uncertain" || got.Reason != "cancelled by tok" || lock != got.ID {
			t.Errorf("operation %s %q %q, lock owner %q, want recovery_required with uncertain outcome and lock owner %q", got.State, got.Err, got.Reason, lock, got.ID)
		}
		if !f.exists || !f.running {
			t.Error("container is no longer running after an unconfirmed stop")
		}
	})
}

func deployPausedPreHook(t *testing.T, c *Controller, f *preHookCancelFake) (state.Operation, func()) {
	t.Helper()
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"sleep", "60"}}}
	}))
	release := sync.OnceFunc(func() { close(f.releaseHook) })
	t.Cleanup(func() {
		release()
		f.releaseCommands()
	})
	receive(t, f.reached)
	return op, release
}

func cancelPreHookAtDockerCall(t *testing.T, f *preHookCancelFake, wantPhase string) (state.Operation, string, *state.Store) {
	t.Helper()
	ctx := context.Background()
	c, s := cancelControllerWithStore(f.cancelFake, openDurableStore(t))
	c.Engine = f
	c.Hosts = hostOf(f)
	op, release := deployPausedPreHook(t, c, f)
	steps, err := s.Intents(ctx, op.ID)
	if err != nil || len(steps) != 1 {
		t.Fatalf("got %d hook intents, %v, want one", len(steps), err)
	}
	if steps[0].Phase != wantPhase {
		t.Fatalf("hook intent phase %q, want %q", steps[0].Phase, wantPhase)
	}
	plan, err := c.Cancel(ctx, cancelAdmin, op.ID, false)
	if err != nil || !plan.Accepted {
		t.Fatalf("cancel: %+v, %v", plan, err)
	}
	if wantPhase == "intent" {
		synctest.Wait()
		if err := f.createCtx.Err(); err != nil {
			t.Errorf("cancel cut the in-flight Docker create request: %v", err)
		}
	} else {
		waitPreHookInterrupted(t, f.startCtx)
	}
	release()
	got, lock := preHookCancelOutcome(t, c, op.ID)
	if wantPhase == "start_pending" && f.callIndex("StopContainer:"+preHookContainerID) < 0 {
		t.Errorf("no stop of hook container %q", preHookContainerID)
	}
	return got, lock, s
}

func waitPreHookInterrupted(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
		if cause := context.Cause(ctx); !isCancelled(cause) {
			t.Fatalf("hook context ended with %v, want an accepted cancel", cause)
		}
	case <-time.After(testWait):
		t.Fatal("the cancel never reached the hook context")
	}
}

func preHookCancelOutcome(t *testing.T, c *Controller, id string) (state.Operation, string) {
	t.Helper()
	got := waitOperation(t, c, id)
	lock, err := c.Store.Lock(context.Background())
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return got, lock.OperationID
}

func requirePreHookCancelled(t *testing.T, f *preHookCancelFake, got state.Operation, lock string) {
	t.Helper()
	if got.State != "failed" || got.Err != "operation cancelled" || got.Reason != "cancelled by tok" || lock != "" || f.exists {
		t.Errorf("operation %s %q %q, lock owner %q, container exists=%t running=%t, want failed with cancel reason, no lock and no container",
			got.State, got.Err, got.Reason, lock, f.exists, f.running)
	}
}

func TestCancelDuringAMigrationIsRefusedAndTheDeployGoesOn(t *testing.T) {
	f := newCancelFake()
	f.exits, f.versions = []int{0, 0, 0}, []string{"1\n", "2\n"}
	c, _ := cancelController(t, f)
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
	}))
	receive(t, f.waiting)
	requireRefused(t, c, op.ID, "a migration is running")
	f.releaseCommands()
	got := waitOperation(t, c, op.ID)
	if got.State != "succeeded" || got.Reason != "" {
		t.Fatalf("the refused cancel changed the deploy: %s %q %q", got.State, got.Err, got.Reason)
	}
}

func TestCancelAfterTheMigrationStillRestoresWhileWaitingForHealth(t *testing.T) {
	f := newCancelFake()
	f.exits, f.versions = []int{0, 0, 0}, []string{"1\n", "2\n"}
	f.releaseCommands()
	c, s := cancelController(t, f)
	first := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil))
	if first.State != "succeeded" {
		t.Fatalf("first deploy: %s %s", first.State, first.Err)
	}
	waiting := make(chan struct{})
	var once sync.Once
	f.tasksFor = func(generation, image string) []engine.ServiceTask {
		if generation == first.ID {
			return []engine.ServiceTask{{ID: "old", ContainerID: "old-c", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}, Image: image}}
		}
		once.Do(func() { close(waiting) })
		return nil
	}
	op := deployCancellable(t, c, "second", "b", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
	}))
	select {
	case <-waiting:
	case <-time.After(testWait):
		t.Fatal("the health wait never began")
	}
	if _, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
		t.Fatalf("a migration that has finished does not refuse a cancel: %v", err)
	}
	got := waitOperation(t, c, op.ID)
	requireCancelled(t, got, "rolled_back")
	if got.SchemaBefore != "1" || got.SchemaAfter != "2" {
		t.Errorf("the schema states of the finished migration are lost: %q %q", got.SchemaBefore, got.SchemaAfter)
	}
}

func TestCancelWhileWaitingForHealthRestoresThePreviousVersion(t *testing.T) {
	f := newCancelFake()
	c, s := cancelControllerWithStore(f, openDurableStore(t))
	first := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil))
	if first.State != "succeeded" {
		t.Fatalf("first deploy: %s %s", first.State, first.Err)
	}
	waiting := make(chan struct{})
	var once sync.Once
	f.tasksFor = func(generation, image string) []engine.ServiceTask {
		if generation == first.ID {
			return []engine.ServiceTask{{ID: "old", ContainerID: "old-c", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}, Image: image}}
		}
		once.Do(func() { close(waiting) })
		return nil
	}
	op := deployCancellable(t, c, "second", "b", webManifest(testDeployTimeout, nil))
	select {
	case <-waiting:
	case <-time.After(testWait):
		t.Fatal("the health wait never began")
	}
	if _, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, waitOperation(t, c, op.ID), "rolled_back")
	f.mu.Lock()
	spec := string(f.spec)
	f.mu.Unlock()
	if !strings.Contains(spec, first.ID) || strings.Contains(spec, op.ID) {
		t.Errorf("the previous version is not back: %s", spec)
	}
	applied, err := s.Applied(context.Background(), "web")
	if err != nil || applied.OperationID != first.ID {
		t.Fatalf("applied %+v, %v", applied, err)
	}
	if _, err = s.Active(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the deploy lock is held: %v", err)
	}
}

func TestCancelAfterTrafficSwitchedIsRefusedAndChangesNothing(t *testing.T) {
	f := newCancelFake()
	f.exits = []int{0}
	c, s := cancelController(t, f)
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"notify"}}}
	}))
	receive(t, f.waiting)
	requireRefused(t, c, op.ID, "the deploy already switched traffic")
	crossed, err := s.Operation(context.Background(), op.ID)
	if err != nil || crossed.State != "running" || crossed.NoReturn != "the deploy already switched traffic" {
		t.Fatalf("operation %+v, %v", crossed, err)
	}
	f.releaseCommands()
	got := waitOperation(t, c, op.ID)
	if got.State != "succeeded" || got.Reason != "" {
		t.Fatalf("the refused cancel changed the deploy: %s %q %q", got.State, got.Err, got.Reason)
	}
	if _, err = s.Applied(context.Background(), "web"); err != nil {
		t.Errorf("the release is not applied: %v", err)
	}
}

func TestCancelAnEndedOperationIsRefused(t *testing.T) {
	f := newCancelFake()
	f.releaseCommands()
	c, s := cancelController(t, f)
	op := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil))
	if op.State != "succeeded" {
		t.Fatalf("deploy: %s %s", op.State, op.Err)
	}
	requireRefused(t, c, op.ID, "the operation already ended: succeeded")
	if _, err := c.Cancel(context.Background(), cancelAdmin, "no-such-operation", false); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("an unknown operation: %v", err)
	}
	// A refused cancel is audited, and so is the one that was asked.
	audit, err := s.AuditLog(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range audit {
		if a.Action == "cancel:"+op.ID && a.Outcome == "refused" && a.ActorName == "tok" {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit row for the refused cancel: %+v", audit)
	}
}

func TestCancelRefusesTheKindsThatCannotBeUndone(t *testing.T) {
	for kind, want := range map[string]string{
		"restore":  "a restore cannot be cancelled",
		"remove":   "a remove cannot be cancelled",
		"destroy":  "a destroy cannot be cancelled",
		"exec":     "an exec cannot be cancelled",
		"ingress":  "an ingress cannot be cancelled",
		"restart":  "a restart cannot be cancelled",
		"scale":    "a scale cannot be cancelled",
		"prune":    "a prune cannot be cancelled",
		"deploy-x": "a deploy-x cannot be cancelled",
	} {
		t.Run(kind, func(t *testing.T) {
			s := openStore(t)
			c := &Controller{Store: s, Environment: "test"}
			op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "r", ActorID: "a", Kind: kind, PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			requireRefused(t, c, op.ID, want)
			if got, _ := s.Operation(context.Background(), op.ID); got.State != "running" {
				t.Errorf("the refused cancel ended the operation: %s", got.State)
			}
		})
	}
}

func TestCancelDryRunSaysWhetherAndWhyAndChangesNothing(t *testing.T) {
	f := newCancelFake()
	c, s := cancelController(t, f)
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"sleep", "60"}}}
	}))
	receive(t, f.waiting)
	plan, err := c.Cancel(context.Background(), cancelAdmin, op.ID, true)
	if err != nil || !plan.Accepted || plan.Reason != "" || plan.OperationID != op.ID {
		t.Fatalf("dry run while a command runs: %+v, %v", plan, err)
	}
	if got, _ := s.Operation(context.Background(), op.ID); got.State != "running" {
		t.Fatalf("the dry run ended the operation: %s", got.State)
	}
	// Only a real cancel ends it; the dry run left it running.
	if _, err = c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, waitOperation(t, c, op.ID), "failed")

	g := newCancelFake()
	g.exits = []int{0}
	c2, _ := cancelController(t, g)
	post := deployCancellable(t, c2, "d2", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"notify"}}}
	}))
	receive(t, g.waiting)
	plan, err = c2.Cancel(context.Background(), cancelAdmin, post.ID, true)
	if err != nil || plan.Accepted || plan.Reason != "the deploy already switched traffic" {
		t.Fatalf("dry run after the switch: %+v, %v", plan, err)
	}
	g.releaseCommands()
	if got := waitOperation(t, c2, post.ID); got.State != "succeeded" {
		t.Fatalf("operation %s %q", got.State, got.Err)
	}
	for _, a := range auditRows(t, s) {
		if a.Action == "cancel:"+post.ID {
			t.Errorf("a dry run was audited: %+v", a)
		}
	}
}

func auditRows(t *testing.T, s *state.Store) []state.Audit {
	t.Helper()
	rows, err := s.AuditLog(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestCancelAcceptedIsAuditedWithTheTokenName(t *testing.T) {
	f := newCancelFake()
	c, s := cancelController(t, f)
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"sleep", "60"}}}
	}))
	receive(t, f.waiting)
	if _, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
		t.Fatal(err)
	}
	waitOperation(t, c, op.ID)
	found := false
	for _, a := range auditRows(t, s) {
		if a.Action == "cancel:"+op.ID && a.Outcome == "accepted" && a.ActorName == "tok" {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit row: %+v", auditRows(t, s))
	}
}

// A second cancel of an operation that is already being cancelled is accepted and changes nothing more.
func TestCancelTwiceIsHarmless(t *testing.T) {
	f := newCancelFake()
	c, _ := cancelController(t, f)
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"sleep", "60"}}}
	}))
	receive(t, f.waiting)
	for range 2 {
		if _, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
			if got := waitOperation(t, c, op.ID); got.State == "failed" {
				break
			}
			t.Fatal(err)
		}
	}
	requireCancelled(t, waitOperation(t, c, op.ID), "failed")
}

type cancelRaceEngine struct {
	*cancelFake
	armed, entered, release chan struct{}
	want                    string
	once                    sync.Once
}

func (f *cancelRaceEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := f.cancelFake.ServiceTasks(ctx, id)
	if err != nil {
		return tasks, err
	}
	select {
	case <-f.armed:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	for _, task := range tasks {
		if task.Labels["kedgr.operation"] == f.want {
			f.once.Do(func() {
				close(f.entered)
				select {
				case <-f.release:
				case <-ctx.Done():
				}
			})
			break
		}
	}
	return tasks, err
}

// The cancel races the step that crosses the point of no return. Whichever the operation learns first decides, and the two
// never disagree: an accepted cancel ends the operation as failed or rolled_back with no release, and a refused one leaves a
// deploy that succeeds.
func TestCancelRacesThePointOfNoReturn(t *testing.T) {
	f := newCancelFake()
	f.releaseCommands()
	c, s := cancelControllerWithStore(f, openDurableStore(t))
	first := deployWeb(t, c, s, "first", "a", webManifest(testDeployTimeout, nil))
	if first.State != "succeeded" {
		t.Fatalf("first deploy: %s %s", first.State, first.Err)
	}
	var accepted, refused atomic.Int32
	for i := range 60 {
		before, err := s.Applied(context.Background(), "web")
		if err != nil {
			t.Fatal(err)
		}
		gate := &cancelRaceEngine{cancelFake: f, armed: make(chan struct{}), entered: make(chan struct{}), release: make(chan struct{})}
		c.Engine = gate
		c.Hosts = hostOf(gate)
		c.barrierWrite = nil
		if i == 1 {
			c.Engine = f
			c.Hosts = hostOf(f)
			c.barrierWrite = func(ctx context.Context, id string, intent state.Intent) error {
				close(gate.entered)
				select {
				case <-gate.release:
				case <-ctx.Done():
					return ctx.Err()
				}
				return s.RecordIntent(ctx, id, intent)
			}
		}
		var release sync.Once
		// Each round deploys a digest the app does not run, so a deploy that succeeds is told from one that was cancelled.
		op := deployCancellable(t, c, "race-"+strconv.Itoa(i), hexDigit(i+1), webManifest(testDeployTimeout, nil))
		t.Cleanup(func() {
			release.Do(func() { close(gate.release) })
			_, _ = c.Cancel(context.Background(), cancelAdmin, op.ID, false)
		})
		gate.want = op.ID
		close(gate.armed)
		select {
		case <-gate.entered:
		case <-time.After(testWait):
			t.Fatal("new task was not observed")
		}
		type cancelResult struct {
			plan CancelPlan
			err  error
		}
		result := make(chan cancelResult, 1)
		startCancel := make(chan struct{})
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			<-startCancel
			plan, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false)
			result <- cancelResult{plan, err}
		}()
		t.Cleanup(func() {
			release.Do(func() { close(gate.release) })
			select {
			case <-exited:
			case <-time.After(testWait):
				t.Error("cancel did not exit during cleanup")
			}
		})
		close(startCancel)
		if i != 0 {
			release.Do(func() { close(gate.release) })
		}
		var cancelled cancelResult
		select {
		case cancelled = <-result:
		case <-time.After(testWait):
			t.Fatal("cancel did not finish")
		}
		if i == 0 {
			if cancelled.err != nil || !cancelled.plan.Accepted {
				t.Fatalf("held task cancellation: %+v, %v", cancelled.plan, cancelled.err)
			}
			release.Do(func() { close(gate.release) })
		}
		select {
		case <-exited:
		case <-time.After(testWait):
			t.Fatal("cancel did not exit")
		}
		plan, cancelErr := cancelled.plan, cancelled.err
		if i == 1 && (cancelErr == nil || plan.Accepted) {
			t.Fatalf("barrier cancellation: %+v, %v", plan, cancelErr)
		}
		got := waitOperation(t, c, op.ID)
		after, err := s.Applied(context.Background(), "web")
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case cancelErr == nil && plan.Accepted:
			accepted.Add(1)
			if got.State != "failed" && got.State != "rolled_back" || got.Reason != "cancelled by tok" || got.NoReturn != "" {
				t.Fatalf("round %d: an accepted cancel ended as %s %q %q crossed %q", i, got.State, got.Err, got.Reason, got.NoReturn)
			}
			if after.ID != before.ID {
				t.Fatalf("round %d: an accepted cancel applied release %d", i, after.ID)
			}
		default:
			refused.Add(1)
			var r CancelRefused
			if !errors.As(cancelErr, &r) {
				t.Fatalf("round %d: %+v, %v", i, plan, cancelErr)
			}
			if got.State != "succeeded" || got.Reason != "" || after.ID == before.ID {
				t.Fatalf("round %d: a refused cancel (%s) left %s %q, release %d -> %d", i, r, got.State, got.Reason, before.ID, after.ID)
			}
		}
	}
	if accepted.Load() == 0 || refused.Load() == 0 {
		t.Fatalf("accepted %d, refused %d", accepted.Load(), refused.Load())
	}
	t.Logf("accepted %d, refused %d", accepted.Load(), refused.Load())
}

func hexDigit(i int) string { return string("0123456789abcdef"[i%16]) }

func TestCancelAPendingRunStopsItsContainer(t *testing.T) {
	c, f, s := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
	f.block, f.logs = true, []byte("partial\n")
	f.waitEntered = make(chan struct{})
	op, _, err := admit(t, c, context.Background(), runAdmin, runRequest("r1", "sleep", "60"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = c.Cancel(context.Background(), cancelAdmin, op.ID, false) })
	select {
	case <-f.waitEntered:
	case <-time.After(testWait):
		t.Fatal("the run never entered the container wait")
	}
	if _, err = c.Cancel(context.Background(), cancelAdmin, op.ID, false); err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State != "failed" || got.Reason != "cancelled by tok" || got.Err != "operation cancelled" {
		t.Fatalf("outcome %s %q %q", got.State, got.Err, got.Reason)
	}
	calls := f.callList()
	if !strings.Contains(calls, "stop") || !strings.HasSuffix(calls, "logs,remove") {
		t.Errorf("calls %s: the container is stopped and then removed once its output is kept", calls)
	}
	if output, _ := runOutput(t, s, op.ID); output != "partial\n" {
		t.Errorf("output %q", output)
	}
	if _, err = s.Active(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the lock is held: %v", err)
	}
}

type runExitedBeforeStartReply struct {
	*runFake
	exited       chan string
	releaseStart chan struct{}
}

func (f *runExitedBeforeStartReply) StartContainer(ctx context.Context, id string) error {
	f.log("start")
	f.exited <- id
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.releaseStart:
		return errors.New("test released the container start")
	}
}

func (f *runExitedBeforeStartReply) StopContainer(ctx context.Context, id string, _ int) error {
	f.log("stop")
	if _, err := f.InspectContainer(ctx, id); err != nil {
		return err
	}
	return &engine.StatusError{Code: http.StatusNotModified}
}

func (f *runExitedBeforeStartReply) ContainerLogs(ctx context.Context, id string) ([]byte, error) {
	if _, err := f.InspectContainer(ctx, id); err != nil {
		return nil, err
	}
	return f.runFake.ContainerLogs(ctx, id)
}

func TestCancelRunBeforeStartReplyPreservesContainerOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const output = "finished\n"
		ctx := context.Background()
		c, base, s := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
		base.logs = []byte(output)
		f := &runExitedBeforeStartReply{runFake: base, exited: make(chan string, 1), releaseStart: make(chan struct{})}
		c.Engine = f
		c.Hosts = hostOf(f)
		op, _, err := admit(t, c, ctx, runAdmin, runRequest("r1", "echo", "finished"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { close(f.releaseStart) })
		id := receive(t, f.exited)
		steps, err := s.Intents(ctx, op.ID)
		if err != nil || len(steps) != 1 || steps[0].Phase != "start_pending" {
			t.Fatalf("run intents %+v, %v, want one start_pending intent", steps, err)
		}
		plan, err := c.Cancel(ctx, cancelAdmin, op.ID, false)
		if err != nil || !plan.Accepted {
			t.Fatalf("cancel: %+v, %v", plan, err)
		}
		got := waitOperation(t, c, op.ID)
		if calls := f.callList(); strings.Contains(calls, "remove") {
			t.Errorf("run container was removed before its output could be preserved: %s", calls)
		}
		if logs, err := f.ContainerLogs(ctx, id); err != nil || string(logs) != output {
			t.Errorf("run container output %q, %v, want %q", logs, err, output)
		}
		if got.State != "recovery_required" || got.Reason != "cancelled by tok" {
			t.Errorf("operation %s %q, want recovery_required cancelled by tok", got.State, got.Reason)
		}
	})
}

// A Compose deploy has no compensation, so its point of no return is the first change to the project: once up has begun a cancel
// is refused, and the deploy goes on to its end.
func TestCancelOfAComposeDeployIsRefusedOnceTheProjectChanges(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, upStarted: make(chan struct{}), upRelease: make(chan struct{})}
	c, _ := composeController(t, runner, newComposeDocker())
	op, _, err := admit(t, c, context.Background(), Actor{ID: "ci", Name: "ci"}, composeReq("one", composeFileOne, composeApp(true)))
	if err != nil {
		t.Fatal(err)
	}
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(runner.upRelease) }) })
	select {
	case <-runner.upStarted:
	case <-time.After(testWait):
		t.Fatal("up never began")
	}
	requireRefused(t, c, op.ID, "the Compose project is being changed")
	release.Do(func() { close(runner.upRelease) })
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" || got.NoReturn != "the Compose project is being changed" {
		t.Fatalf("operation %s %q crossed %q", got.State, got.Err, got.NoReturn)
	}
}

// A handoff start runs the rollback execution, so it can be cancelled as a rollback can (plan-39 A8-13).
func TestCancelAcceptsAHandoffStart(t *testing.T) {
	if reason := cancelRefusal(handoffStartKind); reason != "" {
		t.Fatalf("handoff start: %q, want it cancellable", reason)
	}
}

type blockingResolveEngine struct {
	*positiveEngine
	resolving chan struct{}
}

func (e blockingResolveEngine) ResolveImage(ctx context.Context, _ string, _ *engine.RegistryAuth) (string, error) {
	close(e.resolving)
	<-ctx.Done()
	return "", ctx.Err()
}

func TestCancelDuringImageResolutionAgreesAcrossStoreEventAndObserver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openDurableStore(t)
		e := blockingResolveEngine{positiveEngine: &positiveEngine{}, resolving: make(chan struct{})}
		obs := &recordingObserver{}
		c := &Controller{Engine: e, Hosts: hostOf(e), Store: s, Environment: "test", Observer: obs}
		op, _, err := admit(t, c, context.Background(), Actor{ID: "admin"}, Request{
			DeployRequest: api.DeployRequest{
				RequestID: "cancel-resolve",
				App:       "web",
				Version:   "v1",
				Manifest:  dockerManifest(nil),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-e.resolving:
		case <-time.After(testWait):
			t.Fatal("image resolution never began")
		}
		plan, err := c.Cancel(context.Background(), cancelAdmin, op.ID, false)
		if err != nil || !plan.Accepted {
			t.Fatalf("cancel: plan=%+v err=%v", plan, err)
		}
		got := waitOperation(t, c, op.ID)
		requireCancelled(t, got, "failed")
		wantPublic := reason.RecordOf(reason.Fixed(reason.OperationCancelled), reason.CancelledBy("tok"))
		if got.Public != wantPublic {
			t.Fatalf("cancelled operation Public = %+v, want %+v", got.Public, wantPublic)
		}

		events, err := s.EventsAfter(context.Background(), op.ID, 0, 100)
		if err != nil || len(events) == 0 {
			t.Fatalf("events = %+v, %v", events, err)
		}
		var ev api.OutcomeEvent
		if err := json.Unmarshal(events[len(events)-1].Data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.State != "failed" || ev.Reason != "cancelled by tok" {
			t.Fatalf("terminal event = %+v, want failed / cancelled by tok", ev)
		}

		ended := obs.waitEnded(t, 1)
		if ended[0].State != "failed" || ended[0].Public != wantPublic {
			t.Fatalf("observer event = %+v, want failed / %+v", ended[0], wantPublic)
		}
	})
}
