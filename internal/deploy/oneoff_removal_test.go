package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// containerEngine is a one-off server whose containers exist, each with a log, until they are removed.
type containerEngine struct {
	*hookEngine
	containers     map[string]*commandContainer
	removeErr      error
	removedRunning []string
	tailErr        error
	emptyLog       bool
	calls          []string // inspect, stop and remove, in order
}

type commandContainer struct {
	running bool
	exit    int
	labels  map[string]string
}

func containerFixture(t *testing.T) (*Controller, *containerEngine, string, preparedPlan) {
	t.Helper()
	return containerFixtureIn(t, t.TempDir())
}

func containerFixtureIn(t *testing.T, dir string) (*Controller, *containerEngine, string, preparedPlan) {
	t.Helper()
	c, h, id, p := hookFixtureIn(t, dir)
	f := &containerEngine{hookEngine: h, containers: map[string]*commandContainer{}}
	c.Engine, c.Hosts = f, hostOf(f)
	a := p.Request.Manifest.Apps["app"]
	a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
	p.Request.Manifest.Apps["app"] = a
	return c, f, id, p
}

var errNoContainer = &engine.StatusError{Code: 404}

func (f *containerEngine) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	var s struct{ Labels map[string]string }
	if err := json.Unmarshal(spec, &s); err != nil {
		return "", err
	}
	f.containers[name] = &commandContainer{labels: s.Labels}
	return f.hookEngine.CreateContainer(ctx, name, spec)
}
func (f *containerEngine) StartContainer(ctx context.Context, id string) error {
	f.containers[id].running = true
	return f.hookEngine.StartContainer(ctx, id)
}
func (f *containerEngine) WaitContainer(ctx context.Context, id string) (int, error) {
	exit, err := f.hookEngine.WaitContainer(ctx, id)
	if err == nil {
		f.containers[id].running, f.containers[id].exit = false, exit
	}
	return exit, err
}
func (f *containerEngine) ContainerLogs(ctx context.Context, id string) ([]byte, error) {
	if f.containers[id] == nil {
		return nil, errNoContainer
	}
	return f.hookEngine.ContainerLogs(ctx, id)
}
func (f *containerEngine) DiagnoseContainer(_ context.Context, id string) (engine.ContainerDiagnosis, error) {
	if f.containers[id] == nil {
		return engine.ContainerDiagnosis{}, errNoContainer
	}
	return engine.ContainerDiagnosis{State: "exited", ExitCode: f.containers[id].exit}, nil
}
func (f *containerEngine) LogTail(_ context.Context, id string, _, _ int) (string, bool, error) {
	if f.containers[id] == nil {
		return "", false, errNoContainer
	}
	if f.tailErr != nil {
		return "", false, f.tailErr
	}
	if f.emptyLog {
		return "", false, nil
	}
	return "output of " + id, false, nil
}
func (f *containerEngine) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	f.calls = append(f.calls, "inspect")
	x := f.containers[id]
	if x == nil {
		return engine.ContainerSnapshot{}, errNoContainer
	}
	return engine.ContainerSnapshot{ID: id, Running: x.running, Labels: x.labels}, nil
}
func (f *containerEngine) StopContainer(_ context.Context, id string, _ int) error {
	if f.containers[id] == nil {
		return errNoContainer
	}
	f.calls = append(f.calls, "stop")
	f.containers[id].running = false
	return nil
}

// RemoveContainer removes a running container too, as the engine's forced removal does.
func (f *containerEngine) RemoveContainer(_ context.Context, id string) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	x := f.containers[id]
	if x == nil {
		return errNoContainer
	}
	f.calls = append(f.calls, "remove")
	if x.running {
		f.removedRunning = append(f.removedRunning, id)
	}
	delete(f.containers, id)
	return nil
}

// left is the kind of every command whose container is still there.
func (f *containerEngine) left() string {
	var kinds []string
	for _, x := range f.containers {
		kinds = append(kinds, x.labels["kedgr.oneoff"])
	}
	slices.Sort(kinds)
	return strings.Join(kinds, " ")
}

func requireLeft(t *testing.T, f *containerEngine, want string) {
	t.Helper()
	if got := f.left(); got != want {
		t.Errorf("containers left %q, want %q", got, want)
	}
}

func requireStoredLog(t *testing.T, c *Controller, id, kind string) {
	t.Helper()
	items, err := c.Store.Diagnostics(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range items {
		var d Diagnostic
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(d.Logs, "output of kedgr-"+kind) {
			return
		}
	}
	t.Errorf("no diagnostic holds the log of %s: %s", kind, items)
}

func revertOf(p preparedPlan) schemaRevert {
	return schemaRevert{Prepared: p, Target: "v1", Revert: []string{"down", "v1"}, Version: []string{"version"}, Timeout: p.Request.Manifest.Apps["app"].Migrations.TimeoutDuration()}
}

// prunable ends the operation and returns the kinds of the containers a prune would remove.
func prunable(t *testing.T, c *Controller, id string) string {
	t.Helper()
	ctx := context.Background()
	if err := c.Store.Finish(ctx, id, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	hooks, err := c.prunableHooks(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, h := range hooks {
		kinds = append(kinds, h.Role)
	}
	slices.Sort(kinds)
	return strings.Join(kinds, " ")
}

func TestSchemaVersionContainerIsRemovedOnceRead(t *testing.T) {
	t.Run("deploy", func(t *testing.T) {
		c, f, id, p := containerFixture(t)
		f.exits = []int{0, 0, 0}
		f.logs = [][]byte{[]byte("v1\n"), []byte("v2\n")}
		before, after, err := c.runPre(context.Background(), id, p)
		if err != nil || before != "v1" || after != "v2" {
			t.Fatalf("versions %q %q error %v", before, after, err)
		}
		requireLeft(t, f, "migration_apply")
	})
	t.Run("schema revert", func(t *testing.T) {
		c, f, id, p := containerFixture(t)
		f.exits = []int{0, 0, 0}
		f.logs = [][]byte{[]byte("v2\n"), []byte("v1\n")}
		if _, _, err := c.runRevert(context.Background(), id, revertOf(p)); err != nil {
			t.Fatal(err)
		}
		requireLeft(t, f, "migration_revert")
	})
}

// evidenceFaults are the ways a failed command's log can be read, or not, and kept, or not.
var evidenceFaults = []struct {
	name  string
	kept  bool
	fault func(*testing.T, string, *Controller, *containerEngine)
}{
	{"all well", true, func(*testing.T, string, *Controller, *containerEngine) {}},
	{"empty log", true, func(_ *testing.T, _ string, _ *Controller, f *containerEngine) { f.emptyLog = true }},
	{"log unreadable", false, func(_ *testing.T, _ string, _ *Controller, f *containerEngine) { f.tailErr = errors.New("no logs") }},
	{"no redactor", false, func(_ *testing.T, _ string, c *Controller, _ *containerEngine) {
		c.secretInventory = failingSecretInventory{err: errors.New("secret inventory unavailable")}
	}},
	{"diagnostic not stored", false, func(t *testing.T, dir string, _ *Controller, _ *containerEngine) {
		failureProbeSQL(t, dir, `CREATE TRIGGER refuse_diagnostic BEFORE INSERT ON diagnostics BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	}},
	{"flag not journaled", false, func(t *testing.T, dir string, _ *Controller, _ *containerEngine) {
		failureProbeSQL(t, dir, `CREATE TRIGGER refuse_flag BEFORE UPDATE OF receipt ON intents WHEN NEW.phase=OLD.phase BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	}},
}

func TestFailedSchemaVersionContainerGoesOnlyWhenItsLogIsKept(t *testing.T) {
	for _, tc := range evidenceFaults {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c, f, id, p := containerFixtureIn(t, dir)
			tc.fault(t, dir, c, f)
			f.exits = []int{1}
			_, _, err := c.runPre(context.Background(), id, p)
			requireLeft(t, f, "schema_before")
			if got := c.recordOneOffFailure(context.Background(), id, err).Text(); got != "schema version command exited with code 1" {
				t.Errorf("reason %q", got)
			}
			want := "schema_before"
			if tc.kept {
				want = ""
			}
			requireLeft(t, f, want)
		})
	}
}

// Only the failed migration's evidence is stored, so what the version command after it showed is nowhere else.
func TestSchemaVersionContainerThatFailsAfterAFailedMigrationStays(t *testing.T) {
	c, f, id, p := containerFixture(t)
	f.exits = []int{0, 2, 1}
	f.logs = [][]byte{[]byte("v1\n")}
	_, _, err := c.runPre(context.Background(), id, p)
	c.recordOneOffFailure(context.Background(), id, err)
	requireLeft(t, f, "migration_apply schema_after")
	if got := prunable(t, c, id); got != "migration_apply schema_after" {
		t.Errorf("prune lists %q", got)
	}
}

// Nothing else holds what the command printed.
func TestASchemaVersionContainerWithUnusableOutputStays(t *testing.T) {
	c, f, id, p := containerFixture(t)
	f.exits = []int{0}
	f.logs = [][]byte{[]byte("listening\non :80\n")}
	if _, _, err := c.runPre(context.Background(), id, p); err == nil || err.Error() != "invalid schema version" {
		t.Errorf("error %v", err)
	}
	requireLeft(t, f, "schema_before")
	if got := prunable(t, c, id); got != "schema_before" {
		t.Errorf("prune lists %q", got)
	}
}

func TestTimedOutSchemaVersionContainerIsRemovedByRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, kind, left string
		wait             int
		run              func(*Controller, string, preparedPlan) error
	}{
		{"before the migration", "schema_before", "", 0, func(c *Controller, id string, p preparedPlan) error {
			_, _, err := c.runPre(context.Background(), id, p)
			return err
		}},
		{"after the migration", "schema_after", "migration_apply", 2, func(c *Controller, id string, p preparedPlan) error {
			_, _, err := c.runPre(context.Background(), id, p)
			return err
		}},
		{"before a revert", "revert_before", "", 0, func(c *Controller, id string, p preparedPlan) error {
			_, _, err := c.runRevert(context.Background(), id, revertOf(p))
			return err
		}},
		{"after a revert", "revert_after", "migration_revert", 2, func(c *Controller, id string, p preparedPlan) error {
			_, _, err := c.runRevert(context.Background(), id, revertOf(p))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, id, p := containerFixture(t)
			f.exits = []int{0, 0}
			f.logs = [][]byte{[]byte("v2\n")}
			f.waitErrAt = map[int]error{tc.wait: context.DeadlineExceeded}
			err := tc.run(c, id, p)
			if !errors.Is(err, ErrOneOffUncertain) {
				t.Fatalf("error %v", err)
			}
			c.recordOneOffFailure(context.Background(), id, err)
			if !strings.Contains(f.left(), tc.kind) {
				t.Fatalf("the running container was removed before recovery: %q", f.left())
			}
			if err := c.recoverHooks(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			requireLeft(t, f, tc.left)
			if len(f.removedRunning) != 0 {
				t.Errorf("removed while running: %v", f.removedRunning)
			}
			requireStoredLog(t, c, id, tc.kind)
		})
	}
}

func TestRecoveryRemovesATimedOutSchemaVersionContainerOnlyWhenItsLogIsKept(t *testing.T) {
	for _, tc := range evidenceFaults {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c, f, id, p := containerFixtureIn(t, dir)
			tc.fault(t, dir, c, f)
			f.waitErrAt = map[int]error{0: context.DeadlineExceeded}
			_, _, err := c.runPre(context.Background(), id, p)
			c.recordOneOffFailure(context.Background(), id, err)
			requireLeft(t, f, "schema_before")
			f.calls = nil
			if err := c.recoverHooks(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			want, left := "inspect stop inspect", "schema_before"
			if tc.kept {
				want, left = want+" remove", ""
			}
			if got := strings.Join(f.calls, " "); got != want {
				t.Errorf("calls %q, want %q", got, want)
			}
			requireLeft(t, f, left)
		})
	}
}

// A journaled version is all a version command has to show. An agent from before the evidence flag journaled it the same way.
func TestRecoveryRemovesSchemaVersionContainersWhoseVersionIsJournaled(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		run                 func(*Controller, string, preparedPlan) error
	}{
		{"deploy", "migration_apply schema_after schema_before", "migration_apply", func(c *Controller, id string, p preparedPlan) error {
			_, _, err := c.runPre(context.Background(), id, p)
			return err
		}},
		{"schema revert", "migration_revert revert_after revert_before", "migration_revert", func(c *Controller, id string, p preparedPlan) error {
			_, _, err := c.runRevert(context.Background(), id, revertOf(p))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, id, p := containerFixture(t)
			f.removeErr = errors.New("the agent died first")
			f.exits = []int{0, 0, 0}
			f.logs = [][]byte{[]byte("v1\n"), []byte("v1\n")}
			if err := tc.run(c, id, p); err != nil {
				t.Fatal(err)
			}
			requireLeft(t, f, tc.before)
			f.removeErr = nil
			if err := c.recoverHooks(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			requireLeft(t, f, tc.after)
		})
	}
}

// An exit code alone says nothing of the log, as after an agent that died before it stored the diagnostic.
func TestRecoveryKeepsAFailedSchemaVersionContainerWithoutStoredEvidence(t *testing.T) {
	c, f, id, p := containerFixture(t)
	f.exits = []int{1}
	if _, _, err := c.runPre(context.Background(), id, p); err == nil {
		t.Fatal("failed version command succeeded")
	}
	if err := c.recoverHooks(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	requireLeft(t, f, "schema_before")
}

// An agent that died while the command ran read nothing, so recovery only stops the container.
func TestRecoveryKeepsASchemaVersionContainerNothingRead(t *testing.T) {
	c, f, id, p := containerFixture(t)
	f.waitErrAt = map[int]error{0: errors.New("the agent died")}
	if _, _, err := c.runPre(context.Background(), id, p); !errors.Is(err, ErrOneOffUncertain) {
		t.Fatalf("error %v", err)
	}
	if err := c.recoverHooks(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	requireLeft(t, f, "schema_before")
	for name, x := range f.containers {
		if x.running {
			t.Errorf("%s still runs", name)
		}
	}
}

func TestRecoveryRemovesNoSchemaVersionContainerOfAnother(t *testing.T) {
	for _, label := range []string{"kedgr.project", "kedgr.environment", "kedgr.operation"} {
		t.Run(label, func(t *testing.T) {
			c, f, id, p := containerFixture(t)
			f.waitErrAt = map[int]error{0: context.DeadlineExceeded}
			_, _, err := c.runPre(context.Background(), id, p)
			c.recordOneOffFailure(context.Background(), id, err)
			for _, x := range f.containers {
				x.labels[label] = "other"
			}
			if err := c.recoverHooks(context.Background(), id); err == nil || err.Error() != "one-off recovery ownership mismatch" {
				t.Errorf("recovery: %v", err)
			}
			requireLeft(t, f, "schema_before")
		})
	}
}

func TestHookAndMigrationContainersStayForPrune(t *testing.T) {
	c, f, id, p := containerFixture(t)
	a := p.Request.Manifest.Apps["app"]
	a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"pre"}}}
	a.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"post"}}, {Run: []string{"slow"}}}
	p.Request.Manifest.Apps["app"] = a
	f.exits = []int{0, 0, 2, 0, 0}
	f.waitErrAt = map[int]error{5: context.DeadlineExceeded}
	f.logs = [][]byte{[]byte("v1\n"), []byte("v1\n")}
	if _, _, err := c.runPre(context.Background(), id, p); err == nil {
		t.Fatal("failed migration succeeded")
	}
	err := c.runPost(context.Background(), id, p)
	if !errors.Is(err, ErrOneOffUncertain) {
		t.Fatalf("error %v, want the post-deploy command timed out", err)
	}
	c.recordOneOffFailure(context.Background(), id, err)
	if err := c.recoverHooks(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	requireLeft(t, f, "migration_apply post_hook post_hook pre_hook")
	if got := prunable(t, c, id); got != "migration_apply post_hook post_hook pre_hook" {
		t.Errorf("prune lists %q", got)
	}
}

func TestAContainerThatStaysChangesNothing(t *testing.T) {
	stays := errors.New("removal failed")
	t.Run("deploy", func(t *testing.T) {
		c, f, id, p := containerFixture(t)
		f.removeErr = stays
		f.exits = []int{0, 0, 0}
		f.logs = [][]byte{[]byte("v1\n"), []byte("v2\n")}
		before, after, err := c.runPre(context.Background(), id, p)
		if err != nil || before != "v1" || after != "v2" {
			t.Fatalf("versions %q %q error %v", before, after, err)
		}
		if got := prunable(t, c, id); got != "migration_apply schema_after schema_before" {
			t.Errorf("prune lists %q", got)
		}
	})
	t.Run("schema revert", func(t *testing.T) {
		c, f, id, p := containerFixture(t)
		f.removeErr = stays
		f.exits = []int{0, 0, 0}
		f.logs = [][]byte{[]byte("v2\n"), []byte("v1\n")}
		if _, _, err := c.runRevert(context.Background(), id, revertOf(p)); err != nil {
			t.Fatal(err)
		}
		if got := prunable(t, c, id); got != "migration_revert revert_after revert_before" {
			t.Errorf("prune lists %q", got)
		}
	})
	t.Run("recovery", func(t *testing.T) {
		c, f, id, p := containerFixture(t)
		f.removeErr = stays
		f.waitErrAt = map[int]error{0: context.DeadlineExceeded}
		_, _, err := c.runPre(context.Background(), id, p)
		c.recordOneOffFailure(context.Background(), id, err)
		if err := c.recoverHooks(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		if got := prunable(t, c, id); got != "schema_before" {
			t.Errorf("prune lists %q", got)
		}
	})
	t.Run("failed command", func(t *testing.T) {
		c, f, id, p := containerFixture(t)
		f.removeErr = stays
		f.exits = []int{1}
		_, _, err := c.runPre(context.Background(), id, p)
		if got := c.recordOneOffFailure(context.Background(), id, err).Text(); got != "schema version command exited with code 1" {
			t.Errorf("reason %q", got)
		}
		if got := prunable(t, c, id); got != "schema_before" {
			t.Errorf("prune lists %q", got)
		}
	})
}

// revertReads reads and removes the containers of a schema revert's commands.
type revertReads struct {
	*revertFake
	removed []string
}

func (f *revertReads) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return engine.ContainerDiagnosis{State: "exited", ExitCode: 1}, nil
}
func (f *revertReads) LogTail(context.Context, string, int, int) (string, bool, error) {
	return "cannot read the schema", false, nil
}
func (f *revertReads) RemoveContainer(_ context.Context, id string) error {
	f.removed = append(f.removed, id)
	return nil
}

func TestAFailedRevertRemovesItsVersionContainer(t *testing.T) {
	s := openStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "bad", newImage, failedOutcomeAt(stepDeployPre, reason.Fixed(reason.PreDeployCommandFailed), state.Outcome{SchemaBefore: "v1", SchemaAfter: "v2"}))
	op := admitRevert(t, s)
	f := &revertReads{revertFake: newRevertFake(s, op.ID, []int{1})}
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	if got := waitOperation(t, c, op.ID); got.State != "failed" {
		t.Fatalf("revert %s %q", got.State, got.Err)
	}
	if len(f.removed) != 1 || !strings.Contains(f.removed[0], "revert_before") {
		t.Errorf("removed %q, want the container of the version command", f.removed)
	}
}

func TestAFailedDeployRemovesItsVersionContainer(t *testing.T) {
	f := newCancelFake()
	f.exits = []int{1}
	c, _ := cancelController(t, f)
	op := deployCancellable(t, c, "d1", "a", webManifest(testDeployTimeout, func(a *manifest.App) {
		a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
	}))
	name := receive(t, f.waiting)
	f.tails = map[string]string{name: "server started\n"}
	f.releaseCommands()
	if got := waitOperation(t, c, op.ID); got.State != "failed" {
		t.Fatalf("deploy %s %q", got.State, got.Err)
	}
	if f.callIndex("RemoveContainer:"+name) < 0 {
		t.Errorf("the container of %s stays", name)
	}
}
