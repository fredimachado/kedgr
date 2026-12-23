package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

type uptimeRestoreEngine struct {
	boundFake
	uptime     bool
	restoredAt map[string]time.Time
	ready      map[string][]time.Duration
	restored   []string
	deadline   time.Time
	// stopTime, when set, makes the candidate's tasks run unhealthy and then take this long to stop after the restore.
	stopTime time.Duration
	stopping []engine.ServiceTask
}

func (f *uptimeRestoreEngine) UpdateService(ctx context.Context, id string, _ uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, live := range f.services {
		if live.ID != id {
			continue
		}
		f.services[i].Spec = spec
		if strings.Contains(string(spec), digestOfLetter("a")) {
			f.deadline, _ = ctx.Deadline()
			f.restoredAt[id] = time.Now()
			f.restored = append(f.restored, id)
		}
		return nil
	}
	return errors.New("unexpected service update")
}

func (f *uptimeRestoreEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	live, err := f.InspectService(ctx, id)
	if err != nil {
		return nil, err
	}
	tasks, err := f.boundFake.ServiceTasks(ctx, id)
	if err == nil && len(tasks) == 1 && id == "web" && f.stopTime == 0 && strings.Contains(string(live.Spec), digestOfLetter("b")) {
		tasks[0].ID = "candidate"
		tasks[0].State, tasks[0].DesiredState = "failed", "shutdown"
	}
	var spec struct {
		Mode struct{ Replicated struct{ Replicas int } }
	}
	if err == nil && len(tasks) == 1 && json.Unmarshal(live.Spec, &spec) == nil && spec.Mode.Replicated.Replicas > 1 {
		first := tasks[0]
		for i := 1; i < spec.Mode.Replicated.Replicas; i++ {
			task := first
			task.ContainerID += "/" + strconv.Itoa(i+1)
			task.Slot = uint64(i + 1)
			tasks = append(tasks, task)
		}
	}
	if err == nil && f.stopTime != 0 {
		f.mu.Lock()
		defer f.mu.Unlock()
		restoredAt, restored := f.restoredAt[id]
		if !restored {
			for i := range tasks {
				tasks[i].ContainerID = strings.Replace(tasks[i].ContainerID, "c-"+id, "c-candidate", 1)
				tasks[i].ID = tasks[i].ContainerID
			}
			f.stopping = slices.Clone(tasks)
			return tasks, nil
		}
		if spec.Mode.Replicated.Replicas == 0 {
			tasks = nil
		}
		if time.Since(restoredAt) < f.stopTime {
			for _, task := range f.stopping {
				task.DesiredState = "shutdown"
				tasks = append(tasks, task)
			}
		}
		return tasks, nil
	}
	if f.uptime {
		f.mu.Lock()
		restoredAt := f.restoredAt[id]
		f.mu.Unlock()
		for i := range tasks {
			task := &tasks[i]
			if task.State != "running" {
				continue
			}
			task.ID = task.ContainerID
			if restoredAt.IsZero() {
				task.RunningSince = time.Now().Add(-time.Second)
				continue
			}
			started := restoredAt.Add(time.Duration(i) * (3*time.Minute + time.Second))
			if time.Now().Before(started) {
				task.State = "starting"
			} else {
				task.RunningSince = started
			}
		}
	}
	return tasks, err
}

func (f *uptimeRestoreEngine) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *uptimeRestoreEngine) InspectContainerHealth(_ context.Context, container string) (string, error) {
	if f.uptime {
		return "none", nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	service, slot, _ := strings.Cut(strings.TrimPrefix(container, "c-"), "/")
	if service == "candidate" {
		return "starting", nil
	}
	n, timeToHealth := 1, 3*time.Minute
	if slot != "" {
		var err error
		n, err = strconv.Atoi(slot)
		if err != nil || n < 1 {
			return "", errors.New("unexpected replica slot")
		}
		timeToHealth = time.Duration(n) * (3*time.Minute + time.Second)
	}
	if ready := f.ready[service]; len(ready) != 0 {
		if n > len(ready) {
			return "", errors.New("unexpected replica slot")
		}
		timeToHealth = ready[n-1]
	}
	if at, ok := f.restoredAt[service]; ok && time.Since(at) < timeToHealth {
		return "starting", nil
	}
	return "healthy", nil
}

func TestCompensationAllowsAllTouchedCommandHealthRoles(t *testing.T) {
	s := openDurableStore(t)
	f := &uptimeRestoreEngine{
		restoredAt: map[string]time.Time{},
		ready: map[string][]time.Duration{
			"aux": {50 * time.Second, 50 * time.Second, 50 * time.Second, 50 * time.Second},
			"web": {50 * time.Second, 50 * time.Second, 100 * time.Second},
		},
	}
	c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test", rolloutHold: zeroTestRolloutHold()}
	prior, candidate := dockerManifest(nil), dockerManifest(nil)
	one, three, four := 1, 3, 4
	for _, tc := range []struct {
		m       manifest.Manifest
		timeout string
		aux     *int
	}{
		{prior, "60s", &four}, {candidate, "10s", &one},
	} {
		app := tc.m.Apps["web"]
		app.Deploy.DeployTimeout = tc.timeout
		withStartAttempts(1)(&app)
		main := app.Roles["web"]
		main.Replicas = &three
		app.Roles["web"] = main
		aux := main
		aux.Replicas = tc.aux
		app.Roles["aux"] = aux
		tc.m.Apps["web"] = app
	}
	bindings := []state.Binding{
		{App: "web", Role: "aux", Name: prior.ServiceName("test", "web", "aux"), ServiceID: "aux"},
		boundBinding(prior.ServiceName("test", "web", "web"), "web"),
	}
	appliedManifest := prior.Defaulted()
	// Adoption records the requested uptime policy and keeps the live command check. A later restart adds a generation.
	appliedAux := appliedManifest.Apps["web"].Roles["aux"]
	appliedAux.Health = uptimeManifest("20s", "60s").Apps["web"].Roles["web"].Health
	appliedManifest.Apps["web"].Roles["aux"] = appliedAux
	old := seedUptimeRelease(t, s, appliedManifest, bindings...)
	before := make(map[string]json.RawMessage)
	oldImage := "docker.io/example/web@" + digestOfLetter("a")
	for _, b := range bindings {
		spec, err := serviceSpec("test", "proj", "web", b.Role, b.Name, old.ID, "net", oldImage, func(v string) string { return v },
			nil, prior.Apps["web"].Roles[b.Role], manifest.Anywhere{}, "start-first", "1s", nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if b.Role == "web" {
			prefix, update, found := strings.Cut(string(spec), `"UpdateConfig":`)
			if !found || !strings.Contains(update, `"Parallelism":1`) {
				t.Fatal("predecessor spec lacks serial update config")
			}
			spec = json.RawMessage(prefix + `"UpdateConfig":` + strings.Replace(update, `"Parallelism":1`, `"Parallelism":2`, 1))
		}
		before[b.Role] = spec
		f.add(b.ServiceID, spec)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		op := runUptimeRequest(t, c, Request{DeployRequest: api.DeployRequest{RequestID: "command-health-candidate", App: "web", Version: digestOfLetter("b"), Manifest: candidate}})
		// Two cleanup allowances and three startup windows, each with the candidate's 1s drain: two for web and one for aux.
		if want := 7*time.Minute + 3*time.Second; f.deadline.Sub(f.restoredAt["web"]) != want {
			t.Errorf("shared restore allowance %s, want %s", f.deadline.Sub(f.restoredAt["web"]), want)
		}
		if op.State != "rolled_back" {
			t.Fatalf("state %s, error %q, restored %v", op.State, op.Err, f.restored)
		}
		if !slices.Equal(f.restored, []string{"web", "aux"}) ||
			f.restoredAt["aux"].Sub(f.restoredAt["web"]) != 100*time.Second ||
			time.Since(f.restoredAt["web"]) != 150*time.Second {
			t.Fatalf("restore order %v, aux started at +%s, finished at +%s", f.restored,
				f.restoredAt["aux"].Sub(f.restoredAt["web"]), time.Since(f.restoredAt["web"]))
		}
		intents, err := s.Intents(ctx, op.ID)
		if err != nil || len(intents) != 2 || intents[0].Role != "aux" || intents[0].Phase != "verified" {
			t.Fatalf("candidate intents do not show aux verification before web failed: %v", err)
		}
		for _, b := range bindings {
			live, err := f.InspectService(ctx, b.ServiceID)
			if err != nil || !sameSpec(live.Spec, continuing(before[b.Role])) {
				t.Fatalf("%s predecessor spec not restored: %v", b.Role, err)
			}
			if err := convergenceError(newRolloutWatch(replicaGoal(t, b.ServiceID, old.ID, *prior.Apps["web"].Roles[b.Role].Replicas), startBudget{uptime: 0}, rolloutTiming{}).Converge(ctx, replicaReader(f, b.ServiceID, old.ID, *prior.Apps["web"].Roles[b.Role].Replicas)).state); err != nil {
				t.Fatalf("%s predecessor not healthy: %v", b.Role, err)
			}
		}
		applied, err := s.Applied(ctx, "web")
		if err != nil || applied.Digest != oldImage {
			t.Fatalf("applied digest %q, error %v", applied.Digest, err)
		}
		if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock: %v", err)
		}
	})
}

// drainedUpdate seeds web with a predecessor that runs replicas tasks and returns the deploy that replaces it.
func drainedUpdate(t *testing.T, f *uptimeRestoreEngine, replicas int, drain string) (*Controller, Request) {
	t.Helper()
	s := openDurableStore(t)
	// A manifest has at least one replica. Only a scale leaves a service with none.
	declared := max(1, replicas)
	withReplicas := func(app *manifest.App, n *int) {
		role := app.Roles["web"]
		role.Replicas = n
		app.Roles["web"] = role
	}
	prior := webManifest("60s", func(app *manifest.App) { withReplicas(app, &declared) })
	name := prior.ServiceName("test", "web", "web")
	old := seedUptimeRelease(t, s, prior, boundBinding(name, "web"))
	live := prior.Apps["web"].Roles["web"]
	live.Replicas = &replicas
	spec, err := serviceSpec("test", "proj", "web", "web", name, old.ID, "net", "docker.io/example/web@"+digestOfLetter("a"),
		func(v string) string { return v }, nil, live, manifest.Anywhere{}, manifest.StartFirst, "1s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	f.add("web", spec)
	candidate := webManifest("10s", func(app *manifest.App) {
		withReplicas(app, &declared)
		app.Deploy.DrainTimeout = drain
	})
	c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test", rolloutHold: zeroTestRolloutHold()}
	return c, Request{DeployRequest: api.DeployRequest{RequestID: "candidate", App: "web", Version: digestOfLetter("b"), Manifest: candidate}}
}

func TestRestoreDeadlineIncludesTheCandidatesDrain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		replicas  int
		stopTime  time.Duration
		allowance time.Duration // 2m cleanup, then the 1m startup of the predecessor and the 10m drain for each batch
		state     string
	}{
		{"one replica", 1, 9 * time.Minute, 13 * time.Minute, "rolled_back"},
		{"two replicas one at a time", 2, 19 * time.Minute, 24 * time.Minute, "rolled_back"},
		{"scaled to zero", 0, 9 * time.Minute, 12 * time.Minute, "rolled_back"},
		{"candidate never stops", 1, 24 * time.Hour, 13 * time.Minute, "recovery_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &uptimeRestoreEngine{
				restoredAt: map[string]time.Time{},
				ready:      map[string][]time.Duration{"web": {30 * time.Second, 60 * time.Second}},
				stopTime:   tc.stopTime,
			}
			c, req := drainedUpdate(t, f, tc.replicas, "10m")
			synctest.Test(t, func(t *testing.T) {
				op := runUptimeRequest(t, c, req)
				restoredAt, ok := f.restoredAt["web"]
				if !ok {
					t.Fatalf("the predecessor was never restored: state %s, error %q, reason %q", op.State, op.Err, op.Reason)
				}
				if got := f.deadline.Sub(restoredAt); got != tc.allowance {
					t.Errorf("restore allowance %s, want %s", got, tc.allowance)
				}
				if got, want := time.Since(restoredAt), min(tc.stopTime, tc.allowance); got != want {
					t.Errorf("restore ended after %s, want %s", got, want)
				}
				if op.State != tc.state {
					t.Errorf("state %s, error %q, want %s", op.State, op.Err, tc.state)
				}
			})
		})
	}
}

func TestDeployRefusesADrainTooLongForTheRestoreDeadline(t *testing.T) {
	f := &uptimeRestoreEngine{restoredAt: map[string]time.Time{}}
	// Less than one startup window below the longest duration there is.
	c, req := drainedUpdate(t, f, 1, "2562047h47m")
	before, err := f.InspectService(t.Context(), "web")
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		op := runUptimeRequest(t, c, req)
		if op.State != "failed" || op.Reason != "deploy failed before the rollout: previous release startup budget" {
			t.Errorf("state %s, error %q, reason %q", op.State, op.Err, op.Reason)
		}
	})
	live, err := f.InspectService(t.Context(), "web")
	if err != nil || !sameSpec(live.Spec, before.Spec) {
		t.Fatalf("the refused deploy changed the service: %v", err)
	}
}

func TestStopFirstRestoresLongUptimePredecessor(t *testing.T) {
	for _, tc := range []struct {
		roles       []string
		auxReplicas int
	}{
		{[]string{"web"}, 0}, {[]string{"aux", "web"}, 1}, {[]string{"aux", "web"}, 3},
	} {
		roles := tc.roles
		t.Run(fmt.Sprintf("%d-roles-%d-aux", len(roles), tc.auxReplicas), func(t *testing.T) {
			s := openDurableStore(t)
			f := &uptimeRestoreEngine{uptime: true, restoredAt: map[string]time.Time{}}
			c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test", rolloutHold: zeroTestRolloutHold()}
			prior := uptimeManifest("3m", "5m")
			candidate := uptimeManifest("1s", "21s")
			for _, m := range []manifest.Manifest{prior, candidate} {
				app := m.Apps["web"]
				app.Deploy.Order = manifest.StopFirst
				withStartAttempts(1)(&app)
				for _, role := range roles {
					app.Roles[role] = app.Roles["web"]
				}
				if tc.auxReplicas != 0 {
					aux := app.Roles["aux"]
					aux.Replicas = &tc.auxReplicas
					app.Roles["aux"] = aux
				}
				m.Apps["web"] = app
			}
			var bindings []state.Binding
			for _, role := range roles {
				bindings = append(bindings, state.Binding{App: "web", Role: role, Name: prior.ServiceName("test", "web", role), ServiceID: role})
			}
			oldOperation := seedUptimeRelease(t, s, prior, bindings...)
			before := make(map[string]json.RawMessage)
			oldImage := "docker.io/example/web@" + digestOfLetter("a")
			for _, b := range bindings {
				spec, err := serviceSpec("test", "proj", "web", b.Role, b.Name, oldOperation.ID, "net", oldImage, func(v string) string { return v }, nil, prior.Apps["web"].Roles[b.Role], manifest.Anywhere{}, manifest.StopFirst, "1s", nil, "")
				if err != nil {
					t.Fatal(err)
				}
				before[b.Role] = spec
				f.add(b.ServiceID, spec)
			}
			var op state.Operation
			synctest.Test(t, func(t *testing.T) {
				op = runUptimeRequest(t, c, Request{DeployRequest: api.DeployRequest{RequestID: "candidate", App: "web", Version: digestOfLetter("b"), Manifest: candidate}})
				if op.State == "rolled_back" {
					last := f.restoredAt[f.restored[len(f.restored)-1]]
					want := 3*time.Minute + time.Duration(max(0, tc.auxReplicas-1))*(3*time.Minute+time.Second)
					if got := time.Since(last); got != want {
						t.Fatalf("previous replicas verified after %s, want %s", got, want)
					}
				}
			})
			if op.State != "rolled_back" {
				t.Fatalf("state %s, error %q, restored %v, allowance %s", op.State, op.Err, f.restored, f.deadline.Sub(f.restoredAt["web"]))
			}
			if len(f.restored) != len(roles) || f.restored[0] != "web" {
				t.Fatalf("restored %v, want %v in reverse", f.restored, roles)
			}
			if len(roles) > 1 && f.restoredAt["aux"].Sub(f.restoredAt["web"]) < 3*time.Minute {
				t.Fatal("second restore did not wait for its predecessor")
			}
			if tc.auxReplicas == 3 && f.deadline.Sub(f.restoredAt["web"]) != 24*time.Minute+4*time.Second {
				t.Fatalf("shared restore allowance %s, want 24m4s", f.deadline.Sub(f.restoredAt["web"]))
			}
			ctx := context.Background()
			applied, err := s.Applied(ctx, "web")
			if err != nil || applied.Digest != oldImage {
				t.Fatalf("applied digest %q, error %v", applied.Digest, err)
			}
			for _, role := range roles {
				live, err := f.InspectService(ctx, role)
				if err != nil || !sameSpec(live.Spec, before[role]) {
					t.Fatalf("%s predecessor spec not restored: %v", role, err)
				}
			}
			if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock: %v", err)
			}
		})
	}
}
