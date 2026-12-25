package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestRuntimeChangePreservesSpecAndSetsGeneration(t *testing.T) {
	original := json.RawMessage(`{"Name":"app-web","Labels":{"kedgr.app":"app","custom":"keep"},"TaskTemplate":{"ForceUpdate":7,"ContainerSpec":{"Image":"image@sha256:aa","Env":["TOKEN=hidden"],"Labels":{"kedgr.app":"app"}}},"Mode":{"Replicated":{"Replicas":2}}}`)
	binding := state.Binding{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}
	desired, n, err := runtimeSpec(original, binding, "shop", "stage", "op", "restart", nil, 0)
	if err != nil || n != 2 {
		t.Fatalf("restart: %d %v", n, err)
	}
	var v map[string]any
	if json.Unmarshal(desired, &v) != nil {
		t.Fatal("invalid spec")
	}
	task := v["TaskTemplate"].(map[string]any)
	if task["ForceUpdate"] != float64(8) || task["ContainerSpec"].(map[string]any)["Labels"].(map[string]any)["kedgr.operation"] != "op" || v["Labels"].(map[string]any)["custom"] != "keep" {
		t.Fatalf("lost values: %s", desired)
	}
	count := 3
	desired, n, err = runtimeSpec(original, binding, "shop", "stage", "op", "scale", &count, 0)
	if err != nil || n != 3 || !json.Valid(desired) {
		t.Fatalf("scale %d %v", n, err)
	}
	zero := 0
	desired, n, err = runtimeSpec(original, binding, "shop", "stage", "op", "scale", &zero, 0)
	if err != nil || n != 0 {
		t.Fatalf("scale to zero: %d %v", n, err)
	}
	var stopped map[string]any
	if json.Unmarshal(desired, &stopped) != nil || stopped["Mode"].(map[string]any)["Replicated"].(map[string]any)["Replicas"] != float64(0) {
		t.Fatalf("scale to zero kept the count: %s", desired)
	}
	idle := json.RawMessage(strings.Replace(string(original), `"Replicas":2`, `"Replicas":0`, 1))
	_, n, err = runtimeSpec(idle, binding, "shop", "stage", "op", "restart", nil, 0)
	if err == nil || err.Error() != "role is stopped" {
		t.Fatalf("restart at zero: %d %v", n, err)
	}
	two := 2
	_, n, err = runtimeSpec(idle, binding, "shop", "stage", "op", "scale", &two, 0)
	if err != nil || n != 2 {
		t.Fatalf("scale from zero: %d %v", n, err)
	}
}

func TestRuntimeSpecSetsTheFailureAction(t *testing.T) {
	binding := state.Binding{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}
	const (
		partly = `{"kedgr.app":"app"}`
		all    = `{"kedgr.project":"shop","kedgr.environment":"stage","kedgr.app":"app","kedgr.role":"web","kedgr.operation":"old"}`
	)
	config := func(action string) string {
		return `{"Parallelism":1,"FailureAction":"` + action + `","Order":"start-first","Monitor":5000000000}`
	}
	stopFirst := func(action, delay string) string {
		return `{"Parallelism":1,"FailureAction":"` + action + `","Order":"stop-first"` + delay + `}`
	}
	three := 3
	for _, tc := range []struct {
		name, kind, labels string
		count              *int
		uptime             time.Duration
		config, want       string
	}{
		{"restart", "restart", all, nil, 0, config("continue"), config("pause")},
		{"stop-first restart", "restart", all, nil, 0, stopFirst("continue", ""), stopFirst("pause", `,"Delay":1000000000`)},
		{"stop-first restart, delay 0", "restart", all, nil, 0, stopFirst("continue", `,"Delay":0`), stopFirst("pause", `,"Delay":1000000000`)},
		{"stop-first restart with Kedgr's own delay", "restart", all, nil, 0, stopFirst("continue", `,"Delay":1000000000`), stopFirst("pause", `,"Delay":1000000000`)},
		{"restart with a delay of its own", "restart", all, nil, 0, `{"Parallelism":1,"FailureAction":"pause","Order":"start-first","Delay":30000000000}`, `{"Parallelism":1,"FailureAction":"continue","Order":"start-first","Delay":30000000000}`},
		{"stop-first restart with a delay of its own", "restart", all, nil, 0, stopFirst("pause", `,"Delay":30000000000`), stopFirst("continue", `,"Delay":30000000000`)},
		{"restart with a failure ratio", "restart", all, nil, 0, `{"Parallelism":1,"FailureAction":"pause","Order":"start-first","MaxFailureRatio":0.5}`, `{"Parallelism":1,"FailureAction":"continue","Order":"start-first","MaxFailureRatio":0.5}`},
		{"stop-first restart with a failure ratio", "restart", all, nil, 0, stopFirst("pause", `,"MaxFailureRatio":0.5`), stopFirst("continue", `,"MaxFailureRatio":0.5`)},
		{"restart with a failure ratio of 0", "restart", all, nil, 0, `{"Parallelism":1,"FailureAction":"continue","Order":"start-first","MaxFailureRatio":0}`, `{"Parallelism":1,"FailureAction":"pause","Order":"start-first","MaxFailureRatio":0}`},
		{"restart two at a time", "restart", all, nil, 0, `{"Parallelism":2,"FailureAction":"pause","Order":"start-first"}`, `{"Parallelism":2,"FailureAction":"continue","Order":"start-first"}`},
		{"stop-first restart two at a time", "restart", all, nil, 0, `{"Parallelism":2,"FailureAction":"pause","Order":"stop-first"}`, `{"Parallelism":2,"FailureAction":"continue","Order":"stop-first"}`},
		{"stop-first restart all at once", "restart", all, nil, 0, `{"Parallelism":0,"FailureAction":"pause","Order":"stop-first"}`, `{"Parallelism":0,"FailureAction":"continue","Order":"stop-first"}`},
		{"stop-first restart without a parallelism", "restart", all, nil, 0, `{"FailureAction":"pause","Order":"stop-first"}`, `{"FailureAction":"continue","Order":"stop-first"}`},
		{"restart in Docker's default order, stop-first", "restart", all, nil, 0, `{"Parallelism":1}`, `{"Parallelism":1,"FailureAction":"pause","Delay":1000000000}`},
		{"restart of an uptime role", "restart", all, nil, time.Minute, config("pause"), config("continue")},
		{"stop-first restart of an uptime role", "restart", all, nil, time.Minute, stopFirst("pause", ""), stopFirst("continue", "")},
		{"restart without an update config", "restart", all, nil, 0, "", ""},
		{"scale that labels the tasks", "scale", partly, &three, 0, config("pause"), config("continue")},
		{"scale that labels the tasks, stop-first", "scale", partly, &three, 0, stopFirst("pause", ""), stopFirst("continue", "")},
		{"scale that labels the tasks, without an update config", "scale", partly, &three, 0, "", ""},
		{"scale of labelled tasks", "scale", all, &three, 0, config("pause"), config("pause")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"Name":"app-web","Labels":{"kedgr.app":"app"},"TaskTemplate":{"ForceUpdate":1,"ContainerSpec":{"Image":"image@sha256:aa","Labels":` + tc.labels + `}},"Mode":{"Replicated":{"Replicas":2}}`
			if tc.config != "" {
				raw += `,"UpdateConfig":` + tc.config
			}
			got, _, err := runtimeSpec(json.RawMessage(raw+`}`), binding, "shop", "stage", "op", tc.kind, tc.count, tc.uptime)
			if err != nil {
				t.Fatal(err)
			}
			var v struct{ UpdateConfig json.RawMessage }
			if err := json.Unmarshal(got, &v); err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && v.UpdateConfig != nil || tc.want != "" && !sameSpec(v.UpdateConfig, json.RawMessage(tc.want)) {
				t.Errorf("UpdateConfig = %s, want %s", v.UpdateConfig, tc.want)
			}
		})
	}
}

func TestRuntimeRejectsForeignIdentityAndBadCount(t *testing.T) {
	b := state.Binding{App: "app", Role: "web", Name: "name"}
	own := json.RawMessage(`{"Name":"name","TaskTemplate":{"ContainerSpec":{}},"Mode":{"Replicated":{"Replicas":1}}}`)
	foreign := json.RawMessage(`{"Name":"other","TaskTemplate":{"ContainerSpec":{}},"Mode":{"Replicated":{"Replicas":1}}}`)
	one, negative, tooMany := 1, -1, 1001
	for _, tc := range []struct {
		name  string
		spec  json.RawMessage
		count *int
		want  string
	}{
		{"foreign identity", foreign, &one, "service identity mismatch"},
		{"negative count", own, &negative, "invalid replica count"},
		{"count above limit", own, &tooMany, "invalid replica count"},
		{"missing count", own, nil, "invalid replica count"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := runtimeSpec(tc.spec, b, "shop", "stage", "op", "scale", tc.count, 0); err == nil || err.Error() != tc.want {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRuntimeRejectsAServiceOfAnotherProject(t *testing.T) {
	b := state.Binding{App: "app", Role: "web", Name: "name"}
	spec := json.RawMessage(`{"Name":"name","Labels":{"kedgr.project":"other"},"TaskTemplate":{"ContainerSpec":{}},"Mode":{"Replicated":{"Replicas":1}}}`)
	one := 1
	if _, _, err := runtimeSpec(spec, b, "shop", "stage", "op", "scale", &one, 0); err == nil {
		t.Fatal("accepted service of another project")
	}
}

func TestScaleLeavesALabelledTaskTemplateAlone(t *testing.T) {
	in := json.RawMessage(`{"Name":"app-web","Labels":{"kedgr.project":"shop","kedgr.environment":"stage","kedgr.app":"app","kedgr.role":"web","kedgr.operation":"deploy1","custom":"keep"},"TaskTemplate":{"ForceUpdate":7,"ContainerSpec":{"Image":"image@sha256:aa","Env":["TOKEN=hidden"],"Labels":{"kedgr.project":"shop","kedgr.environment":"stage","kedgr.app":"app","kedgr.role":"web","kedgr.operation":"deploy1"}}},"Mode":{"Replicated":{"Replicas":2}}}`)
	b := state.Binding{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}
	three := 3
	out, n, err := runtimeSpec(in, b, "shop", "stage", "op", "scale", &three, 0)
	if err != nil || n != 3 {
		t.Fatalf("scale: n=%d err=%v", n, err)
	}
	var inObj, outObj map[string]any
	if json.Unmarshal(in, &inObj) != nil || json.Unmarshal(out, &outObj) != nil {
		t.Fatal("invalid spec JSON")
	}
	if !reflect.DeepEqual(inObj["TaskTemplate"], outObj["TaskTemplate"]) {
		t.Fatalf("scale changed TaskTemplate:\nwant %#v\ngot  %#v", inObj["TaskTemplate"], outObj["TaskTemplate"])
	}
	if !sameTaskTemplate(in, out) {
		t.Fatal("sameTaskTemplate(in, out) = false, want true")
	}
	svcLabels := outObj["Labels"].(map[string]any)
	if svcLabels["kedgr.operation"] != "op" || svcLabels["custom"] != "keep" {
		t.Fatalf("service labels = %v", svcLabels)
	}
	if outObj["Mode"].(map[string]any)["Replicated"].(map[string]any)["Replicas"] != float64(3) {
		t.Fatalf("replicas = %v, want 3", outObj["Mode"])
	}

	restarted, n, err := runtimeSpec(in, b, "shop", "stage", "op", "restart", nil, 0)
	if err != nil || n != 2 {
		t.Fatalf("restart: n=%d err=%v", n, err)
	}
	var restartObj map[string]any
	if json.Unmarshal(restarted, &restartObj) != nil {
		t.Fatal("invalid restart JSON")
	}
	task := restartObj["TaskTemplate"].(map[string]any)
	cLabels := task["ContainerSpec"].(map[string]any)["Labels"].(map[string]any)
	if cLabels["kedgr.operation"] != "op" || task["ForceUpdate"] != float64(8) {
		t.Fatalf("restart did not update container label and ForceUpdate: %s", restarted)
	}
}

func TestScaleStampsATemplateThatLacksKedgrLabels(t *testing.T) {
	b := state.Binding{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}
	wantLabels := map[string]string{
		"kedgr.project":     "shop",
		"kedgr.environment": "stage",
		"kedgr.app":         "app",
		"kedgr.role":        "web",
		"kedgr.operation":   "op",
	}
	three := 3
	for _, tc := range []struct {
		name      string
		container string
	}{
		{"no Labels key", `{"Image":"img"}`},
		{"empty Labels", `{"Image":"img","Labels":{}}`},
		{"only kedgr.operation", `{"Image":"img","Labels":{"kedgr.operation":"prior"}}`},
		{"four ownership labels without kedgr.operation", `{"Image":"img","Labels":{"kedgr.project":"shop","kedgr.environment":"stage","kedgr.app":"app","kedgr.role":"web"}}`},
		{"only project and environment", `{"Image":"img","Labels":{"kedgr.project":"shop","kedgr.environment":"stage"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":` + tc.container + `},"Mode":{"Replicated":{"Replicas":1}}}`)
			out, n, err := runtimeSpec(in, b, "shop", "stage", "op", "scale", &three, 0)
			if err != nil || n != 3 {
				t.Fatalf("scale: n=%d err=%v", n, err)
			}
			if sameTaskTemplate(in, out) {
				t.Fatalf("unlabelled template was not stamped: %s", out)
			}
			var spec struct {
				Labels       map[string]string
				TaskTemplate struct {
					ContainerSpec struct{ Labels map[string]string }
				}
			}
			if err := json.Unmarshal(out, &spec); err != nil {
				t.Fatal(err)
			}
			for k, want := range wantLabels {
				if spec.TaskTemplate.ContainerSpec.Labels[k] != want {
					t.Errorf("container label %s = %q, want %q", k, spec.TaskTemplate.ContainerSpec.Labels[k], want)
				}
				if spec.Labels[k] != want {
					t.Errorf("service label %s = %q, want %q", k, spec.Labels[k], want)
				}
			}
		})
	}
	for _, tc := range []struct {
		name      string
		container string
	}{
		{"foreign project alone", `{"Image":"img","Labels":{"kedgr.project":"other"}}`},
		{"foreign project with other labels", `{"Image":"img","Labels":{"kedgr.project":"other","kedgr.environment":"stage","kedgr.app":"app","kedgr.role":"web","kedgr.operation":"prior"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":` + tc.container + `},"Mode":{"Replicated":{"Replicas":1}}}`)
			if _, _, err := runtimeSpec(in, b, "shop", "stage", "op", "scale", &three, 0); err == nil || err.Error() != "service ownership mismatch" {
				t.Fatalf("err = %v, want service ownership mismatch", err)
			}
		})
	}
}

const runtimeTestManifest = `{"apps":{"app":{"kind":"image","roles":{"web":{}}}}}`

type runtimeEngine struct {
	engineAndHost
	store          *state.Store
	op             string
	spec           json.RawMessage
	updates        int // every update sent, refused ones too
	fail           bool
	answer         error // the answer to an update that was applied
	version        uint64
	writtenVersion uint64
	updateStatus   engine.UpdateStatus
	writtenStatus  string
	swarmCompleted <-chan struct{}
	inspect        func(context.Context, engine.ServiceSnapshot) (engine.ServiceSnapshot, error)
}

func (f *runtimeEngine) InspectService(ctx context.Context, _ string) (engine.ServiceSnapshot, error) {
	select {
	case <-f.swarmCompleted:
		f.version++
		f.updateStatus.State = "completed"
		f.swarmCompleted = nil
	default:
	}
	live := engine.ServiceSnapshot{ID: "id", Version: f.version, Spec: f.spec, UpdateStatus: f.updateStatus}
	if f.inspect != nil {
		return f.inspect(ctx, live)
	}
	return live, nil
}
func (f *runtimeEngine) UpdateService(ctx context.Context, id string, v uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.updates++
	intents, err := f.store.Intents(ctx, f.op)
	if err != nil || len(intents) != 1 || string(intents[0].Before) != string(f.spec) {
		return errors.New("update without durable preimage")
	}
	f.writtenVersion = v
	if v != f.version {
		return errors.New("stale service version")
	}
	if f.fail {
		return errors.New("lost response: private Docker detail")
	}
	replacesTasks := updateHasTasks(f.spec) && updateHasTasks(spec)
	f.spec = spec
	if f.writtenStatus != "" {
		f.updateStatus.State = f.writtenStatus
	} else if replacesTasks {
		f.updateStatus.State = "completed"
	}
	return f.answer
}
func (f *runtimeEngine) CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error) {
	return "", errors.New("unexpected create")
}
func (f *runtimeEngine) DeleteService(context.Context, string) error {
	return errors.New("unexpected delete")
}
func (f *runtimeEngine) generation() string {
	if len(f.spec) == 0 {
		return f.op
	}
	return specGeneration(f.spec)
}

func (f *runtimeEngine) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	var spec struct {
		Mode struct{ Replicated *struct{ Replicas int } }
	}
	replicas := 1
	if json.Unmarshal(f.spec, &spec) == nil && spec.Mode.Replicated != nil {
		replicas = spec.Mode.Replicated.Replicas
	}
	tasks := make([]engine.ServiceTask, replicas)
	gen := f.generation()
	for i := range tasks {
		container := "container"
		if i > 0 {
			container = fmt.Sprintf("container%d", i+1)
		}
		tasks[i] = engine.ServiceTask{ServiceID: "id", DesiredState: "running", State: "running", Slot: uint64(i + 1), ContainerID: container, Labels: map[string]string{"kedgr.operation": gen}}
	}
	return tasks, nil
}
func (f *runtimeEngine) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *runtimeEngine) InspectContainerHealth(context.Context, string) (string, error) {
	return "healthy", nil
}

func runtimeSwarmFixture(t *testing.T) (*Controller, *runtimeEngine) {
	t.Helper()
	return runtimeSwarmFixtureWithStore(t, openStore(t))
}

func runtimeSwarmFixtureWithStore(t *testing.T, s *state.Store) (*Controller, *runtimeEngine) {
	t.Helper()
	ctx := t.Context()
	first, _, err := s.Admit(ctx, state.Admission{RequestID: "first", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, first.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
		t.Fatal(err)
	}
	f := &runtimeEngine{store: s, version: 9, spec: json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag"}},"Mode":{"Replicated":{"Replicas":1}}}`)}
	return &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}, f
}

func admitSwarmRuntime(t *testing.T, f *runtimeEngine, kind string) state.Operation {
	t.Helper()
	op, _, err := f.store.Admit(t.Context(), state.Admission{RequestID: kind, ActorID: "a", Kind: kind, App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	f.op = op.ID
	return op
}

func TestRestartWaitsForSwarmBeforeNextScale(t *testing.T) {
	c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
	restart := admitSwarmRuntime(t, f, "restart")
	f.writtenStatus = "updating"
	synctest.Test(t, func(t *testing.T) {
		completed := make(chan struct{})
		f.swarmCompleted = completed
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan state.Outcome, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			result <- c.runOperation(ctx, restart, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "app"}})
		}()
		defer func() { cancel(); <-done }()

		synctest.Wait()
		select {
		case out := <-result:
			t.Fatalf("restart returned while Swarm was updating: %+v", out)
		default:
		}
		intents, err := f.store.Intents(ctx, restart.ID)
		if err != nil || len(intents) != 1 || intents[0].Phase != "issued" {
			t.Fatalf("restart should be issued but unverified, intents %v, error %v", len(intents), err)
		}
		close(completed)
		select {
		case out := <-result:
			if out.State != "succeeded" {
				t.Fatalf("restart after Swarm completion = %s: %s", out.State, out.Public.Category().Text())
			}
			if err := c.finish(ctx, restart, out, target{}); err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("restart did not finish after Swarm completion")
		}

		scale := admitSwarmRuntime(t, f, "scale")
		f.writtenStatus = ""
		two := 2
		out := c.runOperation(ctx, scale, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "app", Replicas: &two}})
		if out.State != "succeeded" || f.updates != 2 || f.writtenVersion != 10 {
			t.Fatalf("scale = %s: %s, writes %d at version %d", out.State, out.Public.Category().Text(), f.updates, f.writtenVersion)
		}
		if err := c.finish(ctx, scale, out, target{}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRuntimeFailsWithoutRecoveryWhenHandUpdateDoesNotSettle(t *testing.T) {
	two := 2
	for _, req := range []api.DeployRequest{
		{Kind: "restart", App: "app"},
		{Kind: "scale", App: "app", Replicas: &two},
	} {
		t.Run(req.Kind, func(t *testing.T) {
			c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
			op := admitSwarmRuntime(t, f, req.Kind)
			f.updateStatus.State = "updating"
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				var deadline time.Time
				f.inspect = func(ctx context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
					if d, ok := ctx.Deadline(); ok {
						deadline = d
					}
					return live, nil
				}
				out := c.runOperation(ctx, op, Actor{}, Request{DeployRequest: req})
				if deadline.IsZero() || !time.Now().Equal(deadline) {
					t.Errorf("returned at %v, want operation deadline %v", time.Now(), deadline)
				}
				const want = "deadline exceeded before the previous service update settled"
				if out.State != "failed" || out.Public.Category().Text() != want || f.updates != 0 {
					t.Errorf("outcome = %s: %s, writes %d, want failed: %s, writes 0", out.State, out.Public.Category().Text(), f.updates, want)
				}
				if !PublicMessage(want) {
					t.Errorf("failure message %q is not public", want)
				}
				intents, err := f.store.Intents(ctx, op.ID)
				if err != nil || len(intents) != 1 || intents[0].Phase != "intent" {
					t.Errorf("intents = %+v, error %v, want one intent in phase intent", intents, err)
				}
				if err := c.finish(ctx, op, out, target{}); err != nil {
					t.Fatal(err)
				}
				if lock, err := c.Store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("environment lock = %+v, error %v, want no lock", lock, err)
				}
			})
		})
	}
}

func TestRuntimeRequiresRecoveryWhenSwarmDoesNotComplete(t *testing.T) {
	two := 2
	for _, req := range []api.DeployRequest{
		{Kind: "restart", App: "app"},
		{Kind: "scale", App: "app", Replicas: &two},
	} {
		for _, status := range []string{"paused", "rollback_completed", "updating"} {
			t.Run(req.Kind+"/"+status, func(t *testing.T) {
				c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
				op := admitSwarmRuntime(t, f, req.Kind)
				f.writtenStatus = status
				synctest.Test(t, func(t *testing.T) {
					ctx := t.Context()
					out := c.runOperation(ctx, op, Actor{}, Request{DeployRequest: req})
					if out.State != "recovery_required" || out.Public.Category().Text() != "service update requires recovery" || f.updates != 1 {
						t.Fatalf("%s with Swarm %s = %s: %s, writes %d", req.Kind, status, out.State, out.Public.Category().Text(), f.updates)
					}
					if err := c.finish(ctx, op, out, target{}); err != nil {
						t.Fatal(err)
					}
					active, err := f.store.Active(ctx)
					if err != nil || active.ID != op.ID || active.State != "recovery_required" {
						t.Fatalf("active operation = %s: %s, error %v", active.ID, active.State, err)
					}
				})
			})
		}
	}
}

// Docker can repeat an update by itself, so Swarm can answer that an update it applied is out of sequence.
func TestRuntimeAcceptsAnUpdateAppliedBeforeItsConflict(t *testing.T) {
	two := 2
	for _, tc := range []struct {
		name string
		req  api.DeployRequest
		// labels are the running task's: a scale changes only the count of a service whose tasks Kedgr labelled.
		labels    string
		countOnly bool
	}{
		{"restart", api.DeployRequest{Kind: "restart", App: "app"}, `{}`, false},
		{"count-only scale", api.DeployRequest{Kind: "scale", App: "app", Replicas: &two},
			`{"kedgr.project":"","kedgr.environment":"test","kedgr.app":"app","kedgr.role":"web","kedgr.operation":"previous"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
			before := json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag","Labels":` + tc.labels + `}},"Mode":{"Replicated":{"Replicas":1}}}`)
			f.spec = before
			op := admitSwarmRuntime(t, f, tc.req.Kind)
			f.answer = outOfSequence()
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				out := c.runOperation(t.Context(), op, Actor{}, Request{DeployRequest: tc.req})
				if elapsed := time.Since(start); out.State != "succeeded" || f.updates != 1 || elapsed != 0 {
					t.Fatalf("outcome = %s: %s %q, writes %d, elapsed %v, want succeeded with one write at once", out.State, out.Public.Category().Text(), out.Public.Reason().Text(), f.updates, elapsed)
				}
				if sameTaskTemplate(before, f.spec) != tc.countOnly {
					t.Fatalf("written spec %s, want the same task template: %v", f.spec, tc.countOnly)
				}
			})
		})
	}
}

// A runtime operation that fails before its write ends failed, as a deploy does: there is nothing to recover.
func TestRuntimeFailsWithoutRecoveryBeforeItsWrite(t *testing.T) {
	two := 2
	private := errors.New("private Docker detail")
	for _, tc := range []struct {
		name, category, reason string
		// inspect is the answer to the inspection before the write. cancel ends the operation's context.
		inspect func(live *engine.ServiceSnapshot, cancel context.CancelFunc) error
	}{
		{"unreadable service", "inspection_failed", "service inspection failed before update",
			func(*engine.ServiceSnapshot, context.CancelFunc) error { return private }},
		{"another service", "service_changed", "service changed before update",
			func(live *engine.ServiceSnapshot, _ context.CancelFunc) error { live.ID = "other"; return nil }},
		{"context ended", "canceled", " failed: service preparation",
			func(_ *engine.ServiceSnapshot, cancel context.CancelFunc) error { cancel(); return private }},
	} {
		for _, req := range []api.DeployRequest{
			{Kind: "restart", App: "app"},
			{Kind: "scale", App: "app", Replicas: &two},
		} {
			t.Run(tc.name+"/"+req.Kind, func(t *testing.T) {
				c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
				op := admitSwarmRuntime(t, f, req.Kind)
				var output bytes.Buffer
				c.Log = slog.New(slog.NewJSONHandler(&output, nil))
				ctx, cancel := context.WithCancel(logctx.With(t.Context(), c.OperationLogger(op)))
				defer cancel()
				inspections := 0
				f.inspect = func(_ context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
					inspections++
					if inspections == 1 {
						return live, nil
					}
					err := tc.inspect(&live, cancel)
					return live, err
				}
				out := c.runOperation(ctx, op, Actor{}, Request{DeployRequest: req})
				if out.State != "failed" || f.updates != 0 || inspections != 2 {
					t.Errorf("outcome = %s: %s, writes %d, inspections %d, want failed with no write", out.State, out.Public.Category().Text(), f.updates, inspections)
				}
				want := tc.reason
				if strings.HasPrefix(want, " ") {
					want = req.Kind + want
				}
				if got := out.Public.Reason().Text(); got != want {
					t.Errorf("reason = %q, want %q", got, want)
				}
				intents, err := f.store.Intents(t.Context(), op.ID)
				if err != nil || len(intents) != 1 || intents[0].Phase != "intent" {
					t.Errorf("intents = %+v, error %v, want one intent in phase intent", intents, err)
				}
				if err := c.finish(t.Context(), op, out, target{}); err != nil {
					t.Fatal(err)
				}
				if lock, err := c.Store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("environment lock = %+v, error %v, want no lock", lock, err)
				}
				assertRuntimeRecoveryLog(t, &output, op.ID, tc.category)
			})
		}
	}
}

// The mark decides between failed and recovery_required, so no error after a write that Swarm may have got carries it.
func TestApplyIntentMarksOnlyErrorsWithNothingWritten(t *testing.T) {
	broken := errors.New("broken")
	conflict := outOfSequence()
	for _, tc := range []struct {
		name string
		// record and mark fail that journal write with broken.
		record, mark bool
		kind         string
		// native is the update status. writes are the answers to the updates, in order; the last one repeats.
		native string
		writes []error
		// after is the answer to every inspection once a write was sent. change alters the service such an inspection shows.
		after     error
		change    func(live *engine.ServiceSnapshot, desired json.RawMessage)
		canceled  bool
		unbounded bool
		wantErr   error
		wantMark  bool
		wantSent  int
		wantWait  time.Duration
	}{
		{name: "context ended", canceled: true, wantErr: context.Canceled, wantMark: true},
		{name: "intent not recorded", record: true, wantErr: broken, wantMark: true},
		{name: "unknown kind", kind: "other", wantMark: true},
		{name: "previous update never settles", native: "updating", wantErr: errPreviousUpdateUnsettled, wantMark: true, wantWait: time.Minute},
		{name: "paused update", native: "paused", wantErr: errScaleUpdatePaused, wantMark: true},
		{name: "paused rollback", native: "rollback_paused", wantErr: errScaleRollbackPaused, wantMark: true},
		{name: "conflict without a deadline", unbounded: true, writes: []error{conflict}, wantErr: conflict, wantMark: true, wantSent: 1},
		{name: "conflict, then unreadable", writes: []error{conflict}, after: broken, wantErr: errServiceUpdateUncertain, wantSent: 1},
		{name: "conflict without a deadline, then unreadable", unbounded: true, writes: []error{conflict}, after: broken, wantErr: errServiceUpdateUncertain, wantSent: 1},
		{name: "conflict, then a foreign spec", writes: []error{conflict}, change: func(live *engine.ServiceSnapshot, _ json.RawMessage) {
			live.Spec = json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"i"}},"Mode":{"Replicated":{"Replicas":3}}}`)
		}, wantErr: errServiceChangedBeforeUpdate, wantMark: true, wantSent: 1},
		{name: "conflict, then the desired spec on another service", writes: []error{conflict}, change: func(live *engine.ServiceSnapshot, desired json.RawMessage) {
			live.ID, live.Spec = "other", desired
		}, wantErr: errServiceChangedBeforeUpdate, wantMark: true, wantSent: 1},
		{name: "conflict, then no answer", writes: []error{conflict, broken}, wantErr: errServiceUpdateUncertain, wantSent: 2, wantWait: unansweredUpdateWait},
		{name: "no answer", writes: []error{broken}, wantErr: errServiceUpdateUncertain, wantSent: 1, wantWait: unansweredUpdateWait},
		{name: "no answer, then unreadable", writes: []error{broken}, after: broken, wantErr: errServiceUpdateUncertain, wantSent: 1, wantWait: unansweredUpdateWait},
		{name: "refused", writes: []error{&engine.StatusError{Code: 400}}, wantErr: errServiceUpdateUncertain, wantSent: 1},
		{name: "written, then not journaled", writes: []error{nil}, mark: true, wantErr: broken, wantSent: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, intent := handUpdateFixture()
				intent.Before = json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"i"}},"Mode":{"Replicated":{"Replicas":2}}}`)
				intent.Desired = json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"i"}},"Mode":{"Replicated":{"Replicas":1}}}`)
				f.live.Spec = intent.Before
				f.live.UpdateStatus.State = tc.native
				if tc.kind != "" {
					intent.Kind = tc.kind
				}
				e := &answeredUpdateFake{mutationFake: f.mutationFake, writes: tc.writes, after: tc.after}
				if tc.change != nil {
					e.change = func(live *engine.ServiceSnapshot) { tc.change(live, intent.Desired) }
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if !tc.unbounded {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, time.Minute)
					defer stop()
				}
				if tc.canceled {
					cancel()
				}
				start := time.Now()
				err := applyIntent(ctx, brokenJournal{record: tc.record, mark: tc.mark, err: broken}, e, "op", intent, nil, nil)
				var before beforeServiceMutation
				if err == nil || tc.wantErr != nil && !errors.Is(err, tc.wantErr) || errors.As(err, &before) != tc.wantMark || e.sent != tc.wantSent {
					t.Fatalf("error = %v, marked %v, updates sent %d, want %v, marked %v, sent %d", err, errors.As(err, &before), e.sent, tc.wantErr, tc.wantMark, tc.wantSent)
				}
				if waited := time.Since(start); waited != tc.wantWait {
					t.Errorf("waited %v, want %v", waited, tc.wantWait)
				}
			})
		})
	}
}

type brokenJournal struct {
	record, mark bool
	err          error
}

func (j brokenJournal) RecordIntent(context.Context, string, state.Intent) error {
	if j.record {
		return j.err
	}
	return nil
}

func (j brokenJournal) MarkStep(context.Context, string, int, string, json.RawMessage, ...state.Event) error {
	if j.mark {
		return j.err
	}
	return nil
}

// answeredUpdateFake answers each update with the next of writes and applies only one answered with nil.
type answeredUpdateFake struct {
	mutationFake
	writes []error
	after  error
	change func(*engine.ServiceSnapshot)
	sent   int
}

func (f *answeredUpdateFake) InspectService(ctx context.Context, id string) (engine.ServiceSnapshot, error) {
	if f.sent > 0 && f.after != nil {
		return engine.ServiceSnapshot{}, f.after
	}
	live, err := f.mutationFake.InspectService(ctx, id)
	if f.sent > 0 && f.change != nil {
		f.change(&live)
	}
	return live, err
}

func (f *answeredUpdateFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.sent++
	if err := f.writes[min(f.sent, len(f.writes))-1]; err != nil {
		return err
	}
	return f.mutationFake.UpdateService(ctx, id, version, spec, auth)
}

func TestRuntimeRecoveryLogsUpdatePhase(t *testing.T) {
	c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
	op := admitSwarmRuntime(t, f, "restart")
	f.fail = true
	var output bytes.Buffer
	c.Log = slog.New(slog.NewJSONHandler(&output, nil))
	synctest.Test(t, func(t *testing.T) {
		ctx := logctx.With(t.Context(), c.OperationLogger(op))
		out := c.runOperation(ctx, op, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "app"}})
		if out.State != "recovery_required" || out.Public.Category().Text() != "service update requires recovery" {
			t.Fatalf("restart = %s: %s", out.State, out.Public.Category().Text())
		}
		if err := c.finish(ctx, op, out, target{}); err != nil {
			t.Fatal(err)
		}
	})
	assertRuntimeRecoveryLog(t, &output, op.ID, "outcome_uncertain")
}

func assertRuntimeRecoveryLog(t *testing.T, output *bytes.Buffer, opID, category string) {
	t.Helper()
	if strings.Contains(output.String(), "private Docker detail") {
		t.Fatal("recovery log contains raw Docker error")
	}
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["operation_id"] == opID && record["phase"] == "update" && record["error_category"] == category {
			return
		}
	}
	t.Fatalf("missing update phase with category %q in log: %s", category, output.String())
}

func TestRestartJournalAndRecoveryLock(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			key := filepath.Join(dir, "key")
			os.WriteFile(key, make([]byte, 32), 0600)
			if err := state.CopyTestDatabase(dir); err != nil {
				t.Fatal(err)
			}
			s, err := state.Open(dir, key, "stage")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			ctx := context.Background()
			first, _, err := s.Admit(ctx, state.Admission{RequestID: "first", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Finish(ctx, first.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
				t.Fatal(err)
			}
			op, _, err := s.Admit(ctx, state.Admission{RequestID: "restart", ActorID: "a", Kind: "restart", App: "app", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			f := &runtimeEngine{store: s, op: op.ID, fail: fail, spec: json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag"}},"Mode":{"Replicated":{"Replicas":1}}}`)}
			c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
			var out state.Outcome
			synctest.Test(t, func(*testing.T) {
				out = c.runOperation(ctx, op, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "app"}})
			})
			want := "succeeded"
			if fail {
				want = "recovery_required"
			}
			if out.State != want || f.updates != 1 {
				t.Fatalf("%s updates=%d", out.State, f.updates)
			}
			if err = s.Finish(ctx, op.ID, out); err != nil {
				t.Fatal(err)
			}
			_, err = s.Active(ctx)
			if fail && err != nil {
				t.Fatal("recovery lock released")
			}
			if !fail && err == nil {
				t.Fatal("completed lock remains")
			}
		})
	}
}

// A restart reads the project from the manifest of the applied release, so a service another project's deploy labelled is
// refused and left as it was.
func TestRestartRefusesAServiceOfAnotherProjectThanTheAppliedRelease(t *testing.T) {
	for label, want := range map[string]string{"other": "failed", "shop": "succeeded"} {
		t.Run(label, func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			key := filepath.Join(dir, "key")
			os.WriteFile(key, make([]byte, 32), 0600)
			if err := state.CopyTestDatabase(dir); err != nil {
				t.Fatal(err)
			}
			s, err := state.OpenForTest(dir, key, "stage")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			ctx := context.Background()
			first, _, err := s.Admit(ctx, state.Admission{RequestID: "first", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			applied, err := json.Marshal(manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"app": {Kind: "image", Roles: map[string]manifest.Role{"web": {}}}}})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Finish(ctx, first.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: applied, Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
				t.Fatal(err)
			}
			op, _, err := s.Admit(ctx, state.Admission{RequestID: "restart", ActorID: "a", Kind: "restart", App: "app", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			spec := `{"Name":"app-web","Labels":{"kedgr.project":"` + label + `"},"TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag"}},"Mode":{"Replicated":{"Replicas":1}}}`
			f := &runtimeEngine{store: s, op: op.ID, spec: json.RawMessage(spec)}
			c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
			out := c.runOperation(ctx, op, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "app"}})
			if out.State != want || (want == "failed") != (f.updates == 0) {
				t.Fatalf("%s updates=%d: %s", out.State, f.updates, out.Public.Category().Text())
			}
		})
	}
}
func TestScaleToZeroStopsTheRole(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	first, _, err := s.Admit(ctx, state.Admission{RequestID: "first", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, first.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "scale", ActorID: "a", Kind: "scale", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	f := &runtimeEngine{store: s, op: op.ID, spec: json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag"}},"Mode":{"Replicated":{"Replicas":1}}}`)}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
	zero := 0
	out := c.runOperation(ctx, op, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "app", Replicas: &zero}})
	if out.State != "succeeded" || f.updates != 1 {
		t.Fatalf("%s %s updates=%d", out.State, out.Public.Category().Text(), f.updates)
	}
	var stopped map[string]any
	if json.Unmarshal(f.spec, &stopped) != nil || stopped["Mode"].(map[string]any)["Replicated"].(map[string]any)["Replicas"] != float64(0) {
		t.Fatalf("role not stopped: %s", f.spec)
	}
}
func TestRedactExecOutputBeforeTruncation(t *testing.T) {
	text := strings.Repeat("x", 65530) + "supersecret"
	got := redactOutput([]byte(text), [][]byte{[]byte("supersecret")})
	if strings.Contains(got, "super") || len(got) > 65536 {
		t.Fatal("secret or oversized output")
	}
}
func TestPruneKeepsReferencedImages(t *testing.T) {
	owned := []state.AcquiredImage{{Ref: "old", ID: "id-old"}, {Ref: "keep", ID: "id-keep"}, {Ref: "foreign", ID: "id-container"}}
	got := pruneCandidates(owned, map[string]bool{"keep": true}, map[string]bool{"id-container": true})
	if len(got) != 1 || got[0].Ref != "old" {
		t.Fatalf("unexpected candidates: %v", got)
	}
}
func (f *runtimeEngine) InspectContainer(context.Context, string) (engine.ContainerSnapshot, error) {
	return engine.ContainerSnapshot{ID: "container", Running: true, Labels: map[string]string{"kedgr.operation": f.op}}, nil
}
func (f *runtimeEngine) Exec(context.Context, string, []string) (engine.ExecResult, error) {
	return engine.ExecResult{Output: []byte("token=secret-value"), ExitCode: 7}, nil
}
func TestExecStoresRedactedOutputPrivately(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, key, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	if err = s.PutSecret(ctx, state.Actor{ID: "a"}, state.SecretInfo{Name: "TOKEN"}, []byte("secret-value")); err != nil {
		t.Fatal(err)
	}
	first, _, err := s.Admit(ctx, state.Admission{RequestID: "first", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, first.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "exec", ActorID: "a", Kind: "exec", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec := fmt.Sprintf(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":%q}}}}`, op.ID)
	f := &runtimeEngine{store: s, op: op.ID, spec: []byte(spec)}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
	out := c.runExec(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{App: "app", Command: []string{"echo", "one arg"}}})
	if out.State != "failed" {
		t.Fatalf("outcome %v", out)
	}
	steps, err := s.Intents(ctx, op.ID)
	if err != nil || len(steps) != 1 || strings.Contains(string(steps[0].Receipt), "secret-value") || !strings.Contains(string(steps[0].Receipt), "[redacted]") {
		t.Fatalf("receipt %v %v", steps, err)
	}
	events, err := s.EventsAfter(ctx, op.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if strings.Contains(string(e.Data), "token=") {
			t.Fatal("output in public event")
		}
	}
}

type pruneEngine struct {
	*runtimeEngine
	images         []engine.InventoryImage
	containers     []engine.InventoryContainer
	services       []engine.InventoryService
	removed        []string
	inventoryError bool
	containersErr  error
	servicesErr    error
}

func (f *pruneEngine) InventoryImages(context.Context) ([]engine.InventoryImage, error) {
	if f.inventoryError {
		return nil, errors.New("unavailable")
	}
	return f.images, nil
}
func (f *pruneEngine) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	if f.containersErr != nil {
		return nil, f.containersErr
	}
	return f.containers, nil
}
func (f *pruneEngine) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	if f.servicesErr != nil {
		return nil, f.servicesErr
	}
	return f.services, nil
}
func (f *pruneEngine) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	for _, im := range f.images {
		for _, r := range im.RepoDigests {
			if r == ref {
				return engine.Image{ID: im.ID}, nil
			}
		}
	}
	return engine.Image{}, errors.New("missing")
}
func (f *pruneEngine) RemoveImageRef(_ context.Context, ref string) error {
	f.removed = append(f.removed, ref)
	return nil
}
func TestPruneProtectsContainersAndRetainedReleases(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "a", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []state.AcquiredImage{{Ref: "old", ID: "id-old"}, {Ref: "used", ID: "id-used"}, {Ref: "current", ID: "id-current"}} {
		if err = s.RecordImageAcquired(ctx, fallbackNodeID, x.Ref, x.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: "current", Manifest: []byte(`{"apps":{"app":{"deploy":{"retain":1}}}}`)}}); err != nil {
		t.Fatal(err)
	}
	op, _, err = s.Admit(ctx, state.Admission{RequestID: "p", ActorID: "a", Kind: "prune", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{{ID: "id-old", RepoDigests: []string{"old"}}, {ID: "id-used", RepoDigests: []string{"used"}}, {ID: "id-current", RepoDigests: []string{"current"}}}, containers: []engine.InventoryContainer{{ImageID: "id-used"}}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f)}
	out := c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "succeeded" || len(f.removed) != 1 || f.removed[0] != "old" {
		t.Fatalf("outcome %v removed %v", out, f.removed)
	}
}

func BenchmarkPruneAfter5000Deploys(b *testing.B) {
	dir := b.TempDir()
	s := openStoreAt(b, dir)
	ctx := context.Background()
	const retained = "example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const unused = "example/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	data := []byte(operationsReleaseManifest)
	if _, err := manifest.DecodeRelease(data, false); err != nil {
		b.Fatal(err)
	}
	for i := range 5000 {
		op, _, err := s.Admit(ctx, state.Admission{RequestID: fmt.Sprintf("deploy-%d", i), ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
		if err != nil {
			b.Fatalf("admit deploy %d: %v", i, err)
		}
		if i == 0 {
			for _, image := range []state.AcquiredImage{{Ref: retained, ID: "id-retained"}, {Ref: unused, ID: "id-unused"}} {
				if err := s.RecordImageAcquired(ctx, fallbackNodeID, image.Ref, image.ID); err != nil {
					b.Fatal(err)
				}
			}
		}
		if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: retained, Manifest: data}}); err != nil {
			b.Fatalf("finish deploy %d: %v", i, err)
		}
	}
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{
		{ID: "id-retained", RepoDigests: []string{retained}},
		{ID: "id-unused", RepoDigests: []string{unused}},
	}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f)}
	candidates, err := c.prunePlan(ctx)
	if err != nil || len(candidates) != 1 || len(candidates[0].images) != 1 || candidates[0].images[0].Ref != unused || candidates[0].images[0].ID != "id-unused" {
		b.Fatalf("prune candidates %v, error %v", candidates, err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := db.Close(); err != nil {
			b.Error(err)
		}
	})
	var releases int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM releases`).Scan(&releases); err != nil {
		b.Fatal(err)
	}
	actor, request := Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}}
	for b.Loop() {
		if _, err := c.planOperation(ctx, actor, request); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(releases), "release_rows")
}

// TestPruneLeavesTheHelperAlone checks that prune cannot select the overlay helper: its image was never acquired by a
// deploy, so it is not a candidate, and its container is not a journaled hook. Only the acquired image goes.
func TestPruneLeavesTheHelperAlone(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	deploy, _, err := s.Admit(ctx, state.Admission{RequestID: "a", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	// Kedgr records an image only while the operation that pulled it runs.
	if err = s.RecordImageAcquired(ctx, fallbackNodeID, "old", "id-old"); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, deploy.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "p", ActorID: "a", Kind: "prune", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{
		{ID: "id-old", RepoDigests: []string{"old"}},
		{ID: "id-helper", RepoTags: []string{"kedgr-helper:7da690fcc280"}},
	}, containers: []engine.InventoryContainer{
		{ID: "helper", ImageID: "id-helper", Labels: map[string]string{"kedgr.helper": "probe", "kedgr.environment": "stage"}},
	}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
	out := c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "succeeded" || len(f.removed) != 1 || f.removed[0] != "old" {
		t.Fatalf("outcome %v removed %v", out, f.removed)
	}
}

func TestPruneOnlyStoppedMatchingHook(t *testing.T) {
	h := state.CompletedOneOff{ID: "one", OperationID: "op", Role: "pre_hook"}
	good := engine.ContainerSnapshot{ID: "one", Labels: map[string]string{"kedgr.environment": "stage", "kedgr.operation": "op", "kedgr.oneoff": "pre_hook"}}
	if !ownedFinishedHook(good, h, scope.ID{Environment: "stage"}) {
		t.Fatal("owned stopped hook rejected")
	}
	good.Running = true
	if ownedFinishedHook(good, h, scope.ID{Environment: "stage"}) {
		t.Fatal("running hook accepted")
	}
	good.Running = false
	good.ID = "other"
	if ownedFinishedHook(good, h, scope.ID{Environment: "stage"}) {
		t.Fatal("foreign container accepted")
	}
}

func TestAFinishedHookOfAnotherEnvironmentIsNotOurs(t *testing.T) {
	h := state.CompletedOneOff{ID: "one", OperationID: "op", Role: "pre_hook"}
	for _, labels := range []map[string]string{
		{"kedgr.project": "blog", "kedgr.environment": "stage", "kedgr.operation": "op", "kedgr.oneoff": "pre_hook"},
		{"kedgr.project": "shop", "kedgr.environment": "prod", "kedgr.operation": "op", "kedgr.oneoff": "pre_hook"},
	} {
		if ownedFinishedHook(engine.ContainerSnapshot{ID: "one", Labels: labels}, h, scope.ID{Project: "shop", Environment: "stage"}) {
			t.Errorf("foreign hook accepted: %v", labels)
		}
	}
}

type hookPruneEngine struct {
	*pruneEngine
	container engine.ContainerSnapshot
	deleted   []string
}

func (f *hookPruneEngine) InspectContainer(context.Context, string) (engine.ContainerSnapshot, error) {
	return f.container, nil
}
func (f *hookPruneEngine) RemoveContainer(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return nil
}
func TestPruneRemovesOnlyJournaledStoppedHook(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, key, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	previous, _, err := s.Admit(ctx, state.Admission{RequestID: "h", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, previous.ID, state.Intent{Ordinal: 10000, Kind: "oneoff", Role: "pre_hook", Name: "owned", Desired: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, previous.ID, 10000, "finished", []byte(`{"id":"hook","exit":0}`)); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, previous.ID, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "p", ActorID: "a", Kind: "prune", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	f := &hookPruneEngine{pruneEngine: &pruneEngine{runtimeEngine: &runtimeEngine{}}, container: engine.ContainerSnapshot{ID: "hook", Labels: map[string]string{"kedgr.environment": "stage", "kedgr.operation": previous.ID, "kedgr.oneoff": "pre_hook"}}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
	out := c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "succeeded" || len(f.deleted) != 1 || f.deleted[0] != "hook" {
		t.Fatalf("outcome %v deleted %v", out, f.deleted)
	}
}
func TestWaitWithoutRoleChecksAllBindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		os.Chmod(dir, 0700)
		key := filepath.Join(dir, "key")
		os.WriteFile(key, make([]byte, 32), 0600)
		if err := state.CopyTestDatabase(dir); err != nil {
			t.Fatal(err)
		}
		s, err := state.OpenForTest(dir, key, "stage")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "a", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		bindings := []state.Binding{{App: "app", Role: "a", Name: "one", ServiceID: "id"}, {App: "app", Role: "b", Name: "two", ServiceID: "id2"}}
		if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(`{"apps":{"app":{"kind":"image","roles":{"a":{},"b":{}}}}}`), Bindings: bindings}}); err != nil {
			t.Fatal(err)
		}
		fake := &runtimeEngine{op: "generation", spec: []byte(`{"Name":"one","TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":"generation"}}},"Mode":{"Replicated":{"Replicas":1}}}`)}
		c := Controller{Store: s, Engine: fake, Hosts: hostOf(fake)}
		deadline, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		if err = c.Wait(deadline, "app", ""); err == nil || strings.Contains(err.Error(), "role required") {
			t.Fatalf("did not inspect each role: %v", err)
		}

	})
}

// waitFixture is a finished release whose one web role is bound to service "one" with ServiceID "id".
func waitFixture(t *testing.T) *state.Store {
	t.Helper()
	s := openStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "a", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	bindings := []state.Binding{{App: "app", Role: "web", Name: "one", ServiceID: "id"}}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: bindings}}); err != nil {
		t.Fatal(err)
	}
	return s
}

// A role stopped by scale --replicas 0 has no replicas and no kedgr.operation label, and is ready at once.
func TestWaitReturnsAtOnceForStoppedRole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engine1 := &runtimeEngine{spec: []byte(`{"Name":"one","TaskTemplate":{"ContainerSpec":{}},"Mode":{"Replicated":{"Replicas":0}}}`)}
		c := Controller{Store: waitFixture(t), Engine: engine1, Hosts: hostOf(engine1)}
		deadline, cancel := context.WithTimeout(context.Background(), testWait)
		defer cancel()
		started := time.Now()
		if err := c.Wait(deadline, "app", ""); err != nil {
			t.Fatalf("stopped role not ready: %v", err)
		}
		if elapsed := time.Since(started); elapsed > 10*time.Second {
			t.Fatalf("stopped role waited %v", elapsed)
		}

		if elapsed := time.Since(started); elapsed != 0 {
			t.Fatalf("stopped role advanced virtual time by %s, want 0", elapsed)
		}

	})
}

func TestWaitRefusesMissingOrNegativeReplicas(t *testing.T) {
	for name, spec := range map[string]string{
		"no mode":           `{"Name":"one","TaskTemplate":{"ContainerSpec":{}}}`,
		"negative replicas": `{"Name":"one","TaskTemplate":{"ContainerSpec":{}},"Mode":{"Replicated":{"Replicas":-1}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				engine2 := &runtimeEngine{spec: []byte(spec)}
				c := Controller{Store: waitFixture(t), Engine: engine2, Hosts: hostOf(engine2)}
				deadline, cancel := context.WithTimeout(context.Background(), testWait)
				defer cancel()
				if err := c.Wait(deadline, "app", ""); err == nil || err.Error() != "invalid bound service" {
					t.Fatalf("got %v, want invalid bound service", err)
				}
			})
		})
	}
}
func pruneFixture(t *testing.T) (*state.Store, state.Operation) {
	t.Helper()
	s := openStore(t)
	ctx := context.Background()
	deploy, _, err := s.Admit(ctx, state.Admission{RequestID: "a", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []state.AcquiredImage{{Ref: "old", ID: "id-old"}, {Ref: "prev", ID: "id-prev"}, {Ref: "current", ID: "id-current"}} {
		if err = s.RecordImageAcquired(ctx, fallbackNodeID, x.Ref, x.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Finish(ctx, deploy.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "p", ActorID: "a", Kind: "prune", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return s, op
}

// A service whose previous spec names an image that is gone protects nothing it cannot resolve, and aborts nothing: every
// image a container or a service spec still resolves to stays.
func TestPruneProceedsPastAnUnresolvableServiceImage(t *testing.T) {
	s, op := pruneFixture(t)
	spec := func(image string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"TaskTemplate":{"ContainerSpec":{"Image":%q}}}`, image))
	}
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{
		{ID: "id-old", RepoDigests: []string{"old"}}, {ID: "id-prev", RepoDigests: []string{"prev"}}, {ID: "id-current", RepoDigests: []string{"current"}},
	}, services: []engine.InventoryService{
		{ID: "unmanaged", Spec: spec("current"), PreviousSpec: spec("gone-image@sha256:aaaa")},
		{ID: "gone-current", Spec: spec("also-gone"), PreviousSpec: spec("prev")},
	}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
	out := c.runOperation(context.Background(), op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "succeeded" || len(f.removed) != 1 || f.removed[0] != "old" {
		t.Fatalf("outcome %+v removed %v: only the unreferenced image may go", out, f.removed)
	}
}

func TestPruneFailureCategoriesAreDistinct(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*pruneEngine)
		want string
	}{
		{"images", func(f *pruneEngine) { f.inventoryError = true }, "image inventory unavailable"},
		{"containers", func(f *pruneEngine) { f.containersErr = errors.New("boom") }, "container inventory unavailable"},
		{"services", func(f *pruneEngine) { f.servicesErr = errors.New("boom") }, "service inventory unavailable"},
		{"docker down", func(f *pruneEngine) { f.containersErr = fmt.Errorf("%w: dial unix", engine.ErrTransport) }, "Docker unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, op := pruneFixture(t)
			f := &pruneEngine{runtimeEngine: &runtimeEngine{}}
			tc.set(f)
			c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "stage"}
			out := c.runOperation(context.Background(), op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
			if out.State != "failed" || out.Public.Category().Text() != tc.want || len(f.removed) != 0 {
				t.Fatalf("outcome %+v removed %v, want %q", out, f.removed, tc.want)
			}
		})
	}
}

func TestExecPlanNamesTheCommandSoAPersonCanReviewIt(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	first, _, err := s.Admit(ctx, state.Admission{RequestID: "first", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, first.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
		t.Fatal(err)
	}
	spec := fmt.Sprintf(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":%q}}}}`, first.ID)
	engine3 := &runtimeEngine{store: s, op: first.ID, spec: []byte(spec)}
	c := Controller{Store: s, Engine: engine3, Hosts: hostOf(engine3), Environment: "stage"}
	plan, err := c.Plan(ctx, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "exec", App: "app", Command: []string{"rm", "-rf", "/data"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(plan.Command); string(got) != `["rm","-rf","/data"]` || plan.App != "app" {
		t.Fatalf("plan %+v", plan)
	}
	if plan.Exec == nil || plan.Exec.Target != "app-web" {
		t.Fatalf("an image app's exec plan names the role's service: %+v", plan.Exec)
	}
}

func TestPruneKeepsAnImageAnotherEnvironmentRetains(t *testing.T) {
	s, op := pruneFixture(t)
	other := openStore(t)
	ctx := context.Background()
	for _, release := range []struct{ id, digest string }{{"v1", "alias"}, {"v2", "new"}} {
		deploy, _, err := other.Admit(ctx, state.Admission{RequestID: release.id, ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = other.Finish(ctx, deploy.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: release.digest, Manifest: []byte(`{"apps":{"app":{"deploy":{"retain":2}}}}`)}}); err != nil {
			t.Fatal(err)
		}
	}
	otherController := Controller{Store: other}
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{{ID: "id-old", RepoDigests: []string{"old", "alias"}}, {ID: "id-prev", RepoDigests: []string{"prev"}}, {ID: "id-current", RepoDigests: []string{"current"}}}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Foreign: func(ctx context.Context) (Foreign, error) {
		images, err := otherController.RetainedImages(ctx)
		return Foreign{Images: images}, err
	}}
	out := c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "succeeded" || len(f.removed) != 2 || f.removed[0] == "old" || f.removed[1] == "old" {
		t.Fatalf("outcome %+v removed %v", out, f.removed)
	}
}

func TestPruneFailsWhenTheOthersRetainedImagesCannotBeRead(t *testing.T) {
	s, op := pruneFixture(t)
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{{ID: "id-old", RepoDigests: []string{"old"}}, {ID: "id-prev", RepoDigests: []string{"prev"}}, {ID: "id-current", RepoDigests: []string{"current"}}}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f), Foreign: func(context.Context) (Foreign, error) { return Foreign{}, errors.New("unavailable") }}
	out := c.runOperation(context.Background(), op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "failed" || out.Public.Category().Text() != "release history unavailable" || len(f.removed) != 0 {
		t.Fatalf("outcome %+v removed %v", out, f.removed)
	}
}

const operationsReleaseManifest = `{"project":"demo","apps":{"app":{"kind":"image","image":"example/web","roles":{"web":{}},"deploy":{"retain":2}}}}`

func TestPruneReadsOnlyTheAppliedManifest(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	ctx := t.Context()
	for _, digest := range []string{"prior", "current"} {
		op := admitRetentionFixture(t, s, digest, "deploy", "app")
		finishRetentionFixture(t, s, op, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: digest, Manifest: []byte(operationsReleaseManifest)}})
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// A historical payload stored as TEXT cannot be read into Release.Manifest, but its digest is still valid.
	if _, err := db.Exec(`UPDATE releases SET manifest=CAST(manifest AS TEXT) WHERE digest='prior'`); err != nil {
		t.Fatal(err)
	}
	c := Controller{Store: s}
	refs, err := c.RetainedImages(ctx)
	if err != nil || !refs["prior"] || !refs["current"] {
		t.Errorf("prune references = %v, error %v", refs, err)
	}
	if _, err := db.Exec(`UPDATE releases SET manifest=? WHERE digest='current'`, []byte(`{"apps":[]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RetainedImages(ctx); err == nil || err.Error() != "applied manifest unavailable" {
		t.Errorf("unreadable applied manifest = %v", err)
	}
}

func TestRetainedImagesIsTheRuleOfPrune(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	ctx := context.Background()
	data := []byte(operationsReleaseManifest)
	if _, err := manifest.DecodeRelease(data, false); err != nil {
		t.Fatalf("release fixture: %v", err)
	}
	var firstID int64
	for _, release := range []struct{ id, digest string }{{"one", "old"}, {"two", "prev"}, {"three", "current"}} {
		op, _, err := s.Admit(ctx, state.Admission{RequestID: release.id, ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: release.digest, Manifest: data}})
		if err != nil {
			t.Fatal(err)
		}
		if release.id == "one" {
			applied, err := s.Applied(ctx, "app")
			if err != nil {
				t.Fatal(err)
			}
			firstID = applied.ID
		}
	}
	c := Controller{Store: s}
	refs, err := c.RetainedImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if refs["old"] || !refs["prev"] || !refs["current"] {
		t.Fatalf("retained %v", refs)
	}
	t.Run("stored releases", func(t *testing.T) {
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		var old, total int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(CASE WHEN id=? THEN 1 END), COUNT(*) FROM releases WHERE environment=? AND app=?`, firstID, "test", "app").Scan(&old, &total); err != nil {
			t.Fatal(err)
		}
		if old != 0 || total != 2 {
			t.Fatalf("release %d has %d rows and app has %d rows, want 0 and 2", firstID, old, total)
		}
	})
}
