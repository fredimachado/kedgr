package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/session"
	"kedgr/internal/state"
)

func TestAppComposeContainersRequiresTheHostCapability(t *testing.T) {
	c := &Controller{Engine: &runtimeEngine{}, Hosts: OneServer("a", &serverHost{}), Environment: "lab"}
	m := manifest.Manifest{Project: "demo", Apps: map[string]manifest.App{"alpha": {Kind: "compose", File: "compose.yml"}}}
	if _, err := c.AppComposeContainers(context.Background(), m, "alpha"); !errors.Is(err, errComposeUnavailable) {
		t.Fatalf("containers: %v, want %v", err, errComposeUnavailable)
	}
}

// serverHost is one server's Docker host. It runs every container it is asked about, of generation gen, with the health it
// is set to; with no health it does not have the container and answers 404. It records the calls it gets.
type serverHost struct {
	name    string
	health  string
	gen     string
	streams *pipeStreams
	mu      sync.Mutex
	calls   []string
}

func (h *serverHost) log(format string, a ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, fmt.Sprintf(format, a...))
}
func (h *serverHost) callList() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.calls, ";")
}
func (h *serverHost) ResolveImage(context.Context, string, *engine.RegistryAuth) (string, error) {
	return "", errors.New("unexpected resolve")
}
func (h *serverHost) PullImage(context.Context, string, *engine.RegistryAuth) error {
	return errors.New("unexpected pull")
}
func (h *serverHost) InspectImage(context.Context, string) (engine.Image, error) {
	return engine.Image{}, errors.New("unexpected image inspect")
}
func (h *serverHost) InspectContainerHealth(_ context.Context, id string) (string, error) {
	h.log("health %s", id)
	if h.health == "" {
		return "", &engine.StatusError{Code: 404}
	}
	return h.health, nil
}
func (h *serverHost) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	h.log("inspect %s", id)
	if h.health == "" {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return engine.ContainerSnapshot{ID: id, Running: true, Labels: map[string]string{"kedgr.operation": h.gen}}, nil
}
func (h *serverHost) Exec(_ context.Context, id string, command []string) (engine.ExecResult, error) {
	h.log("exec %s %s", id, strings.Join(command, " "))
	return engine.ExecResult{Output: []byte("ok")}, nil
}
func (h *serverHost) StartExecSession(ctx context.Context, id string, command []string, tty bool) (*engine.Stream, string, error) {
	h.log("session %s %s", id, strings.Join(command, " "))
	return h.streams.open(ctx), "exec-on-" + h.name, nil
}
func (h *serverHost) ResizeExec(_ context.Context, id string, rows, cols uint16) error {
	h.log("resize %s %dx%d", id, rows, cols)
	return nil
}
func (h *serverHost) ExecExitCode(_ context.Context, id string) (int, error) {
	h.log("exit %s", id)
	return 0, nil
}

// twoServers is a cluster of the agent's server a and server b. A task on node n2 runs on b; any other node is a.
type twoServers struct{ a, b *serverHost }

func (s twoServers) Host(_ context.Context, name string) (Host, error) {
	switch name {
	case "a":
		return s.a, nil
	case "b":
		return s.b, nil
	}
	return nil, &engine.UnknownServerError{Server: name}
}
func (twoServers) Servers(context.Context) ([]string, error) { return []string{"a", "b"}, nil }
func (twoServers) AgentServer() string                       { return "a" }
func (twoServers) ServerOf(_ context.Context, node string) (string, error) {
	if node == "n2" {
		return "b", nil
	}
	return "a", nil
}

// healthHost answers every health read with health and err.
type healthHost struct {
	health string
	err    error
}

func (h healthHost) InspectContainerHealth(context.Context, string) (string, error) {
	return h.health, h.err
}

// A kedgr node shows no container without Kedgr's labels. Swarm runs a task only once its health check passed, so for a
// running task with a check of its own that refusal reads as healthy. Nothing else does.
func TestTaskHealthOnTakesSwarmsWordOnlyForAScopeRefusal(t *testing.T) {
	const checked = `{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}}}`
	scope := fmt.Errorf("read: %w", &engine.StatusError{Code: 403, NotKedgrs: true})
	running := engine.ServiceTask{ContainerID: "c", State: "running", DesiredState: "running", Spec: json.RawMessage(checked)}
	with := func(edit func(*engine.ServiceTask)) engine.ServiceTask {
		task := running
		edit(&task)
		return task
	}
	spec := func(s string) engine.ServiceTask {
		return with(func(t *engine.ServiceTask) { t.Spec = json.RawMessage(s) })
	}
	for _, tc := range []struct {
		name string
		host healthHost
		task engine.ServiceTask
		want string // the health; empty when the read's error stands
	}{
		{"refused, with a health check", healthHost{err: scope}, running, "healthy"},
		{"refused, without a health check", healthHost{err: scope}, spec(`{"ContainerSpec":{}}`), ""},
		{"refused, health check NONE", healthHost{err: scope}, spec(`{"ContainerSpec":{"Healthcheck":{"Test":["NONE"]}}}`), ""},
		{"refused, empty test", healthHost{err: scope}, spec(`{"ContainerSpec":{"Healthcheck":{"Test":[]}}}`), ""},
		{"refused, undecodable spec", healthHost{err: scope}, spec(`{"ContainerSpec":[]}`), ""},
		{"refused, no spec", healthHost{err: scope}, spec(``), ""},
		{"refused, starting", healthHost{err: scope}, with(func(t *engine.ServiceTask) { t.State = "starting" }), ""},
		{"refused, being shut down", healthHost{err: scope}, with(func(t *engine.ServiceTask) { t.DesiredState = "shutdown" }), ""},
		{"another 403", healthHost{err: &engine.StatusError{Code: 403}}, running, ""},
		{"no such container", healthHost{err: &engine.StatusError{Code: 404}}, running, ""},
		{"Docker failed", healthHost{err: &engine.StatusError{Code: 500}}, running, ""},
		{"unreachable", healthHost{err: engine.ErrTransport}, running, ""},
		{"read unhealthy", healthHost{health: "unhealthy"}, running, "unhealthy"},
		{"read starting", healthHost{health: "starting"}, running, "starting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			health, err := TaskHealthOn(t.Context(), tc.host, tc.task)
			wantErr := tc.host.err
			if tc.want != "" {
				wantErr = nil
			}
			if health != tc.want || !errors.Is(err, wantErr) {
				t.Fatalf("health = %q, err = %v, want %q, %v", health, err, tc.want, wantErr)
			}
		})
	}
}

// nodeTasks is a cluster whose tasks of the bound service all run on node n2.
type nodeTasks struct{ *runtimeEngine }

func (c nodeTasks) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := c.runtimeEngine.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = "n2"
	}
	return tasks, err
}

// twoServerExec is a controller of image app "app" whose only healthy container runs on server b, and the two servers.
func twoServerExec(t *testing.T) (*Controller, twoServers) {
	t.Helper()
	s := openStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: []byte(runtimeTestManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}}); err != nil {
		t.Fatal(err)
	}
	spec := `{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":"gen1"}}}}`
	cluster := nodeTasks{&runtimeEngine{store: s, op: "gen1", spec: []byte(spec)}}
	hosts := twoServers{a: &serverHost{name: "a", gen: "gen1", streams: &pipeStreams{}}, b: &serverHost{name: "b", health: "healthy", gen: "gen1", streams: &pipeStreams{}}}
	return &Controller{Store: s, Engine: cluster, Hosts: hosts, Environment: "stage"}, hosts
}

func TestRolloutReadsTaskHealthOnTheTasksServer(t *testing.T) {
	hosts := twoServers{a: &serverHost{name: "a"}, b: &serverHost{name: "b", health: "healthy"}}
	cluster := nodeTasks{&runtimeEngine{op: "gen1"}}
	view := rolloutView{Engine: cluster, hosts: hosts}
	if err := convergenceError(newRolloutWatch(replicaGoal(t, "id", "gen1", 1), startBudget{uptime: 0}, rolloutTiming{}).Converge(context.Background(), replicaReader(view, "id", "gen1", 1)).state); err != nil {
		t.Fatalf("a task on n2 that b reports healthy: %v", err)
	}
	if got := hosts.a.callList(); got != "" {
		t.Fatalf("the agent's server was asked: %s", got)
	}
	hosts.b.health = "starting"
	if err := convergenceError(newRolloutWatch(replicaGoal(t, "id", "gen1", 1), startBudget{uptime: 0}, rolloutTiming{}).Converge(context.Background(), replicaReader(view, "id", "gen1", 1)).state); err == nil {
		t.Fatal("a task on n2 that b reports starting counted as healthy")
	}
}

// workerLabelledA is a cluster of the agent's node n1, named a, and a worker n2 labelled with the agent's server name.
type workerLabelledA struct{ engine.Cluster }

func (workerLabelledA) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{{ID: "n1", Hostname: "a"}, {ID: "n2", Hostname: "w2", Labels: map[string]string{"kedgr.server": "a"}}}, nil
}

// agentDaemon is the agent's daemon on node n1: it answers health as h does.
type agentDaemon struct {
	engine.Host
	h *serverHost
}

func (agentDaemon) NodeID(context.Context) (string, error) { return "n1", nil }
func (d agentDaemon) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	return d.h.InspectContainerHealth(ctx, id)
}

// tasksOn is a cluster whose tasks of the bound service all run on node.
type tasksOn struct {
	*runtimeEngine
	node string
}

func (c tasksOn) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := c.runtimeEngine.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = c.node
	}
	return tasks, err
}

func TestRolloutDoesNotReadAWorkerNamedLikeTheAgent(t *testing.T) {
	agent := &serverHost{name: "a", health: "healthy"}
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agentDaemon{h: agent}})
	if err != nil {
		t.Fatal(err)
	}
	hosts := EngineHosts(engine.Assemble(workerLabelledA{}, hs).Hosts())
	ctx := context.Background()
	// The agent's own node is read on the agent's host, so the fixture's health answer counts there.
	if err := convergenceError(newRolloutWatch(replicaGoal(t, "id", "gen1", 1), startBudget{uptime: 0}, rolloutTiming{}).Converge(ctx, replicaReader(rolloutView{Engine: tasksOn{&runtimeEngine{op: "gen1"}, "n1"}, hosts: hosts}, "id", "gen1", 1)).state); err != nil {
		t.Fatalf("a task on the agent's node n1 that the agent reports healthy: %v", err)
	}
	asked := agent.callList()
	if err := convergenceError(newRolloutWatch(replicaGoal(t, "id", "gen1", 1), startBudget{uptime: 0}, rolloutTiming{}).Converge(ctx, replicaReader(rolloutView{Engine: tasksOn{&runtimeEngine{op: "gen1"}, "n2"}, hosts: hosts}, "id", "gen1", 1)).state); err == nil {
		t.Fatal("a task on worker n2, labelled with the agent's name, counted as healthy")
	}
	if got := agent.callList(); got != asked {
		t.Fatalf("the agent's host was asked about the worker's task: %q", strings.TrimPrefix(got, asked))
	}
}

func TestExecRunsOnTheSelectedTasksServer(t *testing.T) {
	c, hosts := twoServerExec(t)
	ctx := context.Background()
	op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "exec", ActorID: "a", Kind: "exec", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	out := c.runExec(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{App: "app", Command: []string{"true"}}})
	if out.State != "succeeded" {
		t.Fatalf("outcome %+v", out)
	}
	if got := hosts.b.callList(); !strings.Contains(got, "exec container true") {
		t.Fatalf("server b calls %q, want the exec", got)
	}
	if got := hosts.a.callList(); strings.Contains(got, "exec") {
		t.Fatalf("server a calls %q, want no exec", got)
	}
}

func TestInteractiveExecStaysOnOneHost(t *testing.T) {
	c, hosts := twoServerExec(t)
	ctx := context.Background()
	s, err := c.OpenSession(ctx, sessionAdmin, session.Request{Kind: "exec", App: "app", Command: []string{"sh"}, TTY: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(ctx)
	if s.Target != "app-web" {
		t.Fatalf("target %q, want the bound service", s.Target)
	}
	if err = s.Resize(ctx, session.Size{Rows: 30, Cols: 100}); err != nil {
		t.Fatal(err)
	}
	if code, err := s.Wait(ctx); err != nil || code != 0 {
		t.Fatalf("wait %d %v", code, err)
	}
	if got, want := hosts.b.callList(), "session container sh;resize exec-on-b 30x100;exit exec-on-b"; !strings.HasSuffix(got, want) {
		t.Fatalf("server b calls %q, want them to end %q", got, want)
	}
	if got := hosts.a.callList(); strings.Contains(got, "session") || strings.Contains(got, "resize") || strings.Contains(got, "exit") {
		t.Fatalf("server a calls %q", got)
	}
}

func TestControllerWithoutHostsRefusesHostWork(t *testing.T) {
	c, _ := twoServerExec(t)
	c.Hosts = nil
	ctx := context.Background()
	if _, err := c.Plan(ctx, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "exec", App: "app", Command: []string{"true"}}}); err == nil || err.Error() != "Docker unavailable" {
		t.Fatalf("exec plan: %v", err)
	}
	op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "exec", ActorID: "a", Kind: "exec", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if out := c.runExec(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{App: "app", Command: []string{"true"}}}); out.State != "failed" || out.Public.Category().Text() != "exec target unavailable" {
		t.Fatalf("exec outcome %+v", out)
	}

	s := openStore(t)
	deploy := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: &boundFake{}, Store: s, Environment: "test"}
	got := runBound(t, s, deploy, Request{DeployRequest: api.DeployRequest{RequestID: "pull", App: "web", Version: "sha256:" + strings.Repeat("d", 64), Manifest: dockerManifest(nil)}})
	// The preflight refuses a cluster without hosts as it refuses no Docker at all, before the pull.
	if got.State != "failed" || got.Err != "deployment preflight failed" {
		t.Fatalf("deploy %s: %q", got.State, got.Err)
	}
}

// eventCluster is a cluster that hears Docker's events.
type eventCluster struct {
	Engine
	events chan engine.Event
}

func (c eventCluster) Watch(func(engine.Event) bool) (<-chan engine.Event, func()) {
	return c.events, func() {}
}
func (eventCluster) EventsLive() bool { return true }

func TestRolloutViewPacesLikeACluster(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quiet := rolloutView{Engine: &runtimeEngine{}}
		events, stop := quiet.Watch(func(engine.Event) bool { return true })
		stop()
		if quiet.EventsLive() || events != nil {
			t.Fatalf("a cluster without events: live %t, channel %v", quiet.EventsLive(), events)
		}
		src := eventCluster{events: make(chan engine.Event, 1)}
		src.events <- engine.Event{ID: "e1"}
		heard := rolloutView{Engine: src}
		events, stop = heard.Watch(func(engine.Event) bool { return true })
		defer stop()
		if !heard.EventsLive() {
			t.Fatal("a cluster with events is not live")
		}
		select {
		case ev := <-events:
			if ev.ID != "e1" {
				t.Fatalf("event %+v", ev)
			}
		case <-time.After(time.Minute): // failure-only watchdog: the event is already queued
			t.Fatal("the cluster's event did not arrive")
		}
	})
}
