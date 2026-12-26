package deploy

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/state"
)

const (
	adoptedCheck    = `,"Healthcheck":{"Test":["CMD","true"]}`
	scaleBlindText  = "Kedgr cannot read the health of this service's containers on other servers until they carry its labels; run kedgr restart first, which replaces them, or deploy the app if the role is stopped"
	preflightFailed = "operation preflight failed"
)

// adoptedSpec is a service made by hand: no Kedgr label, a tag beside the digest, and settings no Kedgr deploy sends.
// container is added to its container settings.
func adoptedSpec(replicas int, container string) json.RawMessage {
	count, _ := json.Marshal(replicas) //nolint:errcheck // An int marshals.
	return json.RawMessage(`{"Name":"existing","Labels":{"team":"shop"},"TaskTemplate":{"ForceUpdate":3,"Runtime":"container",` +
		`"ContainerSpec":{"Image":"docker.io/example/web:v1@` + digestOfLetter("a") + `","User":"1000"` + container + `},` +
		`"Networks":[{"Target":"net"}]},"Mode":{"Replicated":{"Replicas":` + string(count) + `}},` +
		`"UpdateConfig":{"Parallelism":2,"FailureAction":"pause","Order":"stop-first"}}`)
}

// seedAdoptedScale is web after its adoption: request is the adopting operation's public request and digest the image of
// its release.
func seedAdoptedScale(t *testing.T, m manifest.Manifest, request, digest string, spec json.RawMessage) (*Controller, *swarmTasks) {
	t.Helper()
	s := openDurableStore(t)
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "adopt", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(request)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: digest, Manifest: raw, Bindings: []state.Binding{boundBinding("existing", "id")}}}); err != nil {
		t.Fatal(err)
	}
	f := &swarmTasks{runtimeEngine: runtimeEngine{engineAndHost: &boundFake{}, store: s, version: 9, spec: spec}}
	f.seedTasks()
	return &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}, f
}

func adoptedScaleRequest(t *testing.T) string {
	t.Helper()
	public, err := Request{DeployRequest: api.DeployRequest{App: "web", Adopt: true}}.publicRequest()
	if err != nil {
		t.Fatal(err)
	}
	return string(public)
}

func adoptedScaleFixture(t *testing.T, replicas int, updateState string) (*Controller, *swarmTasks, json.RawMessage) {
	t.Helper()
	spec := adoptedSpec(replicas, adoptedCheck)
	c, f := seedAdoptedScale(t, dockerManifest(nil), adoptedScaleRequest(t), "docker.io/example/web@"+digestOfLetter("a"), spec)
	f.updateStatus.State = updateState
	return c, f, spec
}

// scaleTo runs one scale of web to replicas and finishes it.
func scaleTo(t *testing.T, c *Controller, f *swarmTasks, replicas int) state.Operation {
	t.Helper()
	id, _ := json.Marshal(f.version) //nolint:errcheck // A number marshals.
	op := admitSwarmOp(t, t.Context(), c.Store, f, "scale-at-"+string(id), "scale")
	out := c.runOperation(t.Context(), op, Actor{Admin: true}, scaleFrom(nil, replicas))
	if out.State != "succeeded" {
		t.Fatalf("scale to %d = %s: %s", replicas, out.State, out.Public.Category().Text())
	}
	if err := c.finish(t.Context(), op, out, target{}); err != nil {
		t.Fatal(err)
	}
	return op
}

func (f *swarmTasks) containers() map[string]string {
	out := map[string]string{}
	for _, task := range f.liveTasks() {
		out[task.ID] = task.ContainerID
	}
	return out
}

func TestScaleOfAnAdoptedServiceKeepsItsTasks(t *testing.T) {
	c, f, before := adoptedScaleFixture(t, 1, "")
	adopted, err := c.Store.Applied(t.Context(), "web")
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		for _, step := range []struct {
			replicas int
			want     map[string]string
		}{
			{2, map[string]string{"task-1": "c-1", "task-2": "c-2"}},
			{3, map[string]string{"task-1": "c-1", "task-2": "c-2", "task-3": "c-3"}},
			{3, map[string]string{"task-1": "c-1", "task-2": "c-2", "task-3": "c-3"}},
			{1, map[string]string{"task-1": "c-1"}},
			{0, map[string]string{}},
			{2, map[string]string{"task-4": "c-4", "task-5": "c-5"}},
		} {
			op := scaleTo(t, c, f, step.replicas)
			if got := f.containers(); !maps.Equal(got, step.want) {
				t.Fatalf("containers after the scale to %d = %v, want %v", step.replicas, got, step.want)
			}
			if live := f.currentSpec(); !sameTaskTemplate(before, live) || serviceLabelOperation(t, live) != op.ID {
				t.Fatalf("scale to %d wrote %s, want the task template kept and the service labelled %s", step.replicas, live, op.ID)
			}
		}
		if applied, err := c.Store.Applied(t.Context(), "web"); err != nil || applied.OperationID != adopted.OperationID {
			t.Fatalf("applied release = %+v, %v, want the adoption's", applied, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := c.Wait(ctx, "web", "web"); err != nil {
			t.Fatalf("wait after the scales: %v", err)
		}
	})
}

// Without a generation label, only an adoption and its pinned image say which tasks are the release's.
func TestScaleRequiresABoundTaskIdentity(t *testing.T) {
	pinned := "docker.io/example/web@" + digestOfLetter("a")
	for _, tc := range []struct{ name, request, digest string }{
		{"a release that adopted nothing", `{}`, pinned},
		{"an adopted image without a digest", adoptedScaleRequest(t), "docker.io/example/web:v1"},
		{"a service that runs another image", adoptedScaleRequest(t), "docker.io/example/web@" + digestOfLetter("b")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := seedAdoptedScale(t, dockerManifest(nil), tc.request, tc.digest, adoptedSpec(1, adoptedCheck))
			assertScaleStopsBeforeTheJournal(t, c, f, 2, preflightFailed)
		})
	}
}

// swarmCluster is swarmTasks on the nodes a Swarm manager lists.
type swarmCluster struct {
	*swarmTasks
	nodes []engine.Node
	err   error
	reads int
}

func (e *swarmCluster) Nodes(context.Context) ([]engine.Node, error) {
	e.reads++
	return slices.Clone(e.nodes), e.err
}

// swarmServers is agent server a, whose Docker shows every container of node n1, and server b, whose kedgr node shows only
// Kedgr's containers of node n2.
type swarmServers struct {
	f       *swarmTasks
	refused map[string]bool // the containers b refused to show
}

func (s swarmServers) Host(_ context.Context, name string) (Host, error) {
	switch name {
	case "a":
		return swarmServer{swarmTasks: s.f, node: "n1"}, nil
	case "b":
		return swarmServer{swarmTasks: s.f, node: "n2", refused: s.refused}, nil
	}
	return nil, &engine.UnknownServerError{Server: name}
}
func (swarmServers) Servers(context.Context) ([]string, error) { return []string{"a", "b"}, nil }
func (swarmServers) AgentServer() string                       { return "a" }
func (swarmServers) ServerOf(_ context.Context, node string) (string, error) {
	return map[string]string{"n1": "a", "n2": "b"}[node], nil
}

type swarmServer struct {
	*swarmTasks
	node    string
	refused map[string]bool
}

func (h swarmServer) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	tasks := h.liveTasks()
	i := slices.IndexFunc(tasks, func(task engine.ServiceTask) bool { return task.ContainerID == id && task.NodeID == h.node })
	if i < 0 {
		return "", &engine.StatusError{Code: 404}
	}
	if h.refused != nil && !nodeproto.Kedgrs(tasks[i].Labels) {
		h.refused[id] = true
		return "", &engine.StatusError{Code: 403, NotKedgrs: true}
	}
	return h.swarmTasks.InspectContainerHealth(ctx, id)
}

func clusterNodes(ids ...string) []engine.Node {
	var nodes []engine.Node
	for _, id := range ids {
		nodes = append(nodes, engine.Node{ID: id, State: "ready", Availability: "active"})
	}
	return nodes
}

func TestAdoptedScaleUsesSwarmHealthOnAnotherServer(t *testing.T) {
	c, f, before := adoptedScaleFixture(t, 1, "")
	f.worker = []uint64{2}
	refused := map[string]bool{}
	c.Engine, c.Hosts = &swarmCluster{swarmTasks: f, nodes: clusterNodes("n1", "n2")}, swarmServers{f: f, refused: refused}
	synctest.Test(t, func(t *testing.T) {
		scaleTo(t, c, f, 2)
		if got, want := f.containers(), map[string]string{"task-1": "c-1", "task-2": "c-2"}; !maps.Equal(got, want) || !refused["c-2"] {
			t.Fatalf("containers = %v, refused %v, want %v with c-2 refused by its server", got, refused, want)
		}
		if !sameTaskTemplate(before, f.currentSpec()) {
			t.Fatalf("scale changed the task template: %s", f.currentSpec())
		}
	})
}

func TestScaleChecksHealthBeforeWriting(t *testing.T) {
	uptime := uptimeManifest("20s", "1m")
	for _, tc := range []struct {
		name      string
		container string
		manifest  *manifest.Manifest
		nodes     []string
		listErr   error
		replicas  int
		want      string // the refusal; empty for a scale that goes on
		reads     int    // how often the dry run lists the nodes
	}{
		{name: "check only in the image", nodes: []string{"n1", "n2"}, replicas: 2, want: scaleBlindText, reads: 1},
		{name: "check only in the image, same count", nodes: []string{"n1", "n2"}, replicas: 1, want: scaleBlindText, reads: 1},
		{name: "check turned off", container: `,"Healthcheck":{"Test":["NONE"]}`, nodes: []string{"n1", "n2"}, replicas: 2, want: scaleBlindText, reads: 1},
		{name: "uptime in the manifest, check only in the image", manifest: &uptime, nodes: []string{"n1", "n2"}, replicas: 2, want: scaleBlindText, reads: 1},
		{name: "node list unreadable", nodes: []string{"n1"}, listErr: engine.ErrTransport, replicas: 2, want: preflightFailed, reads: 1},
		{name: "one server", nodes: []string{"n1"}, replicas: 2, reads: 1},
		{name: "to zero", nodes: []string{"n1", "n2"}, replicas: 0},
		{name: "check of its own", container: adoptedCheck, nodes: []string{"n1", "n2"}, replicas: 2},
		{name: "Kedgr's containers", container: `,"Labels":{"kedgr.project":"proj","kedgr.environment":"test"}`, nodes: []string{"n1", "n2"}, replicas: 2},
		{name: "judged by uptime", container: `,"Healthcheck":{"Test":["NONE"]}`, manifest: &uptime, nodes: []string{"n1", "n2"}, replicas: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := dockerManifest(nil)
			if tc.manifest != nil {
				m = *tc.manifest
			}
			c, f := seedAdoptedScale(t, m, adoptedScaleRequest(t), "docker.io/example/web@"+digestOfLetter("a"), adoptedSpec(1, tc.container))
			e := &swarmCluster{swarmTasks: f, nodes: clusterNodes(tc.nodes...), err: tc.listErr}
			c.Engine, c.Hosts = e, swarmServers{f: f, refused: map[string]bool{}}
			dry := scaleFrom(nil, tc.replicas)
			dry.DryRun = true
			_, err := c.Plan(t.Context(), Actor{Admin: true}, dry)
			if (err != nil) != (tc.want != "") || e.reads != tc.reads {
				t.Fatalf("Plan = %v with %d node lists, want a refusal: %v, with %d", err, e.reads, tc.want != "", tc.reads)
			}
			if tc.want == "" {
				return
			}
			op := assertScaleStopsBeforeTheJournal(t, c, f, tc.replicas, tc.want)
			if tc.want != scaleBlindText {
				return
			}
			if err.Error() != tc.want || op.Err != tc.want || op.Reason != tc.want {
				t.Errorf("Plan says %q, the operation %q because %q, want %q", err, op.Err, op.Reason, tc.want)
			}
			// The approval display cuts a refusal at 200 characters.
			if len(tc.want) > 200 {
				t.Errorf("the refusal has %d characters, want at most 200", len(tc.want))
			}
		})
	}
}

// The added replica's first task fails. The scale waits until a healthy one follows, and resumes nothing.
func TestScaleOfAnAdoptedServiceFinishesAfterAFailedStart(t *testing.T) {
	c, f, before := adoptedScaleFixture(t, 2, "")
	f.failing = true
	synctest.Test(t, func(t *testing.T) {
		shown := make(chan engine.ServiceTask, 1)
		f.setOnListing(func(tasks []engine.ServiceTask) {
			if len(tasks) == 3 && tasks[2].State == "failed" {
				select {
				case shown <- tasks[2]:
				default:
				}
			}
		})
		op := admitSwarmOp(t, t.Context(), c.Store, f, "scale", "scale")
		result := make(chan state.Outcome, 1)
		go func() { result <- c.runOperation(t.Context(), op, Actor{Admin: true}, scaleFrom(nil, 3)) }()
		var retry engine.ServiceTask
		select {
		case retry = <-shown:
		case out := <-result:
			t.Fatalf("scale = %s: %s, before it listed the failed task", out.State, out.Public.Category().Text())
		}
		synctest.Wait()
		select {
		case out := <-result:
			t.Fatalf("scale = %s: %s, before its new replica ran", out.State, out.Public.Category().Text())
		default:
		}
		retry.ID, retry.ContainerID, retry.State, retry.Err, retry.ExitCode = "task-4", "c-4", "running", "", nil
		f.appendTask(retry)
		if out := <-result; out.State != "succeeded" {
			t.Fatalf("scale = %s: %s", out.State, out.Public.Category().Text())
		}
		if got := f.recordedWrites(); !slices.Equal(got, []string{"forward"}) {
			t.Errorf("writes = %v, want the scale's alone", got)
		}
		if got, want := f.containers(), map[string]string{"task-1": "c-1", "task-2": "c-2", "task-4": "c-4"}; !maps.Equal(got, want) {
			t.Errorf("containers = %v, want %v", got, want)
		}
		if live := f.currentSpec(); specFailureAction(live) != "pause" || !sameTaskTemplate(before, live) {
			t.Errorf("written spec = %s, want the update settings and the task template kept", strings.TrimSpace(string(live)))
		}
	})
}
