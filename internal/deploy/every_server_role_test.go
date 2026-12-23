package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

type everyServerRoleEngine struct {
	*loggedEngine
	mu                 sync.Mutex
	nodes              []engine.Node
	unhealthyImage     string
	unhealthyService   string
	onUpdate           func(name string)
	onDelete           func(name string)
	failDelete         map[string]error
	createContainerErr error
	desiredStatusReads int
	startedAt          map[string]time.Time
	lastUpdateDeadline time.Time
}

func (e *everyServerRoleEngine) Nodes(context.Context) ([]engine.Node, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]engine.Node(nil), e.nodes...), nil
}

func (e *everyServerRoleEngine) matchingNodes(spec json.RawMessage) []engine.Node {
	var s struct {
		TaskTemplate struct {
			Placement *struct {
				Constraints []string
			}
		}
	}
	_ = json.Unmarshal(spec, &s)
	var constraints []string
	if s.TaskTemplate.Placement != nil {
		constraints = s.TaskTemplate.Placement.Constraints
	}
	var out []engine.Node
	for _, n := range e.nodes {
		if !eligibleNode(n) {
			continue
		}
		ok := true
		for _, c := range constraints {
			k, v, found := strings.Cut(strings.TrimPrefix(c, "node.labels."), "==")
			if !found || n.Labels[k] != v {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, n)
		}
	}
	return out
}

func (e *everyServerRoleEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	snap, err := e.loggedEngine.InspectService(ctx, name)
	if err != nil {
		return snap, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if isGlobalSpec(snap.Spec) {
		snap.UpdateStatus = engine.UpdateStatus{}
		n := uint64(len(e.matchingNodes(snap.Spec)))
		snap.ServiceStatus = &engine.ServiceStatus{RunningTasks: n, DesiredTasks: n}
		e.desiredStatusReads++
	}
	return snap, nil
}

func (e *everyServerRoleEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	snap, err := e.loggedEngine.InspectService(ctx, id)
	if err != nil {
		return nil, err
	}
	if !isGlobalSpec(snap.Spec) {
		tasks, err := e.loggedEngine.ServiceTasks(ctx, id)
		if err != nil {
			return nil, err
		}
		e.mu.Lock()
		defaultNode := ""
		if len(e.nodes) > 0 {
			defaultNode = e.nodes[0].ID
		}
		e.mu.Unlock()
		for i := range tasks {
			if tasks[i].NodeID == "" {
				tasks[i].NodeID = defaultNode
			}
		}
		return tasks, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var s struct {
		Name         string
		TaskTemplate struct {
			ContainerSpec struct {
				Image  string
				Labels map[string]string
			}
		}
	}
	if err := json.Unmarshal(snap.Spec, &s); err != nil {
		return nil, err
	}
	prefix := "c-healthy-"
	unhealthy := false
	switch {
	case e.unhealthyService != "" && e.unhealthyImage != "":
		unhealthy = s.Name == e.unhealthyService && s.TaskTemplate.ContainerSpec.Image == e.unhealthyImage
	case e.unhealthyService != "":
		unhealthy = s.Name == e.unhealthyService
	case e.unhealthyImage != "":
		unhealthy = s.TaskTemplate.ContainerSpec.Image == e.unhealthyImage
	}
	if unhealthy {
		prefix = "c-starting-"
	}
	since := e.startedAt[id]
	if since.IsZero() {
		since = time.Now()
	}
	matched := e.matchingNodes(snap.Spec)
	tasks := make([]engine.ServiceTask, 0, len(matched))
	for _, n := range matched {
		tasks = append(tasks, engine.ServiceTask{
			ID:           "t-" + id + "-" + n.ID,
			ServiceID:    id,
			NodeID:       n.ID,
			ContainerID:  prefix + id + "-" + n.ID,
			State:        "running",
			DesiredState: "running",
			RunningSince: since,
			Slot:         0,
			Labels:       s.TaskTemplate.ContainerSpec.Labels,
		})
	}
	return tasks, nil
}

func (e *everyServerRoleEngine) InspectContainerHealth(_ context.Context, id string) (string, error) {
	if strings.HasPrefix(id, "c-starting-") {
		return "starting", nil
	}
	return "healthy", nil
}

func (e *everyServerRoleEngine) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return e.InspectContainerHealth(ctx, t.ContainerID)
}

func (e *everyServerRoleEngine) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	id, err := e.loggedEngine.CreateService(ctx, spec, auth)
	if err == nil {
		e.mu.Lock()
		if e.startedAt == nil {
			e.startedAt = map[string]time.Time{}
		}
		e.startedAt[id] = time.Now()
		e.mu.Unlock()
	}
	return id, err
}

func (e *everyServerRoleEngine) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	live, err := e.loggedEngine.InspectService(ctx, id)
	if err != nil {
		return err
	}
	if isGlobalSpec(live.Spec) != isGlobalSpec(spec) {
		return fmt.Errorf("service mode change is not allowed: %w", &engine.StatusError{Code: 400})
	}
	e.mu.Lock()
	onUpdate := e.onUpdate
	e.mu.Unlock()
	if onUpdate != nil {
		onUpdate(specName(spec))
	}
	if err := e.loggedEngine.UpdateService(ctx, id, version, spec, auth); err != nil {
		return err
	}
	e.mu.Lock()
	if e.startedAt == nil {
		e.startedAt = map[string]time.Time{}
	}
	e.startedAt[id] = time.Now()
	e.lastUpdateDeadline, _ = ctx.Deadline()
	e.mu.Unlock()
	return nil
}

func (e *everyServerRoleEngine) DeleteService(ctx context.Context, id string) error {
	name := id
	if snap, err := e.loggedEngine.InspectService(ctx, id); err == nil {
		if n := specName(snap.Spec); n != "" {
			name = n
		}
	}
	e.mu.Lock()
	onDelete := e.onDelete
	failErr := e.failDelete[name]
	e.mu.Unlock()
	if onDelete != nil {
		onDelete(name)
	}
	e.calls.add("service delete " + name)
	if failErr != nil {
		return failErr
	}
	return e.loggedEngine.DeleteService(ctx, id)
}

func (e *everyServerRoleEngine) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	e.mu.Lock()
	err := e.createContainerErr
	e.mu.Unlock()
	if err != nil {
		return "", err
	}
	return e.loggedEngine.CreateContainer(ctx, name, spec)
}

type everyServerHosts struct {
	host  Host
	nodes []engine.Node
}

func (h everyServerHosts) Host(context.Context, string) (Host, error) { return h.host, nil }
func (h everyServerHosts) Servers(context.Context) ([]string, error) {
	names := make([]string, 0, len(h.nodes))
	for _, n := range h.nodes {
		if s := n.Labels["kedgr.server"]; s != "" {
			names = append(names, s)
		}
	}
	slices.Sort(names)
	return names, nil
}
func (h everyServerHosts) AgentServer() string { return "a" }
func (h everyServerHosts) ServerOf(_ context.Context, node string) (string, error) {
	if node == "" {
		return "a", nil
	}
	for _, n := range h.nodes {
		if n.ID == node {
			return n.Labels["kedgr.server"], nil
		}
	}
	return "", &engine.UnknownNodeError{NodeID: node}
}

type everyServerFixture struct {
	t     *testing.T
	store *state.Store
	ctrl  *Controller
}

func (f *everyServerFixture) run(req Request) state.Operation {
	f.t.Helper()
	op, _, err := admit(f.t, f.ctrl, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		f.t.Fatalf("admit %s %s: %v", req.Kind, req.RequestID, err)
	}
	return waitOperation(f.t, f.ctrl, op.ID)
}

func (f *everyServerFixture) deploy(id, app, version string, m manifest.Manifest) state.Operation {
	f.t.Helper()
	return f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "deploy", App: app, Version: version, Manifest: m}})
}

func newEveryServerFixture(t *testing.T, nodes []engine.Node) (*everyServerFixture, *everyServerRoleEngine) {
	t.Helper()
	s := openStore(t)
	bound := &boundFake{}
	calls := &callLog{}
	docker := &loggedEngine{updatableFake: updatableFake{bound}, calls: calls}
	e := &everyServerRoleEngine{loggedEngine: docker, nodes: nodes}
	ctrl := &Controller{
		Engine:      e,
		Hosts:       everyServerHosts{host: e, nodes: nodes},
		Store:       s,
		Project:     ingressID.Project,
		Environment: ingressEnv,
		rolloutHold: zeroTestRolloutHold(),
	}
	return &everyServerFixture{t: t, store: s, ctrl: ctrl}, e
}

func everyServerManifest(t *testing.T, appExtra, roleExtra string) manifest.Manifest {
	t.Helper()
	raw := `{"project":"demo","network":"overlay",` +
		`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
		`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api"` + appExtra + `,"roles":{"web":{"command":["serve"]` + roleExtra + `}}}}}`
	m, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return *m
}

func twoTierAPINodes() []engine.Node {
	return []engine.Node{
		{ID: "n1", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "a", "tier": "api", "zone": "eu"}},
		{ID: "n2", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "b", "tier": "api", "zone": "eu"}},
	}
}

func TestImageRoleEveryServerIsGlobal(t *testing.T) {
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"labels":{"zone":"eu","tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	live, err := e.InspectService(context.Background(), "demo-test-api-web")
	if err != nil {
		t.Fatalf("InspectService: %v", err)
	}
	var spec struct {
		Name string
		Mode struct {
			Global     *struct{}
			Replicated *struct{ Replicas int }
		}
		TaskTemplate struct {
			Placement *struct {
				Constraints []string
			}
			Networks []struct {
				Aliases []string
			}
		}
		UpdateConfig   struct{ Order string }
		RollbackConfig struct{ Order string }
	}
	if err := json.Unmarshal(live.Spec, &spec); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	if spec.Name != "demo-test-api-web" {
		t.Errorf("Name = %q, want demo-test-api-web", spec.Name)
	}
	if spec.Mode.Global == nil || spec.Mode.Replicated != nil || strings.Contains(string(live.Spec), `"Replicated"`) {
		t.Errorf("Mode = %+v, raw = %s; want Global with no Replicated", spec.Mode, live.Spec)
	}
	wantConstraints := []string{"node.labels.tier==api", "node.labels.zone==eu"}
	if spec.TaskTemplate.Placement == nil || !slices.Equal(spec.TaskTemplate.Placement.Constraints, wantConstraints) {
		t.Errorf("Constraints = %+v, want %v", spec.TaskTemplate.Placement, wantConstraints)
	}
	if spec.UpdateConfig.Order != manifest.StartFirst || spec.RollbackConfig.Order != manifest.StartFirst {
		t.Errorf("Orders = update:%q rollback:%q, want %q", spec.UpdateConfig.Order, spec.RollbackConfig.Order, manifest.StartFirst)
	}
	if len(spec.TaskTemplate.Networks) != 1 || !slices.Contains(spec.TaskTemplate.Networks[0].Aliases, "api-web") {
		t.Errorf("Networks = %+v, want alias api-web", spec.TaskTemplate.Networks)
	}
}

func TestImageRoleEveryServerHonoursOrderAndUptime(t *testing.T) {
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	t.Run("stop-first order", func(t *testing.T) {
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"order":"stop-first"}`, `,"placement":{"every_server":true},"health":{"test":["CMD","true"]}`)
		plan, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m, DryRun: true}})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		const wantNote = "role web: stop-first, set by deploy.order"
		if !slices.Contains(plan.Notes, wantNote) {
			t.Errorf("plan notes = %q, want %q", plan.Notes, wantNote)
		}
		if op := f.deploy("dep-stop", "api", img, m); op.State != "succeeded" {
			t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
		}
		live, err := e.InspectService(context.Background(), "demo-test-api-web")
		if err != nil {
			t.Fatalf("InspectService: %v", err)
		}
		var spec struct {
			Mode struct {
				Global     *struct{}
				Replicated *struct{ Replicas int }
			}
			UpdateConfig struct {
				Order, FailureAction string
				Delay                time.Duration
			}
			RollbackConfig struct{ Order string }
		}
		if err := json.Unmarshal(live.Spec, &spec); err != nil {
			t.Fatal(err)
		}
		if spec.Mode.Global == nil || spec.Mode.Replicated != nil {
			t.Errorf("mode = %+v, want Global only", spec.Mode)
		}
		if spec.UpdateConfig.FailureAction != "pause" || spec.UpdateConfig.Delay != time.Second {
			t.Errorf("update config = %+v, want pause with a delay of 1s", spec.UpdateConfig)
		}
		if spec.UpdateConfig.Order != manifest.StopFirst || spec.RollbackConfig.Order != manifest.StopFirst {
			t.Errorf("orders = update:%q rollback:%q, want %q", spec.UpdateConfig.Order, spec.RollbackConfig.Order, manifest.StopFirst)
		}
	})

	t.Run("health.uptime", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, e := newEveryServerFixture(t, twoTierAPINodes())
			m := everyServerManifest(t, "", `,"placement":{"every_server":true},"health":{"uptime":"5s"}`)
			if op := f.deploy("dep-uptime", "api", img, m); op.State != "succeeded" {
				t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
			}
			live, err := e.InspectService(context.Background(), "demo-test-api-web")
			if err != nil {
				t.Fatalf("InspectService: %v", err)
			}
			var spec struct {
				Mode struct {
					Global     *struct{}
					Replicated *struct{ Replicas int }
				}
				TaskTemplate struct {
					ContainerSpec struct {
						Healthcheck *struct{ Test []string }
					}
				}
				UpdateConfig   struct{ Order string }
				RollbackConfig struct{ Order string }
			}
			if err := json.Unmarshal(live.Spec, &spec); err != nil {
				t.Fatal(err)
			}
			if spec.Mode.Global == nil || spec.Mode.Replicated != nil {
				t.Errorf("mode = %+v, want Global only", spec.Mode)
			}
			if spec.UpdateConfig.Order != manifest.StartFirst || spec.RollbackConfig.Order != manifest.StartFirst {
				t.Errorf("orders = update:%q rollback:%q, want %q", spec.UpdateConfig.Order, spec.RollbackConfig.Order, manifest.StartFirst)
			}
			if spec.TaskTemplate.ContainerSpec.Healthcheck == nil || !slices.Equal(spec.TaskTemplate.ContainerSpec.Healthcheck.Test, []string{"NONE"}) {
				t.Errorf("healthcheck = %+v, want [NONE]", spec.TaskTemplate.ContainerSpec.Healthcheck)
			}
		})
	})
}

func TestImageRoleEveryServerRedeployRestartRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		admin := Actor{ID: "admin", Admin: true}
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"placement":{"every_server":true,"labels":{"tier":"api"}}`, `,"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		live1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		svcID := live1.ID
		if !isGlobalSpec(live1.Spec) {
			t.Fatalf("deploy 1 spec is not global: %s", live1.Spec)
		}
		if e.desiredStatusReads == 0 {
			t.Fatal("deploy 1 did not read ServiceStatus.DesiredTasks")
		}

		// Redeploy image 2.
		if op := f.deploy("dep-2", "api", img2, m); op.State != "succeeded" {
			t.Fatalf("deploy 2 state=%s err=%q", op.State, op.Err)
		}
		live2, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		if live2.ID != svcID || !isGlobalSpec(live2.Spec) {
			t.Fatalf("deploy 2 id=%s (want %s) global=%v", live2.ID, svcID, isGlobalSpec(live2.Spec))
		}

		// Restart through operation entry point.
		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "api", DryRun: true}}); err != nil {
			t.Fatalf("Plan restart: %v", err)
		}
		readsBeforeRestart := e.desiredStatusReads
		restartStart := time.Now()
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart-1", Kind: "restart", App: "api"}}); op.State != "succeeded" {
			t.Fatalf("restart state=%s err=%q", op.State, op.Err)
		}
		live3, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		if live3.ID != svcID || !isGlobalSpec(live3.Spec) {
			t.Fatalf("restart id=%s (want %s) global=%v", live3.ID, svcID, isGlobalSpec(live3.Spec))
		}
		if e.desiredStatusReads <= readsBeforeRestart {
			t.Fatal("restart did not read ServiceStatus.DesiredTasks")
		}
		// With 2 DesiredTasks, inspectOperation sizes the restart budget for 2 sequential batches, not 1.
		wantAllowance, err := addStartupAllowance(serviceCleanupAllowance, 2*120*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.lastUpdateDeadline.Sub(restartStart); got != wantAllowance {
			t.Fatalf("restart budget allowance = %v, want %v (from DesiredTasks=2)", got, wantAllowance)
		}

		// Roll back to release 1.
		history, err := f.store.History(ctx, "api")
		if err != nil || len(history) != 2 {
			t.Fatalf("History(api) = %d, %v", len(history), err)
		}
		rel1 := history[1]
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback-1", Kind: "rollback", App: "api", TargetRelease: rel1.ID}}); op.State != "succeeded" {
			t.Fatalf("rollback state=%s err=%q", op.State, op.Err)
		}
		live4, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		if live4.ID != svcID || !isGlobalSpec(live4.Spec) {
			t.Fatalf("rollback id=%s (want %s) global=%v", live4.ID, svcID, isGlobalSpec(live4.Spec))
		}
		if !strings.Contains(string(live4.Spec), img1) {
			t.Fatalf("rollback spec did not restore %s: %s", img1, live4.Spec)
		}
	})
}

func TestImageRoleEveryServerFailedUpdateRestores(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		before, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}

		e.mu.Lock()
		e.unhealthyImage = img2
		e.mu.Unlock()
		op := f.deploy("dep-bad", "api", img2, m)
		if op.State != "rolled_back" {
			t.Fatalf("failed deploy state=%s err=%q, want rolled_back", op.State, op.Err)
		}

		after, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		if !isGlobalSpec(after.Spec) || !bytes.Equal(after.Spec, continuing(before.Spec)) {
			t.Fatalf("restored spec differs from before:\ngot:  %s\nwant: %s", after.Spec, continuing(before.Spec))
		}
	})
}

func TestDriftOfAnEveryServerRole(t *testing.T) {
	ctx := context.Background()
	f, _ := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	report, err := f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift after deploy: %v", err)
	}
	if len(report.Lines) != 0 || len(report.Scaled) != 0 {
		t.Fatalf("Drift after deploy reported lines=%q scaled=%q, want none", report.Lines, report.Scaled)
	}

	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart-1", Kind: "restart", App: "api"}}); op.State != "succeeded" {
		t.Fatalf("restart state=%s err=%q", op.State, op.Err)
	}
	report, err = f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift after restart: %v", err)
	}
	if len(report.Lines) != 0 || len(report.Scaled) != 0 {
		t.Fatalf("Drift after restart reported lines=%q scaled=%q, want none", report.Lines, report.Scaled)
	}
}

type noImageRunFake struct{ *runFake }

func (f noImageRunFake) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	f.log("create-missing-image")
	return "", &engine.StatusError{Code: 404}
}

func TestOneOffOfAnEveryServerRoleRunsOnAnEligibleServer(t *testing.T) {
	type oneOffCase struct {
		name      string
		placement *manifest.Placement
		agent     string
		nodes     []engine.Node
		wantHost  string
		noImgOnA  bool
	}
	cases := []oneOffCase{
		{
			name:      "labelled role, unlabelled agent",
			placement: &manifest.Placement{EveryServer: true, Labels: map[string]string{"tier": "api"}},
			agent:     "a",
			nodes: []engine.Node{
				readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
				readyNode("n2", "host-b", map[string]string{"kedgr.server": "b", "tier": "api"}),
			},
			wantHost: "b",
		},
		{
			name:      "unlabelled role, drained agent",
			placement: &manifest.Placement{EveryServer: true},
			agent:     "a",
			nodes: []engine.Node{
				{ID: "n1", Hostname: "host-a", State: "ready", Availability: "drain", Labels: map[string]string{"kedgr.server": "a"}},
				readyNode("n2", "host-b", map[string]string{"kedgr.server": "b"}),
			},
			wantHost: "b",
			noImgOnA: true,
		},
		{
			// Agent is "b" while worker is "a" so alphabetical order alone would pick "a" unless agent is preferred.
			name:      "unlabelled role, eligible agent preferred",
			placement: &manifest.Placement{EveryServer: true},
			agent:     "b",
			nodes: []engine.Node{
				readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
				readyNode("n2", "host-b", map[string]string{"kedgr.server": "b"}),
			},
			wantHost: "b",
		},
	}

	for _, tc := range cases {
		t.Run("run/"+tc.name, func(t *testing.T) {
			m := runManifest("main")
			role := m.Apps["web"].Roles["main"]
			role.Replicas = nil
			role.Placement = tc.placement
			m.Apps["web"].Roles["main"] = role

			c, fAgent, _ := runFixture(t, m)
			fOther := newRunFake()
			fAgent.logs = []byte("done\n")
			fOther.logs = []byte("done\n")

			var fa, fb *runFake
			if tc.agent == "a" {
				fa, fb = fAgent, fOther
			} else {
				fa, fb = fOther, fAgent
			}
			var hostA Host = fa
			if tc.noImgOnA {
				hostA = noImageRunFake{fa}
			}
			c.Engine = listedRun{fAgent, tc.nodes}
			c.Hosts = namedServers{
				agent: tc.agent,
				hosts: map[string]Host{"a": hostA, "b": fb},
				nodes: map[string]string{"n1": "a", "n2": "b"},
			}

			op, _, err := admit(t, c, context.Background(), runAdmin, runRequest("r1", "true"))
			if err != nil {
				t.Fatal(err)
			}
			if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
				t.Fatalf("state %s: %s", got.State, got.Err)
			}
			const wantCalls = "create,start,wait,logs,remove"
			if tc.wantHost == "b" {
				if fb.callList() != wantCalls || fa.callList() != "" {
					t.Fatalf("server b=%q, server a=%q; want b=%q and a empty", fb.callList(), fa.callList(), wantCalls)
				}
			} else {
				if fa.callList() != wantCalls || fb.callList() != "" {
					t.Fatalf("server a=%q, server b=%q; want a=%q and b empty", fa.callList(), fb.callList(), wantCalls)
				}
			}
		})

		t.Run("hook/"+tc.name, func(t *testing.T) {
			c, fAgent, id, p := hookFixture(t)
			fOther := &hookEngine{store: fAgent.store, op: id, exits: []int{0}}
			fAgent.exits = []int{0}

			var fa, fb *hookEngine
			if tc.agent == "a" {
				fa, fb = fAgent, fOther
			} else {
				fa, fb = fOther, fAgent
			}
			c.Engine = listedEngine{fAgent, tc.nodes}
			c.Hosts = namedServers{
				agent: tc.agent,
				hosts: map[string]Host{"a": fa, "b": fb},
				nodes: map[string]string{"n1": "a", "n2": "b"},
			}
			a := p.Request.Manifest.Apps["app"]
			a.Kind = "image"
			a.Placement = tc.placement
			a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"pre"}}}
			p.Request.Manifest.Apps["app"] = a

			if _, _, err := c.runPre(context.Background(), id, p); err != nil {
				t.Fatalf("runPre: %v", err)
			}
			wantCalls := []string{"create", "start", "wait"}
			if tc.wantHost == "b" {
				if !slices.Equal(fb.calls, wantCalls) || len(fa.calls) != 0 {
					t.Fatalf("server b=%q, server a=%q; want b=%q and a empty", fb.calls, fa.calls, wantCalls)
				}
			} else {
				if !slices.Equal(fa.calls, wantCalls) || len(fb.calls) != 0 {
					t.Fatalf("server a=%q, server b=%q; want a=%q and b empty", fa.calls, fb.calls, wantCalls)
				}
			}
		})
	}
}

func TestPlanOfAnEveryServerRoleIgnoresNodeCount(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	twoNodes := twoTierAPINodes()
	threeNodes := append(slices.Clone(twoNodes), engine.Node{
		ID: "n3", State: "ready", Availability: "active",
		Labels: map[string]string{"kedgr.server": "c", "tier": "api", "zone": "eu"},
	})
	f, e := newEveryServerFixture(t, twoNodes)
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	deployReq := Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m, DryRun: true}}
	planJSON := func(req Request) []byte {
		t.Helper()
		p, err := f.ctrl.Plan(ctx, admin, req)
		if err != nil {
			t.Fatalf("Plan(%s): %v", req.Kind, err)
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	deploy2 := planJSON(deployReq)
	e.mu.Lock()
	e.nodes = threeNodes
	e.mu.Unlock()
	f.ctrl.Hosts = everyServerHosts{host: e, nodes: threeNodes}
	deploy3 := planJSON(deployReq)
	if !bytes.Equal(deploy2, deploy3) {
		t.Fatalf("deploy plan changed with node count:\n2 nodes: %s\n3 nodes: %s", deploy2, deploy3)
	}

	// Deploy so restart can be planned, then compare restart plan across 2 and 3 nodes.
	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	restartReq := Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "api", DryRun: true}}
	restart3 := planJSON(restartReq)
	e.mu.Lock()
	e.nodes = twoNodes
	e.mu.Unlock()
	f.ctrl.Hosts = everyServerHosts{host: e, nodes: twoNodes}
	restart2 := planJSON(restartReq)
	if !bytes.Equal(restart2, restart3) {
		t.Fatalf("restart plan changed with node count:\n2 nodes: %s\n3 nodes: %s", restart2, restart3)
	}
}

func TestScaleRefusesAnEveryServerRole(t *testing.T) {
	const want = "the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server"
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	three := 3

	if !PublicMessage(want) {
		t.Errorf("PublicMessage(%q) = false, want true", want)
	}

	for _, tc := range []struct {
		name      string
		appExtra  string
		roleExtra string
		scaleRole string
	}{
		{
			name:      "role-level every_server",
			roleExtra: `,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`,
			scaleRole: "web",
		},
		{
			name:      "app-level every_server",
			appExtra:  `,"placement":{"every_server":true,"labels":{"tier":"api"}}`,
			roleExtra: `,"health":{"test":["CMD","true"]}`,
			scaleRole: "web",
		},
		{
			name:      "single-role app with empty role",
			appExtra:  `,"placement":{"every_server":true,"labels":{"tier":"api"}}`,
			roleExtra: `,"health":{"test":["CMD","true"]}`,
			scaleRole: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoleModeFixture(t)
			m := everyServerManifest(t, tc.appExtra, tc.roleExtra)
			if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
				t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
			}
			before := f.snapshot(t, "api")
			beforeInspects := f.eng.inspectCount()

			if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: tc.scaleRole, Replicas: &three, DryRun: true}}); err == nil || err.Error() != want {
				t.Fatalf("Plan scale = %v, want %q", err, want)
			}
			if _, _, err := f.ctrl.Admit(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "scale-1", Kind: "scale", App: "api", Role: tc.scaleRole, Replicas: &three}}); err == nil || err.Error() != want {
				t.Fatalf("Admit scale = %v, want %q", err, want)
			}
			f.assertUnchanged(t, "api", "", before)
			if got := f.eng.inspectCount(); got != beforeInspects {
				t.Fatalf("refused scale inspected Docker %d times, want 0", got-beforeInspects)
			}
		})
	}
}

func TestScaleKeepsRoleDiagnostics(t *testing.T) {
	const want = "the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server"
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	three := 3

	raw := `{"project":"demo","network":"overlay",` +
		`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
		`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","placement":{"every_server":true,"labels":{"tier":"api"}},` +
		`"roles":{"web":{"command":["serve"],"health":{"test":["CMD","true"]}},` +
		`"worker":{"command":["work"],"replicas":1,"placement":{"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}}}}}}`
	m, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}

	f := newRoleModeFixture(t)
	if op := f.deploy("dep-1", "api", img, *m); op.State != "succeeded" {
		t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
	}
	before := f.snapshot(t, "api")

	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: "", Replicas: &three, DryRun: true}}); err == nil || err.Error() != "role required" {
		t.Fatalf("Plan scale no role = %v, want %q", err, "role required")
	}
	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: "typo", Replicas: &three, DryRun: true}}); err == nil || err.Error() != "role not found" {
		t.Fatalf("Plan scale misspelled role = %v, want %q", err, "role not found")
	}
	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: "worker", Replicas: &three, DryRun: true}}); err != nil {
		t.Fatalf("Plan scale replicated sibling = %v, want nil", err)
	}
	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: "web", Replicas: &three, DryRun: true}}); err == nil || err.Error() != want {
		t.Fatalf("Plan scale global role = %v, want %q", err, want)
	}
	if _, _, err := f.ctrl.Admit(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "scale-web", Kind: "scale", App: "api", Role: "web", Replicas: &three}}); err == nil || err.Error() != want {
		t.Fatalf("Admit scale global role = %v, want %q", err, want)
	}
	f.assertUnchanged(t, "api", "", before)
}
