package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

func placedIngressManifest(t *testing.T, serversJSON, cloudflareExtra string) manifest.Manifest {
	t.Helper()
	image := "cloudflare/cloudflared@sha256:" + strings.Repeat("c", 64)
	servers := ""
	if serversJSON != "" {
		servers = `"servers":` + serversJSON + `,`
	}
	input := `{"project":"demo","network":"overlay",` + servers + `"ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"` + image + `"` + cloudflareExtra + `}},` + apiApp(true) + `}`
	m, err := manifest.DecodeJSON([]byte(input))
	if err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return *m
}

// An unplaced connector builds the exact same synthesized manifest as before placement existed, so an upgrade rolls
// nothing. A placed connector carries only its placement, the fields checkIngress needs, and for placement.server a
// minimal servers entry with no ssh or address.
func TestUnplacedConnectorManifestEqualsToday(t *testing.T) {
	unplaced := placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5"}}`, `,"dns":false,"tunnel":"custom-tun"`)
	creq, err := connectorRequest(unplaced, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	app, _, err := unplaced.ConnectorApp()
	if err != nil {
		t.Fatal(err)
	}
	today := manifest.Manifest{
		Project:    unplaced.Project,
		Network:    unplaced.NetworkName(ingressEnv),
		Protected:  unplaced.Protected,
		Registries: unplaced.Registries,
		Apps:       map[string]manifest.App{manifest.ConnectorAppName: app},
		Connector:  true,
	}
	gotBytes, err := json.Marshal(creq.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := json.Marshal(today)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("unplaced synthesized manifest drifted:\ngot:  %s\nwant: %s", gotBytes, wantBytes)
	}
	if creq.Manifest.Ingress != nil || creq.Manifest.Servers != nil {
		t.Fatalf("unplaced synthesized manifest carried ingress=%v servers=%v", creq.Manifest.Ingress, creq.Manifest.Servers)
	}

	onServer := placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","agent":true},"other":{"ssh":"ops@10.0.0.6","address":"10.0.0.6"}}`, `,"dns":false,"tunnel":"custom-tun","replicas":2,"placement":{"server":"test"}`)
	sreq, err := connectorRequest(onServer, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := sreq.Manifest.Validate(); err != nil {
		t.Fatalf("synthesized placed manifest failed Validate: %v", err)
	}
	if got := sreq.Manifest.RoleWhere(manifest.ConnectorAppName, "connector"); !manifest.SameWhere(got, manifest.OnServer{Server: "test"}) {
		t.Fatalf("synthesized RoleWhere = %#v, want OnServer test", got)
	}
	raw, err := json.Marshal(sreq.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	servers, ok := doc["servers"].(map[string]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("synthesized servers = %#v, want only test", doc["servers"])
	}
	srv, ok := servers["test"].(map[string]any)
	if !ok || len(srv) != 0 {
		t.Fatalf("synthesized servers.test = %#v, want empty object (no ssh, no address)", servers["test"])
	}
	ing, _ := doc["ingress"].(map[string]any)
	cf, _ := ing["cloudflare"].(map[string]any)
	for _, forbidden := range []string{"dns", "tunnel", "replicas"} {
		if _, present := cf[forbidden]; present {
			t.Fatalf("synthesized ingress.cloudflare carried %q: %s", forbidden, raw)
		}
	}

	onLabels := placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5"}}`, `,"placement":{"labels":{"tier":"edge"}}`)
	lreq, err := connectorRequest(onLabels, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	if lreq.Manifest.Servers != nil {
		t.Fatalf("label-placed synthesized manifest carried servers: %#v", lreq.Manifest.Servers)
	}
}

// A placement change makes connectorCurrent false; dns, tunnel and server-address changes do not. Placement reaches
// the connector's Swarm service spec. An older release stored without an ingress block reads as Anywhere.
func TestConnectorCurrentTracksPlacementOnly(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	seedDeployed(t, f.store, "api", apiBinding())

	base := placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","agent":true},"other":{"ssh":"ops@10.0.0.6","address":"10.0.0.6"}}`, `,"dns":true,"tunnel":"demo-test","placement":{"server":"test"}`)
	f.applyIngress("apply-placed", base)

	var spec struct {
		TaskTemplate struct {
			Placement struct {
				Constraints []string
			}
		}
	}
	if err := json.Unmarshal(f.connectorService().Spec, &spec); err != nil {
		t.Fatal(err)
	}
	if len(spec.TaskTemplate.Placement.Constraints) != 1 || spec.TaskTemplate.Placement.Constraints[0] != "node.labels.kedgr.server==test" {
		t.Fatalf("connector constraints = %v, want [node.labels.kedgr.server==test]", spec.TaskTemplate.Placement.Constraints)
	}

	rel, err := f.store.Applied(ctx, manifest.ConnectorAppName)
	if err != nil {
		t.Fatal(err)
	}
	checkCurrent := func(name string, m manifest.Manifest, want bool) {
		t.Helper()
		creq, err := connectorRequest(m, Request{}, ingressEnv, true)
		if err != nil {
			t.Fatalf("%s: connectorRequest: %v", name, err)
		}
		if got := f.ctrl.connectorCurrent(ctx, creq, rel.Digest, false); got != want {
			t.Errorf("%s: connectorCurrent = %v, want %v", name, got, want)
		}
	}

	checkCurrent("unchanged", base, true)
	checkCurrent("dns change", placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","agent":true},"other":{"ssh":"ops@10.0.0.6","address":"10.0.0.6"}}`, `,"dns":false,"tunnel":"demo-test","placement":{"server":"test"}`), true)
	checkCurrent("tunnel change", placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","agent":true},"other":{"ssh":"ops@10.0.0.6","address":"10.0.0.6"}}`, `,"dns":true,"tunnel":"other-tunnel","placement":{"server":"test"}`), true)
	checkCurrent("server address and ssh change", placedIngressManifest(t, `{"test":{"ssh":"root@10.0.0.99","address":"10.0.0.99","agent":true},"other":{"ssh":"ops@10.0.0.6","address":"10.0.0.6"}}`, `,"dns":true,"tunnel":"demo-test","placement":{"server":"test"}`), true)
	checkCurrent("placement server change", placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","agent":true},"other":{"ssh":"ops@10.0.0.6","address":"10.0.0.6"}}`, `,"dns":true,"tunnel":"demo-test","placement":{"server":"other"}`), false)
	checkCurrent("placement to labels", placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5"}}`, `,"dns":true,"tunnel":"demo-test","placement":{"labels":{"tier":"edge"}}`), false)
	checkCurrent("placement removed to anywhere", placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5"}}`, `,"dns":true,"tunnel":"demo-test"`), false)

	// An older release stored without an ingress block decodes and resolves as Anywhere, and stays current for an unplaced manifest.
	f2 := newIngressFixture(t)
	seedDeployed(t, f2.store, "api", apiBinding())
	unplaced := ingressManifest(t, "")
	f2.applyIngress("apply-old", unplaced)
	oldRel, err := f2.store.Applied(ctx, manifest.ConnectorAppName)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := manifest.DecodeRelease(oldRel.Manifest, true)
	if err != nil {
		t.Fatalf("DecodeRelease(older): %v", err)
	}
	if decoded.Ingress != nil {
		t.Fatalf("older release unexpectedly has ingress: %#v", decoded.Ingress)
	}
	if got := decoded.RoleWhere(manifest.ConnectorAppName, "connector"); !manifest.SameWhere(got, manifest.Anywhere{}) {
		t.Fatalf("older release RoleWhere = %#v, want Anywhere", got)
	}
	creqSame, err := connectorRequest(unplaced, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	if !f2.ctrl.connectorCurrent(ctx, creqSame, oldRel.Digest, false) {
		t.Fatal("unplaced upgrade reported connector not current")
	}
	creqPlaced, err := connectorRequest(base, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	if f2.ctrl.connectorCurrent(ctx, creqPlaced, oldRel.Digest, false) {
		t.Fatal("adding placement to an unplaced connector reported current")
	}
}

// A connector placed with every_server emits a Global Swarm service with no Replicated mode, the sorted label
// constraints when labels are set, and start-first update order.
func TestConnectorEveryServerIsGlobal(t *testing.T) {
	image := "cloudflare/cloudflared@sha256:" + strings.Repeat("c", 64)
	for _, tc := range []struct {
		name            string
		extra           string
		wantConstraints []string
	}{
		{
			name:            "labelled",
			extra:           `,"placement":{"every_server":true,"labels":{"zone":"a","tier":"edge"}}`,
			wantConstraints: []string{"node.labels.tier==edge", "node.labels.zone==a"},
		},
		{
			name:            "all servers",
			extra:           `,"placement":{"every_server":true}`,
			wantConstraints: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := placedIngressManifest(t, "", tc.extra)
			creq, err := connectorRequest(m, Request{}, ingressEnv, true)
			if err != nil {
				t.Fatal(err)
			}
			app := creq.Manifest.Apps[manifest.ConnectorAppName]
			role := app.Roles["connector"]
			order, _ := app.UpdateOrder("connector")
			where := creq.Manifest.RoleWhere(manifest.ConnectorAppName, "connector")
			raw, err := serviceSpec(ingressEnv, creq.Manifest.Project, manifest.ConnectorAppName, "connector",
				creq.Manifest.ServiceName(ingressEnv, manifest.ConnectorAppName, "connector"),
				"op-1", "net-1", image, func(v string) string { return creq.Manifest.VolumeName(ingressEnv, v) },
				nil, role, where, order, app.Deploy.DrainTimeout, nil, "json-file")
			if err != nil {
				t.Fatalf("serviceSpec: %v", err)
			}
			var spec struct {
				Mode struct {
					Global     *struct{}
					Replicated *struct{ Replicas int }
				}
				TaskTemplate struct {
					Placement *struct {
						Constraints []string
					}
				}
				UpdateConfig   struct{ Order string }
				RollbackConfig struct{ Order string }
			}
			if err := json.Unmarshal(raw, &spec); err != nil {
				t.Fatalf("unmarshal spec: %v", err)
			}
			if spec.Mode.Global == nil || spec.Mode.Replicated != nil || strings.Contains(string(raw), `"Replicated"`) {
				t.Fatalf("mode = %+v, raw = %s; want Global with no Replicated", spec.Mode, raw)
			}
			if spec.UpdateConfig.Order != manifest.StartFirst || spec.RollbackConfig.Order != manifest.StartFirst {
				t.Fatalf("orders = update:%q rollback:%q, want %q", spec.UpdateConfig.Order, spec.RollbackConfig.Order, manifest.StartFirst)
			}
			var gotConstraints []string
			if spec.TaskTemplate.Placement != nil {
				gotConstraints = spec.TaskTemplate.Placement.Constraints
			}
			if len(tc.wantConstraints) == 0 {
				if spec.TaskTemplate.Placement != nil {
					t.Fatalf("placement = %+v, want omitted", spec.TaskTemplate.Placement)
				}
				return
			}
			if len(gotConstraints) != len(tc.wantConstraints) {
				t.Fatalf("constraints = %v, want %v", gotConstraints, tc.wantConstraints)
			}
			for i, want := range tc.wantConstraints {
				if gotConstraints[i] != want {
					t.Fatalf("constraints[%d] = %q, want %q (all: %v)", i, gotConstraints[i], want, gotConstraints)
				}
			}
		})
	}
}

func TestConnectorRequestEveryServerValidates(t *testing.T) {
	m := placedIngressManifest(t, "", `,"placement":{"every_server":true,"labels":{"tier":"edge"}}`)
	creq, err := connectorRequest(m, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatalf("connectorRequest: %v", err)
	}
	if err := creq.Manifest.Validate(); err != nil {
		t.Fatalf("synthesized connector manifest Validate: %v", err)
	}
}

type globalRolloutFake struct {
	*eventedHealth
	mu     sync.Mutex
	spec   json.RawMessage
	status *engine.ServiceStatus
	tasks  []engine.ServiceTask
}

func (f *globalRolloutFake) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.spec == nil {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	var st *engine.ServiceStatus
	if f.status != nil {
		cp := *f.status
		st = &cp
	}
	return engine.ServiceSnapshot{ID: "svc-global", Version: 1, Spec: append(json.RawMessage(nil), f.spec...), ServiceStatus: st}, nil
}

func (f *globalRolloutFake) CreateService(_ context.Context, spec json.RawMessage, _ *engine.RegistryAuth) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spec = append(json.RawMessage(nil), spec...)
	return "svc-global", nil
}

func (f *globalRolloutFake) UpdateService(_ context.Context, _ string, _ uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spec = append(json.RawMessage(nil), spec...)
	return nil
}

func (f *globalRolloutFake) DeleteService(context.Context, string) error { return nil }

func (f *globalRolloutFake) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls.Add(1)
	return append([]engine.ServiceTask(nil), f.tasks...), nil
}

func (f *globalRolloutFake) TaskHealth(context.Context, engine.ServiceTask) (string, error) {
	return "healthy", nil
}

func globalTask(id, nodeID, generation string) engine.ServiceTask {
	return engine.ServiceTask{
		ID:           id,
		ServiceID:    "svc-global",
		NodeID:       nodeID,
		ContainerID:  "c-" + id,
		State:        "running",
		DesiredState: "running",
		Slot:         0,
		Labels:       map[string]string{"kedgr.operation": generation},
	}
}

// A global service rollout counts healthy Slot==0 tasks per NodeID against Docker's fresh ServiceStatus.DesiredTasks
// read on every poll: one healthy node waits for the second, two healthy tasks on the same node count once, a newly
// joined matching node raises DesiredTasks before rollout finishes. The completion matrix covers zero and missing counts.
func TestRolloutOfAGlobalServiceWaitsForEachNode(t *testing.T) {
	globalSpec := json.RawMessage(`{"Name":"demo-test-ingress-connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) + `"},"Placement":{"Constraints":["node.labels.tier==edge"]}}}`)

	t.Run("waits per node and re-reads ServiceStatus", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &globalRolloutFake{
				eventedHealth: newEventedHealth(),
				status:        &engine.ServiceStatus{DesiredTasks: 2},
				tasks:         []engine.ServiceTask{globalTask("t1", "n1", "op")},
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := goWait(t, ctx, func(ctx context.Context) error {
				_, err := createRole(ctx, &journalFake{}, f, "op", state.Intent{Kind: "create", Role: "connector", Name: "demo-test-ingress-connector", Generation: "op", Desired: globalSpec}, nil, 1, startBudget{limit: 3}, rolloutTiming{})
				return err
			})
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("finished with only 1 of 2 nodes healthy: %v", err)
			default:
			}

			// A second healthy task on the same node n1 still counts as 1 node.
			f.mu.Lock()
			f.tasks = append(f.tasks, globalTask("t1b", "n1", "op"))
			f.mu.Unlock()
			f.send(healthStatus("svc-global"))
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("two healthy tasks on the same node satisfied 2-node rollout: %v", err)
			default:
			}

			// A third eligible matching node joins before n2 becomes healthy: DesiredTasks rises to 3 (R-C3).
			f.mu.Lock()
			f.status = &engine.ServiceStatus{DesiredTasks: 3}
			f.tasks = append(f.tasks, globalTask("t2", "n2", "op"))
			f.mu.Unlock()
			f.send(healthStatus("svc-global"))
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("finished at 2 healthy nodes after DesiredTasks rose to 3: %v", err)
			default:
			}

			// Once n3 is also healthy, all 3 nodes are covered and the rollout succeeds.
			f.mu.Lock()
			f.tasks = append(f.tasks, globalTask("t3", "n3", "op"))
			f.mu.Unlock()
			f.send(healthStatus("svc-global"))
			synctest.Wait()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("rollout failed once all nodes healthy: %v", err)
				}
			case <-time.After(testWait):
				t.Fatal("rollout did not finish once all nodes were healthy")
			}
		})
	})

}

type globalStatusEngine struct {
	Engine
	spec   json.RawMessage
	status *engine.ServiceStatus
	tasks  []engine.ServiceTask
}

func (e *globalStatusEngine) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	return engine.ServiceSnapshot{ID: "conn-global-id", Version: 1, Spec: e.spec, ServiceStatus: e.status}, nil
}

func (e *globalStatusEngine) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return append([]engine.ServiceTask(nil), e.tasks...), nil
}

// IngressStatus reports Running 2 of 2 for a global connector running healthy Slot==0 tasks on two nodes, and counts
// duplicate healthy tasks on the same node only once.
func TestIngressStatusOfAGlobalConnector(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply-1", ingressManifest(t, ""))

	binding := state.Binding{App: manifest.ConnectorAppName, Role: "connector", Name: "demo-test-ingress-connector", ServiceID: "conn-global-id"}
	seedDeployed(t, f.store, manifest.ConnectorAppName, binding)

	gen := "op-global"
	spec := json.RawMessage(`{"Name":"demo-test-ingress-connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":"` + gen + `"}},"Placement":{"Constraints":["node.labels.tier==edge"]}}}`)
	eng := &globalStatusEngine{
		Engine: f.docker,
		spec:   spec,
		status: &engine.ServiceStatus{RunningTasks: 2, DesiredTasks: 2},
		tasks: []engine.ServiceTask{
			{ID: "t1", ServiceID: "conn-global-id", NodeID: "n1", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
			{ID: "t2", ServiceID: "conn-global-id", NodeID: "n2", ContainerID: "c2", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
		},
	}
	hosts := twoServers{a: &serverHost{name: "a", health: "healthy"}, b: &serverHost{name: "b", health: "healthy"}}
	f.ctrl.Engine, f.ctrl.Hosts = eng, hosts

	status, err := f.ctrl.IngressStatus(ctx)
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 2 || status.Connector[0].Desired != 2 {
		t.Fatalf("connector = %+v, err = %v; want Running 2 of 2", status.Connector, err)
	}
	if hosts.a.callList() == "" || hosts.b.callList() == "" {
		t.Fatalf("expected health checks on both servers, got a=%q b=%q", hosts.a.callList(), hosts.b.callList())
	}

	// Two healthy tasks on the same node count once (1 of 2).
	eng.tasks = []engine.ServiceTask{
		{ID: "t1", ServiceID: "conn-global-id", NodeID: "n1", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
		{ID: "t1b", ServiceID: "conn-global-id", NodeID: "n1", ContainerID: "c1b", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
	}
	status, err = f.ctrl.IngressStatus(ctx)
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 1 || status.Connector[0].Desired != 2 {
		t.Fatalf("duplicate-node connector = %+v, err = %v; want Running 1 of 2", status.Connector, err)
	}
}

// Scaling an every_server connector is refused before planning or admission changes any state, with the exact public
// refusal text, while scaling a replicated connector is not refused by this check.
func TestScaleRefusesEveryServer(t *testing.T) {
	const want = "the connector runs on every matching server; change its placement instead"
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	two := 2

	for _, tc := range []struct {
		name  string
		extra string
	}{
		{"all servers", `,"placement":{"every_server":true}`},
		{"labelled", `,"placement":{"every_server":true,"labels":{"tier":"edge"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			m := placedIngressManifest(t, "", tc.extra)
			creq, err := connectorRequest(m, Request{}, ingressEnv, true)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(creq.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-every", ActorID: "admin", Kind: "deploy", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			binding := state.Binding{App: manifest.ConnectorAppName, Role: "connector", Name: "demo-test-ingress-connector", ServiceID: "conn-global-id"}
			if err := f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: manifest.ConnectorAppName, Digest: "sha256:" + strings.Repeat("c", 64), Manifest: raw, Bindings: []state.Binding{binding}}}); err != nil {
				t.Fatal(err)
			}
			f.calls.reset()

			if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{App: manifest.ConnectorAppName, Kind: "scale", Replicas: &two, DryRun: true}}); err == nil || err.Error() != want || !PublicMessage(err.Error()) {
				t.Fatalf("Plan scale = %v (public=%v), want %q", err, err != nil && PublicMessage(err.Error()), want)
			}
			if _, _, err := f.ctrl.Admit(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "scale-every", App: manifest.ConnectorAppName, Kind: "scale", Replicas: &two}}); err == nil || err.Error() != want || !PublicMessage(err.Error()) {
				t.Fatalf("Admit scale = %v (public=%v), want %q", err, err != nil && PublicMessage(err.Error()), want)
			}
			if _, err := f.store.Active(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("refused scale left active operation: %v", err)
			}
			if calls := f.calls.all(); len(calls) != 0 {
				t.Fatalf("refused scale touched Docker or Cloudflare: %v", calls)
			}
		})
	}

	// A replicated (unplaced) connector is not refused by the every_server check.
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply-replicated", ingressManifest(t, ""))
	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{App: manifest.ConnectorAppName, Kind: "scale", Replicas: &two, DryRun: true}}); err != nil {
		t.Fatalf("Plan scale on replicated connector unexpectedly failed: %v", err)
	}
}

// A global service with a user-added Swarm constraint Kedgr does not parse (node.platform.os==linux) still succeeds for
// IngressStatus and for a connector redeploy because desired tasks come from Docker's ServiceStatus.DesiredTasks.
func TestGlobalServiceWithUserConstraintSucceeds(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply-1", ingressManifest(t, ""))

	m := placedIngressManifest(t, "", `,"placement":{"every_server":true}`)
	creq, err := connectorRequest(m, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	rawManifest, err := json.Marshal(creq.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	gen := "op-prior"
	liveSpec := json.RawMessage(`{"Name":"demo-test-ingress-connector","Labels":{"kedgr.environment":"test","kedgr.project":"demo","kedgr.app":"ingress","kedgr.role":"connector","kedgr.operation":"` + gen + `"},"Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("b", 64) + `","Labels":{"kedgr.environment":"test","kedgr.project":"demo","kedgr.app":"ingress","kedgr.role":"connector","kedgr.operation":"` + gen + `"}},"Placement":{"Constraints":["node.platform.os==linux"]}}}`)

	binding := state.Binding{App: manifest.ConnectorAppName, Role: "connector", Name: "demo-test-ingress-connector", ServiceID: "conn-global-id"}
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-global-os", ActorID: "admin", Kind: "deploy", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: manifest.ConnectorAppName, Digest: "cloudflare/cloudflared@sha256:" + strings.Repeat("b", 64), Manifest: rawManifest, Bindings: []state.Binding{binding}}}); err != nil {
		t.Fatal(err)
	}

	eng := &globalDeployEngine{
		loggedEngine: f.docker,
		live: engine.ServiceSnapshot{
			ID:            "conn-global-id",
			Version:       3,
			Spec:          liveSpec,
			UpdateStatus:  engine.UpdateStatus{State: "completed"},
			ServiceStatus: &engine.ServiceStatus{RunningTasks: 2, DesiredTasks: 2},
		},
		nodes: []engine.Node{
			{ID: "n1", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "a"}},
			{ID: "n2", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "b"}},
		},
		tasks: []engine.ServiceTask{
			{ID: "t1", ServiceID: "conn-global-id", NodeID: "n1", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
			{ID: "t2", ServiceID: "conn-global-id", NodeID: "n2", ContainerID: "c2", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
		},
	}
	hosts := globalDeployHosts{host: f.docker}
	f.ctrl.Engine, f.ctrl.Hosts = eng, hosts

	// 1. IngressStatus succeeds with 2 of 2 from ServiceStatus.DesiredTasks despite node.platform.os==linux.
	status, err := f.ctrl.IngressStatus(ctx)
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 2 || status.Connector[0].Desired != 2 {
		t.Fatalf("IngressStatus with node.platform.os==linux: %+v, err=%v; want 2 of 2", status.Connector, err)
	}

	// 2. Redeploying the connector (new image) succeeds through preflight, update, and verification.
	f.applyIngress("apply-redeploy", m)
	if eng.updates != 1 {
		t.Fatalf("updates = %d, want 1", eng.updates)
	}
}

type globalDeployHosts struct{ host Host }

func (h globalDeployHosts) Host(context.Context, string) (Host, error) { return h.host, nil }
func (h globalDeployHosts) Servers(context.Context) ([]string, error)  { return []string{"a", "b"}, nil }
func (h globalDeployHosts) AgentServer() string                        { return "a" }
func (h globalDeployHosts) ServerOf(_ context.Context, node string) (string, error) {
	if node == "n2" {
		return "b", nil
	}
	return "a", nil
}

type globalDeployEngine struct {
	*loggedEngine
	mu      sync.Mutex
	live    engine.ServiceSnapshot
	nodes   []engine.Node
	tasks   []engine.ServiceTask
	updates int
}

func (e *globalDeployEngine) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if name == "demo-test-ingress-connector" || name == e.live.ID {
		return e.live, nil
	}
	return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
}

func (e *globalDeployEngine) UpdateService(_ context.Context, id string, _ uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.updates++
	e.live.Version++
	e.live.Spec = append(json.RawMessage(nil), spec...)
	var s struct{ Labels map[string]string }
	_ = json.Unmarshal(spec, &s)
	gen := s.Labels["kedgr.operation"]
	e.tasks = []engine.ServiceTask{
		{ID: "new-1", ServiceID: id, NodeID: "n1", ContainerID: "c-new-1", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
		{ID: "new-2", ServiceID: id, NodeID: "n2", ContainerID: "c-new-2", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": gen}},
	}
	return nil
}

func (e *globalDeployEngine) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]engine.ServiceTask(nil), e.tasks...), nil
}

func (e *globalDeployEngine) Nodes(context.Context) ([]engine.Node, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]engine.Node(nil), e.nodes...), nil
}

// A missing ServiceStatus on a live global service fails closed with errServiceStatusUnavailable, never 0 or 1.
func TestMissingServiceStatusFailsClosed(t *testing.T) {
	globalSnap := engine.ServiceSnapshot{
		ID:   "svc-1",
		Spec: json.RawMessage(`{"Mode":{"Global":{}}}`),
	}
	if n, err := snapshotDesiredTasks(globalSnap); !errors.Is(err, errServiceStatusUnavailable) {
		t.Fatalf("missing ServiceStatus = (%d, %v), want %v", n, err, errServiceStatusUnavailable)
	}
	globalSnap.ServiceStatus = &engine.ServiceStatus{DesiredTasks: 3}
	if n, err := snapshotDesiredTasks(globalSnap); err != nil || n != 3 {
		t.Fatalf("ServiceStatus DesiredTasks=3 = (%d, %v), want (3, nil)", n, err)
	}
	globalSnap.ServiceStatus = &engine.ServiceStatus{DesiredTasks: 0}
	if n, err := snapshotDesiredTasks(globalSnap); err != nil || n != 0 {
		t.Fatalf("ServiceStatus DesiredTasks=0 = (%d, %v), want (0, nil)", n, err)
	}
	for _, bad := range []string{`{"Mode":{}}`, `{"Name":"x"}`, `{"Mode":{"Replicated":{"Replicas":1},"Global":{}}}`} {
		if _, err := snapshotDesiredTasks(engine.ServiceSnapshot{Spec: json.RawMessage(bad)}); err == nil || err.Error() != "unsupported service mode" {
			t.Errorf("spec %s: err = %v, want unsupported service mode", bad, err)
		}
	}
}

// A global rollout moving from node {a} to disjoint node {b} finishes once b's new task is healthy (equal to
// DesiredTasks > 0) and a's old task is gone, even when Swarm never sets UpdateStatus.State to "completed" (F3).
func TestGlobalRolloutDisjointMoveWithoutUpdateCompleted(t *testing.T) {
	beforeSpec := json.RawMessage(`{"Name":"demo-test-ingress-connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("b", 64) + `","Labels":{"kedgr.operation":"op-old"}},"Placement":{"Constraints":["node.labels.tier==blue"]}}}`)
	desiredSpec := json.RawMessage(`{"Name":"demo-test-ingress-connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) + `","Labels":{"kedgr.operation":"op-new"}},"Placement":{"Constraints":["node.labels.tier==green"]}}}`)

	synctest.Test(t, func(t *testing.T) {
		f := &globalRolloutFake{
			eventedHealth: newEventedHealth(),
			spec:          beforeSpec,
			status:        &engine.ServiceStatus{DesiredTasks: 1},
			tasks:         []engine.ServiceTask{globalTask("t-old", "a", "op-old")},
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		intent := state.Intent{
			Kind:       "update",
			Role:       "connector",
			Name:       "demo-test-ingress-connector",
			ServiceID:  "svc-global",
			Generation: "op-new",
			Before:     beforeSpec,
			Desired:    desiredSpec,
		}
		done := goWait(t, ctx, func(ctx context.Context) error {
			return updateRole(ctx, &journalFake{}, f, "op-new", intent, nil, 1, startBudget{limit: 3}, rolloutTiming{drain: 30 * time.Second})
		})
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("finished before b's task started: %v", err)
		default:
		}

		// b's new task becomes healthy while a's old task is still running: must wait for a's task to drain.
		f.mu.Lock()
		f.tasks = append(f.tasks, globalTask("t-new", "b", "op-new"))
		f.mu.Unlock()
		f.send(healthStatus("svc-global"))
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("finished while old task on node a was still running: %v", err)
		default:
		}

		// Once a's old task is gone (shutdown), rollout completes even though UpdateStatus was never "completed".
		f.mu.Lock()
		f.tasks[0].State = "shutdown"
		f.tasks[0].DesiredState = "shutdown"
		f.mu.Unlock()
		f.send(healthStatus("svc-global"))
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("disjoint global move failed without UpdateStatus completed: %v", err)
			}
		case <-time.After(testWait):
			t.Fatal("disjoint global move did not finish after b healthy and a gone")
		}
	})
}

// kedgr restart on a global every_server connector works through the operation entry point: it increments ForceUpdate,
// keeps Mode.Global with no Replicated, waits for per-node health and old-task drain, and does not wait for
// UpdateStatus "completed" (F4).
func TestRestartGlobalServiceThroughOperationEntry(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}

	m := placedIngressManifest(t, "", `,"placement":{"every_server":true}`)
	creq, err := connectorRequest(m, Request{}, ingressEnv, true)
	if err != nil {
		t.Fatal(err)
	}
	rawManifest, err := json.Marshal(creq.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	liveSpec := json.RawMessage(`{"Name":"demo-test-ingress-connector","Labels":{"kedgr.environment":"test","kedgr.project":"demo","kedgr.app":"ingress","kedgr.role":"connector","kedgr.operation":"op-old"},"Mode":{"Global":{}},"TaskTemplate":{"ForceUpdate":4,"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) + `","Labels":{"kedgr.environment":"test","kedgr.project":"demo","kedgr.app":"ingress","kedgr.role":"connector","kedgr.operation":"op-old"}}}}`)

	binding := state.Binding{App: manifest.ConnectorAppName, Role: "connector", Name: "demo-test-ingress-connector", ServiceID: "conn-global-id"}
	seedOp, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-global-restart", ActorID: "admin", Kind: "deploy", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: manifest.ConnectorAppName, Digest: "cloudflare/cloudflared@sha256:" + strings.Repeat("c", 64), Manifest: rawManifest, Bindings: []state.Binding{binding}}}); err != nil {
		t.Fatal(err)
	}

	eng := &globalDeployEngine{
		loggedEngine: f.docker,
		live: engine.ServiceSnapshot{
			ID:            "conn-global-id",
			Version:       5,
			Spec:          liveSpec,
			UpdateStatus:  engine.UpdateStatus{}, // never reports "completed"
			ServiceStatus: &engine.ServiceStatus{RunningTasks: 2, DesiredTasks: 2},
		},
		nodes: []engine.Node{
			{ID: "n1", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "a"}},
			{ID: "n2", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "b"}},
		},
		tasks: []engine.ServiceTask{
			{ID: "old-1", ServiceID: "conn-global-id", NodeID: "n1", ContainerID: "c-old-1", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": "op-old"}},
			{ID: "old-2", ServiceID: "conn-global-id", NodeID: "n2", ContainerID: "c-old-2", State: "running", DesiredState: "running", Slot: 0, Labels: map[string]string{"kedgr.operation": "op-old"}},
		},
	}
	f.ctrl.Engine, f.ctrl.Hosts = eng, globalDeployHosts{host: f.docker}

	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: manifest.ConnectorAppName, DryRun: true}}); err != nil {
		t.Fatalf("Plan restart global connector: %v", err)
	}

	done := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart-global", Kind: "restart", App: manifest.ConnectorAppName}})
	if done.State != "succeeded" {
		t.Fatalf("restart global connector state=%s err=%q", done.State, done.Err)
	}
	if eng.updates != 1 {
		t.Fatalf("updates = %d, want 1", eng.updates)
	}
	var updated struct {
		Mode struct {
			Global     *struct{}
			Replicated *struct{ Replicas int }
		}
		TaskTemplate struct {
			ForceUpdate uint64
		}
	}
	if err := json.Unmarshal(eng.live.Spec, &updated); err != nil {
		t.Fatalf("unmarshal updated spec: %v", err)
	}
	if updated.Mode.Global == nil || updated.Mode.Replicated != nil || updated.TaskTemplate.ForceUpdate != 5 {
		t.Fatalf("updated spec mode=%+v forceUpdate=%d, want Global (no Replicated) and ForceUpdate=5", updated.Mode, updated.TaskTemplate.ForceUpdate)
	}
}

// A user-defined image app named "ingress" (with no managed ingress block) keeps its server pin across release diff
// and rollback even though rollbackRequest and releaseSide mark m.Connector from the app name (F1).
func TestUserIngressAppKeepsPinOnRollbackAndDiff(t *testing.T) {
	ctx := context.Background()
	f := newIngressFixture(t)
	e := &twoNodeLoggedEngine{loggedEngine: f.docker}
	f.ctrl.Engine = e
	f.ctrl.Hosts = globalDeployHosts{host: f.docker}

	userIngressManifest := func(server string) manifest.Manifest {
		t.Helper()
		raw := `{"project":"demo","network":"overlay","servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},"apps":{"ingress":{"kind":"image","image":"ghcr.io/acme/proxy","placement":{"server":"` + server + `"},"roles":{"web":{"replicas":1,"health":{"test":["CMD","true"]}}}}}}`
		m, err := manifest.DecodeJSON([]byte(raw))
		if err != nil {
			t.Fatalf("decode user ingress manifest (%s): %v", server, err)
		}
		return *m
	}

	m1 := userIngressManifest("a")
	m2 := userIngressManifest("b")
	img1 := "ghcr.io/acme/proxy@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/proxy@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "ingress", img1, m1); op.State != "succeeded" {
		t.Fatalf("dep-1 state=%s err=%q", op.State, op.Err)
	}
	if op := f.deploy("dep-2", "ingress", img2, m2); op.State != "succeeded" {
		t.Fatalf("dep-2 state=%s err=%q", op.State, op.Err)
	}

	history, err := f.store.History(ctx, "ingress")
	if err != nil || len(history) != 2 {
		t.Fatalf("History(ingress) = %d, %v", len(history), err)
	}
	r2, r1 := history[0], history[1]

	// 1. Release side, release diff, and drift must keep the user app's server pin.
	side1, err := releaseSide(r1)
	if err != nil {
		t.Fatalf("releaseSide(r1): %v", err)
	}
	if got, want := side1.Manifest.RoleWhere("ingress", "web"), (manifest.OnServer{Server: "a"}); !manifest.SameWhere(got, want) {
		t.Fatalf("releaseSide(r1) RoleWhere = %#v, want %#v", got, want)
	}
	diff, err := f.ctrl.DiffReleases(ctx, "ingress", r2.ID, r1.ID)
	if err != nil {
		t.Fatalf("DiffReleases(ingress, r2, r1): %v", err)
	}
	foundPlacement := false
	for _, ch := range diff.Changes {
		if ch.Area == "web" && strings.Contains(ch.Change, "placement") && strings.Contains(ch.Change, "server a -> server b") {
			foundPlacement = true
		}
	}
	if !foundPlacement {
		t.Fatalf("DiffReleases(ingress) missed server pin change; got changes=%+v", diff.Changes)
	}
	drift, err := f.ctrl.Drift(ctx, "ingress")
	if err != nil {
		t.Fatalf("Drift(ingress): %v", err)
	}
	if len(drift.Lines) != 0 {
		t.Fatalf("Drift(ingress) after deploy to b = %v, want no drift", drift.Lines)
	}

	// 2. Rollback to r1 must keep the server pin in rollbackRequest and in the emitted Swarm service spec.
	resolved, err := f.ctrl.rollbackRequest(ctx, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "ingress", TargetRelease: r1.ID}})
	if err != nil {
		t.Fatalf("rollbackRequest(ingress): %v", err)
	}
	if got, want := resolved.Manifest.RoleWhere("ingress", "web"), (manifest.OnServer{Server: "a"}); !manifest.SameWhere(got, want) {
		t.Fatalf("rollback RoleWhere(ingress, web) = %#v, want %#v", got, want)
	}

	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rb-1", Kind: "rollback", App: "ingress", TargetRelease: r1.ID}}); op.State != "succeeded" {
		t.Fatalf("rollback state=%s err=%q", op.State, op.Err)
	}
	live, err := e.InspectService(ctx, m1.ServiceName(ingressEnv, "ingress", "web"))
	if err != nil {
		t.Fatalf("InspectService after rollback: %v", err)
	}
	var spec struct {
		TaskTemplate struct {
			Placement struct{ Constraints []string }
		}
	}
	if err := json.Unmarshal(live.Spec, &spec); err != nil {
		t.Fatalf("unmarshal live spec: %v", err)
	}
	if !slices.Contains(spec.TaskTemplate.Placement.Constraints, "node.labels.kedgr.server==a") {
		t.Fatalf("rollback constraints = %v, want node.labels.kedgr.server==a", spec.TaskTemplate.Placement.Constraints)
	}
}

type twoNodeLoggedEngine struct{ *loggedEngine }

func (twoNodeLoggedEngine) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{
		{ID: "n1", Labels: map[string]string{"kedgr.server": "a"}, State: "ready", Availability: "active"},
		{ID: "n2", Labels: map[string]string{"kedgr.server": "b"}, State: "ready", Availability: "active"},
	}, nil
}

func (e twoNodeLoggedEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := e.loggedEngine.ServiceTasks(ctx, id)
	for i := range tasks {
		if tasks[i].NodeID == "" {
			tasks[i].NodeID = "n1"
		}
	}
	return tasks, err
}

// Constraint order does not change placement; live constraint drift must still reconcile on repeat apply.
func TestConnectorCurrentChecksLiveConstraints(t *testing.T) {
	ctx := context.Background()
	f := newIngressFixture(t)
	e := &labeledNodeLoggedEngine{
		loggedEngine: f.docker,
		nodes: []engine.Node{
			{ID: "n1", Labels: map[string]string{"kedgr.server": "a", "tier": "edge", "zone": "eu"}, State: "ready", Availability: "active"},
		},
	}
	f.ctrl.Engine = e
	f.ctrl.Hosts = globalDeployHosts{host: f.docker}
	seedDeployed(t, f.store, "api", apiBinding())

	m := placedIngressManifest(t, `{"a":{"ssh":"ops@10.0.0.1"}}`, `,"placement":{"labels":{"tier":"edge","zone":"eu"}}`)
	f.applyIngress("apply-1", m)

	const svcName = "demo-test-ingress-connector"
	rewriteConstraints := func(constraints []string) {
		t.Helper()
		f.bound.mu.Lock()
		defer f.bound.mu.Unlock()
		for i := range f.bound.services {
			if specName(f.bound.services[i].Spec) != svcName {
				continue
			}
			var raw map[string]any
			if err := json.Unmarshal(f.bound.services[i].Spec, &raw); err != nil {
				t.Fatalf("unmarshal live spec: %v", err)
			}
			tt := raw["TaskTemplate"].(map[string]any)
			tt["Placement"] = map[string]any{"Constraints": constraints}
			encoded, err := json.Marshal(raw)
			if err != nil {
				t.Fatalf("marshal live spec: %v", err)
			}
			f.bound.services[i].Spec = encoded
			return
		}
		t.Fatalf("service %s not found in fake", svcName)
	}

	planUnchanged := func() bool {
		t.Helper()
		p, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: m, DryRun: true}})
		if err != nil {
			t.Fatalf("Plan ingress: %v", err)
		}
		return p.Ingress != nil && p.Ingress.ConnectorUnchanged
	}

	// Same constraints in reversed order still count as unchanged.
	rewriteConstraints([]string{"node.labels.zone==eu", "node.labels.tier==edge"})
	if !planUnchanged() {
		t.Fatal("reordered live constraints reported connector changed; want unchanged")
	}

	// Changing only the live constraint must trigger reconciliation on repeat apply.
	rewriteConstraints([]string{"node.labels.tier==other", "node.labels.zone==eu"})
	if planUnchanged() {
		t.Fatal("changed live constraint still reported ConnectorUnchanged=true")
	}

	beforeCalls := len(f.calls.all())
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-reconcile", Kind: "ingress", Manifest: m}})
	if op.State != "succeeded" {
		t.Fatalf("apply-reconcile state=%s err=%q", op.State, op.Err)
	}
	for _, step := range operationSteps(t, f.store, op.ID) {
		if strings.Contains(step, "connector unchanged") {
			t.Fatalf("repeat apply with drifted live constraint emitted connector unchanged: %s", step)
		}
	}
	newCalls := f.calls.all()[beforeCalls:]
	if !slices.Contains(newCalls, "service update "+svcName) {
		t.Fatalf("repeat apply did not update drifted connector; calls=%v", newCalls)
	}
	if !planUnchanged() {
		t.Fatal("repeat apply did not restore the requested connector placement")
	}
}

type labeledNodeLoggedEngine struct {
	*loggedEngine
	nodes []engine.Node
}

func (e *labeledNodeLoggedEngine) Nodes(context.Context) ([]engine.Node, error) {
	return append([]engine.Node(nil), e.nodes...), nil
}

func (e *labeledNodeLoggedEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := e.loggedEngine.ServiceTasks(ctx, id)
	if len(e.nodes) > 0 {
		for i := range tasks {
			if tasks[i].NodeID == "" {
				tasks[i].NodeID = e.nodes[0].ID
			}
		}
	}
	return tasks, err
}
