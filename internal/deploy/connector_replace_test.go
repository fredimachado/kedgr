package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

const connectorReplacementText = "connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down"

func TestConnectorModeChangeReplacesService(t *testing.T) {
	for _, globalFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("globalFirst=%v", globalFirst), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, e := newConnectorModeFixture(t)
				initial, desired := connectorModeManifest(t, globalFirst), connectorModeManifest(t, !globalFirst)
				f.applyIngress("initial", initial)
				prior, err := f.store.Applied(context.Background(), manifest.ConnectorAppName)
				if err != nil {
					t.Fatal(err)
				}
				before := f.connectorService().ID
				req := Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: desired, DryRun: true}}
				first := connectorModePlan(t, f, req)
				// A Swarm version is incidental to the decision and must not enter approval bytes.
				f.bound.mu.Lock()
				f.bound.services[0].Version++
				f.bound.mu.Unlock()
				second := connectorModePlan(t, f, req)
				if !bytes.Equal(first, second) {
					t.Fatalf("replacement plan changed on re-plan:\n%s\n%s", first, second)
				}
				if !bytes.Contains(first, []byte(connectorReplacementText)) {
					t.Errorf("replacement plan omitted fixed downtime note: %s", first)
				}
				f.applyIngress("switch", desired)
				assertConnectorMode(t, f, e, before, !globalFirst)
				// Rollback uses the same replacement path with a stored connector manifest.
				before = f.connectorService().ID
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: manifest.ConnectorAppName, TargetRelease: prior.ID}})
				if op.State != "succeeded" {
					t.Fatalf("rollback state=%s error=%q", op.State, op.Err)
				}
				assertConnectorMode(t, f, e, before, globalFirst)
			})
		})
	}
}

func TestConnectorReplacementCreateFailureRecoversOnApply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, e := newConnectorModeFixture(t)
		f.applyIngress("initial", connectorModeManifest(t, false))
		e.failCreate = true
		desired := connectorModeManifest(t, true)
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "failed-create", Kind: "ingress", Manifest: desired}})
		if op.State != "failed" || op.Err != "rollout failed and was cleaned up" {
			t.Fatalf("create failure state=%s error=%q", op.State, op.Err)
		}
		assertConnectorForgotten(t, f)
		if _, err := f.store.Active(context.Background()); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("failed replacement retained the lock: %v", err)
		}
		if !e.createFailed {
			t.Fatal("replacement never attempted the failing create")
		}
		f.applyIngress("retry", desired)
		assertConnectorMode(t, f, e, "", true)
	})
}

func TestConnectorReplacementRemovalRecovery(t *testing.T) {
	for _, failure := range []string{"delete", "drain"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, e := newConnectorModeFixture(t)
				f.applyIngress("initial", connectorModeManifest(t, false))
				before := f.connectorService().ID
				e.failDelete, e.failDrain = failure == "delete", failure == "drain"
				desired := connectorModeManifest(t, true)
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "failed-delete", Kind: "ingress", Manifest: desired}})
				if op.State != "recovery_required" || !PublicMessage(op.Err) {
					t.Fatalf("delete failure state=%s error=%q", op.State, op.Err)
				}
				if failure == "delete" {
					if got := f.connectorService().ID; got != before {
						t.Fatalf("failed delete changed the service: %s", got)
					}
				}
				if err := f.ctrl.Recover(context.Background()); err != nil {
					t.Fatal(err)
				}
				assertConnectorForgotten(t, f)
				f.applyIngress("retry", desired)
				assertConnectorMode(t, f, e, before, true)
			})
		})
	}
}

func TestConnectorCapturedTasksHaveDrainEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, base := newConnectorModeFixture(t)
		f.applyIngress("initial", connectorModeManifest(t, false))
		old := f.connectorService().ID
		e := &connectorDrainEngine{connectorModeEngine: base}
		f.ctrl.Engine = e
		f.applyIngress("switch", connectorModeManifest(t, true))
		if len(e.reads) != 2 {
			t.Fatalf("drain reads = %+v, want a pending and an empty one", e.reads)
		}
		if pending := e.reads[0]; len(pending.tasks) == 0 || pending.drained {
			t.Errorf("first read = %+v, want running tasks before the drain", pending)
		}
		for _, task := range e.reads[0].tasks {
			if task.ID == "" || task.NodeID == "" || task.ServiceID != old || task.State != "running" {
				t.Errorf("captured task = %+v, want an identified running task of %s", task, old)
			}
		}
		if empty := e.reads[1]; len(empty.tasks) != 0 || !empty.drained {
			t.Errorf("second read = %+v, want the confirmed drain", empty)
		}
	})
}

func TestConnectorUnknownDrainKeepsRemovalIntent(t *testing.T) {
	const canary = "private-canary"
	for name, first := range map[string]func(id string) ([]engine.ServiceTask, error){
		"remove": func(id string) ([]engine.ServiceTask, error) {
			return []engine.ServiceTask{{ID: "t1", ServiceID: id, NodeID: "n1", ContainerID: "c1", State: "remove", DesiredState: "remove", Labels: map[string]string{"note": canary}}}, nil
		},
		"failed read": func(string) ([]engine.ServiceTask, error) { return nil, errors.New(canary) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, base := newConnectorModeFixture(t)
				f.applyIngress("initial", connectorModeManifest(t, false))
				before, err := f.store.Bindings(t.Context(), manifest.ConnectorAppName)
				if err != nil || len(before) != 1 {
					t.Fatalf("initial bindings = %v, %v", before, err)
				}
				e := &connectorDrainEngine{connectorModeEngine: base, first: first}
				f.ctrl.Engine = e
				desired := connectorModeManifest(t, true)
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "unknown-drain", Kind: "ingress", Manifest: desired}})
				if op.State != "recovery_required" || op.Public.Category().Code() != reason.ConnectorReplaceRecovery {
					t.Fatalf("operation = %s %q, want recovery of the connector replacement", op.State, op.Public.Category().Code())
				}
				if category, _ := OperationMessages(op); category != "connector replacement recovery required" {
					t.Errorf("public message = %q", category)
				}
				if history := fmt.Sprintf("%+v", op); strings.Contains(history, canary) {
					t.Errorf("operation repeats private text: %s", history)
				}
				if len(e.reads) != 1 {
					t.Errorf("drain reads = %d, want none after the unknown one", len(e.reads))
				}
				after, err := f.store.Bindings(t.Context(), manifest.ConnectorAppName)
				if err != nil || !slices.Equal(after, before) {
					t.Errorf("bindings = %v, %v, want %v", after, err, before)
				}
				if err := e.checkRemovalJournal(t.Context(), before[0].ServiceID, "intent"); err != nil {
					t.Errorf("removal intent did not stay unfinished: %v", err)
				}
				if live, err := e.InspectService(t.Context(), before[0].Name); !serviceMissing(err) {
					t.Errorf("connector after the unknown drain = %s, %v, want none", live.ID, err)
				}

				if err := f.ctrl.Recover(t.Context()); err != nil {
					t.Fatal(err)
				}
				assertConnectorForgotten(t, f)
				f.applyIngress("retry", desired)
				assertConnectorMode(t, f, base, before[0].ServiceID, true)
			})
		})
	}
}

func TestConnectorDrainWaitsOnlyForSeenTasks(t *testing.T) {
	const inspectionFailed = "task inspection failed"
	task := func(state, container string) []engine.ServiceTask {
		return []engine.ServiceTask{{ID: "t1", ServiceID: "s", NodeID: "n1", ContainerID: container, State: state, DesiredState: "remove"}}
	}
	for _, tc := range []struct {
		name   string
		first  []engine.ServiceTask
		err    error
		expire bool // the context ends during the first read
		reads  int
		want   string // the error, or empty when drained
	}{
		{"running", task("running", "c1"), nil, false, 2, ""},
		{"starting", task("starting", ""), nil, false, 2, ""},
		{"rejected with a container", task("rejected", "c1"), nil, false, 2, ""},
		{"rejected without a container", task("rejected", ""), nil, false, 1, ""},
		{"stopped", task("shutdown", "c1"), nil, false, 1, ""},
		{"no tasks", nil, nil, false, 1, ""},
		{"orphaned", task("orphaned", ""), nil, false, 2, ""},
		{"orphaned at the deadline", task("orphaned", ""), nil, true, 1, errServiceDrainDeadline.Error()},
		{"remove", task("remove", "c1"), nil, false, 1, inspectionFailed},
		{"failed read", nil, errors.New("private-canary"), false, 1, inspectionFailed},
		{"no tasks at the deadline", nil, nil, true, 1, errServiceDrainDeadline.Error()},
		{"running at the deadline", task("running", "c1"), nil, true, 1, errServiceDrainDeadline.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), removeServiceWait)
				defer cancel()
				e := &drainScript{diagFake: newDiagFake()}
				e.list = func() ([]engine.ServiceTask, error) {
					if e.reads > 1 {
						return nil, nil
					}
					if tc.expire {
						cancel()
					}
					return tc.first, tc.err
				}
				start := time.Now()
				got := ""
				if err := (&Controller{Engine: e, Hosts: hostOf(e)}).waitRemovedTasks(ctx, "s"); err != nil {
					got = err.Error()
				}
				if got != tc.want || e.reads != tc.reads {
					t.Errorf("error %q after %d reads, want %q after %d", got, e.reads, tc.want, tc.reads)
				}
				if waited := time.Since(start) > 0; waited != (tc.reads > 1) {
					t.Errorf("waited %s for %d reads", time.Since(start), e.reads)
				}
			})
		})
	}
	t.Run("missing reader", func(t *testing.T) {
		e := newDiagFake()
		err := (&Controller{Engine: e, Hosts: hostOf(e)}).waitRemovedTasks(t.Context(), "s")
		if err == nil || err.Error() != inspectionFailed {
			t.Errorf("error = %v, want %q", err, inspectionFailed)
		}
	})
}

// No ingress fixture here: its Cloudflare socket would keep the bubble's clock from reaching the deadline.
func TestConnectorOrphanedDrainKeepsBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openStore(t)
		bound := state.Binding{App: manifest.ConnectorAppName, Role: "connector", Unit: 1, Name: "connector", ServiceID: "s"}
		seedDeployed(t, s, manifest.ConnectorAppName, bound)
		op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "replace", ActorID: "admin", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		tasks := []engine.ServiceTask{{ID: "t1", ServiceID: "s", NodeID: "removed", State: "orphaned", DesiredState: "remove"}}
		e := &drainScript{diagFake: newDiagFake()}
		e.list = func() ([]engine.ServiceTask, error) { return tasks, nil }
		c := &Controller{Engine: e, Hosts: hostOf(e), Store: s}
		start := time.Now()
		err = c.replaceConnectorRole(t.Context(), op.ID, state.Intent{Role: bound.Role, Name: bound.Name, ServiceID: bound.ServiceID, Before: json.RawMessage(`{}`)})
		if !errors.Is(err, errServiceDrainDeadline) || time.Since(start) != removeServiceWait || e.reads < 2 {
			t.Errorf("error %v after %s and %d reads, want the drain deadline after %s", err, time.Since(start), e.reads, removeServiceWait)
		}
		if bindings, err := s.Bindings(t.Context(), manifest.ConnectorAppName); err != nil || len(bindings) != 1 || bindings[0].ServiceID != "s" {
			t.Errorf("bindings = %v, %v, want the old one", bindings, err)
		}
		intents, err := s.Intents(t.Context(), op.ID)
		if err != nil || len(intents) != 1 || intents[0].Phase != "intent" {
			t.Fatalf("intents = %+v, %v, want one unfinished removal", intents, err)
		}
		tasks = nil
		if err := c.finishConnectorReplacement(t.Context(), op.ID, intents[0]); err != nil {
			t.Fatal(err)
		}
		if bindings, err := s.Bindings(t.Context(), manifest.ConnectorAppName); err != nil || len(bindings) != 0 {
			t.Errorf("bindings after the drain = %v, %v, want none", bindings, err)
		}
	})
}

type drainScript struct {
	*diagFake
	list  func() ([]engine.ServiceTask, error)
	reads int
}

func (e *drainScript) RemovedServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	e.reads++
	return e.list()
}

// connectorDrainEngine records the listings of the deleted service. first, when set, answers the first one.
type connectorDrainEngine struct {
	*connectorModeEngine
	first func(id string) ([]engine.ServiceTask, error)
	reads []drainRead
}

type drainRead struct {
	tasks   []engine.ServiceTask
	drained bool
}

func (e *connectorDrainEngine) RemovedServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	list := func() ([]engine.ServiceTask, error) { return e.connectorModeEngine.RemovedServiceTasks(ctx, id) }
	if e.first != nil && len(e.reads) == 0 {
		list = func() ([]engine.ServiceTask, error) { return e.first(id) }
	}
	tasks, err := list()
	e.reads = append(e.reads, drainRead{tasks, e.drained})
	return tasks, err
}

func connectorModePlan(t *testing.T, f *ingressFixture, req Request) []byte {
	t.Helper()
	plan, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func connectorModeManifest(t *testing.T, global bool) manifest.Manifest {
	t.Helper()
	extra := ""
	if global {
		extra = `,"placement":{"every_server":true}`
	}
	return placedIngressManifest(t, "", extra)
}

func assertConnectorForgotten(t *testing.T, f *ingressFixture) {
	t.Helper()
	bindings, err := f.store.Bindings(context.Background(), manifest.ConnectorAppName)
	if err != nil || len(bindings) != 0 {
		t.Fatalf("removed connector bindings=%v error=%v", bindings, err)
	}
	if _, err := f.store.Applied(context.Background(), manifest.ConnectorAppName); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("removed connector is still applied: %v", err)
	}
}

func assertConnectorMode(t *testing.T, f *ingressFixture, e *connectorModeEngine, oldID string, global bool) {
	t.Helper()
	live := f.connectorService()
	if live.ID == oldID || isGlobalSpec(live.Spec) != global {
		t.Fatalf("connector id=%s old=%s global=%v, want global=%v", live.ID, oldID, isGlobalSpec(live.Spec), global)
	}
	bindings, err := f.store.Bindings(context.Background(), manifest.ConnectorAppName)
	if err != nil || len(bindings) != 1 || bindings[0].ServiceID != live.ID {
		t.Fatalf("replacement bindings=%v error=%v, want id=%s", bindings, err, live.ID)
	}
	if oldID != "" && !e.drained {
		t.Fatal("replacement did not drain the old tasks")
	}
}

func newConnectorModeFixture(t *testing.T) (*ingressFixture, *connectorModeEngine) {
	t.Helper()
	f := newIngressFixture(t)
	e := &connectorModeEngine{loggedEngine: f.docker, store: f.store, events: newEventedHealth()}
	f.ctrl.Engine, f.ctrl.Hosts = e, globalDeployHosts{host: f.docker}
	seedDeployed(t, f.store, "api", apiBinding())
	return f, e
}

// The fake preserves tasks after deleting the service and rejects Swarm mode updates.
// Its create checks state at the mutation boundary, before a successful release could hide a stale binding.
type connectorModeEngine struct {
	*loggedEngine
	store                                           *state.Store
	events                                          *eventedHealth
	mu                                              sync.Mutex
	oldID                                           string
	removalOp                                       string
	oldTasks                                        []engine.ServiceTask
	drainReads                                      int
	drained                                         bool
	failCreate, createFailed, failDelete, failDrain bool
}

func (e *connectorModeEngine) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{{ID: "n1", State: "ready", Availability: "active"}, {ID: "n2", State: "ready", Availability: "active"}}, nil
}

func (e *connectorModeEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	s, err := e.loggedEngine.InspectService(ctx, name)
	if err == nil && isGlobalSpec(s.Spec) {
		s.ServiceStatus = &engine.ServiceStatus{RunningTasks: 2, DesiredTasks: 2}
	}
	return s, err
}

func (e *connectorModeEngine) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.oldID != "" {
		if !e.drained {
			return "", errors.New("created before old tasks drained")
		}
		bindings, err := e.store.Bindings(ctx, manifest.ConnectorAppName)
		if err != nil || len(bindings) != 0 {
			return "", errors.New("created before clearing old binding")
		}
		if _, err := e.store.Applied(ctx, manifest.ConnectorAppName); !errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("created before clearing old applied release")
		}
		if err := e.checkRemovalJournal(ctx, e.oldID, "finished"); err != nil {
			return "", err
		}
		if e.failCreate {
			e.failCreate, e.createFailed = false, true
			return "", errors.New("private create diagnostic")
		}
	}
	return e.loggedEngine.CreateService(ctx, spec, auth)
}

func (e *connectorModeEngine) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	live, err := e.InspectService(ctx, id)
	if err != nil {
		return err
	}
	if isGlobalSpec(live.Spec) != isGlobalSpec(spec) {
		e.calls.add("mode update refused")
		return fmt.Errorf("service mode change is not allowed: %w", &engine.StatusError{Code: 400})
	}
	return e.loggedEngine.UpdateService(ctx, id, version, spec, auth)
}

func (e *connectorModeEngine) DeleteService(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkRemovalJournal(ctx, id, "intent"); err != nil {
		return err
	}
	if e.failDelete {
		e.failDelete = false
		return errors.New("private delete diagnostic")
	}
	tasks, err := e.loggedEngine.ServiceTasks(ctx, id)
	if err != nil {
		return err
	}
	// boundFake lists its task without the identities that every assigned Swarm task has.
	for n := range tasks {
		if tasks[n].ID == "" {
			tasks[n].ID = fmt.Sprintf("%s-task-%d", id, n+1)
		}
		if tasks[n].NodeID == "" {
			tasks[n].NodeID = fmt.Sprintf("n%d", n+1)
		}
	}
	e.oldID, e.oldTasks, e.drainReads, e.drained = id, tasks, 0, false
	return e.loggedEngine.DeleteService(ctx, id)
}

func (e *connectorModeEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if id == e.oldID {
		if e.failDrain {
			e.failDrain = false
			return nil, errors.New("private drain diagnostic")
		}
		e.drainReads++
		if e.drainReads == 1 {
			e.events.send(healthStatus(id))
			return slices.Clone(e.oldTasks), nil
		}
		e.drained = true
		return nil, nil
	}
	live, err := e.InspectService(ctx, id)
	if serviceMissing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var spec struct{ Labels map[string]string }
	if err := json.Unmarshal(live.Spec, &spec); err != nil {
		return nil, err
	}
	count := 1
	if isGlobalSpec(live.Spec) {
		count = 2
	}
	var tasks []engine.ServiceTask
	for n := 1; n <= count; n++ {
		tasks = append(tasks, engine.ServiceTask{ID: fmt.Sprintf("%s-task-%d", id, n), ServiceID: id, NodeID: fmt.Sprintf("n%d", n), ContainerID: fmt.Sprintf("%s-container-%d", id, n), State: "running", DesiredState: "running", Slot: uint64(n), Labels: spec.Labels})
		if isGlobalSpec(live.Spec) {
			tasks[len(tasks)-1].Slot = 0
		}
	}
	return tasks, nil
}

func (e *connectorModeEngine) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	return e.events.Watch(match)
}
func (e *connectorModeEngine) EventsLive() bool { return true }

func (e *connectorModeEngine) checkRemovalJournal(ctx context.Context, id, phase string) error {
	op, err := e.store.Active(ctx)
	if err != nil {
		return err
	}
	opID := op.ID
	if phase == "finished" {
		opID = e.removalOp
	} else {
		e.removalOp = op.ID
	}
	intents, err := e.store.Intents(ctx, opID)
	if err != nil {
		return err
	}
	for _, i := range intents {
		if i.Kind == "connector_remove" && i.ServiceID == id && i.Phase == phase && len(i.Before) > 0 {
			return nil
		}
	}
	return errors.New("replacement removal was not journaled at the mutation boundary")
}

func (e *connectorModeEngine) RemovedServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	return e.ServiceTasks(ctx, id)
}
