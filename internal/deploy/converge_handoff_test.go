package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

type handoffObservationFake struct {
	observing, surplus bool
	*runtimeEngine
	live                map[string]engine.ServiceSnapshot
	tasks               map[string][]engine.ServiceTask
	fault               map[string]string
	health              string
	refs, lists, probes []string
	delivered           [][]string
}

func (f *handoffObservationFake) Nodes(context.Context) ([]engine.Node, error) {
	nodes := []engine.Node{readyNode("n1", "test", map[string]string{"kedgr.server": "test"})}
	// The single-server admission precedes the service observation; a later poll must use its fresh inventory.
	if f.surplus && f.observing {
		nodes = append(nodes, readyNode("n2", "test2", map[string]string{"kedgr.server": "test"}))
	}
	return nodes, nil
}

func (f *handoffObservationFake) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.observing = true
	f.refs = append(f.refs, ref)
	id := ref
	if ref == "one" {
		id = "id"
	}
	if ref == "two" {
		id = "id2"
	}
	if f.fault[id] == "inspect" {
		return engine.ServiceSnapshot{}, errors.New("manager unavailable")
	}
	if f.fault[id] == "missing" {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return f.live[id], nil
}
func (f *handoffObservationFake) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.lists = append(f.lists, id)
	if f.fault[id] == "listing" {
		return nil, errors.New("tasks unavailable")
	}
	var ids []string
	for _, task := range f.tasks[id] {
		ids = append(ids, task.ID)
	}
	f.delivered = append(f.delivered, ids)
	return f.tasks[id], nil
}
func (f *handoffObservationFake) InspectContainerHealth(_ context.Context, id string) (string, error) {
	f.probes = append(f.probes, id)
	return f.health, nil
}
func newHandoffObservation(t *testing.T, scenario string, done bool, second bool) (*Controller, *handoffObservationFake, state.HandoffApp) {
	t.Helper()
	s := openStore(t)
	ctx := t.Context()
	bindings := []state.Binding{{App: "app", Role: "web", Name: "one", ServiceID: "id", Unit: 1}}
	if second {
		bindings = append(bindings, state.Binding{App: "app", Role: "web", Name: "two", ServiceID: "id2", Unit: 2})
	}
	if scenario == "unbound" {
		bindings = nil
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "handoff-seed", ActorID: "admin", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: "example/web@" + digestOfLetter("a"), Manifest: []byte(runtimeTestManifest), Bindings: bindings}}); err != nil {
		t.Fatal(err)
	}
	rel, err := s.Applied(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffForTest(ctx, state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: moveAttempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	a := state.HandoffApp{Name: "app", Release: rel.ID, Digest: rel.Digest, Done: done, Restarted: done, Since: time.Now()}
	if err := s.SetHandoffAppForTest(ctx, a); err != nil {
		t.Fatal(err)
	}
	f := &handoffObservationFake{runtimeEngine: &runtimeEngine{}, live: map[string]engine.ServiceSnapshot{}, tasks: map[string][]engine.ServiceTask{}, fault: map[string]string{}, health: "healthy"}
	for _, b := range bindings {
		spec := json.RawMessage(`{"Name":"` + b.Name + `","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":"generation"}}}}`)
		f.live[b.ServiceID] = engine.ServiceSnapshot{ID: b.ServiceID, Spec: spec}
		task := waitCurrent("current", "n1", 1)
		task.ServiceID = b.ServiceID
		f.tasks[b.ServiceID] = []engine.ServiceTask{task}
	}
	live := f.live["id"]
	switch scenario {
	case "paused", "rollback_paused":
		live.UpdateStatus.State = scenario
	case "overlap":
		old := waitCurrent("older", "n-old", 2)
		old.Labels = map[string]string{"kedgr.operation": "previous"}
		old.DesiredState = "shutdown"
		f.tasks["id"] = append(f.tasks["id"], old)
	case "unhealthy":
		f.health = "unhealthy"
	case "empty":
		f.tasks["id"] = nil
	case "missing", "listing", "inspect":
		f.fault["id"] = scenario
	case "zero", "zero retiring":
		live.Spec = json.RawMessage(`{"Name":"one","Mode":{"Replicated":{"Replicas":0}},"TaskTemplate":{"ContainerSpec":{}}}`)
		f.tasks["id"] = nil
		if scenario == "zero retiring" {
			f.tasks["id"] = []engine.ServiceTask{waitCurrent("retiring", "n1", 1)}
		}
	case "global", "global overlap", "surplus", "duplicate", "missing status":
		f.surplus = scenario == "surplus"
		live.Spec = json.RawMessage(`{"Name":"one","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":"generation"}}}}`)
		live.ServiceStatus = &engine.ServiceStatus{DesiredTasks: 1}
		f.tasks["id"] = []engine.ServiceTask{waitCurrent("current", "n1", 0)}
		if scenario == "global overlap" {
			old := waitCurrent("older", "n-old", 0)
			old.Labels = map[string]string{"kedgr.operation": "previous"}
			old.DesiredState = "shutdown"
			f.tasks["id"] = append(f.tasks["id"], old)
		}
		if scenario == "surplus" {
			f.tasks["id"] = append(f.tasks["id"], waitCurrent("added", "n2", 0))
		}
		if scenario == "duplicate" {
			live.ServiceStatus.DesiredTasks = 2
			f.tasks["id"] = append(f.tasks["id"], waitCurrent("duplicate", "n1", 0))
		}
		if scenario == "missing status" {
			live.ServiceStatus = nil
		}
	case "unknown":
		live.Spec = json.RawMessage(`{"Name":"one","Mode":{"ReplicatedJob":{}},"TaskTemplate":{"ContainerSpec":{}}}`)
	}
	f.live["id"] = live
	return &Controller{Store: s, Engine: f, Hosts: hostOf(f)}, f, a
}
func assertHandoffMarks(t *testing.T, c *Controller, done bool) {
	t.Helper()
	apps, err := c.Store.HandoffApps(t.Context())
	if err != nil || len(apps) != 1 {
		t.Fatalf("apps=%+v err=%v, want one app", apps, err)
	}
	if apps[0].Name != "app" || apps[0].Done != done || apps[0].Restarted != done || (done && apps[0].StartMark != 0) {
		t.Errorf("stored app=%+v, want app done/restarted=%t", apps[0], done)
	}
	h, ok, err := c.Store.Handoff(t.Context())
	if err != nil || !ok || h.Completed() {
		t.Errorf("handoff phase=%s sealed=%t ok=%t err=%v, want arrived without seal", h.Phase, h.Completed(), ok, err)
	}
	if _, err := c.Store.Active(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("active operation=%v, want none", err)
	}
	if _, found, err := c.Store.LatestOperation(t.Context(), "app", handoffStartKind, 0); err != nil || found {
		t.Errorf("new start found=%t err=%v, want none", found, err)
	}
	audit, err := c.Store.AuditLog(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if done && len(audit) != 2 {
		t.Errorf("audit rows=%d, want only 2 seed rows", len(audit))
	}
	for _, row := range audit {
		if row.Action == handoffStartKind {
			t.Errorf("unexpected start audit=%+v", row)
		}
	}
}

func assertHandoffConflict(t *testing.T, action string, err error, text string) {
	t.Helper()
	var conflict *api.Error
	if !errors.As(err, &conflict) || conflict.Status != 409 || conflict.Code != "conflict" || conflict.Message != text {
		t.Errorf("%s=%v, want 409 / conflict / %s", action, err, text)
	}
}
func assertHandoffRead(t *testing.T, f *handoffObservationFake, ids []string, listed bool) {
	t.Helper()
	if len(f.refs) == 0 || f.refs[0] != "one" {
		t.Fatalf("inspections=%v, want initial one", f.refs)
	}
	for _, ref := range f.refs[1:] {
		if ref != "id" {
			t.Errorf("inspection=%q, want id", ref)
		}
	}
	want := []string(nil)
	if listed {
		want = []string{"id"}
	}
	if !slices.Equal(f.lists, want) {
		t.Errorf("listings=%v, want %v", f.lists, want)
	}
	for _, got := range f.delivered {
		if !slices.Equal(got, ids) {
			t.Errorf("delivered=%v, want %v", got, ids)
		}
	}
}
func TestHandoffRejectsAnUnsettledImageService(t *testing.T) {
	for _, scenario := range []string{"overlap", "paused", "surplus", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, a := newHandoffObservation(t, scenario, false, false)
				assertHandoffConflict(t, "confirm", c.HandoffAppDone(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app", ""), "an app of the environment is not running on this server")
				assertHandoffMarks(t, c, false)
				a.Done = true
				a.Restarted = true
				if err := c.Store.SetHandoffAppForTest(t.Context(), a); err != nil {
					t.Fatal(err)
				}
				f.observing = false
				_, err := c.SealHandoff(t.Context(), moveAttempt)
				assertHandoffConflict(t, "seal", err, "an app of the environment is not running on this server")
				assertHandoffMarks(t, c, true)
			})
		})
	}
}
func TestHandoffSharesTheObservation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ready  bool
		ids    []string
		listed bool
	}{
		{"healthy", true, []string{"current"}, true}, {"global", true, []string{"current"}, true}, {"overlap", false, []string{"current", "older"}, true},
		{"global overlap", false, []string{"current", "older"}, true}, {"surplus", false, []string{"current", "added"}, true}, {"duplicate", false, []string{"current", "duplicate"}, true}, {"zero", true, nil, true}, {"zero retiring", false, []string{"retiring"}, true}, {"missing status", false, nil, false}, {"unknown", false, nil, false}, {"paused", false, []string{"current"}, true}, {"rollback_paused", false, []string{"current"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, a := newHandoffObservation(t, tc.name, false, false)
				err := c.VerifyWorkloads(t.Context(), a)
				if tc.ready {
					if err != nil {
						t.Errorf("verify=%v, want settled", err)
					}
				} else if !errors.Is(err, errNotRunning) {
					t.Errorf("verify=%v, want HandoffAppNotRunning", err)
				}
				assertHandoffRead(t, f, tc.ids, tc.listed)
				var probes []string
				switch tc.name {
				case "healthy", "global", "overlap", "global overlap":
					probes = []string{"c-current"}
				case "surplus":
					probes = []string{"c-current", "c-added"}
				case "duplicate":
					probes = []string{"c-current", "c-duplicate"}
				}
				if !slices.Equal(f.probes, probes) {
					t.Errorf("health probes=%v, want %v", f.probes, probes)
				}
			})
		})
	}
}
func TestHandoffObservationDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, f, a := newHandoffObservation(t, "unhealthy", false, false)
		start := time.Now()
		if err := c.VerifyWorkloads(t.Context(), a); !errors.Is(err, errNotRunning) {
			t.Errorf("verify=%v, want HandoffAppNotRunning", err)
		}
		assertHandoffRead(t, f, []string{"current"}, true)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("observation advanced %s, want 0", elapsed)
		}
		assertHandoffMarks(t, c, false)
	})
}
func TestHandoffCannotResetUnsettledRunningImage(t *testing.T) {
	for _, scenario := range []string{"paused", "rollback_paused", "overlap", "unhealthy"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, a := newHandoffObservation(t, scenario, true, false)
				if running, reconcile := c.HandoffProgress(t.Context(), hostOfTaskForHandoff(t, c), a); running || reconcile != "" {
					t.Errorf("progress running=%t reconcile=%q, want false / empty", running, reconcile)
				}
				assertHandoffConflict(t, "confirm", c.confirmRunning(t.Context(), hostOfTaskForHandoff(t, c), a), "an app of the environment is not running on this server")
				assertHandoffConflict(t, "reset", c.HandoffAppReset(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app"), errAppNotReady.Text())
				assertHandoffMarks(t, c, true)
				f.observing = false
				_, err := c.SealHandoff(t.Context(), moveAttempt)
				assertHandoffConflict(t, "seal", err, "an app of the environment is not running on this server")

				assertHandoffMarks(t, c, true)
			})
		})
	}
}
func hostOfTaskForHandoff(t *testing.T, c *Controller) Host {
	t.Helper()
	h, err := c.soleHost(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func TestHandoffResetChecksEveryImageBinding(t *testing.T) {
	for _, fault := range []string{"healthy", "paused", "overlap", "listing", "inspect", "empty"} {
		for _, reverse := range []bool{false, true} {
			name := fault
			if reverse {
				name += " reversed"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, f, _ := newHandoffObservation(t, fault, true, true)
					// Remove the service of one binding, and leave the other's healthy, running, unavailable or empty.
					if reverse {
						f.fault["id2"] = "missing"
					} else {
						f.live["id2"] = f.live["id"]
						live := f.live["id2"]
						live.ID = "id2"
						live.Spec = json.RawMessage(stringsReplaceOne(live.Spec))
						f.live["id2"] = live
						f.tasks["id2"] = f.tasks["id"]
						for n := range f.tasks["id2"] {
							f.tasks["id2"][n].ServiceID = "id2"
						}
						f.fault["id2"] = f.fault["id"]
						f.fault["id"] = "missing"
					}
					err := c.HandoffAppReset(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app")
					assertHandoffConflict(t, "reset", err, errAppNotReady.Text())
					assertHandoffMarks(t, c, true)
					names := []string{"two"}
					if reverse {
						names = []string{"one"}
					}
					for _, name := range names {
						if !slices.Contains(f.refs, name) {
							t.Errorf("inspections=%v, want binding %s checked", f.refs, name)
						}
					}
				})
			})
		}
	}
}
func stringsReplaceOne(raw []byte) string { return strings.ReplaceAll(string(raw), `"one"`, `"two"`) }
func TestHandoffResetAllowsLostImageWorkload(t *testing.T) {
	for _, scenario := range []string{"empty", "missing", "zero"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _, _ := newHandoffObservation(t, scenario, true, false)
				err := c.HandoffAppReset(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app")
				switch scenario {
				case "missing":
					if err != nil {
						t.Errorf("lost reset=%v, want nil", err)
					}
					assertHandoffMarks(t, c, false)
				case "zero":
					// Desired 0 settles as ready, so the refusal is the running one.
					assertHandoffConflict(t, "reset", err, errAppRunning.Text())
					assertHandoffMarks(t, c, true)
				default:
					assertHandoffConflict(t, "reset", err, errAppNotReady.Text())
					assertHandoffMarks(t, c, true)
				}
			})
		})
	}
}

// A service that exists is never gone, even while it has no active task: Swarm always creates another one. A crash loop
// has none between a failed task and its replacement (#767), for up to the restart delay when the task was rejected before
// its container started (#807).
func TestHandoffResetRefusesAnImageBetweenTasks(t *testing.T) {
	for _, scenario := range []string{"healthy", "global"} {
		for _, ended := range []string{"failed", "complete", "rejected"} {
			t.Run(scenario+"/"+ended, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, f, _ := newHandoffObservation(t, scenario, true, false)
					task := &f.tasks["id"][0]
					task.State, task.DesiredState = ended, "shutdown"
					if ended == "rejected" {
						task.ContainerID = ""
					}
					assertHandoffConflict(t, "reset", c.HandoffAppReset(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app"), errAppNotReady.Text())
					assertHandoffMarks(t, c, true)
					assertHandoffRead(t, f, []string{"current"}, true)
				})
			})
		}
	}
}

type emptyHandoffInventory struct{ Engine }

func (e emptyHandoffInventory) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return nil, nil
}
func (e emptyHandoffInventory) Nodes(ctx context.Context) ([]engine.Node, error) {
	return e.Engine.(nodeLister).Nodes(ctx)
}

func TestHandoffResetRefusesAStartingOrPausedImage(t *testing.T) {
	for _, taskState := range []string{"starting", "assigned", "preparing", "ready", "pending", "paused zero"} {
		t.Run(taskState, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				scenario := "healthy"
				if taskState == "paused zero" {
					scenario = "zero"
				}
				c, f, _ := newHandoffObservation(t, scenario, true, false)
				if taskState == "paused zero" {
					live := f.live["id"]
					live.UpdateStatus.State = "paused"
					f.live["id"] = live
				} else {
					f.tasks["id"][0].State = taskState
				}
				before, err := c.Store.AuditLog(t.Context(), 100)
				if err != nil {
					t.Fatal(err)
				}
				err = c.HandoffAppReset(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app")
				assertHandoffConflict(t, "reset", err, errAppNotReady.Text())
				assertHandoffMarks(t, c, true)
				if !slices.Equal(f.refs, []string{"one", "id"}) || !slices.Equal(f.lists, []string{"id"}) {
					t.Errorf("reads refs=%v listings=%v, want [one id] / [id]", f.refs, f.lists)
				}
				wantIDs := []string{"current"}
				if taskState == "paused zero" {
					wantIDs = nil
				}
				if len(f.delivered) != 1 || !slices.Equal(f.delivered[0], wantIDs) {
					t.Errorf("delivered=%v, want one listing of %v", f.delivered, wantIDs)
				}
				if len(f.probes) != 0 {
					t.Errorf("health probes=%v, want none", f.probes)
				}
				after, err := c.Store.AuditLog(t.Context(), 100)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(after, before) {
					t.Errorf("audit changed: before=%+v after=%+v", before, after)
				}
			})
		})
	}
}
