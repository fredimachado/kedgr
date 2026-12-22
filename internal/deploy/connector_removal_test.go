package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
)

func TestConnectorRemovalRecoversThroughUnfilteredTasks(t *testing.T) {
	for _, badList := range []string{"HTTP failure", "null", "missing service ID", "truncated stream", "large unrelated history", "partial content",
		"orphaned without a node", "remove", "unknown state", "missing task ID", "missing terminal node"} {
		t.Run(badList, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, base := newConnectorModeFixture(t)
				f.applyIngress("initial", connectorModeManifest(t, false))
				old := f.connectorService().ID
				e := &removedTaskEngine{connectorModeEngine: base, badList: badList}
				e.tasks = removedTaskManager(t, e)
				f.ctrl.Engine = e
				desired := connectorModeManifest(t, true)
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "list-failure", Kind: "ingress", Manifest: desired}})
				if op.State != "recovery_required" {
					t.Fatalf("unsuccessful post-delete listing state=%s error=%q", op.State, op.Err)
				}
				bindings, err := f.store.Bindings(context.Background(), manifest.ConnectorAppName)
				if err != nil || len(bindings) != 1 || bindings[0].ServiceID != old {
					t.Fatalf("failed listing cleared the old binding: %v, %v", bindings, err)
				}
				if err := f.ctrl.Recover(context.Background()); err != nil {
					t.Fatalf("recovery after service deletion: %v; filtered requests=%d, unfiltered=%d", err, e.filtered.Load(), e.unfiltered.Load())
				}
				assertConnectorForgotten(t, f)
				if e.filtered.Load() != 0 || e.unfiltered.Load() < 3 || !e.assigned.Load() {
					t.Fatalf("task listings filtered=%d unfiltered=%d assigned=%v", e.filtered.Load(), e.unfiltered.Load(), e.assigned.Load())
				}
				f.applyIngress("retry", desired)
				assertConnectorMode(t, f, base, old, true)
			})
		})
	}
}

type removedTaskEngine struct {
	*connectorModeEngine
	tasks                engine.Cluster
	badList              string
	filtered, unfiltered atomic.Int32
	injected, assigned   atomic.Bool
}

func (e *removedTaskEngine) RemovedServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	e.mu.Lock()
	old := e.oldID
	e.mu.Unlock()
	if old == "" || id != old {
		return e.ServiceTasks(ctx, id)
	}
	tasks, err := e.tasks.RemovedServiceTasks(ctx, id)
	if err == nil && len(tasks) == 1 && tasks[0].ServiceID == id && tasks[0].ID != "" && tasks[0].NodeID != "" && tasks[0].State == "shutdown" {
		e.mu.Lock()
		e.drained = true
		e.mu.Unlock()
	}
	return tasks, err
}

// The real manager client reaches this socket. A deleted service cannot be resolved by a task-list filter,
// but its assigned task remains in a successful unfiltered list until the next manager observation.
func removedTaskManager(t *testing.T, e *removedTaskEngine) engine.Cluster {
	t.Helper()
	dir, err := os.MkdirTemp("", "kedgr-tasks-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	socket := filepath.Join(dir, "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1.44/tasks" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if strings.Contains(r.URL.Query().Get("filters"), `"service"`) {
			e.filtered.Add(1)
			http.Error(w, `{"message":"service not found"}`, http.StatusNotFound)
			return
		}
		e.unfiltered.Add(1)
		e.mu.Lock()
		old := e.oldID
		e.mu.Unlock()
		row := func(id, node, state string) map[string]any {
			return map[string]any{"ID": id, "ServiceID": old, "NodeID": node, "DesiredState": "remove",
				"Status": map[string]any{"State": state, "ContainerStatus": map[string]string{"ContainerID": "old-container"}}}
		}
		// The socket keeps the bubble's clock still, so only an event can end a wait for the next listing.
		changed := func() {
			select {
			case e.events.events <- engine.Event{Type: "kedgr", Action: "resync"}:
			default:
			}
		}
		if e.injected.CompareAndSwap(false, true) {
			defer changed()
			inconclusive := map[string]map[string]any{
				"orphaned without a node": row("old-task", "", "orphaned"),
				"remove":                  row("old-task", "n1", "remove"),
				"unknown state":           row("old-task", "n1", "future-state"),
				"missing task ID":         row("", "n1", "shutdown"),
				"missing terminal node":   row("old-task", "", "shutdown"),
			}
			if bad, ok := inconclusive[e.badList]; ok {
				if err := json.NewEncoder(w).Encode([]any{bad}); err != nil {
					return
				}
				return
			}
			switch e.badList {
			case "partial content":
				w.WriteHeader(http.StatusPartialContent)
				if err := json.NewEncoder(w).Encode([]any{row("old-task", "n1", "shutdown")}); err != nil {
					return
				}
			case "null":
				if err := json.NewEncoder(w).Encode(nil); err != nil {
					return
				}
			case "truncated stream":
				_, _ = w.Write([]byte(`[{"ID":"cut","ServiceID":"old"}`)) // Deliberately cut the fake response.
			case "large unrelated history":
				http.Error(w, `{"message":"listing failed"}`, http.StatusInternalServerError)
			case "missing service ID":
				if err := json.NewEncoder(w).Encode([]any{map[string]any{"ID": "old-task", "DesiredState": "remove", "Status": map[string]string{"State": "assigned"}}}); err != nil {
					return
				}
			default:
				http.Error(w, `{"message":"listing failed"}`, http.StatusInternalServerError)
			}
			return
		}
		state := "shutdown"
		if !e.assigned.Load() {
			state = "assigned"
		}
		body := []any{
			row("old-task", "n1", state),
			map[string]any{"ID": "other-task", "ServiceID": old + "suffix", "DesiredState": "running", "Status": map[string]string{"State": "assigned"}},
		}
		if e.badList == "large unrelated history" {
			for range 9 {
				body = append(body, map[string]any{"ID": "foreign", "ServiceID": old + "suffix", "Spec": map[string]any{"ContainerSpec": map[string]string{"Image": strings.Repeat("x", 1<<20)}}})
			}
		}
		if err := json.NewEncoder(w).Encode(body); err != nil {
			return
		}
		if state == "assigned" {
			e.assigned.Store(true)
			// The old task moves to terminal state after this delivered observation.
			changed()
		}
	})}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("fake Docker server: %v", err)
		}
	})
	return engine.New(socket, "a", nil).Cluster()
}

func TestConnectorRollbackCancellationAroundRemoval(t *testing.T) {
	for _, when := range []string{"before", "after"} {
		t.Run(when, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, base := newConnectorModeFixture(t)
				f.applyIngress("initial", connectorModeManifest(t, false))
				prior, err := f.store.Applied(context.Background(), manifest.ConnectorAppName)
				if err != nil {
					t.Fatal(err)
				}
				f.applyIngress("global", connectorModeManifest(t, true))
				old := f.connectorService().ID
				e := &removalCancelEngine{connectorModeEngine: base, c: f.ctrl, when: when, results: make(chan removalCancelResult, 1)}
				f.ctrl.Engine = e
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: manifest.ConnectorAppName, TargetRelease: prior.ID}})
				var result removalCancelResult
				select {
				case result = <-e.results:
				default:
					t.Fatal("rollback did not observe the cancellation boundary")
				}
				if when == "before" {
					if result.err != nil || !result.plan.Accepted || op.State != "failed" || op.Err != errCancelled || op.NoReturn != "" {
						t.Fatalf("cancel before removal: plan=%+v error=%v operation=%+v", result.plan, result.err, op)
					}
					if got := f.connectorService().ID; got != old {
						t.Fatalf("accepted cancel removed old connector: got %s want %s", got, old)
					}
					bindings, err := f.store.Bindings(context.Background(), manifest.ConnectorAppName)
					if err != nil || len(bindings) != 1 || bindings[0].ServiceID != old {
						t.Fatalf("accepted cancel changed binding: %v %v", bindings, err)
					}
				} else {
					const reason = "the connector is being replaced"
					var refused CancelRefused
					if !errors.As(result.err, &refused) || string(refused) != reason || result.plan.Accepted || op.NoReturn != reason || op.State != "succeeded" {
						t.Fatalf("cancel after crossing: plan=%+v error=%v operation=%+v", result.plan, result.err, op)
					}
					assertConnectorMode(t, f, base, old, false)
				}
			})
		})
	}
}

type removalCancelResult struct {
	plan CancelPlan
	err  error
}
type removalCancelEngine struct {
	*connectorModeEngine
	c       *Controller
	when    string
	once    atomic.Bool
	results chan removalCancelResult
}

func (e *removalCancelEngine) cancelAt(ctx context.Context, when string) {
	if when != e.when {
		return
	}
	op, err := e.store.Active(ctx)
	if err != nil || op.Kind != "rollback" || !e.once.CompareAndSwap(false, true) {
		return
	}
	plan, err := e.c.Cancel(context.Background(), cancelAdmin, op.ID, false)
	e.results <- removalCancelResult{plan, err}
}
func (e *removalCancelEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	live, err := e.connectorModeEngine.InspectService(ctx, name)
	if err == nil {
		e.cancelAt(ctx, "before")
	}
	return live, err
}
func (e *removalCancelEngine) DeleteService(ctx context.Context, id string) error {
	e.cancelAt(ctx, "after")
	return e.connectorModeEngine.DeleteService(ctx, id)
}
