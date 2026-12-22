package engine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/observation"
)

const taskInventoryUnknown = "unknown: task inventory unavailable"

// taskOutcome folds o into its case, with the IDs of the seen tasks or the reason.
func taskOutcome(o observation.Observation[[]ServiceTask]) string {
	return observation.Fold(o,
		func(tasks []ServiceTask) string {
			ids := make([]string, 0, len(tasks))
			for _, task := range tasks {
				ids = append(ids, task.ID)
			}
			return "seen: " + strings.Join(ids, ",")
		},
		func() string { return "absent" },
		func(reason string) string { return "unknown: " + reason },
	)
}

// removedTasks answers a read of svc1's tasks and fails the test for any other service.
type removedTasks struct {
	t     *testing.T
	tasks []ServiceTask
	err   error
	after func() // runs before the answer returns
	reads int
}

func (r *removedTasks) RemovedServiceTasks(_ context.Context, id string) ([]ServiceTask, error) {
	r.reads++
	if id != "svc1" {
		r.t.Errorf("read tasks of %q, want svc1", id)
	}
	if r.after != nil {
		r.after()
	}
	return r.tasks, r.err
}

func observeTasks(t *testing.T, tasks ...ServiceTask) string {
	t.Helper()
	return taskOutcome(ObserveServiceTasks(t.Context(), "svc1", RemovedService(&removedTasks{t: t, tasks: tasks})))
}

func TestObserveServiceTasksClassifiesActualState(t *testing.T) {
	states := map[string]string{
		"new": "seen: t1", "allocated": "seen: t1", "pending": "seen: t1", "assigned": "seen: t1", "accepted": "seen: t1",
		"preparing": "seen: t1", "ready": "seen: t1", "starting": "seen: t1", "running": "seen: t1",
		"complete": "absent", "shutdown": "absent", "failed": "absent", "rejected": "seen: t1",
		"orphaned": "seen: t1", "remove": taskInventoryUnknown, "": taskInventoryUnknown,
		"Shutdown": taskInventoryUnknown, "RUNNING": taskInventoryUnknown, "stopped": taskInventoryUnknown,
	}
	for state, want := range states {
		for _, desired := range []string{"running", "shutdown", "remove", ""} {
			task := ServiceTask{ID: "t1", ServiceID: "svc1", NodeID: "n1", ContainerID: "c1", Slot: 1, State: state, DesiredState: desired}
			if got := observeTasks(t, task); got != want {
				t.Errorf("state %q, desired %q: %s, want %s", state, desired, got, want)
			}
		}
	}
	for _, desired := range []string{"running", "shutdown"} {
		if got := observeTasks(t, ServiceTask{ID: "t1", ServiceID: "svc1", State: "pending", DesiredState: desired}); got != "seen: t1" {
			t.Errorf("unassigned pending task, desired %q: %s, want seen", desired, got)
		}
	}
}

func TestObserveServiceTasksRejectedNeedsNoContainer(t *testing.T) {
	for _, tc := range []struct{ node, container, want string }{
		{"n1", "c1", "seen: t1"}, // the node no longer meets a constraint; the container may still run
		{"n1", "", "absent"},     // the node refused the task before it had a container
		{"", "c1", taskInventoryUnknown},
		{"", "", taskInventoryUnknown},
	} {
		if got := observeTasks(t, ServiceTask{ID: "t1", ServiceID: "svc1", NodeID: tc.node, ContainerID: tc.container, State: "rejected", DesiredState: "shutdown"}); got != tc.want {
			t.Errorf("rejected with node %q and container %q: %s, want %s", tc.node, tc.container, got, tc.want)
		}
	}
}

func TestObserveServiceTasksRetainsEveryActiveRow(t *testing.T) {
	first := ServiceTask{ID: "run1", ServiceID: "svc1", NodeID: "n1", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 1}
	stopped := ServiceTask{ID: "old", ServiceID: "svc1", NodeID: "n1", ContainerID: "c0", State: "shutdown", DesiredState: "shutdown", Slot: 1}
	rejected := ServiceTask{ID: "moved", ServiceID: "svc1", NodeID: "n3", ContainerID: "c3", State: "rejected", DesiredState: "shutdown", Slot: 2}
	second := ServiceTask{ID: "run2", ServiceID: "svc1", NodeID: "n2", ContainerID: "c2", State: "starting", DesiredState: "running", Slot: 2}
	reader := &removedTasks{t: t, tasks: []ServiceTask{first, stopped, rejected, second}}
	got := observation.Fold(ObserveServiceTasks(t.Context(), "svc1", RemovedService(reader)),
		func(tasks []ServiceTask) []ServiceTask { return tasks },
		func() []ServiceTask { t.Error("active tasks reported absent"); return nil },
		func(reason string) []ServiceTask { t.Errorf("active tasks unknown: %s", reason); return nil },
	)
	if want := []ServiceTask{first, rejected, second}; !reflect.DeepEqual(got, want) {
		t.Errorf("active tasks = %+v, want %+v", got, want)
	}
}

func TestObserveServiceTasksRequiresIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		task ServiceTask
		want string
	}{
		{"running without an ID", ServiceTask{ServiceID: "svc1", NodeID: "n1", State: "running"}, taskInventoryUnknown},
		{"stopped without an ID", ServiceTask{ServiceID: "svc1", NodeID: "n1", State: "shutdown"}, taskInventoryUnknown},
		{"another service's stopped task", ServiceTask{ID: "t1", ServiceID: "svc1-other", NodeID: "n1", State: "shutdown"}, taskInventoryUnknown},
		{"no service", ServiceTask{ID: "t1", NodeID: "n1", State: "shutdown"}, taskInventoryUnknown},
		{"running without a node", ServiceTask{ID: "t1", ServiceID: "svc1", State: "running"}, taskInventoryUnknown},
		{"complete without a node", ServiceTask{ID: "t1", ServiceID: "svc1", State: "complete"}, taskInventoryUnknown},
		{"failed without a node", ServiceTask{ID: "t1", ServiceID: "svc1", State: "failed"}, taskInventoryUnknown},
		{"shutdown with a container but no node", ServiceTask{ID: "t1", ServiceID: "svc1", ContainerID: "c1", State: "shutdown"}, taskInventoryUnknown},
		{"orphaned without a node", ServiceTask{ID: "t1", ServiceID: "svc1", ContainerID: "c1", State: "orphaned"}, taskInventoryUnknown},
		{"orphaned without a container", ServiceTask{ID: "t1", ServiceID: "svc1", NodeID: "n1", State: "orphaned"}, "seen: t1"},
		{"never assigned", ServiceTask{ID: "t1", ServiceID: "svc1", State: "shutdown", DesiredState: "shutdown"}, "absent"},
	} {
		if got := observeTasks(t, tc.task); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}

	reader := &removedTasks{t: t}
	if got := taskOutcome(ObserveServiceTasks(t.Context(), "", RemovedService(reader))); got != taskInventoryUnknown || reader.reads != 0 {
		t.Errorf("no requested service: %s after %d reads, want unknown without a read", got, reader.reads)
	}
}

func TestObserveServiceTasksRequiresCompleteRead(t *testing.T) {
	running := ServiceTask{ID: "run", ServiceID: "svc1", NodeID: "n1", State: "running"}
	stopped := ServiceTask{ID: "old", ServiceID: "svc1", NodeID: "n1", State: "failed"}
	orphaned := ServiceTask{ID: "lost", ServiceID: "svc1", NodeID: "n2", State: "orphaned"}
	inconclusive := ServiceTask{ID: "odd", ServiceID: "svc1", NodeID: "n2", State: "remove"}
	for _, tc := range []struct {
		name  string
		tasks []ServiceTask
		err   error
		want  string
	}{
		{"nil list", nil, nil, "absent"},
		{"empty list", []ServiceTask{}, nil, "absent"},
		{"stopped tasks only", []ServiceTask{stopped, stopped}, nil, "absent"},
		{"running and stopped", []ServiceTask{stopped, running}, nil, "seen: run"},
		{"running and orphaned", []ServiceTask{running, orphaned}, nil, "seen: run,lost"},
		{"stopped and orphaned", []ServiceTask{stopped, orphaned}, nil, "seen: lost"},
		{"running then inconclusive", []ServiceTask{running, inconclusive}, nil, taskInventoryUnknown},
		{"inconclusive then running", []ServiceTask{inconclusive, running}, nil, taskInventoryUnknown},
		{"stopped and inconclusive", []ServiceTask{stopped, inconclusive}, nil, taskInventoryUnknown},
		{"stopped tasks with an error", []ServiceTask{stopped}, errors.New("cut"), taskInventoryUnknown},
		{"running tasks with an error", []ServiceTask{running}, errors.New("cut"), taskInventoryUnknown},
		{"no tasks with an error", nil, errors.New("cut"), taskInventoryUnknown},
	} {
		reader := &removedTasks{t: t, tasks: tc.tasks, err: tc.err}
		if got := taskOutcome(ObserveServiceTasks(t.Context(), "svc1", RemovedService(reader))); got != tc.want || reader.reads != 1 {
			t.Errorf("%s: %s after %d reads, want %s after one", tc.name, got, reader.reads, tc.want)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	reader := &removedTasks{t: t, tasks: []ServiceTask{stopped}, after: cancel}
	if got := taskOutcome(ObserveServiceTasks(ctx, "svc1", RemovedService(reader))); got != taskInventoryUnknown || reader.reads != 1 {
		t.Errorf("canceled during the read: %s after %d reads, want unknown after one", got, reader.reads)
	}
	if got := taskOutcome(ObserveServiceTasks(ctx, "svc1", RemovedService(reader))); got != taskInventoryUnknown || reader.reads != 1 {
		t.Errorf("canceled before the read: %s after %d reads, want unknown without another", got, reader.reads)
	}
}

func TestObserveServiceTasksSelectsReader(t *testing.T) {
	const foreign = `{"ID":"foreign","ServiceID":"svc1-other","NodeID":"n1","Status":{"State":"running"}}`
	const stopped = `{"ID":"old","ServiceID":"svc1","NodeID":"n1","Status":{"State":"shutdown"}}`
	const running = `{"ID":"run","ServiceID":"svc1","NodeID":"n1","Status":{"State":"running"}}`
	for _, tc := range []struct {
		name    string
		source  func(Cluster) TaskSource
		filters []string // of each request
	}{
		{"live", LiveService, []string{`{"service":["svc1"]}`}},
		{"removed", func(cl Cluster) TaskSource { return RemovedService(cl) }, []string{""}},
		{"zero", func(Cluster) TaskSource { return TaskSource{} }, nil},
	} {
		for _, list := range []struct{ body, want string }{
			{"[" + foreign + "," + stopped + "]", "absent"},
			{"[" + foreign + "," + stopped + "," + running + "]", "seen: run"},
		} {
			t.Run(tc.name+" "+list.want, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var filters []string
					e := fakeEngine(func(r *http.Request) (*http.Response, error) {
						if r.Method != http.MethodGet || r.URL.Path != "/v1.44/tasks" {
							t.Errorf("unexpected request %s %s", r.Method, r.URL)
						}
						filters = append(filters, r.URL.Query().Get("filters"))
						return response(http.StatusOK, list.body), nil
					})
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					want := list.want
					if tc.filters == nil {
						want = taskInventoryUnknown
					}
					if got := taskOutcome(ObserveServiceTasks(ctx, "svc1", tc.source(e.Cluster()))); got != want {
						t.Errorf("%s, want %s", got, want)
					}
					if !slices.Equal(filters, tc.filters) {
						t.Errorf("task list filters %q, want %q", filters, tc.filters)
					}
				})
			})
		}
	}
}

func TestObserveServiceTasksDoesNotExposeDockerErrors(t *testing.T) {
	const private = "private-canary"
	sources := map[string]func(Cluster) TaskSource{
		"live":    LiveService,
		"removed": func(cl Cluster) TaskSource { return RemovedService(cl) },
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		err    error
	}{
		{"request error", 0, "", errors.New(private)},
		{"refusal", http.StatusInternalServerError, `{"message":"` + private + `"}`, nil},
		{"malformed list", http.StatusOK, `["` + private + `"]`, nil},
		{"task error and message", http.StatusOK, `[{"ID":"t1","ServiceID":"svc1","NodeID":"n1","Status":{"State":"remove","Err":"` + private + `","Message":"` + private + `"}}]`, nil},
		{"unrecognized state", http.StatusOK, `[{"ID":"t1","ServiceID":"svc1","NodeID":"n1","Status":{"State":"` + private + `"}}]`, nil},
	} {
		for name, source := range sources {
			t.Run(tc.name+" "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					e := fakeEngine(func(*http.Request) (*http.Response, error) {
						if tc.err != nil {
							return nil, tc.err
						}
						return response(tc.status, tc.body), nil
					})
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					if got := taskOutcome(ObserveServiceTasks(ctx, "svc1", source(e.Cluster()))); got != taskInventoryUnknown {
						t.Errorf("%s, want %s", got, taskInventoryUnknown)
					}
				})
			})
		}
	}
	// The manager's own errors are already fixed text, so only a direct reader error shows a reason built from one.
	reader := &removedTasks{t: t, err: errors.New(private)}
	if got := taskOutcome(ObserveServiceTasks(t.Context(), "svc1", RemovedService(reader))); got != taskInventoryUnknown {
		t.Errorf("reader error: %s, want %s", got, taskInventoryUnknown)
	}
}

// closingBody counts its closes. Each one fails, which must not change what its reader reports.
type closingBody struct {
	io.Reader
	closes *int
}

func (b closingBody) Close() error { *b.closes++; return errors.New("close failed") }

func TestTaskListRequiresHTTP200(t *testing.T) {
	const (
		clientTimeout = 5 * time.Second
		budget        = time.Minute
	)
	readers := []struct {
		name     string
		read     func(context.Context, *testDocker) ([]ServiceTask, error)
		deadline time.Duration
	}{
		{"live", func(ctx context.Context, e *testDocker) ([]ServiceTask, error) { return e.ServiceTasks(ctx, "svc1") }, clientTimeout},
		{"removed", func(ctx context.Context, e *testDocker) ([]ServiceTask, error) {
			return e.RemovedServiceTasks(ctx, "svc1")
		}, budget},
	}
	for _, reader := range readers {
		for _, status := range []int{http.StatusOK, http.StatusAccepted, http.StatusPartialContent, http.StatusNotFound, http.StatusInternalServerError} {
			t.Run(reader.name+" "+http.StatusText(status), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					closes := 0
					e := fakeEngine(func(*http.Request) (*http.Response, error) {
						resp := response(status, "")
						resp.Body = closingBody{strings.NewReader("[]"), &closes}
						return resp, nil
					})
					e.http.Timeout = clientTimeout
					ctx, cancel := context.WithTimeout(t.Context(), budget)
					defer cancel()
					tasks, err := reader.read(ctx, e)
					if closes == 0 {
						t.Error("response body left open")
					}
					if len(tasks) != 0 {
						t.Errorf("tasks = %+v, want none", tasks)
					}
					if status == http.StatusOK {
						if err != nil {
							t.Errorf("complete list refused: %v", err)
						}
						return
					}
					var refused *StatusError
					var request *RequestError
					if !errors.As(err, &refused) || refused.Code != status || !errors.As(err, &request) || request.RequestDeadline() != reader.deadline {
						t.Errorf("error = %#v, want status %d and the %v deadline", err, status, reader.deadline)
					}
				})
			})
		}
		t.Run(reader.name+" request failure", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				if _, err := reader.read(ctx, e); !errors.Is(err, ErrTransport) {
					t.Errorf("error = %v, want ErrTransport", err)
				}
			})
		})
	}
}
