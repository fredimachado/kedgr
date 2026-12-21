package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// diagServer is a serverHost that also answers the diagnostic reads: every container it is asked about exited 1 and
// printed one line naming the server.
type diagServer struct{ *serverHost }

func (h diagServer) DiagnoseContainer(_ context.Context, id string) (engine.ContainerDiagnosis, error) {
	h.log("diagnose %s", id)
	return engine.ContainerDiagnosis{State: "exited", ExitCode: 1}, nil
}
func (h diagServer) LogTail(_ context.Context, id string, _, _ int) (string, bool, error) {
	h.log("tail %s", id)
	return "boom on " + h.name + "\n", false, nil
}

// diagServers is a cluster of the agent's server a, server b on node n2, and server c on node n3, whose node does not
// answer.
type diagServers struct{ a, b diagServer }

func (s diagServers) Host(_ context.Context, name string) (Host, error) {
	switch name {
	case "a":
		return s.a, nil
	case "b":
		return s.b, nil
	case "c":
		return nil, &engine.ServerError{Server: "c", Fault: engine.ServerUnreachable}
	}
	return nil, &engine.UnknownServerError{Server: name}
}
func (diagServers) Servers(context.Context) ([]string, error) { return []string{"a", "b", "c"}, nil }
func (diagServers) AgentServer() string                       { return "a" }
func (diagServers) ServerOf(_ context.Context, node string) (string, error) {
	switch node {
	case "n2":
		return "b", nil
	case "n3":
		return "c", nil
	}
	return "a", nil
}

// taskCluster is a cluster whose service lists tasks.
type taskCluster struct {
	Engine
	tasks []engine.ServiceTask
}

func (c taskCluster) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return c.tasks, nil
}

// A failed task's evidence is read on the server that runs it: the task on b is inspected and its logs read there, the
// agent's server a gets no call, and the diagnostic names b. A task whose server cannot be reached gets that server's
// public note and no evidence.
func TestDiagnosticsReadEachTaskOnItsServer(t *testing.T) {
	gen := map[string]string{"kedgr.operation": "op1"}
	hosts := diagServers{a: diagServer{&serverHost{name: "a"}}, b: diagServer{&serverHost{name: "b"}}}
	c := &Controller{Store: openStore(t), Environment: "stage", Hosts: hosts, Engine: taskCluster{tasks: []engine.ServiceTask{
		{ID: "t-b", ServiceID: "id", NodeID: "n2", ContainerID: "c-b", State: "failed", Labels: gen},
		{ID: "t-c", ServiceID: "id", NodeID: "n3", ContainerID: "c-c", State: "failed", Labels: gen},
	}}}
	out, _ := c.captureRollout(context.Background(), "op1", []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}})
	byTask := map[string]rolloutDiagnostic{}
	for _, d := range out {
		byTask[d.TaskID] = d
	}
	b, ok := byTask["t-b"]
	if !ok || b.Server != "b" || b.Logs != "boom on b\n" || b.ExitCode == nil || *b.ExitCode != 1 {
		t.Errorf("the task on b: %+v", b)
	}
	if got := hosts.b.callList(); got != "diagnose c-b;tail c-b" {
		t.Errorf("server b calls %q, want the inspect and the log tail", got)
	}
	if got := hosts.a.callList(); got != "" {
		t.Errorf("the agent's server a was asked: %q", got)
	}
	unreachable, ok := byTask["t-c"]
	if !ok || unreachable.Server != "c" || unreachable.Logs != "" || !slices.Contains(unreachable.notes, "server c is unreachable") {
		t.Errorf("the task on unreachable c: %+v, notes %q", unreachable, unreachable.notes)
	}
}

// slowServer is server b answering the diagnostic reads after delay, or never when delay is zero. A read ends with its
// context.
type slowServer struct {
	*serverHost
	delay time.Duration
}

func (h slowServer) wait(ctx context.Context) error {
	if h.delay == 0 {
		<-ctx.Done()
		return ctx.Err()
	}
	select {
	case <-time.After(h.delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (h slowServer) DiagnoseContainer(ctx context.Context, id string) (engine.ContainerDiagnosis, error) {
	h.log("diagnose %s", id)
	if err := h.wait(ctx); err != nil {
		return engine.ContainerDiagnosis{}, err
	}
	return engine.ContainerDiagnosis{State: "exited", ExitCode: 1}, nil
}
func (h slowServer) LogTail(ctx context.Context, id string, _, _ int) (string, bool, error) {
	h.log("tail %s", id)
	if err := h.wait(ctx); err != nil {
		return "", false, err
	}
	return "slow on b\n", false, nil
}

// withB is diagServers whose server b is another host.
type withB struct {
	diagServers
	b Host
}

func (s withB) Host(ctx context.Context, name string) (Host, error) {
	if name == "b" {
		return s.b, nil
	}
	return s.diagServers.Host(ctx, name)
}

// failedOn is a failed task of operation op on node, with its container, of the service id; a higher version is newer.
func failedOn(op, id, node string, version uint64) engine.ServiceTask {
	return engine.ServiceTask{ID: "t-" + node + "-" + fmt.Sprint(version), ServiceID: id, NodeID: node, ContainerID: fmt.Sprintf("c-%s-%d", node, version),
		State: "failed", Version: version, Labels: map[string]string{"kedgr.operation": op}}
}

// Server b answers every read just inside the call timeout, so its tasks use up the capture's whole budget. The evidence
// read before that, from the agent's server a, still reaches the store: storing has its own bound.
func TestDiagnosticsReachTheStoreAfterASlowServerUsedTheBudget(t *testing.T) {
	s := openStore(t)
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "slow", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
		if err != nil {
			t.Fatal(err)
		}
		// The newest task of web runs on a; four more of web and five of worker run on b: 9 tasks, two 4 s reads each.
		tasks := []engine.ServiceTask{failedOn(op.ID, "web-id", "n1", 100)}
		for i := uint64(1); i <= 4; i++ {
			tasks = append(tasks, failedOn(op.ID, "web-id", "n2", i))
		}
		for i := uint64(1); i <= 5; i++ {
			tasks = append(tasks, failedOn(op.ID, "worker-id", "n2", i))
		}
		hosts := withB{diagServers{a: diagServer{&serverHost{name: "a"}}}, slowServer{&serverHost{name: "b"}, 4 * time.Second}}
		c := &Controller{Store: s, Environment: "stage", Hosts: hosts, Engine: taskCluster{tasks: tasks}}
		started := time.Now()
		c.recordRolloutFailure(ctx, op.ID, []roleWork{
			{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "web-id"}},
			{intent: state.Intent{Role: "worker", Name: "app-worker", ServiceID: "worker-id"}},
		}, reason.Fixed(reason.RolloutFailed), nil)
		if elapsed := time.Since(started); elapsed < diagnosticCaptureLimit {
			t.Fatalf("the capture took %v, want b to use up the %v budget", elapsed, diagnosticCaptureLimit)
		}
		var onA []Diagnostic
		for _, d := range storedDiagnostics(t, s, op.ID) {
			if d.Server == "a" {
				onA = append(onA, d)
			}
		}
		if len(onA) != 1 || onA[0].Logs != "boom on a\n" {
			t.Fatalf("stored evidence from a: %+v, want the task's log tail", onA)
		}
	})
}

// Server b never answers. Its first read times out; it gets no further read in that capture, and each later read of its
// tasks gets a fixed note. a's evidence is read as usual.
func TestDiagnosticsSendAStalledServerNoMoreReads(t *testing.T) {
	s := openStore(t)
	synctest.Test(t, func(t *testing.T) {
		tasks := []engine.ServiceTask{failedOn("op1", "id", "n1", 3), failedOn("op1", "id", "n2", 2), failedOn("op1", "id", "n2", 1)}
		b := slowServer{&serverHost{name: "b"}, 0}
		hosts := withB{diagServers{a: diagServer{&serverHost{name: "a"}}}, b}
		c := &Controller{Store: s, Environment: "stage", Hosts: hosts, Engine: taskCluster{tasks: tasks}}
		out, _ := c.captureRollout(context.Background(), "op1", []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}})
		byTask := map[string]rolloutDiagnostic{}
		for _, d := range out {
			byTask[d.TaskID] = d
		}
		if got := b.callList(); got != "diagnose c-n2-2" {
			t.Errorf("b was asked %q, want only the first inspect", got)
		}
		if a := byTask["t-n1-3"]; a.Logs != "boom on a\n" {
			t.Errorf("the task on a: %+v", a)
		}
		if first := byTask["t-n2-2"]; !slices.Equal(first.notes, []string{"container inspect timed out", "server timed out"}) {
			t.Errorf("b's first task notes %q", first.notes)
		}
		if second := byTask["t-n2-1"]; !slices.Equal(second.notes, []string{"server timed out", "server timed out"}) {
			t.Errorf("b's second task notes %q", second.notes)
		}
	})
}

// oddServer is server b whose node answers an inspect with a health state outside Docker's set and an error text no
// public message allows.
type oddServer struct{ *serverHost }

func (oddServer) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return engine.ContainerDiagnosis{State: "exited", ExitCode: 1, Health: "healthy\u202eforged", Error: "open /srv/b/private.key: denied"}, nil
}
func (oddServer) LogTail(context.Context, string, int, int) (string, bool, error) {
	return "odd on b\n", false, nil
}

// A registered server's inspect is checked before it is stored: a health state outside Docker's set is stored as
// unknown, and a container error that is no public message as a fixed note.
func TestDiagnosticsCheckARemoteInspect(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "odd", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
	if err != nil {
		t.Fatal(err)
	}
	hosts := withB{diagServers{a: diagServer{&serverHost{name: "a"}}}, oddServer{&serverHost{name: "b"}}}
	c := &Controller{Store: s, Environment: "stage", Hosts: hosts, Engine: taskCluster{tasks: []engine.ServiceTask{failedOn(op.ID, "id", "n2", 1)}}}
	c.recordRolloutFailure(ctx, op.ID, []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}}, reason.Fixed(reason.RolloutFailed), nil)
	got := storedDiagnostics(t, s, op.ID)
	if len(got) != 1 || got[0].Server != "b" || got[0].Logs != "odd on b\n" {
		t.Fatalf("stored %+v, want b's task with its log tail", got)
	}
	if got[0].Health != "unknown" || got[0].Error != "container error not shown" {
		t.Errorf("stored health %q and error %q, want unknown and the fixed note", got[0].Health, got[0].Error)
	}
}

// oddStateServer is server b whose node answers an inspect with a container state outside Docker's set.
type oddStateServer struct{ *serverHost }

func (oddStateServer) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return engine.ContainerDiagnosis{State: "running\u202eforged", Health: "none"}, nil
}
func (oddStateServer) LogTail(context.Context, string, int, int) (string, bool, error) {
	return "", false, nil
}

// A task without a state from Swarm takes its state from the inspect. A registered server's state outside Docker's set
// is stored as unknown.
func TestDiagnosticsCheckARemoteContainerState(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "odd-state", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage("{}")})
	if err != nil {
		t.Fatal(err)
	}
	task := failedOn(op.ID, "id", "n2", 1)
	task.State = ""
	hosts := withB{diagServers{a: diagServer{&serverHost{name: "a"}}}, oddStateServer{&serverHost{name: "b"}}}
	c := &Controller{Store: s, Environment: "stage", Hosts: hosts, Engine: taskCluster{tasks: []engine.ServiceTask{task}}}
	c.recordRolloutFailure(ctx, op.ID, []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}}, reason.Fixed(reason.RolloutFailed), nil)
	got := storedDiagnostics(t, s, op.ID)
	if len(got) != 1 || got[0].Server != "b" || got[0].State != "unknown" {
		t.Fatalf("stored %+v, want b's task with state unknown", got)
	}
}

// A task Swarm rejected on a node before it made a container still names that node's server. With no container there
// is nothing to inspect or tail, so the server gets no read.
func TestDiagnosticsNameTheServerOfATaskWithoutAContainer(t *testing.T) {
	gen := map[string]string{"kedgr.operation": "op1"}
	hosts := diagServers{a: diagServer{&serverHost{name: "a"}}, b: diagServer{&serverHost{name: "b"}}}
	c := &Controller{Store: openStore(t), Environment: "stage", Hosts: hosts, Engine: taskCluster{tasks: []engine.ServiceTask{
		{ID: "t-b", ServiceID: "id", NodeID: "n2", State: "rejected", Message: "no suitable node", Labels: gen},
	}}}
	out, _ := c.captureRollout(context.Background(), "op1", []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}})
	if len(out) != 1 || out[0].TaskID != "t-b" || out[0].Server != "b" || out[0].Error != "no suitable node" || len(out[0].notes) != 0 {
		t.Fatalf("diagnostics %+v, want the rejected task on b with its Swarm message and no capture note", out)
	}
	if got := hosts.b.callList() + hosts.a.callList(); got != "" {
		t.Errorf("a server was asked: %q", got)
	}
}

type countingInventoryStore struct {
	*state.Store
	reads         atomic.Int32
	templateReads atomic.Int32
	failOnRead    int32
	templates     []string
}

func (s *countingInventoryStore) Secrets(ctx context.Context) ([]state.SecretInfo, error) {
	n := s.reads.Add(1)
	if s.failOnRead > 0 && n == s.failOnRead {
		return nil, errors.New("simulated inventory read failure")
	}
	return s.Store.Secrets(ctx)
}

func (s *countingInventoryStore) HistoricalTemplates(ctx context.Context) ([]string, error) {
	s.templateReads.Add(1)
	if s.templates != nil {
		return slices.Clone(s.templates), nil
	}
	return s.Store.HistoricalTemplates(ctx)
}

type secretDiagServer struct {
	*serverHost
	logLine string
}

func (h secretDiagServer) DiagnoseContainer(_ context.Context, id string) (engine.ContainerDiagnosis, error) {
	h.log("diagnose %s", id)
	return engine.ContainerDiagnosis{State: "exited", ExitCode: 1}, nil
}

func (h secretDiagServer) LogTail(_ context.Context, id string, _, _ int) (string, bool, error) {
	h.log("tail %s", id)
	return h.logLine, false, nil
}

// TestCaptureRolloutReadsSecretInventoryOnce verifies that captureRollout reads the
// secret inventory once and derives both excerpt and diagnostic redaction (and readiness)
// from the same matcher, so a later inventory failure cannot split them.
func TestCaptureRolloutReadsSecretInventoryOnce(t *testing.T) {
	ctx := context.Background()
	const canary = "ROLLOUT-SECRET-9f31"
	s := openStore(t)
	if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "API_SECRET"}, []byte(canary)); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	gen := map[string]string{"kedgr.operation": "op1"}
	task := engine.ServiceTask{
		ID:          "t-b",
		ServiceID:   "id",
		NodeID:      "n2",
		ContainerID: "c-b",
		State:       "failed",
		Err:         "err " + canary,
		Labels:      gen,
	}
	makeHosts := func() withB {
		return withB{
			diagServers{a: diagServer{&serverHost{name: "a"}}},
			secretDiagServer{serverHost: &serverHost{name: "b"}, logLine: "boom " + canary + "\n"},
		}
	}

	t.Run("second inventory read fails", func(t *testing.T) {
		counting := &countingInventoryStore{Store: s, failOnRead: 2}
		c := &Controller{
			Store:           s,
			secretInventory: counting,
			Environment:     "stage",
			Hosts:           makeHosts(),
			Engine:          taskCluster{tasks: []engine.ServiceTask{task}},
		}
		out, _ := c.captureRollout(ctx, "op1", []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}})
		if got := counting.reads.Load(); got != 1 {
			t.Fatalf("inventory read count = %d, want 1", got)
		}
		if len(out) != 1 {
			t.Fatalf("captured %d diagnostics, want 1", len(out))
		}
		d := out[0]
		if d.Logs != "boom [redacted]\n" {
			t.Fatalf("diagnostic Logs = %q, want %q", d.Logs, "boom [redacted]\n")
		}
		if d.Error != "err [redacted]" {
			t.Fatalf("diagnostic Error = %q, want %q", d.Error, "err [redacted]")
		}
		if d.excerpt.Text() != "err [redacted]" {
			t.Fatalf("task excerpt = %q, want %q", d.excerpt.Text(), "err [redacted]")
		}
		if slices.Contains(d.notes, errLogsUnavailable) {
			t.Fatalf("unexpected %q note: %v", errLogsUnavailable, d.notes)
		}
	})

	t.Run("first inventory read fails", func(t *testing.T) {
		counting := &countingInventoryStore{Store: s, failOnRead: 1}
		c := &Controller{
			Store:           s,
			secretInventory: counting,
			Environment:     "stage",
			Hosts:           makeHosts(),
			Engine:          taskCluster{tasks: []engine.ServiceTask{task}},
		}
		out, _ := c.captureRollout(ctx, "op1", []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}})
		if got := counting.reads.Load(); got != 1 {
			t.Fatalf("inventory read count = %d, want 1", got)
		}
		if len(out) != 1 {
			t.Fatalf("captured %d diagnostics, want 1", len(out))
		}
		d := out[0]
		if d.Logs != "" || d.Error != "" || !d.excerpt.IsZero() {
			t.Fatalf("unreadable inventory kept text: Logs=%q Error=%q excerpt=%q", d.Logs, d.Error, d.excerpt.Text())
		}
		if !slices.Contains(d.notes, errLogsUnavailable) {
			t.Fatalf("unreadable inventory missing %q note: %v", errLogsUnavailable, d.notes)
		}
	})

	t.Run("injected inventory with nil Store reads templates from injected store", func(t *testing.T) {
		const tmpl = "postgres://${API_SECRET}@db/app"
		filled := "postgres://" + canary + "@db/app"
		counting := &countingInventoryStore{Store: s, templates: []string{tmpl}}
		tmplTask := task
		tmplTask.Err = "dsn=" + filled
		tmplHosts := withB{
			diagServers{a: diagServer{&serverHost{name: "a"}}},
			secretDiagServer{serverHost: &serverHost{name: "b"}, logLine: "connect " + filled + "\n"},
		}
		c := &Controller{
			Store:           nil,
			secretInventory: counting,
			Environment:     "stage",
			Hosts:           tmplHosts,
			Engine:          taskCluster{tasks: []engine.ServiceTask{tmplTask}},
		}
		out, _ := c.captureRollout(ctx, "op1", []roleWork{{intent: state.Intent{Role: "web", Name: "app-web", ServiceID: "id"}}})
		if got := counting.reads.Load(); got != 1 {
			t.Fatalf("inventory read count = %d, want 1", got)
		}
		if got := counting.templateReads.Load(); got != 1 {
			t.Fatalf("HistoricalTemplates read count = %d, want 1", got)
		}
		if len(out) != 1 {
			t.Fatalf("captured %d diagnostics, want 1", len(out))
		}
		d := out[0]
		if d.Logs != "connect [redacted]\n" {
			t.Fatalf("diagnostic Logs = %q, want %q", d.Logs, "connect [redacted]\n")
		}
		if d.Error != "dsn=[redacted]" {
			t.Fatalf("diagnostic Error = %q, want %q", d.Error, "dsn=[redacted]")
		}
		if d.excerpt.Text() != "dsn=[redacted]" {
			t.Fatalf("task excerpt = %q, want %q", d.excerpt.Text(), "dsn=[redacted]")
		}
	})
}
