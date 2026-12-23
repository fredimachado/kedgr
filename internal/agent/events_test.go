package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"modernc.org/sqlite"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

const (
	shopRelease = `{"project":"shop","network":"shop","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}},"db":{"kind":"compose","file":"compose.yml"}}}`
	oomEvent    = `{"Type":"container","Action":"oom","Actor":{"ID":"c1","Attributes":{"com.docker.compose.project":"shop-lab-db","com.docker.compose.service":"db","name":"shop-lab-db-db-1"}},"scope":"local","time":1795061398,"timeNano":1795061398000000000}`
	dieEvent    = `{"Type":"container","Action":"die","Actor":{"ID":"c1","Attributes":{"com.docker.compose.project":"shop-lab-db","exitCode":"137"}},"scope":"local","time":1795061399,"timeNano":1795061399000000000}`
)

func shopMonitoring(t *testing.T, d *downFake) (*Monitoring, *state.Store) {
	t.Helper()
	s := openIngressStore(t)
	recordBoundRelease(t, s, "rel-shop", shopRelease, []state.Binding{{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-1"}})
	return NewMonitoring(monitoringConfig(""), d.eng, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {}), s
}

// runHub runs the engine's event hub until the test ends and waits until the feed is open.
func runHub(t *testing.T, d *downFake) {
	t.Helper()
	hub := engine.NewEventHub(d.eng)
	events, stop := d.eng.Watch(func(e engine.Event) bool { return e.Type == "container" && e.Action == "die" })
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); hub.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	d.push(dieEvent)
	select {
	case <-events:
		if !d.eng.EventsLive() {
			t.Fatal("event feed is not live")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("event feed did not open")
	}
}

func TestEventsMapToTheChecksTheyWake(t *testing.T) {
	cases := []struct {
		name string
		ev   engine.Event
		want []string
	}{
		{"a container dies", engine.Event{Type: "container", Action: "die"}, []string{"down:", "restarts:"}},
		{"a container runs out of memory", engine.Event{Type: "container", Action: "oom"}, []string{"down:", "restarts:"}},
		{"a container changes health", engine.Event{Type: "container", Action: "health_status", Detail: "unhealthy"}, []string{"down:", "restarts:"}},
		{"a service is updated", engine.Event{Type: "service", Action: "update"}, []string{"down:", "drift:", "restarts:"}},
		{"a service is removed", engine.Event{Type: "service", Action: "remove"}, []string{"down:", "drift:", "restarts:"}},
		{"the feed came back", engine.Event{Type: engine.ResyncType, Action: engine.ResyncAction}, []string{"down:", "drift:", "restarts:"}},
		{"a container starts", engine.Event{Type: "container", Action: "start"}, []string{"down:", "restarts:"}},
		{"a container restarts", engine.Event{Type: "container", Action: "restart"}, []string{"down:", "restarts:"}},
	}
	for _, c := range cases {
		got := eventPrefixes(c.ev)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: wakes %v, want %v", c.name, got, c.want)
		}
	}
}

func TestInventoryIsReadWhenDueNotAtEveryRebuild(t *testing.T) {
	d := newDownFake(t)
	w, _ := shopMonitoring(t, d)
	now := time.Now()
	w.now = func() time.Time { return now }
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}, "db": {Kind: "compose"}}}
	rebuild := func(after time.Duration) []string {
		t.Helper()
		now = now.Add(after)
		var names []string
		for _, c := range mustAppChecks(t, w, m) {
			names = append(names, c.Name())
		}
		slices.Sort(names)
		return names
	}
	first := rebuild(0)
	if d.containerReads() != 1 {
		t.Fatalf("the first rebuild read the inventory %d times", d.containerReads())
	}
	// Without an event feed the inventory is read every minute, as before.
	rebuild(30 * time.Second)
	if d.containerReads() != 1 {
		t.Fatalf("a rebuild 30s later read the inventory again: %d", d.containerReads())
	}
	rebuild(30 * time.Second)
	if d.containerReads() != 2 {
		t.Fatalf("without events the inventory was not read after a minute: %d", d.containerReads())
	}

	// With the feed open it is read every few minutes; the rebuilds between keep the same checks.
	runHub(t, d)
	for i := 0; i < 5; i++ {
		if got := rebuild(30 * time.Second); !slices.Equal(got, first) {
			t.Fatalf("the checks changed between reads: %v, want %v", got, first)
		}
	}
	if d.containerReads() != 2 {
		t.Fatalf("with the feed open the inventory was read after %d reads", d.containerReads())
	}
	rebuild(30 * time.Second)
	if d.containerReads() != 3 {
		t.Fatalf("the inventory was not read after %v: %d reads", monitor.InventoryEvery, d.containerReads())
	}
	// A wake reads it at once, once.
	w.readNow.Store(true)
	rebuild(time.Second)
	rebuild(time.Second)
	if d.containerReads() != 4 {
		t.Fatalf("a wake gave %d reads, want 4", d.containerReads())
	}
}

func TestAFailedReadIsTriedAgainAtTheNextRebuild(t *testing.T) {
	d := newDownFake(t)
	w, _ := shopMonitoring(t, d)
	now := time.Now()
	w.now = func() time.Time { return now }
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}, "db": {Kind: "compose"}}}
	runHub(t, d)
	mustAppChecks(t, w, m)
	d.setDown(true)
	now = now.Add(monitor.InventoryEvery)
	mustAppChecks(t, w, m)
	failed := d.containerReads()
	now = now.Add(time.Second)
	mustAppChecks(t, w, m)
	if d.containerReads() != failed+1 {
		t.Fatalf("the read that failed was not tried again at the next rebuild: %d reads, %d before", d.containerReads(), failed)
	}
}

var checkWriteObserver struct {
	sync.Mutex
	next        int64
	subscribers map[int64]checkWriteSubscription
}

var checkWriteOnce sync.Once
var checkWriteRegisterErr error

type checkWriteSubscription struct {
	name    string
	updates chan state.CheckState
}

func subscribeCheckWrites(t *testing.T, name string) (int64, <-chan state.CheckState) {
	t.Helper()
	checkWriteOnce.Do(func() {
		checkWriteRegisterErr = sqlite.RegisterScalarFunction("agent_test_check_write", 5, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			id, _ := args[0].(int64)
			name, _ := args[1].(string)
			status, _ := args[2].(string)
			detail, _ := args[3].(string)
			notified, _ := args[4].(string)
			checkWriteObserver.Lock()
			sub, ok := checkWriteObserver.subscribers[id]
			if ok && sub.name == name {
				select {
				case sub.updates <- state.CheckState{Name: name, State: status, Detail: detail, NotifiedState: notified}:
				default:
				}
			}
			checkWriteObserver.Unlock()
			return int64(0), nil
		})
	})
	if checkWriteRegisterErr != nil {
		t.Fatal(checkWriteRegisterErr)
	}
	updates := make(chan state.CheckState, 8)
	checkWriteObserver.Lock()
	if checkWriteObserver.subscribers == nil {
		checkWriteObserver.subscribers = make(map[int64]checkWriteSubscription)
	}
	checkWriteObserver.next++
	id := checkWriteObserver.next
	checkWriteObserver.subscribers[id] = checkWriteSubscription{name: name, updates: updates}
	checkWriteObserver.Unlock()
	release := func() {
		checkWriteObserver.Lock()
		delete(checkWriteObserver.subscribers, id)
		checkWriteObserver.Unlock()
	}
	t.Cleanup(release)
	return id, updates
}

func newObservedCheckStore(t *testing.T, check string) (*state.Store, <-chan state.CheckState) {
	t.Helper()
	id, updates := subscribeCheckWrites(t, check)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"INSERT", "UPDATE"} {
		statement := fmt.Sprintf(`CREATE TRIGGER notify_%s AFTER %s ON checks BEGIN SELECT agent_test_check_write(%d, NEW.name, NEW.state, NEW.detail, NEW.notified_state); END`, action, action, id)
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return s, updates
}

func TestAnOOMEventRaisesTheConditionWithoutWaitingForAPoll(t *testing.T) {
	const check = "restarts:shop-lab-db/db"
	d := newDownFake(t)
	s, updates := newObservedCheckStore(t, check)
	recordBoundRelease(t, s, "rel-shop", shopRelease, []state.Binding{{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-1"}})
	w := NewMonitoring(monitoringConfig(""), d.eng, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	now := time.Now()
	w.now = func() time.Time { return now }
	w.mon.Now = w.now
	runHub(t, d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitState := func(want string) state.CheckState {
		t.Helper()
		watchdog := time.NewTimer(30 * time.Second)
		defer watchdog.Stop()
		for {
			select {
			case got := <-updates:
				if got.State == want {
					checks, err := s.Checks(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					for _, c := range checks {
						if c.Name == check {
							return c
						}
					}
					t.Fatalf("check %s missing after write", check)
				}
			case <-watchdog.C:
				t.Fatalf("check %s did not reach %s", check, want)
			}
		}
	}
	initial := waitState(monitor.Unknown)
	if initial.State != monitor.Unknown || initial.Detail != "watching restarts since agent start" {
		t.Fatalf("initial check: %+v", initial)
	}
	d.setOOM(true)
	d.push(oomEvent)
	got := waitState(monitor.Warning)
	if got.State != monitor.Warning || !strings.Contains(got.Detail, "OOM killed") {
		t.Fatalf("warning: %+v", got)
	}
}

func TestADieEventAsksForAReadOfTheInventory(t *testing.T) {
	d := newDownFake(t)
	w, _ := shopMonitoring(t, d)
	runHub(t, d)
	ch, stop := d.eng.Watch(func(engine.Event) bool { return true })
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	input := make(chan engine.Event)
	forwarded := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(forwarded)
		select {
		case event := <-ch:
			select {
			case input <- event:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}()
	go func() { defer close(done); w.followEvents(ctx, input) }()
	defer func() { cancel(); <-forwarded; <-done }()
	d.push(dieEvent)
	select {
	case <-forwarded:
	case <-time.After(30 * time.Second):
		t.Fatal("die event was not forwarded")
	}
	cancel()
	<-done
	if !w.readNow.Load() {
		t.Fatal("die event did not ask for an inventory read")
	}
}

type monitorDeployEngine struct {
	finalReasonEngine
	created chan struct{}
	finish  <-chan struct{}
}

func (e *monitorDeployEngine) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	id, err := e.finalReasonEngine.CreateService(ctx, spec, auth)
	close(e.created)
	<-e.finish
	return id, err
}

func (e *monitorDeployEngine) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.spec == nil {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return engine.ServiceSnapshot{ID: "id", Spec: slices.Clone(e.spec)}, nil
}

func TestDeployWakesMonitorAfterDockerEventRebuilds(t *testing.T) {
	docker := newDownFakeWithService(t, "shop-lab-web-main", "id")
	sh, cfg := runtimeConfig(t)
	sh.Engine, cfg.Project = docker.eng, "shop"
	cfg.ComposeCommand = []string{"/nonexistent/kedgr-test-compose"}
	r, err := OpenRuntime(sh, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, w := r.deployment, r.monitoring
	const raw = `{"project":"shop","network":"shop","apps":{
		"db":{"kind":"compose","file":"compose.yml"},
		"web":{"kind":"image","image":"example/web","roles":{"main":{"health":{"test":["CMD","true"]}}}}
	}}`
	recordAppRelease(t, c.Store, "already-deployed", "db", raw)
	m, err := manifest.DecodeRelease([]byte(raw), false)
	if err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		created, finish := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(finish) })
		engine1 := &monitorDeployEngine{created: created, finish: finish}
		c.Engine = engine1
		c.Hosts = hostOf(engine1)
		defer func() {
			cancel()
			release()
			if err := c.Drain(context.Background()); err != nil {
				t.Error(err)
			}
			r.reports.Wait()
		}()
		op, _, err := c.Admit(ctx, deploy.Actor{ID: "ci", Admin: true}, deploy.Request{DeployRequest: api.DeployRequest{
			RequestID: "first-web-deploy", App: "web", Version: "sha256:" + strings.Repeat("a", 64), Manifest: *m,
		}})
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case <-created:
		default:
			t.Fatal("deploy did not create web's service")
		}

		events := make(chan engine.Event, 3)
		events <- engine.Event{Type: "service", Action: "create"}
		events <- engine.Event{Type: "container", Action: "start"}
		events <- engine.Event{Type: "container", Action: "health_status", Detail: "healthy"}
		eventsDone := make(chan struct{})
		go func() { defer close(eventsDone); w.followEvents(ctx, events) }()
		defer func() { cancel(); <-eventsDone }()
		synctest.Wait()

		var rebuilds atomic.Int32
		w.mon.Checks = func(ctx context.Context) []monitor.Check {
			rebuilds.Add(1)
			return w.checks(ctx)
		}
		monitorDone := make(chan struct{})
		go func() { defer close(monitorDone); w.mon.Run(ctx) }()
		defer func() { cancel(); <-monitorDone }()
		synctest.Wait()
		if got := rebuilds.Load(); got != 1 {
			t.Fatalf("initial rebuild count = %d, want 1", got)
		}
		start := time.Now()
		// Drain the follow-up and pass the kick gap before allowing the deploy to commit.
		<-time.After(10 * time.Second)
		synctest.Wait()
		if got := rebuilds.Load(); got != 2 {
			t.Fatalf("rebuild count after Docker events = %d, want 2", got)
		}
		names := func() []string {
			t.Helper()
			checks, err := c.Store.Checks(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, check := range checks {
				out = append(out, check.Name)
			}
			return out
		}
		want := []string{"drift:web", "down:web/main", "restarts:web/main"}
		before := names()
		if !slices.Contains(before, "drift:db") || !slices.Contains(before, "down:shop-lab-db/db") ||
			slices.ContainsFunc(before, func(name string) bool { return slices.Contains(want, name) }) {
			t.Fatalf("checks before web commits = %v, want db checks and no web checks", before)
		}
		release()
		if err := c.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		committed, err := c.Store.Operation(ctx, op.ID)
		if err != nil || committed.State != "succeeded" {
			t.Fatalf("deploy state = %q, error = %q, read error = %v", committed.State, committed.Err, err)
		}
		synctest.Wait()
		if time.Since(start) >= time.Minute {
			t.Fatal("test reached the periodic rebuild")
		}
		after := names()
		for _, name := range want {
			if !slices.Contains(after, name) {
				t.Errorf("missing %s after web committed with no further Docker events; checks = %v", name, after)
			}
		}
	})
}

type eventWakeCheck struct{ ran chan struct{} }

func (c eventWakeCheck) Name() string            { return "down:shop-lab-db/db" }
func (c eventWakeCheck) Interval() time.Duration { return time.Hour }
func (c eventWakeCheck) Failures() int           { return 1 }
func (c eventWakeCheck) Successes() int          { return 1 }
func (c eventWakeCheck) Run(context.Context) monitor.Result {
	c.ran <- struct{}{}
	return monitor.Result{State: monitor.OK}
}

func TestContainerStartsWakeDownCheckThroughHub(t *testing.T) {
	for _, action := range []string{"start", "restart"} {
		t.Run(action, func(t *testing.T) {
			d := newDownFake(t)
			w, s := shopMonitoring(t, d)
			runHub(t, d)
			filters := <-d.filters
			if !slices.Contains(filters["event"], action) {
				t.Fatalf("Docker subscription omits %s: %v", action, filters)
			}
			ran := make(chan struct{}, 2)
			w.mon = &monitor.Monitor{Env: "lab", Store: s, Checks: func(context.Context) []monitor.Check { return []monitor.Check{eventWakeCheck{ran}} }}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); w.Run(ctx) }()
			defer func() { cancel(); <-done }()
			select {
			case <-ran:
			case <-time.After(30 * time.Second):
				t.Fatal("initial check did not run")
			}
			d.push(`{"Type":"container","Action":"` + action + `","Actor":{"ID":"c1","Attributes":{"com.docker.compose.project":"shop-lab-db"}}}`)
			select {
			case <-ran:
			case <-time.After(30 * time.Second):
				t.Fatalf("%s did not wake the down check", action)
			}
		})
	}
}
