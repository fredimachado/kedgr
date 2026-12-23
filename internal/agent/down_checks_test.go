package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/nodeproto"
	"kedgr/internal/state"
)

// downDocker serves over a Unix socket the Docker routes of one inventory read: a Compose project with one healthy
// container, and a Swarm service of two replicas with one running task, which is the image app api's role web. It returns
// the engine and a function that counts the reads of the container list.
func downDocker(t *testing.T) (*engine.Engine, func() int) {
	t.Helper()
	d := newDownFake(t)
	return d.eng, d.containerReads
}

// downFake is that Docker, with a Docker event feed whose events the test pushes, and a switch that makes the Compose
// container report it was killed for memory.
type downFake struct {
	eng *engine.Engine
	mu  sync.Mutex
	// reads counts the requests for the container list; oom is what the container's inspect reports.
	reads   int
	oom     bool
	down    bool // the container list answers an error
	events  chan string
	filters chan map[string][]string
	// services are the Swarm services that exist. tasksFail makes every read of the task list answer an error.
	services  []downService
	tasksFail bool
}

// downService is one Swarm service of a downFake: its spec wants desired replicas, and running of its tasks run.
type downService struct {
	name, id         string
	desired, running int
}

func (s downService) json() string {
	return fmt.Sprintf(`{"ID":%q,"Version":{"Index":1},"Spec":{"Name":%q,"Mode":{"Replicated":{"Replicas":%d}}}}`, s.id, s.name, s.desired)
}

// setServices replaces the services that exist. One left out is gone, as after docker service rm.
func (d *downFake) setServices(services ...downService) {
	d.mu.Lock()
	d.services = services
	d.mu.Unlock()
}

func (d *downFake) setTasksFail(v bool) {
	d.mu.Lock()
	d.tasksFail = v
	d.mu.Unlock()
}

// serveTasks answers the task list. Docker finds the service a filter names before it lists its tasks, and answers 404 when
// there is none (seen on Engine 29.7.2).
func (d *downFake) serveTasks(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tasksFail {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	services := d.services
	if raw := r.URL.Query().Get("filters"); raw != "" {
		var filters map[string][]string
		if err := json.Unmarshal([]byte(raw), &filters); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		services = nil
		for _, id := range filters["service"] {
			i := slices.IndexFunc(d.services, func(s downService) bool { return s.id == id })
			if i < 0 {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprintf(w, `{"message":"service %s not found"}`, id)
				return
			}
			services = append(services, d.services[i])
		}
	}
	tasks := []string{}
	for _, s := range services {
		for n := range s.running {
			tasks = append(tasks, fmt.Sprintf(`{"ID":"%s-t%d","ServiceID":%q,"DesiredState":"running","Status":{"State":"running"}}`, s.id, n+1, s.id))
		}
	}
	w.Write([]byte("[" + strings.Join(tasks, ",") + "]"))
}

// serveServices answers the list of services, or the one service path names.
func (d *downFake) serveServices(w http.ResponseWriter, path string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list := []string{}
	for _, s := range d.services {
		if path == "/v1.44/services/"+s.name {
			w.Write([]byte(s.json()))
			return
		}
		list = append(list, s.json())
	}
	if path != "/v1.44/services" {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"service not found"}`))
		return
	}
	w.Write([]byte("[" + strings.Join(list, ",") + "]"))
}

func (d *downFake) setDown(v bool) {
	d.mu.Lock()
	d.down = v
	d.mu.Unlock()
}

func (d *downFake) containerReads() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads
}

func (d *downFake) setOOM(v bool) {
	d.mu.Lock()
	d.oom = v
	d.mu.Unlock()
}

// push sends one line to the open event feed.
func (d *downFake) push(line string) { d.events <- line }

func newDownFake(t *testing.T) *downFake {
	t.Helper()
	return newDownFakeWithService(t, "shop-api-web", "svc-1")
}

func newDownFakeWithService(t *testing.T, name, id string) *downFake {
	t.Helper()
	d := &downFake{events: make(chan string, 64), filters: make(chan map[string][]string, 1),
		services: []downService{{name: name, id: id, desired: 2, running: 1}}}
	// The directory is short on purpose: a Unix socket path holds about 108 bytes.
	dir, err := os.MkdirTemp("", "bd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("no Unix sockets here: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1.44/services") {
			d.serveServices(w, r.URL.Path)
			return
		}
		switch r.URL.Path {
		case "/version":
			w.Write([]byte(`{"ApiVersion":"1.50","MinAPIVersion":"1.24"}`))
		case "/v1.44/events":
			var filters map[string][]string
			if err := json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters); err != nil {
				t.Errorf("event filters: %v", err)
				return
			}
			select {
			case d.filters <- filters:
			default:
			}
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			for {
				select {
				case line := <-d.events:
					var event struct{ Type, Action string }
					if err := json.Unmarshal([]byte(line), &event); err != nil {
						t.Errorf("event: %v", err)
						continue
					}
					action := strings.SplitN(event.Action, ":", 2)[0]
					if !slices.Contains(filters["type"], event.Type) || !slices.Contains(filters["event"], action) {
						continue
					}
					w.Write([]byte(line + "\n"))
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/v1.44/containers/json":
			d.mu.Lock()
			d.reads++
			down := d.down
			d.mu.Unlock()
			if down {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Write([]byte(`[{"Id":"c1","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop-lab-db","com.docker.compose.service":"db"}}]`))
		case "/v1.44/containers/c1/json":
			d.mu.Lock()
			oom := d.oom
			d.mu.Unlock()
			fmt.Fprintf(w, `{"RestartCount":0,"State":{"OOMKilled":%t,"Health":{"Status":"healthy"}}}`, oom)
		case "/v1.44/tasks":
			d.serveTasks(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"no such route"}`))
		}
	})}
	// A client inside synctest must not keep a socket read waiting after a response.
	srv.SetKeepAlivesEnabled(false)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	d.eng = engine.New(sock, "test", nil)
	return d
}

func TestDownAndRestartChecksShareOneInventoryRead(t *testing.T) {
	e, containerReads := downDocker(t)
	s := openIngressStore(t)
	recordBoundRelease(t, s, "rel-shop", `{"project":"shop","network":"shop","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}}`,
		[]state.Binding{{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-1"}})
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}, "db": {Kind: "compose"}}}
	w := NewMonitoring(monitoringConfig(""), e, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})

	names := map[string]bool{}
	for _, c := range mustAppChecks(t, w, m) {
		names[c.Name()] = true
	}
	for _, want := range []string{"down:api/web", "down:shop-lab-db/db", "restarts:api/web", "restarts:shop-lab-db/db"} {
		if !names[want] {
			t.Errorf("missing check %s; have %v", want, names)
		}
	}
	if names["down:shop-api-web/web"] || names["down:shop-lab-db/web"] {
		t.Errorf("a check named by a service instead of its app: %v", names)
	}
	if got := containerReads(); got != 1 {
		t.Fatalf("the container list was read %d times for one rebuild, want 1", got)
	}
	// Without a manifest no Compose project is managed, so its services get no check.
	for _, c := range mustAppChecks(t, w, nil) {
		if strings.HasPrefix(c.Name(), "down:shop-lab-db/") {
			t.Fatalf("unmanaged Compose service checked: %s", c.Name())
		}
	}
}

func TestDownQuietFollowsTheOperationsOfAnApp(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}, "db": {Kind: "compose"}, "tools": {Kind: "image"}}}
	api1 := api.AppRef{Kind: "image", Name: "api"}
	db := api.AppRef{Kind: "compose", Name: "shop-lab-db"}
	tools := api.AppRef{Kind: "image", Name: "tools"}

	quietAt := func(at time.Time) func(api.AppRef) bool {
		t.Helper()
		quiet, err := w.quietApps(ctx, m, at)
		if err != nil {
			t.Fatal(err)
		}
		return quiet
	}
	if quietAt(time.Now())(api1) {
		t.Fatal("an app with no operation is quiet")
	}

	// A deploy of api has just ended: api is quiet, the other apps are not.
	admitAndFinish(t, s, "deploy-api", "deploy", "api", "succeeded")
	quiet := quietAt(time.Now())
	if !quiet(api1) || quiet(db) || quiet(tools) {
		t.Fatal("a deploy quiets its own app only")
	}
	// Three minutes later the deploy is long over.
	if quietAt(time.Now().Add(3 * time.Minute))(api1) {
		t.Fatal("an app is quiet long after its operation ended")
	}

	// A restart of db runs: the Compose project of db is quiet while it runs.
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "restart-db", ActorID: "admin", ActorName: "ops", Kind: "restart", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if quiet = quietAt(time.Now()); !quiet(db) || quiet(tools) {
		t.Fatal("a running restart of a Compose app does not quiet its project")
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	// An exec changes no container, so it quiets nothing.
	admitAndFinish(t, s, "exec-tools", "exec", "tools", "succeeded")
	if quietAt(time.Now())(tools) {
		t.Fatal("an exec quiets its app")
	}

	// A destroy quiets every app while it runs.
	op, _, err = s.Admit(ctx, state.Admission{RequestID: "destroy", ActorID: "admin", ActorName: "ops", Kind: "destroy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if quiet = quietAt(time.Now()); !quiet(tools) || !quiet(db) {
		t.Fatal("a running destroy leaves an app judged")
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
}

// admitAndFinish records one finished operation of kind on app.
func admitAndFinish(t *testing.T, s *state.Store, request, kind, app, outcome string) {
	t.Helper()
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: request, ActorID: "admin", ActorName: "ops", Kind: kind, App: app, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: outcome}); err != nil {
		t.Fatal(err)
	}
}

func TestDownAppsAddTheManifestProjectsThatHaveNoContainers(t *testing.T) {
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{
		"db":     {Kind: "compose"},
		"legacy": {Kind: "compose", ProjectName: "old"},
		"api":    {Kind: "image"},
	}}
	managed := []api.App{
		{Ref: api.AppRef{Kind: "compose", Name: "shop-lab-db"}, Roles: []api.Role{{Name: "db"}}},
		{Ref: api.AppRef{Kind: "image", Name: "api"}},
	}
	got := downApps(managed, m, "lab")
	if len(got) != 3 {
		t.Fatalf("apps %v, want the two managed ones and the project without containers", got)
	}
	last := got[2]
	if last.Ref != (api.AppRef{Kind: "compose", Name: "old"}) || len(last.Roles) != 0 {
		t.Fatalf("project without containers: %+v", last)
	}
	if got := downApps(managed, nil, "lab"); len(got) != 2 {
		t.Fatalf("without a manifest: %v", got)
	}
}

// A handoff start changes an app's containers, so its app's down checks stay quiet while it runs (plan-39 A8-13).
func TestDownQuietCoversAHandoffStart(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"db": {Kind: "compose"}}}
	if _, _, err := s.Admit(ctx, state.Admission{RequestID: "start-db", ActorID: "admin", Kind: "handoff_start", App: "db", PublicRequest: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	quiet, err := w.quietApps(ctx, m, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !quiet(api.AppRef{Kind: "compose", Name: "shop-lab-db"}) {
		t.Fatal("a running handoff start leaves its app judged")
	}
}

// twoAppRelease is a release of two image apps, each with the one role web, as their checks and bindings name them.
const twoAppRelease = `{"project":"shop","network":"shop","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}},"site":{"kind":"image","image":"ghcr.io/acme/site","roles":{"web":{}}}}}`

// twoApps is the monitoring of the image apps api and site, with the clock the test moves. Both are bound, api to svc-1 and
// site to svc-2, by deploys that ended long ago.
type twoApps struct {
	t      *testing.T
	docker *downFake
	store  *state.Store
	w      *Monitoring
	now    time.Time
}

func newTwoApps(t *testing.T, s *state.Store, services ...downService) *twoApps {
	t.Helper()
	a := &twoApps{t: t, docker: newDownFake(t), store: s, now: time.Now().Add(time.Hour)}
	a.docker.setServices(services...)
	recordBoundRelease(t, s, "rel", twoAppRelease, []state.Binding{
		{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-1"}, {App: "site", Role: "web", Name: "shop-site-web", ServiceID: "svc-2"}})
	a.w = NewMonitoring(monitoringConfig(""), a.docker.eng, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	clock := func() time.Time { return a.now }
	a.w.now, a.w.watch.Now, a.w.down.Now = clock, clock, clock
	return a
}

// expect moves the clock on by after, reads the inventory and compares the checks that want names.
func (a *twoApps) expect(after time.Duration, want map[string]string) {
	a.t.Helper()
	a.now = a.now.Add(after)
	a.w.readNow.Store(true)
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}, "site": {Kind: "image"}}}
	expectChecks(a.t, runAppChecks(a.t, a.w, m), want)
}

// Docker answers 404 to the task list of a service that is gone. That says nothing about the other apps: they keep their
// checks, at the start of the agent and later.
func TestAMissingServiceLeavesTheOtherAppsJudged(t *testing.T) {
	apiWeb := downService{"shop-api-web", "svc-1", 2, 2}
	siteWeb := downService{"shop-site-web", "svc-2", 2, 2}
	healthy := map[string]string{"down:site/web": "ok 2 of 2 replicas running", "restarts:site/web": "ok 0 replicas, no restart loop"}
	t.Run("gone when the agent starts", func(t *testing.T) {
		a := newTwoApps(t, openIngressStore(t), siteWeb)
		a.expect(0, map[string]string{"down:site/web": "ok 2 of 2 replicas running", "restarts:site/web": "unknown watching restarts since agent start"})
		a.expect(monitor.RestartWindow, healthy)
	})
	t.Run("deleted while the agent runs", func(t *testing.T) {
		a := newTwoApps(t, openIngressStore(t), apiWeb, siteWeb)
		a.expect(0, map[string]string{"down:api/web": "ok 2 of 2 replicas running"})
		a.docker.setServices(siteWeb)
		a.expect(monitor.RestartWindow, healthy)
		a.expect(monitor.DownConfirm, map[string]string{"down:api/web": "critical 0 of 2 replicas running for 2m", "down:site/web": "ok 2 of 2 replicas running"})
	})
}

// A service that was deleted while the agent was stopped is down, though nothing says how many replicas it had. A deploy that
// binds a new one ends that.
func TestAServiceGoneWhenTheAgentStartsIsDown(t *testing.T) {
	siteWeb := downService{"shop-site-web", "svc-2", 2, 2}
	const check, unconfirmed, critical = "down:api/web", "unknown no replicas running, not yet confirmed", "critical no replicas running for 2m"
	start := func(t *testing.T) *twoApps {
		t.Helper()
		a := newTwoApps(t, openIngressStore(t), siteWeb)
		a.expect(0, map[string]string{check: unconfirmed})
		a.expect(monitor.DownConfirm, map[string]string{check: critical, "down:site/web": "ok 2 of 2 replicas running"})
		return a
	}
	t.Run("until a deploy binds a new service", func(t *testing.T) {
		a := start(t)
		a.docker.setServices(downService{"shop-api-web", "svc-3", 2, 2}, siteWeb)
		recordBoundRelease(t, a.store, "again", twoAppRelease, []state.Binding{
			{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-3"}, {App: "site", Role: "web", Name: "shop-site-web", ServiceID: "svc-2"}})
		a.expect(time.Minute, map[string]string{check: "ok 2 of 2 replicas running"})
	})
	t.Run("not while an operation on the app runs", func(t *testing.T) {
		a := start(t)
		if _, _, err := a.store.Admit(t.Context(), state.Admission{RequestID: "rm", ActorID: "ops", Kind: "remove", App: "api", PublicRequest: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		a.expect(time.Minute, map[string]string{check: "unknown operation on api running or just ended"})
		a.expect(monitor.DownConfirm, map[string]string{check: "unknown operation on api running or just ended"})
	})
	t.Run("every unit of a per_server role", func(t *testing.T) {
		a := newTwoApps(t, openIngressStore(t), siteWeb)
		recordBoundRelease(t, a.store, "units", twoAppRelease, []state.Binding{
			{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-1", Unit: 1}, {App: "api", Role: "web", Name: "shop-api-web-2", ServiceID: "svc-4", Unit: 2},
			{App: "site", Role: "web", Name: "shop-site-web", ServiceID: "svc-2"}})
		a.expect(0, map[string]string{check: unconfirmed})
		a.expect(monitor.DownConfirm, map[string]string{check: critical})
	})
}

// Any other answer than 404 leaves the failed tasks unknown, so the read as a whole fails, as when Docker is unavailable.
func TestAFailedTaskReadFailsTheInventoryRead(t *testing.T) {
	// Without a service the list of the apps reads no tasks, so the error is the one of the bound services' own read.
	a := newTwoApps(t, openIngressStore(t))
	a.docker.setTasksFail(true)
	putDownIncident(t, a.store, "down:site/web")
	a.expect(0, map[string]string{"down:site/web": "unknown Docker inventory unavailable"})
}

// While a move starts its apps one after another, on the new server or again on the old one, an app whose turn has not come
// has a binding and no service. It is not judged. An app that is done is, at once.
func TestAppsWaitingInAMoveAreNotJudged(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  state.Handoff
		kept bool // the agent ran before the move, and saw the app run
	}{
		{"arrived on the new server", state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget}, false},
		{"restoring, and the agent started since", state.Handoff{Phase: state.HandoffRestoring, Side: state.HandoffSource}, false},
		{"restoring, and the agent kept running", state.Handoff{Phase: state.HandoffRestoring, Side: state.HandoffSource}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			siteWeb := downService{"shop-site-web", "svc-2", 2, 1}
			a := newTwoApps(t, openIngressStore(t), siteWeb)
			waiting := "" // An agent that never saw the app has no check for it before its turn.
			if tc.kept {
				waiting = "unknown " + waitingForStart
				a.docker.setServices(downService{"shop-api-web", "svc-1", 2, 2}, downService{"shop-site-web", "svc-2", 2, 2})
				a.expect(0, map[string]string{"down:api/web": "ok 2 of 2 replicas running"})
				a.docker.setServices(siteWeb)
			}
			setHandoffRow(t, a.store, tc.row)
			mark := func(app string, done bool) {
				t.Helper()
				if err := a.store.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: app, Done: done, Since: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			mark("site", true)
			mark("api", false)
			// The restart checks go on as for any role without replicas.
			a.expect(time.Minute, map[string]string{"restarts:api/web": "unknown watching restarts since agent start"})
			a.expect(0, map[string]string{"down:api/web": waiting, "down:site/web": "unknown 1 of 2 replicas running, not yet confirmed"})
			a.expect(monitor.DownConfirm, map[string]string{"down:api/web": waiting, "down:site/web": "critical 1 of 2 replicas running for 2m"})

			// Its turn came, and one replica did not start.
			a.docker.setServices(downService{"shop-api-web", "svc-1", 2, 1}, siteWeb)
			mark("api", true)
			a.expect(time.Second, map[string]string{"down:api/web": "unknown 1 of 2 replicas running, not yet confirmed"})
			a.expect(monitor.DownConfirm, map[string]string{"down:api/web": "critical 1 of 2 replicas running for 2m"})
		})
	}
}

// The state a new server gets has the open incidents of the old one. That of a role whose app waits stays, unknown, until the app
// is done, and the running service then ends it.
func TestAnImageIncidentWaitsForTheStartOfItsApp(t *testing.T) {
	siteWeb := downService{"shop-site-web", "svc-2", 2, 2}
	a := newTwoApps(t, openIngressStore(t), siteWeb)
	putDownIncident(t, a.store, "down:api/web")
	setHandoffRow(t, a.store, state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget})
	mark := func(done bool) {
		t.Helper()
		if err := a.store.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: "api", Done: done, Since: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	mark(false)
	a.expect(0, map[string]string{"down:api/web": "unknown " + waitingForStart, "down:site/web": "ok 2 of 2 replicas running"})
	a.expect(monitor.DownConfirm, map[string]string{"down:api/web": "unknown " + waitingForStart})
	a.docker.setServices(downService{"shop-api-web", "svc-1", 2, 2}, siteWeb)
	mark(true)
	a.expect(time.Second, map[string]string{"down:api/web": "ok 2 of 2 replicas running"})
}

// The open incident of a Compose service without containers outlasts the wait of its app in a move. When the app is done without a
// start, the service is down again without a second alert, and recovers once.
func TestAComposeIncidentOutlastsTheWaitInAMove(t *testing.T) {
	const check = "down:demo-lab-db/db"
	for _, tc := range []struct {
		name    string
		row     state.Handoff
		restart bool
		short   string // what the check says of the service; an agent that restarted does not know the count
	}{
		{"arrived on the new server", state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget}, true, "no replicas running"},
		{"restoring, and the agent restarted", state.Handoff{Phase: state.HandoffRestoring, Side: state.HandoffSource}, true, "no replicas running"},
		{"restoring, and the agent kept running", state.Handoff{Phase: state.HandoffRestoring, Side: state.HandoffSource}, false, "0 of 1 replicas running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openIngressStore(t)
			synctest.Test(t, func(t *testing.T) {
				recordRelease(t, s, "gone", `{"project":"demo","network":"demo","apps":{"db":{"kind":"compose","file":"compose.yml"}}}`)
				db := gapContainer{"demo-lab-db", "db", "running", 0}
				// A move is for an environment on one server, so the app runs on the agent's.
				g := newGapServers(t, map[string]gapContainer{"k1": db}, nil)
				// The monitor may wake at the instant the wait ends: its work is let finish first.
				advance := func(d time.Duration) {
					<-time.After(d)
					synctest.Wait()
				}
				r := newGapRun(t, s, g)
				defer func() { r.stop() }()
				advance(5 * time.Minute)
				g.setA("k1", nil)
				advance(5 * time.Minute)
				r.expectAlerts("before the move", "critical "+check)

				if tc.restart {
					r.stop()
				}
				mark := func(done bool) {
					t.Helper()
					if err := s.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: "db", Compose: true, Done: done, Since: time.Now()}); err != nil {
						t.Fatal(err)
					}
				}
				setHandoffRow(t, s, tc.row)
				mark(false)
				if tc.restart {
					r.start()
				}
				advance(5 * time.Minute)
				expectChecks(t, r.rows(), map[string]string{check: "unknown " + waitingForStart})
				r.expectIncidents("while the app waits", check)

				mark(true)
				advance(time.Minute)
				expectChecks(t, r.rows(), map[string]string{check: "unknown " + tc.short + ", not yet confirmed"})
				// The two minutes count from the first read after that, which is at most a minute later.
				advance(2 * time.Minute)
				expectChecks(t, r.rows(), map[string]string{check: "critical " + tc.short + " for 2m"})
				r.expectAlerts("once the app is done", "critical "+check)

				g.setA("k1", &db)
				advance(5 * time.Minute)
				expectChecks(t, r.rows(), map[string]string{check: gapRunning})
				r.expectAlerts("once it runs again", "critical "+check, "ok "+check)
			})
		})
	}
}

// An app that waits on a server that cannot be read says that of the server.
func TestAnUnreadServerIsNamedBeforeTheWait(t *testing.T) {
	s := openIngressStore(t)
	synctest.Test(t, func(t *testing.T) {
		g := newGapServers(t, nil, map[string]gapContainer{"k1": {"demo-lab-db", "db", "running", 0}})
		w := NewMonitoring(monitoringConfig(""), g.engine, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
		m, err := manifest.DecodeRelease([]byte(gapManifest), false)
		if err != nil {
			t.Fatal(err)
		}
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:demo-lab-db/db": gapRunning})
		setHandoffRow(t, s, state.Handoff{Phase: state.HandoffRestoring, Side: state.HandoffSource})
		if err := s.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: "db", Compose: true, Since: time.Now()}); err != nil {
			t.Fatal(err)
		}
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:demo-lab-db/db": "unknown " + waitingForStart, "restarts:demo-lab-db/db": gapWatching})
		g.setFault("list")
		w.readNow.Store(true)
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:demo-lab-db/db": gapUnread, "restarts:demo-lab-db/db": gapUnread})
	})
}

// A Compose app that waits is named by its project, no app waits in a move whose apps are all done, and a move that cannot be read
// is an error, as operations that cannot be read are.
func TestWaitingAppsFollowTheMove(t *testing.T) {
	s, hide := openHideableStore(t)
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}, "db": {Kind: "compose"}}}
	api1, db := api.AppRef{Kind: "image", Name: "api"}, api.AppRef{Kind: "compose", Name: "shop-lab-db"}
	mark := func(app string, done bool) {
		t.Helper()
		if err := s.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: app, Compose: app == "db", Done: done, Since: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, want ...api.AppRef) {
		t.Helper()
		waiting, err := w.waitingApps(t.Context(), m)
		if err != nil {
			t.Fatal(err)
		}
		if len(waiting) != len(want) || slices.ContainsFunc(want, func(ref api.AppRef) bool { return waiting[ref] == "" }) {
			t.Fatalf("%s: waiting %v, want %v", when, waiting, want)
		}
	}
	expect("no move")
	setHandoffRow(t, s, state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget})
	mark("api", false)
	mark("db", false)
	expect("both wait", api1, db)
	mark("api", true)
	expect("db waits", db)
	mark("db", true)
	expect("every app is done")
	setHandoffRow(t, s, state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Completion: []byte("sealed"),
		CompletionAttempt: "00112233445566ff", CompletionFrom: "10.0.0.1:7443", CompletionTo: "10.0.0.2:7443"})
	expect("the move is complete")

	for _, table := range []string{"handoff", "handoff_apps"} {
		show := hide(table)
		if _, err := w.waitingApps(t.Context(), m); err == nil {
			t.Fatalf("%s cannot be read, and waitingApps gave no error", table)
		}
		show()
	}
}

// gapContainer is one Compose container of a gapServers server.
type gapContainer struct {
	project, service, state string
	restarts                int
}

// gapServers is a cluster of the agent's server a and the registered server b, with the Compose containers the test sets.
type gapServers struct {
	engine *engine.Engine
	mu     sync.Mutex
	a, b   map[string]gapContainer // by container ID
	fault  string                  // what b fails: "", "hello" (it never answers), "list" or "inspect"
	reads  int                     // inventories of a, one per read of the apps
}

// gapCluster is stallCluster without an event feed.
type gapCluster struct{ stallCluster }

func (gapCluster) EventsLive() bool { return false }

// gapLocal is the agent's server a.
type gapLocal struct {
	stallLocal
	g *gapServers
}

func (l gapLocal) ReplicaInventory(context.Context) (engine.HostReplicas, error) {
	l.g.mu.Lock()
	defer l.g.mu.Unlock()
	l.g.reads++
	inv := engine.HostReplicas{TaskContainers: map[string]string{}}
	for id, c := range l.g.a {
		inv.Compose = append(inv.Compose, api.App{Ref: api.AppRef{Kind: "compose", Name: c.project},
			Roles: []api.Role{{Name: c.service, Replicas: []api.Replica{{ContainerID: id, State: c.state, Health: "unknown"}}}}})
	}
	return inv, nil
}

func (l gapLocal) FillReplicaDetails(_ context.Context, replicas []*api.Replica) error {
	l.g.mu.Lock()
	defer l.g.mu.Unlock()
	for _, r := range replicas {
		restarts := l.g.a[r.ContainerID].restarts
		r.Health, r.RestartCount = "none", &restarts
	}
	return nil
}

// newGapServers starts the servers. Call it in a synctest bubble.
func newGapServers(t *testing.T, a, b map[string]gapContainer) *gapServers {
	t.Helper()
	g := &gapServers{a: a, b: b}
	l := newPipeListener()
	srv := &http.Server{Handler: http.HandlerFunc(g.serveB)}
	srv.SetKeepAlivesEnabled(false)
	served := make(chan struct{})
	go func() {
		defer close(served)
		srv.Serve(l) //nolint:errcheck // Close ends Serve; the test reads the checks.
	}()
	t.Cleanup(func() {
		srv.Close() //nolint:errcheck // Closing the listener and its connections is all the test needs.
		<-served
	})
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": gapLocal{g: g}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "n2", Token: []byte("node-token")}, l.dial)
	g.engine = engine.Assemble(gapCluster{}, hs)
	return g
}

// serveB is the kedgr node of b.
func (g *gapServers) serveB(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case r.URL.Path == nodeproto.HelloPath:
		if g.fault == "hello" {
			g.mu.Unlock()
			<-r.Context().Done()
			g.mu.Lock()
			return
		}
		fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
	case r.URL.Path == "/v1.44/containers/json" && g.fault != "list":
		list := []map[string]any{}
		for id, c := range g.b {
			list = append(list, map[string]any{"Id": id, "Image": "img", "State": c.state,
				"Labels": map[string]string{"com.docker.compose.project": c.project, "com.docker.compose.service": c.service}})
		}
		json.NewEncoder(w).Encode(list) //nolint:errcheck // The agent's decode determines the result.
	case strings.HasPrefix(r.URL.Path, "/v1.44/containers/") && g.fault != "list" && g.fault != "inspect":
		id := strings.Split(r.URL.Path, "/")[3]
		fmt.Fprintf(w, `{"Id":%q,"RestartCount":%d,"State":{}}`, id, g.b[id].restarts)
	default:
		http.Error(w, "{}", http.StatusInternalServerError)
	}
}

func (g *gapServers) setFault(fault string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fault = fault
}

// setB replaces the container id of b, or removes it when c is nil.
func (g *gapServers) setB(id string, c *gapContainer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.b, id)
	if c != nil {
		g.b[id] = *c
	}
}

// setA is setB for the agent's server.
func (g *gapServers) setA(id string, c *gapContainer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.a, id)
	if c != nil {
		g.a[id] = *c
	}
}

func (g *gapServers) readCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reads
}

// mustAppChecks returns the app checks of w for m, which the store or an earlier read must be able to tell.
func mustAppChecks(t *testing.T, w *Monitoring, m *manifest.Manifest) []monitor.Check {
	t.Helper()
	checks, err := w.appChecks(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	return checks
}

// runAppChecks rebuilds the app checks of w for m, as the monitor does, and runs each: "state detail" by name.
func runAppChecks(t *testing.T, w *Monitoring, m *manifest.Manifest) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, c := range mustAppChecks(t, w, m) {
		if _, twice := out[c.Name()]; twice {
			t.Errorf("check %s is there twice", c.Name())
		}
		r := c.Run(t.Context())
		out[c.Name()] = r.State + " " + r.Detail
	}
	return out
}

// expectChecks compares the results of the app checks that want names, and requires those it gives as "" to be missing.
func expectChecks(t *testing.T, got, want map[string]string) {
	t.Helper()
	for name, result := range want {
		if got[name] != result {
			t.Errorf("%s: %q, want %q", name, got[name], result)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

const (
	gapUnread     = "unknown Compose server inventory unavailable"
	gapRunning    = "ok 1 of 1 replicas running"
	gapNoLoop     = "ok 1 replicas, no restart loop"
	gapWatching   = "unknown watching restarts since agent start"
	gapRewatching = "unknown watching restarts since the server was read again"
	gapLooping    = "warning a replica restarted 3 times in 10 minutes"
	gapShort      = "unknown 0 of 1 replicas running, not yet confirmed"
	gapShortFor2m = "critical 0 of 1 replicas running for 2m"
)

// A registered server that cannot be read, at its hello, its inventory or its inspects, leaves the down and restart checks of
// its Compose app unknown for as long as it lasts. Its containers may still run. The apps of the other server are judged, and
// each rebuild reads the inventory once.
func TestComposeChecksSurviveUnreadableServer(t *testing.T) {
	a, b := "a", "b"
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{
		"db":  {Kind: "compose", Placement: &manifest.Placement{Server: &b}},
		"web": {Kind: "compose", Placement: &manifest.Placement{Server: &a}},
	}}
	for _, fault := range []string{"hello", "list", "inspect"} {
		t.Run(fault, func(t *testing.T) {
			s := openIngressStore(t)
			synctest.Test(t, func(t *testing.T) {
				g := newGapServers(t, map[string]gapContainer{"w1": {"shop-lab-web", "web", "running", 0}}, map[string]gapContainer{"k1": {"shop-lab-db", "db", "running", 0}})
				w := NewMonitoring(monitoringConfig(""), g.engine, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
				healthy := map[string]string{"down:shop-lab-db/db": gapRunning, "restarts:shop-lab-db/db": gapNoLoop,
					"down:shop-lab-web/web": gapRunning, "restarts:shop-lab-web/web": gapNoLoop}
				for range 10 {
					runAppChecks(t, w, m)
					<-time.After(time.Minute)
				}
				expectChecks(t, runAppChecks(t, w, m), healthy)

				g.setFault(fault)
				for range 5 {
					<-time.After(time.Minute)
					before := g.readCount()
					expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/db": gapUnread, "restarts:shop-lab-db/db": gapUnread,
						"down:shop-lab-web/web": gapRunning, "restarts:shop-lab-web/web": gapNoLoop})
					if n := g.readCount() - before; n != 1 {
						t.Fatalf("one rebuild read the inventory %d times", n)
					}
				}

				g.setFault("")
				<-time.After(time.Minute)
				expectChecks(t, runAppChecks(t, w, m), healthy)
			})
		})
	}
}

// Only the server a Compose app's placement names, or the agent's server without one, decides whether its checks can be judged.
func TestComposeChecksFollowTheirServer(t *testing.T) {
	a, b := "a", "b"
	on := func(server string) *manifest.Placement { return &manifest.Placement{Server: &server} }
	apps := func() map[string]manifest.App {
		return map[string]manifest.App{
			"web":    {Kind: "compose", Placement: on(a)},
			"cache":  {Kind: "compose"},
			"db":     {Kind: "compose", Placement: on(b)},
			"legacy": {Kind: "compose", Placement: on(b), ProjectName: "old"},
		}
	}
	s := openIngressStore(t)
	synctest.Test(t, func(t *testing.T) {
		g := newGapServers(t,
			map[string]gapContainer{"w1": {"shop-lab-web", "web", "running", 0}, "c1": {"shop-lab-cache", "cache", "running", 0}},
			map[string]gapContainer{"k1": {"shop-lab-db", "db", "running", 0}, "k2": {"old", "app", "running", 0}})
		w := NewMonitoring(monitoringConfig(""), g.engine, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
		m := &manifest.Manifest{Project: "shop", Apps: apps()}
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-web/web": gapRunning, "down:shop-lab-cache/cache": gapRunning,
			"down:shop-lab-db/db": gapRunning, "down:old/app": gapRunning})

		g.setFault("list")
		<-time.After(time.Minute)
		gap := map[string]string{"down:shop-lab-web/web": gapRunning, "down:shop-lab-cache/cache": gapRunning,
			"restarts:shop-lab-web/web": gapWatching, "restarts:shop-lab-cache/cache": gapWatching,
			"down:shop-lab-db/db": gapUnread, "restarts:shop-lab-db/db": gapUnread, "down:old/app": gapUnread, "restarts:old/app": gapUnread}
		expectChecks(t, runAppChecks(t, w, m), gap)

		// A rebuild before the next read is due judges the same read again.
		<-time.After(30 * time.Second)
		before := g.readCount()
		expectChecks(t, runAppChecks(t, w, m), gap)
		if n := g.readCount(); n != before {
			t.Fatalf("a rebuild read the inventory again after 30 s")
		}

		// After an agent restart only the stored names tell the checks of an unread project, and its name must match whole.
		for _, name := range []string{"down:shop-lab-db/stored", "restarts:shop-lab-db/stored", "down:shop-lab-db2/x", "restarts:old/app", "down:old/app"} {
			if err := s.PutCheck(t.Context(), state.CheckState{Name: name, State: monitor.Critical, Since: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/stored": gapUnread, "restarts:shop-lab-db/stored": gapUnread,
			"down:shop-lab-db2/x": "", "down:old/app": gapUnread})

		// An app the manifest no longer has is not checked, though its server cannot be read.
		delete(m.Apps, "legacy")
		<-time.After(time.Minute)
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:old/app": "", "restarts:old/app": "", "down:shop-lab-db/db": gapUnread})

		// b answers, and holds nothing: the app is stopped, and critical after two minutes of complete reads.
		g.setFault("")
		g.setB("k1", nil)
		<-time.After(time.Minute)
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/db": gapShort, "restarts:shop-lab-db/db": ""})
		<-time.After(time.Minute)
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/db": gapShort})
		<-time.After(time.Minute)
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/db": gapShortFor2m, "down:shop-lab-web/web": gapRunning})
	})
}

// gapManifest places the Compose app db on the registered server b.
const gapManifest = `{"project":"demo","network":"demo","servers":{"a":{"ssh":"ops@a.example.com","agent":true},"b":{"ssh":"ops@b.example.com"}},
	"apps":{"db":{"kind":"compose","file":"db.yml","placement":{"server":"b"}}}}`

// gapRun is the monitoring of demo/lab on the servers of a gapServers. Its store and the alerts it sent stay over a restart of the
// agent. Use it in a synctest bubble.
type gapRun struct {
	t        *testing.T
	store    *state.Store
	engine   *engine.Engine
	ctrl     *deploy.Controller
	handler  http.Handler
	recorder hostedAlertRecorder
	prepare  func(*Monitoring) // if set, start calls it before the monitor runs
	stop     func()            // ends the running monitor, and is replaced by start
}

// newGapRun starts the monitoring. The caller stops it.
func newGapRun(t *testing.T, s *state.Store, g *gapServers) *gapRun {
	ctrl := &deploy.Controller{Store: s, Environment: "lab"}
	r := &gapRun{t: t, store: s, engine: g.engine, ctrl: ctrl, handler: NewDeploymentHandler(monitoringConfig(""), nil, nil, ctrl)}
	r.start()
	return r
}

func (r *gapRun) start() {
	w := NewMonitoring(monitoringConfig(""), r.engine, r.ctrl, func(string) {})
	w.helper = newHelperManager(w.cfg.ID(), nil, nil) // The fake servers have no probe helper.
	w.mon.Notifier = func(context.Context) (monitor.Notifier, time.Duration, error) { return &r.recorder, 0, nil }
	if r.prepare != nil {
		r.prepare(w)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.mon.Run(ctx)
	}()
	r.stop = func() { cancel(); <-done }
}

// expectAlerts compares every alert sent so far, in any order: "state name".
func (r *gapRun) expectAlerts(when string, want ...string) {
	r.t.Helper()
	r.recorder.mu.Lock()
	defer r.recorder.mu.Unlock()
	var got []string
	for _, a := range r.recorder.alerts {
		got = append(got, a.State+" "+a.Name)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		r.t.Fatalf("alerts %s: %q, want %q", when, got, want)
	}
}

// rows is what the checks route answers: "state detail" by name.
func (r *gapRun) rows() map[string]string {
	r.t.Helper()
	res := serveRequest(r.t, r.handler, http.MethodGet, "/v1/projects/demo/environments/lab/checks", monitoringToken("a"))
	var list []struct{ Name, State, Detail string }
	if err := json.Unmarshal(res.Body.Bytes(), &list); res.Code != http.StatusOK || err != nil {
		r.t.Fatalf("checks: %d %s (%v)", res.Code, res.Body, err)
	}
	out := map[string]string{}
	for _, c := range list {
		out[c.Name] = c.State + " " + c.Detail
	}
	return out
}

// The alerts of a Compose app hold still while its server cannot be read: no failure and no recovery is sent, what the monitor
// stored stays, also over a restart of the agent, and an incident that was open recovers once when the server answers.
func TestComposeInventoryGapKeepsIncidents(t *testing.T) {
	for _, tc := range []struct {
		name              string
		fault             string
		incident, restart bool // an incident is open before the gap; the agent restarts during it
		loops             bool // the gap outlasts the restart window, and the restart loop goes on in it and after it
	}{
		{"healthy before the gap", "hello", false, false, false},
		{"open incidents", "list", true, false, false},
		{"healthy, and the agent restarts", "inspect", false, true, false},
		{"open incidents, and the agent restarts", "hello", true, true, false},
		{"a loop outlasts the gap", "list", true, false, true},
		{"a loop outlasts the gap, and the agent restarts", "hello", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openIngressStore(t)
			synctest.Test(t, func(t *testing.T) {
				recordRelease(t, s, "gap", gapManifest)
				db, side := gapContainer{"demo-lab-db", "db", "running", 0}, gapContainer{"demo-lab-db", "side", "running", 0}
				g := newGapServers(t, nil, map[string]gapContainer{"k1": db, "k2": side})
				// The monitor may wake at the instant the wait ends: its work is let finish first.
				advance := func(d time.Duration) {
					<-time.After(d)
					synctest.Wait()
				}
				r := newGapRun(t, s, g)
				defer func() { r.stop() }()
				// The deploy above keeps the app quiet for two minutes, and the restart checks warm up for ten.
				advance(12 * time.Minute)
				expectChecks(t, r.rows(), map[string]string{"down:demo-lab-db/db": gapRunning, "restarts:demo-lab-db/side": gapNoLoop})
				var open []string
				if tc.incident {
					stopped, looping := db, side
					stopped.state, looping.restarts = "exited", 3
					g.setB("k1", &stopped)
					g.setB("k2", &looping)
					advance(5 * time.Minute)
					open = []string{"critical down:demo-lab-db/db", "warning restarts:demo-lab-db/side"}
				}
				r.expectAlerts("before the gap", open...)

				g.setFault(tc.fault)
				unread := map[string]string{"down:demo-lab-db/db": gapUnread, "restarts:demo-lab-db/db": gapUnread,
					"down:demo-lab-db/side": gapUnread, "restarts:demo-lab-db/side": gapUnread}
				advance(5 * time.Minute)
				expectChecks(t, r.rows(), unread)
				if tc.restart {
					r.stop()
					r.start()
					advance(5 * time.Minute)
					expectChecks(t, r.rows(), unread)
				}
				if tc.loops {
					advance(15 * time.Minute)
					expectChecks(t, r.rows(), unread)
				}
				r.expectAlerts("during the gap", open...)

				// The server answers again, and db runs.
				g.setFault("")
				g.setB("k1", &db)
				if tc.loops {
					looping := side
					looping.restarts = 40
					g.setB("k2", &looping)
					advance(3 * time.Minute)
					expectChecks(t, r.rows(), map[string]string{"restarts:demo-lab-db/side": gapRewatching})
					looping.restarts = 43
					g.setB("k2", &looping)
					advance(3 * time.Minute)
					expectChecks(t, r.rows(), map[string]string{"restarts:demo-lab-db/side": gapLooping})
					r.expectAlerts("while the loop goes on", append([]string{"ok down:demo-lab-db/db"}, open...)...)
				}
				// side keeps its count from now on, so the loop has ended too.
				advance(15 * time.Minute)
				expectChecks(t, r.rows(), map[string]string{"down:demo-lab-db/db": gapRunning, "restarts:demo-lab-db/db": gapNoLoop,
					"down:demo-lab-db/side": gapRunning, "restarts:demo-lab-db/side": gapNoLoop})
				if tc.incident {
					open = append(open, "ok down:demo-lab-db/db", "ok restarts:demo-lab-db/side")
				}
				r.expectAlerts("after the gap", open...)
			})
		})
	}
}

const (
	goneUnconfirmed = "unknown no replicas running, not yet confirmed"
	goneFor2m       = "critical no replicas running for 2m"
)

// The open incident of a Compose service whose containers were removed survives a restart of the agent, also a second one while
// the check is unknown: the alert is not sent again, and the service recovers once when it runs again. The deploy of
// recordRelease is older than the alert, and no operation that happens later changes the containers of db.
func TestVanishedComposeServiceKeepsItsIncidentOverARestart(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sibling  bool // the other service of the project still runs
		restarts int
		stopped  func(t *testing.T, s *state.Store) // happens while the agent is stopped
	}{
		{"no container of the project is left", false, 1, nil},
		{"the other service still runs", true, 1, nil},
		{"a second restart before it is confirmed", false, 2, nil},
		{"a deploy of another app finishes while the agent is stopped", false, 1, func(t *testing.T, s *state.Store) { admitAndFinish(t, s, "deploy-api", "deploy", "api", "succeeded") }},
		{"a restore of the app finishes while the agent is stopped", false, 1, func(t *testing.T, s *state.Store) { admitAndFinish(t, s, "restore-db", "restore", "db", "succeeded") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openIngressStore(t)
			synctest.Test(t, func(t *testing.T) {
				recordRelease(t, s, "gone", gapManifest)
				db := gapContainer{"demo-lab-db", "db", "running", 0}
				g := newGapServers(t, nil, map[string]gapContainer{"k1": db})
				if tc.sibling {
					g.setB("k2", &gapContainer{"demo-lab-db", "side", "running", 0})
				}
				// The monitor may wake at the instant the wait ends: its work is let finish first.
				advance := func(d time.Duration) {
					<-time.After(d)
					synctest.Wait()
				}
				r := newGapRun(t, s, g)
				defer func() { r.stop() }()
				advance(5 * time.Minute)
				g.setB("k1", nil)
				advance(5 * time.Minute)
				r.expectAlerts("before the restart", "critical down:demo-lab-db/db")

				for range tc.restarts {
					r.stop()
					if tc.stopped != nil {
						tc.stopped(t, s)
					}
					r.start()
					advance(time.Minute)
					expectChecks(t, r.rows(), map[string]string{"down:demo-lab-db/db": goneUnconfirmed})
				}
				advance(90 * time.Second)
				expectChecks(t, r.rows(), map[string]string{"down:demo-lab-db/db": goneFor2m})
				if tc.sibling {
					expectChecks(t, r.rows(), map[string]string{"down:demo-lab-db/side": gapRunning})
				}
				r.expectAlerts("after the restart", "critical down:demo-lab-db/db")

				g.setB("k1", &db)
				advance(5 * time.Minute)
				expectChecks(t, r.rows(), map[string]string{"down:demo-lab-db/db": gapRunning})
				r.expectAlerts("once it runs again", "critical down:demo-lab-db/db", "ok down:demo-lab-db/db")
			})
		})
	}
}

// Only an open incident of a project the manifest still has comes back after a restart of the agent, and a deploy that removes
// the service ends it as it does for a service the agent saw running, whether it happens before or after the start.
func TestVanishedComposeServiceIsForgottenOverARestart(t *testing.T) {
	const check = "down:demo-lab-db/db"
	for _, tc := range []struct {
		name     string
		incident bool
		stopped  func(t *testing.T, s *state.Store) // happens while the agent is stopped
		started  func(t *testing.T, s *state.Store) // happens after it has started
	}{
		{"no open incident", false, nil, nil},
		{"the project is gone from the manifest", true, func(t *testing.T, s *state.Store) { forgetApp(t, s, "db") }, nil},
		{"a deploy removes the service while the agent is stopped", true, func(t *testing.T, s *state.Store) { admitAndFinish(t, s, "drop-db", "deploy", "db", "succeeded") }, nil},
		{"a deploy removes the service after the start", true, nil, func(t *testing.T, s *state.Store) { admitAndFinish(t, s, "drop-db", "deploy", "db", "succeeded") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openIngressStore(t)
			synctest.Test(t, func(t *testing.T) {
				recordRelease(t, s, "gone", gapManifest)
				g := newGapServers(t, nil, map[string]gapContainer{"k1": {"demo-lab-db", "db", "running", 0}, "k2": {"demo-lab-db", "side", "running", 0}})
				// The monitor may wake at the instant the wait ends: its work is let finish first.
				advance := func(d time.Duration) {
					<-time.After(d)
					synctest.Wait()
				}
				r := newGapRun(t, s, g)
				defer func() { r.stop() }()
				advance(5 * time.Minute)
				var alerts []string
				if tc.incident {
					g.setB("k1", nil)
					advance(5 * time.Minute)
					alerts = []string{"critical " + check}
				}
				r.expectAlerts("before the restart", alerts...)

				r.stop()
				g.setB("k1", nil)
				if tc.stopped != nil {
					tc.stopped(t, s)
					// The operation keeps the app quiet for two minutes, which would drop the role as well.
					advance(5 * time.Minute)
				}
				r.start()
				advance(time.Minute)
				if tc.started != nil {
					expectChecks(t, r.rows(), map[string]string{check: goneUnconfirmed})
					tc.started(t, s)
				}
				for range 10 {
					advance(time.Minute)
					expectChecks(t, r.rows(), map[string]string{check: ""})
				}
				r.expectAlerts("after the restart", alerts...)
			})
		})
	}
}

// The stored incidents are taken into the down watch once. A role that a deploy removed on purpose stays forgotten, also when its
// stored check could not be deleted yet.
func TestStoredIncidentIsResumedOnce(t *testing.T) {
	s := openIngressStore(t)
	synctest.Test(t, func(t *testing.T) {
		g := newGapServers(t, nil, nil)
		w := NewMonitoring(monitoringConfig(""), g.engine, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
		m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"db": {Kind: "compose"}}}
		putDownIncident(t, s, "down:shop-lab-db/db")
		expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/db": goneUnconfirmed})
		admitAndFinish(t, s, "drop-db", "deploy", "db", "succeeded")
		for range 5 {
			<-time.After(time.Minute)
			expectChecks(t, runAppChecks(t, w, m), map[string]string{"down:shop-lab-db/db": ""})
		}
	})
}

// The roles of an image app come from its bindings at every read, so one that is not there was removed on purpose.
func TestStoredIncidentOfARemovedImageRoleIsNotResumed(t *testing.T) {
	e, _ := downDocker(t)
	s := openIngressStore(t)
	recordBoundRelease(t, s, "rel-shop", `{"project":"shop","network":"shop","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}}`,
		[]state.Binding{{App: "api", Role: "web", Name: "shop-api-web", ServiceID: "svc-1"}})
	w := NewMonitoring(monitoringConfig(""), e, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	// The deploy that removed the role ended long ago, so the app is not quiet.
	w.now = func() time.Time { return time.Now().Add(time.Hour) }
	putDownIncident(t, s, "down:api/worker")
	m := &manifest.Manifest{Project: "shop", Apps: map[string]manifest.App{"api": {Kind: "image"}}}
	names := map[string]bool{}
	for _, c := range mustAppChecks(t, w, m) {
		names[c.Name()] = true
	}
	if !names["down:api/web"] || names["down:api/worker"] {
		t.Fatalf("checks %v, want the bound role and not the removed one", names)
	}
}

// A Compose project may have the name of an image app, and their checks then share names. A stored incident of the image app's role
// is not taken for a Compose service, which would hide the check of the role. No manifest lists the ingress connector's app.
func TestStoredIncidentOfAnImageRoleIsNotAComposeService(t *testing.T) {
	for app, apps := range map[string]map[string]manifest.App{
		"api":                     {"api": {Kind: "image"}, "legacy": {Kind: "compose", ProjectName: "api"}},
		manifest.ConnectorAppName: {"legacy": {Kind: "compose", ProjectName: manifest.ConnectorAppName}},
	} {
		t.Run(app, func(t *testing.T) {
			e, _ := downDocker(t)
			s := openIngressStore(t)
			recordBoundRelease(t, s, "rel-shop", `{"project":"shop","network":"shop","apps":{"`+app+`":{"kind":"image","image":"ghcr.io/acme/api","roles":{"worker":{}}}}}`,
				[]state.Binding{{App: app, Role: "worker", Name: "shop-api-web", ServiceID: "svc-1"}})
			w := NewMonitoring(monitoringConfig(""), e, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
			// The deploy above ended long ago, so the app is not quiet.
			later := func() time.Time { return time.Now().Add(time.Hour) }
			w.now, w.down.Now = later, later
			check := "down:" + app + "/worker"
			putDownIncident(t, s, check)
			// runAppChecks refuses a name that is there twice.
			expectChecks(t, runAppChecks(t, w, &manifest.Manifest{Project: "shop", Apps: apps}), map[string]string{check: "unknown 1 of 2 replicas running, not yet confirmed"})
		})
	}
}

// openHideableStore is openIngressStore with a function that makes one table of the store unreadable, and returns the one that
// makes it readable again.
func openHideableStore(t *testing.T) (*state.Store, func(table string) (show func())) {
	t.Helper()
	var dir string
	s := openIngressStoreWithOpener(t, func(stateDir, keyFile, environment string) (*state.Store, error) {
		dir = stateDir
		return state.OpenForTest(stateDir, keyFile, environment)
	})
	rename := func(from, to string) {
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Error(err)
			return
		}
		defer db.Close()
		if _, err = db.Exec("ALTER TABLE " + from + " RENAME TO " + to); err != nil {
			t.Error(err)
		}
	}
	return s, func(table string) func() {
		rename(table, table+"_hidden")
		return func() { rename(table+"_hidden", table) }
	}
}

// expectIncidents requires that exactly the checks of want are stored with an open incident.
func (r *gapRun) expectIncidents(when string, want ...string) {
	r.t.Helper()
	stored, err := r.store.Checks(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	var got []string
	for _, c := range stored {
		if c.Incident.State != "" {
			got = append(got, c.Name)
		}
	}
	if !slices.Equal(got, want) {
		r.t.Fatalf("open incidents %s: %q, want %q", when, got, want)
	}
}

// A rebuild after a restart of the agent that cannot read the stored checks does not know which app checks exist. It keeps them
// with their open incidents, and they recover once the store answers and the services are well again.
func TestUnreadableStoredChecksKeepTheirIncidentsOverARestart(t *testing.T) {
	s, hide := openHideableStore(t)
	synctest.Test(t, func(t *testing.T) {
		recordRelease(t, s, "gap", gapManifest)
		db, side := gapContainer{"demo-lab-db", "db", "running", 0}, gapContainer{"demo-lab-db", "side", "running", 0}
		g := newGapServers(t, nil, map[string]gapContainer{"k1": db, "k2": side})
		// The monitor may wake at the instant the wait ends: its work is let finish first.
		advance := func(d time.Duration) {
			<-time.After(d)
			synctest.Wait()
		}
		r := newGapRun(t, s, g)
		defer func() { r.stop() }()
		// The deploy above keeps the app quiet for two minutes, and the restart checks warm up for ten.
		advance(12 * time.Minute)
		stopped, looping := db, side
		stopped.state, looping.restarts = "exited", 3
		g.setB("k1", &stopped)
		g.setB("k2", &looping)
		advance(5 * time.Minute)
		incidents := []string{"down:demo-lab-db/db", "restarts:demo-lab-db/side"}
		open := []string{"critical down:demo-lab-db/db", "warning restarts:demo-lab-db/side"}
		r.expectIncidents("before the restart", incidents...)
		r.expectAlerts("before the restart", open...)

		r.stop()
		var rebuilds atomic.Int32
		r.prepare = func(w *Monitoring) {
			w.mon.Checks = func(ctx context.Context) []monitor.Check {
				if rebuilds.Add(1) == 1 {
					// Only the reads of this list fail: the rebuild's own read comes after it.
					defer hide("checks")()
				}
				return w.checks(ctx)
			}
		}
		r.start()
		synctest.Wait()
		if got := rebuilds.Load(); got != 1 {
			t.Fatalf("%d rebuilds at the start, want 1", got)
		}
		r.expectIncidents("after the failed rebuild", incidents...)
		r.expectAlerts("after the failed rebuild", open...)

		// The next rebuild is soon, not after the whole interval.
		advance(10 * time.Second)
		if got := rebuilds.Load(); got != 2 {
			t.Fatalf("%d rebuilds after ten seconds, want 2", got)
		}
		g.setB("k1", &db)
		advance(15 * time.Minute)
		r.expectIncidents("once the services are well")
		r.expectAlerts("once the services are well", append(open, "ok down:demo-lab-db/db", "ok restarts:demo-lab-db/side")...)
	})
}

// A rebuild that cannot list the deployed apps does not know which drift checks exist. It keeps the stored ones with their open
// incidents.
func TestUnreadableAppsKeepTheDriftIncident(t *testing.T) {
	const check = "drift:db"
	s, hide := openHideableStore(t)
	synctest.Test(t, func(t *testing.T) {
		recordRelease(t, s, "gap", gapManifest)
		r := newGapRun(t, s, newGapServers(t, nil, nil))
		defer func() { r.stop() }()
		r.stop()
		since := time.Now()
		if err := s.PutCheck(t.Context(), state.CheckState{Name: check, State: monitor.Warning, Detail: "db/db: image differs", Since: since, NotifiedState: monitor.Warning, Notified: since,
			Incident: state.CheckIncident{State: monitor.Warning, Started: since, Delivered: true}}); err != nil {
			t.Fatal(err)
		}
		var rebuilds atomic.Int32
		r.prepare = func(w *Monitoring) {
			var show func()
			w.mon.Checks = func(ctx context.Context) []monitor.Check {
				rebuilds.Add(1)
				checks := w.checks(ctx)
				if show != nil {
					show()
					show = nil
				}
				return checks
			}
			// checks asks for these after it read the running manifest, and before it lists the apps for the drift checks.
			w.cfg.startupChecks = func() []api.Check {
				if rebuilds.Load() == 1 {
					show = hide("applied")
				}
				return nil
			}
		}
		r.start()
		synctest.Wait()
		r.expectIncidents("after the failed rebuild", check)
		<-time.After(10 * time.Second)
		synctest.Wait()
		if got := rebuilds.Load(); got != 2 {
			t.Fatalf("%d rebuilds after ten seconds, want 2", got)
		}
		// Docker does not answer the comparison here, and an incident stays open while its check is unknown.
		r.expectIncidents("after the next rebuild", check)
		r.expectAlerts("after the next rebuild")
	})
}

// putDownIncident stores name as the monitor does for a confirmed failure whose alert was sent.
func putDownIncident(t *testing.T, s *state.Store, name string) {
	t.Helper()
	since := time.Now()
	if err := s.PutCheck(t.Context(), state.CheckState{Name: name, State: monitor.Critical, Detail: "0 of 1 replicas running for 2m", Since: since, NotifiedState: monitor.Critical, Notified: since,
		Incident: state.CheckIncident{State: monitor.Critical, Started: since, Delivered: true}}); err != nil {
		t.Fatal(err)
	}
}
