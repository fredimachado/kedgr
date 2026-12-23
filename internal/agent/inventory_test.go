package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

func TestLogicalInventoryPreservesForeignAndGroupsBindings(t *testing.T) {
	zero := uint64(0)
	apps := []api.App{
		{Ref: api.AppRef{Kind: "swarm", Name: "legacy-web"}, Roles: []api.Role{{Name: "legacy-web", Running: 2}}},
		{Ref: api.AppRef{Kind: "swarm", Name: "worker-svc"}, Roles: []api.Role{{Name: "worker-svc", Desired: &zero}}},
		{Ref: api.AppRef{Kind: "swarm", Name: "connector-svc"}, Roles: []api.Role{{Name: "connector-svc", Running: 1}}},
		{Ref: api.AppRef{Kind: "swarm", Name: "legacy-web-extra"}},
		{Ref: api.AppRef{Kind: "compose", Name: "other"}},
	}
	bindings := []state.Binding{{App: "api", Role: "web", Name: "legacy-web", ServiceID: "a"}, {App: "api", Role: "worker", Name: "worker-svc", ServiceID: "b"}, {App: "ingress", Role: "connector", Name: "connector-svc", ServiceID: "c"}}
	out := logicalInventory(apps, bindings, map[string]string{"legacy-web": "a", "worker-svc": "b", "connector-svc": "c"}, nil)
	if len(out) != 4 {
		t.Fatalf("apps: %+v", out)
	}
	for _, app := range out {
		switch app.Ref.Name {
		case "api":
			if app.Managed == nil || !*app.Managed || app.AppKey != "api" || app.DockerName != "" || len(app.Roles) != 2 {
				t.Fatalf("api: %+v", app)
			}
			if app.Roles[0].Name != "web" || app.Roles[0].DockerName != "legacy-web" || app.Roles[0].Running != 2 || app.Roles[1].Name != "worker" || app.Roles[1].DockerName != "worker-svc" || app.Roles[1].Desired == nil || *app.Roles[1].Desired != 0 || app.Roles[1].Running != 0 {
				t.Errorf("roles: %+v", app.Roles)
			}
		case "ingress":
			if app.Managed == nil || !*app.Managed || app.AppKey != "ingress" || app.DockerName != "connector-svc" || len(app.Roles) != 1 || app.Roles[0].DockerName != "connector-svc" {
				t.Errorf("connector: %+v", app)
			}
		case "legacy-web-extra", "other":
			if app.Managed == nil || *app.Managed || app.DockerName != app.Ref.Name {
				t.Errorf("unmanaged: %+v", app)
			}
		default:
			t.Errorf("unexpected app: %+v", app)
		}
	}
}
func TestLogicalInventoryNeverBindsMismatchedServiceID(t *testing.T) {
	apps := []api.App{{Ref: api.AppRef{Kind: "swarm", Name: "svc"}, Roles: []api.Role{{Name: "svc", Running: 1, Replicas: []api.Replica{{TaskID: "foreign"}}}}}}
	bindings := []state.Binding{{App: "app", Role: "web", Name: "svc", ServiceID: "expected"}}
	out := logicalInventory(apps, bindings, map[string]string{"svc": "foreign"}, nil)
	if len(out) != 2 {
		t.Fatalf("foreign inventory lost: %+v", out)
	}
	for _, app := range out {
		switch app.Ref.Kind {
		case "image":
			if app.Managed == nil || !*app.Managed || app.AppKey != "app" || app.DockerName != "svc" || len(app.Roles) != 1 || app.Roles[0].DockerName != "svc" || app.Roles[0].Running != 0 || len(app.Roles[0].Replicas) != 0 {
				t.Errorf("bound app: %+v", app)
			}
		case "swarm":
			if app.Managed == nil || *app.Managed || app.DockerName != "svc" || app.Roles[0].Running != 1 {
				t.Errorf("foreign service: %+v", app)
			}
		default:
			t.Errorf("unexpected app: %+v", app)
		}
	}
}

func TestInventoryUsesAppliedComposeProject(t *testing.T) {
	id := scope.ID{Project: "demo", Environment: "lab"}
	sh, f := hostedFile(t, id)
	sh.Engine = inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/v1.44") {
		case "/containers/json":
			fmt.Fprint(w, `[{"Id":"ours","State":"exited","Status":"Exited (0)","Labels":{"com.docker.compose.project":"custom-db","com.docker.compose.service":"db"}},{"Id":"foreign","State":"exited","Labels":{"com.docker.compose.project":"unrelated","com.docker.compose.service":"db"}}]`)
		case "/services":
			fmt.Fprint(w, `[]`)
		case "/containers/ours/json", "/containers/foreign/json":
			fmt.Fprint(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	recordBoundRelease(t, h.runtimes[id].deployment.Store, "compose", `{"project":"demo","network":"overlay","apps":{"db":{"kind":"compose","file":"compose.yml","project_name":"custom-db"}}}`, nil)
	for _, path := range []string{"apps", "apps/compose:custom-db"} {
		w := serve(h, http.MethodGet, id.APIPath()+path, adminOf(f, 0), "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var apps []api.App
		if path == "apps" {
			err = json.Unmarshal(w.Body.Bytes(), &apps)
		} else {
			var app api.App
			err = json.Unmarshal(w.Body.Bytes(), &app)
			apps = []api.App{app}
		}
		if err != nil {
			t.Fatal(err)
		}
		if path == "apps" && len(apps) != 2 {
			t.Fatalf("apps: %+v", apps)
		}
		seen := map[string]bool{}
		for _, app := range apps {
			seen[app.Ref.Name] = true
			switch app.Ref.Name {
			case "custom-db":
				if app.Ref.Kind != "compose" || app.Managed == nil || !*app.Managed || app.AppKey != "db" || app.DockerName != "custom-db" || len(app.Roles) != 1 || app.Roles[0].Running != 0 || len(app.Roles[0].Replicas) != 1 {
					t.Errorf("%s managed: %+v", path, app)
				}
			case "unrelated":
				if app.Managed == nil || *app.Managed || app.AppKey != "" || app.DockerName != "unrelated" {
					t.Errorf("%s unrelated: %+v", path, app)
				}
			default:
				t.Errorf("%s unexpected: %+v", path, app)
			}
		}
		if !seen["custom-db"] || (path == "apps" && !seen["unrelated"]) {
			t.Errorf("%s missing projects: %+v", path, apps)
		}
	}
}

func TestComposeAppAnswersToItsKeyProjectAndRef(t *testing.T) {
	get := composeInventoryFixture(t, `[]`)
	for _, name := range []string{"db", "custom-db", "compose:custom-db"} {
		t.Run(name+"/describe", func(t *testing.T) {
			assertManagedComposeApp(t, getInventoryApp(t, get, "apps/"+name))
		})
		t.Run(name+"/logs", func(t *testing.T) {
			assertComposeInventoryLogs(t, get, "apps/"+name+"/logs")
		})
	}
}

func TestBareNamePrefersTheManagedAppKey(t *testing.T) {
	get := composeInventoryFixture(t, `[{"ID":"svc","Spec":{"Name":"db"}}]`)
	t.Run("bare describe", func(t *testing.T) {
		assertManagedComposeApp(t, getInventoryApp(t, get, "apps/db"))
	})
	t.Run("qualified describe", func(t *testing.T) {
		app := getInventoryApp(t, get, "apps/swarm:db")
		if app.Ref != (api.AppRef{Kind: "swarm", Name: "db"}) || app.Managed == nil || *app.Managed {
			t.Errorf("apps/swarm:db: got %+v, want unmanaged swarm:db", app)
		}
	})
	t.Run("bare logs", func(t *testing.T) {
		assertComposeInventoryLogs(t, get, "apps/db/logs")
	})
}

func composeInventoryFixture(t *testing.T, services string) func(string) *httptest.ResponseRecorder {
	t.Helper()
	id := scope.ID{Project: "demo", Environment: "lab"}
	sh, f := hostedFile(t, id)
	sh.Engine = inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/v1.44") {
		case "/containers/json":
			fmt.Fprint(w, `[{"Id":"ours","State":"exited","Labels":{"com.docker.compose.project":"custom-db","com.docker.compose.service":"db"}}]`)
		case "/containers/ours/json":
			fmt.Fprint(w, `{}`)
		case "/containers/ours/logs":
			if _, err := w.Write(dockerFrame(1, []byte("2026-01-02T03:04:05Z compose-420\n"))); err != nil {
				t.Error(err)
			}
		case "/services":
			fmt.Fprint(w, services)
		case "/tasks":
			fmt.Fprint(w, `[]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	recordBoundRelease(t, h.runtimes[id].deployment.Store, "compose", `{"project":"demo","network":"overlay","apps":{"db":{"kind":"compose","file":"compose.yml","project_name":"custom-db"}}}`, nil)
	return func(path string) *httptest.ResponseRecorder {
		return serve(h, http.MethodGet, id.APIPath()+path, adminOf(f, 0), "")
	}
}

func getInventoryApp(t *testing.T, get func(string) *httptest.ResponseRecorder, path string) api.App {
	t.Helper()
	w := get(path)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: HTTP %d %s", path, w.Code, w.Body.String())
	}
	var app api.App
	if err := json.Unmarshal(w.Body.Bytes(), &app); err != nil {
		t.Fatal(err)
	}
	return app
}

func assertManagedComposeApp(t *testing.T, app api.App) {
	t.Helper()
	if app.Ref != (api.AppRef{Kind: "compose", Name: "custom-db"}) || app.AppKey != "db" {
		t.Errorf("got ref %+v, app key %q, want compose:custom-db with app key db", app.Ref, app.AppKey)
	}
}

func assertComposeInventoryLogs(t *testing.T, get func(string) *httptest.ResponseRecorder, path string) {
	t.Helper()
	w := get(path)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: HTTP %d %s", path, w.Code, w.Body.String())
	}
	var records []api.LogRecord
	if err := json.Unmarshal(w.Body.Bytes(), &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Role != "db" || records[0].Message != "compose-420" {
		t.Errorf("%s: got %s, want one record for role db with message compose-420", path, w.Body.String())
	}
}

func TestInventoryRejectsUnreadableAppliedCompose(t *testing.T) {
	id := scope.ID{Project: "demo", Environment: "lab"}
	sh, f := hostedFile(t, id)
	sh.Engine = inventoryDocker(t)
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	store := h.runtimes[id].deployment.Store
	ctx := context.Background()
	op, _, err := store.Admit(ctx, state.Admission{RequestID: "unreadable", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: "digest", Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	if apps, err := sh.Engine.Apps(ctx); err != nil || len(apps) == 0 {
		t.Fatalf("Docker discovery: %+v, %v", apps, err)
	}
	if _, err := store.Bindings(ctx, ""); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if _, err := h.runtimes[id].deployment.AppliedComposeProjects(ctx); err == nil {
		t.Fatal("expected unreadable applied app")
	}
	w := serve(h, http.MethodGet, id.APIPath()+"apps", adminOf(f, 0), "")
	assertErrorResponse(t, w, http.StatusServiceUnavailable, "docker_unavailable", "docker unavailable")
}

func TestInventoryLeavesOutWhatOtherEnvironmentsHold(t *testing.T) {
	e := inventoryDocker(t)
	d := &deploy.Controller{Foreign: func(context.Context) (deploy.Foreign, error) {
		return deploy.Foreign{Claims: map[state.Claim]bool{{Kind: state.ClaimService, Name: "foreign"}: true, {Kind: state.ClaimComposeProject, Name: "foreign-compose"}: true}}, nil
	}}
	apps, err := appInventory(context.Background(), e, d)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Ref.Name == "foreign" || a.Ref.Name == "foreign-compose" {
			t.Fatalf("foreign app visible: %+v", apps)
		}
		if a.Managed == nil || *a.Managed || a.DockerName != a.Ref.Name {
			t.Errorf("discovery-only app lacks unmanaged metadata: %+v", a)
		}
	}
	if len(apps) != 2 {
		t.Fatalf("unclaimed apps lost: %+v", apps)
	}
}

func TestInventoryFailsWhenTheOtherClaimsCannotBeRead(t *testing.T) {
	d := &deploy.Controller{Foreign: func(context.Context) (deploy.Foreign, error) { return deploy.Foreign{}, errors.New("unavailable") }}
	if apps, err := appInventory(context.Background(), inventoryDocker(t), d); err == nil {
		t.Fatalf("partial inventory: %+v", apps)
	}
}

func TestAmbiguousAppHintUsesSafeName(t *testing.T) {
	const malformed = "web private-marker"
	e := inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/v1.44") {
		case "/containers/json":
			fmt.Fprintf(w, `[{"Id":"valid","Labels":{"com.docker.compose.project":"web","com.docker.compose.service":"db"}},{"Id":"malformed","Labels":{"com.docker.compose.project":%q,"com.docker.compose.service":"db"}}]`, malformed)
		case "/services":
			fmt.Fprintf(w, `[{"ID":"valid","Spec":{"Name":"web"}},{"ID":"malformed","Spec":{"Name":%q}}]`, malformed)
		case "/tasks":
			fmt.Fprint(w, `[]`)
		case "/containers/valid/json", "/containers/malformed/json":
			fmt.Fprint(w, `{}`)
		default:
			t.Errorf("unexpected Docker request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h := Handler(Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(apReadToken), Scope: "read"}}}, e)
	for _, tc := range []struct{ name, selector, message string }{
		{"valid", "web", "ambiguous app; use image:web, swarm:web or compose:web"},
		{"malformed", malformed, "ambiguous app; use image:, swarm: or compose:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := serve(h, http.MethodGet, "/v1/projects/demo/environments/lab/apps/"+url.PathEscape(tc.selector), apReadToken, "")
			assertErrorResponse(t, w, http.StatusConflict, "conflict", tc.message)
		})
	}
}

func TestPSAndAppMonitorShowOnlyOwnedAppsWithUnreadableSibling(t *testing.T) {
	id := scope.ID{Project: "one", Environment: "dev"}
	peer := scope.ID{Project: "two", Environment: "dev"}
	sh, f := hostedFile(t, id, peer)
	sh.Engine = inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/v1.44") {
		case "/containers/json":
			fmt.Fprint(w, `[]`)
		case "/services":
			fmt.Fprint(w, `[{"ID":"ours","Spec":{"Name":"web-svc","Mode":{"Replicated":{"Replicas":1}}}},{"ID":"replacement","Spec":{"Name":"old-svc"}},{"ID":"listed","Spec":{"Name":"flipped-svc"}},{"ID":"b","Spec":{"Name":"foreign"}},{"ID":"c","Spec":{"Name":"unattributed"}},{"ID":"d","Spec":{"Name":"legacy"}}]`)
		case "/services/web-svc":
			fmt.Fprint(w, `{"ID":"ours"}`)
		case "/services/old-svc":
			fmt.Fprint(w, `{"ID":"replacement"}`)
		case "/services/flipped-svc":
			fmt.Fprint(w, `{"ID":"bound"}`)
		case "/tasks":
			fmt.Fprint(w, `[{"ID":"local-task","ServiceID":"ours","DesiredState":"running","Status":{"State":"running"}},{"ID":"foreign-task","ServiceID":"replacement","DesiredState":"running","Status":{"State":"running"}},{"ID":"listed-task","ServiceID":"listed","DesiredState":"running","Status":{"State":"running"}}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	r := h.runtimes[id]
	recordBoundRelease(t, r.deployment.Store, "seed", `{"project":"one","network":"overlay","apps":{"web":{"kind":"image","image":"example/web","roles":{"web":{},"old":{},"flipped":{}}}}}`,
		[]state.Binding{{App: "web", Role: "web", Name: "web-svc", ServiceID: "ours"}, {App: "web", Role: "old", Name: "old-svc", ServiceID: "stale"}, {App: "web", Role: "flipped", Name: "flipped-svc", ServiceID: "bound"}})
	ctx := context.Background()
	if err = r.deployment.Store.AddClaims(ctx, []state.Claim{{Kind: state.ClaimService, Name: "legacy"}, {Kind: state.ClaimService, Name: "old-svc"}}); err != nil {
		t.Fatal(err)
	}
	h.runtimes[peer].deployment.Store.Close()

	w := serve(h, "GET", id.APIPath()+"apps", adminOf(f, 0), "")
	var apps []api.App
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &apps) != nil {
		t.Errorf("scoped apps: %d %s", w.Code, w.Body.String())
	} else if len(apps) != 2 || apps[0].Ref != (api.AppRef{Kind: "image", Name: "web"}) ||
		apps[1].Ref != (api.AppRef{Kind: "swarm", Name: "legacy"}) || len(apps[0].Roles) != 3 {
		t.Errorf("owned apps: %+v", apps)
	} else {
		flipped, old, live := apps[0].Roles[0], apps[0].Roles[1], apps[0].Roles[2]
		if flipped.Name != "flipped" || flipped.Running != 0 || len(flipped.Replicas) != 0 {
			t.Errorf("listed service was attributed to a different inspected ID: %+v", flipped)
		}
		if old.Name != "old" || old.Running != 0 || len(old.Replicas) != 0 ||
			live.Name != "web" || live.Running != 1 || len(live.Replicas) != 1 || live.Replicas[0].TaskID != "local-task" {
			t.Errorf("owned roles: %+v", apps[0].Roles)
		}
	}
	var names []string
	for _, check := range mustAppChecks(t, r.monitoring, nil) {
		names = append(names, check.Name())
	}
	slices.Sort(names)
	if want := []string{"down:web/flipped", "down:web/old", "down:web/web", "restarts:web/flipped", "restarts:web/old", "restarts:web/web"}; !slices.Equal(names, want) {
		t.Errorf("app checks: got %v, want %v", names, want)
	}
}

func inventoryDocker(t *testing.T) *engine.Engine {
	t.Helper()
	return inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/images/json"):
			fmt.Fprint(w, `[]`)
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			fmt.Fprint(w, `[{"Id":"a","Labels":{"com.docker.compose.project":"foreign-compose","com.docker.compose.service":"db"}},{"Id":"b","Labels":{"com.docker.compose.project":"unclaimed-compose","com.docker.compose.service":"db"}}]`)
		case strings.HasSuffix(r.URL.Path, "/services"):
			fmt.Fprint(w, `[{"ID":"a","Spec":{"Name":"foreign"}},{"ID":"b","Spec":{"Name":"unclaimed"}}]`)
		case strings.HasSuffix(r.URL.Path, "/tasks"):
			fmt.Fprint(w, `[]`)
		case strings.HasSuffix(r.URL.Path, "/nodes"):
			// Prune reads the images Kedgr acquired on the agent's node, by its ID.
			fmt.Fprint(w, `[{"ID":"inventorynode000000000000","Description":{"Hostname":"lab"},"Status":{"State":"ready"},"Spec":{"Availability":"active"}}]`)
		case strings.HasSuffix(r.URL.Path, "/info"):
			fmt.Fprint(w, `{"Swarm":{"NodeID":"inventorynode000000000000"}}`)
		default:
			w.WriteHeader(404)
		}
	})
}

func inventoryEngine(t *testing.T, handler http.HandlerFunc) *engine.Engine {
	t.Helper()
	dir, err := os.MkdirTemp("", "bty-inventory-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix socket: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return engine.New(sock, "test", nil)
}

func TestAppInventoryWithoutDockerIsUnavailable(t *testing.T) {
	apps, err := appInventory(context.Background(), nil, nil)
	if err == nil || err.Error() != "Docker unavailable" || apps != nil {
		t.Fatalf("appInventory without an engine = %v, %v; want no apps and Docker unavailable", apps, err)
	}
}
