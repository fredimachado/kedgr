package agent

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

// probeTargetsManifest has an image app bound to the overlay, an image app that is not deployed yet, and a Compose app.
const probeTargetsManifest = `{"project":"demo","network":"demo",
	"apps":{
		"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}},
		"worker":{"kind":"image","image":"ghcr.io/acme/worker","roles":{"job":{}}},
		"db":{"kind":"compose","file":"db/compose.yml"}},
	"probes":{
		"web":{"service":{"app":"api","port":8080,"path":"/health"},"expect_status":[200],"interval":"10s","timeout":"2s"},
		"job":{"service":{"app":"worker","role":"job","port":9000},"interval":"10s","timeout":"2s"},
		"pg":{"service":{"app":"db","port":5432},"interval":"10s","timeout":"2s"},
		"named":{"service":{"app":"db","role":"postgres","port":5432},"interval":"10s","timeout":"2s"}}}`

// recordBoundRelease stores a successful deploy of app api whose Swarm services are bindings, as a deploy does.
// releaseSettings are the environment settings that a deploy of manifestJSON applies.
func releaseSettings(t *testing.T, manifestJSON string) *state.Settings {
	t.Helper()
	m, err := manifest.DecodeRelease([]byte(manifestJSON), false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.NewSettings(*m, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func recordBoundRelease(t *testing.T, s *state.Store, id, manifestJSON string, bindings []state.Binding) {
	t.Helper()
	ctx := context.Background()
	var m struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if err := json.Unmarshal([]byte(manifestJSON), &m); err != nil {
		t.Fatal(err)
	}
	// Every app the manifest names has an applied release, as it would after its own deploy.
	for _, app := range slices.Sorted(maps.Keys(m.Apps)) {
		var own []state.Binding
		for _, b := range bindings {
			if b.App == app {
				own = append(own, b)
			}
		}
		op, _, err := s.Admit(ctx, state.Admission{RequestID: id + "-" + app, ActorID: "ci", Kind: "deploy", App: app, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Manifest: []byte(manifestJSON), Bindings: own}, Settings: releaseSettings(t, manifestJSON)}); err != nil {
			t.Fatal(err)
		}
	}
}

// composeContainersFake returns the running containers of one project in lab.
func composeContainersFake(project string, services []string, asked *[]string) func(context.Context, manifest.Manifest, string) ([]engine.ComposeContainer, error) {
	return func(_ context.Context, m manifest.Manifest, app string) ([]engine.ComposeContainer, error) {
		p := m.ComposeProject("lab", app)
		*asked = append(*asked, p)
		if p != project {
			return nil, nil
		}
		var containers []engine.ComposeContainer
		for _, service := range services {
			containers = append(containers, engine.ComposeContainer{Service: service, Name: project + "-" + service + "-1", State: "running", Number: 1})
		}
		return containers, nil
	}
}

func TestServiceProbeTargetsNameTheOverlayService(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	recordBoundRelease(t, s, "release-probe-targets", probeTargetsManifest, []state.Binding{{App: "api", Role: "web", Name: "lab-api-web", ServiceID: "svc-1"}})
	m, err := manifest.DecodeJSON([]byte(probeTargetsManifest))
	if err != nil {
		t.Fatal(err)
	}
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	var asked []string
	w.composeContainers = composeContainersFake("demo-lab-db", []string{"postgres"}, &asked)
	cases := map[string]struct {
		probe   manifest.ServiceProbe
		want    string
		wantErr string
	}{
		"bound image role":      {manifest.ServiceProbe{App: "api", Port: 8080}, "lab-api-web", ""},
		"role named":            {manifest.ServiceProbe{App: "api", Role: "web", Port: 8080}, "lab-api-web", ""},
		"not deployed yet":      {manifest.ServiceProbe{App: "worker", Role: "job", Port: 9000}, "demo-lab-worker-job", ""},
		"compose, only service": {manifest.ServiceProbe{App: "db", Port: 5432}, "demo-lab-db-postgres-1", ""},
		"compose, role named":   {manifest.ServiceProbe{App: "db", Role: "postgres", Port: 5432}, "demo-lab-db-postgres-1", ""},
		"unknown app":           {manifest.ServiceProbe{App: "ghost", Port: 1}, "", "probe target unknown: app not in the manifest"},
	}
	for name, tc := range cases {
		got, err := w.serviceTarget(ctx, *m, tc.probe)
		if tc.wantErr != "" {
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("%s: error %v, want %q", name, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: %q %v, want %q", name, got, err, tc.want)
		}
	}
	if !reflect.DeepEqual(asked, []string{"demo-lab-db", "demo-lab-db"}) {
		t.Errorf("Compose project asked for %v", asked)
	}
}

func TestComposeServiceProbeTargetsOwnProjectContainer(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	twoAppsManifest := `{"project":"demo","network":"demo",
		"apps":{
			"alpha":{"kind":"compose","file":"alpha/compose.yml"},
			"beta":{"kind":"compose","file":"beta/compose.yml"}},
		"probes":{
			"alpha_web":{"service":{"app":"alpha","role":"web","port":8080},"interval":"10s","timeout":"2s"},
			"beta_web":{"service":{"app":"beta","role":"web","port":8080},"interval":"10s","timeout":"2s"}}}`
	m, err := manifest.DecodeJSON([]byte(twoAppsManifest))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := doctorDockerContainers(t, nil, `[
		{"Id":"abc123","Names":["/client/web","/demo-lab-alpha-web-1"],"State":"running","Labels":{"com.docker.compose.project":"demo-lab-alpha","com.docker.compose.service":"web"}},
		{"Id":"def456","Names":["/demo-lab-beta-web-1"],"State":"running","Labels":{"com.docker.compose.project":"demo-lab-beta","com.docker.compose.service":"web"}}]`)
	d := &deploy.Controller{Store: s, Environment: "lab", Engine: e.Cluster(), Hosts: deploy.EngineHosts(e.Hosts())}
	w := NewMonitoring(monitoringConfig(""), e, d, func(string) {})
	gotAlpha, err := w.serviceTarget(ctx, *m, manifest.ServiceProbe{App: "alpha", Role: "web", Port: 8080})
	if err != nil || gotAlpha != "demo-lab-alpha-web-1" {
		t.Fatalf("alpha serviceTarget = %q, %v; want %q", gotAlpha, err, "demo-lab-alpha-web-1")
	}
	gotBeta, err := w.serviceTarget(ctx, *m, manifest.ServiceProbe{App: "beta", Role: "web", Port: 8080})
	if err != nil || gotBeta != "demo-lab-beta-web-1" {
		t.Fatalf("beta serviceTarget = %q, %v; want %q", gotBeta, err, "demo-lab-beta-web-1")
	}
	if gotAlpha == gotBeta || gotAlpha == "web" || gotBeta == "web" {
		t.Fatalf("expected distinct project container names, got alpha=%q beta=%q", gotAlpha, gotBeta)
	}
}

func TestServiceProbeReadsTheComposeAppsServer(t *testing.T) {
	d := &deploy.Controller{Store: openIngressStore(t), Environment: "lab"}
	a, b := newFakeArchiveEngine(), newFakeArchiveEngine()
	a.composeContainers = map[string][]engine.ComposeContainer{"demo-lab-alpha": {{Service: "web", Name: "demo-lab-alpha-web-1", State: "running", Number: 1}}}
	b.composeContainers = map[string][]engine.ComposeContainer{"demo-lab-alpha": {{Service: "web", Name: "alpha-custom", State: "running", Number: 1}}}
	down := map[string]bool{}
	useServers(d, map[string]*fakeArchiveEngine{"a": a, "b": b}, down)
	m := placedStackManifest()
	m.Project = "demo"
	m.Apps = map[string]manifest.App{"alpha": m.Apps["stack"]}
	w := NewMonitoring(monitoringConfig(""), nil, d, func(string) {})
	for _, role := range []string{"web", ""} {
		t.Run("role="+role, func(t *testing.T) {
			got, err := w.serviceTarget(context.Background(), m, manifest.ServiceProbe{App: "alpha", Role: role, Port: 80})
			if err != nil || got != "alpha-custom" {
				t.Errorf("target %q, %v; want alpha-custom", got, err)
			}
		})
	}
	down["b"] = true
	for _, role := range []string{"web", ""} {
		_, err := w.serviceTarget(context.Background(), m, manifest.ServiceProbe{App: "alpha", Role: role, Port: 80})
		if err == nil || err.Error() != "probe target unknown: Compose services unavailable" {
			t.Errorf("b down, role %q: %v", role, err)
		}
	}
}

func TestServiceProbeWithoutComposeInventoryIsUnknown(t *testing.T) {
	m, err := manifest.DecodeJSON([]byte(probeTargetsManifest))
	if err != nil {
		t.Fatal(err)
	}
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: openIngressStore(t), Environment: "lab"}, func(string) {})
	p := m.Probes["named"]
	const want = "probe target unknown: Compose services unavailable"
	if target, err := w.serviceTarget(context.Background(), *m, *p.Service); err == nil || err.Error() != want {
		t.Errorf("target %q, error %v; want %s", target, err, want)
	}
	c := w.serviceCheck(context.Background(), "probe:named", *m, p, time.Minute, time.Second, 1)
	if got := c.Run(context.Background()); got.State != monitor.Unknown || got.Detail != want {
		t.Errorf("check %+v; want unknown: %s", got, want)
	}
}

func TestComposeTargetPrefersARunningReplica(t *testing.T) {
	web := []engine.ComposeContainer{
		{Service: "web", Name: "x-web-1", State: "exited", Number: 1},
		{Service: "web", Name: "x-web-3", State: "running", Number: 3},
		{Service: "web", Name: "x-web-2", State: "running", Number: 2},
		{Service: "web", Name: "a-oneoff", State: "running", OneOff: true},
		{Service: "api", Name: "a-api", State: "running"},
	}
	stopped := slices.Clone(web)
	for i := range 3 {
		stopped[i].State = "exited"
	}
	for _, tc := range []struct {
		name       string
		containers []engine.ComposeContainer
		want       string
		ok         bool
	}{
		{"running", web, "x-web-2", true},
		{"all stopped", stopped, "x-web-1", true},
		{"another service", web[4:], "", false},
		{"only oneoff", web[3:4], "", false},
		{"replica number before name", []engine.ComposeContainer{
			{Service: "web", Name: "x-web-10", State: "running", Number: 10},
			{Service: "web", Name: "x-web-2", State: "running", Number: 2},
		}, "x-web-2", true},
		{"name breaks a number tie", []engine.ComposeContainer{
			{Service: "web", Name: "z-web", State: "running", Number: 2},
			{Service: "web", Name: "a-web", State: "running", Number: 2},
		}, "a-web", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 2 {
				got, ok := composeTarget(tc.containers, "web")
				if got != tc.want || ok != tc.ok {
					t.Errorf("target %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
				}
				tc.containers = slices.Clone(tc.containers)
				slices.Reverse(tc.containers)
			}
		})
	}
}

func TestComposeServiceNamesExcludeOneOffsAndDuplicates(t *testing.T) {
	got := composeServiceNames([]engine.ComposeContainer{
		{Service: "web", State: "exited"}, {Service: "web", State: "running"},
		{Service: "api"}, {Service: "job", OneOff: true}, {},
	})
	if !slices.Equal(got, []string{"api", "web"}) {
		t.Fatalf("services %q, want api and web", got)
	}
}

func TestServiceProbeWithoutComposeContainersUsesTheDefaultReplicaName(t *testing.T) {
	m, err := manifest.DecodeJSON([]byte(probeTargetsManifest))
	if err != nil {
		t.Fatal(err)
	}
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: openIngressStore(t), Environment: "lab"}, func(string) {})
	w.composeContainers = func(context.Context, manifest.Manifest, string) ([]engine.ComposeContainer, error) { return nil, nil }
	got, err := w.serviceTarget(context.Background(), *m, *m.Probes["named"].Service)
	if err != nil || got != "demo-lab-db-postgres-1" {
		t.Fatalf("target %q, %v; want demo-lab-db-postgres-1", got, err)
	}
}

func TestServiceProbeNeedsAComposeServiceNamedWhenThereAreSeveral(t *testing.T) {
	s := openIngressStore(t)
	m, err := manifest.DecodeJSON([]byte(probeTargetsManifest))
	if err != nil {
		t.Fatal(err)
	}
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	var asked []string
	w.composeContainers = composeContainersFake("demo-lab-db", []string{"postgres", "redis"}, &asked)
	_, err = w.serviceTarget(context.Background(), *m, manifest.ServiceProbe{App: "db", Port: 5432})
	if err == nil || err.Error() != "probe target unknown: name the Compose service as role" {
		t.Fatalf("two services: %v", err)
	}
	w.composeContainers = func(context.Context, manifest.Manifest, string) ([]engine.ComposeContainer, error) {
		return nil, errors.New("unavailable")
	}
	_, err = w.serviceTarget(context.Background(), *m, manifest.ServiceProbe{App: "db", Port: 5432})
	if err == nil || err.Error() != "probe target unknown: Compose services unavailable" {
		t.Fatalf("services unavailable: %v", err)
	}
}

func TestServiceProbeChecksSendTheirProbeToTheHelper(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	recordBoundRelease(t, s, "release-probe-targets", probeTargetsManifest, []state.Binding{{App: "api", Role: "web", Name: "lab-api-web", ServiceID: "svc-1"}})
	var got []monitor.HelperProbe
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req monitor.HelperProbe
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		got = append(got, req)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "detail": "answered"})
	}))
	defer srv.Close()
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	w.helper.goos = "linux"
	var asked []string
	w.composeContainers = composeContainersFake("demo-lab-db", []string{"postgres"}, &asked)
	checks := map[string]monitor.Check{}
	for _, c := range w.checks(ctx) {
		checks[c.Name()] = c
	}
	// Docker is not there, so the run that makes the helper fails; the probes use the helper state set here.
	w.helper.token, w.helper.port = "tok", serverPort(t, srv)
	for _, name := range []string{"probe:web", "probe:job", "probe:pg", "probe:named"} {
		if checks[name] == nil {
			t.Fatalf("missing %s", name)
		}
	}
	if res := checks["probe:web"].Run(ctx); res.State != monitor.OK || res.Detail != "answered" {
		t.Fatalf("web probe: %+v", res)
	}
	if res := checks["probe:pg"].Run(ctx); res.State != monitor.OK {
		t.Fatalf("pg probe: %+v", res)
	}
	want := []monitor.HelperProbe{
		{Kind: monitor.KindHTTP, Target: "lab-api-web:8080", Path: "/health", TimeoutMS: 2000, Expect: []int{200}},
		{Kind: monitor.KindTCP, Target: "demo-lab-db-postgres-1:5432", TimeoutMS: 2000},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probes sent:\n got %+v\nwant %+v", got, want)
	}
}

func TestServiceProbeWithoutAHelperIsUnknownWithTheReason(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	recordBoundRelease(t, s, "release-probe-targets", probeTargetsManifest, []state.Binding{{App: "api", Role: "web", Name: "lab-api-web", ServiceID: "svc-1"}})
	w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	w.helper.goos = "linux"
	var asked []string
	w.composeContainers = composeContainersFake("demo-lab-db", []string{"postgres"}, &asked)
	checks := map[string]monitor.Check{}
	for _, c := range w.checks(ctx) {
		checks[c.Name()] = c
	}
	if res := checks["probe:web"].Run(ctx); res.State != monitor.Unknown || res.Detail != "probe helper unavailable: Docker unavailable" {
		t.Fatalf("no helper: %+v", res)
	}
	// A target nobody can name is unknown too, and never reaches the helper.
	w.composeContainers = composeContainersFake("demo-lab-db", []string{"postgres", "redis"}, &asked)
	checks = map[string]monitor.Check{}
	for _, c := range w.checks(ctx) {
		checks[c.Name()] = c
	}
	if res := checks["probe:pg"].Run(ctx); res.State != monitor.Unknown || res.Detail != "probe target unknown: name the Compose service as role" {
		t.Fatalf("unnamed service: %+v", res)
	}
}

func TestDoctorReportsTheOverlayHelper(t *testing.T) {
	s := openIngressStore(t)
	ctx := context.Background()
	recordBoundRelease(t, s, "release-probe-targets", probeTargetsManifest, []state.Binding{{App: "api", Role: "web", Name: "lab-api-web", ServiceID: "svc-1"}})
	wantDetail := "probe helper unavailable: Docker unavailable"
	if runtime.GOOS != "linux" {
		wantDetail = "service probes need a Linux agent"
	}
	var found *api.Check
	for _, c := range monitoringChecks(ctx, monitoringConfig(""), s, nil, "lab") {
		if c.Name == "probe_helper" {
			c := c
			found = &c
		}
	}
	if found == nil || found.OK || found.Critical || found.Detail != wantDetail {
		t.Fatalf("probe_helper check: %+v", found)
	}

	// Every app is deployed again from a manifest whose only probe is an HTTP one: each app's own probes go back with its release.
	recordBoundRelease(t, s, "release-doctor-http", `{"project":"demo","network":"demo","apps":{
		"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}},
		"worker":{"kind":"image","image":"ghcr.io/acme/worker","roles":{"job":{}}},
		"db":{"kind":"compose","file":"db/compose.yml"}},
		"probes":{"site":{"http":"http://127.0.0.1:1/"}}}`, nil)
	for _, c := range monitoringChecks(ctx, monitoringConfig(""), s, nil, "lab") {
		if c.Name == "probe_helper" {
			t.Fatalf("probe_helper without a service probe: %+v", c)
		}
	}
}

// TestHasServiceProbeMatchesOnlyServiceProbes checks which probes need the helper.
func TestHasServiceProbeMatchesOnlyServiceProbes(t *testing.T) {
	if hasServiceProbe(map[string]manifest.Probe{"site": {HTTP: "https://example.com/"}, "pg": {TCP: "10.0.0.5:5432"}}) {
		t.Fatal("HTTP and TCP probes need no helper")
	}
	if !hasServiceProbe(map[string]manifest.Probe{"web": {Service: &manifest.ServiceProbe{App: "api", Port: 8080}}}) {
		t.Fatal("a service probe needs the helper")
	}
}
