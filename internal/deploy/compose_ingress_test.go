package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"kedgr/internal/cloudflare"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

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
				got, ok := ComposeTarget(tc.containers, "web")
				if got.Name != tc.want || ok != tc.ok {
					t.Errorf("target %q, %v; want %q, %v", got.Name, ok, tc.want, tc.ok)
				}
				tc.containers = slices.Clone(tc.containers)
				slices.Reverse(tc.containers)
			}
		})
	}
}

const hostnameComposeFile = "services:\n  web:\n    image: alpine:3.20\n"
const hostnameConfig = `{"services":{"web":{"image":"alpine:3.20","networks":{"env":null}}},"networks":{"env":{"name":"kedgr","external":true}}}`
const hostnameHashes = "web hash-0000000000000001\nsibling hash-0000000000000002\n"

func hostnameManifest() manifest.Manifest {
	m := composeApp(false)
	m.Ingress = &manifest.Ingress{Cloudflare: &manifest.Cloudflare{AccountID: ingressAccount, APITokenSecret: ingressSecret, Image: "cloudflare/cloudflared:v1"}}
	a := m.Apps["db"]
	a.Hostnames = []manifest.ComposeHostname{{Hostname: "web.example.com", Service: "web", Port: 80}}
	m.Apps["db"] = a
	return m
}
func hostnameConfigOf(t *testing.T, raw string) composeConfigFile {
	t.Helper()
	var cfg composeConfigFile
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}
func assertHostnameNoUp(t *testing.T, runner *fakeCompose) {
	t.Helper()
	runner.mu.Lock()
	defer runner.mu.Unlock()
	for _, r := range runner.runs {
		if r.Args()[0] == "up" {
			t.Errorf("refused deployment reached up: %v", r.Args())
		}
	}
}
func TestComposeHostnameCheckUsesRenderedNetworks(t *testing.T) {
	cases := []struct {
		name, config string
		want         reason.Reason
	}{
		{"missing service", strings.Replace(hostnameConfig, `"web":`, `"absent":`, 1), errComposeHostnameService},
		{"private web beside attached sibling", `{"services":{"web":{"image":"alpine:3.20","networks":{"private":null}},"sibling":{"image":"alpine:3.20","networks":{"env":null}}},"networks":{"private":{"name":"private"},"env":{"name":"kedgr","external":true}}}`, errComposeHostnameNetwork},
		{"misleading key", `{"services":{"web":{"image":"alpine:3.20","networks":{"kedgr":null}}},"networks":{"kedgr":{"name":"private"}}}`, errComposeHostnameNetwork},
		{"resolved external name", hostnameConfig, reason.Reason{}},
		{"named network mode", `{"services":{"web":{"image":"alpine:3.20","network_mode":"kedgr"}}}`, reason.Reason{}},
		{"namespace reference", `{"services":{"web":{"image":"alpine:3.20","network_mode":"service:sibling"},"sibling":{"image":"alpine:3.20","networks":{"env":null}}},"networks":{"env":{"name":"kedgr","external":true}}}`, errComposeHostnameNetwork},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hashes := hostnameHashes
			if tc.name == "missing service" {
				hashes = "absent hash-0000000000000001\n"
			}
			runner := &fakeCompose{config: tc.config, hashes: hashes, upErr: errors.New("unexpected up")}
			c, s := composeController(t, runner, newComposeDocker())
			m := hostnameManifest()
			ctx := context.Background()
			req := composeReq("network", hostnameComposeFile, m)
			req.DryRun = true
			plan, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
			if tc.want.IsZero() {
				if err != nil {
					t.Fatalf("valid network refused: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.want.Text() {
				t.Errorf("preview error %v, want %q; plan %+v", err, tc.want.Text(), plan)
			} else if got, ok := reason.From(err); !ok || got.Code() != tc.want.Code() {
				t.Errorf("preview reason = (%+v, %v), want code %q", got, ok, tc.want.Code())
			}
			if _, err := s.OperationForRequest(ctx, req.RequestID); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("preview recorded an operation: %v", err)
			}
			req.DryRun = false
			op := admitAndDrain(t, c, req)
			if op.State != "failed" || op.Err != tc.want.Text() {
				t.Errorf("deployment %+v, want refusal %q", op, tc.want.Text())
			}
			if op.Public.Category().Code() != tc.want.Code() || op.Public.Reason().Code() != tc.want.Code() {
				t.Errorf("deployment Public = (%q, %q), want (%q, %q)", op.Public.Category().Code(), op.Public.Reason().Code(), tc.want.Code(), tc.want.Code())
			}
			if op.NoReturn != "" {
				t.Errorf("refusal crossed source boundary: %s", op.NoReturn)
			}
			assertHostnameNoUp(t, runner)
			if _, err := s.Applied(ctx, "db"); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("refusal applied a release: %v", err)
			}
		})
	}
}

func seedHostnameRelease(t *testing.T, c *Controller, m manifest.Manifest, f *ingressFixture) state.Release {
	t.Helper()
	ctx := context.Background()
	project := m.ComposeProject(c.Environment, "db")
	tunnel := f.cf.AddTunnel(m.TunnelName(c.Environment), true)
	target := "http://" + project + "-web-2:80"
	cfg, _ := json.Marshal(cloudflare.TunnelConfig{Ingress: []cloudflare.Rule{{Hostname: "web.example.com", Service: target}, {Service: "http_status:404"}}})
	f.cf.SetConfig(tunnel, cfg)
	record := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "web.example.com", Content: cloudflare.TunnelTarget(tunnel), Proxied: true, Comment: cloudflare.RecordComment(scope.ID{Project: m.Project, Environment: c.Environment})})
	op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "seed-hostname", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Store.SetIngress(ctx, op.ID, state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: tunnel, TunnelName: m.TunnelName(c.Environment), DNS: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.Store.SetIngressRoute(ctx, op.ID, state.IngressRoute{Hostname: "web.example.com", App: "db", Role: "web", Service: target, ZoneID: f.zone, DNSRecordID: record, RouteCreated: true, DNSCreated: true}); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(hostnameComposeFile), Manifest: b}}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.composeDir(project), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.composeDir(project), "compose.yaml"), []byte(hostnameComposeFile), 0600); err != nil {
		t.Fatal(err)
	}
	release, err := c.Store.Applied(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	return release
}
func TestComposeHostnameRefusesZeroDesiredReplicas(t *testing.T) {
	for _, field := range []string{`"scale":0,`, `"deploy":{"replicas":0},`} {
		t.Run(field, func(t *testing.T) {
			ctx := context.Background()
			runner := &fakeCompose{config: strings.Replace(hostnameConfig, `"image":`, field+`"image":`, 1), hashes: hostnameHashes, upErr: errors.New("unexpected up")}
			serving := engine.ComposeContainer{ID: "web", Name: "shop-test-db-web-2", Service: "web", State: "running", Number: 2, ConfigHash: "hash-0000000000000001", Networks: []string{"net"}}
			docker := newComposeDocker(serving)
			c, s := composeController(t, runner, docker)
			f := newIngressFixtureWithStore(t, s)
			c.CloudflareURL = f.ctrl.CloudflareURL
			m := hostnameManifest()
			before := seedHostnameRelease(t, c, m, f)
			routes, err := s.IngressRoutes(ctx, "db")
			if err != nil {
				t.Fatal(err)
			}
			snapshot := f.cf.Snapshot()
			if before.ID < 1 || len(routes) != 1 || !routes[0].RouteCreated || !routes[0].DNSCreated || routes[0].DNSRecordID == "" {
				t.Fatalf("fixture lacks an applied release and owned route: release=%d routes=%+v", before.ID, routes)
			}
			records := f.cf.Records(f.zone)
			if len(records) != 1 || !records[0].Proxied || records[0].Comment != cloudflare.RecordComment(scope.ID{Project: m.Project, Environment: c.Environment}) {
				t.Fatalf("fixture lacks the environment's managed DNS record: %+v", records)
			}
			req := composeReq("zero", hostnameComposeFile, m)
			req.DryRun = true
			plan, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
			if !errors.Is(err, errComposeHostnameReplicas) {
				t.Errorf("zero-replica preview error %v, want %q; plan %+v", err, errComposeHostnameReplicas, plan)
			}
			checked := composeChecked{Config: hostnameConfigOf(t, runner.config), Containers: []engine.ComposeContainer{serving}, Plan: ComposePlan{Project: m.ComposeProject(c.Environment, "db"), Services: []ComposeService{{Name: "web", Action: "keep"}}}}
			wants, wantErr := c.plannedComposeWants(ctx, req, checked)
			if !errors.Is(wantErr, errComposeHostnameReplicas) || len(wants) != 0 {
				t.Errorf("zero-replica preview advertised %+v, error %v", wants, wantErr)
			}
			if _, err := s.OperationForRequest(ctx, "zero"); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("preview recorded an operation: %v", err)
			}
			req.DryRun = false
			op := admitAndDrain(t, c, req)
			if op.Err != errComposeHostnameReplicas.Text() || op.State != "failed" {
				t.Errorf("zero-replica deploy %+v", op)
			}
			assertHostnameNoUp(t, runner)
			if op.NoReturn != "" {
				t.Errorf("zero-replica refusal crossed source boundary: %s", op.NoReturn)
			}
			after, err := s.Applied(ctx, "db")
			if err != nil {
				t.Fatal(err)
			}
			if after.ID != before.ID {
				t.Errorf("applied release changed: %d -> %d", before.ID, after.ID)
			}
			gotRoutes, err := s.IngressRoutes(ctx, "db")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(routes, gotRoutes) || !reflect.DeepEqual(snapshot, f.cf.Snapshot()) {
				t.Error("zero-replica refusal changed routes, DNS or Cloudflare write counts")
			}
			if !reflect.DeepEqual(docker.containers, []engine.ComposeContainer{serving}) {
				t.Error("serving container changed")
			}
		})
	}
	for _, tc := range []struct {
		name, field string
		publish     bool
	}{
		{"omitted", "", true}, {"positive scale", `"scale":2,`, true}, {"positive replicas", `"deploy":{"replicas":2},`, true}, {"unpublished zero", `"scale":0,`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: strings.Replace(hostnameConfig, `"image":`, tc.field+`"image":`, 1), hashes: hostnameHashes}
			c, _ := composeController(t, runner, newComposeDocker())
			m := hostnameManifest()
			if !tc.publish {
				a := m.Apps["db"]
				a.Hostnames = nil
				m.Apps["db"] = a
			}
			if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("control", hostnameComposeFile, m)); err != nil {
				t.Fatalf("valid replica control refused: %v", err)
			}
		})
	}
}
func TestPlannedComposeWantsUseRenderedNames(t *testing.T) {
	for _, tc := range []struct {
		name, project, override, action, live, want string
		number                                      int
	}{
		{"first deploy", "shop-test-db", "", "create", "", "shop-test-db-web-1", 0},
		{"project override", "chosen-project", "", "create", "", "chosen-project-web-1", 0},
		{"container override", "shop-test-db", "rendered-custom", "recreate", "old-name", "rendered-custom", 2},
		{"kept replica", "shop-test-db", "", "keep", "shop-test-db-web-3", "shop-test-db-web-3", 3},
		{"removed override", "shop-test-db", "", "recreate", "old-custom", "shop-test-db-web-2", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := composeController(t, &fakeCompose{}, newComposeDocker())
			m := hostnameManifest()
			a := m.Apps["db"]
			a.ProjectName = tc.project
			m.Apps["db"] = a
			raw := hostnameConfig
			if tc.override != "" {
				raw = strings.Replace(raw, `"image":`, `"container_name":"`+tc.override+`","image":`, 1)
			}
			checked := composeChecked{Config: hostnameConfigOf(t, raw), Plan: ComposePlan{Project: tc.project, Services: []ComposeService{{Name: "web", Action: tc.action}}}}
			if tc.live != "" {
				checked.Containers = []engine.ComposeContainer{{ID: "container", Service: "web", Name: tc.live, Number: tc.number, State: "running"}}
			}
			got, err := c.plannedComposeWants(context.Background(), composeReq("preview", hostnameComposeFile, m), checked)
			want := []RouteWant{{Hostname: "web.example.com", App: "db", Role: "web", Service: "http://" + tc.want + ":80"}}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("planned wants %+v, %v; want %+v", got, err, want)
			}
		})
	}
	c, _ := composeController(t, &fakeCompose{}, newComposeDocker())
	m := hostnameManifest()
	m.Apps["other"] = manifest.App{Kind: "compose", File: "other.yml", Hostnames: []manifest.ComposeHostname{{Hostname: "other.example.com", Service: "web", Port: 81}}}
	for _, app := range []string{"db", "other"} {
		project := m.ComposeProject(c.Environment, app)
		req := composeReq("two-projects", hostnameComposeFile, m)
		req.App = app
		got, err := c.plannedComposeWants(context.Background(), req, composeChecked{Config: hostnameConfigOf(t, hostnameConfig), Plan: ComposePlan{Project: project, Services: []ComposeService{{Name: "web", Action: "create"}}}})
		if err != nil || len(got) != 1 || got[0].Service != fmt.Sprintf("http://%s-web-1:%d", project, m.Apps[app].Hostnames[0].Port) {
			t.Errorf("app %s wants %+v, %v", app, got, err)
		}
	}
	// A caller that supplies declarations in another order gets the same route ordering.
	a := m.Apps["db"]
	a.Hostnames = append(a.Hostnames, manifest.ComposeHostname{Hostname: "a.example.com", Service: "web", Port: 81})
	m.Apps["db"] = a
	checked := composeChecked{Config: hostnameConfigOf(t, hostnameConfig), Plan: ComposePlan{Project: "shop-test-db"}}
	first, err := c.plannedComposeWants(context.Background(), composeReq("sorted", hostnameComposeFile, m), checked)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(a.Hostnames)
	m.Apps["db"] = a
	second, err := c.plannedComposeWants(context.Background(), composeReq("sorted", hostnameComposeFile, m), checked)
	if err != nil || !reflect.DeepEqual(first, second) || len(first) != 2 || first[0].Hostname != "a.example.com" {
		t.Errorf("unstable routes %+v / %+v, %v", first, second, err)
	}
}

type hostnameInventoryHost struct {
	networkHost
	inventory map[string][]engine.ComposeContainer
	queries   *[]string
	failure   error
}

func (h hostnameInventoryHost) ComposeContainers(_ context.Context, project string) ([]engine.ComposeContainer, error) {
	*h.queries = append(*h.queries, h.server+" "+project)
	if h.failure != nil {
		return nil, h.failure
	}
	found, ok := h.inventory[project]
	if !ok {
		return nil, errors.New("unexpected project")
	}
	return found, nil
}
func TestLiveComposeWantsUseThePlacedProject(t *testing.T) {
	c, _, m := remoteComposeController(t, &fakeCompose{})
	m.Ingress = hostnameManifest().Ingress
	a := m.Apps["db"]
	a.ProjectName = "placed-project"
	a.Hostnames = hostnameManifest().Apps["db"].Hostnames
	m.Apps["db"] = a
	hs := c.Hosts.(networkHosts)
	var queries []string
	for _, server := range []string{"a", "b"} {
		name := "local-web-2"
		if server == "b" {
			name = "remote-custom"
		}
		hs.by[server] = hostnameInventoryHost{networkHost: hs.by[server].(networkHost), queries: &queries, inventory: map[string][]engine.ComposeContainer{"placed-project": {{ID: "stopped", Service: "web", Name: "stopped-custom", Number: 1, State: "exited", Networks: []string{"net"}}, {ID: "target", Service: "web", Name: name, Number: 2, State: "running", Networks: []string{"net"}}}}}
	}
	for _, server := range []string{"a", "b"} {
		t.Run(server, func(t *testing.T) {
			queries = nil
			a.Placement = onServer(server)
			m.Apps["db"] = a
			got, err := c.liveComposeWants(context.Background(), m, "db", a.Hostnames)
			target := "local-web-2"
			if server == "b" {
				target = "remote-custom"
			}
			want := []RouteWant{{Hostname: "web.example.com", App: "db", Role: "web", Service: "http://" + target + ":80", CustomService: true}}
			if err != nil || !reflect.DeepEqual(got, want) || !slices.Equal(queries, []string{server + " placed-project"}) {
				t.Errorf("live wants %+v, %v, queries %v; want %+v on %s", got, err, queries, want, server)
			}
		})
	}
	h := hs.by["b"].(hostnameInventoryHost)
	h.failure = engine.ErrTransport
	hs.by["b"] = h
	queries = nil
	a.Placement = onServer("b")
	m.Apps["db"] = a
	got, err := c.liveComposeWants(context.Background(), m, "db", a.Hostnames)
	if err == nil || len(got) != 0 || !PublicMessage(err.Error()) || !slices.Equal(queries, []string{"b placed-project"}) {
		t.Errorf("failed remote read returned %+v, %v, queries %v", got, err, queries)
	}
}
func TestLiveComposeWantsRefuseUnusableTargets(t *testing.T) {
	base := engine.ComposeContainer{ID: strings.Repeat("a", 64), Service: "web", Name: "shop-test-db-web-1", State: "running", Number: 1, Networks: []string{"net"}}
	for _, tc := range []struct {
		name  string
		edit  func(*engine.ComposeContainer)
		empty bool
		want  reason.Reason
	}{
		{"stopped only", func(c *engine.ComposeContainer) { c.State = "exited" }, false, errComposeHostnameTarget},
		{"oneoff only", func(c *engine.ComposeContainer) { c.OneOff = true }, false, errComposeHostnameTarget},
		{"empty inventory", func(*engine.ComposeContainer) {}, true, errComposeHostnameTarget},
		{"missing network evidence", func(c *engine.ComposeContainer) { c.Networks = nil }, false, errComposeHostnameTarget},
		{"wrong network", func(c *engine.ComposeContainer) { c.Networks = []string{"other-net"} }, false, errComposeHostnameTarget},
		{"missing canonical name", func(c *engine.ComposeContainer) { c.Name = "" }, false, errComposeHostnameName},
		{"short ID fallback", func(c *engine.ComposeContainer) { c.Name = c.ID[:12] }, false, errComposeHostnameName},
		{"bare service alias", func(c *engine.ComposeContainer) { c.Name = "web" }, false, errComposeHostnameName},
		{"invalid name", func(c *engine.ComposeContainer) { c.Name = "bad/name" }, false, errComposeHostnameName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctr := base
			tc.edit(&ctr)
			docker := newComposeDocker(ctr)
			if tc.empty {
				docker.containers = nil
			}
			c, _ := composeController(t, &fakeCompose{}, docker)
			m := hostnameManifest()
			got, err := c.liveComposeWants(context.Background(), m, "db", m.Apps["db"].Hostnames)
			if !errors.Is(err, tc.want) || len(got) != 0 {
				t.Errorf("unusable target returned %+v, %v; want %q", got, err, tc.want)
			}
		})
	}
	c := &Controller{}
	if got, err := c.liveComposeWants(context.Background(), manifest.Manifest{}, "", nil); err != nil || len(got) != 0 {
		t.Errorf("empty declarations read inventory: %+v %v", got, err)
	}
}

// A route's target is looked up from the connector, where Docker's DNS ignores case and drops a final dot, and where the
// refused names can mean another project's service, the connector itself or nothing.
func TestComposeHostnameTargetNames(t *testing.T) {
	for _, tc := range []struct {
		service, name string
		ok            bool
	}{
		{"web", "web", false},
		{"web", "WEB", false},
		{"web", "Web", false},
		{"web", "web.", false},
		{"web", "WEB.kedgr.", false},
		{"web", "plain.", false},
		{"Web", "web", false},
		{"web", "127.0.0.1", false},
		{"web", "10.0.0.7", false},
		{"web", "127.1", false},
		{"web", "2130706433", false},
		{"web", "localhost", false},
		{"web", "LocalHost", false},
		{"web", "ip6-localhost", false},
		{"web", "IP6-Loopback", false},
		{"web", "web-1", true},
		{"web", "web.internal", true},
		{"web", "web.kedgr", true},
		{"web", "10-web", true},
		{"web", "localhost-web", true},
		{"Web", "shop-web", true},
	} {
		t.Run(tc.service+" as "+tc.name, func(t *testing.T) {
			m := hostnameManifest()
			a := m.Apps["db"]
			a.Hostnames = []manifest.ComposeHostname{{Hostname: "web.example.com", Service: tc.service, Port: 80}}
			m.Apps["db"] = a
			container := servingWeb(tc.name)
			container.ID, container.Service = strings.Repeat("a", 64), tc.service
			c, _ := composeController(t, &fakeCompose{}, newComposeDocker(container))
			raw := strings.Replace(hostnameConfig, `"web":{`, `"`+tc.service+`":{"container_name":"`+tc.name+`",`, 1)
			checked := composeChecked{Config: hostnameConfigOf(t, raw), Plan: ComposePlan{Project: "shop-test-db", Services: []ComposeService{{Name: tc.service, Action: "create"}}}}

			planned, plannedErr := c.plannedComposeWants(context.Background(), composeReq("names", hostnameComposeFile, m), checked)
			live, liveErr := c.liveComposeWants(context.Background(), m, "db", a.Hostnames)
			for _, got := range []struct {
				path  string
				wants []RouteWant
				err   error
			}{{"planned", planned, plannedErr}, {"live", live, liveErr}} {
				if !tc.ok {
					if !errors.Is(got.err, errComposeHostnameName) || len(got.wants) != 0 {
						t.Errorf("%s: wants %+v, %v; want refusal %q", got.path, got.wants, got.err, errComposeHostnameName)
					}
				} else if got.err != nil || len(got.wants) != 1 || got.wants[0].Service != "http://"+tc.name+":80" {
					t.Errorf("%s: wants %+v, %v; want a route to %s", got.path, got.wants, got.err, tc.name)
				}
			}
		})
	}
}
func TestComposeHostnameRefusalsArePublic(t *testing.T) {
	for _, r := range []reason.Reason{errComposeHostnameService, errComposeHostnameReplicas, errComposeHostnameNetwork, errComposeHostnameTarget, errComposeHostnameName} {
		if !PublicMessage(r.Text()) {
			t.Errorf("refusal is not public: %s", r)
		}
		if PublicMessage(r.Text() + ": raw Docker details") {
			t.Errorf("raw details accepted after %s", r)
		}
	}
}

// Network metadata must prove the named cluster network before its ID can authorize a target.
type hostnameNetworkEngine struct {
	*composeDocker
	network engine.Network
	fault   error
}

func (e hostnameNetworkEngine) InspectNetwork(context.Context, string) (engine.Network, error) {
	return e.network, e.fault
}
func TestLiveComposeWantsCheckSharedNetworkIdentity(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network engine.Network
		fault   error
	}{
		{"missing ID", engine.Network{Name: "kedgr"}, nil},
		{"wrong name", engine.Network{ID: "net", Name: "other"}, nil},
		{"invalid ID", engine.Network{ID: "bad/id", Name: "kedgr"}, nil},
		{"read failure", engine.Network{}, errors.New("raw Docker details")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docker := newComposeDocker(engine.ComposeContainer{ID: "container", Service: "web", Name: "canonical", State: "running", Networks: []string{"net"}})
			c, _ := composeController(t, &fakeCompose{}, docker)
			c.Engine = hostnameNetworkEngine{docker, tc.network, tc.fault}
			m := hostnameManifest()
			got, err := c.liveComposeWants(context.Background(), m, "db", m.Apps["db"].Hostnames)
			if !errors.Is(err, errComposeNetwork) || len(got) != 0 {
				t.Errorf("unproven network returned %+v, %v", got, err)
			}
		})
	}
}
