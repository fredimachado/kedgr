package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

const (
	publishHost = "web.example.com"
	defaultWeb  = "shop-test-db-web-1"
)

var webHostname = manifest.ComposeHostname{Hostname: publishHost, Service: "web", Port: 80}

// composePublish is the Compose app db of project shop on one controller, local or placed on server b, with the ingress
// fixture's Cloudflare account and store. up leaves inventory up running on db's server.
type composePublish struct {
	*ingressFixture
	c       *Controller
	runner  *fakeCompose
	docker  *composeDocker // the inventory of db's server
	agent   *composeDocker // the agent's own inventory, which a remote db never reads
	m       manifest.Manifest
	up      []engine.ComposeContainer
	outside *atomic.Int32
	tunnel  string
}

func newComposePublish(t *testing.T, remote bool, hosts ...manifest.ComposeHostname) *composePublish {
	t.Helper()
	runner := &fakeCompose{config: hostnameConfig, hashes: hostnameHashes, ps: []string{psWeb}}
	docker := newComposeDocker()
	p := &composePublish{runner: runner, docker: docker, agent: docker}
	var m manifest.Manifest
	if remote {
		p.c, _, m = remoteComposeController(t, runner)
		hs := p.c.Hosts.(networkHosts)
		b := hs.by["b"].(networkHost)
		p.agent = b.composeDocker
		b.composeDocker = docker
		hs.by["b"] = b
	} else {
		p.c, _ = composeController(t, runner, docker)
		m = composeApp(false)
	}
	p.ingressFixture = newIngressFixtureWithStore(t, p.c.Store)
	p.c.Project = m.Project
	p.c.CloudflareURL = p.ctrl.CloudflareURL
	var tries atomic.Int32
	p.outside = &tries
	p.c.Outside = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		tries.Add(1)
		return nil, errors.New("no network in tests")
	})}
	p.c.outsidePause = time.Millisecond
	m.Ingress = &manifest.Ingress{Cloudflare: &manifest.Cloudflare{AccountID: ingressAccount, APITokenSecret: ingressSecret, Image: "cloudflare/cloudflared@sha256:" + strings.Repeat("c", 64)}}
	off := false
	a := m.Apps["db"]
	a.Hostnames = hosts
	a.Deploy.Verify = &off
	m.Apps["db"] = a
	p.m = m
	p.up = []engine.ComposeContainer{servingWeb(defaultWeb)}
	runner.onUp = func(context.Context) { docker.containers = slices.Clone(p.up) }
	return p
}

func servingWeb(name string) engine.ComposeContainer {
	return engine.ComposeContainer{ID: "web", Name: name, Service: "web", State: "running", Number: 1, ConfigHash: "hash-0000000000000001", Networks: []string{"net"}}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// seedIngress records applied managed ingress, as an apply would leave it: a tunnel, the stored state and a connector
// release. dns false keeps DNS records out of it.
func (p *composePublish) seedIngress(dns bool) {
	p.t.Helper()
	ctx := context.Background()
	p.tunnel = p.cf.AddTunnel(p.m.TunnelName(p.c.Environment), true)
	op, _, err := p.store.Admit(ctx, state.Admission{RequestID: "seed-tunnel", ActorID: "admin", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		p.t.Fatal(err)
	}
	if err = p.store.SetIngress(ctx, op.ID, state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: p.tunnel, TunnelName: p.m.TunnelName(p.c.Environment), DNS: dns}); err != nil {
		p.t.Fatal(err)
	}
	if err = p.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		p.t.Fatal(err)
	}
	p.seedConnector()
	p.calls.reset()
}

// seedConnector records a connector release, whose manifest names the connector app as an apply records it.
func (p *composePublish) seedConnector() {
	p.t.Helper()
	ctx := context.Background()
	op, _, err := p.store.Admit(ctx, state.Admission{RequestID: "seed-connector", ActorID: "admin", Kind: "deploy", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		p.t.Fatal(err)
	}
	raw := json.RawMessage(`{"project":"shop","network":"kedgr","apps":{"ingress":{"kind":"image","image":"cloudflare/cloudflared","roles":{"connector":{}}}}}`)
	if err = p.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: manifest.ConnectorAppName, Digest: "digest-connector", Manifest: raw}}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *composePublish) req(id string) Request {
	return composeReq(id, hostnameComposeFile, p.m)
}

func (p *composePublish) deploy(id string) state.Operation {
	p.t.Helper()
	return p.runOn(p.req(id))
}

// runOn admits req on the Compose controller as an administrator and waits for it.
func (p *composePublish) runOn(req Request) state.Operation {
	p.t.Helper()
	op, _, err := admit(p.t, p.c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		p.t.Fatal(err)
	}
	return waitOperation(p.t, p.c, op.ID)
}

func (p *composePublish) withHosts(hosts ...manifest.ComposeHostname) {
	a := p.m.Apps["db"]
	a.Hostnames = hosts
	p.m.Apps["db"] = a
}

// published fails unless the tunnel holds exactly the given hostname|target rules, before the catch-all.
func (p *composePublish) published(rules ...string) {
	p.t.Helper()
	want := []string{}
	for _, r := range rules {
		host, target, _ := strings.Cut(r, "|")
		want = append(want, host+"||"+target)
	}
	want = append(want, "||http_status:404")
	if got := describeRules(p.tunnelConfig(p.tunnel)); !slices.Equal(got, want) {
		p.t.Fatalf("tunnel rules %v, want %v", got, want)
	}
}

// managedRecord fails unless hostname has exactly one proxied CNAME, marked as the environment's, to the tunnel.
func (p *composePublish) managedRecord(hostname string) cloudflare.DNSRecord {
	p.t.Helper()
	var found []cloudflare.DNSRecord
	for _, r := range p.cf.Records(p.zone) {
		if r.Name == hostname {
			found = append(found, r)
		}
	}
	if len(found) != 1 || found[0].Type != "CNAME" || !found[0].Proxied || found[0].Content != cloudflare.TunnelTarget(p.tunnel) || found[0].Comment != cloudflare.RecordComment(scope.ID{Project: "shop", Environment: p.c.Environment}) {
		p.t.Fatalf("records of %s: %+v", hostname, found)
	}
	return found[0]
}

// tunnelOf is the ID of the environment's tunnel in the fake account.
func (p *composePublish) tunnelOf() string {
	p.t.Helper()
	tunnel, err := p.api.FindTunnel(context.Background(), ingressAccount, p.m.TunnelName(p.c.Environment))
	if err != nil || tunnel == nil {
		p.t.Fatalf("tunnel %+v %v", tunnel, err)
	}
	return tunnel.ID
}

func (p *composePublish) routes(app string) []state.IngressRoute {
	p.t.Helper()
	routes, err := p.store.IngressRoutes(context.Background(), app)
	if err != nil {
		p.t.Fatal(err)
	}
	return routes
}

func verifyEvents(t *testing.T, s *state.Store, opID string) []api.VerifyEvent {
	t.Helper()
	events, err := s.EventsAfter(context.Background(), opID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []api.VerifyEvent
	for _, e := range events {
		if e.Kind != "verify" {
			continue
		}
		var v api.VerifyEvent
		if err := json.Unmarshal(e.Data, &v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestComposeDryRunPlansIngressWithoutWriting(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		p := newComposePublish(t, false, webHostname)
		p.seedIngress(true)
		ctx := context.Background()
		history, err := p.store.History(ctx, "db")
		if err != nil {
			t.Fatal(err)
		}
		snapshot := p.cf.Snapshot()
		req := p.req("preview")
		req.DryRun = true
		plan, err := p.c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
		if err != nil {
			t.Fatal(err)
		}
		want := []IngressChange{{Hostname: publishHost, App: "db", Role: "web", Route: "add", DNS: "add", Target: "http://" + defaultWeb + ":80"}}
		if plan.Ingress == nil || !reflect.DeepEqual(plan.Ingress.Changes, want) || len(plan.Blockers) != 0 || plan.Compose == nil {
			t.Fatalf("plan ingress %+v, blockers %q, want changes %+v", plan.Ingress, plan.Blockers, want)
		}
		if calls := p.calls.all(); len(calls) != 0 || !reflect.DeepEqual(snapshot, p.cf.Snapshot()) || p.runner.upRuns() != 0 {
			t.Fatalf("dry run wrote: %v, up %d", calls, p.runner.upRuns())
		}
		if _, err := p.store.OperationForRequest(ctx, "preview"); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("dry run recorded an operation: %v", err)
		}
		if after, err := p.store.History(ctx, "db"); err != nil || !reflect.DeepEqual(history, after) {
			t.Fatalf("dry run changed history: %+v %v", after, err)
		}
	})
	t.Run("held", func(t *testing.T) {
		p := newComposePublish(t, false, webHostname, manifest.ComposeHostname{Hostname: "a.example.com", Service: "web", Port: 81})
		req := p.req("preview-held")
		req.DryRun = true
		plan, err := p.c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			hostnamesHeld("web"),
			"hostname a.example.com: service web, target http://" + defaultWeb + ":81",
			"hostname web.example.com: service web, target http://" + defaultWeb + ":80",
		}
		if plan.Ingress != nil || len(plan.Blockers) != 0 || !slices.Equal(plan.Notes, want) {
			t.Fatalf("held plan ingress %+v, blockers %q, notes %q; want notes %q", plan.Ingress, plan.Blockers, plan.Notes, want)
		}
		if calls := p.calls.all(); len(calls) != 0 || p.cf.ConfigPuts != 0 || p.cf.RecordWrites != 0 {
			t.Fatalf("held dry run wrote: %v", calls)
		}
	})
}

func TestComposeDeployPublishesAfterReadiness(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remote bool
		custom string
	}{
		{"local default", false, ""},
		{"local custom", false, "custom-web"},
		{"remote default", true, ""},
		{"remote custom", true, "custom-web"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComposePublish(t, tc.remote, webHostname)
			name := defaultWeb
			if tc.custom != "" {
				p.runner.config = strings.Replace(hostnameConfig, `"image":`, `"container_name":"`+tc.custom+`","image":`, 1)
				name = tc.custom
			}
			p.up = []engine.ComposeContainer{servingWeb(name)}
			p.seedIngress(true)
			p.runner.ps = []string{psWeb0, psWeb}
			var hold []string
			p.runner.onPS = func(_ context.Context, poll int) error {
				// The first poll sees web still starting: the readiness hold. Nothing may reach Cloudflare before it ends.
				if poll == 1 {
					hold = append(hold, p.calls.all()...)
				}
				return nil
			}
			op := p.deploy("publish")
			if op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			if p.runner.psRuns() < 2 || len(hold) != 0 {
				t.Fatalf("%d polls; Cloudflare writes during the readiness hold: %v", p.runner.psRuns(), hold)
			}
			target := "http://" + name + ":80"
			p.published(publishHost + "|" + target)
			record := p.managedRecord(publishHost)
			routes := p.routes("db")
			if len(routes) != 1 || routes[0].Service != target || routes[0].Role != "web" || routes[0].DNSRecordID != record.ID || !routes[0].RouteCreated || !routes[0].DNSCreated {
				t.Fatalf("routes %+v", routes)
			}
			if len(p.agent.containers) != 0 && tc.remote {
				t.Fatal("the remote fixture's agent inventory holds containers")
			}
		})
	}
}

func TestComposeIngressConflictStopsBeforeUp(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		seed       func(p *composePublish)
	}{
		{"conflicting rule", errIngressConflict.Text(), func(p *composePublish) {
			cfg, _ := json.Marshal(cloudflare.TunnelConfig{Ingress: []cloudflare.Rule{{Hostname: publishHost, Service: "http://elsewhere:80"}, {Service: "http_status:404"}}})
			p.cf.SetConfig(p.tunnel, cfg)
		}},
		{"foreign managed record", errIngressConflict.Text(), func(p *composePublish) {
			p.cf.AddRecord(p.zone, cloudflare.DNSRecord{Type: "CNAME", Name: publishHost, Content: cloudflare.TunnelTarget(p.tunnel), Proxied: true, Comment: cloudflare.RecordComment(scope.ID{Project: "shop", Environment: "elsewhere"})})
		}},
		{"changed account", errIngressChanged.Text(), func(p *composePublish) {
			p.m.Ingress.Cloudflare.AccountID = "another"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComposePublish(t, false, webHostname)
			p.seedIngress(true)
			tc.seed(p)
			snapshot := p.cf.Snapshot()
			ctx := context.Background()
			req := p.req("preview")
			req.DryRun = true
			plan, err := p.c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
			if err != nil || len(plan.Blockers) == 0 {
				t.Fatalf("preview %+v %v, want a blocker", plan, err)
			}
			op := p.deploy("conflict")
			if op.State != "failed" || op.Err != tc.want || op.NoReturn != "" {
				t.Fatalf("deploy %s %q (no return %q), want failure %q before the source boundary", op.State, op.Err, op.NoReturn, tc.want)
			}
			if p.runner.upRuns() != 0 || len(p.docker.containers) != 0 {
				t.Fatal("the project changed despite the conflict")
			}
			if calls := p.calls.all(); len(calls) != 0 || !reflect.DeepEqual(snapshot, p.cf.Snapshot()) {
				t.Fatalf("writes after a conflict: %v", calls)
			}
			if _, err := p.store.Applied(ctx, "db"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("release recorded: %v", err)
			}
		})
	}
}

func TestComposeBeforeIngressPublishesAtApply(t *testing.T) {
	const twoServices = `{"services":{"admin":{"image":"alpine:3.20","networks":{"env":null}},"web":{"image":"alpine:3.20","networks":{"env":null}}},"networks":{"env":{"name":"kedgr","external":true}}}`
	hosts := []manifest.ComposeHostname{
		{Hostname: "c.example.com", Service: "web", Port: 80},
		{Hostname: "b.example.com", Service: "admin", Port: 9090},
		{Hostname: "a.example.com", Service: "web", Port: 80},
	}
	for _, tc := range []struct {
		name            string
		storedConnector bool
	}{{"nothing stored", false}, {"connector not applied", true}} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComposePublish(t, false, hosts...)
			p.runner.config, p.runner.hashes = twoServices, "admin hash-0000000000000002\nweb hash-0000000000000001\n"
			admin := servingWeb("shop-test-db-admin-1")
			admin.ID, admin.Service, admin.ConfigHash = "admin", "admin", "hash-0000000000000002"
			p.up = append(p.up, admin)
			p.runner.ps = []string{psWeb + "\n" + strings.Replace(psWeb, `"Service":"web"`, `"Service":"admin"`, 1)}
			a := p.m.Apps["db"]
			a.Deploy.Verify = nil
			p.m.Apps["db"] = a
			p.m.Apps["later"] = manifest.App{Kind: "compose", File: "later.yml", Hostnames: []manifest.ComposeHostname{{Hostname: "later.example.com", Service: "web", Port: 80}}}
			if tc.storedConnector {
				// A failed connector rollout leaves the ingress state stored and no connector release.
				ctx := context.Background()
				op, _, err := p.store.Admit(ctx, state.Admission{RequestID: "failed-apply", ActorID: "admin", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				if err = p.store.SetIngress(ctx, op.ID, state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: p.cf.AddTunnel(p.m.TunnelName(p.c.Environment), true), TunnelName: p.m.TunnelName(p.c.Environment), DNS: true}); err != nil {
					t.Fatal(err)
				}
				if err = p.store.Finish(ctx, op.ID, failedAt(stepDeployRollout, reason.Fixed(reason.RolloutFailedCleanedUp))); err != nil {
					t.Fatal(err)
				}
				p.calls.reset()
			}
			op := p.deploy("held")
			if op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			want := []api.VerifyEvent{
				{Role: "admin", Check: "ingress", Status: "warn", Step: hostnamesHeld("admin")},
				{Role: "web", Check: "ingress", Status: "warn", Step: hostnamesHeld("web")},
			}
			if got := verifyEvents(t, p.store, op.ID); !reflect.DeepEqual(got, want) {
				t.Fatalf("verify events %+v, want %+v", got, want)
			}
			if calls := p.calls.all(); len(calls) != 0 || p.outside.Load() != 0 {
				t.Fatalf("held deploy wrote %v and made %d outside requests", calls, p.outside.Load())
			}
			applied, err := p.store.Applied(context.Background(), "db")
			if err != nil {
				t.Fatal(err)
			}
			release, err := manifest.DecodeRelease(applied.Manifest, true)
			if err != nil || !reflect.DeepEqual(release.Apps["db"].Hostnames, hosts) {
				t.Fatalf("release hostnames %+v %v", release.Apps["db"].Hostnames, err)
			}
			wants, skipped, err := p.c.wantsFor(context.Background(), p.m)
			wantRoutes := []RouteWant{
				{Hostname: "a.example.com", App: "db", Role: "web", Service: "http://" + defaultWeb + ":80"},
				{Hostname: "b.example.com", App: "db", Role: "admin", Service: "http://shop-test-db-admin-1:9090"},
				{Hostname: "c.example.com", App: "db", Role: "web", Service: "http://" + defaultWeb + ":80"},
			}
			if err != nil || len(skipped) != 0 || !reflect.DeepEqual(wants, wantRoutes) {
				t.Fatalf("apply wants %+v, skips %+v, %v, want %+v", wants, skipped, err, wantRoutes)
			}
			if op := p.runOn(Request{DeployRequest: api.DeployRequest{RequestID: "apply", Kind: "ingress", Manifest: p.m}}); op.State != "succeeded" {
				t.Fatalf("apply %s: %s", op.State, op.Err)
			}
			p.tunnel = p.tunnelOf()
			p.published("a.example.com|http://"+defaultWeb+":80", "b.example.com|http://shop-test-db-admin-1:9090", "c.example.com|http://"+defaultWeb+":80")
			for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
				p.managedRecord(host)
			}
			if routes := p.routes("later"); len(routes) != 0 || p.outside.Load() != 0 {
				t.Fatalf("the undeployed app has routes %+v; %d outside requests", routes, p.outside.Load())
			}
		})
	}
}

// hostnameStore is an inventory host that records each project it is asked for.
type hostnameStore struct {
	networkHost
	mu        *sync.Mutex
	inventory map[string][]engine.ComposeContainer
	queries   *[]string
	failure   *error
}

func (h hostnameStore) ComposeContainers(_ context.Context, project string) ([]engine.ComposeContainer, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	*h.queries = append(*h.queries, h.server+" "+project)
	if *h.failure != nil {
		return nil, *h.failure
	}
	return h.inventory[project], nil
}

func TestComposeIngressApplyUsesAppliedPlacement(t *testing.T) {
	p := newComposePublish(t, true, webHostname)
	p.seedIngress(true)
	ctx := context.Background()
	hs := p.c.Hosts.(networkHosts)
	var mu sync.Mutex
	var queries []string
	var failure error
	hs.by["b"] = hostnameStore{networkHost: hs.by["b"].(networkHost), mu: &mu, queries: &queries, failure: &failure, inventory: map[string][]engine.ComposeContainer{
		"shop-test-db": {servingWeb("remote-web")},
	}}
	// The running release: db on b, project shop-test-db, publishing web.example.com, with its owned route.
	raw, err := json.Marshal(p.m)
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := p.store.Admit(ctx, state.Admission{RequestID: "seed-db", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.store.SetIngressRoute(ctx, op.ID, state.IngressRoute{Hostname: publishHost, App: "db", Role: "web", Service: "http://remote-web:80", RouteCreated: true}); err != nil {
		t.Fatal(err)
	}
	if err = p.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(hostnameComposeFile), Manifest: raw}}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(cloudflare.TunnelConfig{Ingress: []cloudflare.Rule{{Hostname: publishHost, Service: "http://remote-web:80"}, {Service: "http_status:404"}}})
	p.cf.SetConfig(p.tunnel, cfg)
	plan := func(m manifest.Manifest) Plan {
		t.Helper()
		mu.Lock()
		queries = nil
		mu.Unlock()
		got, err := p.c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", DryRun: true, Manifest: m}})
		if err != nil || got.Ingress == nil {
			t.Fatalf("ingress plan %+v %v", got, err)
		}
		return got
	}
	changes := func(p Plan) []string {
		var out []string
		for _, ch := range p.Ingress.Changes {
			out = append(out, ch.Hostname+" "+ch.Route+" "+ch.Target)
		}
		return out
	}

	// The submitted manifest renames the hostname and moves the unrolled app to a with another project.
	moved := p.m
	moved.Apps = maps.Clone(p.m.Apps)
	a := moved.Apps["db"]
	a.Placement = onServer("a")
	a.ProjectName = "elsewhere"
	a.Hostnames = []manifest.ComposeHostname{{Hostname: "new.example.com", Service: "web", Port: 80}}
	moved.Apps["db"] = a
	got := plan(moved)
	if want := []string{"new.example.com add http://remote-web:80", "web.example.com remove "}; !slices.Equal(changes(got), want) || !slices.Equal(queries, []string{"b shop-test-db"}) {
		t.Fatalf("changes %q after lookups %q, want %q from b's running project", changes(got), queries, want)
	}

	// Without hostnames nothing is looked up, and the last route goes.
	bare := p.m
	bare.Apps = maps.Clone(p.m.Apps)
	a = bare.Apps["db"]
	a.Hostnames = nil
	bare.Apps["db"] = a
	if got := plan(bare); !slices.Equal(changes(got), []string{"web.example.com remove "}) || len(queries) != 0 {
		t.Fatalf("changes %q after lookups %q", changes(got), queries)
	}

	// A deployed app the manifest omits keeps its route.
	omitted := p.m
	omitted.Apps = map[string]manifest.App{"other": {Kind: "compose", File: "other.yml", Placement: onServer("a")}}
	if got := plan(omitted); len(got.Ingress.Changes) != 0 || len(queries) != 0 || !slices.Contains(got.Ingress.Notes, "app db is deployed but not in the manifest; run kedgr remove db") {
		t.Fatalf("omitted app plan %+v after lookups %q", got.Ingress, queries)
	}

	// A failed read of b's inventory stops the apply before anything is written, and never empties the desired set.
	mu.Lock()
	failure = engine.ErrTransport
	mu.Unlock()
	snapshot := p.cf.Snapshot()
	routes := p.routes("")
	failed := p.runOn(Request{DeployRequest: api.DeployRequest{RequestID: "apply", Kind: "ingress", Manifest: p.m}})
	if failed.State != "failed" || !PublicMessage(failed.Err) {
		t.Fatalf("apply %s %q, want a public failure", failed.State, failed.Err)
	}
	if calls := p.calls.all(); len(calls) != 0 || !reflect.DeepEqual(snapshot, p.cf.Snapshot()) || !reflect.DeepEqual(routes, p.routes("")) {
		t.Fatalf("a failed inventory read wrote %v", calls)
	}
}

func TestComposePublishFailureKeepsRelease(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
		fail func(p *composePublish)
	}{
		{"config put", errIngressPublish.Text(), func(p *composePublish) { p.cf.FailRequests("PUT", "/accounts/", http.StatusInternalServerError) }},
		{"inventory after readiness", errComposeHostnameTarget.Text(), func(p *composePublish) { p.up[0].Networks = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComposePublish(t, false, webHostname)
			a := p.m.Apps["db"]
			a.Deploy.Verify = nil
			p.m.Apps["db"] = a
			// The sticky protection flag is stored apart from the release, so it is checked on its own.
			p.m.Protected = true
			p.seedIngress(true)
			tc.fail(p)
			ctx := context.Background()
			op := p.deploy("late-failure")
			if op.State != "failed" || op.Err != tc.want {
				t.Fatalf("deploy %s %q, want failure %q", op.State, op.Err, tc.want)
			}
			applied, err := p.store.Applied(ctx, "db")
			if err != nil || applied.OperationID != op.ID || applied.Digest != digestOf(hostnameComposeFile) {
				t.Fatalf("applied %+v %v, want the failed operation's release", applied, err)
			}
			if _, stored, err := p.store.Settings(ctx); err != nil || !stored {
				t.Fatalf("settings stored %v %v", stored, err)
			}
			if protected, err := p.store.Protected(ctx); err != nil || !protected {
				t.Fatalf("protected %v %v, want the failed operation's protection kept", protected, err)
			}
			if _, err := p.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("environment still locked: %v", err)
			}
			if p.runner.upRuns() != 1 || len(p.docker.containers) != 1 || p.outside.Load() != 0 {
				t.Fatalf("up %d, containers %+v, outside requests %d", p.runner.upRuns(), p.docker.containers, p.outside.Load())
			}
			if routes := p.routes("db"); len(routes) != 0 {
				t.Fatalf("routes %+v", routes)
			}
			// Repair: the cause is gone, and the next deploy publishes.
			p.cf.ClearFailures()
			p.up = []engine.ComposeContainer{servingWeb(defaultWeb)}
			p.docker.containers = slices.Clone(p.up)
			off := false
			a = p.m.Apps["db"]
			a.Deploy.Verify = &off
			p.m.Apps["db"] = a
			if op := p.deploy("repair"); op.State != "succeeded" {
				t.Fatalf("repair %s: %s", op.State, op.Err)
			}
			p.published(publishHost + "|http://" + defaultWeb + ":80")
		})
	}
}

func TestComposeRedeployAndRollbackReconcileHostnames(t *testing.T) {
	p := newComposePublish(t, false, webHostname)
	p.seedIngress(true)
	ctx := context.Background()
	seedOwnedRoute(t, p.ingressFixture, state.IngressRoute{Hostname: "other.example.com", App: "other", Role: "web", Service: "http://other:80", RouteCreated: true})
	other := cloudflare.Rule{Hostname: "other.example.com", Service: "http://other:80"}
	cfg, _ := json.Marshal(cloudflare.TunnelConfig{Ingress: []cloudflare.Rule{other, {Service: "http_status:404"}}})
	p.cf.SetConfig(p.tunnel, cfg)
	target := "http://" + defaultWeb + ":80"

	if op := p.deploy("add"); op.State != "succeeded" {
		t.Fatalf("add %s: %s", op.State, op.Err)
	}
	p.published(publishHost+"|"+target, "other.example.com|http://other:80")
	record := p.managedRecord(publishHost)
	first := p.routes("db")
	added, err := p.store.Applied(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}

	puts, writes := p.cf.ConfigPuts, p.cf.RecordWrites
	if op := p.deploy("keep"); op.State != "succeeded" {
		t.Fatalf("keep %s: %s", op.State, op.Err)
	}
	if p.cf.ConfigPuts != puts || p.cf.RecordWrites != writes || !reflect.DeepEqual(first, p.routes("db")) {
		t.Fatalf("an unchanged redeploy wrote: configurations %d->%d, records %d->%d, routes %+v", puts, p.cf.ConfigPuts, writes, p.cf.RecordWrites, p.routes("db"))
	}

	p.withHosts(manifest.ComposeHostname{Hostname: publishHost, Service: "web", Port: 8080})
	if op := p.deploy("port"); op.State != "succeeded" {
		t.Fatalf("port %s: %s", op.State, op.Err)
	}
	p.published(publishHost+"|http://"+defaultWeb+":8080", "other.example.com|http://other:80")
	if again := p.managedRecord(publishHost); again.ID != record.ID {
		t.Fatalf("the port change replaced the record: %s -> %s", record.ID, again.ID)
	}

	p.withHosts()
	if op := p.deploy("drop"); op.State != "succeeded" {
		t.Fatalf("drop %s: %s", op.State, op.Err)
	}
	p.published("other.example.com|http://other:80")
	if records := p.cf.Records(p.zone); len(records) != 0 {
		t.Fatalf("records after the last hostname went: %+v", records)
	}
	if routes := p.routes(""); len(routes) != 1 || routes[0].App != "other" {
		t.Fatalf("routes %+v, want only the other app's", routes)
	}

	back := Request{DeployRequest: api.DeployRequest{RequestID: "rollback", App: "db", Kind: "rollback", TargetRelease: added.ID}}
	op, _, err := admit(t, p.c, ctx, Actor{ID: "admin", Admin: true}, back)
	if err != nil {
		t.Fatal(err)
	}
	if op = waitOperation(t, p.c, op.ID); op.State != "succeeded" {
		t.Fatalf("rollback %s: %s", op.State, op.Err)
	}
	p.published(publishHost+"|"+target, "other.example.com|http://other:80")
	p.managedRecord(publishHost)

	t.Run("dns off", func(t *testing.T) {
		p := newComposePublish(t, false, webHostname)
		p.seedIngress(false)
		if op := p.deploy("no-dns"); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		p.published(publishHost + "|" + target)
		if records := p.cf.Records(p.zone); len(records) != 0 || p.cf.RecordWrites != 0 {
			t.Fatalf("DNS off wrote records %+v", records)
		}
		if routes := p.routes("db"); len(routes) != 1 || routes[0].DNSRecordID != "" || routes[0].ZoneID != "" {
			t.Fatalf("routes %+v", routes)
		}
	})
}

func TestComposeAdoptionPublishesWithoutUp(t *testing.T) {
	adopt := func(p *composePublish, id string) state.Operation {
		p.t.Helper()
		req := p.req(id)
		req.Adopt = true
		return p.runOn(req)
	}
	t.Run("unchanged", func(t *testing.T) {
		p := newComposePublish(t, false, webHostname)
		p.seedIngress(true)
		p.docker.containers = []engine.ComposeContainer{servingWeb("adopted-web")}
		if op := adopt(p, "adopt"); op.State != "succeeded" {
			t.Fatalf("adoption %s: %s", op.State, op.Err)
		}
		if p.runner.upRuns() != 0 {
			t.Fatal("adoption ran up")
		}
		p.published(publishHost + "|http://adopted-web:80")
		p.managedRecord(publishHost)
	})
	t.Run("differing", func(t *testing.T) {
		p := newComposePublish(t, false, webHostname)
		p.seedIngress(true)
		changed := servingWeb("adopted-web")
		changed.ConfigHash = "hash-other"
		p.docker.containers = []engine.ComposeContainer{changed}
		if op := adopt(p, "adopt"); op.State != "failed" {
			t.Fatalf("differing adoption %s: %s", op.State, op.Err)
		}
		if calls := p.calls.all(); len(calls) != 0 || p.runner.upRuns() != 0 {
			t.Fatalf("differing adoption wrote %v", calls)
		}
	})
	t.Run("handoff start", func(t *testing.T) {
		p := newComposePublish(t, false, webHostname)
		p.seedIngress(true)
		// A rule another app's operator wrote makes any publish of db a conflict. A handoff start publishes nothing, so it
		// neither stops on it nor writes.
		cfg, _ := json.Marshal(cloudflare.TunnelConfig{Ingress: []cloudflare.Rule{{Hostname: publishHost, Service: "http://elsewhere:80"}, {Service: "http_status:404"}}})
		p.cf.SetConfig(p.tunnel, cfg)
		ctx := context.Background()
		req := p.req("start").forHandoff(nil)
		op, _, err := p.store.Admit(ctx, state.Admission{RequestID: req.RequestID, ActorID: "admin", Kind: handoffStartKind, App: req.App, PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		out := p.c.runCompose(ctx, op, Actor{ID: "admin", Admin: true}, req, true)
		if err := p.store.Finish(ctx, op.ID, out); err != nil {
			t.Fatal(err)
		}
		if out.State != "succeeded" {
			t.Fatalf("handoff start %s: %s", out.State, out.Public.Category().Text())
		}
		if calls := p.calls.all(); len(calls) != 0 || len(verifyEvents(t, p.store, op.ID)) != 0 {
			t.Fatalf("handoff start did ingress work: %v", calls)
		}
	})
}

// outsideAnswers answers each outside request with status, in memory, and counts them by host.
type outsideAnswers struct {
	mu     sync.Mutex
	status map[string]int
	asked  map[string]int
}

func (o *outsideAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.asked[r.URL.Host]++
	code := o.status[r.URL.Host]
	h := http.Header{}
	if code == http.StatusMovedPermanently {
		h.Set("Location", "https://elsewhere.example.com/")
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

func TestComposeOutsideChecks(t *testing.T) {
	app := manifest.App{Kind: "compose", Hostnames: []manifest.ComposeHostname{
		{Hostname: "web-b.example.com", Service: "web", Port: 80},
		{Hostname: "admin.example.com", Service: "admin", Port: 81},
		{Hostname: "web-a.example.com", Service: "web", Port: 80},
	}}
	synctest.Test(t, func(t *testing.T) {
		s := openStore(t)
		answers := &outsideAnswers{status: map[string]int{"web-b.example.com": 200, "admin.example.com": 301, "web-a.example.com": 503}, asked: map[string]int{}}
		c := &Controller{Store: s, Outside: &http.Client{Transport: answers}}
		ctx := t.Context()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "verify", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c.verifyComposeHostnames(ctx, op.ID, app)
		if elapsed := time.Since(start); elapsed != time.Duration(outsideTries-1)*outsidePauseDefault {
			t.Errorf("checks took %v, want %d pauses of %v", elapsed, outsideTries-1, outsidePauseDefault)
		}
		want := []api.VerifyEvent{
			{Role: "admin", Check: "outside", Status: "ok", Step: "role admin: https://admin.example.com answers with status 301 from outside"},
			{Role: "web", Check: "outside", Status: "ok", Step: "role web: https://web-b.example.com answers with status 200 from outside"},
			{Role: "web", Check: "outside", Status: "warn", Step: "role web: https://web-a.example.com answers with status 503 from outside; the route or the app is not ready"},
		}
		if got := verifyEvents(t, s, op.ID); !reflect.DeepEqual(got, want) {
			t.Errorf("events %+v, want %+v", got, want)
		}
		if !reflect.DeepEqual(answers.asked, map[string]int{"web-b.example.com": 1, "admin.example.com": 1, "web-a.example.com": outsideTries}) {
			t.Errorf("requests %v", answers.asked)
		}
		off := false
		app.Deploy.Verify = &off
		answers.asked = map[string]int{}
		c.verifyComposeHostnames(ctx, op.ID, app)
		if len(answers.asked) != 0 {
			t.Errorf("verify: false made requests %v", answers.asked)
		}
		if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
	})

	// A deploy whose outside check fails still succeeds: the release serves.
	p := newComposePublish(t, false, webHostname)
	a := p.m.Apps["db"]
	a.Deploy.Verify = nil
	p.m.Apps["db"] = a
	p.seedIngress(true)
	op := p.deploy("warned")
	if op.State != "succeeded" || p.outside.Load() != outsideTries {
		t.Fatalf("deploy %s %q after %d outside requests", op.State, op.Err, p.outside.Load())
	}
	events := verifyEvents(t, p.store, op.ID)
	if len(events) != 1 || events[0].Check != "outside" || events[0].Status != "warn" || events[0].Role != "web" {
		t.Fatalf("events %+v", events)
	}

	// A blocked Compose plan refuses before publishCheck with the typed blocker code and never touches Cloudflare.
	bp := newComposePublish(t, false, webHostname)
	bp.seedIngress(false)
	bp.runner.config = strings.ReplaceAll(hostnameConfig, `"image":"alpine:3.20"`, `"image":"alpine:3.20","ports":[{"published":"8080","host_ip":"0.0.0.0"}]`)
	blockedOp := bp.deploy("blocked-publish")
	wantPort := reason.ComposePort("web", "8080")
	if blockedOp.State != "failed" || blockedOp.Err != wantPort.Text() || blockedOp.Reason != wantPort.Text() || blockedOp.Public.Category().Code() != reason.ComposePublicPort {
		t.Fatalf("blocked publish op = %+v, want failed %q (%q)", blockedOp, wantPort.Text(), reason.ComposePublicPort)
	}
	if bp.runner.upRuns() != 0 {
		t.Fatalf("blocked publish ran compose up %d times", bp.runner.upRuns())
	}
}
