package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

const (
	apiHost     = "api.example.com"
	adminHost   = "admin.example.com"
	downNote    = "app db is skipped: service web has no running container on the shared network; its hostnames are not updated. Start it or deploy the app, then run kedgr ingress apply again"
	releaseNote = "app db is skipped: its applied release does not match the manifest; its hostnames are not updated. Deploy the app, then run kedgr ingress apply again"
)

// skipFixture has two Compose apps, db with the services web and admin, and api with web.
type skipFixture struct {
	*composePublish
	server *projectDocker
}

// projectDocker lists containers by Compose project, so one app can lose its container while the other runs.
type projectDocker struct {
	*composeDocker
	inventory map[string][]engine.ComposeContainer
	failure   error
}

func (d *projectDocker) ComposeContainers(_ context.Context, project string) ([]engine.ComposeContainer, error) {
	if d.failure != nil {
		return nil, d.failure
	}
	found, ok := d.inventory[project]
	if !ok {
		return nil, errors.New("unexpected project " + project)
	}
	return found, nil
}

func newSkipFixture(t *testing.T) *skipFixture {
	t.Helper()
	f := &skipFixture{composePublish: newComposePublish(t, false, webHostname, manifest.ComposeHostname{Hostname: adminHost, Service: "admin", Port: 9090})}
	a := f.m.Apps["db"]
	a.Hostnames = []manifest.ComposeHostname{{Hostname: apiHost, Service: "web", Port: 80}}
	f.m.Apps["api"] = a
	admin := servingWeb("shop-test-db-admin-1")
	admin.ID, admin.Service = "admin", "admin"
	f.server = &projectDocker{composeDocker: f.docker, inventory: map[string][]engine.ComposeContainer{
		"shop-test-db":  {servingWeb(defaultWeb), admin},
		"shop-test-api": {servingWeb("shop-test-api-web-1")},
	}}
	f.c.Hosts = hostOf(f.server)
	return f
}

// release records m as the applied release of app.
func (f *skipFixture) release(id, app string, m manifest.Manifest) {
	f.t.Helper()
	ctx := context.Background()
	raw, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: id, ActorID: "admin", Kind: "deploy", App: app, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		f.t.Fatal(err)
	}
	if err = f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Digest: digestOf(hostnameComposeFile), Manifest: raw}}); err != nil {
		f.t.Fatal(err)
	}
}

// dbWeb is the container of db's service web.
func (f *skipFixture) dbWeb() *engine.ComposeContainer { return &f.server.inventory["shop-test-db"][0] }

func (f *skipFixture) edit(app string, change func(*manifest.App)) {
	a := f.m.Apps[app]
	a.Hostnames = slices.Clone(a.Hostnames)
	change(&a)
	f.m.Apps[app] = a
}

func (f *skipFixture) request(id string, replace bool) Request {
	return Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Manifest: f.m, ReplaceExisting: replace}}
}

func (f *skipFixture) preview(replace bool) Plan {
	f.t.Helper()
	req := f.request("preview", replace)
	req.DryRun = true
	plan, err := f.c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil || plan.Ingress == nil {
		f.t.Fatalf("preview %+v: %v", plan, err)
	}
	return plan
}

func (f *skipFixture) apply(id string, replace bool) state.Operation {
	f.t.Helper()
	op := f.runOn(f.request(id, replace))
	if op.State != "succeeded" {
		f.t.Fatalf("apply %s %s: %s", id, op.State, op.Err)
	}
	return op
}

// applyBoth applies ingress while both apps run.
func (f *skipFixture) applyBoth() {
	f.t.Helper()
	f.m = f.m.Defaulted()
	f.release("release-db", "db", f.m)
	f.release("release-api", "api", f.m)
	f.apply("both", false)
	f.tunnel = f.tunnelOf()
}

// notes are the step events of opID that name a skipped app.
func (f *skipFixture) notes(opID string) []string {
	f.t.Helper()
	events, err := f.store.EventsAfter(context.Background(), opID, 0, 1000)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, e := range events {
		var step api.StepEvent
		if e.Kind == "step" && json.Unmarshal(e.Data, &step) == nil && strings.Contains(step.Step, " is skipped: ") {
			out = append(out, step.Step)
		}
	}
	return out
}

// ruleOf is the tunnel's rules for host as JSON, guards included.
func (f *skipFixture) ruleOf(host string) string {
	f.t.Helper()
	raw, err := json.Marshal(rulesFor(f.tunnelConfig(f.tunnel).Ingress, host))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

// keptState is everything an apply that skips db must leave alone.
type keptState struct {
	Rules   []string
	Records []cloudflare.DNSRecord
	Routes  []state.IngressRoute
	Apps    []state.AccessApplication
	Intents []state.AccessIntent
	Live    []cloudflare.AccessApp
}

func (f *skipFixture) dbState() keptState {
	f.t.Helper()
	ctx := context.Background()
	s := keptState{Routes: f.routes("db")}
	for _, host := range []string{publishHost, adminHost} {
		s.Rules = append(s.Rules, f.ruleOf(host))
		s.Records = append(s.Records, f.managedRecord(host))
	}
	var err error
	if s.Apps, err = f.store.AccessApplications(ctx, "db"); err != nil {
		f.t.Fatal(err)
	}
	if s.Intents, err = f.store.AccessIntents(ctx, "db"); err != nil {
		f.t.Fatal(err)
	}
	for _, a := range s.Apps {
		live, err := f.api.AccessApp(ctx, ingressAccount, a.AppID)
		if err != nil {
			f.t.Fatal(err)
		}
		s.Live = append(s.Live, live)
	}
	return s
}

func (f *skipFixture) unchanged(before keptState) {
	f.t.Helper()
	if after := f.dbState(); !reflect.DeepEqual(before, after) {
		f.t.Fatalf("the skipped app changed:\nbefore %+v\nafter  %+v", before, after)
	}
}

func (f *skipFixture) connectorRelease() string {
	f.t.Helper()
	rel, err := f.store.Applied(context.Background(), manifest.ConnectorAppName)
	if err != nil {
		f.t.Fatal(err)
	}
	return rel.OperationID
}

func TestIngressApplySkipsAComposeAppWithoutAContainer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace bool
	}{{"plain", false}, {"replace existing", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSkipFixture(t)
			f.applyBoth()
			f.dbWeb().State = "exited"
			before := f.dbState()
			// The manifest moves the running service's port and drops the down service's hostname. Neither may reach db's
			// routes, while api's port and the connector's image change.
			f.edit("db", func(a *manifest.App) {
				a.Hostnames = []manifest.ComposeHostname{{Hostname: "new.example.com", Service: "web", Port: 80}, {Hostname: adminHost, Service: "admin", Port: 9091}}
			})
			f.edit("api", func(a *manifest.App) { a.Hostnames[0].Port = 8080 })
			f.m.Ingress.Cloudflare.Image = "cloudflare/cloudflared@sha256:" + strings.Repeat("d", 64)

			plan := f.preview(tc.replace)
			want := []IngressChange{{Hostname: apiHost, App: "api", Role: "web", Route: "change", DNS: "keep", Target: "http://shop-test-api-web-1:8080", Previous: "http://shop-test-api-web-1:80"}}
			if !reflect.DeepEqual(plan.Ingress.Changes, want) || !slices.Equal(plan.Ingress.Notes, []string{downNote}) || len(plan.Blockers) != 0 {
				t.Fatalf("preview changes %+v, notes %q, blockers %q", plan.Ingress.Changes, plan.Ingress.Notes, plan.Blockers)
			}
			f.unchanged(before)

			op := f.apply("skip", tc.replace)
			if got := f.notes(op.ID); !slices.Equal(got, []string{downNote}) {
				t.Fatalf("run notes %q, want %q", got, downNote)
			}
			f.unchanged(before)
			if got := f.ruleOf(apiHost); !strings.Contains(got, "http://shop-test-api-web-1:8080") {
				t.Fatalf("the other app was not applied: %s", got)
			}
			if got := f.connectorRelease(); got != op.ID {
				t.Fatalf("connector release is of operation %s, want %s", got, op.ID)
			}

			// Once the container runs again the apply judges the whole app.
			f.dbWeb().State = "running"
			op = f.apply("again", false)
			if got := f.notes(op.ID); len(got) != 0 {
				t.Fatalf("notes %q after the app is back", got)
			}
			if f.ruleOf(publishHost) != "null" || !strings.Contains(f.ruleOf(adminHost), ":9091") || !strings.Contains(f.ruleOf("new.example.com"), defaultWeb) {
				t.Fatalf("rules %v", describeRules(f.tunnelConfig(f.tunnel)))
			}
		})
	}
}

func TestIngressApplyKeepsAccessOfASkippedApp(t *testing.T) {
	f := newSkipFixture(t)
	family, team := "family", "team"
	access := func(policies map[string]manifest.AccessPolicy) *manifest.CloudflareAccess {
		return &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: policies}
	}
	policies := map[string]manifest.AccessPolicy{family: {Emails: []string{"a@example.com"}}, team: {Emails: []string{"b@example.com"}}}
	f.m.Ingress.Cloudflare.Access = access(policies)
	f.edit("db", func(a *manifest.App) { a.Hostnames[0].Access, a.Hostnames[1].Access = &family, &family })
	f.edit("api", func(a *manifest.App) { a.Hostnames[0].Access = &team })
	f.applyBoth()
	f.dbWeb().State = "exited"
	before := f.dbState()
	if len(before.Live) != 2 || len(before.Intents) != 2 {
		t.Fatalf("db is not protected: %+v", before)
	}
	policy := livePolicyOf(t, f.ingressFixture, f.c.id(), family)
	n := writeCount(f.ingressFixture)

	// The manifest makes db public, drops its policy and shortens the session.
	f.edit("db", func(a *manifest.App) { a.Hostnames[0].Access, a.Hostnames[1].Access = nil, nil })
	session := "24h"
	f.m.Ingress.Cloudflare.Access = access(map[string]manifest.AccessPolicy{team: policies[team]})
	f.m.Ingress.Cloudflare.Access.Session = &session
	if plan := f.preview(false); !slices.Equal(plan.Ingress.Notes, []string{downNote}) || len(plan.Ingress.Changes) != 1 || plan.Ingress.Changes[0].Hostname != apiHost {
		t.Fatalf("preview changes %+v, notes %q", plan.Ingress.Changes, plan.Ingress.Notes)
	}
	op := f.apply("skip", false)
	if got := f.notes(op.ID); !slices.Equal(got, []string{downNote}) {
		t.Fatalf("run notes %q", got)
	}
	f.unchanged(before)
	if got := livePolicyOf(t, f.ingressFixture, f.c.id(), family); !reflect.DeepEqual(got, policy) {
		t.Fatalf("policy %+v, want %+v", got, policy)
	}
	apiApp := liveApps(t, f.ingressFixture)[apiHost]
	// The configuration PUT only moves the applied app's rule ahead of the kept ones.
	if got := writeLog(f.ingressFixture, n); !slices.Equal(got, []string{"app_update:" + apiApp.ID, "config_put:" + f.tunnel}) {
		t.Fatalf("writes %q, want api's application and the rule order", got)
	}
	n = writeCount(f.ingressFixture)
	f.apply("repeat", false)
	if got := writeLog(f.ingressFixture, n); len(got) != 0 {
		t.Fatalf("a repeated apply wrote %q", got)
	}
	if rows, err := f.c.AccessHealth(context.Background()); err != nil || len(rows) != 0 {
		t.Fatalf("Access health %+v: %v", rows, err)
	}
}

func TestIngressApplySkipsAnAppItNeverPublished(t *testing.T) {
	f := newSkipFixture(t)
	f.release("release-db", "db", f.m)
	f.release("release-api", "api", f.m)
	f.dbWeb().State = "exited"
	op := f.apply("first", false)
	f.tunnel = f.tunnelOf()
	if got := f.notes(op.ID); !slices.Equal(got, []string{downNote}) {
		t.Fatalf("run notes %q, want %q", got, downNote)
	}
	f.published(apiHost + "|http://shop-test-api-web-1:80")
	f.managedRecord(apiHost)
	if records, routes := f.cf.Records(f.zone), f.routes("db"); len(records) != 1 || len(routes) != 0 {
		t.Fatalf("records %+v, db routes %+v", records, routes)
	}
}

func TestIngressApplySkipsAReleaseThatDoesNotMatch(t *testing.T) {
	f := newSkipFixture(t)
	f.applyBoth()
	before := f.dbState()
	old := f.m
	old.Network = "elsewhere"
	f.release("old-network", "db", old)
	f.edit("api", func(a *manifest.App) { a.Hostnames[0].Port = 8080 })
	if plan := f.preview(false); !slices.Equal(plan.Ingress.Notes, []string{releaseNote}) || len(plan.Ingress.Changes) != 1 {
		t.Fatalf("preview changes %+v, notes %q", plan.Ingress.Changes, plan.Ingress.Notes)
	}
	if got := f.notes(f.apply("skip", false).ID); !slices.Equal(got, []string{releaseNote}) {
		t.Fatalf("run notes %q, want %q", got, releaseNote)
	}
	f.unchanged(before)
	if got := f.ruleOf(apiHost); !strings.Contains(got, ":8080") {
		t.Fatalf("the other app was not applied: %s", got)
	}
}

// Only a container that is known to be missing skips an app.
func TestIngressApplyStillFailsWhenAnAppCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		fail       func(f *skipFixture)
	}{
		{"server", errComposeUnavailable.Text(), func(f *skipFixture) { f.server.failure = errors.New("raw Docker details") }},
		{"network", errComposeNetwork.Text(), func(f *skipFixture) {
			f.c.Engine = hostnameNetworkEngine{f.docker, engine.Network{}, errors.New("raw Docker details")}
		}},
		{"unusable name", errComposeHostnameName.Text(), func(f *skipFixture) { f.dbWeb().Name = "web" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSkipFixture(t)
			f.applyBoth()
			tc.fail(f)
			before, snapshot := f.dbState(), f.cf.Snapshot()
			op := f.runOn(f.request("unread", false))
			if op.State != "failed" || !strings.Contains(op.Err, tc.want) || len(f.notes(op.ID)) != 0 {
				t.Fatalf("apply %s %q, notes %q; want failure %q", op.State, op.Err, f.notes(op.ID), tc.want)
			}
			f.unchanged(before)
			if !reflect.DeepEqual(snapshot, f.cf.Snapshot()) {
				t.Fatal("a failed read wrote to Cloudflare")
			}
		})
	}
}

func TestIngressApplyDoesNotHandOverASkippedHostname(t *testing.T) {
	f := newSkipFixture(t)
	f.applyBoth()
	f.dbWeb().State = "exited"
	before, snapshot := f.dbState(), f.cf.Snapshot()
	f.edit("db", func(a *manifest.App) { a.Hostnames[0].Hostname = "new.example.com" })
	f.edit("api", func(a *manifest.App) { a.Hostnames[0].Hostname = publishHost })
	conflict := "route " + publishHost + " belongs to app db"
	if plan := f.preview(false); !slices.Equal(plan.Blockers, []string{conflict}) {
		t.Fatalf("blockers %q, want %q", plan.Blockers, conflict)
	}
	if op := f.runOn(f.request("take", false)); op.State != "failed" || op.Err != errIngressConflict.Text() {
		t.Fatalf("apply %s %q, want %q", op.State, op.Err, errIngressConflict)
	}
	f.unchanged(before)
	if !reflect.DeepEqual(snapshot, f.cf.Snapshot()) {
		t.Fatal("a conflict wrote to Cloudflare")
	}
}
