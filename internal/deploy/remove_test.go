package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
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

type serviceDeleteDeadlineEngine struct {
	*positiveEngine
	deadline time.Time
}

func (e *serviceDeleteDeadlineEngine) DeleteService(ctx context.Context, id string) error {
	e.deadline, _ = ctx.Deadline()
	return e.positiveEngine.DeleteService(ctx, id)
}

func TestDeleteBoundServiceSetsCommitDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &serviceDeleteDeadlineEngine{positiveEngine: &positiveEngine{spec: json.RawMessage(`{"Name":"svc"}`)}}
		c := Controller{Store: openStore(t), Engine: e, Hosts: hostOf(e)}
		started := time.Now()
		if err := c.deleteBoundService(t.Context(), state.Intent{Name: "svc", ServiceID: "id"}); err != nil {
			t.Fatal(err)
		}
		if e.deadline.IsZero() {
			t.Fatal("service delete has no deadline")
		}
		if budget := e.deadline.Sub(started); budget != 30*time.Second {
			t.Fatalf("service delete budget = %v, want 30s", budget)
		}
	})
}

// volumeDocker is the Docker fake of a removal test: the services of the ingress fixture, plus named volumes. A volume
// whose state is "busy" is held by a container, so Docker refuses to remove it.
type volumeDocker struct {
	*loggedEngine
	mu       sync.Mutex
	volumes  map[string]string // name -> "" when free, "busy" when a container holds it
	removed  []string
	onDelete func(id string)
}

func (d *volumeDocker) DeleteService(ctx context.Context, id string) error {
	if d.onDelete != nil {
		d.onDelete(id)
	}
	d.calls.add("service delete " + id)
	return d.loggedEngine.DeleteService(ctx, id)
}

func (d *volumeDocker) VolumeExists(_ context.Context, name string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.volumes[name]
	return ok, nil
}

func (d *volumeDocker) RemoveVolume(_ context.Context, name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	state, ok := d.volumes[name]
	switch {
	case !ok:
		return &engine.StatusError{Code: 404}
	case state == "busy":
		return &engine.StatusError{Code: 409}
	}
	delete(d.volumes, name)
	d.removed = append(d.removed, name)
	d.calls.add("volume remove " + name)
	return nil
}

// removeApps is the apps block of a two-role image app whose web role publishes the given hostnames and whose worker
// role keeps its data in the named volume demo-test_data.
func removeApps(hostnames ...string) string {
	return `"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":` + webRole(hostnames...) + `,"worker":{"health":{"test":["CMD","true"]},"volumes":["data:/data"]}}}}`
}

// removeFixture is an environment with managed ingress applied and api deployed with two roles. api.example.com has a
// record Kedgr created; b.example.com had a matching record before Kedgr came, which it adopted.
type removeFixture struct {
	*ingressFixture
	docker   *volumeDocker
	m        manifest.Manifest
	tunnelID string
	adopted  string // the adopted record's ID
}

func newRemoveFixture(t *testing.T) *removeFixture {
	t.Helper()
	return newRemoveFixtureWithStore(t, openStore(t))
}

func newRemoveFixtureWithStore(t *testing.T, s *state.Store) *removeFixture {
	t.Helper()
	previous := removeVolumeWait
	removeVolumeWait = 50 * time.Millisecond
	t.Cleanup(func() { removeVolumeWait = previous })
	f := newIngressFixtureWithStore(t, s)
	docker := &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{"demo-test_data": ""}}
	f.ctrl.Engine = docker
	f.ctrl.Hosts = hostOf(docker)
	m := withIngress(t, removeApps("api.example.com", "b.example.com"))
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	adopted := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "b.example.com", Content: cloudflare.TunnelTarget(tunnelID), Proxied: true, Comment: teamComment})
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	return &removeFixture{ingressFixture: f, docker: docker, m: m, tunnelID: tunnelID, adopted: adopted}
}

func (f *removeFixture) remove(requestID string, mutate func(*Request)) state.Operation {
	f.t.Helper()
	req := Request{DeployRequest: api.DeployRequest{RequestID: requestID, Kind: "remove", App: "api"}}
	if mutate != nil {
		mutate(&req)
	}
	return f.run(req)
}

func (f *removeFixture) services() []string {
	var names []string
	for _, n := range []string{"demo-test-api-web", "demo-test-api-worker"} {
		if _, err := f.docker.InspectService(context.Background(), n); err == nil {
			names = append(names, n)
		}
	}
	return names
}

// steps lists the step texts an operation reported.
func steps(t *testing.T, s *state.Store, opID string) []string {
	t.Helper()
	events, err := s.EventsAfter(context.Background(), opID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range events {
		var data struct {
			Step string `json:"step"`
		}
		if ev.Kind == "step" && json.Unmarshal(ev.Data, &data) == nil && data.Step != "" {
			out = append(out, data.Step)
		}
	}
	return out
}

func hasStep(list []string, want string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, want) })
}

func TestRemoveDeletesServicesRoutesAndStateAndKeepsVolumesAndHistory(t *testing.T) {
	f := newRemoveFixture(t)
	ctx := context.Background()
	if got := f.services(); !reflect.DeepEqual(got, []string{"demo-test-api-web", "demo-test-api-worker"}) {
		t.Fatalf("services before %v", got)
	}
	op := f.remove("remove", nil)
	if op.State != "succeeded" || op.Kind != "remove" || op.App != "api" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if got := f.services(); len(got) != 0 {
		t.Fatalf("services left: %v", got)
	}
	if got := describeRules(f.tunnelConfig(f.tunnelID)); !reflect.DeepEqual(got, []string{"||http_status:404"}) {
		// b.example.com had no rule before Kedgr, so Kedgr created both rules and both go.
		t.Fatalf("rules %v", got)
	}
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].ID != f.adopted || records[0].Comment != teamComment {
		t.Fatalf("the created record goes and the adopted one stays as it was: %+v", records)
	}
	if routes, err := f.store.IngressRoutes(ctx, ""); err != nil || len(routes) != 0 {
		t.Fatalf("routes %+v %v", routes, err)
	}
	if _, err := f.store.Applied(ctx, "api"); err == nil {
		t.Fatal("api is still applied")
	}
	if b, err := f.store.Bindings(ctx, "api"); err != nil || len(b) != 0 {
		t.Fatalf("bindings %+v %v", b, err)
	}
	if h, err := f.store.History(ctx, "api"); err != nil || len(h) != 1 {
		t.Fatalf("history is kept: %+v %v", h, err)
	}
	if len(f.docker.removed) != 0 || f.docker.volumes["demo-test_data"] != "" {
		t.Fatalf("volumes are deleted only on request: removed %v", f.docker.removed)
	}
	got := steps(t, f.store, op.ID)
	for _, want := range []string{"deleted service demo-test-api-web", "deleted service demo-test-api-worker", "kept volume demo-test_data"} {
		if !hasStep(got, want) {
			t.Fatalf("no step %q in %v", want, got)
		}
	}
	if f.docker.calls.index("service delete") < 0 {
		t.Fatalf("calls %v", f.docker.calls.all())
	}
}

func TestRemoveJournalsEachServiceBeforeDeletingIt(t *testing.T) {
	f := newRemoveFixtureWithStore(t, openDurableStore(t))
	ctx := context.Background()
	var journaled [][]string
	f.docker.onDelete = func(id string) {
		active, err := f.store.Active(ctx)
		if err != nil {
			t.Errorf("no active operation: %v", err)
			return
		}
		intents, err := f.store.Intents(ctx, active.ID)
		if err != nil {
			t.Errorf("intents: %v", err)
			return
		}
		var ids []string
		for _, i := range intents {
			if i.Kind == "remove_service" && len(i.Before) > 0 {
				ids = append(ids, i.ServiceID)
			}
		}
		journaled = append(journaled, ids)
		if !slices.Contains(ids, id) {
			t.Errorf("service %s deleted before its intent was journaled (%v)", id, ids)
		}
	}
	op := f.remove("journal", nil)
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if len(journaled) != 2 {
		t.Fatalf("deletions %v", journaled)
	}
	intents, err := f.store.Intents(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, i := range intents {
		if i.Kind != "remove_service" || i.Phase != "finished" {
			t.Fatalf("intent %+v", i)
		}
		names = append(names, i.Name)
	}
	if !reflect.DeepEqual(names, []string{"demo-test-api-web", "demo-test-api-worker"}) {
		t.Fatalf("intents %v", names)
	}
}

func TestRemoveDryRunListsEverythingAndChangesNothing(t *testing.T) {
	f := newRemoveFixture(t)
	ctx := context.Background()
	before := f.cf.Snapshot()
	plan, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "api", DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	r := plan.Remove
	if r == nil || r.App != "api" || r.Kind != "image" || len(r.Blockers) != 0 {
		t.Fatalf("plan %+v", plan)
	}
	if !reflect.DeepEqual(r.Services, []string{"demo-test-api-web", "demo-test-api-worker"}) {
		t.Fatalf("services %v", r.Services)
	}
	if len(r.Volumes) != 0 || !reflect.DeepEqual(r.KeptVolumes, []string{"demo-test_data"}) {
		t.Fatalf("volumes %v kept %v", r.Volumes, r.KeptVolumes)
	}
	want := map[string][2]string{"api.example.com": {"remove", "remove"}, "b.example.com": {"remove", "release"}}
	if len(r.Ingress) != len(want) {
		t.Fatalf("ingress %+v", r.Ingress)
	}
	for _, ch := range r.Ingress {
		if w := want[ch.Hostname]; ch.Route != w[0] || ch.DNS != w[1] {
			t.Fatalf("%s: route %s dns %s, want %v", ch.Hostname, ch.Route, ch.DNS, w)
		}
	}
	withVolumes, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "api", Volumes: true, DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	if v := withVolumes.Remove; !reflect.DeepEqual(v.Volumes, []string{"demo-test_data"}) || len(v.KeptVolumes) != 0 {
		t.Fatalf("with --volumes %+v", v)
	}
	if got := f.services(); len(got) != 2 {
		t.Fatalf("a dry run deleted services: %v", got)
	}
	if !reflect.DeepEqual(f.cf.Snapshot(), before) {
		t.Fatal("a dry run changed Cloudflare")
	}
	if _, err = f.store.Applied(ctx, "api"); err != nil {
		t.Fatalf("a dry run forgot the app: %v", err)
	}
	if routes, err := f.store.IngressRoutes(ctx, "api"); err != nil || len(routes) != 2 {
		t.Fatalf("routes %+v %v", routes, err)
	}
}

func TestRemoveDeletesVolumesOnlyWhenAsked(t *testing.T) {
	f := newRemoveFixture(t)
	op := f.remove("volumes", func(r *Request) { r.Volumes = true })
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if !reflect.DeepEqual(f.docker.removed, []string{"demo-test_data"}) {
		t.Fatalf("removed volumes %v", f.docker.removed)
	}
	if !hasStep(steps(t, f.store, op.ID), "removed volume demo-test_data") {
		t.Fatalf("steps %v", steps(t, f.store, op.ID))
	}
	// The volume goes only after the services that mounted it.
	calls := f.docker.calls.all()
	last := -1
	for i, c := range calls {
		if strings.HasPrefix(c, "service delete") {
			last = i
		}
	}
	if vol := f.docker.calls.index("volume remove demo-test_data"); last < 0 || vol < last {
		t.Fatalf("the volume must go after the services: %v", calls)
	}
}

func TestRemoveKeepsAndReportsAVolumeAnotherContainerStillUses(t *testing.T) {
	f := newRemoveFixture(t)
	f.docker.volumes["demo-test_data"] = "busy"
	op := f.remove("busy", func(r *Request) { r.Volumes = true })
	if op.State != "succeeded" {
		t.Fatalf("a busy volume does not fail the removal: %s: %s", op.State, op.Err)
	}
	if len(f.docker.removed) != 0 {
		t.Fatalf("removed %v", f.docker.removed)
	}
	if !hasStep(steps(t, f.store, op.ID), "kept volume demo-test_data: in use by another container") {
		t.Fatalf("steps %v", steps(t, f.store, op.ID))
	}
	if got := f.services(); len(got) != 0 {
		t.Fatalf("services %v", got)
	}
}

func TestRemoveNeverTouchesAVolumeTheAppDoesNotName(t *testing.T) {
	f := newRemoveFixture(t)
	f.docker.volumes["other"] = ""
	if op := f.remove("others", func(r *Request) { r.Volumes = true }); op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if _, ok := f.docker.volumes["other"]; !ok || !reflect.DeepEqual(f.docker.removed, []string{"demo-test_data"}) {
		t.Fatalf("removed %v", f.docker.removed)
	}
}

func TestRemoveTwiceIsHarmless(t *testing.T) {
	f := newRemoveFixture(t)
	if op := f.remove("first", nil); op.State != "succeeded" {
		t.Fatalf("first %s: %s", op.State, op.Err)
	}
	before := f.cf.Snapshot()
	f.calls.reset()
	op := f.remove("second", nil)
	if op.State != "succeeded" {
		t.Fatalf("second %s: %s", op.State, op.Err)
	}
	if !reflect.DeepEqual(f.cf.Snapshot(), before) || f.calls.count("service delete") != 0 {
		t.Fatalf("a second removal changed something: %v", f.calls.all())
	}
	if !hasStep(steps(t, f.store, op.ID), "already removed") {
		t.Fatalf("steps %v", steps(t, f.store, op.ID))
	}
}

func TestRemoveOfAnAppThatNeverRanIsRefused(t *testing.T) {
	f := newRemoveFixture(t)
	req := Request{DeployRequest: api.DeployRequest{RequestID: "never", Kind: "remove", App: "ghost"}}
	if _, _, err := admit(t, f.ctrl, context.Background(), Actor{ID: "admin", Admin: true}, req); !errors.Is(err, errRemoveNotDeployed) {
		t.Fatalf("admit: %v", err)
	}
	req.DryRun = true
	if _, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); !errors.Is(err, errRemoveNotDeployed) {
		t.Fatalf("plan: %v", err)
	}
}

func TestRemoveRefusesTheConnectorApp(t *testing.T) {
	f := newRemoveFixture(t)
	ctx := context.Background()
	want := errRemoveConnector
	req := Request{DeployRequest: api.DeployRequest{RequestID: "connector", Kind: "remove", App: "ingress"}}
	if _, _, err := admit(t, f.ctrl, ctx, Actor{ID: "admin", Admin: true}, req); !errors.Is(err, want) {
		t.Fatalf("admit: %v", err)
	}
	req.DryRun = true
	if _, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, req); !errors.Is(err, want) {
		t.Fatalf("plan: %v", err)
	}
	if f.connectorMissing() {
		t.Fatal("the connector was removed")
	}
}

// userIngressRelease is what a release of a user's own app named ingress stored before the name was reserved. Connector lets
// a test deploy it like the connector's own manifest, past the refusal of a submitted one; no stored release keeps the flag.
func userIngressRelease(t *testing.T, raw string) manifest.Manifest {
	t.Helper()
	m, err := manifest.DecodeRelease([]byte(raw), true)
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

func TestRemoveTakesDownAUsersOwnAppNamedIngress(t *testing.T) {
	f := newIngressFixture(t)
	ctx := t.Context()
	docker := &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{"demo-test_data": ""}}
	f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
	m := userIngressRelease(t, `{"project":"demo","network":"overlay","apps":{"ingress":{"kind":"image","image":"ghcr.io/acme/proxy","roles":{"web":{"health":{"test":["CMD","true"]}},"worker":{"health":{"test":["CMD","true"]},"volumes":["data:/data"]}}}}}`)
	if op := f.deploy("deploy", "ingress", "ghcr.io/acme/proxy@sha256:"+strings.Repeat("1", 64), m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	remove := func(id string, volumes bool) state.Operation {
		t.Helper()
		return f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "remove", App: "ingress", Volumes: volumes}})
	}

	plan, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "ingress", DryRun: true}})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	services := []string{"demo-test-ingress-web", "demo-test-ingress-worker"}
	if got := slices.Sorted(slices.Values(plan.Remove.Services)); !slices.Equal(got, services) || !slices.Equal(plan.Remove.KeptVolumes, []string{"demo-test_data"}) || len(plan.Remove.Blockers) != 0 {
		t.Fatalf("plan %+v", plan.Remove)
	}

	if op := remove("remove", false); op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	for _, name := range services {
		if _, err := docker.InspectService(ctx, name); !serviceMissing(err) {
			t.Fatalf("service %s is left: %v", name, err)
		}
	}
	if _, err := f.store.Applied(ctx, "ingress"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ingress is still applied: %v", err)
	}
	if b, err := f.store.Bindings(ctx, "ingress"); err != nil || len(b) != 0 {
		t.Fatalf("bindings %+v %v", b, err)
	}
	if h, err := f.store.History(ctx, "ingress"); err != nil || len(h) != 1 {
		t.Fatalf("history is kept: %+v %v", h, err)
	}

	again := remove("again", false)
	if again.State != "succeeded" || !hasStep(steps(t, f.store, again.ID), "app ingress is already removed") {
		t.Fatalf("again %s: %s %v", again.State, again.Err, steps(t, f.store, again.ID))
	}
	if len(docker.removed) != 0 {
		t.Fatalf("volumes are deleted only on request: %v", docker.removed)
	}
	if op := remove("volumes", true); op.State != "succeeded" || !slices.Equal(docker.removed, []string{"demo-test_data"}) {
		t.Fatalf("remove the kept volume %s: %s, removed %v", op.State, op.Err, docker.removed)
	}
}

func TestRemoveBringsDownAUsersOwnComposeAppNamedIngress(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
	runner.onDown = func(engine.ComposeRun) { docker.containers = nil }
	c, s := composeControllerWithStore(t, runner, docker, openStore(t))
	recordRelease(t, s, "ingress", `{"project":"shop","network":"overlay","apps":{"ingress":{"kind":"compose","file":"compose.yaml"}}}`)

	op, _, err := admit(t, c, t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "remove", Kind: "remove", App: "ingress"}})
	if err != nil {
		t.Fatal(err)
	}
	if op = waitOperation(t, c, op.ID); op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if runs := downRuns(runner); len(runs) != 1 || runs[0].Project != "shop-test-ingress" {
		t.Fatalf("down runs %+v", runs)
	}
	if _, err := s.Applied(t.Context(), "ingress"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ingress is still applied: %v", err)
	}
}

// recordRelease records raw as the applied release of app.
func recordRelease(t *testing.T, s *state.Store, app, raw string) {
	t.Helper()
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "record-" + app, ActorID: "admin", Kind: "deploy", App: app, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Digest: "digest-" + app, Manifest: json.RawMessage(raw)}}); err != nil {
		t.Fatal(err)
	}
}

// A release is the user's own only when its stored manifest proves it. Anything else keeps the refusal, because removing the
// connector takes every public hostname down.
func TestRemoveRefusesWhatMayBeTheConnector(t *testing.T) {
	const (
		user  = `"apps":{"ingress":{"kind":"image","image":"ghcr.io/acme/proxy","roles":{"web":{}}}}`
		block = `"ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared:2026.11.0"}}`
	)
	apply := func(t *testing.T, f *ingressFixture, id string, m manifest.Manifest) {
		t.Helper()
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Manifest: m}}); op.State != "succeeded" {
			t.Fatalf("%s %s: %s", id, op.State, op.Err)
		}
	}
	stored := func(raw string) func(*testing.T, *ingressFixture) {
		return func(t *testing.T, f *ingressFixture) { recordRelease(t, f.store, "ingress", raw) }
	}
	for name, setup := range map[string]func(*testing.T, *ingressFixture){
		"applied connector": func(t *testing.T, f *ingressFixture) { apply(t, f, "apply", ingressManifest(t, "")) },
		"applied connector with a placement": func(t *testing.T, f *ingressFixture) {
			creq, err := connectorRequest(ingressManifest(t, `,"placement":{"every_server":true}`), Request{}, ingressEnv, true)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(creq.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			recordRelease(t, f.store, "ingress", string(raw))
		},
		"connector applied over a user's own app": func(t *testing.T, f *ingressFixture) {
			recordRelease(t, f.store, "ingress", `{"project":"demo","network":"overlay",`+user+`}`)
			apply(t, f, "apply", ingressManifest(t, ""))
		},
		"connector removed earlier": func(t *testing.T, f *ingressFixture) {
			apply(t, f, "apply", ingressManifest(t, ""))
			apply(t, f, "take down", plainManifest(t))
		},
		"never deployed":                func(*testing.T, *ingressFixture) {},
		"unreadable manifest":           stored(`{"project":"demo","network":"overlay","unknown":true,` + user + `}`),
		"manifest without the app":      stored(`{"project":"demo","network":"overlay",` + apiApp(false) + `}`),
		"manifest with managed ingress": stored(`{"project":"demo","network":"overlay",` + block + `,` + user + `}`),
	} {
		t.Run(name, func(t *testing.T) {
			f := newIngressFixture(t)
			setup(t, f)
			admin := Actor{ID: "admin", Admin: true}
			req := Request{DeployRequest: api.DeployRequest{RequestID: "remove", Kind: "remove", App: "ingress"}}
			if _, _, err := admit(t, f.ctrl, t.Context(), admin, req); !errors.Is(err, errRemoveConnector) {
				t.Fatalf("admit: %v", err)
			}
			req.DryRun = true
			if _, err := f.ctrl.Plan(t.Context(), admin, req); !errors.Is(err, errRemoveConnector) {
				t.Fatalf("plan: %v", err)
			}
		})
	}
}

func TestRemoveNeedsAnAdministrator(t *testing.T) {
	f := newRemoveFixture(t)
	ctx := context.Background()
	if _, _, err := admit(t, f.ctrl, ctx, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "ci", Kind: "remove", App: "api"}}); !errors.Is(err, errRemoveAdmin) {
		t.Fatalf("admit: %v", err)
	}
	if _, err := f.ctrl.Plan(ctx, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "api", DryRun: true}}); !errors.Is(err, errRemoveAdmin) {
		t.Fatalf("plan: %v", err)
	}
	if got := f.services(); len(got) != 2 {
		t.Fatalf("services %v", got)
	}
}

func TestRemoveRefusesAServiceThatIsNotTheBoundOne(t *testing.T) {
	f := newRemoveFixture(t)
	// Someone replaced the service behind the binding.
	f.bound.mu.Lock()
	for i := range f.bound.services {
		if specName(f.bound.services[i].Spec) == "demo-test-api-web" {
			f.bound.services[i].ID = "somebody-elses"
		}
	}
	f.bound.mu.Unlock()
	op := f.remove("foreign", nil)
	if op.State != "failed" || op.Err != "bound service ownership changed" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if got := f.services(); len(got) != 2 {
		t.Fatalf("nothing may be deleted when one service is not Kedgr's: %v", got)
	}
	if _, err := f.store.Applied(context.Background(), "api"); err != nil {
		t.Fatalf("the app must stay applied: %v", err)
	}
	if routes, _ := f.store.IngressRoutes(context.Background(), "api"); len(routes) != 2 {
		t.Fatalf("routes must stay: %+v", routes)
	}
}

func TestRemoveToleratesAServiceThatIsAlreadyGone(t *testing.T) {
	f := newRemoveFixture(t)
	if err := f.docker.DeleteService(context.Background(), idOf(t, f, "demo-test-api-worker")); err != nil {
		t.Fatal(err)
	}
	op := f.remove("partial", nil)
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if got := f.services(); len(got) != 0 {
		t.Fatalf("services %v", got)
	}
}

func idOf(t *testing.T, f *removeFixture, name string) string {
	t.Helper()
	live, err := f.docker.InspectService(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return live.ID
}

func TestRecoveryFinishesAnInterruptedRemoval(t *testing.T) {
	f := newRemoveFixtureWithStore(t, openDurableStore(t))
	ctx := context.Background()
	web, worker := idOf(t, f, "demo-test-api-web"), idOf(t, f, "demo-test-api-worker")
	live, err := f.docker.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	// The process stopped after journaling both deletions and deleting the first one.
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "remove", App: "api", PublicRequest: json.RawMessage(`{"app":"api"}`)})
	if err != nil {
		t.Fatal(err)
	}
	for ordinal, b := range []struct{ role, name, id string }{{"web", "demo-test-api-web", web}, {"worker", "demo-test-api-worker", worker}} {
		i := state.Intent{Ordinal: ordinal + 1, Kind: "remove_service", Role: b.role, Name: b.name, ServiceID: b.id, Before: live.Spec, Desired: json.RawMessage(`{}`)}
		if err = f.store.RecordIntent(ctx, op.ID, i); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.docker.DeleteService(ctx, web); err != nil {
		t.Fatal(err)
	}
	if err = f.ctrl.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.services(); len(got) != 0 {
		t.Fatalf("recovery must finish the deletion: %v", got)
	}
	got, err := f.store.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" || got.Err != "remove interrupted; run remove again" {
		t.Fatalf("operation %+v %v", got, err)
	}
	if _, err = f.store.Active(ctx); err == nil {
		t.Fatal("the lock must be released")
	}
	// The app stays applied, so the operator can run remove again to finish the rest.
	if again := f.remove("again", nil); again.State != "succeeded" {
		t.Fatalf("remove again %s: %s", again.State, again.Err)
	}
	if _, err = f.store.Applied(ctx, "api"); err == nil {
		t.Fatal("api is still applied after the second removal")
	}
}

func TestRecoveryLeavesAServiceItDoesNotRecognise(t *testing.T) {
	f := newRemoveFixtureWithStore(t, openDurableStore(t))
	ctx := context.Background()
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "remove", App: "api", PublicRequest: json.RawMessage(`{"app":"api"}`)})
	if err != nil {
		t.Fatal(err)
	}
	live, _ := f.docker.InspectService(ctx, "demo-test-api-web")
	if err = f.store.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 1, Kind: "remove_service", Role: "web", Name: "demo-test-api-web", ServiceID: "an-older-id", Before: live.Spec, Desired: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = f.ctrl.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.services(); len(got) != 2 {
		t.Fatalf("a service with another ID must be left alone: %v", got)
	}
	if got, _ := f.store.Operation(ctx, op.ID); got.State != "interrupted" || got.Err != "remove interrupted; run remove again" {
		t.Fatalf("operation %+v", got)
	}
}

func TestRemovedAppsImagesBecomePrunable(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	seed := func(requestID, app, digest, id string) {
		op, _, err := s.Admit(ctx, state.Admission{RequestID: requestID, ActorID: "a", Kind: "deploy", App: app, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.RecordImageAcquired(ctx, fallbackNodeID, digest, id); err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Digest: digest, Manifest: []byte(`{"apps":{"` + app + `":{}}}`)}}); err != nil {
			t.Fatal(err)
		}
	}
	seed("kept", "web", "web-digest", "id-web")
	seed("gone", "api", "api-digest", "id-api")
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "forget", ActorID: "a", Kind: "remove", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ForgetApp(ctx, op.ID, "api"); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	f := &pruneEngine{runtimeEngine: &runtimeEngine{}, images: []engine.InventoryImage{{ID: "id-web", RepoDigests: []string{"web-digest"}}, {ID: "id-api", RepoDigests: []string{"api-digest"}}}}
	c := Controller{Store: s, Engine: f, Hosts: hostOf(f)}
	prune, _, err := s.Admit(ctx, state.Admission{RequestID: "prune", ActorID: "a", Kind: "prune", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	out := c.runOperation(ctx, prune, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
	if out.State != "succeeded" || !reflect.DeepEqual(f.removed, []string{"api-digest"}) {
		t.Fatalf("the removed app's image is prunable and the deployed app's is not: %v removed %v", out, f.removed)
	}
}

// Compose apps.

// downDocker is the Compose fake's Docker: containers and volumes that the fake runner's down removes.
func composeRemoveFixture(t *testing.T, stateful bool) (*Controller, *state.Store, *fakeCompose, *composeDocker) {
	t.Helper()
	return composeRemoveFixtureWithStore(t, stateful, openStore(t))
}

func composeRemoveFixtureWithStore(t *testing.T, stateful bool, store *state.Store) (*Controller, *state.Store, *fakeCompose, *composeDocker) {
	t.Helper()
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
	docker.projectVolumes = []string{"shop-test-db_data"}
	runner.onDown = func(r engine.ComposeRun) {
		docker.containers = nil
		if down, ok := r.Command.(engine.ComposeDown); ok && down.Volumes {
			docker.projectVolumes = nil
		}
	}
	c, s := composeControllerWithStore(t, runner, docker, store)
	m := composeApp(stateful)
	op, _, err := admit(t, c, context.Background(), Actor{ID: "ci", Admin: true}, composeReq("deploy", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("deploy %s: %s", got.State, got.Err)
	}
	return c, s, runner, docker
}

func removeCompose(t *testing.T, c *Controller, s *state.Store, id string, admin bool, mutate func(*Request)) state.Operation {
	t.Helper()
	req := Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "remove", App: "db"}}
	if mutate != nil {
		mutate(&req)
	}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: admin}, req)
	if err != nil {
		t.Fatal(err)
	}
	return waitOperation(t, c, op.ID)
}

func downRuns(r *fakeCompose) []engine.ComposeRun {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []engine.ComposeRun
	for _, run := range r.runs {
		if run.Args()[0] == "down" {
			out = append(out, run)
		}
	}
	return out
}

func TestRemoveComposeBringsTheProjectDownAndKeepsItsVolumes(t *testing.T) {
	c, s, runner, _ := composeRemoveFixture(t, false)
	project := "shop-test-db"
	if _, err := os.Stat(c.composeDir(project)); err != nil {
		t.Fatalf("the project directory is missing before the removal: %v", err)
	}
	op := removeCompose(t, c, s, "remove", true, nil)
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	runs := downRuns(runner)
	if len(runs) != 1 || !reflect.DeepEqual(runs[0].Args(), []string{"down", "--remove-orphans"}) || runs[0].Dir != c.composeDir(project) || runs[0].NoFiles || runs[0].Project != project {
		t.Fatalf("down runs %+v", runs)
	}
	if _, err := os.Stat(c.composeDir(project)); !os.IsNotExist(err) {
		t.Fatalf("the project directory must go: %v", err)
	}
	if _, err := s.Applied(context.Background(), "db"); err == nil {
		t.Fatal("db is still applied")
	}
	if h, _ := s.History(context.Background(), "db"); len(h) != 1 {
		t.Fatalf("history %+v", h)
	}
	if got := steps(t, s, op.ID); !hasStep(got, "brought down Compose project shop-test-db") || !hasStep(got, "kept volume shop-test-db_data") {
		t.Fatalf("steps %v", got)
	}
}

func TestRemoveComposeWithVolumesAddsTheFlag(t *testing.T) {
	c, s, runner, _ := composeRemoveFixture(t, false)
	op := removeCompose(t, c, s, "remove", true, func(r *Request) { r.Volumes = true })
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	runs := downRuns(runner)
	if len(runs) != 1 || !reflect.DeepEqual(runs[0].Args(), []string{"down", "--remove-orphans", "--volumes"}) {
		t.Fatalf("down runs %+v", runs)
	}
}

func TestRemoveStatefulComposeNeedsAllowRecreate(t *testing.T) {
	c, s, runner, _ := composeRemoveFixture(t, true)
	op := removeCompose(t, c, s, "refused", true, nil)
	if op.State != "failed" || op.Err != "removing stateful app db needs --allow-recreate" {
		t.Fatalf("remove %s: %q", op.State, op.Err)
	}
	if op.Public.Category().Code() != reason.ComposeStatefulRemoveFlag || op.Public.Reason().Code() != reason.ComposeStatefulRemoveFlag {
		t.Fatalf("remove Public = (%q, %q), want (%q, %q)", op.Public.Category().Code(), op.Public.Reason().Code(), reason.ComposeStatefulRemoveFlag, reason.ComposeStatefulRemoveFlag)
	}
	if len(downRuns(runner)) != 0 {
		t.Fatal("compose ran for a refused removal")
	}
	if _, err := os.Stat(c.composeDir("shop-test-db")); err != nil {
		t.Fatalf("the project directory must stay: %v", err)
	}
	if _, err := s.Applied(context.Background(), "db"); err != nil {
		t.Fatalf("the app must stay applied: %v", err)
	}
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "db", DryRun: true}})
	if err != nil || plan.Remove == nil || !reflect.DeepEqual(plan.Remove.Blockers, []string{"removing stateful app db needs --allow-recreate"}) {
		t.Fatalf("plan %+v %v", plan.Remove, err)
	}
	op = removeCompose(t, c, s, "allowed", true, func(r *Request) { r.AllowRecreate = true })
	if op.State != "succeeded" {
		t.Fatalf("remove with --allow-recreate %s: %s", op.State, op.Err)
	}
	if len(downRuns(runner)) != 1 {
		t.Fatalf("down runs %+v", downRuns(runner))
	}
}

func TestRemoveComposeWithoutItsProjectFilesBringsTheProjectDownByName(t *testing.T) {
	c, s, runner, _ := composeRemoveFixture(t, false)
	if err := os.RemoveAll(c.composeDir("shop-test-db")); err != nil {
		t.Fatal(err)
	}
	op := removeCompose(t, c, s, "remove", true, func(r *Request) { r.Volumes = true })
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	runs := downRuns(runner)
	if len(runs) != 1 || !runs[0].NoFiles || runs[0].Project != "shop-test-db" || !reflect.DeepEqual(runs[0].Args(), []string{"down", "--remove-orphans", "--volumes"}) {
		t.Fatalf("down runs %+v", runs)
	}
	if _, err := os.Stat(runs[0].Dir); !os.IsNotExist(err) {
		t.Fatalf("the throwaway directory must go: %v", err)
	}
}

func TestRemoveComposePlanListsServicesAndVolumes(t *testing.T) {
	c, _, runner, _ := composeRemoveFixture(t, false)
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "db", Volumes: true, DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	r := plan.Remove
	if r == nil || r.Kind != "compose" || r.Project != "shop-test-db" || !reflect.DeepEqual(r.Services, []string{"database"}) || !reflect.DeepEqual(r.Volumes, []string{"shop-test-db_data"}) || len(r.KeptVolumes) != 0 || len(r.Blockers) != 0 {
		t.Fatalf("plan %+v", r)
	}
	if len(downRuns(runner)) != 0 {
		t.Fatal("a dry run ran compose down")
	}
}

func TestRemoveComposeFailureKeepsTheAppAndItsFiles(t *testing.T) {
	c, s, runner, _ := composeRemoveFixture(t, false)
	runner.downErr = errors.New("compose could not run")
	op := removeCompose(t, c, s, "remove", true, nil)
	if op.State != "failed" || op.Err != errRemoveCompose.Text() {
		t.Fatalf("remove %s: %q", op.State, op.Err)
	}
	if _, err := os.Stat(c.composeDir("shop-test-db")); err != nil {
		t.Fatalf("the project directory must stay so the removal can be repeated: %v", err)
	}
	if _, err := s.Applied(context.Background(), "db"); err != nil {
		t.Fatalf("the app must stay applied: %v", err)
	}
}

func TestRecoveryLeavesInterruptedComposeDownForAnotherRemoval(t *testing.T) {
	c, s, runner, docker := composeRemoveFixtureWithStore(t, false, openDurableStore(t))
	ctx := context.Background()
	// The process stopped after journaling the down and before it finished.
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "remove", App: "db", PublicRequest: json.RawMessage(`{"app":"db","volumes":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 1, Kind: composeDownKind, Name: "shop-test-db", Desired: json.RawMessage(`{"project":"shop-test-db","volumes":true}`)}); err != nil {
		t.Fatal(err)
	}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	runs := downRuns(runner)
	if len(runs) != 0 || len(docker.containers) == 0 {
		t.Fatalf("recovery ran down: %+v", runs)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" || got.Err != errRemoveInterrupted.Text() {
		t.Fatalf("operation %+v %v", got, err)
	}
	// The app is still applied, so the removal can be run again to finish.
	if _, err = s.Applied(ctx, "db"); err != nil {
		t.Fatalf("applied: %v", err)
	}
}

// setServiceLabels replaces the labels of a fixture service, at the service and at its tasks.
func setServiceLabels(t *testing.T, f *removeFixture, name string, labels map[string]string) {
	t.Helper()
	f.bound.mu.Lock()
	defer f.bound.mu.Unlock()
	for i := range f.bound.services {
		if specName(f.bound.services[i].Spec) != name {
			continue
		}
		var spec map[string]any
		if err := json.Unmarshal(f.bound.services[i].Spec, &spec); err != nil {
			t.Fatal(err)
		}
		spec["Labels"] = labels
		task := spec["TaskTemplate"].(map[string]any)
		container := task["ContainerSpec"].(map[string]any)
		container["Labels"] = labels
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		f.bound.services[i].Spec = raw
	}
}

func TestRemoveDeletesAnAdoptedServiceThatCarriesNoLabels(t *testing.T) {
	f := newRemoveFixture(t)
	for _, n := range []string{"demo-test-api-web", "demo-test-api-worker"} {
		setServiceLabels(t, f, n, nil)
	}
	op := f.remove("unlabeled", nil)
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if got := f.services(); len(got) != 0 {
		t.Fatalf("services %v", got)
	}
}

func TestRemoveRefusesAServiceWhoseLabelsNameAnotherOwner(t *testing.T) {
	for name, labels := range map[string]map[string]string{
		"another app":         {"kedgr.environment": ingressEnv, "kedgr.app": "other", "kedgr.role": "web"},
		"another environment": {"kedgr.environment": "elsewhere", "kedgr.app": "api", "kedgr.role": "web"},
		"another role":        {"kedgr.environment": ingressEnv, "kedgr.app": "api", "kedgr.role": "worker"},
		"only the app label":  {"kedgr.app": "other"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRemoveFixture(t)
			setServiceLabels(t, f, "demo-test-api-web", labels)
			op := f.remove("foreign-labels", nil)
			if op.State != "failed" || op.Err != "bound service ownership changed" {
				t.Fatalf("remove %s: %s", op.State, op.Err)
			}
			if got := f.services(); len(got) != 2 {
				t.Fatalf("nothing may be deleted: %v", got)
			}
		})
	}
}

func TestRemoveRefusesAServiceLabelledForAnotherProject(t *testing.T) {
	f := newRemoveFixture(t)
	setServiceLabels(t, f, "demo-test-api-web", map[string]string{"kedgr.project": "other", "kedgr.environment": ingressEnv, "kedgr.app": "api", "kedgr.role": "web"})
	op := f.remove("foreign-project", nil)
	if op.State != "failed" || op.Err != "bound service ownership changed" || len(f.services()) != 2 {
		t.Fatalf("remove %s: %s; services %v", op.State, op.Err, f.services())
	}
}

func TestRemoveWithVolumesRemovesTheEnvironmentsVolumeOnly(t *testing.T) {
	f := newRemoveFixture(t)
	f.docker.volumes["demo-test_data"] = ""
	f.docker.volumes["demo-prod_data"] = ""
	f.docker.volumes["data"] = ""
	op := f.remove("environment-volumes", func(r *Request) { r.Volumes = true })
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if !reflect.DeepEqual(f.docker.removed, []string{"demo-test_data"}) {
		t.Fatalf("removed %v", f.docker.removed)
	}
	if _, ok := f.docker.volumes["demo-prod_data"]; !ok {
		t.Fatal("removed the other environment's volume")
	}
	if _, ok := f.docker.volumes["data"]; !ok {
		t.Fatal("removed the unscoped volume")
	}
}

type twoHostVolumeRemove struct {
	agent  Host
	worker Host
}

func (h twoHostVolumeRemove) Host(_ context.Context, name string) (Host, error) {
	switch name {
	case "a":
		return h.agent, nil
	case "b":
		return h.worker, nil
	default:
		return nil, &engine.UnknownServerError{Server: name}
	}
}
func (twoHostVolumeRemove) Servers(context.Context) ([]string, error) { return []string{"a", "b"}, nil }
func (twoHostVolumeRemove) AgentServer() string                       { return "a" }
func (twoHostVolumeRemove) ServerOf(_ context.Context, node string) (string, error) {
	if node == "n2" {
		return "b", nil
	}
	return "a", nil
}

type twoNodeVolumeDocker struct{ *volumeDocker }

func (twoNodeVolumeDocker) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{
		{ID: "n1", Labels: map[string]string{"kedgr.server": "a"}, State: "ready", Availability: "active"},
		{ID: "n2", Labels: map[string]string{"kedgr.server": "b"}, State: "ready", Availability: "active"},
	}, nil
}

// An image app pinned to worker b inventories and deletes its declared volumes on b via volumeHost, leaving a
// same-named volume on the agent untouched (L1).
func TestRemoveImageVolumesUsesVolumeHost(t *testing.T) {
	ctx := context.Background()
	f := newRemoveFixture(t)
	agentVol := f.docker
	workerVol := &volumeDocker{
		loggedEngine: f.ingressFixture.docker,
		volumes: map[string]string{
			"demo-test_cachedata":  "",
			"demo-test_workeronly": "",
		},
	}
	// Same-named volume also exists on the agent and must not be touched.
	agentVol.volumes["demo-test_cachedata"] = ""

	f.ctrl.Engine = twoNodeVolumeDocker{agentVol}
	f.ctrl.Hosts = twoHostVolumeRemove{agent: agentVol, worker: workerVol}

	raw := `{"project":"demo","network":"overlay","servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},"apps":{"cache":{"kind":"image","image":"ghcr.io/acme/cache","placement":{"server":"b"},"roles":{"cache":{"replicas":1,"volumes":["cachedata:/data","workeronly:/extra"],"health":{"test":["CMD","true"]}}}}}}`
	m, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	rawM, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	spec := json.RawMessage(`{"Name":"demo-test-cache-cache","Labels":{"kedgr.project":"demo","kedgr.environment":"test","kedgr.app":"cache","kedgr.role":"cache"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"ghcr.io/acme/cache@sha256:` + strings.Repeat("1", 64) + `","Labels":{"kedgr.project":"demo","kedgr.environment":"test","kedgr.app":"cache","kedgr.role":"cache"}}}}`)
	f.bound.add("cache-svc-id", spec)

	seedOp, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-cache", ActorID: "admin", Kind: "deploy", App: "cache", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      "cache",
			Digest:   "ghcr.io/acme/cache@sha256:" + strings.Repeat("1", 64),
			Manifest: rawM,
			Bindings: []state.Binding{{App: "cache", Role: "cache", Name: "demo-test-cache-cache", ServiceID: "cache-svc-id"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	admin := Actor{ID: "admin", Admin: true}
	plan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "cache", Volumes: true, DryRun: true}})
	if err != nil {
		t.Fatalf("Plan remove --volumes: %v", err)
	}
	wantVols := []string{"demo-test_cachedata", "demo-test_workeronly"}
	if plan.Remove == nil || !reflect.DeepEqual(plan.Remove.Volumes, wantVols) {
		t.Fatalf("plan volumes = %+v, want %v", plan.Remove, wantVols)
	}

	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rm-cache-vols", Kind: "remove", App: "cache", Volumes: true}})
	if op.State != "succeeded" {
		t.Fatalf("remove cache --volumes state=%s err=%q", op.State, op.Err)
	}
	if !reflect.DeepEqual(workerVol.removed, wantVols) {
		t.Fatalf("worker removed = %v, want %v", workerVol.removed, wantVols)
	}
	if len(agentVol.removed) != 0 {
		t.Fatalf("agent removed = %v, want none", agentVol.removed)
	}
	if _, ok := agentVol.volumes["demo-test_cachedata"]; !ok {
		t.Fatal("agent's same-named volume demo-test_cachedata was deleted")
	}
}

// A removal plan naming two volumes where only the first has a recorded Host fails closed with errRemoveVolume before
// touching any route, service, volume, applied release, or held claim (A2-1).
func TestRemoveFailsWhenPlannedVolumeHasNoRecordedHost(t *testing.T) {
	ctx := context.Background()
	f := newRemoveFixture(t)
	f.docker.volumes["demo-test_second"] = ""
	claim := state.Claim{Kind: state.ClaimVolume, Name: "demo-test_data"}
	if err := f.store.AddClaims(ctx, []state.Claim{claim}); err != nil {
		t.Fatal(err)
	}
	req := Request{DeployRequest: api.DeployRequest{App: "api", Volumes: true}}
	r, err := f.ctrl.removalFor(ctx, Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatalf("removalFor: %v", err)
	}
	if len(r.live) == 0 || len(r.routes) == 0 {
		t.Fatalf("expected live services and routes in removal fixture: live=%d routes=%d", len(r.live), len(r.routes))
	}
	r.plan.Volumes = []string{"demo-test_data", "demo-test_second"}
	r.volumeHosts = map[string]Host{"demo-test_data": f.docker}

	callsBefore := len(f.calls.all())
	servicesBefore := f.services()
	routesBefore, err := f.store.IngressRoutes(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}

	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "rm-missing-host", ActorID: "admin", Kind: "remove", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	journal := 0
	out := f.ctrl.removeApp(ctx, op.ID, req, r, func(string) {}, &journal)
	if err := f.store.Finish(ctx, op.ID, out); err != nil {
		t.Fatal(err)
	}

	if out.State != "failed" || out.Public.Category().Text() != errRemoveVolume.Text() {
		t.Fatalf("remove with missing volumeHost = %+v, want failed %q", out, errRemoveVolume)
	}
	if len(f.docker.removed) != 0 {
		t.Fatalf("removed volumes = %v, want none", f.docker.removed)
	}
	for _, vol := range []string{"demo-test_data", "demo-test_second"} {
		if _, ok := f.docker.volumes[vol]; !ok {
			t.Fatalf("volume %s was removed despite missing recorded host", vol)
		}
	}
	if got := f.calls.all()[callsBefore:]; len(got) != 0 {
		t.Fatalf("refused remove performed destructive calls: %v", got)
	}
	if got := f.services(); !reflect.DeepEqual(got, servicesBefore) {
		t.Fatalf("services changed: got %v, want %v", got, servicesBefore)
	}
	if routesAfter, err := f.store.IngressRoutes(ctx, "api"); err != nil || !reflect.DeepEqual(routesAfter, routesBefore) {
		t.Fatalf("routes changed: got %+v (%v), want %+v", routesAfter, err, routesBefore)
	}
	if _, err := f.store.Applied(ctx, "api"); err != nil {
		t.Fatalf("app api is no longer applied: %v", err)
	}
	if claims, err := f.store.Claims(ctx); err != nil || !slices.Contains(claims, claim) {
		t.Fatalf("claim %+v was lost; claims=%+v err=%v", claim, claims, err)
	}
}

const composeRemoveHost = "compose.example.com"
const composeRemoveTarget = "http://shop-test-db-database-1:80"

// The Compose release and Docker inventory are real removal fixtures; route rows describe an earlier publication.
type composeIngressRemovalFixture struct {
	*ingressFixture
	c                  *Controller
	runner             *fakeCompose
	docker             *composeDocker
	tunnelID, recordID string
}

func newComposeIngressRemovalFixture(t *testing.T, adopted bool) *composeIngressRemovalFixture {
	t.Helper()
	c, s, runner, docker := composeRemoveFixture(t, false)
	f := newIngressFixtureWithStore(t, s)
	c.Project = "shop"
	c.CloudflareURL = f.ctrl.CloudflareURL
	tunnel := f.cf.AddTunnel("shop-test", true)
	cfg, err := json.Marshal(rulesOf(rule(composeRemoveHost, composeRemoveTarget), rule("", "http_status:404")))
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(tunnel, cfg)
	record := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: composeRemoveHost, Content: cloudflare.TunnelTarget(tunnel), Proxied: true, Comment: cloudflare.RecordComment(c.id())})
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "seed-compose-ingress", ActorID: "admin", Kind: "ingress", App: "ingress", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIngress(context.Background(), op.ID, state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: tunnel, TunnelName: "shop-test", DNS: true}); err != nil {
		t.Fatal(err)
	}
	prior := ""
	if adopted {
		prior = teamComment
	}
	row := state.IngressRoute{Hostname: composeRemoveHost, App: "db", Role: "database", Service: composeRemoveTarget, ZoneID: f.zone, DNSRecordID: record, RouteCreated: !adopted, DNSCreated: !adopted, DNSPriorComment: prior}
	if err := s.SetIngressRoute(context.Background(), op.ID, row); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(context.Background(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	down := runner.onDown
	runner.onDown = func(r engine.ComposeRun) { f.calls.add("compose down " + r.Project); down(r) }
	f.calls.reset()
	return &composeIngressRemovalFixture{ingressFixture: f, c: c, runner: runner, docker: docker, tunnelID: tunnel, recordID: record}
}
func (f *composeIngressRemovalFixture) plan() *RemovePlan {
	f.t.Helper()
	p, err := f.c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "remove-preview", Kind: "remove", App: "db", DryRun: true}})
	if err != nil || p.Remove == nil {
		f.t.Fatalf("remove preview %+v, %v", p, err)
	}
	return p.Remove
}
func TestRemoveComposePlansAndDeletesOwnedIngress(t *testing.T) {
	f := newComposeIngressRemovalFixture(t, false)
	ctx := context.Background()
	rows, err := f.store.IngressRoutes(ctx, "db")
	if err != nil || len(rows) != 1 || !rows[0].RouteCreated || !rows[0].DNSCreated {
		t.Fatalf("owned route setup %+v, %v", rows, err)
	}
	history, err := f.store.History(ctx, "db")
	if err != nil || len(history) != 1 || history[0].ID < 1 {
		t.Fatalf("release setup %+v, %v", history, err)
	}
	before := f.cf.Snapshot()
	p := f.plan()
	t.Logf("removal preview ingress: %+v", p.Ingress)
	want := []IngressChange{{Hostname: composeRemoveHost, App: "db", Role: "database", Route: "remove", DNS: "remove", Previous: composeRemoveTarget}}
	if !reflect.DeepEqual(p.Ingress, want) {
		t.Errorf("Compose dry run ingress %+v, want %+v", p.Ingress, want)
	}
	if len(p.Blockers) != 0 || !slices.Equal(p.KeptVolumes, []string{"shop-test-db_data"}) {
		t.Errorf("Compose removal plan %+v", p)
	}
	if !reflect.DeepEqual(before, f.cf.Snapshot()) || len(downRuns(f.runner)) != 0 {
		t.Error("dry run wrote Cloudflare or brought down the project")
	}
	if _, err := f.store.OperationForRequest(ctx, "remove-preview"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("preview recorded an operation: %v", err)
	}
	op := removeCompose(t, f.c, f.store, "remove-owned-compose", true, nil)
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if got := describeRules(f.tunnelConfig(f.tunnelID)); !slices.Equal(got, []string{"||http_status:404"}) {
		t.Errorf("owned route survived Compose removal: %v", got)
	}
	if records := f.cf.Records(f.zone); len(records) != 0 {
		t.Errorf("owned DNS survived Compose removal: %+v", records)
	}
	rows, err = f.store.IngressRoutes(ctx, "db")
	if err != nil || len(rows) != 0 {
		t.Errorf("stored route rows survived: %+v %v", rows, err)
	}
	calls := f.calls.all()
	put, del, down := f.calls.index("cloudflare PUT /accounts/"), f.calls.index("cloudflare DELETE /zones/"), f.calls.index("compose down ")
	if put < 0 || del < 0 || down < 0 || put >= down || del >= down {
		t.Errorf("route and DNS must be deleted before ComposeDown: %v", calls)
	}
	if len(downRuns(f.runner)) != 1 || !slices.Equal(f.docker.projectVolumes, []string{"shop-test-db_data"}) {
		t.Errorf("down/retained volumes: %+v / %v", downRuns(f.runner), f.docker.projectVolumes)
	}
	after, err := f.store.History(ctx, "db")
	if err != nil || !reflect.DeepEqual(history, after) {
		t.Errorf("removal changed release history: %+v %v", after, err)
	}
	if _, err := f.store.Applied(ctx, "db"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("removed app still applied: %v", err)
	}
}

func TestRemoveComposeReleasesAdoptedIngress(t *testing.T) {
	f := newComposeIngressRemovalFixture(t, true)
	ctx := context.Background()
	p := f.plan()
	if len(p.Ingress) != 1 || p.Ingress[0].Route != "release" || p.Ingress[0].DNS != "release" {
		t.Errorf("adopted Compose removal must release its resources: %+v", p.Ingress)
	}
	op := removeCompose(t, f.c, f.store, "release-compose", true, nil)
	if op.State != "succeeded" {
		t.Fatalf("remove %s: %s", op.State, op.Err)
	}
	if got := describeRules(f.tunnelConfig(f.tunnelID)); !slices.Equal(got, []string{composeRemoveHost + "||" + composeRemoveTarget, "||http_status:404"}) {
		t.Errorf("adopted rule was deleted: %v", got)
	}
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].ID != f.recordID || records[0].Comment != teamComment || !records[0].Proxied || records[0].Content != cloudflare.TunnelTarget(f.tunnelID) {
		t.Errorf("adopted record was not restored: %+v", records)
	}
	if rows, err := f.store.IngressRoutes(ctx, "db"); err != nil || len(rows) != 0 {
		t.Errorf("adopted route rows remain: %+v %v", rows, err)
	}
	if f.calls.count("cloudflare DELETE ") != 0 {
		t.Errorf("adopted resources were deleted: %v", f.calls.all())
	}
}
func TestRemoveComposeBlocksWhenIngressCannotBeRead(t *testing.T) {
	for _, path := range []string{"config", "dns"} {
		t.Run(path, func(t *testing.T) {
			f := newComposeIngressRemovalFixture(t, false)
			ctx := context.Background()
			before := f.cf.Snapshot()
			containers := slices.Clone(f.docker.containers)
			rows, err := f.store.IngressRoutes(ctx, "db")
			if err != nil || len(rows) != 1 {
				t.Fatalf("route setup %+v %v", rows, err)
			}
			release, err := f.store.Applied(ctx, "db")
			if err != nil || release.ID < 1 {
				t.Fatalf("release setup %+v %v", release, err)
			}
			prefix := "/accounts/" + ingressAccount + "/cfd_tunnel/" + f.tunnelID + "/configurations"
			if path == "dns" {
				prefix = "/zones/" + f.zone + "/dns_records"
			}
			f.cf.FailRequests("GET", prefix, http.StatusServiceUnavailable)
			p := f.plan()
			if !slices.Contains(p.Blockers, errCloudflareUnavailable.Text()) {
				t.Errorf("unreadable ingress did not block Compose removal: %+v", p)
			}
			op := removeCompose(t, f.c, f.store, "blocked-compose", true, nil)
			if op.State != "failed" || op.Err != errCloudflareUnavailable.Text() {
				t.Errorf("unreadable ingress removal state=%s error=%q", op.State, op.Err)
			}
			if len(downRuns(f.runner)) != 0 || !reflect.DeepEqual(containers, f.docker.containers) {
				t.Errorf("unreadable ingress brought the project down: %v", f.calls.all())
			}
			after, err := f.store.Applied(ctx, "db")
			if err != nil || after.ID != release.ID {
				t.Errorf("unreadable ingress forgot the release: %+v %v", after, err)
			}
			current, err := f.store.IngressRoutes(ctx, "db")
			if err != nil || !reflect.DeepEqual(current, rows) {
				t.Errorf("unreadable ingress forgot route rows: %+v %v", current, err)
			}
			snapshot := f.cf.Snapshot()
			if snapshot.ConfigPuts != before.ConfigPuts || snapshot.RecordWrites != before.RecordWrites || !reflect.DeepEqual(snapshot.Configs, before.Configs) || !reflect.DeepEqual(snapshot.Records, before.Records) {
				t.Error("unreadable ingress changed Cloudflare resources")
			}
			f.cf.ClearFailures()
			op = removeCompose(t, f.c, f.store, "retry-compose", true, nil)
			if op.State != "succeeded" {
				t.Fatalf("retry %s: %s", op.State, op.Err)
			}
			if records := f.cf.Records(f.zone); len(records) != 0 {
				t.Errorf("successful retry retained DNS: %+v", records)
			}
		})
	}
}

// Other projects may use the same Compose service name on this daemon.
type composeRemovalProjects struct {
	*composeDocker
	otherProject string
	other        []engine.ComposeContainer
}

func (d composeRemovalProjects) ComposeContainers(ctx context.Context, project string) ([]engine.ComposeContainer, error) {
	if project == d.otherProject {
		return slices.Clone(d.other), nil
	}
	return d.composeDocker.ComposeContainers(ctx, project)
}
func TestComposeIngressRemovalKeepsOtherEnvironment(t *testing.T) {
	t.Run("other app and project", func(t *testing.T) {
		f := newComposeIngressRemovalFixture(t, false)
		ctx := context.Background()
		peer := engine.ComposeContainer{ID: "peer-container", Service: "database", Name: "other-prod-db-database-1", State: "running", Number: 1}
		docker := composeRemovalProjects{f.docker, "other-prod-db", []engine.ComposeContainer{peer}}
		f.c.Engine = docker
		f.c.Hosts = hostOf(docker)
		cfg := f.tunnelConfig(f.tunnelID)
		cfg.Ingress = append(cfg.Ingress[:len(cfg.Ingress)-1], cloudflare.Rule{Hostname: "peer.example.com", Service: "http://other-prod-db-database-1:80"}, cloudflare.Rule{Service: "http_status:404"})
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		f.cf.SetConfig(f.tunnelID, raw)
		peerMark := cloudflare.RecordComment(scope.ID{Project: "other", Environment: "prod"})
		record := cloudflare.DNSRecord{Type: "CNAME", Name: "peer.example.com", Content: cloudflare.TunnelTarget(f.tunnelID), Proxied: true, Comment: peerMark}
		peerID := f.cf.AddRecord(f.zone, record)
		peerRow := state.IngressRoute{Hostname: "peer.example.com", App: "peer", Role: "database", Service: "http://other-prod-db-database-1:80", RouteCreated: true, DNSCreated: true, ZoneID: f.zone, DNSRecordID: peerID}
		seedOwnedRoute(t, f.ingressFixture, peerRow)
		if got := f.plan().Ingress; len(got) != 1 || got[0].Hostname != composeRemoveHost {
			t.Errorf("removal plans another app's hostname: %+v", got)
		}
		op := removeCompose(t, f.c, f.store, "remove-with-peer", true, nil)
		if op.State != "succeeded" {
			t.Fatalf("remove %s: %s", op.State, op.Err)
		}
		if got := describeRules(f.tunnelConfig(f.tunnelID)); !slices.Equal(got, []string{"peer.example.com||http://other-prod-db-database-1:80", "||http_status:404"}) {
			t.Errorf("other project's rule changed: %v", got)
		}
		rows, err := f.store.IngressRoutes(ctx, "peer")
		if err != nil || !reflect.DeepEqual(rows, []state.IngressRoute{peerRow}) {
			t.Errorf("other app's row changed: %+v %v", rows, err)
		}
		found := false
		for _, r := range f.cf.Records(f.zone) {
			if r.ID == peerID {
				found = true
				if r.Comment != peerMark || r.Content != record.Content {
					t.Errorf("other environment's record changed: %+v", r)
				}
			}
		}
		if !found {
			t.Error("other environment's record was deleted")
		}
		for _, run := range downRuns(f.runner) {
			if run.Project != "shop-test-db" {
				t.Errorf("ComposeDown targeted %q, want only shop-test-db", run.Project)
			}
		}
		got, err := docker.ComposeContainers(ctx, "other-prod-db")
		if err != nil || !reflect.DeepEqual(got, []engine.ComposeContainer{peer}) {
			t.Errorf("other project changed: %+v %v", got, err)
		}
	})
	t.Run("record now belongs to another environment", func(t *testing.T) {
		f := newComposeIngressRemovalFixture(t, false)
		ctx := context.Background()
		records := f.cf.Records(f.zone)
		if len(records) != 1 {
			t.Fatal("expected one record")
		}
		record := records[0]
		record.Comment = cloudflare.RecordComment(scope.ID{Project: "other", Environment: "prod"})
		if _, err := f.api.UpdateDNSRecord(ctx, f.zone, record.ID, record); err != nil {
			t.Fatal(err)
		}
		f.calls.reset()
		p := f.plan()
		if len(p.Ingress) != 1 || p.Ingress[0].Route != "remove" || p.Ingress[0].DNS != "" {
			t.Errorf("foreign DNS must be left alone: %+v", p.Ingress)
		}
		op := removeCompose(t, f.c, f.store, "remove-foreign-dns", true, nil)
		if op.State != "succeeded" {
			t.Fatalf("remove %s: %s", op.State, op.Err)
		}
		if got := f.cf.Records(f.zone); !reflect.DeepEqual(got, []cloudflare.DNSRecord{record}) {
			t.Errorf("foreign environment's DNS changed: %+v", got)
		}
		if f.calls.count("cloudflare DELETE /zones/") != 0 || f.calls.count("cloudflare PUT /zones/") != 0 {
			t.Errorf("foreign DNS was written: %v", f.calls.all())
		}
	})
}
