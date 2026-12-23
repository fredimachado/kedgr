package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

const nameCanary = "S3cr3t"

// hiddenNameActors are who may ask for a plan: neither may see a secret in it, as plans and reasons are stored.
var hiddenNameActors = map[string]Actor{"deploy token": {ID: "ci"}, "administrator": {ID: "admin", Admin: true}}

func assertNoCanary(t *testing.T, shown map[string]any) {
	t.Helper()
	for where, v := range shown {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), nameCanary) {
			t.Errorf("the %s shows the secret: %s", where, b)
		}
	}
}

// TestComposePlanHidesInterpolatedNames: a volume name or a port that holds a secret is replaced in the plan and in the
// refusal, for every token, and each volume and each blocker stays an entry of its own.
func TestComposePlanHidesInterpolatedNames(t *testing.T) {
	const (
		web      = `{"services":{"web":{"image":"alpine:3.20"}}`
		boundEnd = " binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first"
		portEnd  = " on all interfaces; bind it to a private address"
	)
	bound := func(c *Controller, key string) engine.VolumeInfo {
		return engine.VolumeInfo{Driver: "local", Options: map[string]string{"type": "none", "o": "bind", "device": c.composeRoot() + "/shop-test-db/data"},
			Labels: map[string]string{"com.docker.compose.project": "shop-test-db", "com.docker.compose.volume": key}}
	}
	ports := func(published string) string {
		return `{"services":{"web":{"image":"alpine:3.20","ports":[{"target":80,"published":"` + published + `"}]}}}`
	}
	for _, tc := range []struct {
		name, secret, config string
		exists               []string
		project              map[string]string // the Compose key by name of each existing project volume bound inside the root
		volumes              []ComposeVolume
		blockers             []string
	}{
		{name: "secret in a volume name", secret: nameCanary, config: web + `,"volumes":{"data":{"name":"v-${TOKEN}"}}}`,
			volumes: []ComposeVolume{{Name: "data (name not shown)", Action: "create"}}},
		{name: "an existing hidden volume is kept", secret: nameCanary, config: web + `,"volumes":{"data":{"name":"v-${TOKEN}"}}}`, exists: []string{"v-S3cr3t"},
			volumes: []ComposeVolume{{Name: "data (name not shown)", Action: "keep"}}},
		{name: "two hidden volumes", secret: nameCanary, config: web + `,"volumes":{"a":{"name":"a-${TOKEN}"},"b":{"name":"b-${TOKEN}"}}}`, exists: []string{"b-S3cr3t"},
			volumes: []ComposeVolume{{Name: "a (name not shown)", Action: "create"}, {Name: "b (name not shown)", Action: "keep"}}},
		{name: "a short secret in the default name", secret: "data", config: web + `,"volumes":{"data":{"name":"shop-test-db_data"},"old":{"name":"x-${TOKEN}"}}}`,
			volumes: []ComposeVolume{{Name: "shop-test-db_data", Action: "keep"}, {Name: "old (name not shown)", Action: "create"}}},
		{name: "a name without a secret", secret: nameCanary, config: web + `,"volumes":{"data":{"name":"v-blue"}}}`,
			volumes: []ComposeVolume{{Name: "v-blue", Action: "create"}}},
		{name: "existing volumes the file dropped", secret: nameCanary, config: web + `}`, project: map[string]string{"v1-S3cr3t": "a", "v2-S3cr3t": "b", "v3-blue": "c"},
			volumes: []ComposeVolume{}, blockers: []string{"volume (name not shown)" + boundEnd, "volume (name not shown)" + boundEnd, "volume v3-blue" + boundEnd}},
		{name: "a dropped volume with its default name", secret: "data", config: web + `}`, project: map[string]string{"shop-test-db_data": "data"},
			volumes: []ComposeVolume{}, blockers: []string{"volume shop-test-db_data" + boundEnd}},
		{name: "an existing volume the file declares plainly", secret: nameCanary, config: web + `,"volumes":{"data":{"name":"v-${TOKEN}"}}}`, project: map[string]string{"v-S3cr3t": "data"},
			volumes: []ComposeVolume{{Name: "data (name not shown)", Action: "keep"}}, blockers: []string{"volume data (name not shown)" + boundEnd}},
		{name: "port", secret: "8080", config: ports("${TOKEN}"), volumes: []ComposeVolume{}, blockers: []string{"service web publishes port (not shown)" + portEnd}},
		{name: "port that contains a secret", secret: "80", config: ports("8080"), volumes: []ComposeVolume{}, blockers: []string{"service web publishes port 8080" + portEnd}},
		{name: "port that Compose rid of a leading zero", secret: "08080", config: ports("8080"), volumes: []ComposeVolume{}, blockers: []string{"service web publishes port (not shown)" + portEnd}},
		{name: "start of a port range", secret: "8000", config: ports("${TOKEN}-8010"), volumes: []ComposeVolume{}, blockers: []string{"service web publishes port (not shown)" + portEnd}},
		{name: "end of a port range", secret: "8010", config: ports("8000-${TOKEN}"), volumes: []ComposeVolume{}, blockers: []string{"service web publishes port (not shown)" + portEnd}},
		{name: "port range that contains a secret", secret: "801", config: ports("8000-8010"), volumes: []ComposeVolume{}, blockers: []string{"service web publishes port 8000-8010" + portEnd}},
	} {
		for who, actor := range hiddenNameActors {
			t.Run(tc.name+"/"+who, func(t *testing.T) {
				docker := newComposeDocker()
				for _, name := range tc.exists {
					docker.volumes[name] = true
				}
				c, m := composeSecretFixture(t, tc.secret, tc.config, docker)
				docker.volumeInfo = map[string]engine.VolumeInfo{}
				for name, key := range tc.project {
					docker.projectVolumes = append(docker.projectVolumes, name)
					docker.volumeInfo[name] = bound(c, key)
				}
				req := composeReq("names-plan", composeFileOne, m)
				req.DryRun = true
				ctx := context.Background()
				plan, err := c.Plan(ctx, actor, req)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(plan.Compose.Volumes, tc.volumes) {
					t.Errorf("volumes %+v, want %+v", plan.Compose.Volumes, tc.volumes)
				}
				if !slices.Equal(plan.Compose.Blockers, tc.blockers) {
					t.Errorf("blockers %q, want %q", plan.Compose.Blockers, tc.blockers)
				}
				assertNoCanary(t, map[string]any{"plan": plan})
				if len(tc.blockers) == 0 {
					return
				}
				got := deployCompose(t, c, actor, composeReq("names-deploy", composeFileOne, m))
				if got.State != "failed" || got.Err != tc.blockers[0] {
					t.Errorf("deploy %s: %q, want %q", got.State, got.Err, tc.blockers[0])
				}
				events, err := c.Store.EventsAfter(ctx, got.ID, 0, 100)
				if err != nil {
					t.Fatal(err)
				}
				assertNoCanary(t, map[string]any{"operation": got, "events": events})
			})
		}
	}
}

// TestComposePlanHidesNamesWhenSecretsAreUnread: with no secret to compare with, only the name Compose makes is shown.
func TestComposePlanHidesNamesWhenSecretsAreUnread(t *testing.T) {
	for who, actor := range hiddenNameActors {
		t.Run(who, func(t *testing.T) {
			c, m := composeSecretFixture(t, nameCanary, `{"services":{"web":{"image":"alpine:3.20","ports":[{"target":80,"published":"8080"}]}},"volumes":{"data":{"name":"shop-test-db_data"},"other":{"name":"v-blue"}}}`, newComposeDocker())
			c.secretInventory = failingSecretInventory{err: errors.New("secret inventory unavailable")}
			req := composeReq("names-unread", composeFileOne, m)
			req.DryRun = true
			plan, err := c.Plan(context.Background(), actor, req)
			if err != nil {
				t.Fatal(err)
			}
			if want := []ComposeVolume{{Name: "shop-test-db_data", Action: "keep"}, {Name: "other (name not shown)", Action: "create"}}; !slices.Equal(plan.Compose.Volumes, want) {
				t.Errorf("volumes %+v, want %+v", plan.Compose.Volumes, want)
			}
			if want := []string{"service web publishes port (not shown) on all interfaces; bind it to a private address"}; !slices.Equal(plan.Compose.Blockers, want) {
				t.Errorf("blockers %q, want %q", plan.Compose.Blockers, want)
			}
		})
	}
}

const hiddenVolumeConfig = `{"services":{"web":{"image":"alpine:3.20"}},"volumes":{"data":{"name":"v-${TOKEN}"}}}`

func webContainer() engine.ComposeContainer {
	return engine.ComposeContainer{ID: "web", Service: "web", State: "running", ConfigHash: "hash-0000000000000001"}
}

// TestComposeAdoptionWithAHiddenVolumeName: Docker is asked for the real name, so an adoption is refused only when the
// volume is missing, with the reason it always had.
func TestComposeAdoptionWithAHiddenVolumeName(t *testing.T) {
	for _, exists := range []bool{false, true} {
		docker := newComposeDocker(webContainer())
		docker.volumes["v-S3cr3t"] = exists
		c, m := composeSecretFixture(t, nameCanary, hiddenVolumeConfig, docker)
		req := composeReq("adopt-names", composeFileOne, m)
		req.Adopt = true
		got := deployCompose(t, c, Actor{ID: "admin", Admin: true}, req)
		if exists {
			if got.State != "succeeded" {
				t.Errorf("adoption of an existing volume %s: %s", got.State, got.Err)
			}
			continue
		}
		if want := "adoption would change volume data (name not shown); align the manifest first"; got.State != "failed" || got.Err != want || got.Public.Category().Code() != reason.ComposeAdoptVolumeChange {
			t.Errorf("adoption %s: %q (%s), want %q", got.State, got.Err, got.Public.Category().Code(), want)
		}
		assertNoCanary(t, map[string]any{"operation": got})
	}
}

// TestDriftWithAHiddenVolumeName: the drift of a hidden volume is found by its real name.
func TestDriftWithAHiddenVolumeName(t *testing.T) {
	docker := newComposeDocker(webContainer())
	c, m := composeSecretFixture(t, nameCanary, hiddenVolumeConfig, docker)
	c.Compose.(*fakeCompose).ps = []string{psWeb}
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("drift-names", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy %s: %s", got.State, got.Err)
	}
	for _, exists := range []bool{false, true} {
		docker.volumes["v-S3cr3t"] = exists
		var want []string
		if !exists {
			want = []string{"db: volume data (name not shown) would be created"}
		}
		if got, err := c.Drift(context.Background(), "db"); err != nil || !slices.Equal(got.Lines, want) {
			t.Errorf("volume exists %t: drift %q, %v; want %q", exists, got.Lines, err, want)
		}
	}
}

// TestComposeHostnameNotesHideContainerNames: the note keeps the service and the port of a container whose name holds a
// secret.
func TestComposeHostnameNotesHideContainerNames(t *testing.T) {
	for _, tc := range []struct{ name, secret, container, want string }{
		{"secret", nameCanary, `"container_name":"c-${TOKEN}",`, "http://(container name not shown):80"},
		{"no secret", nameCanary, `"container_name":"c-blue",`, "http://c-blue:80"},
		{"a short secret in the default name", "web", "", "http://" + defaultWeb + ":80"},
	} {
		for who, actor := range hiddenNameActors {
			t.Run(tc.name+"/"+who, func(t *testing.T) {
				c, m := composeSecretFixture(t, tc.secret, strings.Replace(hostnameConfig, `"image"`, tc.container+`"image"`, 1), newComposeDocker())
				app := m.Apps["db"]
				app.Hostnames = []manifest.ComposeHostname{webHostname}
				m.Apps["db"], m.Ingress = app, hostnameManifest().Ingress
				req := composeReq("names-notes", hostnameComposeFile, m)
				req.DryRun = true
				plan, err := c.Plan(context.Background(), actor, req)
				if err != nil {
					t.Fatal(err)
				}
				if want := []string{hostnamesHeld("web"), "hostname web.example.com: service web, target " + tc.want}; !slices.Equal(plan.Notes, want) {
					t.Errorf("notes %q, want %q", plan.Notes, want)
				}
				assertNoCanary(t, map[string]any{"plan": plan})
			})
		}
	}
}

// TestComposeRoutesHideContainerNames: the tunnel gets the real name of a container whose name holds a secret, and what
// shows the route, before and after, does not.
func TestComposeRoutesHideContainerNames(t *testing.T) {
	const hidden = "http://(container name not shown):"
	p := newComposePublish(t, false, webHostname)
	p.runner.configIn = filledConfig(t, strings.Replace(hostnameConfig, `"image"`, `"container_name":"c-${TOKEN}","image"`, 1))
	giveToken(t, p.c.Store, p.m, nameCanary)
	p.up = []engine.ComposeContainer{servingWeb("c-S3cr3t")}
	p.seedIngress(true)
	ctx, admin := context.Background(), Actor{ID: "admin", Admin: true}
	preview := func(req Request, want IngressChange) {
		t.Helper()
		req.DryRun = true
		for who, actor := range hiddenNameActors {
			plan, err := p.c.Plan(ctx, actor, req)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Ingress == nil || !slices.Equal(plan.Ingress.Changes, []IngressChange{want}) {
				t.Errorf("%s: ingress %+v, want %+v", who, plan.Ingress, want)
			}
			assertNoCanary(t, map[string]any{"plan": plan})
		}
	}
	preview(p.req("route-add"), IngressChange{Hostname: publishHost, App: "db", Role: "web", Route: "add", DNS: "add", Target: hidden + "80"})
	if got := p.deploy("route-deploy"); got.State != "succeeded" {
		t.Fatalf("deploy %s: %s", got.State, got.Err)
	}
	p.published(publishHost + "|http://c-S3cr3t:80")
	status, err := p.c.IngressStatus(ctx)
	if err != nil || len(status.Routes) != 1 || status.Routes[0].Target != hidden+"80" {
		t.Errorf("status routes %+v, %v", status.Routes, err)
	}
	preview(p.req("route-keep"), IngressChange{Hostname: publishHost, App: "db", Role: "web", Route: "keep", DNS: "keep", Target: hidden + "80"})
	apply, err := p.c.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: p.m, DryRun: true}})
	if err != nil || len(apply.Ingress.Changes) != 1 || apply.Ingress.Changes[0].Target != hidden+"80" || apply.Ingress.Changes[0].Route != "keep" {
		t.Errorf("ingress apply plan %+v, %v", apply.Ingress, err)
	}
	moved := webHostname
	moved.Port = 81
	p.withHosts(moved)
	preview(p.req("route-change"), IngressChange{Hostname: publishHost, App: "db", Role: "web", Route: "change", DNS: "keep", Target: hidden + "81", Previous: hidden + "80"})
	remove, err := p.c.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "db", DryRun: true}})
	if err != nil || len(remove.Remove.Ingress) != 1 || remove.Remove.Ingress[0].Previous != hidden+"80" {
		t.Errorf("removal %+v, %v", remove.Remove, err)
	}
}

// oncePerPassStore counts the reads of all stored secrets. The first one makes db an image app, whose routes hide nothing,
// so a second read of db's applied release in the pass shows the secret.
type oncePerPassStore struct {
	*state.Store
	reads int
	first func()
}

func (s *oncePerPassStore) Secrets(ctx context.Context) ([]state.SecretInfo, error) {
	s.reads++
	if s.reads == 1 {
		s.first()
	}
	return s.Store.Secrets(ctx)
}

// TestComposeRoutesReadSecretsOncePerPass: a status and a plan with previous targets read the stored secrets once for all
// their routes, and the applied release once per app.
func TestComposeRoutesReadSecretsOncePerPass(t *testing.T) {
	const hidden = "http://(container name not shown):"
	hosts := func(port int) (out []manifest.ComposeHostname) {
		for _, name := range []string{"a", "b", "c"} {
			h := webHostname
			h.Hostname, h.Port = name+".example.com", port
			out = append(out, h)
		}
		return out
	}
	ctx := context.Background()
	setup := func(t *testing.T) (*composePublish, *oncePerPassStore) {
		p := newComposePublish(t, false, hosts(80)...)
		p.runner.configIn = filledConfig(t, strings.Replace(hostnameConfig, `"image"`, `"container_name":"c-${TOKEN}","image"`, 1))
		giveToken(t, p.c.Store, p.m, nameCanary)
		p.up = []engine.ComposeContainer{servingWeb("c-S3cr3t")}
		p.seedIngress(false)
		if got := p.deploy("once-deploy"); got.State != "succeeded" {
			t.Fatalf("deploy %s: %s", got.State, got.Err)
		}
		counting := &oncePerPassStore{Store: p.c.Store, first: func() { p.seedApplied("db", manifest.App{Kind: "image", Image: "example/db"}) }}
		p.c.secretInventory = counting
		return p, counting
	}
	t.Run("status", func(t *testing.T) {
		p, counting := setup(t)
		p.seedApplied("other", p.m.Apps["db"])
		op := p.admitted("seed-routes", "other")
		for _, name := range []string{"y", "z"} {
			if err := p.c.Store.SetIngressRoute(ctx, op, state.IngressRoute{Hostname: name + ".example.com", App: "other", Role: "web", Service: "http://o-S3cr3t:80", RouteCreated: true}); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.c.Store.Finish(ctx, op, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		status, err := p.c.IngressStatus(ctx)
		if err != nil || len(status.Routes) != 5 || counting.reads != 1 {
			t.Errorf("%d reads of the secrets for %d routes, %v; want 1 for 5", counting.reads, len(status.Routes), err)
		}
		for _, r := range status.Routes {
			if r.Target != hidden+"80" {
				t.Errorf("%s shows %q", r.Hostname, r.Target)
			}
		}
	})
	t.Run("plan", func(t *testing.T) {
		p, counting := setup(t)
		p.withHosts(hosts(81)...)
		plan, err := p.c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: p.m, DryRun: true}})
		if err != nil || len(plan.Ingress.Changes) != 3 || counting.reads != 1 {
			t.Fatalf("%d reads of the secrets for %+v, %v; want 1 for 3 changes", counting.reads, plan.Ingress, err)
		}
		for _, ch := range plan.Ingress.Changes {
			if ch.Target != hidden+"81" || ch.Previous != hidden+"80" {
				t.Errorf("%s shows %q, before %q", ch.Hostname, ch.Target, ch.Previous)
			}
		}
	})
}

// admitted is the ID of a new operation on app.
func (p *composePublish) admitted(id, app string) string {
	p.t.Helper()
	op, _, err := p.c.Store.Admit(context.Background(), state.Admission{RequestID: id, ActorID: "admin", Kind: "deploy", App: app, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		p.t.Fatal(err)
	}
	return op.ID
}

// seedApplied records a release of a as what app runs.
func (p *composePublish) seedApplied(app string, a manifest.App) {
	p.t.Helper()
	m := p.m
	m.Apps = map[string]manifest.App{app: a}
	raw, err := json.Marshal(m)
	if err == nil {
		err = p.c.Store.Finish(context.Background(), p.admitted("seed-"+app, app), state.Outcome{State: "succeeded", Release: &state.Release{App: app, Digest: "digest-" + app, Manifest: raw}})
	}
	if err != nil {
		p.t.Fatal(err)
	}
}

// TestRemoveComposeHidesVolumeNames: a removal lists each volume of the project, a hidden one by the key Docker's label
// gives, in its plan and in its steps.
func TestRemoveComposeHidesVolumeNames(t *testing.T) {
	docker := newComposeDocker(webContainer())
	c, m := composeSecretFixture(t, "data", `{"services":{"web":{"image":"alpine:3.20"}},"volumes":{"data":{"name":"shop-test-db_data"},"a":{"name":"a-${TOKEN}"},"b":{"name":"b-${TOKEN}"}}}`, docker)
	c.Compose.(*fakeCompose).ps = []string{psWeb}
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("remove-names", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy %s: %s", got.State, got.Err)
	}
	docker.projectVolumes = []string{"a-data", "b-data", "c-data", "d-blue", "shop-test-db_data"}
	docker.volumeInfo = map[string]engine.VolumeInfo{}
	for name, key := range map[string]string{"a-data": "a", "b-data": "b", "d-blue": "d", "shop-test-db_data": "data"} {
		docker.volumeInfo[name] = engine.VolumeInfo{Driver: "local", Labels: map[string]string{"com.docker.compose.project": "shop-test-db", "com.docker.compose.volume": key}}
	}
	c.Compose.(*fakeCompose).onDown = func(engine.ComposeRun) { docker.containers, docker.projectVolumes = nil, nil }
	want := []string{"a (name not shown)", "b (name not shown)", "(name not shown)", "d-blue", "shop-test-db_data"}
	req := Request{DeployRequest: api.DeployRequest{RequestID: "remove-hidden", Kind: "remove", App: "db", Volumes: true}}
	dry := req
	dry.DryRun = true
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, dry)
	if err != nil || !slices.Equal(plan.Remove.Volumes, want) {
		t.Fatalf("removal %+v, %v; want volumes %q", plan.Remove, err, want)
	}
	got := deployCompose(t, c, Actor{ID: "admin", Admin: true}, req)
	if got.State != "succeeded" {
		t.Fatalf("remove %s: %s", got.State, got.Err)
	}
	removed := steps(t, c.Store, got.ID)
	for _, name := range want {
		if !hasStep(removed, "removed volume "+name) {
			t.Errorf("steps %q, want volume %q", removed, name)
		}
	}
}
