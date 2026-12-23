package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// destroyDocker is the Docker of a destroy test: the services, volumes and Compose containers of the other fakes, plus a
// container and image inventory that removals change. Docker refuses an image that a container still uses.
type destroyDocker struct {
	*volumeDocker
	bound          *boundFake
	imu            sync.Mutex
	containers     []engine.InventoryContainer
	images         []engine.InventoryImage
	project        []engine.ComposeContainer
	projectVolumes []string
	// laggards maps a service name to the task containers Docker removes shortly after the service is deleted.
	laggards map[string][]string
}

func (d *destroyDocker) DeleteService(ctx context.Context, id string) error {
	name := ""
	if live, err := d.InspectService(ctx, id); err == nil {
		name = specName(live.Spec)
	}
	if err := d.volumeDocker.DeleteService(ctx, id); err != nil {
		return err
	}
	d.imu.Lock()
	tasks := d.laggards[name]
	d.imu.Unlock()
	for _, task := range tasks {
		time.AfterFunc(150*time.Millisecond, func() { _ = d.RemoveContainer(context.Background(), task) })
	}
	return nil
}

func (d *destroyDocker) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	d.imu.Lock()
	defer d.imu.Unlock()
	return append([]engine.InventoryContainer(nil), d.containers...), nil
}

func (d *destroyDocker) InventoryImages(context.Context) ([]engine.InventoryImage, error) {
	d.imu.Lock()
	defer d.imu.Unlock()
	return append([]engine.InventoryImage(nil), d.images...), nil
}

func (d *destroyDocker) InventoryServices(ctx context.Context) ([]engine.InventoryService, error) {
	d.bound.mu.Lock()
	defer d.bound.mu.Unlock()
	var out []engine.InventoryService
	for _, s := range d.bound.services {
		out = append(out, engine.InventoryService{ID: s.ID, Spec: s.Spec})
	}
	return out, nil
}

func (d *destroyDocker) RemoveContainer(_ context.Context, id string) error {
	d.imu.Lock()
	defer d.imu.Unlock()
	for i, c := range d.containers {
		if c.ID == id {
			d.containers = append(d.containers[:i], d.containers[i+1:]...)
			d.calls.add("container remove " + id)
			return nil
		}
	}
	return &engine.StatusError{Code: 404}
}

// removeImage removes the image a reference or ID names, unless a container uses it.
func (d *destroyDocker) removeImage(ref string) error {
	d.imu.Lock()
	defer d.imu.Unlock()
	for i, img := range d.images {
		if img.ID != ref && !slices.Contains(img.RepoTags, ref) && !slices.Contains(img.RepoDigests, ref) {
			continue
		}
		for _, c := range d.containers {
			if c.ImageID == img.ID {
				return &engine.StatusError{Code: 409}
			}
		}
		d.images = append(d.images[:i], d.images[i+1:]...)
		d.calls.add("image remove " + ref)
		return nil
	}
	return &engine.StatusError{Code: 404}
}

func (d *destroyDocker) RemoveUnusedImage(_ context.Context, ref string) error {
	return d.removeImage(ref)
}
func (d *destroyDocker) RemoveImageRef(_ context.Context, ref string) error {
	return d.removeImage(ref)
}

func (d *destroyDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	d.imu.Lock()
	defer d.imu.Unlock()
	for _, img := range d.images {
		if img.ID == ref || slices.Contains(img.RepoTags, ref) || slices.Contains(img.RepoDigests, ref) {
			return engine.Image{ID: img.ID}, nil
		}
	}
	return engine.Image{ID: "image"}, nil
}

func (d *destroyDocker) InspectImageContent(context.Context, string) (engine.ImageContent, error) {
	return engine.ImageContent{ID: "image"}, nil
}

func (d *destroyDocker) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	d.imu.Lock()
	defer d.imu.Unlock()
	return append([]engine.ComposeContainer(nil), d.project...), nil
}

func (d *destroyDocker) InspectContainer(ctx context.Context, id string) (engine.ContainerSnapshot, error) {
	if id == "database" {
		return runningComposeSnapshot(id), nil
	}
	return d.volumeDocker.InspectContainer(ctx, id)
}

func (d *destroyDocker) InspectVolume(context.Context, string) (engine.VolumeInfo, error) {
	return engine.VolumeInfo{Driver: "local"}, nil
}

func (d *destroyDocker) ProjectVolumes(context.Context, string) ([]string, error) {
	d.imu.Lock()
	defer d.imu.Unlock()
	return append([]string(nil), d.projectVolumes...), nil
}

const (
	helperTag   = "kedgr-helper:aabbccddeeff"
	acquiredRef = "ghcr.io/acme/api@sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
	heldRef     = "ghcr.io/acme/held@sha256:" + "2222222222222222222222222222222222222222222222222222222222222222"
)

// destroyFixture is one environment with everything Kedgr makes in it: managed ingress with a tunnel, an image app with a
// hostname and a volume, a stateful Compose app, the probe helper, a finished archive helper, one-off containers, and
// images Kedgr pulled. A few things are not Kedgr's, and must survive.
type destroyFixture struct {
	*ingressFixture
	docker   *destroyDocker
	runner   *fakeCompose
	tunnelID string
}

func newDestroyFixture(t *testing.T, adoptRecord bool) *destroyFixture {
	t.Helper()
	return newDestroyFixtureWithStore(t, adoptRecord, openStore(t))
}

// runInFakeTime admits req and waits for it in fake time, so an app's explicit deploy timeout, such as composeApp's 30 s,
// never races the real clock of a loaded runner (review S4-F13). It is for an operation that makes no HTTP call: a
// connection opened inside the bubble would outlive it. The Compose deploy of the fixture's db is one.
func (f *ingressFixture) runInFakeTime(req Request) state.Operation {
	f.t.Helper()
	var op state.Operation
	synctest.Test(f.t, func(t *testing.T) {
		admitted, _, err := admit(t, f.ctrl, t.Context(), Actor{ID: "admin", Admin: true}, req)
		if err != nil {
			t.Fatal(err)
		}
		// A failure-only watchdog, in fake time and far past any deploy timeout.
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if op, err = f.store.Operation(ctx, admitted.ID); err != nil || op.State == "running" {
			t.Fatalf("operation %+v %v, want it ended", op, err)
		}
	})
	if f.t.Failed() {
		f.t.FailNow()
	}
	return op
}

func newDestroyFixtureWithStore(t *testing.T, adoptRecord bool, s *state.Store) *destroyFixture {
	t.Helper()
	removeVolumeWait = 50 * time.Millisecond
	destroyTunnelWait = 200 * time.Millisecond
	t.Cleanup(func() { removeVolumeWait, destroyTunnelWait = 20*time.Second, time.Minute })
	f := newIngressFixtureWithStore(t, s)
	f.ctrl.Project = "demo"
	vd := &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{"demo-test_data": ""}}
	d := &destroyDocker{volumeDocker: vd, bound: f.bound, projectVolumes: []string{"shop-db_data"}}
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	runner.onDown = func(r engine.ComposeRun) {
		d.imu.Lock()
		d.project = nil
		if down, ok := r.Command.(engine.ComposeDown); ok && down.Volumes {
			d.projectVolumes = nil
		}
		d.imu.Unlock()
	}
	f.ctrl.Engine, f.ctrl.Compose, f.ctrl.StateDir = d, runner, t.TempDir()
	f.ctrl.Hosts = hostOf(d)
	m := withIngress(t, removeApps("api.example.com", "b.example.com"))
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	if adoptRecord {
		f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "b.example.com", Content: cloudflare.TunnelTarget(tunnelID), Proxied: true, Comment: teamComment})
	}
	if op := f.deploy("deploy-api", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy api %s: %s", op.State, op.Err)
	}
	db := composeApp(true)
	db.Project = m.Project // one environment runs one project
	if op := f.runInFakeTime(composeReq("deploy-db", composeFileOne, db)); op.State != "succeeded" {
		t.Fatalf("deploy db %s: %s", op.State, op.Err)
	}
	ctx := context.Background()
	acquire, _, err := f.store.Admit(ctx, state.Admission{RequestID: "acquire", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []state.AcquiredImage{{Ref: acquiredRef, ID: "id-acquired"}, {Ref: heldRef, ID: "id-held"}} {
		if err = f.store.RecordImageAcquired(ctx, fallbackNodeID, x.Ref, x.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.store.Finish(ctx, acquire.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	mine := func(extra map[string]string) map[string]string {
		labels := map[string]string{"kedgr.project": "demo", "kedgr.environment": ingressEnv}
		for k, v := range extra {
			labels[k] = v
		}
		return labels
	}
	d.images = []engine.InventoryImage{
		{ID: "id-helper", RepoTags: []string{helperTag}},
		{ID: "id-stale-helper", RepoTags: []string{"kedgr-helper:bbbbbbbbbbbb"}},
		{ID: "id-acquired", RepoDigests: []string{acquiredRef}},
		{ID: "id-held", RepoDigests: []string{heldRef}},
		{ID: "id-foreign", RepoTags: []string{"nginx:alpine"}},
	}
	d.containers = []engine.InventoryContainer{
		{ID: "probe-helper", Names: []string{"/kedgr-helper-test"}, ImageID: "id-helper", State: "running", Labels: mine(map[string]string{"kedgr.helper": "probe"})},
		{ID: "archive-done", Names: []string{"/archive-1"}, ImageID: "id-foreign", State: "exited", Labels: mine(map[string]string{"kedgr.helper": "archive"})},
		{ID: "restore-running", Names: []string{"/restore-1"}, ImageID: "id-helper", State: "running", Labels: mine(map[string]string{"kedgr.helper": "restore"})},
		{ID: "other-env-helper", Names: []string{"/other"}, ImageID: "id-foreign", State: "exited", Labels: map[string]string{"kedgr.environment": "elsewhere", "kedgr.helper": "archive"}},
		{ID: "hook-done", Names: []string{"/hook-1"}, ImageID: "id-foreign", State: "exited", Labels: mine(map[string]string{"kedgr.oneoff": "pre_hook", "kedgr.operation": "op1"})},
		{ID: "hook-running", Names: []string{"/hook-2"}, ImageID: "id-foreign", State: "running", Labels: mine(map[string]string{"kedgr.oneoff": "migration_apply", "kedgr.operation": "op2"})},
		{ID: "other-env-hook", Names: []string{"/hook-3"}, ImageID: "id-foreign", State: "exited", Labels: map[string]string{"kedgr.environment": "elsewhere", "kedgr.oneoff": "pre_hook"}},
		{ID: "foreign", Names: []string{"/nginx"}, ImageID: "id-held", State: "running", Labels: map[string]string{}},
	}
	d.project = []engine.ComposeContainer{{ID: "c1", Service: "database", State: "running"}}
	f.calls.reset()
	return &destroyFixture{ingressFixture: f, docker: d, runner: runner, tunnelID: tunnelID}
}

func (f *destroyFixture) destroy(requestID string, mutate func(*Request)) state.Operation {
	f.t.Helper()
	req := Request{DeployRequest: api.DeployRequest{RequestID: requestID, Kind: "destroy", Confirm: f.ctrl.id().String(), AllowRecreate: true}}
	if mutate != nil {
		mutate(&req)
	}
	return f.run(req)
}

func (f *destroyFixture) plan(mutate func(*Request)) *DestroyPlan {
	f.t.Helper()
	req := Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String(), AllowRecreate: true, DryRun: true}}
	if mutate != nil {
		mutate(&req)
	}
	p, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		f.t.Fatal(err)
	}
	if p.Destroy == nil {
		f.t.Fatal("no destroy plan")
	}
	return p.Destroy
}

func (f *destroyFixture) containerIDs() []string {
	f.docker.imu.Lock()
	defer f.docker.imu.Unlock()
	var ids []string
	for _, c := range f.docker.containers {
		ids = append(ids, c.ID)
	}
	return ids
}

func (f *destroyFixture) imageIDs() []string {
	f.docker.imu.Lock()
	defer f.docker.imu.Unlock()
	var ids []string
	for _, i := range f.docker.images {
		ids = append(ids, i.ID)
	}
	return ids
}

func (f *destroyFixture) allServices() []string {
	f.docker.bound.mu.Lock()
	defer f.docker.bound.mu.Unlock()
	var names []string
	for _, s := range f.docker.bound.services {
		names = append(names, specName(s.Spec))
	}
	return names
}

func TestDestroyRemovesWhatKedgrMadeInOrderAndKeepsTheRest(t *testing.T) {
	f := newDestroyFixture(t, true)
	ctx := context.Background()
	if err := f.store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "KEPT_SECRET"}, []byte("v")); err != nil {
		t.Fatal(err)
	}
	foreignRecord := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "A", Name: "other.example.com", Content: "203.0.113.9"})
	op := f.destroy("destroy", nil)
	if op.State != "succeeded" || op.Kind != "destroy" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if got := f.allServices(); len(got) != 0 {
		t.Fatalf("services left: %v", got)
	}
	if got := f.containerIDs(); !reflect.DeepEqual(got, []string{"restore-running", "other-env-helper", "hook-running", "other-env-hook", "foreign"}) {
		t.Fatalf("containers left: %v", got)
	}
	if got := f.imageIDs(); !reflect.DeepEqual(got, []string{"id-helper", "id-stale-helper", "id-held", "id-foreign"}) {
		// Every helper image stays, the unused one too: it belongs to the agent, which every hosted environment shares, and
		// another environment's backup may be about to use it. The held image stays while a foreign container uses it.
		t.Fatalf("images left: %v", got)
	}
	if got := describeRules(f.tunnelConfig(f.tunnelID)); !reflect.DeepEqual(got, []string{"||http_status:404"}) {
		t.Fatalf("rules %v", got)
	}
	records := f.cf.Records(f.zone)
	var names []string
	for _, r := range records {
		names = append(names, r.Name+"|"+r.Comment)
	}
	slices.Sort(names)
	if !reflect.DeepEqual(names, []string{"b.example.com|" + teamComment, "other.example.com|"}) {
		t.Fatalf("records %v", names)
	}
	if records[0].ID == "" || foreignRecord == "" {
		t.Fatal("setup")
	}
	if _, err := f.store.Ingress(ctx); err == nil {
		t.Fatal("managed ingress state is still stored")
	}
	if applied, err := f.store.AppliedApps(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("applied %v %v", applied, err)
	}
	if secrets, err := f.store.Secrets(ctx); err != nil || len(secrets) < 2 {
		t.Fatalf("secrets must stay: %v %v", secrets, err)
	}
	if h, err := f.store.History(ctx, ""); err != nil || len(h) < 3 {
		t.Fatalf("history must stay: %v %v", h, err)
	}
	if len(f.docker.removed) != 0 || f.docker.volumes["demo-test_data"] != "" {
		t.Fatalf("volumes are kept without --volumes: removed %v", f.docker.removed)
	}
	if runs := downRuns(f.runner); len(runs) != 1 || !reflect.DeepEqual(runs[0].Args(), []string{"down", "--remove-orphans"}) {
		t.Fatalf("down runs %+v", runs)
	}
	// Apps first, then the connector, then containers, then images.
	calls := f.calls.all()
	lastService, firstContainer, lastContainer, firstImage := -1, -1, -1, -1
	for i, c := range calls {
		switch {
		case strings.HasPrefix(c, "service delete"):
			lastService = i
		case strings.HasPrefix(c, "container remove"):
			if firstContainer < 0 {
				firstContainer = i
			}
			lastContainer = i
		case strings.HasPrefix(c, "image remove"):
			if firstImage < 0 {
				firstImage = i
			}
		}
	}
	if lastService < 0 || firstContainer < lastService || firstImage < lastContainer {
		t.Fatalf("order of removals: %v", calls)
	}
	got := steps(t, f.store, op.ID)
	for _, want := range []string{"api: deleted service demo-test-api-web", "db: brought down Compose project demo-test-db", "api: kept volume demo-test_data", "removed container kedgr-helper-test", "removed container archive-1", "kept container restore-1: running", "removed container hook-1", "kept container hook-2: running", "removed image " + acquiredRef + " on server test"} {
		if !hasStep(got, want) {
			t.Errorf("no step %q in %v", want, got)
		}
	}
	if f.connectorMissing() == false {
		t.Fatal("the connector is still there")
	}
}

// withoutImageMethods is the fixture's Docker with the two image methods shadowed by ones of another signature, so it no longer
// has them as the engine interfaces name them.
type withoutImageMethods struct{ *destroyDocker }

func (withoutImageMethods) InventoryImages()   {}
func (withoutImageMethods) RemoveUnusedImage() {}

// A destroy needs container inventory and removal only; an engine without image methods still gets its containers cleaned up.
func TestDestroyCleansContainersOfAnEngineWithoutImageMethods(t *testing.T) {
	f := newDestroyFixture(t, true)
	engine1 := withoutImageMethods{f.docker}
	f.ctrl.Engine = engine1
	f.ctrl.Hosts = hostOf(engine1)
	op := f.destroy("destroy", nil)
	if op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if got := f.containerIDs(); !reflect.DeepEqual(got, []string{"restore-running", "other-env-helper", "hook-running", "other-env-hook", "foreign"}) {
		t.Fatalf("containers left: %v", got)
	}
	if got := f.imageIDs(); len(got) != 5 {
		t.Fatalf("an engine without image methods lost images: %v", got)
	}
}

func TestDestroyDryRunListsEverythingAndChangesNothing(t *testing.T) {
	f := newDestroyFixture(t, true)
	before := f.cf.Snapshot()
	p := f.plan(func(r *Request) { r.Tunnel = true })
	if len(p.Blockers) != 0 {
		t.Fatalf("blockers %v", p.Blockers)
	}
	var apps []string
	for _, a := range p.Apps {
		apps = append(apps, a.App)
	}
	if !reflect.DeepEqual(apps, []string{"api", "db"}) {
		t.Fatalf("apps %v", apps)
	}
	if !reflect.DeepEqual(p.Helpers, []string{"kedgr-helper-test", "archive-1"}) || !reflect.DeepEqual(p.OneOffs, []string{"hook-1"}) {
		t.Fatalf("helpers %v one-offs %v", p.Helpers, p.OneOffs)
	}
	if !reflect.DeepEqual(p.Images, []string{acquiredRef}) {
		t.Fatalf("images %v", p.Images)
	}
	if !p.RemoveConnector {
		t.Fatal("the plan does not say the connector goes")
	}
	if p.Tunnel == nil || p.Tunnel.Name != ingressTunnel || p.Tunnel.ID != f.tunnelID {
		t.Fatalf("tunnel %+v", p.Tunnel)
	}
	if got := f.allServices(); len(got) != 3 {
		t.Fatalf("a dry run deleted services: %v", got)
	}
	if len(f.containerIDs()) != 8 || len(f.imageIDs()) != 5 {
		t.Fatal("a dry run removed containers or images")
	}
	if !reflect.DeepEqual(f.cf.Snapshot(), before) {
		t.Fatal("a dry run changed Cloudflare")
	}
	if len(downRuns(f.runner)) != 0 {
		t.Fatal("a dry run brought a project down")
	}
	if _, err := f.store.Ingress(context.Background()); err != nil {
		t.Fatalf("a dry run forgot the ingress: %v", err)
	}
}

func TestDestroyRefusesWholeWhenAStatefulComposeAppNeedsAllowRecreate(t *testing.T) {
	f := newDestroyFixture(t, true)
	p := f.plan(func(r *Request) { r.AllowRecreate = false })
	if !reflect.DeepEqual(p.Blockers, []string{"removing stateful app db needs --allow-recreate"}) {
		t.Fatalf("blockers %v", p.Blockers)
	}
	before := f.cf.Snapshot()
	op := f.destroy("refused", func(r *Request) { r.AllowRecreate = false })
	if op.State != "failed" || op.Err != "removing stateful app db needs --allow-recreate" {
		t.Fatalf("destroy %s: %q", op.State, op.Err)
	}
	if op.Public.Category().Code() != reason.ComposeStatefulRemoveFlag || op.Public.Reason().Code() != reason.ComposeStatefulRemoveFlag {
		t.Fatalf("destroy Public = (%q, %q), want (%q, %q)", op.Public.Category().Code(), op.Public.Reason().Code(), reason.ComposeStatefulRemoveFlag, reason.ComposeStatefulRemoveFlag)
	}
	if got := f.allServices(); len(got) != 3 {
		t.Fatalf("nothing may be removed: %v", got)
	}
	if len(f.containerIDs()) != 8 || len(f.imageIDs()) != 5 || len(downRuns(f.runner)) != 0 || !reflect.DeepEqual(f.cf.Snapshot(), before) {
		t.Fatal("something was removed")
	}
	if applied, _ := f.store.AppliedApps(context.Background()); len(applied) != 3 {
		t.Fatalf("applied %v", applied)
	}
}

func TestDestroyDeletesVolumesOnlyWithTheFlag(t *testing.T) {
	f := newDestroyFixture(t, true)
	op := f.destroy("volumes", func(r *Request) { r.Volumes = true })
	if op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if !reflect.DeepEqual(f.docker.removed, []string{"demo-test_data"}) {
		t.Fatalf("removed volumes %v", f.docker.removed)
	}
	if runs := downRuns(f.runner); len(runs) != 1 || !reflect.DeepEqual(runs[0].Args(), []string{"down", "--remove-orphans", "--volumes"}) {
		t.Fatalf("down runs %+v", runs)
	}
}

func TestDestroyNeedsAnAdministratorAndTheEnvironmentName(t *testing.T) {
	f := newDestroyFixture(t, true)
	ctx := context.Background()
	confirmOK := f.ctrl.id().String()
	req := Request{DeployRequest: api.DeployRequest{RequestID: "d", Kind: "destroy", Confirm: confirmOK}}
	if _, _, err := admit(t, f.ctrl, ctx, Actor{ID: "ci"}, req); !errors.Is(err, errDestroyAdmin) {
		t.Fatalf("admit as deploy: %v", err)
	}
	if _, err := f.ctrl.Plan(ctx, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: confirmOK, DryRun: true}}); !errors.Is(err, errDestroyAdmin) {
		t.Fatalf("plan as deploy: %v", err)
	}
	for _, confirm := range []string{"", "other", "TEST", confirmOK + " "} {
		req.Confirm = confirm
		if _, _, err := admit(t, f.ctrl, ctx, Actor{ID: "admin", Admin: true}, req); !errors.Is(err, errDestroyConfirm) {
			t.Fatalf("admit with %q: %v", confirm, err)
		}
		if _, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: confirm, DryRun: true}}); !errors.Is(err, errDestroyConfirm) {
			t.Fatalf("plan with %q: %v", confirm, err)
		}
	}
	if got := f.allServices(); len(got) != 3 {
		t.Fatalf("services %v", got)
	}
}

// TestDestroyNeedsProjectAndEnvironmentToConfirm: the confirmation is project/environment; the environment alone is refused
// and nothing is removed.
func TestDestroyNeedsProjectAndEnvironmentToConfirm(t *testing.T) {
	f := newDestroyFixture(t, true)
	ctx := context.Background()
	before := f.allServices()
	containers, images := f.containerIDs(), f.imageIDs()
	req := Request{DeployRequest: api.DeployRequest{RequestID: "d", Kind: "destroy", Confirm: ingressEnv, AllowRecreate: true}}
	if _, _, err := admit(t, f.ctrl, ctx, Actor{ID: "admin", Admin: true}, req); !errors.Is(err, errDestroyConfirm) {
		t.Fatalf("admit with environment alone: %v", err)
	}
	if _, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: ingressEnv, AllowRecreate: true, DryRun: true}}); !errors.Is(err, errDestroyConfirm) {
		t.Fatalf("plan with environment alone: %v", err)
	}
	if !reflect.DeepEqual(f.allServices(), before) || !reflect.DeepEqual(f.containerIDs(), containers) || !reflect.DeepEqual(f.imageIDs(), images) {
		t.Fatal("nothing must be removed when confirmation names only the environment")
	}
}

func TestDestroyTwiceIsHarmless(t *testing.T) {
	f := newDestroyFixture(t, true)
	if op := f.destroy("first", nil); op.State != "succeeded" {
		t.Fatalf("first %s: %s", op.State, op.Err)
	}
	before := f.cf.Snapshot()
	containers, images := f.containerIDs(), f.imageIDs()
	f.calls.reset()
	op := f.destroy("second", nil)
	if op.State != "succeeded" {
		t.Fatalf("second %s: %s", op.State, op.Err)
	}
	if !reflect.DeepEqual(f.cf.Snapshot(), before) || !reflect.DeepEqual(f.containerIDs(), containers) || !reflect.DeepEqual(f.imageIDs(), images) || f.calls.count("service delete") != 0 {
		t.Fatalf("a second destroy changed something: %v", f.calls.all())
	}
}

func TestDestroyLeavesTheHelperAndOneOffsOfOtherEnvironments(t *testing.T) {
	c := Controller{Project: "shop", Environment: "test"}
	for _, kind := range []string{"kedgr.helper", "kedgr.oneoff"} {
		for _, labels := range []map[string]string{
			{"kedgr.project": "blog", "kedgr.environment": "test", kind: "archive"},
			{"kedgr.project": "shop", "kedgr.environment": "prod", kind: "archive"},
		} {
			if name, _ := c.destroyable(engine.InventoryContainer{ID: "foreign", Names: []string{"/foreign"}, Labels: labels}); name != "" {
				t.Errorf("foreign %s accepted for removal: %v", kind, labels)
			}
		}
	}
}

func TestDestroyDeletesACleanTunnel(t *testing.T) {
	f := newDestroyFixture(t, false)
	p := f.plan(func(r *Request) { r.Tunnel = true })
	if p.Tunnel == nil || !p.Tunnel.Delete || len(p.Tunnel.Reasons) != 0 {
		t.Fatalf("plan %+v", p.Tunnel)
	}
	op := f.destroy("tunnel", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if f.tunnel() != nil {
		t.Fatal("the clean tunnel is still there")
	}
	if !hasStep(steps(t, f.store, op.ID), "deleted tunnel "+ingressTunnel) {
		t.Fatalf("steps %v", steps(t, f.store, op.ID))
	}
	if secrets, _ := f.store.Secrets(context.Background()); len(secrets) == 0 {
		t.Fatal("the API token secret must stay")
	}
}

func TestDestroyDeletesTheTunnelAfterARecordFailedAndWasRetried(t *testing.T) {
	f := newDestroyFixture(t, false)
	m := withIngress(t, removeApps("api.example.com", "b.example.com", "c.example.com"))
	f.failedPublish("dns-down", http.MethodPost, m)
	if op := f.deploy("retry", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("retry %s: %s", op.State, op.Err)
	}
	op := f.destroy("tunnel", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if f.tunnel() != nil {
		t.Fatalf("the tunnel is still there: %v", steps(t, f.store, op.ID))
	}
}

func TestDestroyKeepsATunnelThatIsNotClean(t *testing.T) {
	cases := []struct {
		name   string
		seed   func(f *destroyFixture)
		reason string
	}{
		{
			name: "a foreign rule",
			seed: func(f *destroyFixture) {
				cfg := f.tunnelConfig(f.tunnelID)
				cfg.Ingress = append([]cloudflare.Rule{rule("foreign.example.com", "http://foreign:80")}, cfg.Ingress...)
				raw, err := json.Marshal(cfg)
				if err != nil {
					f.t.Fatal(err)
				}
				f.cf.SetConfig(f.tunnelID, raw)
			},
			reason: "a rule for foreign.example.com remains",
		},
		{
			name: "a record in another zone",
			seed: func(f *destroyFixture) {
				zone := f.cf.AddZone("example.net")
				f.cf.AddRecord(zone, cloudflare.DNSRecord{Type: "CNAME", Name: "www.example.net", Content: cloudflare.TunnelTarget(f.tunnelID), Proxied: true})
			},
			reason: "a DNS record for www.example.net points at the tunnel",
		},
		{
			name: "an adopted record",
			seed: func(f *destroyFixture) {
				f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "kept.example.com", Content: cloudflare.TunnelTarget(f.tunnelID), Proxied: true})
			},
			reason: "a DNS record for kept.example.com points at the tunnel",
		},
		{
			name: "active connections",
			seed: func(f *destroyFixture) {
				f.cf.SetTunnelStatus(f.tunnelID, "healthy", 2)
			},
			reason: "the tunnel still has 2 active connections",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDestroyFixture(t, false)
			tc.seed(f)
			p := f.plan(func(r *Request) { r.Tunnel = true })
			if tc.name != "active connections" {
				if p.Tunnel == nil || p.Tunnel.Delete || !reflect.DeepEqual(p.Tunnel.Reasons, []string{tc.reason}) {
					t.Fatalf("plan %+v", p.Tunnel)
				}
			}
			op := f.destroy("tunnel", func(r *Request) { r.Tunnel = true })
			if op.State != "succeeded" {
				t.Fatalf("destroy %s: %s", op.State, op.Err)
			}
			if f.tunnel() == nil {
				t.Fatal("the tunnel was deleted")
			}
			if !hasStep(steps(t, f.store, op.ID), "kept tunnel "+ingressTunnel+": "+tc.reason) {
				t.Fatalf("steps %v", steps(t, f.store, op.ID))
			}
			// Everything else is gone all the same.
			if got := f.allServices(); len(got) != 0 {
				t.Fatalf("services %v", got)
			}
		})
	}
}

func TestDestroyTunnelWithoutManagedIngressReportsNoManagedTunnel(t *testing.T) {
	f := newIngressFixture(t)
	f.ctrl.Project = "demo"
	engine2 := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}, bound: f.bound}
	f.ctrl.Engine = engine2
	f.ctrl.Hosts = hostOf(engine2)
	confirm := f.ctrl.id().String()
	p, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: confirm, Tunnel: true, DryRun: true}})
	if err != nil || p.Destroy == nil || p.Destroy.Tunnel == nil || p.Destroy.Tunnel.Delete || !reflect.DeepEqual(p.Destroy.Tunnel.Reasons, []string{"no managed tunnel"}) {
		t.Fatalf("plan %+v %v", p.Destroy, err)
	}
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "d", Kind: "destroy", Confirm: confirm, Tunnel: true}})
	if op.State != "succeeded" || !hasStep(steps(t, f.store, op.ID), "no managed tunnel") {
		t.Fatalf("destroy %s: %s %v", op.State, op.Err, steps(t, f.store, op.ID))
	}
}

func TestRecoveryFinishesAnInterruptedDestroy(t *testing.T) {
	f := newDestroyFixtureWithStore(t, true, openDurableStore(t))
	ctx := context.Background()
	web, worker := idOf2(t, f, "demo-test-api-web"), idOf2(t, f, "demo-test-api-worker")
	live, _ := f.docker.InspectService(ctx, "demo-test-api-web")
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "destroy", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range []struct{ role, name, id string }{{"web", "demo-test-api-web", web}, {"worker", "demo-test-api-worker", worker}} {
		if err = f.store.RecordIntent(ctx, op.ID, state.Intent{Ordinal: i + 1, Kind: removeServiceKind, Role: b.role, Name: b.name, ServiceID: b.id, Before: live.Spec, Desired: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.docker.DeleteService(ctx, web); err != nil {
		t.Fatal(err)
	}
	if err = f.ctrl.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" || got.Err != "destroy interrupted; run destroy again" {
		t.Fatalf("operation %+v %v", got, err)
	}
	if _, err = f.docker.InspectService(ctx, "demo-test-api-worker"); !serviceMissing(err) {
		t.Fatalf("the half-done service deletion was not finished: %v", err)
	}
	if again := f.destroy("again", nil); again.State != "succeeded" {
		t.Fatalf("destroy again %s: %s", again.State, again.Err)
	}
}

func idOf2(t *testing.T, f *destroyFixture, name string) string {
	t.Helper()
	live, err := f.docker.InspectService(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return live.ID
}

func TestALaterDestroyDeletesATunnelThatWasKept(t *testing.T) {
	f := newDestroyFixture(t, false)
	cfg := f.tunnelConfig(f.tunnelID)
	cfg.Ingress = append([]cloudflare.Rule{rule("foreign.example.com", "http://foreign:80")}, cfg.Ingress...)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(f.tunnelID, raw)
	first := f.destroy("first", func(r *Request) { r.Tunnel = true })
	if first.State != "succeeded" || f.tunnel() == nil {
		t.Fatalf("first %s: %s", first.State, first.Err)
	}
	if got := describeRules(f.tunnelConfig(f.tunnelID)); !reflect.DeepEqual(got, []string{"foreign.example.com||http://foreign:80", "||http_status:404"}) {
		t.Fatalf("the foreign rule must stay: %v", got)
	}
	// The plan of a later destroy knows the tunnel although managed ingress is gone.
	if p := f.plan(func(r *Request) { r.Tunnel = true }); p.Tunnel == nil || p.Tunnel.Delete || p.Tunnel.ID != f.tunnelID || len(p.Tunnel.Reasons) != 1 {
		t.Fatalf("plan %+v", p.Tunnel)
	}
	// Someone removes the foreign rule.
	raw, _ = json.Marshal(rulesOf(rule("", "http_status:404")))
	f.cf.SetConfig(f.tunnelID, raw)
	second := f.destroy("second", func(r *Request) { r.Tunnel = true })
	if second.State != "succeeded" || f.tunnel() != nil {
		t.Fatalf("second %s: %s", second.State, second.Err)
	}
	if third := f.destroy("third", func(r *Request) { r.Tunnel = true }); !hasStep(steps(t, f.store, third.ID), "no managed tunnel") {
		t.Fatalf("a deleted tunnel is not remembered: %v", steps(t, f.store, third.ID))
	}
}

func TestDestroyWithoutTheFlagLeavesTheTunnelAlone(t *testing.T) {
	f := newDestroyFixture(t, false)
	installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
	if op := f.destroy("plain", nil); op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	live, err := f.api.GetTunnel(t.Context(), ingressAccount, f.tunnelID)
	if err != nil || live.Name != ingressTunnel || live.DeletedAt != nil {
		t.Fatalf("plain destroy changed tunnel: %+v %v", live, err)
	}
	if slices.Contains(writesSince(f.ingressFixture, 0), "tunnel_rename") {
		t.Fatal("plain destroy renamed tunnel")
	}
	f.applyIngress("reapply", withIngress(t, removeApps("api.example.com", "b.example.com")))
	if got := f.tunnel(); got == nil || got.ID != f.tunnelID {
		t.Fatalf("plain destroy did not allow reuse: %+v", got)
	}
}

// A deleted service's task containers go a moment after the service. The images they use must not be skipped for that.
func TestDestroyWaitsForTheTaskContainersOfDeletedServicesBeforeRemovingImages(t *testing.T) {
	f := newDestroyFixture(t, false)
	removeVolumeWait = 5 * time.Second
	f.docker.imu.Lock()
	f.docker.containers = append(f.docker.containers, engine.InventoryContainer{ID: "task-api", ImageID: "id-acquired", State: "running", Labels: map[string]string{"com.docker.swarm.service.name": "demo-test-api-web"}})
	f.docker.laggards = map[string][]string{"demo-test-api-web": {"task-api"}}
	f.docker.imu.Unlock()
	op := f.destroy("lag", nil)
	if op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if slices.Contains(f.imageIDs(), "id-acquired") {
		t.Fatalf("the image of a deleted service's task was kept: %v", f.imageIDs())
	}
}

func TestDestroyKeepsAnImageAnotherEnvironmentRetains(t *testing.T) {
	f := newDestroyFixture(t, false)
	f.ctrl.Foreign = func(context.Context) (Foreign, error) {
		return Foreign{Images: map[string]bool{acquiredRef: true}}, nil
	}
	op := f.destroy("destroy-retained", nil)
	if op.State != "succeeded" {
		t.Fatalf("destroy: %+v", op)
	}
	if !slices.Contains(f.imageIDs(), "id-acquired") {
		t.Fatalf("retained image removed: %v", f.imageIDs())
	}
}

func TestDestroyReadsForeignImagesBeforeRemovingAnything(t *testing.T) {
	for _, afterPlan := range []bool{false, true} {
		t.Run(fmt.Sprint(afterPlan), func(t *testing.T) {
			base := newIngressFixture(t)
			base.ctrl.Project = "demo"
			d := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: base.docker, volumes: map[string]string{}}, bound: base.bound}
			d.containers = []engine.InventoryContainer{{ID: "helper", Names: []string{"helper"}, ImageID: "image", State: "exited", Labels: map[string]string{"kedgr.project": "demo", "kedgr.environment": ingressEnv, "kedgr.helper": "probe"}}}
			base.ctrl.Engine = d
			base.ctrl.Hosts = hostOf(d)
			base.calls.reset()
			reads := 0
			base.ctrl.Foreign = func(context.Context) (Foreign, error) {
				reads++
				if reads > 1 {
					return Foreign{}, errors.New("peer unavailable")
				}
				return Foreign{Images: map[string]bool{}}, nil
			}
			req := Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: base.ctrl.id().String()}}
			if afterPlan {
				if _, err := base.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); err != nil {
					t.Fatal(err)
				}
			}
			op := base.run(req)
			if afterPlan {
				if op.State != "failed" || op.Err != "release history unavailable" || base.calls.count("container remove") != 0 {
					t.Fatalf("outcome %+v, calls %v", op, base.calls.all())
				}
			} else if op.State != "succeeded" || reads != 1 || base.calls.count("container remove") != 1 {
				t.Fatalf("outcome %+v reads %d calls %v", op, reads, base.calls.all())
			}
		})
	}
}

func TestKeptTunnelCannotBeTakenOrDeletedByPeer(t *testing.T) {
	f := newDestroyFixture(t, false)
	if op := f.destroy("keep-tunnel", nil); op.State != "succeeded" {
		t.Fatalf("destroy: %+v", op)
	}
	if err := f.ctrl.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	kept, err := f.store.KeptTunnel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	peer := &Controller{Store: f.store, Environment: f.ctrl.Environment, Project: f.ctrl.Project, CloudflareURL: f.ctrl.CloudflareURL}
	peer.Foreign = func(context.Context) (Foreign, error) { return Foreign{Ingress: []state.IngressState{kept}}, nil }
	if _, err := peer.ingressTargetFor(context.Background(), ingressManifest(t, "")); err == nil || err.Error() != errTunnelForeign.Text() {
		t.Fatalf("peer ingress: %v", err)
	}
	f.ctrl.Foreign = func(context.Context) (Foreign, error) { return Foreign{Ingress: []state.IngressState{kept}}, nil }
	plan := f.plan(func(r *Request) { r.Tunnel = true })
	if plan.Tunnel == nil || plan.Tunnel.Delete || !slices.Contains(plan.Tunnel.Reasons, errTunnelForeign.Text()) {
		t.Fatalf("destroy plan: %+v", plan.Tunnel)
	}
	op := f.destroy("refuse-peer-tunnel", func(r *Request) { r.Tunnel = true })
	if err := f.ctrl.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.tunnel() == nil {
		t.Fatalf("destroy deleted peer tunnel: %+v", op)
	}
}

func TestKeptPeerTunnelDoesNotDiscloseHostnames(t *testing.T) {
	f := newDestroyFixture(t, false)
	if op := f.destroy("keep", nil); op.State != "succeeded" {
		t.Fatalf("destroy: %+v", op)
	}
	if err := f.ctrl.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	kept, err := f.store.KeptTunnel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const peerHost = "private-peer.example.com"
	raw, err := json.Marshal(rulesOf(rule(peerHost, "http://peer:80"), rule("", "http_status:404")))
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(f.tunnelID, raw)
	f.ctrl.Foreign = func(context.Context) (Foreign, error) { return Foreign{Ingress: []state.IngressState{kept}}, nil }
	plan := f.plan(func(r *Request) { r.Tunnel = true })
	planJSON, _ := json.Marshal(plan)
	if strings.Contains(string(planJSON), peerHost) {
		t.Fatalf("plan exposed peer hostname: %s", planJSON)
	}
	op := f.destroy("peer-tunnel", func(r *Request) { r.Tunnel = true })
	if err := f.ctrl.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	events, err := f.store.EventsAfter(context.Background(), op.ID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	eventJSON, _ := json.Marshal(events)
	if strings.Contains(string(eventJSON), peerHost) {
		t.Fatalf("events exposed peer hostname: %s", eventJSON)
	}
	if f.tunnel() == nil {
		t.Fatal("peer tunnel deleted")
	}
}

func TestDestroyIncludesComposeIngressOnce(t *testing.T) {
	f := newDestroyFixture(t, false)
	ctx := context.Background()
	const host = "compose.example.com"
	target := "http://demo-test-db-database-1:80"
	cfg := f.tunnelConfig(f.tunnelID)
	cfg.Ingress = append(cfg.Ingress[:len(cfg.Ingress)-1], cloudflare.Rule{Hostname: host, Service: target}, cloudflare.Rule{Hostname: "unrelated.example.com", Service: "http://unrelated:80"}, cloudflare.Rule{Service: "http_status:404"})
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(f.tunnelID, raw)
	record := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: host, Content: cloudflare.TunnelTarget(f.tunnelID), Proxied: true, Comment: cloudflare.RecordComment(f.ctrl.id())})
	seedOwnedRoute(t, f.ingressFixture, state.IngressRoute{Hostname: host, App: "db", Role: "database", Service: target, RouteCreated: true, DNSCreated: true, ZoneID: f.zone, DNSRecordID: record})
	unrelated := cloudflare.DNSRecord{Type: "CNAME", Name: "unrelated.example.com", Content: cloudflare.TunnelTarget(f.tunnelID), Proxied: true, TTL: 1, Comment: teamComment}
	unrelated.ID = f.cf.AddRecord(f.zone, unrelated)
	var reads atomic.Int32
	// The app plan and final environment reconciliation each read this DNS record once.
	server := httptest.NewServer(logRequests(f.calls, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("name") == host {
			reads.Add(1)
		}
		f.cf.Handler().ServeHTTP(w, r)
	})))
	t.Cleanup(server.Close)
	f.ctrl.CloudflareURL = server.URL + "/client/v4"
	before := f.cf.Snapshot()
	p := f.plan(func(r *Request) { r.Tunnel = true })
	counts := map[string]int{}
	for _, app := range p.Apps {
		for _, ch := range app.Ingress {
			counts[ch.Hostname]++
			if app.App == "db" && (ch.Route != "remove" || ch.DNS != "remove") {
				t.Errorf("Compose destroy actions %+v", ch)
			}
		}
	}
	for _, ch := range p.Ingress {
		counts[ch.Hostname]++
	}
	for _, hostname := range []string{"api.example.com", "b.example.com", host} {
		if counts[hostname] != 1 {
			t.Errorf("destroy plans hostname %s %d times, want once", hostname, counts[hostname])
		}
	}
	if counts["unrelated.example.com"] != 0 {
		t.Errorf("destroy plans unrelated hostname: %v", counts)
	}
	if reads.Load() != 2 {
		t.Errorf("Compose route planning read its DNS record %d times, want 2", reads.Load())
	}
	if p.Tunnel == nil || p.Tunnel.Delete || !slices.Equal(p.Tunnel.Reasons, []string{"a rule for unrelated.example.com remains", "a DNS record for unrelated.example.com points at the tunnel"}) {
		t.Errorf("tunnel plan did not account for both app kinds: %+v", p.Tunnel)
	}
	if !reflect.DeepEqual(before, f.cf.Snapshot()) || len(downRuns(f.runner)) != 0 {
		t.Error("destroy preview changed resources")
	}
	op := f.destroy("destroy-compose-ingress", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("destroy %s: %s", op.State, op.Err)
	}
	if got := describeRules(f.tunnelConfig(f.tunnelID)); !slices.Equal(got, []string{"unrelated.example.com||http://unrelated:80", "||http_status:404"}) {
		t.Errorf("destroy changed unrelated rules or retained managed rules: %v", got)
	}
	if got := f.cf.Records(f.zone); !reflect.DeepEqual(got, []cloudflare.DNSRecord{unrelated}) {
		t.Errorf("destroy DNS records %+v, want only unrelated record", got)
	}
	if rows, err := f.store.IngressRoutes(ctx, ""); err != nil || len(rows) != 0 {
		t.Errorf("destroy retained route rows: %+v %v", rows, err)
	}
	if len(downRuns(f.runner)) != 1 {
		t.Errorf("ComposeDown count %d, want 1", len(downRuns(f.runner)))
	}
}

func TestKeptTunnelName(t *testing.T) {
	const id = "12ab34cd-0000-4000-8000-000000000001"
	for _, tc := range []struct{ name, id, want string }{
		{"demo-test", id, "demo-test-12ab34cd-kept-by-kedgr"},
		{"custom", id, "custom-12ab34cd-kept-by-kedgr"},
		{strings.Repeat("n", 63), id, strings.Repeat("n", 63) + "-12ab34cd-kept-by-kedgr"},
		{"custom_name", id, "custom_name-12ab34cd-kept-by-kedgr"},
		{"already-12ab34cd-kept-by-kedgr", id, "already-12ab34cd-kept-by-kedgr-12ab34cd-kept-by-kedgr"},
		{"demo-test", "90abcdef-0000-4000-8000-000000000002", "demo-test-90abcdef-kept-by-kedgr"},
		{"demo-test", "12AB34CD-0000-4000-8000-000000000001", "demo-test-12ab34cd-kept-by-kedgr"},
		{"demo-test", "", ""}, {"demo-test", "short", ""}, {"demo-test", "not-hex!-0000", ""},
	} {
		t.Run(tc.name+"/"+tc.id, func(t *testing.T) {
			if got := keptTunnelName(tc.name, tc.id); got != tc.want {
				t.Fatalf("keptTunnelName = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDestroyRenamesOnlyCreatedRestrictedTunnels(t *testing.T) {
	for _, mode := range []string{"created", "adopted", "legacy", "peer", "manual"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			base := newIngressFixture(t)
			base.ctrl.Project = "demo"
			d := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: base.docker, volumes: map[string]string{}}, bound: base.bound}
			base.ctrl.Engine, base.ctrl.Hosts = d, hostOf(d)
			if mode == "adopted" || mode == "legacy" {
				base.cf.AddTunnel(ingressTunnel, true)
			}
			if mode == "legacy" {
				op := openIngressPlan(t, base.store)
				if err := base.store.SetIngress(ctx, op.ID, state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: base.tunnel().ID, TunnelName: ingressTunnel, DNS: true}); err != nil {
					t.Fatal(err)
				}
				if err := base.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
					t.Fatal(err)
				}
			} else {
				base.applyIngress("apply", ingressManifest(t, ""))
			}
			f := &destroyFixture{ingressFixture: base, docker: d, tunnelID: base.tunnel().ID}
			st, err := f.store.Ingress(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if mode != "manual" {
				installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
			}
			if mode == "manual" {
				f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "other.example.com", Content: cloudflare.TunnelTarget(f.tunnelID)})
			}
			if mode == "peer" {
				if op := f.destroy("plain", nil); op.State != "succeeded" {
					t.Fatalf("plain destroy: %+v", op)
				}
				f.ctrl.Foreign = func(context.Context) (Foreign, error) { return Foreign{Ingress: []state.IngressState{st}}, nil }
			}
			if mode == "created" {
				for _, live := range []cloudflare.Tunnel{{ID: "other", Name: ingressTunnel}, {ID: f.tunnelID, Name: "operator-name"}} {
					if name, err := f.ctrl.keptTunnelRename(ctx, st, live); err != nil || name != "" {
						t.Fatalf("unexpected live identity eligible: %+v %q %v", live, name, err)
					}
				}
			}
			mark := writeCount(base)
			op := f.destroy("destroy", func(r *Request) { r.Tunnel = true })
			if op.State != "succeeded" {
				t.Fatalf("destroy: %+v", op)
			}
			live, err := f.api.GetTunnel(ctx, ingressAccount, f.tunnelID)
			want := ingressTunnel
			if mode == "created" {
				want = fmt.Sprintf("%s-%.8s-kept-by-kedgr", ingressTunnel, f.tunnelID)
			}
			if err != nil || live.Name != want || live.DeletedAt != nil {
				t.Fatalf("live tunnel: %+v %v, want %s", live, err, want)
			}
			renames := 0
			for _, w := range f.cf.Snapshot().Writes[mark:] {
				if w.Kind == "tunnel_rename" {
					renames++
				}
			}
			wantRenames := 0
			if mode == "created" {
				wantRenames = 1
			}
			if renames != wantRenames {
				t.Fatalf("rename writes = %d, want %d", renames, wantRenames)
			}
		})
	}
}

func TestKeptTunnelRenameFailureIsAdvisory(t *testing.T) {
	f := newDestroyFixture(t, false)
	ctx := t.Context()
	installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
	before, err := f.store.Ingress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.cf.FailRequests(http.MethodPatch, "/accounts/"+ingressAccount+"/cfd_tunnel/"+f.tunnelID, http.StatusNotFound)
	op := f.destroy("rename-refused", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("rename refusal failed destroy: %+v", op)
	}
	if got := steps(t, f.store, op.ID); !slices.Contains(got, "could not rename kept tunnel "+ingressTunnel+"; it keeps its name") {
		t.Fatalf("missing exact advisory: %v", got)
	}
	if kept, err := f.store.KeptTunnel(ctx); err != nil || !reflect.DeepEqual(kept, before) {
		t.Fatalf("refusal changed kept record: %+v %v, want %+v", kept, err, before)
	}
	live, err := f.api.GetTunnel(ctx, ingressAccount, f.tunnelID)
	if err != nil || live.Name != ingressTunnel || live.DeletedAt != nil {
		t.Fatalf("refusal changed live tunnel: %+v %v", live, err)
	}
	f.cf.ClearFailures()
	retry := f.destroy("rename-retry", func(r *Request) { r.Tunnel = true })
	if retry.State != "succeeded" {
		t.Fatalf("retry: %+v", retry)
	}
	target := fmt.Sprintf("%s-%.8s-kept-by-kedgr", ingressTunnel, f.tunnelID)
	if kept, err := f.store.KeptTunnel(ctx); err != nil || kept.TunnelID != f.tunnelID || kept.TunnelName != target {
		t.Fatalf("retry kept record: %+v %v", kept, err)
	}
	if !slices.Contains(steps(t, f.store, retry.ID), "renamed kept tunnel "+ingressTunnel+" to "+target) {
		t.Fatalf("retry steps: %v", steps(t, f.store, retry.ID))
	}
}

func TestKeptTunnelRenameRecordRetry(t *testing.T) {
	f := newDestroyFixture(t, false)
	ctx := t.Context()
	installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
	if op := f.destroy("plain", nil); op.State != "succeeded" {
		t.Fatalf("plain destroy: %+v", op)
	}
	target := fmt.Sprintf("%s-%.8s-kept-by-kedgr", ingressTunnel, f.tunnelID)
	if err := f.api.RenameTunnel(ctx, ingressAccount, f.tunnelID, target); err != nil {
		t.Fatal(err)
	}
	before := f.cf.Snapshot()
	op := f.destroy("save-renamed", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("retry destroy: %+v", op)
	}
	if kept, err := f.store.KeptTunnel(ctx); err != nil || kept.TunnelID != f.tunnelID || kept.TunnelName != target {
		t.Fatalf("retry did not save confirmed name: %+v %v", kept, err)
	}
	if after := f.cf.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("retry wrote to Cloudflare: before %+v after %+v", before, after)
	}
	for _, step := range steps(t, f.store, op.ID) {
		if strings.HasPrefix(step, "renamed kept tunnel ") {
			t.Fatalf("retry emitted PATCH success: %s", step)
		}
	}
}

func TestIngressApplyAfterKeptTunnelRename(t *testing.T) {
	f := newDestroyFixture(t, false)
	ctx := t.Context()
	installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
	if op := f.destroy("rename", func(r *Request) { r.Tunnel = true }); op.State != "succeeded" {
		t.Fatalf("destroy: %+v", op)
	}
	f.applyIngress("reapply", withIngress(t, removeApps("api.example.com", "b.example.com")))
	fresh := f.tunnel()
	if fresh == nil || fresh.ID == f.tunnelID {
		t.Fatalf("reapply reused renamed tunnel: %+v", fresh)
	}
	old, err := f.api.GetTunnel(ctx, ingressAccount, f.tunnelID)
	target := fmt.Sprintf("%s-%.8s-kept-by-kedgr", ingressTunnel, f.tunnelID)
	if err != nil || old.Name != target || old.DeletedAt != nil {
		t.Fatalf("old renamed tunnel: %+v %v", old, err)
	}
	if _, err := f.store.KeptTunnel(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reapply did not clear single kept record: %v", err)
	}
}
