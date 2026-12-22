package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

const (
	parkFrom = "10.0.0.1:7443"
	parkTo   = "10.0.0.2:7443"
	dbPin    = "ghcr.io/acme/db@sha256:" + "3333333333333333333333333333333333333333333333333333333333333333"
)

var parkActor = state.Actor{ID: "admin"}

// parkDocker is the Docker of a park test: the destroy fixture's Docker, whose Compose container runs an image with a
// registry digest, whose volumes have a creation time, and which can refuse to read a volume.
type parkDocker struct {
	*destroyDocker
	mu              sync.Mutex
	composeReads    int
	failVolumes     bool
	inspectedImages []string
	// dbDigests, when it is not nil, is the RepoDigests of the Compose container's image in place of dbPin.
	dbDigests []string
	// volumes is what Docker answers for each volume it holds; any other name is 404.
	volumes map[string]engine.VolumeInfo
	// projectVolumes, when it is not nil, is what Docker lists for the Compose project.
	projectVolumes []string
	// gone are the containers whose inspect answers 404: listed, then removed before the inspect.
	gone map[string]bool
}

// ComposeContainerImages answers each container's inspect: one in gone is left out, as Docker answers 404 for it.
func (d *parkDocker) ComposeContainerImages(_ context.Context, cs []engine.ComposeContainer) ([]engine.ComposeContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]engine.ComposeContainer, 0, len(cs))
	for _, c := range cs {
		if !d.gone[c.ID] {
			out = append(out, c)
		}
	}
	return out, nil
}

// parkVolume is a local volume Docker holds with these labels, and one that names the volume.
func parkVolume(name string, labels map[string]string) engine.VolumeInfo {
	l := maps.Clone(labels)
	if l == nil {
		l = map[string]string{}
	}
	l["source"] = name
	return engine.VolumeInfo{Driver: "local", Options: map[string]string{}, Labels: l, CreatedAt: "2026-12-01T10:00:00Z"}
}

func (d *parkDocker) ProjectVolumes(ctx context.Context, project string) ([]string, error) {
	d.mu.Lock()
	names := d.projectVolumes
	d.mu.Unlock()
	if names != nil {
		return slices.Clone(names), nil
	}
	return d.destroyDocker.ProjectVolumes(ctx, project)
}

func (d *parkDocker) ComposeContainers(ctx context.Context, project string) ([]engine.ComposeContainer, error) {
	d.mu.Lock()
	d.composeReads++
	d.mu.Unlock()
	return d.destroyDocker.ComposeContainers(ctx, project)
}

func (d *parkDocker) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	if ref == "id-db" {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.inspectedImages = append(d.inspectedImages, ref)
		digests := []string{dbPin}
		if d.dbDigests != nil {
			digests = slices.Clone(d.dbDigests)
		}
		return engine.Image{ID: ref, RepoDigests: digests}, nil
	}
	return d.destroyDocker.InspectImage(ctx, ref)
}

func (d *parkDocker) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failVolumes {
		return engine.VolumeInfo{}, errors.New("volume inspect failed")
	}
	v, ok := d.volumes[name]
	if !ok {
		return engine.VolumeInfo{}, &engine.StatusError{Code: 404}
	}
	return v, nil
}

func (d *parkDocker) reads() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.composeReads
}

// parkFixture is the destroy fixture's environment ready for a park: an image app, a stateful Compose app and the
// connector, each with a running container, the probe helper, and a container that is not Kedgr's.
type parkFixture struct {
	*destroyFixture
	docker        *parkDocker
	project       string
	helperDropped int
	downs         [][]string // the arguments of each compose down
}

func newParkFixture(t *testing.T) *parkFixture {
	t.Helper()
	d := newDestroyFixture(t, false)
	pd := &parkDocker{destroyDocker: d.docker}
	f := &parkFixture{destroyFixture: d, docker: pd}
	f.ctrl.Engine = handoffTaskInventory{soleNode(pd)}
	f.ctrl.Hosts = hostOf(pd)
	f.setConfig(parkConfig)
	m := composeApp(true)
	m.Project = "demo"
	f.project = m.ComposeProject(ingressEnv, "db")
	// The names a hosted agent claims for the apps; the Compose container is the environment's only through its project.
	if err := f.store.AddClaims(context.Background(), []state.Claim{{Kind: state.ClaimComposeProject, Name: f.project},
		{Kind: state.ClaimService, Name: "demo-test-api-web"}, {Kind: state.ClaimVolume, Name: "demo-test-claimed"}}); err != nil {
		t.Fatal(err)
	}
	mine := map[string]string{"kedgr.project": "demo", "kedgr.environment": ingressEnv}
	// Each volume is the environment's by Docker's labels or its derived name (amendments A9-1, A9-2): the claimed one was
	// made by a restore, the image app's has its derived name, and the Compose project's carries the project label.
	pd.volumes = map[string]engine.VolumeInfo{
		"demo-test-claimed": parkVolume("demo-test-claimed", mine),
		"demo-test_data":    parkVolume("demo-test_data", nil),
		"shop-db_data":      parkVolume("shop-db_data", map[string]string{"com.docker.compose.project": f.project}),
	}
	d.docker.imu.Lock()
	d.docker.project = []engine.ComposeContainer{{ID: "c1", Service: "database", State: "running", ImageID: "id-db"}}
	d.docker.containers = []engine.InventoryContainer{
		{ID: "probe-helper", ImageID: "id-helper", State: "running", Labels: mine},
		{ID: "archive-done", ImageID: "id-foreign", State: "exited", Labels: mine},
		{ID: "c1", ImageID: "id-db", State: "running", Labels: map[string]string{"com.docker.compose.project": f.project}},
		{ID: "foreign", ImageID: "id-held", State: "running", Labels: map[string]string{}},
	}
	d.docker.imu.Unlock()
	d.runner.onDown = func(r engine.ComposeRun) {
		f.downs = append(f.downs, r.Args())
		d.docker.imu.Lock()
		d.docker.project = nil
		d.docker.imu.Unlock()
		_ = d.docker.RemoveContainer(context.Background(), "c1") // the fake has it: it was put there above
	}
	f.ctrl.DropProbeHelper = func(ctx context.Context) error {
		f.helperDropped++
		if err := d.docker.RemoveContainer(ctx, "probe-helper"); !statusIs(err, 404) {
			return err
		}
		return nil // a retry finds it gone
	}
	return f
}

// parkConfig is the Compose app's configuration with an image of the pin's repository.
var parkConfig = strings.Replace(configOne, `"image":"alpine:3.20"`, `"image":"ghcr.io/acme/db:1"`, 1)

// setConfig makes cfg what `compose config` answers for the Compose app.
func (f *parkFixture) setConfig(cfg string) {
	f.runner.mu.Lock()
	f.runner.config = cfg
	f.runner.mu.Unlock()
}

// refusedPark asserts that a park is refused with want before it records anything.
func (f *parkFixture) refusedPark(want string) {
	f.t.Helper()
	ctx := context.Background()
	_, err := f.ctrl.BeginPark(ctx, parkActor, parkFrom, parkTo, nil)
	var public *api.Error
	if !errors.As(err, &public) || public.Status != 409 || public.Message != want {
		f.t.Fatalf("park: %v, want the refusal %q", err, want)
	}
	if _, ok, err := f.store.Handoff(ctx); err != nil || ok {
		f.t.Fatalf("a refused park left a row: %v %v", ok, err)
	}
}

func (f *parkFixture) park(requestID string) state.Operation {
	f.t.Helper()
	if _, err := f.ctrl.BeginPark(context.Background(), parkActor, parkFrom, parkTo, nil); err != nil {
		f.t.Fatal(err)
	}
	return f.runPark(requestID)
}

// runPark admits a park and waits for it in fake time: a park whose containers never go fails at its deadline at once,
// not two real minutes later. The fixture is built outside the bubble, as its Cloudflare fake serves real HTTP.
func (f *parkFixture) runPark(requestID string) state.Operation {
	f.t.Helper()
	var op state.Operation
	synctest.Test(f.t, func(t *testing.T) {
		admitted, _, err := admit(t, f.ctrl, t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: requestID, Kind: "park"}})
		if err != nil {
			t.Fatal(err)
		}
		// A failure-only watchdog, in fake time and longer than the park's own deadline.
		ctx, cancel := context.WithTimeout(t.Context(), 2*containersGoneWait)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if op, err = f.store.Operation(ctx, admitted.ID); err != nil || op.State == "running" {
			t.Fatalf("park %+v %v, want it ended", op, err)
		}
	})
	if f.t.Failed() {
		f.t.FailNow()
	}
	return op
}

// recorded is the stored app list without the clocks the store keeps.
func (f *parkFixture) recorded() []state.HandoffApp {
	f.t.Helper()
	apps, err := f.store.HandoffApps(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	for i := range apps {
		apps[i].Since, apps[i].StartMark = time.Time{}, 0
	}
	return apps
}

// wantApps is the app list a first park of the fixture records: api, db, and the connector last.
func (f *parkFixture) wantApps() []state.HandoffApp {
	f.t.Helper()
	var apps []state.HandoffApp
	for i, name := range []string{"api", "db", manifest.ConnectorAppName} {
		rel, err := f.store.Applied(context.Background(), name)
		if err != nil {
			f.t.Fatal(err)
		}
		a := state.HandoffApp{Name: name, Ordinal: i, Release: rel.ID, Digest: rel.Digest, Pins: map[string]string{}}
		var m manifest.Manifest
		if err := json.Unmarshal(rel.Manifest, &m); err != nil {
			f.t.Fatal(err)
		}
		if name == "db" {
			a.Compose, a.Stateful, a.Pins = true, true, map[string]string{"database": dbPin}
		} else {
			ref, err := m.ImageReference(name, rel.Digest)
			if err != nil {
				f.t.Fatal(err)
			}
			a.Image = ref.String()
		}
		apps = append(apps, a)
	}
	return apps
}

func sameApps(got, want []state.HandoffApp) bool {
	return slices.EqualFunc(got, want, func(a, b state.HandoffApp) bool {
		return maps.Equal(a.Pins, b.Pins) && a.Name == b.Name && a.Ordinal == b.Ordinal && a.Release == b.Release &&
			a.Digest == b.Digest && a.Compose == b.Compose && a.Image == b.Image && a.Stateful == b.Stateful
	})
}

func TestParkCapturesComposePins(t *testing.T) {
	f := newParkFixture(t)
	want := f.wantApps()
	if op := f.park("park"); op.State != "succeeded" {
		t.Fatalf("park %s: %s", op.State, op.Err)
	}
	if got := f.recorded(); !sameApps(got, want) {
		t.Fatalf("recorded apps\n got %+v\nwant %+v", got, want)
	}
	ctx := context.Background()
	h, ok, err := f.store.Handoff(ctx)
	if err != nil || !ok || h.Phase != state.HandoffParked {
		t.Fatalf("handoff %+v %v %v, want parked", h, ok, err)
	}
	if got := f.containerIDs(); !slices.Equal(got, []string{"archive-done", "foreign"}) || f.helperDropped != 1 {
		t.Fatalf("containers left %v, helper dropped %d times", got, f.helperDropped)
	}
	if got := f.allServices(); len(got) != 0 {
		t.Fatalf("services left %v", got)
	}
	if len(f.downs) != 1 || slices.Contains(f.downs[0], "--volumes") {
		t.Fatalf("compose down runs %v, want one that keeps the volumes", f.downs)
	}
	vols, err := f.store.HandoffVolumes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range vols {
		if v.Created != "2026-12-01T10:00:00Z" || v.Labels["source"] != v.Name {
			t.Fatalf("volume %+v lacks its labels or creation time", v)
		}
		names = append(names, v.Name)
	}
	if !slices.Equal(names, []string{"demo-test-claimed", "demo-test_data", "shop-db_data"}) {
		t.Fatalf("volumes %v, want the claimed one, the image app's and the Compose project's", names)
	}
	claims, err := f.store.Claims(ctx)
	if err != nil || !slices.Contains(claims, state.Claim{Kind: state.ClaimComposeProject, Name: f.project}) ||
		!slices.Contains(claims, state.Claim{Kind: state.ClaimService, Name: "demo-test-api-web"}) {
		t.Fatalf("claims %+v %v, want the stopped names kept", claims, err)
	}
}

// Which volumes move is read from each volume itself (amendments A9-1, A9-2), never from what a Compose file declares today
// or from a claim: a volume moves when Docker's labels, or its derived name, say this environment created it, and it holds
// its own data. The live inventory GET handoff shows and the volumes a park records agree.
func TestMovableVolumesFollowTheVolumeItself(t *testing.T) {
	mine := map[string]string{"kedgr.project": "demo", "kedgr.environment": ingressEnv}
	base := []string{"demo-test-claimed", "demo-test_data", "shop-db_data"}
	for _, tc := range []struct {
		name    string
		prepare func(f *parkFixture) []state.Claim
		moved   []string
		stays   []UnmovableVolume
	}{
		{name: "the fixture's restored, image and Compose volumes", moved: base},
		{name: "an external declaration that a redeploy dropped while the volume survives (F17)", prepare: func(f *parkFixture) []state.Claim {
			f.docker.volumes["team-shared"] = parkVolume("team-shared", nil)
			return []state.Claim{{Kind: state.ClaimVolume, Name: "team-shared"}}
		}, moved: base, stays: []UnmovableVolume{{Name: "team-shared", Reason: "created outside this environment"}}},
		{name: "a volume one project owns and another consumes as external (F18)", prepare: func(f *parkFixture) []state.Claim {
			f.setConfig(`{"services":{"database":{"image":"ghcr.io/acme/db:1","volumes":[{"type":"volume","source":"shared","target":"/shared"}]}},` +
				`"volumes":{"shared":{"name":"shared-data","external":true}}}`)
			f.docker.projectVolumes = []string{"shop-db_data", "shared-data"}
			f.docker.volumes["shared-data"] = parkVolume("shared-data", map[string]string{"com.docker.compose.project": f.project})
			return []state.Claim{{Kind: state.ClaimVolume, Name: "shared-data"}}
		}, moved: []string{"demo-test-claimed", "demo-test_data", "shared-data", "shop-db_data"}},
		{name: "a bind-backed local volume (F19)", prepare: func(f *parkFixture) []state.Claim {
			f.docker.projectVolumes = []string{"shop-db_data", "shop-db_files"}
			v := parkVolume("shop-db_files", map[string]string{"com.docker.compose.project": f.project})
			v.Options = map[string]string{"type": "none", "o": "bind", "device": "/srv/data"}
			f.docker.volumes["shop-db_files"] = v
			return nil
		}, moved: base, stays: []UnmovableVolume{{Name: "shop-db_files", Reason: "bind-backed"}}},
		{name: "a local volume with a bind option and no device", prepare: func(f *parkFixture) []state.Claim {
			f.docker.projectVolumes = []string{"shop-db_data", "shop-db_rbind"}
			v := parkVolume("shop-db_rbind", map[string]string{"com.docker.compose.project": f.project})
			v.Options = map[string]string{"o": "rbind,ro"}
			f.docker.volumes["shop-db_rbind"] = v
			return nil
		}, moved: base, stays: []UnmovableVolume{{Name: "shop-db_rbind", Reason: "bind-backed"}}},
		{name: "a local volume with a device and no bind option", prepare: func(f *parkFixture) []state.Claim {
			f.docker.projectVolumes = []string{"shop-db_data", "shop-db_nfs"}
			v := parkVolume("shop-db_nfs", map[string]string{"com.docker.compose.project": f.project})
			v.Options = map[string]string{"type": "nfs", "o": "addr=10.0.0.5", "device": ":/exports"}
			f.docker.volumes["shop-db_nfs"] = v
			return nil
		}, moved: base, stays: []UnmovableVolume{{Name: "shop-db_nfs", Reason: "bind-backed"}}},
		{name: "a volume of another driver, named only when the name is a driver name", prepare: func(f *parkFixture) []state.Claim {
			f.docker.projectVolumes = []string{"shop-db_data", "shop-db_ebs", "shop-db_odd", "shop-db_pinned", "shop-db_port"}
			for name, driver := range map[string]string{
				"shop-db_ebs":    "rexray/ebs:latest",
				"shop-db_port":   "registry.example:5000/team/storage:latest", // a plugin from a registry with a port
				"shop-db_odd":    "odd driver!",
				"shop-db_pinned": "rexray/ebs@sha256:" + strings.Repeat("a", 64), // a digest names no plugin
			} {
				v := parkVolume(name, map[string]string{"com.docker.compose.project": f.project})
				v.Driver = driver
				f.docker.volumes[name] = v
			}
			return nil
		}, moved: base, stays: []UnmovableVolume{{Name: "shop-db_ebs", Reason: "driver rexray/ebs:latest"}, {Name: "shop-db_odd", Reason: "driver"},
			{Name: "shop-db_pinned", Reason: "driver"}, {Name: "shop-db_port", Reason: "driver registry.example:5000/team/storage:latest"}}},
		{name: "the image app's volume name made by a Compose project", prepare: func(f *parkFixture) []state.Claim {
			f.docker.volumes["demo-test_data"] = parkVolume("demo-test_data", map[string]string{"com.docker.compose.project": "demo-test"})
			return nil
		}, moved: []string{"demo-test-claimed", "shop-db_data"}, stays: []UnmovableVolume{{Name: "demo-test_data", Reason: "created outside this environment"}}},
		{name: "a restored volume of another environment", prepare: func(f *parkFixture) []state.Claim {
			f.docker.volumes["demo-test-copy"] = parkVolume("demo-test-copy", map[string]string{"kedgr.project": "demo", "kedgr.environment": "prod"})
			f.docker.volumes["demo-test-mine"] = parkVolume("demo-test-mine", mine)
			return []state.Claim{{Kind: state.ClaimVolume, Name: "demo-test-copy"}, {Kind: state.ClaimVolume, Name: "demo-test-mine"}}
		}, moved: []string{"demo-test-claimed", "demo-test-mine", "demo-test_data", "shop-db_data"},
			stays: []UnmovableVolume{{Name: "demo-test-copy", Reason: "created outside this environment"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newParkFixture(t)
			ctx := context.Background()
			if tc.prepare != nil {
				if claims := tc.prepare(f); len(claims) > 0 {
					if err := f.store.AddClaims(ctx, claims); err != nil {
						t.Fatal(err)
					}
				}
			}
			_, live, stays, err := f.ctrl.HandoffInventory(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := volumeNames(live); !slices.Equal(got, tc.moved) {
				t.Errorf("live inventory moves %v, want %v", got, tc.moved)
			}
			if want := tc.stays; !slices.Equal(stays, want) && (len(stays) != 0 || len(want) != 0) {
				t.Errorf("live inventory leaves %+v, want %+v", stays, want)
			}
			if op := f.park("park"); op.State != "succeeded" {
				t.Fatalf("park %s: %s", op.State, op.Err)
			}
			recorded, err := f.store.HandoffVolumes(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := volumeNames(recorded); !slices.Equal(got, tc.moved) {
				t.Errorf("park recorded %v, want %v", got, tc.moved)
			}
		})
	}
}

// A recorded volume is intact while Docker holds the volume the park recorded under its name: the same creation time and
// labels, and still owned by a recorded app and holding its own data. A volume made under the name after the park, or one
// that no longer moves with the environment, is not; a volume Docker no longer holds cannot be judged.
func TestHandoffVolumeIntact(t *testing.T) {
	f := newParkFixture(t)
	ctx := context.Background()
	if op := f.park("park"); op.State != "succeeded" {
		t.Fatalf("park %s: %s", op.State, op.Err)
	}
	recorded, err := f.store.HandoffVolumes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The claimed volume carries the environment's labels; the image app's and the Compose project's are owned by their apps.
	if got := volumeNames(recorded); !slices.Equal(got, []string{"demo-test-claimed", "demo-test_data", "shop-db_data"}) {
		t.Fatalf("recorded %v", got)
	}
	for _, v := range recorded {
		if intact, err := f.ctrl.HandoffVolumeIntact(ctx, v); err != nil || !intact {
			t.Fatalf("%s intact = %v, %v, want true", v.Name, intact, err)
		}
	}
	data := recorded[2]
	// Identity needs positive evidence: a creation time recorded and reported alike, never two empty ones.
	type change = func(*state.HandoffVolume, *engine.VolumeInfo)
	for name, change := range map[string]change{
		"made later":    func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.CreatedAt = "2026-12-02T09:00:00Z" },
		"another label": func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.Labels["made-by"] = "operator" },
		"another project": func(_ *state.HandoffVolume, v *engine.VolumeInfo) {
			v.Labels = map[string]string{"com.docker.compose.project": "operator"}
		},
		"now bind-backed": func(_ *state.HandoffVolume, v *engine.VolumeInfo) {
			v.Options = map[string]string{"o": "bind", "device": "/srv/data"}
		},
		"a bind option":                func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.Options = map[string]string{"o": "rbind,ro"} },
		"now another driver":           func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.Driver = "rexray/ebs" },
		"no creation time on either":   func(r *state.HandoffVolume, v *engine.VolumeInfo) { r.Created, v.CreatedAt = "", "" },
		"no creation time recorded":    func(r *state.HandoffVolume, _ *engine.VolumeInfo) { r.Created = "" },
		"no creation time from Docker": func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.CreatedAt = "" },
	} {
		live := f.docker.volumes[data.Name]
		changed, rec := live, data
		changed.Labels, changed.Options = maps.Clone(live.Labels), maps.Clone(live.Options)
		change(&rec, &changed)
		f.docker.volumes[data.Name] = changed
		if intact, err := f.ctrl.HandoffVolumeIntact(ctx, rec); err != nil || intact {
			t.Errorf("%s: intact = %v, %v, want false", name, intact, err)
		}
		f.docker.volumes[data.Name] = live
	}
	delete(f.docker.volumes, data.Name)
	if intact, err := f.ctrl.HandoffVolumeIntact(ctx, data); err == nil || intact {
		t.Fatalf("missing volume intact = %v, %v, want an error", intact, err)
	}
}

func volumeNames(vols []state.HandoffVolume) []string {
	names := []string{}
	for _, v := range vols {
		names = append(names, v.Name)
	}
	return names
}

// A park that failed after the Compose project went keeps the list it recorded first, pins included.
func TestParkFailedMidwayKeepsAppList(t *testing.T) {
	f := newParkFixture(t)
	want := f.wantApps()
	f.docker.failVolumes = true
	if op := f.park("park"); op.State != "failed" || op.Err != errParkVolumes.Text() {
		t.Fatalf("park %s: %s, want it to fail reading volumes", op.State, op.Err)
	}
	if got := f.recorded(); !sameApps(got, want) {
		t.Fatalf("recorded apps after a failed park\n got %+v\nwant %+v", got, want)
	}
	if h, ok, err := f.store.Handoff(context.Background()); err != nil || !ok || h.Phase != state.HandoffStopping {
		t.Fatalf("handoff %+v %v %v, want stopping", h, ok, err)
	}
}

// A pin is a registry digest of the repository the service's configured image names. An image with no digest there cannot
// be pulled by digest on the target, so the park is refused before it records anything (plan-39 slice 4).
func TestPinCaptureRefusesMissingDigest(t *testing.T) {
	for _, tc := range []struct {
		name, image string
		digests     []string
	}{
		{"a digest of another repository only", "ghcr.io/acme/other:1", nil},
		{"no digest at all", "ghcr.io/acme/db:1", []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newParkFixture(t)
			f.setConfig(strings.Replace(configOne, `"image":"alpine:3.20"`, `"image":"`+tc.image+`"`, 1))
			f.docker.dbDigests = tc.digests
			f.refusedPark("app db: a Compose service image has no registry digest")
		})
	}
}

// The pin is the digest of the configured repository, normalized as Docker names it, whatever other digests the image has.
func TestPinCaptureMatchesTheConfiguredRepository(t *testing.T) {
	f := newParkFixture(t)
	f.setConfig(strings.Replace(configOne, `"image":"alpine:3.20"`, `"image":"postgres:16"`, 1))
	sum := "sha256:" + strings.Repeat("4", 64)
	f.docker.dbDigests = []string{dbPin, "postgres@" + sum, "registry.example:5000/postgres@sha256:" + strings.Repeat("5", 64)}
	apps, err := f.ctrl.HandoffApps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == "db" && !maps.Equal(a.Pins, map[string]string{"database": "docker.io/library/postgres@" + sum}) {
			t.Fatalf("pins %v, want the Docker Hub digest of postgres", a.Pins)
		}
	}
}

// A service with no container at park gets no pin: a handoff start never creates it (plan-39 R5-4, R6-1).
func TestUnpinnedServiceLeftOut(t *testing.T) {
	f := newParkFixture(t)
	f.setConfig(`{"services":{"database":{"image":"ghcr.io/acme/db:1"},"migrate":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`)
	want := f.wantApps()
	if op := f.park("park"); op.State != "succeeded" {
		t.Fatalf("park %s: %s", op.State, op.Err)
	}
	if got := f.recorded(); !sameApps(got, want) {
		t.Fatalf("recorded apps\n got %+v\nwant %+v", got, want)
	}
}

// A service that has a container and uses a service that has none cannot be started alone: up --no-deps fails on the
// missing container (gate G1). The park is refused before it records anything, with the names when they are valid service
// names (amendments A6-1 and A7-n). A reference to a service that has a container, or to a container by name, is fine.
func TestPinCaptureRefusesReferenceToServiceWithoutContainer(t *testing.T) {
	const tail = `"seed":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
	named := "app db: service database uses service seed, which has no container; deploy the app, then run kedgr migrate again"
	for _, tc := range []struct{ name, config, want string }{
		{"volumes_from", `{"services":{"database":{"image":"ghcr.io/acme/db:1","volumes_from":["seed:ro"]},` + tail, named},
		{"network_mode", `{"services":{"database":{"image":"ghcr.io/acme/db:1","network_mode":"service:seed"},` + tail, named},
		{"a name outside the service grammar", `{"services":{"database":{"image":"ghcr.io/acme/db:1","ipc":"service:-seed"},"-seed":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`,
			"app db: a service uses a service that has no container; deploy the app, then run kedgr migrate again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newParkFixture(t)
			f.setConfig(tc.config)
			f.refusedPark(tc.want)
		})
	}
	t.Run("a reference that has its container", func(t *testing.T) {
		f := newParkFixture(t)
		f.setConfig(`{"services":{"database":{"image":"ghcr.io/acme/db:1","volumes_from":["container:other","database-peer"]},"database-peer":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`)
		f.docker.imu.Lock()
		f.docker.project = append(f.docker.project, engine.ComposeContainer{ID: "c2", Service: "database-peer", State: "exited", ImageID: "id-db"})
		f.docker.imu.Unlock()
		if _, err := f.ctrl.BeginPark(context.Background(), parkActor, parkFrom, parkTo, nil); err != nil {
			t.Fatal(err)
		}
	})
}

// A configuration with no service cannot say which live container is the app's: every container would be skipped and the
// app recorded with no pin, so its start would skip up. The park is refused before it records anything (review S4-F7).
func TestPinCaptureRefusesAConfigWithoutServices(t *testing.T) {
	for _, cfg := range []string{`{}`, `null`, `{"services":{}}`} {
		t.Run(cfg, func(t *testing.T) {
			f := newParkFixture(t)
			f.setConfig(cfg)
			ctx := context.Background()
			if _, err := f.ctrl.BeginPark(ctx, parkActor, parkFrom, parkTo, nil); err == nil {
				t.Fatal("park of an app whose configuration has no service was accepted")
			}
			if _, ok, err := f.store.Handoff(ctx); err != nil || ok {
				t.Fatalf("a refused park left a row: %v %v", ok, err)
			}
		})
	}
}

// Which services have a container is read from the containers' inspects, not the listing alone (amendment A7-n): a
// referenced service whose last container is removed between the two has no container, though Docker keeps its image.
// The park is refused as for any service with no container (review S4-F2).
func TestPinCaptureCountsOnlyContainersThatSurviveTheirInspect(t *testing.T) {
	f := newParkFixture(t)
	f.setConfig(`{"services":{"database":{"image":"ghcr.io/acme/db:1","volumes_from":["seed"]},"seed":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`)
	f.docker.imu.Lock()
	f.docker.project = append(f.docker.project, engine.ComposeContainer{ID: "c2", Service: "seed", State: "exited", ImageID: "id-db"})
	f.docker.imu.Unlock()
	f.docker.gone = map[string]bool{"c2": true}
	f.refusedPark("app db: service database uses service seed, which has no container; deploy the app, then run kedgr migrate again")
}

// A pin must reproduce every surviving replica of its service. Replicas left on two images by a partial update cannot
// both start from one digest, so the park is refused before it records anything; replicas of one image share its pin
// (review S4-F1).
func TestPinCaptureChecksEveryReplica(t *testing.T) {
	t.Run("two images", func(t *testing.T) {
		f := newParkFixture(t)
		f.docker.imu.Lock()
		f.docker.project = append(f.docker.project, engine.ComposeContainer{ID: "c0", Name: "a-first", Service: "database", State: "running", ImageID: "id-db-old"})
		f.docker.imu.Unlock()
		f.refusedPark("app db: " + reasonMixedImages)
	})
	t.Run("one image", func(t *testing.T) {
		f := newParkFixture(t)
		f.docker.imu.Lock()
		f.docker.project = append(f.docker.project, engine.ComposeContainer{ID: "c0", Name: "a-first", Service: "database", State: "running", ImageID: "id-db"})
		f.docker.imu.Unlock()
		apps, err := f.ctrl.HandoffApps(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !sameApps(apps, f.wantApps()) {
			t.Fatalf("apps %+v, want the database pin for both replicas", apps)
		}
	})
}

// A service a handoff start names must have a name of the Compose refusals' grammar: one Compose accepts outside it, such
// as a leading hyphen, is refused before park rather than reaching up's arguments (review S4-F4).
func TestPinCaptureRefusesAServiceNameOutsideTheGrammar(t *testing.T) {
	f := newParkFixture(t)
	f.setConfig(`{"services":{"-database":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`)
	f.docker.imu.Lock()
	f.docker.project = []engine.ComposeContainer{{ID: "c1", Service: "-database", State: "running", ImageID: "id-db"}}
	f.docker.imu.Unlock()
	f.refusedPark("app db: " + reasonServiceName)
}

// The refusal names every rule of the grammar, its length limit too: a name that breaks only that limit is refused with a
// text that says what to change (review S4-F12).
func TestServiceNameRefusalStatesTheLengthLimit(t *testing.T) {
	long := strings.Repeat("d", 129)
	f := newParkFixture(t)
	f.setConfig(`{"services":{"` + long + `":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`)
	f.docker.imu.Lock()
	f.docker.project = []engine.ComposeContainer{{ID: "c1", Service: long, State: "running", ImageID: "id-db"}}
	f.docker.imu.Unlock()
	f.refusedPark("app db: a Compose service name must start with a letter or digit, hold only letters, digits, '.', '_' and '-', and be at most 128 characters long")
}

// A service that mounts an image (a Compose volume of type image) needs that second image to start, and a move pins only
// the service's own. Though its main image has a valid pin, GET handoff/images reports the app not reproducible and the
// park is refused before it records anything (review S4-F6).
func TestPinCaptureRefusesAnImageMount(t *testing.T) {
	const cfg = `{"services":{"database":{"image":"ghcr.io/acme/db:1","volumes":[{"type":"image","source":"ghcr.io/acme/data:1","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
	f := newParkFixture(t)
	f.setConfig(cfg)
	got, err := f.ctrl.HandoffImages(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Apps) != 3 || got.Apps[1] != (api.HandoffAppImages{Name: "db", Reason: reasonImageMount}) {
		t.Fatalf("images %+v, want db not reproducible because of its image mount", got)
	}
	f.refusedPark("app db: " + reasonImageMount)
}

// GET handoff/images reports, by app, whether a move can reproduce it, before anything is parked. Any pull_policy counts:
// the handoff up passes --pull never (plan-39 R6-1). A Compose app that cannot be moved has its fixed reason.
func TestHandoffImagesAcceptsAnyPullPolicy(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []string{"always", "every_1s", "missing"} {
		f := newParkFixture(t)
		f.setConfig(`{"services":{"database":{"image":"ghcr.io/acme/db:1","pull_policy":"` + policy + `"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`)
		got, err := f.ctrl.HandoffImages(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := api.HandoffImages{Apps: []api.HandoffAppImages{{Name: "api", Reproducible: true}, {Name: "db", Reproducible: true}, {Name: manifest.ConnectorAppName, Reproducible: true}}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("pull_policy %s: images %+v, want %+v", policy, got, want)
		}
	}
	f := newParkFixture(t)
	f.docker.dbDigests = []string{}
	got, err := f.ctrl.HandoffImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Apps) != 3 || got.Apps[1] != (api.HandoffAppImages{Name: "db", Reason: reasonNoRegistryDigest}) {
		t.Fatalf("images %+v, want db not reproducible with the fixed reason", got)
	}
	if _, ok, err := f.store.Handoff(ctx); err != nil || ok {
		t.Fatalf("reading the images left a row: %v %v", ok, err)
	}
}

// A retry after the Compose project is gone reads nothing live: it parks from the recorded list and pins.
func TestParkRetryAfterComposeProjectRemoved(t *testing.T) {
	f := newParkFixture(t)
	want := f.wantApps()
	f.docker.failVolumes = true
	if op := f.park("park"); op.State != "failed" {
		t.Fatalf("park %s, want it to fail", op.State)
	}
	f.docker.mu.Lock()
	f.docker.failVolumes = false
	f.docker.mu.Unlock()
	reads := f.docker.reads()
	if _, err := f.ctrl.BeginPark(context.Background(), parkActor, parkFrom, parkTo, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.docker.reads(); got != reads {
		t.Fatalf("a retried park read the Compose project %d more time(s)", got-reads)
	}
	if op := f.runPark("park-again"); op.State != "succeeded" {
		t.Fatalf("retried park %s: %s", op.State, op.Err)
	}
	if got := f.recorded(); !sameApps(got, want) {
		t.Fatalf("recorded apps after the retry\n got %+v\nwant %+v", got, want)
	}
}

func TestParkRecoveryFailsTheOperation(t *testing.T) {
	f := newParkFixture(t)
	ctx := context.Background()
	if _, err := f.ctrl.BeginPark(ctx, parkActor, parkFrom, parkTo, nil); err != nil {
		t.Fatal(err)
	}
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "park", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ctrl.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.Operation(ctx, op.ID)
	if err != nil || got.State != "failed" || got.Err != "the move's stop was interrupted: run kedgr migrate again" {
		t.Fatalf("operation %+v %v", got, err)
	}
	if again := f.runPark("again"); again.State != "succeeded" {
		t.Fatalf("park again %s: %s", again.State, again.Err)
	}
}

// parkInventory is a Docker with no app, whose container list is all a park reads.
type parkInventory struct {
	*positiveEngine
	mu         sync.Mutex
	containers []engine.InventoryContainer
	listErr    error
}

func (e *parkInventory) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.containers), e.listErr
}
func (e *parkInventory) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}
func (e *parkInventory) VolumeExists(context.Context, string) (bool, error) { return false, nil }
func (e *parkInventory) InspectVolume(context.Context, string) (engine.VolumeInfo, error) {
	return engine.VolumeInfo{}, &engine.StatusError{Code: 404}
}
func (e *parkInventory) ProjectVolumes(context.Context, string) ([]string, error) { return nil, nil }

// A container of the environment that is not known to be stopped fails the park after the wait, whether its labels or a
// claimed name make it the environment's. Only exited, created and dead count as stopped: a restarting container runs
// again, a paused one resumes, and a state Kedgr does not know proves nothing.
func TestParkFailsWhileContainersRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		labels map[string]string
		state  string
	}{
		{"labels", ingressID.Labels(), "running"},
		{"a claimed Compose project", map[string]string{"com.docker.compose.project": "claimed-project"}, "running"},
		{"a claimed service", map[string]string{"com.docker.swarm.service.name": "claimed-service"}, "running"},
		{"restarting", ingressID.Labels(), "restarting"},
		{"paused", ingressID.Labels(), "paused"},
		{"an unknown state", ingressID.Labels(), "wandering"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := &parkInventory{positiveEngine: &positiveEngine{}, containers: []engine.InventoryContainer{
					{ID: "stray", State: tc.state, Labels: tc.labels},
					{ID: "foreign", State: "running", Labels: map[string]string{"com.docker.compose.project": "other"}},
					{ID: "exited", State: "exited", Labels: ingressID.Labels()},
					{ID: "created", State: "created", Labels: ingressID.Labels()},
					{ID: "dead", State: "dead", Labels: ingressID.Labels()},
				}}
				c := &Controller{Store: openStore(t), Engine: soleNode(e), Hosts: hostOf(e), Project: ingressID.Project, Environment: ingressEnv}
				if err := c.Store.AddClaims(t.Context(), []state.Claim{{Kind: state.ClaimComposeProject, Name: "claimed-project"},
					{Kind: state.ClaimService, Name: "claimed-service"}}); err != nil {
					t.Fatal(err)
				}
				if _, err := c.BeginPark(t.Context(), parkActor, parkFrom, parkTo, nil); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				if out := c.runPark(t.Context()); out.State != "failed" || out.Public.Category().Text() != "containers of the environment are still running" {
					t.Fatalf("park = %+v, want it to fail on the running container", out)
				}
				if waited := time.Since(started); waited != containersGoneWait {
					t.Fatalf("park waited %v, want %v", waited, containersGoneWait)
				}
				// The same container going within the wait lets the park finish.
				time.AfterFunc(30*time.Second, func() {
					e.mu.Lock()
					e.containers = e.containers[1:]
					e.mu.Unlock()
				})
				started = time.Now()
				if out := c.runPark(t.Context()); out.State != "succeeded" {
					t.Fatalf("park = %+v, want it to succeed once the container went", out)
				}
				if waited := time.Since(started); waited < 30*time.Second || waited > 31*time.Second {
					t.Fatalf("park waited %v, want it to end when the container went", waited)
				}
				if h, ok, err := c.Store.Handoff(t.Context()); err != nil || !ok || h.Phase != state.HandoffParked {
					t.Fatalf("handoff %+v %v %v, want parked", h, ok, err)
				}
			})
		})
	}
}

// A container list Docker cannot give shows nothing about what runs: the park fails at once rather than wait on it.
func TestParkFailsAtOnceWhenDockerCannotListContainers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &parkInventory{positiveEngine: &positiveEngine{}, listErr: errors.New("docker unavailable")}
		c := &Controller{Store: openStore(t), Engine: soleNode(e), Hosts: hostOf(e), Project: ingressID.Project, Environment: ingressEnv}
		if _, err := c.BeginPark(t.Context(), parkActor, parkFrom, parkTo, nil); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if out := c.runPark(t.Context()); out.State != "failed" || out.Public.Category().Text() != "containers of the environment are still running" {
			t.Fatalf("park = %+v, want it to fail", out)
		}
		if waited := time.Since(started); waited != 0 {
			t.Fatalf("park waited %v on a list it could not read", waited)
		}
	})
}

// seedAppRelease records a succeeded deploy of app whose release manifest is manifestJSON.
func seedAppRelease(t *testing.T, s *state.Store, app, manifestJSON string) {
	t.Helper()
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-" + app, ActorID: "admin", Kind: "deploy", App: app, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Digest: "digest-" + app, Manifest: json.RawMessage(manifestJSON)}}); err != nil {
		t.Fatal(err)
	}
}

func dependentApp(app string, deps ...string) string {
	raw, _ := json.Marshal(deps) //nolint:errcheck // A string slice always encodes.
	return `{"project":"demo","apps":{"` + app + `":{"kind":"image","image":"ghcr.io/acme/` + app + `","depends_on":` + string(raw) + `,"roles":{"web":{}}}}}`
}

// The applied releases are ordered by the dependencies among them only: a dependency with no applied release orders
// nothing, and every applied app is listed once. Dependencies that form a cycle across releases are refused with fixed text.
func TestHandoffAppsOrderAppliedDependencies(t *testing.T) {
	ctx := context.Background()
	// A move needs the node list, to know the cluster has one server (soleHost); these apps need nothing else of Docker.
	docker := &positiveEngine{}
	c := &Controller{Store: openStore(t), Engine: soleNode(docker), Hosts: hostOf(docker), Project: "demo", Environment: ingressEnv}
	seedAppRelease(t, c.Store, "web", dependentApp("web", "db", "cache"))
	seedAppRelease(t, c.Store, "cache", dependentApp("cache"))
	seedAppRelease(t, c.Store, "api", dependentApp("api", "web"))
	apps, err := c.HandoffApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range apps {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"cache", "web", "api"}) {
		t.Fatalf("apps %v, want every applied app once, after the applied apps it depends on", names)
	}

	cyclic := &Controller{Store: openStore(t), Engine: soleNode(docker), Hosts: hostOf(docker), Project: "demo", Environment: ingressEnv}
	seedAppRelease(t, cyclic.Store, "a", dependentApp("a", "b"))
	seedAppRelease(t, cyclic.Store, "b", dependentApp("b", "a"))
	seedAppRelease(t, cyclic.Store, "c", dependentApp("c"))
	// d is in no cycle, but it waits on one: the refusal names it as blocked, not as part of the cycle (review F22).
	seedAppRelease(t, cyclic.Store, "d", dependentApp("d", "b"))
	_, err = cyclic.HandoffApps(ctx)
	var public *api.Error
	if !errors.As(err, &public) || public.Status != 409 || public.Message != "apps a, b, d cannot be ordered because of a dependency cycle; deploy them so their dependencies form no cycle, then run kedgr migrate again" {
		t.Fatalf("cyclic apps: %v, want the fixed refusal naming a, b and d as blocked", err)
	}
	if _, err := cyclic.BeginPark(ctx, parkActor, parkFrom, parkTo, nil); !errors.As(err, &public) {
		t.Fatalf("park of cyclic apps: %v, want the refusal", err)
	}
	if _, ok, err := cyclic.Store.Handoff(ctx); err != nil || ok {
		t.Fatalf("a refused park left a row: %v %v", ok, err)
	}
}

// HandoffCheck resolves each app's handoff target release once and reports both its startability reason and the sorted
// distinct placement.server names that release pins (image roles including the managed connector, and Compose apps),
// omitting pins for unpinned/labels/every_server apps. When the target release differs from the recorded release
// (HandoffTarget picks the applied release with the recorded digest), the target release's pin is reported; an
// unresolvable release stays HandoffNotStartable with no pins.
func TestHandoffCheck(t *testing.T) {
	ctx := context.Background()
	docker := &positiveEngine{}
	c := &Controller{Store: openStore(t), Engine: soleNode(docker), Hosts: hostOf(docker), Project: "demo", Environment: ingressEnv}
	seedWith := func(reqID, app, digest, manifestJSON string, compose bool) state.HandoffApp {
		t.Helper()
		op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: reqID, ActorID: "admin", Kind: "deploy", App: app, PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if compose {
			if err := c.Store.RecordIntent(ctx, op.ID, state.Intent{Kind: "compose_source", Desired: []byte(`{"compose_file":"services: {db: {image: postgres:16}}"}`)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Digest: digest, Manifest: json.RawMessage(manifestJSON)}}); err != nil {
			t.Fatal(err)
		}
		rel, err := c.Store.Applied(ctx, app)
		if err != nil {
			t.Fatal(err)
		}
		return state.HandoffApp{Name: app, Release: rel.ID, Digest: rel.Digest, Compose: compose}
	}
	seed := func(app, manifestJSON string, compose bool) state.HandoffApp {
		return seedWith("pin-"+app, app, "digest-"+app, manifestJSON, compose)
	}
	// Recorded release pins old-box, while a newer applied release of the same digest (which HandoffTarget selects) pins target-box.
	recordedMoved := seedWith("pin-moved-1", "moved", "digest-moved", `{"project":"demo","apps":{"moved":{"kind":"image","image":"ghcr.io/acme/m","placement":{"server":"old-box"},"roles":{"web":{}}}}}`, false)
	seedWith("pin-moved-2", "moved", "digest-moved", `{"project":"demo","apps":{"moved":{"kind":"image","image":"ghcr.io/acme/m","placement":{"server":"target-box"},"roles":{"web":{}}}}}`, false)
	apps := []state.HandoffApp{
		seed("app-pin", `{"project":"demo","apps":{"app-pin":{"kind":"image","image":"ghcr.io/acme/a","placement":{"server":"raspberrypi"},"roles":{"web":{}}}}}`, false),
		seed("role-pins", `{"project":"demo","apps":{"role-pins":{"kind":"image","image":"ghcr.io/acme/b","roles":{"web":{},"worker":{"placement":{"server":"srv2"}},"api":{"placement":{"server":"srv1"}}}}}}`, false),
		seed("labels-only", `{"project":"demo","apps":{"labels-only":{"kind":"image","image":"ghcr.io/acme/c","roles":{"web":{"placement":{"labels":{"tier":"api"}}},"agent":{"placement":{"every_server":true}},"edge":{"placement":{"every_server":true,"labels":{"tier":"edge","zone":"eu"}}}}}}}`, false),
		seed("app-labels", `{"project":"demo","apps":{"app-labels":{"kind":"image","image":"ghcr.io/acme/al","placement":{"labels":{"tier":"app"}},"roles":{"api":{},"worker":{"placement":{"every_server":true}}}}}}`, false),
		seed("plain", `{"project":"demo","apps":{"plain":{"kind":"image","image":"ghcr.io/acme/d","roles":{"web":{}}}}}`, false),
		seed("pg", `{"project":"demo","apps":{"pg":{"kind":"compose","file":"pg.yml","placement":{"server":"raspberrypi"}}}}`, true),
		seed("notes", `{"project":"demo","apps":{"notes":{"kind":"compose","file":"notes.yml"}}}`, true),
		seed(manifest.ConnectorAppName, `{"project":"demo","ingress":{"cloudflare":{"placement":{"server":"edge"}}},"apps":{"ingress":{"kind":"image","image":"docker.io/cloudflare/cloudflared","roles":{"connector":{"replicas":1}}}}}`, false),
		recordedMoved,
		{Name: "missing", Release: 9999, Digest: "digest-missing"},
	}
	sole, err := c.SoleHost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := c.HandoffCheck(ctx, sole, apps)
	want := map[string]HandoffAppCheck{
		"app-pin":   {Servers: []string{"raspberrypi"}},
		"role-pins": {Servers: []string{"srv1", "srv2"}},
		"labels-only": {Labels: []api.HandoffPlacementLabels{
			{Role: "edge", Labels: map[string]string{"tier": "edge", "zone": "eu"}},
			{Role: "web", Labels: map[string]string{"tier": "api"}},
		}},
		"app-labels": {Labels: []api.HandoffPlacementLabels{
			{Role: "api", Labels: map[string]string{"tier": "app"}},
		}},
		"plain":                   {},
		"pg":                      {Servers: []string{"raspberrypi"}},
		"notes":                   {},
		manifest.ConnectorAppName: {Servers: []string{"edge"}},
		"moved":                   {Servers: []string{"target-box"}},
		"missing":                 {Reason: HandoffNotStartable},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("HandoffCheck = %+v, want %+v", got, want)
	}

	// Managed connector placed by labels (OnLabels and EveryServer with labels) reports Role "" with its labels.
	for name, placementJSON := range map[string]string{
		"on labels":           `{"labels":{"tier":"edge"}}`,
		"every server labels": `{"every_server":true,"labels":{"tier":"edge"}}`,
	} {
		t.Run("connector "+name, func(t *testing.T) {
			c2 := &Controller{Store: openStore(t), Engine: soleNode(docker), Hosts: hostOf(docker), Project: "demo", Environment: ingressEnv}
			op, _, err := c2.Store.Admit(ctx, state.Admission{RequestID: "conn-" + name, ActorID: "admin", Kind: "deploy", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			raw := `{"project":"demo","ingress":{"cloudflare":{"placement":` + placementJSON + `}},"apps":{"ingress":{"kind":"image","image":"docker.io/cloudflare/cloudflared","roles":{"connector":{"replicas":1}}}}}`
			if err := c2.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: manifest.ConnectorAppName, Digest: "digest-conn", Manifest: json.RawMessage(raw)}}); err != nil {
				t.Fatal(err)
			}
			rel, err := c2.Store.Applied(ctx, manifest.ConnectorAppName)
			if err != nil {
				t.Fatal(err)
			}
			sole2, err := c2.SoleHost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got2 := c2.HandoffCheck(ctx, sole2, []state.HandoffApp{{Name: manifest.ConnectorAppName, Release: rel.ID, Digest: rel.Digest}})
			want2 := map[string]HandoffAppCheck{
				manifest.ConnectorAppName: {Labels: []api.HandoffPlacementLabels{{Labels: map[string]string{"tier": "edge"}}}},
			}
			if !reflect.DeepEqual(got2, want2) {
				t.Fatalf("HandoffCheck = %+v, want %+v", got2, want2)
			}
		})
	}
}
