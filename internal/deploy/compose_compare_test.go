package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"

	"github.com/containerd/platforms"
)

// keptComposeContainer is a running container of a stateful app's service that matches the fake configuration in every
// way Compose compares: the config hash, the image label the fake image content gives, and configOne's named volume
// for the database service.
func keptComposeContainer(id, service, hash string) engine.ComposeContainer {
	ctr := engine.ComposeContainer{ID: id, Service: service, ConfigHash: hash, State: "running", ImageLabel: "image"}
	if service == "database" {
		ctr.Volumes = []string{"shop-test-db_data"}
	}
	return ctr
}

// configScale is configOne with a sidecar service whose scale the test sets.
func configScale(scale string) string {
	return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]},"sidecar":{"image":"alpine:3.20",` + scale + `}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
}

const hashScale = "database hash-0000000000000001\nsidecar hash-0000000000000002\n"

func TestGuardedPlanRefusesAScaleDown(t *testing.T) {
	const want = "stateful app db would scale sidecar down from 2 to 1 containers; deploy with --allow-recreate and an admin token"
	for _, scale := range []string{`"scale":1`, `"deploy":{"replicas":1}`} {
		t.Run(scale, func(t *testing.T) {
			docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"),
				keptComposeContainer("s1", "sidecar", "hash-0000000000000002"), keptComposeContainer("s2", "sidecar", "hash-0000000000000002"))
			runner := &fakeCompose{config: configScale(scale), hashes: hashScale}
			c, s := composeController(t, runner, docker)
			ctx := context.Background()
			plan, err := c.Plan(ctx, Actor{ID: "ci"}, composeReq("dry", composeFileOne, composeApp(true)))
			if err != nil || plan.Compose == nil || !contains(plan.Compose.Blockers, want) {
				t.Fatalf("dry run %+v: %v", plan.Compose, err)
			}
			got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("down", composeFileOne, composeApp(true)))
			if got.State != "failed" || got.Err != want || got.Public.Category().Code() != reason.ComposeStatefulScaleDown || got.Public.Reason().Code() != reason.ComposeStatefulScaleDown {
				t.Fatalf("operation %s %q public=(%q,%q)", got.State, got.Err, got.Public.Category().Code(), got.Public.Reason().Code())
			}
			if runner.upRuns() != 0 {
				t.Fatal("a refused scale-down ran up")
			}
			if _, err = s.Applied(ctx, "db"); err == nil {
				t.Fatal("a refused scale-down recorded a release")
			}
			req := composeReq("admin", composeFileOne, composeApp(true))
			req.AllowRecreate = true
			if got = deployCompose(t, c, Actor{ID: "admin", Admin: true}, req); got.State != "succeeded" {
				t.Fatalf("admin scale-down %s: %s", got.State, got.Err)
			}
			if strings.Join(runner.upArgs, " ") != "up -d --remove-orphans" {
				t.Fatalf("admin up args %v", runner.upArgs)
			}
		})
	}
	// deploy.replicas keeps both containers, so nothing is scaled down.
	docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"),
		keptComposeContainer("s1", "sidecar", "hash-0000000000000002"), keptComposeContainer("s2", "sidecar", "hash-0000000000000002"))
	c, _ := composeController(t, &fakeCompose{config: configScale(`"deploy":{"replicas":2}`), hashes: hashScale}, docker)
	plan, err := c.Plan(context.Background(), Actor{ID: "ci"}, composeReq("two", composeFileOne, composeApp(true)))
	if err != nil || plan.Compose == nil || len(plan.Compose.Blockers) != 0 {
		t.Fatalf("two replicas kept: %+v: %v", plan.Compose, err)
	}
}

func TestComposeDryRunRefusesAMalformedPlatformPin(t *testing.T) {
	docker := newComposeDocker()
	docker.imageContent = func(ref string) (engine.ImageContent, error) {
		if ref == "postgres:16" {
			return engine.ImageContent{ID: "sha256:pg", OS: "linux", Architecture: "amd64"}, nil
		}
		return engine.ImageContent{}, &engine.StatusError{Code: 404}
	}
	runner := &fakeCompose{config: `{"services":{"database":{"image":"postgres:16","platform":"linux/amd64/"}}}`, hashes: hashOne}
	c, _ := composeController(t, runner, docker)
	if _, err := c.Plan(context.Background(), Actor{ID: "ci"}, composeReq("dry", composeFileOne, composeApp(true))); !errors.Is(err, errComposeConfig) {
		t.Fatalf("dry run with a malformed platform: %v, want %q", err, errComposeConfig)
	}
	got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("pin", composeFileOne, composeApp(true)))
	if got.State != "failed" || got.Err != string(errComposeConfig) {
		t.Fatalf("operation %s %q", got.State, got.Err)
	}
	if runner.upRuns() != 0 {
		t.Fatal("a malformed platform pin ran up")
	}
}

func TestComposeContentDigestFollowsCompose(t *testing.T) {
	amd64 := platforms.Only(platforms.MustParse("linux/amd64"))
	image := func(id, arch string, available bool) engine.ImageManifest {
		return engine.ImageManifest{ID: id, Kind: "image", Available: available, Platform: &engine.Platform{OS: "linux", Architecture: arch}}
	}
	attestation := engine.ImageManifest{ID: "sha256:att", Kind: "attestation", Available: true}
	for _, tc := range []struct {
		name          string
		img           engine.ImageContent
		want          string
		wantSatisfied bool
	}{
		{"index with an attestation first", engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{attestation, image("sha256:amd", "amd64", true)}}, "sha256:amd", true},
		{"a lone available other platform", engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{image("sha256:arm", "arm64", true), image("sha256:s390", "s390x", false)}}, "sha256:arm", false},
		{"two available other platforms", engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{image("sha256:arm", "arm64", true), image("sha256:s390", "s390x", true)}}, "sha256:index", false},
		{"a lone manifest without image data", engine.ImageContent{ID: "sha256:index", OS: "linux", Architecture: "amd64", Manifests: []engine.ImageManifest{{ID: "sha256:local", Kind: "image", Available: true}}}, "sha256:local", true},
		{"an attestation is not an image manifest", engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{attestation, image("sha256:arm", "arm64", true)}}, "sha256:arm", false},
		{"an unavailable match is skipped", engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{image("sha256:amd", "amd64", false), image("sha256:arm", "arm64", true)}}, "sha256:arm", false},
	} {
		if got, ok := contentDigestFor(tc.img, amd64, true); got != tc.want || ok != tc.wantSatisfied {
			t.Errorf("%s: (%s, %v), want (%s, %v)", tc.name, got, ok, tc.want, tc.wantSatisfied)
		}
	}
	flat := engine.ImageContent{ID: "sha256:flat", OS: "linux", Architecture: "arm64"}
	if got, ok := contentDigestFor(flat, amd64, false); got != "sha256:flat" || !ok {
		t.Errorf("manifest-less host default: (%s, %v), want the ID, satisfied", got, ok)
	}
	if got, ok, err := composeContentDigest(flat, "linux/amd64"); got != "sha256:flat" || ok || err != nil {
		t.Errorf("manifest-less pin of another platform: (%s, %v, %v), want the ID, unsatisfied", got, ok, err)
	}
	both := engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{image("sha256:amd", "amd64", true), image("sha256:arm", "arm64", true)}}
	if got, err := composeServiceImageDigest(both, "linux/arm64"); got != "sha256:arm" || err != nil {
		t.Errorf("pinned arm64: %s %v, want the arm64 manifest", got, err)
	}
	// Without the arm64 content the pin is not satisfied, so the host default decides. Whatever the host, the lone
	// available manifest is that default here.
	amdOnly := engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{image("sha256:amd", "amd64", true), image("sha256:arm", "arm64", false)}}
	if got, err := composeServiceImageDigest(amdOnly, "linux/arm64"); got != "sha256:amd" || err != nil {
		t.Errorf("unsatisfied pin: %s %v, want the host default", got, err)
	}
	if _, _, err := composeContentDigest(both, "linux/amd64/"); err == nil {
		t.Error("a malformed platform was accepted")
	}
	if _, err := composeServiceImageDigest(both, "linux/amd64/"); err == nil {
		t.Error("a malformed platform pin was accepted for a service")
	}
}

// compareConfig is a stateful service with a named volume, an image volume and the default network, as
// compose config --format json prints it.
const compareConfig = `{"services":{"database":{"image":"alpine:3.20","networks":{"default":null},"volumes":[{"type":"volume","source":"data","target":"/data"},{"type":"image","source":"seed:1","target":"/seed"}]}},` +
	`"volumes":{"data":{"name":"shop-test-db_data"}},"networks":{"default":{"name":"shop-test-db_default"}}}`

// expectedFrom works out the expectations of every service of a configuration with composeExpectedFor.
func expectedFrom(t *testing.T, cfg composeConfigFile, contents map[string]engine.ImageContent, networkIDs map[string]string) map[string]composeExpected {
	t.Helper()
	out := map[string]composeExpected{}
	for name, svc := range cfg.Services {
		w, err := composeExpectedFor(svc, cfg, contents, networkIDs)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = w
	}
	return out
}

func parseConfig(t *testing.T, raw string) composeConfigFile {
	t.Helper()
	var cfg composeConfigFile
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// compareContents and compareNetworks are what Docker reports for compareConfig.
var (
	compareContents = map[string]engine.ImageContent{"alpine:3.20": {ID: "sha256:alpine"}, "seed:1": {ID: "sha256:seed"}}
	compareNetworks = map[string]string{"default": "net-1"}
)

// compareMatching is a running container that matches compareConfig in every way Compose compares.
func compareMatching() engine.ComposeContainer {
	return engine.ComposeContainer{ID: "c1", Service: "database", ConfigHash: "hash-0000000000000001", State: "running", ImageLabel: "sha256:alpine",
		ImageVolumeLabel: "/seed=sha256:seed", Volumes: []string{"shop-test-db_data"}, Networks: []string{"net-1"}}
}

const (
	anonymousConfig = `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","target":"/anon"}]}}}`
	buildOnlyConfig = `{"services":{"database":{"build":{"context":"."}}}}`
)

func TestBuildComposePlanSeesWhatComposeRecreatesFor(t *testing.T) {
	renamed := strings.Replace(compareConfig, `"name":"shop-test-db_data"`, `"name":"shop-data2"`, 1)
	for _, tc := range []struct {
		name   string
		config string
		edit   func(*engine.ComposeContainer)
		want   string
	}{
		{"everything matches", compareConfig, func(*engine.ComposeContainer) {}, "keep"},
		{"another image", compareConfig, func(c *engine.ComposeContainer) { c.ImageLabel = "sha256:old" }, "recreate"},
		{"another image volume", compareConfig, func(c *engine.ComposeContainer) { c.ImageVolumeLabel = "/seed=sha256:old" }, "recreate"},
		{"a renamed volume", renamed, func(*engine.ComposeContainer) {}, "recreate"},
		{"running without the network", compareConfig, func(c *engine.ComposeContainer) { c.Networks = nil }, "recreate"},
		{"exited without the network", compareConfig, func(c *engine.ComposeContainer) { c.Networks, c.State = nil, "exited" }, "keep"},
		{"an anonymous volume", anonymousConfig, func(c *engine.ComposeContainer) {
			c.Volumes, c.ImageVolumeLabel, c.Networks = []string{"3f2a9c0d1e"}, "", nil
		}, "keep"},
		{"a build-only service", buildOnlyConfig, func(c *engine.ComposeContainer) {
			c.ImageLabel, c.ImageVolumeLabel, c.Volumes, c.Networks = "", "", nil, nil
		}, "keep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := parseConfig(t, tc.config)
			ctr := compareMatching()
			tc.edit(&ctr)
			plan := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Stateful: true, Admin: true, Config: cfg,
				Hashes: map[string]string{"database": ctr.ConfigHash}, Containers: []engine.ComposeContainer{ctr}, Expected: expectedFrom(t, cfg, compareContents, compareNetworks)})
			if len(plan.Services) != 1 || plan.Services[0].Action != tc.want {
				t.Fatalf("services %+v, want %s", plan.Services, tc.want)
			}
			if recreating := contains(plan.Blockers, statefulBlocker("db", "database", "recreate").Text()); recreating != (tc.want == "recreate") {
				t.Fatalf("blockers %q", plan.Blockers)
			}
			if tc.config == buildOnlyConfig && !contains(plan.Blockers, BuildBlocker("database")) {
				t.Fatalf("a build-only service lost its build blocker: %q", plan.Blockers)
			}
		})
	}
	// Without expectations, as for an app that is not stateful, only the hash is compared.
	cfg := parseConfig(t, compareConfig)
	old := compareMatching()
	old.ImageLabel, old.Networks = "sha256:old", nil
	plan := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Admin: true, Config: cfg, Hashes: map[string]string{"database": old.ConfigHash}, Containers: []engine.ComposeContainer{old}})
	if plan.Services[0].Action != "keep" {
		t.Fatalf("without expectations: %+v", plan.Services)
	}
}

func TestStatefulScaleBlockerIsPublic(t *testing.T) {
	if got := statefulScaleBlocker("db", "sidecar", 2, 1); got.Code() != reason.ComposeStatefulScaleDown || !PublicMessage(got.Text()) {
		t.Fatalf("the scale-down refusal is not public/typed: %+v", got)
	}
	if bad := statefulScaleBlocker("db", "sidecar", 1234567, 1); bad != reason.Fixed(reason.ComposePlanFailed) {
		t.Fatalf("a seven-digit count produced %+v, want ComposePlanFailed", bad)
	}
	if PublicMessage("stateful app db would scale sidecar down from 1234567 to 1 containers; deploy with --allow-recreate and an admin token") {
		t.Fatal("a seven-digit count is public")
	}
}

const guardedUp = "up -d --no-recreate --remove-orphans=false"

func TestGuardedComposeUpNeverReplacesOrRemoves(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stateful bool
		actor    Actor
		allow    bool
		want     string
	}{
		{"stateful", true, Actor{ID: "ci"}, false, guardedUp},
		{"stateful with an admin's --allow-recreate", true, Actor{ID: "admin", Admin: true}, true, "up -d --remove-orphans"},
		{"not stateful", false, Actor{ID: "ci"}, false, "up -d --remove-orphans"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, _ := composeController(t, runner, newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001")))
			req := composeReq("up", composeFileOne, composeApp(tc.stateful))
			req.AllowRecreate = tc.allow
			if got := deployCompose(t, c, tc.actor, req); got.State != "succeeded" {
				t.Fatalf("deploy %s: %s", got.State, got.Err)
			}
			if got := strings.Join(runner.upArgs, " "); got != tc.want {
				t.Fatalf("up args %q, want %q", got, tc.want)
			}
		})
	}
}

// guardConfig has a full service, a service with a service reference, a service with an anonymous volume and a
// build-only service.
const guardConfig = `{"services":{` +
	`"database":{"image":"alpine:3.20","networks":{"default":null},"volumes":[{"type":"volume","source":"data","target":"/data"},{"type":"image","source":"seed:1","target":"/seed"}]},` +
	`"reader":{"image":"alpine:3.20","volumes_from":["database"]},` +
	`"anon":{"image":"alpine:3.20","volumes":[{"type":"volume","target":"/anon"}]},` +
	`"builder":{"build":{"context":"."}}},` +
	`"volumes":{"data":{"name":"shop-test-db_data"}},"networks":{"default":{"name":"shop-test-db_default"}}}`

func TestComposeGuardHolds(t *testing.T) {
	cfg := parseConfig(t, guardConfig)
	want := expectedFrom(t, cfg, compareContents, compareNetworks)
	hashes := map[string]string{"database": "hash-database", "reader": "hash-reader", "anon": "hash-anon", "builder": "hash-builder"}
	base := func() []engine.ComposeContainer {
		db := compareMatching()
		db.ConfigHash = hashes["database"]
		return []engine.ComposeContainer{
			db,
			{ID: "r1", Service: "reader", ConfigHash: hashes["reader"], State: "running", ImageLabel: "sha256:alpine"},
			{ID: "a1", Service: "anon", ConfigHash: hashes["anon"], State: "running", ImageLabel: "sha256:alpine", Volumes: []string{"3f2a9c0d1e"}},
			{ID: "b1", Service: "builder", ConfigHash: hashes["builder"], State: "running"},
			{ID: "o1", Service: "database", ConfigHash: "one-off", State: "exited", OneOff: true},
		}
	}
	for _, tc := range []struct {
		name string
		edit func([]engine.ComposeContainer) []engine.ComposeContainer
		want bool
	}{
		{"the same containers", func(c []engine.ComposeContainer) []engine.ComposeContainer { return c }, true},
		{"an ID replaced", func(c []engine.ComposeContainer) []engine.ComposeContainer { c[0].ID = "c9"; return c }, false},
		{"a container gone", func(c []engine.ComposeContainer) []engine.ComposeContainer { return c[1:] }, false},
		{"a stale hash", func(c []engine.ComposeContainer) []engine.ComposeContainer { c[0].ConfigHash = "hash-old"; return c }, false},
		{"a stale hash on a service with a service reference", func(c []engine.ComposeContainer) []engine.ComposeContainer { c[1].ConfigHash = "resolved"; return c }, true},
		{"another image label", func(c []engine.ComposeContainer) []engine.ComposeContainer { c[0].ImageLabel = "sha256:old"; return c }, false},
		{"another image-volume label", func(c []engine.ComposeContainer) []engine.ComposeContainer {
			c[0].ImageVolumeLabel = "/seed=sha256:old"
			return c
		}, false},
		{"a running container without its network", func(c []engine.ComposeContainer) []engine.ComposeContainer { c[0].Networks = nil; return c }, false},
		{"an exited container without its network", func(c []engine.ComposeContainer) []engine.ComposeContainer {
			c[0].Networks, c[0].State = nil, "exited"
			return c
		}, true},
		{"an expected volume missing", func(c []engine.ComposeContainer) []engine.ComposeContainer { c[0].Volumes = nil; return c }, false},
		{"an orphan left", func(c []engine.ComposeContainer) []engine.ComposeContainer {
			return append(c, engine.ComposeContainer{ID: "x1", Service: "retired", ConfigHash: "hash-retired", State: "running"})
		}, false},
		{"a new matching container", func(c []engine.ComposeContainer) []engine.ComposeContainer {
			extra := c[1]
			extra.ID = "r2"
			return append(c, extra)
		}, true},
		{"one-offs come and go", func(c []engine.ComposeContainer) []engine.ComposeContainer {
			return append(c[:4], engine.ComposeContainer{ID: "o2", Service: "gone", ConfigHash: "x", State: "running", OneOff: true})
		}, true},
	} {
		if got := composeGuardHolds(base(), tc.edit(base()), hashes, want); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// statefulDeployed deploys composeApp(true) once with a matching container and returns the fixture.
func statefulDeployed(t *testing.T) (*Controller, *state.Store, *fakeCompose, *composeDocker, int64) {
	t.Helper()
	docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeControllerWithStore(t, runner, docker, openDurableStore(t))
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	first, err := s.Applied(context.Background(), "db")
	if err != nil {
		t.Fatal(err)
	}
	return c, s, runner, docker, first.ID
}

// wantGuardFailure asserts that op failed with errComposeGuard, kept the previous release and finished its run step
// with ok false.
func wantGuardFailure(t *testing.T, s *state.Store, op state.Operation, applied int64) {
	t.Helper()
	if op.State != "failed" || op.Err != string(errComposeGuard) {
		t.Fatalf("operation %s %q, want failed with %q", op.State, op.Err, errComposeGuard)
	}
	rel, err := s.Applied(context.Background(), "db")
	if err != nil || rel.ID != applied {
		t.Fatalf("applied %+v: %v, want release %d", rel, err, applied)
	}
	intents, err := s.Intents(context.Background(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range intents {
		if i.Ordinal == composeRunOrdinal {
			if i.Phase != "finished" || string(i.Receipt) != `{"ok":false}` {
				t.Fatalf("Compose up step %s %s", i.Phase, i.Receipt)
			}
			return
		}
	}
	t.Fatal("no Compose up step")
}

func TestGuardedUpThatSkipsAChangeRecordsNoRelease(t *testing.T) {
	c, s, runner, docker, first := statefulDeployed(t)
	runner.onUp = func(context.Context) {
		docker.containers = []engine.ComposeContainer{keptComposeContainer("c1", "database", "hash-old-000000000000")}
	}
	wantGuardFailure(t, s, deployCompose(t, c, Actor{ID: "ci"}, composeReq("skipped", composeFileOne, composeApp(true))), first)
}

func TestGuardedUpThatReplacesAContainerFails(t *testing.T) {
	c, s, runner, docker, first := statefulDeployed(t)
	runner.onUp = func(context.Context) {
		docker.containers = []engine.ComposeContainer{keptComposeContainer("c2", "database", "hash-0000000000000001")}
	}
	wantGuardFailure(t, s, deployCompose(t, c, Actor{ID: "ci"}, composeReq("replaced", composeFileOne, composeApp(true))), first)
}

func TestGuardedUpThatLeavesAnOldImageFails(t *testing.T) {
	c, s, runner, docker, first := statefulDeployed(t)
	var pulled atomic.Bool
	docker.imageContent = func(string) (engine.ImageContent, error) {
		if pulled.Load() {
			return engine.ImageContent{ID: "image-new"}, nil
		}
		return engine.ImageContent{ID: "image"}, nil
	}
	// up pulls a newer image for the same reference and, told not to recreate, keeps the container on the old one.
	runner.onUp = func(context.Context) { pulled.Store(true) }
	wantGuardFailure(t, s, deployCompose(t, c, Actor{ID: "ci"}, composeReq("pulled", composeFileOne, composeApp(true))), first)
}

func TestGuardAcceptsAFirstApplyWithVolumesFrom(t *testing.T) {
	config := `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]},"sidecar":{"image":"alpine:3.20","volumes_from":["database"]}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
	docker := newComposeDocker()
	runner := &fakeCompose{config: config, hashes: hashScale}
	// Compose writes sidecar's hash from the service with its reference resolved to a container ID, so it never equals
	// compose config --hash.
	applied := []engine.ComposeContainer{keptComposeContainer("c1", "database", "hash-0000000000000001"), keptComposeContainer("s1", "sidecar", sidecarResolved)}
	runner.onUp = func(context.Context) { docker.containers = applied }
	c, s := composeControllerWithStore(t, runner, docker, openDurableStore(t))
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first apply %s: %s", got.State, got.Err)
	}
	if _, err := s.Applied(context.Background(), "db"); err != nil {
		t.Fatalf("first apply recorded no release: %v", err)
	}
	// The planner compares sidecar's label with the hash Compose computes with the reference resolved (#322), so an
	// unchanged redeploy is accepted and keeps both containers.
	runner.refHashes = "sidecar " + sidecarResolved + "\n"
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("again", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("unchanged redeploy %s: %s", got.State, got.Err)
	}
	if runner.upRuns() != 2 || docker.containers[0].ID != "c1" || docker.containers[1].ID != "s1" {
		t.Fatalf("redeploy changed the project: %d up runs, containers %+v", runner.upRuns(), docker.containers)
	}
}

func TestErrComposeGuardIsPublic(t *testing.T) {
	if !PublicMessage(string(errComposeGuard)) {
		t.Fatal("the guard refusal is not public")
	}
}

// indexContent is a multi-platform image on the containerd store: its inspect ID is the index, and the image manifest
// Compose v5 selects has another digest. Compose v5 labels a container with the manifest digest; an older plugin, such
// as v2.39.4, labels it with the inspect ID.
var indexContent = engine.ImageContent{ID: "sha256:index", Manifests: []engine.ImageManifest{{ID: "sha256:manifest", Kind: "image", Available: true}}}

func TestAnImageLabelMatchesTheInspectIDOrTheManifestDigest(t *testing.T) {
	cfg := parseConfig(t, compareConfig)
	contents := map[string]engine.ImageContent{"alpine:3.20": indexContent, "seed:1": compareContents["seed:1"]}
	want := expectedFrom(t, cfg, contents, compareNetworks)
	for _, tc := range []struct {
		label  string
		action string
	}{
		{"sha256:manifest", "keep"},
		{"sha256:index", "keep"},
		{"sha256:other", "recreate"},
		{"", "recreate"},
	} {
		ctr := compareMatching()
		ctr.ImageLabel = tc.label
		plan := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Stateful: true, Admin: true, Config: cfg,
			Hashes: map[string]string{"database": ctr.ConfigHash}, Containers: []engine.ComposeContainer{ctr}, Expected: want})
		if len(plan.Services) != 1 || plan.Services[0].Action != tc.action {
			t.Errorf("label %q: services %+v, want %s", tc.label, plan.Services, tc.action)
		}
		hashes := map[string]string{"database": ctr.ConfigHash}
		if holds := composeGuardHolds(nil, []engine.ComposeContainer{ctr}, hashes, want); holds != (tc.action == "keep") {
			t.Errorf("label %q: guard holds %v", tc.label, holds)
		}
	}
}

func TestAStatefulAppLabelledWithTheInspectIDDeploysAndStaysUnchanged(t *testing.T) {
	docker := newComposeDocker()
	docker.imageContent = func(string) (engine.ImageContent, error) { return indexContent, nil }
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	applied := engine.ComposeContainer{ID: "c1", Service: "database", ConfigHash: "hash-0000000000000001", State: "running", ImageLabel: "sha256:index", Volumes: []string{"shop-test-db_data"}}
	runner.onUp = func(context.Context) { docker.containers = []engine.ComposeContainer{applied} }
	c, s := composeControllerWithStore(t, runner, docker, openDurableStore(t))
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	first, err := s.Applied(context.Background(), "db")
	if err != nil {
		t.Fatalf("first deploy recorded no release: %v", err)
	}
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("again", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("unchanged redeploy %s: %s", got.State, got.Err)
	}
	again, err := s.Applied(context.Background(), "db")
	if err != nil || again.ID == first.ID {
		t.Fatalf("unchanged redeploy recorded no release: %+v, %v", again, err)
	}
	if runner.upRuns() != 2 || len(docker.containers) != 1 || docker.containers[0].ID != "c1" {
		t.Fatalf("redeploy changed the project: %d up runs, containers %+v", runner.upRuns(), docker.containers)
	}
}

// Each InspectImageContent call is one /version and one image inspect (TestInspectImageContentAsksForManifestsFromAPI148),
// so a reference Docker does not hold is asked about once, however many services name it.
func TestAnAbsentImageSharedByServicesIsInspectedOnce(t *testing.T) {
	docker := newComposeDocker()
	calls := map[string]int{}
	docker.imageContent = func(ref string) (engine.ImageContent, error) {
		calls[ref]++
		if ref == "gone:1" {
			return engine.ImageContent{}, &engine.StatusError{Code: 404}
		}
		return engine.ImageContent{ID: "image"}, nil
	}
	c, _ := composeController(t, &fakeCompose{}, docker)
	cfg := parseConfig(t, `{"services":{"one":{"image":"gone:1"},"two":{"image":"gone:1","volumes":[{"type":"image","source":"gone:1","target":"/seed"}]},"three":{"image":"alpine:3.20"}}}`)
	want, err := c.composeExpectations(context.Background(), manifest.Manifest{}, "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if calls["gone:1"] != 1 || calls["alpine:3.20"] != 1 {
		t.Fatalf("inspections by reference %v, want one each", calls)
	}
	if want["one"].ImageDigest != "" || want["two"].ImageVolumes["/seed"] != (composeImageIdentity{}) || want["three"].ImageDigest != "image" {
		t.Fatalf("expectations %+v", want)
	}
}

func TestAnImageVolumeLabelMatchesTheInspectIDOrTheManifestDigest(t *testing.T) {
	cfg := parseConfig(t, compareConfig)
	seed := engine.ImageContent{ID: "sha256:seedindex", Manifests: []engine.ImageManifest{{ID: "sha256:seedmanifest", Kind: "image", Available: true}}}
	contents := map[string]engine.ImageContent{"alpine:3.20": compareContents["alpine:3.20"], "seed:1": seed}
	want := expectedFrom(t, cfg, contents, compareNetworks)
	for _, tc := range []struct {
		label  string
		action string
	}{
		{"/seed=sha256:seedmanifest", "keep"},
		{"/seed=sha256:seedindex", "keep"},
		{"/seed=sha256:other", "recreate"},
		{"", "recreate"},
		{"/other=sha256:seedindex", "recreate"},
		{"/seed=sha256:seedindex,/extra=sha256:seedindex", "recreate"},
		{"/seed", "recreate"},
	} {
		ctr := compareMatching()
		ctr.ImageVolumeLabel = tc.label
		plan := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Stateful: true, Admin: true, Config: cfg,
			Hashes: map[string]string{"database": ctr.ConfigHash}, Containers: []engine.ComposeContainer{ctr}, Expected: want})
		if len(plan.Services) != 1 || plan.Services[0].Action != tc.action {
			t.Errorf("label %q: services %+v, want %s", tc.label, plan.Services, tc.action)
		}
		if holds := composeGuardHolds(nil, []engine.ComposeContainer{ctr}, map[string]string{"database": ctr.ConfigHash}, want); holds != (tc.action == "keep") {
			t.Errorf("label %q: guard holds %v", tc.label, holds)
		}
	}
	// A service without image mounts expects no label, and has none.
	ctr := compareMatching()
	ctr.ImageVolumeLabel = ""
	noMounts := parseConfig(t, strings.Replace(compareConfig, `,{"type":"image","source":"seed:1","target":"/seed"}`, "", 1))
	if composeDiverged(ctr, ctr.ConfigHash, expectedFrom(t, noMounts, contents, compareNetworks)["database"]) {
		t.Error("a service without image mounts diverged without a label")
	}
}

func TestAnImageVolumeLabelNamesEachTargetOnce(t *testing.T) {
	want := map[string]composeImageIdentity{"/a": {Digest: "sha256:a", ID: "sha256:ai"}, "/b": {Digest: "sha256:b", ID: "sha256:bi"}}
	for label, current := range map[string]bool{
		"/a=sha256:a,/b=sha256:bi":  true,
		"/b=sha256:b,/a=sha256:ai":  true,
		"/a=sha256:a,/a=sha256:ai":  false,
		"/a=sha256:b,/b=sha256:a":   false,
		"/a=sha256:a":               false,
		"/a=sha256:a,/b=sha256:b,x": false,
	} {
		if got := imageVolumesCurrent(label, want); got != current {
			t.Errorf("%q: %v, want %v", label, got, current)
		}
	}
}

// An image mount whose source Docker does not hold has no known identity, so no label can show it current: the planner
// recreates and the guard fails, rather than keeping a container that may mount another image.
func TestAnImageMountWithAnAbsentSourceDiverges(t *testing.T) {
	cfg := parseConfig(t, compareConfig)
	contents := map[string]engine.ImageContent{"alpine:3.20": compareContents["alpine:3.20"]}
	want := expectedFrom(t, cfg, contents, compareNetworks)
	for _, label := range []string{"", "/seed=", "/seed=sha256:seed"} {
		ctr := compareMatching()
		ctr.ImageVolumeLabel = label
		plan := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Stateful: true, Admin: true, Config: cfg,
			Hashes: map[string]string{"database": ctr.ConfigHash}, Containers: []engine.ComposeContainer{ctr}, Expected: want})
		if len(plan.Services) != 1 || plan.Services[0].Action != "recreate" {
			t.Errorf("label %q: services %+v, want recreate", label, plan.Services)
		}
		if composeGuardHolds(nil, []engine.ComposeContainer{ctr}, map[string]string{"database": ctr.ConfigHash}, want) {
			t.Errorf("label %q: the guard holds", label)
		}
	}
}
