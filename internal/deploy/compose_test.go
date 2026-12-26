package deploy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const composeFileOne = "services:\n  database:\n    image: alpine:3.20\n    environment:\n      MODE: one\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n"
const composeFileTwo = "services:\n  database:\n    image: alpine:3.20\n    environment:\n      MODE: two\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n"

// configOne is `compose config --format json` for one service with a named volume, published on a private address.
const configOne = `{"services":{"database":{"image":"alpine:3.20","ports":[{"mode":"ingress","host_ip":"127.0.0.1","target":80,"published":"18080","protocol":"tcp"}],"volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data"}}}`

// hashOne is `compose config --hash *` for the configuration of configOne.
const hashOne = "database hash-0000000000000001\n"

// fakeCompose answers the Compose CLI's config and hash calls with canned output, records every run, and reads the
// project's files when up runs.
type fakeCompose struct {
	mu     sync.Mutex
	config string
	hashes string
	// configIn, when set, answers `config --format json` in place of config, given the run's project directory, as
	// Compose resolves a relative path against it.
	configIn func(dir string) string
	// refHashes and refErr answer `config --hash` run with an extra Compose file, the reference override, whose content
	// and mode refFile and refMode record. With neither set, that run fails.
	refHashes string
	refErr    error
	refFile   string
	refMode   os.FileMode
	refPath   string
	// pinsFile is the content of the last pins override a run passed (a handoff start's pins.yaml).
	pinsFile string
	// hashesFor, when set, answers `config --hash` given the run's extra files (such as pins.yaml).
	hashesFor  func(files []string) string
	upErr      error
	upStderr   string
	onUp       func(context.Context)
	onUpRun    func(context.Context, engine.ComposeRun) error
	restartErr error
	runs       []engine.ComposeRun
	upFile     string
	upAuth     string
	upArgs     []string
	upEnvFound bool
	upAuthSeen bool
	downErr    error
	onDown     func(engine.ComposeRun)
	// upStarted is closed when up begins, and up returns once upRelease is closed. Both are nil for a test that does not hold up.
	upStarted chan struct{}
	upRelease chan struct{}
	upOnce    sync.Once
	// ps is the output of each `compose ps` poll, in order; the last one repeats. Unset, every poll shows one running container.
	ps    []string
	psRun int
	// psFails is how many of the first ps polls fail.
	psFails int
	onPS    func(context.Context, int) error
}

// psRunning is `compose ps --all --format json` for one running container without a health check.
const psRunning = `{"ID":"database","ExitCode":0,"Health":"","Service":"database","State":"running","Status":"Up 3 seconds"}`

// psRuns counts the ps polls of the deploy.
func (f *fakeCompose) psRuns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.runs {
		if r.Args()[0] == "ps" {
			n++
		}
	}
	return n
}

func (f *fakeCompose) Run(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	if r.Args()[0] == "up" && f.upStarted != nil {
		// A test that holds the deploy at up: it says up began and waits to be let go.
		f.upOnce.Do(func() { close(f.upStarted) })
		<-f.upRelease
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, r)
	for _, file := range r.Files {
		if filepath.Base(file) == "pins.yaml" {
			b, _ := os.ReadFile(file)
			f.pinsFile = string(b)
		}
	}
	switch r.Args()[0] {
	case "config":
		if n := len(r.Files); n > 0 && filepath.Base(r.Files[n-1]) == "refs.yaml" {
			ref := r.Files[n-1]
			f.refPath = ref
			b, _ := os.ReadFile(ref)
			f.refFile = string(b)
			if info, err := os.Stat(ref); err == nil {
				f.refMode = info.Mode().Perm()
			}
			if f.refHashes == "" && f.refErr == nil {
				return nil, nil, errors.New("compose exited with status 1")
			}
			return []byte(f.refHashes), nil, f.refErr
		}
		if len(r.Args()) > 1 && r.Args()[1] == "--hash" {
			if f.hashesFor != nil {
				return []byte(f.hashesFor(r.Files)), nil, nil
			}
			return []byte(f.hashes), nil, nil
		}
		if f.configIn != nil {
			return []byte(f.configIn(r.Dir)), nil, nil
		}
		return []byte(f.config), nil, nil
	case "up":
		b, _ := os.ReadFile(filepath.Join(r.Dir, "compose.yaml"))
		f.upFile = string(b)
		f.upAuth = r.DockerConfig
		f.upArgs = append([]string(nil), r.Args()...)
		_, err := os.Stat(filepath.Join(r.Dir, ".env"))
		f.upEnvFound = err == nil
		if r.DockerConfig != "" {
			_, err = os.Stat(filepath.Join(r.DockerConfig, "config.json"))
			f.upAuthSeen = err == nil
		}
		if f.onUp != nil {
			f.onUp(ctx)
		}
		if f.onUpRun != nil {
			if err := f.onUpRun(ctx, r); err != nil {
				return nil, []byte(f.upStderr), err
			}
		}
		return nil, []byte(f.upStderr), f.upErr
	case "ps":
		out := psRunning
		if len(f.ps) > 0 {
			out = f.ps[min(f.psRun, len(f.ps)-1)]
		}
		f.psRun++
		if f.onPS != nil {
			if err := f.onPS(ctx, f.psRun); err != nil {
				return nil, nil, err
			}
		}
		if f.psRun <= f.psFails {
			return nil, nil, errors.New("compose could not run")
		}
		return []byte(out), nil, nil
	case "restart":
		return nil, nil, f.restartErr
	case "down":
		if f.downErr != nil {
			return nil, nil, f.downErr
		}
		if f.onDown != nil {
			f.onDown(r)
		}
		return nil, nil, nil
	}
	return nil, nil, errors.New("unexpected compose command")
}

func TestComposeRegistryAuthExistsOnlyForUp(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "REGISTRY_TOKEN", Registry: "registry.example"}, []byte("token-value")); err != nil {
		t.Fatal(err)
	}
	m := composeApp(false)
	m.Registries = map[string]manifest.Registry{"registry.example": {Username: "robot", PasswordSecret: "REGISTRY_TOKEN"}}
	op, _, err := admit(t, c, ctx, Actor{ID: "ci"}, composeReq("auth", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("deploy %s: %s", got.State, got.Err)
	}
	if !runner.upAuthSeen || runner.upAuth == "" {
		t.Fatalf("up did not see the registry auth (seen %v, dir %q)", runner.upAuthSeen, runner.upAuth)
	}
	if _, err = os.Stat(runner.upAuth); !os.IsNotExist(err) {
		t.Fatalf("registry auth outlived the deploy: %v", err)
	}
	if runner.psRuns() == 0 {
		t.Fatal("no ps poll ran, so none was checked for registry auth")
	}
	for _, r := range runner.runs {
		if r.Args()[0] != "up" && r.DockerConfig != "" {
			t.Fatalf("%s received registry auth", r.Args()[0])
		}
	}
}

func TestComposeMissingRegistryCredentialStopsBeforeCompose(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	m := composeApp(false)
	m.Registries = map[string]manifest.Registry{"registry.example": {Username: "robot", PasswordSecret: "ABSENT"}}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "ci"}, composeReq("no-cred", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != errComposeRegistry.Text() {
		t.Fatalf("deploy %s: %q", got.State, got.Err)
	}
	if len(runner.runs) != 0 {
		t.Fatalf("compose ran without a credential: %d runs", len(runner.runs))
	}
}

func (f *fakeCompose) upRuns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.runs {
		if r.Args()[0] == "up" {
			n++
		}
	}
	return n
}

// composeDocker is an Engine that also reports Compose containers and volumes.
type composeDocker struct {
	*positiveEngine
	containers []engine.ComposeContainer
	volumes    map[string]bool
	// volumeInfo answers InspectVolume for a volume it names, which also exists; any other volume in volumes is a plain
	// local volume.
	volumeInfo map[string]engine.VolumeInfo
	// projectVolumes are the volumes Compose created for the project, found by label.
	projectVolumes    []string
	projectVolumesErr error
	// imageContent answers InspectImageContent; nil holds every image with the ID "image".
	imageContent func(ref string) (engine.ImageContent, error)
	// logDriver is the daemon's default log driver, "" when unknown.
	logDriver string
}

func (d *composeDocker) LoggingDriver(context.Context) (string, error) { return d.logDriver, nil }

func (d *composeDocker) ProjectVolumes(context.Context, string) ([]string, error) {
	if d.projectVolumesErr != nil {
		return nil, d.projectVolumesErr
	}
	return d.projectVolumes, nil
}

func (d *composeDocker) InspectImageContent(_ context.Context, ref string) (engine.ImageContent, error) {
	if d.imageContent != nil {
		return d.imageContent(ref)
	}
	return engine.ImageContent{ID: "image"}, nil
}

func (d *composeDocker) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return d.containers, nil
}

func (d *composeDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	snapshot := runningComposeSnapshot(id)
	switch id {
	case "database", "job-running", workerID:
	case "web":
		snapshot.Health = "healthy"
	case "web-starting":
		snapshot.Health = "starting"
	case "job":
		zero := 0
		snapshot.State, snapshot.Running, snapshot.Health, snapshot.ExitCode = "exited", false, "", &zero
	default:
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snapshot, nil
}

func runningComposeSnapshot(id string) engine.ContainerSnapshot {
	zero := 0
	return engine.ContainerSnapshot{ID: id, State: "running", Running: true, Health: "none", RestartCount: &zero}
}

func (d *composeDocker) VolumeExists(_ context.Context, name string) (bool, error) {
	_, described := d.volumeInfo[name]
	return d.volumes[name] || described, nil
}

func (d *composeDocker) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	if info, ok := d.volumeInfo[name]; ok {
		return info, nil
	}
	if !d.volumes[name] {
		return engine.VolumeInfo{}, &engine.StatusError{Code: 404}
	}
	return engine.VolumeInfo{Driver: "local"}, nil
}

func composeController(t *testing.T, runner *fakeCompose, docker *composeDocker) (*Controller, *state.Store) {
	t.Helper()
	return composeControllerWithStore(t, runner, docker, openStore(t))
}

func composeControllerWithStore(t *testing.T, runner *fakeCompose, docker *composeDocker, s *state.Store) (*Controller, *state.Store) {
	t.Helper()
	paceWith(t, 5*time.Millisecond, 5*time.Millisecond, 0)
	return &Controller{rolloutHold: zeroTestRolloutHold(), Engine: docker, Hosts: hostOf(docker), Store: s, Environment: "test", Compose: runner, StateDir: t.TempDir()}, s
}

func newComposeDocker(containers ...engine.ComposeContainer) *composeDocker {
	return &composeDocker{positiveEngine: &positiveEngine{}, containers: containers, volumes: map[string]bool{"shop-test-db_data": true}}
}

func composeApp(stateful bool) manifest.Manifest {
	return manifest.Manifest{Project: "shop", Network: "kedgr", Apps: map[string]manifest.App{"db": {Kind: "compose", File: "compose.yaml", Stateful: stateful, Deploy: manifest.Deploy{DrainTimeout: "5s"}}}}
}

func composeReq(id, file string, m manifest.Manifest) Request {
	return Request{DeployRequest: api.DeployRequest{RequestID: id, App: "db", Kind: "deploy", Manifest: m, ComposeFile: file}}
}

func eventKinds(t *testing.T, s *state.Store, id string) []string {
	t.Helper()
	events, err := s.EventsAfter(context.Background(), id, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func digestOf(file string) string {
	sum := sha256.Sum256([]byte(file))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestComposeDeploySucceedsAndRecordsRelease(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeControllerWithStore(t, runner, newComposeDocker(), openDurableStore(t))
	op, created, err := admit(t, c, context.Background(), Actor{ID: "ci", Name: "ci"}, composeReq("one", composeFileOne, composeApp(true)))
	if err != nil || !created {
		t.Fatalf("admit: %v %v", created, err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State != "succeeded" {
		t.Fatalf("state %s: %s", got.State, got.Err)
	}
	rel, err := s.Applied(context.Background(), "db")
	if err != nil || rel.Digest != digestOf(composeFileOne) || len(rel.Bindings) != 0 {
		t.Fatalf("release %+v: %v", rel, err)
	}
	if runner.upFile != composeFileOne || !runner.upEnvFound {
		t.Fatalf("up saw %q (env %v)", runner.upFile, runner.upEnvFound)
	}
	want := strings.Fields(guardedUp)
	if strings.Join(runner.upArgs, " ") != strings.Join(want, " ") {
		t.Fatalf("up args %v", runner.upArgs)
	}
	intents, err := s.Intents(context.Background(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sourced bool
	for _, i := range intents {
		if i.Kind == "compose_source" {
			var source struct {
				ComposeFile string `json:"compose_file"`
				Project     string `json:"project"`
			}
			if json.Unmarshal(i.Desired, &source) != nil || source.ComposeFile != composeFileOne || source.Project != "shop-test-db" {
				t.Fatalf("source intent %s", i.Desired)
			}
			sourced = true
		}
	}
	if !sourced {
		t.Fatal("no compose source intent")
	}
	dir := filepath.Join(c.StateDir, "compose", "shop-test-db")
	if b, err := os.ReadFile(filepath.Join(dir, "compose.yaml")); err != nil || string(b) != composeFileOne {
		t.Fatalf("project file: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(c.StateDir, "compose")); len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("staging left behind: %v", names)
	}
}

func TestComposeUpFailureIsReported(t *testing.T) {
	const marker = "missing fixture executable"
	runner := &fakeCompose{config: configOne, hashes: hashOne, upErr: errors.New("exit status 1"), upStderr: marker}
	c, s := composeControllerWithStore(t, runner, newComposeDocker(), openDurableStore(t))
	ctx := context.Background()
	got := admitAndDrain(t, c, composeReq("up-fail", composeFileOne, composeApp(false)))
	if got.State != "failed" || got.Err != "compose up failed" {
		t.Fatalf("operation %s %q", got.State, got.Err)
	}
	if _, err := s.Applied(ctx, "db"); err == nil {
		t.Fatal("failed deploy recorded a release")
	}
	if strings.Contains(got.Reason, marker) {
		t.Errorf("operation reason contains stderr: %q", got.Reason)
	}
	events, err := s.EventsAfter(ctx, got.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if strings.Contains(string(event.Data), marker) {
			t.Errorf("event contains stderr: %s", event.Data)
		}
	}
	steps, err := s.Intents(ctx, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	var checked bool
	for _, step := range steps {
		if step.Ordinal == composeRunOrdinal {
			checked = true
			if step.Phase != "finished" || string(step.Receipt) != `{"ok":false}` {
				t.Errorf("Compose up step: %s %s", step.Phase, step.Receipt)
			}
		}
	}
	if !checked {
		t.Error("missing Compose up step")
	}
	if d := readComposeDiagnostic(t, s, got.ID); d.Logs != marker {
		t.Errorf("diagnostic logs %q, want %q", d.Logs, marker)
	}
}

func TestComposeSuccessfulUpStderrIsNotReadinessEvidence(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, upStderr: "successful up warning\n",
		ps: []string{`{"ExitCode":3,"Service":"database","State":"exited"}`}}
	c, s := composeController(t, runner, newComposeDocker())
	op := admitAndDrain(t, c, composeReq("readiness-fail", composeFileOne, composeApp(false)))
	if op.State != "failed" || op.Err != "service database exited with code 3" {
		t.Fatalf("operation %s %q", op.State, op.Err)
	}
	if items, err := s.Diagnostics(context.Background(), op.ID); err != nil || len(items) != 0 {
		t.Fatalf("readiness diagnostics: %s, %v", items, err)
	}
}

func TestComposeStatefulRecreateNeedsAdministratorAndFlag(t *testing.T) {
	// The stored hash differs from the file's, so database would be recreated.
	stale := newComposeDocker(engine.ComposeContainer{ID: "c1", Service: "database", ConfigHash: "hash-old-000000000000"})
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, stale)
	op, _, err := admit(t, c, context.Background(), Actor{ID: "ci"}, composeReq("no-flag", composeFileOne, composeApp(true)))
	if err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	want := "stateful app db would recreate database; deploy with --allow-recreate and an admin token"
	if got.State != "failed" || got.Err != want {
		t.Fatalf("operation %s %q", got.State, got.Err)
	}
	if runner.upRuns() != 0 {
		t.Fatal("blocked deploy ran up")
	}
	if kinds := eventKinds(t, s, op.ID); len(kinds) == 0 || !contains(kinds, "blocked") {
		t.Fatalf("events %v", kinds)
	}

	// A deploy token cannot ask for the recreation even with the flag.
	req := composeReq("flag-no-admin", composeFileOne, composeApp(true))
	req.AllowRecreate = true
	if _, _, err = admit(t, c, context.Background(), Actor{ID: "ci"}, req); !errors.Is(err, errAllowRecreateAdmin) {
		t.Fatalf("flag without admin: %v", err)
	}
	if _, err = c.Plan(context.Background(), Actor{ID: "ci"}, req); !errors.Is(err, errAllowRecreateAdmin) {
		t.Fatalf("plan flag without admin: %v", err)
	}

	// An administrator with the flag recreates the service.
	req = composeReq("admin-flag", composeFileOne, composeApp(true))
	req.AllowRecreate = true
	op, _, err = admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	if got = waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("admin recreate %s: %s", got.State, got.Err)
	}
	if runner.upRuns() != 1 {
		t.Fatalf("up runs %d", runner.upRuns())
	}
}

func TestComposeDryRunReturnsPlanWithBlockers(t *testing.T) {
	stale := newComposeDocker(engine.ComposeContainer{ID: "c1", Service: "database", ConfigHash: "hash-old-000000000000"}, engine.ComposeContainer{ID: "c2", Service: "retired", ConfigHash: "hash-x-0000000000"})
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, _ := composeController(t, runner, stale)
	plan, err := c.Plan(context.Background(), Actor{ID: "ci"}, composeReq("dry", composeFileOne, composeApp(true)))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Compose == nil || plan.Compose.Project != "shop-test-db" {
		t.Fatalf("plan %+v", plan)
	}
	if got := plan.Compose.Services; len(got) != 2 || got[0] != (ComposeService{Name: "database", Action: "recreate"}) || got[1] != (ComposeService{Name: "retired", Action: "remove"}) {
		t.Fatalf("services %+v", got)
	}
	if len(plan.Compose.Volumes) != 1 || plan.Compose.Volumes[0] != (ComposeVolume{Name: "shop-test-db_data", Action: "keep"}) {
		t.Fatalf("volumes %+v", plan.Compose.Volumes)
	}
	if len(plan.Compose.Blockers) != 2 || plan.Compose.Blockers[0] != "stateful app db would recreate database; deploy with --allow-recreate and an admin token" || plan.Compose.Blockers[1] != "stateful app db would remove retired; deploy with --allow-recreate and an admin token" {
		t.Fatalf("blockers %v", plan.Compose.Blockers)
	}
	if runner.upRuns() != 0 {
		t.Fatal("dry run ran up")
	}
}

func TestComposePublicPortBlocksBeforeAnyChange(t *testing.T) {
	public := `{"services":{"database":{"image":"alpine:3.20","ports":[{"mode":"ingress","host_ip":"0.0.0.0","target":80,"published":"8080","protocol":"tcp"}]}},"volumes":{}}`
	runner := &fakeCompose{config: public, hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	op, _, err := admit(t, c, context.Background(), Actor{ID: "ci"}, composeReq("public", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State != "failed" || got.Err != "service database publishes port 8080 on all interfaces; bind it to a private address" {
		t.Fatalf("operation %s %q", got.State, got.Err)
	}
	if runner.upRuns() != 0 {
		t.Fatal("public port deploy ran up")
	}
}

func TestComposeRefusesFileWithoutContentOrForImageApps(t *testing.T) {
	c, _ := composeController(t, &fakeCompose{}, newComposeDocker())
	ctx := context.Background()
	for _, file := range []string{"", "a\x00b", strings.Repeat("x", manifest.MaxComposeFile+1)} {
		if _, _, err := admit(t, c, ctx, Actor{ID: "ci"}, composeReq("bad", file, composeApp(false))); !errors.Is(err, errComposeFile) {
			t.Fatalf("file %q: %v", file[:min(len(file), 8)], err)
		}
	}
	image := manifest.Manifest{Project: "shop", Network: "kedgr", Apps: map[string]manifest.App{"web": {Kind: "image", Image: "example/web", Roles: map[string]manifest.Role{"web": {}}}}}
	req := Request{DeployRequest: api.DeployRequest{RequestID: "img", App: "web", Kind: "deploy", Version: "sha256:" + strings.Repeat("a", 64), Manifest: image, ComposeFile: composeFileOne}}
	if _, err := c.Plan(ctx, Actor{ID: "ci"}, req); !errors.Is(err, errComposeNotCompose) {
		t.Fatalf("image app with compose file: %v", err)
	}
}

func TestComposeAdoptionRecordsReleaseWithoutUp(t *testing.T) {
	matching := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, matching)
	req := composeReq("adopt", composeFileOne, composeApp(true))
	req.Adopt = true
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil || plan.Compose == nil || len(plan.Compose.Blockers) != 0 {
		t.Fatalf("adoption plan %+v: %v", plan.Compose, err)
	}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("adoption %s: %s", got.State, got.Err)
	}
	if runner.upRuns() != 0 {
		t.Fatal("adoption ran up")
	}
	rel, err := s.Applied(context.Background(), "db")
	if err != nil || rel.Digest != digestOf(composeFileOne) {
		t.Fatalf("adopted release %+v: %v", rel, err)
	}
}

// A Compose adoption runs the same placement preflight in its public plan as in its operation, so both refuse an app
// placed on a server that has not joined, with the same text, and nothing runs.
func TestComposeAdoptionChecksPlacementInPlanAndOperation(t *testing.T) {
	const refuse = "app db: server b has not joined the cluster; set it up with kedgr setup"
	matching := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, matching)
	m := composeApp(true)
	m.Servers = map[string]manifest.Server{"b": {SSH: "ops@b"}}
	app := m.Apps["db"]
	app.Placement = onServer("b")
	m.Apps["db"] = app
	req := composeReq("adopt", composeFileOne, m)
	req.Adopt = true
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); err == nil || err.Error() != refuse {
		t.Fatalf("adoption plan: %v, want %q", err, refuse)
	}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != refuse || got.Public.Category().Code() != reason.PlacementServerNotJoined {
		t.Fatalf("adoption %s: %q, code %q, want failed with %q", got.State, got.Err, got.Public.Category().Code(), refuse)
	}
	if runner.upRuns() != 0 {
		t.Fatal("the refused adoption ran up")
	}
	if _, err := s.Applied(context.Background(), "db"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the refused adoption recorded a release: %v", err)
	}
}

func TestComposeAdoptionRefusesDifferences(t *testing.T) {
	stale := newComposeDocker(engine.ComposeContainer{ID: "c1", Service: "database", ConfigHash: "hash-old-000000000000"})
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, stale)
	req := composeReq("adopt-diff", composeFileOne, composeApp(true))
	req.Adopt = true
	const refusal = "adoption would change service database; align the manifest first"
	dry := req
	dry.DryRun, dry.RequestID = true, "preview"
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, dry)
	if err != nil || plan.Compose == nil || strings.Join(plan.Compose.Blockers, "\n") != refusal ||
		!slices.Contains(plan.Compose.Services, api.ComposeService{Name: "database", Action: "recreate"}) {
		t.Fatalf("dry run %+v: %v", plan.Compose, err)
	}
	if _, err := c.Store.OperationForRequest(context.Background(), "preview"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("dry run recorded an operation: %v", err)
	}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State != "failed" || got.Err != refusal {
		t.Fatalf("operation %s %q", got.State, got.Err)
	}
	if runner.upRuns() != 0 {
		t.Fatal("refused adoption ran up")
	}
	if _, err := s.Applied(context.Background(), "db"); err == nil {
		t.Fatal("refused adoption recorded a release")
	}
}

// The dry run of an adopting rollback reports what the rollback then does: it records the stored release without up, or
// refuses because the stored file would change what runs.
func TestComposeAdoptingRollbackDryRunAgreesWithTheRollback(t *testing.T) {
	for _, tc := range []struct{ name, running, refusal string }{
		{"matching", "hash-0000000000000001", ""},
		{"differing", "hash-old-000000000000", "adoption would change service database; align the manifest first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, s := composeController(t, runner, docker)
			ctx := t.Context()
			admin := Actor{ID: "admin", Admin: true}
			run := func(req Request) state.Operation {
				t.Helper()
				op, _, err := admit(t, c, ctx, admin, req)
				if err != nil {
					t.Fatal(err)
				}
				return waitOperation(t, c, op.ID)
			}
			var target int64
			for _, release := range []struct{ id, file string }{{"first", composeFileOne}, {"second", composeFileTwo}} {
				req := composeReq(release.id, release.file, composeApp(true))
				req.Adopt = true
				if got := run(req); got.State != "succeeded" {
					t.Fatalf("%s: %s %s", release.id, got.State, got.Err)
				}
				if release.id == "first" {
					target = appliedID(t, s)
				}
			}
			docker.containers[0].ConfigHash = tc.running

			req := Request{DeployRequest: api.DeployRequest{App: "db", Kind: "rollback", Adopt: true, DryRun: true, RequestID: "preview"}}
			plan, err := c.Plan(ctx, admin, req)
			if err != nil || plan.RollbackRelease != target || plan.Compose == nil || strings.Join(plan.Compose.Blockers, "\n") != tc.refusal {
				t.Fatalf("dry run %+v: %v, want blockers %q", plan.Compose, err, tc.refusal)
			}
			if _, err := s.OperationForRequest(ctx, "preview"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("dry run recorded an operation: %v", err)
			}

			req.DryRun, req.RequestID = false, "back"
			got := run(req)
			wantState, wantFile := "succeeded", composeFileOne
			if tc.refusal != "" {
				wantState, wantFile = "failed", composeFileTwo
			}
			if got.State != wantState || got.Err != tc.refusal {
				t.Fatalf("rollback %s: %q, want %s %q", got.State, got.Err, wantState, tc.refusal)
			}
			if rel, err := s.Applied(ctx, "db"); err != nil || rel.Digest != digestOf(wantFile) {
				t.Fatalf("applied %+v: %v", rel, err)
			}
			if runner.upRuns() != 0 {
				t.Fatal("adoption ran up")
			}
		})
	}
}

func TestComposeRollbackRedeploysStoredFile(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	for _, tc := range []struct{ id, file string }{{"first", composeFileOne}, {"second", composeFileTwo}} {
		op, _, err := admit(t, c, ctx, admin, composeReq(tc.id, tc.file, composeApp(false)))
		if err != nil {
			t.Fatal(err)
		}
		if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
			t.Fatalf("%s: %s %s", tc.id, got.State, got.Err)
		}
	}
	if runner.upFile != composeFileTwo {
		t.Fatalf("second deploy ran %q", runner.upFile)
	}
	op, _, err := admit(t, c, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", Manifest: composeApp(false)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("rollback %s: %s", got.State, got.Err)
	}
	if runner.upFile != composeFileOne {
		t.Fatalf("rollback ran %q, want the first file", runner.upFile)
	}
	rel, err := s.Applied(ctx, "db")
	if err != nil || rel.Digest != digestOf(composeFileOne) {
		t.Fatalf("applied after rollback %+v: %v", rel, err)
	}
}

func TestComposeRecoveryFinishesInterruptedRunAsInterrupted(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeControllerWithStore(t, runner, newComposeDocker(), openDurableStore(t))
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "crash", ActorID: "ci", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: composeRunOrdinal, Kind: "compose", Name: "shop-test-db", Desired: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, composeRunOrdinal, "issued", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" || got.Err != "compose deploy interrupted" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	if _, err = s.Active(ctx); err == nil {
		t.Fatal("interrupted operation kept the lock")
	}
	if runner.upRuns() != 0 {
		t.Fatal("recovery ran a Compose command")
	}
}

func TestComposeRestartRunsRestartAndRefusesScale(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	m := composeApp(false)
	b, _ := json.Marshal(m)
	seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "ci", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(composeFileOne), Manifest: b}}); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(c.StateDir, "compose", "shop-test-db"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Plan(ctx, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{App: "db", Kind: "restart", DryRun: true}}); err != nil {
		t.Fatalf("restart plan: %v", err)
	}
	op, _, err := admit(t, c, ctx, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "restart", App: "db", Kind: "restart"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("restart %s: %s", got.State, got.Err)
	}
	restarted := false
	for _, r := range runner.runs {
		if len(r.Args()) == 1 && r.Args()[0] == "restart" {
			restarted = true
		}
	}
	if !restarted || runner.upRuns() != 0 {
		t.Fatalf("runs %+v", runner.runs)
	}
	if _, _, err = admit(t, c, ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "scale", App: "db", Kind: "scale", Replicas: new(int)}}); !errors.Is(err, errScaleCompose) {
		t.Fatalf("scale: %v", err)
	}
	if _, _, err = admit(t, c, ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "exec", App: "db", Kind: "exec", Role: "web", Command: []string{"true"}}}); !errors.Is(err, errComposeRole) {
		t.Fatalf("exec with a role: %v", err)
	}
	if _, err = c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{App: "db", Kind: "scale", Replicas: new(int), DryRun: true}}); !errors.Is(err, errScaleCompose) {
		t.Fatalf("scale plan: %v", err)
	}
}

func TestComposeStageWritesEnvironmentAndRegistryAuth(t *testing.T) {
	runner := &fakeCompose{}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	actor := state.Actor{ID: "admin", Name: "admin"}
	if err := s.PutSecret(ctx, actor, state.SecretInfo{Name: "DB_PASSWORD"}, []byte(`it's "quoted" $HOME \back`)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSecret(ctx, actor, state.SecretInfo{Name: "REGISTRY_TOKEN", Registry: "registry.example"}, []byte("token-value")); err != nil {
		t.Fatal(err)
	}
	m := composeApp(false)
	app := m.Apps["db"]
	app.Env = manifest.Env{Plain: map[string]string{"MODE": "one", "NOTE": "plain value"}, Secret: []manifest.SecretVar{{Var: "DB_PASSWORD", Secret: "DB_PASSWORD"}}}
	m.Apps["db"] = app
	m.Registries = map[string]manifest.Registry{"registry.example": {Username: "robot", PasswordSecret: "REGISTRY_TOKEN"}}
	dir := t.TempDir()
	auth, err := c.stageCompose(ctx, dir, composeReq("stage", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	env, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	// The Kedgr identity comes first, sorted; the app's own variables follow, sorted by name.
	want := "KEDGR_APP='db'\nKEDGR_ENVIRONMENT='test'\nKEDGR_NETWORK='kedgr'\nKEDGR_PROJECT='shop'\n" + `DB_PASSWORD="it's \"quoted\" \$HOME \\back"` + "\nMODE='one'\nNOTE='plain value'\n"
	if string(env) != want {
		t.Fatalf("environment file %q, want %q", env, want)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Join(dir, ".env"), filepath.Join(dir, "compose.yaml")} {
			if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("%s mode %v: %v", filepath.Base(p), info.Mode().Perm(), err)
			}
		}
	}
	if auth == "" {
		t.Fatal("no docker config for a listed registry")
	}
	raw, err := os.ReadFile(filepath.Join(auth, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(cfg.Auths["registry.example"].Auth)
	if string(decoded) != "robot:token-value" || len(cfg.Auths) != 1 {
		t.Fatalf("auths %+v", cfg.Auths)
	}
	if err = os.RemoveAll(auth); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(auth); !os.IsNotExist(err) {
		t.Fatal("docker config outlived its command")
	}

	// A secret with a line break cannot be written to an environment file.
	if err = s.PutSecret(ctx, actor, state.SecretInfo{Name: "DB_PASSWORD"}, []byte("first\nsecond")); err != nil {
		t.Fatal(err)
	}
	if _, err = c.stageCompose(ctx, t.TempDir(), composeReq("nl", composeFileOne, m)); !errors.Is(err, errComposeSecret) {
		t.Fatalf("secret with newline: %v", err)
	}
	// A missing secret stops the deploy with a refusal that names it.
	m.Apps["db"] = manifest.App{Kind: "compose", File: "compose.yaml", Env: manifest.Env{Secret: []manifest.SecretVar{{Var: "ABSENT", Secret: "ABSENT"}}}}
	if _, err = c.stageCompose(ctx, t.TempDir(), composeReq("missing", composeFileOne, m)); !errors.Is(err, reason.MissingSecret("ABSENT")) {
		t.Fatalf("missing secret: %v", err)
	}
}

func TestComposeEnvValueQuoting(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"plain", "'plain'", true},
		{"with space #hash $dollar \\back", "'with space #hash $dollar \\back'", true},
		{`it's "quoted" $x`, `"it's \"quoted\" \$x"`, true},
		{"line\nbreak", "", false},
		{"carriage\rreturn", "", false},
		{"nul\x00byte", "", false},
	} {
		got, ok := composeEnvValue(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%q: %q %v, want %q %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestBuildComposePlanActionsAndVolumes(t *testing.T) {
	cfg := composeConfigFile{
		Services: map[string]composeConfigService{
			"api":   {},
			"cache": {},
			"web":   {},
		},
		Volumes: map[string]composeConfigVolume{
			"data":     {Name: "shop-test-db_data"},
			"shared":   {Name: "shared-volume", External: json.RawMessage("true")},
			"uploads":  {Name: "shop-test-db_uploads"},
			"unlisted": {Name: "shop-test-db_unlisted"},
		},
	}
	plan := buildComposePlan(composeInputs{
		Project: "shop-test-db",
		App:     "db",
		Config:  cfg,
		Hashes:  map[string]string{"api": "hash-api-000000000", "cache": "hash-cache-00000000", "web": "hash-web-0000000000"},
		Containers: []engine.ComposeContainer{
			{ID: "1", Service: "api", ConfigHash: "hash-api-000000000"},
			{ID: "2", Service: "cache", ConfigHash: "hash-old-000000000"},
			{ID: "3", Service: "retired", ConfigHash: "hash-old-000000000"},
			{ID: "4", Service: "api", ConfigHash: "hash-api-000000000", OneOff: true},
		},
		VolumeExists: map[string]bool{"shop-test-db_data": true, "shop-test-db_uploads": false, "shop-test-db_unlisted": true},
	})
	wantServices := []ComposeService{{Name: "api", Action: "keep"}, {Name: "cache", Action: "recreate"}, {Name: "web", Action: "create"}, {Name: "retired", Action: "remove"}}
	if len(plan.Services) != len(wantServices) {
		t.Fatalf("services %+v", plan.Services)
	}
	for i, s := range wantServices {
		if plan.Services[i] != s {
			t.Fatalf("service %d: %+v, want %+v", i, plan.Services[i], s)
		}
	}
	wantVolumes := []ComposeVolume{{Name: "shop-test-db_data", Action: "keep"}, {Name: "shop-test-db_unlisted", Action: "keep"}, {Name: "shop-test-db_uploads", Action: "create"}}
	if len(plan.Volumes) != len(wantVolumes) {
		t.Fatalf("volumes %+v", plan.Volumes)
	}
	for i, v := range wantVolumes {
		if plan.Volumes[i] != v {
			t.Fatalf("volume %d: %+v, want %+v", i, plan.Volumes[i], v)
		}
	}
	if len(plan.Blockers) != 0 {
		t.Fatalf("blockers %v", plan.Blockers)
	}
	if got := (composeInputs{}).firstDifference(plan); got != reason.ComposeAdoptionServiceChange("cache") {
		t.Fatalf("first difference %v, want %v", got, reason.ComposeAdoptionServiceChange("cache"))
	}
}

func TestBuildComposePlanBlockers(t *testing.T) {
	svc := func(ports ...composeConfigPort) composeConfigService { return composeConfigService{Ports: ports} }
	root := filepath.Join(t.TempDir(), "compose")
	hostPath := filepath.Join(t.TempDir(), "srv", "data")
	cfg := composeConfigFile{Services: map[string]composeConfigService{
		"open":       svc(composeConfigPort{Published: "8080"}),
		"wild":       svc(composeConfigPort{HostIP: "0.0.0.0", Published: "9090"}),
		"v6":         svc(composeConfigPort{HostIP: "::", Published: "7070"}),
		"private":    svc(composeConfigPort{HostIP: "127.0.0.1", Published: "6060"}),
		"unused":     svc(composeConfigPort{}),
		"builder":    {Build: json.RawMessage(`{"context":"."}`)},
		"binder":     {Volumes: []composeConfigMount{{Type: "bind", Source: filepath.Join(root, "shop-test-db", "data")}}},
		"rootbinder": {Volumes: []composeConfigMount{{Type: "bind", Source: root}}},
		"host":       {Volumes: []composeConfigMount{{Type: "bind", Source: hostPath}}},
	}}
	// A bind mount inside the Compose root is refused for everyone. A host mount needs an administrator.
	admin := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Root: root, Admin: true, Config: cfg})
	wantAdmin := []string{
		"service binder binds a path inside the server's Compose directory; use a named volume or a path outside it",
		"service builder builds an image; Compose apps deploy images only",
		"service open publishes port 8080 on all interfaces; bind it to a private address",
		"service rootbinder binds a path inside the server's Compose directory; use a named volume or a path outside it",
		"service v6 publishes port 7070 on all interfaces; bind it to a private address",
		"service wild publishes port 9090 on all interfaces; bind it to a private address",
	}
	if strings.Join(admin.Blockers, "\n") != strings.Join(wantAdmin, "\n") {
		t.Fatalf("administrator blockers:\n%s", strings.Join(admin.Blockers, "\n"))
	}
	deploy := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Root: root, Config: cfg})
	wantDeploy := append(append([]string(nil), wantAdmin...),
		"service binder mounts host path "+filepath.Join(root, "shop-test-db", "data")+"; deploy it with an admin token",
		"service host mounts host path "+hostPath+"; deploy it with an admin token",
		"service rootbinder mounts host path "+root+"; deploy it with an admin token")
	if strings.Join(deploy.Blockers, "\n") != strings.Join(wantDeploy, "\n") {
		t.Fatalf("deploy blockers:\n%s", strings.Join(deploy.Blockers, "\n"))
	}

	stateful := composeInputs{Project: "shop-test-db", App: "db", Root: root, Stateful: true, Config: composeConfigFile{Services: map[string]composeConfigService{"database": {}}}, Containers: []engine.ComposeContainer{{ID: "1", Service: "database", ConfigHash: "old"}}, Hashes: map[string]string{"database": "new"}}
	if got := buildComposePlan(stateful).Blockers; len(got) != 1 || got[0] != "stateful app db would recreate database; deploy with --allow-recreate and an admin token" {
		t.Fatalf("stateful blockers %v", got)
	}
	stateful.AllowRecreate = true
	if got := buildComposePlan(stateful).Blockers; len(got) != 0 {
		t.Fatalf("allowed recreate blocked: %v", got)
	}
	stateful.AllowRecreate = false
	stateful.Adopt = true
	if got := buildComposePlan(stateful).Blockers; len(got) != 0 {
		t.Fatalf("adoption blocked by stateful rule: %v", got)
	}
}

// hostAccessCases holds one host-reaching setting each, in the JSON that `compose config --format json
// --no-env-resolution` prints on Compose v5.5.1. want is the refusal's first words, before the admin instruction.
var hostAccessCases = []struct {
	name, config, want string
}{
	{"volume driver", `{"services":{"web":{}},"volumes":{"data":{"name":"project_data","driver":"custom"}}}`, "volume data uses a host-access driver"},
	{"volume driver options", `{"services":{"web":{}},"volumes":{"data":{"name":"project_data","driver":"local","driver_opts":{"type":"none","o":"bind","device":"/var/lib/kedgr"}}}}`, "volume data uses a host-access driver"},
	{"privileged", `{"services":{"web":{"privileged":true}}}`, "service web runs privileged"},
	{"host network", `{"services":{"web":{"network_mode":"host"}}}`, "service web uses the host network namespace"},
	{"host pid", `{"services":{"web":{"pid":"host"}}}`, "service web uses the host pid namespace"},
	{"host ipc", `{"services":{"web":{"ipc":"host"}}}`, "service web uses the host ipc namespace"},
	{"host uts", `{"services":{"web":{"uts":"host"}}}`, "service web uses the host uts namespace"},
	{"host user", `{"services":{"web":{"userns_mode":"host"}}}`, "service web uses the host user namespace"},
	{"host cgroup", `{"services":{"web":{"cgroup":"host"}}}`, "service web uses the host cgroup namespace"},
	{"added capability", `{"services":{"web":{"cap_add":["NET_BIND_SERVICE"]}}}`, "service web adds capabilities"},
	{"device", `{"services":{"web":{"devices":[{"permissions":"rwm","source":"/dev/null","target":"/dev/null"}]}}}`, "service web maps host devices"},
	{"device cgroup rule", `{"services":{"web":{"device_cgroup_rules":["c 1:3 mr"]}}}`, "service web maps host devices"},
	{"unconfined seccomp", `{"services":{"web":{"security_opt":["seccomp=unconfined"]}}}`, "service web relaxes security options"},
	{"label disabled", `{"services":{"web":{"security_opt":["label=disable"]}}}`, "service web relaxes security options"},
	{"short bind mount", `{"services":{"web":{"volumes":[{"type":"bind","source":"/var/run/docker.sock","target":"/var/run/docker.sock","bind":{}}]}}}`, "service web mounts host path /var/run/docker.sock"},
	{"long bind mount", `{"services":{"web":{"volumes":[{"type":"bind","source":"/srv/app","target":"/app","read_only":true}]}}}`, "service web mounts host path /srv/app"},
	{"env file", `{"services":{"web":{"env_file":[{"path":"/etc/app.env"}]}}}`, "service web reads an env_file from the host"},
	{"secret file", `{"services":{"web":{"secrets":[{"source":"tok","target":"/run/secrets/tok"}]}},"secrets":{"tok":{"file":"/etc/tok","name":"x_tok"}}}`, "service web reads a host file through secret tok"},
	{"config file", `{"services":{"web":{"configs":[{"source":"cfg"}]}},"configs":{"cfg":{"file":"/etc/cfg","name":"x_cfg"}}}`, "service web reads a host file through config cfg"},
}

// TestHostAccessNeedsAdministratorForEachSetting checks each setting alone: a deploy token is refused it with the admin
// instruction, and an administrator's token deploys the same file.
func TestHostAccessNeedsAdministratorForEachSetting(t *testing.T) {
	for _, tc := range hostAccessCases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg composeConfigFile
			if err := json.Unmarshal([]byte(tc.config), &cfg); err != nil {
				t.Fatal(err)
			}
			deploy := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Config: cfg}).Blockers
			if want := tc.want + "; deploy it with an admin token"; len(deploy) != 1 || deploy[0] != want {
				t.Fatalf("deploy token blockers %q, want %q", deploy, want)
			}
			if got := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Admin: true, Config: cfg}).Blockers; len(got) != 0 {
				t.Fatalf("administrator blocked: %q", got)
			}
		})
	}
}

// TestHostAccessAllowsOrdinaryConfiguration checks settings that do not reach the host: a named volume, a named secret
// from an environment variable, a private port, and security options that keep their protections.
func TestHostAccessAllowsOrdinaryConfiguration(t *testing.T) {
	ordinary := `{"services":{"web":{"volumes":[{"type":"volume","source":"data","target":"/data"}],"security_opt":["no-new-privileges:true"],"ports":[{"host_ip":"127.0.0.1","published":"8080","target":80}],"secrets":[{"source":"env_tok","target":"/run/secrets/env_tok"}]}},"secrets":{"env_tok":{"environment":"TOKEN_VALUE","name":"x_env_tok"}}}`
	var cfg composeConfigFile
	if err := json.Unmarshal([]byte(ordinary), &cfg); err != nil {
		t.Fatal(err)
	}
	if got := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Config: cfg}).Blockers; len(got) != 0 {
		t.Fatalf("ordinary configuration blocked for a deploy token: %q", got)
	}
}

// TestHostAccessAppliesToAdoption: an adoption needs an administrator, so only the administrator's row reaches the
// plan. The same planning function applies the rule to both, and this test keeps that true.
func TestHostAccessAppliesToAdoption(t *testing.T) {
	var cfg composeConfigFile
	if err := json.Unmarshal([]byte(`{"services":{"store":{"privileged":true}}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	want := []string{"service store runs privileged; deploy it with an admin token"}
	if got := buildComposePlan(composeInputs{Project: "p3alegacy", App: "legacy", Adopt: true, Config: cfg}).Blockers; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("adoption without administrator: %q", got)
	}
	if got := buildComposePlan(composeInputs{Project: "p3alegacy", App: "legacy", Adopt: true, Admin: true, Config: cfg}).Blockers; len(got) != 0 {
		t.Fatalf("administrator adoption blocked: %q", got)
	}
}

// TestHostAccessDeployEndToEnd runs the whole deploy: a deploy token is refused before anything changes, and an
// administrator's token deploys the privileged service.
func TestHostAccessDeployEndToEnd(t *testing.T) {
	privileged := `{"services":{"database":{"image":"alpine:3.20","privileged":true}},"volumes":{}}`
	runner := &fakeCompose{config: privileged, hashes: "database hash-0000000000000003\n"}
	c, _ := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	op, _, err := admit(t, c, ctx, Actor{ID: "ci"}, composeReq("priv-ci", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State != "failed" || got.Err != "service database runs privileged; deploy it with an admin token" {
		t.Fatalf("deploy token: %s %q", got.State, got.Err)
	}
	if runner.upRuns() != 0 {
		t.Fatal("refused deploy ran up")
	}
	op, _, err = admit(t, c, ctx, Actor{ID: "admin", Admin: true}, composeReq("priv-admin", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	if got = waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("administrator: %s %q", got.State, got.Err)
	}
	if runner.upRuns() != 1 {
		t.Fatalf("administrator deploy ran up %d times", runner.upRuns())
	}
	// The planning read must not resolve env files, or env_file would be invisible; the hash read must still resolve them.
	planRead := false
	hashRead := false
	for _, r := range runner.runs {
		if len(r.Args()) > 1 && r.Args()[1] == "--format" && contains(r.Args(), "--no-env-resolution") {
			planRead = true
		}
		if len(r.Args()) > 1 && r.Args()[1] == "--hash" && !contains(r.Args(), "--no-env-resolution") {
			hashRead = true
		}
	}
	if !planRead || !hashRead {
		t.Fatalf("planning read %v, hash read %v", planRead, hashRead)
	}
}

// TestSafePathAndSecurityRelaxation covers the security options that relax a protection.
func TestSafePathAndSecurityRelaxation(t *testing.T) {
	for opt, relaxed := range map[string]bool{
		"seccomp=unconfined":     true,
		"apparmor=unconfined":    true,
		"label:disable":          true,
		"label=disable":          true,
		"no-new-privileges:true": false,
		"seccomp=default.json":   false,
	} {
		if relaxesSecurity(opt) != relaxed {
			t.Errorf("%s relaxed=%v", opt, !relaxed)
		}
	}
}

// sharedContainerCases: a reference to a container outside the project is refused a deploy token, and a reference to a
// service of the project is not. The JSON is what `compose config --format json --no-env-resolution` prints on v5.5.1.
// want is the container the refusal names, empty when there is no refusal.
var sharedContainerCases = []struct {
	name, config, want string
}{
	{"volumes_from container", `{"services":{"web":{"volumes_from":["container:data-store"]}}}`, "data-store"},
	{"volumes_from container read-only", `{"services":{"web":{"volumes_from":["container:data-store:ro"]}}}`, "data-store"},
	{"network_mode container", `{"services":{"web":{"network_mode":"container:data-store"}}}`, "data-store"},
	{"pid container", `{"services":{"web":{"pid":"container:data-store"}}}`, "data-store"},
	{"ipc container", `{"services":{"web":{"ipc":"container:data-store"}}}`, "data-store"},
	{"userns container", `{"services":{"web":{"userns_mode":"container:data-store"}}}`, "data-store"},
	{"container name not safe to show", `{"services":{"web":{"network_mode":"container:dätastore"}}}`, "(path not shown)"},
	{"volumes_from service", `{"services":{"web":{"volumes_from":["db"]}}}`, ""},
	{"network_mode service", `{"services":{"web":{"network_mode":"service:db"}}}`, ""},
	{"pid service", `{"services":{"web":{"pid":"service:db"}}}`, ""},
	{"ipc service", `{"services":{"web":{"ipc":"service:db"}}}`, ""},
	{"network_mode bridge", `{"services":{"web":{"network_mode":"bridge"}}}`, ""},
	{"no shared resources", `{"services":{"web":{"image":"alpine:3.20"}}}`, ""},
}

// TestSharedContainerReferences: a deploy token is refused a reference to a container outside the project, with the
// admin instruction and the container's name; an administrator is not, and a service of the project is allowed to both.
func TestSharedContainerReferences(t *testing.T) {
	for _, tc := range sharedContainerCases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg composeConfigFile
			if err := json.Unmarshal([]byte(tc.config), &cfg); err != nil {
				t.Fatal(err)
			}
			deploy := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Config: cfg}).Blockers
			if tc.want == "" {
				if len(deploy) != 0 {
					t.Fatalf("deploy token blocked: %q", deploy)
				}
			} else if want := "service web shares container " + tc.want + "; deploy it with an admin token"; len(deploy) != 1 || deploy[0] != want {
				t.Fatalf("deploy token blockers %q, want %q", deploy, want)
			}
			if got := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Admin: true, Config: cfg}).Blockers; len(got) != 0 {
				t.Fatalf("administrator blocked: %q", got)
			}
		})
	}
}

func TestComposeTextsAreTheOnlyDynamicPublicMessages(t *testing.T) {
	for _, tc := range []struct {
		r    reason.Reason
		code reason.Code
	}{
		{reason.ComposePort("database", "8080"), reason.ComposePublicPort},
		{reason.ComposePort("database", "8000-8010"), reason.ComposePublicPort},
		{reason.ComposeBuild("worker-1"), reason.ComposeBuildRefused},
		{bindBlocker("binder"), reason.ComposeBindRoot},
		{deviceBlocker("data"), reason.ComposeVolumeBindRoot},
		{deviceBlocker("_data"), reason.ComposeVolumeBindRoot},
		{deviceBlocker(".data"), reason.ComposeVolumeBindRoot},
		{deviceBlocker("-data"), reason.ComposeVolumeBindRoot},
		{existingDeviceBlocker("shop-test-db_data", ""), reason.ComposeExistingVolumeBindRoot},
		{statefulBlocker("db", "database", "recreate"), reason.ComposeStatefulRecreate},
		{statefulBlocker("db", "retired", "remove"), reason.ComposeStatefulRemove},
	} {
		if tc.r.Code() != tc.code {
			t.Errorf("%q code = %q, want %q", tc.r.Text(), tc.r.Code(), tc.code)
		}
		if !PublicMessage(tc.r.Text()) {
			t.Errorf("not public: %q", tc.r.Text())
		}
	}
	for _, text := range []string{
		PortBlocker("database", "8080"),
		PortBlocker("database", "8000-8010"),
		BuildBlocker("worker-1"),
		"adoption would change service database; align the manifest first",
		"adoption would change volume shop-test-db_data; align the manifest first",
		errAllowRecreateAdmin.Text(),
		errComposeUp.Text(),
		errComposeInterrupted.Text(),
		"service web runs privileged; deploy it with an admin token",
		"service web uses the host network namespace; deploy it with an admin token",
		"service web adds capabilities; deploy it with an admin token",
		"service web maps host devices; deploy it with an admin token",
		"service web relaxes security options; deploy it with an admin token",
		"service web mounts host path /var/run/docker.sock; deploy it with an admin token",
		"service web reads an env_file from the host; deploy it with an admin token",
		"service web reads a host file through secret tok; deploy it with an admin token",
		"service web reads a host file through config cfg; deploy it with an admin token",
		"service web shares container data-store; deploy it with an admin token",
		"service web shares container (path not shown); deploy it with an admin token",
		"no running container for db/postgres",
		"no running container for db",
		errExecServices.Text(),
		errExecServiceImage.Text(),
	} {
		if !PublicMessage(text) {
			t.Errorf("not public: %q", text)
		}
	}
	for _, invalid := range []reason.Reason{
		deviceBlocker("bad key"),
		existingDeviceBlocker("-bad", ""),
		existingDeviceBlocker("bad name", ""),
	} {
		if invalid != reason.Fixed(reason.ComposePlanFailed) {
			t.Errorf("invalid operand produced %+v, want ComposePlanFailed", invalid)
		}
	}
	for _, text := range []string{
		"workload secret unavailable",
		"registry credential unavailable",
		"service database would delete everything",
		"adoption would change service database",
		"stateful app db would recreate database",
		"service web runs privileged",
		"service web runs privileged; deploy it",
		"service web shares container data-store",
		"no running container for db/post gres",
		"no running container for DB",
		"volume bad key binds a path inside the server's Compose directory; use a named volume or a path outside it",
		deviceBlocker("data").Text() + " extra",
		"volume -bad binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first",
		"volume bad name binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first",
		existingDeviceBlocker("shop-test-db_data", "").Text() + " extra",
	} {
		if PublicMessage(text) {
			t.Errorf("public: %q", text)
		}
	}
	// The digest of the file is what a release records, so a changed file changes the release.
	if digestOf(composeFileOne) == digestOf(composeFileTwo) {
		t.Fatal("digests collide")
	}
}

func TestAllowRecreateAdminCheckedBeforeEngine(t *testing.T) {
	c := Controller{}
	req := composeReq("x", composeFileOne, composeApp(true))
	req.AllowRecreate = true
	if _, err := c.Plan(context.Background(), Actor{ID: "ci"}, req); !errors.Is(err, errAllowRecreateAdmin) || !strings.Contains(err.Error(), "administrator access") {
		t.Fatalf("plan: %v", err)
	}
	if _, _, err := admit(t, &c, context.Background(), Actor{ID: "ci"}, req); !errors.Is(err, errAllowRecreateAdmin) {
		t.Fatalf("admit: %v", err)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// composeExecEngine is a Compose engine that also runs exec. It records the container each command ran in.
type composeExecEngine struct {
	*composeDocker
	mu     sync.Mutex
	ran    []string
	output string
}

func (f *composeExecEngine) InspectContainer(context.Context, string) (engine.ContainerSnapshot, error) {
	return engine.ContainerSnapshot{Running: true}, nil
}

func (f *composeExecEngine) Exec(_ context.Context, id string, _ []string) (engine.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = append(f.ran, id)
	return engine.ExecResult{Output: []byte(f.output)}, nil
}

// execComposeController returns a controller whose app db is a Compose app with an applied release, and whose Docker lists
// the containers given. Exec runs in those containers and records which one it ran in.
func execComposeController(t *testing.T, containers ...engine.ComposeContainer) (*Controller, *state.Store, *composeExecEngine) {
	t.Helper()
	return execComposeControllerWithStore(t, openStore(t), containers...)
}

func execComposeControllerWithStore(t *testing.T, s *state.Store, containers ...engine.ComposeContainer) (*Controller, *state.Store, *composeExecEngine) {
	t.Helper()
	docker := &composeExecEngine{composeDocker: newComposeDocker(containers...)}
	c, s := composeControllerWithStore(t, &fakeCompose{}, docker.composeDocker, s)
	c.Engine = docker
	c.Hosts = hostOf(docker)
	ctx := context.Background()
	b, _ := json.Marshal(composeApp(false))
	seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "ci", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(composeFileOne), Manifest: b}}); err != nil {
		t.Fatal(err)
	}
	return c, s, docker
}

// TestComposeExecRunsInTheNamedServiceAndStoresTheReceipt: the exec runs in the running container of the named service, and
// its output and exit code are stored as the operation's receipt.
func TestComposeExecRunsInTheNamedServiceAndStoresTheReceipt(t *testing.T) {
	c, s, docker := execComposeControllerWithStore(t, openDurableStore(t),
		engine.ComposeContainer{ID: "pg-old", Service: "postgres", State: "exited", Number: 1},
		engine.ComposeContainer{ID: "side-1", Service: "side", State: "running", Number: 1},
		engine.ComposeContainer{ID: "pg-2", Service: "postgres", State: "running", Number: 2},
	)
	docker.output = "42"
	ctx := context.Background()
	op, _, err := admit(t, c, ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "exec", App: "db", Kind: "exec", Service: "postgres", Command: []string{"psql", "-tAc", "select 40+2"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("exec %s: %s", got.State, got.Err)
	}
	if len(docker.ran) != 1 || docker.ran[0] != "pg-2" {
		t.Fatalf("exec ran in %v, want [pg-2]", docker.ran)
	}
	steps, err := s.Intents(ctx, op.ID)
	if err != nil || len(steps) != 1 || !strings.Contains(string(steps[0].Receipt), `"output":"42"`) || !strings.Contains(string(steps[0].Receipt), `"exit_code":0`) {
		t.Fatalf("receipt %v %v", steps, err)
	}
}

// TestComposeExecPlanNamesTheServiceAndIsStableAcrossContainers: a dry run names the service, runs nothing, and gives the same
// plan when the container it would pick changes, so the approval of a held exec still matches.
func TestComposeExecPlanNamesTheServiceAndIsStableAcrossContainers(t *testing.T) {
	c, _, docker := execComposeController(t,
		engine.ComposeContainer{ID: "pg-2", Service: "postgres", State: "running", Number: 2},
		engine.ComposeContainer{ID: "side-1", Service: "side", State: "running", Number: 1},
	)
	ctx := context.Background()
	req := Request{DeployRequest: api.DeployRequest{App: "db", Kind: "exec", Service: "postgres", Command: []string{"psql", "-c", "select 1"}}}
	first, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
	if err != nil || first.Exec == nil || first.Exec.Target != "shop-test-db/postgres" {
		t.Fatalf("plan %+v: %v", first, err)
	}
	if !slices.Equal(first.Command, req.Command) {
		t.Fatalf("plan command %v", first.Command)
	}
	docker.containers = []engine.ComposeContainer{
		{ID: "pg-9", Service: "postgres", State: "running", Number: 9},
		{ID: "pg-8", Service: "postgres", State: "running", Number: 8},
		{ID: "side-1", Service: "side", State: "running", Number: 1},
	}
	second, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if err != nil || string(a) != string(b) {
		t.Fatalf("plan changed with the container: %s then %s: %v", a, b, err)
	}
	if len(docker.ran) != 0 {
		t.Fatalf("a dry run ran %v", docker.ran)
	}
}

// TestComposeExecNeedsAServiceWhenTheAppHasSeveral: without --service an app with two running services is refused, at the
// plan and as the operation's failure, and nothing runs.
func TestComposeExecNeedsAServiceWhenTheAppHasSeveral(t *testing.T) {
	c, _, docker := execComposeController(t,
		engine.ComposeContainer{ID: "pg-2", Service: "postgres", State: "running", Number: 2},
		engine.ComposeContainer{ID: "side-1", Service: "side", State: "running", Number: 1},
	)
	ctx := context.Background()
	var r Refusal
	if _, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{App: "db", Kind: "exec", Command: []string{"true"}}}); !errors.As(err, &r) || r != errExecServices {
		t.Fatalf("plan: %v", err)
	}
	op, _, err := admit(t, c, ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "exec", App: "db", Kind: "exec", Command: []string{"true"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != errExecServices.Text() {
		t.Fatalf("exec %s: %q", got.State, got.Err)
	}
	if len(docker.ran) != 0 {
		t.Fatalf("exec ran in %v", docker.ran)
	}
}

// TestComposeExecNamesAServiceWithNoRunningContainer: a service with only stopped containers is refused with its name.
func TestComposeExecNamesAServiceWithNoRunningContainer(t *testing.T) {
	c, _, _ := execComposeController(t,
		engine.ComposeContainer{ID: "pg-old", Service: "postgres", State: "exited", Number: 1},
		engine.ComposeContainer{ID: "side-1", Service: "side", State: "running", Number: 1},
	)
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{App: "db", Kind: "exec", Service: "postgres", Command: []string{"true"}}}); err == nil {
		t.Fatalf("plan succeeded, want refusal")
	} else if r, ok := reason.From(err); !ok || r.Code() != reason.ComposeNoContainer || r.Text() != "no running container for db/postgres" {
		t.Fatalf("plan: %v (reason=%+v, ok=%v)", err, r, ok)
	}
}

// TestExecRefusesAFlagTheAppKindDoesNotTake: --role on a Compose app and --service on an image app are refused before anything is
// journaled, both at Admit and at Plan.
func TestExecRefusesAFlagTheAppKindDoesNotTake(t *testing.T) {
	ctx := context.Background()
	c, _, _ := execComposeController(t)
	admin := Actor{ID: "admin", Admin: true}
	if _, _, err := admit(t, c, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "role", App: "db", Kind: "exec", Role: "web", Command: []string{"true"}}}); !errors.Is(err, errComposeRole) {
		t.Fatalf("compose app with a role, admit: %v", err)
	}
	if _, err := c.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{App: "db", Kind: "exec", Role: "web", Command: []string{"true"}}}); !errors.Is(err, errComposeRole) {
		t.Fatalf("compose app with a role, plan: %v", err)
	}
	engine1 := &positiveEngine{}
	image := Controller{rolloutHold: zeroTestRolloutHold(), Store: openStore(t), Engine: engine1, Hosts: hostOf(engine1), Environment: "test"}
	if _, _, err := admit(t, &image, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "svc", App: "app", Kind: "exec", Service: "postgres", Command: []string{"true"}}}); !errors.Is(err, errExecServiceImage) {
		t.Fatalf("image app with a service, admit: %v", err)
	}
	if _, err := image.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{App: "app", Kind: "exec", Service: "postgres", Command: []string{"true"}}}); !errors.Is(err, errExecServiceImage) {
		t.Fatalf("image app with a service, plan: %v", err)
	}
}

func TestAComposeAppOfTwoEnvironmentsRunsUnderTwoProjects(t *testing.T) {
	for _, env := range []string{"dev", "prod"} {
		runner := &fakeCompose{config: configOne, hashes: hashOne}
		c, _ := composeController(t, runner, newComposeDocker())
		c.Environment = env
		checked, err := c.composePlanIn(context.Background(), t.TempDir(), Actor{Admin: true}, composeReq("compose", composeFileOne, composeApp(false)), false, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := "shop-" + env + "-db"; checked.Plan.Project != want {
			t.Errorf("project %q, want %q", checked.Plan.Project, want)
		}
		for _, run := range runner.runs {
			if run.Project != "shop-"+env+"-db" {
				t.Errorf("compose used %q", run.Project)
			}
		}
	}
}

func TestTheComposeEnvironmentFileNamesTheNetwork(t *testing.T) {
	c, _ := composeController(t, &fakeCompose{}, newComposeDocker())
	m := composeApp(false)
	m.Network = ""
	dir := t.TempDir()
	if _, err := c.stageCompose(context.Background(), dir, composeReq("network", composeFileOne, m)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "KEDGR_NETWORK='shop-test'\n") {
		t.Fatalf("environment %s", b)
	}
}

func TestComposeDeployIgnoresUnrelatedImageDNSClashes(t *testing.T) {
	for _, dry := range []bool{true, false} {
		t.Run(fmt.Sprint(dry), func(t *testing.T) {
			c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne}, newComposeDocker())
			ctx := context.Background()
			seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-web", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			release := &state.Release{App: "web", Digest: "digest-web", Manifest: json.RawMessage(`{"apps":{"web":{"kind":"image"}}}`), Bindings: []state.Binding{{App: "web", Role: "web", Name: "api-web", ServiceID: "adopted"}}}
			if err := s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: release}); err != nil {
				t.Fatal(err)
			}
			m := composeApp(false)
			image := manifest.App{Kind: "image", Image: "alpine", Roles: map[string]manifest.Role{"web": {}}}
			m.Apps["api"] = image
			m.Apps["web"] = image
			req := composeReq("compose-dns", composeFileOne, m)
			actor := Actor{ID: "admin", Admin: true}
			if dry {
				req.DryRun = true
				if _, err := c.Plan(context.Background(), actor, req); err != nil {
					t.Fatal(err)
				}
				return
			}
			op, _, err := admit(t, c, context.Background(), actor, req)
			if err != nil {
				t.Fatal(err)
			}
			if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
				t.Fatalf("state %s: %s", got.State, got.Err)
			}
		})
	}
}

func TestVolumeDriverOptionsNeedAdminOnDeploy(t *testing.T) {
	config := `{"services":{"database":{"image":"alpine:3.20"}},"volumes":{"data":{"name":"project_data","driver_opts":{"type":"none","o":"bind","device":"/var/lib/kedgr"}}}}`
	runner := &fakeCompose{config: config, hashes: "database hash-0000000000000003\n"}
	c, _ := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	want := "volume data uses a host-access driver; deploy it with an admin token"
	if !PublicMessage(want) {
		t.Fatal("refusal is not public")
	}
	for _, tc := range []struct {
		actor              Actor
		id, state, message string
	}{
		{Actor{ID: "ci"}, "volume-ci", "failed", want},
		{Actor{ID: "admin", Admin: true}, "volume-admin", "succeeded", ""},
	} {
		op, _, err := admit(t, c, ctx, tc.actor, composeReq(tc.id, composeFileOne, composeApp(false)))
		if err != nil {
			t.Fatal(err)
		}
		got := waitOperation(t, c, op.ID)
		if got.State != tc.state || got.Err != tc.message {
			t.Fatalf("%s: %s %q", tc.id, got.State, got.Err)
		}
	}
	if runner.upRuns() != 1 {
		t.Fatalf("ran up %d times", runner.upRuns())
	}
}

type missingOldComposeNetwork struct{ *composeDocker }

func (e missingOldComposeNetwork) InspectNetwork(ctx context.Context, name string) (engine.Network, error) {
	if name == "old-overlay" {
		return engine.Network{}, &engine.StatusError{Code: 404}
	}
	return e.composeDocker.InspectNetwork(ctx, name)
}

// LocalNetwork answers as InspectNetwork: the one server's daemon knows what the Cluster does.
func (e missingOldComposeNetwork) LocalNetwork(ctx context.Context, name string) (engine.Network, error) {
	return e.InspectNetwork(ctx, name)
}

func TestComposeRollbackDoesNotRequireOldEnvironmentNetwork(t *testing.T) {
	config := strings.Replace(configOne, `"volumes":{"data":{"name":"shop-test-db_data"}}`, `"networks":{"default":{"name":"project-default"}},"volumes":{"data":{"name":"shop-test-db_data"}}`, 1)
	runner := &fakeCompose{config: config, hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	old, current := composeApp(false), composeApp(false)
	old.Network, current.Network = "old-overlay", "new-overlay"
	for _, tc := range []struct {
		id, file string
		m        manifest.Manifest
	}{{"old", composeFileOne, old}, {"new", composeFileTwo, current}} {
		op, _, err := admit(t, c, ctx, admin, composeReq(tc.id, tc.file, tc.m))
		if err != nil {
			t.Fatal(err)
		}
		if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
			t.Fatalf("%s: %+v", tc.id, got)
		}
	}
	engine2 := missingOldComposeNetwork{newComposeDocker()}
	c.Engine = engine2
	c.Hosts = hostOf(engine2)
	c.Foreign = func(context.Context) (Foreign, error) {
		return Foreign{Claims: map[state.Claim]bool{{Kind: state.ClaimNetwork, Name: "old-overlay"}: true}}, nil
	}
	c.Reserve = func(_ context.Context, claims []state.Claim) ([]state.Claim, error) {
		if slices.Contains(claims, state.Claim{Kind: state.ClaimNetwork, Name: "old-overlay"}) {
			t.Error("rollback reserved old environment network")
		}
		if !slices.Contains(claims, state.Claim{Kind: state.ClaimNetwork, Name: "project-default"}) {
			t.Error("rollback did not reserve its Compose network")
		}
		return claims, nil
	}
	req := Request{DeployRequest: api.DeployRequest{RequestID: "rollback-old-network", App: "db", Kind: "rollback", Manifest: current}}
	if _, err := c.Plan(ctx, admin, req); err != nil {
		t.Fatalf("plan: %v", err)
	}
	op, _, err := admit(t, c, ctx, admin, req)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("rollback: %+v", got)
	}
}

type existingHostVolumeEngine struct{ *composeDocker }

func (e existingHostVolumeEngine) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	if name == "host-backed" {
		return engine.VolumeInfo{Driver: "local", Options: map[string]string{"type": "none", "o": "bind", "device": "/private/host/path"}}, nil
	}
	return engine.VolumeInfo{}, &engine.StatusError{Code: 404}
}

func TestExistingExternalHostVolumeNeedsAdmin(t *testing.T) {
	config := `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"host-backed","external":true}}}`
	runner := &fakeCompose{config: config, hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	engine3 := existingHostVolumeEngine{newComposeDocker()}
	c.Engine = engine3
	c.Hosts = hostOf(engine3)
	ctx := context.Background()
	want := "volume data uses a host-access driver; deploy it with an admin token"
	for _, tc := range []struct {
		actor              Actor
		id, state, message string
	}{
		{Actor{ID: "ci"}, "external-ci", "failed", want}, {Actor{ID: "admin", Admin: true}, "external-admin", "succeeded", ""},
	} {
		op, _, err := admit(t, c, ctx, tc.actor, composeReq(tc.id, composeFileOne, composeApp(false)))
		if err != nil {
			t.Fatal(err)
		}
		got := waitOperation(t, c, op.ID)
		if got.State != tc.state || got.Err != tc.message {
			t.Fatalf("%s: %s %q", tc.id, got.State, got.Err)
		}
	}
	if runner.upRuns() != 1 {
		t.Fatalf("ran up %d times", runner.upRuns())
	}
}

type missingExternalComposeNetwork struct{ *composeDocker }

func (e missingExternalComposeNetwork) InspectNetwork(ctx context.Context, name string) (engine.Network, error) {
	if name == "missing-ext" {
		return engine.Network{}, &engine.StatusError{Code: 404}
	}
	return e.composeDocker.InspectNetwork(ctx, name)
}

// LocalNetwork answers as InspectNetwork: the one server's daemon knows what the Cluster does.
func (e missingExternalComposeNetwork) LocalNetwork(ctx context.Context, name string) (engine.Network, error) {
	return e.InspectNetwork(ctx, name)
}

func TestComposeRollbackRefusesMissingExternalNetworkBeforeReplacingFiles(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	actor := Actor{ID: "admin", Admin: true}
	for _, tc := range []struct{ id, file string }{{"first", composeFileOne}, {"second", composeFileTwo}} {
		op, _, err := admit(t, c, ctx, actor, composeReq(tc.id, tc.file, composeApp(false)))
		if err != nil {
			t.Fatal(err)
		}
		if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
			t.Fatalf("%s: %+v", tc.id, got)
		}
	}
	if err := c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	runner.config = `{"services":{"database":{"image":"alpine"}},"networks":{"external":{"name":"missing-ext","external":true}}}`
	engine4 := missingExternalComposeNetwork{newComposeDocker()}
	c.Engine = engine4
	c.Hosts = hostOf(engine4)
	calls := 0
	c.Reserve = func(_ context.Context, claims []state.Claim) ([]state.Claim, error) { calls++; return claims, nil }
	req := Request{DeployRequest: api.DeployRequest{RequestID: "missing-network", App: "db", Kind: "rollback", Manifest: composeApp(false)}}
	if _, err := c.Plan(ctx, actor, req); err == nil || err.Error() != errComposeNetwork.Text() {
		t.Fatalf("plan: %v", err)
	}
	resolved, err := c.rollbackRequest(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: req.RequestID, ActorID: actor.ID, Kind: "rollback", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	upBefore := runner.upRuns()
	out := c.runCompose(ctx, op, actor, resolved, true)
	if err = s.Finish(ctx, op.ID, out); err != nil {
		t.Fatal(err)
	}
	if out.State != "failed" || out.Public.Category().Text() != errComposeNetwork.Text() || calls != 0 || runner.upRuns() != upBefore {
		t.Fatalf("execution: %+v; reservations=%d", out, calls)
	}
	m := composeApp(false)
	file, err := os.ReadFile(filepath.Join(c.composeDir(m.ComposeProject("test", "db")), "compose.yaml"))
	if err != nil || string(file) != composeFileTwo {
		t.Fatalf("current project file: %q, %v", file, err)
	}
}

// A rollback skips the Cluster overlay check, because its old overlay may be gone and unused. When the saved Compose file
// does use it, as an external network or a network_mode, the rollback is refused while the Cluster does not know it, before
// any project file is replaced or Compose's up runs (4d1 review r1 F1).
func TestComposeRollbackRefusesAMissingOverlayItUses(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         Refusal
	}{
		{"an external network", `{"services":{"database":{"image":"alpine"}},"networks":{"env":{"name":"old-overlay","external":true}}}`, errComposeNetwork},
		{"a network_mode", `{"services":{"database":{"image":"alpine","network_mode":"old-overlay"}}}`, errComposeConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, s := composeController(t, runner, newComposeDocker())
			ctx := context.Background()
			actor := Actor{ID: "admin", Admin: true}
			old, current := composeApp(false), composeApp(false)
			old.Network, current.Network = "old-overlay", "new-overlay"
			for _, d := range []struct {
				id, file string
				m        manifest.Manifest
			}{{"old", composeFileOne, old}, {"new", composeFileTwo, current}} {
				op, _, err := admit(t, c, ctx, actor, composeReq(d.id, d.file, d.m))
				if err != nil {
					t.Fatal(err)
				}
				if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
					t.Fatalf("%s: %+v", d.id, got)
				}
			}
			if err := c.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			runner.config = tc.config
			// The Cluster no longer knows the old overlay; the server's daemon still answers for it, and is not asked.
			c.Engine = missingOldComposeNetwork{newComposeDocker()}
			c.Hosts = hostOf(newComposeDocker())
			req := Request{DeployRequest: api.DeployRequest{RequestID: "rollback-uses-overlay", App: "db", Kind: "rollback", Manifest: current}}
			if _, err := c.Plan(ctx, actor, req); err == nil || err.Error() != tc.want.Text() {
				t.Fatalf("plan: %v, want %s", err, tc.want)
			}
			resolved, err := c.rollbackRequest(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			op, _, err := s.Admit(ctx, state.Admission{RequestID: req.RequestID, ActorID: actor.ID, Kind: "rollback", App: "db", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			upBefore := runner.upRuns()
			out := c.runCompose(ctx, op, actor, resolved, true)
			if err = s.Finish(ctx, op.ID, out); err != nil {
				t.Fatal(err)
			}
			if out.State != "failed" || out.Public.Category().Text() != tc.want.Text() || runner.upRuns() != upBefore {
				t.Fatalf("execution: %+v, ups %d after %d", out, runner.upRuns(), upBefore)
			}
			file, err := os.ReadFile(filepath.Join(c.composeDir(current.ComposeProject("test", "db")), "compose.yaml"))
			if err != nil || string(file) != composeFileTwo {
				t.Fatalf("current project file: %q, %v", file, err)
			}
		})
	}
}
