package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"

	"github.com/distribution/reference"
)

const (
	workerPin = "ghcr.io/acme/worker@sha256:" + "4444444444444444444444444444444444444444444444444444444444444444"
	// startConfig is a project with two services that had a container at park, database and worker, and a one-shot,
	// migrate, that had none. database pulls on every up unless told otherwise.
	startConfig = `{"services":{"database":{"image":"ghcr.io/acme/db:1","pull_policy":"always"},"worker":{"image":"ghcr.io/acme/worker:1"},` +
		`"migrate":{"image":"ghcr.io/acme/db:1"}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
	// startProject is the Compose project of the start fixture's app.
	startProject = "shop-test-db"
	startHashes  = "database hash-0000000000000001\nmigrate hash-0000000000000003\nworker hash-0000000000000002\n"
)

// startPins are the pins a park recorded for the project of startConfig: migrate had no container, so it has none.
var startPins = map[string]string{"database": dbPin, "worker": workerPin}

type imageTag struct {
	source, repo, tag string
}

// startDocker is the Docker of a handoff start: it holds only the digest references in local and the tags in tagged or
// tagIDs, records each pull and tag, refuses every pull when registryDown is set, and answers each container's
// Config.Image from images.
type startDocker struct {
	*composeDocker
	t            *testing.T
	mu           sync.Mutex
	local        map[string]bool
	pulls        []string
	tags         []imageTag
	tagged       map[string]string // repo:tag -> source ref
	tagIDs       map[string]string // pre-existing repo:tag -> image ID
	tagErr       error
	registryDown bool
	images       map[string]string // container ID -> Config.Image
	listErr      error             // fails the container list
}

func newStartDocker(t *testing.T, containers ...engine.ComposeContainer) *startDocker {
	return &startDocker{
		composeDocker: newComposeDocker(containers...),
		t:             t,
		local:         map[string]bool{},
		tagged:        map[string]string{},
		tagIDs:        map[string]string{},
		images:        map[string]string{},
	}
}

func (d *startDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.Contains(ref, "@sha256:") {
		if !d.local[ref] {
			return engine.Image{}, &engine.StatusError{Code: 404}
		}
		return engine.Image{ID: "id-" + ref}, nil
	}
	if src, ok := d.tagged[ref]; ok {
		return engine.Image{ID: "id-" + src}, nil
	}
	if id, ok := d.tagIDs[ref]; ok {
		return engine.Image{ID: id}, nil
	}
	return engine.Image{}, &engine.StatusError{Code: 404}
}

// checkProject fails the test, and the call, when a Compose run or a Docker read names another project than the fixture's.
func (d *startDocker) checkProject(call, project string) error {
	if project == startProject {
		return nil
	}
	d.t.Errorf("%s of project %q, want %q", call, project, startProject)
	return errors.New("no such project")
}

func (d *startDocker) ProjectVolumes(ctx context.Context, project string) ([]string, error) {
	if err := d.checkProject("volume list", project); err != nil {
		return nil, err
	}
	return d.composeDocker.ProjectVolumes(ctx, project)
}

func (d *startDocker) ComposeContainers(ctx context.Context, project string) ([]engine.ComposeContainer, error) {
	if err := d.checkProject("container list", project); err != nil {
		return nil, err
	}
	if d.listErr != nil {
		return nil, d.listErr
	}
	return d.composeDocker.ComposeContainers(ctx, project)
}

func (d *startDocker) PullImage(_ context.Context, ref string, _ *engine.RegistryAuth) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.registryDown {
		return errors.New("registry refused the request")
	}
	d.pulls = append(d.pulls, ref)
	d.local[ref] = true
	return nil
}

func (d *startDocker) ComposeContainerImages(_ context.Context, cs []engine.ComposeContainer) ([]engine.ComposeContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]engine.ComposeContainer, 0, len(cs))
	for _, c := range cs {
		c.Image = d.images[c.ID]
		out = append(out, c)
	}
	return out, nil
}

func (d *startDocker) pulled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.pulls)
}

func (d *startDocker) TagImage(_ context.Context, source, repo, tag string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tagErr != nil {
		return d.tagErr
	}
	if !d.local[source] {
		return &engine.StatusError{Code: 404}
	}
	d.tags = append(d.tags, imageTag{source: source, repo: repo, tag: tag})
	d.tagged[repo+":"+tag] = source
	delete(d.tagIDs, repo+":"+tag)
	return nil
}

func (d *startDocker) recordedTags() []imageTag {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.tags)
}

func (d *startDocker) tagTarget(ref string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tagged[ref]
}

// startCompose is a fakeCompose whose handoff up leaves in docker the containers Compose's up --no-recreate --pull never
// does.
type startCompose struct {
	*fakeCompose
	docker *startDocker
}

func (r startCompose) Run(ctx context.Context, run engine.ComposeRun) ([]byte, []byte, error) {
	if err := r.docker.checkProject("compose "+run.Args()[0], run.Project); err != nil {
		return nil, nil, err
	}
	out, stderr, err := r.fakeCompose.Run(ctx, run)
	if up, ok := run.Command.(engine.ComposeUp); ok && err == nil {
		for _, name := range up.Services {
			if err := r.start(ctx, run, name); err != nil {
				return nil, nil, err
			}
		}
	}
	return out, stderr, err
}

// start starts every container of the service name and creates those its scale lacks, each from what the service's
// reference, or its pins override, names now.
func (r startCompose) start(ctx context.Context, run engine.ComposeRun, name string) error {
	r.mu.Lock()
	config, hashes, pins := r.config, r.hashes, r.pinsFile
	r.mu.Unlock()
	if r.hashesFor != nil {
		hashes = r.hashesFor(run.Files)
	}
	var cfg composeConfigFile
	if err := json.Unmarshal([]byte(config), &cfg); err != nil {
		return err
	}
	have := 0
	for i := range r.docker.containers {
		if ct := &r.docker.containers[i]; ct.Service == name && !ct.OneOff {
			ct.State = "running"
			have++
		}
	}
	ref := cfg.Services[name].Image
	if len(run.Files) > 0 {
		if _, after, ok := strings.Cut(pins, `"`+name+"\":\n    image: "); ok {
			line, _, _ := strings.Cut(after, "\n")
			var err error
			if ref, err = strconv.Unquote(line); err != nil {
				return err
			}
		}
	}
	for ; have < cfg.Services[name].scale(); have++ {
		named, err := reference.ParseNormalizedNamed(ref)
		if err != nil {
			return err
		}
		held := reference.TagNameOnly(named).String()
		if digested, ok := named.(reference.Canonical); ok {
			held = named.Name() + "@" + digested.Digest().String()
		}
		img, err := r.docker.InspectImage(ctx, held)
		if err != nil {
			return err
		}
		content, err := r.docker.InspectImageContent(ctx, ref)
		if err != nil {
			return err
		}
		made := engine.ComposeContainer{ID: fmt.Sprintf("%s-made-%d", name, have+1), Service: name, State: "running", ImageID: img.ID, ImageLabel: content.ID}
		for _, line := range strings.Split(hashes, "\n") {
			if service, hash, ok := strings.Cut(line, " "); ok && service == name {
				made.ConfigHash = hash
			}
		}
		r.docker.containers = append(r.docker.containers, made)
		r.docker.mu.Lock()
		r.docker.images[made.ID] = ref
		r.docker.mu.Unlock()
	}
	return nil
}

// startFixture is a Compose app deployed once, ready for a handoff start of that release.
type startFixture struct {
	t      *testing.T
	ctrl   *Controller
	runner *fakeCompose
	docker *startDocker
	m      manifest.Manifest
}

// newStartFixture deploys the app and then has Docker hold containers. One that names no image runs its service's pin.
func newStartFixture(t *testing.T, stateful bool, containers ...engine.ComposeContainer) *startFixture {
	t.Helper()
	runner := &fakeCompose{config: startConfig, hashes: startHashes, ps: []string{psRunning}}
	docker := newStartDocker(t)
	c, _ := composeController(t, runner, docker.composeDocker)
	c.Engine = soleNode(docker)
	c.Hosts = hostOf(docker)
	c.Compose = startCompose{runner, docker}
	f := &startFixture{t: t, ctrl: c, runner: runner, docker: docker, m: composeApp(stateful)}
	if op := f.run(composeReq("deploy", composeFileOne, f.m)); op != "" {
		t.Fatalf("deploy: %s", op)
	}
	docker.containers = slices.Clone(containers)
	for i := range docker.containers {
		if ct := &docker.containers[i]; ct.ImageID == "" {
			ct.ImageID = "id-" + startPins[ct.Service]
		}
	}
	runner.mu.Lock()
	runner.runs = nil
	runner.mu.Unlock()
	return f
}

// run admits req and returns its failure text, or "" when it succeeded. The operation runs in fake time, so the app's
// 30 s deploy timeout never races the real clock of a loaded runner (review S4-F11). The fixture is built outside the
// bubble, as the pull fixture is.
func (f *startFixture) run(req Request) string {
	f.t.Helper()
	var failed string
	synctest.Test(f.t, func(t *testing.T) {
		op, _, err := f.ctrl.Admit(t.Context(), Actor{ID: "admin", Admin: true}, req)
		if err != nil {
			t.Fatal(err)
		}
		// A failure-only watchdog, in fake time and far past the deploy timeout.
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := f.ctrl.Store.Operation(ctx, op.ID)
		if err != nil || got.State == "running" {
			t.Fatalf("operation %+v %v, want it ended", got, err)
		}
		if got.State != "succeeded" {
			failed = got.State + ": " + got.Err
		}
	})
	if f.t.Failed() {
		f.t.FailNow()
	}
	return failed
}

// start runs a handoff start of the applied release with pins.
func (f *startFixture) start(id string, pins map[string]string) string {
	f.t.Helper()
	rel, err := f.ctrl.Store.Applied(context.Background(), "db")
	if err != nil {
		f.t.Fatal(err)
	}
	return f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, App: "db", Kind: "rollback", Manifest: f.m, TargetRelease: rel.ID}}.forHandoff(pins))
}

// composeRuns returns the recorded Compose runs whose first argument is cmd.
func (f *startFixture) composeRuns(cmd string) []engine.ComposeRun {
	f.runner.mu.Lock()
	defer f.runner.mu.Unlock()
	var out []engine.ComposeRun
	for _, r := range f.runner.runs {
		if r.Args()[0] == cmd {
			out = append(out, r)
		}
	}
	return out
}

func (f *startFixture) upArgs() []string {
	f.t.Helper()
	ups := f.composeRuns("up")
	if len(ups) != 1 {
		f.t.Fatalf("%d up runs, want one", len(ups))
	}
	return ups[0].Args()
}

// pinsYAML is the override a handoff start writes for pins.
func pinsYAML(pins map[string]string) string {
	var b strings.Builder
	b.WriteString("services:\n")
	for _, name := range sortedKeys(pins) {
		b.WriteString("  \"" + name + "\":\n    image: \"" + pins[name] + "\"\n")
	}
	return b.String()
}

// A handoff start tags each pinned image under the service's own reference when its normalized repository matches, so
// config, config --hash and up run without a pins file. When a service falls back to the override (here, repository
// mismatch), the pins file is passed to the plan's config, config --hash and up, setting only that service's image. An
// ordinary rollback passes no file and tags nothing (plan-39 C39-10, #587).
func TestHandoffRollbackUsesPinsOverride(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	if failed := f.start("start", startPins); failed != "" {
		t.Fatalf("handoff start %s", failed)
	}
	for _, r := range append(f.composeRuns("config"), f.composeRuns("up")...) {
		if len(r.Files) != 0 {
			t.Fatalf("compose %v ran with files %v, want none when references are retagged", r.Args(), r.Files)
		}
	}
	wantTags := []imageTag{
		{source: dbPin, repo: "ghcr.io/acme/db", tag: "1"},
		{source: workerPin, repo: "ghcr.io/acme/worker", tag: "1"},
	}
	if got := f.docker.recordedTags(); !slices.Equal(got, wantTags) {
		t.Fatalf("tags = %+v, want %+v", got, wantTags)
	}

	// Fallback override: when neither service's repository matches its pin, pins.yaml is passed to the plan's config,
	// config --hash and up.
	fb := newStartFixture(t, false)
	fb.runner.config = `{"services":{"database":{"image":"ghcr.io/other/db:1"},"worker":{"image":"ghcr.io/other/worker:1"}}}`
	fb.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
	fb.docker.local = map[string]bool{dbPin: true, workerPin: true}
	if failed := fb.start("fallback", startPins); failed != "" {
		t.Fatalf("fallback handoff start %s", failed)
	}
	want := pinsYAML(startPins)
	configs := fb.composeRuns("config")
	// configs[0] reads the plain staged config to classify images; the plan's config and config --hash follow with pins.yaml.
	// The last reads the installed file's services for the check after up.
	if len(configs) != 4 {
		t.Fatalf("%d config runs, want initial plain config, plan config and hashes, and the check after up", len(configs))
	}
	for _, r := range append(configs[1:3], fb.composeRuns("up")...) {
		if len(r.Files) == 0 || baseName(r.Files[0]) != "pins.yaml" {
			t.Fatalf("compose %v ran with files %v, want the pins file first", r.Args(), r.Files)
		}
	}
	fb.runner.mu.Lock()
	got := fb.runner.pinsFile
	fb.runner.mu.Unlock()
	if got != want {
		t.Fatalf("pins file\n%s\nwant\n%s", got, want)
	}

	f.runner.mu.Lock()
	f.runner.runs = nil
	f.runner.mu.Unlock()
	f.docker.mu.Lock()
	f.docker.tags = nil
	f.docker.mu.Unlock()
	if failed := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", Manifest: f.m}}); failed != "" {
		t.Fatalf("ordinary rollback %s", failed)
	}
	for _, cmd := range []string{"config", "up"} {
		for _, r := range f.composeRuns(cmd) {
			if len(r.Files) != 0 {
				t.Fatalf("ordinary rollback ran compose %v with files %v", r.Args(), r.Files)
			}
		}
	}
	if got := f.docker.recordedTags(); len(got) != 0 {
		t.Fatalf("ordinary rollback tagged %+v, want none", got)
	}
	if args := f.upArgs(); !slices.Equal(args, []string{"up", "-d", "--remove-orphans"}) {
		t.Fatalf("ordinary rollback up %v", args)
	}
}

// baseName is the base name of a path, as the fake records it.
func baseName(p string) string {
	return p[strings.LastIndexAny(p, `/\`)+1:]
}

// A handoff start's up names exactly the services that had a container at park, sorted and after --, with --no-deps,
// --pull never, --remove-orphans=false and --no-recreate, stateful or not (review S4-F3). Each named service's pin is made present before up, and
// only an absent one is pulled. migrate, which had no container, is not named and gets no container (plan-39 R6-1).
func TestHandoffUpNamesParkedServices(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stateful bool
		want     []string
	}{
		{"ordinary", false, []string{"up", "-d", "--no-deps", "--pull", "never", "--remove-orphans=false", "--no-recreate", "--", "database", "worker"}},
		{"guarded", true, []string{"up", "-d", "--no-deps", "--pull", "never", "--remove-orphans=false", "--no-recreate", "--", "database", "worker"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, tc.stateful)
			f.docker.local = map[string]bool{dbPin: true}
			var pulledAtUp []string
			f.runner.onUp = func(context.Context) { pulledAtUp = f.docker.pulled() }
			if failed := f.start("start", startPins); failed != "" {
				t.Fatalf("handoff start %s", failed)
			}
			if args := f.upArgs(); !slices.Equal(args, tc.want) {
				t.Fatalf("up %v, want %v", args, tc.want)
			}
			if !slices.Equal(pulledAtUp, []string{workerPin}) {
				t.Fatalf("pulled before up %v, want only the absent worker pin", pulledAtUp)
			}
		})
	}
}

// A restore on the source needs no registry: the pinned digests are local, so nothing is pulled though database sets
// pull_policy: always and the registry refuses every request (plan-39 a F1, R6-1).
func TestSourceRestoreNeedsNoRegistry(t *testing.T) {
	stopped := engine.ComposeContainer{ID: "database", Service: "database", State: "exited", ConfigHash: "hash-0000000000000001", ImageLabel: "image"}
	f := newStartFixture(t, false, stopped)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.docker.registryDown = true
	if failed := f.start("restore", startPins); failed != "" {
		t.Fatalf("restore %s", failed)
	}
	if got := f.docker.pulled(); len(got) != 0 {
		t.Fatalf("pulled %v, want nothing", got)
	}
	if args := f.upArgs(); !slices.Contains(args, "--pull") || args[slices.Index(args, "--pull")+1] != "never" {
		t.Fatalf("up %v, want --pull never", args)
	}
}

// A stateless app's restore keeps a container that survived park, though its local tag now names another image: Compose's
// own policy would recreate it on that image, off its pin, and only --no-recreate stops it. The fake up does what Compose
// does without that flag, so the container's ID and image show whether it survived (review S4-F3).
func TestRestoreKeepsAContainerWhoseTagMoved(t *testing.T) {
	kept := engine.ComposeContainer{ID: "database", Service: "database", State: "exited", ConfigHash: "hash-0000000000000001", ImageLabel: "image"}
	f := newStartFixture(t, false, kept)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	var after []engine.ComposeContainer
	f.runner.onUp = func(context.Context) {
		// Runs inside the fake's Run, which holds its lock: upArgs is this up's.
		if !slices.Contains(f.runner.upArgs, "--no-recreate") {
			f.docker.containers = []engine.ComposeContainer{{ID: "database-recreated", Service: "database", State: "running", ConfigHash: kept.ConfigHash, ImageLabel: "moved"}}
		}
		after = slices.Clone(f.docker.containers)
	}
	if failed := f.start("restore", startPins); failed != "" {
		t.Fatalf("restore %s", failed)
	}
	if len(after) != 1 || after[0].ID != kept.ID || after[0].ImageLabel != kept.ImageLabel {
		t.Fatalf("containers after up %+v, want %s kept on its image", after, kept.ID)
	}
}

// A stateful app's handoff start judges every container against its recorded pin, not against the image its configured
// tag names now: a newer image was pulled under the tag between park and start without a redeploy (council-b F3,
// orchestrator decision on the known gap of R5-1). In the partial park, park removed the worker and was interrupted while
// the database container survived: the plan keeps the database, whose container runs its pin, and up recreates only the
// worker from the override. The checks after up then judge the kept database and the new worker against their pins too, so
// a worker that up made off its pin fails the start.
func TestStatefulStartJudgesKeptContainersAgainstTheirPins(t *testing.T) {
	db := engine.ComposeContainer{ID: "database", Service: "database", State: "exited", ConfigHash: "hash-0000000000000001", ImageLabel: "pinned"}
	worker := engine.ComposeContainer{ID: "worker-1", Service: "worker", State: "exited", ConfigHash: "hash-0000000000000002", ImageLabel: "pinned"}
	movedTag := func(f *startFixture) {
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		f.docker.imageContent = func(ref string) (engine.ImageContent, error) {
			if strings.Contains(ref, "@sha256:") {
				return engine.ImageContent{ID: "pinned"}, nil
			}
			return engine.ImageContent{ID: "moved"}, nil
		}
	}
	// upMakes has up create the worker with the image label given, as Compose does for a service without a container.
	upMakes := func(f *startFixture, image string) {
		f.runner.onUp = func(context.Context) {
			made := worker
			made.ID, made.State, made.ImageLabel, made.ImageID = "worker-2", "running", image, "id-"+workerPin
			if image != "pinned" {
				made.ImageID = "id-" + image
			}
			f.docker.containers = append(f.docker.containers, made)
		}
	}
	t.Run("partial park", func(t *testing.T) {
		f := newStartFixture(t, true, db)
		movedTag(f)
		upMakes(f, "pinned")
		if failed := f.start("restore", startPins); failed != "" {
			t.Fatalf("restore %s", failed)
		}
		if ups := f.composeRuns("up"); len(ups) != 1 || len(ups[0].Files) != 0 {
			t.Fatalf("%d up runs with files %v, want one with no override", len(ups), ups[0].Files)
		}
		if got := f.docker.tagTarget("ghcr.io/acme/worker:1"); got != workerPin {
			t.Fatalf("worker tag target = %q, want %q", got, workerPin)
		}
	})
	t.Run("a worker up made off its pin", func(t *testing.T) {
		f := newStartFixture(t, true, db)
		movedTag(f)
		upMakes(f, "moved")
		if failed := f.start("restore", startPins); failed != "failed: "+errStartImages.Text() {
			t.Fatalf("restore %q, want the image check after up to fail it", failed)
		}
	})
	t.Run("every container kept", func(t *testing.T) {
		f := newStartFixture(t, true, db, worker)
		movedTag(f)
		if failed := f.start("restore", startPins); failed != "" {
			t.Fatalf("restore %s", failed)
		}
	})
}

// The override covers only the named services that have no container now: a service that kept its container keeps the
// hash it was created with, so the plan keeps it and no allow_recreate is needed. A container whose image is already its
// pin was made by an earlier handoff start, so its service stays in the override and keeps its hash too. With every
// container present and none from an override, no file is passed, and up still names the services (plan-39 R5-1, n2).
func TestOverrideCoversOnlyServicesWithoutContainer(t *testing.T) {
	db := engine.ComposeContainer{ID: "database", Service: "database", State: "running", ConfigHash: "hash-0000000000000001", ImageLabel: "image"}
	worker := engine.ComposeContainer{ID: "worker-1", Service: "worker", State: "running", ConfigHash: "hash-0000000000000002", ImageLabel: "image"}
	upFiles := func(f *startFixture) []string {
		ups := f.composeRuns("up")
		if len(ups) != 1 {
			f.t.Fatalf("%d up runs", len(ups))
		}
		return ups[0].Files
	}
	t.Run("worker removed", func(t *testing.T) {
		// Fallback services whose repository differs from the pin: a service that kept its container stays out of the
		// override so it keeps its plain hash, while a missing service enters pins.yaml.
		f := newStartFixture(t, true, db)
		f.runner.config = `{"services":{"database":{"image":"ghcr.io/other/db:1"},"worker":{"image":"ghcr.io/other/worker:1"}}}`
		f.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start %s", failed)
		}
		if f.runner.pinsFile != pinsYAML(map[string]string{"worker": workerPin}) {
			t.Fatalf("pins file %q, want worker only", f.runner.pinsFile)
		}
	})
	t.Run("every container present", func(t *testing.T) {
		f := newStartFixture(t, true, db, worker)
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start %s", failed)
		}
		if files := upFiles(f); len(files) != 0 {
			t.Fatalf("up files %v, want none", files)
		}
		if args := f.upArgs(); !slices.Equal(args[len(args)-2:], []string{"database", "worker"}) || !slices.Contains(args, "--no-deps") {
			t.Fatalf("up %v, want the services named with --no-deps", args)
		}
	})
	t.Run("a container an earlier override made", func(t *testing.T) {
		f := newStartFixture(t, true, db, worker)
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		f.docker.images["worker-1"] = workerPin
		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start %s", failed)
		}
		if f.runner.pinsFile != pinsYAML(map[string]string{"worker": workerPin}) {
			t.Fatalf("pins file %q, want worker, whose container runs its pin", f.runner.pinsFile)
		}
	})
}

// A handoff start of an app that had no container at park never calls up: a bare up would start every service
// (amendment A6-2).
func TestHandoffRunWithNoServicesSkipsUp(t *testing.T) {
	f := newStartFixture(t, false)
	if failed := f.start("start", map[string]string{}); failed != "" {
		t.Fatalf("handoff start %s", failed)
	}
	if ups := f.composeRuns("up"); len(ups) != 0 {
		t.Fatalf("up runs %v, want none", ups)
	}
	if got := f.docker.pulled(); len(got) != 0 {
		t.Fatalf("pulled %v", got)
	}
}

// A handoff start plans only the services it names: a container of a service the file no longer defines, or extra
// containers of a service it does not name, are not its to remove, so a stateful app's guard does not refuse them. An
// ordinary rollback of the same project is refused (plan-39 R6-1).
func TestHandoffPlanCoversOnlyNamedServices(t *testing.T) {
	db := engine.ComposeContainer{ID: "database", Service: "database", State: "running", ConfigHash: "hash-0000000000000001", ImageLabel: "image"}
	worker := engine.ComposeContainer{ID: "worker-1", Service: "worker", State: "running", ConfigHash: "hash-0000000000000002", ImageLabel: "image"}
	for _, tc := range []struct {
		name  string
		extra []engine.ComposeContainer
		want  string
	}{
		{"an orphan", []engine.ComposeContainer{{ID: "old-1", Service: "old", State: "exited", ImageLabel: "image"}},
			"failed: stateful app db would remove old; deploy with --allow-recreate and an admin token"},
		{"an unnamed service scaled up by hand", []engine.ComposeContainer{
			{ID: "migrate-1", Service: "migrate", State: "exited", ConfigHash: "hash-0000000000000003", ImageLabel: "image"},
			{ID: "migrate-2", Service: "migrate", State: "exited", ConfigHash: "hash-0000000000000003", ImageLabel: "image"}},
			"failed: stateful app db would scale migrate down from 2 to 1 containers; deploy with --allow-recreate and an admin token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, true, append([]engine.ComposeContainer{db, worker}, tc.extra...)...)
			f.docker.local = map[string]bool{dbPin: true, workerPin: true}
			if failed := f.start("start", startPins); failed != "" {
				t.Fatalf("handoff start %s", failed)
			}
			if failed := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", Manifest: f.m, TargetRelease: 1}}); failed != tc.want {
				t.Fatalf("ordinary rollback %q, want %q", failed, tc.want)
			}
		})
	}
}

// A handoff start waits only for the services it names: an orphan park left, which exited with an error long ago, is not
// its to judge. Compose's ps lists the whole project, so the wait sets the orphan aside before it reads any container
// (review S4-F5).
func TestHandoffWaitJudgesOnlyNamedServices(t *testing.T) {
	const psOrphanFailed = `{"ID":"old-1","Service":"old","State":"exited","ExitCode":1}`
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.runner.mu.Lock()
	f.runner.ps = []string{psRunning + "\n" + psWorker + "\n" + psOrphanFailed}
	f.runner.mu.Unlock()
	if failed := f.start("start", startPins); failed != "" {
		t.Fatalf("handoff start %s, want the failed orphan ignored", failed)
	}
}

// The handoff fields are the start route's, set after its checks: they are not public and not in the request hash, so a
// resent start is the same request (AGENTS.md: a new Request field needs a visibility decision).
func TestHandoffFieldsStayOutOfTheRequest(t *testing.T) {
	req := Request{DeployRequest: api.DeployRequest{RequestID: "start", App: "db", Kind: "rollback", TargetRelease: 7}}
	started := req.forHandoff(startPins)
	if !slices.Equal(started.handoffServices, []string{"database", "worker"}) || started.handoffPins["worker"] != workerPin {
		t.Fatalf("forHandoff set %v %v", started.handoffServices, started.handoffPins)
	}
	if none := req.forHandoff(nil); none.handoffServices == nil || len(none.handoffServices) != 0 {
		t.Fatalf("a start with no pins has services %#v, want a non-nil empty list", none.handoffServices)
	}
	plain, err := requestSum(req)
	if err != nil {
		t.Fatal(err)
	}
	if sum, err := requestSum(started); err != nil || sum != plain {
		t.Fatalf("the request hash changed with the handoff fields: %v", err)
	}
	a, err1 := req.publicRequest()
	b, err2 := started.publicRequest()
	if err1 != nil || err2 != nil || string(a) != string(b) {
		t.Fatalf("public request %s, with the handoff fields %s", a, b)
	}
}

// hashLineFor builds Compose `config --hash` output where any service present in pins.yaml receives a pinned hash that
// differs from its plain hash, just as real Compose folds an override's image: into com.docker.compose.config-hash.
func hashLineFor(plain map[string]string, pinsContent string) string {
	var b strings.Builder
	for _, name := range sortedKeys(plain) {
		h := plain[name]
		if strings.Contains(pinsContent, `"`+name+`":`) {
			h = "pinned-" + h
		}
		b.WriteString(name + " " + h + "\n")
	}
	return b.String()
}

// A handoff start of a stateful Compose app whose services use tags makes each pin present, tags it under the service's
// own reference before up, and runs up with no pins override. The container therefore gets the plain hash and the pinned
// image, so an ordinary deploy plan right after keeps every service with no blocker (#587).
func TestHandoffTagsPinnedImageAndKeepsPlainHash(t *testing.T) {
	t.Run("tagged services keep plain hash on next normal plan", func(t *testing.T) {
		plainHashes := map[string]string{
			"database": "hash-0000000000000001",
			"worker":   "hash-0000000000000002",
			"migrate":  "hash-0000000000000003",
		}
		f := newStartFixture(t, true)
		// Only dbPin is local initially; workerPin must be pulled before it is tagged.
		f.docker.local = map[string]bool{dbPin: true}
		// Before handoff, local tags point to a stale image (or are absent), while pins resolve to their pinned content.
		f.docker.imageContent = func(ref string) (engine.ImageContent, error) {
			if strings.Contains(ref, "@sha256:") {
				return engine.ImageContent{ID: "content-" + ref}, nil
			}
			if src := f.docker.tagTarget(ref); src != "" {
				return engine.ImageContent{ID: "content-" + src}, nil
			}
			return engine.ImageContent{ID: "content-stale"}, nil
		}
		f.runner.hashesFor = func(files []string) string {
			var pins string
			for _, file := range files {
				if baseName(file) == "pins.yaml" {
					pins = f.runner.pinsFile
				}
			}
			return hashLineFor(plainHashes, pins)
		}
		var tagsAtUp []imageTag
		var pullsAtUp []string
		f.runner.onUpRun = func(_ context.Context, r engine.ComposeRun) error {
			tagsAtUp = f.docker.recordedTags()
			pullsAtUp = f.docker.pulled()
			pins := ""
			for _, file := range r.Files {
				if baseName(file) == "pins.yaml" {
					pins = f.runner.pinsFile
				}
			}
			f.docker.containers = nil
			for _, svc := range []struct {
				name, id, configured, pin string
			}{
				{"database", "database", "ghcr.io/acme/db:1", dbPin},
				{"worker", workerID, "ghcr.io/acme/worker:1", workerPin},
			} {
				overridden := strings.Contains(pins, `"`+svc.name+`":`)
				hash := plainHashes[svc.name]
				imgRef := svc.configured
				imgLabel := "content-stale"
				if overridden {
					hash = "pinned-" + hash
					imgRef = svc.pin
					imgLabel = "content-" + svc.pin
				} else if src := f.docker.tagTarget(svc.configured); src != "" {
					imgLabel = "content-" + src
				} else {
					return errors.New("image not present locally for --pull never")
				}
				f.docker.containers = append(f.docker.containers, engine.ComposeContainer{
					ID: svc.id, Service: svc.name, State: "running", ConfigHash: hash, ImageLabel: imgLabel, ImageID: "id-" + svc.pin,
				})
				f.docker.mu.Lock()
				f.docker.images[svc.id] = imgRef
				f.docker.mu.Unlock()
			}
			return nil
		}
		f.runner.ps = []string{psRunning + "\n" + psWorker}
		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start: %s", failed)
		}
		ups := f.composeRuns("up")
		if len(ups) != 1 {
			t.Fatalf("%d up runs, want 1", len(ups))
		}
		if len(ups[0].Files) != 0 {
			t.Fatalf("up ran with override files %v, want none", ups[0].Files)
		}
		if !slices.Equal(pullsAtUp, []string{workerPin}) {
			t.Fatalf("pulls before up = %v, want [%s]", pullsAtUp, workerPin)
		}
		wantTags := []imageTag{
			{source: dbPin, repo: "ghcr.io/acme/db", tag: "1"},
			{source: workerPin, repo: "ghcr.io/acme/worker", tag: "1"},
		}
		if !slices.Equal(tagsAtUp, wantTags) {
			t.Fatalf("tags before up = %+v, want %+v", tagsAtUp, wantTags)
		}
		// A normal deploy plan right after (without --allow-recreate) must keep both services with no blocker.
		plan, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, composeReq("deploy", composeFileOne, f.m))
		if err != nil {
			t.Fatalf("normal plan after handoff: %v", err)
		}
		if plan.Compose == nil {
			t.Fatal("normal plan has no Compose plan")
		}
		if len(plan.Compose.Blockers) != 0 {
			t.Fatalf("normal plan blockers = %v, want none", plan.Compose.Blockers)
		}
		actions := map[string]string{}
		for _, s := range plan.Compose.Services {
			actions[s.Name] = s.Action
		}
		if actions["database"] != "keep" || actions["worker"] != "keep" {
			t.Fatalf("normal plan actions = %v, want database=keep and worker=keep", actions)
		}
	})

	t.Run("docker hub short name and untagged image normalize to repo and latest", func(t *testing.T) {
		pgPin := "docker.io/library/postgres@sha256:" + "5555555555555555555555555555555555555555555555555555555555555555"
		redisPin := "docker.io/library/redis@sha256:" + "6666666666666666666666666666666666666666666666666666666666666666"
		f := newStartFixture(t, false)
		f.runner.config = `{"services":{"database":{"image":"postgres:16"},"worker":{"image":"redis"}}}`
		f.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
		f.docker.local = map[string]bool{pgPin: true, redisPin: true}
		if failed := f.start("start", map[string]string{"database": pgPin, "worker": redisPin}); failed != "" {
			t.Fatalf("handoff start: %s", failed)
		}
		if ups := f.composeRuns("up"); len(ups) != 1 || len(ups[0].Files) != 0 {
			t.Fatalf("up runs = %+v, want one with no override files", ups)
		}
		wantTags := []imageTag{
			{source: pgPin, repo: "docker.io/library/postgres", tag: "16"},
			{source: redisPin, repo: "docker.io/library/redis", tag: "latest"},
		}
		if got := f.docker.recordedTags(); !slices.Equal(got, wantTags) {
			t.Fatalf("tags = %+v, want %+v", got, wantTags)
		}
	})
}

// A service whose configured image already carries the pin's digest needs neither TagImage nor a pins override (#587).
func TestHandoffDigestImageSkipsTagAndOverride(t *testing.T) {
	f := newStartFixture(t, true)
	f.runner.config = `{"services":{"database":{"image":"` + dbPin + `"},"worker":{"image":"ghcr.io/acme/worker:1@sha256:` +
		`4444444444444444444444444444444444444444444444444444444444444444"}}}`
	f.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	if failed := f.start("start", startPins); failed != "" {
		t.Fatalf("handoff start: %s", failed)
	}
	if ups := f.composeRuns("up"); len(ups) != 1 || len(ups[0].Files) != 0 {
		t.Fatalf("up runs = %+v, want one with no override files", ups)
	}
	if got := f.docker.recordedTags(); len(got) != 0 {
		t.Fatalf("tags = %+v, want none for already-digested references", got)
	}
}

// Services whose configured image cannot be retagged safely (repository mismatch, different digest, unparsable reference,
// or two services sharing one tag with different pins) fall back to pins.yaml while safe services stay out of it (#587).
func TestHandoffFallsBackToOverrideWhenRetagUnsafe(t *testing.T) {
	otherDigest := "ghcr.io/acme/worker@sha256:" + "9999999999999999999999999999999999999999999999999999999999999999"
	for _, tc := range []struct {
		name         string
		config       string
		pins         map[string]string
		wantOverride map[string]string
		wantTags     []imageTag
	}{
		{
			name:         "repository mismatch",
			config:       `{"services":{"database":{"image":"ghcr.io/acme/db:1"},"worker":{"image":"ghcr.io/other/worker:1"}}}`,
			pins:         startPins,
			wantOverride: map[string]string{"worker": workerPin},
			wantTags:     []imageTag{{source: dbPin, repo: "ghcr.io/acme/db", tag: "1"}},
		},
		{
			name:         "unparsable reference",
			config:       `{"services":{"database":{"image":"ghcr.io/acme/db:1"},"worker":{"image":"BAD::REF"}}}`,
			pins:         startPins,
			wantOverride: map[string]string{"worker": workerPin},
			wantTags:     []imageTag{{source: dbPin, repo: "ghcr.io/acme/db", tag: "1"}},
		},
		{
			name:         "different digest in compose file",
			config:       `{"services":{"database":{"image":"ghcr.io/acme/db:1"},"worker":{"image":"` + otherDigest + `"}}}`,
			pins:         startPins,
			wantOverride: map[string]string{"worker": workerPin},
			wantTags:     []imageTag{{source: dbPin, repo: "ghcr.io/acme/db", tag: "1"}},
		},
		{
			name:   "shared tag with conflicting pins",
			config: `{"services":{"database":{"image":"ghcr.io/acme/db:1"},"worker":{"image":"ghcr.io/acme/db:1"}}}`,
			pins: map[string]string{
				"database": dbPin,
				"worker":   "ghcr.io/acme/db@sha256:7777777777777777777777777777777777777777777777777777777777777777",
			},
			wantOverride: map[string]string{
				"database": dbPin,
				"worker":   "ghcr.io/acme/db@sha256:7777777777777777777777777777777777777777777777777777777777777777",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, false)
			f.runner.config = tc.config
			f.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
			for _, pin := range tc.pins {
				f.docker.local[pin] = true
			}
			if failed := f.start("start", tc.pins); failed != "" {
				t.Fatalf("handoff start: %s", failed)
			}
			ups := f.composeRuns("up")
			if len(ups) != 1 || len(ups[0].Files) != 1 || baseName(ups[0].Files[0]) != "pins.yaml" {
				t.Fatalf("up runs = %+v, want one with pins.yaml", ups)
			}
			if got, want := f.runner.pinsFile, pinsYAML(tc.wantOverride); got != want {
				t.Fatalf("pins.yaml:\n%s\nwant:\n%s", got, want)
			}
			if got := f.docker.recordedTags(); !slices.Equal(got, tc.wantTags) {
				t.Fatalf("tags = %+v, want %+v", got, tc.wantTags)
			}
		})
	}
}

// Retrying a handoff start after an earlier plain-hash start already created the container keeps its plain hash and does
// not recreate it (#587, plan-39 R5-1).
func TestHandoffRetryAfterPlainStartDoesNotRecreate(t *testing.T) {
	plainHashes := map[string]string{
		"database": "hash-0000000000000001",
		"worker":   "hash-0000000000000002",
		"migrate":  "hash-0000000000000003",
	}
	db := engine.ComposeContainer{ID: "database", Service: "database", State: "running", ConfigHash: plainHashes["database"], ImageLabel: "pinned"}
	f := newStartFixture(t, true, db)
	f.docker.images["database"] = "ghcr.io/acme/db:1"
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.docker.imageContent = func(ref string) (engine.ImageContent, error) {
		if strings.Contains(ref, "@sha256:") || f.docker.tagTarget(ref) != "" {
			return engine.ImageContent{ID: "pinned"}, nil
		}
		return engine.ImageContent{ID: "stale"}, nil
	}
	f.runner.hashesFor = func(files []string) string {
		pins := ""
		for _, file := range files {
			if baseName(file) == "pins.yaml" {
				pins = f.runner.pinsFile
			}
		}
		return hashLineFor(plainHashes, pins)
	}
	f.runner.onUpRun = func(_ context.Context, r engine.ComposeRun) error {
		f.docker.containers = append(f.docker.containers, engine.ComposeContainer{
			ID: workerID, Service: "worker", State: "running", ConfigHash: plainHashes["worker"], ImageLabel: "pinned", ImageID: "id-" + workerPin,
		})
		return nil
	}
	f.runner.ps = []string{psRunning + "\n" + psWorker}
	if failed := f.start("retry", startPins); failed != "" {
		t.Fatalf("retried handoff start: %s", failed)
	}
	if ups := f.composeRuns("up"); len(ups) != 1 || len(ups[0].Files) != 0 {
		t.Fatalf("retry up runs = %+v, want one with no override files", ups)
	}
	if len(f.docker.containers) != 2 || f.docker.containers[0].ID != "database" {
		t.Fatalf("containers after retry = %+v, want database kept and worker created", f.docker.containers)
	}
}

// A TagImage failure fails preflight before crossing the point of no return or running up (#587).
func TestHandoffTagFailureStopsBeforeUp(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.docker.tagErr = errors.New("docker tag failed")
	if failed := f.start("start", startPins); failed != "failed: "+errComposeFailed.Text() {
		t.Fatalf("handoff start = %q, want %q", failed, "failed: "+errComposeFailed.Text())
	}
	if ups := f.composeRuns("up"); len(ups) != 0 {
		t.Fatalf("up ran %d times after tag failure, want 0", len(ups))
	}
}

// A handoff start never moves a local tag that already exists with other content (F1):
//   - If another project on the same daemon already holds db:stable at another digest, moving this project leaves that
//     tag untouched and falls back to pins.yaml for that service.
//   - If the tag already resolves to the pin's image ID, no TagImage write is sent and no override is used.
//   - If the tag exists while the pin has not been pulled yet, it cannot match the pin, so it falls back to pins.yaml
//     without moving the tag.
func TestHandoffNeverMovesAnExistingTag(t *testing.T) {
	t.Run("another project holds tag at another digest", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.runner.config = `{"services":{"database":{"image":"ghcr.io/acme/db:stable"},"worker":{"image":"ghcr.io/acme/worker:1"}}}`
		f.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		// Project B on the same daemon already holds ghcr.io/acme/db:stable at a different digest.
		const projectBImageID = "id-ghcr.io/acme/db@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		f.docker.tagIDs["ghcr.io/acme/db:stable"] = projectBImageID

		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start: %s", failed)
		}
		img, err := f.docker.InspectImage(t.Context(), "ghcr.io/acme/db:stable")
		if err != nil || img.ID != projectBImageID {
			t.Fatalf("project B tag now resolves to %+v (%v), want %s untouched", img, err, projectBImageID)
		}
		wantTags := []imageTag{{source: workerPin, repo: "ghcr.io/acme/worker", tag: "1"}}
		if got := f.docker.recordedTags(); !slices.Equal(got, wantTags) {
			t.Fatalf("tags = %+v, want only absent worker tagged %+v", got, wantTags)
		}
		ups := f.composeRuns("up")
		if len(ups) != 1 || len(ups[0].Files) != 1 || baseName(ups[0].Files[0]) != "pins.yaml" {
			t.Fatalf("up runs = %+v, want pins.yaml fallback for database", ups)
		}
		if got, want := f.runner.pinsFile, pinsYAML(map[string]string{"database": dbPin}); got != want {
			t.Fatalf("pins.yaml:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("tag already resolves to pin image ID skips write", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		f.docker.tagIDs["ghcr.io/acme/db:1"] = "id-" + dbPin

		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start: %s", failed)
		}
		wantTags := []imageTag{{source: workerPin, repo: "ghcr.io/acme/worker", tag: "1"}}
		if got := f.docker.recordedTags(); !slices.Equal(got, wantTags) {
			t.Fatalf("tags = %+v, want no write for database and only %+v", got, wantTags)
		}
		if ups := f.composeRuns("up"); len(ups) != 1 || len(ups[0].Files) != 0 {
			t.Fatalf("up runs = %+v, want one with no override files", ups)
		}
	})

	t.Run("existing tag with pin not yet pulled falls back without moving tag", func(t *testing.T) {
		f := newStartFixture(t, false)
		// dbPin is absent until ensureHandoffImages pulls it, while ghcr.io/acme/db:1 already holds another image.
		f.docker.local = map[string]bool{workerPin: true}
		const otherID = "id-other"
		f.docker.tagIDs["ghcr.io/acme/db:1"] = otherID

		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start: %s", failed)
		}
		img, err := f.docker.InspectImage(t.Context(), "ghcr.io/acme/db:1")
		if err != nil || img.ID != otherID {
			t.Fatalf("existing tag now resolves to %+v (%v), want %s untouched", img, err, otherID)
		}
		if got, want := f.runner.pinsFile, pinsYAML(map[string]string{"database": dbPin}); got != want {
			t.Fatalf("pins.yaml:\n%s\nwant:\n%s", got, want)
		}
	})
}

// Retrying a stateful handoff start keeps an earlier pins override's hash even when the Compose file itself names the
// same digest under another spelling (e.g. postgres:16@sha256:D vs docker.io/library/postgres@sha256:D), while a fresh
// start on that file still uses the plain file with no override (F3).
func TestHandoffRetryOfDigestFileAfterEarlierOverride(t *testing.T) {
	const (
		pgDigest  = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
		pgFileRef = "postgres:16@" + pgDigest
		pgPin     = "docker.io/library/postgres@" + pgDigest
	)
	plainHashes := map[string]string{"database": "hash-0000000000000001"}
	pgConfig := `{"services":{"database":{"image":"` + pgFileRef + `"}}}`

	t.Run("retry after earlier override keeps container without recreate", func(t *testing.T) {
		earlier := engine.ComposeContainer{
			ID: "database", Service: "database", State: "running",
			ConfigHash: "pinned-hash-0000000000000001", ImageLabel: "pinned", ImageID: "id-" + pgPin,
		}
		f := newStartFixture(t, true, earlier)
		f.runner.config = pgConfig
		f.runner.hashesFor = func(files []string) string {
			pins := ""
			for _, file := range files {
				if baseName(file) == "pins.yaml" {
					pins = f.runner.pinsFile
				}
			}
			return hashLineFor(plainHashes, pins)
		}
		f.docker.local = map[string]bool{pgPin: true}
		f.docker.images["database"] = pgPin
		f.docker.imageContent = func(ref string) (engine.ImageContent, error) {
			return engine.ImageContent{ID: "pinned"}, nil
		}

		if failed := f.start("retry", map[string]string{"database": pgPin}); failed != "" {
			t.Fatalf("retried handoff start: %s", failed)
		}
		ups := f.composeRuns("up")
		if len(ups) != 1 || len(ups[0].Files) != 1 || baseName(ups[0].Files[0]) != "pins.yaml" {
			t.Fatalf("up runs = %+v, want pins.yaml kept for earlier override container", ups)
		}
		if got, want := f.runner.pinsFile, pinsYAML(map[string]string{"database": pgPin}); got != want {
			t.Fatalf("pins.yaml:\n%s\nwant:\n%s", got, want)
		}
		if got := f.docker.recordedTags(); len(got) != 0 {
			t.Fatalf("tags = %+v, want none", got)
		}
	})

	t.Run("fresh start on matching digest uses plain file", func(t *testing.T) {
		f := newStartFixture(t, true)
		f.runner.config = pgConfig
		f.runner.hashes = "database hash-0000000000000001\n"
		f.docker.local = map[string]bool{pgPin: true}

		if failed := f.start("fresh", map[string]string{"database": pgPin}); failed != "" {
			t.Fatalf("fresh handoff start: %s", failed)
		}
		if ups := f.composeRuns("up"); len(ups) != 1 || len(ups[0].Files) != 0 {
			t.Fatalf("up runs = %+v, want one with no override files", ups)
		}
		if got := f.docker.recordedTags(); len(got) != 0 {
			t.Fatalf("tags = %+v, want none", got)
		}
	})
}

// otherDB is the image ID another project's tag holds.
const otherDB = "id-other"

// twoDatabases sets the fixture's database service to image with two replicas, and worker to its tag.
func (f *startFixture) twoDatabases(image string) {
	f.runner.config = `{"services":{"database":{"image":"` + image + `","deploy":{"replicas":2}},"worker":{"image":"ghcr.io/acme/worker:1"}}}`
	f.runner.hashes = "database hash-0000000000000001\nworker hash-0000000000000002\n"
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.docker.tagIDs["ghcr.io/acme/db:1"] = otherDB
}

// database is replica n of the database service, created from the reference image with the image ID imageID.
func (f *startFixture) database(n int, containerState, image, imageID string) engine.ComposeContainer {
	id := fmt.Sprintf("database-%d", n)
	f.docker.images[id] = image
	return engine.ComposeContainer{ID: id, Number: n, Service: "database", State: containerState, ConfigHash: "hash-0000000000000001", ImageLabel: "image", ImageID: imageID}
}

// onPins fails the test unless Docker holds want containers of database, every one on its pin.
func (f *startFixture) onPins(want int) {
	f.t.Helper()
	have := 0
	for _, ct := range f.docker.containers {
		if ct.Service == "database" && !ct.OneOff {
			have++
			if ct.ImageID != "id-"+dbPin {
				f.t.Fatalf("container %+v is off its pin", ct)
			}
		}
	}
	if have != want {
		f.t.Fatalf("%d database containers, want %d", have, want)
	}
}

// A container that survived with the Compose file's own reference keeps its service out of the override, so up would
// create a missing replica from whatever that reference names. When it does not name the pin the start is refused before
// it tags or runs anything, and once the service's containers are removed a retry starts them all from the pin, though
// the tag still names the other image (#589).
func TestHandoffRefusesAReplicaOffItsPin(t *testing.T) {
	const otherDigest = "ghcr.io/acme/db@sha256:9999999999999999999999999999999999999999999999999999999999999999"
	for _, tc := range []struct {
		name, image string
		stateful    bool
		oneOff      bool
	}{
		{name: "the tag holds another image", image: "ghcr.io/acme/db:1"},
		{name: "a stateful app", image: "ghcr.io/acme/db:1", stateful: true},
		{name: "the file names another digest", image: otherDigest},
		{name: "a one-off is no replica", image: "ghcr.io/acme/db:1", oneOff: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, tc.stateful)
			f.twoDatabases(tc.image)
			f.docker.local[otherDigest] = true
			f.docker.containers = []engine.ComposeContainer{f.database(1, "running", tc.image, "id-"+dbPin)}
			if tc.oneOff {
				job := f.database(2, "exited", tc.image, "id-"+dbPin)
				job.OneOff = true
				f.docker.containers = append(f.docker.containers, job)
			}
			before := slices.Clone(f.docker.containers)
			if failed := f.start("refused", startPins); failed != "failed: "+errStartReplica.Text() {
				t.Fatalf("handoff start %q, want it refused for the missing replica", failed)
			}
			if ups := f.composeRuns("up"); len(ups) != 0 {
				t.Fatalf("up runs %+v, want none", ups)
			}
			if tags := f.docker.recordedTags(); len(tags) != 0 {
				t.Fatalf("tags %+v, want none", tags)
			}
			if !slices.EqualFunc(f.docker.containers, before, func(a, b engine.ComposeContainer) bool { return a.ID == b.ID && a.State == b.State }) {
				t.Fatalf("containers %+v, want %+v", f.docker.containers, before)
			}

			f.docker.containers = nil
			if failed := f.start("retry", startPins); failed != "" {
				t.Fatalf("retry once the containers are removed: %s", failed)
			}
			f.onPins(2)
			if img, err := f.docker.InspectImage(t.Context(), "ghcr.io/acme/db:1"); err != nil || img.ID != otherDB {
				t.Fatalf("the tag names %+v %v, want it left on %s", img, err, otherDB)
			}
		})
	}
}

// With no replica missing, or with a survivor an earlier override made, nothing runs off the pin: Compose starts a
// stopped container again, and the override gives the missing replica the pin.
func TestHandoffStartsReplicasOnTheirPin(t *testing.T) {
	const tag = "ghcr.io/acme/db:1"
	for _, tc := range []struct {
		name      string
		survivors func(*startFixture) []engine.ComposeContainer
		pins      map[string]string
	}{
		{"both there, one stopped", func(f *startFixture) []engine.ComposeContainer {
			return []engine.ComposeContainer{f.database(1, "running", tag, "id-"+dbPin), f.database(2, "exited", tag, "id-"+dbPin)}
		}, nil},
		{"the survivor is the override's", func(f *startFixture) []engine.ComposeContainer {
			return []engine.ComposeContainer{f.database(1, "running", dbPin, "id-"+dbPin)}
		}, map[string]string{"database": dbPin}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, false)
			f.twoDatabases(tag)
			f.docker.containers = tc.survivors(f)
			if failed := f.start("start", startPins); failed != "" {
				t.Fatalf("handoff start %s", failed)
			}
			f.onPins(2)
			for _, ct := range f.docker.containers {
				if ct.State != "running" {
					t.Fatalf("container %+v, want it started", ct)
				}
			}
			var want string
			if tc.pins != nil {
				want = pinsYAML(tc.pins)
			}
			if f.runner.pinsFile != want {
				t.Fatalf("pins file %q, want %q", f.runner.pinsFile, want)
			}
		})
	}
}

// A tag that another operation moves between Kedgr's tagging and up gives the new container another image. The start then
// fails and leaves the containers, on an arrived target and a restoring source, and the app cannot be marked done with it.
// Once the containers are removed a retry starts the app from its pins, though the tag stays moved (#588).
func TestHandoffStartFailsWhenItsTagMoved(t *testing.T) {
	for _, tc := range []struct {
		name     string
		phase    state.HandoffPhase
		side     state.HandoffSide
		stateful bool
	}{
		{"arrived target", state.HandoffArrived, state.HandoffTarget, false},
		{"restoring source", state.HandoffRestoring, state.HandoffSource, false},
		{"a stateful app", state.HandoffArrived, state.HandoffTarget, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, tc.stateful)
			f.docker.local = map[string]bool{dbPin: true, workerPin: true}
			a := f.recordMove(tc.phase, tc.side)
			f.runner.onUp = func(context.Context) {
				f.docker.mu.Lock()
				defer f.docker.mu.Unlock()
				delete(f.docker.tagged, "ghcr.io/acme/db:1")
				f.docker.tagIDs["ghcr.io/acme/db:1"] = otherDB
			}
			op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
			if err != nil || op.State != "failed" || op.Err != errStartImages.Text() {
				t.Fatalf("start %s %q %v, want it failed for its images", op.State, op.Err, err)
			}
			if len(f.docker.containers) != 2 || f.docker.containers[0].ImageID != otherDB {
				t.Fatalf("containers %+v, want both left as up made them", f.docker.containers)
			}
			wantConflict(t, "done with the failed start", f.done(op.ID), errDoneOperation.Text())

			f.docker.containers = nil
			if op, err = f.handoffStart(moveAttempt, a.Release, "start-2"); err != nil || op.State != "succeeded" {
				t.Fatalf("retry once the containers are removed: %s %q %v", op.State, op.Err, err)
			}
			f.onPins(1)
			if err := f.done(op.ID); err != nil {
				t.Fatalf("done: %v", err)
			}
		})
	}
}

// A handoff start whose containers or pinned images cannot be read after up has not shown what it runs, so it fails.
func TestHandoffStartFailsWhenItsImagesAreUnread(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(*startDocker)
	}{
		{"containers", func(d *startDocker) { d.listErr = errors.New("docker did not answer") }},
		{"a pinned image", func(d *startDocker) {
			d.mu.Lock()
			defer d.mu.Unlock()
			delete(d.local, dbPin)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, false)
			f.docker.local = map[string]bool{dbPin: true, workerPin: true}
			f.runner.onUp = func(context.Context) { tc.fault(f.docker) }
			if failed := f.start("start", startPins); failed != "failed: "+errStartImages.Text() {
				t.Fatalf("handoff start %q, want it failed for its images", failed)
			}
		})
	}
}
