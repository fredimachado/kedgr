package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// composeCalls records the Compose commands each server ran, as "SERVER COMMAND".
type composeCalls struct {
	mu   sync.Mutex
	runs []string
	// reads are the Docker reads of readsHost, and failing the reads and Compose commands it answers with no answer.
	// faults counts down the calls of the same kind that get no answer before the server answers again.
	reads   []string
	failing map[string]bool
	faults  map[string]int
	// after arms faults once the command it names, "SERVER COMMAND", runs and succeeds: a fault on a later call alone.
	after map[string]map[string]int
	dirs  map[string][]string // the run's Dir by command, for each server
	// deployed holds each server that keeps the project's directory, as a kedgr node does: from an up until a down
	// --volumes or a forget down that succeeds.
	deployed map[string]bool
}

// fail reports whether call, "SERVER METHOD" or "SERVER COMMAND", gets no answer, and counts it. c.mu is held.
func (c *composeCalls) fail(call string) bool {
	if c.failing[call] {
		return true
	}
	if c.faults[call] > 0 {
		c.faults[call]--
		return true
	}
	return false
}

func (c *composeCalls) taken() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.runs)
}

// on is a runner that records each command as server's, then runs it with inner.
func (c *composeCalls) on(server string, inner ComposeRunner) ComposeRunner {
	return recordingRunner{calls: c, server: server, inner: inner}
}

type recordingRunner struct {
	calls  *composeCalls
	server string
	inner  ComposeRunner
}

func (r recordingRunner) Run(ctx context.Context, run engine.ComposeRun) ([]byte, []byte, error) {
	if _, ok := run.Command.(engine.ComposeInstall); ok {
		// The node makes the files the project's directory and runs nothing.
		r.calls.mu.Lock()
		defer r.calls.mu.Unlock()
		r.calls.runs = append(r.calls.runs, r.server+" install")
		if r.calls.deployed == nil {
			r.calls.deployed = map[string]bool{}
		}
		r.calls.deployed[r.server] = true
		return nil, nil, nil
	}
	switch run.Command.(type) {
	case engine.ComposeRestart, engine.ComposePS:
		// As a node answers a project it holds no directory for.
		r.calls.mu.Lock()
		deployed := r.calls.deployed[r.server]
		r.calls.mu.Unlock()
		if !deployed {
			return nil, []byte(nodeproto.ComposeNotDeployed), &engine.ComposeExitError{Code: 1}
		}
	}
	command := run.Args()[0]
	if command == "config" && slices.Contains(run.Args(), "--hash") {
		command = "hash"
	}
	if up, ok := run.Command.(engine.ComposeUp); ok && up.Mode == engine.UpReplace {
		command = "up replace"
	}
	r.calls.mu.Lock()
	r.calls.runs = append(r.calls.runs, r.server+" "+command)
	if r.calls.dirs == nil {
		r.calls.dirs = map[string][]string{}
	}
	r.calls.dirs[r.server+" "+command] = append(r.calls.dirs[r.server+" "+command], run.Dir)
	r.calls.mu.Unlock()
	stdout, stderr, err := r.inner.Run(ctx, run)
	if err == nil {
		r.calls.mu.Lock()
		defer r.calls.mu.Unlock()
		if r.calls.deployed == nil {
			r.calls.deployed = map[string]bool{}
		}
		for call, n := range r.calls.after[r.server+" "+command] {
			if r.calls.faults == nil {
				r.calls.faults = map[string]int{}
			}
			r.calls.faults[call] += n
		}
		switch c := run.Command.(type) {
		case engine.ComposeUp:
			r.calls.deployed[r.server] = true
		case engine.ComposeDown:
			if c.Volumes || c.Forget {
				delete(r.calls.deployed, r.server)
			}
		}
	}
	return stdout, stderr, err
}

// failingRunner fails every command: the agent's own Compose, which an app placed on b must never reach.
type failingRunner struct{}

func (failingRunner) Run(context.Context, engine.ComposeRun) ([]byte, []byte, error) {
	return nil, nil, errors.New("the agent's Compose ran")
}

// remoteComposeController is servers a, the agent's, and b, where app db is placed; runner answers b's Compose
// commands, and the agent's own Compose fails. Every command each server runs is recorded.
func remoteComposeController(t *testing.T, runner *fakeCompose) (*Controller, *composeCalls, manifest.Manifest) {
	t.Helper()
	c, reads, hs := networkController(t, runner.config, runner.hashes)
	calls := &composeCalls{}
	c.Compose = calls.on("a", failingRunner{})
	docker := hs.by["b"].(networkHost).composeDocker
	hs.by["b"] = networkHost{docker, "b", reads, calls.on("b", runner)}
	m := composeApp(false)
	app := m.Apps["db"]
	app.Placement = onServer("b")
	m.Apps["db"] = app
	m.Servers = map[string]manifest.Server{"a": {SSH: "ops@a", Address: "10.0.0.5", Agent: true}, "b": {SSH: "ops@b", Address: "10.0.0.6"}}
	return c, calls, m
}

// A Compose app placed on b plans and deploys on b: config, hash, up and the ps of the wait all run through b's Host,
// and the agent's own Compose runs nothing (4d).
func TestComposeUpRunsOnTheAppsServer(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	got := admitAndDrain(t, c, composeReq("up-on-b", composeFileOne, m))
	if got.State != "succeeded" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	runs := calls.taken()
	for _, want := range []string{"b config", "b hash", "b up replace", "b ps"} {
		if !slices.Contains(runs, want) {
			t.Errorf("Compose runs %q, want %q among them", runs, want)
		}
	}
	for _, r := range runs {
		if !strings.HasPrefix(r, "b ") {
			t.Errorf("Compose ran %q, not on b", r)
		}
	}
	// up runs from the project's directory on the agent, whose files the remote Host ships to b's node.
	if dirs := calls.dirs["b up replace"]; len(dirs) != 1 || dirs[0] != c.composeDir(m.ComposeProject(c.Environment, "db")) {
		t.Errorf("up ran from %q, want the project's directory", dirs)
	}
}

// The plan of a Compose app placed on b runs config and hash on b, where an absolute env_file only b holds resolves; the
// agent's own Compose, which cannot read it, runs nothing (4d, S35-10).
func TestComposeConfigRunsOnTheAppsServer(t *testing.T) {
	config := `{"services":{"database":{"image":"alpine:3.20","env_file":[{"path":"/etc/app/runtime.env","required":true}]}}}`
	runner := &fakeCompose{config: config, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("plan-on-b", composeFileOne, m)); err != nil {
		t.Fatalf("plan: %v", err)
	}
	if runs := calls.taken(); !slices.Equal(runs, []string{"b config", "b hash"}) {
		t.Errorf("Compose runs %q, want config and hash on b", runs)
	}
}

// On b, config runs in the node's stage directory and up in the project's directory there, so a relative bind device
// (device: ./x) that Compose printed inside the stage directory is compared as the same place in ComposeDir, where the
// existing volume's device points (so only deviceBlocker fires, not composeVolumeBlocker); a relative file secret
// resolves on b too, in the directory up runs in (4d, S35-9).
func TestRemoteComposeRelativeDeviceAndFileSecret(t *testing.T) {
	project := "shop-test-db"
	device := "x"
	bindVolume := true
	runner := &fakeCompose{hashes: hashOne}
	runner.configIn = func(string) string {
		// b's node resolves ./x and ./s.txt against its own stage directory, whatever directory the agent staged in.
		secret, _ := json.Marshal(nodeproto.ComposeStageDir(project) + "/s.txt") //nolint:errcheck // A string always marshals.
		if !bindVolume {
			return `{"services":{"database":{"image":"alpine:3.20","secrets":[{"source":"s"}]}},` +
				`"secrets":{"s":{"name":"s","file":` + string(secret) + `}}}`
		}
		dev, _ := json.Marshal(nodeproto.ComposeStageDir(project) + "/" + device) //nolint:errcheck // A string always marshals.
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}],"secrets":[{"source":"s"}]}},` +
			`"secrets":{"s":{"name":"s","file":` + string(secret) + `}},` +
			`"volumes":{"data":{"name":"shop-test-db_data","driver":"local","driver_opts":{"type":"none","o":"bind","device":` + string(dev) + `}}}}`
	}
	c, calls, m := remoteComposeController(t, runner)
	if m.ComposeProject(c.Environment, "db") != project {
		t.Fatalf("project %s", m.ComposeProject(c.Environment, "db"))
	}
	docker := c.Hosts.(networkHosts).by["b"].(networkHost).composeDocker
	docker.volumeInfo = map[string]engine.VolumeInfo{"shop-test-db_data": {Driver: "local",
		Options: map[string]string{"type": "none", "o": "bind", "device": nodeproto.ComposeDir(project) + "/x"}, Labels: composeOwned(nil)}}
	admin := Actor{ID: "admin", Admin: true}
	plan, err := c.Plan(context.Background(), admin, composeReq("same", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Compose.Blockers, []string{deviceBlocker("data").Text()}) {
		t.Fatalf("unchanged relative device on b: blockers %q, want [%q]", plan.Compose.Blockers, deviceBlocker("data").Text())
	}
	runner.mu.Lock()
	device = "y"
	runner.mu.Unlock()
	if plan, err = c.Plan(context.Background(), admin, composeReq("moved", composeFileOne, m)); err != nil {
		t.Fatal(err)
	}
	wantChanged := []string{deviceBlocker("data").Text(), composeVolumeBlocker("data").Text()}
	if !slices.Equal(plan.Compose.Blockers, wantChanged) {
		t.Fatalf("changed relative device on b: blockers %q, want %q", plan.Compose.Blockers, wantChanged)
	}
	runner.mu.Lock()
	bindVolume = false
	runner.mu.Unlock()
	op, _, err := admit(t, c, context.Background(), admin, composeReq("deploy", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	if !slices.Contains(calls.taken(), "b up replace") {
		t.Errorf("Compose runs %q, want up on b", calls.taken())
	}
}

// A failed Compose up on b reports fixed text: the operation's error and events, and the diagnostic, never hold the .env
// values or the registry auth that crossed to b's node (R-S2), even when the server's answer echoes them.
func TestRemoteComposeFailureHoldsNoSecret(t *testing.T) {
	const envSecret, password = "env-secret-0123456789", "registry-password-0123456789"
	auth := base64.StdEncoding.EncodeToString([]byte("robot:" + password))
	runner := &fakeCompose{config: configOne, hashes: hashOne, upErr: fmt.Errorf("node said DB_PASSWORD=%s auth %s", envSecret, auth),
		upStderr: "DB_PASSWORD=" + envSecret + "\n" + `{"auths":{"registry.example":{"auth":"` + auth + `"}}}` + "\npassword " + password + "\n"}
	c, _, m := remoteComposeController(t, runner)
	c.Store = openDurableStore(t)
	ctx := context.Background()
	for name, value := range map[string]string{"DB_PASSWORD": envSecret, "REGISTRY_TOKEN": password} {
		info := state.SecretInfo{Name: name}
		if name == "REGISTRY_TOKEN" {
			info.Registry = "registry.example"
		}
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, info, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	app := m.Apps["db"]
	app.Env = manifest.Env{Secret: []manifest.SecretVar{{Var: "DB_PASSWORD", Secret: "DB_PASSWORD"}}}
	m.Apps["db"] = app
	m.Registries = map[string]manifest.Registry{"registry.example": {Username: "robot", PasswordSecret: "REGISTRY_TOKEN"}}
	got := admitAndDrain(t, c, composeReq("up-fails-on-b", composeFileOne, m))
	if got.State != "failed" || got.Err != "compose up failed" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	if !runner.upAuthSeen {
		t.Fatal("up on b had no registry auth, so the test checks nothing")
	}
	events, err := c.Store.EventsAfter(ctx, got.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	public := []string{got.Err, got.Reason}
	for _, e := range events {
		public = append(public, string(e.Data))
	}
	public = append(public, readComposeDiagnostic(t, c.Store, got.ID).Logs)
	for _, text := range public {
		for _, secret := range []string{envSecret, password, auth} {
			if strings.Contains(text, secret) {
				t.Errorf("public text %q holds a secret", text)
			}
		}
	}
}

// An app placed anywhere, or on the agent's own server by name, runs its Compose commands through composeOn's
// RunCompose with the controller's Compose, the configured one, in the agent's directories (4d).
func TestComposeOnTheAgentsServerRunsTheControllersCompose(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	calls := &composeCalls{}
	c.Compose = calls.on("agent", runner)
	anywhere := composeApp(false)
	named := composeApp(false)
	app := named.Apps["db"]
	app.Placement = onServer("test")
	named.Apps["db"] = app
	named.Servers = map[string]manifest.Server{"test": {SSH: "ops@test"}}
	for _, m := range []manifest.Manifest{anywhere, named} {
		site, err := c.composeOn(context.Background(), m, "db")
		if err != nil {
			t.Fatal(err)
		}
		if site.dir != c.composeDir(m.ComposeProject(c.Environment, "db")) || site.stage != "" {
			t.Errorf("site %+v, want the agent's directories", site)
		}
		if _, _, err := site.RunCompose(context.Background(), engine.ComposeRun{Project: "shop-test-db", Dir: t.TempDir(), Command: engine.ComposeConfig{}}); err != nil {
			t.Fatal(err)
		}
	}
	if runs := calls.taken(); !slices.Equal(runs, []string{"agent config", "agent config"}) {
		t.Errorf("Compose runs %q, want both through the controller's Compose", runs)
	}
}

// readsHost is a server's Host that records each Docker read of a Compose project as "SERVER METHOD", and answers a read
// or a ps that failing names with an error that got no answer from the server.
type readsHost struct {
	networkHost
	calls *composeCalls
}

func (h readsHost) read(method string) error {
	h.calls.mu.Lock()
	defer h.calls.mu.Unlock()
	h.calls.reads = append(h.calls.reads, h.server+" "+method)
	if h.calls.fail(h.server + " " + method) {
		return fmt.Errorf("no answer: %w", engine.ErrTransport)
	}
	return nil
}

func (h readsHost) ComposeContainers(ctx context.Context, project string) ([]engine.ComposeContainer, error) {
	if err := h.read("ComposeContainers"); err != nil {
		return nil, err
	}
	return h.composeDocker.ComposeContainers(ctx, project)
}

func (h readsHost) InspectVolume(ctx context.Context, name string) (engine.VolumeInfo, error) {
	if err := h.read("InspectVolume"); err != nil {
		return engine.VolumeInfo{}, err
	}
	return h.composeDocker.InspectVolume(ctx, name)
}

func (h readsHost) InspectImageContent(ctx context.Context, ref string) (engine.ImageContent, error) {
	if err := h.read("InspectImageContent"); err != nil {
		return engine.ImageContent{}, err
	}
	return h.composeDocker.InspectImageContent(ctx, ref)
}

func (h readsHost) InspectContainer(ctx context.Context, id string) (engine.ContainerSnapshot, error) {
	if err := h.read("InspectContainer"); err != nil {
		return engine.ContainerSnapshot{}, err
	}
	return h.composeDocker.InspectContainer(ctx, id)
}

// RunCompose runs r on the server, unless the command gets no answer: a ps counts as a read, and any other command that
// fails is still recorded as run, for the server may have run it.
func (h readsHost) RunCompose(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	if _, ok := r.Command.(engine.ComposePS); ok {
		if err := h.read("ps"); err != nil {
			return nil, nil, err
		}
		return h.networkHost.RunCompose(ctx, r)
	}
	command := "install"
	if args := r.Args(); len(args) > 0 {
		command = args[0]
	}
	if command == "config" && slices.Contains(r.Args(), "--hash") {
		command = "hash"
	}
	h.calls.mu.Lock()
	lost := h.calls.fail(h.server + " " + command)
	if lost {
		h.calls.runs = append(h.calls.runs, h.server+" "+command)
	}
	h.calls.mu.Unlock()
	if lost {
		return nil, nil, fmt.Errorf("no answer: %w", engine.ErrTransport)
	}
	return h.networkHost.RunCompose(ctx, r)
}

// A stateful Compose app placed on b reads its Docker state on b: the plan's containers, volumes and images, and the
// wait's container inspects, so it compares and waits on what b runs. The agent's Host gets none of these reads. A fault
// on b, at the lookup, in a plan read, or in the wait's ps, refuses or fails the deploy with b's text and reads nothing
// on the agent's Host in its place (4d).
func TestComposeReadsDockerStateOnTheAppsServer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lookup  error  // b's Host lookup fails with it
		failing string // the read on b that gets no answer
		want    string // the deploy's error, or "" for success
		reads   []string
	}{
		// With no applied release yet, placement preflight checks other servers (a ProjectVolumes) to confirm the
		// project has no retained volumes there (L3); every Compose state read stays on b.
		{name: "b answers", reads: []string{"a ProjectVolumes", "b ComposeContainers", "b InspectImageContent", "b InspectVolume", "b ProjectVolumes", "b ps", "b InspectContainer"}},
		{name: "b cannot be reached", lookup: &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}, want: "server b is unreachable"},
		{name: "a plan read gets no answer", failing: "b ComposeContainers", want: "server b is unreachable", reads: []string{"a ProjectVolumes", "b ComposeContainers"}},
		{name: "an image read gets no answer", failing: "b InspectImageContent", want: "server b is unreachable", reads: []string{"a ProjectVolumes", "b ComposeContainers", "b InspectImageContent"}},
		{name: "project volume inventory gets no answer", failing: "b ProjectVolumes", want: "server b is unreachable", reads: []string{"a ProjectVolumes", "b ComposeContainers", "b InspectImageContent", "b InspectVolume", "b ProjectVolumes"}},
		{name: "the wait's ps gets no answer", failing: "b ps", want: "server b is unreachable", reads: []string{"a ProjectVolumes", "b ComposeContainers", "b InspectImageContent", "b InspectVolume", "b ProjectVolumes", "b ps"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, calls, m := remoteComposeController(t, runner)
			app := m.Apps["db"]
			app.Stateful = true
			m.Apps["db"] = app
			hs := c.Hosts.(networkHosts)
			calls.failing = map[string]bool{tc.failing: true}
			for _, server := range []string{"a", "b"} {
				h := hs.by[server].(networkHost)
				h.composeDocker = newComposeDocker()
				hs.by[server] = readsHost{h, calls}
			}
			if tc.lookup != nil {
				hs.fault["b"] = tc.lookup
			}
			op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, composeReq("reads", composeFileOne, m))
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if tc.want == "" && got.State != "succeeded" || tc.want != "" && (got.State != "failed" || got.Err != tc.want) {
				t.Fatalf("deploy: %s %q, want %q", got.State, got.Err, tc.want)
			}
			calls.mu.Lock()
			// The plan runs at admission and again before up, so each read is a set member, not a count.
			reads := slices.Compact(slices.Sorted(slices.Values(calls.reads)))
			calls.mu.Unlock()
			if want := slices.Sorted(slices.Values(tc.reads)); !slices.Equal(reads, want) {
				t.Errorf("Docker reads %q, want %q", reads, want)
			}
		})
	}
}

func (h readsHost) ProjectVolumes(ctx context.Context, project string) ([]string, error) {
	if err := h.read("ProjectVolumes"); err != nil {
		return nil, err
	}
	return h.composeDocker.ProjectVolumes(ctx, project)
}

func (h readsHost) ProjectNetworks(context.Context, string) ([]string, error) {
	if err := h.read("ProjectNetworks"); err != nil {
		return nil, err
	}
	return nil, nil
}

// A Compose app placed on b is removed on b: down runs through b's Host, and the project's containers, volumes and
// networks are read on b, never on the agent's Host. When b cannot be reached, at the lookup or when down gets no answer,
// the removal fails with b's text and reports no success: no Compose command runs elsewhere, and the app stays applied
// with its project files, so the removal can be repeated. A removal that succeeds deletes b's copy of the project's
// files, .env included, though it keeps the volumes; a failed one keeps it (4d).
func TestComposeRemoveRunsOnTheAppsServer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lookup  error  // b's Host lookup fails with it during the removal
		failing string // the call on b that gets no answer
		want    string // the removal's error, or "" for success
		runs    []string
	}{
		{name: "b answers", runs: []string{"b config", "b down"}},
		{name: "b cannot be reached", lookup: &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}, want: "server b is unreachable"},
		{name: "down gets no answer", failing: "b down", want: "server b is unreachable", runs: []string{"b config", "b down"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, calls, m := remoteComposeController(t, runner)
			hs := c.Hosts.(networkHosts)
			for _, server := range []string{"a", "b"} {
				h := hs.by[server].(networkHost)
				h.composeDocker = newComposeDocker()
				hs.by[server] = readsHost{h, calls}
			}
			if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
				t.Fatalf("deploy: %s %q", got.State, got.Err)
			}
			calls.mu.Lock()
			calls.runs, calls.reads = nil, nil
			calls.failing = map[string]bool{tc.failing: true}
			calls.mu.Unlock()
			if tc.lookup != nil {
				hs.fault["b"] = tc.lookup
			}
			op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "remove", Kind: "remove", App: "db"}})
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if tc.want == "" && got.State != "succeeded" || tc.want != "" && (got.State != "failed" || got.Err != tc.want) {
				t.Fatalf("remove: %s %q, want %q", got.State, got.Err, tc.want)
			}
			if runs := calls.taken(); !slices.Equal(runs, tc.runs) {
				t.Errorf("Compose runs %q, want %q", runs, tc.runs)
			}
			calls.mu.Lock()
			reads := slices.Clone(calls.reads)
			calls.mu.Unlock()
			for _, read := range reads {
				if !strings.HasPrefix(read, "b ") {
					t.Errorf("the removal read %q, not on b", read)
				}
			}
			calls.mu.Lock()
			kept := calls.deployed["b"]
			calls.mu.Unlock()
			if kept != (tc.want != "") {
				t.Errorf("b keeps the project's directory: %t, want %t", kept, tc.want != "")
			}
			if tc.want == "" {
				for _, read := range []string{"b ComposeContainers", "b ProjectVolumes", "b ProjectNetworks"} {
					if !slices.Contains(reads, read) {
						t.Errorf("Docker reads %q, want %q among them", reads, read)
					}
				}
				return
			}
			if _, err := c.Store.Applied(context.Background(), "db"); err != nil {
				t.Errorf("db must stay applied: %v", err)
			}
			if _, err := os.Stat(c.composeDir(m.ComposeProject(c.Environment, "db"))); err != nil {
				t.Errorf("the project's files must stay: %v", err)
			}
		})
	}
}

// A Compose app placed on a server whose node speaks an unsupported protocol (such as protocol 1 once the agent speaks
// protocol 3) is refused with that server's fixed text before anything changes: the deploy, its dry run, a restart, its
// dry run and the app's removal run no Compose command and read nothing on either server. The historical ServerBehind
// message remains public for error-classification compatibility.
func TestComposeOnAnUnsupportedNodeRefusesBeforeAnyChange(t *testing.T) {
	const legacyBehind = "server b runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup"
	if !PublicMessage(legacyBehind) {
		t.Fatalf("PublicMessage(%q) = false", legacyBehind)
	}
	const text = "server b runs a node this agent does not support"
	if !PublicMessage(text) {
		t.Fatalf("PublicMessage(%q) = false", text)
	}
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	for _, server := range []string{"a", "b"} {
		h := hs.by[server].(networkHost)
		h.composeDocker = newComposeDocker()
		hs.by[server] = readsHost{h, calls}
	}
	if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy while b is current: %s %q", got.State, got.Err)
	}
	hs.fault["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnsupported}
	calls.mu.Lock()
	calls.runs, calls.reads = nil, nil
	calls.mu.Unlock()
	nothingRan := func(what string) {
		t.Helper()
		calls.mu.Lock()
		defer calls.mu.Unlock()
		if len(calls.runs) != 0 || len(calls.reads) != 0 {
			t.Errorf("%s ran %q and read %q, want nothing", what, calls.runs, calls.reads)
		}
	}
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("plan", composeFileOne, m)); err == nil || err.Error() != text {
		t.Errorf("dry run: %v, want %q", err, text)
	}
	nothingRan("the dry run")
	if got := admitAndDrain(t, c, composeReq("redeploy", composeFileOne, m)); got.State != "failed" || got.Err != text {
		t.Errorf("deploy: %s %q, want %q", got.State, got.Err, text)
	}
	nothingRan("the deploy")
	// A restart's dry run and the restart itself give the same text (4d review F9).
	restart := Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "db"}}
	dry := restart
	dry.DryRun = true
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, dry); err == nil || err.Error() != text {
		t.Errorf("restart dry run: %v, want %q", err, text)
	}
	nothingRan("the restart's dry run")
	if op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, restart); err != nil {
		if err.Error() != text {
			t.Errorf("restart refused with %v, want %q", err, text)
		}
	} else if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != text {
		t.Errorf("restart: %s %q, want %q", got.State, got.Err, text)
	}
	nothingRan("the restart")
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "remove", Kind: "remove", App: "db"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != text {
		t.Errorf("remove: %s %q, want %q", got.State, got.Err, text)
	}
	nothingRan("the removal")
	if _, err := c.Store.Applied(context.Background(), "db"); err != nil {
		t.Errorf("db must stay applied: %v", err)
	}
}

// A relative service bind on b resolves inside the node's Compose root, which the next deploy replaces: an admin's plan
// blocks it as it would on the agent's own server, and the deploy runs no up on b (4d review F5). The bind is judged
// against b's root, not the agent's.
func TestRemoteComposeRelativeServiceBindIsBlocked(t *testing.T) {
	project := "shop-test-db"
	runner := &fakeCompose{hashes: hashOne}
	runner.configIn = func(string) string {
		// b's node resolves ./data against its own stage directory.
		source, _ := json.Marshal(nodeproto.ComposeStageDir(project) + "/data") //nolint:errcheck // A string always marshals.
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"bind","source":` + string(source) + `,"target":"/data"}]}}}`
	}
	c, calls, m := remoteComposeController(t, runner)
	admin := Actor{ID: "admin", Admin: true}
	plan, err := c.Plan(context.Background(), admin, composeReq("bind", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.Compose.Blockers, bindBlocker("database").Text()) {
		t.Fatalf("a relative bind on b: blockers %q, want %q", plan.Compose.Blockers, bindBlocker("database").Text())
	}
	// The refusal names no machine it cannot know the operator means: the bind is inside the Compose directory of the
	// server the app runs on, here b, and the whole text is public (4d review r2 F5).
	const want = "service database binds a path inside the server's Compose directory; use a named volume or a path outside it"
	if got := bindBlocker("database"); got.Text() != want || got.Code() != reason.ComposeBindRoot || !PublicMessage(got.Text()) {
		t.Errorf("the bind refusal %q, code %q, public %t; want %q, public", got.Text(), got.Code(), PublicMessage(got.Text()), want)
	}
	op, _, err := admit(t, c, context.Background(), admin, composeReq("deploy", composeFileOne, m))
	if err == nil {
		if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != want {
			t.Fatalf("deploy: %s %q, want failed with %q", got.State, got.Err, want)
		}
	} else if err.Error() != want {
		t.Errorf("deploy refused with %q, want %q", err, want)
	}
	if slices.Contains(calls.taken(), "b up replace") {
		t.Errorf("Compose runs %q, want no up on b", calls.taken())
	}
}

// On the agent's own server the bind is judged against the agent's Compose root: Compose prints a relative bind there
// as an absolute path under the project's directory, which the next deploy replaces (4d review F5).
func TestComposeBindInsideTheAgentsRootIsBlocked(t *testing.T) {
	runner := &fakeCompose{hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	runner.configIn = func(string) string {
		source, _ := json.Marshal(filepath.Join(c.composeDir("shop-test-db"), "data")) //nolint:errcheck // A string always marshals.
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"bind","source":` + string(source) + `,"target":"/data"}]}}}`
	}
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("bind", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.Compose.Blockers, bindBlocker("database").Text()) {
		t.Fatalf("a bind in the agent's Compose root: blockers %q, want %q", plan.Compose.Blockers, bindBlocker("database").Text())
	}
}

// A relative volume bind device on b resolves inside b's Compose root, which the next deploy replaces: an admin's plan
// blocks it against b's root, not the agent's, and the deploy runs no up on b.
func TestRemoteComposeRelativeVolumeDeviceIsBlocked(t *testing.T) {
	project := "shop-test-db"
	runner := &fakeCompose{hashes: hashOne}
	runner.configIn = func(string) string {
		// b's node resolves ./data against its own stage directory.
		device, _ := json.Marshal(nodeproto.ComposeStageDir(project) + "/data") //nolint:errcheck // A string always marshals.
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data","driver":"local","driver_opts":{"type":"none","o":"bind","device":` + string(device) + `}}}}`
	}
	c, calls, m := remoteComposeController(t, runner)
	admin := Actor{ID: "admin", Admin: true}
	const want = "volume data binds a path inside the server's Compose directory; use a named volume or a path outside it"
	plan, err := c.Plan(context.Background(), admin, composeReq("bind-device", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.Compose.Blockers, deviceBlocker("data").Text()) {
		t.Fatalf("a relative volume device on b: blockers %q, want %q", plan.Compose.Blockers, deviceBlocker("data").Text())
	}
	if got := deviceBlocker("data"); got.Text() != want || got.Code() != reason.ComposeVolumeBindRoot || !PublicMessage(got.Text()) {
		t.Errorf("the volume device refusal %q, code %q, public %t; want %q, public", got.Text(), got.Code(), PublicMessage(got.Text()), want)
	}
	op, _, err := admit(t, c, context.Background(), admin, composeReq("deploy", composeFileOne, m))
	if err == nil {
		if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != want {
			t.Fatalf("deploy: %s %q, want failed with %q", got.State, got.Err, want)
		}
	} else if err.Error() != want {
		t.Errorf("deploy refused with %q, want %q", err, want)
	}
	if slices.Contains(calls.taken(), "b up replace") {
		t.Errorf("Compose runs %q, want no up on b", calls.taken())
	}
}

// An existing project volume on b that binds inside b's Compose root blocks a deploy even after the incoming Compose
// file switches to a new named volume, preventing replaceProjectDir on b from deleting its data.
func TestRemoteComposeExistingBindVolumeBlocksSwitchToNewVolume(t *testing.T) {
	project := "shop-test-db"
	runner := &fakeCompose{
		config: `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data_v2","target":"/data"}]}},"volumes":{"data_v2":{"name":"shop-test-db_data_v2"}}}`,
		hashes: hashOne,
	}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	b := hs.by["b"].(networkHost)
	b.composeDocker = newComposeDocker()
	b.projectVolumes = []string{"shop-test-db_data"}
	b.volumeInfo = map[string]engine.VolumeInfo{
		"shop-test-db_data": {
			Driver:  "local",
			Options: map[string]string{"type": "none", "o": "bind", "device": nodeproto.ComposeDir(project) + "/data"},
			Labels:  composeOwned(nil),
		},
	}
	hs.by["b"] = b
	admin := Actor{ID: "admin", Admin: true}
	want := existingDeviceBlocker("shop-test-db_data").Text()
	plan, err := c.Plan(context.Background(), admin, composeReq("switch-vol", composeFileOne, m))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Compose.Blockers, []string{want}) {
		t.Fatalf("existing bind volume on b: blockers %q, want [%q]", plan.Compose.Blockers, want)
	}
	op, _, err := admit(t, c, context.Background(), admin, composeReq("deploy", composeFileOne, m))
	if err == nil {
		if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != want {
			t.Fatalf("deploy: %s %q, want failed with %q", got.State, got.Err, want)
		}
	} else if err.Error() != want {
		t.Errorf("deploy refused with %q, want %q", err, want)
	}
	if slices.Contains(calls.taken(), "b up replace") {
		t.Errorf("Compose runs %q, want no up on b", calls.taken())
	}
}

// An adoption on b installs the adopted project's files on b's node, as the agent installs its own copy, before it
// reports success; it starts and recreates nothing (4d review F7). A restart afterwards finds the project on b. When the
// install gets no answer, the adoption fails with b's text and records no release.
func TestRemoteComposeAdoptionInstallsTheProjectOnTheNode(t *testing.T) {
	for _, tc := range []struct {
		name string
		lost bool
	}{{"b answers", false}, {"the install gets no answer", true}} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, calls, m := remoteComposeController(t, runner)
			hs := c.Hosts.(networkHosts)
			b := hs.by["b"].(networkHost)
			b.composeDocker = newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"))
			hs.by["b"] = readsHost{b, calls}
			if tc.lost {
				calls.failing = map[string]bool{"b install": true}
			}
			req := composeReq("adopt", composeFileOne, m)
			req.Adopt = true
			admin := Actor{ID: "admin", Admin: true}
			op, _, err := admit(t, c, context.Background(), admin, req)
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if runs := calls.taken(); !slices.Contains(runs, "b install") || slices.ContainsFunc(runs, func(r string) bool { return strings.HasPrefix(r, "b up") || !strings.HasPrefix(r, "b ") }) {
				t.Errorf("Compose runs %q, want the install on b and no up", runs)
			}
			if tc.lost {
				if got.State != "failed" || got.Err != "server b is unreachable" {
					t.Fatalf("adoption: %s %q, want b's text", got.State, got.Err)
				}
				if _, err := c.Store.Applied(context.Background(), "db"); err == nil {
					t.Fatal("the failed adoption recorded a release")
				}
				return
			}
			if got.State != "succeeded" {
				t.Fatalf("adoption: %s %q", got.State, got.Err)
			}
			restart, _, err := admit(t, c, context.Background(), admin, Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "db"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := waitOperation(t, c, restart.ID); got.State != "succeeded" {
				t.Fatalf("restart after adoption: %s %q", got.State, got.Err)
			}
		})
	}
}

// The Docker names of a Compose app's volumes, which a backup and a restore resolve, are read with config on the app's
// server, where the project runs, never with the agent's own Compose. When b gives no answer, the lookup fails with b's
// text (4d, S35-11).
func TestComposeVolumeNamesRunOnTheAppsServer(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	for _, server := range []string{"a", "b"} {
		h := hs.by[server].(networkHost)
		h.composeDocker = newComposeDocker()
		hs.by[server] = readsHost{h, calls}
	}
	if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	calls.mu.Lock()
	calls.runs = nil
	calls.mu.Unlock()
	names, err := c.ComposeVolumeNames(context.Background(), m, "db")
	if err != nil || names["data"] != "shop-test-db_data" || len(names) != 1 {
		t.Fatalf("names %v %v, want data as shop-test-db_data", names, err)
	}
	if runs := calls.taken(); !slices.Equal(runs, []string{"b config"}) {
		t.Errorf("Compose runs %q, want config on b", runs)
	}
	calls.mu.Lock()
	calls.faults = map[string]int{"b config": 1}
	calls.mu.Unlock()
	if _, err := c.ComposeVolumeNames(context.Background(), m, "db"); err == nil {
		t.Errorf("b gives no answer: nil, want b's text")
	} else if r, ok := reason.From(err); !ok || r.Code() != reason.ServerUnreachable || r.Text() != "server b is unreachable" {
		t.Errorf("b gives no answer: %v, want b's text", err)
	}
}

// A failed up on b always stores the fixed diagnostic: "logs unavailable", up's exit status when it has one, and none of
// its stderr (4d review r2 F1). Compose on b reads files the agent never sees, and the configuration it prints can lose
// their names: a service's settings that come from an extends.file only b holds render as the service's own, with no
// reference left to the file. Here stderr echoes such an inherited value, a .env value and a shipped file's bytes.
func TestRemoteComposeUpStoresTheFixedDiagnostic(t *testing.T) {
	const inherited = "b-only-extended-token-0123456789"
	const envSecret = "env-secret-0123456789"
	extended := `{"services":{"database":{"image":"alpine:3.20","environment":{"TOKEN":"` + inherited + `"},` +
		`"volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
	exit := 1
	for _, tc := range []struct {
		name   string
		upErr  error
		stderr string
		exit   *int
	}{
		{"Compose exits 1", &engine.ComposeExitError{Code: 1}, "TOKEN=" + inherited + "\nDB_PASSWORD=" + envSecret + "\n" + composeFileOne, &exit},
		{"no exit status", errors.New("up failed"), "TOKEN=" + inherited, nil},
		{"no stderr", &engine.ComposeExitError{Code: 1}, "", &exit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: extended, hashes: hashOne, upErr: tc.upErr, upStderr: tc.stderr}
			c, _, m := remoteComposeController(t, runner)
			c.Store = openDurableStore(t)
			ctx := context.Background()
			if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "DB_PASSWORD"}, []byte(envSecret)); err != nil {
				t.Fatal(err)
			}
			app := m.Apps["db"]
			app.Env = manifest.Env{Secret: []manifest.SecretVar{{Var: "DB_PASSWORD", Secret: "DB_PASSWORD"}}}
			m.Apps["db"] = app
			got := admitAndDrain(t, c, composeReq("up-fails-on-b", composeFileOne, m))
			if got.State != "failed" || got.Err != "compose up failed" {
				t.Fatalf("deploy: %s %q", got.State, got.Err)
			}
			if got.Public.Category().Code() != reason.ComposeUpFailed || got.Public.Reason().Code() != reason.ComposeUp {
				t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.ComposeUpFailed, reason.ComposeUp)
			}
			items, err := c.Store.Diagnostics(ctx, got.ID)
			if err != nil || len(items) != 1 {
				t.Fatalf("stored %d diagnostics, want 1: %v", len(items), err)
			}
			for _, secret := range []string{inherited, envSecret, composeFileOne} {
				if strings.Contains(string(items[0]), secret) {
					t.Errorf("the diagnostic %s holds %q", items[0], secret)
				}
			}
			var d Diagnostic
			if err := json.Unmarshal(items[0], &d); err != nil {
				t.Fatal(err)
			}
			if d.Kind != "compose" || d.Name != "up" || d.Server != "b" || d.Error != "logs unavailable" || d.Logs != "" || d.Truncated {
				t.Errorf("diagnostic %s, want the fixed one for up on b", items[0])
			}
			if (d.ExitCode == nil) != (tc.exit == nil) || d.ExitCode != nil && *d.ExitCode != *tc.exit {
				t.Errorf("diagnostic exit %v, want %v", d.ExitCode, tc.exit)
			}
		})
	}
}

// execHost is a server's readsHost that also runs exec.
type execHost struct{ readsHost }

func (execHost) Exec(context.Context, string, []string) (engine.ExecResult, error) {
	return engine.ExecResult{}, nil
}

// An exec into a Compose app placed on b runs in b's container, found on b's Docker, never in the agent's. When b cannot
// be reached, at its lookup or when its container list gets no answer, the exec fails with b's text, never the agent's
// "no running container" (4d).
func TestComposeExecRunsOnTheAppsServer(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	docker := map[string]*composeDocker{}
	for _, server := range []string{"a", "b"} {
		h := hs.by[server].(networkHost)
		docker[server] = newComposeDocker()
		h.composeDocker = docker[server]
		hs.by[server] = execHost{readsHost{h, calls}}
	}
	if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	// The agent's server runs a container of the same project and service: an exec that looked there would find it.
	docker["a"].containers = []engine.ComposeContainer{{ID: "a-db-1", Service: "database", State: "running"}}
	docker["b"].containers = []engine.ComposeContainer{{ID: "b-db-1", Service: "database", State: "running"}}
	req := Request{DeployRequest: api.DeployRequest{App: "db", Command: []string{"sh"}}}
	target, err := c.execTarget(context.Background(), req)
	if err != nil || target.container != "b-db-1" || target.name != m.ComposeProject(c.Environment, "db")+"/database" {
		t.Fatalf("exec target %+v: %v, want b's container", target, err)
	}
	if h, ok := target.host.(execHost); !ok || h.server != "b" {
		t.Fatalf("exec host %+v, want b's", target.host)
	}
	const want = "server b is unreachable"
	calls.mu.Lock()
	calls.failing = map[string]bool{"b ComposeContainers": true}
	calls.mu.Unlock()
	if target, err := c.execTarget(context.Background(), req); errText(err) != want {
		t.Fatalf("exec target with b's list unanswered %+v: %v, want %q", target, err, want)
	}
	hs.fault["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
	if target, err := c.execTarget(context.Background(), req); errText(err) != want {
		t.Fatalf("exec target with b unreachable %+v: %v, want %q", target, err, want)
	}
}

// A restart of a Compose app placed on b runs on b: b's Compose restarts the project, and the agent's own Compose runs
// nothing. An unsupported node refuses it before any change (TestComposeOnAnUnsupportedNodeRefusesBeforeAnyChange), and
// a restart that gets no answer from b fails with b's text (TestComposeTransportFaultsCarryTheServersText) (4d).
func TestComposeRestartRunsOnTheAppsServer(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	calls.mu.Lock()
	calls.runs = nil
	calls.mu.Unlock()
	restart := Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "db"}}
	if got := admitAndDrain(t, c, restart); got.State != "succeeded" {
		t.Fatalf("restart: %s %q", got.State, got.Err)
	}
	if runs := calls.taken(); !slices.Equal(runs, []string{"b restart"}) {
		t.Fatalf("Compose runs %q, want the restart on b alone", runs)
	}
}

// A restore into a command of a Compose app placed on b looks for the app's running container on b, where the command
// runs (runComposeCommand), never on the agent's server. When b cannot be reached, at its lookup or when its container
// list gets no answer, the restore is refused with b's text (4d).
func TestComposeRestoreCommandLooksOnTheAppsServer(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	docker := map[string]*composeDocker{}
	for _, server := range []string{"a", "b"} {
		h := hs.by[server].(networkHost)
		docker[server] = newComposeDocker()
		h.composeDocker = docker[server]
		hs.by[server] = execHost{readsHost{h, calls}}
	}
	if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
		t.Fatalf("deploy: %s %q", got.State, got.Err)
	}
	// Only b runs the app's container: a restore that looked on the agent's server would find none.
	docker["b"].containers = []engine.ComposeContainer{{ID: "b-db-1", Service: "database", State: "running"}}
	req := Request{DeployRequest: api.DeployRequest{App: "db", Command: []string{"psql"}}}
	if job, target, err := c.restoreJob(context.Background(), req); err != nil || job.App != "db" || target != "db" {
		t.Fatalf("restore job %+v on %q: %v, want db's command", job, target, err)
	}
	const want = "server b is unreachable"
	calls.mu.Lock()
	calls.failing = map[string]bool{"b ComposeContainers": true}
	calls.mu.Unlock()
	if _, _, err := c.restoreJob(context.Background(), req); errText(err) != want {
		t.Fatalf("restore job with b's list unanswered: %v, want %q", err, want)
	}
	hs.fault["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
	if _, _, err := c.restoreJob(context.Background(), req); errText(err) != want {
		t.Fatalf("restore job with b unreachable: %v, want %q", err, want)
	}
}

type composePipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newComposePipeListener() *composePipeListener {
	return &composePipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *composePipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *composePipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *composePipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func (l *composePipeListener) dial(ctx context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.conns <- b:
		return a, nil
	case <-l.closed:
		_ = a.Close()
		_ = b.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = a.Close()
		_ = b.Close()
		return nil, ctx.Err()
	}
}

type staticComposePSHost struct {
	ps string
}

func (h staticComposePSHost) RunCompose(_ context.Context, _ engine.ComposeRun) ([]byte, []byte, error) {
	return []byte(h.ps), nil, nil
}

type remoteClusterNodes struct {
	engine.Cluster
	nodes []engine.Node
}

func (c remoteClusterNodes) Nodes(context.Context) ([]engine.Node, error) { return c.nodes, nil }

type localAgentNodeHost struct {
	engine.Host
	nodeID string
}

func (h localAgentNodeHost) NodeID(context.Context) (string, error) { return h.nodeID, nil }

func TestRemoteComposeReadinessSurvivesUnansweredInspectTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := newComposePipeListener()
		var inspects atomic.Int32
		upStarted := time.Now().UTC()
		startedAt := upStarted.Add(time.Second).Format(time.RFC3339Nano)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case nodeproto.HelloPath:
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
				case "/v1.44/containers/c1/json":
					if inspects.Add(1) == 1 {
						<-r.Context().Done()
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"Id":"c1","RestartCount":0,"State":{"Status":"running","Running":true,"StartedAt":%q,"Health":{"Status":"healthy"}}}`, startedAt)
				default:
					http.NotFound(w, r)
				}
			}),
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ln)
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			_ = srv.Close()
			<-done
		})

		hs, err := engine.HostsOf("a", map[string]engine.Host{"a": localAgentNodeHost{nodeID: "n1"}})
		if err != nil {
			t.Fatalf("engine.HostsOf: %v", err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: "n2", Token: []byte("tok")}, ln.dial)
		engine.Assemble(remoteClusterNodes{nodes: []engine.Node{
			{ID: "n1", Hostname: "a", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "a"}},
			{ID: "n2", Hostname: "b", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "b"}},
		}}, hs)

		remoteHost, err := hs.Host(t.Context(), "b")
		if err != nil {
			t.Fatalf("hs.Host(b): %v", err)
		}

		zero := time.Duration(0)
		c := &Controller{Engine: &positiveEngine{}, rolloutHold: &zero}
		psLine := `{"ID":"c1","Service":"db","State":"running","Health":"healthy"}` + "\n"
		site := composeSite{
			composeHost: staticComposePSHost{ps: psLine},
			host:        remoteHost,
			remote:      true,
			server:      "b",
		}
		deadline := upStarted.Add(30 * time.Second)
		if err := c.waitComposeOn(t.Context(), site, "proj-prod-db", "/compose", nil, upStarted, deadline, 30*time.Second); err != nil {
			t.Fatalf("waitComposeOn failed after first unanswered inspect timeout: %v (inspects=%d)", err, inspects.Load())
		}
		if inspects.Load() < 2 {
			t.Fatalf("expected at least 2 inspect attempts (1 timeout + 1 success), got %d", inspects.Load())
		}
		if elapsed := time.Since(upStarted); elapsed < 5*time.Second {
			t.Fatalf("elapsed = %v, want >= 5s (first inspect client timeout)", elapsed)
		}
	})
}
