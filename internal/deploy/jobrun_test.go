package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// jobFake is the Docker side of a job: the one-off container calls of a run, the tail of a container's logs, and for a Compose
// app the containers of its project and the tail of an exec.
type jobFake struct {
	*runFake
	tail       string // what LogTail returns
	composeOf  []engine.ComposeContainer
	execExit   int
	execTail   string
	execErr    error
	execID     string // the exec ExecStream names
	execCmd    []string
	execTarget string
	streamOut  string // what the command writes to its stdout when it is streamed
	streamIn   []byte // what the command read of its stdin
}

func (f *jobFake) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return engine.ContainerDiagnosis{}, nil
}
func (f *jobFake) LogTail(_ context.Context, id string, lines, maxBytes int) (string, bool, error) {
	f.log("tail")
	if lines != diagnosticLogLines || maxBytes != diagnosticLogBytes {
		return "", false, errors.New("unexpected limits")
	}
	return f.tail, false, nil
}
func (f *jobFake) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return f.composeOf, nil
}
func (f *jobFake) ExecStream(_ context.Context, id string, command []string, stdin io.Reader, stdout io.Writer, maxBytes int) (int, string, string, error) {
	f.log("exec")
	f.execTarget, f.execCmd = id, command
	f.stream(stdin, stdout)
	return f.execExit, f.execTail, f.execID, f.execErr
}

// AttachStream is the attach of a streamed one-off container: it starts the container, gives it its input and takes its output.
func (f *jobFake) AttachStream(ctx context.Context, id string, stdin io.Reader, stdout io.Writer, maxBytes int, start func() error) (string, error, error) {
	f.log("attach")
	if err := start(); err != nil {
		return "", nil, err
	}
	if f.block {
		<-ctx.Done()
		return f.execTail, nil, ctx.Err()
	}
	f.stream(stdin, stdout)
	return f.execTail, nil, f.execErr
}

// stream plays the command: it reads all of its input and writes its output.
func (f *jobFake) stream(stdin io.Reader, stdout io.Writer) {
	if stdin != nil {
		f.streamIn, _ = io.ReadAll(stdin)
	}
	if stdout != nil {
		io.WriteString(stdout, f.streamOut)
	}
}

func jobFixture(t *testing.T) (*Controller, *jobFake) {
	t.Helper()
	return jobFixtureWithStore(t, openStore(t))
}

func jobFixtureWithStore(t *testing.T, store *state.Store) (*Controller, *jobFake) {
	t.Helper()
	m := runManifest("web", "worker")
	web := m.Apps["web"].Roles["web"]
	web.Volumes = []string{"uploads:/data", "cache:/cache:ro"}
	m.Apps["web"].Roles["web"] = web
	c, f, _ := runFixtureWithStore(t, m, store)
	jf := &jobFake{runFake: f}
	c.Engine = jf
	c.Hosts = hostOf(jf)
	return c, jf
}

var webJob = manifest.Job{App: "web", Role: "web", Command: []string{"sh", "-c", "echo hi"}, Timeout: "1m"}

func TestJobContainerNamesDifferBetweenEnvironmentsWithTheSameRunID(t *testing.T) {
	var names []string
	for _, id := range []struct{ project, environment string }{{"shop", "test"}, {"blog", "test"}, {"shop", "prod"}} {
		c, _ := jobFixture(t)
		c.Project, c.Environment = id.project, id.environment
		out, err := c.RunJob(context.Background(), imageJobManifest(), "report", webJob, 7)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if out.Container == name {
				t.Errorf("duplicate container name %q", name)
			}
		}
		names = append(names, out.Container)
	}
}

func TestRunJobRunsInItsOwnContainerOfTheAppliedRelease(t *testing.T) {
	c, f := jobFixture(t)
	out, err := c.RunJob(context.Background(), imageJobManifest(), "report", webJob, 7)
	if err != nil || out.Exit == nil || *out.Exit != 0 || out.TimedOut || out.Output != "" || out.Container != "ctr-kedgr-job-.test-7" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	// A run that succeeds reads no output, and the container always goes.
	if got := f.callList(); got != "create,start,wait,remove" {
		t.Fatalf("calls %s", got)
	}
	var spec struct {
		Image      string
		Entrypoint []string
		Cmd        []string
		Env        []string
		Labels     map[string]string
		HostConfig struct {
			Memory   int64
			NanoCpus int64
			Mounts   []struct {
				Type, Source, Target string
				ReadOnly             bool
			}
		}
		NetworkingConfig struct{ EndpointsConfig map[string]any }
	}
	if err = json.Unmarshal(f.specs[0], &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Image != runDigest || spec.Entrypoint[0] != "sh" || strings.Join(spec.Cmd, " ") != "-c echo hi" {
		t.Errorf("image and command: %s", f.specs[0])
	}
	if !contains(spec.Env, "KEDGR_ROLE=web") || !contains(spec.Env, "TOKEN=s3cret") || !contains(spec.Env, "GREETING=hi") {
		t.Errorf("env %v", spec.Env)
	}
	if spec.Labels["kedgr.environment"] != "test" || spec.Labels["kedgr.job"] != "report" || spec.Labels["kedgr.oneoff"] != "job" || spec.Labels["kedgr.operation"] != "" || spec.Labels["kedgr.session"] != "" {
		t.Errorf("labels %v", spec.Labels)
	}
	if spec.HostConfig.Memory != 64*1024*1024 || spec.HostConfig.NanoCpus != 5e8 {
		t.Errorf("limits %+v", spec.HostConfig)
	}
	if len(spec.HostConfig.Mounts) != 2 || spec.HostConfig.Mounts[0].Type != "volume" || spec.HostConfig.Mounts[0].Source != "proj-test_uploads" || spec.HostConfig.Mounts[0].Target != "/data" || spec.HostConfig.Mounts[0].ReadOnly ||
		spec.HostConfig.Mounts[1].Source != "proj-test_cache" || !spec.HostConfig.Mounts[1].ReadOnly {
		t.Errorf("mounts %+v", spec.HostConfig.Mounts)
	}
	if _, ok := spec.NetworkingConfig.EndpointsConfig["net"]; !ok {
		t.Errorf("network %+v", spec.NetworkingConfig)
	}
}

func TestRunJobNeedsNoReplicaAndTakesNoLock(t *testing.T) {
	c, f := jobFixtureWithStore(t, openDurableStore(t))
	// Nothing is running: the fake knows no service task, and the lock is held by another operation.
	if _, _, err := c.Store.Admit(context.Background(), state.Admission{RequestID: "hold", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.RunJob(context.Background(), imageJobManifest(), "report", webJob, 1); err != nil || out.Exit == nil || *out.Exit != 0 {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if !strings.Contains(f.callList(), "start") {
		t.Fatalf("calls %s", f.callList())
	}
}

func TestRunJobKeepsTheRedactedTailOfAFailedRunAndRemovesTheContainer(t *testing.T) {
	c, f := jobFixture(t)
	f.exit = 3
	f.tail = "2026-11-19T10:00:00Z stderr boom token=s3cret\n"
	out, err := c.RunJob(context.Background(), imageJobManifest(), "report", webJob, 8)
	if err != nil || out.Exit == nil || *out.Exit != 3 || out.TimedOut {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if out.Output != "2026-11-19T10:00:00Z stderr boom token=[redacted]\n" {
		t.Fatalf("output %q", out.Output)
	}
	// The output is read before the container goes.
	if got := f.callList(); got != "create,start,wait,tail,remove" {
		t.Fatalf("calls %s", got)
	}
}

func TestRunJobStopsTheContainerOfATimedOutRunAndKeepsItsOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, f := jobFixture(t)
		f.block = true
		f.tail = "still working token=s3cret\n"
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		out, err := c.RunJob(ctx, imageJobManifest(), "report", webJob, 9)
		if err != nil || !out.TimedOut || out.Exit != nil || out.Output != "still working token=[redacted]\n" || out.Container == "" {
			t.Fatalf("outcome %+v %v", out, err)
		}
		if got := f.callList(); got != "create,start,wait,stop,tail,remove" {
			t.Fatalf("calls %s", got)
		}
	})
}

func runCancelledJob(t *testing.T, c *Controller, f *jobFake, id int64, cause error) (jobs.Outcome, error) {
	t.Helper()
	f.block = true
	f.waitEntered = make(chan struct{})
	ctx, cancel := context.WithCancelCause(context.Background())
	type result struct {
		out jobs.Outcome
		err error
	}
	done := make(chan result, 1)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		out, err := c.RunJob(ctx, imageJobManifest(), "report", webJob, id)
		done <- result{out, err}
	}()
	t.Cleanup(func() {
		cancel(cause)
		select {
		case <-workerDone:
		case <-time.After(testWait):
			t.Error("job did not stop during cleanup")
		}
	})
	select {
	case <-f.waitEntered:
	case <-time.After(testWait):
		t.Fatal("the job never entered the container wait")
	}
	cancel(cause)
	select {
	case got := <-done:
		return got.out, got.err
	case <-time.After(testWait):
		t.Fatal("job did not finish after cancellation")
	}
	return jobs.Outcome{}, nil
}

func TestRunJobOfACanceledRunStopsAndRemovesTheContainer(t *testing.T) {
	c, f := jobFixture(t)
	out, err := runCancelledJob(t, c, f, 10, nil)
	if !errors.Is(err, context.Canceled) || out.TimedOut || out.Output != "" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if got := f.callList(); got != "create,start,wait,stop,remove" {
		t.Fatalf("calls %s", got)
	}
}

// A run that a person cancels leaves the way a failed one does: its container is stopped, the last lines it wrote are kept, and
// the container is removed.
func TestRunJobStoppedByACancelKeepsItsOutput(t *testing.T) {
	c, f := jobFixture(t)
	f.tail = "halfway there\n"
	out, err := runCancelledJob(t, c, f, 11, &jobs.Cancelled{By: "tok"})
	if !errors.Is(err, context.Canceled) || out.TimedOut || out.Output != "halfway there\n" || out.Container == "" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if got := f.callList(); got != "create,start,wait,stop,tail,remove" {
		t.Fatalf("calls %s", got)
	}
}

func TestRunJobSaysWhyItCouldNotRun(t *testing.T) {
	c, f := jobFixture(t)
	m := imageJobManifest()
	for _, tc := range []struct {
		name string
		job  manifest.Job
		want string
	}{
		{"app not deployed", manifest.Job{App: "other", Role: "web", Command: []string{"true"}}, "app is not deployed"},
		{"unknown role", manifest.Job{App: "web", Role: "ghost", Command: []string{"true"}}, errRunRoleUnknown.Text()},
	} {
		out, err := c.RunJob(context.Background(), m, "report", tc.job, 11)
		if err != nil || out.Exit != nil || out.Detail != tc.want {
			t.Errorf("%s: outcome %+v %v", tc.name, out, err)
		}
	}
	if f.callList() != "" {
		t.Errorf("calls %s", f.callList())
	}
}

// imageJobManifest is the running manifest as the scheduler passes it: a job finds the kind of its app in it.
func imageJobManifest() manifest.Manifest {
	return manifest.Manifest{Project: "proj", Apps: map[string]manifest.App{"web": {Kind: "image"}, "other": {Kind: "image"}}}
}

func composeJobManifest() manifest.Manifest {
	return manifest.Manifest{Project: "proj", Apps: map[string]manifest.App{"db": {Kind: "compose"}}}
}

func TestRunJobOfAComposeAppExecsInTheServiceAndKeepsTheRedactedTail(t *testing.T) {
	c, f := jobFixture(t)
	f.composeOf = []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}}
	f.execExit = 2
	f.execTail = "line one\nthe password is s3cret\n"
	job := manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_dump"}, Timeout: "1m"}
	out, err := c.RunJob(context.Background(), composeJobManifest(), "dump", job, 12)
	if err != nil || out.Exit == nil || *out.Exit != 2 || out.Container != "pg-1" || out.Output != "line one\nthe password is [redacted]\n" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if f.execTarget != "pg-1" || strings.Join(f.execCmd, " ") != "pg_dump" || f.callList() != "exec" {
		t.Fatalf("exec in %s: %v, calls %s", f.execTarget, f.execCmd, f.callList())
	}
	// A run that succeeds keeps no output.
	f.execExit = 0
	if out, err = c.RunJob(context.Background(), composeJobManifest(), "dump", job, 13); err != nil || out.Exit == nil || *out.Exit != 0 || out.Output != "" {
		t.Fatalf("succeeded: %+v %v", out, err)
	}
}

func TestRunJobOfAComposeAppKeepsOnlyTheLastTwoHundredLines(t *testing.T) {
	c, f := jobFixture(t)
	f.composeOf = []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}}
	f.execExit = 1
	var b strings.Builder
	for i := 1; i <= 500; i++ {
		b.WriteString("line ")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString("\n")
	}
	f.execTail = b.String()
	out, err := c.RunJob(context.Background(), composeJobManifest(), "dump", manifest.Job{App: "db", Command: []string{"x"}, Timeout: "1m"}, 14)
	lines := strings.Split(strings.TrimSuffix(out.Output, "\n"), "\n")
	if err != nil || len(lines) != diagnosticLogLines || lines[len(lines)-1] != "line "+strings.Repeat("x", 500%7) {
		t.Fatalf("%d lines, %v", len(lines), err)
	}
}

func TestRunJobOfAComposeAppTimesOutWithTheOutputSoFar(t *testing.T) {
	c, f := jobFixture(t)
	f.composeOf = []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}}
	f.execErr = context.DeadlineExceeded
	f.execTail = "half done s3cret\n"
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	out, err := c.RunJob(ctx, composeJobManifest(), "dump", manifest.Job{App: "db", Command: []string{"x"}, Timeout: "1m"}, 15)
	if err != nil || !out.TimedOut || out.Output != "half done [redacted]\n" {
		t.Fatalf("outcome %+v %v", out, err)
	}
}

// Docker cannot stop an exec, so a run that stops waiting for one names it, and the scheduler keeps the job claimed while it
// runs. A command that ended names none.
func TestRunJobOfAComposeAppNamesTheExecItStoppedWaitingFor(t *testing.T) {
	c, f := jobFixture(t)
	f.composeOf = []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}}
	f.execID = "exec-9"
	job := manifest.Job{App: "db", Command: []string{"x"}, Timeout: "1m"}
	want := jobs.LingeringExec{Server: "test", Container: "pg-1", ID: "exec-9"}

	f.execErr = context.DeadlineExceeded
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	out, err := c.RunJob(expired, composeJobManifest(), "dump", job, 17)
	if err != nil || !out.TimedOut || out.Exec == nil || *out.Exec != want {
		t.Fatalf("timed out: outcome %+v %v", out, err)
	}

	f.execErr = context.Canceled
	cancelled, cancelRun := context.WithCancelCause(context.Background())
	cancelRun(&jobs.Cancelled{By: "tok"})
	out, err = c.RunJob(cancelled, composeJobManifest(), "dump", job, 18)
	if !errors.Is(err, context.Canceled) || out.Exec == nil || *out.Exec != want {
		t.Fatalf("cancelled: outcome %+v %v", out, err)
	}

	broken := errors.New("connection reset")
	f.execErr = broken
	out, err = c.RunJob(context.Background(), composeJobManifest(), "dump", job, 19)
	if !errors.Is(err, broken) || out.TimedOut || out.Exec == nil || *out.Exec != want {
		t.Fatalf("broken connection: outcome %+v %v", out, err)
	}

	f.execErr = nil
	for _, exit := range []int{0, 3} {
		f.execExit = exit
		out, err = c.RunJob(context.Background(), composeJobManifest(), "dump", job, 19)
		if err != nil || out.Exit == nil || *out.Exit != exit || out.Exec != nil {
			t.Fatalf("exit %d: outcome %+v %v", exit, out, err)
		}
	}
}

func TestRunJobOfAComposeAppSaysWhyItCouldNotRun(t *testing.T) {
	c, f := jobFixture(t)
	for _, tc := range []struct {
		name       string
		containers []engine.ComposeContainer
		service    string
		want       string
	}{
		{"none running", nil, "postgres", "no running container for db/postgres"},
		{"none running, no service", []engine.ComposeContainer{{ID: "old", Service: "web", State: "exited"}}, "", "no running container for db"},
		{"two services", []engine.ComposeContainer{{ID: "a", Service: "postgres", State: "running"}, {ID: "b", Service: "web", State: "running"}}, "", "name the Compose service as service"},
	} {
		f.composeOf = tc.containers
		out, err := c.RunJob(context.Background(), composeJobManifest(), "dump", manifest.Job{App: "db", Service: tc.service, Command: []string{"x"}, Timeout: "1m"}, 16)
		if err != nil || out.Exit != nil || out.Detail != tc.want {
			t.Errorf("%s: outcome %+v %v", tc.name, out, err)
		}
	}
}

// RunJob is the Runner of the scheduler.
var _ jobs.RunnerFunc = (*Controller)(nil).RunJob

func TestRestoreCommandReservesRoleVolumesBeforeCreatingContainer(t *testing.T) {
	c, f := jobFixture(t)
	called := false
	c.Reserve = func(_ context.Context, claims []state.Claim) ([]state.Claim, error) {
		called = true
		if !slices.Contains(claims, state.Claim{Kind: state.ClaimVolume, Name: "proj-test_uploads"}) {
			t.Errorf("claims: %v", claims)
		}
		return nil, reason.DockerNameTaken("proj-test_uploads")
	}
	out, err := c.RunCommand(context.Background(), imageJobManifest(), "restore", "op", "op", webJob, jobs.Streams{Stdin: strings.NewReader("backup")})
	if !called || err != nil || out.Refusal != reason.DockerNameTaken("proj-test_uploads") || !strings.Contains(out.Detail, "name proj-test_uploads is taken") || f.callList() != "" {
		t.Fatalf("called=%v outcome=%+v err=%v Docker=%s", called, out, err, f.callList())
	}
}

type pullBeforeReservationEngine struct {
	*jobFake
	pulls int
}

func (e *pullBeforeReservationEngine) InspectImage(context.Context, string) (engine.Image, error) {
	return engine.Image{}, &engine.StatusError{Code: 404}
}
func (e *pullBeforeReservationEngine) PullImage(context.Context, string, *engine.RegistryAuth) error {
	e.pulls++
	return errors.New("unexpected pull")
}
func TestOneOffReservesMountsBeforePullingImage(t *testing.T) {
	c, f := jobFixture(t)
	docker := &pullBeforeReservationEngine{jobFake: f}
	c.Engine = docker
	c.Hosts = hostOf(docker)
	called := false
	c.Reserve = func(_ context.Context, claims []state.Claim) ([]state.Claim, error) {
		called = true
		return nil, reason.DockerNameTaken("proj-test_uploads")
	}
	out, err := c.RunJob(context.Background(), imageJobManifest(), "report", webJob, 7)
	if err != nil || !called || docker.pulls != 0 || out.Refusal != reason.DockerNameTaken("proj-test_uploads") || !strings.Contains(out.Detail, "name proj-test_uploads is taken") {
		t.Fatalf("called=%v pulls=%d outcome=%+v err=%v", called, docker.pulls, out, err)
	}
}

type panicImageEngine struct{ *jobFake }

func (*panicImageEngine) InspectImage(context.Context, string) (engine.Image, error) {
	panic("image inspection panic")
}
func TestImagePreparationPanicDropsTheLease(t *testing.T) {
	c, f := jobFixture(t)
	engine1 := &panicImageEngine{f}
	c.Engine = engine1
	c.Hosts = hostOf(engine1)
	finished := 0
	c.Reserve = func(_ context.Context, claims []state.Claim) ([]state.Claim, error) { return claims, nil }
	c.FinishReservation = func(_ context.Context, leased, added, eligible []state.Claim) error { finished++; return nil }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = c.RunJob(context.Background(), imageJobManifest(), "job", webJob, 1)
	}()
	if finished != 1 {
		t.Fatalf("lease finish calls: %d", finished)
	}
}

// A cancel that comes after Docker took the start of the exec, and before it answered, may leave the command running, so the run
// names that exec too. The engine is the real one, against a fake Docker that holds the start until the client leaves.
func TestRunJobOfAComposeAppNamesAnExecWhoseStartWasNotAnswered(t *testing.T) {
	c, _ := jobFixture(t)
	dir, err := os.MkdirTemp("", "kedgr-exec-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "docker.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		os.RemoveAll(dir)
		t.Fatal(err)
	}
	received := make(chan struct{})
	// release ends a held /start whether or not the server noticed the client leave: with its body unread, an HTTP/1 server may
	// not. Teardown closes it, stops new handlers and joins the started ones before it removes the socket directory.
	release := make(chan struct{})
	var handlersMu sync.Mutex
	var handlers sync.WaitGroup
	closed := false
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlersMu.Lock()
		if closed {
			handlersMu.Unlock()
			return
		}
		handlers.Add(1)
		handlersMu.Unlock()
		defer handlers.Done()
		switch r.Method + " " + r.URL.Path {
		case "GET /v1.44/containers/json":
			io.WriteString(w, `[{"Id":"pg1","Names":["/pg1"],"State":"running","Labels":{"com.docker.compose.service":"postgres","com.docker.compose.container-number":"1"}}]`)
		case "POST /v1.44/containers/pg1/exec":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"Id":"e1"}`)
		case "POST /v1.44/exec/e1/start":
			close(received)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.Error(w, `{"message":"unexpected"}`, http.StatusNotFound)
		}
	})}
	served := make(chan struct{})
	go func() { defer close(served); _ = server.Serve(listener) }()
	defer func() {
		close(release)
		handlersMu.Lock()
		closed = true
		handlersMu.Unlock()
		_ = server.Close()
		<-served
		handlers.Wait()
		_ = os.RemoveAll(dir)
	}()
	engine2 := engine.New(path, "test", nil)
	c.Engine = engine2.Cluster()
	c.Hosts = EngineHosts(engine2.Hosts())

	// A run always has its time limit as a deadline; this one is far off, and the cancel ends the run.
	runCtx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	ctx, stop := context.WithTimeout(runCtx, time.Hour)
	defer stop()
	type result struct {
		out jobs.Outcome
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := c.RunJob(ctx, composeJobManifest(), "dump", manifest.Job{App: "db", Service: "postgres", Command: []string{"x"}, Timeout: "1m"}, 20)
		done <- result{out, err}
	}()
	select {
	case <-received:
	case got := <-done:
		t.Fatalf("the run ended before Docker received the start of its exec: %+v %v", got.out, got.err)
	case <-time.After(testWait):
		t.Fatal("Docker never received the start of the exec")
	}
	cancel(&jobs.Cancelled{By: "tok"})
	select {
	case got := <-done:
		if !errors.Is(got.err, context.Canceled) || got.out.Exec == nil || *got.out.Exec != (jobs.LingeringExec{Server: "test", Container: "pg1", ID: "e1"}) {
			t.Fatalf("outcome %+v %v", got.out, got.err)
		}
	case <-time.After(testWait):
		t.Fatal("the run did not end after its cancel")
	}
}
