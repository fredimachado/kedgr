package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/nodeproto"
	"kedgr/internal/state"
)

// execJobsManifest places the Compose app db on the registered server b and files on the agent's server a. Each has a job
// that is due every minute.
const execJobsManifest = `{"project":"demo","network":"demo","servers":{"a":{"ssh":"ops@a.example.com","agent":true},"b":{"ssh":"ops@b.example.com"}},
	"apps":{"db":{"kind":"compose","file":"db.yml","placement":{"server":"b"}},"files":{"kind":"compose","file":"files.yml"}},
	"jobs":{"dump":{"app":"db","schedule":"* * * * *","command":["pg_dump"],"timeout":"5s"},
		"tidy":{"app":"files","schedule":"* * * * *","command":["tidy"],"timeout":"5s"}}}`

// jobExecs is the execs one server's Docker holds, whose IDs start with that server's name. A command runs until end.
type jobExecs struct {
	server  string
	mu      sync.Mutex
	started int
	asked   int             // how often Docker was asked whether an exec runs
	running map[string]bool // by exec ID
}

func newJobExecs(server string) *jobExecs {
	return &jobExecs{server: server, running: map[string]bool{}}
}

func (x *jobExecs) start() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.started++
	id := fmt.Sprintf("%s-exec-%d", x.server, x.started)
	x.running[id] = true
	return id
}

// ask answers for the exec, held false for one this Docker does not know.
func (x *jobExecs) ask(id string) (running, held bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.asked++
	running, held = x.running[id]
	return running, held
}

// end ends every command that runs.
func (x *jobExecs) end() {
	x.mu.Lock()
	defer x.mu.Unlock()
	for id := range x.running {
		x.running[id] = false
	}
}

func (x *jobExecs) counts() (started, asked int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.started, x.asked
}

// jobHost is the agent's own server a.
type jobHost struct {
	nodeDaemon
	execs *jobExecs
	quick bool // a command ends well at once
	cut   <-chan struct{}
}

func (h jobHost) ComposeContainers(_ context.Context, project string) ([]engine.ComposeContainer, error) {
	if project != "demo-lab-files" {
		return nil, nil
	}
	return []engine.ComposeContainer{{ID: "files-1", Service: "files", State: "running", Number: 1}}, nil
}

func (h jobHost) ExecStream(ctx context.Context, _ string, _ []string, _ io.Reader, _ io.Writer, _ int) (int, string, string, error) {
	id := h.execs.start()
	if h.quick {
		h.execs.end()
		return 0, "", id, nil
	}
	select {
	case <-ctx.Done():
		return 0, "", id, ctx.Err()
	case <-h.cut:
		return 0, "", id, io.ErrUnexpectedEOF
	}
}

func (h jobHost) ExecRunning(_ context.Context, id string) (bool, error) {
	running, _ := h.execs.ask(id)
	return running, nil
}

// jobCluster is a cluster whose nodes a test changes while the agent runs.
type jobCluster struct {
	engine.Cluster
	mu    sync.Mutex
	nodes []engine.Node
}

func (c *jobCluster) Nodes(context.Context) ([]engine.Node, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.nodes), nil
}

func (c *jobCluster) set(nodes ...engine.Node) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodes = nodes
}

func jobNode(id, server string) engine.Node {
	return engine.Node{ID: id, Hostname: "host-" + id, State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": server}}
}

// jobServers is the scheduler of an agent on server a, with server b registered, which it reaches as in production: through
// the engine's client and b's kedgr node. Build it in a synctest bubble, and close it there.
type jobServers struct {
	sched   *jobs.Scheduler
	store   *state.Store
	cluster *jobCluster
	a, b    *jobExecs
	logs    bytes.Buffer // read it after close
	silent  silentNodes
	cut     chan struct{} // closing it breaks the output stream of every command, and leaves the command running
	stop    func()

	mu sync.Mutex
	// fault is how b fails: "" not at all, "down", "silent", "too old", "broken exec", "start refused" or "exit code unread".
	fault string
}

func (s *jobServers) setFault(fault string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault = fault
}

func (s *jobServers) failing() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fault
}

func startJobServers(t *testing.T, store *state.Store, quick bool) *jobServers {
	t.Helper()
	s := &jobServers{store: store, cluster: &jobCluster{}, a: newJobExecs("a"), b: newJobExecs("b"), cut: make(chan struct{})}
	s.cluster.set(jobNode("n1", "a"), jobNode("n2", "b"))
	l := newPipeListener()
	srv := &http.Server{Handler: http.HandlerFunc(s.serveB)}
	served := make(chan struct{})
	go func() { defer close(served); srv.Serve(l) }() //nolint:errcheck // Serve ends with the listener's close.
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": jobHost{nodeDaemon{node: "n1"}, s.a, quick, s.cut}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "n2", Token: []byte("node-token")}, func(ctx context.Context) (net.Conn, error) {
		switch s.failing() {
		case "down":
			return nil, errors.New("connection refused")
		case "silent":
			return s.silent.dial(ctx)
		}
		return l.dial(ctx)
	})
	e := engine.Assemble(s.cluster, hs)
	d := &deploy.Controller{Store: store, Project: "demo", Environment: "lab", Engine: e.Cluster(), Hosts: deploy.EngineHosts(hs)}
	s.sched = NewJobs(monitoringConfig(""), e, d, slog.New(slog.NewTextHandler(&s.logs, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { defer close(ran); s.sched.Run(ctx) }()
	s.stop = func() {
		cancel()
		<-ran
		s.silent.close()
		srv.Close() //nolint:errcheck // The test is over.
		<-served
	}
	return s
}

// serveB is b's kedgr node and the Docker behind it.
func (s *jobServers) serveB(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body) //nolint:errcheck // The server sees a client leave only once the body is read.
	fault := s.failing()
	switch path := strings.TrimPrefix(r.URL.Path, "/v1.44"); {
	case path == nodeproto.HelloPath:
		protocol := nodeproto.Protocol
		if fault == "too old" {
			protocol = nodeproto.Protocol - 2
		}
		fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, protocol)
	case path == "/containers/json" && strings.Contains(r.URL.Query().Get("filters"), "demo-lab-db"):
		io.WriteString(w, `[{"Id":"db-1","Names":["/db-1"],"State":"running","Labels":{"com.docker.compose.service":"db","com.docker.compose.container-number":"1"}}]`) //nolint:errcheck // The agent's decode determines the result.
	case path == "/containers/db-1/exec":
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"Id":%q}`, s.b.start())
	case strings.HasPrefix(path, "/exec/") && strings.HasSuffix(path, "/start"):
		switch fault {
		case "start refused":
			s.b.end()
			http.Error(w, `{"message":"boom"}`, http.StatusInternalServerError)
			return
		case "exit code unread":
			s.b.end()
			s.setFault("broken exec")
			return
		}
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-s.cut:
			panic(http.ErrAbortHandler)
		}
	case strings.HasPrefix(path, "/exec/") && fault == "broken exec":
		http.Error(w, `{"message":"boom"}`, http.StatusInternalServerError)
	case strings.HasPrefix(path, "/exec/"):
		running, held := s.b.ask(strings.TrimSuffix(strings.TrimPrefix(path, "/exec/"), "/json"))
		if !held {
			http.Error(w, `{"message":"No such exec instance"}`, http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"Running":%t,"ExitCode":null}`, running)
	default:
		http.Error(w, `{"message":"unexpected"}`, http.StatusInternalServerError)
	}
}

// expect fails unless the job's runs, oldest first, are exactly want, each as "status: detail".
func (s *jobServers) expect(t *testing.T, job string, want ...string) {
	t.Helper()
	runs, err := s.store.JobRuns(context.Background(), job, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range slices.Backward(runs) {
		got = append(got, r.Status+": "+r.Detail)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("runs of %s %q, want %q", job, got, want)
	}
}

const (
	jobTimedOut = "failed: timed out after 5s"
	jobFailed   = "failed: run failed"
	jobSkipped  = "skipped: previous run still running"
	jobUnsure   = "skipped: previous run may still be running"
)

func openExecJobsStore(t *testing.T) *state.Store {
	t.Helper()
	s := openIngressStore(t)
	recordRelease(t, s, "release-jobs", execJobsManifest)
	return s
}

// Docker cannot stop an exec, so a command that outlives its run holds its job until the Docker of the server it runs on says
// it has ended. No other server's Docker is asked: it does not know the exec, which reads as one that ended.
func TestAJobWaitsForItsLeftCommandOnTheServerItRunsOn(t *testing.T) {
	for _, tc := range []struct {
		name, job string
		cancel    bool
		ended     string
	}{
		{"timed out on another server", "dump", false, jobTimedOut},
		{"cancelled on another server", "dump", true, "failed: cancelled by tok"},
		{"timed out on the agent's server", "tidy", false, jobTimedOut},
		{"cancelled on the agent's server", "tidy", true, "failed: cancelled by tok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openExecJobsStore(t)
			synctest.Test(t, func(t *testing.T) {
				s := startJobServers(t, store, false)
				defer s.stop()
				<-time.After(2 * time.Second)
				if tc.cancel {
					if err := s.sched.Cancel(context.Background(), tc.job, "tok"); err != nil {
						t.Fatal(err)
					}
				}
				<-time.After(28 * time.Second)
				s.expect(t, tc.job, tc.ended)
				<-time.After(time.Minute)
				s.expect(t, tc.job, tc.ended, jobSkipped)
				// Each server ran one job's command, and is asked about that one alone.
				for _, x := range []*jobExecs{s.a, s.b} {
					if started, asked := x.counts(); started != 1 || asked != 1 {
						t.Fatalf("server %s started %d commands and was asked %d times", x.server, started, asked)
					}
				}
				own := s.a
				if tc.job == "dump" {
					own = s.b
				}
				own.end()
				<-time.After(time.Minute)
				s.expect(t, tc.job, tc.ended, jobSkipped, jobTimedOut)
				if started, _ := own.counts(); started != 2 {
					t.Fatalf("server %s started %d commands", own.server, started)
				}
			})
		})
	}
}

// A run whose connection to Docker breaks ends, and its command goes on, on either server: the command holds the job until
// Docker says it has ended.
func TestAJobWaitsForACommandWhoseConnectionBroke(t *testing.T) {
	for _, job := range []string{"dump", "tidy"} {
		t.Run(job, func(t *testing.T) {
			store := openExecJobsStore(t)
			synctest.Test(t, func(t *testing.T) {
				s := startJobServers(t, store, false)
				defer s.stop()
				own := s.a
				if job == "dump" {
					own = s.b
				}
				<-time.After(2 * time.Second)
				close(s.cut)
				<-time.After(28 * time.Second)
				s.expect(t, job, jobFailed)
				<-time.After(time.Minute)
				s.expect(t, job, jobFailed, jobSkipped)
				if started, asked := own.counts(); started != 1 || asked != 1 {
					t.Fatalf("server %s started %d commands and was asked %d times", own.server, started, asked)
				}
				own.end()
				<-time.After(time.Minute)
				s.expect(t, job, jobFailed, jobSkipped, jobFailed)
			})
		})
	}
}

// A run that fails around a command that never started, or that has ended, skips nothing: Docker says so when it is asked.
func TestAFailedRunWithoutALeftCommandHoldsNoJob(t *testing.T) {
	for _, fault := range []string{"start refused", "exit code unread"} {
		t.Run(fault, func(t *testing.T) {
			store := openExecJobsStore(t)
			synctest.Test(t, func(t *testing.T) {
				s := startJobServers(t, store, true)
				defer s.stop()
				<-time.After(30 * time.Second)
				s.b.end()
				s.setFault(fault)
				<-time.After(time.Minute)
				s.expect(t, "dump", jobTimedOut, jobFailed)
				s.setFault("")
				<-time.After(time.Minute)
				s.expect(t, "dump", jobTimedOut, jobFailed, jobTimedOut)
				if started, asked := s.b.counts(); started != 3 || asked != 2 {
					t.Fatalf("b started %d commands and was asked %d times", started, asked)
				}
			})
		})
	}
}

// A server that cannot say whether the command ended leaves its job held, with one log line, until it can.
func TestAJobStaysHeldWhileItsServerCannotAnswer(t *testing.T) {
	for _, fault := range []string{"down", "too old", "broken exec"} {
		t.Run(fault, func(t *testing.T) {
			store := openExecJobsStore(t)
			synctest.Test(t, func(t *testing.T) {
				s := startJobServers(t, store, true)
				stop := sync.OnceFunc(s.stop)
				defer stop()
				<-time.After(30 * time.Second)
				s.setFault(fault)
				s.b.end()
				<-time.After(2 * time.Minute)
				s.expect(t, "dump", jobTimedOut, jobUnsure, jobUnsure)
				s.setFault("")
				<-time.After(time.Minute)
				s.expect(t, "dump", jobTimedOut, jobUnsure, jobUnsure, jobTimedOut)
				stop()
				if n := strings.Count(s.logs.String(), "cannot tell whether the command of dump that outlived its run has ended"); n != 1 {
					t.Fatalf("logged %d times: %s", n, s.logs.String())
				}
			})
		})
	}
}

// Nobody can ever answer for a server that left the cluster or has no registration, so its command counts as ended. The next
// run is made, and says itself why it cannot run there.
func TestAJobIsFreedWhenItsServerIsGone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nodes []engine.Node
		want  string
	}{
		{"it left the cluster", []engine.Node{jobNode("n1", "a")}, "failed: app db: server b has not joined the cluster; set it up with kedgr setup"},
		{"it is not registered", []engine.Node{jobNode("n1", "a"), jobNode("n3", "b")}, "failed: server b has no kedgr node"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openExecJobsStore(t)
			synctest.Test(t, func(t *testing.T) {
				s := startJobServers(t, store, true)
				defer s.stop()
				<-time.After(30 * time.Second)
				s.cluster.set(tc.nodes...)
				<-time.After(time.Minute)
				s.expect(t, "dump", jobTimedOut, tc.want)
			})
		})
	}
}

// A server that takes the question and never answers holds only its own job, for at most execCheckLimit (10s) in
// internal/jobs: the job tidy, which comes after dump, runs at its minute.
func TestASilentServerDelaysNoOtherJob(t *testing.T) {
	store := openExecJobsStore(t)
	synctest.Test(t, func(t *testing.T) {
		s := startJobServers(t, store, true)
		defer s.stop()
		<-time.After(30 * time.Second)
		s.expect(t, "tidy", "succeeded: ")
		s.setFault("silent")
		<-time.After(31 * time.Second) // one second after the minute: b still holds the question
		s.expect(t, "dump", jobTimedOut)
		s.expect(t, "tidy", "succeeded: ", "succeeded: ")
		<-time.After(10 * time.Second)
		s.expect(t, "dump", jobTimedOut, jobUnsure)
	})
}
