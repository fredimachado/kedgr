package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"kedgr/internal/logs"
	"kedgr/internal/nodeproto"
)

// A Resolver keeps a server's failed lookup for the rest of the request: the second lookup gets the same fault without
// a second hello.
func TestAResolverKeepsAFailedLookup(t *testing.T) {
	d := appsCluster()
	e := d.engine()
	var hellos atomic.Int32
	l := newPipeListener()
	serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hellos.Add(1)
		fmt.Fprintf(w, `{"protocol":%d,"node_id":"another"}`, nodeproto.Protocol)
	}))
	remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
	t.Cleanup(remote.http.CloseIdleConnections)
	e.Hosts().remotes = map[string]*daemon{"n2": remote}
	r := e.Hosts().Resolver()
	for range 2 {
		var fault *ServerError
		if _, err := r.Host(t.Context(), "api2"); !errors.As(err, &fault) || fault.Fault != ServerMismatch {
			t.Fatalf("lookup: %v, want the mismatch", err)
		}
	}
	if n := hellos.Load(); n != 1 {
		t.Errorf("%d hellos, want 1", n)
	}
}

// A Resolver keeps the failure of a read its lookups share: each lookup that needs the node list or the agent's node ID
// gets the first read's error, never an unknown node or an empty list. The next request's Resolver reads again.
func TestAResolverKeepsAFailedSharedRead(t *testing.T) {
	for _, path := range []string{"/v1.44/nodes", "/v1.44/info"} {
		t.Run(path, func(t *testing.T) {
			d := appsCluster()
			answer := d.bodies[path]
			delete(d.bodies, path)
			hs := d.engine().Hosts()
			r := hs.Resolver()
			_, first := r.ServerOf(t.Context(), "n2")
			var status *StatusError
			if !errors.As(first, &status) {
				t.Fatalf("ServerOf: %v, want the failed read", first)
			}
			_, again := r.ServerOf(t.Context(), "n3")
			_, host := r.Host(t.Context(), "api2")
			names, list := r.Names(t.Context())
			for what, err := range map[string]error{"second ServerOf": again, "Host": host, "Names": list} {
				if err != first {
					t.Errorf("%s: %v, want the first read's error", what, err)
				}
			}
			if names != nil {
				t.Errorf("names %v, want none", names)
			}
			if n := d.asked(path); n != 1 {
				t.Errorf("%d reads of %s, want 1", n, path)
			}

			d.bodies[path] = answer
			if server, err := hs.Resolver().ServerOf(t.Context(), "n2"); err != nil || server != "api2" {
				t.Errorf("next request: %q, %v; want api2", server, err)
			}
			if n := d.asked(path); n != 2 {
				t.Errorf("%d reads of %s after the next request, want 2", n, path)
			}
		})
	}
}

// movedNode is the agent's own host, whose daemon can leave the swarm and join it again under another node ID, or fail.
type movedNode struct {
	Host
	id    string
	err   error
	reads int
}

func (h *movedNode) NodeID(context.Context) (string, error) {
	h.reads++
	return h.id, h.err
}

// The agent's server can leave the swarm and join it again while the agent runs. The same Hosts takes the new node ID for
// the agent's server from the next refresh on, and the old one for a node it does not know. A request that already read the
// ID keeps it, and a refresh that fails or gets no ID changes nothing.
func TestHostsFollowTheAgentsServerThroughARejoin(t *testing.T) {
	agent := &movedNode{id: "n1"}
	hs, err := HostsOf("box", map[string]Host{"box": agent})
	if err != nil {
		t.Fatal(err)
	}
	cluster := &listedNodes{nodes: []Node{{ID: "n1", Hostname: "box"}, {ID: "n3", Hostname: "api3"}}}
	Assemble(cluster, hs)
	hs.remotes = map[string]*daemon{"n2": newRemoteHost(Remote{NodeID: "n2", Token: nodeToken}, newPipeListener().connect)}
	own := func(when, want string) {
		t.Helper()
		if id, err := hs.NodeIDOf(t.Context(), "box"); err != nil || id != want {
			t.Errorf("%s: the agent's node %q, %v; want %s", when, id, err, want)
		}
		if server, err := hs.ServerOf(t.Context(), want); err != nil || server != "box" {
			t.Errorf("%s: a task on %s: %q, %v; want the agent's server", when, want, server, err)
		}
	}
	own("at first", "n1")
	request := hs.Resolver()
	if server, err := request.ServerOf(t.Context(), "n1"); err != nil || server != "box" {
		t.Fatalf("a task on n1: %q, %v; want the agent's server", server, err)
	}

	agent.id = "n2"
	cluster.nodes[0].ID = "n2"
	own("before the refresh", "n1")
	if id, err := hs.RefreshAgentNode(t.Context()); err != nil || id != "n2" {
		t.Fatalf("refresh: %q, %v; want n2", id, err)
	}
	own("after the refresh", "n2")
	server, err := hs.ServerOf(t.Context(), "n1")
	var unknown *UnknownNodeError
	if server != "" || !errors.As(err, &unknown) {
		t.Errorf("a stale task on n1: %q, %v; want an unknown node", server, err)
	}
	if server, err := hs.ServerOf(t.Context(), "n3"); err != nil || server != "api3" {
		t.Errorf("a task on n3: %q, %v; want api3", server, err)
	}
	// The registration of n2 is now one of the agent's own node, which the agent reads itself.
	if _, fault := hs.hello(t.Context(), "n2", hs.remotes["n2"]); fault != ServerMismatch {
		t.Errorf("the hello of the agent's own node: fault %d, want the mismatch", fault)
	}
	if server, err := request.ServerOf(t.Context(), "n1"); err != nil || server != "box" {
		t.Errorf("the request that read n1: %q, %v; want the agent's server still", server, err)
	}

	agent.id, agent.err = "", errors.New("Docker is slow")
	if id, err := hs.RefreshAgentNode(t.Context()); id != "" || err != agent.err {
		t.Errorf("failed refresh: %q, %v; want its error", id, err)
	}
	own("after a failed refresh", "n2")
	agent.err = nil
	if id, err := hs.RefreshAgentNode(t.Context()); id != "" || err != nil {
		t.Errorf("refresh without an ID: %q, %v; want none", id, err)
	}
	own("after a refresh without an ID", "n2")
}

// Once the agent's node ID is known, no request reads it from the agent's Docker again, so a failing Docker there makes no
// registered server look bad: a server check, a metrics sample, a Trivy report and a log read all still reach their server.
func TestAKnownAgentNodeIsNotReadAgain(t *testing.T) {
	agent := &movedNode{id: "n1"}
	hs, err := HostsOf("box", map[string]Host{"box": agent})
	if err != nil {
		t.Fatal(err)
	}
	Assemble(&listedNodes{nodes: []Node{{ID: "n1", Hostname: "box"}, {ID: "n2", Hostname: "api2"}}}, hs)
	l := newPipeListener()
	trivyPosts := 0
	metricsOf := metricsNode("n2")
	serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case nodeproto.TrivyPath:
			trivyPosts++
			w.WriteHeader(http.StatusTeapot)
		case "/v1.44/containers/c9/json":
			io.WriteString(w, `{"Id":"c9","Config":{"Tty":true}}`) //nolint:errcheck // The agent's decode determines the result.
		case "/v1.44/containers/c9/logs":
		default:
			metricsOf.ServeHTTP(w, r)
		}
	}))
	remote := newRemoteHost(Remote{NodeID: "n2", Token: nodeToken}, l.connect)
	t.Cleanup(remote.http.CloseIdleConnections)
	hs.remotes = map[string]*daemon{"n2": remote}
	if _, err := hs.RefreshAgentNode(t.Context()); err != nil {
		t.Fatal(err)
	}
	agent.reads, agent.err = 0, errors.New("Docker is down")

	if protocol, err := hs.Resolver().Protocol(t.Context(), "api2"); err != nil || protocol != nodeproto.Protocol {
		t.Errorf("server check: protocol %d, %v", protocol, err)
	}
	source := hs.RemoteMetrics()["n2"]
	if host := source.Host.Read(t.Context()); host.CPUCount == nil {
		t.Errorf("metrics: host sample %+v, want n2's", host)
	}
	if refs, err := source.Docker.Containers(t.Context()); err != nil || len(refs) != 1 {
		t.Errorf("metrics: containers %+v, %v; want c9", refs, err)
	}
	// The node's own refusal shows that the report got past the hello.
	if _, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2")); err == nil || trivyPosts != 1 {
		t.Errorf("Trivy: %v after %d requests to the node, want its refusal of one", err, trivyPosts)
	}
	r := hs.Resolver()
	if server, err := r.ServerOf(t.Context(), "n2"); err != nil || server != "api2" {
		t.Errorf("logs: a task on n2 is on %q, %v; want api2", server, err)
	}
	if h, err := r.Host(t.Context(), "api2"); err != nil {
		t.Errorf("logs: %v", err)
	} else if stream, _, err := h.Open(t.Context(), "c9", logs.OpenOptions{Tail: 1}); err != nil {
		t.Errorf("logs: %v", err)
	} else {
		stream.Close() //nolint:errcheck // The open determines the result.
	}
	if agent.reads != 0 {
		t.Errorf("%d reads of the agent's node ID, want none", agent.reads)
	}
}
