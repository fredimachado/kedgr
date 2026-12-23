package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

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

// movedNode is the agent's own host, whose daemon can leave the swarm and join it again under another node ID.
type movedNode struct {
	Host
	id string
}

func (h *movedNode) NodeID(context.Context) (string, error) { return h.id, nil }

// The agent's server can leave the swarm and join it again while the agent runs. The same Hosts then takes the new node ID
// for the agent's server, and the old one for a node it does not know: a task is never looked up on the wrong server.
func TestHostsFollowTheAgentsServerThroughARejoin(t *testing.T) {
	agent := &movedNode{id: "n1"}
	hs, err := HostsOf("box", map[string]Host{"box": agent})
	if err != nil {
		t.Fatal(err)
	}
	cluster := &listedNodes{nodes: []Node{{ID: "n1", Hostname: "box"}, {ID: "n3", Hostname: "api3"}}}
	Assemble(cluster, hs)
	hs.remotes = map[string]*daemon{"n2": newRemoteHost(Remote{NodeID: "n2", Token: nodeToken}, newPipeListener().connect)}
	check := func(own, other string) {
		t.Helper()
		if server, err := hs.ServerOf(t.Context(), own); err != nil || server != "box" {
			t.Errorf("a task on %s: %q, %v; want the agent's server", own, server, err)
		}
		server, err := hs.ServerOf(t.Context(), other)
		var unknown *UnknownNodeError
		if server != "" || !errors.As(err, &unknown) {
			t.Errorf("a task on %s: %q, %v; want an unknown node", other, server, err)
		}
		if server, err := hs.ServerOf(t.Context(), "n3"); err != nil || server != "api3" {
			t.Errorf("a task on n3: %q, %v; want api3", server, err)
		}
		if id, err := hs.NodeIDOf(t.Context(), "box"); err != nil || id != own {
			t.Errorf("the agent's node: %q, %v; want %s", id, err, own)
		}
	}
	check("n1", "n2")
	agent.id = "n2"
	cluster.nodes[0].ID = "n2"
	check("n2", "n1")
	// The registration of n2 is now one of the agent's own node, which the agent reads itself.
	if _, fault := hs.Resolver().hello(t.Context(), "n2", hs.remotes["n2"]); fault != ServerMismatch {
		t.Errorf("the hello of the agent's own node: fault %d, want the mismatch", fault)
	}
}

// One request reads the agent's node ID once, however many registered servers it looks up.
func TestAResolverReadsTheAgentsNodeOnce(t *testing.T) {
	d := appsCluster()
	hs := d.engine().Hosts()
	hs.remotes = map[string]*daemon{}
	for _, id := range []string{"n2", "n3"} {
		l := newPipeListener()
		serveOn(t, l, metricsNode(id))
		hs.remotes[id] = newRemoteHost(Remote{NodeID: id, Token: nodeToken}, l.connect)
	}
	r := hs.Resolver()
	for _, server := range []string{"api2", "api3"} {
		if h, err := r.Host(t.Context(), server); err != nil || h == nil {
			t.Fatalf("Host(%s): %v", server, err)
		}
	}
	if n := d.asked("/v1.44/info"); n != 1 {
		t.Errorf("%d reads of the agent's node ID, want 1", n)
	}
}
