package engine

import (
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
