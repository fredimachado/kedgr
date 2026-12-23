package deploy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
)

// unlabelledDocker is the Docker of node n2 as its kedgr node reads it. Every container runs and is healthy, every volume
// exists, and nothing carries Kedgr's labels. A request that would change something fails the test.
func unlabelledDocker(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the node's Docker was asked to %s %s", r.Method, r.URL.Path)
		}
		body := "{}"
		if path, ok := strings.CutPrefix(r.URL.Path, "/v1.44/info"); ok && path == "" {
			body = `{"Swarm":{"NodeID":"n2"}}`
		} else if name, ok := strings.CutPrefix(r.URL.Path, "/v1.44/volumes/"); ok {
			body = `{"Name":"` + name + `","Driver":"local","Labels":{}}`
		} else if id, ok := strings.CutPrefix(r.URL.Path, "/v1.44/containers/"); ok {
			body = `{"Id":"` + strings.TrimSuffix(id, "/json") + `","Config":{"Labels":{}},"State":{"Running":true,"Health":{"Status":"healthy"}}}`
		}
		io.WriteString(w, body) //nolint:errcheck // The node's decode determines the result.
	})
}

// realNodeAgent is the agent's own server, asked only for its node ID.
type realNodeAgent struct{ engine.Host }

func (realNodeAgent) NodeID(context.Context) (string, error) { return "n1", nil }

type realNodeCluster struct{ engine.Cluster }

func (realNodeCluster) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{{ID: "n1", Hostname: "a"}, {ID: "n2", Hostname: "b"}}, nil
}

// realNode is server b: the agent's own client for a registered server, talking to a real kedgr node over
// unlabelledDocker. A fake Host decides for itself what a refusal looks like; this one shows what the agent really gets.
func realNode(t *testing.T) engine.Host {
	t.Helper()
	docker := httptest.NewServer(unlabelledDocker(t))
	t.Cleanup(docker.Close)
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(srv *httptest.Server) func(context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}
	}
	token := []byte("test node token")
	handler, err := node.Handler(node.File{Listen: "127.0.0.1:7711", DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(token)},
		allow, dial(docker), nil, engine.Compose{}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": realNodeAgent{}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "n2", Token: token}, dial(srv))
	host, err := engine.Assemble(realNodeCluster{}, hs).Hosts().Host(t.Context(), "b")
	if err != nil {
		t.Fatal(err)
	}
	return host
}
