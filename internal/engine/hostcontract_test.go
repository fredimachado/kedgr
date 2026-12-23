package engine_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logs"
	"kedgr/internal/metrics"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
)

// The Host contract (plan 3c): one suite that every Host passes against a real Docker daemon, the agent's own daemon and a
// remote server's reached through its kedgr node. It runs only when KEDGR_DOCKER_SOCKET names the daemon's socket and needs
// alpine:3.20 on that daemon: it pulls nothing from the internet. KEDGR_TEST_REGISTRY, a registry the daemon can push to
// and pull from such as 127.0.0.1:5000, adds the steps that need one (ResolveImage, PullImage, RemoveImageRef); without
// it they are skipped. Each run labels everything it creates with a random project of its own and removes only that.

const contractImage = "alpine:3.20"

// contractCompose is the Compose CLI both Hosts run: KEDGR_TEST_COMPOSE, split on spaces, such as the path of a
// standalone docker-compose, or docker compose. Compose runs with HOME set to the project's directory, so a plugin only
// under ~/.docker/cli-plugins needs the variable.
func contractCompose() []string {
	if command := strings.Fields(os.Getenv("KEDGR_TEST_COMPOSE")); len(command) > 0 {
		return command
	}
	return []string{"docker", "compose"}
}

// contractSocket is the daemon's socket, or "" when the suite does not run.
func contractSocket(t *testing.T) string {
	t.Helper()
	sock := strings.TrimPrefix(os.Getenv("KEDGR_DOCKER_SOCKET"), "unix://")
	if sock == "" {
		t.Skip("KEDGR_DOCKER_SOCKET is not set")
	}
	return sock
}

// TestInProcessHostContract runs the contract on the agent's own daemon.
func TestInProcessHostContract(t *testing.T) {
	sock := contractSocket(t)
	runHostContract(t, func(t *testing.T) engine.Host {
		hosts := engine.New(sock, "a", nil).Hosts()
		hosts.UseCompose(engine.Compose{Command: contractCompose(), Host: "unix://" + sock})
		h, err := hosts.Host(t.Context(), hosts.AgentServer())
		if err != nil {
			t.Fatal(err)
		}
		return h
	})
}

// TestRemoteHostContract runs the contract on a remote server's Host: node.Handler on a loopback listener, dialling the
// same daemon, reached with the node token.
func TestRemoteHostContract(t *testing.T) {
	sock := contractSocket(t)
	runHostContract(t, func(t *testing.T) engine.Host { return contractNode(t, sock, nodeproto.Routes) })
}

// TestRemoteHostOneProtocolBehind verifies protocol 2 compatibility against the frozen protocol 2 allowlist and
// handler fixture (hello reports protocol 2; TrivyPath is absent). The non-Docker allowlist and host-selection checks
// always run; the full Docker contract runs when KEDGR_DOCKER_SOCKET is set.
func TestRemoteHostOneProtocolBehind(t *testing.T) {
	if nodeproto.Protocol != 3 {
		t.Fatalf("protocol %d: run the contract against the routes of protocol %d, and expect what it lacks", nodeproto.Protocol, nodeproto.Protocol-1)
	}
	t.Run("protocol 2 allowlist and selection", verifyProtocol2FixtureAndSelection)
	t.Run("docker contract", func(t *testing.T) {
		sock := contractSocket(t)
		runHostContract(t, func(t *testing.T) engine.Host { return contractProtocol2Node(t, sock) })
	})
}

// protocol2Routes is the frozen Docker route allowlist shipped in protocol 2 (v3.0.0), matching
// fingerprintRoutes[2] in internal/nodeproto/fingerprint_test.go. Keeping this list independent of nodeproto.Routes
// ensures any future protocol 3+ route added to nodeproto.Routes is still rejected by the protocol 2 fixture.
func protocol2Routes() []nodeproto.Route {
	return []nodeproto.Route{
		{Method: "GET", Path: []string{"version"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"info"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"system", "df"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"events"}, Query: []string{"since", "until", "filters"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "json"}, Query: []string{"all", "filters"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"networks"}, Query: []string{"filters"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"volumes"}, Query: []string{"filters"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"images", "json"}, Query: []string{"all"}, Scope: nodeproto.ScopeRead},
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Scope: nodeproto.ScopeContainer},
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "stats"}, Query: []string{"stream", "one-shot"}, Scope: nodeproto.ScopeContainer},
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "logs"}, Query: []string{"stdout", "stderr", "timestamps", "tail", "follow", "since"}, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "start"}, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "stop"}, Query: []string{"t"}, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "wait"}, Query: []string{"condition"}, Scope: nodeproto.ScopeContainer},
		{Method: "DELETE", Version: "v1.44", Path: []string{"containers", "{id}"}, Query: []string{"force"}, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "attach"}, Query: []string{"stream", "stdin", "stdout", "stderr"}, Upgrade: true, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "resize"}, Query: []string{"h", "w"}, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "exec"}, Scope: nodeproto.ScopeContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"exec", "{id}", "start"}, Upgrade: true, Scope: nodeproto.ScopeExec},
		{Method: "GET", Version: "v1.44", Path: []string{"exec", "{id}", "json"}, Scope: nodeproto.ScopeExec},
		{Method: "POST", Version: "v1.44", Path: []string{"exec", "{id}", "resize"}, Query: []string{"h", "w"}, Scope: nodeproto.ScopeExec},
		{Method: "GET", Version: "v1.44", Path: []string{"networks", "{id}"}, Scope: nodeproto.ScopeNetwork},
		{Method: "GET", Version: "v1.44", Path: []string{"volumes", "{id}"}, Scope: nodeproto.ScopeVolume},
		{Method: "DELETE", Version: "v1.44", Path: []string{"volumes", "{id}"}, Scope: nodeproto.ScopeVolume},
		{Method: "GET", Version: "v1.44", Path: []string{"images", "{id}", "json"}, Scope: nodeproto.ScopeImage},
		{Method: "GET", Version: "v1.48", Path: []string{"images", "{id}", "json"}, Query: []string{"manifests"}, Scope: nodeproto.ScopeImage},
		{Method: "DELETE", Version: "v1.44", Path: []string{"images", "{id}"}, Scope: nodeproto.ScopeImage},
		{Method: "GET", Version: "v1.44", Path: []string{"distribution", "{id}", "json"}, Scope: nodeproto.ScopeImage},
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "create"}, Query: []string{"name"}, Scope: nodeproto.ScopeCreateContainer},
		{Method: "POST", Version: "v1.44", Path: []string{"volumes", "create"}, Scope: nodeproto.ScopeCreateVolume},
		{Method: "POST", Version: "v1.44", Path: []string{"images", "create"}, Query: []string{"fromImage", "fromSrc", "repo", "tag", "changes"}, Scope: nodeproto.ScopeImageImport},
	}
}

// protocol2NodeHandler wraps a node.Handler built with protocol2Routes() so it behaves as a shipped protocol 2 node:
// HelloPath reports protocol 2 and TrivyPath is treated as an unknown route (403 route after authentication).
func protocol2NodeHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == nodeproto.TrivyPath {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/v1.44/protocol2-absent"
			r2.URL.RawPath = ""
			h.ServeHTTP(w, r2)
			return
		}
		if r.Method == http.MethodGet && r.URL.EscapedPath() == nodeproto.HelloPath && r.URL.RawQuery == "" {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				for k, vs := range rec.Header() {
					w.Header()[k] = vs
				}
				w.WriteHeader(rec.Code)
				w.Write(rec.Body.Bytes()) //nolint:errcheck // Test wrapper forwards response bytes.
				return
			}
			var hello nodeproto.Hello
			if err := json.Unmarshal(rec.Body.Bytes(), &hello); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			hello.Protocol = 2
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(hello) //nolint:errcheck // Test wrapper writes hello JSON.
			return
		}
		h.ServeHTTP(w, r)
	})
}

type protocol2Cluster struct {
	engine.Cluster
	nodes []engine.Node
}

func (c protocol2Cluster) Nodes(context.Context) ([]engine.Node, error) {
	return slices.Clone(c.nodes), nil
}

// verifyProtocol2FixtureAndSelection runs the non-Docker half of TestRemoteHostOneProtocolBehind so the frozen
// protocol 2 allowlist, protocol 2 host selection and capability boundaries are always verified even without a live
// Docker daemon.
func verifyProtocol2FixtureAndSelection(t *testing.T) {
	t.Helper()
	routes := protocol2Routes()
	allow, err := nodeproto.NewAllowlist(routes)
	if err != nil {
		t.Fatalf("frozen protocol 2 allowlist invalid: %v", err)
	}
	if _, _, ok := allow.Match(http.MethodGet, "/v1.44/networks/p2-net", "", false); !ok {
		t.Fatal("frozen protocol 2 allowlist rejected LocalNetwork route")
	}
	if _, _, ok := allow.Match(http.MethodGet, "/v1.44/swarm", "", false); ok {
		t.Fatal("frozen protocol 2 allowlist accepted disallowed /v1.44/swarm route")
	}

	dockerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.44/info":
			io.WriteString(w, `{"Swarm":{"NodeID":"nodep2"}}`) //nolint:errcheck // Test fake Docker response.
		case "/v1.44/networks/p2-net":
			io.WriteString(w, `{"Id":"net1","Name":"p2-net","Driver":"bridge","Scope":"local"}`) //nolint:errcheck // Test fake Docker response.
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(dockerSrv.Close)

	token := make([]byte, 32)
	rand.Read(token) //nolint:errcheck // crypto/rand.Read never fails.
	dialDocker := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dockerSrv.Listener.Addr().String())
	}
	root := t.TempDir()
	f := node.File{Listen: "127.0.0.1:7711", DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(token)}
	inner, err := node.Handler(f, allow, dialDocker, allowHostSample{}, engine.Compose{Command: []string{root + "/no-compose"}}, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	p2Handler := protocol2NodeHandler(inner)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		p2Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	hs, err := engine.HostsOf("agent", map[string]engine.Host{"agent": localNodeHost{nodeID: "nodeagent"}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "nodep2", Token: token}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	engine.Assemble(protocol2Cluster{nodes: []engine.Node{
		{ID: "nodeagent", Hostname: "agent", Labels: map[string]string{"kedgr.server": "agent"}},
		{ID: "nodep2", Hostname: "p2", Labels: map[string]string{"kedgr.server": "p2"}},
	}}, hs)

	res := hs.Resolver()
	proto, err := res.Protocol(t.Context(), "p2")
	if err != nil || proto != 2 {
		t.Fatalf("Resolver.Protocol(p2) = %d, %v; want 2, nil", proto, err)
	}
	h, err := res.Host(t.Context(), "p2")
	if err != nil {
		t.Fatalf("Resolver.Host(p2) = %v; want protocol 2 host accepted", err)
	}
	netInfo, err := h.LocalNetwork(t.Context(), "p2-net")
	if err != nil || netInfo.ID != "net1" || netInfo.Driver != "bridge" || netInfo.Scope != "local" {
		t.Fatalf("LocalNetwork on protocol 2 fixture = %+v, %v", netInfo, err)
	}
	// RunCompose must reach the protocol 2 node's ComposePath (not be blocked locally by a behind-node refusal).
	_, _, composeErr := h.RunCompose(t.Context(), engine.ComposeRun{Project: "shop-test-db", Dir: t.TempDir(), Command: engine.ComposeDown{}, NoFiles: true})
	var se *engine.ServerError
	if errors.As(composeErr, &se) {
		t.Fatalf("RunCompose on protocol 2 returned ServerError %v, want request to reach node ComposePath", se)
	}
	if !slices.Contains(seen, "POST "+nodeproto.ComposePath) {
		t.Fatalf("protocol 2 node requests = %q, want POST %s", seen, nodeproto.ComposePath)
	}

	// TrivyReport must refuse protocol 2 without posting to TrivyPath.
	own := trivy.Ownership{Server: "p2", NodeID: "nodep2", Owners: []trivy.Owner{}}
	if _, _, err := hs.TrivyReport(t.Context(), "nodep2", own); !errors.Is(err, engine.ErrTrivyUnsupported) {
		t.Fatalf("TrivyReport on protocol 2 = %v, want ErrTrivyUnsupported", err)
	}
	if slices.Contains(seen, "POST "+nodeproto.TrivyPath) {
		t.Fatalf("TrivyReport posted to TrivyPath on a protocol 2 node: %q", seen)
	}

	// Direct authenticated request to TrivyPath on the protocol 2 fixture returns 403 route.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+nodeproto.TrivyPath, bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"route"`) {
		t.Fatalf("direct POST TrivyPath on protocol 2 fixture = %d %s, want 403 route", resp.StatusCode, body)
	}
}

// contractProtocol2Node serves the frozen protocol 2 handler over sock and selects its Host via engine.Hosts.Host.
func contractProtocol2Node(t *testing.T, sock string) engine.Host {
	t.Helper()
	allow, err := nodeproto.NewAllowlist(protocol2Routes())
	if err != nil {
		t.Fatal(err)
	}
	token := make([]byte, 32)
	rand.Read(token) //nolint:errcheck // crypto/rand.Read never fails.
	dialDocker := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", sock) }
	f := node.File{Listen: "127.0.0.1:7711", DockerSocket: sock, TokenDigest: nodeproto.TokenDigest(token)}
	inner, err := node.Handler(f, allow, dialDocker, allowHostSample{}, engine.Compose{Command: contractCompose()}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(protocol2NodeHandler(inner))
	t.Cleanup(srv.Close)
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	// Read the live daemon's Swarm node ID if it is in a Swarm, else use direct remote host with the frozen fixture.
	raw := newRawDocker(sock)
	code, b, err := raw.do("GET", "/v1.44/info", nil, nil)
	if err == nil && code == http.StatusOK {
		var info struct{ Swarm struct{ NodeID string } }
		if json.Unmarshal(b, &info) == nil && info.Swarm.NodeID != "" {
			hs, err := engine.HostsOf("agent", map[string]engine.Host{"agent": localNodeHost{nodeID: "contract-agent"}})
			if err != nil {
				t.Fatal(err)
			}
			hs.RegisterForTest(engine.Remote{NodeID: info.Swarm.NodeID, Token: token}, dial)
			engine.Assemble(protocol2Cluster{nodes: []engine.Node{
				{ID: "contract-agent", Hostname: "agent", Labels: map[string]string{"kedgr.server": "agent"}},
				{ID: info.Swarm.NodeID, Hostname: "p2", Labels: map[string]string{"kedgr.server": "p2"}},
			}}, hs)
			h, err := hs.Host(t.Context(), "p2")
			if err != nil {
				t.Fatalf("Hosts.Host(p2) over protocol 2 fixture: %v", err)
			}
			return h
		}
	}
	return engine.NewRemoteHostForTest(engine.Remote{NodeID: "contract", Token: token}, dial)
}

// contractNode serves node.Handler with routes over the daemon at sock and answers the remote Host that reaches it.
func contractNode(t *testing.T, sock string, routes []nodeproto.Route) engine.Host {
	t.Helper()
	allow, err := nodeproto.NewAllowlist(routes)
	if err != nil {
		t.Fatal(err)
	}
	token := make([]byte, 32)
	rand.Read(token) //nolint:errcheck // crypto/rand.Read never fails.
	dialDocker := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", sock) }
	f := node.File{Listen: "127.0.0.1:7711", DockerSocket: sock, TokenDigest: nodeproto.TokenDigest(token)}
	handler, err := node.Handler(f, allow, dialDocker, allowHostSample{}, engine.Compose{Command: contractCompose()}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	return engine.NewRemoteHostForTest(engine.Remote{NodeID: "contract", Token: token}, dial)
}

// TestHostContractCoversEveryMethod checks that the contract's steps name every Host method, and nothing else.
func TestHostContractCoversEveryMethod(t *testing.T) {
	covered := map[string]bool{}
	for _, s := range contractSteps() {
		for _, m := range s.methods {
			covered[m] = true
		}
	}
	host := reflect.TypeOf((*engine.Host)(nil)).Elem()
	want := map[string]bool{}
	for i := range host.NumMethod() {
		want[host.Method(i).Name] = true
	}
	if !maps.Equal(covered, want) {
		var missing, extra []string
		for m := range want {
			if !covered[m] {
				missing = append(missing, m)
			}
		}
		for m := range covered {
			if !want[m] {
				extra = append(extra, m)
			}
		}
		slices.Sort(missing)
		slices.Sort(extra)
		t.Errorf("the contract misses %v and names %v, which Host does not have", missing, extra)
	}
}

// contract is one run of the suite: the Host under test, its fixtures and the daemon they live on.
type contract struct {
	h        engine.Host
	docker   rawDocker
	ctx      context.Context
	project  string
	labels   map[string]string // Kedgr's scope labels and Compose's project and service labels
	started  time.Time
	volume   string
	network  string
	image    string // repo:tag of the imported image
	imageID  string
	registry string // KEDGR_TEST_REGISTRY, or ""
	run      string // a running container, with the volume mounted and a port published
	execID   string // an exec that ran in run and exited 0
	once     string // a container that read a line, echoed it and exited 3
}

// contractStep is one step of the suite: the Host methods it calls and what it checks. Steps run in order and share
// the fixtures earlier steps made.
type contractStep struct {
	methods []string
	run     func(t *testing.T, c *contract)
}

// contractEnvironment is the kedgr.environment label of everything the suite creates.
const contractEnvironment = "lab"

// newContract is a run of the suite on the daemon at sock, with a random project of its own. Its cleanup removes only
// what carries both of the run's labels, whether or not the steps got to remove it.
func newContract(t *testing.T, sock string) *contract {
	suffix := make([]byte, 4)
	rand.Read(suffix) //nolint:errcheck // crypto/rand.Read never fails.
	project := "ct" + hex.EncodeToString(suffix)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute) // a failure-only watchdog
	t.Cleanup(cancel)
	c := &contract{docker: newRawDocker(sock), ctx: ctx, project: project, started: time.Now().Add(-time.Second),
		labels: map[string]string{"kedgr.project": project, "kedgr.environment": contractEnvironment,
			"com.docker.compose.project": project, "com.docker.compose.service": "svc"},
		volume: project + "-data", network: project + "-net", image: project + "-img:v1",
		registry: os.Getenv("KEDGR_TEST_REGISTRY")}
	t.Cleanup(func() { c.docker.removeProject(t, project, contractEnvironment) })
	return c
}

// runHostContract runs every step against the Host that host answers.
func runHostContract(t *testing.T, host func(t *testing.T) engine.Host) {
	c := newContract(t, contractSocket(t))
	c.h = host(t)
	runContractSteps(contractSteps(), func(s contractStep) bool {
		return t.Run(strings.Join(s.methods, ","), func(t *testing.T) { s.run(t, c) })
	})
}

// runContractSteps runs the steps in order through run, which answers whether the step passed.
func runContractSteps(steps []contractStep, run func(contractStep) bool) {
	for _, s := range steps {
		if !run(s) {
			return
		}
	}
}

// owns reports whether the object a Docker inspect at path describes carries both of this run's labels, and the labels
// it carries: a container's and an image's are in its Config, a volume's at the top.
func (c *contract) owns(path string) (bool, map[string]string, error) {
	code, b, err := c.docker.do("GET", path, nil, nil)
	if err != nil || code != http.StatusOK {
		return false, nil, fmt.Errorf("inspect %s: %d %s %v", path, code, b, err)
	}
	var x struct {
		Labels map[string]string
		Config struct{ Labels map[string]string }
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return false, nil, err
	}
	labels := x.Labels
	if labels == nil {
		labels = x.Config.Labels
	}
	return labels["kedgr.project"] == c.project && labels["kedgr.environment"] == contractEnvironment, labels, nil
}

// own stops the step unless the object at path is this run's: a destructive step acts only on what this run made.
func (c *contract) own(t *testing.T, path string) {
	t.Helper()
	if ok, labels, err := c.owns(path); err != nil || !ok {
		t.Fatalf("not removing %s: it carries %v, not this run's labels (%v)", path, labels, err)
	}
}

func contractSteps() []contractStep {
	return slices.Concat(daemonSteps(), volumeSteps(), imageSteps(), containerSteps(), streamSteps(), composeSteps(), endSteps())
}

// contractComposeFile is a project of one service that labels what Compose makes with the run's labels, so the run's
// cleanup finds it, and stops at once.
const contractComposeFile = `services:
  svc:
    image: alpine:3.20
    pull_policy: never
    command: ["sleep", "300"]
    stop_signal: SIGKILL
    labels: {kedgr.project: "%[1]s", kedgr.environment: "%[2]s"}
networks:
  default:
    labels: {kedgr.project: "%[1]s", kedgr.environment: "%[2]s"}
`

// composeSteps runs one project's config, up, ps and down on the Host. The agent's own Host runs them in the run's
// directory; a node in its Compose root, from the files the remote Host ships. Both answer alike.
func composeSteps() []contractStep {
	return []contractStep{
		{[]string{"RunCompose"}, func(t *testing.T, c *contract) {
			dir := t.TempDir()
			if err := os.WriteFile(dir+"/compose.yaml", []byte(fmt.Sprintf(contractComposeFile, c.project, contractEnvironment)), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir+"/.env", nil, 0600); err != nil {
				t.Fatal(err)
			}
			run := func(command engine.ComposeCommand) []byte {
				t.Helper()
				out, stderr, err := c.h.RunCompose(c.ctx, engine.ComposeRun{Project: c.project, Dir: dir, Command: command})
				if err != nil {
					t.Fatalf("%T: %v: %s", command, err, stderr)
				}
				return out
			}
			var cfg struct {
				Services map[string]struct {
					Image string `json:"image"`
				} `json:"services"`
			}
			if out := run(engine.ComposeConfig{}); json.Unmarshal(out, &cfg) != nil || cfg.Services["svc"].Image != contractImage {
				t.Fatalf("config = %s", out)
			}
			run(engine.ComposeUp{Mode: engine.UpReplace})
			var ps struct{ Service, State string }
			if out := run(engine.ComposePS{}); json.Unmarshal(bytes.TrimSpace(out), &ps) != nil || ps.Service != "svc" || ps.State != "running" {
				t.Errorf("ps = %s, want svc running", out)
			}
			run(engine.ComposeDown{Volumes: true})
			if out := run(engine.ComposeConfig{}); len(out) == 0 {
				t.Error("config after down answered nothing")
			}
		}},
	}
}

func daemonSteps() []contractStep {
	return []contractStep{
		{[]string{"Info", "NodeID", "LoggingDriver", "Version", "DiskUsage"}, func(t *testing.T, c *contract) {
			info, err := c.h.Info(c.ctx)
			if err != nil || info.Name == "" || info.DockerRootDir == "" || info.LoggingDriver == "" {
				t.Fatalf("Info = %+v, %v", info, err)
			}
			id, err := c.h.NodeID(c.ctx)
			if info.Swarm.NodeID != "" && (err != nil || id != info.Swarm.NodeID) || info.Swarm.NodeID == "" && err == nil {
				t.Errorf("NodeID = %q, %v; Info's is %q", id, err, info.Swarm.NodeID)
			}
			if driver, err := c.h.LoggingDriver(c.ctx); err != nil || driver != info.LoggingDriver {
				t.Errorf("LoggingDriver = %q, %v, want %q", driver, err, info.LoggingDriver)
			}
			if v, err := c.h.Version(c.ctx); err != nil || v.APIVersion == "" || v.MinAPIVersion == "" {
				t.Errorf("Version = %+v, %v", v, err)
			}
			if _, err := c.h.DiskUsage(c.ctx); err != nil {
				t.Errorf("DiskUsage: %v", err)
			}
		}},
	}
}

func volumeSteps() []contractStep {
	return []contractStep{
		{[]string{"CreateVolume", "VolumeExists", "VolumeLabels", "InspectVolume", "ProjectVolumes"}, func(t *testing.T, c *contract) {
			if err := c.h.CreateVolume(c.ctx, c.volume, c.labels); err != nil {
				t.Fatal(err)
			}
			if ok, err := c.h.VolumeExists(c.ctx, c.volume); err != nil || !ok {
				t.Errorf("VolumeExists = %t, %v, want true", ok, err)
			}
			if ok, err := c.h.VolumeExists(c.ctx, c.project+"-absent"); err != nil || ok {
				t.Errorf("VolumeExists of an absent volume = %t, %v", ok, err)
			}
			if labels, ok, err := c.h.VolumeLabels(c.ctx, c.volume); err != nil || !ok || !maps.Equal(labels, c.labels) {
				t.Errorf("VolumeLabels = %v, %t, %v, want %v", labels, ok, err, c.labels)
			}
			if info, err := c.h.InspectVolume(c.ctx, c.volume); err != nil || info.Driver != "local" || !maps.Equal(info.Labels, c.labels) || info.CreatedAt == "" {
				t.Errorf("InspectVolume = %+v, %v", info, err)
			}
			if names, err := c.h.ProjectVolumes(c.ctx, c.project); err != nil || !slices.Equal(names, []string{c.volume}) {
				t.Errorf("ProjectVolumes = %v, %v, want [%s]", names, err, c.volume)
			}
		}},
		{[]string{"ProjectNetworks", "LocalNetwork"}, func(t *testing.T, c *contract) {
			c.docker.must(t, "POST", "/networks/create", map[string]any{"Name": c.network, "Labels": c.labels}, nil)
			if names, err := c.h.ProjectNetworks(c.ctx, c.project); err != nil || !slices.Equal(names, []string{c.network}) {
				t.Errorf("ProjectNetworks = %v, %v, want [%s]", names, err, c.network)
			}
			// A bridge network is the daemon's own, which a Compose project makes on its server.
			if n, err := c.h.LocalNetwork(c.ctx, c.network); err != nil || n.Name != c.network || n.Driver != "bridge" || n.Scope != "local" || n.ID == "" {
				t.Errorf("LocalNetwork = %+v, %v, want the bridge network %s", n, err, c.network)
			}
			var status *engine.StatusError
			if _, err := c.h.LocalNetwork(c.ctx, c.project+"-absent"); !errors.As(err, &status) || status.Code != 404 {
				t.Errorf("LocalNetwork of an absent network: %v, want a 404", err)
			}
		}},
	}
}

func imageSteps() []contractStep {
	return []contractStep{
		{[]string{"ImportImage", "InspectImage", "InspectImageContent", "InventoryImages"}, func(t *testing.T, c *contract) {
			repo, tag, _ := strings.Cut(c.image, ":")
			changes := []string{"LABEL kedgr.project=" + c.project, "LABEL kedgr.environment=" + contractEnvironment, `CMD ["/x"]`}
			if err := c.h.ImportImage(c.ctx, repo, tag, changes, contractArchive(t)); err != nil {
				t.Fatal(err)
			}
			img, err := c.h.InspectImage(c.ctx, c.image)
			if err != nil || !strings.HasPrefix(img.ID, "sha256:") {
				t.Fatalf("InspectImage = %+v, %v", img, err)
			}
			c.imageID = img.ID
			// The image carries both of this run's scope labels, as every other fixture does, so cleanup finds it by them.
			var inspect struct {
				Config struct{ Labels map[string]string }
			}
			c.docker.must(t, "GET", "/images/"+c.image+"/json", nil, &inspect)
			if got := inspect.Config.Labels; got["kedgr.project"] != c.project || got["kedgr.environment"] != c.labels["kedgr.environment"] {
				t.Errorf("image labels %v, want kedgr.project=%s and kedgr.environment=%s", got, c.project, c.labels["kedgr.environment"])
			}
			if content, err := c.h.InspectImageContent(c.ctx, c.image); err != nil || content.ID != img.ID || content.OS != "linux" {
				t.Errorf("InspectImageContent = %+v, %v, want %s", content, err, img.ID)
			}
			images, err := c.h.InventoryImages(c.ctx)
			if err != nil || !slices.ContainsFunc(images, func(i engine.InventoryImage) bool {
				return i.ID == img.ID && slices.Contains(i.RepoTags, c.image)
			}) {
				t.Errorf("InventoryImages: %v, without %s as %s", err, img.ID, c.image)
			}
		}},
		{[]string{"ResolveImage", "PullImage", "RemoveImageRef"}, func(t *testing.T, c *contract) {
			if c.registry == "" {
				t.Skip("KEDGR_TEST_REGISTRY is not set")
			}
			repo := c.registry + "/" + strings.Split(c.image, ":")[0]
			pushed := repo + ":v1"
			c.docker.push(t, c.image, repo, "v1")
			// The pushed tag is removed again, so the next pull is the Host's own.
			c.own(t, "/images/"+pushed+"/json")
			c.docker.must(t, "DELETE", "/images/"+pushed, nil, nil)
			digest, err := c.h.ResolveImage(c.ctx, pushed, nil)
			if err != nil || !strings.HasPrefix(digest, "sha256:") {
				t.Fatalf("ResolveImage = %q, %v", digest, err)
			}
			if err := c.h.PullImage(c.ctx, pushed, nil); err != nil {
				t.Fatal(err)
			}
			byDigest := repo + "@" + digest
			if img, err := c.h.InspectImage(c.ctx, byDigest); err != nil || img.ID != c.imageID || !slices.Contains(img.RepoDigests, byDigest) {
				t.Fatalf("InspectImage(%s) = %+v, %v, want %s", byDigest, img, err, c.imageID)
			}
			c.own(t, "/images/"+byDigest+"/json")
			if err := c.h.RemoveImageRef(c.ctx, byDigest); err != nil {
				t.Fatal(err)
			}
			if _, err := c.h.InspectImage(c.ctx, byDigest); !isStatus(err, http.StatusNotFound) {
				t.Errorf("InspectImage after RemoveImageRef: %v, want 404", err)
			}
		}},
	}
}

// contractArchive is a root filesystem of one file, /x, for ImportImage.
func contractArchive(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "x", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// spec is a container create body for alpine running cmd, with this run's labels and extra merged into it.
func (c *contract) spec(t *testing.T, cmd []string, extra map[string]any) json.RawMessage {
	t.Helper()
	s := map[string]any{"Image": contractImage, "Cmd": cmd, "Labels": c.labels}
	maps.Copy(s, extra)
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// stdinSpec is what a container whose input is attached needs.
func stdinSpec(tty bool) map[string]any {
	return map[string]any{"Tty": tty, "OpenStdin": true, "StdinOnce": true, "AttachStdin": true, "AttachStdout": true, "AttachStderr": true}
}

func containerSteps() []contractStep {
	return []contractStep{
		{[]string{"CreateContainer", "StartContainer", "InspectContainer", "InspectContainerHealth", "InspectContainerDetail", "DiagnoseContainer", "ContainerEnv"}, func(t *testing.T, c *contract) {
			spec := c.spec(t, []string{"sleep", "600"}, map[string]any{"Env": []string{"CONTRACT=yes"}, "ExposedPorts": map[string]any{"80/tcp": map[string]any{}},
				"HostConfig": map[string]any{"Mounts": []any{map[string]any{"Type": "volume", "Source": c.volume, "Target": "/data"}},
					"PortBindings": map[string]any{"80/tcp": []any{map[string]any{"HostIp": "127.0.0.1", "HostPort": ""}}}}})
			id, err := c.h.CreateContainer(c.ctx, c.project+"-run", spec)
			if err != nil {
				t.Fatal(err)
			}
			c.run = id
			created := &api.Replica{ContainerID: id}
			if err := c.h.FillReplicaDetails(c.ctx, []*api.Replica{created}); err != nil || created.StartedAt != nil {
				t.Errorf("FillReplicaDetails before start = %+v, %v, want nil StartedAt", created, err)
			}
			if err := c.h.StartContainer(c.ctx, id); err != nil {
				t.Fatal(err)
			}
			if s, err := c.h.InspectContainer(c.ctx, id); err != nil || s.ID != id || !s.Running || s.State != "running" || s.Labels["kedgr.project"] != c.project {
				t.Errorf("InspectContainer = %+v, %v", s, err)
			}
			if health, err := c.h.InspectContainerHealth(c.ctx, id); err != nil || health != "none" {
				t.Errorf("InspectContainerHealth = %q, %v, want none", health, err)
			}
			if d, err := c.h.InspectContainerDetail(c.ctx, id); err != nil || d.ID != id || !d.Running || len(d.Ports["80/tcp"]) == 0 {
				t.Errorf("InspectContainerDetail = %+v, %v", d, err)
			}
			if d, err := c.h.DiagnoseContainer(c.ctx, id); err != nil || !d.Running || d.State != "running" || d.Health != "" {
				t.Errorf("DiagnoseContainer = %+v, %v", d, err)
			}
			if env, err := c.h.ContainerEnv(c.ctx, id); err != nil || !slices.Contains(env, "CONTRACT=yes") {
				t.Errorf("ContainerEnv = %v, %v", env, err)
			}
		}},
		{[]string{"Stats", "Containers", "InventoryContainers", "ComposeContainers", "ComposeContainerImages", "ReplicaInventory", "FillReplicaDetails", "PublishedPorts"}, func(t *testing.T, c *contract) {
			if s, err := c.h.Stats(c.ctx, c.run); err != nil || s.MemoryLimit == 0 {
				t.Errorf("Stats = %+v, %v", s, err)
			}
			if refs, err := c.h.Containers(c.ctx); err != nil || !slices.ContainsFunc(refs, func(r metrics.ContainerRef) bool { return r.ID == c.run }) {
				t.Errorf("Containers: %v, without %s", err, c.run)
			}
			if cs, err := c.h.InventoryContainers(c.ctx); err != nil || !slices.ContainsFunc(cs, func(x engine.InventoryContainer) bool {
				return x.ID == c.run && x.State == "running" && x.Labels["kedgr.project"] == c.project
			}) {
				t.Errorf("InventoryContainers: %v, without %s", err, c.run)
			}
			cs, err := c.h.ComposeContainers(c.ctx, c.project)
			if err != nil || len(cs) != 1 || cs[0].ID != c.run || cs[0].Service != "svc" || cs[0].State != "running" || !slices.Equal(cs[0].Volumes, []string{c.volume}) {
				t.Fatalf("ComposeContainers = %+v, %v", cs, err)
			}
			if images, err := c.h.ComposeContainerImages(c.ctx, cs); err != nil || len(images) != 1 || images[0].Image != contractImage {
				t.Errorf("ComposeContainerImages = %+v, %v", images, err)
			}
			inv, err := c.h.ReplicaInventory(c.ctx)
			i := slices.IndexFunc(inv.Compose, func(a api.App) bool { return a.Ref.Name == c.project })
			if err != nil || i < 0 || len(inv.Compose[i].Roles) != 1 || len(inv.Compose[i].Roles[0].Replicas) != 1 || inv.Compose[i].Roles[0].Replicas[0].ContainerID != c.run {
				t.Errorf("ReplicaInventory = %+v, %v, want %s's one replica", inv, err, c.project)
			}
			replica := &api.Replica{ContainerID: c.run}
			if err := c.h.FillReplicaDetails(c.ctx, []*api.Replica{replica}); err != nil || replica.Health != "none" || replica.RestartCount == nil || *replica.RestartCount != 0 || replica.StartedAt == nil || replica.StartedAt.IsZero() {
				t.Errorf("FillReplicaDetails = %+v, %v", replica, err)
			}
			d, err := c.h.InspectContainerDetail(c.ctx, c.run)
			if err != nil || len(d.Ports["80/tcp"]) == 0 {
				t.Fatalf("InspectContainerDetail = %+v, %v", d, err)
			}
			port := d.Ports["80/tcp"][0].HostPort
			if ports, err := c.h.PublishedPorts(c.ctx); err != nil || !slices.ContainsFunc(ports, func(p engine.PublishedPort) bool {
				return p.IP == "127.0.0.1" && fmt.Sprint(p.PublicPort) == port && p.Container == c.project+"-run" && p.Image == "alpine"
			}) {
				t.Errorf("PublishedPorts = %+v, %v, without 127.0.0.1:%s (%s alpine)", ports, err, port, c.project+"-run")
			}
		}},
		{[]string{"Exec", "ExecDiscard", "ExecStream", "ExecExitCode", "ExecRunning"}, func(t *testing.T, c *contract) {
			// The container's own output, which the log steps read, is written by this exec, which has ended when Exec returns.
			res, err := c.h.Exec(c.ctx, c.run, []string{"sh", "-c", "echo out-line > /proc/1/fd/1; echo err-line > /proc/1/fd/2; echo hi"})
			if err != nil || res.ExitCode != 0 || !bytes.Contains(res.Output, []byte("hi")) {
				t.Fatalf("Exec = %+v, %v", res, err)
			}
			if code, err := c.h.ExecDiscard(c.ctx, c.run, []string{"sh", "-c", "exit 2"}); err != nil || code != 2 {
				t.Errorf("ExecDiscard = %d, %v, want 2", code, err)
			}
			var out bytes.Buffer
			code, _, execID, err := c.h.ExecStream(c.ctx, c.run, []string{"cat"}, strings.NewReader("abc"), &out, 1024)
			if err != nil || code != 0 || out.String() != "abc" || execID == "" {
				t.Fatalf("ExecStream = %d, %q, %q, %v", code, out.String(), execID, err)
			}
			c.execID = execID
			if code, err := c.h.ExecExitCode(c.ctx, execID); err != nil || code != 0 {
				t.Errorf("ExecExitCode = %d, %v", code, err)
			}
			if running, err := c.h.ExecRunning(c.ctx, execID); err != nil || running {
				t.Errorf("ExecRunning = %t, %v", running, err)
			}
		}},
		{[]string{"Open", "LogTail", "ContainerLogs"}, func(t *testing.T, c *contract) {
			rc, tty, err := c.h.Open(c.ctx, c.run, logs.OpenOptions{Tail: 100})
			if err != nil || tty {
				t.Fatalf("Open = %t, %v", tty, err)
			}
			var stdout, stderr bytes.Buffer
			err = engine.Demux(rc, &stdout, &stderr)
			rc.Close() //nolint:errcheck // The read above determines the result.
			if err != nil || !strings.Contains(stdout.String(), " out-line") || !strings.Contains(stderr.String(), " err-line") {
				t.Errorf("Open: %q, %q, %v", stdout.String(), stderr.String(), err)
			}
			follow, _, err := c.h.Open(c.ctx, c.run, logs.OpenOptions{Tail: 10, Follow: true})
			if err != nil {
				t.Fatal(err)
			}
			seen, err := readUntil(follow, "out-line")
			follow.Close() //nolint:errcheck // The read above determines the result.
			if err != nil {
				t.Errorf("Open with follow: %q, %v", seen, err)
			}
			if tail, _, err := c.h.LogTail(c.ctx, c.run, 10, 4096); err != nil || !strings.Contains(tail, " stdout out-line") || !strings.Contains(tail, " stderr err-line") {
				t.Errorf("LogTail = %q, %v", tail, err)
			}
			if out, err := c.h.ContainerLogs(c.ctx, c.run); err != nil || !bytes.Contains(out, []byte("out-line")) {
				t.Errorf("ContainerLogs = %q, %v", out, err)
			}
			c.followSilent(t)
		}},
	}
}

// followSilent follows the logs of a container that prints nothing. Docker answers the request before any output, so the
// Open returns at once: a Host whose wait for the answer is bounded (a remote one, at the node's header timeout) does not
// cut the follow of a quiet container. The raw request checks the daemon itself; both log when the answer came.
func (c *contract) followSilent(t *testing.T) {
	t.Helper()
	spec := c.spec(t, []string{"sleep", "600"}, nil)
	asked := time.Now()
	id, err := c.h.CreateContainer(c.ctx, c.project+"-silent", spec)
	if err != nil {
		t.Fatalf("CreateContainer (silent) after %v: %v", time.Since(asked), err)
	}
	asked = time.Now()
	if err = c.h.StartContainer(c.ctx, id); err != nil {
		t.Fatalf("StartContainer (silent) after %v: %v", time.Since(asked), err)
	}
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://docker/v1.44/containers/"+id+"/logs?follow=1&stdout=1&stderr=1&tail=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	asked = time.Now()
	resp, err := c.docker.c.Do(req)
	if err != nil {
		t.Fatalf("raw follow of a silent container: %v", err)
	}
	t.Logf("the daemon answered a follow of a silent container after %v with %d", time.Since(asked), resp.StatusCode)
	resp.Body.Close() //nolint:errcheck // The status was all the check needed.
	if resp.StatusCode != http.StatusOK {
		t.Errorf("raw follow of a silent container: %d", resp.StatusCode)
	}
	asked = time.Now()
	follow, _, err := c.h.Open(ctx, id, logs.OpenOptions{Tail: 0, Follow: true})
	if err != nil {
		t.Fatalf("Open with follow of a silent container: %v", err)
	}
	t.Logf("Open with follow of a silent container returned after %v", time.Since(asked))
	follow.Close() //nolint:errcheck // Open's answer was all the check needed.
}

// readUntil reads r until what it read holds want, and answers what it read. A stream that ends first is an error.
func readUntil(r io.Reader, want string) (string, error) {
	var seen []byte
	buf := make([]byte, 4096)
	for !bytes.Contains(seen, []byte(want)) {
		n, err := r.Read(buf)
		seen = append(seen, buf[:n]...)
		if err != nil && !bytes.Contains(seen, []byte(want)) {
			return string(seen), err
		}
	}
	return string(seen), nil
}

func streamSteps() []contractStep {
	return []contractStep{
		{[]string{"StartExecSession", "ResizeExec"}, func(t *testing.T, c *contract) {
			s, execID, err := c.h.StartExecSession(c.ctx, c.run, []string{"sh", "-c", "read l; stty size"}, true)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close() //nolint:errcheck // The read below determines the result.
			if err := c.h.ResizeExec(c.ctx, execID, 33, 77); err != nil {
				t.Fatal(err)
			}
			// The command reads its size only after this line, which is sent once the resize is done.
			if _, err := io.WriteString(s, "\n"); err != nil {
				t.Fatal(err)
			}
			if out, err := io.ReadAll(s); !bytes.Contains(out, []byte("33 77")) {
				t.Errorf("exec session output %q, %v, want 33 77", out, err)
			}
		}},
		{[]string{"AttachSession", "ResizeContainer", "WaitContainer"}, func(t *testing.T, c *contract) {
			id, err := c.h.CreateContainer(c.ctx, c.project+"-tty", c.spec(t, []string{"sh"}, stdinSpec(true)))
			if err != nil {
				t.Fatal(err)
			}
			s, err := c.h.AttachSession(c.ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close() //nolint:errcheck // The read below determines the result.
			if err := c.h.StartContainer(c.ctx, id); err != nil {
				t.Fatal(err)
			}
			if err := c.h.ResizeContainer(c.ctx, id, 40, 100); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(s, "stty size; exit 4\n"); err != nil {
				t.Fatal(err)
			}
			if out, err := io.ReadAll(s); !bytes.Contains(out, []byte("40 100")) {
				t.Errorf("attach session output %q, %v, want 40 100", out, err)
			}
			if code, err := c.h.WaitContainer(c.ctx, id); err != nil || code != 4 {
				t.Errorf("WaitContainer = %d, %v, want 4", code, err)
			}
		}},
		{[]string{"AttachStream", "LastContainerExitCode"}, func(t *testing.T, c *contract) {
			id, err := c.h.CreateContainer(c.ctx, c.project+"-once", c.spec(t, []string{"sh", "-c", "read l; echo got:$l; echo e >&2; exit 3"}, stdinSpec(false)))
			if err != nil {
				t.Fatal(err)
			}
			c.once = id
			var out bytes.Buffer
			tail, inErr, err := c.h.AttachStream(c.ctx, id, strings.NewReader("x\n"), &out, 1024, func() error { return c.h.StartContainer(c.ctx, id) })
			if err != nil || inErr != nil || out.String() != "got:x\n" || tail != "e\n" {
				t.Fatalf("AttachStream = %q, %q, %v, %v", out.String(), tail, inErr, err)
			}
			if code, err := c.h.WaitContainer(c.ctx, id); err != nil || code != 3 {
				t.Fatalf("WaitContainer = %d, %v, want 3", code, err)
			}
			// The die event was sent before the wait ended, so it is in the window that ends now.
			if code, ok, err := c.h.LastContainerExitCode(c.ctx, id, c.started, time.Now()); err != nil || !ok || code != 3 {
				t.Errorf("LastContainerExitCode = %d, %t, %v, want 3", code, ok, err)
			}
		}},
		{[]string{"Attach"}, func(t *testing.T, c *contract) {
			id, err := c.h.CreateContainer(c.ctx, c.project+"-attach", c.spec(t, []string{"sh", "-c", "read l; echo got:$l; echo e >&2"}, stdinSpec(false)))
			if err != nil {
				t.Fatal(err)
			}
			out, in, stderr, err := c.h.Attach(c.ctx, id, true)
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close() //nolint:errcheck // The read below determines the result.
			if err := c.h.StartContainer(c.ctx, id); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(in, "y\n"); err != nil {
				t.Fatal(err)
			}
			if err := in.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(out); err != nil || string(got) != "got:y\n" || stderr.String() != "e\n" {
				t.Errorf("Attach: %q, stderr %q, %v", got, stderr.String(), err)
			}
		}},
		{[]string{"Events"}, func(t *testing.T, c *contract) {
			s, err := c.h.Events(c.ctx, c.started, engine.EventFilter{Types: []string{"container"}, Actions: []string{"die"}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close() //nolint:errcheck // The reads below determine the result.
			// The once container died earlier in this run, so the replay from the run's start holds its die event.
			for {
				ev, err := s.Next()
				if err != nil {
					t.Fatalf("Events ended before the die of %s: %v", c.once, err)
				}
				if ev.ID == c.once {
					if ev.Type != "container" || ev.Action != "die" || ev.Attributes["exitCode"] != "3" {
						t.Errorf("event %+v, want the die of %s with exit code 3", ev, c.once)
					}
					return
				}
			}
		}},
	}
}

func endSteps() []contractStep {
	return []contractStep{
		{[]string{"StopContainer", "RemoveContainer"}, func(t *testing.T, c *contract) {
			c.own(t, "/containers/"+c.run+"/json")
			if err := c.h.StopContainer(c.ctx, c.run, 1); err != nil {
				t.Fatal(err)
			}
			if s, err := c.h.InspectContainer(c.ctx, c.run); err != nil || s.Running {
				t.Errorf("InspectContainer after StopContainer = %+v, %v", s, err)
			}
			if err := c.h.RemoveContainer(c.ctx, c.run); err != nil {
				t.Fatal(err)
			}
			if _, err := c.h.InspectContainer(c.ctx, c.run); !isStatus(err, http.StatusNotFound) {
				t.Errorf("InspectContainer after RemoveContainer: %v, want 404", err)
			}
		}},
		{[]string{"RemoveVolume"}, func(t *testing.T, c *contract) {
			c.own(t, "/volumes/"+c.volume)
			if err := c.h.RemoveVolume(c.ctx, c.volume); err != nil {
				t.Fatal(err)
			}
			if ok, err := c.h.VolumeExists(c.ctx, c.volume); err != nil || ok {
				t.Errorf("VolumeExists after RemoveVolume = %t, %v", ok, err)
			}
		}},
		{[]string{"RemoveUnusedImage"}, func(t *testing.T, c *contract) {
			c.own(t, "/images/"+c.image+"/json")
			if err := c.h.RemoveUnusedImage(c.ctx, c.image); err != nil {
				t.Fatal(err)
			}
			if _, err := c.h.InspectImage(c.ctx, c.image); !isStatus(err, http.StatusNotFound) {
				t.Errorf("InspectImage after RemoveUnusedImage: %v, want 404", err)
			}
		}},
	}
}

func isStatus(err error, code int) bool {
	var status *engine.StatusError
	return errors.As(err, &status) && status.Code == code
}

// rawDocker sends the suite's own requests to the daemon: the fixtures no Host method makes, and cleanup.
type rawDocker struct{ c *http.Client }

func newRawDocker(sock string) rawDocker {
	return rawDocker{c: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}}
}

// do sends one request and answers its status and body.
func (d rawDocker) do(method, path string, body any, header http.Header) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // a failure-only watchdog
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://docker/v1.44"+path, r)
	if err != nil {
		return 0, nil, err
	}
	maps.Copy(req.Header, header)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // The read determines the result.
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, out, err
}

// must sends one request that must succeed, and decodes its answer into out when out is not nil.
func (d rawDocker) must(t *testing.T, method, path string, body, out any) {
	t.Helper()
	code, b, err := d.do(method, path, body, nil)
	if err != nil || code/100 != 2 {
		t.Fatalf("%s %s: %d %s %v", method, path, code, b, err)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
}

// push tags image as repo:tag and pushes it to repo's registry.
func (d rawDocker) push(t *testing.T, image, repo, tag string) {
	t.Helper()
	d.must(t, "POST", "/images/"+image+"/tag?"+url.Values{"repo": {repo}, "tag": {tag}}.Encode(), nil, nil)
	auth := http.Header{"X-Registry-Auth": {base64.URLEncoding.EncodeToString([]byte("{}"))}}
	code, b, err := d.do("POST", "/images/"+repo+"/push?"+url.Values{"tag": {tag}}.Encode(), nil, auth)
	if err != nil || code != http.StatusOK || bytes.Contains(b, []byte(`"error"`)) {
		t.Fatalf("push %s:%s: %d %s %v", repo, tag, code, b, err)
	}
}

// removeProject removes every container, volume, network and image that carries both labels kedgr.project=project and
// kedgr.environment=environment.
func (d rawDocker) removeProject(t *testing.T, project, environment string) {
	filters, err := json.Marshal(map[string][]string{"label": {"kedgr.project=" + project, "kedgr.environment=" + environment}})
	if err != nil {
		t.Error(err)
		return
	}
	q := url.Values{"filters": {string(filters)}}.Encode()
	remove := func(list, remove string, names func([]byte) ([]string, error)) {
		code, b, err := d.do("GET", list+q, nil, nil)
		if err != nil || code != http.StatusOK {
			t.Errorf("cleanup list %s: %d %s %v", list, code, b, err)
			return
		}
		ids, err := names(b)
		if err != nil {
			t.Errorf("cleanup list %s: %v", list, err)
			return
		}
		for _, id := range ids {
			if code, b, err := d.do("DELETE", fmt.Sprintf(remove, id), nil, nil); err != nil || code/100 != 2 && code != http.StatusNotFound {
				t.Errorf("cleanup %s: %d %s %v", id, code, b, err)
			}
		}
	}
	ids := func(b []byte) ([]string, error) {
		var xs []struct {
			ID string `json:"Id"`
		}
		err := json.Unmarshal(b, &xs)
		out := make([]string, 0, len(xs))
		for _, x := range xs {
			out = append(out, x.ID)
		}
		return out, err
	}
	remove("/containers/json?all=1&", "/containers/%s?force=1", ids)
	remove("/volumes?", "/volumes/%s", func(b []byte) ([]string, error) {
		var x struct{ Volumes []struct{ Name string } }
		err := json.Unmarshal(b, &x)
		out := make([]string, 0, len(x.Volumes))
		for _, v := range x.Volumes {
			out = append(out, v.Name)
		}
		return out, err
	})
	remove("/networks?", "/networks/%s", ids)
	remove("/images/json?", "/images/%s?force=1", ids)
}
