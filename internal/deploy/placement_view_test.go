package deploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/backup"
	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
)

// countedCluster is a Swarm manager whose node list is nodes. It counts its reads of the list. productionPlacement
// registers no kedgr node for a node in unregistered, and the kedgr node of one in down refuses its hello.
type countedCluster struct {
	engine.Cluster
	nodes        []engine.Node
	unregistered map[string]bool
	down         map[string]bool
	failNodes    func() error // when set, a node list ends with its error
	mu           sync.Mutex
	reads        int
}

func (c *countedCluster) Nodes(context.Context) ([]engine.Node, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	if c.failNodes != nil {
		return nil, c.failNodes()
	}
	return c.nodes, nil
}

func (c *countedCluster) listed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// agentNodeHost is the agent's daemon on node n1. It has no volumes.
type agentNodeHost struct{ engine.Host }

func (agentNodeHost) NodeID(context.Context) (string, error)             { return "n1", nil }
func (agentNodeHost) VolumeExists(context.Context, string) (bool, error) { return false, nil }

// fakeNode is a registered server's kedgr node: it answers its hello for nodeID, and a volume inspect with the answer
// volumes gives that volume, or 404. It counts the hellos it answers. Teardown closes release, which ends every answer
// that holds its connection.
type fakeNode struct {
	mu      sync.Mutex
	hellos  int
	down    bool
	volumes map[string]nodeAnswer
	release chan struct{}
}

func newFakeNode(t *testing.T) *fakeNode {
	f := &fakeNode{release: make(chan struct{})}
	t.Cleanup(func() { close(f.release) })
	return f
}

// nodeAnswer is a node's HTTP answer: its status and body. A dropping answer first calls before, if set, then closes the
// connection with no answer at all. A raw answer writes raw on the connection, then closes it, or with hold keeps it open
// until the agent closes it or teardown releases it. bodyRead, if set, runs on the agent's side when it starts to read the
// body of a raw answer whose headers end with bodyMarker; an error it returns is what that read fails with. arrived, if
// set, runs on the agent's side right after the read that returns bodyMarker, before the agent sees those bytes.
type nodeAnswer struct {
	status   int
	body     string
	drop     bool
	before   func()
	raw      string
	hold     bool
	bodyRead func() error
	arrived  func()
}

// bodyMarker ends the headers of a raw answer whose body read bodyRead marks.
const bodyMarker = "X-Test-Body: next\r\n\r\n"

// bodyReadConn is the agent's connection to a fake node. The read that first returns bodyMarker runs arrived, if set,
// before it returns; the next read, the agent's first read of the body, first runs onBody, if set, and fails with its
// error, if any.
type bodyReadConn struct {
	net.Conn
	tail    []byte
	armed   bool
	onBody  func() error
	arrived func()
}

func (c *bodyReadConn) Read(p []byte) (int, error) {
	if c.armed && c.onBody != nil {
		c.armed = false
		if err := c.onBody(); err != nil {
			c.Close() //nolint:errcheck // The agent reads the error onBody gave.
			return 0, err
		}
	}
	n, err := c.Conn.Read(p)
	c.tail = append(c.tail, p[:n]...)
	if bytes.Contains(c.tail, []byte(bodyMarker)) {
		c.armed, c.tail = true, nil
		if c.arrived != nil {
			c.arrived()
			c.arrived = nil
		}
	}
	return n, err
}

// handler is the node's HTTP handler.
func (f *fakeNode) handler(nodeID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nodeproto.HelloPath {
			f.mu.Lock()
			f.hellos++
			f.mu.Unlock()
			if f.down {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			fmt.Fprintf(w, `{"protocol":%d,"node_id":%q}`, nodeproto.Protocol, nodeID) //nolint:errcheck // The agent's read determines the result.
			return
		}
		if _, name, ok := strings.Cut(r.URL.Path, "/volumes/"); ok {
			if a, ok := f.volumes[name]; ok && a.drop {
				if a.before != nil {
					a.before()
				}
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					conn.Close() //nolint:errcheck // The agent sees the connection end with no answer either way.
				}
				return
			}
			if a, ok := f.volumes[name]; ok && a.raw != "" {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()      //nolint:errcheck // The agent's read of the raw answer determines the result.
				fmt.Fprint(conn, a.raw) //nolint:errcheck // The agent's read of the raw answer determines the result.
				if a.hold {
					closed := make(chan struct{})
					go func() {
						defer close(closed)
						io.Copy(io.Discard, conn) //nolint:errcheck // The agent closing the connection ends the hold either way.
					}()
					select {
					case <-closed:
					case <-f.release:
					}
				}
				return
			}
			if a, ok := f.volumes[name]; ok {
				w.WriteHeader(a.status)
				fmt.Fprint(w, a.body) //nolint:errcheck // The agent's read determines the result.
				return
			}
		}
		http.NotFound(w, r)
	})
}

func (f *fakeNode) serve(t *testing.T, nodeID string) netip.AddrPort {
	t.Helper()
	srv := httptest.NewServer(f.handler(nodeID))
	t.Cleanup(srv.Close)
	return netip.MustParseAddrPort(srv.Listener.Addr().String())
}

// servePipe serves the node on net.Pipe connections, which a synctest bubble can wait on, and returns their dial.
func (f *fakeNode) servePipe(t *testing.T, nodeID string) func(context.Context) (net.Conn, error) {
	t.Helper()
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: f.handler(nodeID)}
	served := make(chan struct{})
	go func() {
		defer close(served)
		srv.Serve(l) //nolint:errcheck // Close ends Serve; the test reads what the agent saw.
	}()
	t.Cleanup(func() {
		srv.Close() //nolint:errcheck // Closing the listener and its connections is all the test needs.
		<-served
	})
	return l.connect
}

// pipeListener is a net.Listener whose connections are net.Pipe ends.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) connect(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

func (f *fakeNode) answered() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hellos
}

func readyLabelled(id, hostname string, labels map[string]string) engine.Node {
	return engine.Node{ID: id, Hostname: hostname, Role: "worker", Availability: "active", State: "ready", Labels: labels}
}

// productionPlacement is a controller whose Hosts are the engine's own, over cluster: the agent's server a on node n1,
// and each other node registered with a fake kedgr node, which answers the volume inspects volumes gives it by node ID.
func productionPlacement(t *testing.T, cluster *countedCluster, volumes ...map[string]map[string]nodeAnswer) (*Controller, map[string]*fakeNode) {
	t.Helper()
	c, nodes := registeredNodes(t, cluster, false, volumes...)
	c.Store = openStore(t)
	return c, nodes
}

// pipePlacement is productionPlacement over net.Pipe connections and with no store, so it runs in a synctest bubble.
func pipePlacement(t *testing.T, cluster *countedCluster, volumes ...map[string]map[string]nodeAnswer) (*Controller, map[string]*fakeNode) {
	t.Helper()
	return registeredNodes(t, cluster, true, volumes...)
}

func registeredNodes(t *testing.T, cluster *countedCluster, pipes bool, volumes ...map[string]map[string]nodeAnswer) (*Controller, map[string]*fakeNode) {
	t.Helper()
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agentNodeHost{}})
	if err != nil {
		t.Fatal(err)
	}
	nodes := map[string]*fakeNode{}
	for _, n := range cluster.nodes {
		if n.ID == "n1" || cluster.unregistered[n.ID] {
			continue
		}
		node := newFakeNode(t)
		node.down = cluster.down[n.ID]
		nodes[n.ID] = node
		var onBody func() error
		var arrived func()
		for _, v := range volumes {
			node.volumes = v[n.ID]
			for _, a := range v[n.ID] {
				if a.bodyRead != nil {
					onBody = a.bodyRead
				}
				if a.arrived != nil {
					arrived = a.arrived
				}
			}
		}
		var addr netip.AddrPort
		var dial func(context.Context) (net.Conn, error)
		if pipes {
			addr, dial = netip.MustParseAddrPort("127.0.0.1:1"), node.servePipe(t, n.ID)
		} else {
			addr = node.serve(t, n.ID)
		}
		if onBody != nil || arrived != nil {
			if dial == nil {
				dial = func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
				}
			}
			connect := dial
			dial = func(ctx context.Context) (net.Conn, error) {
				conn, err := connect(ctx)
				if err != nil {
					return nil, err
				}
				return &bodyReadConn{Conn: conn, onBody: onBody, arrived: arrived}, nil
			}
		}
		hs.RegisterForTest(engine.Remote{NodeID: n.ID, Address: addr, Token: []byte("node-token")}, dial)
	}
	e := engine.Assemble(cluster, hs)
	return &Controller{Engine: cluster, Hosts: EngineHosts(e.Hosts()), Environment: "test"}, nodes
}

// The constraint of a placement on a server, node.labels.kedgr.server==SERVER, must select that server's node and no
// other, compared as Swarm compares a label value, without case. The agent owns its server's name even when labelling
// its node failed, so a worker that carries the agent's name would otherwise take the agent's role.
func TestPlacementOnServerSelectsOnlyItsNode(t *testing.T) {
	const elsewhere = "app web: a node other than server a carries its kedgr.server label; remove the label there"
	const unlabelled = "app web: server a has no kedgr.server label; set it up with kedgr setup"
	for _, tc := range []struct {
		name          string
		agent, worker map[string]string
		refuse        string
	}{
		{"a worker labelled with the agent's name", nil, map[string]string{"kedgr.server": "a"}, elsewhere},
		{"the label on both, in another case", map[string]string{"kedgr.server": "a"}, map[string]string{"kedgr.server": "A"}, elsewhere},
		{"no node labelled", nil, map[string]string{"kedgr.server": "w2"}, unlabelled},
		{"only the agent's node labelled", map[string]string{"kedgr.server": "a"}, map[string]string{"kedgr.server": "w2"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cluster := &countedCluster{nodes: []engine.Node{readyLabelled("n1", "a", tc.agent), readyLabelled("n2", "w2", tc.worker)}}
			c, _ := productionPlacement(t, cluster)
			err := c.checkPlacement(context.Background(), placedManifest(onServer("a"), true), []string{"web"}, true)
			if tc.refuse == "" && err != nil || tc.refuse != "" && (err == nil || err.Error() != tc.refuse || !PublicMessage(tc.refuse)) {
				t.Fatalf("check: %v, want %q", err, tc.refuse)
			}
		})
	}
}

// A placement check reads the cluster's node list once, and asks each registered server's node for its hello at most
// once, however many volumes it scans.
func TestPlacementReadsTheClusterOnce(t *testing.T) {
	cluster := &countedCluster{nodes: []engine.Node{
		readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
		readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
		readyLabelled("n3", "c", map[string]string{"kedgr.server": "c"}),
	}}
	c, nodes := productionPlacement(t, cluster)
	if err := c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, "data:/data", "logs:/logs"), []string{"web"}, true); err != nil {
		t.Fatalf("check: %v", err)
	}
	if got := cluster.listed(); got != 1 {
		t.Errorf("the check listed the nodes %d times, want once", got)
	}
	for id, n := range nodes {
		if got := n.answered(); got > 1 {
			t.Errorf("node %s answered %d hellos, want at most one", id, got)
		}
	}
}

// A registered server's node refuses an unlabelled volume with its 403 scope fault, and the check reads that answer
// through the engine's own client: on the proposed server the volume is never mounted, on another server it may be the
// role's data. A 403 with any other fault is not a scope refusal, and stays the fixed failure.
func TestUnlabelledVolumesThroughTheEngineClient(t *testing.T) {
	const (
		here  = `app web: volume proj-test_data on server b was not created by Kedgr and may hold data; Kedgr will not mount it. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
		there = `app web: volume proj-test_data on server c was not created by Kedgr and may hold this app's data; Kedgr will not place the app on b. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
	)
	scope := nodeAnswer{status: http.StatusForbidden, body: `{"fault":"scope"}`}
	for _, tc := range []struct {
		name   string
		node   string
		answer nodeAnswer
		refuse string
	}{
		{"on the proposed server", "n2", scope, here},
		{"on another server", "n3", scope, there},
		{"another refusal", "n3", nodeAnswer{status: http.StatusForbidden, body: `{"fault":"route"}`}, errPlacementCheck.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cluster := &countedCluster{nodes: []engine.Node{
				readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
				readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
				readyLabelled("n3", "c", map[string]string{"kedgr.server": "c"}),
			}}
			c, _ := productionPlacement(t, cluster, map[string]map[string]nodeAnswer{tc.node: {"proj-test_data": tc.answer}})
			err := c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, "data:/data"), []string{"web"}, true)
			if err == nil || err.Error() != tc.refuse || !PublicMessage(tc.refuse) {
				t.Fatalf("check: %v, want %q", err, tc.refuse)
			}
		})
	}
}

// A server is unreachable only when no answer arrived: after its hello, a volume request dropped before its answer is
// "server c is unreachable". Once the answer began, any failure is the fixed "placement check failed": a body cut short,
// a connection reset while the body is read, a malformed status line, a body that is not the gzip it says, and a 500.
// A check whose context ends, before the answer or while it reads a refusal's body, is cancelled, not refused. A body cut
// short keeps the text and cause backup reports.
func TestVolumeRequestLostAfterHello(t *testing.T) {
	unreachable := func(err error) bool {
		return err != nil && err.Error() == "server c is unreachable" && PublicMessage(err.Error())
	}
	cancelled := func(err error) bool {
		_, hasReason := reason.From(err)
		var refusal Refusal
		return errors.Is(err, context.Canceled) && !errors.As(err, &refusal) && !hasReason
	}
	fixed := func(err error) bool { return err != nil && err.Error() == errPlacementCheck.Text() }
	const short = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"Name\":"
	for _, tc := range []struct {
		name   string
		answer func(cancel context.CancelFunc, read func(error) func() error) nodeAnswer
		want   func(error) bool
		body   bool
	}{
		{"the connection drops before its answer", func(context.CancelFunc, func(error) func() error) nodeAnswer {
			return nodeAnswer{drop: true}
		}, unreachable, false},
		{"the check is cancelled before its answer", func(cancel context.CancelFunc, _ func(error) func() error) nodeAnswer {
			return nodeAnswer{drop: true, before: cancel}
		}, cancelled, false},
		{"the body is cut short", func(context.CancelFunc, func(error) func() error) nodeAnswer {
			return nodeAnswer{raw: short}
		}, fixed, false},
		{"the connection is reset during the body", func(_ context.CancelFunc, read func(error) func() error) nodeAnswer {
			return nodeAnswer{raw: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n" + bodyMarker, hold: true,
				bodyRead: read(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET})}
		}, fixed, true},
		{"the status line is malformed", func(context.CancelFunc, func(error) func() error) nodeAnswer {
			return nodeAnswer{raw: "HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n"}
		}, fixed, false},
		{"the body is not the gzip it says", func(context.CancelFunc, func(error) func() error) nodeAnswer {
			return nodeAnswer{raw: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx"}
		}, fixed, false},
		{"the node fails", func(context.CancelFunc, func(error) func() error) nodeAnswer {
			return nodeAnswer{status: http.StatusInternalServerError, body: `{}`}
		}, fixed, false},
		{"the check is cancelled while it reads a refusal", func(cancel context.CancelFunc, read func(error) func() error) nodeAnswer {
			next := read(nil)
			return nodeAnswer{raw: "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 17\r\n" + bodyMarker, hold: true,
				bodyRead: func() error { cancel(); return next() }}
		}, cancelled, true},
		{"the check is cancelled as a complete refusal arrives", func(cancel context.CancelFunc, _ func(error) func() error) nodeAnswer {
			return nodeAnswer{raw: "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 17\r\n" + bodyMarker + `{"fault":"scope"}`,
				arrived: cancel}
		}, cancelled, false},
		{"the check is cancelled as a failure arrives", func(cancel context.CancelFunc, _ func(error) func() error) nodeAnswer {
			return nodeAnswer{raw: "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 2\r\n" + bodyMarker + `{}`,
				arrived: cancel}
		}, cancelled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				// A failure bound only: the bubble's clock moves when every goroutine waits, so this fires only if the
				// check would wait for good.
				var watchdog atomic.Bool
				defer time.AfterFunc(time.Hour, func() { watchdog.Store(true); cancel() }).Stop()
				var bodyReads atomic.Int32
				read := func(err error) func() error { return func() error { bodyReads.Add(1); return err } }
				cluster := &countedCluster{nodes: []engine.Node{
					readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
					readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
					readyLabelled("n3", "c", map[string]string{"kedgr.server": "c"}),
				}}
				c, nodes := pipePlacement(t, cluster, map[string]map[string]nodeAnswer{"n3": {"proj-test_data": tc.answer(cancel, read)}})
				err := c.checkPlacement(ctx, placedManifest(onServer("b"), true, "data:/data"), []string{"web"}, true)
				if watchdog.Load() {
					t.Fatal("the watchdog ended the check")
				}
				if !tc.want(err) {
					t.Fatalf("check: %v", err)
				}
				if got := bodyReads.Load(); tc.body != (got == 1) || got > 1 {
					t.Fatalf("the agent started %d body reads, want the row's one", got)
				}
				if got := nodes["n3"].answered(); got != 1 {
					t.Fatalf("node n3 answered %d hellos, want one before its volume request", got)
				}
				if tc.name != "the body is cut short" {
					return
				}
				h, err := c.hosts().Host(ctx, "c")
				if err != nil {
					t.Fatal(err)
				}
				_, err = (&backup.Archiver{Engine: h.(backup.ArchiverEngine)}).Archive(ctx, "proj-test_data", io.Discard)
				if err == nil || err.Error() != "volume lookup failed: unexpected EOF" || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("backup of the volume cut short: %v, want volume lookup failed: unexpected EOF", err)
				}
			})
		})
	}
}

// The volume scan needs a server name for every listed node: a node ServerNames cannot name, here a worker whose ID
// prefix and full ID are both other nodes' kedgr.server labels, is never asked, and could hold the role's only volume.
// The check fails closed instead, even when every named server answers that it has no such volume.
func TestVolumeScanNeedsEveryNodeNamed(t *testing.T) {
	const unnamed = "abcdefghijklmnop"
	cluster := &countedCluster{nodes: []engine.Node{
		readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
		readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
		readyLabelled("n3", "c", map[string]string{"kedgr.server": unnamed[:12]}),
		readyLabelled("n4", "d", map[string]string{"kedgr.server": unnamed}),
		readyLabelled(unnamed, "", nil),
	}}
	if names := engine.ServerNames("n1", "a", cluster.nodes); len(names) != 4 || names[unnamed] != "" {
		t.Fatalf("server names %v, want node %s unnamed", names, unnamed)
	}
	c, _ := productionPlacement(t, cluster)
	err := c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, "data:/data"), []string{"web"}, true)
	if errText(err) != errPlacementCheck.Text() {
		t.Fatalf("check: %v, want the fixed failure", err)
	}
}

// Swarm looks a constraint's label key up exactly and compares its value without case, and the check does the same:
// tier=DB is the only node tier==db selects, and its server's Host is asked like any other.
func TestPlacementMatchesLabelValuesAsSwarmDoes(t *testing.T) {
	place := placedManifest(onLabels(map[string]string{"tier": "db"}), false)
	c, e, _ := placementCluster(t)
	e.nodes[1].Labels["tier"] = "DB"
	delete(e.nodes[3].Labels, "tier")
	if state, opErr, planErr := deployPlaced(t, c, "mixed", place); planErr != nil || state != "succeeded" {
		t.Fatalf("a sole node labelled tier=DB: plan %v, deploy %s %q", planErr, state, opErr)
	}
	const refuse = "server b is unreachable"
	c, e, hs := placementCluster(t)
	e.nodes[1].Labels["tier"] = "DB"
	hs.faults["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
	if err := c.checkPlacement(context.Background(), place, []string{"web"}, true); err == nil || err.Error() != refuse {
		t.Fatalf("tier=DB on an unreachable server beside a reachable tier=db: %v, want %q", err, refuse)
	} else if r, ok := reason.From(err); !ok || r.Code() != reason.ServerUnreachable || r.Text() != refuse {
		t.Fatalf("reason = (%+v, %v), want ServerUnreachable", r, ok)
	}
}

func TestServerRefusalMapsEveryFaultAndRejectsUnknown(t *testing.T) {
	cases := []struct {
		name  string
		fault engine.ServerFault
		code  reason.Code
		want  string
	}{
		{"unreachable", engine.ServerUnreachable, reason.ServerUnreachable, "server worker.example is unreachable"},
		{"refused", engine.ServerRefused, reason.ServerNodeRefused, "server worker.example refused the agent's node token"},
		{"mismatch", engine.ServerMismatch, reason.ServerNodeMismatch, "server worker.example answers as another node"},
		{"unsupported", engine.ServerUnsupported, reason.ServerNodeUnsupported, "server worker.example runs a node this agent does not support"},
		{"unregistered", engine.ServerUnregistered, reason.ServerNodeUnregistered, "server worker.example has no kedgr node"},
		{"behind", engine.ServerBehind, reason.ServerNodeBehind, "server worker.example runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serverRefusal(&engine.ServerError{Server: "worker.example", Fault: tc.fault})
			r, ok := reason.From(err)
			if !ok || r.Code() != tc.code || r.Text() != tc.want {
				t.Fatalf("serverRefusal(%v) = (%+v, %v), want code=%q text=%q", tc.fault, r, ok, tc.code, tc.want)
			}
		})
	}
	t.Run("unknown fault falls back to placement check failed", func(t *testing.T) {
		err := serverRefusal(&engine.ServerError{Server: "worker.example", Fault: engine.ServerFault(99)})
		r, ok := reason.From(err)
		if !ok || r != reason.Fixed(reason.PlacementCheckFailed) {
			t.Fatalf("serverRefusal(unknown) = (%+v, %v), want PlacementCheckFailed", r, ok)
		}
		if strings.Contains(r.Text(), "worker.example") || strings.Contains(r.Text(), "reachable") {
			t.Fatalf("unknown fault leaked server or reachability text: %q", r.Text())
		}
	})
	t.Run("invalid server name falls back to placement check failed", func(t *testing.T) {
		err := serverRefusal(&engine.ServerError{Server: "bad server name", Fault: engine.ServerUnreachable})
		r, ok := reason.From(err)
		if !ok || r != reason.Fixed(reason.PlacementCheckFailed) {
			t.Fatalf("serverRefusal(invalid name) = (%+v, %v), want PlacementCheckFailed", r, ok)
		}
	})
	t.Run("plain error falls back to placement check failed without copying text", func(t *testing.T) {
		err := serverRefusal(errors.New("server worker.example is unreachable"))
		r, ok := reason.From(err)
		if !ok || r != reason.Fixed(reason.PlacementCheckFailed) {
			t.Fatalf("serverRefusal(plain lookalike) = (%+v, %v), want PlacementCheckFailed", r, ok)
		}
	})
}
