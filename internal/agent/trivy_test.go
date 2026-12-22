package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"kedgr/internal/metrics"
	"kedgr/internal/monitor"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

const (
	trivyImgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	trivyImgB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	trivyImgC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

var (
	trivyCritFinding = trivy.Finding{
		Advisory:  "CVE-2026-0001",
		Package:   "openssl",
		Installed: "1.1.1",
		Fixed:     "1.1.2",
		Severity:  "CRITICAL",
	}
	trivyHighFinding = trivy.Finding{
		Advisory:  "CVE-2026-0002",
		Package:   "zlib",
		Installed: "1.2.1",
		Fixed:     "1.2.2",
		Severity:  "HIGH",
	}
)

type trivyFakeScanner struct {
	mu          sync.Mutex
	findings    map[string][]trivy.Finding
	updateCalls int
	scanCalls   []string
	blockScan   chan struct{}
	scanEntered chan string
}

func newTrivyFakeScanner() *trivyFakeScanner {
	return &trivyFakeScanner{
		findings: map[string][]trivy.Finding{},
	}
}

func (s *trivyFakeScanner) setFindings(imgID string, findings []trivy.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if findings == nil {
		findings = []trivy.Finding{}
	}
	s.findings[imgID] = slices.Clone(findings)
}

func (s *trivyFakeScanner) Update(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.updateCalls++
	s.mu.Unlock()
	return nil
}

func (s *trivyFakeScanner) Scan(ctx context.Context, imgID string) ([]trivy.Finding, error) {
	s.mu.Lock()
	s.scanCalls = append(s.scanCalls, imgID)
	block := s.blockScan
	entered := s.scanEntered
	s.mu.Unlock()

	if entered != nil {
		select {
		case entered <- imgID:
		default:
		}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.findings[imgID])
	if out == nil {
		out = []trivy.Finding{}
	}
	return out, nil
}

func (s *trivyFakeScanner) scans() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.scanCalls)
}

type trivySyncHost struct {
	engine.Host
	mu             sync.Mutex
	nodeID         string
	nodeErr        error
	containers     []engine.InventoryContainer
	snapshots      map[string]engine.ContainerSnapshot
	images         map[string]engine.Image
	invCalls       int
	inventoryErr   error
	shouldBlockInv func() bool
	blockInv       chan struct{}
	invEntered     chan struct{}
	versionCalls   int
}

func newTrivySyncHost(nodeID string) *trivySyncHost {
	return &trivySyncHost{
		nodeID:     nodeID,
		containers: []engine.InventoryContainer{},
		snapshots:  map[string]engine.ContainerSnapshot{},
		images:     map[string]engine.Image{},
	}
}

func (h *trivySyncHost) setRunning(ctrID, imageID string, labels map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	lbl := map[string]string{}
	for k, v := range labels {
		lbl[k] = v
	}
	h.containers = append(h.containers, engine.InventoryContainer{
		ID: ctrID, Image: "img:latest", ImageID: imageID, State: "running", Labels: lbl,
	})
	h.snapshots[ctrID] = engine.ContainerSnapshot{
		ID: ctrID, ImageID: imageID, State: "running", Running: true, Labels: lbl,
	}
	h.images[imageID] = engine.Image{ID: imageID}
}

func (h *trivySyncHost) replaceContainers(ctrID, imageID string, labels map[string]string) {
	h.mu.Lock()
	h.containers = []engine.InventoryContainer{}
	h.snapshots = map[string]engine.ContainerSnapshot{}
	h.mu.Unlock()
	h.setRunning(ctrID, imageID, labels)
}

func (h *trivySyncHost) NodeID(context.Context) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.nodeErr != nil {
		return "", h.nodeErr
	}
	return h.nodeID, nil
}

func (h *trivySyncHost) Version(context.Context) (engine.DaemonVersion, error) {
	h.mu.Lock()
	h.versionCalls++
	h.mu.Unlock()
	return engine.DaemonVersion{APIVersion: "1.45", MinAPIVersion: "1.24", Arch: "amd64"}, nil
}

func (h *trivySyncHost) Info(context.Context) (engine.DaemonInfo, error) {
	return engine.DaemonInfo{DockerRootDir: "/var/lib/docker"}, nil
}

func (h *trivySyncHost) InventoryContainers(ctx context.Context) ([]engine.InventoryContainer, error) {
	h.mu.Lock()
	h.invCalls++
	shouldBlock := h.shouldBlockInv == nil || h.shouldBlockInv()
	block := h.blockInv
	entered := h.invEntered
	h.mu.Unlock()

	if shouldBlock && entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if shouldBlock && block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.containers), h.inventoryErr
}

func (h *trivySyncHost) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	snap, ok := h.snapshots[id]
	if !ok {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snap, nil
}

func (h *trivySyncHost) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	img, ok := h.images[ref]
	if !ok {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return img, nil
}

func (h *trivySyncHost) ReplicaInventory(context.Context) (engine.HostReplicas, error) {
	return engine.HostReplicas{TaskContainers: map[string]string{}}, nil
}

func (h *trivySyncHost) FillReplicaDetails(context.Context, []*api.Replica) error { return nil }

func (h *trivySyncHost) LoggingDriver(context.Context) (string, error) { return "json-file", nil }

func (h *trivySyncHost) Pull(context.Context, string, string) error { return nil }

func (h *trivySyncHost) InspectContainerDetail(context.Context, string) (engine.ContainerDetail, error) {
	return engine.ContainerDetail{}, &engine.StatusError{Code: 404}
}

func (h *trivySyncHost) PublishedPorts(context.Context) ([]engine.PublishedPort, error) {
	return nil, nil
}

func (h *trivySyncHost) DiskUsage(context.Context) (api.DockerDisk, error) {
	return api.DockerDisk{}, nil
}

func (h *trivySyncHost) Containers(context.Context) ([]metrics.ContainerRef, error) {
	return nil, nil
}

func (h *trivySyncHost) RemoveContainer(context.Context, string) error { return nil }

func (h *trivySyncHost) InventoryImages(context.Context) ([]engine.InventoryImage, error) {
	return nil, nil
}

func (h *trivySyncHost) inventoryCalls() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.invCalls
}

type trivyTestCluster struct {
	engine.Cluster
	mu               sync.Mutex
	nodes            []engine.Node
	nodesErr         error
	services         map[string]engine.ServiceSnapshot
	serviceErrs      map[string]error
	tasks            map[string][]engine.ServiceTask
	taskErrs         map[string]error
	taskCalls        []string
	removedTaskCalls []string
	taskReader       engine.Cluster
}

func (c *trivyTestCluster) Nodes(context.Context) ([]engine.Node, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.nodes), c.nodesErr
}

func (c *trivyTestCluster) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.serviceErrs[name]; err != nil {
		return engine.ServiceSnapshot{}, err
	}
	snap, ok := c.services[name]
	if !ok {
		for _, candidate := range c.services {
			if candidate.ID == name {
				return candidate, nil
			}
		}
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snap, nil
}

func (c *trivyTestCluster) ServiceTasks(ctx context.Context, svcID string) ([]engine.ServiceTask, error) {
	c.mu.Lock()
	c.taskCalls = append(c.taskCalls, svcID)
	reader := c.taskReader
	tasks, err := slices.Clone(c.tasks[svcID]), c.taskErrs[svcID]
	c.mu.Unlock()
	if reader != nil {
		return reader.ServiceTasks(ctx, svcID)
	}
	return tasks, err
}

func (c *trivyTestCluster) RemovedServiceTasks(ctx context.Context, svcID string) ([]engine.ServiceTask, error) {
	c.mu.Lock()
	c.removedTaskCalls = append(c.removedTaskCalls, svcID)
	reader := c.taskReader
	tasks, err := slices.Clone(c.tasks[svcID]), c.taskErrs[svcID]
	c.mu.Unlock()
	if reader != nil {
		return reader.RemovedServiceTasks(ctx, svcID)
	}
	return tasks, err
}

func (c *trivyTestCluster) SwarmApps(context.Context) ([]api.App, map[string]string, error) {
	return []api.App{}, map[string]string{}, nil
}

func (c *trivyTestCluster) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	return nil, nil
}

func (c *trivyTestCluster) InspectNetwork(_ context.Context, name string) (engine.Network, error) {
	return engine.Network{ID: "net-1", Name: name, Driver: "overlay", Scope: "swarm", Attachable: true}, nil
}

func (c *trivyTestCluster) Watch(func(engine.Event) bool) (<-chan engine.Event, func()) {
	return make(chan engine.Event), func() {}
}

func (c *trivyTestCluster) EventsLive() bool { return false }

func (c *trivyTestCluster) CreateService(_ context.Context, spec json.RawMessage, _ *engine.RegistryAuth) (string, error) {
	var s struct{ Name string }
	_ = json.Unmarshal(spec, &s)
	id := "created-" + s.Name
	c.mu.Lock()
	if c.services == nil {
		c.services = map[string]engine.ServiceSnapshot{}
	}
	c.services[s.Name] = serviceSnap(id, s.Name)
	c.mu.Unlock()
	return id, nil
}

// pipeListener serves an http.Handler over net.Pipe inside synctest.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7711}
}

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, errors.New("node stopped")
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	clientConn, serverConn := net.Pipe()
	select {
	case l.conns <- serverConn:
		return clientConn, nil
	case <-l.closed:
		clientConn.Close()
		serverConn.Close()
		return nil, errors.New("node stopped")
	case <-ctx.Done():
		clientConn.Close()
		serverConn.Close()
		return nil, ctx.Err()
	}
}

// trivyTestNode is a real authenticated node.Handler serving over pipeListener
// with its own trivyscan.Worker and synthetic Docker daemon.
type trivyTestNode struct {
	server  string
	nodeID  string
	token   []byte
	docker  *trivySyncHost
	scanner *trivyFakeScanner
	owners  *node.TrivyOwnership
	worker  *trivyscan.Worker
	ln      *pipeListener
	srv     *http.Server
	stopped atomic.Bool
	cancel  context.CancelFunc
	done    chan struct{}
}

func startTrivyTestNode(t *testing.T, server, nodeID string, cfg trivy.Config, loc *time.Location, prepare ...func(*trivyscan.Worker)) *trivyTestNode {
	t.Helper()
	token := []byte("node-token-" + server)
	docker := newTrivySyncHost(nodeID)
	scanner := newTrivyFakeScanner()
	owners := &node.TrivyOwnership{}
	dir := filepath.Join(t.TempDir(), "node-trivy-"+server)

	worker := &trivyscan.Worker{
		Config:   cfg,
		Server:   server,
		NodeID:   nodeID,
		Location: loc,
		Inventory: trivyscan.Inventory{
			Docker:    docker,
			Ownership: owners.Get,
		},
		Scanner: scanner,
		Dir:     dir,
	}
	for _, setup := range prepare {
		setup(worker)
	}
	if err := worker.Load(trivy.Now()); err != nil {
		t.Fatal(err)
	}

	// Minimal fake Docker HTTP endpoint for node.Handler's /v1.44/info (localNodeID).
	dockerMux := http.NewServeMux()
	infoHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Swarm": map[string]any{"NodeID": nodeID},
		})
	}
	dockerMux.HandleFunc("/v1.44/info", infoHandler)
	dockerMux.HandleFunc("/v1.45/info", infoHandler)
	dockerMux.HandleFunc("/info", infoHandler)
	containersHandler := func(w http.ResponseWriter, r *http.Request) {
		containers, err := docker.InventoryContainers(r.Context())
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(containers)
	}
	for _, path := range []string{"/v1.44/containers/json", "/v1.45/containers/json", "/containers/json"} {
		dockerMux.HandleFunc(path, containersHandler)
	}
	dockerLn := newPipeListener()
	dockerSrv := &http.Server{Handler: dockerMux}
	go func() { _ = dockerSrv.Serve(dockerLn) }()

	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	composeRoot := filepath.Join(t.TempDir(), "compose")
	exchange := node.TrivyExchange{
		Server: server,
		NodeID: nodeID,
		Owners: owners,
		Report: worker.Snapshot,
		Docker: docker,
	}
	nf := node.File{
		Listen:       "127.0.0.1:7711",
		DockerSocket: node.DefaultDockerSocket,
		TokenDigest:  nodeproto.TokenDigest(token),
		Server:       server,
		Trivy:        &cfg,
	}
	h, err := node.Handler(nf, allow, dockerLn.dial, fixedHost{}, engine.Compose{}, composeRoot, exchange)
	if err != nil {
		t.Fatal(err)
	}

	ln := newPipeListener()
	srv := &http.Server{Handler: h}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.Run(ctx)
	}()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ln)
	}()

	tn := &trivyTestNode{
		server:  server,
		nodeID:  nodeID,
		token:   token,
		docker:  docker,
		scanner: scanner,
		owners:  owners,
		worker:  worker,
		ln:      ln,
		srv:     srv,
		cancel:  cancel,
		done:    done,
	}
	t.Cleanup(func() {
		tn.stop()
		_ = dockerSrv.Close()
		_ = dockerLn.Close()
		<-srvDone
	})
	return tn
}

func (tn *trivyTestNode) dial(ctx context.Context) (net.Conn, error) {
	if tn.stopped.Load() {
		return nil, errors.New("connection refused")
	}
	return tn.ln.dial(ctx)
}

func (tn *trivyTestNode) stop() {
	tn.stopped.Store(true)
	tn.cancel()
	_ = tn.srv.Close()
	_ = tn.ln.Close()
	<-tn.done
}

func swarmLabels(id scope.ID, app, role, svcID, svcName, taskID string) map[string]string {
	return map[string]string{
		"com.docker.swarm.service.id":   svcID,
		"com.docker.swarm.service.name": svcName,
		"com.docker.swarm.task.id":      taskID,
		"kedgr.project":                 id.Project,
		"kedgr.environment":             id.Environment,
		"kedgr.app":                     app,
		"kedgr.role":                    role,
	}
}

func waitEvent(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func findAssessment(cp trivy.Checkpoint, w trivy.Workload) (trivy.Assessment, bool) {
	for _, a := range cp.Assessments {
		if a.Workload == w {
			return a, true
		}
	}
	return trivy.Assessment{}, false
}

func findCoverage(cp trivy.Checkpoint, nodeID string) (trivy.Coverage, bool) {
	for _, c := range cp.Coverage {
		if c.NodeID == nodeID {
			return c, true
		}
	}
	return trivy.Coverage{}, false
}

func TestHostStartsOneScannerForAllEnvironments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		envA := scope.ID{Project: "shop", Environment: "prod"}
		envB := scope.ID{Project: "shop", Environment: "staging"}
		sh, f := hostedFile(t, envA, envB)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		local := newTrivySyncHost("node1aaaaaaaaaaaaaaaaaaaa")
		local.setRunning("ctr-prod", trivyImgA, swarmLabels(envA, "api", "web", "svc-prod", "shop-prod-api-web", "task-1"))
		local.setRunning("ctr-stage", trivyImgA, swarmLabels(envB, "api", "web", "svc-stage", "shop-staging-api-web", "task-2"))

		cl := &trivyTestCluster{
			nodes: []engine.Node{{ID: "node1aaaaaaaaaaaaaaaaaaaa", Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-prod", "shop-prod-api-web"),
				"shop-staging-api-web": serviceSnap("svc-stage", "shop-staging-api-web"),
			},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		sh.Engine = engine.Assemble(cl, hs)

		scanner := newTrivyFakeScanner()
		scanner.setFindings(trivyImgA, []trivy.Finding{trivyCritFinding})

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h.runtimes[envA].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-prod"},
		})
		recordStoredReleases(t, h.runtimes[envB].deployment.Store, "r2", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-staging-api-web", ServiceID: "svc-stage"},
		})

		h.trivyScanner = scanner
		h.trivyLocation = time.UTC
		collected := make(chan struct{}, 16)
		h.trivyOnCollect = func() {
			select {
			case collected <- struct{}{}:
			default:
			}
		}

		if err := h.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Wait for initial collection (pending before slot).
		waitEvent(t, collected, "initial collection")

		// Advance virtual clock to the daily slot so the one shared worker scans trivyImgA.
		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		waitEvent(t, collected, "post-scan collection")

		scans := scanner.scans()
		if len(scans) != 1 || scans[0] != trivyImgA {
			t.Fatalf("scanner calls = %v, want exactly 1 scan of %s", scans, trivyImgA)
		}
		snap := h.trivyCol.snapshot()
		for _, env := range []scope.ID{envA, envB} {
			w := trivy.Workload{Project: env.Project, Environment: env.Environment, App: "api", Role: "web", Kind: "image"}
			a, ok := findAssessment(snap, w)
			if !ok || !a.Complete || a.Severity() != "critical" || len(a.Findings) != 1 {
				t.Fatalf("%s assessment = %+v (ok=%t), want complete critical with 1 finding", env, a, ok)
			}
		}
	})
}

func TestCollectorContinuesAfterNodeFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const (
			localID   = "node1aaaaaaaaaaaaaaaaaaaa"
			healthyID = "node2bbbbbbbbbbbbbbbbbbbb"
			stalledID = "node3cccccccccccccccccccc"
		)
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		healthyNode := startTrivyTestNode(t, "worker1", healthyID, *f.Cluster.Trivy, time.UTC)
		healthyNode.docker.setRunning("ctr-remote", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-2"))
		healthyNode.scanner.setFindings(trivyImgB, []trivy.Finding{trivyHighFinding})

		stalled := &silentNodes{}
		defer stalled.close()

		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: healthyID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
				{ID: stalledID, Hostname: "worker2", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker2"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
				"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
			},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: healthyID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: healthyNode.token}, healthyNode.dial)
		hs.RegisterForTest(engine.Remote{NodeID: stalledID, Address: netip.MustParseAddrPort("127.0.0.1:7712"), Token: []byte("stalled-token")}, stalled.dial)
		sh.Engine = engine.Assemble(cl, hs)

		localScanner := newTrivyFakeScanner()
		localScanner.setFindings(trivyImgA, []trivy.Finding{trivyCritFinding})

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
		})

		h.trivyScanner = localScanner
		h.trivyLocation = time.UTC
		h.initTrivy(context.Background())

		// Run the local worker goroutine while driving collections directly.
		wCtx, cancelW := context.WithCancel(context.Background())
		wDone := make(chan struct{})
		go func() {
			defer close(wDone)
			h.trivyCol.local.Run(wCtx)
		}()
		defer func() {
			cancelW()
			<-wDone
		}()

		// First collect populates ownership on healthyNode despite stalledNode timing out at 5s.
		h.trivyCol.collect(context.Background())

		// Advance clock to next slot so both local and healthyNode workers run their slot.
		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		h.trivyCol.collect(context.Background())

		snap := h.trivyCol.snapshot()
		covLocal, okL := findCoverage(snap, localID)
		covHealthy, okH := findCoverage(snap, healthyID)
		covStalled, okS := findCoverage(snap, stalledID)
		if !okL || covLocal.Status != trivy.Succeeded {
			t.Fatalf("local coverage = %+v (ok=%t), want succeeded", covLocal, okL)
		}
		if !okH || covHealthy.Status != trivy.Succeeded {
			t.Fatalf("healthy remote coverage = %+v (ok=%t), want succeeded", covHealthy, okH)
		}
		if !okS || covStalled.Status != trivy.Pending {
			t.Fatalf("stalled remote coverage = %+v (ok=%t), want pending", covStalled, okS)
		}

		// Both healthy servers still contributed their findings even though worker2 stalled.
		wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
		wWorker := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		if a, ok := findAssessment(snap, wWeb); !ok || a.Severity() != "critical" || len(a.Findings) != 1 || a.Complete {
			t.Fatalf("web assessment = %+v (ok=%t), want critical finding", a, ok)
		}
		if a, ok := findAssessment(snap, wWorker); !ok || a.Severity() != "warning" || len(a.Findings) != 1 || a.Complete {
			t.Fatalf("worker assessment = %+v (ok=%t), want warning finding", a, ok)
		}
		healthyNode.stop()
		h.trivyCol.collect(t.Context())
		established, _ := findCoverage(h.trivyCol.snapshot(), healthyID)
		if established.Status != trivy.Failed || established.LastSuccess.IsZero() || trivyHealth(established, trivy.Now()).State != monitor.Warning {
			t.Errorf("established outage hidden: %+v", established)
		}

	})
}

func TestCollectorContinuesWithUnreachableRemoteCompose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const (
			localID  = "node1aaaaaaaaaaaaaaaaaaaa"
			remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
		)
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		stoppedDial := func(context.Context) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web"),
			},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: []byte("tok")}, stoppedDial)
		sh.Engine = engine.Assemble(cl, hs)

		localScanner := newTrivyFakeScanner()
		localScanner.setFindings(trivyImgA, []trivy.Finding{trivyCritFinding})

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		manifestJSON := `{
			"project": "shop",
			"network": "overlay",
			"apps": {
				"api": {"kind": "image", "image": "example/api:v1"},
				"db": {"kind": "compose", "file": "compose.yml", "placement": {"server": "worker"}}
			}
		}`
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
		})

		h.trivyScanner = localScanner
		h.trivyLocation = time.UTC
		h.initTrivy(context.Background())

		wCtx, cancelW := context.WithCancel(context.Background())
		wDone := make(chan struct{})
		go func() {
			defer close(wDone)
			h.trivyCol.local.Run(wCtx)
		}()
		defer func() {
			cancelW()
			<-wDone
		}()

		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(context.Background())

		snap := h.trivyCol.snapshot()
		wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
		a, ok := findAssessment(snap, wWeb)
		if !ok || a.Severity() != "critical" || len(a.Findings) != 1 || a.Complete {
			t.Fatalf("web assessment = %+v (ok=%t), want critical finding with incomplete cluster coverage", a, ok)
		}
		covRemote, okR := findCoverage(snap, remoteID)
		if !okR || covRemote.Status != trivy.Pending {
			t.Fatalf("remote coverage = %+v (ok=%t), want pending", covRemote, okR)
		}
	})
}

func TestCollectorReplacementAfterReportCommitSameServiceID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const (
			localID  = "node1aaaaaaaaaaaaaaaaaaaa"
			remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
		)
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local-a", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		remoteNode := startTrivyTestNode(t, "worker1", remoteID, *f.Cluster.Trivy, time.UTC)
		remoteNode.docker.setRunning("ctr-remote-a", trivyImgA, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-2"))
		remoteNode.scanner.setFindings(trivyImgA, []trivy.Finding{trivyCritFinding})

		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
				"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
			},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remoteNode.token}, remoteNode.dial)
		sh.Engine = engine.Assemble(cl, hs)

		localScanner := newTrivyFakeScanner()
		localScanner.setFindings(trivyImgA, []trivy.Finding{}) // clean on local web

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
		})

		h.trivyScanner = localScanner
		h.trivyLocation = time.UTC
		h.initTrivy(context.Background())

		wCtx, cancelW := context.WithCancel(context.Background())
		wDone := make(chan struct{})
		go func() {
			defer close(wDone)
			h.trivyCol.local.Run(wCtx)
		}()
		defer func() {
			cancelW()
			<-wDone
		}()

		// Initial collection pushes ownership to remoteNode.
		h.trivyCol.collect(context.Background())

		// Advance to slot so both local (clean A) and remote (critical A) commit their reports.
		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(context.Background())

		wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
		wWorker := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		snap1 := h.trivyCol.snapshot()
		if a, ok := findAssessment(snap1, wWeb); !ok || !a.Complete || a.Severity() != "ok" {
			t.Fatalf("before swap web = %+v (ok=%t), want complete ok", a, ok)
		}
		if a, ok := findAssessment(snap1, wWorker); !ok || !a.Complete || a.Severity() != "critical" {
			t.Fatalf("before swap worker = %+v (ok=%t), want complete critical", a, ok)
		}

		// Replace A with B under the SAME service IDs on both local agent and remote node without scanning again.
		local.replaceContainers("ctr-local-b", trivyImgB, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-3"))
		remoteNode.docker.replaceContainers("ctr-remote-b", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-4"))

		// Collect again before any new scan runs.
		h.trivyCol.collect(context.Background())
		snap2 := h.trivyCol.snapshot()

		// Local web (previously clean A): B must be pending and NOT clean.
		webAfter, ok := findAssessment(snap2, wWeb)
		if !ok || webAfter.Complete || webAfter.Severity() != "unknown" || !slices.Equal(webAfter.PendingIDs, []string{trivyImgB}) || len(webAfter.Findings) != 0 {
			t.Fatalf("after swap local web = %+v (ok=%t), want pending B and not ok", webAfter, ok)
		}
		// Remote worker (previously critical A): B must be pending, A's findings must NOT appear as current on B,
		// and A's unresolved incident must be retained separately.
		workerAfter, ok := findAssessment(snap2, wWorker)
		if !ok || workerAfter.Complete || !slices.Equal(workerAfter.PendingIDs, []string{trivyImgB}) ||
			len(workerAfter.Findings) != 0 || workerAfter.Retained == nil ||
			workerAfter.Retained.Severity != "critical" || !slices.Equal(workerAfter.Retained.ImageIDs, []string{trivyImgA}) {
			t.Fatalf("after swap remote worker = %+v (ok=%t), want pending B with retained critical on A and no current findings", workerAfter, ok)
		}
	})
}

func TestCollectorRestartMaintainsCoverageAndFindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		_, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const (
			localID  = "node1aaaaaaaaaaaaaaaaaaaa"
			remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
		)
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		remoteNode := startTrivyTestNode(t, "worker1", remoteID, *f.Cluster.Trivy, time.UTC)
		remoteNode.docker.setRunning("ctr-remote", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-2"))
		remoteNode.scanner.setFindings(trivyImgB, []trivy.Finding{trivyCritFinding})

		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
				"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
			},
		}
		hs1, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs1.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remoteNode.token}, remoteNode.dial)
		sh1 := Shared{Engine: engine.Assemble(cl, hs1)}

		h1, err := Open(sh1, f)
		if err != nil {
			t.Fatal(err)
		}
		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h1.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
		})
		h1.trivyScanner = newTrivyFakeScanner()
		h1.trivyLocation = time.UTC
		h1.initTrivy(context.Background())

		wCtx1, cancelW1 := context.WithCancel(context.Background())
		wDone1 := make(chan struct{})
		go func() {
			defer close(wDone1)
			h1.trivyCol.local.Run(wCtx1)
		}()

		h1.trivyCol.collect(context.Background())

		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			cancelW1()
			<-wDone1
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			cancelW1()
			<-wDone1
			t.Fatal(err)
		}
		synctest.Wait()
		h1.trivyCol.collect(context.Background())
		cancelW1()
		<-wDone1
		h1.Close()

		// Disconnect the remote node, then reopen the agent against the same stores.
		remoteNode.stop()

		hs2, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs2.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remoteNode.token}, remoteNode.dial)
		sh2 := Shared{Engine: engine.Assemble(cl, hs2)}

		h2, err := Open(sh2, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h2.Close()
		h2.trivyScanner = newTrivyFakeScanner()
		h2.trivyLocation = time.UTC
		h2.initTrivy(context.Background())

		// Retained snapshot is available immediately on restart before any collection.
		wWorker := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		if a, ok := findAssessment(h2.trivyCol.snapshot(), wWorker); !ok || a.Severity() != "critical" {
			t.Fatalf("retained snapshot on restart = %+v (ok=%t), want critical", a, ok)
		}

		// After collection with node disconnected before its Next slot, findings remain
		// and coverage is Failed without raising RequireAfter yet.
		h2.trivyCol.collect(context.Background())
		snap := h2.trivyCol.snapshot()
		if a, ok := findAssessment(snap, wWorker); !ok || a.Severity() != "critical" || a.Complete {
			t.Fatalf("after disconnected collect worker = %+v (ok=%t), want critical incomplete", a, ok)
		}
		cov, ok := findCoverage(snap, remoteID)
		if !ok || cov.Status != trivy.Failed || !cov.RequireAfter.IsZero() {
			t.Fatalf("remote coverage after pre-Next disconnect = %+v (ok=%t), want failed with zero RequireAfter", cov, ok)
		}

		// Once the node remains unreachable across its Next slot, RequireAfter is recorded.
		if err := trivy.WaitUntil(context.Background(), cov.Next.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		h2.trivyCol.collect(context.Background())
		snapAfterNext := h2.trivyCol.snapshot()
		if cov2, ok := findCoverage(snapAfterNext, remoteID); !ok || cov2.Status != trivy.Failed || cov2.RequireAfter.IsZero() {
			t.Fatalf("remote coverage after Next-spanning disconnect = %+v (ok=%t), want failed with RequireAfter set", cov2, ok)
		}
	})
}

func TestCollectorCannotPublishCleanBeforeCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const localID = "node1aaaaaaaaaaaaaaaaaaaa"
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		cl := &trivyTestCluster{
			nodes:    []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web")},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		sh.Engine = engine.Assemble(cl, hs)

		scanner := newTrivyFakeScanner()
		scanner.setFindings(trivyImgA, []trivy.Finding{trivyCritFinding})

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
		})

		h.trivyScanner = scanner
		h.trivyLocation = time.UTC
		h.initTrivy(context.Background())

		wCtx, cancelW := context.WithCancel(context.Background())
		wDone := make(chan struct{})
		go func() {
			defer close(wDone)
			h.trivyCol.local.Run(wCtx)
		}()
		defer func() {
			cancelW()
			<-wDone
		}()

		// Slot 1: commit a critical finding.
		slot1, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), slot1); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(context.Background())

		wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
		if a, ok := findAssessment(h.trivyCol.snapshot(), wWeb); !ok || a.Severity() != "critical" {
			t.Fatalf("slot1 assessment = %+v (ok=%t), want critical", a, ok)
		}

		// Slot 2: scanner now returns clean, but checkpoint write fails!
		scanner.setFindings(trivyImgA, []trivy.Finding{})
		slot2, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), slot2); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		var failWrite atomic.Bool
		failWrite.Store(true)
		h.trivyCol.putCheck = func(ctx context.Context, data []byte) error {
			if failWrite.Load() {
				return errors.New("disk full")
			}
			return h.cluster.store.PutTrivyCheckpoint(ctx, data)
		}

		h.trivyCol.collect(context.Background())
		snapFailed := h.trivyCol.snapshot()
		aFailed, ok := findAssessment(snapFailed, wWeb)
		if !ok || aFailed.Severity() != "critical" {
			t.Fatalf("after failed checkpoint write assessment = %+v (ok=%t), want retained critical (never clean)", aFailed, ok)
		}
		covFailed, ok := findCoverage(snapFailed, localID)
		if !ok || covFailed.Status != trivy.Failed || covFailed.Reason != trivyscan.ReasonUnavailableStorage {
			t.Fatalf("after failed checkpoint write coverage = %+v (ok=%t), want failed/unavailable storage", covFailed, ok)
		}

		// Once commit succeeds, the clean assessment is published.
		failWrite.Store(false)
		h.trivyCol.collect(context.Background())
		snapOK := h.trivyCol.snapshot()
		if a, ok := findAssessment(snapOK, wWeb); !ok || !a.Complete || a.Severity() != "ok" {
			t.Fatalf("after successful commit assessment = %+v (ok=%t), want complete ok", a, ok)
		}
	})
}

func TestCollectorDisabledHasNoWorkersOrRemoteCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		f.Server = "box"
		f.Cluster.Trivy = nil // disabled

		const (
			localID  = "node1aaaaaaaaaaaaaaaaaaaa"
			remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
		)
		local := newTrivySyncHost(localID)
		var trivyCalls atomic.Int32
		remoteLn := newPipeListener()
		remoteSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == nodeproto.TrivyPath {
				trivyCalls.Add(1)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		})}
		remoteSrvDone := make(chan struct{})
		go func() {
			defer close(remoteSrvDone)
			_ = remoteSrv.Serve(remoteLn)
		}()
		defer func() {
			_ = remoteSrv.Close()
			_ = remoteLn.Close()
			<-remoteSrvDone
		}()
		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: []byte("tok")}, remoteLn.dial)
		sh.Engine = engine.Assemble(cl, hs)

		// Seed a leftover checkpoint in the cluster store before starting disabled.
		h1, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		if err := h1.cluster.store.PutTrivyCheckpoint(context.Background(), []byte(`{"version":1,"contributions":[],"assessments":[],"coverage":[]}`)); err != nil {
			h1.Close()
			t.Fatal(err)
		}
		if err := h1.Start(context.Background()); err != nil {
			h1.Close()
			t.Fatal(err)
		}
		if h1.trivyCol != nil || h1.trivyWorkerDone != nil || h1.trivyCollectorDone != nil {
			h1.Close()
			t.Fatalf("disabled host started trivy workers: col=%v workerDone=%v colDone=%v", h1.trivyCol, h1.trivyWorkerDone, h1.trivyCollectorDone)
		}
		if _, err := h1.cluster.store.TrivyCheckpoint(context.Background()); !errors.Is(err, sql.ErrNoRows) {
			h1.Close()
			t.Fatalf("checkpoint after disabled startup = %v, want sql.ErrNoRows", err)
		}
		if h1.cluster.trivySnapshot != nil || h1.runtimes[env].monitoring.trivySnapshot != nil {
			h1.Close()
			t.Fatalf("disabled host wired trivySnapshot")
		}
		if got := trivyCalls.Load(); got != 0 {
			h1.Close()
			t.Fatalf("disabled host made %d remote Trivy calls, want 0", got)
		}
		h1.Close()

		// Subsequent disabled restart also makes no workers or remote calls.
		h2, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h2.Close()
		if err := h2.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if h2.trivyCol != nil || h2.trivyWorkerDone != nil || h2.trivyCollectorDone != nil {
			t.Fatalf("restarted disabled host started trivy workers")
		}
		if got := trivyCalls.Load(); got != 0 {
			t.Fatalf("restarted disabled host made %d remote Trivy calls, want 0", got)
		}
	})
}

func TestReenableRequiresFreshSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const localID = "node1aaaaaaaaaaaaaaaaaaaa"
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		cl := &trivyTestCluster{
			nodes:    []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web")},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		sh.Engine = engine.Assemble(cl, hs)

		scanner := newTrivyFakeScanner()
		scanner.setFindings(trivyImgA, []trivy.Finding{}) // clean

		// Phase 1: enabled -> scan clean -> collect -> committed clean checkpoint AND host state.json on disk.
		h1, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h1.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
		})
		h1.trivyScanner = scanner
		h1.trivyLocation = time.UTC
		h1.initTrivy(context.Background())

		wCtx1, cancelW1 := context.WithCancel(context.Background())
		wDone1 := make(chan struct{})
		go func() {
			defer close(wDone1)
			h1.trivyCol.local.Run(wCtx1)
		}()

		slot1, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			cancelW1()
			<-wDone1
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), slot1); err != nil {
			cancelW1()
			<-wDone1
			t.Fatal(err)
		}
		synctest.Wait()
		h1.trivyCol.collect(context.Background())
		wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
		if a, ok := findAssessment(h1.trivyCol.snapshot(), wWeb); !ok || !a.Complete || a.Severity() != "ok" {
			cancelW1()
			<-wDone1
			t.Fatalf("phase 1 assessment = %+v (ok=%t), want complete ok", a, ok)
		}
		cancelW1()
		<-wDone1
		h1.Close()

		// Phase 2: disable -> startup deletes cluster checkpoint, leaving host state.json on disk.
		fDisabled := f
		fDisabled.Cluster.Trivy = nil
		h2, err := Open(sh, fDisabled)
		if err != nil {
			t.Fatal(err)
		}
		if err := h2.Start(context.Background()); err != nil {
			h2.Close()
			t.Fatal(err)
		}
		h2.Close()

		// Advance clock past slot1, then re-enable.
		if err := trivy.WaitUntil(context.Background(), trivy.Now().Add(10*time.Minute)); err != nil {
			t.Fatal(err)
		}

		// Phase 3: re-enable -> old host report from slot1 must NOT yield a clean assessment.
		h3, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h3.Close()
		h3.trivyScanner = scanner
		h3.trivyLocation = time.UTC
		h3.initTrivy(context.Background())

		wCtx3, cancelW3 := context.WithCancel(context.Background())
		wDone3 := make(chan struct{})
		go func() {
			defer close(wDone3)
			h3.trivyCol.local.Run(wCtx3)
		}()
		defer func() {
			cancelW3()
			<-wDone3
		}()

		h3.trivyCol.collect(context.Background())

		snapReenabled := h3.trivyCol.snapshot()
		aReenabled, ok := findAssessment(snapReenabled, wWeb)
		if !ok || aReenabled.Complete || aReenabled.Severity() == "ok" {
			t.Fatalf("re-enabled before fresh scan assessment = %+v (ok=%t), must NOT be clean/ok", aReenabled, ok)
		}
		covReenabled, ok := findCoverage(snapReenabled, localID)
		if !ok || covReenabled.RequireAfter.IsZero() {
			t.Fatalf("re-enabled coverage = %+v (ok=%t), want RequireAfter set", covReenabled, ok)
		}

		// Phase 4: fresh scan at next slot after re-enable succeeds -> NOW clean!
		slot2, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), slot2); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h3.trivyCol.collect(context.Background())

		if a, ok := findAssessment(h3.trivyCol.snapshot(), wWeb); !ok || !a.Complete || a.Severity() != "ok" {
			t.Fatalf("after fresh scan assessment = %+v (ok=%t), want complete ok", a, ok)
		}
	})
}

func TestScannerShutdownPrecedesStoreClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const (
			localID  = "node1aaaaaaaaaaaaaaaaaaaa"
			remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
		)
		local := newTrivySyncHost(localID)
		localInvEntered := make(chan struct{}, 4)
		localBlockInv := make(chan struct{})
		releaseInv := sync.OnceFunc(func() { close(localBlockInv) })
		defer releaseInv()

		remoteEntered := make(chan struct{}, 4)
		remoteBlock := make(chan struct{})
		releaseRemote := sync.OnceFunc(func() { close(remoteBlock) })
		defer releaseRemote()

		blockingDial := func(ctx context.Context) (net.Conn, error) {
			select {
			case remoteEntered <- struct{}{}:
			default:
			}
			select {
			case <-remoteBlock:
				return nil, errors.New("released")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: []byte("tok")}, blockingDial)
		sh.Engine = engine.Assemble(cl, hs)

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		h.trivyScanner = newTrivyFakeScanner()
		h.trivyLocation = time.UTC
		h.initTrivy(context.Background())

		// Block only the Trivy collector's local inventory (not recoverForStart/backups cleanup).
		blockingLocal := newTrivySyncHost(localID)
		blockingLocal.invEntered = localInvEntered
		blockingLocal.blockInv = localBlockInv
		h.trivyCol.local.Inventory.Docker = blockingLocal

		// Track whether either store closes while the collector is still blocked in inventory/remote.
		var storeClosedEarly atomic.Bool
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			// Wait until collector enters local inventory.
			<-localInvEntered
			// Probe the cluster store and environment store while Close() is waiting to join!
			// They must remain open until stopTrivy() finishes joining.
			if _, err := h.cluster.store.Checks(context.Background()); errors.Is(err, state.ErrClosed) {
				storeClosedEarly.Store(true)
			}
			if _, err := h.runtimes[env].deployment.Store.Checks(context.Background()); errors.Is(err, state.ErrClosed) {
				storeClosedEarly.Store(true)
			}
		}()

		if err := h.Start(context.Background()); err != nil {
			releaseInv()
			releaseRemote()
			h.Close()
			t.Fatal(err)
		}
		waitEvent(t, workerDone, "inventory entry probe")

		// Release local inventory so collector proceeds into the blocking remote HTTP call, then start Close().
		releaseInv()
		waitEvent(t, remoteEntered, "remote dial entry")

		closeDone := make(chan struct{})
		go func() {
			defer close(closeDone)
			h.Close()
		}()
		synctest.Wait()

		// Close must cancel the remote dial context and join both workers before closing stores.
		waitEvent(t, closeDone, "Host.Close")
		if storeClosedEarly.Load() {
			t.Fatal("a store closed before Trivy workers stopped")
		}
		if _, err := h.cluster.store.Checks(context.Background()); !errors.Is(err, state.ErrClosed) {
			t.Fatalf("cluster store after Host.Close = %v, want state.ErrClosed", err)
		}
		if _, err := h.runtimes[env].deployment.Store.Checks(context.Background()); !errors.Is(err, state.ErrClosed) {
			t.Fatalf("env store after Host.Close = %v, want state.ErrClosed", err)
		}

		// Also verify Close blocks store closure while a worker's Inventory refuses to exit until released.
		local2 := newTrivySyncHost(localID)
		invBlocked2 := make(chan struct{}, 2)
		invRelease2 := make(chan struct{})
		release2 := sync.OnceFunc(func() { close(invRelease2) })
		defer release2()
		uninterruptible := &uninterruptibleInvHost{
			trivySyncHost: local2,
			entered:       invBlocked2,
			release:       invRelease2,
		}
		hs2, err := engine.HostsOf("box", map[string]engine.Host{"box": local2})
		if err != nil {
			t.Fatal(err)
		}
		sh2, f2 := hostedFile(t, env)
		f2.Server = "box"
		f2.Cluster.Trivy = &trivy.Config{Hour: hour}
		sh2.Engine = engine.Assemble(&trivyTestCluster{
			nodes: []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
		}, hs2)
		h2, err := Open(sh2, f2)
		if err != nil {
			t.Fatal(err)
		}
		h2.trivyScanner = newTrivyFakeScanner()
		h2.trivyLocation = time.UTC
		h2.initTrivy(context.Background())
		h2.trivyCol.local.Inventory.Docker = uninterruptible
		if err := h2.Start(context.Background()); err != nil {
			release2()
			h2.Close()
			t.Fatal(err)
		}
		waitEvent(t, invBlocked2, "uninterruptible inventory entry")

		closeDone2 := make(chan struct{})
		go func() {
			defer close(closeDone2)
			h2.Close()
		}()
		synctest.Wait()

		// While the Trivy collector is still running, Close MUST NOT have closed the cluster or env stores!
		if _, err := h2.cluster.store.Checks(context.Background()); errors.Is(err, state.ErrClosed) {
			release2()
			<-closeDone2
			t.Fatal("cluster store closed before Trivy collector joined")
		}
		if _, err := h2.runtimes[env].deployment.Store.Checks(context.Background()); errors.Is(err, state.ErrClosed) {
			release2()
			<-closeDone2
			t.Fatal("environment store closed before Trivy collector joined")
		}
		release2()
		waitEvent(t, closeDone2, "Host.Close after worker release")
	})
}

type uninterruptibleInvHost struct {
	*trivySyncHost
	shouldBlock func() bool
	entered     chan struct{}
	release     chan struct{}
}

func (u *uninterruptibleInvHost) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	if u.shouldBlock != nil && !u.shouldBlock() {
		return []engine.InventoryContainer{}, nil
	}
	select {
	case u.entered <- struct{}{}:
	default:
	}
	<-u.release
	return []engine.InventoryContainer{}, nil
}

func TestBlockedScannerDoesNotDelayDeployOrChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const localID = "node1aaaaaaaaaaaaaaaaaaaa"
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		cl := &trivyTestCluster{
			nodes:    []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web")},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		sh.Engine = engine.Assemble(cl, hs)
		sh.Collector = metrics.New(fixedHost{metrics.Host{Mounts: []metrics.Mount{{Path: "/", Total: 100, Available: 80}}}}, local)
		cutoverSample(t, sh.Collector)

		scanner := newTrivyFakeScanner()
		scanner.blockScan = make(chan struct{})
		scanner.scanEntered = make(chan string, 4)
		releaseScan := sync.OnceFunc(func() { close(scanner.blockScan) })
		defer releaseScan()

		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			releaseScan()
			h.Close()
		}()

		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1","roles":{"web":{"health":{"test":["CMD","true"]}}}}}}`
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
		})

		h.trivyScanner = scanner
		h.trivyLocation = time.UTC
		if err := h.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		// Trigger the daily slot so the scanner blocks inside Scan().
		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		select {
		case gotImg := <-scanner.scanEntered:
			if gotImg != trivyImgA {
				t.Fatalf("blocked scan image = %s, want %s", gotImg, trivyImgA)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for scanner to block in Scan")
		}

		// While the scanner is blocked:
		// 1. Deploy lock is free and a deploy admission + finish completes immediately.
		store := h.runtimes[env].deployment.Store
		op, _, err := store.Admit(context.Background(), state.Admission{
			RequestID:     "deploy-while-scan-blocked",
			ActorID:       "admin",
			Kind:          "deploy",
			App:           "api",
			PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatalf("deploy Admit blocked while scanner blocked: %v", err)
		}
		if err := store.Finish(context.Background(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatalf("deploy Finish failed while scanner blocked: %v", err)
		}

		// 2. Ordinary HTTP checks endpoint and cluster checks answer promptly while scanner is blocked.
		w := serve(h, http.MethodGet, "/v1/projects/shop/environments/prod/checks", adminOf(f, 0), "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET checks while scanner blocked = %d %s, want 200", w.Code, w.Body.String())
		}
		var body bytes.Buffer
		_ = json.NewEncoder(&body).Encode(map[string]any{"dry_run": true})
		checks := h.cluster.checks(context.Background())
		if len(checks) == 0 {
			t.Fatal("cluster checks returned empty while scanner blocked")
		}
		for _, chk := range checks {
			if strings.HasPrefix(chk.Name(), "memory") {
				res := chk.Run(context.Background())
				if res.State == "" {
					t.Fatal("ordinary memory check produced empty state while scanner blocked")
				}
			}
		}
	})
}

func TestCollectorAcceptsNodeClockAheadWithinSkew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		_, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const (
			localID  = "node1aaaaaaaaaaaaaaaaaaaa"
			remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
		)
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		// Serve a remote protocol-3 node whose clock is 5 seconds ahead of the agent's clock.
		remoteToken := []byte("skew-node-token")
		remoteLn := newPipeListener()
		wWorker := nodeproto.TrivyWorkload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		remoteSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case nodeproto.HelloPath:
				_ = json.NewEncoder(w).Encode(nodeproto.Hello{Protocol: nodeproto.Protocol, NodeID: remoteID})
			case nodeproto.TrivyPath:
				nodeNow := trivy.Now().UTC().Add(5 * time.Second)
				resp := nodeproto.TrivyResponse{
					Report: nodeproto.TrivyReport{
						Version:     1,
						Server:      "worker1",
						NodeID:      remoteID,
						Slot:        nodeNow,
						Finished:    nodeNow,
						Next:        nodeNow.Add(24 * time.Hour),
						LastSuccess: nodeNow,
						Status:      string(trivy.Succeeded),
						Images: []nodeproto.TrivyImage{
							{
								ID:       trivyImgB,
								Owners:   []nodeproto.TrivyWorkload{wWorker},
								Findings: []nodeproto.TrivyFinding{},
							},
						},
					},
					Inventory: nodeproto.TrivyInventory{
						Server:     "worker1",
						NodeID:     remoteID,
						ObservedAt: nodeNow,
						Pairs: []nodeproto.TrivyPair{
							{Workload: wWorker, ImageID: trivyImgB},
						},
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		remoteSrvDone := make(chan struct{})
		go func() {
			defer close(remoteSrvDone)
			_ = remoteSrv.Serve(remoteLn)
		}()
		defer func() {
			_ = remoteSrv.Close()
			_ = remoteLn.Close()
			<-remoteSrvDone
		}()

		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
				"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
			},
		}
		hs1, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs1.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remoteToken}, remoteLn.dial)
		sh1 := Shared{Engine: engine.Assemble(cl, hs1)}

		h1, err := Open(sh1, f)
		if err != nil {
			t.Fatal(err)
		}
		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h1.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
		})

		h1.trivyScanner = newTrivyFakeScanner()
		h1.trivyLocation = time.UTC
		h1.initTrivy(context.Background())

		wCtx, cancelW := context.WithCancel(context.Background())
		wDone := make(chan struct{})
		go func() {
			defer close(wDone)
			h1.trivyCol.local.Run(wCtx)
		}()

		nextSlot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			cancelW()
			<-wDone
			h1.Close()
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
			cancelW()
			<-wDone
			h1.Close()
			t.Fatal(err)
		}
		synctest.Wait()

		h1.trivyCol.collect(context.Background())
		snap := h1.trivyCol.snapshot()
		covRemote, ok := findCoverage(snap, remoteID)
		if !ok || covRemote.Status != trivy.Succeeded {
			cancelW()
			<-wDone
			h1.Close()
			t.Fatalf("remote +5s clock skew coverage = %+v (ok=%t), want succeeded", covRemote, ok)
		}
		wDom := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		if a, ok := findAssessment(snap, wDom); !ok || !a.Complete || a.Severity() != "ok" {
			cancelW()
			<-wDone
			h1.Close()
			t.Fatalf("remote +5s clock skew assessment = %+v (ok=%t), want complete ok", a, ok)
		}
		cancelW()
		<-wDone
		h1.Close()

		// Reopening immediately (still 5s behind the remote node's committed timestamp) must decode the checkpoint cleanly.
		hs2, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		hs2.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remoteToken}, remoteLn.dial)
		h2, err := Open(Shared{Engine: engine.Assemble(cl, hs2)}, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h2.Close()
		h2.trivyScanner = newTrivyFakeScanner()
		h2.trivyLocation = time.UTC
		h2.initTrivy(context.Background())
		snap2 := h2.trivyCol.snapshot()
		if cov, ok := findCoverage(snap2, remoteID); !ok || cov.Status != trivy.Succeeded {
			t.Fatalf("reopened +5s clock skew coverage = %+v (ok=%t), want succeeded", cov, ok)
		}
		if h2.trivyCol.storageFail {
			t.Fatal("reopened +5s clock skew checkpoint triggered storageFail")
		}
	})
}

func TestCollectorMalformedCheckpointGivesStorageWarningAndNeverClean(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := scope.ID{Project: "shop", Environment: "prod"}
		sh, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}

		const localID = "node1aaaaaaaaaaaaaaaaaaaa"
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

		cl := &trivyTestCluster{
			nodes:    []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web")},
		}
		hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
		if err != nil {
			t.Fatal(err)
		}
		sh.Engine = engine.Assemble(cl, hs)

		scanner := newTrivyFakeScanner()
		scanner.setFindings(trivyImgA, []trivy.Finding{}) // clean

		// Phase 1: run a clean scan so host state.json on disk has a clean report, then close.
		h1, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		recordStoredReleases(t, h1.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
		})
		// Seed a failing check record in the environment store.
		failingCheck := state.CheckState{Name: "vulnerabilities:api/web", State: "critical", Detail: "1 critical"}
		if err := h1.runtimes[env].deployment.Store.PutCheck(context.Background(), failingCheck); err != nil {
			h1.Close()
			t.Fatal(err)
		}
		h1.trivyScanner = scanner
		h1.trivyLocation = time.UTC
		h1.initTrivy(context.Background())

		wCtx1, cancelW1 := context.WithCancel(context.Background())
		wDone1 := make(chan struct{})
		go func() {
			defer close(wDone1)
			h1.trivyCol.local.Run(wCtx1)
		}()
		slot1, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			cancelW1()
			<-wDone1
			h1.Close()
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), slot1); err != nil {
			cancelW1()
			<-wDone1
			h1.Close()
			t.Fatal(err)
		}
		synctest.Wait()
		cancelW1()
		<-wDone1

		// Write malformed bytes into trivy_checkpoint before restarting.
		const sentinelPayload = `{corrupt-sentinel-payload`
		if err := h1.cluster.store.PutTrivyCheckpoint(context.Background(), []byte(sentinelPayload)); err != nil {
			h1.Close()
			t.Fatal(err)
		}
		h1.Close()

		if err := trivy.WaitUntil(context.Background(), trivy.Now().Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}

		// Phase 2: restart with malformed stored checkpoint.
		var logBuf bytes.Buffer
		sh2 := Shared{Engine: engine.Assemble(cl, hs), Log: testMessageLogger(func(s string) { logBuf.WriteString(s + "\n") })}
		h2, err := Open(sh2, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h2.Close()
		h2.trivyScanner = scanner
		h2.trivyLocation = time.UTC
		h2.initTrivy(context.Background())

		// Fixed storage warning must be surfaced without echoing the malformed payload.
		if strings.Contains(logBuf.String(), sentinelPayload) {
			t.Fatalf("log leaked malformed checkpoint payload: %q", logBuf.String())
		}
		snapInit := h2.trivyCol.snapshot()
		if cov, ok := findCoverage(snapInit, localID); !ok || cov.Status != trivy.Failed || cov.Reason != trivyscan.ReasonUnavailableStorage {
			t.Fatalf("startup snapshot coverage after corrupt checkpoint = %+v (ok=%t), want failed/unavailable storage", cov, ok)
		}

		// Persisted failing check record must remain untouched.
		checks, err := h2.runtimes[env].deployment.Store.Checks(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		foundFailing := false
		for _, chk := range checks {
			if chk.Name == failingCheck.Name && chk.State == "critical" {
				foundFailing = true
			}
		}
		if !foundFailing {
			t.Fatalf("existing failing check record lost: %+v", checks)
		}

		// Immediate collect with the old clean host state.json must NEVER yield a clean result.
		h2.trivyCol.collect(context.Background())
		wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
		if a, ok := findAssessment(h2.trivyCol.snapshot(), wWeb); !ok || a.Complete || a.Severity() == "ok" {
			t.Fatalf("assessment after corrupt checkpoint with old clean file = %+v (ok=%t), must NOT be clean/ok", a, ok)
		}
	})
}

type trivyHoldScanner struct {
	mu      sync.Mutex
	calls   int
	holdAt  int
	entered chan struct{}
	release chan struct{}
}

func (s *trivyHoldScanner) Update(ctx context.Context) error {
	return ctx.Err()
}

func (s *trivyHoldScanner) Scan(ctx context.Context, _ string) ([]trivy.Finding, error) {
	s.mu.Lock()
	s.calls++
	hold := s.holdAt > 0 && s.calls == s.holdAt
	entered := s.entered
	release := s.release
	s.mu.Unlock()

	if hold {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []trivy.Finding{}, nil
}

func (s *trivyHoldScanner) scanCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestCollectorLazyLocalWorkerStartsWhenDockerAnswersLater(t *testing.T) {
	t.Run("recovers from startup failure and scans next slot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := scope.ID{Project: "shop", Environment: "prod"}
			sh, f := hostedFile(t, env)
			hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
			f.Server = "box"
			f.Cluster.Trivy = &trivy.Config{Hour: hour}

			const localID = "node1aaaaaaaaaaaaaaaaaaaa"
			local := newTrivySyncHost(localID)
			local.nodeErr = errors.New("docker starting")
			local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

			cl := &trivyTestCluster{
				nodes:    []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
				services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web")},
			}
			hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
			if err != nil {
				t.Fatal(err)
			}
			sh.Engine = engine.Assemble(cl, hs)

			scanner := &trivyHoldScanner{}
			collected := make(chan struct{}, 16)
			h, err := Open(sh, f)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()

			manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
			recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
				{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			})

			h.trivyScanner = scanner
			h.trivyLocation = time.UTC
			h.trivyOnCollect = func() {
				select {
				case collected <- struct{}{}:
				default:
				}
			}

			if err := h.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitEvent(t, collected, "initial collection while Docker unavailable")

			// While Docker cannot answer NodeIDOf, local coverage must fail with "inventory"
			// (never routed through TrivyReport as "unregistered").
			snap0 := h.trivyCol.snapshot()
			var localCov0 trivy.Coverage
			foundLocal0 := false
			for _, cov := range snap0.Coverage {
				if cov.Server == "box" {
					localCov0 = cov
					foundLocal0 = true
					break
				}
			}
			if !foundLocal0 || localCov0.Status != trivy.Failed || localCov0.Reason != trivyscan.ReasonInventory {
				t.Fatalf("local coverage while Docker unavailable = %+v (found=%t), want Failed with reason %q", localCov0, foundLocal0, trivyscan.ReasonInventory)
			}
			if got := trivyHealth(localCov0, trivy.Now()); !strings.Contains(got.Detail, trivyscan.ReasonInventory) || strings.Contains(got.Detail, "unregistered") {
				t.Fatalf("trivyHealth while Docker unavailable = %+v, want inventory warning", got)
			}

			// Docker now answers NodeIDOf; on the next scheduled collection tick the
			// collector must lazily build and start the single local worker without
			// restarting the agent.
			local.mu.Lock()
			local.nodeErr = nil
			local.mu.Unlock()

			if err := trivy.WaitUntil(context.Background(), trivy.Now().Add(trivyCollectInterval)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			waitEvent(t, collected, "collection after Docker answers")

			// Advance to the next scheduled daily slot; the late worker must run the scan
			// and wake collection without restarting the agent.
			slot1, err := trivy.Next(hour, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), slot1); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()

			if got := scanner.scanCount(); got != 1 {
				t.Fatalf("late local worker scan count after slot1 = %d, want 1", got)
			}
			snap1 := h.trivyCol.snapshot()
			if cov, ok := findCoverage(snap1, localID); !ok || cov.Status != trivy.Succeeded {
				t.Fatalf("local coverage after late worker scan = %+v (ok=%t), want Succeeded", cov, ok)
			}
			wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
			if a, ok := findAssessment(snap1, wWeb); !ok || !a.Complete || a.Severity() != "ok" {
				t.Fatalf("assessment after late worker scan = %+v (ok=%t), want complete ok", a, ok)
			}
		})
	})

	t.Run("shutdown joins late worker before closing stores", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := scope.ID{Project: "shop", Environment: "prod"}
			sh, f := hostedFile(t, env)
			hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
			f.Server = "box"
			f.Cluster.Trivy = &trivy.Config{Hour: hour}

			const localID = "node1aaaaaaaaaaaaaaaaaaaa"
			local := newTrivySyncHost(localID)
			local.nodeErr = errors.New("docker starting")
			local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

			cl := &trivyTestCluster{
				nodes:    []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
				services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web")},
			}
			hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
			if err != nil {
				t.Fatal(err)
			}
			sh.Engine = engine.Assemble(cl, hs)

			scanEntered := make(chan struct{}, 2)
			scanRelease := make(chan struct{})
			releaseScan := sync.OnceFunc(func() { close(scanRelease) })
			defer releaseScan()

			scanner := &trivyHoldScanner{
				holdAt:  1,
				entered: scanEntered,
				release: scanRelease,
			}

			collected := make(chan struct{}, 16)
			h, err := Open(sh, f)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				releaseScan()
				h.Close()
			}()

			manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
			recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
				{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			})

			h.trivyScanner = scanner
			h.trivyLocation = time.UTC
			h.trivyOnCollect = func() {
				select {
				case collected <- struct{}{}:
				default:
				}
			}

			if err := h.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitEvent(t, collected, "initial collection while Docker unavailable")

			// Docker answers before the next collection tick, lazily starting the local worker.
			local.mu.Lock()
			local.nodeErr = nil
			local.mu.Unlock()
			if err := trivy.WaitUntil(context.Background(), trivy.Now().Add(trivyCollectInterval)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			waitEvent(t, collected, "collection that lazily starts local worker")

			// Advance to slot1 where the late worker holds inside Scan until released.
			slot1, err := trivy.Next(hour, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), slot1); err != nil {
				t.Fatal(err)
			}
			waitEvent(t, scanEntered, "late local worker entering scan")

			closeDone := make(chan struct{})
			go func() {
				defer close(closeDone)
				h.Close()
			}()
			synctest.Wait()

			select {
			case <-closeDone:
				t.Fatal("Host.Close returned before late local worker exited")
			default:
			}
			if _, err := h.cluster.store.Checks(context.Background()); errors.Is(err, state.ErrClosed) {
				t.Fatal("cluster store closed before late local worker joined")
			}
			if _, err := h.runtimes[env].deployment.Store.Checks(context.Background()); errors.Is(err, state.ErrClosed) {
				t.Fatal("environment store closed before late local worker joined")
			}

			releaseScan()
			waitEvent(t, closeDone, "Host.Close after releasing late local worker")
			if _, err := h.cluster.store.Checks(context.Background()); !errors.Is(err, state.ErrClosed) {
				t.Fatalf("cluster store after Host.Close = %v, want state.ErrClosed", err)
			}
			if _, err := h.runtimes[env].deployment.Store.Checks(context.Background()); !errors.Is(err, state.ErrClosed) {
				t.Fatalf("env store after Host.Close = %v, want state.ErrClosed", err)
			}
			if got := scanner.scanCount(); got != 1 {
				t.Fatalf("total scan count = %d, want 1 (only one worker)", got)
			}
		})
	})

	t.Run("missing local worker never routes agent node through TrivyReport", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := scope.ID{Project: "shop", Environment: "prod"}
			sh, f := hostedFile(t, env)
			f.Server = "box"
			// Invalid hour causes worker.Load to fail while NodeIDOf succeeds in trivyOwnership.
			f.Cluster.Trivy = &trivy.Config{Hour: trivy.Hour(99)}

			const localID = "node1aaaaaaaaaaaaaaaaaaaa"
			local := newTrivySyncHost(localID)
			cl := &trivyTestCluster{
				nodes: []engine.Node{{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			}
			hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
			if err != nil {
				t.Fatal(err)
			}
			sh.Engine = engine.Assemble(cl, hs)

			h, err := Open(sh, f)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			h.trivyScanner = newTrivyFakeScanner()
			h.trivyLocation = time.UTC
			h.initTrivy(context.Background())

			if h.trivyCol.localWorker() != nil {
				t.Fatal("expected nil local worker when Load fails")
			}
			h.trivyCol.collect(context.Background())
			cov, ok := findCoverage(h.trivyCol.snapshot(), localID)
			if !ok || cov.Status != trivy.Failed || cov.Reason != trivyscan.ReasonInventory {
				t.Fatalf("local coverage with nil worker = %+v (ok=%t), want Failed with reason %q", cov, ok, trivyscan.ReasonInventory)
			}
		})
	})
}

func TestCollectorTransientFailureDoesNotLeaveTrivyWarning(t *testing.T) {
	for _, phase := range []string{"well_before_slot", "before_slot", "running", "missed_slot"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				env := scope.ID{Project: "shop", Environment: "prod"}
				sh, f := hostedFile(t, env)
				hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
				f.Server = "box"
				f.Cluster.Trivy = &trivy.Config{Hour: hour}

				const (
					localID  = "node1aaaaaaaaaaaaaaaaaaaa"
					remoteID = "node2bbbbbbbbbbbbbbbbbbbb"
				)
				local := newTrivySyncHost(localID)
				local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))

				remoteNode := startTrivyTestNode(t, "worker1", remoteID, *f.Cluster.Trivy, time.UTC)
				remoteNode.docker.setRunning("ctr-remote", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-2"))
				remoteNode.scanner.setFindings(trivyImgB, []trivy.Finding{})

				var failRemote atomic.Bool
				flakyDial := func(ctx context.Context) (net.Conn, error) {
					if failRemote.Load() {
						return nil, context.DeadlineExceeded
					}
					return remoteNode.dial(ctx)
				}

				cl := &trivyTestCluster{
					nodes: []engine.Node{
						{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
						{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
					},
					services: map[string]engine.ServiceSnapshot{
						"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
						"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
					},
				}
				hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
				if err != nil {
					t.Fatal(err)
				}
				hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remoteNode.token}, flakyDial)
				sh.Engine = engine.Assemble(cl, hs)

				localScanner := newTrivyFakeScanner()
				localScanner.setFindings(trivyImgA, []trivy.Finding{})

				h, err := Open(sh, f)
				if err != nil {
					t.Fatal(err)
				}
				defer h.Close()

				manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
				recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, []state.Binding{
					{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
					{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
				})

				h.trivyScanner = localScanner
				h.trivyLocation = time.UTC
				h.initTrivy(context.Background())

				wCtx, cancelW := context.WithCancel(context.Background())
				wDone := make(chan struct{})
				go func() {
					defer close(wDone)
					h.trivyCol.local.Run(wCtx)
				}()
				defer func() {
					cancelW()
					<-wDone
				}()

				// Complete initial daily scan on both local and remote servers.
				h.trivyCol.collect(context.Background())
				slot1, err := trivy.Next(hour, time.UTC, trivy.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := trivy.WaitUntil(context.Background(), slot1); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				h.trivyCol.collect(context.Background())

				wWorker := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
				if cov, ok := findCoverage(h.trivyCol.snapshot(), remoteID); !ok || cov.Status != trivy.Succeeded {
					t.Fatalf("initial remote coverage = %+v (ok=%t), want Succeeded", cov, ok)
				}

				if phase == "missed_slot" {
					remoteNode.cancel()
					<-remoteNode.done
				}
				next := remoteNode.worker.Snapshot().Next
				var releaseScan func()
				if phase == "running" {
					gate := make(chan struct{})
					var release sync.Once
					releaseScan = func() { release.Do(func() { close(gate) }) }
					defer releaseScan()
					remoteNode.scanner.mu.Lock()
					remoteNode.scanner.blockScan = gate
					remoteNode.scanner.mu.Unlock()
					if err := trivy.WaitUntil(context.Background(), next); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					h.trivyCol.collect(context.Background())
					if cov, _ := findCoverage(h.trivyCol.snapshot(), remoteID); cov.Status != trivy.Running || !cov.RequireAfter.IsZero() {
						t.Fatalf("initial running coverage = %+v", cov)
					}
				} else if phase == "well_before_slot" {
					if err := trivy.WaitUntil(context.Background(), trivy.Now().Add(time.Minute)); err != nil {
						t.Fatal(err)
					}
				} else if err := trivy.WaitUntil(context.Background(), next.Add(-20*time.Second)); err != nil {
					t.Fatal(err)
				}
				failRemote.Store(true)
				h.trivyCol.collect(context.Background())

				covOutage, ok := findCoverage(h.trivyCol.snapshot(), remoteID)
				if !ok || covOutage.Status != trivy.Failed || !covOutage.RequireAfter.IsZero() {
					t.Fatalf("outage remote coverage = %+v (ok=%t), want Failed with zero RequireAfter", covOutage, ok)
				}
				if res := trivyHealth(covOutage, trivy.Now()); res.State != "warning" {
					t.Fatalf("trivyHealth during outage = %+v, want warning", res)
				}

				delay := 10 * time.Second
				if phase == "well_before_slot" {
					delay = time.Minute
				}
				if phase == "missed_slot" {
					delay = 30 * time.Second
				}
				if err := trivy.WaitUntil(context.Background(), trivy.Now().Add(delay)); err != nil {
					t.Fatal(err)
				}
				failRemote.Store(false)
				h.trivyCol.collect(context.Background())

				snapRecovered := h.trivyCol.snapshot()
				covRecovered, ok := findCoverage(snapRecovered, remoteID)
				if phase == "missed_slot" {
					if !ok || covRecovered.Status != trivy.Failed || covRecovered.Reason != "fresh scan required" {
						t.Fatalf("old report across missed slot = %+v", covRecovered)
					}
					return
				}
				want, health := trivy.Succeeded, "ok"
				if phase == "running" {
					want, health = trivy.Running, "unknown"
				}

				if !ok || covRecovered.Status != want || !covRecovered.RequireAfter.IsZero() {
					t.Errorf("recovered remote coverage = %+v (ok=%t), want %s with zero RequireAfter", covRecovered, ok, want)
				}
				if res := trivyHealth(covRecovered, trivy.Now()); res.State != health {
					t.Fatalf("trivyHealth after transient failure = %+v, want %s", res, health)
				}
				if a, ok := findAssessment(snapRecovered, wWorker); !ok || !a.Complete || a.Severity() != "ok" {
					t.Errorf("worker assessment after transient failure = %+v (ok=%t), want complete ok", a, ok)
				}
				if releaseScan != nil {
					remoteNode.scanner.setFindings(trivyImgB, []trivy.Finding{trivyCritFinding})
					releaseScan()
					synctest.Wait()
					h.trivyCol.collect(context.Background())
					if cov, _ := findCoverage(h.trivyCol.snapshot(), remoteID); cov.Status != trivy.Succeeded || !cov.RequireAfter.IsZero() {
						t.Fatalf("completed coverage = %+v", cov)
					}
					if a, ok := findAssessment(h.trivyCol.snapshot(), wWorker); !ok || !a.Complete || a.Severity() != "critical" {
						t.Fatalf("completed assessment = %+v", a)
					}
				}

			})
		})
	}
}

func TestCollectorUpgradeWhileRemoteScanIsRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		env := scope.ID{Project: "shop", Environment: "prod"}
		_, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}
		const localID, remoteID = "node1aaaaaaaaaaaaaaaaaaaa", "node2bbbbbbbbbbbbbbbbbbbb"
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))
		remote := startTrivyTestNode(t, "worker1", remoteID, *f.Cluster.Trivy, time.UTC)
		remote.docker.setRunning("ctr-remote", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-2"))
		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
				"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
			},
		}
		var failDial atomic.Bool
		var failedDials atomic.Int32
		openHost := func() *Host {
			t.Helper()
			hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
			if err != nil {
				t.Fatal(err)
			}
			hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remote.token}, func(ctx context.Context) (net.Conn, error) {
				if failDial.Load() {
					failedDials.Add(1)
					return nil, context.DeadlineExceeded
				}
				return remote.dial(ctx)
			})
			h, err := Open(Shared{Engine: engine.Assemble(cl, hs)}, f)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(h.Close)
			h.trivyScanner = newTrivyFakeScanner()
			h.trivyLocation = time.UTC
			return h
		}
		h := openHost()
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
		})
		h.initTrivy(ctx)
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			h.trivyCol.local.Run(workerCtx)
		}()
		defer func() { cancelWorker(); <-workerDone }()
		h.trivyCol.collect(ctx)
		slot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(ctx, slot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(ctx)
		initial := h.trivyCol.snapshot()
		cov, ok := findCoverage(initial, remoteID)
		if !ok || cov.Status != trivy.Succeeded {
			t.Fatalf("initial coverage = %+v, want succeeded", cov)
		}
		lastSuccess := cov.LastSuccess
		gate, entered := make(chan struct{}), make(chan string, 1)
		defer close(gate)
		remote.scanner.mu.Lock()
		remote.scanner.blockScan, remote.scanner.scanEntered = gate, entered
		remote.scanner.mu.Unlock()
		if err := trivy.WaitUntil(ctx, cov.Next); err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(time.Minute):
			t.Fatal("remote rescan did not enter scanner")
		}
		synctest.Wait()
		h.trivyCol.collect(ctx)
		running := remote.worker.Snapshot()
		if running.Status != trivy.Running {
			t.Fatalf("held remote report = %+v", running)
		}
		var wire map[string]json.RawMessage
		data, err := json.Marshal(h.trivyCol.snapshot())
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &wire); err != nil {
			t.Fatal(err)
		}
		var coverage []map[string]json.RawMessage
		if err := json.Unmarshal(wire["coverage"], &coverage); err != nil {
			t.Fatal(err)
		}
		for _, c := range coverage {
			delete(c, "slot")
			delete(c, "observed_status")
			delete(c, "report_hash")
		}
		wire["coverage"], err = json.Marshal(coverage)
		if err != nil {
			t.Fatal(err)
		}
		data, err = json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.cluster.store.PutTrivyCheckpoint(ctx, data); err != nil {
			t.Fatal(err)
		}
		cancelWorker()
		<-workerDone
		h.Close()

		h2 := openHost()
		h2.initTrivy(ctx)
		failDial.Store(true)
		h2.trivyCol.collect(ctx)
		cov, ok = findCoverage(h2.trivyCol.snapshot(), remoteID)
		if failedDials.Load() == 0 || !ok || cov.Status != trivy.Failed || cov.ObservedStatus != trivy.Running || !cov.Slot.Equal(running.Slot) {
			t.Fatalf("first failed collection lost the running observation: %+v, failed dials %d", cov, failedDials.Load())
		}
		persisted, err := h2.cluster.store.TrivyCheckpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reloaded, err := trivy.DecodeCheckpoint(persisted, trivy.Now().Add(trivy.ClockSkew))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(mustJSON(t, reloaded), mustJSON(t, h2.trivyCol.snapshot())) {
			t.Fatal("failed collection was not persisted")
		}
		h2.Close()
		h3 := openHost()
		h3.initTrivy(ctx)
		failDial.Store(false)
		h3.trivyCol.collect(ctx)
		snap := h3.trivyCol.snapshot()
		cov, ok = findCoverage(snap, remoteID)
		if !ok || cov.Status != trivy.Running || !cov.Slot.Equal(running.Slot) || !cov.LastSuccess.Equal(lastSuccess) || !cov.RequireAfter.IsZero() {
			t.Errorf("reconnected remote coverage = %+v, want unchanged running observation and previous success", cov)
		}
		w := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		if a, ok := findAssessment(snap, w); !ok || !a.Complete || a.Severity() != "ok" {
			t.Errorf("reconnected worker assessment = %+v, want complete clean previous success", a)
		}
		if health := trivyHealth(cov, trivy.Now()); health.State != "unknown" || !strings.Contains(health.Detail, "running") {
			t.Errorf("remote scan health = %+v, want running", health)
		}
		if after := remote.worker.Snapshot(); after.Status != trivy.Running || !after.Slot.Equal(running.Slot) {
			t.Fatalf("remote scan completed before recovery: %+v", after)
		}
	})
}

func TestCollectorUsesResolvedNameWithoutNewReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		env := scope.ID{Project: "shop", Environment: "prod"}
		_, f := hostedFile(t, env)
		hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
		f.Server = "box"
		f.Cluster.Trivy = &trivy.Config{Hour: hour}
		const localID, remoteID = "node1aaaaaaaaaaaaaaaaaaaa", "node2bbbbbbbbbbbbbbbbbbbb"
		local := newTrivySyncHost(localID)
		local.setRunning("ctr-local", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-1"))
		remote := startTrivyTestNode(t, "worker1", remoteID, *f.Cluster.Trivy, time.UTC)
		remote.docker.setRunning("ctr-remote", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "task-2"))
		cl := &trivyTestCluster{
			nodes: []engine.Node{
				{ID: localID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
				{ID: remoteID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
			},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web":    serviceSnap("svc-web", "shop-prod-api-web"),
				"shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker"),
			},
		}
		var failDial atomic.Bool
		openHost := func() *Host {
			t.Helper()
			hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
			if err != nil {
				t.Fatal(err)
			}
			hs.RegisterForTest(engine.Remote{NodeID: remoteID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remote.token}, func(ctx context.Context) (net.Conn, error) {
				if failDial.Load() {
					return nil, context.DeadlineExceeded
				}
				return remote.dial(ctx)
			})
			h, err := Open(Shared{Engine: engine.Assemble(cl, hs)}, f)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(h.Close)
			h.trivyScanner = newTrivyFakeScanner()
			h.trivyLocation = time.UTC
			return h
		}
		h := openHost()
		recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"},
		})
		h.initTrivy(ctx)
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			h.trivyCol.local.Run(workerCtx)
		}()
		defer func() { cancelWorker(); <-workerDone }()
		h.trivyCol.collect(ctx)
		slot, err := trivy.Next(hour, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(ctx, slot); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(ctx)
		initial := h.trivyCol.snapshot()
		cov, ok := findCoverage(initial, remoteID)
		if !ok || cov.Status != trivy.Succeeded {
			t.Fatalf("initial coverage = %+v, want succeeded", cov)
		}
		if err := h.cluster.store.PutServer(ctx, remoteID, netip.MustParseAddrPort("127.0.0.1:7711"), remote.token); err != nil {
			t.Fatal(err)
		}
		lastSuccess, previousHash := cov.LastSuccess, cov.ReportHash
		cl.mu.Lock()
		cl.nodes[1].Hostname = "renamed-worker"
		cl.nodes[1].Labels = map[string]string{"kedgr.server": "renamed-worker"}
		cl.mu.Unlock()
		failDial.Store(true)
		h.trivyCol.collect(ctx)
		data, err := h.cluster.store.TrivyCheckpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		cp, err := trivy.DecodeCheckpoint(data, trivy.Now().Add(trivy.ClockSkew))
		if err != nil {
			t.Fatal(err)
		}
		cov, ok = findCoverage(cp, remoteID)
		if !ok || cov.Server != "renamed-worker" || cov.Status != trivy.Failed || cov.ReportHash != previousHash || !cov.LastSuccess.Equal(lastSuccess) {
			t.Errorf("stored resolved coverage = %+v", cov)
		}
		foundContribution := false
		for _, c := range cp.Contributions {
			if c.NodeID == remoteID {
				foundContribution = true
				if c.Server != "renamed-worker" || c.Report.Server != "renamed-worker" {
					t.Errorf("stored contribution kept old name: %+v", c)
				}
			}
		}
		if !foundContribution {
			t.Error("renamed contribution was lost")
		}
		checks, complete := h.cluster.trivyChecks()
		found := false
		for _, check := range checks {
			if check.Name() == "trivy:worker1" {
				t.Error("cluster check kept previous registration name")
			}
			if check.Name() == "trivy:renamed-worker" {
				found = true
				result := check.Run(ctx)
				t.Logf("captured renamed cluster check: %s: %s", result.State, result.Detail)
				if result.State != "warning" || !strings.Contains(result.Detail, cov.LastSuccess.UTC().Format(time.RFC3339)) {
					t.Errorf("renamed cluster check lost same-node evidence: %+v", result)
				}
			}
		}
		if !complete || !found {
			t.Errorf("renamed cluster check missing: complete %t, found %t", complete, found)
		}
	})
}

func trivyTaskCoverageHost(t *testing.T, webRunning bool) (*Host, *trivyTestCluster, *trivySyncHost) {
	t.Helper()
	env := scope.ID{Project: "shop", Environment: "prod"}
	sh, f := hostedFile(t, env)
	hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
	f.Server = "box"
	f.Cluster.Trivy = &trivy.Config{Hour: hour}
	local := newTrivySyncHost("node1aaaaaaaaaaaaaaaaaaaa")
	local.setRunning("control", trivyImgC, swarmLabels(env, "api", "control", "svc-control", "shop-prod-api-control", "task-control"))
	if webRunning {
		local.setRunning("web", trivyImgA, swarmLabels(env, "api", "web", "svc-web", "shop-prod-api-web", "task-web"))
	}
	cl := &trivyTestCluster{nodes: []engine.Node{
		{ID: local.nodeID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
		{ID: "node2bbbbbbbbbbbbbbbbbbbb", Hostname: "outside", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "outside"}},
		{ID: "node3cccccccccccccccccccc", Hostname: "outside2", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "outside2"}},
	}, services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": serviceSnap("svc-web", "shop-prod-api-web"), "shop-prod-api-control": serviceSnap("svc-control", "shop-prod-api-control")}, tasks: map[string][]engine.ServiceTask{}, taskErrs: map[string]error{}}
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
	if err != nil {
		t.Fatal(err)
	}
	sh.Engine = engine.Assemble(cl, hs)
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`, []state.Binding{
		{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web"},
		{App: "api", Role: "control", Unit: 1, Name: "shop-prod-api-control", ServiceID: "svc-control"},
	})
	h.trivyScanner = newTrivyFakeScanner()
	h.trivyLocation = time.UTC
	h.initTrivy(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.trivyCol.local.Run(ctx) }()
	t.Cleanup(func() { cancel(); waitEvent(t, done, "task coverage worker shutdown") })
	h.trivyCol.collect(context.Background())
	next, err := trivy.Next(hour, time.UTC, trivy.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := trivy.WaitUntil(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	h.trivyCol.collect(context.Background())
	cl.mu.Lock()
	cl.taskCalls = nil
	cl.mu.Unlock()
	return h, cl, local
}

func assertTrivyTaskCoverage(t *testing.T, h *Host, cl *trivyTestCluster, want string) {
	t.Helper()
	h.trivyCol.collect(context.Background())
	snap := h.trivyCol.snapshot()
	web := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	a, ok := findAssessment(snap, web)
	if !ok || a.Severity() != want || a.Complete != (want == "ok") {
		t.Errorf("task coverage web = %+v, want %s", a, want)
	}
	web.Role = "control"
	if control, ok := findAssessment(snap, web); !ok || !control.Complete || control.Severity() != "ok" {
		t.Errorf("task gap affected control: %+v", control)
	}
	cl.mu.Lock()
	calls := slices.Clone(cl.taskCalls)
	cl.taskCalls = nil
	cl.mu.Unlock()
	slices.Sort(calls)
	if !slices.Equal(calls, []string{"svc-control", "svc-web"}) {
		t.Errorf("manager task reads = %v, want one per live service", calls)
	}
}

func TestCollectorUnregisteredRunningTaskPreventsOK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, local := trivyTaskCoverageHost(t, true)
		cl.mu.Lock()
		cl.tasks["svc-web"] = []engine.ServiceTask{
			{ID: "local", ServiceID: "svc-web", NodeID: local.nodeID, State: "running", DesiredState: "running", Image: "example/api:v1@" + trivyImgA},
			{ID: "outside", ServiceID: "svc-web", NodeID: "node2bbbbbbbbbbbbbbbbbbbb", State: "running", DesiredState: "running", Image: "example/api:v2@" + trivyImgB},
		}
		cl.mu.Unlock()
		assertTrivyTaskCoverage(t, h, cl, "unknown")
		data, err := h.cluster.store.TrivyCheckpoint(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		cp, err := trivy.DecodeCheckpoint(data, trivy.Now().Add(trivy.ClockSkew))
		if err != nil {
			t.Fatal(err)
		}
		if len(cp.Coverage) != 1 || cp.Coverage[0].Server != "box" {
			t.Errorf("unregistered task invented scanner coverage: %+v", cp.Coverage)
		}
		// Equal manager references cannot prove equal immutable images on two hosts.
		cl.mu.Lock()
		cl.tasks["svc-web"][1].Image = cl.tasks["svc-web"][0].Image
		cl.mu.Unlock()
		read := h.trivyOwnership(context.Background())
		gaps := trivyTaskGaps(context.Background(), cl, mergeOwners(read.Servers), read.Servers)
		wantGap := trivy.Gap{Workload: trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}, NodeID: "node2bbbbbbbbbbbbbbbbbbbb", Reason: "unregistered swarm node"}
		if len(gaps) != 1 || gaps[0] != wantGap {
			t.Errorf("task gap lost exact node or workload identity: %+v", gaps)
		}
		w := h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].monitoring
		checks, err := w.vulnerabilityChecks(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range checks {
			if check.Name() == "vulnerabilities:api/web" {
				r := check.Run(context.Background())
				t.Logf("captured uncovered workload check: %s: %s", r.State, r.Detail)
				if r.State != "unknown" {
					t.Errorf("uncovered task check = %+v", r)
				}
			}
		}
	})
}

func TestTrivyTaskGapsUseActualRunningState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, _ := trivyTaskCoverageHost(t, true)
		for _, tc := range []struct{ state, desired, want string }{{"running", "shutdown", "unknown"}, {"invalid", "running", "unknown"}, {"complete", "running", "ok"}, {"shutdown", "shutdown", "ok"}} {
			t.Logf("actual %s, desired %s", tc.state, tc.desired)
			cl.mu.Lock()
			cl.tasks["svc-web"] = []engine.ServiceTask{{ID: "old-task", ServiceID: "svc-web", NodeID: "node2bbbbbbbbbbbbbbbbbbbb", State: tc.state, DesiredState: tc.desired}}
			cl.mu.Unlock()
			assertTrivyTaskCoverage(t, h, cl, tc.want)
		}
	})
}

func TestTrivyTaskReadFailureIsScoped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, local := trivyTaskCoverageHost(t, true)
		for _, name := range []string{"read_error", "missing_node", "mismatched_service", "missing_id", "missing_state", "nil_success", "empty_success"} {
			t.Logf("task result case %s", name)
			task := engine.ServiceTask{ID: "task", ServiceID: "svc-web", NodeID: local.nodeID, State: "running"}
			want := "unknown"
			cl.mu.Lock()
			delete(cl.taskErrs, "svc-web")
			switch name {
			case "read_error":
				cl.taskErrs["svc-web"] = errors.New("private task diagnostic")
			case "missing_node":
				task.NodeID = ""
			case "mismatched_service":
				task.ServiceID = "svc-web-other"
			case "missing_id":
				task.ID = ""
			case "missing_state":
				task.State = ""
			case "nil_success", "empty_success":
				want = "ok"
			}
			cl.tasks["svc-web"] = []engine.ServiceTask{task}
			if name == "nil_success" {
				cl.tasks["svc-web"] = nil
			}
			if name == "empty_success" {
				cl.tasks["svc-web"] = []engine.ServiceTask{}
			}
			cl.mu.Unlock()
			assertTrivyTaskCoverage(t, h, cl, want)
		}
	})
}

func TestCollectorAllReplicasUnregisteredStayUnknown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, local := trivyTaskCoverageHost(t, false)
		cl.mu.Lock()
		cl.tasks["svc-web"] = []engine.ServiceTask{{ID: "one", ServiceID: "svc-web", NodeID: "node2bbbbbbbbbbbbbbbbbbbb", State: "running"}, {ID: "two", ServiceID: "svc-web", NodeID: "node3cccccccccccccccccccc", State: "running"}}
		cl.mu.Unlock()
		assertTrivyTaskCoverage(t, h, cl, "unknown")
		local.setRunning("web", trivyImgA, swarmLabels(scope.ID{Project: "shop", Environment: "prod"}, "api", "web", "svc-web", "shop-prod-api-web", "task-web"))
		cl.mu.Lock()
		cl.tasks["svc-web"][0].NodeID = local.nodeID
		cl.taskCalls = nil
		cl.mu.Unlock()
		next := h.trivyCol.local.Snapshot().Next
		if err := trivy.WaitUntil(context.Background(), next); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		assertTrivyTaskCoverage(t, h, cl, "unknown")
	})
}

func trivyOwnershipExchangeHost(t *testing.T, composeManifest string, critical bool) (*Host, *trivyTestCluster, *trivySyncHost, *trivyTestNode) {
	t.Helper()
	env := scope.ID{Project: "shop", Environment: "prod"}
	sh, f := hostedFile(t, env)
	hour := trivy.Hour((trivy.Now().UTC().Hour() + 1) % 24)
	f.Server = "box"
	f.Cluster.Trivy = &trivy.Config{Hour: hour}
	local := newTrivySyncHost("node1aaaaaaaaaaaaaaaaaaaa")
	local.setRunning("control", trivyImgC, swarmLabels(env, "api", "control", "svc-control", "shop-prod-api-control", "control-task"))
	remote := startTrivyTestNode(t, "worker1", "node2bbbbbbbbbbbbbbbbbbbb", *f.Cluster.Trivy, time.UTC)
	bindings := []state.Binding{{App: "api", Role: "control", Unit: 1, Name: "shop-prod-api-control", ServiceID: "svc-control"}}
	manifestJSON := composeManifest
	if composeManifest == "" {
		manifestJSON = `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`
		bindings = append(bindings, state.Binding{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-worker"})
		remote.docker.setRunning("worker", trivyImgB, swarmLabels(env, "api", "worker", "svc-worker", "shop-prod-api-worker", "worker-task"))
	} else {
		remote.docker.setRunning("database", trivyImgB, map[string]string{"com.docker.compose.project": "owned-ledger", "com.docker.compose.service": "database", "com.docker.compose.oneoff": "False"})
		remote.docker.setRunning("cache", trivyImgA, map[string]string{"com.docker.compose.project": "owned-ledger", "com.docker.compose.service": "cache", "com.docker.compose.oneoff": "False"})
	}
	if critical {
		remote.scanner.setFindings(trivyImgB, []trivy.Finding{trivyCritFinding})
	}
	cl := &trivyTestCluster{nodes: []engine.Node{
		{ID: local.nodeID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
		{ID: remote.nodeID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}},
	}, services: map[string]engine.ServiceSnapshot{"shop-prod-api-control": serviceSnap("svc-control", "shop-prod-api-control"), "shop-prod-api-worker": serviceSnap("svc-worker", "shop-prod-api-worker")}}
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: remote.nodeID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remote.token}, remote.dial)
	sh.Engine = engine.Assemble(cl, hs)
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	recordStoredReleases(t, h.runtimes[env].deployment.Store, "r1", manifestJSON, bindings)
	h.trivyScanner = newTrivyFakeScanner()
	h.trivyLocation = time.UTC
	h.initTrivy(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.trivyCol.local.Run(ctx) }()
	t.Cleanup(func() { cancel(); waitEvent(t, done, "ownership fixture local worker shutdown") })
	h.trivyCol.collect(context.Background())
	next, err := trivy.Next(hour, time.UTC, trivy.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := trivy.WaitUntil(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	h.trivyCol.collect(context.Background())
	synctest.Wait()
	for _, a := range h.trivyCol.snapshot().Assessments {
		if !a.Complete {
			t.Fatalf("baseline ownership incomplete: %+v", a)
		}
	}
	return h, cl, local, remote
}

func holdTrivyCollectionExchange(t *testing.T, h *Host, remote *trivyTestNode) (func(), <-chan struct{}) {
	t.Helper()
	synctest.Wait()
	gate, entered := make(chan struct{}), make(chan struct{}, 1)
	release := sync.OnceFunc(func() { close(gate) })
	remote.docker.mu.Lock()
	remote.docker.invEntered, remote.docker.blockInv = entered, gate
	remote.docker.shouldBlockInv = func() bool { return true }
	remote.docker.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.trivyCol.collect(ctx) }()
	t.Cleanup(func() { release(); cancel(); waitEvent(t, done, "held collection shutdown") })
	waitEvent(t, entered, "remote exchange inventory entry")
	return release, done
}

func persistedTrivyCheckpoint(t *testing.T, h *Host) trivy.Checkpoint {
	t.Helper()
	data, err := h.cluster.store.TrivyCheckpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cp, err := trivy.DecodeCheckpoint(data, trivy.Now().Add(trivy.ClockSkew))
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func TestCollectorBindingChangesDuringExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, _, remote := trivyOwnershipExchangeHost(t, "", false)
		release, done := holdTrivyCollectionExchange(t, h, remote)
		store := h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].deployment.Store
		recordStoredReleases(t, store, "r2", `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v2"}}}`, []state.Binding{
			{App: "api", Role: "control", Unit: 1, Name: "shop-prod-api-control", ServiceID: "svc-control"},
			{App: "api", Role: "worker", Unit: 1, Name: "shop-prod-api-worker", ServiceID: "svc-new-worker"},
		})
		cl.mu.Lock()
		cl.services["shop-prod-api-worker"] = serviceSnap("svc-new-worker", "shop-prod-api-worker")
		cl.mu.Unlock()
		release()
		waitEvent(t, done, "collection after binding change")
		cp := persistedTrivyCheckpoint(t, h)
		worker := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		if a, ok := findAssessment(cp, worker); !ok || a.Complete || a.Severity() != "unknown" {
			t.Errorf("old binding completed new deployment: %+v", a)
		}
		worker.Role = "control"
		if a, ok := findAssessment(cp, worker); !ok || !a.Complete || a.Severity() != "ok" {
			t.Errorf("binding change affected control: %+v", a)
		}
		remote.docker.replaceContainers("new-worker", trivyImgB, swarmLabels(scope.ID{Project: "shop", Environment: "prod"}, "api", "worker", "svc-new-worker", "shop-prod-api-worker", "new-task"))
		h.trivyCol.collect(context.Background())
		worker.Role = "worker"
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), worker); !ok || !a.Complete || a.Severity() != "ok" {
			t.Errorf("stable binding did not regain coverage: %+v", a)
		}
	})
}

func TestCollectorComposeOwnershipChangesDuringExchange(t *testing.T) {
	for _, change := range []string{"project", "placement"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manifestJSON := `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"},"db":{"kind":"compose","file":"compose.yml","project_name":"owned-ledger","placement":{"server":"worker1"}}}}`
				h, _, local, remote := trivyOwnershipExchangeHost(t, manifestJSON, false)
				release, done := holdTrivyCollectionExchange(t, h, remote)
				updated := strings.Replace(manifestJSON, "owned-ledger", "new-ledger", 1)
				if change == "placement" {
					updated = strings.Replace(manifestJSON, `"server":"worker1"`, `"server":"box"`, 1)
				}
				recordStoredReleases(t, h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].deployment.Store, "r2", updated, []state.Binding{{App: "api", Role: "control", Unit: 1, Name: "shop-prod-api-control", ServiceID: "svc-control"}})
				release()
				waitEvent(t, done, "collection after Compose ownership change")
				cp := persistedTrivyCheckpoint(t, h)
				for _, role := range []string{"database", "cache"} {
					workload := trivy.Workload{Project: "shop", Environment: "prod", App: "db", Role: role, Kind: "compose"}
					if a, ok := findAssessment(cp, workload); !ok || a.Complete || a.Severity() != "unknown" {
						t.Errorf("changed Compose %s completed old physical owner: %+v", role, a)
					}
				}
				control := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "control", Kind: "image"}
				if a, ok := findAssessment(cp, control); !ok || !a.Complete {
					t.Errorf("Compose change affected control: %+v", a)
				}
				if change == "project" {
					remote.docker.replaceContainers("new-database", trivyImgB, map[string]string{"com.docker.compose.project": "new-ledger", "com.docker.compose.service": "database", "com.docker.compose.oneoff": "False"})
					remote.docker.setRunning("new-cache", trivyImgA, map[string]string{"com.docker.compose.project": "new-ledger", "com.docker.compose.service": "cache", "com.docker.compose.oneoff": "False"})
				} else {
					local.setRunning("moved-database", trivyImgB, map[string]string{"com.docker.compose.project": "owned-ledger", "com.docker.compose.service": "database", "com.docker.compose.oneoff": "False"})
					local.setRunning("moved-cache", trivyImgA, map[string]string{"com.docker.compose.project": "owned-ledger", "com.docker.compose.service": "cache", "com.docker.compose.oneoff": "False"})
				}
				h.trivyCol.collect(context.Background())
				if err := trivy.WaitUntil(context.Background(), h.trivyCol.local.Snapshot().Next); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				h.trivyCol.collect(context.Background())
				for _, a := range persistedTrivyCheckpoint(t, h).Assessments {
					if !a.Complete {
						t.Errorf("stable Compose owner stayed incomplete: %+v", a)
					}
				}
			})
		})
	}
}

func TestCollectorIncompleteSecondReadCannotRetire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, _, remote := trivyOwnershipExchangeHost(t, "", true)
		worker := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "worker", Kind: "image"}
		if a, ok := findAssessment(h.trivyCol.snapshot(), worker); !ok || a.Severity() != "critical" {
			t.Fatalf("baseline incident missing: %+v", a)
		}
		cl.mu.Lock()
		delete(cl.services, "shop-prod-api-worker")
		cl.mu.Unlock()
		release, done := holdTrivyCollectionExchange(t, h, remote)
		cl.mu.Lock()
		cl.nodesErr = errors.New("second ownership read unavailable")
		cl.mu.Unlock()
		release()
		waitEvent(t, done, "collection with failed second read")
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), worker); !ok || a.Complete || a.Severity() != "critical" {
			t.Errorf("failed second read retired incident: %+v, present %t", a, ok)
		}
		cl.mu.Lock()
		cl.nodesErr = nil
		cl.mu.Unlock()
		remote.docker.mu.Lock()
		remote.docker.containers = []engine.InventoryContainer{}
		remote.docker.mu.Unlock()
		h.trivyCol.collect(context.Background())
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), worker); ok {
			t.Errorf("stable absent workload did not retire: %+v", a)
		}
	})
}

func TestCollectorOwnershipRecheckDoesNotBlockDeploy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _, _, remote := trivyOwnershipExchangeHost(t, "", false)
		release, collectionDone := holdTrivyCollectionExchange(t, h, remote)
		// A mutex wait cannot advance synctest's failure watchdog.
		if !h.claimsMu.TryLock() {
			release()
			waitEvent(t, collectionDone, "collection after ownership-lock refusal")
			t.Fatal("collector held ownership lock during remote exchange")
		}
		h.claimsMu.Unlock()
		controller := h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].deployment
		type terminalResult struct {
			operation string
			err       error
		}
		result := make(chan terminalResult, 1)
		deployDone := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(func() { release(); cancel(); waitEvent(t, deployDone, "terminal-write worker shutdown") })
		go func() {
			defer close(deployDone)
			if _, err := controller.Foreign(ctx); err != nil {
				result <- terminalResult{err: err}
				return
			}
			op, _, err := controller.Store.Admit(ctx, state.Admission{RequestID: "deploy-during-trivy-exchange", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
			if err == nil {
				err = controller.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"})
			}
			result <- terminalResult{operation: op.ID, err: err}
		}()
		var got terminalResult
		select {
		case got = <-result:
		case <-time.After(time.Minute):
			t.Fatal("deployment terminal write blocked during collection")
		}
		waitEvent(t, deployDone, "deployment terminal write")
		if got.err != nil {
			t.Fatal(got.err)
		}
		synctest.Wait()
		select {
		case <-collectionDone:
			t.Error("deployment terminal write completed only after the held exchange ended")
		default:
		}
		op, err := controller.Store.Operation(context.Background(), got.operation)
		if err != nil || op.State != "succeeded" {
			t.Errorf("terminal deployment not committed: %+v, %v", op, err)
		}
		release()
		waitEvent(t, collectionDone, "collection after terminal write")
	})
}

// retirementTestHost loads a successful scanner record without running a timer
// or worker. The physical owner has already been removed from applied state.
func retirementTestHost(t *testing.T, compose bool) (*Host, *trivyTestCluster, *trivySyncHost, trivy.Workload, func() *Host) {
	t.Helper()
	ctx := context.Background()
	env := scope.ID{Project: "shop", Environment: "prod"}
	sh, f := hostedFile(t, env)
	f.Server = "box"
	slot := trivy.Now().UTC().Add(-time.Hour).Truncate(time.Hour)
	f.Cluster.Trivy = &trivy.Config{Hour: trivy.Hour(slot.Hour())}
	local := newTrivySyncHost("node1aaaaaaaaaaaaaaaaaaaa")
	local.containers = []engine.InventoryContainer{}
	cl := &trivyTestCluster{nodes: []engine.Node{{ID: local.nodeID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}}, services: map[string]engine.ServiceSnapshot{}, tasks: map[string][]engine.ServiceTask{}, taskErrs: map[string]error{}}
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
	if err != nil {
		t.Fatal(err)
	}
	sh.Engine = engine.Assemble(cl, hs)
	w := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	owner := trivy.Owner{Workload: w, ServiceID: "service1", ServiceName: "adopted-service"}
	if compose {
		w.Kind = "compose"
		owner = trivy.Owner{Workload: w, ComposeProject: "custom-project"}
		owner.Workload.Role = ""
	}
	r := trivy.Report{Version: 1, Server: "box", NodeID: local.nodeID, Slot: slot, Finished: slot.Add(time.Minute), LastSuccess: slot.Add(time.Minute), Next: slot.Add(24 * time.Hour), Status: trivy.Succeeded, Images: []trivy.Image{{ID: trivyImgA, Owners: []trivy.Workload{w}, Findings: []trivy.Finding{trivyCritFinding}}}}
	inv := trivy.InventorySnapshot{Server: "box", NodeID: local.nodeID, ObservedAt: trivy.Now().UTC(), Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgA}}}
	cp, err := trivy.Merge(trivy.Checkpoint{}, trivy.Evidence{Servers: []trivy.Observation{{Server: "box", NodeID: local.nodeID, Report: &r, Inventory: &inv}}, Owners: []trivy.Owner{owner}, OwnershipComplete: true}, trivy.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"), mustJSON(t, map[string]any{"version": 1, "claimed": slot, "report": r}), 0600); err != nil {
		t.Fatal(err)
	}
	open := func() *Host {
		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)
		h.trivyDir = dir
		h.trivyLocation = time.UTC
		h.trivyScanner = newTrivyFakeScanner()
		return h
	}
	h := open()
	if err := h.cluster.store.PutTrivyCheckpoint(ctx, mustJSON(t, cp)); err != nil {
		t.Fatal(err)
	}
	h.initTrivy(ctx)
	if h.trivyCol == nil {
		t.Fatal("collector not initialized")
	}
	return h, cl, local, w, func() *Host { h.Close(); h = open(); h.initTrivy(ctx); return h }
}

func assertRetirement(t *testing.T, h *Host, w trivy.Workload, retired bool) {
	t.Helper()
	h.trivyCol.collect(context.Background())
	a, ok := findAssessment(persistedTrivyCheckpoint(t, h), w)
	if ok == retired {
		t.Errorf("retired = %t, want %t; assessment %+v", !ok, retired, a)
	}
	if ok && (a.Complete || a.Severity() != "critical") {
		t.Errorf("unresolved incident = %+v", a)
	}
}

func TestCollectorRemovedSwarmOwnerWaitsForLastTask(t *testing.T) {
	h, cl, _, w, _ := retirementTestHost(t, false)
	for _, desired := range []string{"running", "shutdown"} {
		cl.tasks["service1"] = []engine.ServiceTask{{ID: "task1", ServiceID: "service1", NodeID: "unregistered", State: "running", DesiredState: desired}}
		assertRetirement(t, h, w, false)
	}
	cl.tasks["service1"] = nil
	assertRetirement(t, h, w, true)
	if len(cl.removedTaskCalls) != 3 {
		t.Errorf("historical deleted-service reads = %v", cl.removedTaskCalls)
	}
}

func TestCollectorRetirementAcceptsDecodedEmptyTaskLists(t *testing.T) {
	for _, live := range []bool{true, false} {
		for _, body := range []string{`[]`, `[{"ID":"foreign","ServiceID":"service2"}]`} {
			t.Run(fmt.Sprintf("live_%t_%s", live, body), func(t *testing.T) {
				var response atomic.Value
				response.Store(`[{"ID":"task1","ServiceID":"service1","NodeID":"outside","DesiredState":"shutdown","Status":{"State":"running"},"Spec":{}}]`)
				var filtered atomic.Bool
				real := inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/tasks") {
						filtered.Store(r.URL.Query().Get("filters") != "")
						_, _ = w.Write([]byte(response.Load().(string)))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				}).Cluster()
				h, cl, _, w, _ := retirementTestHost(t, false)
				cl.taskReader = real
				if live {
					cl.services["adopted-service"] = serviceSnap("service1", "adopted-service")
				}
				assertRetirement(t, h, w, false)
				response.Store(body)
				readCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				var tasks []engine.ServiceTask
				var err error
				if live {
					tasks, err = real.ServiceTasks(readCtx, "service1")
				} else {
					tasks, err = real.RemovedServiceTasks(readCtx, "service1")
				}
				if err != nil || len(tasks) != 0 || tasks != nil {
					t.Fatalf("decoded empty tasks = %#v, %v", tasks, err)
				}
				if filtered.Load() != live {
					t.Errorf("task query filtered = %t, want %t", filtered.Load(), live)
				}
				assertRetirement(t, h, w, true)
			})
		}
	}
}

func TestCollectorRetirementRejectsMalformedTaskLists(t *testing.T) {
	for _, live := range []bool{true, false} {
		for _, body := range []string{`null`, `{}`, `[{`, `[{"ID":"task1","ServiceID":"service1","Spec":[]}]`, `[] trailing`} {
			t.Run(fmt.Sprintf("live_%t_%s", live, body), func(t *testing.T) {
				real := inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }).Cluster()
				readCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				var err error
				if live {
					_, err = real.ServiceTasks(readCtx, "service1")
				} else {
					_, err = real.RemovedServiceTasks(readCtx, "service1")
				}
				if err == nil {
					t.Fatal("malformed task evidence accepted by engine")
				}
				h, cl, _, w, _ := retirementTestHost(t, false)
				cl.taskReader = real
				if live {
					cl.services["adopted-service"] = serviceSnap("service1", "adopted-service")
				}
				assertRetirement(t, h, w, false)
			})
		}
	}
}

// unknownStateTasks serves one matching task whose actual state is state.
func unknownStateTasks(t *testing.T, state *atomic.Value) engine.Cluster {
	t.Helper()
	return inventoryEngine(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tasks") {
			_, _ = fmt.Fprintf(w, `[{"ID":"task1","ServiceID":"service1","NodeID":"outside","DesiredState":"shutdown","Status":{"State":%q},"Spec":{}}]`, state.Load().(string))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}).Cluster()
}

func TestTrivyTaskGapsRejectUnknownTaskState(t *testing.T) {
	var state atomic.Value
	state.Store("invalid")
	real := unknownStateTasks(t, &state)
	w := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	owners := []trivy.Owner{{Workload: w, ServiceID: "service1", ServiceName: "shop-prod-api-web"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tasks, err := real.ServiceTasks(ctx, "service1")
	if err != nil || len(tasks) != 1 || tasks[0].State != "invalid" {
		t.Fatalf("decoded tasks = %#v, %v", tasks, err)
	}
	gaps := trivyTaskGaps(ctx, real, owners, map[string]serverOwnership{})
	if want := []trivy.Gap{{Workload: w, Reason: "task inventory unavailable"}}; !slices.Equal(gaps, want) {
		t.Errorf("unknown task state gaps = %+v, want %+v", gaps, want)
	}
	state.Store("shutdown")
	if gaps := trivyTaskGaps(ctx, real, owners, map[string]serverOwnership{}); len(gaps) != 0 {
		t.Errorf("known stopped task gaps = %+v", gaps)
	}
}

func TestCollectorRetirementRejectsUnknownTaskState(t *testing.T) {
	for _, live := range []bool{true, false} {
		t.Run(fmt.Sprintf("live_%t", live), func(t *testing.T) {
			var state atomic.Value
			state.Store("invalid")
			h, cl, _, w, _ := retirementTestHost(t, false)
			cl.taskReader = unknownStateTasks(t, &state)
			if live {
				cl.services["adopted-service"] = serviceSnap("service1", "adopted-service")
			}
			assertRetirement(t, h, w, false)
			state.Store("shutdown")
			assertRetirement(t, h, w, true)
		})
	}
}

func TestCollectorRetirementWaitsForNonterminalTask(t *testing.T) {
	for _, live := range []bool{true, false} {
		t.Run(fmt.Sprintf("live_%t", live), func(t *testing.T) {
			var state atomic.Value
			state.Store("starting")
			h, cl, _, w, _ := retirementTestHost(t, false)
			cl.taskReader = unknownStateTasks(t, &state)
			if live {
				cl.services["adopted-service"] = serviceSnap("service1", "adopted-service")
			}
			assertRetirement(t, h, w, false)
			state.Store("shutdown")
			assertRetirement(t, h, w, true)
		})
	}
}

func TestCollectorRetirementWaitsForNonterminalContainer(t *testing.T) {
	h, _, local, w, _ := retirementTestHost(t, true)
	healthy := newTrivySyncHost(local.nodeID)
	healthy.containers = []engine.InventoryContainer{}
	h.trivyCol.local.Inventory.Docker = healthy
	for _, tc := range []struct {
		state   string
		retired bool
	}{{"restarting", false}, {"exited", true}} {
		daemon, err := inventoryEngine(t, func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(rw, `[{"Id":"container1","State":%q,"Labels":{"com.docker.compose.project":"custom-project","com.docker.compose.service":"web"}}]`, tc.state)
		}).Hosts().Host(context.Background(), "test")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		containers, err := daemon.InventoryContainers(ctx)
		cancel()
		if err != nil || len(containers) != 1 || containers[0].State != tc.state {
			t.Fatalf("decoded containers = %#v, %v", containers, err)
		}
		local.containers = containers
		assertRetirement(t, h, w, tc.retired)
	}
}

func TestCollectorRetirementRejectsUnknownContainerState(t *testing.T) {
	h, _, local, w, _ := retirementTestHost(t, true)
	healthy := newTrivySyncHost(local.nodeID)
	healthy.containers = []engine.InventoryContainer{}
	h.trivyCol.local.Inventory.Docker = healthy
	for _, tc := range []struct {
		state   string
		retired bool
	}{{"invalid", false}, {"exited", true}} {
		daemon, err := inventoryEngine(t, func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(rw, `[{"Id":"container1","State":%q,"Labels":{"com.docker.compose.project":"custom-project","com.docker.compose.service":"web"}}]`, tc.state)
		}).Hosts().Host(context.Background(), "test")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		containers, err := daemon.InventoryContainers(ctx)
		cancel()
		if err != nil || len(containers) != 1 || containers[0].State != tc.state {
			t.Fatalf("decoded containers = %#v, %v", containers, err)
		}
		local.containers = containers
		assertRetirement(t, h, w, tc.retired)
	}
}

func TestCollectorRemovedComposeOwnerWaitsForContainer(t *testing.T) {
	h, _, local, w, reopen := retirementTestHost(t, true)
	local.containers = []engine.InventoryContainer{{ID: "container1", State: "running", ImageID: trivyImgA, Labels: map[string]string{"com.docker.compose.project": "custom-project", "com.docker.compose.service": "web"}}}
	assertRetirement(t, h, w, false)
	h = reopen()
	assertRetirement(t, h, w, false)
	local.containers = []engine.InventoryContainer{}
	assertRetirement(t, h, w, true)
}

func TestCollectorRemovedComposeOwnerWaitsForRemoteContainer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _, local, remote := trivyOwnershipExchangeHost(t, `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"},"db":{"kind":"compose","file":"compose.yml","project_name":"owned-ledger","placement":{"server":"worker1"}}}}`, true)
		store := h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].deployment.Store
		forgetApp(t, store, "db")
		w := trivy.Workload{Project: "shop", Environment: "prod", App: "db", Role: "database", Kind: "compose"}
		// Non-nil empty local inventory permits independent absence on this server.
		local.mu.Lock()
		if local.containers == nil {
			local.containers = []engine.InventoryContainer{}
		}
		local.mu.Unlock()
		assertRetirement(t, h, w, false)
		remote.docker.mu.Lock()
		remote.docker.containers = []engine.InventoryContainer{}
		remote.docker.mu.Unlock()
		assertRetirement(t, h, w, true)
	})
}

func TestCollectorRetirementRequiresCompleteListings(t *testing.T) {
	for _, name := range []string{"error", "nil", "missing_id", "missing_state", "missing_role", "unavailable_node", "empty", "partial_answer", "complete_answer"} {
		t.Run(name, func(t *testing.T) {
			h, _, local, w, _ := retirementTestHost(t, true)
			// Separate the valid scanner inventory from the independent raw listing.
			healthy := newTrivySyncHost(local.nodeID)
			healthy.containers = []engine.InventoryContainer{}
			h.trivyCol.local.Inventory.Docker = healthy
			local.containers = []engine.InventoryContainer{{ID: "container1", State: "exited", Labels: map[string]string{"com.docker.compose.project": "custom-project", "com.docker.compose.service": "web"}}}
			switch name {
			case "error":
				local.inventoryErr = errors.New("private inventory diagnostic")
			case "nil":
				local.containers = nil
			case "missing_id":
				local.containers[0].ID = ""
			case "missing_state":
				local.containers[0].State = ""
			case "missing_role":
				delete(local.containers[0].Labels, "com.docker.compose.service")
			case "unavailable_node":
				h.cluster.shared.Engine.Hosts().RegisterForTest(engine.Remote{NodeID: "missing-node", Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: []byte("test-token")}, func(context.Context) (net.Conn, error) { return nil, errors.New("private node diagnostic") })
			case "empty":
				local.containers = []engine.InventoryContainer{}
			case "partial_answer", "complete_answer":
				// The same empty array: only the status says whether it is the whole list.
				status := http.StatusOK
				if name == "partial_answer" {
					status = http.StatusPartialContent
				}
				daemon, err := inventoryEngine(t, func(rw http.ResponseWriter, _ *http.Request) {
					rw.WriteHeader(status)
					_, _ = rw.Write([]byte(`[]`))
				}).Hosts().Host(t.Context(), "test")
				if err != nil {
					t.Fatal(err)
				}
				local.containers, local.inventoryErr = daemon.InventoryContainers(t.Context())
			}
			assertRetirement(t, h, w, name == "empty" || name == "complete_answer")
		})
	}
}

func TestCheckpointHistoricalOwnersRoundTrip(t *testing.T) {
	h, _, _, w, reopen := retirementTestHost(t, false)
	first := h.trivyCol.snapshot()
	if len(first.Assessments) != 1 || len(first.Assessments[0].LastOwners) != 1 {
		t.Fatal("missing historical owner")
	}
	first.Assessments[0].LastOwners[0].ServiceID = "mutated"
	again := h.trivyCol.snapshot()
	if again.Assessments[0].LastOwners[0].ServiceID != "service1" {
		t.Fatal("snapshot shares historical owners")
	}
	// Legacy unowned checkpoints cannot recover an adopted service identity.
	legacy := persistedTrivyCheckpoint(t, h)
	legacy.Assessments[0].LastOwners = nil
	if err := h.cluster.store.PutTrivyCheckpoint(context.Background(), mustJSON(t, legacy)); err != nil {
		t.Fatal(err)
	}
	h = reopen()
	assertRetirement(t, h, w, false)
}

func trivyStartupFixture(t *testing.T) (func(bool) *Host, *sql.DB, trivy.Workload) {
	t.Helper()
	env := scope.ID{Project: "shop", Environment: "prod"}
	sh, f := hostedFile(t, env)
	f.Server = "box"
	slot := trivy.Now().UTC().Add(-2 * time.Hour).Truncate(time.Hour)
	cfg := &trivy.Config{Hour: trivy.Hour(slot.Hour())}
	f.Cluster.Trivy = cfg
	local := newTrivySyncHost("node1aaaaaaaaaaaaaaaaaaaa")
	local.setRunning("web", trivyImgA, swarmLabels(env, "api", "web", "service1", "adopted-service", "task1"))
	cl := &trivyTestCluster{nodes: []engine.Node{{ID: local.nodeID, Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}}, services: map[string]engine.ServiceSnapshot{"adopted-service": serviceSnap("service1", "adopted-service")}}
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
	if err != nil {
		t.Fatal(err)
	}
	sh.Engine = engine.Assemble(cl, hs)
	scanner := newTrivyFakeScanner()
	open := func(enabled bool) *Host {
		selected := f
		if !enabled {
			selected.Cluster.Trivy = nil
		}
		h, err := Open(sh, selected)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)
		h.trivyScanner = scanner
		h.trivyLocation = time.UTC
		return h
	}
	h := open(true)
	recordStoredReleases(t, h.runtimes[env].deployment.Store, "seed", `{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v1"}}}`, []state.Binding{{App: "api", Role: "web", Unit: 1, Name: "adopted-service", ServiceID: "service1"}})
	w := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	r := trivy.Report{Version: 1, Server: "box", NodeID: local.nodeID, Slot: slot, Finished: slot.Add(time.Minute), LastSuccess: slot.Add(time.Minute), Next: slot.Add(24 * time.Hour), Status: trivy.Succeeded, Images: []trivy.Image{{ID: trivyImgA, Owners: []trivy.Workload{w}, Findings: []trivy.Finding{}}}}
	inv := trivy.InventorySnapshot{Server: "box", NodeID: local.nodeID, ObservedAt: trivy.Now().UTC(), Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgA}}}
	cp, err := trivy.Merge(trivy.Checkpoint{}, trivy.Evidence{Servers: []trivy.Observation{{Server: "box", NodeID: local.nodeID, Report: &r, Inventory: &inv}}, Owners: []trivy.Owner{{Workload: w, ServiceID: "service1", ServiceName: "adopted-service"}}, OwnershipComplete: true}, trivy.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.cluster.store.PutTrivyCheckpoint(t.Context(), mustJSON(t, cp)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.trivyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.trivyDir, "state.json"), mustJSON(t, map[string]any{"version": 1, "claimed": slot, "report": r}), 0600); err != nil {
		t.Fatal(err)
	}
	h.Close()
	db, err := sql.Open("sqlite", filepath.Join(f.Cluster.StateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return open, db, w
}

func assertDisabledTrivyStartup(t *testing.T, h *Host) {
	t.Helper()
	synctest.Wait()
	if h.trivyCol != nil || h.trivyWorkerDone != nil || h.trivyCollectorDone != nil || len(h.trivyScanner.(*trivyFakeScanner).scans()) != 0 {
		t.Fatal("disabled startup initiated Trivy work")
	}
}

func TestDisabledStartupRetriesTrivyCheckpointDeletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open, _, _ := trivyStartupFixture(t)
		h := open(false)
		var attempts []context.Context
		h.trivyDeleteCheck = func(ctx context.Context) error {
			attempts = append(attempts, ctx)
			deadline, ok := ctx.Deadline()
			if !ok || deadline.Sub(trivy.Now()) != trivyStoreTimeout {
				t.Error("delete attempt lacks fresh bounded context")
			}
			if len(attempts) == 1 {
				return errors.New("transient private failure")
			}
			return nil
		}
		if err := h.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(attempts) != 2 {
			t.Errorf("delete attempts = %d, want 2", len(attempts))
		}
		if len(attempts) == 2 && attempts[0] == attempts[1] {
			t.Error("retry reused canceled context")
		}
		for _, ctx := range attempts {
			if ctx.Err() != context.Canceled {
				t.Error("attempt context not canceled promptly")
			}
		}
		if _, err := h.cluster.store.TrivyCheckpoint(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("checkpoint after retry = %v, want absent", err)
		}
		assertDisabledTrivyStartup(t, h)
	})
}

func TestDisabledStartupInvalidatesWhenDeleteKeepsFailing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open, db, w := trivyStartupFixture(t)
		if _, err := db.Exec(`CREATE TRIGGER refuse_delete BEFORE DELETE ON trivy_checkpoint BEGIN SELECT RAISE(ABORT,'private delete diagnostic'); END`); err != nil {
			t.Fatal(err)
		}
		disabled := open(false)
		if err := disabled.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertDisabledTrivyStartup(t, disabled)
		cp := persistedTrivyCheckpoint(t, disabled)
		if len(cp.Contributions) != 0 || len(cp.Assessments) != 0 || len(cp.Coverage) != 0 {
			t.Errorf("disabled fallback retained old evidence: %+v", cp)
		}
		disabled.Close()
		h := open(true)
		h.initTrivy(t.Context())
		if h.trivyCol.requireAfter.IsZero() || h.trivyCol.hasCurrent {
			t.Error("empty fallback did not establish fresh-success barrier")
		}
		h.trivyCol.collect(t.Context())
		a, ok := findAssessment(h.trivyCol.snapshot(), w)
		if !ok || a.Complete || a.Severity() == "ok" {
			t.Errorf("old report trusted after fallback: %+v", a)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); h.trivyCol.local.Run(ctx) }()
		t.Cleanup(func() { cancel(); waitEvent(t, done, "fresh worker shutdown") })
		next := h.trivyCol.local.Snapshot().Next
		if err := trivy.WaitUntil(t.Context(), next); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(t.Context())
		a, ok = findAssessment(h.trivyCol.snapshot(), w)
		if !ok || !a.Complete || a.Severity() != "ok" {
			t.Errorf("fresh slot did not restore coverage: %+v", a)
		}
	})
}

func TestDisabledStartupContinuesWhenInvalidationFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open, db, _ := trivyStartupFixture(t)
		for _, action := range []string{"DELETE", "INSERT", "UPDATE"} {
			if _, err := db.Exec(`CREATE TRIGGER refuse_` + action + ` BEFORE ` + action + ` ON trivy_checkpoint BEGIN SELECT RAISE(ABORT,'private invalidation diagnostic'); END`); err != nil {
				t.Fatal(err)
			}
		}
		h := open(false)
		before, err := h.cluster.store.TrivyCheckpoint(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		h.log = slog.New(slog.NewJSONHandler(&output, nil))
		if err := h.Start(t.Context()); err != nil {
			t.Fatalf("disabled startup unavailable: %v", err)
		}
		assertDisabledTrivyStartup(t, h)
		after, err := h.cluster.store.TrivyCheckpoint(t.Context())
		if err != nil || !bytes.Equal(before, after) {
			t.Errorf("failed invalidation changed old evidence: %v", err)
		}
		h.Close()
		found := false
		dec := json.NewDecoder(&output)
		for {
			var record map[string]any
			err := dec.Decode(&record)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if record["msg"] == "cannot clear trivy checkpoint" {
				found = true
				t.Logf("captured disabled warning: %+v", record)
			}
		}
		if !found || strings.Contains(output.String(), "private invalidation diagnostic") {
			t.Errorf("fixed invalidation warning missing or leaked cause: %s", output.String())
		}
		for _, action := range []string{"DELETE", "INSERT", "UPDATE"} {
			if _, err := db.Exec(`DROP TRIGGER refuse_` + action); err != nil {
				t.Fatal(err)
			}
		}
		next := open(false)
		if err := next.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := next.cluster.store.TrivyCheckpoint(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("later disabled startup did not clear old evidence: %v", err)
		}
	})
}

func TestEnabledRestartKeepsNonemptyTrivyCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open, _, w := trivyStartupFixture(t)
		h := open(true)
		h.initTrivy(t.Context())
		a, ok := findAssessment(h.trivyCol.snapshot(), w)
		if !ok || !a.Complete || a.Severity() != "ok" || !h.trivyCol.requireAfter.IsZero() {
			t.Errorf("enabled restart invalidated successful evidence: %+v, requireAfter %v", a, h.trivyCol.requireAfter)
		}
	})
}

func trivyJoinHost(t *testing.T) (func() *Host, *Host, *trivyTestNode, *atomic.Bool, trivy.Workload) {
	t.Helper()
	open, _, w := trivyStartupFixture(t)
	h := open(true)
	h.initTrivy(t.Context())
	remote := startTrivyTestNode(t, "worker1", "node2bbbbbbbbbbbbbbbbbbbb", *h.trivyCfg, time.UTC)
	remote.docker.setRunning("remote-web", trivyImgB, swarmLabels(scope.ID{Project: "shop", Environment: "prod"}, "api", "web", "service1", "adopted-service", "remote-task"))
	fail := &atomic.Bool{}
	fail.Store(true)
	hs := h.cluster.shared.Engine.Hosts()
	hs.RegisterForTest(engine.Remote{NodeID: remote.nodeID, Address: netip.MustParseAddrPort("127.0.0.1:7711"), Token: remote.token}, func(ctx context.Context) (net.Conn, error) {
		if fail.Load() {
			return nil, errors.New("private refused connection")
		}
		return remote.dial(ctx)
	})
	cl := h.cluster.shared.Engine.Cluster().(*trivyTestCluster)
	cl.nodes = append(cl.nodes, engine.Node{ID: remote.nodeID, Hostname: "worker1", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker1"}})
	if err := h.cluster.store.PutServer(t.Context(), remote.nodeID, netip.MustParseAddrPort("127.0.0.1:7711"), remote.token); err != nil {
		t.Fatal(err)
	}
	// A freshness barrier alone is not a scanner answer.
	h.trivyCol.requireAfter = trivy.Now().UTC()
	return func() *Host { next := open(true); next.initTrivy(t.Context()); return next }, h, remote, fail, w
}

func assertTrivyJoinPending(t *testing.T, h *Host, nodeID string, w trivy.Workload) {
	t.Helper()
	cp := persistedTrivyCheckpoint(t, h)
	cov, ok := findCoverage(cp, nodeID)
	if !ok || cov.Status != trivy.Pending || cov.Reason != "" || !cov.Next.IsZero() || !cov.Slot.IsZero() || !cov.LastSuccess.IsZero() || cov.ObservedStatus != "" || cov.ReportHash != "" {
		t.Errorf("never-reporting coverage = %+v, want synthetic pending", cov)
	}
	for _, c := range cp.Contributions {
		if c.NodeID == nodeID {
			t.Error("never-reporting node acquired a contribution")
		}
	}
	if a, ok := findAssessment(cp, w); !ok || a.Complete {
		t.Errorf("missing remote coverage granted complete workload: %+v", a)
	}
}

func advanceTrivyJoinSuccess(t *testing.T, h *Host, remote *trivyTestNode) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); h.trivyCol.local.Run(ctx) }()
	t.Cleanup(func() { cancel(); waitEvent(t, done, "join local worker shutdown") })
	if err := trivy.WaitUntil(t.Context(), remote.worker.Snapshot().Next); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	h.trivyCol.collect(t.Context())
	cov, ok := findCoverage(persistedTrivyCheckpoint(t, h), remote.nodeID)
	if !ok || cov.Status != trivy.Succeeded || cov.LastSuccess.IsZero() {
		t.Errorf("first successful report = %+v", cov)
	}
}

func TestCollectorNewRegistrationWaitsForFirstReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open, h, remote, fail, w := trivyJoinHost(t)
		h.trivyCol.collect(t.Context())
		assertTrivyJoinPending(t, h, remote.nodeID, w)
		cov, _ := findCoverage(persistedTrivyCheckpoint(t, h), remote.nodeID)
		if cov.RequireAfter.IsZero() {
			t.Error("freshness seed lost")
		}
		h.Close()
		h = open()
		h.trivyCol.collect(t.Context())
		assertTrivyJoinPending(t, h, remote.nodeID, w)
		fail.Store(false)
		h.trivyCol.collect(t.Context())
		cov, _ = findCoverage(persistedTrivyCheckpoint(t, h), remote.nodeID)
		if cov.Status != trivy.Pending || cov.Next.IsZero() || cov.ObservedStatus != trivy.Pending || cov.ReportHash == "" || !cov.LastSuccess.IsZero() {
			t.Errorf("accepted pending report = %+v", cov)
		}
		advanceTrivyJoinSuccess(t, h, remote)
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), w); !ok || !a.Complete {
			t.Errorf("first complete cluster report stayed incomplete: %+v", a)
		}
	})
}

func TestTrivyJoinDoesNotHideExplicitFailure(t *testing.T) {
	for _, kind := range []string{"malformed_hello", "identity_403", "token_refusal", "unsupported_protocol", "malformed_report", "http_failure"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, h, remote, _, _ := trivyJoinHost(t)
				hs := h.cluster.shared.Engine.Hosts()
				token := remote.token
				dial := remote.dial
				switch kind {
				case "identity_403":
					wrong := startTrivyTestNode(t, "different-worker", remote.nodeID, *h.trivyCfg, time.UTC)
					dial = wrong.dial
					token = wrong.token
					original := wrong.srv.Handler
					wrong.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						recorded := httptest.NewRecorder()
						original.ServeHTTP(recorded, r)
						if r.URL.Path == nodeproto.TrivyPath {
							t.Logf("captured identity refusal: HTTP %d %s", recorded.Code, recorded.Body.String())
							if recorded.Code != http.StatusForbidden {
								t.Error("identity fixture did not produce 403")
							}
						}
						for k, v := range recorded.Header() {
							w.Header()[k] = slices.Clone(v)
						}
						w.WriteHeader(recorded.Code)
						_, _ = w.Write(recorded.Body.Bytes())
					})
				case "token_refusal":
					token = []byte("wrong-token")
				default:
					ln := newPipeListener()
					srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token) {
							t.Error("fixture received unauthenticated exchange")
						}
						if r.URL.Path == nodeproto.HelloPath {
							if kind == "malformed_hello" {
								_, _ = io.WriteString(w, "private malformed hello")
								return
							}
							protocol := nodeproto.Protocol
							if kind == "unsupported_protocol" {
								protocol = 0
							}
							_, _ = fmt.Fprintf(w, `{"protocol":%d,"node_id":%q}`, protocol, remote.nodeID)
							return
						}
						if kind == "http_failure" {
							w.WriteHeader(http.StatusServiceUnavailable)
							return
						}
						_, _ = io.WriteString(w, "private malformed report")
					})}
					done := make(chan struct{})
					go func() { defer close(done); _ = srv.Serve(ln) }()
					t.Cleanup(func() { _ = srv.Close(); waitEvent(t, done, "join fixture server shutdown") })
					dial = ln.dial
				}
				hs.RegisterForTest(engine.Remote{NodeID: remote.nodeID, Token: token}, dial)
				h.trivyCol.collect(t.Context())
				cov, ok := findCoverage(persistedTrivyCheckpoint(t, h), remote.nodeID)
				result := trivyHealth(cov, trivy.Now())
				t.Logf("captured explicit failure: %s: %s", result.State, result.Detail)
				if !ok || cov.Status != trivy.Failed || result.State != monitor.Warning || !cov.LastSuccess.IsZero() {
					t.Errorf("explicit failure hidden: %+v; %+v", cov, result)
				}
			})
		})
	}
}

func TestTrivyJoinDoesNotHideLocalFailure(t *testing.T) {
	for _, kind := range []string{"local_worker", "missing_ownership", "budget_before_request", "parent_canceled"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, h, remote, _, _ := trivyJoinHost(t)
				localID := h.trivyCol.local.NodeID
				h.trivyCol.current = trivy.Checkpoint{Version: 1, Contributions: []trivy.Contribution{}, Assessments: []trivy.Assessment{}, Coverage: []trivy.Coverage{{Server: "box", NodeID: localID, Status: trivy.Pending, RequireAfter: trivy.Now()}, {Server: "worker1", NodeID: remote.nodeID, Status: trivy.Pending, RequireAfter: trivy.Now()}}}
				if err := h.cluster.store.PutTrivyCheckpoint(t.Context(), mustJSON(t, h.trivyCol.current)); err != nil {
					t.Fatal(err)
				}
				var dials atomic.Int32
				h.cluster.shared.Engine.Hosts().RegisterForTest(engine.Remote{NodeID: remote.nodeID, Token: remote.token}, func(ctx context.Context) (net.Conn, error) { dials.Add(1); return remote.dial(ctx) })
				target := remote.nodeID
				switch kind {
				case "local_worker":
					target = localID
					local := h.trivyCol.local.Inventory.Docker.(*trivySyncHost)
					local.nodeErr = errors.New("private local node unavailable")
					hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
					if err != nil {
						t.Fatal(err)
					}
					hs.RegisterForTest(engine.Remote{NodeID: remote.nodeID, Token: remote.token}, remote.dial)
					h.cluster.shared.Engine = engine.Assemble(h.cluster.shared.Engine.Cluster(), hs)
					h.trivyCol.local = nil
				case "missing_ownership":
					h.cluster.shared.Engine.Cluster().(*trivyTestCluster).nodesErr = errors.New("private manager error")
				case "budget_before_request":
					local := h.trivyCol.local.Inventory.Docker.(*trivySyncHost)
					local.blockInv = make(chan struct{})
					local.shouldBlockInv = func() bool { return true }
					t.Cleanup(func() { close(local.blockInv) })
					h.trivyCol.totalBudget = time.Minute
				case "parent_canceled":
					before := mustJSON(t, persistedTrivyCheckpoint(t, h))
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					h.trivyCol.collect(ctx)
					if !bytes.Equal(before, mustJSON(t, persistedTrivyCheckpoint(t, h))) || dials.Load() != 0 {
						t.Error("canceled collection published evidence or dialed remote")
					}
					return
				}
				h.trivyCol.collect(t.Context())
				cov, ok := findCoverage(persistedTrivyCheckpoint(t, h), target)
				if !ok || cov.Status != trivy.Failed || trivyHealth(cov, trivy.Now()).State != monitor.Warning {
					t.Errorf("local or pre-request failure hidden: %+v", cov)
				}
				if kind != "local_worker" && dials.Load() != 0 {
					t.Errorf("pre-request failure still dialed remote %d times", dials.Load())
				}
			})
		})
	}
}

func TestAwaitingFirstTrivyReportRequiresNoAnswerAndNoAcceptedEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, h, remote, _, _ := trivyJoinHost(t)
		_, _, noAnswer := h.cluster.shared.Engine.Hosts().TrivyReport(t.Context(), remote.nodeID, trivy.Ownership{Server: "worker1", NodeID: remote.nodeID, Owners: []trivy.Owner{}})
		for _, name := range []string{"none", "seed", "failed_without_answer", "other_identity", "pending_next", "observed_status", "hash", "last_success", "contribution", "unmarked_unreachable", "unmarked_transport"} {
			t.Logf("case %s", name)
			cp := emptyTrivyCheckpoint()
			cov := trivy.Coverage{Server: "worker1", NodeID: remote.nodeID, Status: trivy.Pending, RequireAfter: trivy.Now()}
			err := fmt.Errorf("exchange: %w", noAnswer)
			want := false
			switch name {
			case "none":
				want = true
			case "seed":
				want = true
				cp.Coverage = append(cp.Coverage, cov)
			case "failed_without_answer":
				want = true
				cov.Status = trivy.Failed
				cp.Coverage = append(cp.Coverage, cov)
			case "other_identity":
				want = true
				cov.NodeID = "old-node"
				cov.LastSuccess = trivy.Now().Add(-time.Hour)
				cp.Coverage = append(cp.Coverage, cov)
			case "pending_next":
				cov.Next = trivy.Now().Add(time.Hour)
				cp.Coverage = append(cp.Coverage, cov)
			case "observed_status":
				cov.ObservedStatus = trivy.Pending
				cp.Coverage = append(cp.Coverage, cov)
			case "hash":
				cov.ReportHash = strings.Repeat("a", 64)
				cp.Coverage = append(cp.Coverage, cov)
			case "last_success":
				cov.LastSuccess = trivy.Now().Add(-time.Hour)
				cp.Coverage = append(cp.Coverage, cov)
			case "contribution":
				contribution := cloneCheckpoint(h.trivyCol.snapshot()).Contributions[0]
				contribution.Server, contribution.NodeID = "worker1", remote.nodeID
				contribution.Report.Server, contribution.Report.NodeID = "worker1", remote.nodeID
				cp.Contributions = append(cp.Contributions, contribution)
			case "unmarked_unreachable":
				err = &engine.ServerError{Server: "worker1", Fault: engine.ServerUnreachable}
			case "unmarked_transport":
				err = engine.ErrTransport
			}
			if got := awaitingFirstTrivyReport(cp, remote.nodeID, err); got != want {
				t.Errorf("%s initial grace = %t, want %t", name, got, want)
			}
		}
	})
}

func TestCollectorHourChangeUsesEachWorkersSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC)
		if err := trivy.WaitUntil(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		open, _, w := trivyStartupFixture(t)
		h := open(true)
		h.trivyCfg.Hour = 23
		old := persistedTrivyCheckpoint(t, h)
		localReport := old.Contributions[0].Report
		localReport.Slot = time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
		localReport.Finished = localReport.Slot.Add(time.Minute)
		localReport.LastSuccess = localReport.Finished
		localReport.Next = localReport.Slot.Add(24 * time.Hour)
		remoteLoc, err := time.LoadLocation("Australia/Brisbane")
		if err != nil {
			t.Fatal(err)
		}
		remoteReport := localReport
		remoteReport.Server, remoteReport.NodeID = "worker1", "node2bbbbbbbbbbbbbbbbbbbb"
		remoteReport.Slot = time.Date(2026, 12, 16, 11, 0, 0, 0, remoteLoc).UTC()
		remoteReport.Finished = remoteReport.Slot.Add(time.Minute)
		remoteReport.LastSuccess = remoteReport.Finished
		remoteReport.Next = remoteReport.Slot.Add(24 * time.Hour)
		remoteReport.Images = []trivy.Image{{ID: trivyImgB, Owners: []trivy.Workload{w}, Findings: []trivy.Finding{}}}
		remote := startTrivyTestNode(t, remoteReport.Server, remoteReport.NodeID, *h.trivyCfg, remoteLoc, func(worker *trivyscan.Worker) {
			if err := os.MkdirAll(worker.Dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(worker.Dir, "state.json"), mustJSON(t, map[string]any{"version": 1, "claimed": remoteReport.Slot, "report": remoteReport}), 0600); err != nil {
				t.Fatal(err)
			}
		})
		remote.docker.setRunning("remote-web", trivyImgB, swarmLabels(scope.ID{Project: "shop", Environment: "prod"}, "api", "web", "service1", "adopted-service", "remote-task"))
		hs := h.cluster.shared.Engine.Hosts()
		hs.RegisterForTest(engine.Remote{NodeID: remote.nodeID, Token: remote.token}, remote.dial)
		cl := h.cluster.shared.Engine.Cluster().(*trivyTestCluster)
		cl.nodes = append(cl.nodes, engine.Node{ID: remote.nodeID, Hostname: remote.server, Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": remote.server}})
		if err := h.cluster.store.PutServer(t.Context(), remote.nodeID, netip.MustParseAddrPort("127.0.0.1:7711"), remote.token); err != nil {
			t.Fatal(err)
		}
		localInv := trivy.InventorySnapshot{Server: localReport.Server, NodeID: localReport.NodeID, ObservedAt: now, Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgA}}}
		remoteInv := trivy.InventorySnapshot{Server: remote.server, NodeID: remote.nodeID, ObservedAt: now, Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgB}}}
		cp, err := trivy.Merge(trivy.Checkpoint{}, trivy.Evidence{Servers: []trivy.Observation{{Server: localReport.Server, NodeID: localReport.NodeID, Report: &localReport, Inventory: &localInv}, {Server: remote.server, NodeID: remote.nodeID, Report: &remoteReport, Inventory: &remoteInv}}, Owners: []trivy.Owner{{Workload: w, ServiceID: "service1", ServiceName: "adopted-service"}}, OwnershipComplete: true}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.cluster.store.PutTrivyCheckpoint(t.Context(), mustJSON(t, cp)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(h.trivyDir, "state.json"), mustJSON(t, map[string]any{"version": 1, "claimed": localReport.Slot, "report": localReport}), 0600); err != nil {
			t.Fatal(err)
		}
		h.initTrivy(t.Context())
		localCtx, cancelLocal := context.WithCancel(t.Context())
		localDone := make(chan struct{})
		go func() { defer close(localDone); h.trivyCol.local.Run(localCtx) }()
		defer func() { cancelLocal(); waitEvent(t, localDone, "hour-change local worker shutdown") }()
		synctest.Wait()
		h.trivyCol.collect(t.Context())
		localNext, err := trivy.Next(23, time.UTC, now)
		if err != nil {
			t.Fatal(err)
		}
		remoteNext, err := trivy.Next(23, remoteLoc, now)
		if err != nil {
			t.Fatal(err)
		}
		cp = persistedTrivyCheckpoint(t, h)
		for _, expected := range []struct {
			id   string
			next time.Time
		}{{localReport.NodeID, localNext}, {remote.nodeID, remoteNext}} {
			if cov, ok := findCoverage(cp, expected.id); !ok || cov.Status != trivy.Succeeded || !cov.Next.Equal(expected.next) {
				t.Fatalf("worker schedule %s = %+v, want %s", expected.id, cov, expected.next)
			}
		}
		deliveries := make(chan clusterDelivery, 32)
		stop, checked := joinTrivyMonitor(t, h, deliveries)
		defer stop()
		assertTrivyJoinRow(t, h, checked, monitor.OK)
		if err := trivy.WaitUntil(t.Context(), localReport.Next.Add(trivy.RunBudget+time.Second)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.OK)
		row := cutoverCheck(t, h.cluster, "trivy:"+localReport.Server)
		t.Logf("captured local schedule row: %s: %s", row.State, row.Detail)
		if row.State != monitor.OK || !strings.Contains(row.Detail, localNext.Format(time.RFC3339)) {
			t.Errorf("old deadline changed local health: %+v", row)
		}
		if len(remote.scanner.scans()) != 0 || len(h.trivyScanner.(*trivyFakeScanner).scans()) != 0 {
			t.Fatal("workers scanned before revised occurrences")
		}
		for _, delivery := range cutoverMessages(deliveries) {
			if strings.Contains(delivery.text, "trivy:") {
				t.Errorf("false old-deadline delivery: %s", delivery.text)
			}
		}
		if err := trivy.WaitUntil(t.Context(), remoteNext); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.OK)
		if got := remote.worker.Snapshot(); got.Status != trivy.Succeeded || !got.Slot.Equal(remoteNext) || !got.ScheduledNext.IsZero() || len(remote.scanner.scans()) != 1 {
			t.Errorf("remote revised occurrence: %+v", got)
		}
		if err := trivy.WaitUntil(t.Context(), localNext); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.OK)
		if got := h.trivyCol.local.Snapshot(); got.Status != trivy.Succeeded || !got.Slot.Equal(localNext) || !got.ScheduledNext.IsZero() || len(h.trivyScanner.(*trivyFakeScanner).scans()) != 1 {
			t.Errorf("local revised occurrence: %+v", got)
		}
		// Once workers stop, their genuinely missed next occurrences must still warn.
		cancelLocal()
		waitEvent(t, localDone, "local worker stopped for missed deadline")
		remote.cancel()
		waitEvent(t, remote.done, "remote worker stopped for missed deadline")
		missed := h.trivyCol.local.Snapshot().EffectiveNext()
		if err := trivy.WaitUntil(t.Context(), missed.Add(trivy.RunBudget+time.Second)); err != nil {
			t.Fatal(err)
		}
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.Warning)
		row = cutoverCheck(t, h.cluster, "trivy:"+localReport.Server)
		if row.State != monitor.Warning {
			t.Errorf("genuinely missed local deadline: %+v", row)
		}
		stop()
		counts := map[string]int{}
		for _, delivery := range cutoverMessages(deliveries) {
			for _, server := range []string{localReport.Server, remote.server} {
				if strings.Contains(delivery.text, "trivy:"+server) {
					counts[server]++
					t.Logf("captured missed-slot delivery: %s", delivery.text)
				}
			}
		}
		if counts[localReport.Server] != 1 || counts[remote.server] != 1 {
			t.Errorf("missed-slot deliveries = %v", counts)
		}
	})
}
