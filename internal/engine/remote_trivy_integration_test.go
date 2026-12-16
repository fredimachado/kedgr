package engine_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

type loopbackTrivyDocker struct {
	mu         sync.Mutex
	containers []engine.InventoryContainer
	snapshots  map[string]engine.ContainerSnapshot
	images     map[string]engine.Image
}

func (d *loopbackTrivyDocker) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.containers), nil
}

func (d *loopbackTrivyDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.snapshots[id], nil
}

func (d *loopbackTrivyDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.images[ref], nil
}

func (d *loopbackTrivyDocker) setImage(containerID, imageID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	labels := map[string]string{
		"com.docker.swarm.service.id":   "svc1",
		"com.docker.swarm.service.name": "shop_prod_api_web",
		"com.docker.swarm.task.id":      "task1",
		"kedgr.project":                 "shop",
		"kedgr.environment":             "prod",
		"kedgr.app":                     "api",
		"kedgr.role":                    "web",
	}
	d.containers = []engine.InventoryContainer{{
		ID:      containerID,
		Image:   "registry.example/api:latest",
		ImageID: imageID,
		State:   "running",
		Labels:  labels,
	}}
	d.snapshots = map[string]engine.ContainerSnapshot{
		containerID: {ID: containerID, ImageID: imageID, State: "running", Running: true, Labels: labels},
	}
	d.images = map[string]engine.Image{imageID: {ID: imageID}}
}

type localNodeHost struct {
	engine.Host
	nodeID string
}

func (h localNodeHost) NodeID(context.Context) (string, error) { return h.nodeID, nil }

type loopbackFakeScanner struct {
	updates  atomic.Int32
	scans    atomic.Int32
	mu       sync.Mutex
	scanned  []string
	findings map[string][]trivy.Finding
}

func (s *loopbackFakeScanner) Update(context.Context) error {
	s.updates.Add(1)
	return nil
}

func (s *loopbackFakeScanner) Scan(_ context.Context, imageID string) ([]trivy.Finding, error) {
	s.scans.Add(1)
	s.mu.Lock()
	s.scanned = append(s.scanned, imageID)
	out := slices.Clone(s.findings[imageID])
	s.mu.Unlock()
	if out == nil {
		out = []trivy.Finding{}
	}
	return out, nil
}

func (s *loopbackFakeScanner) scannedIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.scanned)
}

type loopbackNodeScanner struct {
	server    string
	nodeID    string
	owners    *node.TrivyOwnership
	docker    trivyscan.Docker
	committed func(string) (bool, error)
	scanner   *loopbackFakeScanner

	mu     sync.RWMutex
	report trivy.Report
}

func (w *loopbackNodeScanner) runSlot(ctx context.Context) error {
	inv := trivyscan.Inventory{
		Docker:    w.docker,
		Ownership: w.owners.Get,
		Committed: w.committed,
	}
	cur, err := inv.Current(ctx)
	if err != nil {
		return err
	}
	targets := trivyscan.Targets(cur)
	if len(targets) > 0 {
		if err := w.scanner.Update(ctx); err != nil {
			return err
		}
	}
	images := make([]trivy.Image, 0, len(targets))
	for _, tgt := range targets {
		findings, err := w.scanner.Scan(ctx, tgt.ImageID)
		if err != nil {
			return err
		}
		images = append(images, trivy.Image{ID: tgt.ImageID, Owners: tgt.Owners, Findings: findings})
	}
	slot := trivy.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	finished := slot.Add(time.Minute)
	w.mu.Lock()
	w.report = trivy.Report{
		Version:     1,
		Server:      w.server,
		NodeID:      w.nodeID,
		Slot:        slot,
		Finished:    finished,
		Next:        slot.Add(24 * time.Hour),
		LastSuccess: finished,
		Status:      trivy.Succeeded,
		Images:      images,
	}
	w.mu.Unlock()
	return nil
}

func (w *loopbackNodeScanner) snapshot() trivy.Report {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.report
}

// TestTrivyLoopbackExchange exercises a real authenticated node.Handler over
// loopback TCP with engine.Hosts.TrivyReport: unauthorized refusal, valid
// exchange, repeated reads without scans, and changed running image alongside
// unchanged report.
func TestTrivyLoopbackExchange(t *testing.T) {
	const (
		imgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		imgB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	dockerInfoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.44/info" {
			io.WriteString(w, `{"Swarm":{"NodeID":"nodeworker1"}}`) //nolint:errcheck // Test fake Docker response.
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(dockerInfoSrv.Close)

	token := []byte("loopback-trivy-node-token")
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	own := trivy.Ownership{
		Server: "worker-1",
		NodeID: "nodeworker1",
		Owners: []trivy.Owner{{
			Workload:    trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"},
			ServiceID:   "svc1",
			ServiceName: "shop_prod_api_web",
		}},
	}

	var owners node.TrivyOwnership
	if err := owners.Set(own); err != nil {
		t.Fatal(err)
	}
	trivyDocker := &loopbackTrivyDocker{}
	trivyDocker.setImage("c1", imgA)
	scanner := &loopbackFakeScanner{
		findings: map[string][]trivy.Finding{
			imgA: {{
				Advisory:  "CVE-2026-0001",
				Package:   "openssl",
				Installed: "3.0.1",
				Fixed:     "3.0.2",
				Severity:  "CRITICAL",
			}},
		},
	}
	worker := &loopbackNodeScanner{
		server:    "worker-1",
		nodeID:    "nodeworker1",
		owners:    &owners,
		docker:    trivyDocker,
		committed: node.ComposeCommitted(root),
		scanner:   scanner,
	}
	// Prove the instrumented scanner detects a real scheduled scan first.
	if err := worker.runSlot(t.Context()); err != nil {
		t.Fatalf("initial runSlot: %v", err)
	}
	if scanner.updates.Load() != 1 || scanner.scans.Load() != 1 || !slices.Equal(scanner.scannedIDs(), []string{imgA}) {
		t.Fatalf("control scan = updates:%d scans:%d ids:%v, want 1/1/[%s]",
			scanner.updates.Load(), scanner.scans.Load(), scanner.scannedIDs(), imgA)
	}
	committedLastSuccess := worker.snapshot().LastSuccess

	f := node.File{
		Listen:       "127.0.0.1:7711",
		DockerSocket: node.DefaultDockerSocket,
		TokenDigest:  nodeproto.TokenDigest(token),
	}
	dialDocker := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dockerInfoSrv.Listener.Addr().String())
	}
	handler, err := node.Handler(f, allow, dialDocker, allowHostSample{}, engine.Compose{}, root, node.TrivyExchange{
		Server:    "worker-1",
		NodeID:    "nodeworker1",
		Owners:    &owners,
		Report:    worker.snapshot,
		Docker:    trivyDocker,
		Committed: node.ComposeCommitted(root),
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeSrv := httptest.NewServer(handler)
	t.Cleanup(nodeSrv.Close)

	// Unauthorized request over HTTP is refused with 401.
	rawReq, _ := json.Marshal(own)
	unauthResp, err := http.Post(nodeSrv.URL+nodeproto.TrivyPath, "application/json", bytes.NewReader(rawReq))
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want 401", unauthResp.StatusCode)
	}

	// Authenticated exchange via engine.Hosts.TrivyReport.
	hs, err := engine.HostsOf("agent", map[string]engine.Host{"agent": localNodeHost{nodeID: "nodeagent1"}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "nodeworker1", Token: token}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", nodeSrv.Listener.Addr().String())
	})

	rep1, inv1, err := hs.TrivyReport(t.Context(), "nodeworker1", own)
	if err != nil {
		t.Fatalf("first TrivyReport: %v", err)
	}
	if len(rep1.Images) != 1 || rep1.Images[0].ID != imgA || len(inv1.Pairs) != 1 || inv1.Pairs[0].ImageID != imgA {
		t.Fatalf("first exchange rep=%+v inv=%+v", rep1, inv1)
	}

	// Change running image under the same service ID between exchanges without scanning.
	trivyDocker.setImage("c2", imgB)
	rep2, inv2, err := hs.TrivyReport(t.Context(), "nodeworker1", own)
	if err != nil {
		t.Fatalf("second TrivyReport: %v", err)
	}
	if len(rep2.Images) != 1 || rep2.Images[0].ID != imgA || !rep2.LastSuccess.Equal(committedLastSuccess) {
		t.Fatalf("second report changed: %+v", rep2)
	}
	if len(inv2.Pairs) != 1 || inv2.Pairs[0].ImageID != imgB {
		t.Fatalf("second inventory = %+v, want %s", inv2, imgB)
	}
	if scanner.updates.Load() != 1 || scanner.scans.Load() != 1 || !slices.Equal(scanner.scannedIDs(), []string{imgA}) {
		t.Fatalf("scanner activity after remote exchanges: updates=%d scans=%d ids=%v, want 1/1/[%s]",
			scanner.updates.Load(), scanner.scans.Load(), scanner.scannedIDs(), imgA)
	}

	// Wrong server name is rejected by the live node over HTTP.
	wrongServer := own
	wrongServer.Server = "worker-2"
	if _, _, err := hs.TrivyReport(t.Context(), "nodeworker1", wrongServer); err == nil {
		t.Fatal("wrong server name accepted by live node")
	}

	// Protocol 2 peer refuses Trivy while keeping Compose and LocalNetwork.
	p2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nodeproto.HelloPath {
			io.WriteString(w, `{"protocol":2,"node_id":"nodep2"}`) //nolint:errcheck // Test fake protocol 2 node.
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(p2Srv.Close)
	hs.RegisterForTest(engine.Remote{NodeID: "nodep2", Token: token}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", p2Srv.Listener.Addr().String())
	})
	p2Own := trivy.Ownership{Server: "worker-2", NodeID: "nodep2", Owners: []trivy.Owner{}}
	if _, _, err := hs.TrivyReport(t.Context(), "nodep2", p2Own); !errors.Is(err, engine.ErrTrivyUnsupported) {
		t.Fatalf("protocol 2 TrivyReport = %v, want ErrTrivyUnsupported", err)
	}
}

func TestTrivyExchangeDoesNotTreatIdentityRefusalAsNoAnswer(t *testing.T) {
	info := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"Swarm":{"NodeID":"n2"}}`) }))
	t.Cleanup(info.Close)
	token := []byte("authenticated identity test")
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	var owners node.TrivyOwnership
	handler, err := node.Handler(node.File{Listen: "127.0.0.1:7711", DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(token)}, allow, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", info.Listener.Addr().String())
	}, allowHostSample{}, engine.Compose{}, t.TempDir(), node.TrivyExchange{Server: "worker-1", NodeID: "n2", Owners: &owners, Report: func() trivy.Report { return trivy.Report{} }, Docker: &loopbackTrivyDocker{}})
	if err != nil {
		t.Fatal(err)
	}
	var status atomic.Int32
	var response atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token) {
			t.Error("exchange omitted node authorization")
		}
		recorded := httptest.NewRecorder()
		handler.ServeHTTP(recorded, r)
		if r.URL.Path == nodeproto.TrivyPath {
			status.Store(int32(recorded.Code))
			response.Store(recorded.Body.String())
		}
		for key, values := range recorded.Header() {
			w.Header()[key] = slices.Clone(values)
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	hs, err := engine.HostsOf("agent", map[string]engine.Host{"agent": localNodeHost{nodeID: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "n2", Token: token}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	_, _, err = hs.TrivyReport(t.Context(), "n2", trivy.Ownership{Server: "wrong-name", NodeID: "n2", Owners: []trivy.Owner{}})
	t.Logf("captured authenticated node response: HTTP %d %v", status.Load(), response.Load())
	var marker *engine.TrivyNoAnswerError
	var server *engine.ServerError
	if status.Load() != http.StatusForbidden || errors.As(err, &marker) || !errors.As(err, &server) || server.Fault != engine.ServerMismatch {
		t.Errorf("identity refusal = %T: %v, HTTP %d", err, err, status.Load())
	}
}

func TestTrivyExchangePreservesScheduleOverride(t *testing.T) {
	now := trivy.Now().UTC().Truncate(time.Second)
	report := trivy.Report{Version: 1, Server: "worker-1", NodeID: "nodeworker1", Slot: now.Add(-time.Hour), Finished: now,
		LastSuccess: now, Next: now.Add(time.Hour), ScheduledNext: now.Add(25 * time.Hour), Status: trivy.Succeeded, Images: []trivy.Image{}}
	dockerInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"Swarm":{"NodeID":"nodeworker1"}}`) // Test fake Docker response.
	}))
	t.Cleanup(dockerInfo.Close)
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("schedule-test-token")
	var owners node.TrivyOwnership
	handler, err := node.Handler(node.File{Listen: "127.0.0.1:7711", DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(token)},
		allow, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", dockerInfo.Listener.Addr().String())
		},
		allowHostSample{}, engine.Compose{}, t.TempDir(), node.TrivyExchange{Server: report.Server, NodeID: report.NodeID, Owners: &owners, Report: func() trivy.Report { return report }, Docker: &loopbackTrivyDocker{containers: []engine.InventoryContainer{}}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	hs, err := engine.HostsOf("agent", map[string]engine.Host{"agent": localNodeHost{nodeID: "nodeagent1"}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: report.NodeID, Token: token}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	})
	got, inv, err := hs.TrivyReport(t.Context(), report.NodeID, trivy.Ownership{Server: report.Server, NodeID: report.NodeID, Owners: []trivy.Owner{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("authenticated exchange: original %s, revised %s, inventory %s", got.Next, got.ScheduledNext, inv.NodeID)
	if !got.Next.Equal(report.Next) || !got.ScheduledNext.Equal(report.ScheduledNext) || !got.LastSuccess.Equal(report.LastSuccess) {
		t.Fatalf("exchange lost schedule metadata: %+v", got)
	}
}
