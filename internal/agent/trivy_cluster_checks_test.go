package agent

import (
	"context"
	"encoding/json"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

func TestTrivyClusterCheckTracksServerAndSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const localID = "aaaaaaaaaaaaaaaaaaaaaaaaa"
		const remoteID = "bbbbbbbbbbbbbbbbbbbbbbbbb"
		_, f, _, _ := clusterRouteFile(t)
		f.Server = "agent"
		c := openCutoverCluster(t, Shared{}, f, nil)
		defer c.Close()
		local := newTrivySyncHost(localID)
		hs, err := engine.HostsOf("agent", map[string]engine.Host{"agent": local})
		if err != nil {
			t.Fatal(err)
		}
		cl := &trivyTestCluster{nodes: []engine.Node{{ID: remoteID, Hostname: "worker", Labels: map[string]string{"kedgr.server": "worker"}}}}
		c.shared.Engine = engine.Assemble(cl, hs)
		if err := c.store.PutServer(context.Background(), remoteID, netip.MustParseAddrPort("127.0.0.1:7711"), []byte("fixture-token")); err != nil {
			t.Fatal(err)
		}
		cp := vulnerabilityFixture(trivyCritFinding)
		cp.Coverage = nil
		col := &trivyCollector{current: cp, hasCurrent: true}
		c.trivySnapshot = col.snapshot
		publish := func(cov trivy.Coverage) {
			col.mu.Lock()
			defer col.mu.Unlock()
			col.current.Coverage = []trivy.Coverage{cov}
		}
		c.mon = &monitor.Monitor{Store: c.store, Server: c.hostname, ServerFor: func(name string) string { return clusterCheckServer(name, c.hostname) }, CheckSet: func(context.Context) ([]monitor.Check, bool) { return c.trivyChecks() }}
		stop := startVulnerabilityMonitor(t, &Monitoring{mon: c.mon})
		defer stop()
		row := cutoverCheck(t, c, "trivy:worker")
		if row.State != monitor.Unknown || !strings.Contains(row.Detail, "pending") {
			t.Fatalf("first scan: %+v", row)
		}
		now := trivy.Now()
		for _, tc := range []struct {
			status trivy.Status
			reason string
			next   time.Time
			want   string
		}{
			{trivy.Succeeded, "", now.Add(24 * time.Hour), monitor.OK},
			{trivy.Succeeded, "", now.Add(-2 * time.Hour), monitor.Warning},
			{trivy.Failed, "disconnected", now.Add(24 * time.Hour), monitor.Warning},
			{trivy.Failed, "incompatible node", now.Add(24 * time.Hour), monitor.Warning},
			{trivy.Failed, "invalid report", now.Add(24 * time.Hour), monitor.Warning},
			{trivy.Succeeded, "", now.Add(24 * time.Hour), monitor.OK},
		} {
			publish(trivy.Coverage{Server: "worker", NodeID: remoteID, Status: tc.status, Reason: tc.reason, LastSuccess: now, Next: tc.next})
			<-time.After(time.Minute)
			synctest.Wait()
			row = cutoverCheck(t, c, "trivy:worker")
			if row.State != tc.want || !strings.Contains(row.Detail, now.UTC().Format(time.RFC3339)) || !strings.Contains(row.Detail, tc.next.UTC().Format(time.RFC3339)) {
				t.Fatalf("%s/%s: %+v", tc.status, tc.reason, row)
			}
			if tc.reason != "" && !strings.Contains(row.Detail, tc.reason) {
				t.Fatalf("reason lost: %+v", row)
			}
			if strings.Contains(row.Detail, "CVE") || strings.Contains(row.Detail, "api/web") {
				t.Fatalf("cluster leaked findings: %+v", row)
			}
		}
		rows, err := c.CheckRows(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Name == "trivy:worker" && row.Server != "worker" {
				t.Fatalf("wrong server: %+v", row)
			}
		}
		if got := clusterCheckServer("trivy:worker", "agent"); got != "worker" {
			t.Fatalf("server = %q", got)
		}
		checks, complete := c.checkSet(context.Background())
		found := false
		for _, check := range checks {
			if check.Name() == "trivy:worker" {
				found = true
			}
		}
		if !complete || !found {
			t.Fatalf("cluster monitor omitted Trivy: complete %v, found %v", complete, found)
		}
		// Missing name evidence must keep the stored remote check through rebuilds.
		cl.mu.Lock()
		cl.nodes = nil
		cl.mu.Unlock()
		checks, complete = c.trivyChecks()
		if complete || checks == nil {
			t.Fatalf("missing name evidence treated as complete: %v %v", checks, complete)
		}
		<-time.After(time.Minute)
		synctest.Wait()
		if row := cutoverCheck(t, c, "trivy:worker"); row.State != monitor.OK {
			t.Fatalf("partial inventory lost remote check: %+v", row)
		}
	})
}

func TestTrivyHealthUsesScannerClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openIngressStore(t)
		now := trivy.Now()
		cp := trivy.Checkpoint{Version: 1, Coverage: []trivy.Coverage{{Server: "agent", Status: trivy.Succeeded, LastSuccess: now, Next: now.Add(24 * time.Hour)}}}
		c := &Cluster{store: s, hostname: "agent", trivySnapshot: func() trivy.Checkpoint { return cp }, mon: &monitor.Monitor{Now: func() time.Time { return now.Add(5 * 24 * time.Hour) }}}
		checks, complete := c.trivyChecks()
		if !complete || len(checks) != 1 {
			t.Fatalf("checks %v, complete %v", checks, complete)
		}
		if got := checks[0].Run(context.Background()); got.State != monitor.OK {
			t.Fatalf("monitor clock made fresh scan overdue: %+v", got)
		}
		cp.Coverage[0].LastSuccess = now.Add(trivy.ClockSkew / 2)
		if got := checks[0].Run(context.Background()); got.State != monitor.OK {
			t.Fatalf("accepted scanner clock skew refused: %+v", got)
		}
		cp.Coverage[0].LastSuccess = now
		<-time.After(48 * time.Hour)
		c.mon.Now = func() time.Time { return now.Add(-5 * 24 * time.Hour) }
		if got := checks[0].Run(context.Background()); got.State != monitor.Warning || !strings.Contains(got.Detail, "overdue") {
			t.Fatalf("monitor clock hid overdue scan: %+v", got)
		}
		if got := trivyHealth(trivy.Coverage{Status: trivy.Failed, Reason: "private diagnostic"}, trivy.Now()); strings.Contains(got.Detail, "private diagnostic") || got.State != monitor.Warning {
			t.Fatalf("health exposed diagnostic: %+v", got)
		}
	})
}

func TestTrivyHealthReportsConflictWithoutDiagnostics(t *testing.T) {
	now := time.Date(2026, 12, 15, 2, 10, 0, 0, time.UTC)
	cov := trivy.Coverage{Server: "alpha", NodeID: "node-a", Status: trivy.Failed, Reason: "conflicting report", LastSuccess: now.Add(-time.Minute), Next: now.Add(time.Hour)}
	got := trivyHealth(cov, now)
	t.Logf("captured Trivy health: %s: %s", got.State, got.Detail)
	if got.State != monitor.Warning || got.Detail != "conflicting report; last success 2026-12-15T02:09:00Z; next run 2026-12-15T03:10:00Z" {
		t.Errorf("conflict warning = %+v", got)
	}
	cov.Reason = "conflicting report: raw-private-evidence"
	if got := trivyHealth(cov, now); got.State != monitor.Warning || strings.Contains(got.Detail, "raw-private-evidence") {
		t.Errorf("diagnostic exposed: %+v", got)
	}
}

func joinTrivyMonitor(t *testing.T, h *Host, deliveries chan clusterDelivery) (func(), <-chan struct{}) {
	t.Helper()
	checked := make(chan struct{}, 1)
	c := h.cluster
	c.trivySnapshot = h.trivyCol.snapshot
	c.alerts = &ClusterAlerts{Reminder: "0s", Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
	if err := c.store.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "HOOK"}, []byte("http://fixture.example.test/hook")); err != nil {
		t.Fatal(err)
	}
	c.alertConfig.dial = clusterTestDial(deliveries)
	c.mon = &monitor.Monitor{Store: c.store, Server: c.hostname, ServerFor: func(name string) string { return clusterCheckServer(name, c.hostname) }, CheckSet: func(context.Context) ([]monitor.Check, bool) {
		checks, complete := c.trivyChecks()
		for i, check := range checks {
			if check.Name() == "trivy:worker1" {
				checks[i] = monitor.NewFunc(check.Name(), check.Interval(), check.Failures(), func(ctx context.Context) monitor.Result {
					result := check.Run(ctx)
					select {
					case checked <- struct{}{}:
					default:
					}
					return result
				})
			}
		}
		return checks, complete
	}, Notifier: c.notifier}
	return startVulnerabilityMonitor(t, &Monitoring{mon: c.mon}), checked
}

func assertTrivyJoinRow(t *testing.T, h *Host, checked <-chan struct{}, want string) {
	t.Helper()
	for {
		select {
		case <-checked:
			continue
		default:
		}
		break
	}
	h.cluster.mon.Kick("trivy:")
	waitEvent(t, checked, "join check evaluated")
	synctest.Wait()
	row := cutoverCheck(t, h.cluster, "trivy:worker1")
	t.Logf("captured join row: %s: %s", row.State, row.Detail)
	if row.State != want {
		t.Errorf("join row = %+v, want %s", row, want)
	}
}

func TestTrivyJoinDoesNotNotifyOrRecover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, h, remote, fail, _ := trivyJoinHost(t)
		deliveries := make(chan clusterDelivery, 16)
		stop, checked := joinTrivyMonitor(t, h, deliveries)
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.Unknown)
		fail.Store(false)
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.Unknown)
		advanceTrivyJoinSuccess(t, h, remote)
		assertTrivyJoinRow(t, h, checked, monitor.OK)
		stop()
		for _, delivery := range cutoverMessages(deliveries) {
			if strings.Contains(delivery.text, "trivy:worker1") {
				t.Errorf("join sent warning or recovery: %+v", delivery)
			}
		}
	})
}

func TestTrivyFirstAnswerEndsJoinGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open, h, remote, fail, _ := trivyJoinHost(t)
		deliveries := make(chan clusterDelivery, 16)
		stop, checked := joinTrivyMonitor(t, h, deliveries)
		fail.Store(false)
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.Unknown)
		cp := persistedTrivyCheckpoint(t, h)
		cov, _ := findCoverage(cp, remote.nodeID)
		if cov.Next.IsZero() || !cov.LastSuccess.IsZero() {
			t.Fatal("fixture did not accept pending schedule before any success")
		}
		fail.Store(true)
		_, _, err := h.cluster.shared.Engine.Hosts().TrivyReport(t.Context(), remote.nodeID, trivy.Ownership{Server: "worker1", NodeID: remote.nodeID, Owners: []trivy.Owner{}})
		if awaitingFirstTrivyReport(cp, remote.nodeID, err) {
			t.Error("accepted pending schedule still qualified for join grace")
		}
		h.trivyCol.collect(t.Context())
		assertTrivyJoinRow(t, h, checked, monitor.Warning)
		stop()
		h.Close()
		h = open()
		stop, checked = joinTrivyMonitor(t, h, deliveries)
		h.trivyCol.collect(t.Context())
		cov, _ = findCoverage(persistedTrivyCheckpoint(t, h), remote.nodeID)
		if cov.Status != trivy.Failed || cov.Next.IsZero() {
			t.Errorf("restart forgot first answer: %+v", cov)
		}
		assertTrivyJoinRow(t, h, checked, monitor.Warning)
		stop()
		count := 0
		for _, delivery := range cutoverMessages(deliveries) {
			if strings.Contains(delivery.text, "trivy:worker1") {
				count++
				if strings.Contains(delivery.text, "recovered") {
					t.Error("disconnect sent recovery")
				}
			}
		}
		if count != 1 {
			t.Errorf("established disconnect deliveries = %d, want 1", count)
		}
	})
}

func TestCollectorRestartDoesNotAlertBeforeScheduleRefresh(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "revised schedule"
		if fail {
			name = "failed refresh"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				open, h, remote, _, w := trivyJoinHost(t)
				remote.cancel()
				waitEvent(t, remote.done, "unused remote worker stopped")
				old := persistedTrivyCheckpoint(t, h)
				localReport := old.Contributions[0].Report
				remoteReport := localReport
				remoteReport.Server, remoteReport.NodeID = remote.server, remote.nodeID
				remoteReport.Images = []trivy.Image{{ID: trivyImgB, Owners: []trivy.Workload{w}, Findings: []trivy.Finding{}}}
				localInv := trivy.InventorySnapshot{Server: localReport.Server, NodeID: localReport.NodeID, ObservedAt: trivy.Now(), Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgA}}}
				remoteInv := trivy.InventorySnapshot{Server: remote.server, NodeID: remote.nodeID, ObservedAt: trivy.Now(), Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgB}}}
				cp, err := trivy.Merge(old, trivy.Evidence{Servers: []trivy.Observation{{Server: localReport.Server, NodeID: localReport.NodeID, Report: &localReport, Inventory: &localInv}, {Server: remote.server, NodeID: remote.nodeID, Report: &remoteReport, Inventory: &remoteInv}}, Owners: []trivy.Owner{{Workload: w, ServiceID: "service1", ServiceName: "adopted-service"}}, OwnershipComplete: true}, trivy.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := h.cluster.store.PutTrivyCheckpoint(t.Context(), mustJSON(t, cp)); err != nil {
					t.Fatal(err)
				}
				h.Close()
				if err := trivy.WaitUntil(t.Context(), remoteReport.Next.Add(trivy.RunBudget+time.Second)); err != nil {
					t.Fatal(err)
				}
				remoteReport.ScheduledNext = trivy.Now().Add(12 * time.Hour)
				if fail {
					remoteReport.Version = 0
				} // The actual node handler refuses invalid evidence after the gate.
				dockerLn := newPipeListener()
				dockerServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]any{"Swarm": map[string]string{"NodeID": remote.nodeID}})
				})}
				dockerDone := make(chan struct{})
				go func() { defer close(dockerDone); _ = dockerServer.Serve(dockerLn) }()
				t.Cleanup(func() { _ = dockerServer.Close(); waitEvent(t, dockerDone, "schedule Docker server shutdown") })
				allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
				if err != nil {
					t.Fatal(err)
				}
				handler, err := node.Handler(node.File{Listen: "127.0.0.1:7711", DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(remote.token)}, allow, dockerLn.dial, fixedHost{}, engine.Compose{}, t.TempDir(), node.TrivyExchange{Server: remote.server, NodeID: remote.nodeID, Owners: remote.owners, Report: func() trivy.Report { return remoteReport }, Docker: remote.docker})
				if err != nil {
					t.Fatal(err)
				}
				ln := newPipeListener()
				srv := &http.Server{Handler: handler}
				serverDone := make(chan struct{})
				go func() { defer close(serverDone); _ = srv.Serve(ln) }()
				t.Cleanup(func() { _ = srv.Close(); waitEvent(t, serverDone, "schedule node server shutdown") })
				h = open()
				hs := h.cluster.shared.Engine.Hosts()
				hs.RegisterForTest(engine.Remote{NodeID: remote.nodeID, Token: remote.token}, func(ctx context.Context) (net.Conn, error) { return ln.dial(ctx) })
				deliveries := make(chan clusterDelivery, 32)
				stop, checked := joinTrivyMonitor(t, h, deliveries)
				release, done := holdTrivyCollectionExchange(t, h, remote)
				assertTrivyJoinRow(t, h, checked, monitor.Unknown)
				for _, delivery := range cutoverMessages(deliveries) {
					if strings.Contains(delivery.text, "trivy:worker1") {
						t.Errorf("false startup delivery: %s", delivery.text)
					}
				}
				// The transient presentation must not rewrite the persisted overdue evidence.
				saved := persistedTrivyCheckpoint(t, h)
				if cov, ok := findCoverage(saved, remote.nodeID); !ok || !cov.Next.Equal(remoteReport.Next) {
					t.Errorf("startup rewrote checkpoint: %+v", cov)
				}
				release()
				waitEvent(t, done, "first schedule refresh completed")
				want := monitor.OK
				if fail {
					want = monitor.Warning
				}
				assertTrivyJoinRow(t, h, checked, want)
				row := cutoverCheck(t, h.cluster, "trivy:worker1")
				if fail && (!strings.HasPrefix(row.Detail, "disconnected;") || !strings.Contains(row.Detail, remoteReport.Next.Format(time.RFC3339))) {
					t.Errorf("failed startup refresh hid its reason in persisted monitor detail: %s", row.Detail)
				}
				// Changing collection health must remain visible even if the original deadline was overdue.
				effective := h.trivyCol.snapshot()
				cov, ok := findCoverage(effective, remote.nodeID)
				if !ok || (fail && (cov.Status != trivy.Failed || cov.Reason != "disconnected")) || (!fail && !cov.Next.Equal(remoteReport.ScheduledNext)) {
					t.Errorf("resolved refresh: %+v", cov)
				}
				if h.trivyCol.initialScheduleRead {
					t.Error("first schedule refresh remained suppressed")
				}
				stop()
				messages := 0
				for _, delivery := range cutoverMessages(deliveries) {
					if strings.Contains(delivery.text, "trivy:worker1") {
						messages++
						t.Logf("captured schedule delivery: %s", delivery.text)
						if fail && (!strings.Contains(delivery.text, "trivy:worker1: disconnected;") || strings.Contains(delivery.text, "overdue")) {
							t.Errorf("failed startup refresh notification hid its reason: %s", delivery.text)
						}
					}
				}
				if (!fail && messages != 0) || (fail && messages != 1) {
					t.Errorf("schedule deliveries = %d, failed refresh %t", messages, fail)
				}
			})
		})
	}
}

func TestCollectorInitialScheduleReadPreservesFailuresAndFindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cp := vulnerabilityFixture(trivyCritFinding)
		cp.Coverage[0].Next = trivy.Now().Add(-2 * trivy.RunBudget)
		col := &trivyCollector{current: cp, hasCurrent: true, initialScheduleRead: true}
		if got := vulnerabilityResults(col.snapshot().Assessments[:1]); got.State != monitor.Critical {
			t.Fatalf("startup hid findings: %+v", got)
		}
		col.current.Coverage[0].Status, col.current.Coverage[0].Reason = trivy.Failed, "database"
		got := col.snapshot()
		if got.Coverage[0].Status != trivy.Failed || !got.Coverage[0].Next.Equal(cp.Coverage[0].Next) {
			t.Fatalf("startup hid established failure: %+v", got.Coverage[0])
		}
		if got := vulnerabilityResults(got.Assessments[:1]); got.State != monitor.Critical {
			t.Fatalf("failure hid findings: %+v", got)
		}
	})
}
