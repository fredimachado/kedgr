package agent

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/monitor"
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
