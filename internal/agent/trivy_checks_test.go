package agent

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"kedgr/internal/deploy"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

func vulnerabilityFixture(f trivy.Finding) trivy.Checkpoint {
	a := trivy.Assessment{Workload: trivy.Workload{Project: "demo", Environment: "lab", App: "api", Role: "web", Kind: "image"}, Complete: true}
	if f.Advisory != "" {
		a.Findings = []trivy.Affected{{ImageID: trivyImgA, Finding: f, Servers: []string{"agent"}}}
	}
	return trivy.Checkpoint{Version: 1, Assessments: []trivy.Assessment{a}, Coverage: []trivy.Coverage{{Server: "agent", Status: trivy.Succeeded, LastSuccess: trivy.Now(), Next: trivy.Now().Add(24 * time.Hour)}}}
}

func vulnerabilityMonitor(t *testing.T, s *state.Store, cp *trivy.Checkpoint, deliveries chan clusterDelivery) (*Monitoring, func(trivy.Checkpoint)) {
	t.Helper()
	cfg := monitoringConfig("http://telegram.example.test")
	cfg.dial = clusterTestDial(deliveries)
	w := NewMonitoring(cfg, nil, &deploy.Controller{Store: s, Environment: "lab"}, nil)
	col := &trivyCollector{current: cloneCheckpoint(*cp), hasCurrent: true}
	w.trivySnapshot = col.snapshot
	w.mon.Checks = func(ctx context.Context) []monitor.Check {
		checks, err := w.vulnerabilityChecks(ctx)
		if err != nil {
			return nil
		}
		return checks
	}
	return w, func(next trivy.Checkpoint) { col.mu.Lock(); defer col.mu.Unlock(); col.current = cloneCheckpoint(next) }
}

func startVulnerabilityMonitor(t *testing.T, w *Monitoring) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.mon.Run(ctx) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("monitor did not stop")
		}
	}
	t.Cleanup(stop)
	synctest.Wait()
	return stop
}

func vulnerabilityStep(publish func(trivy.Checkpoint), cp trivy.Checkpoint) {
	publish(cp)
	<-time.After(time.Minute)
	synctest.Wait()
}

func vulnerabilityRow(t *testing.T, s *state.Store) state.CheckState {
	t.Helper()
	return cutoverCheck(t, &Cluster{store: s}, "vulnerabilities:api/web")
}

func vulnerabilityDeliveries(t *testing.T, ch chan clusterDelivery, count int, contains string) {
	t.Helper()
	got := cutoverMessages(ch)
	if len(got) != count {
		t.Fatalf("deliveries = %+v, want %d", got, count)
	}
	channels := map[string]int{}
	for _, d := range got {
		channels[d.channel]++
		if !strings.Contains(d.text, contains) {
			t.Fatalf("delivery = %+v, want %q", d, contains)
		}
	}
	if count > 0 && (channels["telegram"] != count/2 || channels["webhook"] != count/2) {
		t.Fatalf("channels = %v", channels)
	}
}

func TestVulnerabilityCheckTransitionsAndReminders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"3m"`)
		cp := vulnerabilityFixture(trivy.Finding{})
		ch := make(chan clusterDelivery, 32)
		w, publish := vulnerabilityMonitor(t, s, &cp, ch)
		startVulnerabilityMonitor(t, w)
		vulnerabilityDeliveries(t, ch, 0, "")
		cp = vulnerabilityFixture(trivyHighFinding)
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-0002")
		first := vulnerabilityRow(t, s)
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 0, "")
		cp.Assessments[0].Findings[0].Finding.Advisory = "CVE-2026-0003"
		vulnerabilityStep(publish, cp)
		changed := vulnerabilityRow(t, s)
		if changed.Since != first.Since || changed.Notified != first.Notified || !strings.Contains(changed.Detail, "CVE-2026-0003") {
			t.Fatalf("same severity changed checkpoint: before %+v after %+v", first, changed)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-0003")
		cp = vulnerabilityFixture(trivyCritFinding)
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-0001")
		cp.Assessments[0].Complete = false
		cp.Coverage[0].Status = trivy.Failed
		vulnerabilityStep(publish, cp)
		if row := vulnerabilityRow(t, s); row.State != monitor.Critical || !strings.Contains(row.Detail, "coverage incomplete") {
			t.Fatalf("failed scan: %+v", row)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
		cp = vulnerabilityFixture(trivy.Finding{})
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 2, "recovered")
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 0, "")
	})
}

func TestVulnerabilityChecksKeepFreshSuccessDuringRescan(t *testing.T) {
	for _, tc := range []struct {
		state   string
		finding trivy.Finding
	}{
		{monitor.OK, trivy.Finding{}},
		{monitor.Warning, trivyHighFinding},
		{monitor.Critical, trivyCritFinding},
	} {
		t.Run(tc.state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := trivy.Now()
				workload := vulnerabilityFixture(tc.finding).Assessments[0].Workload
				findings := []trivy.Finding{}
				if tc.finding.Advisory != "" {
					findings = append(findings, tc.finding)
				}
				report := trivy.Report{
					Version: 1, Server: "agent", NodeID: strings.Repeat("a", 25),
					Slot: now.Add(-24 * time.Hour), Finished: now.Add(-24*time.Hour + time.Minute),
					LastSuccess: now.Add(-24*time.Hour + time.Minute), Next: now, Status: trivy.Succeeded,
					Images: []trivy.Image{{ID: trivyImgA, Owners: []trivy.Workload{workload}, Findings: findings}},
				}
				inventory := trivy.InventorySnapshot{Server: report.Server, NodeID: report.NodeID, ObservedAt: now, Pairs: []trivy.RunningPair{{Workload: workload, ImageID: trivyImgA}}}
				evidence := trivy.Evidence{
					Servers: []trivy.Observation{{Server: report.Server, NodeID: report.NodeID, Report: &report, Inventory: &inventory}},
					Owners:  []trivy.Owner{{Workload: workload, ServiceID: "svc-web", ServiceName: "demo-lab-api-web"}}, OwnershipComplete: true,
				}
				cp, err := trivy.Merge(trivy.Checkpoint{}, evidence, now)
				if err != nil {
					t.Fatal(err)
				}
				s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
				ch := make(chan clusterDelivery, 16)
				w, publish := vulnerabilityMonitor(t, s, &cp, ch)
				startVulnerabilityMonitor(t, w)
				before := vulnerabilityRow(t, s)
				if before.State != tc.state {
					t.Fatalf("previous success: %+v", before)
				}
				count := 2
				if tc.state == monitor.OK {
					count = 0
				}
				vulnerabilityDeliveries(t, ch, count, tc.finding.Advisory)
				report.Status, report.Slot, report.Finished, report.Next = trivy.Running, now, time.Time{}, now.Add(24*time.Hour)
				cp, err = trivy.Merge(cp, evidence, now)
				if err != nil {
					t.Fatal(err)
				}
				if len(cp.Assessments) != 1 || !cp.Assessments[0].Complete || cp.Coverage[0].Status != trivy.Running {
					t.Fatalf("rescan lost healthy merge evidence: %+v", cp)
				}
				vulnerabilityStep(publish, cp)
				after := vulnerabilityRow(t, s)
				if after.State != tc.state || after.Detail != before.Detail || after.Since != before.Since || after.Notified != before.Notified {
					t.Fatalf("running rescan changed fresh assessment: before %+v; after %+v", before, after)
				}
				vulnerabilityDeliveries(t, ch, 0, "")
			})
		})
	}
}

func TestVulnerabilityRestartKeepsCoverageNoteAtDetailLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dir, key string
		s := openIngressStoreWithOpener(t, func(d, k, e string) (*state.Store, error) { dir, key = d, k; return state.Open(d, k, e) })
		prefix := "CVE-2026-0001 "
		detail := prefix + strings.Repeat("é", (trivy.MaxDetailBytes-len(prefix))/2)
		detail += strings.Repeat("x", trivy.MaxDetailBytes-len(detail))
		since := trivy.Now().Add(-time.Hour)
		if err := s.PutCheck(context.Background(), state.CheckState{Name: "vulnerabilities:api/web", State: monitor.Critical, Detail: detail, Since: since, NotifiedState: monitor.Critical, Notified: since}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := state.Open(dir, key, "lab")
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		cp := trivy.Checkpoint{Version: 1}
		ch := make(chan clusterDelivery, 16)
		w, _ := vulnerabilityMonitor(t, reopened, &cp, ch)
		stop := startVulnerabilityMonitor(t, w)
		defer stop()
		row := vulnerabilityRow(t, reopened)
		if row.State != monitor.Critical || row.NotifiedState != monitor.Critical || !row.Since.Equal(since) || !row.Notified.Equal(since) {
			t.Fatalf("restart changed incident checkpoint: %+v", row)
		}
		if !strings.HasPrefix(row.Detail, prefix) || !strings.Contains(row.Detail, "coverage incomplete") || len(row.Detail) > trivy.MaxDetailBytes || !utf8.ValidString(row.Detail) {
			t.Fatalf("restart lost coverage note at detail limit: bytes %d, detail %q", len(row.Detail), row.Detail)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
	})
}

func TestVulnerabilityFailureSurvivesMonitorRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dir, key string
		s := openIngressStoreWithOpener(t, func(d, k, e string) (*state.Store, error) { dir, key = d, k; return state.Open(d, k, e) })
		configureBothChannels(t, s, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		cp := vulnerabilityFixture(trivyCritFinding)
		ch := make(chan clusterDelivery, 16)
		w, _ := vulnerabilityMonitor(t, s, &cp, ch)
		stop := startVulnerabilityMonitor(t, w)
		first := vulnerabilityRow(t, s)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-0001")
		stop()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := state.Open(dir, key, "lab")
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		cp = trivy.Checkpoint{Version: 1}
		w, publish := vulnerabilityMonitor(t, reopened, &cp, ch)
		stop2 := startVulnerabilityMonitor(t, w)
		defer stop2()
		row := vulnerabilityRow(t, reopened)
		if row.State != monitor.Critical || row.NotifiedState != monitor.Critical || row.Since != first.Since {
			t.Fatalf("restart lost incident: %+v", row)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
		cp = vulnerabilityFixture(trivyHighFinding)
		cp.Assessments[0].Complete = false
		vulnerabilityStep(publish, cp)
		if row := vulnerabilityRow(t, reopened); row.State != monitor.Critical || !strings.Contains(row.Detail, "previous assessment incident still open") || !strings.Contains(row.Detail, "0 critical, 1 high") {
			t.Fatalf("incomplete assessment lowered prior incident: %+v", row)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
		cp = vulnerabilityFixture(trivy.Finding{})
		cp.Assessments[0].Complete = false
		cp.Assessments[0].Retained = &trivy.RetainedIncident{Severity: monitor.Critical, ImageIDs: []string{trivyImgA}}
		vulnerabilityStep(publish, cp)
		if row := vulnerabilityRow(t, reopened); row.State != monitor.Critical {
			t.Fatalf("incomplete recovered: %+v", row)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
	})
}

func TestReplacementPendingDoesNotMisattributeOrRecover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		cp := vulnerabilityFixture(trivyCritFinding)
		ch := make(chan clusterDelivery, 16)
		w, publish := vulnerabilityMonitor(t, s, &cp, ch)
		startVulnerabilityMonitor(t, w)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-0001")
		oldChecks, err := w.vulnerabilityChecks(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		cp = vulnerabilityFixture(trivy.Finding{})
		a := &cp.Assessments[0]
		a.Complete = false
		a.PendingIDs = []string{trivyImgB}
		a.Retained = &trivy.RetainedIncident{Severity: monitor.Critical, ImageIDs: []string{trivyImgA}}
		vulnerabilityStep(publish, cp)
		row := vulnerabilityRow(t, s)
		if row.State != monitor.Critical || !strings.Contains(row.Detail, "previous image aaaaaaaaaaaa") || !strings.Contains(row.Detail, "replacement bbbbbbbbbbbb awaiting scan") || strings.Contains(row.Detail, "CVE-2026-0001") || strings.Contains(row.Detail, "1 critical") {
			t.Fatalf("replacement misattributed or recovered: %+v", row)
		}
		if r := oldChecks[0].Run(context.Background()); r.State != monitor.Critical || r.Detail != row.Detail {
			t.Fatalf("closure used old snapshot: %+v", r)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
		cp = vulnerabilityFixture(trivy.Finding{})
		vulnerabilityStep(publish, cp)
		vulnerabilityDeliveries(t, ch, 2, "recovered")
		cp.Coverage[0].Status = trivy.Failed
		publish(cp)
		if r := oldChecks[0].Run(context.Background()); r.State == monitor.OK {
			t.Fatalf("closure returned stale clean: %+v", r)
		}
	})
}

func TestVulnerabilityNotificationsCannotCrossEnvironments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cp := vulnerabilityFixture(trivyCritFinding)
		other := vulnerabilityFixture(trivyHighFinding).Assessments[0]
		other.Workload.Environment = "prod"
		cp.Assessments = append(cp.Assessments, other)
		for _, env := range []string{"lab", "prod"} {
			s := bothChannelsStore(t, "http://"+env+".example.test/hook", "", `,"reminder":"0s"`)
			ch := make(chan clusterDelivery, 16)
			w, _ := vulnerabilityMonitor(t, s, &cp, ch)
			w.cfg.Environment = env
			w.mon.Env = env
			startVulnerabilityMonitor(t, w)
			want, refuse := "CVE-2026-0001", "CVE-2026-0002"
			if env == "prod" {
				want, refuse = refuse, want
			}
			got := cutoverMessages(ch)
			if len(got) != 2 {
				t.Fatalf("%s deliveries: %+v", env, got)
			}
			for _, d := range got {
				if !strings.Contains(d.text, "demo/"+env) || !strings.Contains(d.text, want) || strings.Contains(d.text, refuse) {
					t.Fatalf("crossed environment: %+v", d)
				}
			}
		}
	})
}

func TestDisableRetiresChecksWithoutRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		cp := vulnerabilityFixture(trivyCritFinding)
		ch := make(chan clusterDelivery, 16)
		w, _ := vulnerabilityMonitor(t, s, &cp, ch)
		stop := startVulnerabilityMonitor(t, w)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-0001")
		stop()
		w, _ = vulnerabilityMonitor(t, s, &cp, ch)
		w.trivySnapshot = nil
		startVulnerabilityMonitor(t, w)
		rows, err := s.Checks(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Fatalf("disabled checks remain: %+v", rows)
		}
		vulnerabilityDeliveries(t, ch, 0, "")
	})
}

func TestVulnerabilityChecksCombineKindsDuringMigration(t *testing.T) {
	for _, newKind := range []string{"image", "compose"} {
		for _, oldLast := range []bool{false, true} {
			order := "old_first"
			if oldLast {
				order = "old_last"
			}
			t.Run(newKind+"/"+order, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
					cp := vulnerabilityFixture(trivy.Finding{})
					oldKind := "image"
					if newKind == oldKind {
						oldKind = "compose"
					}
					cp.Assessments[0].Workload.Kind = oldKind
					ch := make(chan clusterDelivery, 16)
					w, publish := vulnerabilityMonitor(t, s, &cp, ch)
					startVulnerabilityMonitor(t, w)
					old := cp.Assessments[0]
					old.Complete = false
					current := vulnerabilityFixture(trivyCritFinding).Assessments[0]
					current.Workload.Kind = newKind
					cp.Assessments = []trivy.Assessment{old, current}
					if oldLast {
						cp.Assessments = []trivy.Assessment{current, old}
					}
					cp.Coverage[0].Status = trivy.Failed
					vulnerabilityStep(publish, cp)
					row := vulnerabilityRow(t, s)
					if row.State != monitor.Critical || !strings.Contains(row.Detail, trivyCritFinding.Advisory) {
						t.Fatalf("new %s finding hidden by old %s: %+v", newKind, oldKind, row)
					}
					if !strings.Contains(row.Detail, "image: ") || !strings.Contains(row.Detail, "compose: ") || !strings.Contains(row.Detail, "coverage incomplete") || len(row.Detail) > trivy.MaxDetailBytes {
						t.Fatalf("combined detail = %q", row.Detail)
					}
					vulnerabilityDeliveries(t, ch, 2, trivyCritFinding.Advisory)
					// A clean new kind cannot close the incident while the old kind is incomplete.
					current.Findings = nil
					cp.Assessments = []trivy.Assessment{old, current}
					cp.Coverage[0].Status = trivy.Succeeded
					vulnerabilityStep(publish, cp)
					if row := vulnerabilityRow(t, s); row.State != monitor.Critical {
						t.Fatalf("incomplete old kind recovered: %+v", row)
					}
					vulnerabilityDeliveries(t, ch, 0, "")
					// Complete clean evidence for both kinds permits recovery.
					cp.Assessments[0].Complete = true
					vulnerabilityStep(publish, cp)
					if row := vulnerabilityRow(t, s); row.State != monitor.OK {
						t.Fatalf("complete clean kinds = %+v", row)
					}
					vulnerabilityDeliveries(t, ch, 2, "recovered")
					// Retained incidents stay under their own kind, alongside current findings.
					old.Retained = &trivy.RetainedIncident{Severity: monitor.Critical, ImageIDs: []string{trivyImgA}}
					current = vulnerabilityFixture(trivyHighFinding).Assessments[0]
					current.Workload.Kind = newKind
					cp.Assessments = []trivy.Assessment{old, current}
					vulnerabilityStep(publish, cp)
					row = vulnerabilityRow(t, s)
					if row.State != monitor.Critical || !strings.Contains(row.Detail, oldKind+": previous image") || !strings.Contains(row.Detail, trivyHighFinding.Advisory) {
						t.Fatalf("kind details lost: %+v", row)
					}
					vulnerabilityDeliveries(t, ch, 2, trivyHighFinding.Advisory)
					current.Findings[0].Finding.Package = strings.Repeat("é", 100)
					current.Findings[0].Finding.Fixed = strings.Repeat("1", 100)
					cp.Assessments = []trivy.Assessment{old, current}
					vulnerabilityStep(publish, cp)
					row = vulnerabilityRow(t, s)
					if len(row.Detail) > trivy.MaxDetailBytes || !utf8.ValidString(row.Detail) || !strings.Contains(row.Detail, oldKind+": previous image") || !strings.Contains(row.Detail, newKind+": 0 critical, 1 high") || !strings.Contains(row.Detail, trivyHighFinding.Advisory) {
						t.Fatalf("bounded kind details lost: %+v", row)
					}
					vulnerabilityDeliveries(t, ch, 0, "")
					// Once merge retires the old kind, the new clean kind can recover alone.
					current.Findings = nil
					cp.Assessments = []trivy.Assessment{current}
					vulnerabilityStep(publish, cp)
					if row := vulnerabilityRow(t, s); row.State != monitor.OK {
						t.Fatalf("retired old kind blocked recovery: %+v", row)
					}
					vulnerabilityDeliveries(t, ch, 2, "recovered")
				})
			})
		}
	}
}

func TestVulnerabilityDetailKeepsEachKindsReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		cp := vulnerabilityFixture(trivyCritFinding)
		ch := make(chan clusterDelivery, 16)
		w, publish := vulnerabilityMonitor(t, s, &cp, ch)
		startVulnerabilityMonitor(t, w)
		vulnerabilityDeliveries(t, ch, 2, trivyCritFinding.Advisory)
		migrating := func(image trivy.Finding, imageReason, composeReason string) trivy.Checkpoint {
			cp := vulnerabilityFixture(image)
			compose := vulnerabilityFixture(trivy.Finding{}).Assessments[0]
			compose.Workload.Kind = "compose"
			cp.Assessments = append(cp.Assessments, compose)
			for i, reason := range []string{imageReason, composeReason} {
				cp.Assessments[i].Complete, cp.Assessments[i].TaskReason = false, reason
			}
			return cp
		}
		const open = "previous assessment incident still open; "
		const high = "compose: 0 critical, 0 high; image: 0 critical, 1 high; CVE-2026-0002 zlib 1.2.1 (fix 1.2.2) [agent]"
		notes := func(image, compose string) string {
			return "; compose: coverage incomplete; " + compose + "; image: coverage incomplete; " + image
		}
		// step publishes cp twice: the same evidence must leave the same detail.
		step := func(name string, cp trivy.Checkpoint, prefix, suffix string) string {
			t.Helper()
			var first string
			for pass := range 2 {
				vulnerabilityStep(publish, cp)
				row := vulnerabilityRow(t, s)
				if row.State != monitor.Critical || !strings.HasPrefix(row.Detail, prefix) || !strings.HasSuffix(row.Detail, suffix) || strings.Count(row.Detail, "coverage incomplete") != 2 || len(row.Detail) > trivy.MaxDetailBytes || !utf8.ValidString(row.Detail) {
					t.Errorf("%s, pass %d: %s %q, want critical with %q and %q", name, pass+1, row.State, row.Detail, prefix, suffix)
				}
				if pass == 0 {
					first = row.Detail
				} else if row.Detail != first {
					t.Errorf("%s: detail changed on the same evidence: %q then %q", name, first, row.Detail)
				}
			}
			vulnerabilityDeliveries(t, ch, 0, "")
			return first
		}

		mixed := notes(trivy.TaskInventoryUnavailable, trivy.RetirementUnconfirmed)
		if got := step("lower finding", migrating(trivyHighFinding, trivy.TaskInventoryUnavailable, trivy.RetirementUnconfirmed), open+high, mixed); got != open+high+mixed {
			t.Errorf("lower finding: %q, want %q", got, open+high+mixed)
		}
		step("findings out of sight", migrating(trivy.Finding{}, trivy.TaskInventoryUnavailable, trivy.RetirementUnconfirmed), open+high, mixed)
		step("reasons swapped", migrating(trivy.Finding{}, trivy.RetirementUnconfirmed, trivy.TaskInventoryUnavailable), open+high, notes(trivy.RetirementUnconfirmed, trivy.TaskInventoryUnavailable))
		image, compose := trivyHighFinding, trivyHighFinding
		image.Package, compose.Package = strings.Repeat("é", 120), strings.Repeat("x", 240)
		long := migrating(image, trivy.TaskInventoryUnavailable, trivy.RetirementUnconfirmed)
		long.Assessments[1].Findings = vulnerabilityFixture(compose).Assessments[0].Findings
		cut := step("long findings", long, open+"compose: 0 critical, 1 high; CVE-2026-0002 x", "é..."+mixed)
		if !strings.Contains(cut, "x...; image: 0 critical, 1 high; CVE-2026-0002 é") {
			t.Errorf("long findings: %q, want each kind shortened on its own", cut)
		}
		if got := step("long findings out of sight", migrating(trivy.Finding{}, trivy.TaskInventoryUnavailable, trivy.RetirementUnconfirmed), open, mixed); got != cut {
			t.Errorf("stored detail changed on the same evidence: %q then %q", cut, got)
		}
	})
}

func TestVulnerabilityDetailNamesEveryRetainedAndPendingImage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		cp := vulnerabilityFixture(trivy.Finding{})
		w, publish := vulnerabilityMonitor(t, s, &cp, make(chan clusterDelivery, 16))
		startVulnerabilityMonitor(t, w)
		// images returns n image IDs from first on, and their prefixes as a detail lists them.
		images := func(first, n int) ([]string, string) {
			var ids, prefixes []string
			for i := range n {
				prefix := fmt.Sprintf("%012x", first+i)
				ids, prefixes = append(ids, "sha256:"+prefix+strings.Repeat("0", 52)), append(prefixes, prefix)
			}
			return ids, strings.Join(prefixes, ", ")
		}
		const note = "; coverage incomplete; " + trivy.TaskInventoryUnavailable
		long := trivyHighFinding
		long.Package = strings.Repeat("é", 120)
		for _, tc := range []struct {
			name    string
			count   int
			finding trivy.Finding
			cut     bool
		}{
			{"two of each", 2, trivy.Finding{}, false},
			{"cut in the finding", 10, long, true},
			{"cut in the images", 20, trivy.Finding{}, true},
		} {
			cp := vulnerabilityFixture(tc.finding)
			a := &cp.Assessments[0]
			retained, previous := images(1, tc.count)
			pending, replacement := images(101, tc.count)
			a.Retained = &trivy.RetainedIncident{Severity: monitor.Critical, ImageIDs: retained}
			a.PendingIDs, a.Complete, a.TaskReason = pending, false, trivy.TaskInventoryUnavailable
			want := "previous image " + previous + " incident still open; replacement " + replacement + " awaiting scan; " + trivy.Detail(a.Findings, false) + note
			var first string
			for pass := range 2 {
				vulnerabilityStep(publish, cp)
				row := vulnerabilityRow(t, s)
				kept, whole := strings.CutSuffix(row.Detail, "..."+note)
				if row.State != monitor.Critical || whole != tc.cut || !tc.cut && row.Detail != want || !strings.HasPrefix(want, strings.TrimSuffix(kept, note)) || len(row.Detail) > trivy.MaxDetailBytes || tc.cut && len(row.Detail) < trivy.MaxDetailBytes-1 || !utf8.ValidString(row.Detail) {
					t.Errorf("%s, pass %d: %s %q (%d bytes), want critical with %q", tc.name, pass+1, row.State, row.Detail, len(row.Detail), want)
				}
				if pass == 0 {
					first = row.Detail
				} else if row.Detail != first {
					t.Errorf("%s: detail changed on the same evidence: %q then %q", tc.name, first, row.Detail)
				}
			}
		}
	})
}

func TestVulnerabilityDetailKeepsNotesInsideFindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		finding := trivyCritFinding
		finding.Package = "openssl; retirement unconfirmed-plugin; coverage incomplete; task inventory unavailable"
		const text = "1 critical, 0 high; CVE-2026-0001 openssl; retirement unconfirmed-plugin; coverage incomplete; task inventory unavailable 1.1.1 (fix 1.1.2) [agent]"
		cp := vulnerabilityFixture(finding)
		ch := make(chan clusterDelivery, 16)
		w, publish := vulnerabilityMonitor(t, s, &cp, ch)
		startVulnerabilityMonitor(t, w)
		for _, tc := range []struct {
			name, reason, want string
			finding            trivy.Finding
			complete           bool
		}{
			{"complete", "", text, finding, true},
			{"incomplete", trivy.TaskInventoryUnavailable, text + "; coverage incomplete; task inventory unavailable", finding, false},
			{"out of sight", trivy.RetirementUnconfirmed, text + "; coverage incomplete; retirement unconfirmed", trivy.Finding{}, false},
			{"out of sight again", trivy.RetirementUnconfirmed, text + "; coverage incomplete; retirement unconfirmed", trivy.Finding{}, false},
			{"no reason", "", text + "; coverage incomplete", trivy.Finding{}, false},
		} {
			cp := vulnerabilityFixture(tc.finding)
			cp.Assessments[0].Complete, cp.Assessments[0].TaskReason = tc.complete, tc.reason
			vulnerabilityStep(publish, cp)
			if row := vulnerabilityRow(t, s); row.State != monitor.Critical || row.Detail != tc.want {
				t.Errorf("%s: %s %q, want %q", tc.name, row.State, row.Detail, tc.want)
			}
		}
	})
}

func TestVulnerabilityDetailSeparatesRetainedSeverityFromOfflineFinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		wload := vulnerabilityFixture(trivy.Finding{}).Assessments[0].Workload
		next := trivy.Now().Add(2 * time.Minute)
		slot := next.Add(-24 * time.Hour)
		low := trivyHighFinding
		low.Advisory, low.Fixed = "CVE-2026-5001", "1.2"
		high := low
		high.Severity, high.Fixed = "CRITICAL", "1.3"
		ev := trivy.Evidence{Owners: []trivy.Owner{{Workload: wload, ServiceID: "svc-web", ServiceName: "demo-lab-api-web"}}, OwnershipComplete: true}
		for i, server := range []string{"alpha", "beta"} {
			finding := low
			if i == 1 {
				finding = high
			}
			nodeID := "node-" + server
			r := &trivy.Report{Version: 1, Server: server, NodeID: nodeID, Slot: slot, Finished: slot.Add(time.Minute), Next: next, LastSuccess: slot.Add(time.Minute), Status: trivy.Succeeded, Images: []trivy.Image{{ID: trivyImgA, Owners: []trivy.Workload{wload}, Findings: []trivy.Finding{finding}}}}
			ev.Servers = append(ev.Servers, trivy.Observation{Server: server, NodeID: nodeID, Report: r, Inventory: &trivy.InventorySnapshot{Server: server, NodeID: nodeID, ObservedAt: trivy.Now(), Pairs: []trivy.RunningPair{{Workload: wload, ImageID: trivyImgA}}}})
		}
		cp, err := trivy.Merge(trivy.Checkpoint{}, ev, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		ch := make(chan clusterDelivery, 16)
		w, publish := vulnerabilityMonitor(t, s, &cp, ch)
		stop := startVulnerabilityMonitor(t, w)
		defer stop()
		first := vulnerabilityRow(t, s)
		vulnerabilityDeliveries(t, ch, 2, "CVE-2026-5001")
		if err := trivy.WaitUntil(ctx, next.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		ev.Servers[0] = trivy.Observation{Server: "alpha", NodeID: "node-alpha", Reason: "disconnected"}
		online := &ev.Servers[1]
		online.Report = &trivy.Report{Version: 1, Server: online.Server, NodeID: online.NodeID, Slot: next, Finished: trivy.Now(), Next: next.Add(24 * time.Hour), LastSuccess: trivy.Now(), Status: trivy.Succeeded, Images: []trivy.Image{{ID: trivyImgA, Owners: []trivy.Workload{wload}, Findings: []trivy.Finding{}}}}
		online.Inventory.ObservedAt = trivy.Now()
		cp, err = trivy.Merge(cp, ev, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		vulnerabilityStep(publish, cp)
		row := vulnerabilityRow(t, s)
		t.Logf("captured offline finding detail: %s: %s", row.State, row.Detail)
		if row.State != monitor.Critical || row.Since != first.Since || row.Notified != first.Notified || !strings.Contains(row.Detail, "incident still open") || !strings.Contains(row.Detail, "0 critical, 1 high") || !strings.Contains(row.Detail, "(fix 1.2) [alpha]") || strings.Contains(row.Detail, "1.3") {
			t.Errorf("offline detail used aggregate evidence: %+v", row)
		}
		stop()
		vulnerabilityDeliveries(t, ch, 0, "")
	})
}

func TestVulnerabilityDetailNamesReplacementAlongsideCurrentFinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		wload := vulnerabilityFixture(trivy.Finding{}).Assessments[0].Workload
		slot := trivy.Now().Add(-time.Hour)
		old, current := trivyCritFinding, trivyCritFinding
		old.Advisory, current.Advisory = "CVE-2026-6001", "CVE-2026-6003"
		r := &trivy.Report{Version: 1, Server: "agent", NodeID: "node-agent", Slot: slot, Finished: slot.Add(time.Minute), Next: slot.Add(24 * time.Hour), LastSuccess: slot.Add(time.Minute), Status: trivy.Succeeded, Images: []trivy.Image{
			{ID: trivyImgA, Owners: []trivy.Workload{wload}, Findings: []trivy.Finding{old}},
			{ID: trivyImgC, Owners: []trivy.Workload{wload}, Findings: []trivy.Finding{current}},
		}}
		ev := trivy.Evidence{Servers: []trivy.Observation{{Server: "agent", NodeID: "node-agent", Report: r, Inventory: &trivy.InventorySnapshot{Server: "agent", NodeID: "node-agent", ObservedAt: trivy.Now(), Pairs: []trivy.RunningPair{{Workload: wload, ImageID: trivyImgA}, {Workload: wload, ImageID: trivyImgC}}}}}, Owners: []trivy.Owner{{Workload: wload, ServiceID: "svc-web", ServiceName: "demo-lab-api-web"}}, OwnershipComplete: true}
		cp, err := trivy.Merge(trivy.Checkpoint{}, ev, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		ch := make(chan clusterDelivery, 16)
		w, publish := vulnerabilityMonitor(t, s, &cp, ch)
		stop := startVulnerabilityMonitor(t, w)
		defer stop()
		first := vulnerabilityRow(t, s)
		vulnerabilityDeliveries(t, ch, 2, old.Advisory)
		ev.Servers[0].Inventory.Pairs = []trivy.RunningPair{{Workload: wload, ImageID: trivyImgB}, {Workload: wload, ImageID: trivyImgC}}
		for range 2 {
			ev.Servers[0].Inventory.ObservedAt = trivy.Now()
			cp, err = trivy.Merge(cp, ev, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			cp, err = trivy.DecodeCheckpoint(mustJSON(t, cp), trivy.Now().Add(trivy.ClockSkew))
			if err != nil {
				t.Fatal(err)
			}
			vulnerabilityStep(publish, cp)
			row := vulnerabilityRow(t, s)
			t.Logf("captured replacement detail: %s: %s", row.State, row.Detail)
			if row.State != monitor.Critical || row.Since != first.Since || row.Notified != first.Notified || !strings.Contains(row.Detail, "previous image aaaaaaaaaaaa incident still open") || !strings.Contains(row.Detail, "replacement bbbbbbbbbbbb awaiting scan") || !strings.Contains(row.Detail, current.Advisory) || strings.Contains(row.Detail, old.Advisory) || strings.Contains(row.Detail, "previous image cccccccccccc") {
				t.Errorf("replacement detail omitted or misattributed identity: %+v", row)
			}
		}
		// Complete current evidence resolves A while C keeps the check critical.
		r.Slot = trivy.Now()
		r.Finished, r.LastSuccess, r.Next = r.Slot, r.Slot, r.Slot.Add(24*time.Hour)
		r.Images = []trivy.Image{{ID: trivyImgB, Owners: []trivy.Workload{wload}, Findings: []trivy.Finding{}}, {ID: trivyImgC, Owners: []trivy.Workload{wload}, Findings: []trivy.Finding{current}}}
		ev.Servers[0].Inventory.ObservedAt = trivy.Now()
		cp, err = trivy.Merge(cp, ev, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		vulnerabilityStep(publish, cp)
		if row := vulnerabilityRow(t, s); row.State != monitor.Critical || !strings.Contains(row.Detail, current.Advisory) || strings.Contains(row.Detail, "previous image") || strings.Contains(row.Detail, "awaiting scan") {
			t.Errorf("complete scan did not clear resolved identity: %+v", row)
		}
		stop()
		vulnerabilityDeliveries(t, ch, 0, "")
	})
}

func TestTrivyChecksUseRevisedScheduleDuringRescan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := trivy.Now().UTC()
		w := vulnerabilityFixture(trivy.Finding{}).Assessments[0].Workload
		r := trivy.Report{Version: 1, Server: "agent", NodeID: strings.Repeat("a", 25), Slot: now.Add(-24 * time.Hour), Finished: now.Add(-23 * time.Hour), LastSuccess: now.Add(-23 * time.Hour), Next: now.Add(-2 * time.Hour), ScheduledNext: now.Add(time.Hour), Status: trivy.Succeeded,
			Images: []trivy.Image{{ID: trivyImgA, Owners: []trivy.Workload{w}, Findings: []trivy.Finding{}}}}
		inv := trivy.InventorySnapshot{Server: r.Server, NodeID: r.NodeID, ObservedAt: now, Pairs: []trivy.RunningPair{{Workload: w, ImageID: trivyImgA}}}
		evidence := trivy.Evidence{Servers: []trivy.Observation{{Server: r.Server, NodeID: r.NodeID, Report: &r, Inventory: &inv}}, Owners: []trivy.Owner{{Workload: w, ServiceID: "svc-web", ServiceName: "demo-lab-api-web"}}, OwnershipComplete: true}
		cp, err := trivy.Merge(trivy.Checkpoint{}, evidence, now)
		if err != nil {
			t.Fatal(err)
		}
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		deliveries := make(chan clusterDelivery, 16)
		mon, publish := vulnerabilityMonitor(t, s, &cp, deliveries)
		stop := startVulnerabilityMonitor(t, mon)
		defer stop()
		if row := vulnerabilityRow(t, s); row.State != monitor.OK {
			t.Errorf("before revised slot: %+v", row)
		}
		if health := trivyHealth(cp.Coverage[0], now); health.State != monitor.OK || !strings.Contains(health.Detail, r.ScheduledNext.Format(time.RFC3339)) {
			t.Errorf("revised scanner health: %+v", health)
		}
		if err := trivy.WaitUntil(t.Context(), r.ScheduledNext); err != nil {
			t.Fatal(err)
		}
		now = trivy.Now()
		r.Status, r.Slot, r.Finished, r.Next, r.ScheduledNext = trivy.Running, now, time.Time{}, now.Add(24*time.Hour), time.Time{}
		inv.ObservedAt = now
		cp, err = trivy.Merge(cp, evidence, now)
		if err != nil {
			t.Fatal(err)
		}
		vulnerabilityStep(publish, cp)
		if row := vulnerabilityRow(t, s); row.State != monitor.OK {
			t.Errorf("revised running scan lost fresh success: %+v", row)
		}
		if health := trivyHealth(cp.Coverage[0], trivy.Now()); health.State != monitor.Unknown || !strings.Contains(health.Detail, "scan running") {
			t.Errorf("running scanner: %+v", health)
		}
		// A missed revised occurrence still becomes overdue, including the equality boundary.
		if err := trivy.WaitUntil(t.Context(), r.Slot.Add(trivy.RunBudget)); err != nil {
			t.Fatal(err)
		}
		if !trivyCoverageComplete(cp) {
			t.Error("coverage expired at the inclusive budget boundary")
		}
		if err := trivy.WaitUntil(t.Context(), r.Slot.Add(trivy.RunBudget+time.Nanosecond)); err != nil {
			t.Fatal(err)
		}
		inv.ObservedAt = trivy.Now()
		cp, err = trivy.Merge(cp, evidence, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		vulnerabilityStep(publish, cp)
		if row := vulnerabilityRow(t, s); row.State != monitor.Unknown {
			t.Errorf("genuinely missed revised slot: %+v", row)
		}
		if health := trivyHealth(cp.Coverage[0], trivy.Now()); health.State != monitor.Warning || !strings.Contains(health.Detail, "overdue") {
			t.Errorf("missed scanner: %+v", health)
		}
	})
}

func TestVulnerabilityMixedArchitectureCountsAndIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		cp := vulnerabilityFixture(trivy.Finding{})
		deliveries := make(chan clusterDelivery, 32)
		mon, publish := vulnerabilityMonitor(t, s, &cp, deliveries)
		stop := startVulnerabilityMonitor(t, mon)
		defer stop()
		vulnerabilityDeliveries(t, deliveries, 0, "")
		for _, image := range []struct{ id, server string }{{trivyImgA, "amd64"}, {trivyImgB, "arm64"}} {
			for _, group := range []struct {
				severity string
				count    int
			}{{"CRITICAL", 27}, {"HIGH", 107}} {
				for i := 0; i < group.count; i++ {
					f := trivy.Finding{Advisory: fmt.Sprintf("CVE-%s-%03d", group.severity, i), Package: "lib", Installed: "1", Fixed: "2", Severity: group.severity}
					cp.Assessments[0].Findings = append(cp.Assessments[0].Findings, trivy.Affected{ImageID: image.id, Finding: f, Servers: []string{image.server}})
				}
			}
		}
		otherEnv := vulnerabilityFixture(trivyCritFinding).Assessments[0]
		otherEnv.Workload.Environment = "prod"
		otherEnv.Findings[0].Servers = []string{"foreign-environment"}
		otherApp := vulnerabilityFixture(trivyCritFinding).Assessments[0]
		otherApp.Workload.App = "other"
		otherApp.Findings[0].Servers = []string{"foreign-workload"}
		cp.Assessments = append(cp.Assessments, otherEnv, otherApp)
		vulnerabilityStep(publish, cp)
		first := vulnerabilityRow(t, s)
		t.Logf("captured mixed-architecture row: %s: %s", first.State, first.Detail)
		if first.State != monitor.Critical || !strings.HasPrefix(first.Detail, "27 critical, 107 high") || len(first.Detail) > trivy.MaxDetailBytes || strings.Count(first.Detail, "CVE-") != trivy.MaxSampleFindings || !strings.Contains(first.Detail, "[amd64, arm64]") || strings.Contains(first.Detail, "foreign-") {
			t.Fatalf("mixed architecture counts or isolation failed: %+v", first)
		}
		apiMessages := func() []clusterDelivery {
			var selected []clusterDelivery
			for _, delivery := range cutoverMessages(deliveries) {
				if strings.Contains(delivery.text, "vulnerabilities:api/web") {
					selected = append(selected, delivery)
				}
			}
			return selected
		}
		messages := apiMessages()
		channels := map[string]int{}
		for _, message := range messages {
			channels[message.channel]++
			if !strings.Contains(message.text, "27 critical, 107 high") || strings.Contains(message.text, "foreign-") {
				t.Errorf("mixed-architecture delivery crossed scope: %+v", message)
			}
		}
		if channels["webhook"] != 1 || channels["telegram"] != 1 || len(messages) != 2 {
			t.Fatalf("initial transitions = %v, messages %+v", channels, messages)
		}
		slices.Reverse(cp.Assessments[0].Findings)
		vulnerabilityStep(publish, cp)
		after := vulnerabilityRow(t, s)
		if after.Detail != first.Detail || !after.Since.Equal(first.Since) || !after.Notified.Equal(first.Notified) {
			t.Fatalf("reordering changed incident: before %+v, after %+v", first, after)
		}
		stop()
		if extra := apiMessages(); len(extra) != 0 {
			t.Fatalf("identical findings sent another transition: %+v", extra)
		}
	})
}
