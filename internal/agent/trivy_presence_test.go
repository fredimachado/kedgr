package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"unicode/utf8"

	"kedgr/internal/engine"
	"kedgr/internal/monitor"
	"kedgr/internal/observation"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

func shopWorkload(role string) trivy.Workload {
	return trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: role, Kind: "image"}
}

// workloadCheck runs the shop/prod vulnerability check of the api app's role.
func workloadCheck(t *testing.T, h *Host, role string) monitor.Result {
	t.Helper()
	checks, err := h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].monitoring.vulnerabilityChecks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range checks {
		if check.Name() == "vulnerabilities:api/"+role {
			return check.Run(context.Background())
		}
	}
	t.Fatalf("no vulnerability check for role %s", role)
	return monitor.Result{}
}

func TestTrivyTaskGapsRejectInconclusivePresence(t *testing.T) {
	owners := []trivy.Owner{
		{Workload: shopWorkload("control"), ServiceID: "svc-control", ServiceName: "shop-prod-api-control"},
		{Workload: shopWorkload("web"), ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
	}
	servers := map[string]serverOwnership{"n1": {}}
	running := engine.ServiceTask{ID: "run", ServiceID: "svc-web", NodeID: "n1", State: "running"}
	outside := engine.ServiceTask{ID: "outside", ServiceID: "svc-web", NodeID: "n2", State: "running"}
	orphaned := engine.ServiceTask{ID: "lost", ServiceID: "svc-web", NodeID: "n2", State: "orphaned", DesiredState: "shutdown"}
	inventory := []trivy.Gap{{Workload: shopWorkload("web"), Reason: "task inventory unavailable"}}
	for _, tc := range []struct {
		name  string
		tasks []engine.ServiceTask
		err   error
		want  []trivy.Gap
	}{
		{"orphaned", []engine.ServiceTask{orphaned}, nil, nil},
		{"running and orphaned", []engine.ServiceTask{running, orphaned}, nil, nil},
		{"orphaned without a node", []engine.ServiceTask{running, {ID: "lost", ServiceID: "svc-web", State: "orphaned"}}, nil, inventory},
		{"remove", []engine.ServiceTask{{ID: "t1", ServiceID: "svc-web", NodeID: "n1", State: "remove"}}, nil, inventory},
		{"missing ID", []engine.ServiceTask{{ServiceID: "svc-web", NodeID: "n1", State: "running"}}, nil, inventory},
		{"missing state", []engine.ServiceTask{{ID: "t1", ServiceID: "svc-web", NodeID: "n1"}}, nil, inventory},
		{"running without a node", []engine.ServiceTask{{ID: "t1", ServiceID: "svc-web", State: "running"}}, nil, inventory},
		{"partial read", []engine.ServiceTask{running}, errors.New("private-canary"), inventory},
		{"running and inconclusive", []engine.ServiceTask{running, {ID: "odd", ServiceID: "svc-web", NodeID: "n2", State: "remove"}}, nil, inventory},
		{"unregistered node", []engine.ServiceTask{running, outside}, nil, []trivy.Gap{{Workload: shopWorkload("web"), NodeID: "n2", Reason: "unregistered swarm node"}}},
		{"starting on an unregistered node", []engine.ServiceTask{running, {ID: "next", ServiceID: "svc-web", NodeID: "n2", State: "starting"}}, nil, nil},
		{"running and never assigned", []engine.ServiceTask{running, {ID: "old", ServiceID: "svc-web", State: "shutdown"}}, nil, nil},
		{"running and rejected with a container", []engine.ServiceTask{running, {ID: "old", ServiceID: "svc-web", NodeID: "n2", ContainerID: "c1", State: "rejected"}}, nil, nil},
		{"no tasks", nil, nil, nil},
	} {
		cl := &trivyTestCluster{
			tasks:    map[string][]engine.ServiceTask{"svc-web": tc.tasks, "svc-control": {{ID: "c", ServiceID: "svc-control", NodeID: "n1", State: "running"}}},
			taskErrs: map[string]error{"svc-web": tc.err},
		}
		if gaps := trivyTaskGaps(t.Context(), cl, owners, servers); !slices.Equal(gaps, tc.want) {
			t.Errorf("%s: gaps = %+v, want %+v", tc.name, gaps, tc.want)
		}
		if !slices.Equal(cl.taskCalls, []string{"svc-control", "svc-web"}) || len(cl.removedTaskCalls) != 0 {
			t.Errorf("%s: live reads %v, removed reads %v, want one live read per service", tc.name, cl.taskCalls, cl.removedTaskCalls)
		}
	}
}

func TestCollectorTaskUnknownReachesWorkloadCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, local := trivyTaskCoverageHost(t, true)
		for _, tc := range []struct {
			name, state string
			err         error
			want        string
		}{
			{"complete", "shutdown", nil, "ok"},
			{"orphaned", "orphaned", nil, "ok"},
			{"remove", "remove", nil, "unknown"},
			{"complete again", "shutdown", nil, "ok"},
			{"partial read", "shutdown", errors.New("private-canary"), "unknown"},
			{"recovered", "shutdown", nil, "ok"},
		} {
			cl.mu.Lock()
			cl.tasks["svc-web"] = []engine.ServiceTask{
				{ID: "new", ServiceID: "svc-web", NodeID: local.nodeID, State: "running", DesiredState: "running"},
				{ID: "old", ServiceID: "svc-web", NodeID: "node2bbbbbbbbbbbbbbbbbbbb", State: tc.state, DesiredState: "shutdown"},
			}
			cl.taskErrs["svc-web"] = tc.err
			cl.mu.Unlock()
			assertTrivyTaskCoverage(t, h, cl, tc.want)
			got := workloadCheck(t, h, "web")
			if got.State != tc.want || strings.Contains(got.Detail, "task inventory unavailable") != (tc.want == "unknown") || strings.Contains(got.Detail, "private-canary") {
				t.Errorf("%s: web check = %+v, want %s", tc.name, got, tc.want)
			}
			if control := workloadCheck(t, h, "control"); control.State != "ok" {
				t.Errorf("%s: control check = %+v, want ok", tc.name, control)
			}
		}
	})
}

// Removing a lost server from Swarm leaves its tasks orphaned beside their healthy replacements for several deploys.
func TestOrphanedTaskKeepsHealthyCoverage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, local := trivyTaskCoverageHost(t, true)
		cl.mu.Lock()
		cl.nodes = cl.nodes[:1]
		cl.tasks["svc-web"] = []engine.ServiceTask{
			{ID: "new", ServiceID: "svc-web", NodeID: local.nodeID, State: "running", DesiredState: "running"},
			{ID: "old", ServiceID: "svc-web", NodeID: "node2bbbbbbbbbbbbbbbbbbbb", State: "orphaned", DesiredState: "shutdown"},
		}
		cl.mu.Unlock()
		assertTrivyTaskCoverage(t, h, cl, "ok")
		step := func(name string, scan bool, state string, complete bool) {
			t.Helper()
			if scan {
				if err := trivy.WaitUntil(context.Background(), h.trivyCol.local.Snapshot().Next); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
			}
			h.trivyCol.collect(context.Background())
			a, _ := findAssessment(h.trivyCol.snapshot(), shopWorkload("web"))
			if got := workloadCheck(t, h, "web"); got.State != state || a.Complete != complete || a.TaskReason != "" {
				t.Errorf("%s: %s %q, complete %t, reason %q; want %s, complete %t", name, got.State, got.Detail, a.Complete, a.TaskReason, state, complete)
			}
		}
		step("clean", false, monitor.OK, true)
		h.trivyScanner.(*trivyFakeScanner).setFindings(trivyImgA, []trivy.Finding{trivyCritFinding})
		step("critical finding", true, monitor.Critical, true)
		local.mu.Lock()
		local.containers = slices.DeleteFunc(local.containers, func(c engine.InventoryContainer) bool { return c.ID == "web" })
		local.mu.Unlock()
		local.setRunning("web2", trivyImgB, swarmLabels(scope.ID{Project: "shop", Environment: "prod"}, "api", "web", "svc-web", "shop-prod-api-web", "task-web2"))
		step("new image awaiting scan", false, monitor.Critical, false)
		step("new image scanned clean", true, monitor.OK, true)
	})
}

// An orphaned task alone proves nothing about its image. A container that a registered server lists as running and that was
// scanned clean is evidence of its own, so the check may then be OK, as it is with an empty task list.
func TestOnlyOrphanedTaskNeedsAScannedContainer(t *testing.T) {
	for _, tc := range []struct {
		running       bool
		state, detail string
	}{
		{false, monitor.Unknown, "coverage incomplete; awaiting scan"},
		{true, monitor.OK, "0 critical, 0 high"},
	} {
		t.Run(fmt.Sprintf("running_container_%t", tc.running), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, cl, _ := trivyTaskCoverageHost(t, tc.running)
				cl.mu.Lock()
				cl.tasks["svc-web"] = []engine.ServiceTask{{ID: "old", ServiceID: "svc-web", NodeID: "removed", State: "orphaned", DesiredState: "shutdown"}}
				cl.mu.Unlock()
				assertTrivyTaskCoverage(t, h, cl, tc.state)
				if got := workloadCheck(t, h, "web"); got.State != tc.state || got.Detail != tc.detail {
					t.Errorf("web check = %s %q, want %s %q", got.State, got.Detail, tc.state, tc.detail)
				}
			})
		})
	}
}

func TestOrphanedTaskDelaysRetirement(t *testing.T) {
	for _, live := range []bool{true, false} {
		t.Run(fmt.Sprintf("live_%t", live), func(t *testing.T) {
			h, cl, _, w, _ := retirementTestHost(t, false)
			if live {
				cl.services["adopted-service"] = serviceSnap("service1", "adopted-service")
			}
			cl.tasks["service1"] = []engine.ServiceTask{{ID: "task1", ServiceID: "service1", NodeID: "removed", State: "orphaned", DesiredState: "remove"}}
			for range 2 {
				assertRetirement(t, h, w, false)
				if a, _ := findAssessment(h.trivyCol.snapshot(), w); a.TaskReason != "retirement unconfirmed" {
					t.Errorf("reason = %q, want retirement unconfirmed", a.TaskReason)
				}
			}
			cl.tasks["service1"] = nil
			assertRetirement(t, h, w, true)
		})
	}
}

func TestCollectorRetirementRequiresProvenTaskAbsence(t *testing.T) {
	const inventory, unconfirmed = "task inventory unavailable", "retirement unconfirmed"
	row := func(state string) []engine.ServiceTask {
		return []engine.ServiceTask{{ID: "task1", ServiceID: "service1", NodeID: "outside", State: state, DesiredState: "shutdown"}}
	}
	for _, live := range []bool{true, false} {
		for _, tc := range []struct {
			name   string
			set    func(*testing.T, *trivyTestCluster)
			reason string // empty when the workload retires
		}{
			{"orphaned", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("orphaned") }, unconfirmed},
			{"orphaned without a node", func(_ *testing.T, cl *trivyTestCluster) {
				cl.tasks["service1"] = row("orphaned")
				cl.tasks["service1"][0].NodeID = ""
			}, inventory},
			{"remove", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("remove") }, inventory},
			{"starting", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("starting") }, unconfirmed},
			{"running", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("running") }, unconfirmed},
			{"rejected with a container", func(_ *testing.T, cl *trivyTestCluster) {
				cl.tasks["service1"] = row("rejected")
				cl.tasks["service1"][0].ContainerID = "container1"
			}, unconfirmed},
			{"rejected without a container", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("rejected") }, ""},
			{"stopped with an error", func(_ *testing.T, cl *trivyTestCluster) {
				cl.tasks["service1"] = row("shutdown")
				cl.taskErrs["service1"] = errors.New("private-canary")
			}, inventory},
			{"truncated list", func(t *testing.T, cl *trivyTestCluster) {
				cl.taskReader = inventoryEngine(t, func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprint(w, `[{"ID":"task1","ServiceID":"service1","NodeID":"outside","Status":{"State":"shutdown"}}`)
				}).Cluster()
			}, inventory},
			{"another service inspected", func(_ *testing.T, cl *trivyTestCluster) {
				cl.services["service1"] = serviceSnap("service2", "adopted-service")
			}, unconfirmed},
			{"inspection failed", func(_ *testing.T, cl *trivyTestCluster) {
				cl.serviceErrs = map[string]error{"service1": &engine.StatusError{Code: 500}}
			}, unconfirmed},
			{"stopped", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("shutdown") }, ""},
			{"failed only", func(_ *testing.T, cl *trivyTestCluster) { cl.tasks["service1"] = row("failed") }, ""},
			{"never assigned", func(_ *testing.T, cl *trivyTestCluster) {
				cl.tasks["service1"] = []engine.ServiceTask{{ID: "task1", ServiceID: "service1", State: "shutdown"}}
			}, ""},
			{"no tasks", func(*testing.T, *trivyTestCluster) {}, ""},
		} {
			t.Run(fmt.Sprintf("live_%t_%s", live, tc.name), func(t *testing.T) {
				h, cl, _, w, _ := retirementTestHost(t, false)
				if live {
					cl.services["adopted-service"] = serviceSnap("service1", "adopted-service")
				}
				tc.set(t, cl)
				assertRetirement(t, h, w, tc.reason == "")
				if a, _ := findAssessment(h.trivyCol.snapshot(), w); a.TaskReason != tc.reason {
					t.Errorf("reason = %q, want %q", a.TaskReason, tc.reason)
				}
				liveReads, removedReads := len(cl.taskCalls), len(cl.removedTaskCalls)
				if tc.name != "another service inspected" && tc.name != "inspection failed" && (liveReads != 0) != live || liveReads+removedReads > 1 || live && removedReads != 0 {
					t.Errorf("%d live and %d removed task reads", liveReads, removedReads)
				}
			})
		}
	}
}

func TestRetirementRequiresEveryHistoricalOwner(t *testing.T) {
	outcome := func(o observation.Observation[struct{}]) string {
		return observation.Fold(o, func(struct{}) string { return "seen" }, func() string { return "absent" }, func(reason string) string { return reason })
	}
	h, cl, _, w, _ := retirementTestHost(t, false)
	owners := []trivy.Owner{{Workload: w, ServiceID: "service1", ServiceName: "one"}, {Workload: w, ServiceID: "service2", ServiceName: "two"}}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name          string
		ctx           context.Context
		first, second string
		owners        []trivy.Owner
		complete      bool
		want          string
	}{
		{"both stopped", t.Context(), "shutdown", "failed", owners, true, "absent"},
		{"first unknown", t.Context(), "remove", "shutdown", owners, true, "task inventory unavailable"},
		{"second unknown", t.Context(), "shutdown", "remove", owners, true, "task inventory unavailable"},
		{"orphaned", t.Context(), "shutdown", "orphaned", owners, true, "seen"},
		{"first seen", t.Context(), "running", "shutdown", owners, true, "seen"},
		{"second seen", t.Context(), "shutdown", "running", owners, true, "seen"},
		{"no history", t.Context(), "shutdown", "shutdown", nil, true, "retirement unconfirmed"},
		{"incomplete ownership", t.Context(), "shutdown", "shutdown", owners, false, "retirement unconfirmed"},
		{"canceled", canceled, "shutdown", "shutdown", owners, true, "retirement unconfirmed"},
	} {
		cl.tasks["service1"] = []engine.ServiceTask{{ID: "one", ServiceID: "service1", NodeID: "n1", State: tc.first}}
		cl.tasks["service2"] = []engine.ServiceTask{{ID: "two", ServiceID: "service2", NodeID: "n1", State: tc.second}}
		read := h.trivyOwnership(t.Context())
		read.Complete = tc.complete
		previous := trivy.Checkpoint{Assessments: []trivy.Assessment{{Workload: w, LastOwners: tc.owners}}}
		got := h.trivyCol.retirementEvidence(tc.ctx, previous, mergeOwners(read.Servers), read)
		if len(got) != 1 || outcome(got[w]) != tc.want {
			t.Errorf("%s: %s of %d workloads, want %s", tc.name, outcome(got[w]), len(got), tc.want)
		}
		if current := mergeOwners(h.trivyOwnership(t.Context()).Servers); len(current) != 0 {
			t.Errorf("%s: former owners became current: %+v", tc.name, current)
		}
	}
}

func TestComposeRetirementIgnoresOtherContainers(t *testing.T) {
	for name, labels := range map[string]map[string]string{
		"another role of the project": {"com.docker.compose.project": "custom-project", "com.docker.compose.service": "worker"},
		"the role of another project": {"com.docker.compose.project": "other-project", "com.docker.compose.service": "web"},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, local, w, _ := retirementTestHost(t, true)
			local.containers = []engine.InventoryContainer{{ID: "container1", State: "running", ImageID: trivyImgB, Labels: labels}}
			assertRetirement(t, h, w, true)
		})
	}
}

func TestBoundServiceWithoutCurrentTasksKeepsOwnership(t *testing.T) {
	for _, scanned := range []bool{false, true} {
		t.Run(fmt.Sprintf("running_pair_%t", scanned), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, cl, local := trivyTaskCoverageHost(t, scanned)
				cl.mu.Lock()
				cl.tasks["svc-web"] = []engine.ServiceTask{{ID: "crash1", ServiceID: "svc-web", NodeID: local.nodeID, State: "failed"}, {ID: "crash2", ServiceID: "svc-web", NodeID: local.nodeID, State: "failed"}}
				cl.mu.Unlock()
				want := "unknown"
				if scanned {
					want = "ok"
				}
				assertTrivyTaskCoverage(t, h, cl, want)
				read := h.trivyOwnership(context.Background())
				owners := mergeOwners(read.Servers)
				if !slices.ContainsFunc(owners, func(o trivy.Owner) bool { return o.Workload == shopWorkload("web") && o.ServiceID == "svc-web" }) {
					t.Errorf("crash-looping service lost its owner: %+v", owners)
				}
				if evidence := h.trivyCol.retirementEvidence(context.Background(), h.trivyCol.snapshot(), owners, read); len(evidence) != 0 {
					t.Errorf("bound workloads considered for retirement: %d", len(evidence))
				}
				if got := workloadCheck(t, h, "web"); got.State != want || strings.Contains(got.Detail, "task inventory unavailable") {
					t.Errorf("web check = %+v, want %s without a task reason", got, want)
				}
			})
		})
	}
}

func TestTaskReasonSurvivesMonitorProjection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := bothChannelsStore(t, "http://hook.example.test/hook", "", `,"reminder":"0s"`)
		clean := vulnerabilityFixture(trivy.Finding{})
		ch := make(chan clusterDelivery, 32)
		w, publish := vulnerabilityMonitor(t, s, &clean, ch)
		startVulnerabilityMonitor(t, w)
		const inventory, unregistered, note = "task inventory unavailable", "unregistered swarm node", "coverage incomplete"
		unknown := func(f trivy.Finding, reason string) trivy.Checkpoint {
			cp := vulnerabilityFixture(f)
			cp.Assessments[0].Complete = false
			cp.Assessments[0].TaskReason = reason
			return cp
		}
		// step publishes cp and checks the stored row holds the note and only reason, each once, within the limit.
		step := func(name string, cp trivy.Checkpoint, state, reason, contains string, deliveries int, delivered string) {
			t.Helper()
			vulnerabilityStep(publish, cp)
			row := vulnerabilityRow(t, s)
			if row.State != state || !strings.Contains(row.Detail, contains) || len(row.Detail) > trivy.MaxDetailBytes || !utf8.ValidString(row.Detail) {
				t.Errorf("%s: %s %q, want %s with %q", name, row.State, row.Detail, state, contains)
			}
			for _, r := range []string{inventory, unregistered} {
				want := 0
				if r == reason {
					want = 1
				}
				if got := strings.Count(row.Detail, r); got != want {
					t.Errorf("%s: %d of %q in %q, want %d", name, got, r, row.Detail, want)
				}
			}
			if state != monitor.OK && strings.Count(row.Detail, note) != 1 {
				t.Errorf("%s: coverage note not kept once: %q", name, row.Detail)
			}
			vulnerabilityDeliveries(t, ch, deliveries, delivered)
		}

		step("clean unknown", unknown(trivy.Finding{}, inventory), monitor.Unknown, inventory, "", 0, "")
		step("clean without a task reason", unknown(trivy.Finding{}, ""), monitor.Unknown, "", "awaiting scan", 0, "")
		step("new finding", unknown(trivyCritFinding, inventory), monitor.Critical, inventory, trivyCritFinding.Advisory, 2, trivyCritFinding.Advisory)
		step("finding out of sight", unknown(trivy.Finding{}, inventory), monitor.Critical, inventory, trivyCritFinding.Advisory, 0, "")
		step("another reason", unknown(trivy.Finding{}, unregistered), monitor.Critical, unregistered, trivyCritFinding.Advisory, 0, "")
		step("reason gone", unknown(trivy.Finding{}, ""), monitor.Critical, "", trivyCritFinding.Advisory, 0, "")
		step("lower finding", unknown(trivyHighFinding, inventory), monitor.Critical, inventory, "incident still open", 0, "")

		long := unknown(trivyCritFinding, inventory)
		for i := range 4 {
			f := trivyCritFinding
			f.Advisory = fmt.Sprintf("CVE-2026-700%d", i)
			f.Package = strings.Repeat("é", 100)
			long.Assessments[0].Findings = append(long.Assessments[0].Findings, trivy.Affected{ImageID: trivyImgA, Finding: f, Servers: []string{"agent"}})
		}
		step("long detail", long, monitor.Critical, inventory, "5 critical", 0, "")
		step("long detail out of sight", unknown(trivy.Finding{}, inventory), monitor.Critical, inventory, "5 critical", 0, "")

		mixed := long
		compose := vulnerabilityFixture(trivyHighFinding).Assessments[0]
		compose.Workload.Kind = "compose"
		mixed.Assessments = []trivy.Assessment{long.Assessments[0], compose}
		step("mixed kinds", mixed, monitor.Critical, inventory, "compose: 0 critical, 1 high", 0, "")

		step("complete", clean, monitor.OK, "", "0 critical, 0 high", 2, "recovered")
		step("still complete", clean, monitor.OK, "", "0 critical, 0 high", 0, "")
	})
}

// The first collection has no earlier assessment to take a former owner from, so it must record the one that left during it.
func TestCollectorRetiresOwnerLostDuringFirstCollection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, cl, _, remote := trivyOwnershipExchangeHost(t, "", false)
		// The fixture has collected already. Forget it, as a collector that has just been enabled.
		h.trivyCol.mu.Lock()
		h.trivyCol.current, h.trivyCol.hasCurrent = trivy.Checkpoint{}, false
		h.trivyCol.mu.Unlock()

		release, done := holdTrivyCollectionExchange(t, h, remote)
		recordStoredReleases(t, h.runtimes[scope.ID{Project: "shop", Environment: "prod"}].deployment.Store, "r2",
			`{"project":"shop","network":"overlay","apps":{"api":{"kind":"image","image":"example/api:v2"}}}`,
			[]state.Binding{{App: "api", Role: "control", Unit: 1, Name: "shop-prod-api-control", ServiceID: "svc-control"}})
		cl.mu.Lock()
		delete(cl.services, "shop-prod-api-worker")
		cl.taskErrs = map[string]error{"svc-worker": errors.New("private-canary")}
		cl.mu.Unlock()
		release()
		waitEvent(t, done, "first collection")
		worker := shopWorkload("worker")
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), worker); !ok || a.Complete || a.Severity() != "unknown" {
			t.Fatalf("workload that lost its owner = %+v, present %t; want an incomplete assessment", a, ok)
		}
		if owners := mergeOwners(h.trivyOwnership(context.Background()).Servers); slices.ContainsFunc(owners, func(o trivy.Owner) bool { return o.Workload == worker }) {
			t.Errorf("former owner still current: %+v", owners)
		}

		remote.docker.mu.Lock()
		remote.docker.containers = []engine.InventoryContainer{}
		remote.docker.mu.Unlock()
		h.trivyCol.collect(context.Background())
		if a, ok := findAssessment(h.trivyCol.snapshot(), worker); !ok || a.TaskReason != "task inventory unavailable" {
			t.Errorf("after a failed task listing = %+v, present %t; want it kept with task inventory unavailable", a, ok)
		}
		cl.mu.Lock()
		cl.taskErrs = nil
		cl.mu.Unlock()
		h.trivyCol.collect(context.Background())
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), worker); ok {
			t.Errorf("workload without tasks did not retire: %+v", a)
		}
		if a, ok := findAssessment(persistedTrivyCheckpoint(t, h), shopWorkload("control")); !ok || !a.Complete {
			t.Errorf("control = %+v, present %t; want complete", a, ok)
		}
	})
}
