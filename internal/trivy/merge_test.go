package trivy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/observation"
)

func mergeWorkload(env, app, role string) Workload {
	return Workload{Project: "shop", Environment: env, App: app, Role: role, Kind: "image"}
}

func composeWorkload(env, app, role string) Workload {
	return Workload{Project: "shop", Environment: env, App: app, Role: role, Kind: "compose"}
}

func imageOwner(w Workload, serviceID, serviceName string) Owner {
	return Owner{Workload: w, ServiceID: serviceID, ServiceName: serviceName}
}

func composeOwner(env, app, role, project string) Owner {
	return Owner{
		Workload:       Workload{Project: "shop", Environment: env, App: app, Role: role, Kind: "compose"},
		ComposeProject: project,
	}
}

func makeReport(server, nodeID string, slot, finished, next time.Time, status Status, reason string, images []Image) *Report {
	last := finished
	if status != Succeeded {
		last = time.Time{}
	}
	return &Report{
		Version:     1,
		Server:      server,
		NodeID:      nodeID,
		Slot:        slot,
		Finished:    finished,
		Next:        next,
		LastSuccess: last,
		Status:      status,
		Reason:      reason,
		Images:      images,
	}
}

func makeInventory(server, nodeID string, observedAt time.Time, pairs ...RunningPair) *InventorySnapshot {
	if pairs == nil {
		pairs = []RunningPair{}
	}
	return &InventorySnapshot{
		Server:     server,
		NodeID:     nodeID,
		ObservedAt: observedAt,
		Pairs:      pairs,
	}
}

func findAssessment(t *testing.T, cp Checkpoint, w Workload) Assessment {
	t.Helper()
	for _, a := range cp.Assessments {
		if a.Workload == w {
			return a
		}
	}
	t.Fatalf("missing assessment for %+v in %+v", w, cp.Assessments)
	return Assessment{}
}

func hasAssessment(cp Checkpoint, w Workload) bool {
	for _, a := range cp.Assessments {
		if a.Workload == w {
			return true
		}
	}
	return false
}

func findCoverage(t *testing.T, cp Checkpoint, nodeID string) Coverage {
	t.Helper()
	for _, c := range cp.Coverage {
		if c.NodeID == nodeID {
			return c
		}
	}
	t.Fatalf("missing coverage for %s in %+v", nodeID, cp.Coverage)
	return Coverage{}
}

func critFinding(advisory string) Finding {
	return Finding{Advisory: advisory, Package: "openssl", Installed: "3.0.1", Fixed: "", Severity: "CRITICAL"}
}

func highFinding(advisory, fixed string) Finding {
	return Finding{Advisory: advisory, Package: "libcurl", Installed: "8.1.0", Fixed: fixed, Severity: "HIGH"}
}

func TestMergeSharedImagesAcrossScopes(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := t1.Add(10 * time.Minute)
	next := t1.Add(24 * time.Hour)

	prodWeb := mergeWorkload("prod", "web", "app")
	stageWeb := mergeWorkload("staging", "web", "app")
	prodAPI := mergeWorkload("prod", "api", "worker")
	sharedImg := imageID(1)
	crit := critFinding("CVE-2026-1001")
	medium := Finding{Advisory: "CVE-2026-1002", Package: "zlib", Installed: "1.2", Fixed: "1.3", Severity: "MEDIUM"}
	unfixedHigh := Finding{Advisory: "CVE-2026-1003", Package: "zlib", Installed: "1.2", Fixed: "", Severity: "HIGH"}

	ev := Evidence{
		Servers: []Observation{
			{
				Server:    "beta",
				NodeID:    "node-b",
				Report:    makeReport("beta", "node-b", t1, t1.Add(3*time.Minute), next, Succeeded, "", []Image{{ID: sharedImg, Owners: []Workload{prodWeb, prodAPI}, Findings: []Finding{crit, medium, unfixedHigh}}}),
				Inventory: makeInventory("beta", "node-b", now, RunningPair{Workload: prodWeb, ImageID: sharedImg}, RunningPair{Workload: prodAPI, ImageID: sharedImg}),
			},
			{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), next, Succeeded, "", []Image{{ID: sharedImg, Owners: []Workload{prodWeb, stageWeb}, Findings: []Finding{crit}}}),
				Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: prodWeb, ImageID: sharedImg}, RunningPair{Workload: stageWeb, ImageID: sharedImg}),
			},
		},
		Owners: []Owner{
			imageOwner(prodWeb, "svc-prod-web", "shop-prod-web-app"),
			imageOwner(stageWeb, "svc-stage-web", "shop-staging-web-app"),
			imageOwner(prodAPI, "svc-prod-api", "shop-prod-api-worker"),
		},
		OwnershipComplete: true,
	}

	got, err := Merge(Checkpoint{}, ev, now)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if len(got.Assessments) != 3 {
		t.Fatalf("got %d assessments, want 3: %+v", len(got.Assessments), got.Assessments)
	}

	wantProdWeb := []Affected{{ImageID: sharedImg, Finding: crit, Servers: []string{"alpha", "beta"}}}
	aProdWeb := findAssessment(t, got, prodWeb)
	if !aProdWeb.Complete || aProdWeb.Severity() != "critical" || !reflect.DeepEqual(aProdWeb.Findings, wantProdWeb) {
		t.Fatalf("prodWeb = %+v (sev=%q), want findings %+v", aProdWeb, aProdWeb.Severity(), wantProdWeb)
	}

	wantStageWeb := []Affected{{ImageID: sharedImg, Finding: crit, Servers: []string{"alpha"}}}
	aStageWeb := findAssessment(t, got, stageWeb)
	if !aStageWeb.Complete || aStageWeb.Severity() != "critical" || !reflect.DeepEqual(aStageWeb.Findings, wantStageWeb) {
		t.Fatalf("stageWeb = %+v (sev=%q), want findings %+v", aStageWeb, aStageWeb.Severity(), wantStageWeb)
	}

	wantProdAPI := []Affected{{ImageID: sharedImg, Finding: crit, Servers: []string{"beta"}}}
	aProdAPI := findAssessment(t, got, prodAPI)
	if !aProdAPI.Complete || aProdAPI.Severity() != "critical" || !reflect.DeepEqual(aProdAPI.Findings, wantProdAPI) {
		t.Fatalf("prodAPI = %+v (sev=%q), want findings %+v", aProdAPI, aProdAPI.Severity(), wantProdAPI)
	}

	// A new owner running the already-scanned shared image remains pending until reconciled.
	newOwnerW := mergeWorkload("prod", "jobs", "worker")
	ev.Owners = append(ev.Owners, imageOwner(newOwnerW, "svc-prod-jobs", "shop-prod-jobs-worker"))
	ev.Servers[1].Inventory = makeInventory("alpha", "node-a", now,
		RunningPair{Workload: prodWeb, ImageID: sharedImg},
		RunningPair{Workload: stageWeb, ImageID: sharedImg},
		RunningPair{Workload: newOwnerW, ImageID: sharedImg},
	)
	got2, err := Merge(got, ev, now)
	if err != nil {
		t.Fatalf("Merge new owner: %v", err)
	}
	aNew := findAssessment(t, got2, newOwnerW)
	if aNew.Complete || aNew.Severity() != "unknown" || !reflect.DeepEqual(aNew.PendingIDs, []string{sharedImg}) {
		t.Fatalf("new owner of already-scanned image = %+v (sev=%q), want incomplete unknown pending", aNew, aNew.Severity())
	}
}

func TestMergeCriticalWinsAndFindingsChangeAtSameSeverity(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	now1 := t1.Add(10 * time.Minute)
	now2 := t2.Add(10 * time.Minute)

	w := mergeWorkload("prod", "web", "app")
	img := imageID(1)
	owners := []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}

	// Conflicting severity for the same finding key across two servers, plus a separate HIGH.
	sameKeyHigh := Finding{Advisory: "CVE-2026-2001", Package: "lib", Installed: "1.0", Fixed: "1.2", Severity: "HIGH"}
	sameKeyCrit := Finding{Advisory: "CVE-2026-2001", Package: "lib", Installed: "1.0", Fixed: "1.2", Severity: "CRITICAL"}
	differentFixCrit := sameKeyCrit
	differentFixCrit.Fixed = "1.3"
	otherHigh := highFinding("CVE-2026-2002", "8.2.0")

	cp, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{sameKeyHigh, otherHigh}}}),
				Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img}),
			},
			{
				Server:    "beta",
				NodeID:    "node-b",
				Report:    makeReport("beta", "node-b", t1, t1.Add(3*time.Minute), t2, Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{sameKeyCrit}}}),
				Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img}),
			},
			{Server: "gamma", NodeID: "node-c", Report: makeReport("gamma", "node-c", t1, t1.Add(3*time.Minute), t2, Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{differentFixCrit}}}), Inventory: makeInventory("gamma", "node-c", now1, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("Merge 1: %v", err)
	}
	a1 := findAssessment(t, cp, w)
	if !a1.Complete || a1.Severity() != "critical" {
		t.Fatalf("a1 = %+v (sev=%q), want complete critical", a1, a1.Severity())
	}
	want1 := []Affected{
		{ImageID: img, Finding: Finding{Advisory: "CVE-2026-2001", Package: "lib", Installed: "1.0", Fixed: "1.2", Severity: "CRITICAL"}, Servers: []string{"alpha", "beta"}},
		{ImageID: img, Finding: differentFixCrit, Servers: []string{"gamma"}},
		{ImageID: img, Finding: otherHigh, Servers: []string{"alpha"}},
	}
	if !reflect.DeepEqual(a1.Findings, want1) {
		t.Fatalf("a1.Findings = %+v, want %+v", a1.Findings, want1)
	}

	// Next day: only HIGH findings remain, then the advisory set changes at the same severity.
	highA := highFinding("CVE-2026-3001", "8.2.0")
	highB := highFinding("CVE-2026-3002", "8.3.0")
	cp2, err := Merge(cp, Evidence{
		Servers: []Observation{
			{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t2.Add(24*time.Hour), Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{highA}}}),
				Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img}),
			},
			{
				Server:    "beta",
				NodeID:    "node-b",
				Report:    makeReport("beta", "node-b", t2, t2.Add(3*time.Minute), t2.Add(24*time.Hour), Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{highA}}}),
				Inventory: makeInventory("beta", "node-b", now2, RunningPair{Workload: w, ImageID: img}),
			},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("Merge 2: %v", err)
	}
	a2 := findAssessment(t, cp2, w)
	if !a2.Complete || a2.Severity() != "warning" || len(a2.Findings) != 1 || a2.Findings[0].Finding.Advisory != "CVE-2026-3001" {
		t.Fatalf("a2 = %+v (sev=%q)", a2, a2.Severity())
	}

	t3 := t2.Add(24 * time.Hour)
	now3 := t3.Add(10 * time.Minute)
	cp3, err := Merge(cp2, Evidence{
		Servers: []Observation{
			{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    makeReport("alpha", "node-a", t3, t3.Add(2*time.Minute), t3.Add(24*time.Hour), Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{highB}}}),
				Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img}),
			},
			{
				Server:    "beta",
				NodeID:    "node-b",
				Report:    makeReport("beta", "node-b", t3, t3.Add(3*time.Minute), t3.Add(24*time.Hour), Succeeded, "", []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{highB}}}),
				Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img}),
			},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("Merge 3: %v", err)
	}
	a3 := findAssessment(t, cp3, w)
	if !a3.Complete || a3.Severity() != "warning" || len(a3.Findings) != 1 || a3.Findings[0].Finding.Advisory != "CVE-2026-3002" {
		t.Fatalf("a3 = %+v (sev=%q), want updated same-severity advisory CVE-2026-3002", a3, a3.Severity())
	}
	if Detail(a2.Findings, !a2.Complete) == Detail(a3.Findings, !a3.Complete) {
		t.Fatal("same-severity advisory change did not update detail")
	}
}

func TestMergeReplacementAfterReportCommitSameServiceID(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now1 := t1.Add(10 * time.Minute)
	now2 := t1.Add(15 * time.Minute)
	next := t1.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	sameOwner := []Owner{imageOwner(w, "svc-same-id", "shop-prod-web-app")}
	imgA := imageID(10)
	imgB := imageID(20)

	t.Run("failing A replaced by B", func(t *testing.T) {
		repA := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), next, Succeeded, "", []Image{
			{ID: imgA, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-4001")}},
		})
		cp1, err := Merge(Checkpoint{}, Evidence{
			Servers: []Observation{{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    repA,
				Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: imgA}),
			}},
			Owners:            sameOwner,
			OwnershipComplete: true,
		}, now1)
		if err != nil {
			t.Fatalf("Merge 1: %v", err)
		}

		// Same service ID and workload, same committed report of A, but current inventory is now B.
		cp2, err := Merge(cp1, Evidence{
			Servers: []Observation{{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    repA,
				Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: imgB}),
			}},
			Owners:            sameOwner,
			OwnershipComplete: true,
		}, now2)
		if err != nil {
			t.Fatalf("Merge 2: %v", err)
		}
		a := findAssessment(t, cp2, w)
		if a.Complete {
			t.Fatal("replacement B marked complete before scan")
		}
		if !reflect.DeepEqual(a.PendingIDs, []string{imgB}) {
			t.Fatalf("PendingIDs = %v, want [%s]", a.PendingIDs, imgB)
		}
		if len(a.Findings) != 0 {
			t.Fatalf("old image A findings leaked into current Findings: %+v", a.Findings)
		}
		wantRetained := &RetainedIncident{Severity: "critical", ImageIDs: []string{imgA}}
		if !reflect.DeepEqual(a.Retained, wantRetained) {
			t.Fatalf("Retained = %+v, want %+v", a.Retained, wantRetained)
		}
		if a.Severity() != "critical" {
			t.Fatalf("Severity() = %q, want critical", a.Severity())
		}
	})

	t.Run("clean A replaced by B", func(t *testing.T) {
		repA := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), next, Succeeded, "", []Image{
			{ID: imgA, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp1, err := Merge(Checkpoint{}, Evidence{
			Servers: []Observation{{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    repA,
				Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: imgA}),
			}},
			Owners:            sameOwner,
			OwnershipComplete: true,
		}, now1)
		if err != nil {
			t.Fatalf("Merge 1: %v", err)
		}
		if got := findAssessment(t, cp1, w); !got.Complete || got.Severity() != "ok" {
			t.Fatalf("initial clean A = %+v (sev=%q)", got, got.Severity())
		}

		cp2, err := Merge(cp1, Evidence{
			Servers: []Observation{{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    repA,
				Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: imgB}),
			}},
			Owners:            sameOwner,
			OwnershipComplete: true,
		}, now2)
		if err != nil {
			t.Fatalf("Merge 2: %v", err)
		}
		a := findAssessment(t, cp2, w)
		if a.Complete || a.Severity() != "unknown" || !reflect.DeepEqual(a.PendingIDs, []string{imgB}) || a.Retained != nil {
			t.Fatalf("clean A -> B = %+v (sev=%q), want incomplete unknown with pending B", a, a.Severity())
		}
	})
}

func TestReplacementRequiresItsOwnCleanAssessment(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	t3 := t2.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web-1", "shop-prod-web-app")}
	imgA := imageID(11)
	imgB := imageID(22)

	// 1. A failing.
	now1 := t1.Add(10 * time.Minute)
	repAFail := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-5001")}},
	})
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repAFail,
			Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: imgA}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}

	// 2. B pending (same service ID).
	now2 := t1.Add(20 * time.Minute)
	cp2, err := Merge(cp1, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repAFail,
			Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: imgB}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("step 2: %v", err)
	}
	a2 := findAssessment(t, cp2, w)
	if a2.Complete || a2.Severity() != "critical" || a2.Retained == nil || !reflect.DeepEqual(a2.PendingIDs, []string{imgB}) {
		t.Fatalf("step 2 assessment = %+v (sev=%q)", a2, a2.Severity())
	}

	// 3. Replayed / newer clean report of OLD image A while B is still running.
	now3 := t2.Add(10 * time.Minute)
	repAClean := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp3, err := Merge(cp2, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repAClean,
			Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: imgB}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("step 3: %v", err)
	}
	a3 := findAssessment(t, cp3, w)
	if a3.Complete || a3.Severity() != "critical" {
		t.Fatalf("replayed clean A recovered or downgraded replacement B: %+v (sev=%q)", a3, a3.Severity())
	}
	wantRetained := &RetainedIncident{Severity: "critical", ImageIDs: []string{imgA}}
	if !reflect.DeepEqual(a3.Retained, wantRetained) || !reflect.DeepEqual(a3.PendingIDs, []string{imgB}) {
		t.Fatalf("step 3 retained/pending = %+v / %v", a3.Retained, a3.PendingIDs)
	}

	// 4. Successful clean assessment of B itself permits recovery.
	now4 := t3.Add(10 * time.Minute)
	repBClean := makeReport("alpha", "node-a", t3, t3.Add(2*time.Minute), t3.Add(24*time.Hour), Succeeded, "", []Image{
		{ID: imgB, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp4, err := Merge(cp3, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repBClean,
			Inventory: makeInventory("alpha", "node-a", now4, RunningPair{Workload: w, ImageID: imgB}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now4)
	if err != nil {
		t.Fatalf("step 4: %v", err)
	}
	a4 := findAssessment(t, cp4, w)
	if !a4.Complete || a4.Severity() != "ok" || a4.Retained != nil || len(a4.PendingIDs) != 0 || len(a4.Findings) != 0 {
		t.Fatalf("step 4 did not recover cleanly: %+v (sev=%q)", a4, a4.Severity())
	}
}

func TestMergeRollingImageCoverage(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web-1", "shop-prod-web-app")}
	imgA := imageID(31)
	imgB := imageID(32)
	critA := critFinding("CVE-2026-6001")

	// Step 1: A runs on both servers, assessed with CRITICAL.
	now1 := t1.Add(10 * time.Minute)
	repAlphaA := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{critA}},
	})
	repBetaA := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{critA}},
	})
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaA, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: imgA})},
			{Server: "beta", NodeID: "node-b", Report: repBetaA, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: imgA})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}

	// Step 2: Rolling update — alpha runs both A and B, beta runs B. Report still has only A.
	now2 := t1.Add(15 * time.Minute)
	cp2, err := Merge(cp1, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaA, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: imgA}, RunningPair{Workload: w, ImageID: imgB})},
			{Server: "beta", NodeID: "node-b", Report: repBetaA, Inventory: makeInventory("beta", "node-b", now2, RunningPair{Workload: w, ImageID: imgB})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("step 2: %v", err)
	}
	a2 := findAssessment(t, cp2, w)
	wantFindings2 := []Affected{{ImageID: imgA, Finding: critA, Servers: []string{"alpha"}}}
	if a2.Complete || a2.Severity() != "critical" || !reflect.DeepEqual(a2.Findings, wantFindings2) || !reflect.DeepEqual(a2.PendingIDs, []string{imgB}) {
		t.Fatalf("step 2 rolling = %+v (sev=%q), want findings %+v and pending [%s]", a2, a2.Severity(), wantFindings2, imgB)
	}

	// Step 3: A stops everywhere, only B runs, report still has only A.
	now3 := t1.Add(20 * time.Minute)
	cp3, err := Merge(cp2, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaA, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: imgB})},
			{Server: "beta", NodeID: "node-b", Report: repBetaA, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: imgB})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("step 3: %v", err)
	}
	a3 := findAssessment(t, cp3, w)
	if a3.Complete || len(a3.Findings) != 0 || !reflect.DeepEqual(a3.PendingIDs, []string{imgB}) || a3.Severity() != "critical" {
		t.Fatalf("step 3 after A stopped = %+v (sev=%q)", a3, a3.Severity())
	}
	if a3.Retained == nil || a3.Retained.Severity != "critical" || !reflect.DeepEqual(a3.Retained.ImageIDs, []string{imgA}) {
		t.Fatalf("step 3 Retained = %+v, want critical for A", a3.Retained)
	}

	// Step 4: Scan assesses both A (failing) and B (clean) while both run, then A stops -> recovers cleanly.
	now4 := t2.Add(10 * time.Minute)
	repAlphaBoth := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t2.Add(24*time.Hour), Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{critA}},
		{ID: imgB, Owners: []Workload{w}, Findings: []Finding{}},
	})
	repBetaB := makeReport("beta", "node-b", t2, t2.Add(2*time.Minute), t2.Add(24*time.Hour), Succeeded, "", []Image{
		{ID: imgB, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp4, err := Merge(cp2, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaBoth, Inventory: makeInventory("alpha", "node-a", now4, RunningPair{Workload: w, ImageID: imgA}, RunningPair{Workload: w, ImageID: imgB})},
			{Server: "beta", NodeID: "node-b", Report: repBetaB, Inventory: makeInventory("beta", "node-b", now4, RunningPair{Workload: w, ImageID: imgB})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now4)
	if err != nil {
		t.Fatalf("step 4: %v", err)
	}
	a4 := findAssessment(t, cp4, w)
	if !a4.Complete || len(a4.PendingIDs) != 0 || a4.Severity() != "critical" {
		t.Fatalf("step 4 both assessed = %+v (sev=%q)", a4, a4.Severity())
	}
	now5 := t2.Add(15 * time.Minute)
	cp5, err := Merge(cp4, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaBoth, Inventory: makeInventory("alpha", "node-a", now5, RunningPair{Workload: w, ImageID: imgB})},
			{Server: "beta", NodeID: "node-b", Report: repBetaB, Inventory: makeInventory("beta", "node-b", now5, RunningPair{Workload: w, ImageID: imgB})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now5)
	if err != nil {
		t.Fatalf("step 5: %v", err)
	}
	a5 := findAssessment(t, cp5, w)
	if !a5.Complete || a5.Severity() != "ok" || len(a5.Findings) != 0 || a5.Retained != nil {
		t.Fatalf("step 5 after A stopped with B clean = %+v (sev=%q)", a5, a5.Severity())
	}
}

func TestMergePartialCoverageNeverRecovers(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	t3 := t2.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	compW := composeWorkload("prod", "db", "postgres")
	owners := []Owner{
		imageOwner(w, "svc-web-1", "shop-prod-web-app"),
		composeOwner("prod", "db", "", "shop-prod-db"),
	}
	img := imageID(41)
	crit := critFinding("CVE-2026-7001")

	// 1. Critical on both servers.
	now1 := t1.Add(10 * time.Minute)
	repAlpha1 := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{crit}},
	})
	repBeta1 := makeReport("beta", "node-b", t1, t1.Add(3*time.Minute), t2, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{crit}},
	})
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}

	// Re-reading the identical success one minute later is idempotent.
	now1b := now1.Add(time.Minute)
	cp1b, err := Merge(cp1, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now1b, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1b, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1b)
	if err != nil {
		t.Fatalf("idempotent re-read: %v", err)
	}
	if !bytes.Equal(encoded(t, cp1), encoded(t, cp1b)) {
		t.Fatal("re-reading identical success changed checkpoint bytes")
	}

	// 2. Remote server beta becomes unavailable before its Next slot (t2).
	now2 := t1.Add(20 * time.Minute)
	cp2, err := Merge(cp1b, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("step 2: %v", err)
	}
	covBeta2 := findCoverage(t, cp2, "node-b")
	if covBeta2.Status != Failed || !covBeta2.RequireAfter.IsZero() {
		t.Fatalf("beta coverage during pre-Next outage = %+v, want Failed with zero RequireAfter", covBeta2)
	}
	a2 := findAssessment(t, cp2, w)
	if a2.Complete || a2.Severity() != "critical" {
		t.Fatalf("step 2 assessment = %+v (sev=%q)", a2, a2.Severity())
	}

	// 3. Outage spans across beta's Next slot (t2) while alpha scans clean -> sets RequireAfter=t1 and must NOT recover.
	now3 := t2.Add(10 * time.Minute)
	repAlphaClean := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp3, err := Merge(cp2, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("step 3: %v", err)
	}
	covBeta3 := findCoverage(t, cp3, "node-b")
	if covBeta3.Status != Failed || !covBeta3.RequireAfter.Equal(t1) {
		t.Fatalf("beta coverage across Next outage = %+v, want Failed with RequireAfter=%s", covBeta3, t1)
	}
	a3 := findAssessment(t, cp3, w)
	if a3.Complete || a3.Severity() != "critical" {
		t.Fatalf("local clean recovered during remote outage: %+v (sev=%q)", a3, a3.Severity())
	}
	if len(a3.Findings) != 1 || !reflect.DeepEqual(a3.Findings[0].Servers, []string{"beta"}) {
		t.Fatalf("expected beta stale finding preserved, got %+v", a3.Findings)
	}

	// 4. Remote reconnects after missing Next (t2) with the unchanged pre-disconnect report (Slot == t1) -> must NOT recover.
	now4 := t2.Add(12 * time.Minute)
	cp4, err := Merge(cp3, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", now4, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now4, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now4)
	if err != nil {
		t.Fatalf("step 4: %v", err)
	}
	covBeta4 := findCoverage(t, cp4, "node-b")
	if covBeta4.Status == Succeeded || !covBeta4.RequireAfter.Equal(t1) {
		t.Fatalf("unchanged pre-disconnect report cleared coverage requirement: %+v", covBeta4)
	}
	a4 := findAssessment(t, cp4, w)
	if a4.Complete || a4.Severity() != "critical" {
		t.Fatalf("unchanged pre-disconnect report recovered incident: %+v (sev=%q)", a4, a4.Severity())
	}

	// 5. Fresh remote clean report (Slot == t2 > t1) recovers the incident.
	now5 := t2.Add(15 * time.Minute)
	repBetaClean := makeReport("beta", "node-b", t2, t2.Add(3*time.Minute), t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp5, err := Merge(cp4, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", now5, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBetaClean, Inventory: makeInventory("beta", "node-b", now5, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now5)
	if err != nil {
		t.Fatalf("step 5: %v", err)
	}
	covBeta5 := findCoverage(t, cp5, "node-b")
	if covBeta5.Status != Succeeded || !covBeta5.RequireAfter.IsZero() {
		t.Fatalf("fresh remote clean did not clear RequireAfter: %+v", covBeta5)
	}
	a5 := findAssessment(t, cp5, w)
	if !a5.Complete || a5.Severity() != "ok" || len(a5.Findings) != 0 || a5.Retained != nil {
		t.Fatalf("fresh remote clean did not recover: %+v (sev=%q)", a5, a5.Severity())
	}

	// Compose placement Gap makes the affected Compose workload incomplete without affecting unrelated workloads.
	compImg := imageID(42)
	repAlphaWithComp := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		{ID: compImg, Owners: []Workload{compW}, Findings: []Finding{}},
	})
	cpGap, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaWithComp, Inventory: makeInventory("alpha", "node-a", now5, RunningPair{Workload: w, ImageID: img}, RunningPair{Workload: compW, ImageID: compImg})},
			{Server: "beta", NodeID: "node-b", Report: repBetaClean, Inventory: makeInventory("beta", "node-b", now5, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		Gaps:              []Gap{{Workload: Workload{Project: "shop", Environment: "prod", App: "db", Kind: "compose"}, Reason: "ambiguous compose placement"}},
		OwnershipComplete: true,
	}, now5)
	if err != nil {
		t.Fatalf("gap merge: %v", err)
	}
	if gotW := findAssessment(t, cpGap, w); !gotW.Complete || gotW.Severity() != "ok" {
		t.Fatalf("unrelated workload affected by compose gap: %+v", gotW)
	}
	if gotComp := findAssessment(t, cpGap, compW); gotComp.Complete || gotComp.Severity() != "unknown" {
		t.Fatalf("compose workload with placement gap = %+v (sev=%q), want incomplete unknown", gotComp, gotComp.Severity())
	}

	// A failed attempt or stale inventory makes coverage incomplete immediately.
	repBetaFailed := makeReport("beta", "node-b", t2.Add(time.Hour), t2.Add(time.Hour+time.Minute), t3, Failed, "database", nil)
	repBetaFailed.LastSuccess = repBetaClean.LastSuccess
	cpFailed, err := Merge(cp5, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", t2.Add(time.Hour+2*time.Minute), RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBetaFailed, Inventory: makeInventory("beta", "node-b", t2.Add(time.Hour+2*time.Minute), RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, t2.Add(time.Hour+2*time.Minute))
	if err != nil {
		t.Fatalf("failed scan merge: %v", err)
	}
	if cov := findCoverage(t, cpFailed, "node-b"); cov.Status != Failed || cov.Reason != "database" {
		t.Fatalf("failed scan coverage = %+v", cov)
	}
	if a := findAssessment(t, cpFailed, w); a.Complete || a.Severity() != "unknown" {
		t.Fatalf("failed scan assessment = %+v (sev=%q)", a, a.Severity())
	}

	// Stale inventory (older than MaxInventoryAge) makes coverage incomplete for that collection
	// without raising RequireAfter before Next (t3); once Next passes, it raises RequireAfter.
	staleNow := t2.Add(2 * time.Hour)
	cpStaleInv, err := Merge(cp5, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", staleNow, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBetaClean, Inventory: makeInventory("beta", "node-b", staleNow.Add(-MaxInventoryAge-time.Second), RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, staleNow)
	if err != nil {
		t.Fatalf("stale inventory merge: %v", err)
	}
	if cov := findCoverage(t, cpStaleInv, "node-b"); cov.Status != Failed || cov.Reason != "stale inventory" || !cov.RequireAfter.IsZero() {
		t.Fatalf("stale inventory before Next coverage = %+v", cov)
	}
	staleAfterNext := t3.Add(5 * time.Minute)
	cpStaleAfterNext, err := Merge(cp5, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", staleAfterNext, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBetaClean, Inventory: makeInventory("beta", "node-b", staleAfterNext.Add(-MaxInventoryAge-time.Second), RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, staleAfterNext)
	if err != nil {
		t.Fatalf("stale inventory after Next merge: %v", err)
	}
	if cov := findCoverage(t, cpStaleAfterNext, "node-b"); cov.Status != Failed || cov.Reason != "stale inventory" || !cov.RequireAfter.Equal(t2) {
		t.Fatalf("stale inventory after Next coverage = %+v", cov)
	}

	// Overdue report (past Next + RunBudget) makes coverage incomplete.
	overdueNow := t3.Add(RunBudget + time.Second)
	cpOverdue, err := Merge(cp5, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", overdueNow, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBetaClean, Inventory: makeInventory("beta", "node-b", overdueNow, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, overdueNow)
	if err != nil {
		t.Fatalf("overdue merge: %v", err)
	}
	if cov := findCoverage(t, cpOverdue, "node-a"); cov.Status != Failed || cov.Reason != "overdue" {
		t.Fatalf("overdue coverage = %+v", cov)
	}
	if a := findAssessment(t, cpOverdue, w); a.Complete || a.Severity() != "unknown" {
		t.Fatalf("overdue assessment = %+v (sev=%q)", a, a.Severity())
	}
}

func TestMergeStillRaisesNewFailuresDuringOutage(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	t3 := t2.Add(24 * time.Hour)

	web := mergeWorkload("prod", "web", "app")
	api := mergeWorkload("prod", "api", "app")
	owners := []Owner{
		imageOwner(web, "svc-web", "shop-prod-web-app"),
		imageOwner(api, "svc-api", "shop-prod-api-app"),
	}
	imgWeb := imageID(51)
	imgAPI := imageID(52)

	// Initial state: web is CRITICAL (on alpha only); api is OK (on both).
	now1 := t1.Add(10 * time.Minute)
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{
				Server: "alpha",
				NodeID: "node-a",
				Report: makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
					{ID: imgWeb, Owners: []Workload{web}, Findings: []Finding{critFinding("CVE-2026-8001")}},
					{ID: imgAPI, Owners: []Workload{api}, Findings: []Finding{}},
				}),
				Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: web, ImageID: imgWeb}, RunningPair{Workload: api, ImageID: imgAPI}),
			},
			{
				Server: "beta",
				NodeID: "node-b",
				Report: makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
					{ID: imgAPI, Owners: []Workload{api}, Findings: []Finding{}},
				}),
				Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: api, ImageID: imgAPI}),
			},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}

	// During beta outage, alpha reports:
	// - api gets a NEW critical finding -> must raise to critical immediately.
	// - web reports only HIGH (fixed) -> must NOT downgrade retained critical while coverage is incomplete.
	now2 := t2.Add(10 * time.Minute)
	newCrit := critFinding("CVE-2026-8002")
	onlyHigh := highFinding("CVE-2026-8003", "8.4.0")
	repAlpha2 := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
		{ID: imgWeb, Owners: []Workload{web}, Findings: []Finding{onlyHigh}},
		{ID: imgAPI, Owners: []Workload{api}, Findings: []Finding{newCrit}},
	})
	cp2, err := Merge(cp1, Evidence{
		Servers: []Observation{
			{
				Server:    "alpha",
				NodeID:    "node-a",
				Report:    repAlpha2,
				Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: web, ImageID: imgWeb}, RunningPair{Workload: api, ImageID: imgAPI}),
			},
			{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("step 2: %v", err)
	}

	aAPI := findAssessment(t, cp2, api)
	if aAPI.Complete || aAPI.Severity() != "critical" || len(aAPI.Findings) != 1 || aAPI.Findings[0].Finding.Advisory != "CVE-2026-8002" {
		t.Fatalf("api did not raise new critical during outage: %+v (sev=%q)", aAPI, aAPI.Severity())
	}
	aWeb := findAssessment(t, cp2, web)
	if aWeb.Complete || aWeb.Severity() != "critical" {
		t.Fatalf("web downgraded from critical while coverage was incomplete: %+v (sev=%q)", aWeb, aWeb.Severity())
	}

	// Once beta returns with a fresh scan, web can legitimately downgrade to warning.
	now3 := t2.Add(15 * time.Minute)
	repBeta2 := makeReport("beta", "node-b", t2, t2.Add(3*time.Minute), t3, Succeeded, "", []Image{
		{ID: imgAPI, Owners: []Workload{api}, Findings: []Finding{newCrit}},
	})
	cp3, err := Merge(cp2, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha2, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: web, ImageID: imgWeb}, RunningPair{Workload: api, ImageID: imgAPI})},
			{Server: "beta", NodeID: "node-b", Report: repBeta2, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: api, ImageID: imgAPI})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("step 3: %v", err)
	}
	aWeb3 := findAssessment(t, cp3, web)
	if !aWeb3.Complete || aWeb3.Severity() != "warning" || aWeb3.Retained != nil {
		t.Fatalf("web after complete coverage = %+v (sev=%q), want complete warning", aWeb3, aWeb3.Severity())
	}
}

func TestMergeRestartKeepsFreshnessRequirement(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	t3 := t2.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}
	img := imageID(61)

	// Initial state: alpha failing, beta clean at slot t1.
	now1 := t1.Add(10 * time.Minute)
	repAlpha1 := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9001")}},
	})
	repBeta1 := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}

	// Disconnect beta across its Next slot (t2) while alpha turns clean -> beta records RequireAfter = t1.
	now2 := t2.Add(5 * time.Minute)
	repAlphaClean := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cpOutage, err := Merge(cp1, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("outage merge: %v", err)
	}

	// Simulate restart by marshaling and decoding the checkpoint.
	raw := encoded(t, cpOutage)
	reloaded, err := DecodeCheckpoint(raw, now2)
	if err != nil {
		t.Fatalf("DecodeCheckpoint: %v", err)
	}
	if !bytes.Equal(raw, encoded(t, reloaded)) {
		t.Fatal("checkpoint round-trip changed canonical bytes")
	}
	if cov := findCoverage(t, reloaded, "node-b"); !cov.RequireAfter.Equal(t1) {
		t.Fatalf("reloaded RequireAfter = %s, want %s", cov.RequireAfter, t1)
	}

	// After restart, beta reconnects with its unchanged pre-disconnect CLEAN report (slot t1).
	// Must NOT recover because RequireAfter == t1 survived restart!
	now3 := t2.Add(10 * time.Minute)
	cpAfterStale, err := Merge(reloaded, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("post-restart stale reconnect: %v", err)
	}
	aStale := findAssessment(t, cpAfterStale, w)
	if aStale.Complete || aStale.Severity() != "critical" {
		t.Fatalf("stale pre-disconnect clean report recovered after restart: %+v (sev=%q)", aStale, aStale.Severity())
	}

	// Fresh clean scan from beta (slot t2 > t1) now clears RequireAfter and recovers.
	now4 := t2.Add(15 * time.Minute)
	repAlpha2 := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	repBeta2 := makeReport("beta", "node-b", t2, t2.Add(3*time.Minute), t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cpRecovered, err := Merge(cpAfterStale, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha2, Inventory: makeInventory("alpha", "node-a", now4, RunningPair{Workload: w, ImageID: img})},
			{Server: "beta", NodeID: "node-b", Report: repBeta2, Inventory: makeInventory("beta", "node-b", now4, RunningPair{Workload: w, ImageID: img})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now4)
	if err != nil {
		t.Fatalf("fresh recovery: %v", err)
	}
	if a := findAssessment(t, cpRecovered, w); !a.Complete || a.Severity() != "ok" {
		t.Fatalf("fresh post-restart scan did not recover: %+v (sev=%q)", a, a.Severity())
	}

	// Verify DecodeCheckpoint rejects malformed checkpoints.
	completeWithRetained := cpOutage
	completeWithRetained.Assessments = slices.Clone(cpOutage.Assessments)
	completeWithRetained.Assessments[0].Complete = true
	for name, bad := range map[string][]byte{
		"empty":                  []byte(`{}`),
		"duplicate key":          bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"trailing":               append(bytes.Clone(raw), []byte(` {}`)...),
		"wrong version":          bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		"complete with retained": encoded(t, completeWithRetained),
		"impossible offset":      bytes.Replace(raw, []byte(`"require_after":"2026-12-15T02:00:00Z"`), []byte(`"require_after":"2026-12-15T02:00:00+00:60"`), 1),
	} {
		if _, err := DecodeCheckpoint(bad, now2); err == nil {
			t.Errorf("DecodeCheckpoint accepted %s", name)
		}
	}
}

func TestMergeRestartKeepsReplacementIncidentSeparate(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	now1 := t1.Add(10 * time.Minute)
	now2 := t1.Add(15 * time.Minute)
	now3 := t1.Add(20 * time.Minute)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}
	imgA := imageID(71)
	imgB := imageID(72)

	repA := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{highFinding("CVE-2026-9100", "8.5.0")}},
	})
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repA,
			Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: imgA}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}

	cp2, err := Merge(cp1, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repA,
			Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: imgB}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("step 2: %v", err)
	}

	raw := encoded(t, cp2)
	reloaded, err := DecodeCheckpoint(raw, now2)
	if err != nil {
		t.Fatalf("DecodeCheckpoint: %v", err)
	}
	a := findAssessment(t, reloaded, w)
	if a.Complete || len(a.Findings) != 0 || !reflect.DeepEqual(a.PendingIDs, []string{imgB}) {
		t.Fatalf("reloaded replacement = %+v", a)
	}
	wantRetained := &RetainedIncident{Severity: "warning", ImageIDs: []string{imgA}}
	if !reflect.DeepEqual(a.Retained, wantRetained) || a.Severity() != "warning" {
		t.Fatalf("reloaded retained = %+v (sev=%q), want %+v", a.Retained, a.Severity(), wantRetained)
	}

	// Merging again after restart before B is scanned preserves the separation.
	cp3, err := Merge(reloaded, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    repA,
			Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: imgB}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("step 3: %v", err)
	}
	a3 := findAssessment(t, cp3, w)
	if a3.Complete || len(a3.Findings) != 0 || !reflect.DeepEqual(a3.PendingIDs, []string{imgB}) || !reflect.DeepEqual(a3.Retained, wantRetained) {
		t.Fatalf("post-restart replacement = %+v", a3)
	}
}

func TestMergeRetiresOnlyWithCompleteOwnership(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	now1 := t1.Add(10 * time.Minute)
	now2 := t1.Add(15 * time.Minute)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}
	imgA := imageID(81)
	imgB := imageID(82)

	repAlpha := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9200")}},
	})
	repBeta := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{})

	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: imgA})},
			{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now1)},
		},
		Owners:            owners,
		OwnershipComplete: true,
		Retirement:        map[Workload]observation.Observation[struct{}]{w: observation.ProvenAbsent[struct{}]()},
	}, now1)
	if err != nil {
		t.Fatalf("initial merge: %v", err)
	}

	t.Run("unavailable inventory prevents retirement", func(t *testing.T) {
		cp, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: nil},
				{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now2)},
			},
			Owners:            []Owner{},
			OwnershipComplete: true,
			Retirement:        map[Workload]observation.Observation[struct{}]{w: observation.ProvenAbsent[struct{}]()},
		}, now2)
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if !hasAssessment(cp, w) {
			t.Fatal("retired workload when its server inventory was nil")
		}
		if a := findAssessment(t, cp, w); a.Complete || a.Severity() != "critical" {
			t.Fatalf("preserved workload = %+v (sev=%q)", a, a.Severity())
		}
	})

	t.Run("incomplete ownership prevents retirement", func(t *testing.T) {
		cp, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now2)},
				{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now2)},
			},
			Owners:            []Owner{},
			OwnershipComplete: false,
		}, now2)
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if !hasAssessment(cp, w) {
			t.Fatal("retired workload when ownership was incomplete")
		}
		if a := findAssessment(t, cp, w); a.Complete || a.Severity() != "critical" {
			t.Fatalf("preserved workload = %+v (sev=%q)", a, a.Severity())
		}
	})

	t.Run("replacement is not retired", func(t *testing.T) {
		cp, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: imgB})},
				{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now2)},
			},
			Owners:            owners,
			OwnershipComplete: true,
			Retirement:        map[Workload]observation.Observation[struct{}]{w: observation.ProvenAbsent[struct{}]()},
		}, now2)
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		a := findAssessment(t, cp, w)
		if a.Complete || a.Severity() != "critical" || !reflect.DeepEqual(a.PendingIDs, []string{imgB}) {
			t.Fatalf("replacement = %+v (sev=%q)", a, a.Severity())
		}
	})

	t.Run("proven removal retires silently", func(t *testing.T) {
		cp, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now2)},
				{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now2)},
			},
			Owners:            []Owner{},
			OwnershipComplete: true,
			Retirement:        map[Workload]observation.Observation[struct{}]{w: observation.ProvenAbsent[struct{}]()},
		}, now2)
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if hasAssessment(cp, w) {
			t.Fatalf("did not retire removed workload: %+v", cp.Assessments)
		}
	})
}

func TestMergeDoesNotMutatePublishedSnapshot(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	now1 := t1.Add(10 * time.Minute)
	now2 := t1.Add(15 * time.Minute)
	now3 := t2.Add(10 * time.Minute)

	w1 := mergeWorkload("prod", "web", "app")
	w2 := mergeWorkload("prod", "api", "app")
	owners := []Owner{
		imageOwner(w1, "svc-web", "shop-prod-web-app"),
		imageOwner(w2, "svc-api", "shop-prod-api-app"),
	}
	imgA := imageID(91)
	imgB := imageID(92)
	imgC := imageID(93)

	repAlpha1 := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w1}, Findings: []Finding{critFinding("CVE-2026-9901")}},
		{ID: imgC, Owners: []Workload{w2}, Findings: []Finding{highFinding("CVE-2026-9902", "2.0")}},
	})
	repBeta1 := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
		{ID: imgA, Owners: []Workload{w1}, Findings: []Finding{critFinding("CVE-2026-9901")}},
	})

	published, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w1, ImageID: imgA}, RunningPair{Workload: w2, ImageID: imgC})},
			{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w1, ImageID: imgA})},
		},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("initial merge: %v", err)
	}
	beforeBytes := encoded(t, published)

	stop := make(chan struct{})
	errCh := make(chan error, 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					got, err := json.Marshal(published)
					if err != nil {
						errCh <- err
						return
					}
					if !bytes.Equal(got, beforeBytes) {
						errCh <- fmt.Errorf("published snapshot changed while reading")
						return
					}
					for _, a := range published.Assessments {
						_ = a.Severity()
						for _, f := range a.Findings {
							_ = slices.Clone(f.Servers)
						}
					}
				}
			}
		}()
	}

	// Run several mutations/transitions using published as previous while readers inspect published.
	cp2, err := Merge(published, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w1, ImageID: imgB})},
			{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
		},
		Owners:            []Owner{owners[0]},
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("merge 2: %v", err)
	}
	cp2Bytes := encoded(t, cp2)

	repAlphaClean := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t2.Add(24*time.Hour), Succeeded, "", []Image{
		{ID: imgB, Owners: []Workload{w1}, Findings: []Finding{}},
	})
	repBetaClean := makeReport("beta", "node-b", t2, t2.Add(2*time.Minute), t2.Add(24*time.Hour), Succeeded, "", []Image{})
	if _, err := Merge(cp2, Evidence{
		Servers: []Observation{
			{Server: "alpha", NodeID: "node-a", Report: repAlphaClean, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w1, ImageID: imgB})},
			{Server: "beta", NodeID: "node-b", Report: repBetaClean, Inventory: makeInventory("beta", "node-b", now3)},
		},
		Owners:            []Owner{owners[0]},
		OwnershipComplete: true,
	}, now3); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("merge 3: %v", err)
	}

	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if !bytes.Equal(beforeBytes, encoded(t, published)) {
		t.Fatal("published snapshot mutated after Merge")
	}
	if !bytes.Equal(cp2Bytes, encoded(t, cp2)) {
		t.Fatal("second published snapshot mutated after subsequent Merge")
	}
}

func TestMergeRunningReportWithOverdueSuccessStaysIncomplete(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t3 := t2.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}
	img := imageID(101)

	// Running report carrying clean retained images from a success two days ago (overdue).
	runningRep := &Report{
		Version:     1,
		Server:      "alpha",
		NodeID:      "node-a",
		Slot:        t2,
		Next:        t3,
		LastSuccess: t0.Add(2 * time.Minute),
		Status:      Running,
		Images:      []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{}}},
	}

	now1 := t2.Add(5 * time.Minute)
	cp1, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    runningRep,
			Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("merge 1: %v", err)
	}
	if a := findAssessment(t, cp1, w); a.Complete || a.Severity() != "unknown" {
		t.Fatalf("merge 1 = %+v (sev=%q), want incomplete unknown", a, a.Severity())
	}
	if len(cp1.Contributions) != 0 {
		t.Fatalf("merge 1 stored non-succeeded running report as contribution: %+v", cp1.Contributions)
	}

	// Merging the same running report again must keep the workload incomplete.
	now2 := now1.Add(time.Minute)
	cp2, err := Merge(cp1, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    runningRep,
			Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now2)
	if err != nil {
		t.Fatalf("merge 2: %v", err)
	}
	if a := findAssessment(t, cp2, w); a.Complete || a.Severity() != "unknown" {
		t.Fatalf("merge 2 promoted stale running evidence to complete: %+v (sev=%q)", a, a.Severity())
	}

	// Round-tripping the checkpoint and merging the same running report a third time must also stay incomplete.
	reloaded, err := DecodeCheckpoint(encoded(t, cp2), now2)
	if err != nil {
		t.Fatalf("DecodeCheckpoint: %v", err)
	}
	now3 := now2.Add(time.Minute)
	cp3, err := Merge(reloaded, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    runningRep,
			Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now3)
	if err != nil {
		t.Fatalf("merge 3 after round-trip: %v", err)
	}
	if a := findAssessment(t, cp3, w); a.Complete || a.Severity() != "unknown" {
		t.Fatalf("merge 3 after round-trip promoted stale running evidence: %+v (sev=%q)", a, a.Severity())
	}

	// A checkpoint containing a non-succeeded report as a contribution is rejected.
	bad := cp1
	bad.Contributions = []Contribution{{Server: "alpha", NodeID: "node-a", Report: *runningRep}}
	if _, err := DecodeCheckpoint(encoded(t, bad), now2); err == nil {
		t.Fatal("DecodeCheckpoint accepted running report in Contributions")
	}

	// A running report carrying retained failing findings still surfaces them and preserves their assessment timestamp.
	wantRetainedAt := t0.Add(2 * time.Minute)
	runningCrit := *runningRep
	runningCrit.Images = []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9500")}}}
	cpCrit, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    &runningCrit,
			Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("running critical merge: %v", err)
	}
	if a := findAssessment(t, cpCrit, w); a.Complete || a.Severity() != "critical" || len(cpCrit.Contributions) != 0 || !a.AssessedAt.Equal(wantRetainedAt) {
		t.Errorf("running critical = %+v (sev=%q, contribs=%d), want AssessedAt=%s", a, a.Severity(), len(cpCrit.Contributions), wantRetainedAt)
	}

	// A failed report without a prior contribution also preserves its retained assessment timestamp.
	failedCrit := &Report{
		Version:     1,
		Server:      "alpha",
		NodeID:      "node-a",
		Slot:        t2,
		Finished:    t2.Add(3 * time.Minute),
		Next:        t3,
		LastSuccess: wantRetainedAt,
		Status:      Failed,
		Reason:      "database",
		Images:      []Image{{ID: img, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9500")}}},
	}
	cpFailedCrit, err := Merge(Checkpoint{}, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    failedCrit,
			Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now1)
	if err != nil {
		t.Fatalf("failed critical merge: %v", err)
	}
	if a := findAssessment(t, cpFailedCrit, w); a.Complete || a.Severity() != "critical" || len(cpFailedCrit.Contributions) != 0 || !a.AssessedAt.Equal(wantRetainedAt) {
		t.Errorf("failed critical = %+v (sev=%q, contribs=%d), want AssessedAt=%s", a, a.Severity(), len(cpFailedCrit.Contributions), wantRetainedAt)
	}

	// A fresh successful clean report makes the workload complete and OK.
	now4 := t2.Add(10 * time.Minute)
	freshSuccess := makeReport("alpha", "node-a", t2, now4, t3, Succeeded, "", []Image{
		{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
	})
	cp4, err := Merge(cp3, Evidence{
		Servers: []Observation{{
			Server:    "alpha",
			NodeID:    "node-a",
			Report:    freshSuccess,
			Inventory: makeInventory("alpha", "node-a", now4, RunningPair{Workload: w, ImageID: img}),
		}},
		Owners:            owners,
		OwnershipComplete: true,
	}, now4)
	if err != nil {
		t.Fatalf("merge 4 fresh success: %v", err)
	}
	if a := findAssessment(t, cp4, w); !a.Complete || a.Severity() != "ok" {
		t.Fatalf("merge 4 fresh success = %+v (sev=%q), want complete ok", a, a.Severity())
	}
}

func TestMergeTransientDisconnectAndOutageRecovery(t *testing.T) {
	t1 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	t3 := t2.Add(24 * time.Hour)

	w := mergeWorkload("prod", "web", "app")
	owners := []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}
	img := imageID(111)

	t.Run("one failed collection before Next then unchanged report returns to Succeeded", func(t *testing.T) {
		now1 := t1.Add(10 * time.Minute)
		repAlpha := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		repBeta := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp1, err := Merge(Checkpoint{}, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now1)
		if err != nil {
			t.Fatalf("step 1: %v", err)
		}

		// One failed collection well before beta's Next slot (t2).
		now2 := t1.Add(20 * time.Minute)
		cp2, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Reason: "timeout"},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now2)
		if err != nil {
			t.Fatalf("step 2: %v", err)
		}
		cov2 := findCoverage(t, cp2, "node-b")
		if cov2.Status != Failed || cov2.Reason != "timeout" || !cov2.RequireAfter.IsZero() {
			t.Fatalf("step 2 beta coverage = %+v, want Failed/timeout with zero RequireAfter", cov2)
		}
		if a2 := findAssessment(t, cp2, w); a2.Complete || a2.Severity() != "unknown" {
			t.Fatalf("step 2 assessment = %+v (sev=%q), want incomplete unknown during outage", a2, a2.Severity())
		}

		// Next minute: unchanged report returns -> coverage must return to Succeeded immediately.
		now3 := now2.Add(time.Minute)
		cp3, err := Merge(cp2, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now3)
		if err != nil {
			t.Fatalf("step 3: %v", err)
		}
		cov3 := findCoverage(t, cp3, "node-b")
		if cov3.Status != Succeeded || !cov3.RequireAfter.IsZero() {
			t.Fatalf("step 3 beta coverage = %+v, want Succeeded with zero RequireAfter", cov3)
		}
		if a3 := findAssessment(t, cp3, w); !a3.Complete || a3.Severity() != "ok" {
			t.Fatalf("step 3 assessment = %+v (sev=%q), want complete ok", a3, a3.Severity())
		}
	})

	t.Run("unreachable across Next slot then old report still requires fresh scan", func(t *testing.T) {
		now1 := t1.Add(10 * time.Minute)
		repAlpha1 := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9601")}},
		})
		repBeta1 := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp1, err := Merge(Checkpoint{}, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now1)
		if err != nil {
			t.Fatalf("step 1: %v", err)
		}

		// Case A: failed collection observed after beta's Next slot (t2).
		now2 := t2.Add(5 * time.Minute)
		repAlpha2 := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp2, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha2, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now2)
		if err != nil {
			t.Fatalf("step 2: %v", err)
		}
		if cov2 := findCoverage(t, cp2, "node-b"); cov2.Status != Failed || !cov2.RequireAfter.Equal(t1) {
			t.Fatalf("outage across Next coverage = %+v, want Failed with RequireAfter=%s", cov2, t1)
		}

		// Old clean report (Slot == t1) must NOT recover the incident.
		now3 := t2.Add(10 * time.Minute)
		cp3, err := Merge(cp2, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha2, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now3)
		if err != nil {
			t.Fatalf("step 3: %v", err)
		}
		if cov3 := findCoverage(t, cp3, "node-b"); cov3.Status != Failed || cov3.Reason != "fresh scan required" || !cov3.RequireAfter.Equal(t1) {
			t.Fatalf("old report after Next outage coverage = %+v, want Failed/fresh scan required", cov3)
		}
		if a3 := findAssessment(t, cp3, w); a3.Complete || a3.Severity() != "critical" {
			t.Fatalf("old report after Next outage assessment = %+v (sev=%q), want incomplete critical", a3, a3.Severity())
		}

		// Case B: failed collection before Next, no intermediate collection at Next,
		// then old t1 report arrives after Next -> still requires a fresh scan.
		nowBeforeNext := t1.Add(20 * time.Minute)
		cpEarlyOutage, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", nowBeforeNext, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, nowBeforeNext)
		if err != nil {
			t.Fatalf("early outage: %v", err)
		}
		cpAfterNext, err := Merge(cpEarlyOutage, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha2, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now3)
		if err != nil {
			t.Fatalf("after Next without intermediate collect: %v", err)
		}
		if cov := findCoverage(t, cpAfterNext, "node-b"); cov.Status != Failed || cov.Reason != "fresh scan required" || !cov.RequireAfter.Equal(t1) {
			t.Fatalf("old report spanning Next coverage = %+v, want Failed/fresh scan required", cov)
		}
		if a := findAssessment(t, cpAfterNext, w); a.Complete || a.Severity() != "critical" {
			t.Fatalf("old report spanning Next assessment = %+v (sev=%q), want incomplete critical", a, a.Severity())
		}
	})

	t.Run("report slot changed while unreachable is assessed normally", func(t *testing.T) {
		now1 := t1.Add(10 * time.Minute)
		repAlpha1 := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		repBeta1 := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9602")}},
		})
		cp1, err := Merge(Checkpoint{}, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now1)
		if err != nil {
			t.Fatalf("step 1: %v", err)
		}

		// Disconnect before Next.
		now2 := t1.Add(20 * time.Minute)
		cp2, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now2)
		if err != nil {
			t.Fatalf("step 2: %v", err)
		}

		// Reconnect with a newer slot report (Slot == t1+25m > t1) -> assessed normally.
		now3 := t1.Add(30 * time.Minute)
		repBetaNew := makeReport("beta", "node-b", t1.Add(25*time.Minute), t1.Add(26*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp3, err := Merge(cp2, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBetaNew, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now3)
		if err != nil {
			t.Fatalf("step 3: %v", err)
		}
		if cov3 := findCoverage(t, cp3, "node-b"); cov3.Status != Succeeded || !cov3.RequireAfter.IsZero() {
			t.Fatalf("changed-slot reconnect coverage = %+v, want Succeeded", cov3)
		}
		if a3 := findAssessment(t, cp3, w); !a3.Complete || a3.Severity() != "ok" {
			t.Fatalf("changed-slot reconnect assessment = %+v (sev=%q), want complete ok", a3, a3.Severity())
		}

		// If a changed-slot report after disconnect is Failed, RequireAfter is raised to t1
		// so replaying the old t1 report later cannot recover it.
		repBetaFailedNew := makeReport("beta", "node-b", t1.Add(25*time.Minute), t1.Add(26*time.Minute), t2, Failed, "database", nil)
		repBetaFailedNew.LastSuccess = repBeta1.LastSuccess
		cpFailNew, err := Merge(cp2, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha1, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBetaFailedNew, Inventory: makeInventory("beta", "node-b", now3, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now3)
		if err != nil {
			t.Fatalf("changed-slot failed: %v", err)
		}
		if cov := findCoverage(t, cpFailNew, "node-b"); cov.Status != Failed || !cov.RequireAfter.Equal(t1) {
			t.Fatalf("changed-slot failed coverage = %+v, want Failed with RequireAfter=%s", cov, t1)
		}
	})

	t.Run("worker identity changed while unreachable requires fresh scan", func(t *testing.T) {
		now1 := t1.Add(10 * time.Minute)
		repAlpha := makeReport("alpha", "node-a", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		repBeta1 := makeReport("beta", "node-b", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp1, err := Merge(Checkpoint{}, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now1, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Report: repBeta1, Inventory: makeInventory("beta", "node-b", now1, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now1)
		if err != nil {
			t.Fatalf("step 1: %v", err)
		}

		// Beta disconnects, then returns with a new NodeID ("node-b2") and old slot t1.
		now2 := t1.Add(20 * time.Minute)
		cp2, err := Merge(cp1, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now2, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b", Reason: "disconnected"},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now2)
		if err != nil {
			t.Fatalf("step 2: %v", err)
		}

		now3 := t1.Add(25 * time.Minute)
		repBetaRebuiltOldSlot := makeReport("beta", "node-b2", t1, t1.Add(2*time.Minute), t2, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp3, err := Merge(cp2, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha, Inventory: makeInventory("alpha", "node-a", now3, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b2", Report: repBetaRebuiltOldSlot, Inventory: makeInventory("beta", "node-b2", now3, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now3)
		if err != nil {
			t.Fatalf("step 3: %v", err)
		}
		if cov := findCoverage(t, cp3, "node-b2"); cov.Status != Failed || cov.Reason != "fresh scan required" || !cov.RequireAfter.Equal(t1) {
			t.Fatalf("new node identity with old slot coverage = %+v, want Failed/fresh scan required", cov)
		}

		// Fresh slot (t2 > t1) from the new node identity succeeds normally.
		now4 := t2.Add(10 * time.Minute)
		repAlpha2 := makeReport("alpha", "node-a", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		repBeta2 := makeReport("beta", "node-b2", t2, t2.Add(2*time.Minute), t3, Succeeded, "", []Image{
			{ID: img, Owners: []Workload{w}, Findings: []Finding{}},
		})
		cp4, err := Merge(cp3, Evidence{
			Servers: []Observation{
				{Server: "alpha", NodeID: "node-a", Report: repAlpha2, Inventory: makeInventory("alpha", "node-a", now4, RunningPair{Workload: w, ImageID: img})},
				{Server: "beta", NodeID: "node-b2", Report: repBeta2, Inventory: makeInventory("beta", "node-b2", now4, RunningPair{Workload: w, ImageID: img})},
			},
			Owners:            owners,
			OwnershipComplete: true,
		}, now4)
		if err != nil {
			t.Fatalf("step 4: %v", err)
		}
		if cov := findCoverage(t, cp4, "node-b2"); cov.Status != Succeeded || !cov.RequireAfter.IsZero() {
			t.Fatalf("new node identity fresh slot coverage = %+v, want Succeeded", cov)
		}
	})
}

func TestMergeCollectionBlipsAroundDailySlot(t *testing.T) {
	for _, phase := range []string{"before_slot", "running", "missed_slot", "clock_skew"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				next := Now().Add(time.Minute)
				workload := mergeWorkload("prod", "web", "app")
				report := makeReport("alpha", "node-a", next.Add(-24*time.Hour), next.Add(-23*time.Hour), next, Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{workload}, Findings: []Finding{}}})
				if phase == "clock_skew" {
					report.Finished, report.LastSuccess = Now().Add(20*time.Second), Now().Add(20*time.Second)
				}
				ev := Evidence{Owners: []Owner{imageOwner(workload, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
				cp := Checkpoint{}
				collect := func(reason string) Coverage {
					t.Helper()
					ev.Servers = []Observation{{Server: "alpha", NodeID: "node-a", Report: report, Inventory: makeInventory("alpha", "node-a", Now()), Reason: reason}}
					ev.Servers[0].Inventory.Pairs = []RunningPair{{Workload: workload, ImageID: imageID(1)}}
					var err error
					cp, err = Merge(cp, ev, Now())
					if err != nil {
						t.Fatal(err)
					}
					// Exercise the persisted state between every collection.
					data, err := json.Marshal(cp)
					if err != nil {
						t.Fatal(err)
					}
					cp, err = DecodeCheckpoint(data, Now().Add(ClockSkew))
					if err != nil {
						t.Fatal(err)
					}
					return findCoverage(t, cp, "node-a")
				}
				if cov := collect(""); cov.Status != Succeeded {
					t.Fatalf("initial coverage = %+v, want succeeded", cov)
				}
				if phase == "running" {
					<-time.After(time.Until(next))
					report.Status, report.Slot, report.Finished, report.Next = Running, next, time.Time{}, next.Add(24*time.Hour)
					if cov := collect(""); cov.Status != Running || !findAssessment(t, cp, workload).Complete {
						t.Fatalf("initial running coverage = %+v", cov)
					}
				} else {
					<-time.After(time.Until(next.Add(-20 * time.Second)))
				}
				collect("timeout")
				if phase == "missed_slot" {
					<-time.After(30 * time.Second)
				} else {
					<-time.After(10 * time.Second)
				}
				cov := collect("")
				if phase == "missed_slot" {
					if cov.Status != Failed || cov.Reason != "fresh scan required" {
						t.Fatalf("missed-slot recovery = %+v", cov)
					}
					return
				}
				want := Succeeded
				if phase == "running" {
					want = Running
				}
				if cov.Status != want || !cov.RequireAfter.IsZero() || !findAssessment(t, cp, workload).Complete {
					t.Errorf("recovery = %+v; assessment = %+v", cov, findAssessment(t, cp, workload))
				}
				if phase == "running" {
					report.Status, report.Finished, report.LastSuccess = Succeeded, Now(), Now()
					report.Images[0].Findings = []Finding{critFinding("CVE-2026-9999")}
					if cov := collect(""); cov.Status != Succeeded || !cov.RequireAfter.IsZero() {
						t.Fatalf("completed coverage = %+v", cov)
					}
					if a := findAssessment(t, cp, workload); !a.Complete || a.Severity() != "critical" {
						t.Fatalf("completed assessment = %+v", a)
					}
				}
			})
		})
	}
}

// legacyObservationCheckpoint removes fields absent before observed report tracking.
func legacyObservationCheckpoint(t *testing.T, cp Checkpoint) []byte {
	t.Helper()
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(encoded(t, cp), &wire); err != nil {
		t.Fatal(err)
	}
	var coverage []map[string]json.RawMessage
	if err := json.Unmarshal(wire["coverage"], &coverage); err != nil {
		t.Fatal(err)
	}
	for _, cov := range coverage {
		delete(cov, "slot")
		delete(cov, "observed_status")
		delete(cov, "report_hash")
	}
	wire["coverage"] = encoded(t, coverage)
	return encoded(t, wire)
}

func TestDecodeCheckpointRestoresRunningObservationBeforeOutage(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	runningSlot := slot.Add(24 * time.Hour)
	now := runningSlot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	images := []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{}}}
	success := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), runningSlot, Succeeded, "", images)
	ev := Evidence{Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
	ev.Servers = []Observation{{Server: "alpha", NodeID: "node-a", Report: success, Inventory: makeInventory("alpha", "node-a", slot.Add(2*time.Minute), RunningPair{Workload: w, ImageID: imageID(1)})}}
	cp, err := Merge(Checkpoint{}, ev, slot.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	running := makeReport("alpha", "node-a", runningSlot, time.Time{}, runningSlot.Add(24*time.Hour), Running, "", images)
	running.LastSuccess = success.LastSuccess
	ev.Servers[0].Report = running
	ev.Servers[0].Inventory.ObservedAt = now
	cp, err = Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	cp, err = DecodeCheckpoint(legacyObservationCheckpoint(t, cp), now)
	if err != nil {
		t.Fatal(err)
	}
	if cov := findCoverage(t, cp, "node-a"); !cov.Slot.Equal(runningSlot) {
		t.Errorf("restored running slot = %s, want %s", cov.Slot, runningSlot)
	}
	ev.Servers[0].Reason = "disconnected"
	cp, err = Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	if cov := findCoverage(t, cp, "node-a"); cov.Status != Failed || cov.ObservedStatus != Running || !cov.Slot.Equal(runningSlot) {
		t.Errorf("outage coverage lost running observation: %+v", cov)
	}
	// An outage must survive ordinary persistence without becoming a scan failure.
	for range 2 {
		before := encoded(t, cp)
		cp, err = DecodeCheckpoint(before, now)
		if err != nil {
			t.Fatal(err)
		}
		if after := encoded(t, cp); !bytes.Equal(before, after) {
			t.Fatalf("checkpoint changed on reload: %s -> %s", before, after)
		}
	}
	ev.Servers[0].Reason = ""
	cp, err = Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	cov := findCoverage(t, cp, "node-a")
	if cov.Status != Running || cov.ObservedStatus != Running || !cov.Slot.Equal(runningSlot) || !cov.RequireAfter.IsZero() || !findAssessment(t, cp, w).Complete {
		t.Errorf("reconnected coverage = %+v; assessment = %+v, want complete running coverage", cov, findAssessment(t, cp, w))
	}
	if !bytes.Equal(encoded(t, cp.Contributions[0].Report), encoded(t, success)) {
		t.Errorf("previous success changed: %+v", cp.Contributions)
	}
}

func TestDecodeCheckpointDoesNotInventAnObservedSlot(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	candidate := slot.Add(23 * time.Hour)
	now := candidate.Add(10 * time.Minute)
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), candidate, Succeeded, "", []Image{})
	for _, name := range []string{"explicit_current_slot", "missing_contribution", "future_candidate", "inconsistent_next", "ambiguous_failed_health", "prior_freshness_barrier", "successful_observation", "failed_health_at_successful_slot", "explicit_status", "invalid_status"} {
		t.Run(name, func(t *testing.T) {
			cp := Checkpoint{Version: 1, Contributions: []Contribution{{Server: "alpha", NodeID: "node-a", Report: *r}}, Assessments: []Assessment{}, Coverage: []Coverage{{Server: "alpha", NodeID: "node-a", Status: Running, LastSuccess: r.LastSuccess, Next: candidate.Add(25 * time.Hour)}}}
			wantSlot, wantStatus := candidate, Running
			switch name {
			case "explicit_current_slot":
				cp.Coverage[0].Slot = candidate.Add(time.Minute)
				wantSlot = cp.Coverage[0].Slot
			case "missing_contribution":
				cp.Contributions = []Contribution{}
				wantSlot = time.Time{}
			case "future_candidate":
				cp.Contributions[0].Report.Next = now.Add(time.Minute)
				wantSlot = time.Time{}
			case "inconsistent_next":
				cp.Coverage[0].Next = candidate
				wantSlot = time.Time{}
			case "ambiguous_failed_health":
				cp.Coverage[0].Status = Failed
				wantSlot, wantStatus = time.Time{}, ""
			case "prior_freshness_barrier":
				cp.Coverage[0].RequireAfter = slot
			case "successful_observation":
				cp.Coverage[0].Status = Succeeded
				cp.Coverage[0].Next = candidate
				wantSlot, wantStatus = slot, Succeeded
			case "failed_health_at_successful_slot":
				cp.Coverage[0].Status = Failed
				cp.Coverage[0].Slot = slot
				wantSlot, wantStatus = slot, Succeeded
			case "explicit_status":
				cp.Coverage[0].Status = Failed
				wantSlot, wantStatus = time.Time{}, Failed
			}
			data := encoded(t, cp)
			if name == "explicit_status" || name == "invalid_status" {
				var wire map[string]json.RawMessage
				if err := json.Unmarshal(data, &wire); err != nil {
					t.Fatal(err)
				}
				var covs []map[string]json.RawMessage
				if err := json.Unmarshal(wire["coverage"], &covs); err != nil {
					t.Fatal(err)
				}
				status := "failed"
				if name == "invalid_status" {
					status = "invalid"
				}
				covs[0]["observed_status"] = encoded(t, status)
				wire["coverage"] = encoded(t, covs)
				data = encoded(t, wire)
			}
			got, err := DecodeCheckpoint(data, now)
			if name == "invalid_status" {
				if err == nil {
					t.Fatal("accepted invalid observed status")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cov := got.Coverage[0]
			if !cov.Slot.Equal(wantSlot) || cov.ObservedStatus != wantStatus || !cov.RequireAfter.Equal(cp.Coverage[0].RequireAfter) {
				t.Errorf("restored coverage = %+v, observed status %q; want slot %s, status %q, barrier %s", cov, cov.ObservedStatus, wantSlot, wantStatus, cp.Coverage[0].RequireAfter)
			}
			if wantSlot.IsZero() {
				after, err := Merge(got, Evidence{Servers: []Observation{{Server: "alpha", NodeID: "node-a", Reason: "disconnected"}}}, now)
				if err != nil {
					t.Fatal(err)
				}
				if c := after.Coverage[0]; !c.Slot.IsZero() || c.ObservedStatus != wantStatus || !c.RequireAfter.Equal(cov.RequireAfter) {
					t.Errorf("collection invented an observation: %+v", c)
				}
			}
			// Repeated decoding preserves both proven fields and unknown observations.
			canonical := encoded(t, got)
			for range 2 {
				got, err = DecodeCheckpoint(canonical, now)
				if err != nil || !bytes.Equal(canonical, encoded(t, got)) {
					t.Fatalf("unstable checkpoint reload: %+v, %v", got, err)
				}
			}
		})
	}
}

func mergeReportCheckpoint(t *testing.T, previous Checkpoint, r *Report, now time.Time) Checkpoint {
	t.Helper()
	w := mergeWorkload("prod", "web", "app")
	cp, err := Merge(previous, Evidence{
		Servers: []Observation{{Server: r.Server, NodeID: r.NodeID, Report: r, Inventory: makeInventory(r.Server, r.NodeID, now, RunningPair{Workload: w, ImageID: imageID(1)})}},
		Owners:  []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func TestMergeRejectsRegressionPastLatestObservation(t *testing.T) {
	a := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	b, now := a.Add(24*time.Hour), a.Add(24*time.Hour+10*time.Minute)
	w := mergeWorkload("prod", "web", "app")
	images := []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-1001")}}}
	success := makeReport("alpha", "node-a", a, a.Add(time.Minute), b, Succeeded, "", images)
	for _, latestStatus := range []Status{Running, Failed} {
		t.Run(string(latestStatus), func(t *testing.T) {
			base := mergeReportCheckpoint(t, Checkpoint{}, success, a.Add(2*time.Minute))
			latest := makeReport("alpha", "node-a", b, time.Time{}, b.Add(24*time.Hour), latestStatus, "", images)
			latest.LastSuccess = success.LastSuccess
			if latestStatus == Failed {
				latest.Finished, latest.Reason = b.Add(time.Minute), "database"
			}
			base = mergeReportCheckpoint(t, base, latest, now)
			for _, incomingStatus := range []Status{Succeeded, Running, Failed, Pending} {
				t.Run(string(incomingStatus), func(t *testing.T) {
					r := makeReport("alpha", "node-a", a, time.Time{}, b, incomingStatus, "", nil)
					switch incomingStatus {
					case Succeeded:
						r = success
					case Failed:
						r.Finished, r.Reason = a.Add(time.Minute), "database"
					case Pending:
						r.Slot = time.Time{}
					}
					got := mergeReportCheckpoint(t, base, r, now)
					cov, want := got.Coverage[0], base.Coverage[0]
					if cov.Status != Failed || cov.Reason != "stale report" {
						t.Errorf("regression accepted: %+v", cov)
					}
					cov.Status, cov.Reason = want.Status, want.Reason
					if !bytes.Equal(encoded(t, cov), encoded(t, want)) {
						t.Errorf("accepted identity changed: %+v, want %+v", cov, want)
					}
					if !bytes.Equal(encoded(t, got.Contributions), encoded(t, base.Contributions)) {
						t.Error("older report replaced successful contribution")
					}
					if assessment := findAssessment(t, got, w); assessment.Complete || assessment.Severity() != "critical" {
						t.Errorf("regression lost incident: %+v", assessment)
					}
					if _, err := DecodeCheckpoint(encoded(t, got), now); err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
}

func TestMergeRejectsConflictingTerminalReports(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	for _, status := range []Status{Succeeded, Failed} {
		for _, change := range []string{"findings", "fixes", "owners", "terminal_status", "reason", "finished", "next", "after_outage"} {
			t.Run(string(status)+"/"+change, func(t *testing.T) {
				r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), status, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{highFinding("CVE-2026-1001", "2")}}})
				if status == Failed {
					r.Reason = "database"
					r.LastSuccess = slot.Add(-time.Hour)
				}
				base := mergeReportCheckpoint(t, Checkpoint{}, r, now)
				if change == "after_outage" {
					var err error
					base, err = Merge(base, Evidence{Servers: []Observation{{Server: r.Server, NodeID: r.NodeID, Reason: "disconnected"}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}, now)
					if err != nil {
						t.Fatal(err)
					}
					base, err = DecodeCheckpoint(encoded(t, base), now)
					if err != nil {
						t.Fatal(err)
					}
				}
				other := cloneReport(*r)
				switch change {
				case "findings", "after_outage":
					other.Images[0].Findings = []Finding{}
				case "fixes":
					other.Images[0].Findings[0].Fixed = "3"
				case "owners":
					other.Images[0].Owners = []Workload{mergeWorkload("prod", "other", "app")}
				case "terminal_status":
					if status == Succeeded {
						other.Status, other.Reason, other.LastSuccess = Failed, "database", slot.Add(-time.Hour)
					} else {
						other.Status, other.Reason, other.LastSuccess = Succeeded, "", other.Finished
					}
				case "reason":
					if status == Succeeded {
						other.Status, other.Reason, other.LastSuccess = Failed, "timeout", slot.Add(-time.Hour)
					} else {
						other.Reason = "timeout"
					}
				case "finished":
					other.Finished = other.Finished.Add(time.Minute)
					if status == Succeeded {
						other.LastSuccess = other.Finished
					}
				case "next":
					other.Next = other.Next.Add(time.Hour)
				}
				got := mergeReportCheckpoint(t, base, &other, now)
				cov, want := got.Coverage[0], base.Coverage[0]
				if cov.Status != Failed || cov.Reason != "conflicting report" {
					t.Errorf("terminal conflict accepted: %+v", cov)
				}
				cov.Status, cov.Reason = want.Status, want.Reason
				if !bytes.Equal(encoded(t, cov), encoded(t, want)) || !bytes.Equal(encoded(t, got.Contributions), encoded(t, base.Contributions)) {
					t.Error("terminal conflict replaced accepted evidence")
				}
				if _, err := DecodeCheckpoint(encoded(t, got), now); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestMergeSameSlotLifecycleIsIdempotent(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w, other := mergeWorkload("prod", "web", "app"), mergeWorkload("stage", "web", "app")
	for _, terminal := range []Status{Succeeded, Failed} {
		t.Run(string(terminal), func(t *testing.T) {
			r := makeReport("alpha", "node-a", slot, time.Time{}, slot.Add(24*time.Hour), Running, "", []Image{
				{ID: imageID(1), Owners: []Workload{w, other}, Findings: []Finding{critFinding("CVE-2026-1"), highFinding("CVE-2026-2", "2")}},
				{ID: imageID(2), Owners: []Workload{other}, Findings: []Finding{}},
			})
			r.LastSuccess = slot.Add(-time.Hour)
			cp := mergeReportCheckpoint(t, Checkpoint{}, r, now)
			if repeat := mergeReportCheckpoint(t, cp, r, now); !bytes.Equal(encoded(t, cp), encoded(t, repeat)) {
				t.Fatal("identical running report changed checkpoint")
			}
			r.Status, r.Finished = terminal, slot.Add(time.Minute)
			if terminal == Succeeded {
				r.LastSuccess = r.Finished
			} else {
				r.Reason = "database"
			}
			cp = mergeReportCheckpoint(t, cp, r, now)
			if cov := cp.Coverage[0]; cov.Status != terminal {
				t.Fatalf("running completion refused: %+v", cov)
			}
			// Compare the application checkpoint after equivalent ordering and time-zone changes.
			slices.Reverse(r.Images)
			for i := range r.Images {
				slices.Reverse(r.Images[i].Owners)
				slices.Reverse(r.Images[i].Findings)
			}
			zone := time.FixedZone("offset", 3600)
			r.Slot, r.Finished, r.Next, r.LastSuccess = r.Slot.In(zone), r.Finished.In(zone), r.Next.In(zone), r.LastSuccess.In(zone)
			var err error
			cp, err = DecodeCheckpoint(encoded(t, cp), now)
			if err != nil {
				t.Fatal(err)
			}
			if repeat := mergeReportCheckpoint(t, cp, r, now); !bytes.Equal(encoded(t, cp), encoded(t, repeat)) {
				t.Errorf("equivalent terminal report changed checkpoint: before %s; after %s", encoded(t, cp), encoded(t, repeat))
			}
			back := cloneReport(*r)
			back.Status, back.Finished, back.LastSuccess, back.Reason = Running, time.Time{}, slot.Add(-time.Hour), ""
			if cov := mergeReportCheckpoint(t, cp, &back, now).Coverage[0]; cov.Reason != "conflicting report" {
				t.Errorf("terminal slot returned to running: %+v", cov)
			}
		})
	}
}

func TestCheckpointRejectsInvalidObservedIdentity(t *testing.T) {
	now := time.Date(2026, 12, 15, 2, 10, 0, 0, time.UTC)
	for _, name := range []string{"unknown_legacy", "migrated_running", "valid_running_hash", "valid_pending_hash", "hash_without_status", "short_hash", "long_hash", "uppercase_hash", "nonhex_hash", "invalid_status", "pending_with_slot", "running_without_slot", "terminal_without_slot"} {
		t.Run(name, func(t *testing.T) {
			cp := Checkpoint{Version: 1, Contributions: []Contribution{}, Assessments: []Assessment{}, Coverage: []Coverage{{Server: "alpha", NodeID: "node-a", Status: Failed, Slot: now.Add(-time.Minute), Next: now.Add(time.Hour)}}}
			var wire map[string]json.RawMessage
			if err := json.Unmarshal(encoded(t, cp), &wire); err != nil {
				t.Fatal(err)
			}
			var covs []map[string]json.RawMessage
			if err := json.Unmarshal(wire["coverage"], &covs); err != nil {
				t.Fatal(err)
			}
			status, hash := string(Running), strings.Repeat("a", 64)
			valid := false
			switch name {
			case "unknown_legacy":
				status, hash, valid = "", "", true
			case "migrated_running":
				hash, valid = "", true
			case "valid_running_hash":
				valid = true
			case "valid_pending_hash":
				status, valid = string(Pending), true
				delete(covs[0], "slot")
			case "hash_without_status":
				status = ""
			case "short_hash":
				hash = strings.Repeat("a", 63)
			case "long_hash":
				hash = strings.Repeat("a", 65)
			case "uppercase_hash":
				hash = strings.Repeat("A", 64)
			case "nonhex_hash":
				hash = strings.Repeat("g", 64)
			case "invalid_status":
				status = "invalid"
			case "pending_with_slot":
				status = string(Pending)
			case "running_without_slot":
				delete(covs[0], "slot")
			case "terminal_without_slot":
				status = string(Failed)
				delete(covs[0], "slot")
			}
			if status != "" {
				covs[0]["observed_status"] = encoded(t, status)
			}
			if hash != "" {
				covs[0]["report_hash"] = encoded(t, hash)
			}
			wire["coverage"] = encoded(t, covs)
			_, err := DecodeCheckpoint(encoded(t, wire), now)
			if (err == nil) != valid {
				t.Errorf("identity %s: error %v, want valid %t", name, err, valid)
			}
		})
	}
}

func TestMergeMigratedRunningStatusSurvivesCollectionFailure(t *testing.T) {
	a := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	b, now := a.Add(24*time.Hour), a.Add(24*time.Hour+10*time.Minute)
	w := mergeWorkload("prod", "web", "app")
	success := makeReport("alpha", "node-a", a, a.Add(time.Minute), b, Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, success, a.Add(2*time.Minute))
	running := cloneReport(*success)
	running.Status, running.Slot, running.Finished, running.Next = Running, b, time.Time{}, b.Add(24*time.Hour)
	cp = mergeReportCheckpoint(t, cp, &running, now)
	var err error
	cp, err = DecodeCheckpoint(legacyObservationCheckpoint(t, cp), now)
	if err != nil {
		t.Fatal(err)
	}
	cp, err = Merge(cp, Evidence{Servers: []Observation{{Server: "alpha", NodeID: "node-a", Reason: "disconnected"}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	cp, err = DecodeCheckpoint(encoded(t, cp), now)
	if err != nil {
		t.Fatal(err)
	}
	cp = mergeReportCheckpoint(t, cp, &running, now)
	if cov := cp.Coverage[0]; cov.Status != Running || cov.ObservedStatus != Running || cov.ReportHash == "" || !cov.RequireAfter.IsZero() || !findAssessment(t, cp, w).Complete {
		t.Fatalf("migrated running report refused after collection failure: %+v", cov)
	}
	terminal := cloneReport(running)
	terminal.Status, terminal.Finished, terminal.Reason = Failed, b.Add(time.Minute), "database"
	cp = mergeReportCheckpoint(t, cp, &terminal, now)
	if cp.Coverage[0].ObservedStatus != Failed {
		t.Fatal("terminal failure was not accepted")
	}
	cp, err = DecodeCheckpoint(encoded(t, cp), now)
	if err != nil {
		t.Fatal(err)
	}
	if cov := mergeReportCheckpoint(t, cp, &running, now).Coverage[0]; cov.Reason != "conflicting report" || cov.ObservedStatus != Failed {
		t.Errorf("terminal failed scan regressed to running: %+v", cov)
	}
}

func TestMergeRenamesDisconnectedContribution(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("beta", "node-b", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-1")}}})
	before := mergeReportCheckpoint(t, Checkpoint{}, r, now)
	original := encoded(t, before)
	after, err := Merge(before, Evidence{Servers: []Observation{{Server: "gamma", NodeID: "node-b", Reason: "disconnected"}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if cov := after.Coverage[0]; cov.Server != "gamma" || cov.ReportHash != before.Coverage[0].ReportHash || !cov.RequireAfter.IsZero() {
		t.Errorf("renamed coverage = %+v", cov)
	}
	if c := after.Contributions[0]; c.Server != "gamma" || c.Report.Server != "gamma" {
		t.Errorf("renamed contribution = %+v", c)
	}
	if a := findAssessment(t, after, w); len(a.Findings) != 1 || !slices.Equal(a.Findings[0].Servers, []string{"gamma"}) {
		t.Errorf("renamed affected servers = %+v", a)
	}
	if !bytes.Equal(original, encoded(t, before)) {
		t.Fatal("rename mutated published checkpoint")
	}
	after, err = DecodeCheckpoint(encoded(t, after), now)
	if err != nil {
		t.Fatal(err)
	}
	renamed := cloneReport(*r)
	renamed.Server = "gamma"
	after = mergeReportCheckpoint(t, after, &renamed, now)
	if cov := after.Coverage[0]; cov.Status != Succeeded || cov.ReportHash != before.Coverage[0].ReportHash {
		t.Errorf("display name changed report identity: %+v", cov)
	}
	if !findAssessment(t, after, w).Complete {
		t.Error("rename lost usable coverage")
	}
	// A saved-copy rename does not authorize a reply with the old identity.
	refused, err := Merge(after, Evidence{Servers: []Observation{{Server: "gamma", NodeID: "node-b", Report: r, Inventory: makeInventory("gamma", "node-b", now, RunningPair{Workload: w, ImageID: imageID(1)})}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if cov := refused.Coverage[0]; cov.Reason != "invalid report" || cov.ReportHash != after.Coverage[0].ReportHash {
		t.Errorf("mismatched incoming name accepted: %+v", cov)
	}
}

func TestMergeRenameDuringRescanKeepsFreshSuccess(t *testing.T) {
	a := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	b, now := a.Add(24*time.Hour), a.Add(24*time.Hour+10*time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("beta", "node-b", a, a.Add(time.Minute), b, Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, r, a.Add(2*time.Minute))
	running := cloneReport(*r)
	running.Status, running.Slot, running.Finished, running.Next = Running, b, time.Time{}, b.Add(24*time.Hour)
	cp = mergeReportCheckpoint(t, cp, &running, now)
	hash := cp.Coverage[0].ReportHash
	var err error
	cp, err = Merge(cp, Evidence{Servers: []Observation{{Server: "beta", NodeID: "node-b", Reason: "disconnected"}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	running.Server = "gamma"
	cp = mergeReportCheckpoint(t, cp, &running, now)
	if cov := cp.Coverage[0]; cov.Server != "gamma" || cov.Status != Running || cov.ReportHash != hash || !cov.RequireAfter.IsZero() || !cov.LastSuccess.Equal(r.LastSuccess) {
		t.Errorf("same-node rename raised freshness barrier: %+v", cov)
	}
	if c := cp.Contributions[0]; c.Server != "gamma" || c.Report.Server != "gamma" {
		t.Errorf("rename left stale successful name: %+v", c)
	}
	if assessment := findAssessment(t, cp, w); !assessment.Complete || assessment.Severity() != "ok" {
		t.Errorf("rename lost fresh success: %+v", assessment)
	}
}

func TestMergeReplacementDoesNotInheritServerEvidence(t *testing.T) {
	a := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	b, now := a.Add(24*time.Hour), a.Add(10*time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("beta", "node-b", a, a.Add(time.Minute), b, Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-1")}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, r, now)
	for attempt := range 2 {
		var err error
		cp, err = Merge(cp, Evidence{Servers: []Observation{{Server: "beta", NodeID: "node-c", Reason: "disconnected"}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}, now)
		if err != nil {
			t.Fatal(err)
		}
		cov := cp.Coverage[0]
		if cov.NodeID != "node-c" || !cov.LastSuccess.IsZero() || !cov.Next.IsZero() || !cov.Slot.IsZero() || cov.ObservedStatus != "" || cov.ReportHash != "" || !cov.RequireAfter.Equal(a) || len(cp.Contributions) != 0 {
			t.Errorf("replacement inherited node history on merge %d: %+v; contributions %+v", attempt, cov, cp.Contributions)
		}
		if assessment := findAssessment(t, cp, w); len(assessment.Findings) != 0 || assessment.Retained == nil || assessment.Retained.Severity != "critical" || !slices.Equal(assessment.Retained.ImageIDs, []string{imageID(1)}) || assessment.Complete {
			t.Errorf("predecessor finding attributed to replacement on merge %d: %+v", attempt, assessment)
		}
		cp, err = DecodeCheckpoint(encoded(t, cp), now)
		if err != nil {
			t.Fatal(err)
		}
	}
	old := cloneReport(*r)
	old.NodeID = "node-c"
	old.Images[0].Findings = []Finding{}
	cp = mergeReportCheckpoint(t, cp, &old, now)
	if cov := cp.Coverage[0]; cov.Status != Failed || cov.Reason != "fresh scan required" || !cov.RequireAfter.Equal(a) || len(cp.Contributions) != 0 {
		t.Errorf("replacement old-slot report accepted as fresh: %+v", cov)
	}
	if assessment := findAssessment(t, cp, w); assessment.Complete || assessment.Retained == nil || len(assessment.Findings) != 0 {
		t.Errorf("old-slot report lost separate predecessor incident: %+v", assessment)
	}
	var err error
	cp, err = DecodeCheckpoint(encoded(t, cp), now)
	if err != nil {
		t.Fatal(err)
	}
	fresh := cloneReport(old)
	fresh.Slot, fresh.Finished, fresh.LastSuccess, fresh.Next = b, b.Add(time.Minute), b.Add(time.Minute), b.Add(24*time.Hour)
	cp = mergeReportCheckpoint(t, cp, &fresh, b.Add(10*time.Minute))
	if cov := cp.Coverage[0]; cov.Status != Succeeded || !cov.RequireAfter.IsZero() || !cov.LastSuccess.Equal(fresh.LastSuccess) {
		t.Errorf("new-node fresh success refused: %+v", cov)
	}
	if assessment := findAssessment(t, cp, w); !assessment.Complete || assessment.Severity() != "ok" || assessment.Retained != nil {
		t.Errorf("fresh replacement did not recover: %+v", assessment)
	}
}

func TestMergeOfflineFindingUsesItsOwnContribution(t *testing.T) {
	a := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	b := a.Add(24 * time.Hour)
	w := mergeWorkload("prod", "web", "app")
	for _, offline := range []string{"alpha", "beta"} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/restart_%t", offline, restart), func(t *testing.T) {
				low := highFinding("CVE-2026-5001", "1.2")
				high := low
				high.Severity, high.Fixed = "CRITICAL", "1.3"
				reports := map[string]*Report{
					"alpha": makeReport("alpha", "node-a", a, a.Add(time.Minute), b, Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{low}}}),
					"beta":  makeReport("beta", "node-b", a, a.Add(time.Minute), b, Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{high}}}),
				}
				ev := Evidence{Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
				for _, server := range []string{"alpha", "beta"} {
					r := reports[server]
					ev.Servers = append(ev.Servers, Observation{Server: server, NodeID: r.NodeID, Report: r, Inventory: makeInventory(server, r.NodeID, a.Add(2*time.Minute), RunningPair{Workload: w, ImageID: imageID(1)})})
				}
				cp, err := Merge(Checkpoint{}, ev, a.Add(2*time.Minute))
				if err != nil {
					t.Fatal(err)
				}
				if initial := findAssessment(t, cp, w); initial.Severity() != "critical" || !initial.Complete {
					t.Fatalf("initial combined assessment = %+v", initial)
				}
				original := encoded(t, cp)
				if restart {
					cp, err = DecodeCheckpoint(original, b.Add(10*time.Minute))
					if err != nil {
						t.Fatal(err)
					}
				}
				for i := range ev.Servers {
					obs := &ev.Servers[i]
					if obs.Server == offline {
						obs.Reason = "disconnected"
						obs.Report = nil
						obs.Inventory = nil
					} else {
						obs.Report = makeReport(obs.Server, obs.NodeID, b, b.Add(time.Minute), b.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{}}})
						obs.Inventory = makeInventory(obs.Server, obs.NodeID, b.Add(10*time.Minute), RunningPair{Workload: w, ImageID: imageID(1)})
					}
				}
				for range 2 {
					previous := cp
					before := encoded(t, previous)
					cp, err = Merge(cp, ev, b.Add(10*time.Minute))
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(before, encoded(t, previous)) {
						t.Fatal("offline reconstruction mutated published checkpoint")
					}
					assessment := findAssessment(t, cp, w)
					want := low
					if offline == "beta" {
						want = high
					}
					if len(assessment.Findings) != 1 || assessment.Findings[0].Finding != want || !slices.Equal(assessment.Findings[0].Servers, []string{offline}) {
						t.Errorf("offline finding copied aggregate details: %+v; want %+v on %s", assessment.Findings, want, offline)
					}
					if assessment.Complete || assessment.Severity() != "critical" {
						t.Errorf("offline finding lowered established incident: %+v", assessment)
					}
					if offline == "alpha" && (assessment.Retained == nil || assessment.Retained.Severity != "critical") {
						t.Errorf("prior critical incident not retained separately: %+v", assessment)
					}
					if restart {
						cp, err = DecodeCheckpoint(encoded(t, cp), b.Add(10*time.Minute))
						if err != nil {
							t.Fatal(err)
						}
					}
				}
			})
		}
	}
}

func TestMergeOfflineContributionDoesNotResurrectReplacedImage(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-5002")}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, r, now)
	ev := Evidence{Servers: []Observation{{Server: "alpha", NodeID: "node-a", Report: r, Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(2)})}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
	var err error
	cp, err = Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	if assessment := findAssessment(t, cp, w); len(assessment.Findings) != 0 || assessment.Retained == nil {
		t.Fatalf("replacement not established: %+v", assessment)
	}
	cp, err = DecodeCheckpoint(encoded(t, cp), now)
	if err != nil {
		t.Fatal(err)
	}
	ev.Servers[0] = Observation{Server: "alpha", NodeID: "node-a", Reason: "disconnected"}
	for range 2 {
		cp, err = Merge(cp, ev, now)
		if err != nil {
			t.Fatal(err)
		}
		assessment := findAssessment(t, cp, w)
		if len(assessment.Findings) != 0 || assessment.Retained == nil || !slices.Equal(assessment.Retained.ImageIDs, []string{imageID(1)}) || !slices.Equal(assessment.PendingIDs, []string{imageID(2)}) || assessment.Complete {
			t.Errorf("offline contribution resurrected replaced image: %+v", assessment)
		}
	}
}

func replacementBesideCurrentFinding(t *testing.T, severity string) (Checkpoint, Evidence, time.Time) {
	t.Helper()
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	old := critFinding("CVE-2026-6001")
	if severity == "warning" {
		old = highFinding(old.Advisory, "1.2")
	}
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{
		{ID: imageID(10), Owners: []Workload{w}, Findings: []Finding{old}},
		{ID: imageID(30), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-6003")}},
	})
	ev := Evidence{Servers: []Observation{{Server: "alpha", NodeID: "node-a", Report: r, Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(10)}, RunningPair{Workload: w, ImageID: imageID(30)})}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
	cp, err := Merge(Checkpoint{}, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	ev.Servers[0].Inventory.Pairs = []RunningPair{{Workload: w, ImageID: imageID(20)}, {Workload: w, ImageID: imageID(30)}}
	return cp, ev, now
}

func TestMergeRetainsReplacedImageBesideEqualSeverity(t *testing.T) {
	cp, ev, now := replacementBesideCurrentFinding(t, "critical")
	cp, err := Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	a := findAssessment(t, cp, mergeWorkload("prod", "web", "app"))
	if a.Retained == nil || a.Retained.Severity != "critical" || !slices.Equal(a.Retained.ImageIDs, []string{imageID(10)}) || !slices.Equal(a.PendingIDs, []string{imageID(20)}) || len(a.Findings) != 1 || a.Findings[0].ImageID != imageID(30) || a.Complete || a.Severity() != "critical" {
		t.Fatalf("equal-severity replacement lost unresolved identity: %+v", a)
	}
}

func TestMergeRetainedReplacementSurvivesRepeatedCollections(t *testing.T) {
	cp, ev, now := replacementBesideCurrentFinding(t, "critical")
	w := mergeWorkload("prod", "web", "app")
	for attempt := range 3 {
		var err error
		cp, err = Merge(cp, ev, now)
		if err != nil {
			t.Fatal(err)
		}
		cp, err = DecodeCheckpoint(encoded(t, cp), now)
		if err != nil {
			t.Fatal(err)
		}
		a := findAssessment(t, cp, w)
		if a.Retained == nil || !slices.Equal(a.Retained.ImageIDs, []string{imageID(10)}) || !slices.Equal(a.PendingIDs, []string{imageID(20)}) || len(a.Findings) != 1 || a.Findings[0].ImageID != imageID(30) {
			t.Fatalf("collection %d lost retained replacement: %+v", attempt, a)
		}
	}
	slot := ev.Servers[0].Report.Next
	ev.Servers[0].Report = makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{
		{ID: imageID(20), Owners: []Workload{w}, Findings: []Finding{}},
		{ID: imageID(30), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-6003")}},
	})
	ev.Servers[0].Inventory.ObservedAt = slot.Add(10 * time.Minute)
	cp, err := Merge(cp, ev, slot.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	a := findAssessment(t, cp, w)
	if !a.Complete || a.Retained != nil || len(a.PendingIDs) != 0 || len(a.Findings) != 1 || a.Findings[0].ImageID != imageID(30) || a.Severity() != "critical" {
		t.Errorf("complete scan did not resolve only the replacement: %+v", a)
	}
}

func TestMergeDisconnectedReplacementKeepsPredecessorBesideEqualSeverity(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	alpha := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(30), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-6003")}}})
	beta := makeReport("beta", "node-b", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(10), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-6001")}}})
	ev := Evidence{Servers: []Observation{
		{Server: "alpha", NodeID: "node-a", Report: alpha, Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(30)})},
		{Server: "beta", NodeID: "node-b", Report: beta, Inventory: makeInventory("beta", "node-b", now, RunningPair{Workload: w, ImageID: imageID(10)})},
	}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
	cp, err := Merge(Checkpoint{}, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	if initial := findAssessment(t, cp, w); len(initial.Findings) != 2 || !initial.Complete {
		t.Fatalf("initial assessment = %+v", initial)
	}
	ev.Servers[1] = Observation{Server: "beta", NodeID: "node-c", Reason: "disconnected"}
	for attempt := range 2 {
		cp, err = Merge(cp, ev, now)
		if err != nil {
			t.Fatal(err)
		}
		cp, err = DecodeCheckpoint(encoded(t, cp), now)
		if err != nil {
			t.Fatal(err)
		}
		a := findAssessment(t, cp, w)
		if a.Retained == nil || a.Retained.Severity != "critical" || !slices.Equal(a.Retained.ImageIDs, []string{imageID(10)}) || len(a.PendingIDs) != 0 || len(a.Findings) != 1 || a.Findings[0].ImageID != imageID(30) || a.Complete || a.Severity() != "critical" {
			t.Fatalf("collection %d lost the disconnected predecessor's incident: %+v", attempt, a)
		}
	}
}

func TestMergeRetainedImageKeepsItsOwnSeverity(t *testing.T) {
	cp, ev, now := replacementBesideCurrentFinding(t, "warning")
	cp, err := Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	a := findAssessment(t, cp, mergeWorkload("prod", "web", "app"))
	if a.Retained == nil || a.Retained.Severity != "warning" || !slices.Equal(a.Retained.ImageIDs, []string{imageID(10)}) || a.Severity() != "critical" || len(a.Findings) != 1 || a.Findings[0].ImageID != imageID(30) {
		t.Fatalf("replacement inherited another image's severity: retained=%+v; assessment=%+v", a.Retained, a)
	}
}

func TestMergeRunningUnownedPairBlocksRetirement(t *testing.T) {
	slot := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9001")}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, r, now)
	ev := Evidence{Retirement: map[Workload]observation.Observation[struct{}]{w: observation.ProvenAbsent[struct{}]()}, Servers: []Observation{{Server: "alpha", NodeID: "node-a", Report: r, Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(1)})}}, Owners: []Owner{}, OwnershipComplete: true}
	var err error
	cp, err = Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hasAssessment(cp, w) {
		t.Error("retired an unowned running pair")
	} else if a := findAssessment(t, cp, w); a.Complete || a.Severity() != "critical" || len(a.Findings) != 0 {
		t.Errorf("unowned evidence granted coverage or lost incident: %+v", a)
	}
	ev.Servers[0].Inventory = makeInventory("alpha", "node-a", now)
	cp, err = Merge(cp, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	if hasAssessment(cp, w) {
		t.Errorf("confirmed empty inventory did not retire workload: %+v", cp.Assessments)
	}
}

func TestMergeRetirementObservation(t *testing.T) {
	slot := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w, other := mergeWorkload("prod", "web", "app"), mergeWorkload("prod", "api", "app")
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9001")}}})
	first := mergeReportCheckpoint(t, Checkpoint{}, r, now)
	absent := observation.ProvenAbsent[struct{}]()
	conditions := []struct {
		name  string
		block func(*Evidence)
	}{
		{"healthy evidence", nil},
		{"unavailable inventory", func(ev *Evidence) { ev.Servers[0].Inventory = nil }},
		{"observed running pair", func(ev *Evidence) {
			ev.Servers[0].Inventory = makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(1)})
		}},
		{"coverage gap", func(ev *Evidence) { ev.Gaps = []Gap{{Workload: w, Reason: "service inspection failed"}} }},
		{"incomplete ownership", func(ev *Evidence) { ev.OwnershipComplete = false }},
		{"newer failed scan", func(ev *Evidence) {
			ev.Servers[0].Report = makeReport("alpha", "node-a", slot.Add(2*time.Minute), slot.Add(3*time.Minute), slot.Add(24*time.Hour), Failed, "database", nil)
		}},
	}
	for _, tc := range []struct {
		name       string
		retirement map[Workload]observation.Observation[struct{}]
		reason     string
	}{
		{"absent", map[Workload]observation.Observation[struct{}]{w: absent}, ""},
		{"seen", map[Workload]observation.Observation[struct{}]{w: observation.Seen(struct{}{})}, "retirement unconfirmed"},
		{"unknown tasks", map[Workload]observation.Observation[struct{}]{w: observation.Unknown[struct{}]("task inventory unavailable")}, "task inventory unavailable"},
		{"unknown with another reason", map[Workload]observation.Observation[struct{}]{w: observation.Unknown[struct{}]("private-canary")}, "retirement unconfirmed"},
		{"missing entry", map[Workload]observation.Observation[struct{}]{other: absent}, "retirement unconfirmed"},
		{"no map", nil, "retirement unconfirmed"},
	} {
		for _, condition := range conditions {
			ev := Evidence{Retirement: tc.retirement, Servers: []Observation{{Server: "alpha", NodeID: "node-a", Report: r, Inventory: makeInventory("alpha", "node-a", now)}}, Owners: []Owner{}, OwnershipComplete: true}
			if condition.block != nil {
				condition.block(&ev)
			}
			cp, err := Merge(first, ev, now)
			if err != nil {
				t.Fatalf("%s, %s: %v", tc.name, condition.name, err)
			}
			if retired := !hasAssessment(cp, w); retired != (tc.name == "absent" && condition.block == nil) {
				t.Errorf("%s, %s: retired = %t", tc.name, condition.name, retired)
				continue
			} else if retired {
				continue
			}
			if a := findAssessment(t, cp, w); a.Complete || a.Severity() != "critical" || a.TaskReason != tc.reason {
				t.Errorf("%s, %s: kept assessment %+v, want an open critical incident with reason %q", tc.name, condition.name, a, tc.reason)
			}
		}
	}
}

func TestMergeTaskReasonComesFromApprovedGaps(t *testing.T) {
	slot := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w, other := mergeWorkload("prod", "web", "app"), mergeWorkload("prod", "api", "app")
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w, other}, Findings: []Finding{}}})
	ev := Evidence{
		Servers:           []Observation{{Server: "alpha", NodeID: "node-a", Report: r, Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(1)}, RunningPair{Workload: other, ImageID: imageID(1)})}},
		Owners:            []Owner{imageOwner(w, "svc-web", "web"), imageOwner(other, "svc-api", "api")},
		OwnershipComplete: true,
	}
	cp := Checkpoint{}
	for _, tc := range []struct {
		name string
		gaps []Gap
		want string
	}{
		{"task inventory", []Gap{{Workload: w, Reason: "task inventory unavailable"}}, "task inventory unavailable"},
		{"unregistered node", []Gap{{Workload: w, NodeID: "node-b", Reason: "unregistered swarm node"}}, "unregistered swarm node"},
		{"both", []Gap{{Workload: w, NodeID: "node-b", Reason: "unregistered swarm node"}, {Workload: w, Reason: "task inventory unavailable"}}, "task inventory unavailable"},
		{"another reason", []Gap{{Workload: w, Reason: "private-canary"}}, ""},
		{"complete", nil, ""},
	} {
		ev.Gaps = tc.gaps
		var err error
		if cp, err = Merge(cp, ev, now); err != nil {
			t.Fatal(err)
		}
		if a := findAssessment(t, cp, w); a.TaskReason != tc.want || a.Complete != (tc.gaps == nil) {
			t.Errorf("%s: complete %t, reason %q, want reason %q", tc.name, a.Complete, a.TaskReason, tc.want)
		}
		if a := findAssessment(t, cp, other); a.TaskReason != "" || !a.Complete {
			t.Errorf("%s reached another workload: %+v", tc.name, a)
		}
	}
}

func TestTaskReasonIsNotCheckpointData(t *testing.T) {
	slot := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{}}})
	ev := Evidence{
		Servers:           []Observation{{Server: "alpha", NodeID: "node-a", Report: r, Inventory: makeInventory("alpha", "node-a", now, RunningPair{Workload: w, ImageID: imageID(1)})}},
		Owners:            []Owner{imageOwner(w, "svc-web", "web")},
		Gaps:              []Gap{{Workload: w, Reason: "task inventory unavailable"}},
		OwnershipComplete: true,
	}
	cp, err := Merge(Checkpoint{}, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	if a := findAssessment(t, cp, w); a.TaskReason != "task inventory unavailable" {
		t.Fatalf("reason before encoding = %q", a.TaskReason)
	}
	plain := cloneAssessment(findAssessment(t, cp, w))
	plain.TaskReason = ""
	older := cp
	older.Assessments = []Assessment{plain}
	stored := encoded(t, older)
	if got := encoded(t, cp); !bytes.Equal(got, stored) {
		t.Fatalf("reason changed the stored checkpoint: %s", got)
	}
	restored, err := DecodeCheckpoint(stored, now)
	if err != nil {
		t.Fatal(err)
	}
	if a := findAssessment(t, restored, w); a.TaskReason != "" || a.Complete || !bytes.Equal(encoded(t, restored), stored) {
		t.Fatalf("restored assessment = %+v", a)
	}
	if fresh, err := Merge(restored, ev, now); err != nil || findAssessment(t, fresh, w).TaskReason != "task inventory unavailable" {
		t.Fatalf("first fresh merge = %+v, %v", fresh.Assessments, err)
	}
	for _, member := range []string{"task_reason", "TaskReason"} {
		forged := bytes.Replace(stored, []byte(`"complete":false`), []byte(`"complete":false,"`+member+`":"task inventory unavailable"`), 1)
		if bytes.Equal(forged, stored) {
			t.Fatal("fixture has no incomplete assessment")
		}
		if _, err := DecodeCheckpoint(forged, now); err == nil {
			t.Errorf("checkpoint member %s accepted", member)
		}
	}
}

func TestCheckpointHistoricalOwnersRoundTrip(t *testing.T) {
	slot := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	now := slot.Add(10 * time.Minute)
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-9002")}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, r, now)
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(encoded(t, cp), &wire); err != nil {
		t.Fatal(err)
	}
	var assessments []map[string]json.RawMessage
	if err := json.Unmarshal(wire["assessments"], &assessments); err != nil {
		t.Fatal(err)
	}
	delete(assessments[0], "last_owners")
	wire["assessments"] = encoded(t, assessments)
	if _, err := DecodeCheckpoint(encoded(t, wire), now); err != nil {
		t.Fatalf("legacy checkpoint rejected: %v", err)
	}
	first, second := imageOwner(w, "service1", "service-one"), imageOwner(w, "service2", "service-two")
	assessments[0]["last_owners"] = encoded(t, []Owner{second, first})
	wire["assessments"] = encoded(t, assessments)
	cp, err := DecodeCheckpoint(encoded(t, wire), now)
	if err != nil {
		t.Fatalf("historical owners rejected: %v", err)
	}
	cp.Assessments[0].LastOwners = []Owner{second, first}
	before := encoded(t, cp.Assessments[0])
	canonical := encoded(t, cp)
	if !bytes.Equal(before, encoded(t, cp.Assessments[0])) {
		t.Fatal("checkpoint serialization shared historical owner storage")
	}
	for range 2 {
		cp, err = DecodeCheckpoint(canonical, now)
		if err != nil || !bytes.Equal(canonical, encoded(t, cp)) {
			t.Fatalf("unstable historical owners: %v", err)
		}
	}
	for _, name := range []string{"wrong_scope", "wrong_role", "invalid_service", "duplicate_identity", "too_many", "wildcard_compose"} {
		t.Run(name, func(t *testing.T) {
			owners := []Owner{first}
			valid := false
			switch name {
			case "wrong_scope":
				owners[0].Workload.Environment = "other"
			case "wrong_role":
				owners[0].Workload.Role = "worker"
			case "invalid_service":
				owners[0].ServiceID = "../bad"
			case "duplicate_identity":
				owners = append(owners, first)
			case "too_many":
				owners = make([]Owner, MaxOwners+1)
			case "wildcard_compose":
				valid = true
				cw := composeWorkload("prod", "db", "database")
				owners = []Owner{composeOwner("prod", "db", "", "custom-project")}
				assessments[0]["workload"] = encoded(t, cw)
			}
			assessments[0]["last_owners"] = encoded(t, owners)
			wire["assessments"] = encoded(t, assessments)
			_, err := DecodeCheckpoint(encoded(t, wire), now)
			if (err == nil) != valid {
				t.Errorf("historical owner %s: %v, want valid %t", name, err, valid)
			}
			assessments[0]["workload"] = encoded(t, w)
		})
	}
}

func TestMergeAwaitingFirstReportDistinguishesEvidenceFromSeeds(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for _, kind := range []string{"empty", "seed", "replacement", "pending_answer", "last_success", "observed_status", "hash", "contribution"} {
		t.Run(kind, func(t *testing.T) {
			previous := Checkpoint{Version: 1, Contributions: []Contribution{}, Assessments: []Assessment{}, Coverage: []Coverage{}}
			cov := Coverage{Server: "worker", NodeID: "new-node", Status: Pending, RequireAfter: now.Add(-time.Hour)}
			want := Pending
			switch kind {
			case "empty":
			case "seed":
				previous.Coverage = append(previous.Coverage, cov)
			case "replacement":
				cov.NodeID = "old-node"
				cov.Status = Succeeded
				cov.LastSuccess = now.Add(-2 * time.Hour)
				cov.Slot = now.Add(-3 * time.Hour)
				cov.Next = now.Add(time.Hour)
				previous.Coverage = append(previous.Coverage, cov)
			case "pending_answer":
				want = Failed
				cov.Next = now.Add(time.Hour)
				previous.Coverage = append(previous.Coverage, cov)
			case "last_success":
				want = Failed
				cov.LastSuccess = now.Add(-time.Hour)
				previous.Coverage = append(previous.Coverage, cov)
			case "observed_status":
				want = Failed
				cov.ObservedStatus = Pending
				previous.Coverage = append(previous.Coverage, cov)
			case "hash":
				want = Failed
				cov.ObservedStatus = Pending
				cov.ReportHash = strings.Repeat("a", 64)
				previous.Coverage = append(previous.Coverage, cov)
			case "contribution":
				want = Failed
				r := makeReport("worker", "new-node", now.Add(-3*time.Hour), now.Add(-2*time.Hour), now.Add(time.Hour), Succeeded, "", []Image{})
				previous.Contributions = append(previous.Contributions, Contribution{Server: "worker", NodeID: "new-node", Report: *r})
			}
			cp, err := Merge(previous, Evidence{Servers: []Observation{{Server: "worker", NodeID: "new-node", Reason: "disconnected", AwaitingFirstReport: true}}, Owners: []Owner{}, OwnershipComplete: true}, now)
			if err != nil {
				t.Fatal(err)
			}
			if len(cp.Coverage) != 1 || cp.Coverage[0].Status != want {
				t.Fatalf("%s coverage = %+v, want %s", kind, cp.Coverage, want)
			}
			got := cp.Coverage[0]
			if want == Pending && (!got.Next.IsZero() || !got.Slot.IsZero() || !got.LastSuccess.IsZero() || got.ObservedStatus != "" || got.ReportHash != "" || got.Reason != "") {
				t.Errorf("synthetic pending fabricated evidence: %+v", got)
			}
			if (kind == "seed" || kind == "replacement") && got.RequireAfter.IsZero() {
				t.Error("pending dropped freshness barrier")
			}
		})
	}
}

func TestMergeScheduleChangeDoesNotRewriteScanIdentity(t *testing.T) {
	w := mergeWorkload("prod", "web", "app")
	r := makeReport("alpha", "node-a", testNow.Add(-time.Hour), testNow, testNow.Add(time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{critFinding("CVE-2026-1001")}}})
	cp := mergeReportCheckpoint(t, Checkpoint{}, r, testNow)
	original, assessment, hash := cp.Contributions[0].Report, cp.Assessments[0], cp.Coverage[0].ReportHash
	r.ScheduledNext = testNow.Add(48 * time.Hour)
	for i := 0; i < 2; i++ {
		cp = mergeReportCheckpoint(t, cp, r, testNow.Add(2*time.Hour))
		cov := cp.Coverage[0]
		if cov.Status != Succeeded || !cov.Next.Equal(r.ScheduledNext) || cov.ReportHash != hash {
			t.Fatalf("schedule refresh %d: %+v", i, cov)
		}
		saved := cp.Contributions[0].Report
		if !saved.ScheduledNext.Equal(r.ScheduledNext) {
			t.Fatalf("contribution lost revised schedule: %+v", saved)
		}
		saved.ScheduledNext = time.Time{}
		if !reflect.DeepEqual(saved, original) || !reflect.DeepEqual(cp.Assessments[0], assessment) {
			t.Fatalf("schedule rewrote scan evidence: %+v; %+v", saved, cp.Assessments[0])
		}
		var err error
		cp, err = DecodeCheckpoint(encoded(t, cp), testNow.Add(2*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
	}
	// Older checkpoints can retain only the successful contribution's schedule.
	legacy := cp
	legacy.Coverage = []Coverage{}
	offline, err := Merge(legacy, Evidence{Servers: []Observation{{Server: r.Server, NodeID: r.NodeID, Reason: "disconnected"}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}}, testNow.Add(2*time.Hour))
	if err != nil || !offline.Coverage[0].Next.Equal(r.ScheduledNext) {
		t.Fatalf("contribution schedule fallback: %+v, %v", offline.Coverage, err)
	}
	legacy = cp
	legacy.Coverage = append([]Coverage(nil), cp.Coverage...)
	legacy.Coverage[0].Slot, legacy.Coverage[0].Status, legacy.Coverage[0].ObservedStatus, legacy.Coverage[0].ReportHash = time.Time{}, Running, Running, ""
	legacy.Coverage[0].Next = r.ScheduledNext.Add(24 * time.Hour)
	restored, err := DecodeCheckpoint(encoded(t, legacy), r.ScheduledNext.Add(time.Minute))
	if err != nil || !restored.Coverage[0].Slot.Equal(r.ScheduledNext) {
		t.Fatalf("revised schedule upgrade: %+v, %v", restored.Coverage, err)
	}
	for _, change := range []string{"next", "findings"} {
		changed := cloneReport(*r)
		if change == "next" {
			changed.Next = changed.Next.Add(time.Hour)
		} else {
			changed.Images[0].Findings[0].Fixed = "9.9"
		}
		rejected := mergeReportCheckpoint(t, cp, &changed, testNow.Add(2*time.Hour))
		if rejected.Coverage[0].Reason != "conflicting report" {
			t.Fatalf("accepted changed %s: %+v", change, rejected.Coverage[0])
		}
	}
}

func TestMergeDeduplicatedDetailPreservesImageCoverage(t *testing.T) {
	w := mergeWorkload("prod", "web", "app")
	now := testNow
	slot := now.Add(-time.Hour)
	f := critFinding("CVE-2026-1603")
	a := makeReport("alpha", "node-a", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{f}}})
	b := makeReport("beta", "node-b", slot, slot.Add(time.Minute), slot.Add(24*time.Hour), Succeeded, "", []Image{{ID: imageID(2), Owners: []Workload{w}, Findings: []Finding{f}}})
	ev := Evidence{Servers: []Observation{{Server: a.Server, NodeID: a.NodeID, Report: a, Inventory: makeInventory(a.Server, a.NodeID, now, RunningPair{Workload: w, ImageID: imageID(1)})}, {Server: b.Server, NodeID: b.NodeID, Report: b, Inventory: makeInventory(b.Server, b.NodeID, now, RunningPair{Workload: w, ImageID: imageID(2)})}}, Owners: []Owner{imageOwner(w, "svc-web", "shop-prod-web-app")}, OwnershipComplete: true}
	cp, err := Merge(Checkpoint{}, ev, now)
	if err != nil {
		t.Fatal(err)
	}
	initial := findAssessment(t, cp, w)
	if len(initial.Findings) != 2 || initial.Findings[0].ImageID != imageID(1) || initial.Findings[1].ImageID != imageID(2) {
		t.Fatalf("projection collapsed image coverage: %+v", initial)
	}
	if detail := Detail(initial.Findings, false); !strings.HasPrefix(detail, "1 critical, 0 high") || strings.Count(detail, f.Advisory) != 1 || !strings.Contains(detail, "alpha, beta") {
		t.Fatalf("image-specific evidence rendered twice: %q", detail)
	}
	// Different fixes on one image are distinct assessment rows, including after decoding.
	splitEv := ev
	splitEv.Servers = slices.Clone(ev.Servers)
	changed := cloneReport(*b)
	changed.Images[0].ID = imageID(1)
	changed.Images[0].Findings[0].Fixed = "9.9"
	splitEv.Servers[1].Report = &changed
	splitEv.Servers[1].Inventory = makeInventory(b.Server, b.NodeID, now, RunningPair{Workload: w, ImageID: imageID(1)})
	split, err := Merge(Checkpoint{}, splitEv, now)
	if err != nil {
		t.Fatal(err)
	}
	if rows := findAssessment(t, split, w).Findings; len(rows) != 2 || rows[0].Finding.Fixed == rows[1].Finding.Fixed {
		t.Fatalf("different fixes were synthesized: %+v", rows)
	}
	if _, err := DecodeCheckpoint(encoded(t, split), now); err != nil {
		t.Fatalf("checkpoint refused distinct fixes on one image: %v", err)
	}
	legacy := cp
	legacy.Assessments = []Assessment{cloneAssessment(initial)}
	legacy.Assessments[0].Findings = legacy.Assessments[0].Findings[:1]
	legacy.Assessments[0].Findings[0].Finding.Fixed = "2, 3"
	if _, err := DecodeCheckpoint(encoded(t, legacy), now); err != nil {
		t.Fatalf("legacy combined fix rejected: %v", err)
	}
	ev.Servers[1].Inventory = makeInventory(b.Server, b.NodeID, now, RunningPair{Workload: w, ImageID: imageID(3)})
	for i := 0; i < 2; i++ {
		cp, err = Merge(cp, ev, now)
		if err != nil {
			t.Fatal(err)
		}
		got := findAssessment(t, cp, w)
		if got.Complete || !slices.Equal(got.PendingIDs, []string{imageID(3)}) || got.Retained == nil || !slices.Equal(got.Retained.ImageIDs, []string{imageID(2)}) || len(got.Findings) != 1 || got.Findings[0].ImageID != imageID(1) {
			t.Fatalf("replacement after restart %d lost image identity: %+v", i, got)
		}
		cp, err = DecodeCheckpoint(encoded(t, cp), now)
		if err != nil {
			t.Fatal(err)
		}
	}
}
