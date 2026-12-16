package trivyscan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/trivy"
)

const (
	imgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	imgB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	imgC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

type fakeDocker struct {
	list       []engine.InventoryContainer
	listErr    error
	containers map[string]engine.ContainerSnapshot
	inspectErr map[string]error
	images     map[string]engine.Image
	imageErr   map[string]error

	inspectCalls int
	imageCalls   int
}

func (f *fakeDocker) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.list, nil
}

func (f *fakeDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	f.inspectCalls++
	if err := f.inspectErr[id]; err != nil {
		return engine.ContainerSnapshot{}, err
	}
	snap, ok := f.containers[id]
	if !ok {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snap, nil
}

func (f *fakeDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	f.imageCalls++
	if err := f.imageErr[ref]; err != nil {
		return engine.Image{}, err
	}
	img, ok := f.images[ref]
	if !ok {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return img, nil
}

func (f *fakeDocker) addRunning(id, displayImage, imageID string, labels map[string]string) {
	if f.containers == nil {
		f.containers = map[string]engine.ContainerSnapshot{}
	}
	if f.images == nil {
		f.images = map[string]engine.Image{}
	}
	f.list = append(f.list, engine.InventoryContainer{
		ID:      id,
		Image:   displayImage,
		ImageID: imageID,
		State:   "running",
		Labels:  labels,
	})
	f.containers[id] = engine.ContainerSnapshot{
		ID:      id,
		ImageID: imageID,
		State:   "running",
		Running: true,
		Labels:  labels,
	}
	if imageID != "" {
		f.images[imageID] = engine.Image{ID: imageID}
	}
}

func (f *fakeDocker) addStopped(id, displayImage, imageID string, labels map[string]string) {
	if f.containers == nil {
		f.containers = map[string]engine.ContainerSnapshot{}
	}
	f.list = append(f.list, engine.InventoryContainer{
		ID:      id,
		Image:   displayImage,
		ImageID: imageID,
		State:   "exited",
		Labels:  labels,
	})
	f.containers[id] = engine.ContainerSnapshot{
		ID:      id,
		ImageID: imageID,
		State:   "exited",
		Running: false,
		Labels:  labels,
	}
}

func swarmLabels(svcID, svcName, taskID, project, env, app, role string) map[string]string {
	m := map[string]string{
		"com.docker.swarm.service.id":   svcID,
		"com.docker.swarm.service.name": svcName,
		"com.docker.swarm.task.id":      taskID,
	}
	if project != "" {
		m["kedgr.project"] = project
	}
	if env != "" {
		m["kedgr.environment"] = env
	}
	if app != "" {
		m["kedgr.app"] = app
	}
	if role != "" {
		m["kedgr.role"] = role
	}
	return m
}

func composeLabels(project, service, oneOff string) map[string]string {
	m := map[string]string{
		"com.docker.compose.project": project,
		"com.docker.compose.service": service,
	}
	if oneOff != "" {
		m["com.docker.compose.oneoff"] = oneOff
	}
	return m
}

func TestInventoryScopesSharedRunningImages(t *testing.T) {
	docker := &fakeDocker{}
	// Two replicas of shop/prod api/web sharing imgA (display ref is a mutable tag).
	docker.addRunning("ctr-web-1", "registry.example/app:latest", imgA,
		swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
	docker.addRunning("ctr-web-2", "registry.example/app:latest", imgA,
		swarmLabels("svc-web", "shop-prod-api-web", "task-2", "shop", "prod", "api", "web"))
	// A second environment (shop/staging) running the same immutable imgA under a different tag.
	docker.addRunning("ctr-stg-1", "registry.example/app:staging", imgA,
		swarmLabels("svc-stg", "shop-staging-api-web", "task-3", "shop", "staging", "api", "web"))
	// A Compose app with a custom project_name override sharing imgA on service "app" and imgB on "db".
	docker.addRunning("ctr-cmp-app", "registry.example/app:v1", imgA,
		composeLabels("custom-billing-stack", "app", "False"))
	docker.addRunning("ctr-cmp-db", "postgres:17-alpine", imgB,
		composeLabels("custom-billing-stack", "db", ""))

	wProdWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	wStgWeb := trivy.Workload{Project: "shop", Environment: "staging", App: "api", Role: "web", Kind: "image"}
	wCmpApp := trivy.Workload{Project: "billing", Environment: "prod", App: "ledger", Role: "app", Kind: "compose"}
	wCmpDB := trivy.Workload{Project: "billing", Environment: "prod", App: "ledger", Role: "db", Kind: "compose"}

	inv := Inventory{
		Docker: docker,
		Ownership: func(context.Context) (trivy.Ownership, error) {
			return trivy.Ownership{
				Server: "worker-1",
				NodeID: "node-worker-1",
				Owners: []trivy.Owner{
					{Workload: wProdWeb, ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
					{Workload: wStgWeb, ServiceID: "svc-stg", ServiceName: "shop-staging-api-web"},
					{
						Workload:       trivy.Workload{Project: "billing", Environment: "prod", App: "ledger", Kind: "compose"},
						ComposeProject: "custom-billing-stack",
					},
				},
			}, nil
		},
		Committed: func(project string) (bool, error) {
			return project == "custom-billing-stack", nil
		},
	}

	snap, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	if snap.Server != "worker-1" || snap.NodeID != "node-worker-1" {
		t.Fatalf("identity = (%q, %q), want (worker-1, node-worker-1)", snap.Server, snap.NodeID)
	}
	if snap.ObservedAt.IsZero() {
		t.Fatal("ObservedAt is zero")
	}
	if err := trivy.ValidateInventory(snap, trivy.Now().Add(time.Second)); err != nil {
		t.Fatalf("ValidateInventory() = %v", err)
	}

	wantPairs := []trivy.RunningPair{
		{Workload: wCmpApp, ImageID: imgA},
		{Workload: wCmpDB, ImageID: imgB},
		{Workload: wProdWeb, ImageID: imgA},
		{Workload: wStgWeb, ImageID: imgA},
	}
	if !slices.Equal(snap.Pairs, wantPairs) {
		t.Fatalf("Pairs = %+v, want %+v", snap.Pairs, wantPairs)
	}

	targets := Targets(snap)
	wantTargets := []Target{
		{ImageID: imgA, Owners: []trivy.Workload{wCmpApp, wProdWeb, wStgWeb}},
		{ImageID: imgB, Owners: []trivy.Workload{wCmpDB}},
	}
	if len(targets) != len(wantTargets) {
		t.Fatalf("Targets len = %d (%+v), want %d", len(targets), targets, len(wantTargets))
	}
	for idx := range wantTargets {
		if targets[idx].ImageID != wantTargets[idx].ImageID || !slices.Equal(targets[idx].Owners, wantTargets[idx].Owners) {
			t.Fatalf("Targets[%d] = %+v, want %+v", idx, targets[idx], wantTargets[idx])
		}
	}
	// Each unique image ID should be inspected once across replicas and shared owners.
	if docker.imageCalls != 2 {
		t.Fatalf("InspectImage calls = %d, want 2", docker.imageCalls)
	}
}

func TestInventoryExcludesHelpersOneOffsAndForeignBindings(t *testing.T) {
	wBound := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	wCompose := trivy.Workload{Project: "shop", Environment: "prod", App: "db", Kind: "compose"}
	wUncommitted := trivy.Workload{Project: "shop", Environment: "prod", App: "cache", Kind: "compose"}

	docker := &fakeDocker{}
	// Legitimate running bound Swarm task.
	docker.addRunning("ctr-valid", "app:v1", imgA,
		swarmLabels("svc-bound", "shop-prod-api-web", "task-ok", "shop", "prod", "api", "web"))
	// Stopped container of the bound service.
	docker.addStopped("ctr-stopped", "app:v0", imgB,
		swarmLabels("svc-bound", "shop-prod-api-web", "task-old", "shop", "prod", "api", "web"))
	// Foreign Swarm service that copied all Kedgr labels and even the service name, but has an unbound service ID.
	docker.addRunning("ctr-foreign-svc", "evil:v1", imgB,
		swarmLabels("svc-foreign", "shop-prod-api-web", "task-foreign", "shop", "prod", "api", "web"))
	// Standalone container copying Kedgr labels with no Swarm task/service ID.
	docker.addRunning("ctr-copied-labels", "evil:v2", imgB, map[string]string{
		"kedgr.project":     "shop",
		"kedgr.environment": "prod",
		"kedgr.app":         "api",
		"kedgr.role":        "web",
	})
	// Bound service ID but conflicting Kedgr labels.
	docker.addRunning("ctr-conflict", "app:v1", imgB,
		swarmLabels("svc-bound", "shop-prod-api-web", "task-conflict", "other", "prod", "api", "web"))
	// Bound service ID without task ID.
	docker.addRunning("ctr-no-task", "app:v1", imgB, map[string]string{
		"com.docker.swarm.service.id":   "svc-bound",
		"com.docker.swarm.service.name": "shop-prod-api-web",
	})
	// Kedgr helper container.
	docker.addRunning("ctr-helper", "kedgr-helper:v1", imgB, map[string]string{
		"kedgr.project":     "shop",
		"kedgr.environment": "prod",
		"kedgr.helper":      "probe",
	})
	// Kedgr one-off job container.
	docker.addRunning("ctr-job", "app:v1", imgB, map[string]string{
		"kedgr.project":     "shop",
		"kedgr.environment": "prod",
		"kedgr.oneoff":      "job",
		"kedgr.job":         "migrate",
	})
	// Compose one-off container on a committed project.
	docker.addRunning("ctr-cmp-oneoff", "postgres:17", imgB,
		composeLabels("shop-prod-db", "pg", "True"))
	// Compose container with malformed oneoff label (must not assume eligibility).
	docker.addRunning("ctr-cmp-bad-oneoff", "postgres:17", imgB,
		composeLabels("shop-prod-db", "pg", "maybe"))
	// Compose container with explicitly empty oneoff label set directly (must be refused as malformed).
	docker.addRunning("ctr-cmp-empty-oneoff", "postgres:17", imgB, map[string]string{
		"com.docker.compose.project": "shop-prod-db",
		"com.docker.compose.service": "pg",
		"com.docker.compose.oneoff":  "",
	})
	// Compose container with lowercase "false" oneoff label (not the explicit "False" Compose writes).
	docker.addRunning("ctr-cmp-lower-oneoff", "postgres:17", imgB, map[string]string{
		"com.docker.compose.project": "shop-prod-db",
		"com.docker.compose.service": "pg",
		"com.docker.compose.oneoff":  "false",
	})
	// Compose container on an uncommitted Compose directory.
	docker.addRunning("ctr-cmp-uncommitted", "redis:7", imgB,
		composeLabels("shop-prod-cache", "redis", "False"))
	// Foreign Compose project not in ownership.
	docker.addRunning("ctr-cmp-foreign", "redis:7", imgB,
		composeLabels("unrelated-stack", "redis", "False"))

	inv := Inventory{
		Docker: docker,
		Ownership: func(context.Context) (trivy.Ownership, error) {
			return trivy.Ownership{
				Server: "agent",
				NodeID: "node-agent",
				Owners: []trivy.Owner{
					{Workload: wBound, ServiceID: "svc-bound", ServiceName: "shop-prod-api-web"},
					{Workload: wCompose, ComposeProject: "shop-prod-db"},
					{Workload: wUncommitted, ComposeProject: "shop-prod-cache"},
				},
			}, nil
		},
		Committed: func(project string) (bool, error) {
			if project == "shop-prod-db" {
				return true, nil
			}
			return false, nil
		},
	}

	snap, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	want := []trivy.RunningPair{{Workload: wBound, ImageID: imgA}}
	if !slices.Equal(snap.Pairs, want) {
		t.Fatalf("Pairs = %+v, want %+v", snap.Pairs, want)
	}

	t.Run("symlinked_or_malformed_compose_dir_fails_inventory", func(t *testing.T) {
		symDocker := &fakeDocker{}
		symDocker.addRunning("ctr-cmp-sym", "postgres:17", imgA,
			composeLabels("shop-prod-db", "pg", "False"))
		symInv := Inventory{
			Docker: symDocker,
			Ownership: func(context.Context) (trivy.Ownership, error) {
				return trivy.Ownership{
					Server: "worker-1",
					NodeID: "node-worker-1",
					Owners: []trivy.Owner{{Workload: wCompose, ComposeProject: "shop-prod-db"}},
				}, nil
			},
			Committed: func(string) (bool, error) {
				return false, errors.New("node: compose project entry is not a directory")
			},
		}
		if _, err := symInv.Current(context.Background()); err == nil {
			t.Fatal("Current() succeeded for symlinked/malformed compose directory, want error")
		}
	})
}

func TestInventoryIncludesBoundUnlabelledAdoption(t *testing.T) {
	wAdopted := trivy.Workload{Project: "shop", Environment: "prod", App: "legacy", Role: "web", Kind: "image"}
	docker := &fakeDocker{}
	// Adopted Swarm task has only Docker Swarm labels, no kedgr.* labels at all.
	docker.addRunning("ctr-adopted", "legacy/web:1.0", imgA, map[string]string{
		"com.docker.swarm.service.id":   "svc-legacy",
		"com.docker.swarm.service.name": "legacy-web",
		"com.docker.swarm.task.id":      "task-legacy-1",
	})

	inv := Inventory{
		Docker: docker,
		Ownership: func(context.Context) (trivy.Ownership, error) {
			return trivy.Ownership{
				Server: "agent",
				NodeID: "node-agent",
				Owners: []trivy.Owner{
					{Workload: wAdopted, ServiceID: "svc-legacy", ServiceName: "legacy-web"},
				},
			}, nil
		},
	}

	snap, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	want := []trivy.RunningPair{{Workload: wAdopted, ImageID: imgA}}
	if !slices.Equal(snap.Pairs, want) {
		t.Fatalf("Pairs = %+v, want %+v", snap.Pairs, want)
	}
}

func TestInventoryIncludesBothRollingImages(t *testing.T) {
	wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	docker := &fakeDocker{}
	docker.addRunning("ctr-old", "app:v1", imgA,
		swarmLabels("svc-web", "shop-prod-api-web", "task-old", "shop", "prod", "api", "web"))
	docker.addRunning("ctr-new", "app:v2", imgB,
		swarmLabels("svc-web", "shop-prod-api-web", "task-new", "shop", "prod", "api", "web"))

	inv := Inventory{
		Docker: docker,
		Ownership: func(context.Context) (trivy.Ownership, error) {
			return trivy.Ownership{
				Server: "agent",
				NodeID: "node-agent",
				Owners: []trivy.Owner{
					{Workload: wWeb, ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
				},
			}, nil
		},
	}

	snap, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	wantPairs := []trivy.RunningPair{
		{Workload: wWeb, ImageID: imgA},
		{Workload: wWeb, ImageID: imgB},
	}
	if !slices.Equal(snap.Pairs, wantPairs) {
		t.Fatalf("Pairs = %+v, want %+v", snap.Pairs, wantPairs)
	}

	targets := Targets(snap)
	if len(targets) != 2 || targets[0].ImageID != imgA || targets[1].ImageID != imgB {
		t.Fatalf("Targets = %+v, want two targets for imgA and imgB", targets)
	}
	if !slices.Equal(targets[0].Owners, []trivy.Workload{wWeb}) || !slices.Equal(targets[1].Owners, []trivy.Workload{wWeb}) {
		t.Fatalf("Targets owners = %+v, want both owned by %+v", targets, wWeb)
	}
}

func TestReconcileCannotTransferOldFindings(t *testing.T) {
	w1 := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	w2 := trivy.Workload{Project: "shop", Environment: "prod", App: "worker", Role: "queue", Kind: "image"}
	finding := trivy.Finding{
		Advisory:  "CVE-2026-0001",
		Package:   "openssl",
		Installed: "3.0.0",
		Fixed:     "3.0.1",
		Severity:  "CRITICAL",
	}
	t0 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)

	t.Run("image_replaced_during_scan", func(t *testing.T) {
		before := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t0,
			Pairs: []trivy.RunningPair{{Workload: w1, ImageID: imgA}},
		}
		after := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t1,
			Pairs: []trivy.RunningPair{{Workload: w1, ImageID: imgB}},
		}
		scanned := []trivy.Image{{ID: imgA, Owners: []trivy.Workload{w1}, Findings: []trivy.Finding{finding}}}

		got, err := Reconcile(before, after, scanned)
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if got == nil || len(got) != 0 {
			t.Fatalf("Reconcile() = %+v, want empty non-nil slice", got)
		}
	})

	t.Run("new_owner_added_during_scan_cannot_inherit_result", func(t *testing.T) {
		before := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t0,
			Pairs: []trivy.RunningPair{{Workload: w1, ImageID: imgA}},
		}
		after := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t1,
			Pairs: []trivy.RunningPair{
				{Workload: w1, ImageID: imgA},
				{Workload: w2, ImageID: imgA},
			},
		}
		scanned := []trivy.Image{{ID: imgA, Owners: []trivy.Workload{w1}, Findings: []trivy.Finding{finding}}}

		got, err := Reconcile(before, after, scanned)
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if len(got) != 1 || got[0].ID != imgA || !slices.Equal(got[0].Owners, []trivy.Workload{w1}) {
			t.Fatalf("Reconcile() = %+v, want only w1 on imgA", got)
		}
	})

	t.Run("owner_swapped_on_same_image_during_scan", func(t *testing.T) {
		before := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t0,
			Pairs: []trivy.RunningPair{{Workload: w1, ImageID: imgA}},
		}
		after := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t1,
			Pairs: []trivy.RunningPair{{Workload: w2, ImageID: imgA}},
		}
		scanned := []trivy.Image{{ID: imgA, Owners: []trivy.Workload{w1}, Findings: []trivy.Finding{}}}

		got, err := Reconcile(before, after, scanned)
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if got == nil || len(got) != 0 {
			t.Fatalf("Reconcile() = %+v, want empty slice", got)
		}
	})

	t.Run("retains_only_surviving_image_after_rolling_update", func(t *testing.T) {
		before := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t0,
			Pairs: []trivy.RunningPair{
				{Workload: w1, ImageID: imgA},
				{Workload: w1, ImageID: imgB},
			},
		}
		after := trivy.InventorySnapshot{
			Server: "agent", NodeID: "node-1", ObservedAt: t1,
			Pairs: []trivy.RunningPair{{Workload: w1, ImageID: imgB}},
		}
		scanned := []trivy.Image{
			{ID: imgA, Owners: []trivy.Workload{w1}, Findings: []trivy.Finding{finding}},
			{ID: imgB, Owners: []trivy.Workload{w1}, Findings: []trivy.Finding{}},
		}

		got, err := Reconcile(before, after, scanned)
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if len(got) != 1 || got[0].ID != imgB || len(got[0].Findings) != 0 || !slices.Equal(got[0].Owners, []trivy.Workload{w1}) {
			t.Fatalf("Reconcile() = %+v, want only clean imgB for w1", got)
		}
	})
}

func TestCurrentInventoryChangesAfterCommittedReport(t *testing.T) {
	wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	docker := &fakeDocker{}
	// Same display tag ("app:live") and same bound service ID ("svc-web"), first pointing at imgA.
	docker.addRunning("ctr-1", "app:live", imgA,
		swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))

	inv := Inventory{
		Docker: docker,
		Ownership: func(context.Context) (trivy.Ownership, error) {
			return trivy.Ownership{
				Server: "agent",
				NodeID: "node-agent",
				Owners: []trivy.Owner{
					{Workload: wWeb, ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
				},
			}, nil
		},
	}

	first, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("first Current() error = %v", err)
	}
	if !slices.Equal(first.Pairs, []trivy.RunningPair{{Workload: wWeb, ImageID: imgA}}) {
		t.Fatalf("first Pairs = %+v, want imgA", first.Pairs)
	}

	// Simulate an in-place Swarm rollout on the same bound service ID and same mutable tag,
	// now running imgB after imgA's report was committed.
	docker.list = nil
	docker.containers = nil
	docker.addRunning("ctr-2", "app:live", imgB,
		swarmLabels("svc-web", "shop-prod-api-web", "task-2", "shop", "prod", "api", "web"))

	second, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("second Current() error = %v", err)
	}
	if !slices.Equal(second.Pairs, []trivy.RunningPair{{Workload: wWeb, ImageID: imgB}}) {
		t.Fatalf("second Pairs = %+v, want imgB", second.Pairs)
	}
	if second.Pairs[0].ImageID == first.Pairs[0].ImageID {
		t.Fatal("second Current() still reports old image ID")
	}
}

func TestInventoryRefusesMissingEvidence(t *testing.T) {
	wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	validOwnership := func(context.Context) (trivy.Ownership, error) {
		return trivy.Ownership{
			Server: "agent",
			NodeID: "node-agent",
			Owners: []trivy.Owner{
				{Workload: wWeb, ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
			},
		}, nil
	}

	cases := []struct {
		name string
		inv  Inventory
	}{
		{
			name: "failed_container_list",
			inv: Inventory{
				Docker:    &fakeDocker{listErr: errors.New("docker down")},
				Ownership: validOwnership,
			},
		},
		{
			name: "null_container_list",
			inv: Inventory{
				Docker:    &fakeDocker{list: nil},
				Ownership: validOwnership,
			},
		},
		{
			name: "failed_ownership_read",
			inv: Inventory{
				Docker: &fakeDocker{list: []engine.InventoryContainer{}},
				Ownership: func(context.Context) (trivy.Ownership, error) {
					return trivy.Ownership{}, errors.New("ownership unavailable")
				},
			},
		},
		{
			name: "invalid_ownership",
			inv: Inventory{
				Docker: &fakeDocker{list: []engine.InventoryContainer{}},
				Ownership: func(context.Context) (trivy.Ownership, error) {
					return trivy.Ownership{Server: "agent", NodeID: "node-agent"}, nil
				},
			},
		},
		{
			name: "missing_image_id_on_inspect",
			inv: func() Inventory {
				d := &fakeDocker{}
				d.addRunning("ctr-1", "app:v1", "",
					swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
				return Inventory{Docker: d, Ownership: validOwnership}
			}(),
		},
		{
			name: "mutable_tag_as_image_id",
			inv: func() Inventory {
				d := &fakeDocker{}
				d.addRunning("ctr-1", "app:v1", "app:v1",
					swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
				return Inventory{Docker: d, Ownership: validOwnership}
			}(),
		},
		{
			name: "wrong_container_inspect_id",
			inv: func() Inventory {
				d := &fakeDocker{}
				d.addRunning("ctr-1", "app:v1", imgA,
					swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
				snap := d.containers["ctr-1"]
				snap.ID = "ctr-other"
				d.containers["ctr-1"] = snap
				return Inventory{Docker: d, Ownership: validOwnership}
			}(),
		},
		{
			name: "wrong_image_inspect_id",
			inv: func() Inventory {
				d := &fakeDocker{}
				d.addRunning("ctr-1", "app:v1", imgA,
					swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
				d.images[imgA] = engine.Image{ID: imgC}
				return Inventory{Docker: d, Ownership: validOwnership}
			}(),
		},
		{
			name: "failed_image_inspect",
			inv: func() Inventory {
				d := &fakeDocker{imageErr: map[string]error{imgA: errors.New("image missing")}}
				d.addRunning("ctr-1", "app:v1", imgA,
					swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
				return Inventory{Docker: d, Ownership: validOwnership}
			}(),
		},
		{
			name: "failed_container_inspect",
			inv: func() Inventory {
				d := &fakeDocker{inspectErr: map[string]error{"ctr-1": errors.New("inspect failed")}}
				d.addRunning("ctr-1", "app:v1", imgA,
					swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
				return Inventory{Docker: d, Ownership: validOwnership}
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.inv.Current(context.Background()); err == nil {
				t.Fatalf("Current() succeeded for %s, want error", tc.name)
			}
		})
	}

	// Empty list (explicit non-nil slice) with valid ownership must succeed as empty inventory.
	emptyInv := Inventory{
		Docker:    &fakeDocker{list: []engine.InventoryContainer{}},
		Ownership: validOwnership,
	}
	snap, err := emptyInv.Current(context.Background())
	if err != nil {
		t.Fatalf("Current() for explicit empty list error = %v", err)
	}
	if snap.Pairs == nil || len(snap.Pairs) != 0 {
		t.Fatalf("Pairs = %#v, want non-nil empty slice", snap.Pairs)
	}
	if strings.Contains(snap.Server, "\n") {
		t.Fatal("unexpected newline in server")
	}
}

func adoptedTaskInventory(labels map[string]string) (Inventory, *fakeDocker, trivy.Workload) {
	w := trivy.Workload{Project: "shop", Environment: "prod", App: "legacy", Role: "web", Kind: "image"}
	task := swarmLabels("svc-legacy", "legacy-web", "task-legacy-1", "", "", "", "")
	for key, value := range labels {
		task[key] = value
	}
	docker := &fakeDocker{}
	docker.addRunning("ctr-adopted", "legacy/web:1.0", imgA, task)
	inv := Inventory{Docker: docker, Ownership: func(context.Context) (trivy.Ownership, error) {
		return trivy.Ownership{
			Server: "agent", NodeID: "node-agent", Owners: []trivy.Owner{{Workload: w, ServiceID: "svc-legacy", ServiceName: "legacy-web"}},
		}, nil
	}}
	return inv, docker, w
}

func TestInventoryAdoptedTaskChecksEachPresentLabel(t *testing.T) {
	labels := [][2]string{{"kedgr.project", "shop"}, {"kedgr.environment", "prod"}, {"kedgr.app", "legacy"}, {"kedgr.role", "web"}}
	for mask := 0; mask < 1<<len(labels); mask++ {
		present := map[string]string{}
		names := []string{}
		for i, label := range labels {
			if mask&(1<<i) != 0 {
				present[label[0]] = label[1]
				names = append(names, label[0])
			}
		}
		name := strings.Join(names, "+")
		if name == "" {
			name = "no labels"
		}
		t.Run(name, func(t *testing.T) {
			inv, docker, w := adoptedTaskInventory(present)
			got, err := inv.Current(t.Context())
			want := []trivy.RunningPair{{Workload: w, ImageID: imgA}}
			if err != nil || !slices.Equal(got.Pairs, want) {
				t.Fatalf("matching partial labels %v: pairs %+v, want %+v; error %v", present, got.Pairs, want, err)
			}
			if docker.inspectCalls != 1 || docker.imageCalls != 1 {
				t.Fatalf("matching task was not independently inspected: %d containers, %d images", docker.inspectCalls, docker.imageCalls)
			}
		})
	}
}

func TestInventoryAdoptedTaskRefusesConflictingPartialLabels(t *testing.T) {
	for _, key := range []string{"kedgr.project", "kedgr.environment", "kedgr.app", "kedgr.role"} {
		for _, value := range []string{"other", ""} {
			t.Run(key+"="+value, func(t *testing.T) {
				inv, docker, _ := adoptedTaskInventory(map[string]string{key: value})
				got, err := inv.Current(t.Context())
				if err != nil || got.Pairs == nil || len(got.Pairs) != 0 {
					t.Fatalf("conflicting partial label %s=%q: pairs %+v, error %v", key, value, got.Pairs, err)
				}
				if docker.inspectCalls != 0 || docker.imageCalls != 0 {
					t.Fatalf("conflicting task reached inspect: %d/%d", docker.inspectCalls, docker.imageCalls)
				}
			})
		}
	}
}

func TestInventoryAdoptedTaskRechecksPartialLabelsOnInspect(t *testing.T) {
	for _, label := range [][2]string{{"kedgr.project", "shop"}, {"kedgr.environment", "prod"}, {"kedgr.app", "legacy"}, {"kedgr.role", "web"}} {
		for _, conflict := range []string{"other", ""} {
			t.Run(label[0]+"="+conflict, func(t *testing.T) {
				inv, docker, _ := adoptedTaskInventory(map[string]string{label[0]: label[1]})
				inspected := docker.containers["ctr-adopted"]
				inspected.Labels = swarmLabels("svc-legacy", "legacy-web", "task-legacy-1", "", "", "", "")
				inspected.Labels[label[0]] = conflict
				docker.containers["ctr-adopted"] = inspected
				got, err := inv.Current(t.Context())
				if !errors.Is(err, errInvalidInventory) || len(got.Pairs) != 0 || docker.inspectCalls != 1 {
					t.Fatalf("conflicting inspect published success: pairs %+v, error %v, inspect calls %d", got.Pairs, err, docker.inspectCalls)
				}
			})
		}
	}
}
