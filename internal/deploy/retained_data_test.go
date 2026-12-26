package deploy

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// retainedHost extends composeVolumeHost with RemoveVolume and Compose methods so retained-data removal and redeploy
// flows run end-to-end against a multi-server placementCluster.
type retainedHost struct {
	composeVolumeHost
	volLabels           map[string]map[string]string
	removed             []string
	downs               []engine.ComposeRun
	compose             ComposeRunner
	keepVolsOnDown      bool
	keepVolsOnRemove    bool
	removeVolErr        error
	postDeleteExistsErr error
	deleteRan           bool
	postDownVolErr      error
	postDownVolFn       func(ctx context.Context, project string) ([]string, error)
	downRan             bool
	// node, when set, answers VolumeLabels in the fake's place.
	node volumeLabelEngine
}

func (h *retainedHost) CreateVolume(ctx context.Context, name string, labels map[string]string) error {
	if err := h.volumeHost.CreateVolume(ctx, name, labels); err != nil {
		return err
	}
	h.mu.Lock()
	if h.volLabels == nil {
		h.volLabels = map[string]map[string]string{}
	}
	h.volLabels[name] = maps.Clone(labels)
	h.mu.Unlock()
	return nil
}

func (h *retainedHost) VolumeLabels(ctx context.Context, name string) (map[string]string, bool, error) {
	if h.node != nil {
		return h.node.VolumeLabels(ctx, name)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.volumes[name] == "unlabelled" {
		return nil, false, &engine.StatusError{Code: http.StatusForbidden, NotKedgrs: true}
	}
	if lbls, ok := h.volLabels[name]; ok && h.volumes[name] != "" {
		return maps.Clone(lbls), true, nil
	}
	for proj, vols := range h.projectVolumes {
		if slices.Contains(vols, name) {
			return map[string]string{"com.docker.compose.project": proj}, true, nil
		}
	}
	if h.volumes[name] == "" {
		return nil, false, nil
	}
	return nil, true, nil
}

func (h *retainedHost) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch h.volumes[name] {
	case "":
		return engine.VolumeInfo{}, &engine.StatusError{Code: http.StatusNotFound}
	case "unlabelled":
		return engine.VolumeInfo{}, &engine.StatusError{Code: http.StatusForbidden, NotKedgrs: true}
	}
	return engine.VolumeInfo{Driver: "local", Labels: maps.Clone(h.volLabels[name])}, nil
}

func (h *retainedHost) LocalNetwork(ctx context.Context, name string) (engine.Network, error) {
	return h.InspectNetwork(ctx, name)
}

func (h *retainedHost) InspectImageContent(context.Context, string) (engine.ImageContent, error) {
	return engine.ImageContent{}, &engine.StatusError{Code: http.StatusNotFound}
}

func (h *retainedHost) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	return runningComposeSnapshot(id), nil
}

func (h *retainedHost) VolumeExists(ctx context.Context, name string) (bool, error) {
	h.mu.Lock()
	deleted := h.deleteRan
	postErr := h.postDeleteExistsErr
	if deleted && postErr != nil {
		h.mu.Unlock()
		return false, postErr
	}
	for _, vols := range h.projectVolumes {
		if slices.Contains(vols, name) {
			h.mu.Unlock()
			return true, nil
		}
	}
	h.mu.Unlock()
	return h.volumeHost.VolumeExists(ctx, name)
}

func (h *retainedHost) RemoveVolume(_ context.Context, name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.removeVolErr != nil {
		return h.removeVolErr
	}
	h.deleteRan = true
	if h.keepVolsOnRemove {
		return nil
	}
	if h.volumes != nil {
		delete(h.volumes, name)
	}
	for proj, vols := range h.projectVolumes {
		filtered := vols[:0]
		for _, v := range vols {
			if v != name {
				filtered = append(filtered, v)
			}
		}
		if len(filtered) == 0 {
			delete(h.projectVolumes, proj)
		} else {
			h.projectVolumes[proj] = filtered
		}
	}
	h.removed = append(h.removed, name)
	return nil
}

func (h *retainedHost) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}

func (h *retainedHost) ProjectNetworks(context.Context, string) ([]string, error) {
	return nil, nil
}

func (h *retainedHost) ProjectVolumes(ctx context.Context, project string) ([]string, error) {
	h.mu.Lock()
	downRan := h.downRan
	err := h.postDownVolErr
	fn := h.postDownVolFn
	h.mu.Unlock()
	if downRan && fn != nil {
		return fn(ctx, project)
	}
	if downRan && err != nil {
		return nil, err
	}
	return h.composeVolumeHost.ProjectVolumes(ctx, project)
}

func (h *retainedHost) RunCompose(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	h.mu.Lock()
	h.downs = append(h.downs, r)
	if down, ok := r.Command.(engine.ComposeDown); ok {
		h.downRan = true
		if down.Volumes && !h.keepVolsOnDown && h.projectVolumes != nil {
			for _, v := range h.projectVolumes[r.Project] {
				if h.volumes != nil {
					delete(h.volumes, v)
				}
			}
			delete(h.projectVolumes, r.Project)
		}
		h.mu.Unlock()
		return nil, nil, nil
	}
	comp := h.compose
	h.mu.Unlock()
	if comp != nil {
		return comp.Run(ctx, r)
	}
	return nil, nil, nil
}

type retainedHosts struct {
	*placementHosts
	byServer     map[string]*retainedHost
	volumeLabels map[string]map[string]map[string]string
}

func newRetainedCluster(t *testing.T) (*Controller, *placementEngine, *retainedHosts) {
	t.Helper()
	c, e, hs := placementCluster(t)
	rh := &retainedHosts{placementHosts: hs, byServer: map[string]*retainedHost{}, volumeLabels: map[string]map[string]map[string]string{}}
	c.Hosts = rh
	c.Compose = &fakeCompose{config: configOne, hashes: hashOne}
	c.StateDir = t.TempDir()
	return c, e, rh
}

func (h *retainedHosts) Host(_ context.Context, server string) (Host, error) {
	if err := h.faults[server]; err != nil {
		return nil, err
	}
	if existing, ok := h.byServer[server]; ok {
		return existing, nil
	}
	if h.volumes == nil {
		h.volumes = map[string]map[string]string{}
	}
	if h.volumes[server] == nil {
		h.volumes[server] = map[string]string{}
	}
	if h.projectVolumes == nil {
		h.projectVolumes = map[string]map[string][]string{}
	}
	if h.projectVolumes[server] == nil {
		h.projectVolumes[server] = map[string][]string{}
	}
	if h.volumeLabels == nil {
		h.volumeLabels = map[string]map[string]map[string]string{}
	}
	if h.volumeLabels[server] == nil {
		h.volumeLabels[server] = map[string]map[string]string{}
	}
	rh := &retainedHost{
		composeVolumeHost: composeVolumeHost{
			volumeHost:     volumeHost{h.e, server, h.volumes[server]},
			projectVolumes: h.projectVolumes[server],
		},
		volLabels: h.volumeLabels[server],
	}
	h.byServer[server] = rh
	return rh, nil
}

func runRemoveReq(t *testing.T, c *Controller, reqID, app string, volumes bool) state.Operation {
	t.Helper()
	req := Request{DeployRequest: api.DeployRequest{RequestID: reqID, Kind: "remove", App: app, Volumes: volumes, AllowRecreate: true}}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatalf("admit remove %s: %v", reqID, err)
	}
	return waitOperation(t, c, op.ID)
}

func TestRetainedDataRefusesRedeployAfterNodeLeaves(t *testing.T) {
	t.Run("image app", func(t *testing.T) {
		ctx := context.Background()
		c, e, hs := newRetainedCluster(t)
		hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}

		// Deploy web with data on b.
		if st, opErr, planErr := deployPlaced(t, c, "dep-1", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
			t.Fatalf("initial deploy: plan=%v state=%s err=%q", planErr, st, opErr)
		}

		// Remove without --volumes keeps data and records retained_data(web, b, image).
		if op := runRemoveReq(t, c, "rm-keep", "web", false); op.State != "succeeded" {
			t.Fatalf("remove without volumes: state=%s err=%q", op.State, op.Err)
		}
		got, err := c.Store.RetainedData(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		want := []state.RetainedData{{App: "web", Volume: "proj-test_data", Server: "b", Kind: "image"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData = %+v, want %+v", got, want)
		}

		// Server b leaves Swarm by hand: no longer in Nodes.
		savedNodes := append([]engine.Node(nil), e.nodes...)
		e.nodes = []engine.Node{savedNodes[0], savedNodes[2], savedNodes[3]} // a, c, d

		// Redeploying web on d is refused because retained_data still names b.
		const wantMoveD = "app web keeps its data on server b; moving it to d is not supported. Back up its volumes, remove the app with its volumes, then deploy it on d and restore"
		st, opErr, planErr := deployPlaced(t, c, "redep-d", placedManifest(onServer("d"), true, "data:/data"))
		if planErr == nil || planErr.Error() != wantMoveD || st != "failed" || opErr != wantMoveD {
			t.Fatalf("redeploy on d after node departure: plan=%v state=%s err=%q, want %q", planErr, st, opErr, wantMoveD)
		}

		// Even when cluster shrinks to one node (a), redeploying web on a or Anywhere is still refused.
		e.nodes = savedNodes[:1]
		const wantMoveA = "app web keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
		for _, place := range []*manifest.Placement{onServer("a"), nil} {
			err := c.checkPlacement(ctx, placedManifest(place, true, "data:/data"), []string{"web"}, true)
			if err == nil || err.Error() != wantMoveA {
				t.Fatalf("checkPlacement(%v) on 1 node = %v, want %q", place, err, wantMoveA)
			}
		}

		// remove --volumes while b is departed cannot confirm volume removal and keeps retained_data.
		hs.faults["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
		if op := runRemoveReq(t, c, "rm-vols-down", "web", true); op.State != "failed" {
			t.Fatalf("remove --volumes while b unreachable: state=%s err=%q, want failed", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData after failed remove --volumes = %+v, err=%v, want %+v", got, err, want)
		}

		// Restore b and run remove --volumes: deletes the volume on b and clears retained_data.
		delete(hs.faults, "b")
		e.nodes = savedNodes
		if op := runRemoveReq(t, c, "rm-vols", "web", true); op.State != "succeeded" {
			t.Fatalf("remove --volumes: state=%s err=%q", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData after remove --volumes = %+v, err=%v, want empty", got, err)
		}
		if _, stillThere := hs.volumes["b"]["proj-test_data"]; stillThere {
			t.Fatal("volume proj-test_data was not removed on b")
		}

		// Now deploying web on d succeeds.
		if st, opErr, planErr := deployPlaced(t, c, "redep-d-ok", placedManifest(onServer("d"), true, "data:/data")); planErr != nil || st != "succeeded" {
			t.Fatalf("deploy on d after remove --volumes: plan=%v state=%s err=%q", planErr, st, opErr)
		}
	})

	t.Run("compose app", func(t *testing.T) {
		ctx := context.Background()
		c, e, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		// Remove without --volumes records retained_data(db, b, compose).
		if op := runRemoveReq(t, c, "rm-db-keep", "db", false); op.State != "succeeded" {
			t.Fatalf("remove compose without volumes: state=%s err=%q", op.State, op.Err)
		}
		got, err := c.Store.RetainedData(ctx, "db")
		if err != nil {
			t.Fatal(err)
		}
		want := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData(db) = %+v, want %+v", got, want)
		}

		// Remove node b by hand; redeploy on d (or on a with 1 node) is refused.
		savedNodes := append([]engine.Node(nil), e.nodes...)
		e.nodes = []engine.Node{savedNodes[0], savedNodes[2], savedNodes[3]}
		const wantMoveD = "app db keeps its data on server b; moving it to d is not supported. Back up its volumes, remove the app with its volumes, then deploy it on d and restore"
		if err := c.checkPlacement(ctx, placedCompose(onServer("d")), []string{"db"}, false); err == nil || err.Error() != wantMoveD {
			t.Fatalf("compose checkPlacement on d = %v, want %q", err, wantMoveD)
		}
		e.nodes = savedNodes[:1]
		const wantMoveA = "app db keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
		if err := c.checkPlacement(ctx, placedCompose(nil), []string{"db"}, false); err == nil || err.Error() != wantMoveA {
			t.Fatalf("compose checkPlacement on 1 node = %v, want %q", err, wantMoveA)
		}

		// Restore b and run remove --volumes: clears retained_data and allows redeploy on d.
		e.nodes = savedNodes
		if op := runRemoveReq(t, c, "rm-db-vols", "db", true); op.State != "succeeded" {
			t.Fatalf("remove compose --volumes: state=%s err=%q", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData(db) after remove --volumes = %+v, err=%v, want empty", got, err)
		}
		if err := c.checkPlacement(ctx, placedCompose(onServer("d")), []string{"db"}, false); err != nil {
			t.Fatalf("compose checkPlacement on d after remove --volumes = %v, want nil", err)
		}
	})

	t.Run("redeploy on same server passes and clears record", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}

		if st, opErr, planErr := deployPlaced(t, c, "dep-same-1", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
			t.Fatalf("initial deploy: plan=%v state=%s err=%q", planErr, st, opErr)
		}
		if op := runRemoveReq(t, c, "rm-same", "web", false); op.State != "succeeded" {
			t.Fatalf("remove without volumes: state=%s err=%q", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 1 {
			t.Fatalf("RetainedData = %+v, err=%v, want 1 row", got, err)
		}
		if st, opErr, planErr := deployPlaced(t, c, "dep-same-2", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
			t.Fatalf("redeploy on same server b: plan=%v state=%s err=%q", planErr, st, opErr)
		}
		if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData after redeploy on b = %+v, err=%v, want empty", got, err)
		}
	})
}

func TestRetainedDataSurvivesVolumeFreeRedeployAndRemoval(t *testing.T) {
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}

	// 1. Deploy web with data on b, then remove keeping data on b.
	if st, opErr, planErr := deployPlaced(t, c, "c1-dep-1", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
		t.Fatalf("initial deploy: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if op := runRemoveReq(t, c, "c1-rm-keep", "web", false); op.State != "succeeded" {
		t.Fatalf("remove keeping data: state=%s err=%q", op.State, op.Err)
	}
	want := []state.RetainedData{{App: "web", Volume: "proj-test_data", Server: "b", Kind: "image"}}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("RetainedData after keep = %+v, err=%v, want %+v", got, err, want)
	}

	// 2. Redeploy web on a without the volume mount: data check did not cover b, so the row on b must stay.
	if st, opErr, planErr := deployPlaced(t, c, "c1-redep-stateless", placedManifest(onServer("a"), true)); planErr != nil || st != "succeeded" {
		t.Fatalf("volume-free redeploy on a: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("RetainedData after volume-free redeploy = %+v, err=%v, want %+v", got, err, want)
	}

	// 3. Remove the volume-free release again: b's retained row must still be there.
	if op := runRemoveReq(t, c, "c1-rm-stateless", "web", false); op.State != "succeeded" {
		t.Fatalf("remove volume-free release: state=%s err=%q", op.State, op.Err)
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("RetainedData after removing volume-free release = %+v, err=%v, want %+v", got, err, want)
	}

	// 4. Redeploy volume-free on a and remove WITH --volumes: no volume on b was checked or removed, so b's row stays.
	if st, opErr, planErr := deployPlaced(t, c, "c1-redep-stateless-2", placedManifest(onServer("a"), true)); planErr != nil || st != "succeeded" {
		t.Fatalf("second volume-free redeploy: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if op := runRemoveReq(t, c, "c1-rm-stateless-vols", "web", true); op.State != "succeeded" {
		t.Fatalf("remove --volumes on volume-free release: state=%s err=%q", op.State, op.Err)
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("RetainedData after remove --volumes on volume-free release = %+v, err=%v, want %+v", got, err, want)
	}

	// 5. Trying to mount data on a is still refused because b's retained row survived.
	const wantMoveA = "app web keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
	if st, opErr, planErr := deployPlaced(t, c, "c1-redep-move", placedManifest(onServer("a"), true, "data:/data")); planErr == nil || planErr.Error() != wantMoveA || st != "failed" || opErr != wantMoveA {
		t.Fatalf("deploy with volume on a: plan=%v state=%s err=%q, want %q", planErr, st, opErr, wantMoveA)
	}

	// 6. Redeploying with the volume back on b accounts for b and clears the row.
	if st, opErr, planErr := deployPlaced(t, c, "c1-redep-b", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
		t.Fatalf("redeploy on b with volume: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after redeploy on b with volume = %+v, err=%v, want empty", got, err)
	}
}

func TestComposeRemoveWithoutVolumesWritesRetainedDataOnlyWhenVolumesExist(t *testing.T) {
	t.Run("no project volumes writes no retention row", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		if op := runRemoveReq(t, c, "c9-rm-empty", "db", false); op.State != "succeeded" {
			t.Fatalf("remove compose with no volumes: state=%s err=%q", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData(db) = %+v, err=%v, want empty", got, err)
		}
	})

	t.Run("existing project volume writes retention row", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		if op := runRemoveReq(t, c, "c9-rm-vols", "db", false); op.State != "succeeded" {
			t.Fatalf("remove compose with volumes: state=%s err=%q", op.State, op.Err)
		}
		want := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData(db) = %+v, err=%v, want %+v", got, err, want)
		}
	})

	t.Run("post-removal volume inventory error fails closed", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {}}
		h, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		h.(*retainedHost).postDownVolErr = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		op := runRemoveReq(t, c, "c9-rm-err", "db", false)
		if op.State != "failed" {
			t.Fatalf("remove compose when post-removal inventory fails: state=%s err=%q, want failed", op.State, op.Err)
		}
		if _, err := c.Store.Applied(ctx, "db"); err != nil {
			t.Fatalf("app should remain applied after failed post-removal inventory: %v", err)
		}
	})
}

func TestComposeDownVolumesConfirmsVolumeAbsence(t *testing.T) {
	hasRemovedStep := func(t *testing.T, c *Controller, opID, vol string) bool {
		t.Helper()
		events, err := c.Store.EventsAfter(context.Background(), opID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		want := `"removed volume ` + vol + `"`
		for _, ev := range events {
			if strings.Contains(string(ev.Data), want) {
				return true
			}
		}
		return false
	}

	t.Run("initial remove --volumes fails when volume survives", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		h, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		h.(*retainedHost).keepVolsOnDown = true
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		op := runRemoveReq(t, c, "c3-init-keep", "db", true)
		if op.State != "failed" {
			t.Fatalf("remove --volumes when volume survives: state=%s err=%q, want failed", op.State, op.Err)
		}
		if hasRemovedStep(t, c, op.ID, "shop-test-db_data") {
			t.Fatal("reported removed volume shop-test-db_data even though it survived")
		}
		if _, err := c.Store.Applied(ctx, "db"); err != nil {
			t.Fatalf("app should remain applied when volume survives: %v", err)
		}
	})

	t.Run("retained remove --volumes keeps retention while volume survives", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		if op := runRemoveReq(t, c, "c3-keep", "db", false); op.State != "succeeded" {
			t.Fatalf("remove keeping volumes: state=%s err=%q", op.State, op.Err)
		}
		want := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData = %+v, err=%v, want %+v", got, err, want)
		}

		h, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rh := h.(*retainedHost)
		rh.removeVolErr = errors.New("volume could not be removed")

		op := runRemoveReq(t, c, "c3-ret-survive", "db", true)
		if op.State != "failed" {
			t.Fatalf("retained remove --volumes when volume survives: state=%s err=%q, want failed", op.State, op.Err)
		}
		if hasRemovedStep(t, c, op.ID, "shop-test-db_data") {
			t.Fatal("reported removed volume shop-test-db_data even though it survived")
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData after surviving volume = %+v, err=%v, want %+v", got, err, want)
		}

		// Once volume removal succeeds, retry clears retained_data.
		rh.removeVolErr = nil
		if op := runRemoveReq(t, c, "c3-ret-clear", "db", true); op.State != "succeeded" {
			t.Fatalf("retry retained remove --volumes: state=%s err=%q", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData after confirmed removal = %+v, err=%v, want empty", got, err)
		}
	})

	t.Run("post-down volume inventory error fails closed", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
		if op := runRemoveReq(t, c, "c3-err-keep", "db", false); op.State != "succeeded" {
			t.Fatalf("remove keeping volumes: state=%s err=%q", op.State, op.Err)
		}
		h, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rh := h.(*retainedHost)
		rh.downRan = true
		rh.postDownVolErr = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}

		op := runRemoveReq(t, c, "c3-err-vols", "db", true)
		if op.State != "failed" {
			t.Fatalf("remove --volumes when post-down inventory fails: state=%s err=%q, want failed", op.State, op.Err)
		}
		want := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData after inventory error = %+v, err=%v, want %+v", got, err, want)
		}
	})
}

func TestRetainedDataK1SameAppNewVolumeOnSameServer(t *testing.T) {
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	hs.volumes = map[string]map[string]string{
		"b": {"proj-test_data": "yes", "proj-test_cache": "yes"},
	}

	// 1. Deploy web with data on b, remove without --volumes.
	if st, opErr, planErr := deployPlaced(t, c, "k1-dep-1", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
		t.Fatalf("initial deploy: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if op := runRemoveReq(t, c, "k1-rm-1", "web", false); op.State != "succeeded" {
		t.Fatalf("remove keeping data: state=%s err=%q", op.State, op.Err)
	}

	// 2. Redeploy web on b mounting only a different volume (cache). The retained row for data MUST survive.
	if st, opErr, planErr := deployPlaced(t, c, "k1-dep-2", placedManifest(onServer("b"), true, "cache:/cache")); planErr != nil || st != "succeeded" {
		t.Fatalf("redeploy with cache on b: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	wantData := []state.RetainedData{{App: "web", Volume: "proj-test_data", Server: "b", Kind: "image"}}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, wantData) {
		t.Fatalf("RetainedData after redeploying with different volume cache on b = %+v, err=%v, want %+v", got, err, wantData)
	}

	// 3. Remove the cache release with --volumes: cache is deleted, but data's retained row on b MUST survive.
	if op := runRemoveReq(t, c, "k1-rm-2", "web", true); op.State != "succeeded" {
		t.Fatalf("remove cache release --volumes: state=%s err=%q", op.State, op.Err)
	}
	if _, stillCache := hs.volumes["b"]["proj-test_cache"]; stillCache {
		t.Fatal("cache volume was not deleted")
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, wantData) {
		t.Fatalf("RetainedData after removing cache release --volumes = %+v, err=%v, want %+v", got, err, wantData)
	}

	// 4. A subsequent remove --volumes cleans up the retained data volume on b and clears the row.
	if op := runRemoveReq(t, c, "k1-rm-3", "web", true); op.State != "succeeded" {
		t.Fatalf("cleanup retained data --volumes: state=%s err=%q", op.State, op.Err)
	}
	if _, stillData := hs.volumes["b"]["proj-test_data"]; stillData {
		t.Fatal("retained data volume was not deleted on b")
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after cleanup = %+v, err=%v, want empty", got, err)
	}
}

func TestRetainedDataK2CleanupTargetsRetainedServerNotLatestHistory(t *testing.T) {
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}

	// 1. Deploy web with data on b, remove keeping data, redeploy volume-free on a, then remove again.
	if st, opErr, planErr := deployPlaced(t, c, "k2-dep-1", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
		t.Fatalf("initial deploy: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if op := runRemoveReq(t, c, "k2-rm-1", "web", false); op.State != "succeeded" {
		t.Fatalf("remove keeping data: state=%s err=%q", op.State, op.Err)
	}
	if st, opErr, planErr := deployPlaced(t, c, "k2-dep-2", placedManifest(onServer("a"), true)); planErr != nil || st != "succeeded" {
		t.Fatalf("volume-free redeploy on a: plan=%v state=%s err=%q", planErr, st, opErr)
	}
	if op := runRemoveReq(t, c, "k2-rm-2", "web", false); op.State != "succeeded" {
		t.Fatalf("remove volume-free release: state=%s err=%q", op.State, op.Err)
	}

	// 2. When b is unreachable, remove --volumes must fail with a refusal naming the remaining volume and b.
	hs.faults["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
	op := runRemoveReq(t, c, "k2-rm-down", "web", true)
	if op.State != "failed" || !strings.Contains(op.Err, "proj-test_data") || !strings.Contains(op.Err, "b") {
		t.Fatalf("remove --volumes with unreachable b: state=%s err=%q, want failed naming proj-test_data and b", op.State, op.Err)
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 1 {
		t.Fatalf("RetainedData after failed cleanup = %+v, err=%v, want 1 row", got, err)
	}

	// 3. When b is reachable again, remove --volumes deletes proj-test_data on b and clears retained_data.
	delete(hs.faults, "b")
	if op := runRemoveReq(t, c, "k2-rm-ok", "web", true); op.State != "succeeded" {
		t.Fatalf("remove --volumes with b reachable: state=%s err=%q", op.State, op.Err)
	}
	if _, stillData := hs.volumes["b"]["proj-test_data"]; stillData {
		t.Fatal("remove --volumes did not delete proj-test_data on b")
	}
	if got, err := c.Store.RetainedData(ctx, "web"); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after cleanup = %+v, err=%v, want empty", got, err)
	}
}

func TestRetainedData521RenamedAppReusingVolumeKeyRefused(t *testing.T) {
	ctx := context.Background()
	c, e, hs := newRetainedCluster(t)
	hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}

	namedManifest := func(app string, p *manifest.Placement, vols ...string) manifest.Manifest {
		m := placedManifest(p, true, vols...)
		m.Apps[app] = m.Apps["web"]
		delete(m.Apps, "web")
		return m
	}

	// 1. Deploy app "db" on b mounting data:/data, then remove without --volumes.
	mDB := namedManifest("db", onServer("b"), "data:/data")
	req := Request{DeployRequest: api.DeployRequest{RequestID: "521-dep-db", App: "db", Version: "sha256:" + strings.Repeat("b", 64), Manifest: mDB}}
	if got := runBound(t, c.Store, c, req); got.State != "succeeded" {
		t.Fatalf("deploy db: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "521-rm-db", "db", false); rm.State != "succeeded" {
		t.Fatalf("remove db: state=%s err=%q", rm.State, rm.Err)
	}

	// 2. Server b leaves Swarm by hand.
	savedNodes := append([]engine.Node(nil), e.nodes...)
	e.nodes = []engine.Node{savedNodes[0], savedNodes[2], savedNodes[3]} // a, c, d

	// 3. Renamed app "database" mounting the same volume key "data" on d MUST be refused.
	mDatabaseD := namedManifest("database", onServer("d"), "data:/data")
	const wantMoveD = "app database keeps its data on server b; moving it to d is not supported. Back up its volumes, remove the app with its volumes, then deploy it on d and restore"
	if err := c.checkPlacement(ctx, mDatabaseD, []string{"database"}, true); err == nil || err.Error() != wantMoveD {
		t.Fatalf("checkPlacement(database on d) = %v, want %q", err, wantMoveD)
	}

	// 4. Restore b: deploying renamed app "database" on b succeeds and clears the retained row for proj-test_data on b.
	e.nodes = savedNodes
	mDatabaseB := namedManifest("database", onServer("b"), "data:/data")
	reqB := Request{DeployRequest: api.DeployRequest{RequestID: "521-dep-database-b", App: "database", Version: "sha256:" + strings.Repeat("c", 64), Manifest: mDatabaseB}}
	if got := runBound(t, c.Store, c, reqB); got.State != "succeeded" {
		t.Fatalf("deploy database on b: state=%s err=%q", got.State, got.Err)
	}
	if got, err := c.Store.RetainedData(ctx, ""); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after renamed deploy on b = %+v, err=%v, want empty", got, err)
	}
}

func TestComposeRemoveRefusesEmptyObjectVolumeInventory(t *testing.T) {
	// Exercise {} through the real engine ProjectVolumes reader on both removal paths (without --volumes and --volumes).
	newEmptyObjEngineHost := func(t *testing.T) engine.Host {
		t.Helper()
		dir, err := os.MkdirTemp("", "kedgr-k4-")
		if err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "docker.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			_ = os.RemoveAll(dir)
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		})}
		done := make(chan struct{})
		go func() { defer close(done); _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close(); <-done; _ = os.RemoveAll(dir) })
		hosts := engine.New(sock, "a", nil).Hosts()
		h, err := hosts.Host(context.Background(), "a")
		if err != nil {
			t.Fatalf("Host(a): %v", err)
		}
		return h
	}

	t.Run("remove without --volumes fails closed on {}", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		realHost := newEmptyObjEngineHost(t)
		h, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rh := h.(*retainedHost)
		rh.postDownVolFn = func(ctx context.Context, project string) ([]string, error) {
			return realHost.ProjectVolumes(ctx, project)
		}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

		op := runRemoveReq(t, c, "k4-rm-keep", "db", false)
		if op.State != "failed" {
			t.Fatalf("remove without --volumes on {} volume inventory: state=%s err=%q, want failed", op.State, op.Err)
		}
		if _, err := c.Store.Applied(ctx, "db"); err != nil {
			t.Fatalf("app should remain applied after {} inventory failure: %v", err)
		}
	})

	t.Run("remove --volumes fails closed on {} and preserves retained_data", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
		if op := runRemoveReq(t, c, "k4-seed-keep", "db", false); op.State != "succeeded" {
			t.Fatalf("seed keep: state=%s err=%q", op.State, op.Err)
		}
		realHost := newEmptyObjEngineHost(t)
		h, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rh := h.(*retainedHost)
		rh.downRan = true
		rh.postDownVolFn = func(ctx context.Context, project string) ([]string, error) {
			return realHost.ProjectVolumes(ctx, project)
		}

		op := runRemoveReq(t, c, "k4-rm-vols", "db", true)
		if op.State != "failed" {
			t.Fatalf("remove --volumes on {} volume inventory: state=%s err=%q, want failed", op.State, op.Err)
		}
		want := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("RetainedData after {} inventory = %+v, err=%v, want %+v", got, err, want)
		}
	})
}

func TestComposeRemoveRefusesIncompleteVolumeEntries(t *testing.T) {
	newRawEngineHost := func(t *testing.T, body string) engine.Host {
		t.Helper()
		dir, err := os.MkdirTemp("", "kedgr-k37-")
		if err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "docker.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			_ = os.RemoveAll(dir)
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		})}
		done := make(chan struct{})
		go func() { defer close(done); _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close(); <-done; _ = os.RemoveAll(dir) })
		hosts := engine.New(sock, "a", nil).Hosts()
		h, err := hosts.Host(context.Background(), "a")
		if err != nil {
			t.Fatalf("Host(a): %v", err)
		}
		return h
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty entry object", `{"Volumes":[{}]}`},
		{"missing project label", `{"Volumes":[{"Name":"shop-test-db_data"}]}`},
	} {
		t.Run(tc.name+" without --volumes", func(t *testing.T) {
			ctx := context.Background()
			c, _, hs := newRetainedCluster(t)
			hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
			realHost := newRawEngineHost(t, tc.body)
			h, err := hs.Host(ctx, "b")
			if err != nil {
				t.Fatal(err)
			}
			rh := h.(*retainedHost)
			rh.postDownVolFn = func(ctx context.Context, project string) ([]string, error) {
				return realHost.ProjectVolumes(ctx, project)
			}
			seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

			op := runRemoveReq(t, c, "k37-rm-keep", "db", false)
			if op.State != "failed" {
				t.Fatalf("remove without --volumes on %s: state=%s err=%q, want failed", tc.name, op.State, op.Err)
			}
			if _, err := c.Store.Applied(ctx, "db"); err != nil {
				t.Fatalf("app should remain applied after %s: %v", tc.name, err)
			}
		})

		t.Run(tc.name+" with --volumes", func(t *testing.T) {
			ctx := context.Background()
			c, _, hs := newRetainedCluster(t)
			hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
			seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
			if op := runRemoveReq(t, c, "k37-seed-keep", "db", false); op.State != "succeeded" {
				t.Fatalf("seed keep: state=%s err=%q", op.State, op.Err)
			}
			realHost := newRawEngineHost(t, tc.body)
			h, err := hs.Host(ctx, "b")
			if err != nil {
				t.Fatal(err)
			}
			rh := h.(*retainedHost)
			rh.downRan = true
			rh.postDownVolFn = func(ctx context.Context, project string) ([]string, error) {
				return realHost.ProjectVolumes(ctx, project)
			}

			op := runRemoveReq(t, c, "k37-rm-vols", "db", true)
			if op.State != "failed" {
				t.Fatalf("remove --volumes on %s: state=%s err=%q, want failed", tc.name, op.State, op.Err)
			}
			want := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
			if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("RetainedData after %s = %+v, err=%v, want %+v", tc.name, got, err, want)
			}
		})
	}
}

func composeManifestWithApp(app string, p *manifest.Placement) manifest.Manifest {
	m := placedCompose(p)
	if app != "db" {
		m.Apps[app] = m.Apps["db"]
		delete(m.Apps, "db")
	}
	return m
}

func composeConfigWithVolume(volName string) string {
	return `{"services":{"database":{"image":"postgres:16","volumes":[{"type":"volume","source":"data","target":"/var/lib/postgresql/data"}]}},"volumes":{"data":{"name":"` + volName + `"}}}`
}

func TestRetainedDataImageToComposeRefusedOnOtherServer(t *testing.T) {
	paceWith(t, 5*time.Millisecond, 5*time.Millisecond, 0)
	ctx := context.Background()
	c, e, hs := newRetainedCluster(t)
	hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}

	// 1. Deploy image app "db" on server b mounting data:/data (Docker name proj-test_data), then remove without --volumes.
	mImg := placedManifest(onServer("b"), true, "data:/data")
	mImg.Apps["db"] = mImg.Apps["web"]
	delete(mImg.Apps, "web")
	reqImg := Request{DeployRequest: api.DeployRequest{RequestID: "t1-img-dep", App: "db", Version: "sha256:" + strings.Repeat("b", 64), Manifest: mImg}}
	if got := runBound(t, c.Store, c, reqImg); got.State != "succeeded" {
		t.Fatalf("initial image deploy db on b: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "t1-img-rm", "db", false); rm.State != "succeeded" {
		t.Fatalf("remove image db without --volumes: state=%s err=%q", rm.State, rm.Err)
	}

	// 2. Convert app "db" to Compose explicitly naming proj-test_data and try deploying on server a while both
	// servers remain joined, and also with no placement on a single-node cluster (defaulting to agent server a).
	composeRunner := &fakeCompose{config: composeConfigWithVolume("proj-test_data"), hashes: hashOne}
	c.Compose = composeRunner
	const wantMoveA = "app db keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
	savedNodes := append([]engine.Node(nil), e.nodes...)
	mSingleA := composeManifestWithApp("db", nil)
	mSingleA.Servers = nil
	for _, tc := range []struct {
		name  string
		nodes []engine.Node
		m     manifest.Manifest
	}{
		{"pinned to a while both joined", savedNodes, composeManifestWithApp("db", onServer("a"))},
		{"unplaced on single-node cluster targeting a", savedNodes[:1], mSingleA},
	} {
		e.nodes = tc.nodes
		req := Request{DeployRequest: api.DeployRequest{
			RequestID:   "t1-cmp-" + tc.name,
			App:         "db",
			Manifest:    tc.m,
			ComposeFile: composeFileOne,
		}}
		if _, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req); err == nil || err.Error() != wantMoveA {
			t.Fatalf("Plan(db compose %s) = %v, want %q", tc.name, err, wantMoveA)
		}
		if got := runBound(t, c.Store, c, req); got.State != "failed" || got.Err != wantMoveA {
			t.Fatalf("Run(db compose %s): state=%s err=%q, want failed %q", tc.name, got.State, got.Err, wantMoveA)
		}
	}
	e.nodes = savedNodes
	for _, r := range composeRunner.runs {
		if _, isUp := r.Command.(engine.ComposeUp); isUp {
			t.Fatalf("ComposeUp ran despite retained image volume on b: %+v", r)
		}
	}

	// 3. Deploying the converted Compose app on server b (same server) succeeds and clears the retained row.
	hb, err := hs.Host(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	hb.(*retainedHost).compose = &fakeCompose{config: composeConfigWithVolume("proj-test_data"), hashes: hashOne}
	reqB := Request{DeployRequest: api.DeployRequest{
		RequestID:   "t1-cmp-b",
		App:         "db",
		Manifest:    composeManifestWithApp("db", onServer("b")),
		ComposeFile: composeFileOne,
	}}
	if _, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, reqB); err != nil {
		t.Fatalf("Plan(db compose on b) = %v, want nil", err)
	}
	if got := runBound(t, c.Store, c, reqB); got.State != "succeeded" {
		t.Fatalf("Run(db compose on b): state=%s err=%q", got.State, got.Err)
	}
	if got, err := c.Store.RetainedData(ctx, ""); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after image-to-Compose deploy on b = %+v, err=%v, want empty", got, err)
	}
}

func TestRetainedDataRenamedComposeExplicitVolumeRefused(t *testing.T) {
	paceWith(t, 5*time.Millisecond, 5*time.Millisecond, 0)
	ctx := context.Background()
	c, e, hs := newRetainedCluster(t)
	hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shared-data"}}}
	hs.volumes = map[string]map[string]string{"b": {"shared-data": "yes"}}

	// 1. Seed Compose app "db" on b with explicit volume "shared-data" and remove without --volumes.
	seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
	if rm := runRemoveReq(t, c, "t1-ren-rm", "db", false); rm.State != "succeeded" {
		t.Fatalf("remove compose db: state=%s err=%q", rm.State, rm.Err)
	}

	// 2. Try deploying renamed Compose app "database" (new project shop-test-database) on server a with explicit volume "shared-data",
	// both while b is still joined and after b leaves Swarm.
	composeRunner := &fakeCompose{config: composeConfigWithVolume("shared-data"), hashes: hashOne}
	c.Compose = composeRunner
	const wantMoveA = "app database keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
	savedNodes := append([]engine.Node(nil), e.nodes...)
	for _, tc := range []struct {
		name  string
		nodes []engine.Node
	}{
		{"b joined", savedNodes},
		{"b departed", []engine.Node{savedNodes[0], savedNodes[2], savedNodes[3]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.nodes = tc.nodes
			req := Request{DeployRequest: api.DeployRequest{
				RequestID:   "t1-ren-" + tc.name,
				App:         "database",
				Manifest:    composeManifestWithApp("database", onServer("a")),
				ComposeFile: composeFileOne,
			}}
			if _, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req); err == nil || err.Error() != wantMoveA {
				t.Fatalf("Plan(database on a, %s) = %v, want %q", tc.name, err, wantMoveA)
			}
			if got := runBound(t, c.Store, c, req); got.State != "failed" || got.Err != wantMoveA {
				t.Fatalf("Run(database on a, %s): state=%s err=%q, want failed %q", tc.name, got.State, got.Err, wantMoveA)
			}
		})
	}
	for _, r := range composeRunner.runs {
		if _, isUp := r.Command.(engine.ComposeUp); isUp {
			t.Fatalf("ComposeUp ran despite retained explicit volume on b: %+v", r)
		}
	}

	// 3. Restore b: deploying renamed Compose app "database" on b succeeds and clears the retained row for shared-data.
	e.nodes = savedNodes
	hb, err := hs.Host(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	hb.(*retainedHost).compose = &fakeCompose{config: composeConfigWithVolume("shared-data"), hashes: hashOne}
	reqB := Request{DeployRequest: api.DeployRequest{
		RequestID:   "t1-ren-b",
		App:         "database",
		Manifest:    composeManifestWithApp("database", onServer("b")),
		ComposeFile: composeFileOne,
	}}
	if got := runBound(t, c.Store, c, reqB); got.State != "succeeded" {
		t.Fatalf("Run(database on b): state=%s err=%q", got.State, got.Err)
	}
	if got, err := c.Store.RetainedData(ctx, ""); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after renamed Compose deploy on b = %+v, err=%v, want empty", got, err)
	}
}

func TestRetainedDataImageToComposeSameServerThenRemoveRefusesMove(t *testing.T) {
	paceWith(t, 5*time.Millisecond, 5*time.Millisecond, 0)
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	c.Project = "proj"

	// 1. Deploy image app "db" on b mounting data:/data (ensureVolumes creates proj-test_data with Kedgr labels,
	// no com.docker.compose.project label), then remove without --volumes.
	mImg := placedManifest(onServer("b"), true, "data:/data")
	mImg.Apps["db"] = mImg.Apps["web"]
	delete(mImg.Apps, "web")
	reqImg := Request{DeployRequest: api.DeployRequest{RequestID: "t21-img-dep", App: "db", Version: "sha256:" + strings.Repeat("b", 64), Manifest: mImg}}
	if got := runBound(t, c.Store, c, reqImg); got.State != "succeeded" {
		t.Fatalf("initial image deploy db on b: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "t21-img-rm", "db", false); rm.State != "succeeded" {
		t.Fatalf("remove image db without --volumes: state=%s err=%q", rm.State, rm.Err)
	}

	// 2. Convert db to Compose on b naming proj-test_data (reused without Compose project label) and absent ghost-vol.
	cfgJSON := `{"services":{"database":{"image":"postgres:16","volumes":[{"type":"volume","source":"data","target":"/var/lib/postgresql/data"}]}},"volumes":{"data":{"name":"proj-test_data"},"ghost":{"name":"ghost-vol"}}}`
	hb, err := hs.Host(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	hb.(*retainedHost).compose = &fakeCompose{config: cfgJSON, hashes: hashOne}
	mCmpB := composeManifestWithApp("db", onServer("b"))
	mCmpB.Project = "proj"
	reqCmpB := Request{DeployRequest: api.DeployRequest{
		RequestID:   "t21-cmp-b",
		App:         "db",
		Manifest:    mCmpB,
		ComposeFile: composeFileOne,
	}}
	if got := runBound(t, c.Store, c, reqCmpB); got.State != "succeeded" {
		t.Fatalf("convert db to Compose on b: state=%s err=%q", got.State, got.Err)
	}
	if got, err := c.Store.RetainedData(ctx, ""); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after same-server Compose deploy on b = %+v, err=%v, want empty", got, err)
	}

	// 3. Remove Compose db without --volumes. ProjectVolumes on b is empty (no Compose project label on proj-test_data),
	// but removal must still record proj-test_data by resolved name and skip confirmed-absent ghost-vol.
	if rm := runRemoveReq(t, c, "t21-cmp-rm", "db", false); rm.State != "succeeded" {
		t.Fatalf("remove Compose db without --volumes: state=%s err=%q", rm.State, rm.Err)
	}
	wantRetained := []state.RetainedData{{App: "db", Volume: "proj-test_data", Server: "b", Kind: "compose", Project: "proj-test-db"}}
	if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, wantRetained) {
		t.Fatalf("RetainedData after Compose remove without --volumes = %+v, err=%v, want %+v", got, err, wantRetained)
	}

	// 4. Attempting to deploy db elsewhere (server a, both servers still joined) MUST be refused.
	composeA := &fakeCompose{config: cfgJSON, hashes: hashOne}
	c.Compose = composeA
	const wantMoveA = "app db keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
	mCmpA := composeManifestWithApp("db", onServer("a"))
	mCmpA.Project = "proj"
	reqCmpA := Request{DeployRequest: api.DeployRequest{
		RequestID:   "t21-cmp-a",
		App:         "db",
		Manifest:    mCmpA,
		ComposeFile: composeFileOne,
	}}
	if _, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, reqCmpA); err == nil || err.Error() != wantMoveA {
		t.Fatalf("Plan(db Compose on a) = %v, want %q", err, wantMoveA)
	}
	if got := runBound(t, c.Store, c, reqCmpA); got.State != "failed" || got.Err != wantMoveA {
		t.Fatalf("Run(db Compose on a): state=%s err=%q, want failed %q", got.State, got.Err, wantMoveA)
	}
	for _, r := range composeA.runs {
		if _, isUp := r.Command.(engine.ComposeUp); isUp {
			t.Fatalf("ComposeUp ran on a despite retained volume on b: %+v", r)
		}
	}

	// 5. remove --volumes deletes the converted volume on b by name and clears retained_data, unblocking a.
	if rm := runRemoveReq(t, c, "t21-rm-vols", "db", true); rm.State != "succeeded" {
		t.Fatalf("remove --volumes on retained converted volume: state=%s err=%q", rm.State, rm.Err)
	}
	if _, stillThere := hs.volumes["b"]["proj-test_data"]; stillThere {
		t.Fatal("proj-test_data still exists on b after remove --volumes")
	}
	if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after remove --volumes = %+v, err=%v, want empty", got, err)
	}
}

func TestRetainedComposeVolumeOwnershipGatedDeletion(t *testing.T) {
	paceWith(t, 5*time.Millisecond, 5*time.Millisecond, 0)
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	c.Project = "proj"

	// 1. Deploy image app "db" on b so ensureVolumes creates proj-test_data with Kedgr labels, then keep-remove it.
	mImg := placedManifest(onServer("b"), true, "data:/data")
	mImg.Apps["db"] = mImg.Apps["web"]
	delete(mImg.Apps, "web")
	reqImg := Request{DeployRequest: api.DeployRequest{RequestID: "t31-img-dep", App: "db", Version: "sha256:" + strings.Repeat("b", 64), Manifest: mImg}}
	if got := runBound(t, c.Store, c, reqImg); got.State != "succeeded" {
		t.Fatalf("image deploy db on b: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "t31-img-rm", "db", false); rm.State != "succeeded" {
		t.Fatalf("image keep-remove db: state=%s err=%q", rm.State, rm.Err)
	}

	// Pre-populate on b:
	// - ext-data: declared external:true (even carrying Kedgr labels, external:true must NEVER be deleted).
	// - other-unlabelled: another project's unlabelled volume (exists, no labels).
	// - other-app-vol: another Kedgr app's image volume (kedgr.app=other).
	// - gone-vol: present during keep-remove, deleted out-of-band before remove --volumes (confirmed absent).
	hs.volumes["b"]["ext-data"] = "yes"
	hs.volumeLabels["b"]["ext-data"] = map[string]string{scope.LabelProject: "proj", scope.LabelEnvironment: "test", "kedgr.app": "db"}
	hs.volumes["b"]["other-unlabelled"] = "yes"
	hs.volumes["b"]["other-app-vol"] = "yes"
	hs.volumeLabels["b"]["other-app-vol"] = map[string]string{scope.LabelProject: "proj", scope.LabelEnvironment: "test", "kedgr.app": "other"}
	hs.volumes["b"]["gone-vol"] = "yes"

	// 2. Convert db to Compose on b declaring all five volumes, then keep-remove without --volumes.
	cfgJSON := `{"services":{"database":{"image":"postgres:16","volumes":[` +
		`{"type":"volume","source":"data","target":"/data"},` +
		`{"type":"volume","source":"ext","target":"/ext"},` +
		`{"type":"volume","source":"unlabelled","target":"/unlabelled"},` +
		`{"type":"volume","source":"otherapp","target":"/otherapp"},` +
		`{"type":"volume","source":"gone","target":"/gone"}]}},` +
		`"volumes":{` +
		`"data":{"name":"proj-test_data"},` +
		`"ext":{"name":"ext-data","external":true},` +
		`"unlabelled":{"name":"other-unlabelled"},` +
		`"otherapp":{"name":"other-app-vol"},` +
		`"gone":{"name":"gone-vol"}}}`
	hb, err := hs.Host(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	rhb := hb.(*retainedHost)
	rhb.compose = &fakeCompose{config: cfgJSON, hashes: hashOne}
	mCmp := composeManifestWithApp("db", onServer("b"))
	mCmp.Project = "proj"
	reqCmpB := Request{DeployRequest: api.DeployRequest{
		RequestID:   "t31-cmp-b",
		App:         "db",
		Manifest:    mCmp,
		ComposeFile: composeFileOne,
	}}
	if got := runBound(t, c.Store, c, reqCmpB); got.State != "succeeded" {
		t.Fatalf("compose deploy db on b: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "t31-cmp-keep", "db", false); rm.State != "succeeded" {
		t.Fatalf("compose keep-remove db: state=%s err=%q", rm.State, rm.Err)
	}

	// Delete gone-vol out-of-band so it is confirmed absent during remove --volumes.
	delete(hs.volumes["b"], "gone-vol")
	rhb.removed = nil

	// 3. remove --volumes:
	// - deletes ONLY proj-test_data (converted image volume of db);
	// - clears gone-vol (confirmed absent) without calling RemoveVolume;
	// - keeps ext-data, other-unlabelled, and other-app-vol intact in Docker AND in retained_data,
	//   reporting the fixed kept text for each;
	// - succeeds overall.
	op := runRemoveReq(t, c, "t31-rm-vols", "db", true)
	if op.State != "succeeded" {
		t.Fatalf("remove --volumes: state=%s err=%q, want succeeded", op.State, op.Err)
	}
	if !slices.Equal(rhb.removed, []string{"proj-test_data"}) {
		t.Fatalf("RemoveVolume called for %v, want only [proj-test_data]", rhb.removed)
	}
	for _, keptVol := range []string{"ext-data", "other-unlabelled", "other-app-vol"} {
		if hs.volumes["b"][keptVol] == "" {
			t.Fatalf("unowned/external volume %s was deleted on b", keptVol)
		}
	}
	if hs.volumes["b"]["proj-test_data"] != "" {
		t.Fatal("converted image volume proj-test_data was not deleted on b")
	}

	gotRetained, err := c.Store.RetainedData(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	var gotNames []string
	for _, r := range gotRetained {
		gotNames = append(gotNames, r.Volume)
	}
	wantKeptNames := []string{"ext-data", "other-app-vol", "other-unlabelled"}
	if !slices.Equal(gotNames, wantKeptNames) {
		t.Fatalf("surviving RetainedData volumes = %v, want %v (rows=%+v)", gotNames, wantKeptNames, gotRetained)
	}

	gotSteps := steps(t, c.Store, op.ID)
	for _, vol := range wantKeptNames {
		wantStep := "volume " + vol + " on b is kept: Kedgr does not own it; remove it by hand if it is no longer needed"
		if !hasStep(gotSteps, wantStep) {
			t.Fatalf("steps %q missing %q", gotSteps, wantStep)
		}
	}
}

func TestRetainedComposePlanAndRunAgreeOnOwnership(t *testing.T) {
	paceWith(t, 5*time.Millisecond, 5*time.Millisecond, 0)
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	c.Project = "proj"

	// 1. Deploy image app "db" on b so proj-test_data gets Kedgr image labels, then keep-remove.
	mImg := placedManifest(onServer("b"), true, "data:/data")
	mImg.Apps["db"] = mImg.Apps["web"]
	delete(mImg.Apps, "web")
	reqImg := Request{DeployRequest: api.DeployRequest{RequestID: "t32-img-dep", App: "db", Version: "sha256:" + strings.Repeat("b", 64), Manifest: mImg}}
	if got := runBound(t, c.Store, c, reqImg); got.State != "succeeded" {
		t.Fatalf("image deploy db on b: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "t32-img-rm", "db", false); rm.State != "succeeded" {
		t.Fatalf("image keep-remove db: state=%s err=%q", rm.State, rm.Err)
	}

	// Prepare mixed volumes on b:
	// - proj-test-db_owned: Compose-owned volume (has com.docker.compose.project=proj-test-db)
	// - proj-test_data: converted same-app image volume (created above)
	// - ext-data: external:true volume
	// - other-unlabelled: remote 403 NotKedgrs unlabelled volume
	// - gone-vol: present during keep-remove, absent during remove --volumes
	hb, err := hs.Host(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	rhb := hb.(*retainedHost)
	rhb.projectVolumes["proj-test-db"] = []string{"proj-test-db_owned"}
	hs.volumes["b"]["proj-test-db_owned"] = "yes"
	hs.volumeLabels["b"]["proj-test-db_owned"] = map[string]string{"com.docker.compose.project": "proj-test-db"}
	hs.volumes["b"]["ext-data"] = "yes"
	hs.volumes["b"]["other-unlabelled"] = "yes"
	hs.volumes["b"]["gone-vol"] = "yes"

	cfgJSON := `{"services":{"database":{"image":"postgres:16","volumes":[` +
		`{"type":"volume","source":"owned","target":"/owned"},` +
		`{"type":"volume","source":"data","target":"/data"},` +
		`{"type":"volume","source":"ext","target":"/ext"},` +
		`{"type":"volume","source":"unlabelled","target":"/unlabelled"},` +
		`{"type":"volume","source":"gone","target":"/gone"}]}},` +
		`"volumes":{` +
		`"owned":{"name":"proj-test-db_owned"},` +
		`"data":{"name":"proj-test_data"},` +
		`"ext":{"name":"ext-data","external":true},` +
		`"unlabelled":{"name":"other-unlabelled"},` +
		`"gone":{"name":"gone-vol"}}}`
	rhb.compose = &fakeCompose{config: cfgJSON, hashes: hashOne}
	mCmp := composeManifestWithApp("db", onServer("b"))
	mCmp.Project = "proj"
	reqCmp := Request{DeployRequest: api.DeployRequest{
		RequestID:   "t32-cmp-b",
		App:         "db",
		Manifest:    mCmp,
		ComposeFile: composeFileOne,
	}}
	if got := runBound(t, c.Store, c, reqCmp); got.State != "succeeded" {
		t.Fatalf("compose deploy db on b: state=%s err=%q", got.State, got.Err)
	}
	if rm := runRemoveReq(t, c, "t32-cmp-keep", "db", false); rm.State != "succeeded" {
		t.Fatalf("compose keep-remove db: state=%s err=%q", rm.State, rm.Err)
	}

	// Remove gone-vol out-of-band (confirmed absent) and mark other-unlabelled as 403 NotKedgrs on the remote node.
	delete(hs.volumes["b"], "gone-vol")
	hs.volumes["b"]["other-unlabelled"] = "unlabelled"
	rhb.removed = nil

	// 2. Plan remove --volumes --dry-run and check exact planned deletion and kept lists.
	plan, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
		Kind:    "remove",
		App:     "db",
		Volumes: true,
		DryRun:  true,
	}})
	if err != nil {
		t.Fatalf("Plan(remove --volumes): %v", err)
	}
	if plan.Remove == nil {
		t.Fatal("Plan.Remove is nil")
	}
	wantDelete := []string{"proj-test-db_owned", "proj-test_data"}
	if !slices.Equal(plan.Remove.Volumes, wantDelete) {
		t.Fatalf("plan.Remove.Volumes = %v, want %v", plan.Remove.Volumes, wantDelete)
	}
	wantKept := []string{
		"volume ext-data on b is kept: Kedgr does not own it; remove it by hand if it is no longer needed",
		"volume other-unlabelled on b is kept: Kedgr does not own it; remove it by hand if it is no longer needed",
	}
	if !slices.Equal(plan.Remove.KeptVolumes, wantKept) {
		t.Fatalf("plan.Remove.KeptVolumes = %q, want %q", plan.Remove.KeptVolumes, wantKept)
	}

	// 3. Execute remove --volumes and confirm the run deletes the exact planned set and reports the exact kept texts.
	op := runRemoveReq(t, c, "t32-rm-vols", "db", true)
	if op.State != "succeeded" {
		t.Fatalf("Run(remove --volumes): state=%s err=%q", op.State, op.Err)
	}
	gotDeleted := slices.Clone(rhb.removed)
	slices.Sort(gotDeleted)
	if !slices.Equal(gotDeleted, plan.Remove.Volumes) {
		t.Fatalf("run deleted %v, want exact planned set %v", gotDeleted, plan.Remove.Volumes)
	}
	if hs.volumes["b"]["ext-data"] == "" || hs.volumes["b"]["other-unlabelled"] == "" {
		t.Fatalf("kept volumes were unexpectedly deleted: volumes=%v", hs.volumes["b"])
	}
	gotRetained, err := c.Store.RetainedData(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	var gotRetNames []string
	for _, r := range gotRetained {
		gotRetNames = append(gotRetNames, r.Volume)
	}
	if !slices.Equal(gotRetNames, []string{"ext-data", "other-unlabelled"}) {
		t.Fatalf("RetainedData after run = %v, want [ext-data other-unlabelled]", gotRetNames)
	}
	gotSteps := steps(t, c.Store, op.ID)
	for _, keptLine := range plan.Remove.KeptVolumes {
		if !hasStep(gotSteps, keptLine) {
			t.Fatalf("run steps %q missing planned kept line %q", gotSteps, keptLine)
		}
	}
}

func TestRetainedComposeCleanupDeletesOnlyPlannedVolumesNotExtraProjectVolume(t *testing.T) {
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_a"}}}
	hs.volumes = map[string]map[string]string{"b": {"shop-test-db_a": "yes"}}
	hs.volumeLabels = map[string]map[string]map[string]string{"b": {
		"shop-test-db_a": {"com.docker.compose.project": "shop-test-db"},
	}}
	seedComposeRelease(t, c.Store, placedCompose(onServer("b")))

	// 1. Remove db without --volumes so retained_data records only shop-test-db_a (no external rows).
	if rm := runRemoveReq(t, c, "t41-keep", "db", false); rm.State != "succeeded" {
		t.Fatalf("keep-remove db: state=%s err=%q", rm.State, rm.Err)
	}

	// 2. Before planning remove --volumes, another volume carrying the same Compose project label appears on b.
	hb, err := hs.Host(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	rhb := hb.(*retainedHost)
	rhb.projectVolumes["shop-test-db"] = append(rhb.projectVolumes["shop-test-db"], "shop-test-db_extra")
	hs.volumes["b"]["shop-test-db_extra"] = "yes"
	hs.volumeLabels["b"]["shop-test-db_extra"] = map[string]string{"com.docker.compose.project": "shop-test-db"}
	rhb.downs = nil
	rhb.removed = nil

	// 3. Plan lists only shop-test-db_a; shop-test-db_extra is NOT in the plan.
	plan, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
		Kind:    "remove",
		App:     "db",
		Volumes: true,
		DryRun:  true,
	}})
	if err != nil {
		t.Fatalf("Plan(remove --volumes): %v", err)
	}
	if plan.Remove == nil || !slices.Equal(plan.Remove.Volumes, []string{"shop-test-db_a"}) {
		t.Fatalf("plan.Remove = %+v, want Volumes [shop-test-db_a]", plan.Remove)
	}

	// 4. Run deletes ONLY shop-test-db_a by name (no whole-project down --volumes), and shop-test-db_extra survives.
	op := runRemoveReq(t, c, "t41-rm-vols", "db", true)
	if op.State != "succeeded" {
		t.Fatalf("Run(remove --volumes): state=%s err=%q", op.State, op.Err)
	}
	if len(rhb.downs) != 0 {
		t.Fatalf("retained cleanup ran whole-project ComposeDown: %+v", rhb.downs)
	}
	if !slices.Equal(rhb.removed, []string{"shop-test-db_a"}) {
		t.Fatalf("RemoveVolume called for %v, want only [shop-test-db_a]", rhb.removed)
	}
	if hs.volumes["b"]["shop-test-db_a"] != "" {
		t.Fatal("planned volume shop-test-db_a was not deleted")
	}
	if hs.volumes["b"]["shop-test-db_extra"] == "" || !slices.Contains(rhb.projectVolumes["shop-test-db"], "shop-test-db_extra") {
		t.Fatalf("unplanned volume shop-test-db_extra did not survive: volumes=%v projectVolumes=%v", hs.volumes["b"], rhb.projectVolumes["shop-test-db"])
	}
	if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
		t.Fatalf("RetainedData after cleanup = %+v, err=%v, want empty", got, err)
	}
}

// A retained volume that lost Kedgr's labels, on a server whose kedgr node therefore refuses to show it, is kept and named
// as not Kedgr's, by the plan and the run. The refusal is the real node's, read by the agent's real client.
func TestRetainedVolumeTheNodeRefusesIsKept(t *testing.T) {
	ctx := context.Background()
	c, _, hs := newRetainedCluster(t)
	hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_a"}}}
	seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
	if rm := runRemoveReq(t, c, "keep", "db", false); rm.State != "succeeded" {
		t.Fatalf("keep-remove db: state=%s err=%q", rm.State, rm.Err)
	}
	if _, err := hs.Host(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	host := hs.byServer["b"]
	host.node = realNode(t)

	const kept = "volume shop-test-db_a on b is kept: Kedgr does not own it; remove it by hand if it is no longer needed"
	plan, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "db", Volumes: true, DryRun: true}})
	if err != nil {
		t.Fatalf("Plan(remove --volumes): %v", err)
	}
	if plan.Remove == nil || len(plan.Remove.Volumes) != 0 || !slices.Equal(plan.Remove.KeptVolumes, []string{kept}) {
		t.Fatalf("plan.Remove = %+v, want only the kept volume", plan.Remove)
	}
	op := runRemoveReq(t, c, "volumes", "db", true)
	if op.State != "succeeded" {
		t.Fatalf("remove --volumes: state=%s err=%q", op.State, op.Err)
	}
	if got := steps(t, c.Store, op.ID); !hasStep(got, kept) {
		t.Fatalf("steps %q missing %q", got, kept)
	}
	if len(host.removed) != 0 {
		t.Fatalf("removed volumes %v, want none", host.removed)
	}
	if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 1 {
		t.Fatalf("RetainedData = %+v, err=%v, want the kept volume's row", got, err)
	}
}

func TestRetainedVolumePersistent409FailsAndKeepsRow(t *testing.T) {
	t.Run("retained compose volume", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		hs.volumes = map[string]map[string]string{"b": {"shop-test-db_data": "yes"}}
		hs.volumeLabels = map[string]map[string]map[string]string{"b": {
			"shop-test-db_data": {"com.docker.compose.project": "shop-test-db"},
		}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
		if rm := runRemoveReq(t, c, "t51-cmp-keep", "db", false); rm.State != "succeeded" {
			t.Fatalf("keep-remove db: state=%s err=%q", rm.State, rm.Err)
		}
		hb, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rhb := hb.(*retainedHost)
		rhb.removeVolErr = &engine.StatusError{Code: http.StatusConflict}

		const wantErr = "volume shop-test-db_data on b is in use; stop what uses it and run the removal again"
		var op state.Operation
		synctest.Test(t, func(t *testing.T) {
			op = runRemoveReq(t, c, "t51-cmp-409", "db", true)
		})
		if op.State != "failed" || op.Err != wantErr {
			t.Fatalf("persistent 409: state=%s err=%q, want failed %q", op.State, op.Err, wantErr)
		}
		if !PublicMessage(op.Err) {
			t.Fatalf("PublicMessage(%q) = false, want true", op.Err)
		}
		if hasStep(steps(t, c.Store, op.ID), "removed volume shop-test-db_data") {
			t.Fatal("reported removed volume shop-test-db_data despite persistent 409")
		}
		wantRow := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, wantRow) {
			t.Fatalf("RetainedData after persistent 409 = %+v, err=%v, want %+v", got, err, wantRow)
		}

		rhb.removeVolErr = nil
		if op := runRemoveReq(t, c, "t51-cmp-ok", "db", true); op.State != "succeeded" {
			t.Fatalf("retry after 409 clears: state=%s err=%q", op.State, op.Err)
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData after retry = %+v, err=%v, want empty", got, err)
		}
	})

	t.Run("retained image volume", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}
		if st, opErr, planErr := deployPlaced(t, c, "t51-img-dep", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || st != "succeeded" {
			t.Fatalf("deploy web: plan=%v state=%s err=%q", planErr, st, opErr)
		}
		if rm := runRemoveReq(t, c, "t51-img-keep", "web", false); rm.State != "succeeded" {
			t.Fatalf("keep-remove web: state=%s err=%q", rm.State, rm.Err)
		}
		hb, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rhb := hb.(*retainedHost)
		rhb.removeVolErr = &engine.StatusError{Code: http.StatusConflict}

		const wantErr = "volume proj-test_data on b is in use; stop what uses it and run the removal again"
		var op state.Operation
		synctest.Test(t, func(t *testing.T) {
			op = runRemoveReq(t, c, "t51-img-409", "web", true)
		})
		if op.State != "failed" || op.Err != wantErr {
			t.Fatalf("persistent 409 image: state=%s err=%q, want failed %q", op.State, op.Err, wantErr)
		}
		wantRow := []state.RetainedData{{App: "web", Volume: "proj-test_data", Server: "b", Kind: "image"}}
		if got, err := c.Store.RetainedData(ctx, "web"); err != nil || !reflect.DeepEqual(got, wantRow) {
			t.Fatalf("RetainedData after persistent 409 = %+v, err=%v, want %+v", got, err, wantRow)
		}
	})
}

func TestRemoveVolumeConfirmsAbsenceAfterDelete(t *testing.T) {
	wantRow := []state.RetainedData{{App: "db", Volume: "shop-test-db_data", Server: "b", Kind: "compose", Project: "shop-test-db"}}

	t.Run("DELETE succeeds while volume still exists keeps row and reports no removal", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		hs.volumes = map[string]map[string]string{"b": {"shop-test-db_data": "yes"}}
		hs.volumeLabels = map[string]map[string]map[string]string{"b": {
			"shop-test-db_data": {"com.docker.compose.project": "shop-test-db"},
		}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
		if rm := runRemoveReq(t, c, "t52-keep-1", "db", false); rm.State != "succeeded" {
			t.Fatalf("keep-remove db: state=%s err=%q", rm.State, rm.Err)
		}
		hb, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rhb := hb.(*retainedHost)
		rhb.keepVolsOnRemove = true

		op := runRemoveReq(t, c, "t52-survive", "db", true)
		if op.State != "failed" {
			t.Fatalf("DELETE succeeded while volume survived: state=%s err=%q, want failed", op.State, op.Err)
		}
		if hasStep(steps(t, c.Store, op.ID), "removed volume shop-test-db_data") {
			t.Fatal("reported removed volume shop-test-db_data even though inspect still saw it")
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, wantRow) {
			t.Fatalf("RetainedData after surviving volume = %+v, err=%v, want %+v", got, err, wantRow)
		}

		// Once DELETE actually removes the volume (inspect returns 404), retry succeeds and clears retained_data.
		rhb.keepVolsOnRemove = false
		op2 := runRemoveReq(t, c, "t52-survive-retry", "db", true)
		if op2.State != "succeeded" {
			t.Fatalf("retry after real delete: state=%s err=%q", op2.State, op2.Err)
		}
		if !hasStep(steps(t, c.Store, op2.ID), "removed volume shop-test-db_data") {
			t.Fatal("missing removed volume step after confirmed absence")
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || len(got) != 0 {
			t.Fatalf("RetainedData after confirmed delete = %+v, err=%v, want empty", got, err)
		}
	})

	t.Run("DELETE succeeds but absence inspect fails keeps row and reports no removal", func(t *testing.T) {
		ctx := context.Background()
		c, _, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"b": {"shop-test-db": {"shop-test-db_data"}}}
		hs.volumes = map[string]map[string]string{"b": {"shop-test-db_data": "yes"}}
		hs.volumeLabels = map[string]map[string]map[string]string{"b": {
			"shop-test-db_data": {"com.docker.compose.project": "shop-test-db"},
		}}
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
		if rm := runRemoveReq(t, c, "t52-keep-2", "db", false); rm.State != "succeeded" {
			t.Fatalf("keep-remove db: state=%s err=%q", rm.State, rm.Err)
		}
		hb, err := hs.Host(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		rhb := hb.(*retainedHost)
		rhb.postDeleteExistsErr = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}

		op := runRemoveReq(t, c, "t52-inspect-err", "db", true)
		if op.State != "failed" {
			t.Fatalf("DELETE succeeded with failed absence inspect: state=%s err=%q, want failed", op.State, op.Err)
		}
		if hasStep(steps(t, c.Store, op.ID), "removed volume shop-test-db_data") {
			t.Fatal("reported removed volume shop-test-db_data despite failed absence inspect")
		}
		if got, err := c.Store.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, wantRow) {
			t.Fatalf("RetainedData after failed absence inspect = %+v, err=%v, want %+v", got, err, wantRow)
		}
	})
}

// renamedAgent is the cluster of one server whose agent goes by name. Its Docker daemon is the same under every name.
type renamedAgent struct {
	*retainedHosts
	name string
}

func (h renamedAgent) Host(ctx context.Context, server string) (Host, error) {
	if server != h.name {
		return nil, &engine.UnknownServerError{Server: server}
	}
	return h.retainedHosts.Host(ctx, "a")
}
func (h renamedAgent) Servers(context.Context) ([]string, error)        { return []string{h.name}, nil }
func (h renamedAgent) AgentServer() string                              { return h.name }
func (h renamedAgent) ServerOf(context.Context, string) (string, error) { return h.name, nil }

// restartAgentAs is an agent start under name: the node gets its label, and the volumes kept under hostname are renamed.
func restartAgentAs(t *testing.T, c *Controller, e *placementEngine, hs *retainedHosts, name, hostname string) {
	t.Helper()
	e.nodes = []engine.Node{readyNode("n1", hostname, map[string]string{"kedgr.server": name})}
	c.Hosts = renamedAgent{hs, name}
	if err := c.RenameHostnameData(t.Context(), hostname); err != nil {
		t.Fatal(err)
	}
}

func wantRetained(t *testing.T, c *Controller, when string, want ...state.RetainedData) {
	t.Helper()
	got, err := c.Store.RetainedData(t.Context(), "")
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%s: retained data = %+v, err=%v, want %+v", when, got, err, want)
	}
}

// keepRetained records rows as the removal of app without --volumes does.
func keepRetained(t *testing.T, c *Controller, app string, rows ...state.RetainedData) {
	t.Helper()
	op, _, err := c.Store.Admit(t.Context(), state.Admission{RequestID: "keep-" + app, ActorID: "admin", Kind: "remove", App: app, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Store.ForgetAppRetaining(t.Context(), op.ID, app, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Store.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
}

// An app removed with its volumes kept while the agent went by the hostname Desktop-1 deploys again, and its volumes can
// be deleted, once the agent is named desktop-1 (#490).
func TestKeptVolumesFollowTheAgentFromItsHostname(t *testing.T) {
	image := func(t *testing.T) (*Controller, *placementEngine, *retainedHosts) {
		c, e, hs := newRetainedCluster(t)
		hs.volumes = map[string]map[string]string{"a": {"proj-test_data": "yes"}}
		restartAgentAs(t, c, e, hs, "Desktop-1", "Desktop-1")
		if st, opErr, planErr := deployPlaced(t, c, "dep-1", placedManifest(nil, false, "data:/data")); planErr != nil || st != "succeeded" {
			t.Fatalf("first deploy: plan=%v state=%s err=%q", planErr, st, opErr)
		}
		if op := runRemoveReq(t, c, "rm-keep", "web", false); op.State != "succeeded" {
			t.Fatalf("remove: state=%s err=%q", op.State, op.Err)
		}
		wantRetained(t, c, "after the removal", state.RetainedData{App: "web", Volume: "proj-test_data", Server: "Desktop-1", Kind: "image"})
		restartAgentAs(t, c, e, hs, "desktop-1", "Desktop-1")
		return c, e, hs
	}
	named := placedManifest(onServer("desktop-1"), false, "data:/data")
	named.Servers = map[string]manifest.Server{"desktop-1": {SSH: "ops@desktop", Address: "10.0.0.1", Agent: true}}

	for name, m := range map[string]manifest.Manifest{"pinned": named, "unpinned": placedManifest(nil, false, "data:/data")} {
		t.Run("image app deploys again "+name, func(t *testing.T) {
			c, _, hs := image(t)
			if st, opErr, planErr := deployPlaced(t, c, "dep-2", m); planErr != nil || st != "succeeded" {
				t.Fatalf("second deploy: plan=%v state=%s err=%q", planErr, st, opErr)
			}
			wantRetained(t, c, "after the deploy")
			if hs.volumes["a"]["proj-test_data"] == "" {
				t.Fatal("the kept volume is gone")
			}
		})
	}
	t.Run("image app's volumes are removed", func(t *testing.T) {
		c, _, hs := image(t)
		if op := runRemoveReq(t, c, "rm-vols", "web", true); op.State != "succeeded" {
			t.Fatalf("remove --volumes: state=%s err=%q", op.State, op.Err)
		}
		wantRetained(t, c, "after remove --volumes")
		if hs.volumes["a"]["proj-test_data"] != "" {
			t.Fatal("remove --volumes left the volume")
		}
	})
	t.Run("compose app", func(t *testing.T) {
		c, e, hs := newRetainedCluster(t)
		hs.projectVolumes = map[string]map[string][]string{"a": {"shop-test-db": {"shop-test-db_data"}}}
		restartAgentAs(t, c, e, hs, "Desktop-1", "Desktop-1")
		seedComposeRelease(t, c.Store, composeApp(true))
		if op := runRemoveReq(t, c, "rm-keep", "db", false); op.State != "succeeded" {
			t.Fatalf("remove: state=%s err=%q", op.State, op.Err)
		}
		wantRetained(t, c, "after the removal", state.RetainedData{App: "db", Volume: "shop-test-db_data", Server: "Desktop-1", Kind: "compose", Project: "shop-test-db"})
		restartAgentAs(t, c, e, hs, "desktop-1", "Desktop-1")
		if err := c.checkPlacement(t.Context(), composeApp(true), []string{"db"}, false); err != nil {
			t.Fatalf("placement after the rename: %v", err)
		}
		if op := runRemoveReq(t, c, "rm-vols", "db", true); op.State != "succeeded" {
			t.Fatalf("remove --volumes: state=%s err=%q", op.State, op.Err)
		}
		wantRetained(t, c, "after remove --volumes")
	})
}

// Only the records under this machine's own hostname are renamed, and only when no manifest can name it: any other name
// can be another machine that still holds the volume.
func TestRenameHostnameDataLeavesOtherServers(t *testing.T) {
	row := func(app, volume, server string) state.RetainedData {
		return state.RetainedData{App: app, Volume: volume, Server: server, Kind: "image"}
	}
	for _, tc := range []struct {
		name, agent, hostname string
		before, after         []state.RetainedData
	}{
		{"the hostname's row", "desktop-1", "Desktop-1", []state.RetainedData{row("web", "v1", "Desktop-1")}, []state.RetainedData{row("web", "v1", "desktop-1")}},
		{"a dotted hostname", "srv1", "srv1.example.com", []state.RetainedData{row("web", "v1", "srv1.example.com")}, []state.RetainedData{row("web", "v1", "srv1")}},
		{"another machine's invalid hostname", "desktop-1", "Desktop-1", []state.RetainedData{row("web", "v1", "Laptop-2"), row("web", "v2", "DESKTOP-1")}, []state.RetainedData{row("web", "v1", "Laptop-2"), row("web", "v2", "DESKTOP-1")}},
		{"a valid hostname", "edge", "desktop", []state.RetainedData{row("web", "v1", "desktop")}, []state.RetainedData{row("web", "v1", "desktop")}},
		{"an agent without a name", "Desktop-1", "Desktop-1", []state.RetainedData{row("web", "v1", "Desktop-1")}, []state.RetainedData{row("web", "v1", "Desktop-1")}},
		{"a row under both names", "desktop-1", "Desktop-1", []state.RetainedData{row("web", "v1", "Desktop-1"), row("web", "v1", "desktop-1"), row("web", "v2", "Desktop-1")}, []state.RetainedData{row("web", "v1", "desktop-1"), row("web", "v2", "desktop-1")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, hs := newRetainedCluster(t)
			keepRetained(t, c, "web", tc.before...)
			for _, start := range []string{"first start", "second start"} {
				restartAgentAs(t, c, e, hs, tc.agent, tc.hostname)
				wantRetained(t, c, start, tc.after...)
			}
		})
	}
}
