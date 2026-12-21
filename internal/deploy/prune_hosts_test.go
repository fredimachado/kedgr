package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

// pruneServer is one server's Docker in pruneServers: its images and containers, and what was removed there.
type pruneServer struct {
	*positiveEngine
	mu         sync.Mutex
	images     []engine.InventoryImage
	containers map[string]engine.InventoryContainer // by ID
	removed    []string                             // "image REF" or "container ID"
}

func (s *pruneServer) InventoryImages(context.Context) ([]engine.InventoryImage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.images), nil
}
func (s *pruneServer) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]engine.InventoryContainer, 0, len(s.containers))
	for _, id := range slices.Sorted(func(yield func(string) bool) {
		for id := range s.containers {
			if !yield(id) {
				return
			}
		}
	}) {
		out = append(out, s.containers[id])
	}
	return out, nil
}
func (s *pruneServer) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, im := range s.images {
		if slices.Contains(im.RepoDigests, ref) {
			return engine.Image{ID: im.ID}, nil
		}
	}
	return engine.Image{}, &engine.StatusError{Code: 404}
}
func (s *pruneServer) RemoveImageRef(_ context.Context, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removed = append(s.removed, "image "+ref)
	s.images = slices.DeleteFunc(s.images, func(im engine.InventoryImage) bool { return slices.Contains(im.RepoDigests, ref) })
	return nil
}
func (s *pruneServer) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctr, ok := s.containers[id]
	if !ok {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return engine.ContainerSnapshot{ID: ctr.ID, Running: ctr.State == "running", Labels: ctr.Labels}, nil
}
func (s *pruneServer) RemoveContainer(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removed = append(s.removed, "container "+id)
	delete(s.containers, id)
	return nil
}
func (s *pruneServer) gone() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.removed)
}

// pruneServers is servers a (the agent's, on pullNodeA) and b (pullNodeB). A server in faults answers that error.
type pruneServers struct {
	by     map[string]*pruneServer
	faults map[string]error
}

func (p *pruneServers) Host(_ context.Context, server string) (Host, error) {
	if err := p.faults[server]; err != nil {
		return nil, err
	}
	if s, ok := p.by[server]; ok {
		return s, nil
	}
	return nil, &engine.UnknownServerError{Server: server}
}
func (p *pruneServers) Servers(context.Context) ([]string, error) { return []string{"a", "b"}, nil }
func (p *pruneServers) AgentServer() string                       { return "a" }
func (p *pruneServers) ServerOf(_ context.Context, node string) (string, error) {
	if node == pullNodeB {
		return "b", nil
	}
	return "a", nil
}

// pruneCluster is the cluster of pruneServers, with no service.
type pruneCluster struct{ *placementEngine }

func (pruneCluster) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	return nil, nil
}

const (
	refR = "example/app@sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
	refS = "example/app@sha256:" + "2222222222222222222222222222222222222222222222222222222222222222"
)

// hostPruneFixture is servers a and b that both hold R; b also holds S. Kedgr acquired R on a only, and S on b. A stopped
// hook container of a finished deploy, which Kedgr journaled, is on b. The prune operation is admitted.
func hostPruneFixture(t *testing.T) (*Controller, *pruneServers, state.Operation, *bytes.Buffer) {
	t.Helper()
	s := openStore(t)
	ctx := context.Background()
	previous, _, err := s.Admit(ctx, state.Admission{RequestID: "h", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, previous.ID, state.Intent{Ordinal: 10000, Kind: "oneoff", Role: "pre_hook", Name: "owned", Desired: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, previous.ID, 10000, "finished", []byte(`{"id":"hook","exit":0}`)); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ node, ref, id string }{{pullNodeA, refR, "id-r"}, {pullNodeB, refS, "id-s"}} {
		if err = s.RecordImageAcquired(ctx, r.node, r.ref, r.id); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Finish(ctx, previous.ID, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "p", ActorID: "a", Kind: "prune", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	imageR := engine.InventoryImage{ID: "id-r", RepoDigests: []string{refR}}
	hook := engine.InventoryContainer{ID: "hook", ImageID: "id-r", State: "exited", Labels: map[string]string{"kedgr.environment": "test", "kedgr.operation": previous.ID, "kedgr.oneoff": "pre_hook"}}
	hs := &pruneServers{faults: map[string]error{}, by: map[string]*pruneServer{
		"a": {positiveEngine: &positiveEngine{}, images: []engine.InventoryImage{imageR}, containers: map[string]engine.InventoryContainer{}},
		"b": {positiveEngine: &positiveEngine{}, images: []engine.InventoryImage{imageR, {ID: "id-s", RepoDigests: []string{refS}}}, containers: map[string]engine.InventoryContainer{"hook": hook}},
	}}
	e := pruneCluster{&placementEngine{positiveEngine: &positiveEngine{}, nodes: []engine.Node{
		readyNode(pullNodeA, "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode(pullNodeB, "host-b", map[string]string{"kedgr.server": "b"}),
	}}}
	logs := &bytes.Buffer{}
	c := &Controller{Store: s, Engine: e, Hosts: hs, Environment: "test", Log: slog.New(slog.NewJSONHandler(logs, nil))}
	return c, hs, op, logs
}

// acquiredRefs is the references the state holds as acquired on node.
func acquiredRefs(t *testing.T, s *state.Store, node string) []string {
	t.Helper()
	images, err := s.AcquiredImages(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, i := range images {
		refs = append(refs, i.Ref)
	}
	return refs
}

// Prune works on each server with only the images Kedgr acquired on that server's node (4c): b keeps R, which Kedgr pulled
// on a only, and a removes it. A server whose Host cannot answer is skipped and logged, and its acquired images and hook
// records are kept for a later prune; prune is maintenance, so the others are still pruned and the prune succeeds. The
// journaled hook is removed on b, the server that holds it.
func TestPruneRemovesOnlyThatNodesAcquiredImages(t *testing.T) {
	prune := Request{DeployRequest: api.DeployRequest{Kind: "prune"}}
	admin := Actor{Admin: true}
	t.Run("every server", func(t *testing.T) {
		c, hs, op, _ := hostPruneFixture(t)
		if out := c.runOperation(context.Background(), op, admin, prune); out.State != "succeeded" {
			t.Fatalf("prune %s %q", out.State, out.Public.Category().Text())
		}
		if got := hs.by["a"].gone(); !slices.Equal(got, []string{"image " + refR}) {
			t.Errorf("a removed %q, want only R", got)
		}
		if got := hs.by["b"].gone(); !slices.Equal(got, []string{"container hook", "image " + refS}) {
			t.Errorf("b removed %q, want the hook and S, never R", got)
		}
		if a, b := acquiredRefs(t, c.Store, pullNodeA), acquiredRefs(t, c.Store, pullNodeB); len(a)+len(b) != 0 {
			t.Errorf("acquired rows left: a %q, b %q", a, b)
		}
	})
	t.Run("b unreachable", func(t *testing.T) {
		c, hs, op, logs := hostPruneFixture(t)
		hs.faults["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
		if out := c.runOperation(context.Background(), op, admin, prune); out.State != "succeeded" {
			t.Fatalf("prune %s %q, want it to prune a and succeed", out.State, out.Public.Category().Text())
		}
		if got := hs.by["a"].gone(); !slices.Equal(got, []string{"image " + refR}) {
			t.Errorf("a removed %q, want R", got)
		}
		if got := acquiredRefs(t, c.Store, pullNodeB); !slices.Equal(got, []string{refS}) {
			t.Errorf("b's acquired rows %q, want S kept", got)
		}
		var logged bool
		for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) == nil && rec["msg"] == "prune skipped a server that cannot answer" && rec["server"] == "b" {
				logged = true
			}
		}
		if !logged {
			t.Errorf("no log of the skipped server b: %s", logs)
		}
	})
}

// Destroy fails closed (4c): with one server's Host unable to answer, it is refused with that server's text before it
// removes anything on any server. With every server answering, it removes the stopped hook and the acquired images on
// each server.
func TestDestroyRemovesNothingWhenAServerCannotAnswer(t *testing.T) {
	admin := Actor{ID: "admin", Admin: true}
	destroy := func(t *testing.T, c *Controller) state.Outcome {
		t.Helper()
		req := Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: c.id().String()}}
		op, _, err := c.Store.Admit(context.Background(), state.Admission{RequestID: "destroy", ActorID: "admin", Kind: "destroy", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return c.runDestroy(context.Background(), op, admin, req)
	}
	t.Run("b unreachable", func(t *testing.T) {
		c, hs, prune, _ := hostPruneFixture(t)
		if err := c.Store.Finish(context.Background(), prune.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		hs.faults["b"] = &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}
		if out := destroy(t, c); out.State != "failed" || out.Public.Category().Text() != "server b is unreachable" {
			t.Fatalf("destroy %s %q, want failed: server b is unreachable", out.State, out.Public.Category().Text())
		}
		if a := hs.by["a"].gone(); len(a) != 0 {
			t.Errorf("the refused destroy removed %q on a", a)
		}
	})
	t.Run("every server", func(t *testing.T) {
		c, hs, prune, _ := hostPruneFixture(t)
		if err := c.Store.Finish(context.Background(), prune.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		// Acquire the same digest on both nodes so destroy removes one ref on a and on b, and the step lines must name
		// each removal host (R1-1): labeling both with the agent server would pass a single-server assertion.
		req := Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: c.id().String()}}
		op, _, err := c.Store.Admit(context.Background(), state.Admission{RequestID: "destroy", ActorID: "admin", Kind: "destroy", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Store.RecordImageAcquired(context.Background(), pullNodeB, refR, "id-r"); err != nil {
			t.Fatal(err)
		}
		if out := c.runDestroy(context.Background(), op, admin, req); out.State != "succeeded" {
			t.Fatalf("destroy %s %q", out.State, out.Public.Category().Text())
		}
		if got := hs.by["a"].gone(); !slices.Equal(got, []string{"image " + refR}) {
			t.Errorf("a removed %q, want R", got)
		}
		if got := hs.by["b"].gone(); !slices.Equal(got, []string{"container hook", "image " + refR, "image " + refS}) {
			t.Errorf("b removed %q, want the hook, R and S", got)
		}
		got := steps(t, c.Store, op.ID)
		for _, want := range []string{"removed image " + refR + " on server a", "removed image " + refR + " on server b"} {
			if !hasStep(got, want) {
				t.Errorf("no step %q in %v", want, got)
			}
		}
	})
}
