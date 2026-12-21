package deploy

import (
	"context"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

// everyHost is the cluster's servers only when the node list holds the agent's own node: a list without it, empty or
// with only a worker, is not the cluster the agent runs in (r1 F5). So nothing is decided from it. A prune keeps the hook
// record and the acquired rows and removes nothing, a claim stays, and a destroy fails before it removes anything.
func TestEveryHostNeedsTheAgentsOwnNode(t *testing.T) {
	admin := Actor{ID: "admin", Admin: true}
	for _, tc := range []struct {
		name  string
		nodes []engine.Node
	}{
		{"no node", nil},
		{"only b", []engine.Node{readyNode(pullNodeB, "host-b", map[string]string{"kedgr.server": "b"})}},
	} {
		t.Run(tc.name+" prune", func(t *testing.T) {
			c, hs, op, _ := hostPruneFixture(t)
			c.Engine.(pruneCluster).nodes = tc.nodes
			c.runOperation(context.Background(), op, admin, Request{DeployRequest: api.DeployRequest{Kind: "prune"}})
			if a, b := hs.by["a"].gone(), hs.by["b"].gone(); len(a)+len(b) != 0 {
				t.Errorf("prune removed %q on a and %q on b", a, b)
			}
			hooks, err := c.Store.CompletedOneOffs(context.Background())
			if err != nil || len(hooks) != 1 {
				t.Errorf("hook records %v %v, want the one kept", hooks, err)
			}
			if a, b := acquiredRefs(t, c.Store, pullNodeA), acquiredRefs(t, c.Store, pullNodeB); len(a) != 1 || len(b) != 1 {
				t.Errorf("acquired rows a %q, b %q, want both kept", a, b)
			}
		})
		t.Run(tc.name+" claim", func(t *testing.T) {
			hs := &claimServers{faults: map[string]error{}, by: map[string]*claimServer{
				"a": {positiveEngine: &positiveEngine{}},
				"b": {positiveEngine: &positiveEngine{}},
			}}
			c := &Controller{Store: openStore(t), Engine: &placementEngine{positiveEngine: &positiveEngine{}, nodes: tc.nodes}, Hosts: hs, Environment: "test"}
			claims := []state.Claim{{Kind: state.ClaimVolume, Name: "demo-test_data"}, {Kind: state.ClaimComposeProject, Name: "demo-test-db"}}
			if gone := c.absentClaims(context.Background(), claims); len(gone) != 0 {
				t.Errorf("absent %v, want both claims kept", gone)
			}
		})
		t.Run(tc.name+" destroy", func(t *testing.T) {
			c, hs, prune, _ := hostPruneFixture(t)
			if err := c.Store.Finish(context.Background(), prune.ID, state.Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}
			c.Engine.(pruneCluster).nodes = tc.nodes
			op, _, err := c.Store.Admit(context.Background(), state.Admission{RequestID: "destroy", ActorID: "admin", Kind: "destroy", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			req := Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: c.id().String()}}
			if out := c.runDestroy(context.Background(), op, admin, req); out.State != "failed" {
				t.Errorf("destroy %s %q, want it failed", out.State, out.Public.Category().Text())
			}
			if a, b := hs.by["a"].gone(), hs.by["b"].gone(); len(a)+len(b) != 0 {
				t.Errorf("the failed destroy removed %q on a and %q on b", a, b)
			}
		})
	}
}
