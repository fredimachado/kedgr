package deploy

import (
	"context"
	"maps"
	"slices"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

// hostWorkCluster is the cluster the host helpers are tested on: the agent's server a, servers b and c labelled
// tier=api, d labelled tier=api but drained, and e, ready but with no kedgr node.
func hostWorkCluster() *countedCluster {
	drained := readyLabelled("n4", "d", map[string]string{"kedgr.server": "d", "tier": "api"})
	drained.Availability = "drain"
	return &countedCluster{nodes: []engine.Node{
		readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
		readyLabelled("n2", "b", map[string]string{"kedgr.server": "b", "tier": "api"}),
		readyLabelled("n3", "c", map[string]string{"kedgr.server": "c", "tier": "api"}),
		drained,
		readyLabelled("n5", "e", map[string]string{"kedgr.server": "e"}),
	}, unregistered: map[string]bool{"n5": true}}
}

// roleHost is the server a one-off of the role runs on: its OnServer's server, the first by name of the eligible servers
// its labels match whose Host answers, or the agent's server. A role with none is refused with the placement texts.
func TestRoleHostFollowsPlacement(t *testing.T) {
	api := map[string]string{"tier": "api"}
	for _, tc := range []struct {
		name   string
		place  *manifest.Placement
		down   string
		server string
		refuse string
	}{
		{"on a server", onServer("b"), "", "b", ""},
		{"on labels", onLabels(api), "", "b", ""},
		{"on labels, the first server down", onLabels(api), "n2", "c", ""},
		{"anywhere", nil, "", "a", ""},
		{"on a server that has not joined", onServer("x"), "", "", "app web: server x has not joined the cluster; set it up with kedgr setup"},
		{"on labels no server has", onLabels(map[string]string{"tier": "none"}), "", "", "app web role web: no ready, active server matches its placement"},
		{"on a server that is down", onServer("b"), "n2", "", "server b is unreachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cluster := hostWorkCluster()
			cluster.down = map[string]bool{tc.down: true}
			c, _ := productionPlacement(t, cluster)
			h, server, err := c.roleHost(context.Background(), placedManifest(tc.place, true), "web", "web")
			if tc.refuse != "" {
				if r, ok := reason.From(err); !ok || errText(err) != tc.refuse || r.PublicText() != tc.refuse || h != nil {
					t.Fatalf("role host %s: %v, want the public refusal %q", server, err, tc.refuse)
				}
				return
			}
			if err != nil || server != tc.server || h == nil {
				t.Fatalf("role host %q %v: %v, want server %q", server, h, err, tc.server)
			}
			if _, agent := h.(agentNodeHost); agent != (tc.server == "a") {
				t.Fatalf("server %s answered the agent's host: %v", server, agent)
			}
		})
	}
}

// appHost is a Compose app's server, or the agent's; volumeHost is the server of the role that mounts the volume, or the
// agent's.
func TestAppAndVolumeHostsFollowPlacement(t *testing.T) {
	c, _ := productionPlacement(t, hostWorkCluster())
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		host   func() (Host, string, error)
		server string
	}{
		{"a Compose app on a server", func() (Host, string, error) { return c.appHost(ctx, placedCompose(onServer("c")), "db") }, "c"},
		{"a Compose app anywhere", func() (Host, string, error) { return c.appHost(ctx, placedCompose(nil), "db") }, "a"},
		{"a volume of a role on a server", func() (Host, string, error) {
			return c.volumeHost(ctx, placedManifest(onServer("b"), true, "data:/data"), "data")
		}, "b"},
		{"a volume no role mounts", func() (Host, string, error) {
			return c.volumeHost(ctx, placedManifest(onServer("b"), true, "data:/data"), "other")
		}, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, server, err := tc.host()
			if err != nil || server != tc.server || h == nil {
				t.Fatalf("host %q: %v, want %q", server, err, tc.server)
			}
		})
	}
}

// matchingHosts are the Hosts of every eligible node a placement matches. Anywhere skips a node with no kedgr node, where
// Swarm pulls itself; any other fault, or an unregistered node a placement names by its labels, refuses.
func TestMatchingHostsSkipOnlyUnregisteredNodesAnywhere(t *testing.T) {
	labelled := placedManifest(onLabels(map[string]string{"tier": "api"}), true)
	onAPILabels := labelled.RoleWhere("web", "web")
	for _, tc := range []struct {
		name    string
		where   manifest.Where
		labelE  bool
		down    string
		servers []string
		refuse  string
	}{
		{"anywhere", manifest.Anywhere{}, false, "", []string{"a", "b", "c"}, ""},
		{"on labels", onAPILabels, false, "", []string{"b", "c"}, ""},
		{"on a server", manifest.OnServer{Server: "c"}, false, "", []string{"c"}, ""},
		{"anywhere, a server down", manifest.Anywhere{}, false, "n3", nil, "server c is unreachable"},
		{"on labels an unregistered node has", onAPILabels, true, "", nil, "server e has no kedgr node"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cluster := hostWorkCluster()
			cluster.down = map[string]bool{tc.down: true}
			if tc.labelE {
				cluster.nodes[4].Labels["tier"] = "api"
			}
			c, _ := productionPlacement(t, cluster)
			hosts, err := c.matchingHosts(context.Background(), tc.where)
			if tc.refuse != "" {
				if errText(err) != tc.refuse || hosts != nil {
					t.Fatalf("matching hosts %v: %v, want %q", hosts, err, tc.refuse)
				}
				return
			}
			if got := slices.Sorted(maps.Keys(hosts)); err != nil || !slices.Equal(got, tc.servers) {
				t.Fatalf("matching hosts %v: %v, want %v", got, err, tc.servers)
			}
		})
	}
}

// soleHost is the agent's host when the cluster has one node, and a fixed refusal otherwise.
func TestSoleHostRefusesSeveralServers(t *testing.T) {
	c, _ := productionPlacement(t, hostWorkCluster())
	if h, err := c.soleHost(context.Background()); h != nil || errText(err) != errMigrateOneServer.Text() || !PublicMessage(errMigrateOneServer.Text()) {
		t.Fatalf("sole host of five nodes %v: %v", h, err)
	}
	one, _ := productionPlacement(t, &countedCluster{nodes: []engine.Node{readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"})}})
	h, err := one.soleHost(context.Background())
	if _, agent := h.(agentNodeHost); err != nil || !agent {
		t.Fatalf("sole host of one node %v: %v", h, err)
	}
}

// The host work of one operation reads the cluster's node list once and looks each server's Host up at most once,
// however many helpers it calls.
func TestHostWorkReadsTheClusterOncePerOperation(t *testing.T) {
	cluster := hostWorkCluster()
	c, nodes := productionPlacement(t, cluster)
	ctx := withHostScope(context.Background())
	m := placedManifest(onServer("b"), true, "data:/data")
	for range 2 {
		if _, _, err := c.roleHost(ctx, m, "web", "web"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.roleHost(ctx, placedManifest(onLabels(map[string]string{"tier": "api"}), true), "web", "web"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.volumeHost(ctx, m, "data"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.appHost(ctx, placedCompose(onServer("c")), "db"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.matchingHosts(ctx, manifest.Anywhere{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := cluster.listed(); got != 1 {
		t.Fatalf("the operation listed the nodes %d times, want once", got)
	}
	for id, n := range nodes {
		if got := n.answered(); got > 1 {
			t.Fatalf("node %s answered %d hellos, want at most one", id, got)
		}
	}
}
