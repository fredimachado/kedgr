package deploy

import (
	"context"
	"errors"
	"testing"

	"kedgr/internal/engine"
)

// onNodeN2 is a cluster whose every task runs on node n2.
type onNodeN2 struct{ Engine }

func (c onNodeN2) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := c.Engine.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = "n2"
	}
	return tasks, err
}

// localConnectorFailingNodes places connector tasks on the agent's node n1 and fails every cluster node listing.
type localConnectorFailingNodes struct {
	Engine
	nodeCalls int
}

func (c *localConnectorFailingNodes) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := c.Engine.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = "n1"
	}
	return tasks, err
}

func (c *localConnectorFailingNodes) Nodes(context.Context) ([]engine.Node, error) {
	c.nodeCalls++
	return nil, errors.New("swarm node list failed")
}

// failingNodesCluster satisfies engine.Cluster for engine.Assemble while failing Nodes.
type failingNodesCluster struct{ engine.Cluster }

func (failingNodesCluster) Nodes(context.Context) ([]engine.Node, error) {
	return nil, errors.New("swarm node list failed")
}

// A connector replica counts as running when it is healthy on the server that runs it: the connector's task is on b,
// healthy there, and the agent's server a, which does not have the container, is never asked.
func TestIngressStatusCountsRemoteConnectors(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply", ingressManifest(t, ""))
	hosts := twoServers{a: &serverHost{name: "a"}, b: &serverHost{name: "b", health: "healthy"}}
	f.ctrl.Engine, f.ctrl.Hosts = onNodeN2{f.docker}, hosts
	status, err := f.ctrl.IngressStatus(context.Background())
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 1 || status.Connector[0].Desired != 1 {
		t.Fatalf("connector %+v, %v; want running 1 of 1", status.Connector, err)
	}
	if got := hosts.a.callList(); got != "" {
		t.Errorf("the agent's server a was asked: %q", got)
	}
	if got := hosts.b.callList(); got == "" {
		t.Error("server b, which runs the connector, was not asked")
	}
}

// A healthy connector running on the agent's own node still counts as running when the cluster node inventory fails:
// Resolver.ServerOf resolves the agent's node without listing nodes, so serviceReplicas must not list nodes first.
func TestIngressStatusKeepsLocalConnectorWhenNodesFail(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply", ingressManifest(t, ""))
	agent := &serverHost{name: "a", health: "healthy"}
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agentDaemon{h: agent}})
	if err != nil {
		t.Fatal(err)
	}
	cluster := &localConnectorFailingNodes{Engine: f.docker}
	f.ctrl.Engine = cluster
	f.ctrl.Hosts = EngineHosts(engine.Assemble(failingNodesCluster{}, hs).Hosts())

	status, err := f.ctrl.IngressStatus(context.Background())
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 1 || status.Connector[0].Desired != 1 {
		t.Fatalf("connector %+v, %v; want running 1 of 1", status.Connector, err)
	}
	if cluster.nodeCalls != 0 {
		t.Fatalf("Nodes called %d times, want 0", cluster.nodeCalls)
	}
	if got := agent.callList(); got == "" {
		t.Error("the agent's server a was not asked for local connector health")
	}
}
