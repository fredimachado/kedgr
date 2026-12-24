package agent

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/monitor"
)

const dockerVersionsCheck = "docker_versions"

// dockerVersionValue is a Docker EngineVersion string the node list may report.
var dockerVersionValue = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$`)

// dockerVersionsResult compares the Docker version of every ready node. names is engine.ServerNames' map. Pure.
func dockerVersionsResult(names map[string]string, nodes []engine.Node) monitor.Result {
	var ready []string
	versions := map[string]string{}
	var unknown []string
	for _, n := range nodes {
		if n.State != "ready" {
			continue
		}
		name, ok := names[n.ID]
		if !ok {
			continue
		}
		ready = append(ready, name)
		if !dockerVersionValue.MatchString(n.EngineVersion) {
			unknown = append(unknown, name)
			continue
		}
		versions[name] = n.EngineVersion
	}
	if len(ready) == 0 {
		return monitor.Result{State: monitor.Unknown, Detail: "no ready Swarm node"}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return monitor.Result{State: monitor.Unknown, Detail: "Docker version unknown on " + strings.Join(unknown, ", ")}
	}
	distinct := map[string]bool{}
	for _, v := range versions {
		distinct[v] = true
	}
	if len(distinct) > 1 {
		sorted := make([]string, 0, len(versions))
		for name := range versions {
			sorted = append(sorted, name)
		}
		slices.Sort(sorted)
		parts := make([]string, 0, len(sorted))
		for _, name := range sorted {
			parts = append(parts, name+" "+versions[name])
		}
		return monitor.Result{
			State:  monitor.Warning,
			Detail: "Docker differs between servers: " + strings.Join(parts, ", ") + "; run the same Docker build on every server",
		}
	}
	var version string
	for _, v := range versions {
		version = v
		break
	}
	n := len(versions)
	noun := "servers"
	if n == 1 {
		noun = "server"
	}
	return monitor.Result{State: monitor.OK, Detail: fmt.Sprintf("Docker %s on %d %s", version, n, noun)}
}

// dockerVersionsCheckOf is the cluster monitor check that compares Docker versions across ready Swarm nodes. It needs the
// agent's own node ID anew for each run, so its read is also the one that refreshes the ID hs keeps for every other lookup.
func dockerVersionsCheckOf(cl engine.Cluster, hs *engine.Hosts) monitor.Check {
	return monitor.NewFunc(dockerVersionsCheck, serverCheckInterval, serverCheckFailures, func(ctx context.Context) monitor.Result {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		agentNode, err := hs.RefreshAgentNode(dctx)
		if err != nil || agentNode == "" {
			return monitor.Result{State: monitor.Unknown, Detail: "Swarm node list unavailable"}
		}
		nodes, err := cl.Nodes(dctx)
		if err != nil {
			return monitor.Result{State: monitor.Unknown, Detail: "Swarm node list unavailable"}
		}
		return dockerVersionsResult(engine.ServerNames(agentNode, hs.AgentServer(), nodes), nodes)
	})
}

// dockerVersionsDoctorCheck is doctor's view of the same comparison: never critical, so doctor keeps exit 0.
func dockerVersionsDoctorCheck(ctx context.Context, e *engine.Engine) (api.Check, bool) {
	if e == nil || e.Cluster() == nil || e.Hosts() == nil {
		return api.Check{}, false
	}
	host, err := agentHost(e)
	if err != nil {
		return api.Check{}, false
	}
	agentNode, err := host.NodeID(ctx)
	if err != nil || agentNode == "" {
		return api.Check{Name: dockerVersionsCheck, OK: false, Critical: false, Detail: "unavailable"}, true
	}
	nodes, err := e.Cluster().Nodes(ctx)
	if err != nil {
		return api.Check{Name: dockerVersionsCheck, OK: false, Critical: false, Detail: "unavailable"}, true
	}
	hs := e.Hosts()
	r := dockerVersionsResult(engine.ServerNames(agentNode, hs.AgentServer(), nodes), nodes)
	return api.Check{Name: dockerVersionsCheck, OK: r.State == monitor.OK, Critical: false, Detail: r.Detail}, true
}
