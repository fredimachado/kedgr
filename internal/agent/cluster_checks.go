package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/monitor"
	"kedgr/internal/nodeproto"
)

const (
	serverCheckInterval    = 30 * time.Second
	serverCheckFailures    = 2
	nodeBehindCheckDetail  = "node one protocol behind; upgrade it with kedgr setup"
	evenManagersWarnDetail = "an even number of managers does not add fault tolerance"
)

// clusterCheckServer returns the server name that api.ClusterCheckState.Server reports for a persisted cluster
// check: the remote server name for server:<name>, trivy:<server> and disk:<server>:<mount>, empty for cluster-wide checks
// (telegram, webhook, swarm_managers, docker_versions), and agentServer for checks of the agent's own server.
func clusterCheckServer(name, agentServer string) string {
	switch name {
	case "telegram", "webhook", "swarm_managers", dockerVersionsCheck:
		return ""
	}
	if srv, ok := strings.CutPrefix(name, "server:"); ok && srv != "" {
		return srv
	}
	if srv, ok := strings.CutPrefix(name, "trivy:"); ok && srv != "" {
		return srv
	}
	if rest, ok := strings.CutPrefix(name, "disk:"); ok {
		if strings.HasPrefix(rest, "/") {
			return agentServer
		}
		if srv, mount, ok := strings.Cut(rest, ":"); ok && srv != "" && strings.HasPrefix(mount, "/") {
			return srv
		}
	}
	return agentServer
}

// clusterMultiServerChecks builds the cluster-level checks for Swarm managers, Docker versions across ready
// nodes, each registered remote server's kedgr node, and each remote server's disk mounts. It returns ok=false
// when Swarm node inventory cannot be read so the monitor treats the rebuild as incomplete and keeps its last
// successful check set.
func (c *Cluster) clusterMultiServerChecks(ctx context.Context) ([]monitor.Check, bool) {
	if c.shared.Engine == nil {
		return nil, true
	}
	var out []monitor.Check
	if cl := c.shared.Engine.Cluster(); cl != nil {
		out = append(out, swarmManagersCheck(cl))
	}
	hs := c.shared.Engine.Hosts()
	if hs == nil {
		return out, true
	}
	if cl := c.shared.Engine.Cluster(); cl != nil {
		out = append(out, dockerVersionsCheckOf(cl, hs))
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	names := hs.Resolver()
	agentSrv := hs.AgentServer()
	for _, nodeID := range hs.RegisteredNodeIDs() {
		name, err := names.ServerOf(dctx, nodeID)
		if err != nil {
			var unknown *engine.UnknownNodeError
			if errors.As(err, &unknown) {
				continue
			}
			return out, false
		}
		if name == "" || name == agentSrv {
			continue
		}
		out = append(out, serverNodeCheck(name, hs))
	}
	for _, nodeID := range slices.Sorted(maps.Keys(c.shared.Collectors)) {
		col := c.shared.Collectors[nodeID]
		if col == nil {
			continue
		}
		name, err := names.ServerOf(dctx, nodeID)
		if err != nil {
			var unknown *engine.UnknownNodeError
			if errors.As(err, &unknown) {
				continue
			}
			return out, false
		}
		if name == "" || name == agentSrv {
			continue
		}
		sample, ok := col.Latest()
		if !ok {
			continue
		}
		var mounts []string
		for _, m := range sample.Host.Mounts {
			mounts = append(mounts, m.Path)
		}
		root := c.remoteDockerDataRoot(dctx, name, nodeID)
		holder := monitor.MountFor(root, mounts)
		for _, path := range monitor.DiskMounts(sample.Host.Mounts, root) {
			out = append(out, monitor.NamedDiskCheck("disk:"+name+":"+path, col.Latest, path, path == holder))
		}
	}
	return out, true
}

func (c *Cluster) remoteDockerDataRoot(ctx context.Context, server, nodeID string) string {
	c.mu.Lock()
	if root := c.remoteRoots[nodeID]; root != "" {
		c.mu.Unlock()
		return root
	}
	c.mu.Unlock()
	if c.shared.Engine == nil || c.shared.Engine.Hosts() == nil {
		return ""
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := c.shared.Engine.Hosts().Host(dctx, server)
	if err != nil {
		return ""
	}
	info, err := h.Info(dctx)
	if err != nil || info.DockerRootDir == "" {
		return ""
	}
	c.mu.Lock()
	if c.remoteRoots == nil {
		c.remoteRoots = map[string]string{}
	}
	c.remoteRoots[nodeID] = info.DockerRootDir
	c.mu.Unlock()
	return info.DockerRootDir
}

func serverNodeCheck(name string, hs *engine.Hosts) monitor.Check {
	return monitor.NewFunc("server:"+name, serverCheckInterval, serverCheckFailures, func(ctx context.Context) monitor.Result {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		protocol, err := hs.Resolver().Protocol(dctx, name)
		return serverNodeResult(name, protocol, err)
	})
}

func serverNodeResult(name string, protocol int, err error) monitor.Result {
	switch {
	case err == nil && protocol == nodeproto.Protocol:
		return monitor.Result{State: monitor.OK, Detail: "current"}
	case err == nil && protocol == nodeproto.Protocol-1:
		return monitor.Result{State: monitor.Warning, Detail: nodeBehindCheckDetail}
	}
	var serverErr *engine.ServerError
	if errors.As(err, &serverErr) {
		return monitor.Result{State: monitor.Critical, Detail: serverErr.Error()}
	}
	return monitor.Result{State: monitor.Critical, Detail: (&engine.ServerError{Server: name, Fault: engine.ServerUnreachable}).Error()}
}

func swarmManagersCheck(cl engine.Cluster) monitor.Check {
	return monitor.NewFunc("swarm_managers", serverCheckInterval, serverCheckFailures, func(ctx context.Context) monitor.Result {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		nodes, err := cl.Nodes(dctx)
		if err != nil {
			return monitor.Result{State: monitor.Unknown, Detail: "Swarm manager list unavailable"}
		}
		return swarmManagersResult(nodes)
	})
}

func swarmManagersResult(nodes []engine.Node) monitor.Result {
	total, unreachable := 0, 0
	for _, n := range nodes {
		if n.Role != "manager" {
			continue
		}
		total++
		if n.ManagerReachability != "reachable" {
			unreachable++
		}
	}
	if total == 0 {
		return monitor.Result{State: monitor.Unknown, Detail: "no Swarm managers found"}
	}
	if unreachable > 0 {
		return monitor.Result{State: monitor.Critical, Detail: fmt.Sprintf("%d of %d Swarm managers unreachable", unreachable, total)}
	}
	if total%2 == 0 {
		return monitor.Result{State: monitor.Warning, Detail: evenManagersWarnDetail}
	}
	if total == 1 {
		return monitor.Result{State: monitor.OK, Detail: "1 Swarm manager reachable"}
	}
	return monitor.Result{State: monitor.OK, Detail: fmt.Sprintf("%d of %d Swarm managers reachable", total, total)}
}
