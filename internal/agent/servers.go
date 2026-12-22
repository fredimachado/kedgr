package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// handleServers lists the servers of the agent's Swarm cluster, each under the name ServerNames gives its node, with the
// running tasks of this environment on it. A Docker failure is 503 through dockerReadError, and a bindings read that fails
// is 503 state_unavailable.
func (rt *routeRuntime) handleServers(call routeCall) {
	bound, err := boundServiceIDs(call.readCtx, storeOf(rt.d))
	if err != nil {
		writeError(call.w, 503, "state_unavailable", "state unavailable")
		return
	}
	rows, err := clusterServers(call.readCtx, rt.e, rt.c.ID(), bound)
	writeReadResult(call.w, rows, err)
}

// boundServiceIDs is the set of service IDs this environment's bindings record. An adoption records the exact ID of the
// service it binds, which carries no Kedgr labels until its first deploy, restart or scale. A nil store has no bindings.
func boundServiceIDs(ctx context.Context, store *state.Store) (map[string]bool, error) {
	if store == nil {
		return nil, nil
	}
	bindings, err := store.Bindings(ctx, "")
	if err != nil {
		return nil, err
	}
	ids := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if b.ServiceID != "" {
			ids[b.ServiceID] = true
		}
	}
	return ids, nil
}

// clusterServers reads the cluster's nodes, the agent's own node and this environment's services and tasks, and gives one
// row per node, sorted by name. bound is the set of service IDs bound to the environment.
func clusterServers(ctx context.Context, e *engine.Engine, id scope.ID, bound map[string]bool) ([]api.Server, error) {
	host, err := agentHost(e)
	if err != nil {
		return nil, err
	}
	cluster, hs := e.Cluster(), e.Hosts()
	nodes, err := cluster.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	agentNode, err := host.NodeID(ctx)
	if err != nil {
		return nil, err
	}
	tasks, err := runningTasksByNode(ctx, cluster, id, bound)
	if err != nil {
		return nil, err
	}
	names := engine.ServerNames(agentNode, hs.AgentServer(), nodes)
	rows := make([]api.Server, 0, len(nodes))
	for _, n := range nodes {
		name, ok := names[n.ID]
		if !ok {
			// A node that has no name routes nowhere, and is not listed.
			continue
		}
		labels := n.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		rows = append(rows, api.Server{Name: name, Role: n.Role, Agent: n.ID == agentNode, Address: n.Addr, State: n.State,
			Availability: n.Availability, Tasks: tasks[n.ID], Labels: labels})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	setNodeStates(ctx, hs, rows)
	return rows, nil
}

// runningTasksByNode counts the running tasks, by node ID, of the services the environment id owns: those whose labels
// match it, and those whose ID is in bound. A service is visited once, so one that is both is counted once, and a service
// is never claimed by its name.
func runningTasksByNode(ctx context.Context, cluster engine.Cluster, id scope.ID, bound map[string]bool) (map[string]int, error) {
	services, err := cluster.InventoryServices(ctx)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, s := range services {
		var spec struct{ Labels map[string]string }
		if json.Unmarshal(s.Spec, &spec) != nil {
			return nil, errors.New("service spec unreadable")
		}
		if !bound[s.ID] && !id.Owns(spec.Labels) {
			continue
		}
		tasks, err := cluster.ServiceTasks(ctx, s.ID)
		if err != nil {
			return nil, err
		}
		for _, t := range tasks {
			if t.State == "running" && t.NodeID != "" {
				counts[t.NodeID]++
			}
		}
	}
	return counts, nil
}

// nodeState is a server row's node: current or behind by the protocol a registered server's hello named, or the fault
// of a server the lookup cannot use. Any other failure, such as a node list that could not be read, is unreachable.
func nodeState(protocol int, err error) string {
	var serverErr *engine.ServerError
	switch {
	case err == nil && protocol == nodeproto.Protocol:
		return "current"
	case err == nil && protocol == nodeproto.Protocol-1:
		return "behind"
	case errors.As(err, &serverErr):
		switch serverErr.Fault {
		case engine.ServerRefused:
			return "refused"
		case engine.ServerMismatch:
			return "mismatch"
		case engine.ServerUnsupported:
			return "unsupported"
		case engine.ServerUnregistered:
			return "unregistered"
		}
	}
	return "unreachable"
}

// setNodeStates sets each row's node: agent for the agent's own server, and for every other server what its node's
// hello answers, all looked up at once through one Resolver, so a node that does not answer delays no other.
func setNodeStates(ctx context.Context, hs *engine.Hosts, rows []api.Server) {
	names := hs.Resolver()
	var wg sync.WaitGroup
	for i := range rows {
		if rows[i].Agent {
			rows[i].Node = "agent"
			continue
		}
		wg.Go(func() { rows[i].Node = nodeState(names.Protocol(ctx, rows[i].Name)) })
	}
	wg.Wait()
}

// serversDoctorCheck inspects each Swarm node's kedgr node state for doctor: ok when every node is agent or
// current, warning when any is behind (and none has a fault), and critical when any node has a fault or the
// cluster's node list cannot be read.
func serversDoctorCheck(ctx context.Context, e *engine.Engine) (api.Check, bool) {
	if e == nil || e.Cluster() == nil || e.Hosts() == nil {
		return api.Check{}, false
	}
	host, err := agentHost(e)
	if err != nil {
		return api.Check{}, false
	}
	nodes, err := e.Cluster().Nodes(ctx)
	if err != nil {
		return api.Check{Name: "servers", OK: false, Critical: true, Detail: "unavailable"}, true
	}
	agentNode, err := host.NodeID(ctx)
	if err != nil || agentNode == "" {
		return api.Check{Name: "servers", OK: false, Critical: true, Detail: "unavailable"}, true
	}
	hs := e.Hosts()
	names := engine.ServerNames(agentNode, hs.AgentServer(), nodes)
	rows := make([]api.Server, 0, len(nodes))
	for _, n := range nodes {
		name, ok := names[n.ID]
		if !ok {
			continue
		}
		rows = append(rows, api.Server{Name: name, Agent: n.ID == agentNode, State: n.State})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	setNodeStates(ctx, hs, rows)
	parts := make([]string, 0, len(rows))
	var hasBehind, hasFault bool
	for _, r := range rows {
		state := serverDoctorState(r.State)
		if state != "ready" {
			hasFault = true
			parts = append(parts, r.Name+" "+state+" ("+r.Node+")")
			continue
		}
		parts = append(parts, r.Name+" "+r.Node)
		switch r.Node {
		case "agent", "current":
		case "behind":
			hasBehind = true
		default:
			hasFault = true
		}
	}
	detail := strings.Join(parts, ", ")
	switch {
	case hasFault:
		return api.Check{Name: "servers", OK: false, Critical: true, Detail: detail}, true
	case hasBehind:
		return api.Check{Name: "servers", OK: false, Critical: false, Detail: detail}, true
	default:
		return api.Check{Name: "servers", OK: true, Critical: true, Detail: detail}, true
	}
}

func serverDoctorState(state string) string {
	switch state {
	case "ready", "down", "disconnected", "unknown":
		return state
	default:
		return "unknown"
	}
}
