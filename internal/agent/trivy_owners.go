package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/observation"
	"kedgr/internal/trivy"
)

type serverOwnership struct {
	Ownership trivy.Ownership
	Err       error
}

type ownershipRead struct {
	Servers  map[string]serverOwnership
	Gaps     []trivy.Gap
	Complete bool
}

var errServerOwnershipUnavailable = errors.New("server ownership unavailable")

// trivyOwnership builds per-server physical ownership from all healthy hosted
// environments and manager metadata without opening remote node connections or
// holding Host.claimsMu or deploy locks.
func (h *Host) trivyOwnership(ctx context.Context) ownershipRead {
	read := ownershipRead{Servers: map[string]serverOwnership{}}
	if h == nil || h.cluster == nil || h.cluster.shared.Engine == nil {
		return read
	}
	e := h.cluster.shared.Engine
	cl, hs := e.Cluster(), e.Hosts()
	if cl == nil || hs == nil {
		return read
	}

	agentServer := hs.AgentServer()
	registered := hs.RegisteredNodeIDs()
	agentNodeID, err := hs.NodeIDOf(ctx, agentServer)
	if err != nil || agentNodeID == "" || !manifest.ValidServerName(agentServer) {
		for _, id := range registered {
			read.Servers[id] = serverOwnership{
				Ownership: trivy.Ownership{NodeID: id, Owners: []trivy.Owner{}},
				Err:       errServerOwnershipUnavailable,
			}
		}
		return read
	}

	read.Complete = len(h.failed) == 0 && len(h.order) == len(h.ids)
	read.Servers[agentNodeID] = serverOwnership{
		Ownership: trivy.Ownership{Server: agentServer, NodeID: agentNodeID, Owners: []trivy.Owner{}},
	}

	var (
		nodes    []engine.Node
		names    map[string]string
		nodesErr error
	)
	nodes, nodesErr = cl.Nodes(ctx)
	if nodesErr == nil {
		var resolver *engine.Resolver
		if resolver, nodesErr = hs.ResolverOver(ctx, nodes); nodesErr == nil {
			names, nodesErr = resolver.Names(ctx)
		}
	}
	if nodesErr != nil {
		read.Complete = false
	}

	nameToNode := map[string]string{agentServer: agentNodeID}
	for id, name := range names {
		if name != "" {
			nameToNode[name] = id
		}
	}
	for _, nodeID := range registered {
		if nodeID == agentNodeID {
			continue
		}
		if nodesErr != nil {
			read.Servers[nodeID] = serverOwnership{
				Ownership: trivy.Ownership{NodeID: nodeID, Owners: []trivy.Owner{}},
				Err:       errServerOwnershipUnavailable,
			}
			continue
		}
		name, ok := names[nodeID]
		if !ok || !manifest.ValidServerName(name) {
			read.Complete = false
			read.Servers[nodeID] = serverOwnership{
				Ownership: trivy.Ownership{NodeID: nodeID, Owners: []trivy.Owner{}},
				Err:       errServerOwnershipUnavailable,
			}
			continue
		}
		read.Servers[nodeID] = serverOwnership{
			Ownership: trivy.Ownership{Server: name, NodeID: nodeID, Owners: []trivy.Owner{}},
		}
	}

	var swarmOwners []trivy.Owner
	composeByNode := map[string][]trivy.Owner{}
	for _, r := range h.order {
		scopeID := r.Config.ID()
		if h.failed[scopeID] != "" || r.deployment == nil || r.deployment.Store == nil {
			read.Complete = false
			continue
		}

		bindings, err := r.deployment.Store.Bindings(ctx, "")
		if err != nil {
			read.Complete = false
		} else {
			for _, b := range bindings {
				if b.ServiceID == "" || b.Name == "" {
					continue
				}
				w := trivy.Workload{
					Project:     scopeID.Project,
					Environment: scopeID.Environment,
					App:         b.App,
					Role:        b.Role,
					Kind:        "image",
				}
				live, err := cl.InspectService(ctx, b.Name)
				if err != nil {
					var status *engine.StatusError
					if errors.As(err, &status) && status.Code == 404 {
						continue
					}
					read.Complete = false
					read.Gaps = append(read.Gaps, trivy.Gap{Workload: w, Reason: "service inspection failed"})
					continue
				}
				var spec *struct{ Name string }
				if live.ID == "" || len(live.Spec) == 0 || json.Unmarshal(live.Spec, &spec) != nil || spec == nil || spec.Name == "" || spec.Name != b.Name {
					read.Complete = false
					read.Gaps = append(read.Gaps, trivy.Gap{Workload: w, Reason: "service inspection failed"})
					continue
				}
				if live.ID != b.ServiceID {
					continue
				}
				swarmOwners = append(swarmOwners, trivy.Owner{
					Workload:    w,
					ServiceID:   b.ServiceID,
					ServiceName: b.Name,
				})
			}
		}

		sites, err := r.deployment.AppliedComposeSites(ctx)
		if err != nil {
			read.Complete = false
			continue
		}
		for _, site := range sites {
			w := trivy.Workload{
				Project:     scopeID.Project,
				Environment: scopeID.Environment,
				App:         site.App,
				Kind:        "compose",
			}
			nodeID, gap := resolveComposePlacement(site.Where, w, agentNodeID, agentServer, nodes, nodesErr, nameToNode, read.Servers)
			if gap != nil {
				read.Gaps = append(read.Gaps, *gap)
				continue
			}
			composeByNode[nodeID] = append(composeByNode[nodeID], trivy.Owner{
				Workload:       w,
				ComposeProject: site.Project,
			})
		}
	}

	for nodeID, entry := range read.Servers {
		if entry.Err != nil {
			continue
		}
		owners := make([]trivy.Owner, 0, len(swarmOwners)+len(composeByNode[nodeID]))
		owners = append(owners, swarmOwners...)
		owners = append(owners, composeByNode[nodeID]...)
		slices.SortFunc(owners, compareOwner)
		entry.Ownership.Owners = owners
		if trivy.ValidateOwnership(entry.Ownership) != nil {
			entry.Err = errServerOwnershipUnavailable
			entry.Ownership.Owners = []trivy.Owner{}
			read.Complete = false
		}
		read.Servers[nodeID] = entry
	}
	slices.SortFunc(read.Gaps, compareGap)
	return read
}

func trivyTaskGaps(ctx context.Context, cl engine.Cluster, owners []trivy.Owner, servers map[string]serverOwnership) []trivy.Gap {
	byService := map[string][]trivy.Owner{}
	for _, owner := range owners {
		if owner.Workload.Kind == "image" && owner.ServiceID != "" {
			byService[owner.ServiceID] = append(byService[owner.ServiceID], owner)
		}
	}
	serviceIDs := make([]string, 0, len(byService))
	for id := range byService {
		serviceIDs = append(serviceIDs, id)
	}
	slices.Sort(serviceIDs)
	var gaps []trivy.Gap
	for _, id := range serviceIDs {
		addGap := func(nodeID, reason string) {
			for _, owner := range byService[id] {
				gaps = append(gaps, trivy.Gap{Workload: owner.Workload, NodeID: nodeID, Reason: reason})
			}
		}
		observation.Fold(engine.ObserveServiceTasks(ctx, id, engine.LiveService(cl)),
			func(tasks []engine.ServiceTask) struct{} {
				for _, task := range tasks {
					if _, registered := servers[task.NodeID]; task.State == "running" && !registered {
						addGap(task.NodeID, trivy.UnregisteredNode)
					}
				}
				return struct{}{}
			},
			func() struct{} { return struct{}{} },
			func(reason string) struct{} { addGap("", reason); return struct{}{} },
		)
	}
	slices.SortFunc(gaps, compareGap)
	return slices.CompactFunc(gaps, func(a, b trivy.Gap) bool { return compareGap(a, b) == 0 })
}

type placedTrivyOwner struct {
	NodeID string
	Owner  trivy.Owner
}

func changedTrivyOwnership(before, after ownershipRead) []trivy.Gap {
	owners := func(read ownershipRead) map[placedTrivyOwner]bool {
		set := map[placedTrivyOwner]bool{}
		for nodeID, entry := range read.Servers {
			if entry.Err != nil {
				continue
			}
			for _, owner := range entry.Ownership.Owners {
				set[placedTrivyOwner{NodeID: nodeID, Owner: owner}] = true
			}
		}
		return set
	}
	oldOwners, newOwners := owners(before), owners(after)
	var gaps []trivy.Gap
	for owner := range oldOwners {
		if !newOwners[owner] {
			gaps = append(gaps, trivy.Gap{Workload: owner.Owner.Workload, NodeID: owner.NodeID, Reason: "ownership changed"})
		}
	}
	for owner := range newOwners {
		if !oldOwners[owner] {
			gaps = append(gaps, trivy.Gap{Workload: owner.Owner.Workload, NodeID: owner.NodeID, Reason: "ownership changed"})
		}
	}
	slices.SortFunc(gaps, compareGap)
	return slices.CompactFunc(gaps, func(a, b trivy.Gap) bool { return compareGap(a, b) == 0 })
}

func resolveComposePlacement(
	where manifest.Where,
	w trivy.Workload,
	agentNodeID, agentServer string,
	nodes []engine.Node,
	nodesErr error,
	nameToNode map[string]string,
	servers map[string]serverOwnership,
) (string, *trivy.Gap) {
	switch target := where.(type) {
	case nil, manifest.Anywhere:
		return agentNodeID, nil
	case manifest.OnServer:
		if target.Server == agentServer {
			return agentNodeID, nil
		}
		if nodesErr != nil {
			return "", &trivy.Gap{Workload: w, Reason: "compose placement unavailable"}
		}
		nodeID, ok := nameToNode[target.Server]
		if !ok {
			return "", &trivy.Gap{Workload: w, Reason: "compose server unavailable"}
		}
		entry, registered := servers[nodeID]
		if !registered {
			return "", &trivy.Gap{Workload: w, NodeID: nodeID, Reason: "compose server unregistered"}
		}
		if entry.Err != nil {
			return "", &trivy.Gap{Workload: w, NodeID: nodeID, Reason: "server ownership unavailable"}
		}
		return nodeID, nil
	case manifest.OnLabels:
		if nodesErr != nil {
			return "", &trivy.Gap{Workload: w, Reason: "compose placement unavailable"}
		}
		// Single-server data-placement rule: a Compose app without OnServer can
		// only prove unique placement in a single-server cluster whose eligible
		// node matches every label.
		if len(nodes) != 1 {
			return "", &trivy.Gap{Workload: w, Reason: "ambiguous compose placement"}
		}
		n := nodes[0]
		if n.State != "ready" || n.Availability != "active" || !hasNodeLabels(n, target.Labels) {
			return "", &trivy.Gap{Workload: w, Reason: "ambiguous compose placement"}
		}
		entry, registered := servers[n.ID]
		if !registered {
			return "", &trivy.Gap{Workload: w, NodeID: n.ID, Reason: "compose server unregistered"}
		}
		if entry.Err != nil {
			return "", &trivy.Gap{Workload: w, NodeID: n.ID, Reason: "server ownership unavailable"}
		}
		return n.ID, nil
	default:
		return "", &trivy.Gap{Workload: w, Reason: "ambiguous compose placement"}
	}
}

func hasNodeLabels(n engine.Node, labels manifest.Labels) bool {
	for _, p := range labels.Pairs() {
		v, ok := n.Labels[p.Key]
		if !ok || !strings.EqualFold(v, p.Value) {
			return false
		}
	}
	return true
}

func compareWorkload(a, b trivy.Workload) int {
	return cmp.Or(
		cmp.Compare(a.Project, b.Project),
		cmp.Compare(a.Environment, b.Environment),
		cmp.Compare(a.App, b.App),
		cmp.Compare(a.Role, b.Role),
		cmp.Compare(a.Kind, b.Kind),
	)
}

func compareOwner(a, b trivy.Owner) int {
	return cmp.Or(
		compareWorkload(a.Workload, b.Workload),
		cmp.Compare(a.ServiceID, b.ServiceID),
		cmp.Compare(a.ServiceName, b.ServiceName),
		cmp.Compare(a.ComposeProject, b.ComposeProject),
	)
}

func compareGap(a, b trivy.Gap) int {
	return cmp.Or(
		compareWorkload(a.Workload, b.Workload),
		cmp.Compare(a.NodeID, b.NodeID),
		cmp.Compare(a.Reason, b.Reason),
	)
}

// observeHistoricalService reports the tasks that may still run for a former owner's recorded service. A deleted service
// can leave running tasks, so its 404 only selects the reader that lists them.
func observeHistoricalService(ctx context.Context, cl engine.Cluster, owner trivy.Owner) observation.Observation[[]engine.ServiceTask] {
	live, err := cl.InspectService(ctx, owner.ServiceID)
	var status *engine.StatusError
	switch {
	case err == nil && live.ID == owner.ServiceID:
		return engine.ObserveServiceTasks(ctx, owner.ServiceID, engine.LiveService(cl))
	case errors.As(err, &status) && status.Code == 404:
		return engine.ObserveServiceTasks(ctx, owner.ServiceID, engine.RemovedService(cl))
	}
	return observation.Unknown[[]engine.ServiceTask](trivy.RetirementUnconfirmed)
}

// retirementEvidence observes, independently of the scan ownership filter, whether anything still runs for each previously
// assessed workload that no longer has an owner. Historical owners are never added to a scanner's current authority.
func (c *trivyCollector) retirementEvidence(ctx context.Context, previous trivy.Checkpoint, owners []trivy.Owner, read ownershipRead) map[trivy.Workload]observation.Observation[struct{}] {
	type presence = observation.Observation[struct{}]
	unconfirmed := observation.Unknown[struct{}](trivy.RetirementUnconfirmed)
	type listing struct {
		containers []engine.InventoryContainer
		valid      bool
	}
	listings := map[string]listing{}
	eng := c.host.cluster.shared.Engine
	resolver := eng.Hosts().Resolver()
	budget := c.remoteBudget
	if budget <= 0 {
		budget = trivyRemoteBudget
	}
	observeService := func(owner trivy.Owner) presence {
		return observation.Fold(observeHistoricalService(ctx, eng.Cluster(), owner),
			func([]engine.ServiceTask) presence { return observation.Seen(struct{}{}) },
			observation.ProvenAbsent[struct{}],
			observation.Unknown[struct{}],
		)
	}
	observeCompose := func(owner trivy.Owner, role string) presence {
		if len(read.Servers) == 0 {
			return unconfirmed
		}
		for nodeID, entry := range read.Servers {
			if entry.Err != nil || entry.Ownership.Server == "" {
				return unconfirmed
			}
			raw, ok := listings[nodeID]
			if !ok {
				reqCtx, cancel := context.WithTimeout(ctx, budget)
				host, err := resolver.Host(reqCtx, entry.Ownership.Server)
				if err == nil {
					raw.containers, err = host.InventoryContainers(reqCtx)
				}
				raw.valid = err == nil && raw.containers != nil && reqCtx.Err() == nil
				cancel()
				listings[nodeID] = raw
			}
			if !raw.valid {
				return unconfirmed
			}
			for _, container := range raw.containers {
				if container.ID == "" || !knownContainerState(container.State) {
					return unconfirmed
				}
				if container.Labels["com.docker.compose.project"] != owner.ComposeProject {
					continue
				}
				switch found := container.Labels["com.docker.compose.service"]; {
				case found == "":
					return unconfirmed
				case found == role && !terminalContainerState(container.State):
					return observation.Seen(struct{}{})
				}
			}
		}
		return observation.ProvenAbsent[struct{}]()
	}

	out := map[trivy.Workload]presence{}
	for _, a := range previous.Assessments {
		if slices.ContainsFunc(owners, func(o trivy.Owner) bool { return trivyOwnerMatches(o.Workload, a.Workload) }) {
			continue
		}
		evidence := unconfirmed
		if read.Complete && ctx.Err() == nil {
			for _, o := range a.LastOwners {
				if o.Workload.Kind == "image" {
					evidence = observeService(o)
				} else {
					evidence = observeCompose(o, a.Workload.Role)
				}
				if !observation.Fold(evidence, func(struct{}) bool { return false }, func() bool { return true }, func(string) bool { return false }) {
					break
				}
			}
		}
		if ctx.Err() != nil {
			evidence = unconfirmed
		}
		out[a.Workload] = evidence
	}
	return out
}

// The states follow Docker v28.5.2's api/types/container/state.go (ContainerState). Only terminal states prove absence;
// unknown states prove neither presence nor absence.
func knownContainerState(state string) bool {
	switch state {
	case "created", "running", "paused", "restarting", "removing", "exited", "dead":
		return true
	}
	return false
}

func terminalContainerState(state string) bool {
	return state == "exited" || state == "dead"
}

func trivyOwnerMatches(owner, workload trivy.Workload) bool {
	return owner.Project == workload.Project && owner.Environment == workload.Environment && owner.App == workload.App && owner.Kind == workload.Kind && (owner.Role == workload.Role || (owner.Kind == "compose" && owner.Role == ""))
}
