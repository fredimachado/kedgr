package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

const (
	serverOpUsage          = "usage: kedgr agent server-op <drain|activate|remove> NAME LOGIN [--timeout D] [--dry-run]"
	serverOpDefaultTimeout = 10 * time.Minute
	serverOpPollInterval   = 500 * time.Millisecond
	serverOpMutationBudget = 30 * time.Second
)

// serverOpName matches any server name ServerNames can produce (kedgr.server label, hostname or node ID/prefix).
var serverOpName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

type serverOpOptions struct {
	action  string
	name    string
	login   string
	timeout time.Duration
	dryRun  bool
}

type serverOpCluster interface {
	Nodes(ctx context.Context) ([]engine.Node, error)
	InspectNode(ctx context.Context, id string) (engine.NodeSnapshot, error)
	UpdateNode(ctx context.Context, id string, version uint64, spec json.RawMessage) error
	RemoveNode(ctx context.Context, id string) error
	InventoryServices(ctx context.Context) ([]engine.InventoryService, error)
	InspectService(ctx context.Context, id string) (engine.ServiceSnapshot, error)
	ServiceTasks(ctx context.Context, serviceID string) ([]engine.ServiceTask, error)
}

type serverOpHosts interface {
	AgentServer() string
	ServerOf(ctx context.Context, nodeID string) (string, error)
	Host(ctx context.Context, server string) (engine.Host, error)
}

type serverOpDeps struct {
	agentServer       string
	environments      []agent.Hosted
	cluster           serverOpCluster
	hosts             serverOpHosts
	appliedPlacements func(ctx context.Context, stateDir string, id scope.ID) (state.AppliedPlacementsReply, error)
	hostedBindings    func(ctx context.Context, stateDir string, id scope.ID) ([]state.Binding, error)
	journal           func(ctx context.Context, line string) error
	now               func() time.Time
	sleep             func(ctx context.Context, d time.Duration) error
}

func parseServerOpArgs(args []string) (serverOpOptions, bool) {
	var opts serverOpOptions
	var positional []string
	var timeoutSet, dryRunSet bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return serverOpOptions{}, false
		}
		switch arg {
		case "--dry-run":
			if dryRunSet {
				return serverOpOptions{}, false
			}
			opts.dryRun, dryRunSet = true, true
		case "--timeout":
			if timeoutSet || i+1 >= len(args) {
				return serverOpOptions{}, false
			}
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil || d <= 0 {
				return serverOpOptions{}, false
			}
			opts.timeout, timeoutSet = d, true
		default:
			if strings.HasPrefix(arg, "-") {
				return serverOpOptions{}, false
			}
			positional = append(positional, arg)
		}
	}
	if len(positional) != 3 {
		return serverOpOptions{}, false
	}
	opts.action, opts.name, opts.login = positional[0], positional[1], positional[2]
	switch opts.action {
	case "drain":
		if !timeoutSet {
			opts.timeout = serverOpDefaultTimeout
		}
	case "activate", "remove":
		if timeoutSet {
			return serverOpOptions{}, false
		}
	default:
		return serverOpOptions{}, false
	}
	if !serverOpName.MatchString(opts.name) || !setup.ValidLogin(opts.login) {
		return serverOpOptions{}, false
	}
	return opts, true
}

func runServerOp(args []string, out, errout io.Writer) (code int) {
	opts, ok := parseServerOpArgs(args)
	if !ok {
		fmt.Fprintln(errout, serverOpUsage)
		return 2
	}
	if code := asAgentUser("server-op", errout); code != 0 {
		return code
	}
	f, err := agent.LoadFile("/etc/kedgr/agent.json")
	if err == nil {
		err = f.ValidateResolved(agent.ResolveLocal)
	}
	if err != nil {
		fmt.Fprintln(errout, "server-op: cannot load the installed agent configuration")
		return 1
	}
	serverName, err := f.ServerName()
	if err != nil {
		fmt.Fprintln(errout, "server-op: cannot read the agent's server name")
		return 1
	}
	ctx, stop := commandContextFor(os.Interrupt, syscall.SIGTERM)
	defer finishInterrupt(ctx, stop, &code)
	eng, err := agentEngine(ctx, f, serverName, agent.ReadServers)
	if err != nil {
		fmt.Fprintln(errout, "server-op: cannot read registered servers")
		return 1
	}
	deps := serverOpDeps{
		agentServer:       serverName,
		environments:      f.Environments,
		cluster:           eng.Cluster(),
		hosts:             eng.Hosts(),
		appliedPlacements: readHostedAppliedPlacements,
		hostedBindings:    state.HostedBindings,
		journal:           writeServerJournal,
		now:               time.Now,
		sleep:             sleepWithTimer,
	}
	return execServerOp(ctx, opts, deps, out, errout)
}

func readHostedAppliedPlacements(ctx context.Context, stateDir string, id scope.ID) (state.AppliedPlacementsReply, error) {
	// Every configured hosted environment initializes state.db when kedgr.service starts; a missing or unreadable
	// state.db cannot be distinguished from an unmounted volume and must fail closed.
	return state.AppliedPlacements(ctx, stateDir, id)
}

func writeServerJournal(ctx context.Context, line string) error {
	return exec.CommandContext(ctx, "logger", "-t", "kedgr-server", "--", line).Run()
}

func sleepWithTimer(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parseServerOpRemovedNode extracts the validated Swarm node ID from server-op remove's stdout line.
func parseServerOpRemovedNode(stdout, name string) (string, bool) {
	line := strings.TrimSpace(stdout)
	rest, ok := strings.CutPrefix(line, "removed "+name+" node ")
	if !ok || !state.ValidNodeID(rest) {
		return "", false
	}
	return rest, true
}

func execServerOp(ctx context.Context, opts serverOpOptions, deps serverOpDeps, out, errout io.Writer) int {
	agentHost, err := deps.hosts.Host(ctx, deps.agentServer)
	if err != nil {
		fmt.Fprintln(errout, "server-op: cannot reach the agent's Docker daemon")
		return 1
	}
	agentNodeID, err := agentHost.NodeID(ctx)
	if err != nil || agentNodeID == "" {
		fmt.Fprintln(errout, "server-op: cannot read the agent's Swarm node")
		return 1
	}
	nodes, err := deps.cluster.Nodes(ctx)
	if err != nil {
		fmt.Fprintln(errout, "server-op: cannot list Swarm nodes")
		return 1
	}
	names := engine.ServerNames(agentNodeID, deps.agentServer, nodes)
	var target engine.Node
	found := false
	for _, n := range nodes {
		if names[n.ID] == opts.name {
			target, found = n, true
			break
		}
	}
	if !found {
		fmt.Fprintf(errout, "unknown server %s\n", opts.name)
		return 1
	}
	envs := slices.Clone(deps.environments)
	slices.SortFunc(envs, func(a, b agent.Hosted) int {
		if c := cmp.Compare(a.Project, b.Project); c != 0 {
			return c
		}
		return cmp.Compare(a.Environment, b.Environment)
	})

	switch opts.action {
	case "activate":
		return execServerActivate(ctx, opts, deps, target, out, errout)
	case "remove":
		return execServerRemove(ctx, opts, deps, agentNodeID, target, envs, out, errout)
	case "drain":
		return execServerDrain(ctx, opts, deps, agentNodeID, target, nodes, names, envs, out, errout)
	}
	fmt.Fprintln(errout, serverOpUsage)
	return 2
}

func execServerActivate(ctx context.Context, opts serverOpOptions, deps serverOpDeps, target engine.Node, out, errout io.Writer) int {
	if target.Availability != "drain" {
		fmt.Fprintf(out, "%s is not drained\n", opts.name)
		return 0
	}
	if opts.dryRun {
		fmt.Fprintf(out, "would activate %s\n", opts.name)
		return 0
	}
	if err := updateNodeAvailability(ctx, deps.cluster, target.ID, "active"); err != nil {
		fmt.Fprintln(errout, "server-op: cannot update Swarm node availability")
		return 1
	}
	logServerOp(ctx, deps.journal, "activate", opts.name, target.ID, opts.login)
	fmt.Fprintf(out, "activated %s\n", opts.name)
	return 0
}

func execServerRemove(ctx context.Context, opts serverOpOptions, deps serverOpDeps, agentNodeID string, target engine.Node, envs []agent.Hosted, out, errout io.Writer) int {
	if target.ID == agentNodeID || opts.name == deps.agentServer {
		fmt.Fprintf(errout, "%s is the agent's server\n", opts.name)
		return 1
	}
	if target.State == "ready" {
		fmt.Fprintf(errout, "%s is ready; drain it and stop it, or use setup --leave\n", opts.name)
		return 1
	}
	if target.State != "down" {
		fmt.Fprintf(errout, "%s is not down; drain it and stop it, or use setup --leave\n", opts.name)
		return 1
	}
	for _, env := range envs {
		id := scope.ID{Project: env.Project, Environment: env.Environment}
		reply, err := deps.appliedPlacements(ctx, env.StateDir, id)
		if err != nil {
			fmt.Fprintf(errout, "server-op: cannot read applied placements for %s/%s\n", env.Project, env.Environment)
			return 1
		}
		for _, r := range reply.Retained {
			if r.Server == opts.name {
				fmt.Fprintf(errout, "app %s/%s/%s kept its data on %s; remove its volumes or deploy it there first\n", env.Project, env.Environment, r.App, opts.name)
				return 1
			}
		}
		for _, app := range reply.Apps {
			if app.HasData && !app.Pinned {
				fmt.Fprintf(errout, "app %s/%s/%s has data and names no server; set placement.server before draining a server\n", env.Project, env.Environment, app.App)
				return 1
			}
			if slices.Contains(app.Servers, opts.name) {
				fmt.Fprintf(errout, "app %s/%s/%s is placed on %s; move it first\n", env.Project, env.Environment, app.App, opts.name)
				return 1
			}
		}
	}
	if opts.dryRun {
		fmt.Fprintf(out, "would remove %s node %s\n", opts.name, target.ID)
		return 0
	}
	rmCtx, cancel := context.WithTimeout(ctx, serverOpMutationBudget)
	defer cancel()
	if err := deps.cluster.RemoveNode(rmCtx, target.ID); err != nil {
		fmt.Fprintln(errout, "server-op: cannot remove Swarm node")
		return 1
	}
	logServerOp(ctx, deps.journal, "remove", opts.name, target.ID, opts.login)
	fmt.Fprintf(out, "removed %s node %s\n", opts.name, target.ID)
	return 0
}

func execServerDrain(ctx context.Context, opts serverOpOptions, deps serverOpDeps, agentNodeID string, target engine.Node, nodes []engine.Node, names map[string]string, envs []agent.Hosted, out, errout io.Writer) int {
	if target.ID == agentNodeID || opts.name == deps.agentServer {
		fmt.Fprintf(errout, "%s is the agent's server\n", opts.name)
		return 1
	}
	roleUptimes := map[string]time.Duration{}
	bound := map[string]movedService{} // by service ID
	for _, env := range envs {
		id := scope.ID{Project: env.Project, Environment: env.Environment}
		reply, err := deps.appliedPlacements(ctx, env.StateDir, id)
		if err != nil {
			fmt.Fprintf(errout, "server-op: cannot read applied placements for %s/%s\n", env.Project, env.Environment)
			return 1
		}
		bindings, err := deps.hostedBindings(ctx, env.StateDir, id)
		if err != nil {
			fmt.Fprintf(errout, "server-op: cannot read service bindings for %s/%s\n", env.Project, env.Environment)
			return 1
		}
		for _, b := range bindings {
			bound[b.ServiceID] = movedService{project: env.Project, env: env.Environment, app: b.App, role: b.Role, validIdentity: true}
		}
		for _, r := range reply.Retained {
			if r.Server == opts.name {
				fmt.Fprintf(errout, "app %s/%s/%s kept its data on %s; remove its volumes or deploy it there first\n", env.Project, env.Environment, r.App, opts.name)
				return 1
			}
		}
		for _, app := range reply.Apps {
			if app.HasData && !app.Pinned {
				fmt.Fprintf(errout, "app %s/%s/%s has data and names no server; set placement.server before draining a server\n", env.Project, env.Environment, app.App)
				return 1
			}
			if slices.Contains(app.DataServers, opts.name) {
				fmt.Fprintf(errout, "app %s/%s/%s has data on %s\n", env.Project, env.Environment, app.App, opts.name)
				return 1
			}
			for _, role := range app.Roles {
				roleUptimes[env.Project+"/"+env.Environment+"/"+app.App+"/"+role.Role] = role.Uptime
				if roleMatchesTarget(role, target, opts.name) && !hasOtherEligibleMatch(role, target.ID, nodes, names) {
					fmt.Fprintf(errout, "app %s/%s/%s role %s: no other ready, active server matches its placement\n", env.Project, env.Environment, app.App, role.Role)
					return 1
				}
			}
		}
	}
	if opts.dryRun {
		fmt.Fprintf(out, "would drain %s\n", opts.name)
		return 0
	}
	alreadyDrained := target.Availability == "drain"
	moved, err := collectMovedServices(ctx, deps.cluster, target, alreadyDrained, bound, roleUptimes)
	if err != nil {
		if alreadyDrained {
			fmt.Fprintf(errout, "drained %s, but moved tasks could not be confirmed ready elsewhere\n", opts.name)
			return 1
		}
		fmt.Fprintln(errout, "server-op: cannot list Swarm services")
		return 1
	}
	if !alreadyDrained {
		if err := updateNodeAvailability(ctx, deps.cluster, target.ID, "drain"); err != nil {
			fmt.Fprintln(errout, "server-op: cannot update Swarm node availability")
			return 1
		}
	}
	logServerOp(ctx, deps.journal, "drain", opts.name, target.ID, opts.login)
	if err := waitMovedServicesReady(ctx, opts, deps, target.ID, moved); err != nil {
		fmt.Fprintln(errout, err.Error())
		return 1
	}
	fmt.Fprintf(out, "drained %s; every moved task is ready elsewhere\n", opts.name)
	return 0
}

func logServerOp(ctx context.Context, journal func(context.Context, string) error, action, name, nodeID, login string) {
	if journal == nil {
		return
	}
	line := fmt.Sprintf("server %s %s node %s by %s", action, name, nodeID, login)
	_ = journal(ctx, line) //nolint:errcheck // The Swarm node mutation already succeeded; journal logging is best-effort.
}

func updateNodeAvailability(ctx context.Context, cluster serverOpCluster, nodeID, availability string) error {
	for attempt := range 2 {
		snap, err := cluster.InspectNode(ctx, nodeID)
		if err != nil {
			return err
		}
		next, err := engine.SetNodeAvailability(snap.Spec, availability)
		if err != nil {
			return err
		}
		upCtx, cancel := context.WithTimeout(ctx, serverOpMutationBudget)
		err = cluster.UpdateNode(upCtx, snap.ID, snap.Version, next)
		cancel()
		if err == nil || !errors.Is(err, engine.ErrNodeVersionConflict) || attempt == 1 {
			return err
		}
	}
	return engine.ErrNodeVersionConflict
}

func nodeLabelMatches(n engine.Node, key, value string) bool {
	v, ok := n.Labels[key]
	return ok && strings.EqualFold(v, value)
}

func nodeHasLabels(n engine.Node, labels map[string]string) bool {
	for k, v := range labels {
		if !nodeLabelMatches(n, k, v) {
			return false
		}
	}
	return true
}

func roleMatchesTarget(role state.AppliedRolePlacement, target engine.Node, targetName string) bool {
	if role.Server != "" {
		return strings.EqualFold(role.Server, targetName) || nodeLabelMatches(target, "kedgr.server", role.Server)
	}
	return nodeHasLabels(target, role.Labels)
}

func hasOtherEligibleMatch(role state.AppliedRolePlacement, excludeNodeID string, nodes []engine.Node, names map[string]string) bool {
	for _, n := range nodes {
		if n.ID == excludeNodeID || n.State != "ready" || n.Availability != "active" {
			continue
		}
		if role.Server != "" {
			if names[n.ID] == role.Server && nodeLabelMatches(n, "kedgr.server", role.Server) {
				return true
			}
			continue
		}
		if nodeHasLabels(n, role.Labels) {
			return true
		}
	}
	return false
}

type movedService struct {
	serviceID     string
	project       string
	env           string
	app           string
	role          string
	validIdentity bool
	global        bool
	uptime        time.Duration
	lastServerErr *engine.ServerError
}

func isKedgrLabelledService(labels map[string]string) bool {
	for _, key := range []string{scope.LabelProject, scope.LabelEnvironment, "kedgr.app", "kedgr.role"} {
		if _, ok := labels[key]; ok {
			return true
		}
	}
	return false
}

func validMovedServiceIdentity(project, env, app, role string) bool {
	return scope.ValidProject(project) &&
		scope.ValidEnvironment(env) &&
		(scope.ID{Project: project, Environment: env}).CheckLength() == nil &&
		manifest.ValidAppName(app) &&
		manifest.ValidAppName(role)
}

// nodeSatisfiesConstraints reports whether target could run a service carrying Swarm placement constraints.
// Label constraints evaluate only against target's actual labels; any constraint syntax that cannot be proven
// to exclude target is treated conservatively as satisfied.
func nodeSatisfiesConstraints(target engine.Node, constraints []string) bool {
	for _, raw := range constraints {
		var lhs, rhs string
		var negate bool
		if l, r, ok := strings.Cut(raw, "=="); ok {
			lhs, rhs = strings.TrimSpace(l), strings.TrimSpace(r)
		} else if l, r, ok := strings.Cut(raw, "!="); ok {
			lhs, rhs, negate = strings.TrimSpace(l), strings.TrimSpace(r), true
		} else {
			continue
		}
		var matched bool
		switch {
		case strings.HasPrefix(lhs, "node.labels."):
			key := strings.TrimPrefix(lhs, "node.labels.")
			matched = nodeLabelMatches(target, key, rhs)
		case lhs == "node.role":
			matched = strings.EqualFold(target.Role, rhs)
		case lhs == "node.hostname":
			matched = strings.EqualFold(target.Hostname, rhs)
		case lhs == "node.id":
			matched = target.ID == rhs
		default:
			continue
		}
		if negate {
			matched = !matched
		}
		if !matched {
			return false
		}
	}
	return true
}

// collectMovedServices lists the services the drain of target waits for: those with a Kedgr label, and those bound holds by
// their exact service ID, since an adopted service has no labels until its first deploy, restart or scale. Valid labels name
// the service; without them its binding does.
func collectMovedServices(ctx context.Context, cluster serverOpCluster, target engine.Node, alreadyDrained bool, bound map[string]movedService, roleUptimes map[string]time.Duration) ([]movedService, error) {
	services, err := cluster.InventoryServices(ctx)
	if err != nil {
		return nil, err
	}
	var moved []movedService
	for _, svc := range services {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(svc.Spec, &raw); err != nil || raw == nil {
			return nil, fmt.Errorf("cannot decode service spec for %s", svc.ID)
		}
		var meta struct {
			Labels map[string]string
		}
		if err := json.Unmarshal(svc.Spec, &meta); err != nil {
			return nil, fmt.Errorf("cannot decode service labels for %s", svc.ID)
		}
		ms := movedService{
			project: meta.Labels[scope.LabelProject],
			env:     meta.Labels[scope.LabelEnvironment],
			app:     meta.Labels["kedgr.app"],
			role:    meta.Labels["kedgr.role"],
		}
		ms.validIdentity = validMovedServiceIdentity(ms.project, ms.env, ms.app, ms.role)
		if !ms.validIdentity {
			b, ok := bound[svc.ID]
			if !ok && !isKedgrLabelledService(meta.Labels) {
				continue
			}
			ms = b
		}
		var parsed struct {
			Mode struct {
				Global *struct{}
			}
			TaskTemplate struct {
				Placement struct {
					Constraints []string
				}
			}
		}
		if err := json.Unmarshal(svc.Spec, &parsed); err != nil {
			return nil, fmt.Errorf("cannot decode service placement for %s", svc.ID)
		}
		if alreadyDrained {
			// On a node that is already drained, task history may have been pruned; check every Kedgr service whose
			// placement constraints target satisfies (meaning it could have run there).
			if !nodeSatisfiesConstraints(target, parsed.TaskTemplate.Placement.Constraints) {
				continue
			}
		} else {
			tasks, err := cluster.ServiceTasks(ctx, svc.ID)
			if err != nil {
				return nil, err
			}
			runningHere := false
			for _, t := range tasks {
				if t.NodeID == target.ID && t.State == "running" {
					runningHere = true
					break
				}
			}
			if !runningHere {
				continue
			}
		}
		ms.serviceID, ms.global = svc.ID, parsed.Mode.Global != nil
		if ms.validIdentity {
			if configured := roleUptimes[ms.project+"/"+ms.env+"/"+ms.app+"/"+ms.role]; configured > 0 {
				if retained, err := deploy.RetainedUptime(configured, svc.Spec); err == nil {
					ms.uptime = retained
				}
			}
		}
		moved = append(moved, ms)
	}
	slices.SortFunc(moved, func(a, b movedService) int {
		if c := cmp.Compare(a.project, b.project); c != 0 {
			return c
		}
		if c := cmp.Compare(a.env, b.env); c != 0 {
			return c
		}
		if c := cmp.Compare(a.app, b.app); c != 0 {
			return c
		}
		if c := cmp.Compare(a.role, b.role); c != 0 {
			return c
		}
		return cmp.Compare(a.serviceID, b.serviceID)
	})
	return moved, nil
}

type serverOpHealthReader struct {
	hosts       serverOpHosts
	agentServer string
}

func (r serverOpHealthReader) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	server, err := r.hosts.ServerOf(ctx, t.NodeID)
	if err != nil {
		return "", err
	}
	h, err := r.hosts.Host(ctx, server)
	if err != nil {
		return "", err
	}
	health, err := h.InspectContainerHealth(ctx, t.ContainerID)
	if err != nil && server != r.agentServer && errors.Is(err, engine.ErrTransport) {
		return "", &engine.ServerError{Server: server, Fault: engine.ServerUnreachable}
	}
	return health, err
}

func waitMovedServicesReady(ctx context.Context, opts serverOpOptions, deps serverOpDeps, drainedNodeID string, moved []movedService) error {
	if len(moved) == 0 {
		return nil
	}
	hr := serverOpHealthReader{hosts: deps.hosts, agentServer: deps.agentServer}
	deadline := deps.now().Add(opts.timeout)
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	timeoutErr := func(ms movedService) error {
		var msg string
		if ms.validIdentity {
			msg = fmt.Sprintf("drained %s, but %s/%s/%s role %s is not confirmed ready elsewhere after %s", opts.name, ms.project, ms.env, ms.app, ms.role, opts.timeout)
		} else {
			msg = fmt.Sprintf("drained %s, but a moved service is not confirmed ready elsewhere after %s", opts.name, opts.timeout)
		}
		if ms.lastServerErr != nil {
			msg += "; " + ms.lastServerErr.Error()
		}
		return errors.New(msg)
	}
	for {
		now := deps.now()
		firstUnready := -1
		var earliestNext time.Time
		for i := range moved {
			ready, next := checkMovedServiceReady(waitCtx, deps.cluster, hr, drainedNodeID, &moved[i], now)
			if !ready && firstUnready < 0 {
				firstUnready = i
			}
			if !next.IsZero() && (earliestNext.IsZero() || next.Before(earliestNext)) {
				earliestNext = next
			}
		}
		expired := !deps.now().Before(deadline) || waitCtx.Err() != nil
		if firstUnready < 0 && !expired {
			return nil
		}
		if expired {
			idx := firstUnready
			if idx < 0 {
				idx = 0
			}
			return timeoutErr(moved[idx])
		}
		wait := serverOpPollInterval
		if !earliestNext.IsZero() {
			if d := earliestNext.Sub(deps.now()); d > 0 && d < wait {
				wait = d
			}
		}
		if rem := deadline.Sub(deps.now()); rem < wait {
			wait = rem
		}
		if wait > 0 {
			if err := deps.sleep(waitCtx, wait); err != nil {
				return timeoutErr(moved[firstUnready])
			}
		}
	}
}

func checkMovedServiceReady(ctx context.Context, cluster serverOpCluster, hr deploy.TaskHealthReader, drainedNodeID string, ms *movedService, now time.Time) (bool, time.Time) {
	ms.lastServerErr = nil
	snap, err := cluster.InspectService(ctx, ms.serviceID)
	if err != nil {
		var status *engine.StatusError
		if errors.As(err, &status) && status.Code == http.StatusNotFound {
			return true, time.Time{}
		}
		return false, time.Time{}
	}
	desired, err := deploy.ServiceDesiredTasks(snap)
	if err != nil {
		return false, time.Time{}
	}
	if !ms.global && desired == 0 {
		return true, time.Time{}
	}
	tasks, err := cluster.ServiceTasks(ctx, ms.serviceID)
	if err != nil {
		return false, time.Time{}
	}
	readySlots := map[uint64]bool{}
	readyNodes := map[string]bool{}
	var earliestNext time.Time
	for _, t := range tasks {
		if t.NodeID == "" || t.NodeID == drainedNodeID {
			continue
		}
		ready, next, err := deploy.TaskReady(ctx, hr, t, ms.global, ms.uptime, now)
		if err != nil {
			var se *engine.ServerError
			if errors.As(err, &se) && ms.lastServerErr == nil {
				ms.lastServerErr = se
			}
			continue
		}
		if ready {
			if ms.global {
				readyNodes[t.NodeID] = true
			} else {
				readySlots[t.Slot] = true
			}
		} else if !next.IsZero() && (earliestNext.IsZero() || next.Before(earliestNext)) {
			earliestNext = next
		}
	}
	if ms.global {
		return desired > 0 && len(readyNodes) >= desired, earliestNext
	}
	return len(readySlots) >= desired, earliestNext
}
