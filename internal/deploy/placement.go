package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"

	"kedgr/internal/dockername"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// nodeLister is the Swarm manager's node list, which the placement check reads. engine.Cluster has it.
type nodeLister interface {
	Nodes(ctx context.Context) ([]engine.Node, error)
}

var _ nodeLister = engine.Cluster(nil)

// errPlacementCheck is a placement check that could not read the cluster or name what it found.
var errPlacementCheck = reason.Fixed(reason.PlacementCheckFailed)

// placementFailure is errPlacementCheck with its cause, which only the logs and diagnostics read.
type placementFailure struct{ cause error }

func (e placementFailure) Error() string   { return errPlacementCheck.Text() }
func (e placementFailure) Unwrap() []error { return []error{errPlacementCheck, e.cause} }

var placementName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// serverLookup names the servers of one node list and finds their Hosts.
type serverLookup interface {
	// names is the server of each node of the list, by node ID.
	names(ctx context.Context) (map[string]string, error)
	host(ctx context.Context, server string) (Host, error)
}

// lookupOver is a Hosts whose lookups can run over a node list the caller read, so they list no nodes themselves. The
// engine's Hosts has it.
type lookupOver interface {
	over(ctx context.Context, nodes []engine.Node) (serverLookup, error)
}

func (hs engineHosts) over(ctx context.Context, nodes []engine.Node) (serverLookup, error) {
	r, err := hs.ResolverOver(ctx, nodes)
	if err != nil {
		return nil, err
	}
	return resolverLookup{r}, nil
}

type resolverLookup struct{ r *engine.Resolver }

func (l resolverLookup) names(ctx context.Context) (map[string]string, error) { return l.r.Names(ctx) }
func (l resolverLookup) host(ctx context.Context, server string) (Host, error) {
	h, err := l.r.Host(ctx, server)
	if err != nil {
		return nil, err
	}
	return h, nil
}

// hostsLookup is the lookup of a Hosts without lookupOver, such as OneServer: it names each node of the list through
// ServerOf.
type hostsLookup struct {
	hs    Hosts
	nodes []engine.Node
}

func (l hostsLookup) names(ctx context.Context) (map[string]string, error) {
	names := map[string]string{}
	for _, n := range l.nodes {
		name, err := l.hs.ServerOf(ctx, n.ID)
		var unknown *engine.UnknownNodeError
		switch {
		case errors.As(err, &unknown):
		case err != nil:
			return nil, err
		default:
			names[n.ID] = name
		}
	}
	return names, nil
}
func (l hostsLookup) host(ctx context.Context, server string) (Host, error) {
	return l.hs.Host(ctx, server)
}

// hostAnswer is one server's Host lookup, a failure included.
type hostAnswer struct {
	h   Host
	err error
}

// placementView is the cluster as one placement check sees it, built from one read of its node list: each node's
// server, each server's node, and each server's Host, looked up at most once and reused.
type placementView struct {
	nodes  []engine.Node
	server map[string]string      // by node ID
	node   map[string]engine.Node // by server
	agent  string
	lookup serverLookup
	hosts  map[string]hostAnswer
}

// viewPlacement reads the cluster for one placement check.
// fallbackNodeID is the node ID of the one node a test engine without a node list stands for. It has a Swarm node ID's
// form, so the state records the images that node acquires.
const fallbackNodeID = "kedgrtestnode000000000000"

func (c *Controller) viewPlacement(ctx context.Context, hs Hosts) (placementView, error) {
	agent := hs.AgentServer()
	pc := placementView{agent: agent, hosts: map[string]hostAnswer{}, node: map[string]engine.Node{}}
	lister, ok := c.engine().(nodeLister)
	if !ok {
		// This fallback exists only for test engines: engine.Cluster lists its nodes. An engine without the list is read as
		// a cluster of one node, the agent's server, labelled as LabelOwnNode labels it.
		pc.nodes = []engine.Node{{ID: fallbackNodeID, State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": agent}}}
		pc.server = map[string]string{fallbackNodeID: agent}
		pc.lookup = hostsLookup{hs: hs}
	} else {
		var err error
		if pc.nodes, err = lister.Nodes(ctx); err != nil {
			return placementView{}, placementFailure{err}
		}
		if o, ok := hs.(lookupOver); ok {
			pc.lookup, err = o.over(ctx, pc.nodes)
		} else {
			pc.lookup = hostsLookup{hs: hs, nodes: pc.nodes}
		}
		if err != nil {
			return placementView{}, placementFailure{err}
		}
		if pc.server, err = pc.lookup.names(ctx); err != nil {
			return placementView{}, placementFailure{err}
		}
	}
	for _, n := range pc.nodes {
		if name, ok := pc.server[n.ID]; ok {
			pc.node[name] = n
		}
	}
	return pc, nil
}

// servers names the servers of the view's nodes, sorted.
func (pc placementView) servers() []string {
	return slices.Sorted(func(yield func(string) bool) {
		for _, n := range pc.nodes {
			if name, ok := pc.server[n.ID]; ok && !yield(name) {
				return
			}
		}
	})
}

// host is the server's Host, looked up once per check.
func (pc placementView) host(ctx context.Context, server string) (Host, error) {
	a, ok := pc.hosts[server]
	if !ok {
		a.h, a.err = pc.lookup.host(ctx, server)
		pc.hosts[server] = a
	}
	return a.h, a.err
}

// checkPlacement refuses a deploy of apps whose placement the cluster cannot meet, before the deploy changes anything. It
// reads the cluster's node list once and looks each server's Host up at most once. A node is eligible when it is ready
// and active. With two or more nodes, data must name its server: a Compose app, or an image role that mounts a volume,
// placed anywhere or by labels is refused. A role placed on a server needs that server to have joined, and the
// constraint its placement emits to select that server's node and no other; a role placed by labels needs an eligible
// node with every label, matched as Swarm matches them; each eligible node a placement names must have a usable Host.
// A Compose app needs only its server and its Host: Swarm does not place it. Every refusal is a typed Refusal
// (reason.Reason) built with checked operands. commands says the operation runs the apps' command hooks and migrations, which need a Host
// where each app's own placement says; a rollback runs none (F8).
func (c *Controller) checkPlacement(ctx context.Context, m manifest.Manifest, apps []string, commands bool) error {
	if c.hosts() == nil {
		// Without Docker the deploy fails at its first host work, as Docker unavailable.
		return nil
	}
	// Within an operation the check shares the operation's view, which its host work then uses.
	return c.withView(ctx, func(pc placementView) error { return c.checkPlacementIn(ctx, pc, m, apps, commands) })
}

// checkCommandPlacement checks that app's commands with no role, such as a schema revert's, have a Host where the
// app's own placement in m says, and can join the environment's network there.
func (c *Controller) checkCommandPlacement(ctx context.Context, m manifest.Manifest, app string) error {
	if c.hosts() == nil {
		return nil
	}
	return c.withView(ctx, func(pc placementView) error {
		_, server, err := pc.roleHost(ctx, app, "", m.RoleWhere(app, ""))
		if err != nil {
			return err
		}
		return pc.canAttach(server)
	})
}

// canAttach refuses a container on the environment's network on server while Swarm has its node drained or paused: Docker
// then attaches no container of its own to an overlay. A server the view does not list is not refused.
func (pc placementView) canAttach(server string) error {
	switch pc.node[server].Availability {
	case "drain":
		return reason.ServerDrained(server)
	case "pause":
		return reason.ServerPaused(server)
	}
	return nil
}

// canAttach is the view's canAttach for work under ctx. A node list that cannot be read refuses nothing.
func (c *Controller) canAttach(ctx context.Context, server string) (refusal error) {
	//nolint:errcheck // Docker's own refusal is the fallback when the list cannot be read.
	_ = c.withView(ctx, func(pc placementView) error {
		refusal = pc.canAttach(server)
		return nil
	})
	return refusal
}

// checkOneOffs refuses a deploy of an image app with a command that could not join the environment's network on the
// server it runs on, before the deploy changes anything: the app's command hooks and migrations, and the command of
// its backup hooks. A command whose server cannot be told is left to checkPlacement or to the hook.
func (c *Controller) checkOneOffs(ctx context.Context, m manifest.Manifest, app string) error {
	check := func(m manifest.Manifest, app, role string) error {
		if _, server, err := c.roleHost(ctx, m, app, role); err == nil {
			return c.canAttach(ctx, server)
		}
		return nil
	}
	if appCommands(m.Apps[app]) {
		if err := check(m, app, ""); err != nil {
			return err
		}
	}
	hooks := m.Apps[app].Hooks
	for i, h := range slices.Concat(hooks.PreDeploy, hooks.PostDeploy) {
		b := m.Backups[h.Backup]
		if len(b.Command) == 0 {
			continue
		}
		// As runBackupHook: only a post-deploy backup of the app itself runs from this deploy's release, any other from the
		// applied one. An app that is not deployed has no kind here, and its backup is skipped.
		target := m
		if i < len(hooks.PreDeploy) || b.App != app {
			var err error
			if target, _, err = c.appliedCompose(ctx, b.App); err != nil {
				continue
			}
		}
		a := target.Apps[b.App]
		if a.Kind != "image" {
			continue
		}
		role := b.Role
		if role == "" && len(a.Roles) == 1 {
			for name := range a.Roles {
				role = name
			}
		}
		if err := check(target, b.App, role); err != nil {
			return err
		}
	}
	return nil
}

// checkReadinessHelper refuses a deploy or a rollback of an image app when a role that readyDeployRoles waits for needs a
// new helper container on the agent's server and Docker would attach none there. A helper that joined the network before
// the drain keeps answering. Without a Reacher the drain is not what stops the check, so nothing is refused.
func (c *Controller) checkReadinessHelper(ctx context.Context, m manifest.Manifest, app string) error {
	waits := false
	for _, r := range m.Apps[app].Roles {
		waits = waits || r.Readiness != nil && (r.Replicas == nil || *r.Replicas > 0)
	}
	if !waits || c.Reacher == nil || c.hosts() == nil {
		return nil
	}
	refusal := c.canAttach(ctx, c.hosts().AgentServer())
	if refusal == nil || c.Reacher.Running(ctx, m.NetworkName(c.Environment)) {
		return nil
	}
	return refusal
}

func (c *Controller) checkPlacementIn(ctx context.Context, pc placementView, m manifest.Manifest, apps []string, commands bool) error {
	for _, app := range apps {
		a, ok := m.Apps[app]
		if !ok {
			continue
		}
		if !placementName.MatchString(app) {
			return errPlacementCheck
		}
		switch a.Kind {
		case "compose":
			if err := pc.check(ctx, app, "", m.RoleWhere(app, ""), true); err != nil {
				return err
			}
			if err := c.composeDataStays(ctx, pc, m, app, m.RoleWhere(app, "")); err != nil {
				return err
			}
		case "image":
			roles := make([]string, 0, len(a.Roles))
			for role := range a.Roles {
				roles = append(roles, role)
			}
			sort.Strings(roles)
			for _, role := range roles {
				if !placementName.MatchString(role) {
					return errPlacementCheck
				}
				if err := pc.check(ctx, app, role, m.RoleWhere(app, role), len(m.RoleVolumes(app, role)) > 0); err != nil {
					return err
				}
				for _, v := range m.RoleVolumes(app, role) {
					if err := c.volumeStays(ctx, pc, app, m.VolumeName(c.Environment, v), m.RoleWhere(app, role)); err != nil {
						return err
					}
				}
			}
			// Command hooks and migrations have no role: they run where the app's own placement says, which the roles
			// may all override (F3). They need a Host there, as the one-off finds it, when the operation runs them.
			if commands && appCommands(a) {
				if _, _, err := pc.roleHost(ctx, app, "", m.RoleWhere(app, "")); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// appCommands reports whether an image app runs commands with no role: a command hook or migrations. A backup hook runs
// the backup, which names its own role.
func appCommands(a manifest.App) bool {
	if a.Migrations != nil {
		return true
	}
	for _, h := range append(append([]manifest.Hook(nil), a.Hooks.PreDeploy...), a.Hooks.PostDeploy...) {
		if len(h.Run) > 0 {
			return true
		}
	}
	return false
}

// serverFacts builds the manifest.ServerFacts observation for n from the view's cached node list and server names.
func (pc placementView) serverFacts(n engine.Node) manifest.ServerFacts {
	return manifest.ServerFacts{
		Name:    pc.server[n.ID],
		Labels:  n.Labels,
		Several: len(pc.nodes) >= 2,
	}
}

// check refuses one role's placement, or a Compose app's when role is "". data says the role keeps data.
func (pc placementView) check(ctx context.Context, app, role string, where manifest.Where, data bool) error {
	server, pinned := where.(manifest.OnServer)
	if data {
		if err := pc.dataPinned(app, where); err != nil {
			return err
		}
	}
	var matching []engine.Node
	switch w := where.(type) {
	case manifest.OnServer:
		n, err := pc.serverNode(app, w.Server)
		if err != nil {
			return err
		}
		matching = []engine.Node{n}
	case manifest.OnLabels, manifest.EveryServer:
		if len(pc.nodes) == 0 && manifest.Admit(w, manifest.ServerFacts{}) == manifest.InvalidRequirement {
			return errPlacementCheck
		}
		for _, n := range pc.nodes {
			switch manifest.Admit(w, pc.serverFacts(n)) {
			case nil:
				matching = append(matching, n)
			case manifest.InvalidRequirement:
				return errPlacementCheck
			}
		}
	case manifest.Anywhere:
		matching = pc.nodes
	default:
		return errPlacementCheck
	}
	if role == "" {
		// Compose runs on its server's Host, not as Swarm tasks.
		if pinned {
			return pc.usable(ctx, server.Server)
		}
		return nil
	}
	var eligible []engine.Node
	for _, n := range matching {
		if eligibleNode(n) {
			eligible = append(eligible, n)
		}
	}
	if len(eligible) == 0 {
		return reason.NoMatchingServer(app, role)
	}
	switch where.(type) {
	case manifest.OnServer:
		return pc.usable(ctx, server.Server)
	case manifest.OnLabels, manifest.EveryServer:
		for _, n := range eligible {
			name, ok := pc.server[n.ID]
			if !ok {
				return errPlacementCheck
			}
			if err := pc.usable(ctx, name); err != nil {
				return err
			}
		}
	}
	return nil
}

// dataPinned refuses a placement that keeps data and names no server, in a cluster of several servers.
func (pc placementView) dataPinned(app string, where manifest.Where) error {
	_, pinned := where.(manifest.OnServer)
	if manifest.Admit(
		manifest.DataPlacement{HasData: true, Pinned: pinned},
		manifest.ServerFacts{Several: len(pc.nodes) >= 2},
	) != nil {
		return reason.DataRequiresServer(app)
	}
	return nil
}

// dataStays refuses a one-off of a role that mounts volumes, by manifest name, as the deploy refuses the role: data with
// no server named in a cluster of several, or a volume on another server than the one its placement names.
func (c *Controller) dataStays(ctx context.Context, m manifest.Manifest, app string, where manifest.Where, volumes []string) error {
	if len(volumes) == 0 {
		return nil
	}
	return c.withView(ctx, func(pc placementView) error {
		if err := pc.dataPinned(app, where); err != nil {
			return err
		}
		for _, v := range volumes {
			if err := c.volumeStays(ctx, pc, app, m.VolumeName(c.Environment, v), where); err != nil {
				return err
			}
		}
		return nil
	})
}

// serverNode is the node of the named server, when the constraint node.labels.kedgr.server==server selects that node and
// no other. Swarm compares the label's value without case, and so does this.
func (pc placementView) serverNode(app, server string) (engine.Node, error) {
	if !placementName.MatchString(server) {
		return engine.Node{}, errPlacementCheck
	}
	n, joined := pc.node[server]
	if !joined {
		return engine.Node{}, reason.ServerNotJoined(app, server)
	}
	pin := manifest.OnServer{Server: server}
	pinLabel := manifest.OnLabels{Labels: pin.NodeLabels()}
	for _, other := range pc.nodes {
		if other.ID == n.ID {
			continue
		}
		switch manifest.Admit(pinLabel, pc.serverFacts(other)) {
		case nil:
			return engine.Node{}, reason.ServerDuplicateLabel(app, server)
		case manifest.InvalidRequirement:
			return engine.Node{}, errPlacementCheck
		}
	}
	switch manifest.Admit(pin, pc.serverFacts(n)) {
	case nil:
		return n, nil
	case manifest.InvalidRequirement:
		return engine.Node{}, errPlacementCheck
	default:
		return engine.Node{}, reason.ServerMissingLabel(app, server)
	}
}

// usable refuses a server whose Host cannot be used, with the ServerError text.
func (pc placementView) usable(ctx context.Context, server string) error {
	if _, err := pc.host(ctx, server); err != nil {
		return serverRefusal(err)
	}
	return nil
}

func checkDataLocation(app, from, to string) error {
	if manifest.Admit(
		manifest.DataOn{Server: from},
		manifest.ServerFacts{Name: to},
	) != nil {
		return refuseMove(app, from, to)
	}
	return nil
}

func refuseMove(app, from, to string) error {
	return reason.DataMove(app, from, to)
}

// retainedVolumeStays refuses placing Docker volume name away from any server recorded in retained_data for that
// volume across every app in the environment, whether or not that server is still a Swarm member.
func (c *Controller) retainedVolumeStays(ctx context.Context, pc placementView, app, volume string, where manifest.Where) error {
	if c.Store == nil {
		return nil
	}
	retained, err := c.Store.RetainedDataByVolume(ctx, volume)
	if err != nil {
		return placementFailure{err}
	}
	if len(retained) == 0 {
		return nil
	}
	to := pc.agent
	if s, pinned := where.(manifest.OnServer); pinned {
		to = s.Server
	}
	for _, r := range retained {
		if err := checkDataLocation(app, r.Server, to); err != nil {
			return err
		}
	}
	return nil
}

// retainedComposeStays refuses placing Compose project away from any server holding retained Compose volumes for that
// project (across all apps) or for app, whether or not that server is still a Swarm member.
func (c *Controller) retainedComposeStays(ctx context.Context, pc placementView, app, project string, where manifest.Where) error {
	if c.Store == nil {
		return nil
	}
	byProj, err := c.Store.RetainedDataByProject(ctx, project)
	if err != nil {
		return placementFailure{err}
	}
	byApp, err := c.Store.RetainedData(ctx, app)
	if err != nil {
		return placementFailure{err}
	}
	to := pc.agent
	if s, pinned := where.(manifest.OnServer); pinned {
		to = s.Server
	}
	for _, r := range byProj {
		if err := checkDataLocation(app, r.Server, to); err != nil {
			return err
		}
	}
	for _, r := range byApp {
		if r.Kind == "compose" {
			if err := checkDataLocation(app, r.Server, to); err != nil {
				return err
			}
		}
	}
	return nil
}

// RenameHostnameData records the volumes kept from removed apps under hostname, the machine's own, as kept on the agent's
// server. An agent whose configuration names no server goes by the hostname, which a manifest cannot name when it breaks
// the server-name grammar, such as Desktop-1. Once the server is named, those records would refuse the app's next deploy
// and the volumes' removal. A hostname that is a valid server name is left alone, because it can be another server's
// name, and so is every other recorded name: that machine may still hold the volume. The name is all it compares, so
// state moved here from another machine with the same hostname is renamed too. An empty hostname, one that could not be
// read, renames nothing.
func (c *Controller) RenameHostnameData(ctx context.Context, hostname string) error {
	if c.Store == nil || c.hosts() == nil {
		return nil
	}
	server := c.hosts().AgentServer()
	if hostname == "" || manifest.ValidServerName(hostname) || !manifest.ValidServerName(server) {
		return nil
	}
	return c.Store.RenameRetainedServer(ctx, hostname, server)
}

// accountedRetainedData returns the exact retained_data entries checked by the deploy's data-move rules for app in m:
// each exact (Docker volume, server) mounted by an image release, or the (Compose project, server) of a Compose release.
// An image release that mounts no volumes returns nil so Finish preserves any prior retained_data.
func (c *Controller) accountedRetainedData(m manifest.Manifest, app string) []state.RetainedData {
	a, ok := m.Apps[app]
	if !ok {
		return nil
	}
	agentSrv := ""
	if c.hosts() != nil {
		agentSrv = c.hosts().AgentServer()
	}
	resolve := func(w manifest.Where) string {
		if s, pinned := w.(manifest.OnServer); pinned {
			return s.Server
		}
		return agentSrv
	}
	switch a.Kind {
	case "compose":
		if srv := resolve(m.RoleWhere(app, "")); srv != "" {
			return []state.RetainedData{{App: app, Server: srv, Kind: "compose", Project: m.ComposeProject(c.Environment, app)}}
		}
	case "image":
		type key struct{ volume, server string }
		seen := map[key]bool{}
		var out []state.RetainedData
		for _, role := range sortedKeys(a.Roles) {
			srv := resolve(m.RoleWhere(app, role))
			if srv == "" {
				continue
			}
			for _, v := range m.RoleVolumes(app, role) {
				volName := m.VolumeName(c.Environment, v)
				k := key{volName, srv}
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, state.RetainedData{App: app, Volume: volName, Server: srv, Kind: "image"})
			}
		}
		slices.SortFunc(out, func(a, b state.RetainedData) int {
			if a.Volume != b.Volume {
				return strings.Compare(a.Volume, b.Volume)
			}
			return strings.Compare(a.Server, b.Server)
		})
		return out
	}
	return nil
}

// volumeStays refuses a role whose volume, by its Docker name, is on another server than the one its placement names, in
// a cluster of several nodes, or has retained_data recorded on another server across any app (even if that server has
// left the cluster). Every server is asked, because absence needs a complete answer: a listed node with no server
// name fails the check, and a server that cannot answer refuses with its ServerError text. A server's node refuses an unlabelled volume with its scope fault. On the proposed
// server that volume is never mounted; on another one it may be this role's data from before placement, so the deploy is
// refused and the volume is never treated as absent.
func (c *Controller) volumeStays(ctx context.Context, pc placementView, app, name string, where manifest.Where) error {
	if err := c.retainedVolumeStays(ctx, pc, app, name, where); err != nil {
		return err
	}
	to, pinned := where.(manifest.OnServer)
	if !pinned || len(pc.nodes) < 2 {
		return nil
	}
	if !dockername.Valid(name) || !placementName.MatchString(to.Server) {
		return errPlacementCheck
	}
	// Absence needs every node asked: a listed node without a server name could hold the volume.
	for _, n := range pc.nodes {
		if _, ok := pc.server[n.ID]; !ok {
			return errPlacementCheck
		}
	}
	for _, s := range pc.servers() {
		if !scope.ValidResolvedServer(s) {
			return errPlacementCheck
		}
		h, err := pc.host(ctx, s)
		if err != nil {
			return serverRefusal(err)
		}
		v, ok := h.(interface {
			VolumeExists(context.Context, string) (bool, error)
		})
		if !ok {
			return errPlacementCheck
		}
		exists, err := v.VolumeExists(ctx, name)
		var status *engine.StatusError
		var fault *engine.VolumeError
		switch {
		case errors.As(err, &fault) && fault.Fault == engine.VolumeCancelled:
			// A cancelled check is cancelled, even when a scope refusal arrived before it ended.
			return volumeFailure(ctx, s, err)
		case errors.As(err, &status) && status.NotKedgrs && s == to.Server:
			return unlabelledVolume(app, name, s)
		case errors.As(err, &status) && status.NotKedgrs:
			return reason.UnlabelledVolume(app, name, s, to.Server)
		case err != nil:
			return volumeFailure(ctx, s, err)
		case exists:
			if err := checkDataLocation(app, s, to.Server); err != nil {
				return err
			}
		}
	}
	return nil
}

// unlabelledVolume refuses to mount the volume on server, whose kedgr node refuses it as not Kedgr's: it may hold data.
func unlabelledVolume(app, volume, server string) reason.Reason {
	return reason.UnlabelledVolume(app, volume, server, "")
}

// composeDataStays refuses a Compose app placed on another server than the one its applied release ran on, or — when
// it has no applied release (for example after kedgr remove without --volumes) in a cluster of several nodes — than
// any other server that still holds volumes of its Compose project. A release that named no server ran on the agent's
// server, where Compose ran before placement. An applied release on another server is still refused even if the
// cluster has shrunk to one node.
func (c *Controller) composeDataStays(ctx context.Context, pc placementView, m manifest.Manifest, app string, where manifest.Where) error {
	to := pc.agent
	if s, pinned := where.(manifest.OnServer); pinned {
		to = s.Server
	}
	applied, isCompose, err := c.appliedCompose(ctx, app)
	if err != nil {
		return placementFailure{err}
	}
	if isCompose {
		from := pc.agent
		if s, ok := applied.RoleWhere(app, "").(manifest.OnServer); ok {
			from = s.Server
		}
		return checkDataLocation(app, from, to)
	}
	project := m.ComposeProject(c.Environment, app)
	if err := c.retainedComposeStays(ctx, pc, app, project, where); err != nil {
		return err
	}
	if len(pc.nodes) < 2 {
		return nil
	}
	if !placementName.MatchString(to) {
		return errPlacementCheck
	}
	// Absence needs every node asked: a listed node without a server name could hold the project's volumes.
	for _, n := range pc.nodes {
		if _, ok := pc.server[n.ID]; !ok {
			return errPlacementCheck
		}
	}
	for _, s := range pc.servers() {
		if s == to {
			continue
		}
		if !scope.ValidResolvedServer(s) {
			return errPlacementCheck
		}
		h, err := pc.host(ctx, s)
		if err != nil {
			return serverRefusal(err)
		}
		pe, ok := h.(projectVolumeEngine)
		if !ok {
			return errPlacementCheck
		}
		vols, err := pe.ProjectVolumes(ctx, project)
		if err != nil {
			return volumeFailure(ctx, s, err)
		}
		if len(vols) > 0 {
			if err := checkDataLocation(app, s, to); err != nil {
				return err
			}
		}
	}
	return nil
}

// volumeFailure is a server's failed answer to a volume request after its Host was found, as the engine classified it:
// a cancelled check is the check's cancellation, not a refusal; a request that got no answer leaves the server
// unreachable, with its fixed text; once an answer arrived, any failure is the fixed placement failure.
func volumeFailure(ctx context.Context, server string, err error) error {
	var fault *engine.VolumeError
	if errors.As(err, &fault) {
		switch fault.Fault {
		case engine.VolumeCancelled:
			if cause := ctx.Err(); cause != nil {
				return cause
			}
		case engine.VolumeTransport:
			return serverRefusal(&engine.ServerError{Server: server, Fault: engine.ServerUnreachable})
		}
	}
	return placementFailure{err}
}

// serverRefusal maps every known engine.ServerFault explicitly to its typed
// reason, or returns the fixed placement failure for unknown faults, invalid
// server names, or other errors.
func serverRefusal(err error) error {
	var fault *engine.ServerError
	if errors.As(err, &fault) {
		var r reason.Reason
		switch fault.Fault {
		case engine.ServerUnreachable:
			r = reason.ServerUnavailable(fault.Server)
		case engine.ServerRefused:
			r = reason.ServerRefused(fault.Server)
		case engine.ServerMismatch:
			r = reason.ServerMismatch(fault.Server)
		case engine.ServerUnsupported:
			r = reason.ServerUnsupported(fault.Server)
		case engine.ServerUnregistered:
			r = reason.ServerUnregistered(fault.Server)
		case engine.ServerBehind:
			r = reason.ServerBehind(fault.Server)
		default:
			return placementFailure{err}
		}
		if r == errPlacementCheck {
			return placementFailure{err}
		}
		return r
	}
	return placementFailure{err}
}

var (
	errUnsupportedServiceMode   = errors.New("unsupported service mode")
	errServiceStatusUnavailable = engine.ErrServiceStatusUnavailable
)

type serviceModeSpec struct {
	Mode struct {
		Replicated *struct{ Replicas *int }
		Global     *struct{}
	}
}

// ServiceDesiredTasks returns how many tasks Swarm should run for a live service snapshot.
func ServiceDesiredTasks(snap engine.ServiceSnapshot) (int, error) {
	return snapshotDesiredTasks(snap)
}

// snapshotDesiredTasks returns how many tasks Swarm should run for a live service snapshot: Replicas from the spec
// for a replicated service, or Docker's ServiceStatus.DesiredTasks for a global service. A missing ServiceStatus on a
// global service returns errServiceStatusUnavailable, never 0 or 1. Any other mode returns errUnsupportedServiceMode.
func snapshotDesiredTasks(snap engine.ServiceSnapshot) (int, error) {
	var s serviceModeSpec
	if err := json.Unmarshal(snap.Spec, &s); err != nil {
		return 0, err
	}
	switch {
	case s.Mode.Replicated != nil && s.Mode.Global != nil:
		return 0, errUnsupportedServiceMode
	case s.Mode.Replicated != nil:
		if s.Mode.Replicated.Replicas == nil || *s.Mode.Replicated.Replicas < 0 {
			return 0, errors.New("invalid replica count")
		}
		return *s.Mode.Replicated.Replicas, nil
	case s.Mode.Global != nil:
		if snap.ServiceStatus == nil || snap.ServiceStatus.DesiredTasks > math.MaxInt {
			return 0, errServiceStatusUnavailable
		}
		return int(snap.ServiceStatus.DesiredTasks), nil
	default:
		return 0, errUnsupportedServiceMode
	}
}

// startupTaskCount is only a budget input, never a readiness decision. A global service may not have a count yet;
// its bounded rollout still requires a fresh positive count before completion.
func startupTaskCount(snap engine.ServiceSnapshot) (int, error) {
	if isGlobalSpec(snap.Spec) && snap.ServiceStatus == nil {
		return 0, nil
	}
	return snapshotDesiredTasks(snap)
}

// replicatedDesiredTasks returns Replicas from a replicated service spec that is not yet a live snapshot.
func replicatedDesiredTasks(spec json.RawMessage) (int, error) {
	var s serviceModeSpec
	if err := json.Unmarshal(spec, &s); err != nil {
		return 0, err
	}
	if s.Mode.Replicated == nil || s.Mode.Global != nil {
		return 0, errUnsupportedServiceMode
	}
	if s.Mode.Replicated.Replicas == nil || *s.Mode.Replicated.Replicas < 0 {
		return 0, errors.New("invalid replica count")
	}
	return *s.Mode.Replicated.Replicas, nil
}

// isGlobalSpec reports whether spec declares Swarm's Global mode and not Replicated.
func isGlobalSpec(spec json.RawMessage) bool {
	var s serviceModeSpec
	return json.Unmarshal(spec, &s) == nil && s.Mode.Global != nil && s.Mode.Replicated == nil
}
