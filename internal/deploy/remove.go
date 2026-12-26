package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"kedgr/internal/api"
	"os"
	"slices"
	"sort"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

func refuseRetainedVolume(volume, server string) error {
	return reason.RetainedVolumeUnreachable(volume, server)
}

func refuseVolumeInUse(volume, server string) error {
	return reason.RetainedVolumeInUse(volume, server)
}

func keptUnownedVolumeText(name, server string) string {
	return fmt.Sprintf("volume %s on %s is kept: Kedgr does not own it; remove it by hand if it is no longer needed", name, server)
}

type volumeLabelEngine interface {
	VolumeLabels(ctx context.Context, name string) (map[string]string, bool, error)
}

type retainedVolumeClass int

const (
	retainedVolAbsent retainedVolumeClass = iota
	retainedVolComposeOwned
	retainedVolImageOwned
	retainedVolUnowned
)

// classifyRetainedComposeRow inspects row.Volume on host to decide whether Kedgr owns it for row.App.
// A volume declared external: true in Compose is never deletable; an absent volume is cleared; any present
// volume that neither carries row.Project's Compose label nor is row.App's Kedgr image volume is kept untouched.
func (c *Controller) classifyRetainedComposeRow(ctx context.Context, host Host, row state.RetainedData, appProject string) (retainedVolumeClass, error) {
	vl, ok := host.(volumeLabelEngine)
	if !ok {
		return retainedVolUnowned, refuseRetainedVolume(row.Volume, row.Server)
	}
	labels, found, err := vl.VolumeLabels(ctx, row.Volume)
	if err != nil {
		var status *engine.StatusError
		if errors.As(err, &status) && status.NotKedgrs {
			return retainedVolUnowned, nil
		}
		return retainedVolUnowned, refuseRetainedVolume(row.Volume, row.Server)
	}
	if !found {
		return retainedVolAbsent, nil
	}
	if row.External {
		return retainedVolUnowned, nil
	}
	if labels["com.docker.compose.project"] == row.Project {
		return retainedVolComposeOwned, nil
	}
	if c.ownsConvertedImageVolume(ctx, row.App, row.Volume, labels, appProject) {
		return retainedVolImageOwned, nil
	}
	return retainedVolUnowned, nil
}

// ownsConvertedImageVolume reports whether labels identify volName as a Kedgr image volume owned by app in this
// environment (the converted image-to-Compose case). Volumes belonging to any Compose project, another environment,
// or another app return false.
func (c *Controller) ownsConvertedImageVolume(ctx context.Context, app, volName string, labels map[string]string, appProject string) bool {
	if labels["com.docker.compose.project"] != "" {
		return false
	}
	proj := c.Project
	if proj == "" {
		proj = appProject
	}
	if proj == "" || labels[scope.LabelProject] != proj || labels[scope.LabelEnvironment] != c.Environment {
		return false
	}
	if ownerApp := labels["kedgr.app"]; ownerApp != "" {
		return ownerApp == app
	}
	return c.appDeclaredImageVolume(ctx, app, volName)
}

// appDeclaredImageVolume reports whether any prior image release in app's history declared Docker volume volName.
func (c *Controller) appDeclaredImageVolume(ctx context.Context, app, volName string) bool {
	if c.Store == nil {
		return false
	}
	history, err := c.Store.History(ctx, app)
	if err != nil {
		return false
	}
	for _, rel := range history {
		var m manifest.Manifest
		if json.Unmarshal(rel.Manifest, &m) != nil {
			continue
		}
		a, ok := m.Apps[app]
		if !ok || a.Kind != "image" {
			continue
		}
		if slices.Contains(declaredVolumes(a, func(v string) string { return m.VolumeName(c.Environment, v) }), volName) {
			return true
		}
	}
	return false
}

// appManifestProject returns the project name from the most recent release manifest of app, or c.Project.
func (c *Controller) appManifestProject(ctx context.Context, app string) string {
	if c.Project != "" {
		return c.Project
	}
	if c.Store == nil {
		return ""
	}
	history, err := c.Store.History(ctx, app)
	if err != nil {
		return ""
	}
	for _, rel := range history {
		var m manifest.Manifest
		if json.Unmarshal(rel.Manifest, &m) == nil && m.Project != "" {
			return m.Project
		}
	}
	return ""
}

type RemovePlan = api.RemovePlan

const (
	removeServiceKind = "remove_service"
	composeDownKind   = "compose_down"
)

var (
	errRemoveAdmin       = reason.Fixed(reason.RemoveAdminRequired)
	errRemoveApp         = reason.Fixed(reason.RemoveAppRequired)
	errRemoveConnector   = reason.Fixed(reason.RemoveConnectorUseIngress)
	errRemoveNotDeployed = reason.Fixed(reason.AppNotDeployed)
	errRemoveInterrupted = reason.Fixed(reason.RemoveInterrupted)
	errRemoveService     = reason.Fixed(reason.RemoveServiceFailed)
	errRemoveVolume      = reason.Fixed(reason.RemoveVolumeFailed)
	errRemoveCompose     = reason.Fixed(reason.RemoveComposeFailed)
	errRemoveState       = reason.Fixed(reason.RemoveStateFailed)
	errRemoveJournal     = reason.Fixed(reason.RemoveJournalFailed)
	errDockerUnavailable = reason.Fixed(reason.DockerUnavailable)
	errRemovePreflight   = reason.Fixed(reason.RemovePreflightFailed)
	errRemoveOwnership   = reason.Fixed(reason.BoundServiceOwnershipChanged)
)

// Waits of a removal. They are variables so tests can shorten them.
var (
	// removeServiceWait is how long a removal waits for a deleted service to disappear.
	removeServiceWait = time.Minute
	// removeServiceCommitTimeout bounds the Swarm commit before waiting for disappearance.
	removeServiceCommitTimeout = 30 * time.Second
	// removeVolumeWait is how long a removal waits for the containers of a deleted service to let go of a volume before it
	// reports the volume as in use.
	removeVolumeWait = 20 * time.Second
	// composeDownLimit bounds one `compose down`.
	composeDownLimit = 3 * time.Minute
)

// volumeEngine is the part of the Docker API a removal uses to delete volumes. The Engine of a Controller may implement it.
type volumeEngine interface {
	VolumeExists(context.Context, string) (bool, error)
	RemoveVolume(context.Context, string) error
}

// projectVolumeEngine lists the volumes Compose created for a project.
type projectVolumeEngine interface {
	ProjectVolumes(context.Context, string) ([]string, error)
}

// projectNetworkEngine lists the networks that carry a Compose project's label.
type projectNetworkEngine interface {
	ProjectNetworks(context.Context, string) ([]string, error)
}

// projectNetworks discovers networks owned by Compose even if its files are gone, on host, the project's server.
func projectNetworks(ctx context.Context, host Host, project string) ([]state.Claim, bool, error) {
	e, ok := host.(projectNetworkEngine)
	if !ok {
		return nil, false, nil
	}
	networks, err := e.ProjectNetworks(ctx, project)
	if err != nil {
		return nil, true, err
	}
	var claims []state.Claim
	for _, network := range networks {
		if !engine.ValidName(network) {
			return nil, true, errors.New("invalid network name")
		}
		claims = append(claims, state.Claim{Kind: state.ClaimNetwork, Name: network})
	}
	return claims, true, nil
}

type retainedComposeTarget struct {
	site        composeSite
	project     string
	deleteRows  []state.RetainedData
	absentRows  []state.RetainedData
	unownedRows []state.RetainedData
}

// planBlocker is one ordered entry of a removal or destroy plan's blockers: either a typed refusal
// or preview-only conflict text. Displayed plan.Blockers is derived from this single list so
// dry-run output and blocked events stay identical while preview text never becomes a terminal
// failure reason.
type planBlocker struct {
	typed   reason.Reason
	preview string
}

func (b planBlocker) text() string {
	if !b.typed.IsZero() {
		return b.typed.Text()
	}
	return b.preview
}

func blockerDisplayTexts(blockers []planBlocker) []string {
	if len(blockers) == 0 {
		return nil
	}
	out := make([]string, len(blockers))
	for i, b := range blockers {
		out[i] = b.text()
	}
	return out
}

// compactBlockers drops a blocker that shows the same text as the one before it. A run of equal texts keeps its first
// typed blocker, because blockedOutcome records the typed cause.
func compactBlockers(blockers []planBlocker) []planBlocker {
	out := blockers[:0]
	for _, b := range blockers {
		if n := len(out); n > 0 && out[n-1].text() == b.text() {
			if out[n-1].typed.IsZero() {
				out[n-1] = b
			}
			continue
		}
		out = append(out, b)
	}
	return out
}

// removal is everything a removal needs to know, read once: the plan, and what the run acts on.
type removal struct {
	plan            RemovePlan
	blockers        []planBlocker
	gone            bool // the app has no applied release and was deployed once, so it is already removed
	retainedOnly    bool // the app is already removed (gone), has retained_data, and req.Volumes is set
	app             manifest.App
	m               manifest.Manifest
	live            []liveBinding           // image apps: the bound services that still exist
	volumeHosts     map[string]Host         // image apps: Host resolved via volumeHost for each existing volume
	volumeServers   map[string]string       // image apps: server name resolved for each existing volume
	absentVolumes   []state.RetainedData    // volumes already confirmed absent on their server
	retainedImage   []state.RetainedData    // retainedOnly: existing image retained_data rows to delete
	retainedCompose []retainedComposeTarget // retainedOnly: compose project targets built directly from retained_data
	routes          []state.IngressRoute
	access          bool        // the app has recorded Access state to settle, with or without routes
	site            composeSite // Compose apps: the server the project runs on
}

type liveBinding struct {
	b    state.Binding
	live engine.ServiceSnapshot
}

func (r *removal) addBlocker(b reason.Reason) {
	r.blockers = append(r.blockers, planBlocker{typed: b})
}

func (r *removal) addPreviewConflicts(conflicts []string) {
	for _, text := range conflicts {
		r.blockers = append(r.blockers, planBlocker{preview: text})
	}
}

func (r *removal) compactBlockers() {
	r.blockers = compactBlockers(r.blockers)
	r.plan.Blockers = blockerDisplayTexts(r.blockers)
}

// removeCheck is what a removal decides from state alone: the caller is an administrator, the app is not the connector,
// and the app is deployed, or was and is already removed. An app that has the connector's name needs a release that proves
// it is the user's own: anything else about it is refused as the connector.
func (c *Controller) removeCheck(ctx context.Context, actor Actor, req Request) (state.Release, bool, error) {
	switch {
	case !actor.Admin:
		return state.Release{}, false, errRemoveAdmin
	case req.App == "":
		return state.Release{}, false, errRemoveApp
	case c.Store == nil:
		return state.Release{}, false, errors.New("state unavailable")
	}
	rel, gone, err := c.releaseToRemove(ctx, req.App)
	if req.App == manifest.ConnectorAppName && (err != nil || !usersOwnRelease(rel)) {
		return state.Release{}, false, errRemoveConnector
	}
	return rel, gone, err
}

// usersOwnRelease reports whether rel is proved to be a user's release and not the managed connector's. Every connector
// release reads the tunnel token, which a user's manifest may not, so it never decodes as one. Neither does a manifest that
// has both managed ingress and an app with the connector's name.
func usersOwnRelease(rel state.Release) bool {
	m, err := manifest.DecodeRelease(rel.Manifest, false)
	if err != nil {
		return false
	}
	_, ok := m.Apps[rel.App]
	return ok
}

// releaseToRemove returns the applied release of app. When app was deployed but has none, it returns the newest release in
// its history and true.
func (c *Controller) releaseToRemove(ctx context.Context, app string) (state.Release, bool, error) {
	rel, err := c.Store.Applied(ctx, app)
	if err == nil {
		return rel, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return state.Release{}, false, err
	}
	history, err := c.Store.History(ctx, app)
	if err != nil {
		return state.Release{}, false, err
	}
	if len(history) == 0 {
		return state.Release{}, false, errRemoveNotDeployed
	}
	return history[0], true, nil
}

// removalFor reads what removing req.App would do. Anything that refuses the removal is a blocker of its plan. It changes
// nothing.
func (c *Controller) removalFor(ctx context.Context, actor Actor, req Request) (*removal, error) {
	rel, gone, err := c.removeCheck(ctx, actor, req)
	if err != nil {
		return nil, err
	}
	r := &removal{plan: RemovePlan{App: req.App}, gone: gone}
	if gone {
		if json.Unmarshal(rel.Manifest, &r.m) == nil {
			r.app = r.m.Apps[req.App]
		}
		if !req.Volumes {
			return r, nil
		}
		retained, err := c.Store.RetainedData(ctx, req.App)
		if err != nil {
			return nil, err
		}
		if len(retained) == 0 {
			return r, nil
		}
		r.retainedOnly = true
		if err := c.planRetainedCleanup(ctx, r, retained); err != nil {
			return nil, err
		}
		r.compactBlockers()
		return r, nil
	}
	if json.Unmarshal(rel.Manifest, &r.m) != nil {
		return nil, errRemovePreflight
	}
	app, ok := r.m.Apps[req.App]
	if !ok {
		return nil, errRemovePreflight
	}
	r.app = app
	switch app.Kind {
	case "image":
		err = c.removalImage(ctx, req, r)
	case "compose":
		err = c.removalCompose(ctx, actor, req, r)
	default:
		err = errRemovePreflight
	}
	if err != nil {
		return nil, err
	}
	if err = c.planRemovalRoutes(ctx, req.App, r); err != nil {
		return nil, err
	}
	r.compactBlockers()
	return r, nil
}

// removalImage plans the bound services and volumes of an image app.
func (c *Controller) removalImage(ctx context.Context, req Request, r *removal) error {
	r.plan.Kind = "image"
	if c.engine() == nil {
		return errDockerUnavailable
	}
	bindings, err := c.Store.Bindings(ctx, req.App)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		live, err := c.engine().InspectService(ctx, b.Name)
		if serviceMissing(err) {
			// The name is free. The service is gone only if its ID is gone too; a service that was renamed is not Kedgr's to delete.
			gone, e := c.boundServiceGone(ctx, b, err)
			if e != nil {
				return errors.New("bound service unavailable")
			}
			if !gone {
				r.addBlocker(errRemoveOwnership)
			}
			continue
		}
		if err != nil {
			return errors.New("bound service unavailable")
		}
		if live.ID != b.ServiceID || !ownedBinding(live.Spec, r.m.Project, c.Environment, b) {
			r.addBlocker(errRemoveOwnership)
			continue
		}
		r.live = append(r.live, liveBinding{b: b, live: live})
		r.plan.Services = append(r.plan.Services, b.Name)
	}
	volumes, volumeHosts, volumeServers, absent, err := c.existingVolumesFor(ctx, req.App, r.m, r.app)
	if err != nil {
		return err
	}
	r.volumeHosts = volumeHosts
	r.volumeServers = volumeServers
	r.absentVolumes = absent
	if req.Volumes {
		r.plan.Volumes = volumes
	} else {
		r.plan.KeptVolumes = volumes
	}
	return nil
}

// planRemovalRoutes plans removal or release of the app's stored routes and DNS records, and the end of its Access
// applications and of the policies only they used. An app whose routes are gone still plans while it has Access state.
// The plan carries the ingress notes and Access digest, so Access work without a route change of its own is shown and an
// approval refuses a removal whose live Access objects changed.
func (c *Controller) planRemovalRoutes(ctx context.Context, app string, r *removal) error {
	var err error
	if r.routes, err = c.Store.IngressRoutes(ctx, app); err != nil {
		return err
	}
	if r.access, err = (&ingressSync{c: c}).accessRemoval(ctx, app); err != nil {
		return err
	}
	if len(r.routes) == 0 && !r.access {
		return nil
	}
	sy, err := c.publishSync(ctx, manifest.Manifest{}, "", false)
	if err == nil {
		sy.removesApp = true
		var work ingressWork
		if work, err = sy.plan(ctx, nil, ownedBy(app), false); err == nil {
			r.plan.Ingress = work.Plan.Changes
			r.addPreviewConflicts(work.Plan.Conflicts)
			r.plan.Notes, r.plan.AccessDigest = work.Plan.Notes, work.Plan.AccessDigest
		}
	}
	if rErr, ok := reason.From(err); ok {
		// A route that Cloudflare cannot be asked about stops the removal before anything changes.
		r.addBlocker(rErr)
		return nil
	}
	return err
}

// ownedBinding applies the deploy path's rule for a bound service: the name and ID already match the binding, and any
// kedgr.environment, kedgr.app or kedgr.role label the service carries, at the service or at its tasks, must name this
// environment, app and role. A label that is absent is fine, since a service adopted with --adopt has none until it is
// deployed to.
func ownedBinding(spec json.RawMessage, project, environment string, b state.Binding) bool {
	var v struct {
		Labels       map[string]string
		TaskTemplate struct {
			ContainerSpec struct{ Labels map[string]string }
		}
	}
	if json.Unmarshal(spec, &v) != nil {
		return false
	}
	want := map[string]string{"kedgr.project": project, "kedgr.environment": environment, "kedgr.app": b.App, "kedgr.role": b.Role}
	for _, labels := range []map[string]string{v.Labels, v.TaskTemplate.ContainerSpec.Labels} {
		for key, value := range want {
			if existing, ok := labels[key]; ok && existing != value {
				return false
			}
		}
	}
	return true
}

// removalCompose plans the removal of a Compose app: the project to bring down, the services that run, and its volumes.
func (c *Controller) removalCompose(ctx context.Context, actor Actor, req Request, r *removal) error {
	r.plan.Kind = "compose"
	r.plan.Project = r.m.ComposeProject(c.Environment, req.App)
	if err := c.composeReady(); err != nil {
		return err
	}
	if r.app.Stateful && (!req.AllowRecreate || !actor.Admin) {
		r.addBlocker(reason.StatefulRemovalNeedsFlag(req.App))
	}
	// The project runs on its app's server, which removes it (4d). The handoff stays on the agent's server (plan 2.7).
	site, err := c.composeOn(ctx, r.m, req.App)
	if err != nil {
		return err
	}
	r.site = site
	ce, ok := site.host.(composeEngine)
	if !ok {
		return errComposeUnavailable
	}
	containers, err := ce.ComposeContainers(ctx, r.plan.Project)
	if err != nil {
		return site.failure(err, errComposePlan)
	}
	seen := map[string]bool{}
	for _, ctr := range containers {
		if !ctr.OneOff && ctr.Service != "" && !seen[ctr.Service] {
			seen[ctr.Service] = true
			r.plan.Services = append(r.plan.Services, ctr.Service)
		}
	}
	sort.Strings(r.plan.Services)
	var volumes []string
	if pe, ok := site.host.(projectVolumeEngine); ok {
		if volumes, err = pe.ProjectVolumes(ctx, r.plan.Project); err != nil {
			return site.failure(err, errComposePlan)
		}
	}
	// Compose removes the volumes by project, so these names are only shown.
	volumes = c.shownProjectVolumes(ctx, site.host, composeAppRequest(r.m, req.App), r.plan.Project, volumes)
	if req.Volumes {
		r.plan.Volumes = volumes
	} else {
		r.plan.KeptVolumes = volumes
	}
	return nil
}

// shownProjectVolumes is what a plan may show of names, the volumes Docker holds for the project of req's app. A name that
// holds a secret is shown by its Compose key, which Docker's label gives, or as not shown when Docker does not say.
func (c *Controller) shownProjectVolumes(ctx context.Context, host Host, req Request, project string, names []string) []string {
	if len(names) == 0 {
		return names
	}
	in := composeInputs{Project: project, Secrets: c.composeSecretsOf(ctx, req)}
	inspector, _ := host.(interface {
		InspectVolume(context.Context, string) (engine.VolumeInfo, error)
	})
	out := make([]string, len(names))
	for i, name := range names {
		key := ""
		if in.operand(name, name) == "" && inspector != nil {
			if info, err := inspector.InspectVolume(ctx, name); err == nil && composeResourceKey.MatchString(info.Labels[composeLabelPrefix+"volume"]) {
				key = info.Labels[composeLabelPrefix+"volume"]
			}
		}
		out[i] = reason.ComposeVolumeName(in.volumeName(name, key), key)
	}
	return out
}

// declaredVolumes lists the named volumes an image app's roles mount, once each, in name order. Only these belong to the
// app; no other volume is ever listed.
func declaredVolumes(app manifest.App, name func(string) string) []string {
	seen := map[string]bool{}
	for _, role := range app.Roles {
		for _, v := range role.Volumes {
			if m, err := manifest.ParseMount(v); err == nil {
				seen[name(m.Source)] = true
			}
		}
	}
	return sortedKeys(seen)
}

type declaredVolume struct {
	key  string
	name string
}

// declaredVolumeEntries lists the named volumes an image app's roles mount, once each, ordered by Docker volume name.
func declaredVolumeEntries(app manifest.App, name func(string) string) []declaredVolume {
	byName := map[string]string{}
	for _, role := range app.Roles {
		for _, v := range role.Volumes {
			if m, err := manifest.ParseMount(v); err == nil {
				byName[name(m.Source)] = m.Source
			}
		}
	}
	out := make([]declaredVolume, 0, len(byName))
	for _, dockerName := range sortedKeys(byName) {
		out = append(out, declaredVolume{key: byName[dockerName], name: dockerName})
	}
	return out
}

// planRetainedCleanup builds cleanup targets directly from the app's retained_data rows rather than history[0].
// If a retained server or volume inventory cannot be reached, it returns a refusal naming the remaining volume and server.
func (c *Controller) planRetainedCleanup(ctx context.Context, r *removal, retained []state.RetainedData) error {
	r.volumeHosts = map[string]Host{}
	r.volumeServers = map[string]string{}
	resolveHost := func(row state.RetainedData) (Host, bool, error) {
		if c.hosts() == nil {
			return nil, false, refuseRetainedVolume(row.Volume, row.Server)
		}
		h, err := c.hosts().Host(ctx, row.Server)
		if err != nil {
			return nil, false, refuseRetainedVolume(row.Volume, row.Server)
		}
		return h, row.Server != c.hosts().AgentServer(), nil
	}

	type composeKey struct{ project, server string }
	composeGroups := map[composeKey][]state.RetainedData{}
	var composeOrder []composeKey
	hasImage := false
	for _, row := range retained {
		switch row.Kind {
		case "image":
			hasImage = true
			host, _, err := resolveHost(row)
			if err != nil {
				return err
			}
			ve, ok := host.(interface {
				VolumeExists(context.Context, string) (bool, error)
			})
			if !ok {
				r.plan.Volumes = append(r.plan.Volumes, row.Volume)
				r.volumeHosts[row.Volume] = host
				r.volumeServers[row.Volume] = row.Server
				r.retainedImage = append(r.retainedImage, row)
				continue
			}
			found, err := ve.VolumeExists(ctx, row.Volume)
			if err != nil {
				return refuseRetainedVolume(row.Volume, row.Server)
			}
			if found {
				r.plan.Volumes = append(r.plan.Volumes, row.Volume)
				r.volumeHosts[row.Volume] = host
				r.volumeServers[row.Volume] = row.Server
				r.retainedImage = append(r.retainedImage, row)
			} else {
				r.absentVolumes = append(r.absentVolumes, row)
			}
		case "compose":
			k := composeKey{project: row.Project, server: row.Server}
			if _, exists := composeGroups[k]; !exists {
				composeOrder = append(composeOrder, k)
			}
			composeGroups[k] = append(composeGroups[k], row)
		}
	}
	appProject := c.appManifestProject(ctx, r.plan.App)
	for _, k := range composeOrder {
		rows := composeGroups[k]
		if err := c.composeReady(); err != nil {
			return err
		}
		host, remote, err := resolveHost(rows[0])
		if err != nil {
			return err
		}
		if _, ok := host.(composeEngine); !ok {
			return refuseRetainedVolume(rows[0].Volume, rows[0].Server)
		}
		pe, ok := host.(projectVolumeEngine)
		if !ok {
			return refuseRetainedVolume(rows[0].Volume, rows[0].Server)
		}
		if _, err := pe.ProjectVolumes(ctx, k.project); err != nil {
			return refuseRetainedVolume(rows[0].Volume, rows[0].Server)
		}
		site, err := c.composeSiteOnHost(k.project, k.server, host, remote)
		if err != nil {
			return err
		}
		target := retainedComposeTarget{site: site, project: k.project}
		for _, row := range rows {
			cls, err := c.classifyRetainedComposeRow(ctx, host, row, appProject)
			if err != nil {
				return err
			}
			switch cls {
			case retainedVolAbsent:
				target.absentRows = append(target.absentRows, row)
			case retainedVolComposeOwned, retainedVolImageOwned:
				target.deleteRows = append(target.deleteRows, row)
				r.plan.Volumes = append(r.plan.Volumes, row.Volume)
			case retainedVolUnowned:
				target.unownedRows = append(target.unownedRows, row)
				r.plan.KeptVolumes = append(r.plan.KeptVolumes, keptUnownedVolumeText(row.Volume, row.Server))
			}
		}
		r.retainedCompose = append(r.retainedCompose, target)
	}
	sort.Strings(r.plan.Volumes)
	r.plan.Volumes = slices.Compact(r.plan.Volumes)
	sort.Strings(r.plan.KeptVolumes)
	r.plan.KeptVolumes = slices.Compact(r.plan.KeptVolumes)
	if hasImage {
		r.plan.Kind = "image"
	} else if len(r.retainedCompose) > 0 {
		r.plan.Kind = "compose"
		r.plan.Project = r.retainedCompose[0].project
	}
	return nil
}

// existingVolumesFor resolves each declared volume of app through volumeHost using the applied manifest m, keeps those
// that exist on their resolved Host (or all of them when the Host cannot report existence), and returns the same Host
// and server maps plus any declared volumes already confirmed absent on their server.
func (c *Controller) existingVolumesFor(ctx context.Context, appName string, m manifest.Manifest, app manifest.App) ([]string, map[string]Host, map[string]string, []state.RetainedData, error) {
	entries := declaredVolumeEntries(app, func(v string) string { return m.VolumeName(c.Environment, v) })
	var out []string
	var absent []state.RetainedData
	hosts := make(map[string]Host, len(entries))
	servers := make(map[string]string, len(entries))
	for _, entry := range entries {
		host, server, err := c.volumeHost(ctx, m, entry.key)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		srv := server
		if srv == "" && c.hosts() != nil {
			srv = c.hosts().AgentServer()
		}
		ve, ok := host.(interface {
			VolumeExists(context.Context, string) (bool, error)
		})
		if !ok {
			out = append(out, entry.name)
			hosts[entry.name] = host
			servers[entry.name] = server
			continue
		}
		found, err := ve.VolumeExists(ctx, entry.name)
		if err != nil {
			return nil, nil, nil, nil, errors.New("volume inventory unavailable")
		}
		if found {
			out = append(out, entry.name)
			hosts[entry.name] = host
			servers[entry.name] = server
		} else if srv != "" {
			absent = append(absent, state.RetainedData{App: appName, Volume: entry.name, Server: srv, Kind: "image"})
		}
	}
	return out, hosts, servers, absent, nil
}

// existingVolumes keeps the named volumes Docker holds. An engine that cannot say keeps them all.
func (c *Controller) existingVolumes(ctx context.Context, names []string) ([]string, error) {
	ve, ok := c.agentHostOr().(interface {
		VolumeExists(context.Context, string) (bool, error)
	})
	if !ok {
		return names, nil
	}
	var out []string
	for _, n := range names {
		found, err := ve.VolumeExists(ctx, n)
		if err != nil {
			return nil, errors.New("volume inventory unavailable")
		}
		if found {
			out = append(out, n)
		}
	}
	return out, nil
}

// planRemove describes removing an app without changing anything.
func (c *Controller) planRemove(ctx context.Context, actor Actor, req Request) (Plan, error) {
	r, err := c.removalFor(ctx, actor, req)
	if err != nil {
		return Plan{}, err
	}
	return Plan{App: req.App, Roles: []string{}, Remove: &r.plan}, nil
}

// removeFailure is the outcome of a removal that stopped: a typed refusal keeps its identity, anything else gets fallback.
func removeFailure(step failureStep, err, fallback error) state.Outcome {
	for _, candidate := range []error{err, fallback} {
		if r, ok := reason.From(candidate); ok {
			return failedAt(step, r)
		}
	}
	return failedAt(step, reason.Fixed(reason.OperationFailed))
}

// blockedOutcome handles removal and destroy blockers without reparsing displayed plan.Blockers text.
// Every blocker in the single ordered list emits a blocked event in plan order. The first typed
// refusal supplies the terminal outcome; preview-only conflicts fall back to the fixed preflight
// category rather than promoting formatted conflict text to a verified reason.
func (c *Controller) blockedOutcome(ctx context.Context, opID string, step failureStep, blockers []planBlocker, fallback reason.Reason) (state.Outcome, bool) {
	if len(blockers) == 0 {
		return state.Outcome{}, false
	}
	var firstTyped reason.Reason
	for _, b := range blockers {
		_ = c.Store.AppendEvent(ctx, opID, state.Event{Kind: "blocked", Data: reasonTextEvent(b.text())}) //nolint:errcheck // The first blocker determines the refusal.
		if firstTyped.IsZero() && !b.typed.IsZero() {
			firstTyped = b.typed
		}
	}
	if !firstTyped.IsZero() {
		return failedAt(step, firstTyped), true
	}
	return failedAt(step, fallback), true
}

// runRemove deletes what Kedgr created for an app. Its routes and records go first, so nothing is sent to services that
// are about to disappear; then its services, or its Compose project; then its volumes when asked; and last the state that
// says the app exists. Every step can be repeated, so an interrupted removal is finished by running it again.
func (c *Controller) runRemove(ctx context.Context, op state.Operation, actor Actor, req Request) (outcome state.Outcome) {
	ctx, pending, owner := removalContext(ctx)
	defer c.finishRemoval(ctx, pending, owner, &outcome)
	step := func(text string) {
		if data, err := json.Marshal(api.StepEvent{Step: text}); err == nil {
			_ = c.Store.AppendEvent(ctx, op.ID, state.Event{Kind: "step", Data: data}) //nolint:errcheck // The removal steps determine the outcome; this event is progress only.
		}
	}
	r, err := c.removalFor(ctx, actor, req)
	if err != nil {
		return removeFailure(stepRemoveCheck, err, errRemovePreflight)
	}
	if out, blocked := c.blockedOutcome(ctx, op.ID, stepRemoveBlockers, r.blockers, errRemovePreflight); blocked {
		return out
	}
	if r.gone {
		if r.retainedOnly {
			return c.removeRetainedVolumes(ctx, op.ID, req, r, step)
		}
		var claims []state.Claim
		switch r.app.Kind {
		case "image":
			for role, config := range r.app.Roles {
				if config.Service != "" {
					claims = append(claims, state.Claim{Kind: state.ClaimService, Name: config.Service})
					continue
				}
				want := r.m.RoleUnits(req.App, role)
				for unit := 1; unit <= want; unit++ {
					claims = append(claims, state.Claim{Kind: state.ClaimService, Name: r.m.UnitServiceName(c.Environment, req.App, role, unit)})
				}
			}
			if req.Volumes {
				for _, name := range declaredVolumes(r.app, func(v string) string { return r.m.VolumeName(c.Environment, v) }) {
					claims = append(claims, state.Claim{Kind: state.ClaimVolume, Name: name})
				}
			}
		case "compose":
			project := r.m.ComposeProject(c.Environment, req.App)
			claims = append(claims, state.Claim{Kind: state.ClaimComposeProject, Name: project})
			prior, err := c.composeRemovalTargets(ctx, project, req.Volumes)
			if err != nil {
				return failedAt(stepRemoveComposeTargets, errRemoveState)
			}
			claims = append(claims, prior...)
		}
		c.settle(ctx, claims)
		step("app " + req.App + " is already removed")
		return state.Outcome{State: "succeeded"}
	}
	journal := 0
	return c.removeApp(ctx, op.ID, req, r, step, &journal)
}

// composeRemovalTargets reads names a previous down inventoried, including networks no longer present in Docker.
func (c *Controller) composeRemovalTargets(ctx context.Context, project string, volumes bool) ([]state.Claim, error) {
	ids, err := c.Store.IntentOperations(ctx, composeDownKind, project)
	if err != nil {
		return nil, err
	}
	var claims []state.Claim
	for _, id := range ids {
		intents, err := c.Store.Intents(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, intent := range intents {
			if intent.Kind != composeDownKind || intent.Name != project {
				continue
			}
			var receipt struct {
				Targets []state.Claim `json:"targets"`
			}
			if err := json.Unmarshal(intent.Receipt, &receipt); err != nil {
				return nil, err
			}
			claims = append(claims, receipt.Targets...)
		}
	}
	historical, err := c.Store.HistoricalComposeTargets(ctx, project)
	if err != nil {
		return nil, err
	}
	claims = append(claims, historical...)
	seen := make(map[state.Claim]bool, len(claims))
	targets := claims[:0]
	for _, claim := range claims {
		if !seen[claim] && (claim.Kind == state.ClaimNetwork || claim.Kind == state.ClaimComposeProject || (volumes && claim.Kind == state.ClaimVolume)) {
			targets = append(targets, claim)
			seen[claim] = true
		}
	}
	return targets, nil
}

// removeApp carries out a removal that has been planned and has no blocker. journal numbers the steps it records, so a
// destroy can remove several apps under one operation. It returns the outcome of the removal.
func (c *Controller) removeApp(ctx context.Context, opID string, req Request, r *removal, step func(string), journal *int) state.Outcome {
	var volumeHosts []Host
	if r.plan.Kind == "image" && req.Volumes {
		volumeHosts = make([]Host, len(r.plan.Volumes))
		for i, name := range r.plan.Volumes {
			host := r.volumeHosts[name]
			if host == nil {
				return removeFailure(stepRemoveVolume, errRemoveVolume, errRemoveVolume)
			}
			volumeHosts[i] = host
		}
	}
	if len(r.routes) > 0 || r.access {
		if err := c.removeRoutes(ctx, opID, req.App, step); err != nil {
			return failedAt(stepRemovePublish, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)))
		}
	}
	var kept, cleared []state.RetainedData
	serverForVolume := func(name string) string {
		if srv := r.volumeServers[name]; srv != "" {
			return srv
		}
		if c.hosts() != nil {
			return c.hosts().AgentServer()
		}
		return ""
	}
	switch r.plan.Kind {
	case "image":
		if err := c.removeServices(ctx, opID, r, step, journal); err != nil {
			return removeFailure(stepRemoveService, err, errRemoveService)
		}
		if req.Volumes {
			cleared = append(cleared, r.absentVolumes...)
			for i, name := range r.plan.Volumes {
				removed, err := c.removeVolumeOn(ctx, volumeHosts[i], name, step)
				if err != nil {
					return removeFailure(stepRemoveVolume, err, errRemoveVolume)
				}
				srv := serverForVolume(name)
				if srv == "" {
					continue
				}
				row := state.RetainedData{App: req.App, Volume: name, Server: srv, Kind: "image"}
				if removed {
					cleared = append(cleared, row)
				} else {
					kept = append(kept, row)
				}
			}
		} else {
			for _, name := range r.plan.KeptVolumes {
				if srv := serverForVolume(name); srv != "" {
					kept = append(kept, state.RetainedData{App: req.App, Volume: name, Server: srv, Kind: "image"})
				}
			}
		}
	case "compose":
		resolvedVols, err := c.removeProjectVolumes(ctx, opID, r.site, r.plan.Project, req.Volumes, journal)
		if err != nil {
			return removeFailure(stepRemoveCompose, err, errRemoveCompose)
		}
		prior, err := c.composeRemovalTargets(ctx, r.plan.Project, req.Volumes)
		if err != nil {
			return failedAt(stepRemoveComposeTargets, errRemoveState)
		}
		c.settle(ctx, prior)
		step("brought down Compose project " + r.plan.Project)
		for _, name := range r.plan.Volumes {
			step("removed volume " + name)
		}
		srv := r.site.server
		if srv == "" && c.hosts() != nil {
			srv = c.hosts().AgentServer()
		}
		if req.Volumes {
			if srv != "" {
				cleared = append(cleared, state.RetainedData{App: req.App, Server: srv, Kind: "compose", Project: r.plan.Project})
			}
		} else {
			seen := map[string]bool{}
			extByVol := map[string]bool{}
			var retainedVols []string
			addRetained := func(vol string, isExternal bool) {
				if vol == "" {
					return
				}
				if isExternal {
					extByVol[vol] = true
				}
				if seen[vol] {
					return
				}
				seen[vol] = true
				retainedVols = append(retainedVols, vol)
			}
			for _, rv := range resolvedVols {
				if rv.External {
					extByVol[rv.Name] = true
				}
			}
			if pe, ok := r.site.host.(projectVolumeEngine); ok {
				remaining, err := pe.ProjectVolumes(ctx, r.plan.Project)
				if err != nil {
					return removeFailure(stepRemoveComposeVolumes, r.site.failure(err, errRemoveCompose), errRemoveCompose)
				}
				for _, vol := range remaining {
					addRetained(vol, extByVol[vol])
				}
			}
			if len(resolvedVols) > 0 {
				ce, ok := r.site.host.(composeEngine)
				if !ok {
					return removeFailure(stepRemoveComposeVolumes, errComposeUnavailable, errRemoveCompose)
				}
				for _, rv := range resolvedVols {
					if seen[rv.Name] {
						continue
					}
					found, err := ce.VolumeExists(ctx, rv.Name)
					if err != nil {
						var status *engine.StatusError
						if errors.As(err, &status) && status.NotKedgrs {
							addRetained(rv.Name, rv.External)
							continue
						}
						return removeFailure(stepRemoveComposeVolumes, r.site.failure(err, errRemoveCompose), errRemoveCompose)
					}
					if found {
						addRetained(rv.Name, rv.External)
					}
				}
			}
			slices.Sort(retainedVols)
			if srv != "" {
				for _, vol := range retainedVols {
					kept = append(kept, state.RetainedData{App: req.App, Volume: vol, Server: srv, Kind: "compose", Project: r.plan.Project, External: extByVol[vol]})
				}
			}
		}
	}
	for _, name := range r.plan.KeptVolumes {
		step("kept volume " + name)
	}
	if r.plan.Kind == "image" {
		bindings, err := c.Store.Bindings(ctx, req.App)
		if err != nil {
			return failedAt(stepRemoveRetained, errRemoveState)
		}
		var claims []state.Claim
		for _, b := range bindings {
			claims = append(claims, state.Claim{Kind: state.ClaimService, Name: b.Name})
		}
		if req.Volumes {
			declared := declaredVolumes(r.app, func(v string) string { return r.m.VolumeName(c.Environment, v) })
			if c.Reserve == nil {
				for _, name := range declared {
					claims = append(claims, state.Claim{Kind: state.ClaimVolume, Name: name})
				}
			} else {
				held, err := c.Store.Claims(ctx)
				if err != nil {
					return failedAt(stepRemoveRetained, errRemoveState)
				}
				var volumes []state.Claim
				for _, name := range declared {
					claim := state.Claim{Kind: state.ClaimVolume, Name: name}
					if slices.Contains(held, claim) {
						volumes = append(volumes, claim)
					}
				}
				if len(volumes) > 0 {
					reserved, err := c.reserveClaims(ctx, volumes)
					if err != nil {
						return removeFailure(stepRemoveVolume, err, errRemoveVolume)
					}
					reserved.added = reserved.leased
					c.finishReservation(ctx, reserved)
				}
			}
		}
		c.settle(ctx, claims)
	}
	if err := c.Store.ForgetIngressRoutes(ctx, opID, req.App); err != nil {
		return failedAt(stepRemoveRecording, errRemoveState)
	}
	if err := c.Store.ForgetAppRetaining(ctx, opID, req.App, kept, cleared); err != nil {
		return failedAt(stepRemoveRecording, errRemoveState)
	}
	return state.Outcome{State: "succeeded"}
}

// removeRetainedVolumes deletes the kept volumes built directly from retained_data for an already-removed app, and
// clears each row only once that volume's removal is confirmed on its recorded server.
func (c *Controller) removeRetainedVolumes(ctx context.Context, opID string, req Request, r *removal, step func(string)) state.Outcome {
	var kept, cleared []state.RetainedData
	var inUseErr error
	cleared = append(cleared, r.absentVolumes...)
	var imageClaims []state.Claim
	for _, row := range r.absentVolumes {
		if row.Kind == "image" {
			imageClaims = append(imageClaims, state.Claim{Kind: state.ClaimVolume, Name: row.Volume})
		}
	}
	for _, row := range r.retainedImage {
		host := r.volumeHosts[row.Volume]
		if host == nil {
			return removeFailure(stepRemoveRetainedOwner, refuseRetainedVolume(row.Volume, row.Server), errRemoveVolume)
		}
		removed, err := c.removeVolumeOn(ctx, host, row.Volume, step)
		if err != nil {
			return removeFailure(stepRemoveVolume, err, errRemoveVolume)
		}
		if removed {
			cleared = append(cleared, row)
			imageClaims = append(imageClaims, state.Claim{Kind: state.ClaimVolume, Name: row.Volume})
		} else {
			kept = append(kept, row)
			if inUseErr == nil {
				inUseErr = refuseVolumeInUse(row.Volume, row.Server)
			}
		}
	}
	if len(imageClaims) > 0 {
		c.settle(ctx, imageClaims)
	}
	for _, target := range r.retainedCompose {
		cleared = append(cleared, target.absentRows...)
		for _, row := range target.deleteRows {
			removed, err := c.removeVolumeOn(ctx, target.site.host, row.Volume, step)
			if err != nil {
				return removeFailure(stepRemoveVolume, err, errRemoveVolume)
			}
			if removed {
				cleared = append(cleared, row)
				c.settle(ctx, []state.Claim{{Kind: state.ClaimVolume, Name: row.Volume}})
			} else {
				kept = append(kept, row)
				if inUseErr == nil {
					inUseErr = refuseVolumeInUse(row.Volume, row.Server)
				}
			}
		}
		for _, row := range target.unownedRows {
			step(keptUnownedVolumeText(row.Volume, row.Server))
			kept = append(kept, row)
		}
	}
	if err := c.Store.ForgetAppRetaining(ctx, opID, req.App, kept, cleared); err != nil {
		return failedAt(stepRemoveRetained, errRemoveState)
	}
	if inUseErr != nil {
		return removeFailure(stepRemoveVolume, inUseErr, errRemoveVolume)
	}
	return state.Outcome{State: "succeeded"}
}

// removeRoutes removes the routes and DNS records Kedgr created for the app, and releases the ones it adopted.
func (c *Controller) removeRoutes(ctx context.Context, opID, app string, step func(string)) error {
	sy, err := c.publishSync(ctx, manifest.Manifest{}, opID, false)
	if err != nil {
		return err
	}
	sy.removesApp = true
	work, err := sy.plan(ctx, nil, ownedBy(app), false)
	if err != nil {
		return err
	}
	if len(work.Plan.Conflicts) > 0 {
		c.recordConflicts(ctx, opID, work.Plan.Conflicts)
		return errIngressConflict
	}
	if err = sy.apply(ctx, work); err != nil {
		return err
	}
	for _, ch := range work.Plan.Changes {
		text := "route " + ch.Hostname + ": " + ch.Route
		if ch.DNS != "" {
			text += ", DNS " + ch.DNS
		}
		step(text)
	}
	return nil
}

// removeServices deletes the bound services of an image app. Each deletion is journaled first, so a recovery can finish
// it, and each is confirmed gone before the next begins.
func (c *Controller) removeServices(ctx context.Context, opID string, r *removal, step func(string), journal *int) error {
	for _, lb := range r.live {
		*journal++
		i := state.Intent{Ordinal: *journal, Kind: removeServiceKind, Role: lb.b.Role, Name: lb.b.Name, ServiceID: lb.b.ServiceID, SeenVersion: lb.live.Version, Before: lb.live.Spec, Desired: json.RawMessage(`{}`)}
		if err := c.Store.RecordIntent(ctx, opID, i); err != nil {
			return errRemoveJournal
		}
		if err := c.deleteBoundService(ctx, i); err != nil {
			return errRemoveService
		}
		if err := c.Store.MarkStep(ctx, opID, i.Ordinal, "finished", json.RawMessage(`{}`)); err != nil {
			return errRemoveJournal
		}
		step("deleted service " + lb.b.Name)
	}
	return nil
}

// deleteBoundService deletes the service a journaled intent names, if it is still the one that was bound, and waits until
// Docker no longer knows it. A service that is already gone counts as deleted.
func (c *Controller) deleteBoundService(ctx context.Context, i state.Intent) error {
	defer c.settle(ctx, []state.Claim{{Kind: state.ClaimService, Name: i.Name}})
	live, err := c.engine().InspectService(ctx, i.Name)
	if serviceMissing(err) {
		return nil
	}
	if err != nil || live.ID != i.ServiceID {
		return errors.New("bound service changed")
	}
	commitCtx, cancelCommit := context.WithTimeout(ctx, removeServiceCommitTimeout)
	err = c.engine().DeleteService(commitCtx, live.ID)
	cancelCommit()
	if err != nil && !serviceMissing(err) {
		return err
	}
	deadline := time.Now().Add(removeServiceWait)
	for {
		_, err = c.engine().InspectService(ctx, i.Name)
		if serviceMissing(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return errors.New("service still present")
		}
		if sleepContext(ctx, 100*time.Millisecond) != nil {
			return ctx.Err()
		}
	}
}

// sleepContext waits for d or until ctx ends.
func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// removeVolume deletes one named volume on the agent's host.
func (c *Controller) removeVolume(ctx context.Context, name string, step func(string)) error {
	_, err := c.removeVolumeOn(ctx, c.agentHostOr(), name, step)
	return err
}

// removeVolumeOn deletes one named volume on host. Docker refuses a volume a container holds, and the containers of a
// service that was just deleted take a moment to go, so the removal is tried again for a while. A volume that stays in
// use is kept and reported; it is not an error, and removed is false so the caller keeps its retained_data record.
func (c *Controller) removeVolumeOn(ctx context.Context, host Host, name string, step func(string)) (bool, error) {
	claim := state.Claim{Kind: state.ClaimVolume, Name: name}
	if c.Reserve != nil {
		reserved, err := c.reserveClaims(ctx, []state.Claim{claim})
		if err != nil {
			return false, err
		}
		reserved.added = reserved.leased
		defer c.finishReservation(ctx, reserved)
	} else if err := c.notForeign(ctx, claim); err != nil {
		return false, err
	}
	ve, ok := host.(volumeEngine)
	if !ok {
		return false, errRemoveVolume
	}
	deadline := time.Now().Add(removeVolumeWait)
	for {
		err := ve.RemoveVolume(ctx, name)
		var status *engine.StatusError
		switch {
		case err == nil:
			// Confirm absence with one inspect on the same server: 404 means absent, anything else fails closed.
			found, verr := ve.VolumeExists(ctx, name)
			if verr != nil || found {
				return false, errRemoveVolume
			}
			step("removed volume " + name)
			if c.Reserve == nil {
				c.settle(ctx, []state.Claim{claim})
			}
			return true, nil
		case errors.As(err, &status) && status.Code == 404:
			if c.Reserve == nil {
				c.settle(ctx, []state.Claim{claim})
			}
			return true, nil
		case errors.As(err, &status) && status.Code == 409:
			if !time.Now().Before(deadline) {
				step("kept volume " + name + ": in use by another container")
				return false, nil
			}
			if sleepContext(ctx, 100*time.Millisecond) != nil {
				return false, ctx.Err()
			}
		default:
			return false, errRemoveVolume
		}
	}
}

// removeProject brings a Compose project down and deletes its working directory. It uses the stored project files; when
// they are gone it names the project alone, which Compose resolves by label. The project's volumes are removed only when
// volumes is set. The run is journaled first, so a recovery can repeat it.
func (c *Controller) removeProject(ctx context.Context, opID string, site composeSite, project string, volumes bool, journal *int) error {
	_, err := c.removeProjectVolumes(ctx, opID, site, project, volumes, journal)
	return err
}

// removeProjectVolumes is removeProject, also returning every resolved Docker volume declared or mounted by the
// stored Compose configuration before the working directory is removed.
func (c *Controller) removeProjectVolumes(ctx context.Context, opID string, site composeSite, project string, volumes bool, journal *int) ([]composeResolvedVolume, error) {
	*journal++
	ordinal := *journal
	desired, err := json.Marshal(struct {
		Project string `json:"project"`
		Volumes bool   `json:"volumes"`
	}{project, volumes})
	if err != nil {
		return nil, errRemoveJournal
	}
	if err = c.Store.RecordIntent(ctx, opID, state.Intent{Ordinal: ordinal, Kind: composeDownKind, Name: project, Desired: desired}); err != nil {
		return nil, errRemoveJournal
	}
	if err = c.Store.MarkStep(ctx, opID, ordinal, "issued", json.RawMessage(`{}`)); err != nil {
		return nil, errRemoveJournal
	}
	var targets []state.Claim
	receipt := func(ok bool) json.RawMessage {
		data, _ := json.Marshal(struct { //nolint:errcheck // The receipt contains only a bool and string-valued claims.
			OK      bool          `json:"ok"`
			Targets []state.Claim `json:"targets,omitempty"`
		}{ok, targets})
		return data
	}
	resolved, err := c.composeDownWithTargets(ctx, site, project, volumes, true, func(claims []state.Claim) error {
		targets = claims
		return c.Store.MarkStep(ctx, opID, ordinal, "issued", receipt(false))
	})
	if err != nil {
		if err := c.Store.MarkStep(ctx, opID, ordinal, "finished", receipt(false)); err != nil {
			return nil, errRemoveJournal
		}
		if r, ok := reason.From(err); ok {
			return nil, r
		}
		return nil, errRemoveCompose
	}
	if err := c.Store.MarkStep(ctx, opID, ordinal, "finished", receipt(true)); err != nil {
		return nil, errRemoveJournal
	}
	return resolved, nil
}

// composeDown runs `compose down --remove-orphans` on the agent's server, with --volumes when asked, confirms no
// container of the project is left, and deletes the project's working directory. The handoff parks with it: its only
// server is the agent's (plan section 2.7).
func (c *Controller) composeDown(ctx context.Context, project string, volumes bool) error {
	_, err := c.composeDownWithTargets(ctx, c.agentSite(project), project, volumes, false, nil)
	return err
}

// composeDownWithTargets is composeDown on site, the project's server: down runs there, and the project's networks,
// volumes and containers are read there. A call that gets no answer from a registered server fails with the server's text.
// forget is set when the app is removed: the server then deletes its copy of the project's files, .env included, once
// down exits 0, as the agent deletes its own. It returns the resolved Docker volume names read from the stored Compose
// configuration, if any, before the working directory is deleted.
func (c *Controller) composeDownWithTargets(ctx context.Context, site composeSite, project string, volumes, forget bool, record func([]state.Claim) error) ([]composeResolvedVolume, error) {
	if err := c.composeReady(); err != nil {
		return nil, err
	}
	settleClaims, inventoried, err := projectNetworks(ctx, site.host, project)
	if err != nil {
		return nil, site.failure(err, err)
	}
	if !inventoried && c.Foreign != nil && c.Reserve != nil {
		return nil, errRemoveCompose
	}
	var volumeNames []string
	if volumes {
		if pe, ok := site.host.(projectVolumeEngine); ok {
			var err error
			volumeNames, err = pe.ProjectVolumes(ctx, project)
			if err != nil {
				return nil, site.failure(err, err)
			}
		} else if c.Foreign != nil {
			return nil, errRemoveCompose
		}
	}
	var resolvedVolumes []composeResolvedVolume
	if _, err := os.Stat(c.composeDir(project)); err == nil {
		cfg, err := c.composeConfigOn(ctx, site, c.composeDir(project), project)
		if f := site.fault(err); f != nil {
			return nil, f
		}
		if err != nil && ((!volumes && forget) || (volumes && c.Foreign != nil)) {
			return nil, err
		}
		if err == nil {
			resolvedVolumes = composeResolvedVolumeEntries(cfg)
			names, nerr := composeConfigNames(project, cfg, true)
			if nerr != nil && volumes && c.Foreign != nil {
				return nil, nerr
			}
			if nerr == nil {
				for _, claim := range names {
					if claim.Kind == state.ClaimNetwork && !inventoried {
						settleClaims = append(settleClaims, claim)
					}
					if volumes && claim.Kind == state.ClaimVolume {
						volumeNames = append(volumeNames, claim.Name)
					}
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	for _, name := range volumeNames {
		claim := state.Claim{Kind: state.ClaimVolume, Name: name}
		settleClaims = append(settleClaims, claim)
	}
	targets := append([]state.Claim{{Kind: state.ClaimComposeProject, Name: project}}, settleClaims...)
	if c.Reserve != nil {
		reserved, err := c.reserveClaims(ctx, targets)
		if err != nil {
			return nil, err
		}
		reserved.added = reserved.leased
		defer c.finishReservation(ctx, reserved)
	} else {
		for _, claim := range targets {
			if err := c.notForeign(ctx, claim); err != nil {
				return nil, err
			}
		}
	}
	if record != nil {
		if err := record(targets); err != nil {
			return nil, errRemoveJournal
		}
	}
	run := engine.ComposeRun{Project: project, Dir: c.composeDir(project), Command: engine.ComposeDown{Volumes: volumes, Forget: forget}}
	if _, err := os.Stat(run.Dir); err != nil {
		// The project's files are gone. Compose finds a project's containers, networks and volumes by label, so the name is
		// enough; the directory is only a private working directory for the command.
		if !os.IsNotExist(err) {
			return nil, err
		}
		if run.Dir, err = c.newComposeDir(".down-"); err != nil {
			return nil, err
		}
		defer c.cleanupCompose(ctx, run.Dir)
		run.NoFiles = true
	}
	dctx, cancel := context.WithTimeout(ctx, composeDownLimit)
	defer cancel()
	if _, _, err := site.RunCompose(dctx, run); err != nil {
		return nil, site.failure(err, err)
	}
	ce, ok := site.host.(composeEngine)
	if !ok {
		return nil, errComposeUnavailable
	}
	containers, err := ce.ComposeContainers(ctx, project)
	if err != nil {
		return nil, site.failure(err, err)
	}
	if len(containers) > 0 {
		return nil, errors.New("project containers remain")
	}
	if volumes {
		pe, ok := site.host.(projectVolumeEngine)
		if !ok {
			return nil, errComposeUnavailable
		}
		remaining, err := pe.ProjectVolumes(ctx, project)
		if err != nil {
			return nil, site.failure(err, err)
		}
		if len(remaining) > 0 {
			return nil, errors.New("project volumes remain")
		}
	}
	if c.Reserve == nil {
		c.settle(ctx, append(settleClaims, state.Claim{Kind: state.ClaimComposeProject, Name: project}))
	}
	if err := os.RemoveAll(c.composeDir(project)); err != nil {
		return nil, err
	}
	return resolvedVolumes, nil
}

// recoverRemove finishes journaled service deletions. Compose teardown and claims stay for the next removal, which
// reserves its targets before retrying. The app stays applied until a removal completes.
func (c *Controller) recoverRemove(ctx context.Context, op state.Operation, intents []state.Intent) error {
	for _, i := range intents {
		if i.Phase == "finished" {
			continue
		}
		switch i.Kind {
		case removeServiceKind:
			if err := c.deleteBoundService(ctx, i); err == nil {
				if err := c.Store.MarkStep(ctx, op.ID, i.Ordinal, "finished", json.RawMessage(`{}`)); err != nil {
					return errRemoveJournal
				}
			}
		case composeDownKind:
			// A later removal reserves the project before repeating its destructive down.

		}
	}
	interrupted := errRemoveInterrupted
	if op.Kind == "destroy" {
		interrupted = errDestroyInterrupted
	}
	return c.finishRecovery(ctx, op, interruptedOutcome(interrupted, state.Outcome{}))
}
