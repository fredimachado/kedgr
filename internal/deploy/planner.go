package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"kedgr/internal/state"
	"maps"
	"sort"
	"time"

	"github.com/distribution/reference"
	digest "github.com/opencontainers/go-digest"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

// resolveImageTimeout bounds a registry tag lookup inside the agent. Dry-run and approval
// planning answer before response headers, and the CLI waits 20s for those headers.
const resolveImageTimeout = 15 * time.Second

type preparedPlan struct {
	Request   Request
	Image     string
	NetworkID string
	Auth      *engine.RegistryAuth
	Env       []string
	// Identity is the KEDGR_* values of the app's containers; Env stays the app's own variables.
	Identity identity
	// LogDriver is the daemon's default log driver, which decides the rotation of a role that sets no logging.
	LogDriver string
}

// identity is what an image app's container knows about itself, as the KEDGR_* variables. It holds only values that
// change with the image or never, so a deploy that keeps the version gives its containers the same variables.
type identity struct {
	Environment, Project, App, Version, Digest string
}

// env returns the KEDGR_* variables of a container of role, sorted. role is "" for a one-off container, which belongs to
// the app rather than a role; KEDGR_ROLE is then set and empty.
func (i identity) env(role string) []string {
	vars := []string{
		"KEDGR_APP=" + i.App,
		"KEDGR_ENVIRONMENT=" + i.Environment,
		"KEDGR_IMAGE_DIGEST=" + i.Digest,
		"KEDGR_PROJECT=" + i.Project,
		"KEDGR_ROLE=" + role,
		"KEDGR_VERSION=" + i.Version,
	}
	sort.Strings(vars)
	return vars
}

// containerEnv is the full environment of a container of role: the app's own variables and the KEDGR_* ones, sorted.
func (p preparedPlan) containerEnv(role string) []string {
	env := append(append([]string(nil), p.Env...), p.Identity.env(role)...)
	sort.Strings(env)
	return env
}

// logDriverEngine reads the daemon's default log driver. An engine without it gets no default rotation.
type logDriverEngine interface {
	LoggingDriver(context.Context) (string, error)
}

// daemonLogDriver is the daemon's default log driver, or "" when the engine cannot tell. A failed read is an error: a
// deploy must not silently drop the rotation.
func (c *Controller) daemonLogDriver(ctx context.Context) (string, error) {
	le, ok := c.agentHostOr().(logDriverEngine)
	if !ok {
		return "", nil
	}
	d, err := le.LoggingDriver(ctx)
	if err != nil {
		return "", errors.New("Docker log driver unavailable") //nolint:staticcheck // Docker is a proper name.
	}
	return d, nil
}

// requestedTag returns the tag of a resolved image reference ("ghcr.io/x/y:v1.0.2" -> "v1.0.2"), or "" when the reference has
// none, as a digest has none. The tag is a label only: the digest is what runs.
func requestedTag(image string) string {
	ref, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return ""
	}
	if t, ok := ref.(reference.NamedTagged); ok {
		return t.Tag()
	}
	return ""
}

func (c *Controller) prepare(ctx context.Context, req Request, image string) (result Plan, resultErr error) {
	check := "deployment role health configuration"
	defer func() {
		if resultErr != nil {
			resultErr = preflightCheck(check, resultErr)
		}
	}()
	// The tag is read from the requested image: prepare pins p.Image to its digest below.
	p := Plan{App: req.App, Image: image, Tag: requestedTag(image)}
	app := req.Manifest.Apps[req.App]
	for role := range app.Roles {
		p.Roles = append(p.Roles, role)
	}
	sort.Strings(p.Roles)
	for _, role := range p.Roles {
		if order, reason := app.UpdateOrder(role); order == manifest.StopFirst {
			p.Notes = append(p.Notes, "role "+role+": "+order+", "+reason)
		}
		threshold, err := app.Roles[role].Health.UptimeThreshold()
		if err != nil {
			return Plan{}, err
		}
		if threshold > 0 {
			p.Notes = append(p.Notes, fmt.Sprintf("role %s: uptime %s", role, threshold))
		}
		readiness, err := app.ReadinessPolicy(role)
		if err != nil {
			return Plan{}, err
		}
		if readiness != nil {
			p.Notes = append(p.Notes, fmt.Sprintf("role %s: readiness GET %s wants %d within %s", role, readiness.Path, readiness.Status, readiness.Timeout))
		}
	}

	check = "deployment overlay network"
	if c.engine() == nil {
		return Plan{}, errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.
	}
	n, err := c.engine().InspectNetwork(ctx, req.Manifest.NetworkName(c.Environment))
	if err != nil {
		return Plan{}, errors.New("overlay network unavailable")
	}
	if n.Name != req.Manifest.NetworkName(c.Environment) || n.Driver != "overlay" || n.Scope != "swarm" || !n.Attachable {
		return Plan{}, errors.New("network must be an attachable swarm overlay")
	}
	check = "connector replacement"
	if replace, err := c.planConnectorReplacement(ctx, req); err != nil {
		return Plan{}, err
	} else if replace {
		p.Notes = append(p.Notes, connectorReplaceNote)
	}
	check = "role mode"
	if err := c.checkRoleModes(ctx, req); err != nil {
		return Plan{}, err
	}
	if notes, err := c.unitNotes(ctx, req); err != nil {
		return Plan{}, err
	} else {
		p.Notes = append(p.Notes, notes...)
	}
	check = "deployment image reference"
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return Plan{}, err
	}
	host := reference.Domain(named)
	check = "deployment registry credentials"
	auth, err := c.registryAuth(ctx, req.Manifest, host, req.DryRun)
	if err != nil {
		return Plan{}, err
	}
	check = "deployment workload secrets"
	if c.planHook != nil {
		if err := c.planHook(ctx, req); err != nil {
			return Plan{}, err
		}
	}
	for _, name := range app.Env.SecretNames() {
		if _, err := c.workloadSecret(ctx, name); err != nil {
			return Plan{}, err
		}
	}
	check = "deployment image resolution"
	if _, ok := named.(reference.Canonical); !ok {
		// A tag resolves to one digest in the registry, so one server that will run the image asks, the first readImage
		// offers: the agent's when it is eligible. The deploy then pulls the digest on each.
		if c.hosts() == nil {
			return Plan{}, errHostsUnavailable
		}
		var h Host
		err := c.readImage(ctx, releaseWheres(req.Manifest, req.App, !req.rollback), func(found Host) bool {
			h = found
			return true
		})
		if err != nil {
			return Plan{}, err
		}
		resolveCtx, stopResolve := context.WithTimeout(ctx, resolveImageTimeout)
		d, err := h.ResolveImage(resolveCtx, image, auth)
		stopResolve()
		if err != nil {
			return Plan{}, resolutionFailure(check, err)
		}
		pinned, err := reference.WithDigest(reference.TrimNamed(named), digest.Digest(d))
		if err != nil {
			return Plan{}, errors.New("invalid resolved image digest")
		}
		p.Image = pinned.String()
	}
	check = "deployment routes"
	if req.DryRun {
		wants, err := c.routeWants(ctx, req.Manifest, []string{req.App})
		if err != nil {
			return Plan{}, err
		}
		if err = c.dryRunPublish(ctx, &p, req, wants); err != nil {
			return Plan{}, err
		}
	}
	return p, nil
}

func (c *Controller) registryAuth(ctx context.Context, m manifest.Manifest, host string, dryRun bool) (*engine.RegistryAuth, error) {
	reg, ok := m.Registries[host]
	if !ok {
		return nil, nil
	}
	if c.Store == nil {
		return nil, errors.New("registry credential unavailable")
	}
	info, value, err := c.Store.Secret(ctx, reg.PasswordSecret)
	if err != nil || info.Registry != host {
		const message = "registry credential unavailable for image host"
		if dryRun && (err == nil || errors.Is(err, sql.ErrNoRows)) {
			return nil, api.OperationFailure(message, err)
		}
		return nil, errors.New(message)
	}
	return &engine.RegistryAuth{Username: reg.Username, Password: string(value), ServerAddress: host}, nil
}

func (c *Controller) prepareExecution(ctx context.Context, req Request, p Plan) (preparedPlan, error) {
	n, err := c.engine().InspectNetwork(ctx, req.Manifest.NetworkName(c.Environment))
	if err != nil || n.Name != req.Manifest.NetworkName(c.Environment) || n.Driver != "overlay" || n.Scope != "swarm" || !n.Attachable {
		return preparedPlan{}, errors.New("overlay network unavailable")
	}
	out := preparedPlan{Request: req, Image: p.Image, NetworkID: n.ID}
	named, err := reference.ParseNormalizedNamed(p.Image)
	if err != nil {
		return out, err
	}
	// prepare pins every image, so a reference without a digest is an error rather than an empty KEDGR_IMAGE_DIGEST.
	canonical, ok := named.(reference.Canonical)
	if !ok {
		return out, errors.New("image is not pinned to a digest")
	}
	out.Identity = identity{Environment: c.Environment, Project: req.Manifest.Project, App: req.App, Version: p.Tag, Digest: canonical.Digest().String()}
	host := reference.Domain(named)
	out.Auth, err = c.registryAuth(ctx, req.Manifest, host, false)
	if err != nil {
		return out, err
	}
	app := req.Manifest.Apps[req.App]
	vars, err := c.resolveEnv(ctx, app.Env)
	if err != nil {
		return out, err
	}
	for _, v := range vars {
		out.Env = append(out.Env, v.Name+"="+v.Value)
	}
	sort.Strings(out.Env)
	logDriver, err := c.daemonLogDriver(ctx)
	if err != nil {
		return out, err
	}
	out.LogDriver = logDriver
	return out, nil
}

// adoptionVolumeMismatch prevents a later deploy from silently replacing an adopted service's data.
func adoptionVolumeMismatch(live, desired json.RawMessage) error {
	type mounts struct {
		TaskTemplate struct {
			ContainerSpec struct {
				Mounts []struct{ Type, Source, Target string }
			}
		}
	}
	var before, after mounts
	if json.Unmarshal(live, &before) != nil || json.Unmarshal(desired, &after) != nil {
		return errors.New("invalid adoption mounts")
	}
	for _, existing := range before.TaskTemplate.ContainerSpec.Mounts {
		if existing.Type != "volume" {
			continue
		}
		matched := false
		for _, wanted := range after.TaskTemplate.ContainerSpec.Mounts {
			if wanted.Type == "volume" && wanted.Target == existing.Target && wanted.Source == existing.Source {
				matched = true
				break
			}
		}
		if !matched {
			return reason.AdoptionVolumeChange(existing.Source)
		}
	}
	return nil
}

// planAdoption inspects existing services without creating, updating, or pulling anything.
func (c *Controller) planAdoption(ctx context.Context, req Request) (plan Plan, resultBindings []state.Binding, resultErr error) {
	check := "adoption manifest"
	defer func() {
		if resultErr != nil {
			resultErr = preflightCheck(check, resultErr)
		}
	}()
	if err := req.Manifest.Validate(); err != nil {
		return Plan{}, nil, err
	}
	app, ok := req.Manifest.Apps[req.App]
	if !ok || app.Kind != "image" {
		return Plan{}, nil, errors.New("image app required")
	}
	if c.engine() == nil {
		return Plan{}, nil, errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.
	}
	check = "adoption network"
	net, err := c.engine().InspectNetwork(ctx, req.Manifest.NetworkName(c.Environment))
	if err != nil || net.Name != req.Manifest.NetworkName(c.Environment) || net.Driver != "overlay" || net.Scope != "swarm" || !net.Attachable {
		return Plan{}, nil, errors.New("overlay network unavailable")
	}
	check = "adoption log driver"
	daemonDriver, err := c.daemonLogDriver(ctx)
	if err != nil {
		return Plan{}, nil, err
	}
	check = "adoption image"
	expected, err := reference.ParseNormalizedNamed(app.Image)
	if err != nil {
		return Plan{}, nil, err
	}
	check = "adoption bindings"
	var existing []state.Binding
	if c.Store != nil {
		existing, err = c.Store.Bindings(ctx, "")
		if err != nil {
			return Plan{}, nil, err
		}
	}
	roles := make([]string, 0, len(app.Roles))
	for role := range app.Roles {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	p := Plan{App: req.App, Roles: roles}
	var running reference.Canonical
	bindings := make([]state.Binding, 0, len(roles))
	for _, role := range roles {
		check = "adoption service name"
		r := app.Roles[role]
		if r.Service == "" {
			return Plan{}, nil, errAdoptServiceName
		}
		check = "adoption service inspection"
		live, e := c.engine().InspectService(ctx, r.Service)
		if e != nil || live.ID == "" {
			return Plan{}, nil, errors.New("adoption service unavailable")
		}
		check = "adoption binding conflict"
		for _, b := range existing {
			if (b.Name == r.Service || b.ServiceID == live.ID) && (b.App != req.App || b.Role != role) {
				return Plan{}, nil, errAdoptBindingConflict
			}
		}
		check = "adoption service specification"
		var spec struct {
			Name         string
			TaskTemplate struct {
				ContainerSpec struct {
					Image       string
					Healthcheck json.RawMessage
					Env         []string
				}
			}
		}
		if json.Unmarshal(live.Spec, &spec) != nil || spec.Name != r.Service {
			return Plan{}, nil, errors.New("incompatible adoption service")
		}
		if isGlobalSpec(live.Spec) {
			return Plan{}, nil, errAdoptGlobalService
		}
		desiredCount, e := snapshotDesiredTasks(live)
		if e != nil {
			return Plan{}, nil, errors.New("incompatible adoption service")
		}
		if desiredCount < 1 {
			return Plan{}, nil, errAdoptZeroReplicas
		}
		if _, global := req.Manifest.RoleWhere(req.App, role).(manifest.EveryServer); global {
			return Plan{}, nil, errAdoptRoleMode
		}
		check = "adoption running image"
		img, e := reference.ParseNormalizedNamed(spec.TaskTemplate.ContainerSpec.Image)
		if e != nil {
			return Plan{}, nil, errors.New("running image identity unavailable")
		}
		canonical, ok := img.(reference.Canonical)
		if !ok || reference.TrimNamed(canonical).Name() != reference.TrimNamed(expected).Name() {
			return Plan{}, nil, errAdoptRunningImage
		}
		if running != nil && !sameDigestImage(running, canonical) {
			return Plan{}, nil, errAdoptDifferentDigests
		}
		running = canonical
		pinned, e := reference.WithDigest(reference.TrimNamed(canonical), canonical.Digest())
		if e != nil {
			return Plan{}, nil, errors.New("running image identity unavailable")
		}
		p.Image = pinned.String()
		// The release's spec of the role, which the first deploy sends. It runs the image the service runs now, so that the
		// image is not a difference, and takes the service's own values for the secret variables, which are read at deploy.
		check = "adoption health configuration"
		order, _ := app.UpdateOrder(role)
		desired, e := serviceSpec(c.Environment, req.Manifest.Project, req.App, role, req.Manifest.ServiceName(c.Environment, req.App, role), "adoption", net.ID, spec.TaskTemplate.ContainerSpec.Image, func(v string) string { return req.Manifest.VolumeName(c.Environment, v) }, adoptionEnv(app.Env, spec.TaskTemplate.ContainerSpec.Env), r, req.Manifest.RoleWhere(req.App, role), order, func() string {
			if app.Deploy.DrainTimeout == "" {
				return "30s"
			}
			return app.Deploy.DrainTimeout
		}(), spec.TaskTemplate.ContainerSpec.Healthcheck, daemonDriver)
		if e != nil {
			if errors.Is(e, errRoleHealthcheck) {
				return Plan{}, nil, errAdoptHealth
			}
			return Plan{}, nil, errors.New("adoption health configuration unavailable")
		}
		check = "adoption service specification"
		if desired, e = renamed(desired, r.Service); e != nil {
			return Plan{}, nil, errors.New("invalid desired role")
		}
		if e = adoptableService(live.Spec, net.ID); e != nil {
			return Plan{}, nil, e
		}
		check = "adoption volumes"
		if e = adoptionVolumeMismatch(live.Spec, desired); e != nil {
			return Plan{}, nil, e
		}
		p.Changes = append(p.Changes, specChanges(role, live.Spec, desired)...)
		check = "adoption health configuration"
		threshold, e := r.Health.UptimeThreshold()
		if e != nil {
			return Plan{}, nil, e
		}
		if threshold > 0 {
			p.Changes = append(p.Changes, fmt.Sprintf("role %s: the first deploy disables the Docker health check and applies uptime %s", role, threshold))
		}
		check = "adoption health"
		tasks, e := c.engine().ServiceTasks(ctx, live.ID)
		if e != nil {
			return Plan{}, nil, &preflightFailure{check: check, category: "task list unavailable", err: errors.New("adoption health unavailable")}
		}
		var service struct{ TaskTemplate json.RawMessage }
		if json.Unmarshal(live.Spec, &service) != nil {
			return Plan{}, nil, errors.New("incompatible adoption service")
		}
		match := templateTaskMatch(live.ID, canonical, service.TaskTemplate)
		slots := map[uint64]bool{}
		var unread error // why the first replica that could not be read was not
		for _, t := range tasks {
			if match.matches(t) && t.DesiredState == "running" && t.State == "running" && t.Slot > 0 && t.ContainerID != "" {
				health, e := c.taskHealth(ctx, t)
				if e != nil {
					if unread == nil {
						unread = c.unreadAdoption(ctx, t, e)
					}
				} else if health == "healthy" {
					slots[t.Slot] = true
				}
			}
		}
		if !slotsCover(slots, desiredCount) {
			if unread != nil {
				return Plan{}, nil, &preflightFailure{check: check, category: "container health unavailable", err: unread}
			}
			return Plan{}, nil, &preflightFailure{check: check, category: "service not healthy", err: errAdoptNotHealthy}
		}
		bindings = append(bindings, state.Binding{App: req.App, Role: role, Name: r.Service, ServiceID: live.ID, Unit: 1})
	}
	check = "adoption selector"
	if req.Version != "" {
		selected, e := req.Manifest.CheckImageDeploy(req.App, req.Version, true)
		if e != nil {
			return Plan{}, nil, errAdoptSelector
		}
		selRef, e := reference.ParseNormalizedNamed(selected)
		selCanonical, ok := selRef.(reference.Canonical)
		if e != nil || !ok || running == nil || !sameDigestImage(selCanonical, running) {
			return Plan{}, nil, errAdoptSelector
		}
	}
	check = "adoption placement"
	if err := c.checkPlacement(ctx, req.Manifest, []string{req.App}, true); err != nil {
		return Plan{}, nil, err
	}
	return p, bindings, nil
}

// checkNetworkNames compares generated aliases with the names that existing and adopted roles actually use.
func (c *Controller) checkNetworkNames(ctx context.Context, req Request) error {
	if composeRequest(req) {
		return nil
	}
	m := req.Manifest
	m.Apps = map[string]manifest.App{}
	if req.Kind == "ingress" {
		if m.Ingress == nil {
			return nil
		}
		connector, _, err := m.ConnectorApp()
		if err != nil {
			return err
		}
		m.Apps[manifest.ConnectorAppName] = connector
		req.App = manifest.ConnectorAppName
	} else if app, ok := req.Manifest.Apps[req.App]; ok {
		m.Apps[req.App] = app
	}
	m.Ingress = nil
	names := map[string][]string{}
	boundUnits := map[unitKey]bool{}
	if c.Store != nil {
		bindings, err := c.Store.Bindings(ctx, "")
		if err != nil {
			return err
		}
		for _, b := range bindings {
			key := b.App + "/" + b.Role
			names[key] = append(names[key], b.Name)
			if b.App == req.App {
				boundUnits[unitKey{b.Role, b.Unit}] = true
			}
			app := m.Apps[b.App]
			app.Kind = "image"
			app.Roles = maps.Clone(app.Roles)
			if app.Roles == nil {
				app.Roles = map[string]manifest.Role{}
			}
			if _, ok := app.Roles[b.Role]; !ok {
				app.Roles[b.Role] = manifest.Role{}
			}
			m.Apps[b.App] = app
		}
	}
	if req.Adopt {
		for role, r := range m.Apps[req.App].Roles {
			if r.Service != "" {
				names[req.App+"/"+role] = []string{r.Service}
			}
		}
	} else if app, ok := m.Apps[req.App]; ok {
		for _, role := range sortedKeys(app.Roles) {
			want := m.RoleUnits(req.App, role)
			key := req.App + "/" + role
			for unit := 1; unit <= want; unit++ {
				if !boundUnits[unitKey{role, unit}] {
					names[key] = append(names[key], m.UnitServiceName(c.Environment, req.App, role, unit))
				}
			}
		}
	}
	conflicts := m.NetworkNameConflicts(c.Environment, func(app, role string) ([]string, bool) {
		return names[app+"/"+role], app == req.App && !req.Adopt
	}, req.App)
	if len(conflicts) != 0 {
		first := conflicts[0]
		return reason.NetworkNameConflict(first.Name, first.FirstApp, first.FirstRole, first.SecondApp, first.SecondRole)
	}
	return nil
}
