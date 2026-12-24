package deploy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

var (
	errComposeHostnameService  = reason.Fixed(reason.ComposeHostnameService)
	errComposeHostnameReplicas = reason.Fixed(reason.ComposeHostnameReplicas)
	errComposeHostnameNetwork  = reason.Fixed(reason.ComposeHostnameNetwork)
	errComposeHostnameTarget   = reason.Fixed(reason.ComposeHostnameTarget)
	errComposeHostnameName     = reason.Fixed(reason.ComposeHostnameName)
)

// composeTargetError is errComposeHostnameTarget for the published service that has no usable container.
type composeTargetError struct{ service string }

func (composeTargetError) Error() string { return errComposeHostnameTarget.Text() }
func (composeTargetError) Unwrap() error { return errComposeHostnameTarget }

// ComposeTarget returns the record of a non-one-off container of service, preferring running containers.
// Within that group the lowest replica number wins, then the first name. With all replicas stopped, a stopped one is
// returned so its probe fails. ok is false when service has no such container.
func ComposeTarget(containers []engine.ComposeContainer, service string) (engine.ComposeContainer, bool) {
	var best *engine.ComposeContainer
	for i := range containers {
		c := &containers[i]
		if c.Service != service || c.OneOff {
			continue
		}
		if best != nil {
			switch {
			case (c.State == "running") != (best.State == "running"):
				if c.State != "running" {
					continue
				}
			case c.Number != best.Number:
				if c.Number > best.Number {
					continue
				}
			case c.Name >= best.Name:
				continue
			}
		}
		best = c
	}
	if best == nil {
		return engine.ComposeContainer{}, false
	}
	return *best, true
}

func ComposeDefaultTarget(project, service string) string { return project + "-" + service + "-1" }

// checkComposeHostnames uses resolved names; a sibling's overlay attachment proves nothing about this service.
func checkComposeHostnames(app manifest.App, cfg composeConfigFile, network string) error {
	for _, h := range app.Hostnames {
		svc, ok := cfg.Services[h.Service]
		if !ok {
			return errComposeHostnameService
		}
		if svc.scale() < 1 {
			return errComposeHostnameReplicas
		}
		if !cfg.joins(svc, network) {
			return errComposeHostnameNetwork
		}
	}
	return nil
}

// joins reports whether svc attaches to the Docker network named network.
func (cfg composeConfigFile) joins(svc composeConfigService, network string) bool {
	if namedComposeNetworkMode(svc.NetworkMode) && svc.NetworkMode == network {
		return true
	}
	for key := range svc.Networks {
		if n, found := cfg.Networks[key]; found && n.Name == network {
			return true
		}
	}
	return false
}

// plannedComposeWants predicts names from the render and the already collected inventory, without a live lookup.
func (c *Controller) plannedComposeWants(_ context.Context, req Request, checked composeChecked) ([]RouteWant, error) {
	app := req.Manifest.Apps[req.App]
	if err := checkComposeHostnames(app, checked.Config, req.Manifest.NetworkName(c.Environment)); err != nil {
		return nil, err
	}
	targets := map[string]composeRouteTarget{}
	for _, h := range app.Hostnames {
		svc := checked.Config.Services[h.Service]
		name := svc.ContainerName
		var selected engine.ComposeContainer
		if name == "" {
			ctr, found := ComposeTarget(checked.Containers, h.Service)
			keep := slices.ContainsFunc(checked.Plan.Services, func(s ComposeService) bool { return s.Name == h.Service && s.Action == "keep" })
			if found && keep {
				name, selected = ctr.Name, ctr
			} else {
				number := 1
				if found && ctr.Number > 0 {
					number = ctr.Number
				}
				name = ComposeDefaultTarget(checked.Plan.Project, h.Service)
				if number != 1 {
					name = fmt.Sprintf("%s-%s-%d", checked.Plan.Project, h.Service, number)
				}
			}
		}
		if !validComposeHostnameName(name, h.Service, selected) {
			return nil, errComposeHostnameName
		}
		// Compose made the name itself unless the file gives one.
		targets[h.Service] = composeRouteTarget{name: name, hide: svc.ContainerName != "" && checked.Secrets.in(name, name)}
	}
	return composeRouteWants(req.App, app.Hostnames, targets), nil
}

// liveComposeWants needs positive inventory and shared-overlay evidence before publishing a container's canonical name.
func (c *Controller) liveComposeWants(ctx context.Context, m manifest.Manifest, app string, hosts []manifest.ComposeHostname) ([]RouteWant, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	site, err := c.dockerSite(ctx, m, app)
	if err != nil {
		return nil, err
	}
	containers, err := c.AppComposeContainers(ctx, m, app)
	if err != nil {
		return nil, site.failure(err, errComposeUnavailable)
	}
	if c.engine() == nil {
		return nil, errComposeNetwork
	}
	networkName := m.NetworkName(c.Environment)
	network, err := c.engine().InspectNetwork(ctx, networkName)
	if err != nil || network.Name != networkName || !engine.ValidName(network.ID) {
		return nil, errComposeNetwork
	}
	project := m.ComposeProject(c.Environment, app)
	targets := map[string]composeRouteTarget{}
	for _, h := range hosts {
		ctr, found := ComposeTarget(containers, h.Service)
		if !found || ctr.State != "running" || !slices.Contains(ctr.Networks, network.ID) {
			return nil, composeTargetError{h.Service}
		}
		if !validComposeHostnameName(ctr.Name, h.Service, ctr) {
			return nil, errComposeHostnameName
		}
		targets[h.Service] = composeRouteTarget{name: ctr.Name, custom: !defaultContainerName(project, h.Service, ctr.Name)}
	}
	return composeRouteWants(app, hosts, targets), nil
}

// validComposeHostnameName refuses a name that the connector may not look up as this container. A lookup ignores case. The
// service name is an alias that other projects can share, a local host name is the connector itself, and an IPv4 address,
// also a short one such as 127.1 or 2130706433, is no name at all. Docker drops the final dot of a lookup but keeps it in
// the container's name, so a name that ends in a dot is never found, and WEB.<network>. finds the alias web instead.
func validComposeHostnameName(name, service string, ctr engine.ComposeContainer) bool {
	if !engine.ValidName(name) || strings.HasSuffix(name, ".") || ctr.ID != "" && name == ctr.ID[:min(len(ctr.ID), 12)] {
		return false
	}
	switch host := strings.ToLower(name); host {
	case strings.ToLower(service), "localhost", "ip6-localhost", "ip6-loopback":
		return false
	default:
		return strings.Trim(host, "0123456789.") != ""
	}
}

// composeRouteTarget is the container a service's hostnames route to. hide and custom are RouteWant's HideService and
// CustomService.
type composeRouteTarget struct {
	name         string
	hide, custom bool
}

// composeAppRequest is a request that names app of m, for what only depends on the two.
func composeAppRequest(m manifest.Manifest, app string) Request {
	return Request{DeployRequest: api.DeployRequest{App: app, Manifest: m}}
}

// defaultContainerName reports whether name is one Compose makes itself for a replica of service.
func defaultContainerName(project, service, name string) bool {
	number, ok := strings.CutPrefix(name, project+"-"+service+"-")
	return ok && number != "" && strings.Trim(number, "0123456789") == ""
}

// hiddenContainerService is service, a route's "http://NAME:PORT", without the container's name.
func hiddenContainerService(service string) string {
	return "http://(container name not shown)" + service[strings.LastIndex(service, ":"):]
}

// routeView says what may be shown of the services routes have in state or in the tunnel. It lives for one status or one
// plan, in which it reads the stored secrets once for all apps, and the applied release and variables of an app once, each
// only when a route needs it.
type routeView struct {
	c      *Controller
	stored func() ([][]byte, error)
	apps   map[string]routeApp
}

// routeApp is what decides for the routes of one app.
type routeApp struct {
	compose, unread bool
	project         string
	secrets         func() composeSecrets
}

func (c *Controller) newRouteView(ctx context.Context) routeView {
	return routeView{c: c, stored: sync.OnceValues(func() ([][]byte, error) { return c.redactionValues(ctx) }), apps: map[string]routeApp{}}
}

func (v routeView) app(ctx context.Context, name string) routeApp {
	if a, ok := v.apps[name]; ok {
		return a
	}
	m, compose, err := v.c.appliedCompose(ctx, name)
	a := routeApp{compose: compose, unread: err != nil}
	if compose {
		a.project = m.ComposeProject(v.c.Environment, name)
		a.secrets = sync.OnceValue(func() composeSecrets {
			values, err := v.stored()
			if err == nil {
				values, err = v.c.withComposeAppSecrets(ctx, composeAppRequest(m, name), values)
			}
			return composeSecrets{values: values, unread: err != nil}
		})
	}
	v.apps[name] = a
	return a
}

// service is what may be shown of service, which a route of role of app has. Only a Compose app's file can put a secret in
// it, as the name of a container.
func (v routeView) service(ctx context.Context, app, role, service string) string {
	name, ok := strings.CutPrefix(service, "http://")
	name, _, hasPort := strings.Cut(name, ":")
	if !ok || !hasPort {
		return service
	}
	a := v.app(ctx, app)
	if a.unread || a.compose && !defaultContainerName(a.project, role, name) && a.secrets().in(name, name) {
		return hiddenContainerService(service)
	}
	return service
}

// services is servicesOf with what may be shown of each service of rules, which are for role of app.
func (v routeView) services(ctx context.Context, app, role string, rules []cloudflare.Rule) string {
	shown := make([]cloudflare.Rule, len(rules))
	for i, r := range rules {
		shown[i].Service = v.service(ctx, app, role, r.Service)
	}
	return servicesOf(shown)
}

func composeRouteWants(app string, hosts []manifest.ComposeHostname, targets map[string]composeRouteTarget) []RouteWant {
	var wants []RouteWant
	for _, h := range hosts {
		target := targets[h.Service]
		w := RouteWant{Hostname: h.Hostname, App: app, Role: h.Service, Service: fmt.Sprintf("http://%s:%d", target.name, h.Port), HideService: target.hide, CustomService: target.custom}
		if h.Access != nil {
			w.Access = *h.Access
		}
		wants = append(wants, w)
	}
	return sortedWants(wants)
}

// composeHostnameNotes name each route a Compose preview would publish when the plan holds no ingress changes, such as
// before ingress is applied. They follow the wants' hostname order, so a re-plan yields the same notes.
func composeHostnameNotes(plan *Plan, wants []RouteWant) {
	if plan.Ingress != nil {
		return
	}
	for _, w := range wants {
		plan.Notes = append(plan.Notes, fmt.Sprintf("hostname %s: service %s, target %s", w.Hostname, w.Role, w.shownService()))
	}
}

// finishComposePublish publishes the routes of a Compose release that is already running and recorded in out. The targets
// are read again from the running project, as the planned names were a prediction. A failure here keeps the release: the
// project runs, and the next deploy or ingress apply repairs its routes.
func (c *Controller) finishComposePublish(ctx context.Context, opID string, req Request, ing *ingressPublish, out state.Outcome) state.Outcome {
	if ing == nil {
		return out
	}
	app := req.Manifest.Apps[req.App]
	// The planned wants carry the intended policies. The live lookup below only replaces targets, and may fail, so the
	// protection is recorded first.
	err := ing.sync.recordAccessIntents(ctx, ing.wants)
	if err == nil && len(app.Hostnames) > 0 {
		ing.wants, err = c.liveComposeWants(ctx, req.Manifest, req.App, app.Hostnames)
	}
	if err == nil {
		err = c.publishIngress(ctx, opID, ing, req.ReplaceExisting)
	}
	if err != nil {
		out = failedOutcomeAt(stepComposePublish, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)), out)
		return out
	}
	c.verifyComposeHostnames(ctx, opID, app)
	return out
}

// verifyComposeHostnames asks each published hostname from outside, one group per service in name order, the hostnames of
// a service in manifest order. Like an image deploy's checks, they warn and never change the outcome.
func (c *Controller) verifyComposeHostnames(ctx context.Context, opID string, app manifest.App) {
	if !app.Deploy.Verifies() {
		return
	}
	byService := map[string][]string{}
	for _, h := range app.Hostnames {
		byService[h.Service] = append(byService[h.Service], h.Hostname)
	}
	for _, service := range sortedKeys(byService) {
		c.verifyOutside(ctx, opID, service, byService[service])
	}
}
