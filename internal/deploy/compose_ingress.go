package deploy

import (
	"context"
	"fmt"
	"slices"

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
		joined := namedComposeNetworkMode(svc.NetworkMode) && svc.NetworkMode == network
		for key := range svc.Networks {
			n, found := cfg.Networks[key]
			if found && n.Name == network {
				joined = true
			}
		}
		if !joined {
			return errComposeHostnameNetwork
		}
	}
	return nil
}

// plannedComposeWants predicts names from the render and the already collected inventory, without a live lookup.
func (c *Controller) plannedComposeWants(_ context.Context, req Request, checked composeChecked) ([]RouteWant, error) {
	app := req.Manifest.Apps[req.App]
	if err := checkComposeHostnames(app, checked.Config, req.Manifest.NetworkName(c.Environment)); err != nil {
		return nil, err
	}
	targets := map[string]string{}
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
		targets[h.Service] = name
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
	targets := map[string]string{}
	for _, h := range hosts {
		ctr, found := ComposeTarget(containers, h.Service)
		if !found || ctr.State != "running" || !slices.Contains(ctr.Networks, network.ID) {
			return nil, composeTargetError{h.Service}
		}
		if !validComposeHostnameName(ctr.Name, h.Service, ctr) {
			return nil, errComposeHostnameName
		}
		targets[h.Service] = ctr.Name
	}
	return composeRouteWants(app, hosts, targets), nil
}

func validComposeHostnameName(name, service string, ctr engine.ComposeContainer) bool {
	return engine.ValidName(name) && name != service && (ctr.ID == "" || name != ctr.ID[:min(len(ctr.ID), 12)])
}

func composeRouteWants(app string, hosts []manifest.ComposeHostname, targets map[string]string) []RouteWant {
	var wants []RouteWant
	for _, h := range hosts {
		w := RouteWant{Hostname: h.Hostname, App: app, Role: h.Service, Service: fmt.Sprintf("http://%s:%d", targets[h.Service], h.Port)}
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
		plan.Notes = append(plan.Notes, fmt.Sprintf("hostname %s: service %s, target %s", w.Hostname, w.Role, w.Service))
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
