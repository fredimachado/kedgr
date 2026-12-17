package deploy

import (
	"context"
	"fmt"
	"slices"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
)

const (
	errComposeHostnameService  Refusal = "published Compose service is not defined"
	errComposeHostnameReplicas Refusal = "published Compose service must have at least one replica"
	errComposeHostnameNetwork  Refusal = "published Compose service must join the shared network"
	errComposeHostnameTarget   Refusal = "published Compose service has no usable running container on the shared network"
	errComposeHostnameName     Refusal = "published Compose service has an invalid container name"
)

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
			return nil, errComposeHostnameTarget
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
		wants = append(wants, RouteWant{Hostname: h.Hostname, App: app, Role: h.Service, Service: fmt.Sprintf("http://%s:%d", targets[h.Service], h.Port)})
	}
	return sortedWants(wants)
}
