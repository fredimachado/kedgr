package deploy

import (
	"context"
	"errors"
	"slices"
	"sort"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// Submitted holds the manifest and the Compose files supplied for its readers.
type Submitted struct {
	Manifest     manifest.Manifest
	ComposeFiles map[string]string
}

// GuardFinding names a reader and, when applicable, an existing volume.
type GuardFinding struct{ App, Volume string }

// GuardSecret refuses generation when a reader may hold an earlier value.
func (c *Controller) GuardSecret(ctx context.Context, name string, sub *Submitted) (*GuardFinding, error) {
	historyUnavailable := reason.Fixed(reason.SecretGuardHistoryUnavailable)
	releases, err := c.Store.Releases(ctx)
	if err != nil {
		return nil, historyUnavailable
	}
	deployed := map[string]bool{}
	var firstReader string
	for _, release := range releases {
		m, err := manifest.DecodeRelease(release.Manifest, release.App == manifest.ConnectorAppName)
		if err != nil {
			return nil, historyUnavailable
		}
		app, ok := m.Apps[release.App]
		if !ok {
			return nil, historyUnavailable
		}
		deployed[release.App] = true
		if slices.Contains(app.Env.SecretNames(), name) && (firstReader == "" || release.App < firstReader) {
			firstReader = release.App
		}
	}
	historical, err := c.Store.HistoricalSecretReader(ctx, name)
	if err != nil {
		return nil, historyUnavailable
	}
	if historical != "" && (firstReader == "" || historical < firstReader) {
		firstReader = historical
	}
	if firstReader != "" {
		return &GuardFinding{App: firstReader}, nil
	}
	if sub == nil {
		return nil, nil
	}
	ctx = withHostScope(ctx)
	for _, app := range sub.Manifest.SecretReaders(name) {
		a := sub.Manifest.Apps[app]
		fail := func() (*GuardFinding, error) {
			return nil, reason.SecretGuardAppState(app)
		}
		project := ""
		if a.Kind == "compose" {
			project = sub.Manifest.ComposeProject(c.Environment, app)
			if c.Foreign != nil {
				foreign, err := c.Foreign(ctx)
				if err != nil {
					return fail()
				}
				if foreign.Claims[state.Claim{Kind: state.ClaimComposeProject, Name: project}] {
					return nil, composeClaimConflict("project")
				}
			}
		}
		attempted, err := c.Store.DeployAttempted(ctx, app)
		if err != nil {
			return fail()
		}
		if deployed[app] || attempted {
			return &GuardFinding{App: app}, nil
		}
		if c.engine() == nil {
			return fail()
		}
		if a.Kind == "compose" {
			host, _, err := c.appHost(ctx, sub.Manifest, app)
			if err != nil {
				return fail()
			}
			ce, ok := host.(composeEngine)
			if !ok {
				return fail()
			}
			containers, err := ce.ComposeContainers(ctx, project)
			if err != nil {
				return fail()
			}
			if len(containers) > 0 {
				return &GuardFinding{App: app}, nil
			}
			pe, ok := host.(projectVolumeEngine)
			if !ok {
				return fail()
			}
			volumes, err := pe.ProjectVolumes(ctx, project)
			if err != nil {
				return fail()
			}
			if len(volumes) > 0 {
				sort.Strings(volumes)
				return &GuardFinding{App: app, Volume: volumes[0]}, nil
			}
			file, ok := sub.ComposeFiles[app]
			if !ok || manifest.CheckComposeFile([]byte(file)) != nil {
				return fail()
			}
			names, err := manifest.ComposeFixedVolumes([]byte(file))
			if err != nil {
				return fail()
			}
			for _, volume := range names {
				if !engine.ValidName(volume) {
					return fail()
				}
			}
			for _, volume := range names {
				exists, ok := guardVolumeExists(ctx, host, volume)
				if !ok {
					return fail()
				}
				if exists {
					return &GuardFinding{App: app, Volume: volume}, nil
				}
			}
		} else {
			for _, role := range sortedKeys(a.Roles) {
				generated := sub.Manifest.ServiceName(c.Environment, app, role)
				services := []string{generated}
				if explicit := a.Roles[role].Service; explicit != "" && explicit != generated {
					services = append(services, explicit)
				}
				for _, service := range services {
					_, err := c.engine().InspectService(ctx, service)
					if err == nil {
						return &GuardFinding{App: app}, nil
					}
					if !statusIs(err, 404) {
						return fail()
					}
				}
			}
			rawNames := declaredVolumes(a, func(volume string) string { return volume })
			for _, raw := range rawNames {
				if !engine.ValidName(sub.Manifest.VolumeName(c.Environment, raw)) {
					return fail()
				}
			}
			for _, raw := range rawNames {
				volume := sub.Manifest.VolumeName(c.Environment, raw)
				host, _, err := c.volumeHost(ctx, sub.Manifest, raw)
				if err != nil {
					return fail()
				}
				exists, ok := guardVolumeExists(ctx, host, volume)
				if !ok {
					return fail()
				}
				if exists {
					return &GuardFinding{App: app, Volume: volume}, nil
				}
			}
		}
	}
	return nil, nil
}

type volumeExister interface {
	VolumeExists(context.Context, string) (bool, error)
}

// guardVolumeExists reports whether volume name exists on host. A node scope refusal (NotKedgrs) means the volume exists
// there without Kedgr's labels and may still hold data; any other error or a host without VolumeExists fails closed.
func guardVolumeExists(ctx context.Context, host Host, name string) (exists, ok bool) {
	ve, can := host.(volumeExister)
	if !can {
		return false, false
	}
	found, err := ve.VolumeExists(ctx, name)
	if err != nil {
		var status *engine.StatusError
		if errors.As(err, &status) && status.NotKedgrs {
			return true, true
		}
		return false, false
	}
	return found, true
}
