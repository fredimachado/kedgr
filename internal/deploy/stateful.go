package deploy

import (
	"context"

	"kedgr/internal/reason"
)

// statefulDropBlocker is the refusal for a request that would apply a release of a designated app whose manifest does not
// make it a stateful Compose app.
func statefulDropBlocker(app string) reason.Reason {
	return reason.StatefulStayCompose(app)
}

// statefulProjectBlocker is the refusal for a request that would move a designated app to another Compose project.
func statefulProjectBlocker(app string) reason.Reason {
	return reason.StatefulKeepProject(app)
}

// refuseStatefulDrop refuses req when the environment holds the app's stateful designation and req's manifest does not
// make the app a stateful Compose app, whatever the kind of the request or of the app. It also refuses a move of such an
// app to another Compose project than its applied release runs under: the old project would keep running, owned by no
// applied app, and another app could claim it and remove its containers as orphans. req is the resolved request: a
// rollback's release, a kept version's manifest, an adoption's manifest. --allow-recreate lifts neither.
func (c *Controller) refuseStatefulDrop(ctx context.Context, req Request) error {
	if c.Store == nil {
		return nil // without a store nothing is ever designated
	}
	designated, err := c.Store.IsStateful(ctx, req.App)
	if err != nil || !designated {
		return err
	}
	if a, ok := req.Manifest.Apps[req.App]; !ok || a.Kind != "compose" || !a.Stateful {
		return statefulDropBlocker(req.App)
	}
	applied, compose, err := c.appliedCompose(ctx, req.App)
	if err != nil {
		return err
	}
	if compose && applied.ComposeProject(c.Environment, req.App) != req.Manifest.ComposeProject(c.Environment, req.App) {
		return statefulProjectBlocker(req.App)
	}
	return nil
}
