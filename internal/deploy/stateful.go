package deploy

import (
	"context"
	"fmt"

	"kedgr/internal/reason"
)

// statefulDropBlocker is the refusal for a request that would apply a release of a designated app whose manifest does not
// make it a stateful Compose app.
func statefulDropBlocker(app string) string {
	return fmt.Sprintf("stateful app %s must stay a stateful Compose app; keep kind: compose and stateful: true, or have an admin run kedgr stateful clear %s", app, app)
}

// statefulProjectBlocker is the refusal for a request that would move a designated app to another Compose project.
func statefulProjectBlocker(app string) string {
	return fmt.Sprintf("stateful app %s must keep its Compose project; keep project_name, or have an admin run kedgr stateful clear %s", app, app)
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
		return reason.StatefulStayCompose(req.App)
	}
	applied, compose, err := c.appliedCompose(ctx, req.App)
	if err != nil {
		return err
	}
	if compose && applied.ComposeProject(c.Environment, req.App) != req.Manifest.ComposeProject(c.Environment, req.App) {
		return reason.StatefulKeepProject(req.App)
	}
	return nil
}
