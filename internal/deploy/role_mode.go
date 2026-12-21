package deploy

import (
	"context"
	"encoding/json"

	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

var (
	// errRoleModeSwitch refuses a deploy or rollback that would change a bound role's service between Swarm's
	// replicated and global modes.
	errRoleModeSwitch = reason.Fixed(reason.RoleModeSwitch)
	// errBoundService refuses a plan whose bound service is not the one Kedgr bound, or cannot be read.
	errBoundService = reason.Fixed(reason.BoundServiceUnavailable)
	// errAdoptRoleMode refuses adopting a replicated service into an every_server role.
	errAdoptRoleMode = reason.Fixed(reason.AdoptRoleMode)
)

// managedConnector reports whether req deploys the managed ingress connector, as connectorModeChanges decides it.
func managedConnector(req Request) bool {
	return req.Manifest.Connector && req.App == manifest.ConnectorAppName
}

// checkRoleModes refuses req with errRoleModeSwitch when a role of its app is bound to a live service whose mode
// differs from the mode the manifest gives the role, and with errBoundService when a bound service cannot be judged.
// Without a store, and for the managed connector, it refuses nothing.
func (c *Controller) checkRoleModes(ctx context.Context, req Request) error {
	if c.Store == nil || managedConnector(req) {
		return nil
	}
	bindings, err := c.Store.Bindings(ctx, req.App)
	if err != nil {
		return err
	}
	roles := req.Manifest.Apps[req.App].Roles
	for _, b := range bindings {
		if _, ok := roles[b.Role]; !ok {
			continue
		}
		live, err := c.engine().InspectService(ctx, b.Name)
		if err != nil {
			// Only absence by name and by bound ID lets the deploy recreate the role, as planRoleWork decides it.
			gone, ge := c.boundServiceGone(ctx, b, err)
			if ge != nil || !gone {
				return errBoundService
			}
			continue
		}
		if live.ID != b.ServiceID {
			return errBoundService
		}
		liveGlobal, ok := specGlobalMode(live.Spec)
		if !ok {
			return errBoundService
		}
		_, wantGlobal := req.Manifest.RoleWhere(req.App, b.Role).(manifest.EveryServer)
		if wantGlobal != liveGlobal {
			return errRoleModeSwitch
		}
	}
	return nil
}

// specGlobalMode classifies a Swarm service spec by positive evidence: global when Global is set without Replicated,
// replicated when Replicated is set without Global, and unknown (ok=false) otherwise.
func specGlobalMode(spec json.RawMessage) (global, ok bool) {
	var s serviceModeSpec
	if json.Unmarshal(spec, &s) != nil {
		return false, false
	}
	switch {
	case s.Mode.Global != nil && s.Mode.Replicated == nil:
		return true, true
	case s.Mode.Replicated != nil && s.Mode.Global == nil:
		return false, true
	default:
		return false, false
	}
}

// modeRefusal returns the typed reason of a checkRoleModes or adoption-mode error, or the zero Reason for any other error.
func modeRefusal(err error) reason.Reason {
	if r, ok := reason.From(err); ok {
		switch r.Code() {
		case reason.RoleModeSwitch, reason.BoundServiceUnavailable, reason.AdoptRoleMode:
			return r
		}
	}
	return reason.Reason{}
}
