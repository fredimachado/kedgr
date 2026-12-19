package deploy

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"kedgr/internal/state"
)

const errUnitRemove Refusal = "the release is applied, but a service left from a higher per_server could not be removed; deploy again"

type unitKey struct {
	role string
	unit int
}

// surplusUnits inspects bound units of role above want and returns them highest unit first.
// A unit that is live with its bound ID, or already gone by name and ID, is carried so removeSurplusUnits deletes it and
// settles its claim after the barrier. Any other state refuses before anything changes.
func (c *Controller) surplusUnits(ctx context.Context, d *deployRun, bindings []state.Binding, role string, want int) ([]state.Binding, bool) {
	var surplus []state.Binding
	for _, b := range bindings {
		if b.Role == role && b.Unit > want {
			surplus = append(surplus, b)
		}
	}
	slices.SortFunc(surplus, func(a, b state.Binding) int { return cmp.Compare(b.Unit, a.Unit) })
	for _, b := range surplus {
		live, e := c.engine().InspectService(ctx, b.Name)
		if e != nil {
			gone, ge := c.boundServiceGone(ctx, b, e)
			if ge != nil || !gone {
				d.outcome.Err = "bound service unavailable"
				d.outcome = failedAt(stepDeploySurplus, d.outcome.Err)
				return nil, false
			}
			continue
		}
		if live.ID != b.ServiceID {
			d.outcome.Err = "bound service unavailable"
			d.outcome = failedAt(stepDeploySurplus, d.outcome.Err)
			return nil, false
		}
		if !ownedBinding(live.Spec, d.prepared.Request.Manifest.Project, c.Environment, b) {
			d.outcome.Err = "bound service ownership changed"
			d.outcome = failedAt(stepDeploySurplus, d.outcome.Err)
			return nil, false
		}
	}
	return surplus, true
}

// removeSurplusUnits deletes bound units left from a higher per_server, highest unit first, after the barrier and
// post-deploy commands. Each confirmed deletion drops its binding from the release and settles its claim; it stops at the
// first error so unremoved units stay bound.
func (c *Controller) removeSurplusUnits(ctx context.Context, d *deployRun) error {
	for _, b := range d.surplus {
		if err := c.deleteBoundService(ctx, state.Intent{Name: b.Name, ServiceID: b.ServiceID}); err != nil {
			return err
		}
		d.outcome.Release.Bindings = slices.DeleteFunc(slices.Clone(d.outcome.Release.Bindings), func(x state.Binding) bool {
			return x.App == b.App && x.Role == b.Role && x.Unit == b.Unit
		})
	}
	return nil
}

// unitNotes describes the units a deploy adds or removes for roles that already have at least one bound unit, in role
// order and unit order. A first deploy of a role emits no note.
func (c *Controller) unitNotes(ctx context.Context, req Request) ([]string, error) {
	if c.Store == nil || req.Adopt {
		return nil, nil
	}
	app, ok := req.Manifest.Apps[req.App]
	if !ok || app.Kind != "image" {
		return nil, nil
	}
	bindings, err := c.Store.Bindings(ctx, req.App)
	if err != nil {
		return nil, err
	}
	byRole := map[string][]state.Binding{}
	boundUnit := map[unitKey]bool{}
	for _, b := range bindings {
		byRole[b.Role] = append(byRole[b.Role], b)
		boundUnit[unitKey{b.Role, b.Unit}] = true
	}
	var notes []string
	for _, role := range sortedKeys(app.Roles) {
		roleBindings := byRole[role]
		if len(roleBindings) == 0 {
			continue
		}
		slices.SortFunc(roleBindings, func(a, b state.Binding) int { return cmp.Compare(a.Unit, b.Unit) })
		want := req.Manifest.RoleUnits(req.App, role)
		var adds []string
		for unit := 1; unit <= want; unit++ {
			if !boundUnit[unitKey{role, unit}] {
				adds = append(adds, req.Manifest.UnitServiceName(c.Environment, req.App, role, unit))
			}
		}
		if len(adds) > 0 {
			notes = append(notes, fmt.Sprintf("role %s: per_server %d adds %s", role, want, strings.Join(adds, ", ")))
		}
		var removes []string
		for _, b := range roleBindings {
			if b.Unit > want {
				removes = append(removes, b.Name)
			}
		}
		if len(removes) > 0 {
			notes = append(notes, fmt.Sprintf("role %s: per_server %d removes %s once the new release is verified", role, want, strings.Join(removes, ", ")))
		}
	}
	return notes, nil
}
