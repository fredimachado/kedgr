package deploy

import (
	"context"
	"errors"
	"time"

	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// Refusal is a planning error whose text is safe to show to API clients.
type Refusal string

func (r Refusal) Error() string { return string(r) }

var (
	errNoMigration      = reason.Fixed(reason.RollbackNoMigration)
	errSourceMissing    = reason.Fixed(reason.RollbackSourceMissing)
	errNoRevertCommand  = reason.Fixed(reason.RollbackNoRevertCommand)
	errSourceImage      = reason.Fixed(reason.RollbackSourceImage)
	errSourceNotPinned  = reason.Fixed(reason.RollbackSourceNotPinned)
	errTargetMissing    = reason.Fixed(reason.RollbackTargetMissing)
	errNoEarlierRelease = reason.Fixed(reason.RollbackNoEarlierRelease)
	errRevertCompose    = reason.Fixed(reason.RollbackRevertCompose)
	errReleaseRetired   = reason.Fixed(reason.ReleaseRetired)
	errNewerRelease     = reason.Fixed(reason.RollbackNewerRelease)
	errBadRevertCommand = reason.Fixed(reason.RollbackBadRevertCommand)
	errAdminRequired    = reason.Fixed(reason.RollbackAdminRequired)
	errNotRecovering    = reason.Fixed(reason.RecoveryNotWaiting)
	errResolveAdmin     = reason.Fixed(reason.RecoveryResolveAdmin)
)

const (
	errReplaceAdmin          Refusal = "replacing existing routes or records requires administrator access"
	errCloudflareSecret      Refusal = "Cloudflare API token secret unavailable"
	errCloudflareToken       Refusal = "Cloudflare token check failed"
	errCloudflareUnavailable Refusal = "Cloudflare unavailable"
	errCloudflareReconnect   Refusal = "managed Cloudflare credential does not cover the required account or zones; run kedgr cloudflare connect"
	errTunnelForeign         Refusal = "tunnel is managed by another hosted environment"
	errTunnelNotRemote       Refusal = "tunnel is not remotely managed"
	errIngressConflict       Refusal = "ingress hostname conflict"
	errIngressPublish        Refusal = "ingress publish failed"
	errIngressNotConfigured  Refusal = "managed ingress is not configured"
	errTunnelToken           Refusal = "tunnel token unavailable"
	errTunnelTokenRemoval    Refusal = "tunnel token removal failed"
	errConnectorRemoval      Refusal = "connector removal failed"
	errIngressState          Refusal = "ingress state recording failed"
	errIngressNotApplied     Refusal = "managed ingress is not applied; run ingress apply"
	errIngressChanged        Refusal = "managed ingress changed; run ingress apply"

	// A permission text names only Cloudflare's authorization refusal in that API family.
	errAccessTeam                           Refusal = "Cloudflare Zero Trust needs a team name; set up Zero Trust for this account"
	errAccessAppsPermission                 Refusal = "Cloudflare Access needs Apps and Policies Edit permission"
	errAccessOrganizationsPermission        Refusal = "Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission"
	errManagedAccessAppsPermission          Refusal = "Cloudflare Access needs Apps and Policies Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential"
	errManagedAccessOrganizationsPermission Refusal = "Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential"
	errAccessUnavailable                    Refusal = "Cloudflare Access is unavailable"
	errAccessConflict                       Refusal = "Cloudflare Access configuration conflicts with this hostname"
	errAccessUpdate                         Refusal = "Cloudflare Access update failed"
	errAccessRevoke                         Refusal = "Cloudflare Access token revocation failed"
)

var errRevertMismatch = errors.New("schema revert did not reach target")

// runSchemaRevert runs the migration's revert from its own image, after the service is rolled back to the release before it when needed.
func (c *Controller) runSchemaRevert(ctx context.Context, op state.Operation, actor Actor, req Request) (outcome state.Outcome) {
	ctx = withHostScope(ctx)
	sr, err := c.schemaRevertPlan(ctx, req)
	if err != nil {
		return failureAt(stepRollbackMigration, refusalOr(err, reason.Fixed(reason.SchemaRevertUnavailable)))
	}
	// The image rollback is resolved and checked against the stateful designation and the cluster's placement before
	// anything is reserved or pulled, so a refused revert changes neither Docker nor the record of acquired images.
	var resolved Request
	if sr.Image != nil {
		imgReq := req
		imgReq.RevertSchema = false
		imgReq.TargetRelease = sr.Image.ID
		if resolved, err = c.rollbackRequest(ctx, imgReq); err != nil {
			return failureAt(stepRollbackRelease, reason.Fixed(reason.RollbackNoEarlierRelease))
		}
		resolved.Kind = "deploy"
		if err = c.refuseStatefulDrop(ctx, resolved); err != nil {
			c.recordPreflight(ctx, op.ID, "stateful designation", err)
			var r Refusal
			if errors.As(err, &r) {
				return failedAt(stepRollbackStateful, string(r))
			}
			return failedAt(stepRollbackStateful, "deployment preflight failed")
		}
		// The rollback runs no command: the revert commands run from the migration's release, checked below.
		if err = c.checkPlacement(ctx, resolved.Manifest, []string{resolved.App}, false); err != nil {
			c.recordPreflight(ctx, op.ID, "placement", err)
			var r Refusal
			if errors.As(err, &r) && placementRefusal(r) {
				return failedAt(stepRollbackPlacement, string(r))
			}
			return failedAt(stepRollbackPlacement, "deployment preflight failed")
		}
		if err = c.checkRoleModes(ctx, resolved); err != nil {
			c.recordPreflight(ctx, op.ID, "role mode", err)
			if r := modeRefusal(err); !r.IsZero() {
				return failureAt(stepRollbackMode, r)
			}
			return failureAt(stepRollbackMode, reason.Fixed(reason.DeployPreflightFailed))
		}
	}
	if err = c.checkCommandPlacement(ctx, sr.Prepared.Request.Manifest, sr.Prepared.Request.App); err != nil {
		c.recordPreflight(ctx, op.ID, "placement", err)
		var r Refusal
		if errors.As(err, &r) && placementRefusal(r) {
			return failedAt(stepRollbackCommandPlacement, string(r))
		}
		return failedAt(stepRollbackCommandPlacement, "deployment preflight failed")
	}
	if c.Reserve != nil {
		claims, err := c.reserveNames(ctx, req)
		if err != nil {
			return failedWith(stepRollbackReservation, err)
		}
		defer func() {
			settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			c.dropReservation(settleCtx, claims)
		}()
	}
	// The revert image may have been pruned since the migration ran; check it before the service changes.
	// The revert commands have no role: they run where the app's own placement says.
	if _, failure, err := c.ensureImage(ctx, sr.Prepared, []manifest.Where{sr.Prepared.Request.Manifest.RoleWhere(sr.Prepared.Request.App, "")}); err != nil {
		// Transitional until slice 4 part 3 converts placement refusals to reason.Reason.
		var r Refusal
		if failure.Code() == reason.PlacementCheckFailed && errors.As(err, &r) && placementRefusal(r) && r != errPlacementCheck {
			return failedWithStepReason(stepRollbackImage, string(r))
		}
		return failureAt(stepRollbackImage, refusalOr(failure, reason.Fixed(reason.ImageInspectionFailed)))
	}
	out := state.Outcome{State: "succeeded"}
	if sr.Image != nil {
		// The older code must serve on the newer schema before the schema moves back.
		out, _ = c.runDeploy(ctx, op, actor, resolved, true)
		if out.State != "succeeded" {
			return out
		}
	}
	before, after, err := c.runRevert(ctx, op.ID, sr)
	out.SchemaBefore, out.SchemaAfter = before, after
	switch {
	case err == nil:
	case errors.Is(err, ErrOneOffUncertain):
		// Recovery owns the rest: it stops any revert container still running, then finishes the operation.
		return state.Outcome{State: "recovery_required", Err: "schema revert outcome uncertain", SchemaBefore: before, SchemaAfter: after, Reason: c.recordOneOffFailure(ctx, op.ID, err)}
	case errors.Is(err, errRevertMismatch):
		out = failureOutcomeAt(stepRollbackTarget, reason.Fixed(reason.SchemaRevertTargetMismatch), out)
	default:
		evidence := c.recordOneOffFailure(ctx, op.ID, err)
		out = failureOutcomeAt(stepRollbackCommand, reason.Fixed(reason.SchemaRevertFailed), out)
		if evidence != "" {
			out.Reason = evidence
		}
	}
	return out
}

// runRevert records the schema state, runs the revert from the migration's image, and records the state again.
func (c *Controller) runRevert(ctx context.Context, opID string, sr schemaRevert) (string, string, error) {
	before, err := c.runOneOff(ctx, opID, sr.Prepared, oneOff{Ordinal: 30000, Kind: "revert_before", Argv: sr.Version, Version: true, Timeout: sr.Timeout})
	if err != nil {
		return "", "", err
	}
	_, revertErr := c.runOneOff(ctx, opID, sr.Prepared, oneOff{Ordinal: 30001, Kind: "migration_revert", Argv: sr.Revert, Timeout: sr.Timeout})
	if errors.Is(revertErr, ErrOneOffUncertain) {
		return before, "", revertErr
	}
	after, afterErr := c.runOneOff(ctx, opID, sr.Prepared, oneOff{Ordinal: 30002, Kind: "revert_after", Argv: sr.Version, Version: true, Timeout: sr.Timeout})
	if revertErr != nil {
		return before, after, revertErr
	}
	if afterErr != nil {
		return before, "", afterErr
	}
	if after != sr.Target {
		return before, after, errRevertMismatch
	}
	return before, after, nil
}
