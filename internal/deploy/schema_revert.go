package deploy

import (
	"context"
	"errors"
	"time"

	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// Refusal is a typed public refusal whose text is safe to show to API clients.
type Refusal = reason.Reason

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

	errReplaceAdmin          = reason.Fixed(reason.IngressReplaceAdmin)
	errCloudflareSecret      = reason.Fixed(reason.CloudflareSecretUnavailable)
	errCloudflareToken       = reason.Fixed(reason.CloudflareTokenCheckFailed)
	errCloudflareUnavailable = reason.Fixed(reason.CloudflareUnavailable)
	errCloudflareReconnect   = reason.Fixed(reason.CloudflareReconnectRequired)
	errTunnelForeign         = reason.Fixed(reason.TunnelForeignManaged)
	errTunnelNotRemote       = reason.Fixed(reason.TunnelNotRemoteManaged)
	errIngressConflict       = reason.Fixed(reason.IngressHostnameConflict)
	errIngressPublish        = reason.Fixed(reason.IngressPublishFailed)
	errIngressNotConfigured  = reason.Fixed(reason.IngressNotConfigured)
	errTunnelToken           = reason.Fixed(reason.TunnelTokenUnavailable)
	errTunnelTokenRemoval    = reason.Fixed(reason.TunnelTokenRemovalFailed)
	errConnectorRemoval      = reason.Fixed(reason.ConnectorRemovalFailed)
	errConnectorUnconfirmed  = reason.Fixed(reason.ConnectorUnconfirmed)
	errIngressState          = reason.Fixed(reason.IngressStateRecordingFailed)
	errIngressNotApplied     = reason.Fixed(reason.IngressNotApplied)
	errIngressChanged        = reason.Fixed(reason.IngressChanged)

	errCloudflareAccountUnknown  = reason.Fixed(reason.CloudflareAccountUnknown)
	errCloudflareAccountConflict = reason.Fixed(reason.CloudflareAccountConflict)

	// A permission text names only Cloudflare's authorization refusal in that API family.
	errAccessTeam                           = reason.Fixed(reason.AccessTeamRequired)
	errAccessAppsPermission                 = reason.Fixed(reason.AccessAppsPermission)
	errAccessOrganizationsPermission        = reason.Fixed(reason.AccessOrganizationsPermission)
	errManagedAccessAppsPermission          = reason.Fixed(reason.ManagedAccessAppsPermission)
	errManagedAccessOrganizationsPermission = reason.Fixed(reason.ManagedAccessOrganizationsPermission)
	errAccessUnavailable                    = reason.Fixed(reason.AccessUnavailable)
	errAccessConflict                       = reason.Fixed(reason.AccessHostnameConflict)
	errAccessUpdate                         = reason.Fixed(reason.AccessUpdateFailed)
	errAccessRevoke                         = reason.Fixed(reason.AccessTokenRevocationFailed)
)

var errRevertMismatch = errors.New("schema revert did not reach target")

// runSchemaRevert runs the migration's revert from its own image, after the service is rolled back to the release before it when needed.
func (c *Controller) runSchemaRevert(ctx context.Context, op state.Operation, actor Actor, req Request) (outcome state.Outcome) {
	ctx = withHostScope(ctx)
	sr, err := c.schemaRevertPlan(ctx, req)
	if err != nil {
		return failedAt(stepRollbackMigration, refusalOr(err, reason.Fixed(reason.SchemaRevertUnavailable)))
	}
	// The image rollback is resolved and checked against the stateful designation and the cluster's placement before
	// anything is reserved or pulled, so a refused revert changes neither Docker nor the record of acquired images.
	var resolved Request
	if sr.Image != nil {
		imgReq := req
		imgReq.RevertSchema = false
		imgReq.TargetRelease = sr.Image.ID
		if resolved, err = c.rollbackRequest(ctx, imgReq); err != nil {
			return failedAt(stepRollbackRelease, reason.Fixed(reason.RollbackNoEarlierRelease))
		}
		resolved.Kind = "deploy"
		if step, check, err := c.checkRevertRelease(ctx, resolved); err != nil {
			c.recordPreflight(ctx, op.ID, check, err)
			return failedAt(step, refusalOr(err, reason.Fixed(reason.DeployPreflightFailed)))
		}
	}
	if err = c.checkCommandPlacement(ctx, sr.Prepared.Request.Manifest, sr.Prepared.Request.App); err != nil {
		c.recordPreflight(ctx, op.ID, "placement", err)
		return failedAt(stepRollbackCommandPlacement, refusalOr(err, reason.Fixed(reason.DeployPreflightFailed)))
	}
	if c.Reserve != nil {
		claims, err := c.reserveNames(ctx, req)
		if err != nil {
			return failedAt(stepRollbackReservation, refusalOr(err, errComposeFailed))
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
		return failedAt(stepRollbackImage, refusalOr(failure, reason.Fixed(reason.ImageInspectionFailed)))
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
		ev := c.recordOneOffFailure(ctx, op.ID, err)
		return recoveryOutcome(reason.Fixed(reason.SchemaRevertUncertain), withEvidence(state.Outcome{SchemaBefore: before, SchemaAfter: after}, ev))
	case errors.Is(err, errRevertMismatch):
		out = failedOutcomeAt(stepRollbackTarget, reason.Fixed(reason.SchemaRevertTargetMismatch), out)
	default:
		evidence := c.recordOneOffFailure(ctx, op.ID, err)
		out = failedOutcomeAt(stepRollbackCommand, reason.Fixed(reason.SchemaRevertFailed), withEvidence(out, evidence))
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

// checkRevertRelease checks the release a schema revert rolls back to, before anything changes. A refusal comes with its
// step of the operation and the name of its preflight check.
func (c *Controller) checkRevertRelease(ctx context.Context, req Request) (failureStep, string, error) {
	if err := c.refuseStatefulDrop(ctx, req); err != nil {
		return stepRollbackStateful, "stateful designation", err
	}
	// The rollback runs no command: the revert commands run from the migration's release, which the caller checks.
	if err := c.checkPlacement(ctx, req.Manifest, []string{req.App}, false); err != nil {
		return stepRollbackPlacement, "placement", err
	}
	// An adoption starts no service, so it waits for no readiness.
	if !req.Adopt {
		if err := c.checkReadinessHelper(ctx, req.Manifest, req.App); err != nil {
			return stepRollbackPlacement, "placement", err
		}
	}
	if err := c.checkRoleModes(ctx, req); err != nil {
		return stepRollbackMode, "role mode", err
	}
	return 0, "", nil
}
