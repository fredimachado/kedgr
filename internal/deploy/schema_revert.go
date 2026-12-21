package deploy

import (
	"context"
	"errors"
	"regexp"
	"time"

	"kedgr/internal/backup"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// Refusal is a planning error whose text is safe to show to API clients.
type Refusal string

func (r Refusal) Error() string { return string(r) }

const (
	errNoMigration      Refusal = "no recorded migration to revert"
	errSourceMissing    Refusal = "migration source unavailable"
	errNoRevertCommand  Refusal = "schema revert command unavailable"
	errSourceImage      Refusal = "source image unavailable"
	errSourceNotPinned  Refusal = "source image is not pinned"
	errTargetMissing    Refusal = "schema revert target unavailable"
	errNoEarlierRelease Refusal = "rollback release unavailable"
	errRevertCompose    Refusal = "schema revert cannot roll back to a Compose release"
	errReleaseRetired   Refusal = "rollback release is outside retained history; choose a release from kedgr history"
	errNewerRelease     Refusal = "a newer release followed the migration; use --to"
	errBadRevertCommand Refusal = "invalid schema revert command"
	errAdminRequired    Refusal = "schema revert requires administrator access"
	errNotRecovering    Refusal = "operation is not waiting for recovery"
	errResolveAdmin     Refusal = "resolving recovery requires administrator access"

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

var networkNameMessage = regexp.MustCompile(`^network name [a-z0-9][a-z0-9_-]{0,126} is shared by roles [a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62} and [a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62}$`)

var dockerNameMessage = regexp.MustCompile(`^name [A-Za-z0-9][A-Za-z0-9._-]{0,200} (is taken by another project or environment on this server|is longer than 63 characters; shorten the project, environment, app or role)$`)

var composeClaimConflictMessage = regexp.MustCompile(`^Compose (project|(networks|volumes)\.[A-Za-z0-9_.-]{1,128}|services\.[A-Za-z0-9_.-]{1,128}\.network_mode) name is taken by another project or environment on this server$`)

var invalidComposeNameMessage = regexp.MustCompile(`^Compose (project|(networks|volumes)\.[A-Za-z0-9_.-]{1,128}) name is not a valid Docker name of at most 128 characters$`)

var sharedComposeProjectMessage = regexp.MustCompile(`^Compose project [a-z0-9][a-z0-9_-]{0,200} is shared by apps [a-z0-9][a-z0-9_-]{0,62} and [a-z0-9][a-z0-9_-]{0,62}$`)

// serverMessage is the text of an engine.ServerError. The name is one ServerNames gives: a kedgr.server label, a node's
// hostname, or a node ID prefix.
var serverMessage = regexp.MustCompile(`^server [A-Za-z0-9][A-Za-z0-9._-]{0,252} (is unreachable|refused the agent's node token|answers as another node|runs a node this agent does not support|has no kedgr node|runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup|did not report its CPU architecture|runs a different CPU architecture; backups there are not supported yet)$`)

// PublicMessage reports whether s is a refusal text that may be shown to clients.
func PublicMessage(s string) bool {
	if publicFailureCategory(s) {
		return true
	}
	switch Refusal(s) {
	case "image resolution failed: registry refused the credentials", "image resolution failed: image tag not found",
		"image resolution failed: timeout", "image resolution failed: check failed":
		return true
	case errAccessTeam, errAccessAppsPermission, errAccessOrganizationsPermission, errManagedAccessAppsPermission, errManagedAccessOrganizationsPermission:
		return true
	case "invalid project or network", errNoMigration, errNoRevertCommand, errSourceNotPinned, errRevertCompose, errReleaseRetired, errNewerRelease, errBadRevertCommand, errAdminRequired, errNotRecovering, errResolveAdmin,
		errReplaceAdmin, errCloudflareReconnect, errTunnelNotRemote, errTunnelForeign, errIngressNotConfigured,
		errIngressNotApplied, errIngressChanged, errRoleModeSwitch, errAdoptRoleMode,
		errRunCommand, errRunTimeout, errRunCompose, errRunRoles, errRunRoleUnknown, errScaleUpdatePaused, errScaleRollbackPaused,
		errAllowRecreateAdmin, errComposeFile, errComposeNotCompose,
		errComposeHostnameService, errComposeHostnameReplicas, errComposeHostnameNetwork, errComposeHostnameTarget, errComposeHostnameName,
		errComposeNoFiles, errComposeInterrupted, errComposeEnv, errComposeSecret, errScaleCompose, errScaleEveryServer, errScaleEveryServerRole, errExecServiceImage, errExecServices, errComposeRole, errComposeGuard,
		errRemoveAdmin, errRemoveApp, errRemoveConnector, errRemoveNotDeployed, errRemoveInterrupted,
		errDestroyAdmin, errDestroyConfirm, errDestroyInterrupted,
		errRestoreAdmin, errRestoreArgs, errRestoreInterrupted, errRestoreExecInterrupted, errLocalChanges,
		errParkInterrupted, errPullInterrupted, errMigrateOneServer:
		return true
	}
	return composeClaimConflictMessage.MatchString(s) || dockerNameMessage.MatchString(s) || invalidComposeNameMessage.MatchString(s) || sharedComposeProjectMessage.MatchString(s) || networkNameMessage.MatchString(s) || roleHealthcheckPattern.MatchString(s) || backup.PublicRefusal(s) || runTimedOut.MatchString(s) || composeMessage.MatchString(s) || keepChangedMessage.MatchString(s) || secretMessage.MatchString(s) ||
		serverMessage.MatchString(s) || placementRefusal(Refusal(s)) || adoptionRefusal(Refusal(s)) || retainedVolumeMessage.MatchString(s) || retainedVolumeInUseMessage.MatchString(s)
}

// Public failure categories identify an external failure, rather than a refusal
// that tells the operator which input or resource to repair. Keep the step for these.
func publicFailureCategory(s string) bool {
	switch Refusal(s) {
	case compensationIntents, compensationChanged, compensationUpdate, compensationHealth, compensationRemove, compensationFailed, errCancelled,
		errAccessUnavailable, errAccessConflict, errAccessUpdate, errAccessRevoke,
		errSourceMissing, errSourceImage, errTargetMissing, errNoEarlierRelease,
		errCloudflareSecret, errCloudflareToken, errCloudflareUnavailable, errIngressConflict, errIngressPublish,
		errTunnelToken, errTunnelTokenRemoval, errConnectorRemoval, errIngressState, errConnectorReplace, errConnectorReplaceRecovery,
		errBoundService, errUnitRemove, "service identity changed during rollout", "service changed after verification",
		errRunNonzero, errRuntimePreviousUpdateUnsettled,
		errComposeUnavailable, errComposeFiles, errComposeConfig, errComposeNetwork, errComposeOverlay, errComposePlan, errComposeJournal,
		errComposeUp, errComposeReadyHold, errComposeRestart, errComposeFailed, errComposeSourceMissing,
		errRemovePreflight, errRemoveOwnership, errRemoveService, errRemoveVolume, errRemoveCompose, errRemoveState, errRemoveJournal,
		errDestroyPreflight, errDestroyContainers, errDestroyImages, errDestroyState,
		errRestoreUnavailable, errRestoreFailed, errRestoreChecksum, errRestoreDecrypt, errRestoreJournal, errRestoreCleaned, errRestoreCommandFailed,
		"pre-deploy backup failed", "post-deploy backup failed",
		errParkState, errParkHelper, errParkStop, errParkContainers, errParkVolumes, errPullState, errPullImage, errVolumeCreate,
		Refusal(backup.ErrCredentials), Refusal(backup.ErrStorage), Refusal(backup.ErrNotFound), Refusal(backup.ErrInvalidSidecar), Refusal(backup.ErrCommands), Refusal(backup.ErrBackupKey):
		return true
	}
	return false
}

var errRevertMismatch = errors.New("schema revert did not reach target")

// runSchemaRevert runs the migration's revert from its own image, after the service is rolled back to the release before it when needed.
func (c *Controller) runSchemaRevert(ctx context.Context, op state.Operation, actor Actor, req Request) (outcome state.Outcome) {
	ctx = withHostScope(ctx)
	sr, err := c.schemaRevertPlan(ctx, req)
	if err != nil {
		var r Refusal
		if errors.As(err, &r) {
			return failedAt(stepRollbackMigration, string(r))
		}
		return failedAt(stepRollbackMigration, "schema revert unavailable")
	}
	// The image rollback is resolved and checked against the stateful designation and the cluster's placement before
	// anything is reserved or pulled, so a refused revert changes neither Docker nor the record of acquired images.
	var resolved Request
	if sr.Image != nil {
		imgReq := req
		imgReq.RevertSchema = false
		imgReq.TargetRelease = sr.Image.ID
		if resolved, err = c.rollbackRequest(ctx, imgReq); err != nil {
			return failedAt(stepRollbackRelease, "rollback release unavailable")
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
			if text := modeRefusal(err); text != "" {
				return failedAt(stepRollbackMode, text)
			}
			return failedAt(stepRollbackMode, "deployment preflight failed")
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
	if _, msg, err := c.ensureImage(ctx, sr.Prepared, []manifest.Where{sr.Prepared.Request.Manifest.RoleWhere(sr.Prepared.Request.App, "")}); err != nil {
		return failedAt(stepRollbackImage, msg)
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
		out = failedOutcomeAt(stepRollbackTarget, errRevertMismatch.Error(), out)
	default:
		out.Reason = c.recordOneOffFailure(ctx, op.ID, err)
		out = failedOutcomeAt(stepRollbackCommand, "schema revert failed", out)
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
