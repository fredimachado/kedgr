package deploy

import (
	"errors"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type failureStep uint16

const (
	stepDeployVersion failureStep = iota
	stepDeployStateful
	stepDeployPlan
	stepDeployReservation
	stepDeployPrepare
	stepDeployImageInspect
	stepDeployImagePull
	stepDeployImageProvenance
	stepDeployBindings
	stepDeployRoles
	stepDeployBudget
	stepDeployDrain
	stepDeployRoleHealth
	stepDeployRoleReadiness
	stepDeployRecoveryBudget
	stepDeployRoleSpec
	stepDeployNaming
	stepDeployBoundInspect
	stepDeployBoundIdentity
	stepDeployBoundSpec
	stepDeployBoundOwner
	stepDeployPriorHealthConfig
	stepDeployPriorRelease
	stepDeployPriorBudget
	stepDeployPriorImage
	stepDeployPriorPin
	stepDeployPriorHealth
	stepDeployPriorCredentials
	stepDeployServiceName
	stepDeploySurplus
	stepDeployRoutes
	stepDeployPublishCheck
	stepDeployVolumes
	stepDeployMigrationSource
	stepDeployPre
	stepDeployConnector
	stepDeployPost
	stepDeployPublish
	stepDeploySurplusRemoval
	stepDeployInterrupted
	stepDeployRollout
	stepAdoptionRecheck
	stepAdoptionManifest
	stepAdoptionSettings
	stepAdoptionPublishCheck
	stepAdoptionBarrier
	stepAdoptionPublish
	stepComposeManifest
	stepComposeAvailability
	stepComposeBudget
	stepComposeStaging
	stepComposeEnvironment
	stepComposePlan
	stepComposeBlockers
	stepComposeAdoption
	stepComposePublishCheck
	stepComposeSource
	stepComposeInstall
	stepComposeSettings
	stepComposeRunIntent
	stepComposeRunReceipt
	stepComposeHandoffConfig
	stepComposeHandoffPins
	stepComposeHandoffImages
	stepComposeHandoffTags
	stepComposeAdoptionInstall
	stepComposeResult
	stepComposeUp
	stepComposeReadiness
	stepComposePublish
	stepRestartComposeLookup
	stepRestartComposeRun
	stepRestartApplied
	stepRestartBindings
	stepRestartPrepare
	stepRestartPreviousUpdate
	stepRestartPreviousState
	stepScaleKind
	stepScalePlacement
	stepScaleApplied
	stepScaleBindings
	stepScalePrepare
	stepScalePreviousUpdate
	stepScalePreviousState
	stepRollbackRelease
	stepRollbackMigration
	stepRollbackStateful
	stepRollbackPlacement
	stepRollbackMode
	stepRollbackCommandPlacement
	stepRollbackReservation
	stepRollbackImage
	stepRollbackTarget
	stepRollbackCommand
	stepRollbackEnter
	stepRunAuthorization
	stepRunPrepare
	stepRunPlacement
	stepRunCapability
	stepRunRedaction
	stepRunExecution
	stepRunTimeout
	stepExecAuthorization
	stepExecTarget
	stepExecRedaction
	stepExecRecording
	stepExecExecution
	stepRestoreCheck
	stepRestoreReservation
	stepRestoreRecording
	stepRestoreVolume
	stepRestoreCommandPrepare
	stepRestoreCommand
	stepRestoreResult
	stepRemoveCheck
	stepRemoveBlockers
	stepRemoveComposeTargets
	stepRemovePublish
	stepRemoveService
	stepRemoveVolume
	stepRemoveCompose
	stepRemoveComposeVolumes
	stepRemoveRetainedOwner
	stepRemoveRetained
	stepRemoveRecording
	stepDestroyCheck
	stepDestroyBlockers
	stepDestroyTunnelRecording
	stepDestroyTunnel
	stepDestroyClaims
	stepDestroyInventory
	stepDestroyDrain
	stepDestroyContainers
	stepDestroyPrune
	stepIngressAuthorization
	stepIngressManifest
	stepIngressNetwork
	stepIngressLookup
	stepIngressTargets
	stepIngressRemovalPlan
	stepIngressPlan
	stepIngressConflicts
	stepIngressConnector
	stepIngressTunnel
	stepIngressOwnership
	stepIngressRecording
	stepIngressAccess
	stepIngressToken
	stepIngressPublish
	stepIngressRemovePublish
	stepIngressRemoveConnector
	stepIngressRemoveRecording
	stepIngressRemoveToken
	stepPullState
	stepPullApps
	stepPullManifest
	stepPullPin
	stepPullCredentials
	stepPullImage
	stepPullProgress
	stepPullInterrupted
	stepParkState
	stepParkApps
	stepParkHelper
	stepParkStop
	stepParkDrain
	stepParkVolumes
	stepParkRecording
	stepParkInterrupted
	stepPruneAuthorization
	stepPruneOwnership
	stepPruneInventory
	stepOperationDispatch
	stepOperationCancellation
	stepOperationResolution
	stepComposePlacement
	stepComposeOverlay
	stepComposeConfiguration
	stepComposeNetworks
	stepComposeHostnames
	stepComposeReservation
	stepComposeHashes
	stepComposeContainers
	stepComposeVolumes
	stepComposeRegistry
	stepDeployImagePrepare
	stepPruneHistory
	stepPruneHooks
	stepPruneHookRemoval
	stepPruneImageIdentity
	stepPruneImageRemoval
	stepPruneImageRecording
	failureStepCount
)

var failureReasons = [...]reason.Reason{
	stepDeployVersion:            reason.Fixed(reason.DeployVersion),
	stepDeployStateful:           reason.Fixed(reason.DeployStateful),
	stepDeployPlan:               reason.Fixed(reason.DeployPlan),
	stepDeployReservation:        reason.Fixed(reason.DeployReservation),
	stepDeployPrepare:            reason.Fixed(reason.DeployPrepare),
	stepDeployImageInspect:       reason.Fixed(reason.DeployImageInspect),
	stepDeployImagePull:          reason.Fixed(reason.DeployImagePull),
	stepDeployImageProvenance:    reason.Fixed(reason.DeployImageProvenance),
	stepDeployBindings:           reason.Fixed(reason.DeployBindings),
	stepDeployRoles:              reason.Fixed(reason.DeployRoles),
	stepDeployBudget:             reason.Fixed(reason.DeployBudget),
	stepDeployDrain:              reason.Fixed(reason.DeployDrain),
	stepDeployRoleHealth:         reason.Fixed(reason.DeployRoleHealth),
	stepDeployRoleReadiness:      reason.Fixed(reason.DeployRoleReadiness),
	stepDeployRecoveryBudget:     reason.Fixed(reason.DeployRecoveryBudget),
	stepDeployRoleSpec:           reason.Fixed(reason.DeployRoleSpec),
	stepDeployNaming:             reason.Fixed(reason.DeployNaming),
	stepDeployBoundInspect:       reason.Fixed(reason.DeployBoundInspect),
	stepDeployBoundIdentity:      reason.Fixed(reason.DeployBoundIdentity),
	stepDeployBoundSpec:          reason.Fixed(reason.DeployBoundSpec),
	stepDeployBoundOwner:         reason.Fixed(reason.DeployBoundOwner),
	stepDeployPriorHealthConfig:  reason.Fixed(reason.DeployPriorHealthConfig),
	stepDeployPriorRelease:       reason.Fixed(reason.DeployPriorRelease),
	stepDeployPriorBudget:        reason.Fixed(reason.DeployPriorBudget),
	stepDeployPriorImage:         reason.Fixed(reason.DeployPriorImage),
	stepDeployPriorPin:           reason.Fixed(reason.DeployPriorPin),
	stepDeployPriorHealth:        reason.Fixed(reason.DeployPriorHealth),
	stepDeployPriorCredentials:   reason.Fixed(reason.DeployPriorCredentials),
	stepDeployServiceName:        reason.Fixed(reason.DeployServiceName),
	stepDeploySurplus:            reason.Fixed(reason.DeploySurplus),
	stepDeployRoutes:             reason.Fixed(reason.DeployRoutes),
	stepDeployPublishCheck:       reason.Fixed(reason.DeployPublishCheck),
	stepDeployVolumes:            reason.Fixed(reason.DeployVolumes),
	stepDeployMigrationSource:    reason.Fixed(reason.DeployMigrationSource),
	stepDeployPre:                reason.Fixed(reason.DeployPre),
	stepDeployConnector:          reason.Fixed(reason.DeployConnector),
	stepDeployPost:               reason.Fixed(reason.DeployPost),
	stepDeployPublish:            reason.Fixed(reason.DeployPublish),
	stepDeploySurplusRemoval:     reason.Fixed(reason.DeploySurplusRemoval),
	stepDeployInterrupted:        reason.Fixed(reason.DeployInterrupted),
	stepDeployRollout:            reason.Fixed(reason.DeployRollout),
	stepAdoptionRecheck:          reason.Fixed(reason.AdoptionRecheck),
	stepAdoptionManifest:         reason.Fixed(reason.AdoptionManifest),
	stepAdoptionSettings:         reason.Fixed(reason.AdoptionSettings),
	stepAdoptionPublishCheck:     reason.Fixed(reason.AdoptionPublishCheck),
	stepAdoptionBarrier:          reason.Fixed(reason.AdoptionBarrier),
	stepAdoptionPublish:          reason.Fixed(reason.AdoptionPublish),
	stepComposeManifest:          reason.Fixed(reason.ComposeManifest),
	stepComposeAvailability:      reason.Fixed(reason.ComposeAvailability),
	stepComposeBudget:            reason.Fixed(reason.ComposeBudget),
	stepComposeStaging:           reason.Fixed(reason.ComposeStaging),
	stepComposeEnvironment:       reason.Fixed(reason.ComposeEnvironment),
	stepComposePlan:              reason.Fixed(reason.ComposePlan),
	stepComposeBlockers:          reason.Fixed(reason.ComposeBlockers),
	stepComposeAdoption:          reason.Fixed(reason.ComposeAdoption),
	stepComposePublishCheck:      reason.Fixed(reason.ComposePublishCheck),
	stepComposeSource:            reason.Fixed(reason.ComposeSource),
	stepComposeInstall:           reason.Fixed(reason.ComposeInstall),
	stepComposeSettings:          reason.Fixed(reason.ComposeSettings),
	stepComposeRunIntent:         reason.Fixed(reason.ComposeRunIntent),
	stepComposeRunReceipt:        reason.Fixed(reason.ComposeRunReceipt),
	stepComposeHandoffConfig:     reason.Fixed(reason.ComposeHandoffConfig),
	stepComposeHandoffPins:       reason.Fixed(reason.ComposeHandoffPins),
	stepComposeHandoffImages:     reason.Fixed(reason.ComposeHandoffImages),
	stepComposeHandoffTags:       reason.Fixed(reason.ComposeHandoffTags),
	stepComposeAdoptionInstall:   reason.Fixed(reason.ComposeAdoptionInstall),
	stepComposeResult:            reason.Fixed(reason.ComposeResult),
	stepComposeUp:                reason.Fixed(reason.ComposeUp),
	stepComposeReadiness:         reason.Fixed(reason.ComposeReadiness),
	stepComposePublish:           reason.Fixed(reason.ComposePublish),
	stepRestartComposeLookup:     reason.Fixed(reason.RestartComposeLookup),
	stepRestartComposeRun:        reason.Fixed(reason.RestartComposeRun),
	stepRestartApplied:           reason.Fixed(reason.RestartApplied),
	stepRestartBindings:          reason.Fixed(reason.RestartBindings),
	stepRestartPrepare:           reason.Fixed(reason.RestartPrepare),
	stepRestartPreviousUpdate:    reason.Fixed(reason.RestartPreviousUpdate),
	stepRestartPreviousState:     reason.Fixed(reason.RestartPreviousState),
	stepScaleKind:                reason.Fixed(reason.ScaleKind),
	stepScalePlacement:           reason.Fixed(reason.ScalePlacement),
	stepScaleApplied:             reason.Fixed(reason.ScaleApplied),
	stepScaleBindings:            reason.Fixed(reason.ScaleBindings),
	stepScalePrepare:             reason.Fixed(reason.ScalePrepare),
	stepScalePreviousUpdate:      reason.Fixed(reason.ScalePreviousUpdate),
	stepScalePreviousState:       reason.Fixed(reason.ScalePreviousState),
	stepRollbackRelease:          reason.Fixed(reason.RollbackRelease),
	stepRollbackMigration:        reason.Fixed(reason.RollbackMigration),
	stepRollbackStateful:         reason.Fixed(reason.RollbackStateful),
	stepRollbackPlacement:        reason.Fixed(reason.RollbackPlacement),
	stepRollbackMode:             reason.Fixed(reason.RollbackMode),
	stepRollbackCommandPlacement: reason.Fixed(reason.RollbackCommandPlacement),
	stepRollbackReservation:      reason.Fixed(reason.RollbackReservation),
	stepRollbackImage:            reason.Fixed(reason.RollbackImage),
	stepRollbackTarget:           reason.Fixed(reason.RollbackTarget),
	stepRollbackCommand:          reason.Fixed(reason.RollbackCommand),
	stepRollbackEnter:            reason.Fixed(reason.RollbackEnter),
	stepRunAuthorization:         reason.Fixed(reason.RunAuthorization),
	stepRunPrepare:               reason.Fixed(reason.RunPrepare),
	stepRunPlacement:             reason.Fixed(reason.RunPlacement),
	stepRunCapability:            reason.Fixed(reason.RunCapability),
	stepRunRedaction:             reason.Fixed(reason.RunRedaction),
	stepRunExecution:             reason.Fixed(reason.RunExecution),
	stepRunTimeout:               reason.Fixed(reason.RunCommandTimeout),
	stepExecAuthorization:        reason.Fixed(reason.ExecAuthorization),
	stepExecTarget:               reason.Fixed(reason.ExecTarget),
	stepExecRedaction:            reason.Fixed(reason.ExecRedaction),
	stepExecRecording:            reason.Fixed(reason.ExecRecording),
	stepExecExecution:            reason.Fixed(reason.ExecExecution),
	stepRestoreCheck:             reason.Fixed(reason.RestoreCheck),
	stepRestoreReservation:       reason.Fixed(reason.RestoreReservation),
	stepRestoreRecording:         reason.Fixed(reason.RestoreRecording),
	stepRestoreVolume:            reason.Fixed(reason.RestoreVolume),
	stepRestoreCommandPrepare:    reason.Fixed(reason.RestoreCommandPrepare),
	stepRestoreCommand:           reason.Fixed(reason.RestoreCommand),
	stepRestoreResult:            reason.Fixed(reason.RestoreResult),
	stepRemoveCheck:              reason.Fixed(reason.RemoveCheck),
	stepRemoveBlockers:           reason.Fixed(reason.RemoveBlockers),
	stepRemoveComposeTargets:     reason.Fixed(reason.RemoveComposeTargets),
	stepRemovePublish:            reason.Fixed(reason.RemovePublish),
	stepRemoveService:            reason.Fixed(reason.RemoveService),
	stepRemoveVolume:             reason.Fixed(reason.RemoveVolume),
	stepRemoveCompose:            reason.Fixed(reason.RemoveCompose),
	stepRemoveComposeVolumes:     reason.Fixed(reason.RemoveComposeVolumes),
	stepRemoveRetainedOwner:      reason.Fixed(reason.RemoveRetainedOwner),
	stepRemoveRetained:           reason.Fixed(reason.RemoveRetained),
	stepRemoveRecording:          reason.Fixed(reason.RemoveRecording),
	stepDestroyCheck:             reason.Fixed(reason.DestroyCheck),
	stepDestroyBlockers:          reason.Fixed(reason.DestroyBlockers),
	stepDestroyTunnelRecording:   reason.Fixed(reason.DestroyTunnelRecording),
	stepDestroyTunnel:            reason.Fixed(reason.DestroyTunnel),
	stepDestroyClaims:            reason.Fixed(reason.DestroyClaims),
	stepDestroyInventory:         reason.Fixed(reason.DestroyInventory),
	stepDestroyDrain:             reason.Fixed(reason.DestroyDrain),
	stepDestroyContainers:        reason.Fixed(reason.DestroyContainers),
	stepDestroyPrune:             reason.Fixed(reason.DestroyPrune),
	stepIngressAuthorization:     reason.Fixed(reason.IngressAuthorization),
	stepIngressManifest:          reason.Fixed(reason.IngressManifest),
	stepIngressNetwork:           reason.Fixed(reason.IngressNetwork),
	stepIngressLookup:            reason.Fixed(reason.IngressLookup),
	stepIngressTargets:           reason.Fixed(reason.IngressTargets),
	stepIngressRemovalPlan:       reason.Fixed(reason.IngressRemovalPlan),
	stepIngressPlan:              reason.Fixed(reason.IngressPlan),
	stepIngressConflicts:         reason.Fixed(reason.IngressConflicts),
	stepIngressConnector:         reason.Fixed(reason.IngressConnector),
	stepIngressTunnel:            reason.Fixed(reason.IngressTunnel),
	stepIngressOwnership:         reason.Fixed(reason.IngressOwnership),
	stepIngressRecording:         reason.Fixed(reason.IngressRecording),
	stepIngressAccess:            reason.Fixed(reason.IngressAccess),
	stepIngressToken:             reason.Fixed(reason.IngressToken),
	stepIngressPublish:           reason.Fixed(reason.IngressPublish),
	stepIngressRemovePublish:     reason.Fixed(reason.IngressRemovePublish),
	stepIngressRemoveConnector:   reason.Fixed(reason.IngressRemoveConnector),
	stepIngressRemoveRecording:   reason.Fixed(reason.IngressRemoveRecording),
	stepIngressRemoveToken:       reason.Fixed(reason.IngressRemoveToken),
	stepPullState:                reason.Fixed(reason.PullState),
	stepPullApps:                 reason.Fixed(reason.PullApps),
	stepPullManifest:             reason.Fixed(reason.PullManifest),
	stepPullPin:                  reason.Fixed(reason.PullPin),
	stepPullCredentials:          reason.Fixed(reason.PullCredentials),
	stepPullImage:                reason.Fixed(reason.PullImage),
	stepPullProgress:             reason.Fixed(reason.PullProgress),
	stepPullInterrupted:          reason.Fixed(reason.PullInterrupted),
	stepParkState:                reason.Fixed(reason.ParkState),
	stepParkApps:                 reason.Fixed(reason.ParkApps),
	stepParkHelper:               reason.Fixed(reason.ParkHelper),
	stepParkStop:                 reason.Fixed(reason.ParkStop),
	stepParkDrain:                reason.Fixed(reason.ParkDrain),
	stepParkVolumes:              reason.Fixed(reason.ParkVolumes),
	stepParkRecording:            reason.Fixed(reason.ParkRecording),
	stepParkInterrupted:          reason.Fixed(reason.ParkInterrupted),
	stepPruneAuthorization:       reason.Fixed(reason.PruneAuthorization),
	stepPruneOwnership:           reason.Fixed(reason.PruneOwnership),
	stepPruneInventory:           reason.Fixed(reason.PruneInventory),
	stepOperationDispatch:        reason.Fixed(reason.OperationDispatch),
	stepOperationCancellation:    reason.Fixed(reason.OperationCancellation),
	stepOperationResolution:      reason.Fixed(reason.OperationResolution),
	stepComposePlacement:         reason.Fixed(reason.ComposePlacement),
	stepComposeOverlay:           reason.Fixed(reason.ComposeOverlay),
	stepComposeConfiguration:     reason.Fixed(reason.ComposeConfiguration),
	stepComposeNetworks:          reason.Fixed(reason.ComposeNetworks),
	stepComposeHostnames:         reason.Fixed(reason.ComposeHostnames),
	stepComposeReservation:       reason.Fixed(reason.ComposeReservation),
	stepComposeHashes:            reason.Fixed(reason.ComposeHashes),
	stepComposeContainers:        reason.Fixed(reason.ComposeContainers),
	stepComposeVolumes:           reason.Fixed(reason.ComposeVolumes),
	stepComposeRegistry:          reason.Fixed(reason.ComposeRegistry),
	stepDeployImagePrepare:       reason.Fixed(reason.DeployImagePrepare),
	stepPruneHistory:             reason.Fixed(reason.PruneHistory),
	stepPruneHooks:               reason.Fixed(reason.PruneHooks),
	stepPruneHookRemoval:         reason.Fixed(reason.PruneHookRemoval),
	stepPruneImageIdentity:       reason.Fixed(reason.PruneImageIdentity),
	stepPruneImageRemoval:        reason.Fixed(reason.PruneImageRemoval),
	stepPruneImageRecording:      reason.Fixed(reason.PruneImageRecording),
}

func stepReason(step failureStep) reason.Reason {
	if int(step) < len(failureReasons) {
		if r := failureReasons[step]; !r.IsZero() {
			return r
		}
	}
	return reason.Fixed(reason.OperationDispatch)
}

func refusalOr(err error, fallback reason.Reason) reason.Reason {
	if r, ok := reason.From(err); ok {
		return r
	}
	if !fallback.IsZero() {
		return fallback
	}
	return reason.Fixed(reason.OperationFailed)
}

func failedAt(step failureStep, category reason.Reason) state.Outcome {
	return failedOutcomeAt(step, category, state.Outcome{})
}

// A failure after the release barrier keeps its verified release and settings.
// Verified evidence wins over an actionable public refusal that fits the explanation limit,
// which wins over the fixed step fallback.
func failedOutcomeAt(step failureStep, category reason.Reason, out state.Outcome) state.Outcome {
	stepExp := stepReason(step)
	if category.IsZero() || category.Evidence() || (category.Code() == reason.RecoveryResolved && step != stepOperationResolution) || reason.RecordOf(category, stepExp).IsZero() {
		category = reason.Fixed(reason.OperationFailed)
	}
	explanation := out.Public.Reason()
	if explanation.IsZero() || !explanation.FitsExplanation() {
		explanation = stepExp
		if category.Actionable() && category.FitsExplanation() {
			explanation = category
		}
	}
	rec := reason.RecordOf(category, explanation)
	if rec.IsZero() {
		rec = reason.RecordOf(reason.Fixed(reason.OperationFailed), stepExp)
	}
	out.State = "failed"
	out.Public = rec
	return out
}

// withEvidence attaches a verified, bounded evidence reason to out without altering
// its state or sticky release, settings, protection and schema fields. Zero and
// non-evidence values leave out unchanged.
func withEvidence(out state.Outcome, r reason.Reason) state.Outcome {
	if r.IsZero() || !r.Evidence() || !r.FitsExplanation() {
		return out
	}
	if rec := reason.RecordOf(out.Public.Category(), r); !rec.IsZero() {
		out.Public = rec
	}
	return out
}

// recoveryOutcome marks out as recovery_required with a typed category and any
// verified evidence already attached to out. Sticky fields stay intact.
func recoveryOutcome(category reason.Reason, out state.Outcome) state.Outcome {
	out.State = "recovery_required"
	out.Public = nonFailedRecord(category, out)
	return out
}

// interruptedOutcome marks out as interrupted with a typed category and any
// verified evidence already attached to out. Sticky fields stay intact.
func interruptedOutcome(category reason.Reason, out state.Outcome) state.Outcome {
	out.State = "interrupted"
	out.Public = nonFailedRecord(category, out)
	return out
}

func nonFailedRecord(category reason.Reason, out state.Outcome) reason.Record {
	if category.IsZero() || category.Evidence() || category.Code() == reason.RecoveryResolved {
		category = reason.Fixed(reason.OperationFailed)
	}
	var explanation reason.Reason
	if ev := out.Public.Reason(); !ev.IsZero() && ev.Evidence() && ev.FitsExplanation() {
		explanation = ev
	}
	rec := reason.RecordOf(category, explanation)
	if rec.IsZero() {
		rec = reason.RecordOf(reason.Fixed(reason.OperationFailed), explanation)
	}
	return rec
}

func runtimeFailureStep(kind string, restart, scale failureStep) failureStep {
	if kind == "scale" {
		return scale
	}
	return restart
}

func imageFailureStep(category reason.Reason) failureStep {
	switch category.Code() {
	case reason.ImagePullFailed:
		return stepDeployImagePull
	case reason.ImageProvenanceFailed:
		return stepDeployImageProvenance
	case reason.ImageInspectionFailed:
		return stepDeployImageInspect
	default:
		return stepDeployImagePrepare
	}
}

func pruneFailureStep(category reason.Reason) failureStep {
	switch category.Code() {
	case reason.PruneReleaseHistoryUnavailable:
		return stepPruneHistory
	case reason.PruneHookInventoryUnavailable:
		return stepPruneHooks
	case reason.PruneHookRemovalFailed:
		return stepPruneHookRemoval
	case reason.PruneImageIdentityChanged:
		return stepPruneImageIdentity
	case reason.PruneImageRemovalFailed:
		return stepPruneImageRemoval
	case reason.PruneImageJournalFailed:
		return stepPruneImageRecording
	default:
		return stepPruneInventory
	}
}

func composePreflightStep(err error, fallback failureStep) failureStep {
	var failure *preflightFailure
	if !errors.As(err, &failure) {
		return fallback
	}
	switch failure.check {
	case "placement":
		return stepComposePlacement
	case "compose overlay network":
		return stepComposeOverlay
	case "compose configuration":
		return stepComposeConfiguration
	case "compose networks":
		return stepComposeNetworks
	case "compose hostnames":
		return stepComposeHostnames
	case "compose name reservation":
		return stepComposeReservation
	case "compose configuration hashes":
		return stepComposeHashes
	case "compose containers":
		return stepComposeContainers
	case "compose volumes":
		return stepComposeVolumes
	case "compose registry credentials":
		return stepComposeRegistry
	case "compose availability":
		return stepComposeAvailability
	case "compose staging files":
		return stepComposeStaging
	case "compose environment":
		return stepComposeEnvironment
	default:
		return fallback
	}
}
