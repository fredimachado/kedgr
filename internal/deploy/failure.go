package deploy

import (
	"errors"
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

var failureReasons = [...]string{
	stepDeployVersion:            "deploy failed before the rollout: version selection",
	stepDeployStateful:           "deploy failed before the rollout: stateful designation",
	stepDeployPlan:               "deploy failed before the rollout: deployment plan",
	stepDeployReservation:        "deploy failed before the rollout: name reservation",
	stepDeployPrepare:            "deploy failed before the rollout: execution preparation",
	stepDeployImageInspect:       "deploy failed before the rollout: image inspection",
	stepDeployImagePull:          "deploy failed before the rollout: image pull",
	stepDeployImageProvenance:    "deploy failed before the rollout: image provenance recording",
	stepDeployBindings:           "deploy failed before the rollout: binding lookup",
	stepDeployRoles:              "deploy failed before the rollout: managed role reconciliation",
	stepDeployBudget:             "deploy failed before the rollout: startup budget",
	stepDeployDrain:              "deploy failed before the rollout: drain configuration",
	stepDeployRoleHealth:         "deploy failed before the rollout: role health configuration",
	stepDeployRoleReadiness:      "deploy failed before the rollout: role readiness configuration",
	stepDeployRecoveryBudget:     "deploy failed before the rollout: recovery budget",
	stepDeployRoleSpec:           "deploy failed before the rollout: role specification",
	stepDeployNaming:             "deploy failed before the rollout: service naming",
	stepDeployBoundInspect:       "deploy failed before the rollout: bound service inspection",
	stepDeployBoundIdentity:      "deploy failed before the rollout: bound service identity",
	stepDeployBoundSpec:          "deploy failed before the rollout: bound service specification",
	stepDeployBoundOwner:         "deploy failed before the rollout: bound service ownership",
	stepDeployPriorHealthConfig:  "deploy failed before the rollout: previous service health configuration",
	stepDeployPriorRelease:       "deploy failed before the rollout: previous release lookup",
	stepDeployPriorBudget:        "deploy failed before the rollout: previous release startup budget",
	stepDeployPriorImage:         "deploy failed before the rollout: previous image identity",
	stepDeployPriorPin:           "deploy failed before the rollout: previous image pin",
	stepDeployPriorHealth:        "deploy failed before the rollout: previous service health",
	stepDeployPriorCredentials:   "deploy failed before the rollout: previous image credentials",
	stepDeployServiceName:        "deploy failed before the rollout: service name availability",
	stepDeploySurplus:            "deploy failed before the rollout: surplus service preflight",
	stepDeployRoutes:             "deploy failed before the rollout: ingress target lookup",
	stepDeployPublishCheck:       "deploy failed before the rollout: ingress preflight",
	stepDeployVolumes:            "deploy failed before the rollout: remote volume preparation",
	stepDeployMigrationSource:    "deploy failed before the rollout: migration source recording",
	stepDeployPre:                "deploy failed before the rollout: pre-deploy command preparation",
	stepDeployConnector:          "deploy failed before the rollout: connector replacement",
	stepDeployPost:               "deploy failed after the rollout: post-deploy command preparation",
	stepDeployPublish:            "deploy failed after the rollout: ingress publishing",
	stepDeploySurplusRemoval:     "deploy failed after the rollout: surplus service removal",
	stepDeployInterrupted:        "deploy failed after the rollout: post-deploy completion",
	stepDeployRollout:            "deploy failed: service rollout",
	stepAdoptionRecheck:          "adoption failed: service recheck",
	stepAdoptionManifest:         "adoption failed: manifest recording",
	stepAdoptionSettings:         "adoption failed: settings recording",
	stepAdoptionPublishCheck:     "adoption failed: ingress preflight",
	stepAdoptionBarrier:          "adoption failed: verification barrier recording",
	stepAdoptionPublish:          "adoption failed: ingress publishing",
	stepComposeManifest:          "deploy failed before the rollout: compose manifest validation",
	stepComposeAvailability:      "deploy failed before the rollout: compose availability",
	stepComposeBudget:            "deploy failed before the rollout: compose startup budget",
	stepComposeStaging:           "deploy failed before the rollout: compose staging files",
	stepComposeEnvironment:       "deploy failed before the rollout: compose environment preparation",
	stepComposePlan:              "deploy failed before the rollout: compose plan",
	stepComposeBlockers:          "deploy failed before the rollout: compose plan blockers",
	stepComposeAdoption:          "deploy failed before the rollout: compose adoption alignment",
	stepComposePublishCheck:      "deploy failed before the rollout: compose ingress preflight",
	stepComposeSource:            "deploy failed before the rollout: compose source recording",
	stepComposeInstall:           "deploy failed before the rollout: compose project installation",
	stepComposeSettings:          "deploy failed before the rollout: compose settings recording",
	stepComposeRunIntent:         "deploy failed before the rollout: compose run recording",
	stepComposeRunReceipt:        "deploy failed before the rollout: compose run receipt",
	stepComposeHandoffConfig:     "deploy failed before the rollout: compose handoff configuration",
	stepComposeHandoffPins:       "deploy failed before the rollout: compose handoff pins",
	stepComposeHandoffImages:     "deploy failed before the rollout: compose handoff images",
	stepComposeHandoffTags:       "deploy failed before the rollout: compose handoff tagging",
	stepComposeAdoptionInstall:   "deploy failed before the rollout: compose adoption installation",
	stepComposeResult:            "deploy failed: compose result recording",
	stepComposeUp:                "deploy failed: compose up",
	stepComposeReadiness:         "deploy failed: compose readiness",
	stepComposePublish:           "deploy failed after the rollout: compose ingress publishing",
	stepRestartComposeLookup:     "restart failed: compose project lookup",
	stepRestartComposeRun:        "restart failed: compose restart",
	stepRestartApplied:           "restart failed: applied manifest lookup",
	stepRestartBindings:          "restart failed: binding lookup",
	stepRestartPrepare:           "restart failed: service preparation",
	stepRestartPreviousUpdate:    "restart failed: previous service update completion",
	stepRestartPreviousState:     "restart failed: previous service update state",
	stepScaleKind:                "scale failed: application kind check",
	stepScalePlacement:           "scale failed: placement check",
	stepScaleApplied:             "scale failed: applied manifest lookup",
	stepScaleBindings:            "scale failed: binding lookup",
	stepScalePrepare:             "scale failed: service preparation",
	stepScalePreviousUpdate:      "scale failed: previous service update completion",
	stepScalePreviousState:       "scale failed: previous service update state",
	stepRollbackRelease:          "rollback failed before the rollout: release selection",
	stepRollbackMigration:        "rollback failed: migration lookup",
	stepRollbackStateful:         "rollback failed: stateful designation",
	stepRollbackPlacement:        "rollback failed: placement",
	stepRollbackMode:             "rollback failed: role mode",
	stepRollbackCommandPlacement: "rollback failed: command placement",
	stepRollbackReservation:      "rollback failed: name reservation",
	stepRollbackImage:            "rollback failed: revert image preparation",
	stepRollbackTarget:           "rollback failed: schema target verification",
	stepRollbackCommand:          "rollback failed: schema revert command preparation",
	stepRollbackEnter:            "rollback failed: schema revert entry",
	stepRunAuthorization:         "run failed: authorization",
	stepRunPrepare:               "run failed: command preparation",
	stepRunPlacement:             "run failed: command placement",
	stepRunCapability:            "run failed: container capability check",
	stepRunRedaction:             "run failed: secret redaction",
	stepRunExecution:             "run failed: command execution",
	stepRunTimeout:               "run failed: command timeout",
	stepExecAuthorization:        "exec failed: authorization",
	stepExecTarget:               "exec failed: container lookup",
	stepExecRedaction:            "exec failed: secret redaction",
	stepExecRecording:            "exec failed: command recording",
	stepExecExecution:            "exec failed: command execution",
	stepRestoreCheck:             "restore failed: backup preflight",
	stepRestoreReservation:       "restore failed: name reservation",
	stepRestoreRecording:         "restore failed: restore recording",
	stepRestoreVolume:            "restore failed: volume restoration",
	stepRestoreCommandPrepare:    "restore failed: restore command preparation",
	stepRestoreCommand:           "restore failed: restore command execution",
	stepRestoreResult:            "restore failed: restore result recording",
	stepRemoveCheck:              "remove failed: application preflight",
	stepRemoveBlockers:           "remove failed: removal blockers",
	stepRemoveComposeTargets:     "remove failed: compose removal bookkeeping",
	stepRemovePublish:            "remove failed: ingress publishing",
	stepRemoveService:            "remove failed: service removal",
	stepRemoveVolume:             "remove failed: volume removal",
	stepRemoveCompose:            "remove failed: compose down",
	stepRemoveComposeVolumes:     "remove failed: compose volume inventory",
	stepRemoveRetainedOwner:      "remove failed: retained volume ownership",
	stepRemoveRetained:           "remove failed: retained data recording",
	stepRemoveRecording:          "remove failed: application removal recording",
	stepDestroyCheck:             "destroy failed: authorization and confirmation",
	stepDestroyBlockers:          "destroy failed: removal blockers",
	stepDestroyTunnelRecording:   "destroy failed: tunnel retention recording",
	stepDestroyTunnel:            "destroy failed: tunnel removal recording",
	stepDestroyClaims:            "destroy failed: claim reconciliation",
	stepDestroyInventory:         "destroy failed: container inventory",
	stepDestroyDrain:             "destroy failed: container drain",
	stepDestroyContainers:        "destroy failed: container removal",
	stepDestroyPrune:             "destroy failed: image pruning",
	stepIngressAuthorization:     "ingress failed: authorization",
	stepIngressManifest:          "ingress failed: manifest validation",
	stepIngressNetwork:           "ingress failed: network names",
	stepIngressLookup:            "ingress failed: managed ingress lookup",
	stepIngressTargets:           "ingress failed: ingress target lookup",
	stepIngressRemovalPlan:       "ingress failed: removal planning",
	stepIngressPlan:              "ingress failed: publication planning",
	stepIngressConflicts:         "ingress failed: hostname conflict check",
	stepIngressConnector:         "ingress failed: connector preparation",
	stepIngressTunnel:            "ingress failed: tunnel creation",
	stepIngressOwnership:         "ingress failed: tunnel ownership",
	stepIngressRecording:         "ingress failed: ingress recording",
	stepIngressAccess:            "ingress failed: access intent recording",
	stepIngressToken:             "ingress failed: tunnel token preparation",
	stepIngressPublish:           "ingress failed: ingress publishing",
	stepIngressRemovePublish:     "ingress failed: ingress removal publishing",
	stepIngressRemoveConnector:   "ingress failed: connector removal",
	stepIngressRemoveRecording:   "ingress failed: ingress removal recording",
	stepIngressRemoveToken:       "ingress failed: tunnel token removal",
	stepPullState:                "handoff pull failed: handoff state check",
	stepPullApps:                 "handoff pull failed: handoff app lookup",
	stepPullManifest:             "handoff pull failed: recorded manifest lookup",
	stepPullPin:                  "handoff pull failed: image pin validation",
	stepPullCredentials:          "handoff pull failed: registry credentials",
	stepPullImage:                "handoff pull failed: image preparation",
	stepPullProgress:             "handoff pull failed: handoff progress recording",
	stepPullInterrupted:          "handoff pull failed: interrupted image preparation",
	stepParkState:                "park failed: handoff state check",
	stepParkApps:                 "park failed: handoff app lookup",
	stepParkHelper:               "park failed: probe helper removal",
	stepParkStop:                 "park failed: service stop",
	stepParkDrain:                "park failed: container drain",
	stepParkVolumes:              "park failed: volume inventory",
	stepParkRecording:            "park failed: park recording",
	stepParkInterrupted:          "park failed: interrupted service stop",
	stepPruneAuthorization:       "prune failed: authorization",
	stepPruneOwnership:           "prune failed: operation ownership",
	stepPruneInventory:           "prune failed: image inventory",
	stepOperationDispatch:        "operation failed: operation dispatch",
	stepOperationCancellation:    "operation failed: cancellation",
	stepOperationResolution:      "operation failed: recovery resolution",
	stepComposePlacement:         "deploy failed before the rollout: compose placement",
	stepComposeOverlay:           "deploy failed before the rollout: compose overlay network",
	stepComposeConfiguration:     "deploy failed before the rollout: compose configuration",
	stepComposeNetworks:          "deploy failed before the rollout: compose networks",
	stepComposeHostnames:         "deploy failed before the rollout: compose hostnames",
	stepComposeReservation:       "deploy failed before the rollout: compose name reservation",
	stepComposeHashes:            "deploy failed before the rollout: compose configuration hashes",
	stepComposeContainers:        "deploy failed before the rollout: compose container inventory",
	stepComposeVolumes:           "deploy failed before the rollout: compose volume inventory",
	stepComposeRegistry:          "deploy failed before the rollout: compose registry credentials",
	stepDeployImagePrepare:       "deploy failed before the rollout: image preparation",
	stepPruneHistory:             "prune failed: release history lookup",
	stepPruneHooks:               "prune failed: hook inventory",
	stepPruneHookRemoval:         "prune failed: hook removal",
	stepPruneImageIdentity:       "prune failed: image identity verification",
	stepPruneImageRemoval:        "prune failed: image removal",
	stepPruneImageRecording:      "prune failed: image removal recording",
}

func failedAt(step failureStep, category string) state.Outcome {
	return failedOutcomeAt(step, category, state.Outcome{})
}

// A failure after the release barrier keeps its verified release and settings.
// Evidence or an actionable public refusal takes precedence over the fixed step fallback.
func failedOutcomeAt(step failureStep, category string, out state.Outcome) state.Outcome {
	out.State, out.Err = "failed", category
	if out.Reason == "" {
		if PublicMessage(category) && !publicFailureCategory(category) {
			out.Reason = category
		} else {
			out.Reason = failureReasons[step]
		}
	}
	return out
}

func runtimeFailureStep(kind string, restart, scale failureStep) failureStep {
	if kind == "scale" {
		return scale
	}
	return restart
}

func imageFailureStep(category string) failureStep {
	switch category {
	case "image pull failed":
		return stepDeployImagePull
	case "image provenance recording failed":
		return stepDeployImageProvenance
	case "image inspection failed":
		return stepDeployImageInspect
	default:
		return stepDeployImagePrepare
	}
}

func pruneFailureStep(category string) failureStep {
	switch category {
	case "release history unavailable":
		return stepPruneHistory
	case "hook inventory unavailable":
		return stepPruneHooks
	case "hook removal failed":
		return stepPruneHookRemoval
	case "image identity changed":
		return stepPruneImageIdentity
	case "image removal failed":
		return stepPruneImageRemoval
	case "image journal failed":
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
