package reason

// Fixed codes whose definitions live in fixedDefinitions.
const (
	OperationFailed Code = "operation.failed"

	// Actionable fixed refusals.
	ReleaseRetired Code = "rollback.release_retired"

	// Failure step explanations (one stable code per deploy.failureStep).
	DeployVersion            Code = "deploy.version"
	DeployStateful           Code = "deploy.stateful"
	DeployPlan               Code = "deploy.plan"
	DeployReservation        Code = "deploy.reservation"
	DeployPrepare            Code = "deploy.prepare"
	DeployImageInspect       Code = "deploy.image_inspect"
	DeployImagePull          Code = "deploy.image_pull"
	DeployImageProvenance    Code = "deploy.image_provenance"
	DeployBindings           Code = "deploy.bindings"
	DeployRoles              Code = "deploy.roles"
	DeployBudget             Code = "deploy.budget"
	DeployDrain              Code = "deploy.drain"
	DeployRoleHealth         Code = "deploy.role_health"
	DeployRoleReadiness      Code = "deploy.role_readiness"
	DeployRecoveryBudget     Code = "deploy.recovery_budget"
	DeployRoleSpec           Code = "deploy.role_spec"
	DeployNaming             Code = "deploy.naming"
	DeployBoundInspect       Code = "deploy.bound_inspect"
	DeployBoundIdentity      Code = "deploy.bound_identity"
	DeployBoundSpec          Code = "deploy.bound_spec"
	DeployBoundOwner         Code = "deploy.bound_owner"
	DeployPriorHealthConfig  Code = "deploy.prior_health_config"
	DeployPriorRelease       Code = "deploy.prior_release"
	DeployPriorBudget        Code = "deploy.prior_budget"
	DeployPriorImage         Code = "deploy.prior_image"
	DeployPriorPin           Code = "deploy.prior_pin"
	DeployPriorHealth        Code = "deploy.prior_health"
	DeployPriorCredentials   Code = "deploy.prior_credentials"
	DeployServiceName        Code = "deploy.service_name"
	DeploySurplus            Code = "deploy.surplus"
	DeployRoutes             Code = "deploy.routes"
	DeployPublishCheck       Code = "deploy.publish_check"
	DeployVolumes            Code = "deploy.volumes"
	DeployMigrationSource    Code = "deploy.migration_source"
	DeployPre                Code = "deploy.pre"
	DeployConnector          Code = "deploy.connector"
	DeployPost               Code = "deploy.post"
	DeployPublish            Code = "deploy.publish"
	DeploySurplusRemoval     Code = "deploy.surplus_removal"
	DeployInterrupted        Code = "deploy.interrupted"
	DeployRollout            Code = "deploy.rollout"
	DeployImagePrepare       Code = "deploy.image_prepare"
	AdoptionRecheck          Code = "adoption.recheck"
	AdoptionManifest         Code = "adoption.manifest"
	AdoptionSettings         Code = "adoption.settings"
	AdoptionPublishCheck     Code = "adoption.publish_check"
	AdoptionBarrier          Code = "adoption.barrier"
	AdoptionPublish          Code = "adoption.publish"
	ComposeManifest          Code = "compose.manifest"
	ComposeAvailability      Code = "compose.availability"
	ComposeBudget            Code = "compose.budget"
	ComposeStaging           Code = "compose.staging"
	ComposeEnvironment       Code = "compose.environment"
	ComposePlan              Code = "compose.plan"
	ComposeBlockers          Code = "compose.blockers"
	ComposeAdoption          Code = "compose.adoption"
	ComposePublishCheck      Code = "compose.publish_check"
	ComposeSource            Code = "compose.source"
	ComposeInstall           Code = "compose.install"
	ComposeSettings          Code = "compose.settings"
	ComposeRunIntent         Code = "compose.run_intent"
	ComposeRunReceipt        Code = "compose.run_receipt"
	ComposeHandoffConfig     Code = "compose.handoff_config"
	ComposeHandoffPins       Code = "compose.handoff_pins"
	ComposeHandoffImages     Code = "compose.handoff_images"
	ComposeHandoffTags       Code = "compose.handoff_tags"
	ComposeAdoptionInstall   Code = "compose.adoption_install"
	ComposeResult            Code = "compose.result"
	ComposeUp                Code = "compose.up"
	ComposeReadiness         Code = "compose.readiness"
	ComposePublish           Code = "compose.publish"
	ComposePlacement         Code = "compose.placement"
	ComposeOverlay           Code = "compose.overlay"
	ComposeConfiguration     Code = "compose.configuration"
	ComposeNetworks          Code = "compose.networks"
	ComposeHostnames         Code = "compose.hostnames"
	ComposeReservation       Code = "compose.reservation"
	ComposeHashes            Code = "compose.hashes"
	ComposeContainers        Code = "compose.containers"
	ComposeVolumes           Code = "compose.volumes"
	ComposeRegistry          Code = "compose.registry"
	RestartComposeLookup     Code = "restart.compose_lookup"
	RestartComposeRun        Code = "restart.compose_run"
	RestartApplied           Code = "restart.applied"
	RestartBindings          Code = "restart.bindings"
	RestartPrepare           Code = "restart.prepare"
	RestartPreviousUpdate    Code = "restart.previous_update"
	RestartPreviousState     Code = "restart.previous_state"
	ScaleKind                Code = "scale.kind"
	ScalePlacement           Code = "scale.placement"
	ScaleApplied             Code = "scale.applied"
	ScaleBindings            Code = "scale.bindings"
	ScalePrepare             Code = "scale.prepare"
	ScalePreviousUpdate      Code = "scale.previous_update"
	ScalePreviousState       Code = "scale.previous_state"
	RollbackRelease          Code = "rollback.release"
	RollbackMigration        Code = "rollback.migration"
	RollbackStateful         Code = "rollback.stateful"
	RollbackPlacement        Code = "rollback.placement"
	RollbackMode             Code = "rollback.mode"
	RollbackCommandPlacement Code = "rollback.command_placement"
	RollbackReservation      Code = "rollback.reservation"
	RollbackImage            Code = "rollback.image"
	RollbackTarget           Code = "rollback.target"
	RollbackCommand          Code = "rollback.command"
	RollbackEnter            Code = "rollback.enter"
	RunAuthorization         Code = "run.authorization"
	RunPrepare               Code = "run.prepare"
	RunPlacement             Code = "run.placement"
	RunCapability            Code = "run.capability"
	RunRedaction             Code = "run.redaction"
	RunExecution             Code = "run.execution"
	RunCommandTimeout        Code = "run.command_timeout"
	ExecAuthorization        Code = "exec.authorization"
	ExecTarget               Code = "exec.target"
	ExecRedaction            Code = "exec.redaction"
	ExecRecording            Code = "exec.recording"
	ExecExecution            Code = "exec.execution"
	RestoreCheck             Code = "restore.check"
	RestoreReservation       Code = "restore.reservation"
	RestoreRecording         Code = "restore.recording"
	RestoreVolume            Code = "restore.volume"
	RestoreCommandPrepare    Code = "restore.command_prepare"
	RestoreCommand           Code = "restore.command"
	RestoreResult            Code = "restore.result"
	RemoveCheck              Code = "remove.check"
	RemoveBlockers           Code = "remove.blockers"
	RemoveComposeTargets     Code = "remove.compose_targets"
	RemovePublish            Code = "remove.publish"
	RemoveService            Code = "remove.service"
	RemoveVolume             Code = "remove.volume"
	RemoveCompose            Code = "remove.compose"
	RemoveComposeVolumes     Code = "remove.compose_volumes"
	RemoveRetainedOwner      Code = "remove.retained_owner"
	RemoveRetained           Code = "remove.retained"
	RemoveRecording          Code = "remove.recording"
	DestroyCheck             Code = "destroy.check"
	DestroyBlockers          Code = "destroy.blockers"
	DestroyTunnelRecording   Code = "destroy.tunnel_recording"
	DestroyTunnel            Code = "destroy.tunnel"
	DestroyClaims            Code = "destroy.claims"
	DestroyInventory         Code = "destroy.inventory"
	DestroyDrain             Code = "destroy.drain"
	DestroyContainers        Code = "destroy.containers"
	DestroyPrune             Code = "destroy.prune"
	IngressAuthorization     Code = "ingress.authorization"
	IngressManifest          Code = "ingress.manifest"
	IngressNetwork           Code = "ingress.network"
	IngressLookup            Code = "ingress.lookup"
	IngressTargets           Code = "ingress.targets"
	IngressRemovalPlan       Code = "ingress.removal_plan"
	IngressPlan              Code = "ingress.plan"
	IngressConflicts         Code = "ingress.conflicts"
	IngressConnector         Code = "ingress.connector"
	IngressTunnel            Code = "ingress.tunnel"
	IngressOwnership         Code = "ingress.ownership"
	IngressRecording         Code = "ingress.recording"
	IngressAccess            Code = "ingress.access"
	IngressToken             Code = "ingress.token"
	IngressPublish           Code = "ingress.publish"
	IngressRemovePublish     Code = "ingress.remove_publish"
	IngressRemoveConnector   Code = "ingress.remove_connector"
	IngressRemoveRecording   Code = "ingress.remove_recording"
	IngressRemoveToken       Code = "ingress.remove_token"
	PullState                Code = "pull.state"
	PullApps                 Code = "pull.apps"
	PullManifest             Code = "pull.manifest"
	PullPin                  Code = "pull.pin"
	PullCredentials          Code = "pull.credentials"
	PullImage                Code = "pull.image"
	PullProgress             Code = "pull.progress"
	PullInterrupted          Code = "pull.interrupted"
	ParkState                Code = "park.state"
	ParkApps                 Code = "park.apps"
	ParkHelper               Code = "park.helper"
	ParkStop                 Code = "park.stop"
	ParkDrain                Code = "park.drain"
	ParkVolumes              Code = "park.volumes"
	ParkRecording            Code = "park.recording"
	ParkInterrupted          Code = "park.interrupted"
	PruneAuthorization       Code = "prune.authorization"
	PruneOwnership           Code = "prune.ownership"
	PruneInventory           Code = "prune.inventory"
	PruneHistory             Code = "prune.history"
	PruneHooks               Code = "prune.hooks"
	PruneHookRemoval         Code = "prune.hook_removal"
	PruneImageIdentity       Code = "prune.image_identity"
	PruneImageRemoval        Code = "prune.image_removal"
	PruneImageRecording      Code = "prune.image_recording"
	OperationDispatch        Code = "operation.dispatch"
	OperationCancellation    Code = "operation.cancellation"
	OperationResolution      Code = "operation.resolution"
	RecoveryResolved         Code = "operation.recovery_resolved"
)

// Parameterised codes. These are not registered in fixedDefinitions, so Fixed
// refuses to manufacture a message for them.
const (
	WorkloadSecretAbsent            Code = "workload.secret_absent"
	WorkloadSecretManagedCredential Code = "workload.secret_managed_credential"
	WorkloadSecretRegistryPassword  Code = "workload.secret_registry_password"
	RoleHealthMissing               Code = "deploy.role_health_missing"
	RunTimedOut                     Code = "run.timeout"
)

type fixedSpec struct {
	code   Code
	text   string
	advice string
	kind   kind
}

var fixedDefinitions = [...]fixedSpec{
	{code: OperationFailed, text: "operation failed", kind: category},
	{
		code:   ReleaseRetired,
		text:   "rollback release is outside retained history; choose a release from kedgr history",
		advice: "choose a release from kedgr history",
		kind:   actionable,
	},

	{code: DeployVersion, text: "deploy failed before the rollout: version selection", kind: category},
	{code: DeployStateful, text: "deploy failed before the rollout: stateful designation", kind: category},
	{code: DeployPlan, text: "deploy failed before the rollout: deployment plan", kind: category},
	{code: DeployReservation, text: "deploy failed before the rollout: name reservation", kind: category},
	{code: DeployPrepare, text: "deploy failed before the rollout: execution preparation", kind: category},
	{code: DeployImageInspect, text: "deploy failed before the rollout: image inspection", kind: category},
	{code: DeployImagePull, text: "deploy failed before the rollout: image pull", kind: category},
	{code: DeployImageProvenance, text: "deploy failed before the rollout: image provenance recording", kind: category},
	{code: DeployBindings, text: "deploy failed before the rollout: binding lookup", kind: category},
	{code: DeployRoles, text: "deploy failed before the rollout: managed role reconciliation", kind: category},
	{code: DeployBudget, text: "deploy failed before the rollout: startup budget", kind: category},
	{code: DeployDrain, text: "deploy failed before the rollout: drain configuration", kind: category},
	{code: DeployRoleHealth, text: "deploy failed before the rollout: role health configuration", kind: category},
	{code: DeployRoleReadiness, text: "deploy failed before the rollout: role readiness configuration", kind: category},
	{code: DeployRecoveryBudget, text: "deploy failed before the rollout: recovery budget", kind: category},
	{code: DeployRoleSpec, text: "deploy failed before the rollout: role specification", kind: category},
	{code: DeployNaming, text: "deploy failed before the rollout: service naming", kind: category},
	{code: DeployBoundInspect, text: "deploy failed before the rollout: bound service inspection", kind: category},
	{code: DeployBoundIdentity, text: "deploy failed before the rollout: bound service identity", kind: category},
	{code: DeployBoundSpec, text: "deploy failed before the rollout: bound service specification", kind: category},
	{code: DeployBoundOwner, text: "deploy failed before the rollout: bound service ownership", kind: category},
	{code: DeployPriorHealthConfig, text: "deploy failed before the rollout: previous service health configuration", kind: category},
	{code: DeployPriorRelease, text: "deploy failed before the rollout: previous release lookup", kind: category},
	{code: DeployPriorBudget, text: "deploy failed before the rollout: previous release startup budget", kind: category},
	{code: DeployPriorImage, text: "deploy failed before the rollout: previous image identity", kind: category},
	{code: DeployPriorPin, text: "deploy failed before the rollout: previous image pin", kind: category},
	{code: DeployPriorHealth, text: "deploy failed before the rollout: previous service health", kind: category},
	{code: DeployPriorCredentials, text: "deploy failed before the rollout: previous image credentials", kind: category},
	{code: DeployServiceName, text: "deploy failed before the rollout: service name availability", kind: category},
	{code: DeploySurplus, text: "deploy failed before the rollout: surplus service preflight", kind: category},
	{code: DeployRoutes, text: "deploy failed before the rollout: ingress target lookup", kind: category},
	{code: DeployPublishCheck, text: "deploy failed before the rollout: ingress preflight", kind: category},
	{code: DeployVolumes, text: "deploy failed before the rollout: remote volume preparation", kind: category},
	{code: DeployMigrationSource, text: "deploy failed before the rollout: migration source recording", kind: category},
	{code: DeployPre, text: "deploy failed before the rollout: pre-deploy command preparation", kind: category},
	{code: DeployConnector, text: "deploy failed before the rollout: connector replacement", kind: category},
	{code: DeployPost, text: "deploy failed after the rollout: post-deploy command preparation", kind: category},
	{code: DeployPublish, text: "deploy failed after the rollout: ingress publishing", kind: category},
	{code: DeploySurplusRemoval, text: "deploy failed after the rollout: surplus service removal", kind: category},
	{code: DeployInterrupted, text: "deploy failed after the rollout: post-deploy completion", kind: category},
	{code: DeployRollout, text: "deploy failed: service rollout", kind: category},
	{code: DeployImagePrepare, text: "deploy failed before the rollout: image preparation", kind: category},
	{code: AdoptionRecheck, text: "adoption failed: service recheck", kind: category},
	{code: AdoptionManifest, text: "adoption failed: manifest recording", kind: category},
	{code: AdoptionSettings, text: "adoption failed: settings recording", kind: category},
	{code: AdoptionPublishCheck, text: "adoption failed: ingress preflight", kind: category},
	{code: AdoptionBarrier, text: "adoption failed: verification barrier recording", kind: category},
	{code: AdoptionPublish, text: "adoption failed: ingress publishing", kind: category},
	{code: ComposeManifest, text: "deploy failed before the rollout: compose manifest validation", kind: category},
	{code: ComposeAvailability, text: "deploy failed before the rollout: compose availability", kind: category},
	{code: ComposeBudget, text: "deploy failed before the rollout: compose startup budget", kind: category},
	{code: ComposeStaging, text: "deploy failed before the rollout: compose staging files", kind: category},
	{code: ComposeEnvironment, text: "deploy failed before the rollout: compose environment preparation", kind: category},
	{code: ComposePlan, text: "deploy failed before the rollout: compose plan", kind: category},
	{code: ComposeBlockers, text: "deploy failed before the rollout: compose plan blockers", kind: category},
	{code: ComposeAdoption, text: "deploy failed before the rollout: compose adoption alignment", kind: category},
	{code: ComposePublishCheck, text: "deploy failed before the rollout: compose ingress preflight", kind: category},
	{code: ComposeSource, text: "deploy failed before the rollout: compose source recording", kind: category},
	{code: ComposeInstall, text: "deploy failed before the rollout: compose project installation", kind: category},
	{code: ComposeSettings, text: "deploy failed before the rollout: compose settings recording", kind: category},
	{code: ComposeRunIntent, text: "deploy failed before the rollout: compose run recording", kind: category},
	{code: ComposeRunReceipt, text: "deploy failed before the rollout: compose run receipt", kind: category},
	{code: ComposeHandoffConfig, text: "deploy failed before the rollout: compose handoff configuration", kind: category},
	{code: ComposeHandoffPins, text: "deploy failed before the rollout: compose handoff pins", kind: category},
	{code: ComposeHandoffImages, text: "deploy failed before the rollout: compose handoff images", kind: category},
	{code: ComposeHandoffTags, text: "deploy failed before the rollout: compose handoff tagging", kind: category},
	{code: ComposeAdoptionInstall, text: "deploy failed before the rollout: compose adoption installation", kind: category},
	{code: ComposeResult, text: "deploy failed: compose result recording", kind: category},
	{code: ComposeUp, text: "deploy failed: compose up", kind: category},
	{code: ComposeReadiness, text: "deploy failed: compose readiness", kind: category},
	{code: ComposePublish, text: "deploy failed after the rollout: compose ingress publishing", kind: category},
	{code: ComposePlacement, text: "deploy failed before the rollout: compose placement", kind: category},
	{code: ComposeOverlay, text: "deploy failed before the rollout: compose overlay network", kind: category},
	{code: ComposeConfiguration, text: "deploy failed before the rollout: compose configuration", kind: category},
	{code: ComposeNetworks, text: "deploy failed before the rollout: compose networks", kind: category},
	{code: ComposeHostnames, text: "deploy failed before the rollout: compose hostnames", kind: category},
	{code: ComposeReservation, text: "deploy failed before the rollout: compose name reservation", kind: category},
	{code: ComposeHashes, text: "deploy failed before the rollout: compose configuration hashes", kind: category},
	{code: ComposeContainers, text: "deploy failed before the rollout: compose container inventory", kind: category},
	{code: ComposeVolumes, text: "deploy failed before the rollout: compose volume inventory", kind: category},
	{code: ComposeRegistry, text: "deploy failed before the rollout: compose registry credentials", kind: category},
	{code: RestartComposeLookup, text: "restart failed: compose project lookup", kind: category},
	{code: RestartComposeRun, text: "restart failed: compose restart", kind: category},
	{code: RestartApplied, text: "restart failed: applied manifest lookup", kind: category},
	{code: RestartBindings, text: "restart failed: binding lookup", kind: category},
	{code: RestartPrepare, text: "restart failed: service preparation", kind: category},
	{code: RestartPreviousUpdate, text: "restart failed: previous service update completion", kind: category},
	{code: RestartPreviousState, text: "restart failed: previous service update state", kind: category},
	{code: ScaleKind, text: "scale failed: application kind check", kind: category},
	{code: ScalePlacement, text: "scale failed: placement check", kind: category},
	{code: ScaleApplied, text: "scale failed: applied manifest lookup", kind: category},
	{code: ScaleBindings, text: "scale failed: binding lookup", kind: category},
	{code: ScalePrepare, text: "scale failed: service preparation", kind: category},
	{code: ScalePreviousUpdate, text: "scale failed: previous service update completion", kind: category},
	{code: ScalePreviousState, text: "scale failed: previous service update state", kind: category},
	{code: RollbackRelease, text: "rollback failed before the rollout: release selection", kind: category},
	{code: RollbackMigration, text: "rollback failed: migration lookup", kind: category},
	{code: RollbackStateful, text: "rollback failed: stateful designation", kind: category},
	{code: RollbackPlacement, text: "rollback failed: placement", kind: category},
	{code: RollbackMode, text: "rollback failed: role mode", kind: category},
	{code: RollbackCommandPlacement, text: "rollback failed: command placement", kind: category},
	{code: RollbackReservation, text: "rollback failed: name reservation", kind: category},
	{code: RollbackImage, text: "rollback failed: revert image preparation", kind: category},
	{code: RollbackTarget, text: "rollback failed: schema target verification", kind: category},
	{code: RollbackCommand, text: "rollback failed: schema revert command preparation", kind: category},
	{code: RollbackEnter, text: "rollback failed: schema revert entry", kind: category},
	{code: RunAuthorization, text: "run failed: authorization", kind: category},
	{code: RunPrepare, text: "run failed: command preparation", kind: category},
	{code: RunPlacement, text: "run failed: command placement", kind: category},
	{code: RunCapability, text: "run failed: container capability check", kind: category},
	{code: RunRedaction, text: "run failed: secret redaction", kind: category},
	{code: RunExecution, text: "run failed: command execution", kind: category},
	{code: RunCommandTimeout, text: "run failed: command timeout", kind: category},
	{code: ExecAuthorization, text: "exec failed: authorization", kind: category},
	{code: ExecTarget, text: "exec failed: container lookup", kind: category},
	{code: ExecRedaction, text: "exec failed: secret redaction", kind: category},
	{code: ExecRecording, text: "exec failed: command recording", kind: category},
	{code: ExecExecution, text: "exec failed: command execution", kind: category},
	{code: RestoreCheck, text: "restore failed: backup preflight", kind: category},
	{code: RestoreReservation, text: "restore failed: name reservation", kind: category},
	{code: RestoreRecording, text: "restore failed: restore recording", kind: category},
	{code: RestoreVolume, text: "restore failed: volume restoration", kind: category},
	{code: RestoreCommandPrepare, text: "restore failed: restore command preparation", kind: category},
	{code: RestoreCommand, text: "restore failed: restore command execution", kind: category},
	{code: RestoreResult, text: "restore failed: restore result recording", kind: category},
	{code: RemoveCheck, text: "remove failed: application preflight", kind: category},
	{code: RemoveBlockers, text: "remove failed: removal blockers", kind: category},
	{code: RemoveComposeTargets, text: "remove failed: compose removal bookkeeping", kind: category},
	{code: RemovePublish, text: "remove failed: ingress publishing", kind: category},
	{code: RemoveService, text: "remove failed: service removal", kind: category},
	{code: RemoveVolume, text: "remove failed: volume removal", kind: category},
	{code: RemoveCompose, text: "remove failed: compose down", kind: category},
	{code: RemoveComposeVolumes, text: "remove failed: compose volume inventory", kind: category},
	{code: RemoveRetainedOwner, text: "remove failed: retained volume ownership", kind: category},
	{code: RemoveRetained, text: "remove failed: retained data recording", kind: category},
	{code: RemoveRecording, text: "remove failed: application removal recording", kind: category},
	{code: DestroyCheck, text: "destroy failed: authorization and confirmation", kind: category},
	{code: DestroyBlockers, text: "destroy failed: removal blockers", kind: category},
	{code: DestroyTunnelRecording, text: "destroy failed: tunnel retention recording", kind: category},
	{code: DestroyTunnel, text: "destroy failed: tunnel removal recording", kind: category},
	{code: DestroyClaims, text: "destroy failed: claim reconciliation", kind: category},
	{code: DestroyInventory, text: "destroy failed: container inventory", kind: category},
	{code: DestroyDrain, text: "destroy failed: container drain", kind: category},
	{code: DestroyContainers, text: "destroy failed: container removal", kind: category},
	{code: DestroyPrune, text: "destroy failed: image pruning", kind: category},
	{code: IngressAuthorization, text: "ingress failed: authorization", kind: category},
	{code: IngressManifest, text: "ingress failed: manifest validation", kind: category},
	{code: IngressNetwork, text: "ingress failed: network names", kind: category},
	{code: IngressLookup, text: "ingress failed: managed ingress lookup", kind: category},
	{code: IngressTargets, text: "ingress failed: ingress target lookup", kind: category},
	{code: IngressRemovalPlan, text: "ingress failed: removal planning", kind: category},
	{code: IngressPlan, text: "ingress failed: publication planning", kind: category},
	{code: IngressConflicts, text: "ingress failed: hostname conflict check", kind: category},
	{code: IngressConnector, text: "ingress failed: connector preparation", kind: category},
	{code: IngressTunnel, text: "ingress failed: tunnel creation", kind: category},
	{code: IngressOwnership, text: "ingress failed: tunnel ownership", kind: category},
	{code: IngressRecording, text: "ingress failed: ingress recording", kind: category},
	{code: IngressAccess, text: "ingress failed: access intent recording", kind: category},
	{code: IngressToken, text: "ingress failed: tunnel token preparation", kind: category},
	{code: IngressPublish, text: "ingress failed: ingress publishing", kind: category},
	{code: IngressRemovePublish, text: "ingress failed: ingress removal publishing", kind: category},
	{code: IngressRemoveConnector, text: "ingress failed: connector removal", kind: category},
	{code: IngressRemoveRecording, text: "ingress failed: ingress removal recording", kind: category},
	{code: IngressRemoveToken, text: "ingress failed: tunnel token removal", kind: category},
	{code: PullState, text: "handoff pull failed: handoff state check", kind: category},
	{code: PullApps, text: "handoff pull failed: handoff app lookup", kind: category},
	{code: PullManifest, text: "handoff pull failed: recorded manifest lookup", kind: category},
	{code: PullPin, text: "handoff pull failed: image pin validation", kind: category},
	{code: PullCredentials, text: "handoff pull failed: registry credentials", kind: category},
	{code: PullImage, text: "handoff pull failed: image preparation", kind: category},
	{code: PullProgress, text: "handoff pull failed: handoff progress recording", kind: category},
	{code: PullInterrupted, text: "handoff pull failed: interrupted image preparation", kind: category},
	{code: ParkState, text: "park failed: handoff state check", kind: category},
	{code: ParkApps, text: "park failed: handoff app lookup", kind: category},
	{code: ParkHelper, text: "park failed: probe helper removal", kind: category},
	{code: ParkStop, text: "park failed: service stop", kind: category},
	{code: ParkDrain, text: "park failed: container drain", kind: category},
	{code: ParkVolumes, text: "park failed: volume inventory", kind: category},
	{code: ParkRecording, text: "park failed: park recording", kind: category},
	{code: ParkInterrupted, text: "park failed: interrupted service stop", kind: category},
	{code: PruneAuthorization, text: "prune failed: authorization", kind: category},
	{code: PruneOwnership, text: "prune failed: operation ownership", kind: category},
	{code: PruneInventory, text: "prune failed: image inventory", kind: category},
	{code: PruneHistory, text: "prune failed: release history lookup", kind: category},
	{code: PruneHooks, text: "prune failed: hook inventory", kind: category},
	{code: PruneHookRemoval, text: "prune failed: hook removal", kind: category},
	{code: PruneImageIdentity, text: "prune failed: image identity verification", kind: category},
	{code: PruneImageRemoval, text: "prune failed: image removal", kind: category},
	{code: PruneImageRecording, text: "prune failed: image removal recording", kind: category},
	{code: OperationDispatch, text: "operation failed: operation dispatch", kind: category},
	{code: OperationCancellation, text: "operation failed: cancellation", kind: category},
	{code: OperationResolution, text: "operation failed: recovery resolution", kind: category},
	{code: RecoveryResolved, text: "recovery resolved by admin", kind: category},
}

type paramSpec struct {
	kind         kind
	allowsAdvice bool
}

var parameterisedByCode = map[Code]paramSpec{
	WorkloadSecretAbsent:            {kind: actionable},
	WorkloadSecretManagedCredential: {kind: actionable},
	WorkloadSecretRegistryPassword:  {kind: actionable},
	RoleHealthMissing:               {kind: actionable, allowsAdvice: true},
	RunTimedOut:                     {kind: actionable},
}

// fixedByCode is built once during package init and never mutated thereafter.
var fixedByCode = buildFixedByCode()

func buildFixedByCode() map[Code]Reason {
	m := make(map[Code]Reason, len(fixedDefinitions))
	for _, def := range fixedDefinitions {
		m[def.code] = Reason(def)
	}
	return m
}
