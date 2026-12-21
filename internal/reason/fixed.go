package reason

// Fixed codes whose definitions live in fixedDefinitions.
const (
	OperationFailed Code = "operation.failed"

	// Actionable fixed refusals.
	ReleaseRetired         Code = "rollback.release_retired"
	ImageResolutionDenied  Code = "registry.image_resolution_denied"
	ImageResolutionMissing Code = "registry.image_resolution_missing"
	ImageResolutionTimeout Code = "registry.image_resolution_timeout"
	ImageResolutionFailed  Code = "registry.image_resolution_failed"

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
	OperationPreflightFailed Code = "operation.preflight_failed"
	DeployPreflightFailed    Code = "deploy.preflight_failed"
)

// Parameterised codes. These are not registered in fixedDefinitions, so Fixed
// refuses to manufacture a message for them.
const (
	WorkloadSecretAbsent            Code = "workload.secret_absent"
	WorkloadSecretManagedCredential Code = "workload.secret_managed_credential"
	WorkloadSecretRegistryPassword  Code = "workload.secret_registry_password"
	RoleHealthMissing               Code = "deploy.role_health_missing"
	RunTimedOut                     Code = "run.timeout"
	RolloutTaskExited               Code = "rollout.task_exited"
)

type fixedSpec struct {
	code    Code
	text    string
	advice  string
	kind    kind
	step    bool
	private bool
}

var fixedDefinitions = [...]fixedSpec{
	{code: OperationFailed, text: "operation failed", kind: category},
	{
		code:   ReleaseRetired,
		text:   "rollback release is outside retained history; choose a release from kedgr history",
		advice: "choose a release from kedgr history",
		kind:   actionable,
	},
	{code: ImageResolutionDenied, text: "image resolution failed: registry refused the credentials", kind: actionable},
	{code: ImageResolutionMissing, text: "image resolution failed: image tag not found", kind: actionable},
	{code: ImageResolutionTimeout, text: "image resolution failed: timeout", kind: actionable},
	{code: ImageResolutionFailed, text: "image resolution failed: check failed", kind: actionable},

	{code: DeployVersion, text: "deploy failed before the rollout: version selection", kind: category, step: true},
	{code: DeployStateful, text: "deploy failed before the rollout: stateful designation", kind: category, step: true},
	{code: DeployPlan, text: "deploy failed before the rollout: deployment plan", kind: category, step: true},
	{code: DeployReservation, text: "deploy failed before the rollout: name reservation", kind: category, step: true},
	{code: DeployPrepare, text: "deploy failed before the rollout: execution preparation", kind: category, step: true},
	{code: DeployImageInspect, text: "deploy failed before the rollout: image inspection", kind: category, step: true},
	{code: DeployImagePull, text: "deploy failed before the rollout: image pull", kind: category, step: true},
	{code: DeployImageProvenance, text: "deploy failed before the rollout: image provenance recording", kind: category, step: true},
	{code: DeployBindings, text: "deploy failed before the rollout: binding lookup", kind: category, step: true},
	{code: DeployRoles, text: "deploy failed before the rollout: managed role reconciliation", kind: category, step: true},
	{code: DeployBudget, text: "deploy failed before the rollout: startup budget", kind: category, step: true},
	{code: DeployDrain, text: "deploy failed before the rollout: drain configuration", kind: category, step: true},
	{code: DeployRoleHealth, text: "deploy failed before the rollout: role health configuration", kind: category, step: true},
	{code: DeployRoleReadiness, text: "deploy failed before the rollout: role readiness configuration", kind: category, step: true},
	{code: DeployRecoveryBudget, text: "deploy failed before the rollout: recovery budget", kind: category, step: true},
	{code: DeployRoleSpec, text: "deploy failed before the rollout: role specification", kind: category, step: true},
	{code: DeployNaming, text: "deploy failed before the rollout: service naming", kind: category, step: true},
	{code: DeployBoundInspect, text: "deploy failed before the rollout: bound service inspection", kind: category, step: true},
	{code: DeployBoundIdentity, text: "deploy failed before the rollout: bound service identity", kind: category, step: true},
	{code: DeployBoundSpec, text: "deploy failed before the rollout: bound service specification", kind: category, step: true},
	{code: DeployBoundOwner, text: "deploy failed before the rollout: bound service ownership", kind: category, step: true},
	{code: DeployPriorHealthConfig, text: "deploy failed before the rollout: previous service health configuration", kind: category, step: true},
	{code: DeployPriorRelease, text: "deploy failed before the rollout: previous release lookup", kind: category, step: true},
	{code: DeployPriorBudget, text: "deploy failed before the rollout: previous release startup budget", kind: category, step: true},
	{code: DeployPriorImage, text: "deploy failed before the rollout: previous image identity", kind: category, step: true},
	{code: DeployPriorPin, text: "deploy failed before the rollout: previous image pin", kind: category, step: true},
	{code: DeployPriorHealth, text: "deploy failed before the rollout: previous service health", kind: category, step: true},
	{code: DeployPriorCredentials, text: "deploy failed before the rollout: previous image credentials", kind: category, step: true},
	{code: DeployServiceName, text: "deploy failed before the rollout: service name availability", kind: category, step: true},
	{code: DeploySurplus, text: "deploy failed before the rollout: surplus service preflight", kind: category, step: true},
	{code: DeployRoutes, text: "deploy failed before the rollout: ingress target lookup", kind: category, step: true},
	{code: DeployPublishCheck, text: "deploy failed before the rollout: ingress preflight", kind: category, step: true},
	{code: DeployVolumes, text: "deploy failed before the rollout: remote volume preparation", kind: category, step: true},
	{code: DeployMigrationSource, text: "deploy failed before the rollout: migration source recording", kind: category, step: true},
	{code: DeployPre, text: "deploy failed before the rollout: pre-deploy command preparation", kind: category, step: true},
	{code: DeployConnector, text: "deploy failed before the rollout: connector replacement", kind: category, step: true},
	{code: DeployPost, text: "deploy failed after the rollout: post-deploy command preparation", kind: category, step: true},
	{code: DeployPublish, text: "deploy failed after the rollout: ingress publishing", kind: category, step: true},
	{code: DeploySurplusRemoval, text: "deploy failed after the rollout: surplus service removal", kind: category, step: true},
	{code: DeployInterrupted, text: "deploy failed after the rollout: post-deploy completion", kind: category, step: true},
	{code: DeployRollout, text: "deploy failed: service rollout", kind: category, step: true},
	{code: DeployImagePrepare, text: "deploy failed before the rollout: image preparation", kind: category, step: true},
	{code: AdoptionRecheck, text: "adoption failed: service recheck", kind: category, step: true},
	{code: AdoptionManifest, text: "adoption failed: manifest recording", kind: category, step: true},
	{code: AdoptionSettings, text: "adoption failed: settings recording", kind: category, step: true},
	{code: AdoptionPublishCheck, text: "adoption failed: ingress preflight", kind: category, step: true},
	{code: AdoptionBarrier, text: "adoption failed: verification barrier recording", kind: category, step: true},
	{code: AdoptionPublish, text: "adoption failed: ingress publishing", kind: category, step: true},
	{code: ComposeManifest, text: "deploy failed before the rollout: compose manifest validation", kind: category, step: true},
	{code: ComposeAvailability, text: "deploy failed before the rollout: compose availability", kind: category, step: true},
	{code: ComposeBudget, text: "deploy failed before the rollout: compose startup budget", kind: category, step: true},
	{code: ComposeStaging, text: "deploy failed before the rollout: compose staging files", kind: category, step: true},
	{code: ComposeEnvironment, text: "deploy failed before the rollout: compose environment preparation", kind: category, step: true},
	{code: ComposePlan, text: "deploy failed before the rollout: compose plan", kind: category, step: true},
	{code: ComposeBlockers, text: "deploy failed before the rollout: compose plan blockers", kind: category, step: true},
	{code: ComposeAdoption, text: "deploy failed before the rollout: compose adoption alignment", kind: category, step: true},
	{code: ComposePublishCheck, text: "deploy failed before the rollout: compose ingress preflight", kind: category, step: true},
	{code: ComposeSource, text: "deploy failed before the rollout: compose source recording", kind: category, step: true},
	{code: ComposeInstall, text: "deploy failed before the rollout: compose project installation", kind: category, step: true},
	{code: ComposeSettings, text: "deploy failed before the rollout: compose settings recording", kind: category, step: true},
	{code: ComposeRunIntent, text: "deploy failed before the rollout: compose run recording", kind: category, step: true},
	{code: ComposeRunReceipt, text: "deploy failed before the rollout: compose run receipt", kind: category, step: true},
	{code: ComposeHandoffConfig, text: "deploy failed before the rollout: compose handoff configuration", kind: category, step: true},
	{code: ComposeHandoffPins, text: "deploy failed before the rollout: compose handoff pins", kind: category, step: true},
	{code: ComposeHandoffImages, text: "deploy failed before the rollout: compose handoff images", kind: category, step: true},
	{code: ComposeHandoffTags, text: "deploy failed before the rollout: compose handoff tagging", kind: category, step: true},
	{code: ComposeAdoptionInstall, text: "deploy failed before the rollout: compose adoption installation", kind: category, step: true},
	{code: ComposeResult, text: "deploy failed: compose result recording", kind: category, step: true},
	{code: ComposeUp, text: "deploy failed: compose up", kind: category, step: true},
	{code: ComposeReadiness, text: "deploy failed: compose readiness", kind: category, step: true},
	{code: ComposePublish, text: "deploy failed after the rollout: compose ingress publishing", kind: category, step: true},
	{code: ComposePlacement, text: "deploy failed before the rollout: compose placement", kind: category, step: true},
	{code: ComposeOverlay, text: "deploy failed before the rollout: compose overlay network", kind: category, step: true},
	{code: ComposeConfiguration, text: "deploy failed before the rollout: compose configuration", kind: category, step: true},
	{code: ComposeNetworks, text: "deploy failed before the rollout: compose networks", kind: category, step: true},
	{code: ComposeHostnames, text: "deploy failed before the rollout: compose hostnames", kind: category, step: true},
	{code: ComposeReservation, text: "deploy failed before the rollout: compose name reservation", kind: category, step: true},
	{code: ComposeHashes, text: "deploy failed before the rollout: compose configuration hashes", kind: category, step: true},
	{code: ComposeContainers, text: "deploy failed before the rollout: compose container inventory", kind: category, step: true},
	{code: ComposeVolumes, text: "deploy failed before the rollout: compose volume inventory", kind: category, step: true},
	{code: ComposeRegistry, text: "deploy failed before the rollout: compose registry credentials", kind: category, step: true},
	{code: RestartComposeLookup, text: "restart failed: compose project lookup", kind: category, step: true},
	{code: RestartComposeRun, text: "restart failed: compose restart", kind: category, step: true},
	{code: RestartApplied, text: "restart failed: applied manifest lookup", kind: category, step: true},
	{code: RestartBindings, text: "restart failed: binding lookup", kind: category, step: true},
	{code: RestartPrepare, text: "restart failed: service preparation", kind: category, step: true},
	{code: RestartPreviousUpdate, text: "restart failed: previous service update completion", kind: category, step: true},
	{code: RestartPreviousState, text: "restart failed: previous service update state", kind: category, step: true},
	{code: ScaleKind, text: "scale failed: application kind check", kind: category, step: true},
	{code: ScalePlacement, text: "scale failed: placement check", kind: category, step: true},
	{code: ScaleApplied, text: "scale failed: applied manifest lookup", kind: category, step: true},
	{code: ScaleBindings, text: "scale failed: binding lookup", kind: category, step: true},
	{code: ScalePrepare, text: "scale failed: service preparation", kind: category, step: true},
	{code: ScalePreviousUpdate, text: "scale failed: previous service update completion", kind: category, step: true},
	{code: ScalePreviousState, text: "scale failed: previous service update state", kind: category, step: true},
	{code: RollbackRelease, text: "rollback failed before the rollout: release selection", kind: category, step: true},
	{code: RollbackMigration, text: "rollback failed: migration lookup", kind: category, step: true},
	{code: RollbackStateful, text: "rollback failed: stateful designation", kind: category, step: true},
	{code: RollbackPlacement, text: "rollback failed: placement", kind: category, step: true},
	{code: RollbackMode, text: "rollback failed: role mode", kind: category, step: true},
	{code: RollbackCommandPlacement, text: "rollback failed: command placement", kind: category, step: true},
	{code: RollbackReservation, text: "rollback failed: name reservation", kind: category, step: true},
	{code: RollbackImage, text: "rollback failed: revert image preparation", kind: category, step: true},
	{code: RollbackTarget, text: "rollback failed: schema target verification", kind: category, step: true},
	{code: RollbackCommand, text: "rollback failed: schema revert command preparation", kind: category, step: true},
	{code: RollbackEnter, text: "rollback failed: schema revert entry", kind: category, step: true},
	{code: RunAuthorization, text: "run failed: authorization", kind: category, step: true},
	{code: RunPrepare, text: "run failed: command preparation", kind: category, step: true},
	{code: RunPlacement, text: "run failed: command placement", kind: category, step: true},
	{code: RunCapability, text: "run failed: container capability check", kind: category, step: true},
	{code: RunRedaction, text: "run failed: secret redaction", kind: category, step: true},
	{code: RunExecution, text: "run failed: command execution", kind: category, step: true},
	{code: RunCommandTimeout, text: "run failed: command timeout", kind: category, step: true},
	{code: ExecAuthorization, text: "exec failed: authorization", kind: category, step: true},
	{code: ExecTarget, text: "exec failed: container lookup", kind: category, step: true},
	{code: ExecRedaction, text: "exec failed: secret redaction", kind: category, step: true},
	{code: ExecRecording, text: "exec failed: command recording", kind: category, step: true},
	{code: ExecExecution, text: "exec failed: command execution", kind: category, step: true},
	{code: RestoreCheck, text: "restore failed: backup preflight", kind: category, step: true},
	{code: RestoreReservation, text: "restore failed: name reservation", kind: category, step: true},
	{code: RestoreRecording, text: "restore failed: restore recording", kind: category, step: true},
	{code: RestoreVolume, text: "restore failed: volume restoration", kind: category, step: true},
	{code: RestoreCommandPrepare, text: "restore failed: restore command preparation", kind: category, step: true},
	{code: RestoreCommand, text: "restore failed: restore command execution", kind: category, step: true},
	{code: RestoreResult, text: "restore failed: restore result recording", kind: category, step: true},
	{code: RemoveCheck, text: "remove failed: application preflight", kind: category, step: true},
	{code: RemoveBlockers, text: "remove failed: removal blockers", kind: category, step: true},
	{code: RemoveComposeTargets, text: "remove failed: compose removal bookkeeping", kind: category, step: true},
	{code: RemovePublish, text: "remove failed: ingress publishing", kind: category, step: true},
	{code: RemoveService, text: "remove failed: service removal", kind: category, step: true},
	{code: RemoveVolume, text: "remove failed: volume removal", kind: category, step: true},
	{code: RemoveCompose, text: "remove failed: compose down", kind: category, step: true},
	{code: RemoveComposeVolumes, text: "remove failed: compose volume inventory", kind: category, step: true},
	{code: RemoveRetainedOwner, text: "remove failed: retained volume ownership", kind: category, step: true},
	{code: RemoveRetained, text: "remove failed: retained data recording", kind: category, step: true},
	{code: RemoveRecording, text: "remove failed: application removal recording", kind: category, step: true},
	{code: DestroyCheck, text: "destroy failed: authorization and confirmation", kind: category, step: true},
	{code: DestroyBlockers, text: "destroy failed: removal blockers", kind: category, step: true},
	{code: DestroyTunnelRecording, text: "destroy failed: tunnel retention recording", kind: category, step: true},
	{code: DestroyTunnel, text: "destroy failed: tunnel removal recording", kind: category, step: true},
	{code: DestroyClaims, text: "destroy failed: claim reconciliation", kind: category, step: true},
	{code: DestroyInventory, text: "destroy failed: container inventory", kind: category, step: true},
	{code: DestroyDrain, text: "destroy failed: container drain", kind: category, step: true},
	{code: DestroyContainers, text: "destroy failed: container removal", kind: category, step: true},
	{code: DestroyPrune, text: "destroy failed: image pruning", kind: category, step: true},
	{code: IngressAuthorization, text: "ingress failed: authorization", kind: category, step: true},
	{code: IngressManifest, text: "ingress failed: manifest validation", kind: category, step: true},
	{code: IngressNetwork, text: "ingress failed: network names", kind: category, step: true},
	{code: IngressLookup, text: "ingress failed: managed ingress lookup", kind: category, step: true},
	{code: IngressTargets, text: "ingress failed: ingress target lookup", kind: category, step: true},
	{code: IngressRemovalPlan, text: "ingress failed: removal planning", kind: category, step: true},
	{code: IngressPlan, text: "ingress failed: publication planning", kind: category, step: true},
	{code: IngressConflicts, text: "ingress failed: hostname conflict check", kind: category, step: true},
	{code: IngressConnector, text: "ingress failed: connector preparation", kind: category, step: true},
	{code: IngressTunnel, text: "ingress failed: tunnel creation", kind: category, step: true},
	{code: IngressOwnership, text: "ingress failed: tunnel ownership", kind: category, step: true},
	{code: IngressRecording, text: "ingress failed: ingress recording", kind: category, step: true},
	{code: IngressAccess, text: "ingress failed: access intent recording", kind: category, step: true},
	{code: IngressToken, text: "ingress failed: tunnel token preparation", kind: category, step: true},
	{code: IngressPublish, text: "ingress failed: ingress publishing", kind: category, step: true},
	{code: IngressRemovePublish, text: "ingress failed: ingress removal publishing", kind: category, step: true},
	{code: IngressRemoveConnector, text: "ingress failed: connector removal", kind: category, step: true},
	{code: IngressRemoveRecording, text: "ingress failed: ingress removal recording", kind: category, step: true},
	{code: IngressRemoveToken, text: "ingress failed: tunnel token removal", kind: category, step: true},
	{code: PullState, text: "handoff pull failed: handoff state check", kind: category, step: true},
	{code: PullApps, text: "handoff pull failed: handoff app lookup", kind: category, step: true},
	{code: PullManifest, text: "handoff pull failed: recorded manifest lookup", kind: category, step: true},
	{code: PullPin, text: "handoff pull failed: image pin validation", kind: category, step: true},
	{code: PullCredentials, text: "handoff pull failed: registry credentials", kind: category, step: true},
	{code: PullImage, text: "handoff pull failed: image preparation", kind: category, step: true},
	{code: PullProgress, text: "handoff pull failed: handoff progress recording", kind: category, step: true},
	{code: PullInterrupted, text: "handoff pull failed: interrupted image preparation", kind: category, step: true},
	{code: ParkState, text: "park failed: handoff state check", kind: category, step: true},
	{code: ParkApps, text: "park failed: handoff app lookup", kind: category, step: true},
	{code: ParkHelper, text: "park failed: probe helper removal", kind: category, step: true},
	{code: ParkStop, text: "park failed: service stop", kind: category, step: true},
	{code: ParkDrain, text: "park failed: container drain", kind: category, step: true},
	{code: ParkVolumes, text: "park failed: volume inventory", kind: category, step: true},
	{code: ParkRecording, text: "park failed: park recording", kind: category, step: true},
	{code: ParkInterrupted, text: "park failed: interrupted service stop", kind: category, step: true},
	{code: PruneAuthorization, text: "prune failed: authorization", kind: category, step: true},
	{code: PruneOwnership, text: "prune failed: operation ownership", kind: category, step: true},
	{code: PruneInventory, text: "prune failed: image inventory", kind: category, step: true},
	{code: PruneHistory, text: "prune failed: release history lookup", kind: category, step: true},
	{code: PruneHooks, text: "prune failed: hook inventory", kind: category, step: true},
	{code: PruneHookRemoval, text: "prune failed: hook removal", kind: category, step: true},
	{code: PruneImageIdentity, text: "prune failed: image identity verification", kind: category, step: true},
	{code: PruneImageRemoval, text: "prune failed: image removal", kind: category, step: true},
	{code: PruneImageRecording, text: "prune failed: image removal recording", kind: category, step: true},
	{code: OperationDispatch, text: "operation failed: operation dispatch", kind: category, step: true},
	{code: OperationCancellation, text: "operation failed: cancellation", kind: category, step: true},
	{code: OperationResolution, text: "operation failed: recovery resolution", kind: category, step: true},
	{code: RecoveryResolved, text: "recovery resolved by admin", kind: category},
	{code: OperationPreflightFailed, text: "operation preflight failed", kind: category, private: true},
	{code: DeployPreflightFailed, text: "deployment preflight failed", kind: category},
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
	RolloutTaskExited:               {kind: evidence},
}

// fixedByCode and fixedSteps are built once during package init and never mutated thereafter.
var (
	fixedByCode = buildFixedByCode()
	fixedSteps  = buildFixedSteps()
)

func buildFixedByCode() map[Code]Reason {
	m := make(map[Code]Reason, len(fixedDefinitions))
	for _, def := range fixedDefinitions {
		m[def.code] = Reason{
			code:    def.code,
			text:    def.text,
			advice:  def.advice,
			kind:    def.kind,
			private: def.private,
		}
	}
	return m
}

func buildFixedSteps() map[Code]bool {
	m := make(map[Code]bool, len(fixedDefinitions))
	for _, def := range fixedDefinitions {
		if def.step {
			m[def.code] = true
		}
	}
	return m
}

// FixedCodes returns a fresh slice of every fixed code in the vocabulary.
func FixedCodes() []Code {
	codes := make([]Code, len(fixedDefinitions))
	for i, def := range fixedDefinitions {
		codes[i] = def.code
	}
	return codes
}
