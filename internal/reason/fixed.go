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
	PlacementCheckFailed   Code = "placement.check_failed"

	// Adoption fixed refusals.
	AdoptServiceName       Code = "adoption.service_name"
	AdoptBindingConflict   Code = "adoption.binding_conflict"
	AdoptGlobalService     Code = "adoption.global_service"
	AdoptZeroReplicas      Code = "adoption.zero_replicas"
	AdoptRunningImage      Code = "adoption.running_image"
	AdoptDifferentDigests  Code = "adoption.different_digests"
	AdoptHealth            Code = "adoption.health"
	AdoptPublishedPorts    Code = "adoption.published_ports"
	AdoptHostMount         Code = "adoption.host_mount"
	AdoptRuntime           Code = "adoption.runtime"
	AdoptContainerSettings Code = "adoption.container_settings"
	AdoptNetwork           Code = "adoption.network"
	AdoptVolumeMismatch    Code = "adoption.volume_mismatch"
	AdoptNotHealthy        Code = "adoption.not_healthy"
	AdoptSelector          Code = "adoption.selector"
	AdoptRoleMode          Code = "adoption.role_mode"

	// Role mode, keep-version, bound service, and remote volume refusals.
	RoleModeSwitch               Code = "deploy.role_mode_switch"
	BoundServiceUnavailable      Code = "deploy.bound_service_unavailable"
	BoundServiceOwnershipChanged Code = "deploy.bound_service_ownership_changed"
	PriorServiceHealthUnverified Code = "deploy.prior_service_health_unverified"
	RolePreflightFailed          Code = "deploy.role_preflight_failed"
	VolumeCreateFailed           Code = "deploy.volume_create_failed"
	KeepVersionKind              Code = "deploy.keep_version_kind"
	KeepVersionExclude           Code = "deploy.keep_version_exclude"
	KeepVersionImage             Code = "deploy.keep_version_image"
	KeepDigestAlone              Code = "deploy.keep_digest_alone"
	ComposePlanFailed            Code = "compose.plan_failed"
	ComposeConfigInvalid         Code = "compose.config_invalid"
	ComposeUpFailed              Code = "compose.up_failed"
	ComposeReadyHoldFailed       Code = "compose.ready_hold_failed"
	ComposeHostnameService       Code = "compose.hostname_service"
	ComposeHostnameReplicas      Code = "compose.hostname_replicas"
	ComposeHostnameNetwork       Code = "compose.hostname_network"
	ComposeHostnameTarget        Code = "compose.hostname_target"
	ComposeHostnameName          Code = "compose.hostname_name"
	ComposeServiceRequired       Code = "compose.service_required"
	CommandAppNotInManifest      Code = "command.app_not_in_manifest"
	AppNotDeployed               Code = "app.not_deployed"
	RunCommandRequired           Code = "run.command_required"
	RunTimeoutInvalid            Code = "run.timeout_invalid"
	RunImageAppOnly              Code = "run.image_app_only"
	RunRoleRequired              Code = "run.role_required"
	RunRoleUnknown               Code = "run.role_unknown"
	RunPreflightFailed           Code = "run.preflight_failed"
	RestoreCommandFailed         Code = "restore.command_failed"
	RemovePreflightFailed        Code = "remove.preflight_failed"
	DestroyPreflightFailed       Code = "destroy.preflight_failed"

	// Schema revert and recovery resolution refusals.
	RollbackNoMigration        Code = "rollback.no_migration"
	RollbackSourceMissing      Code = "rollback.source_missing"
	RollbackNoRevertCommand    Code = "rollback.no_revert_command"
	RollbackSourceImage        Code = "rollback.source_image"
	RollbackSourceNotPinned    Code = "rollback.source_not_pinned"
	RollbackTargetMissing      Code = "rollback.target_missing"
	RollbackNoEarlierRelease   Code = "rollback.no_earlier_release"
	RollbackRevertCompose      Code = "rollback.revert_compose"
	RollbackNewerRelease       Code = "rollback.newer_release"
	RollbackBadRevertCommand   Code = "rollback.bad_revert_command"
	RollbackAdminRequired      Code = "rollback.admin_required"
	RecoveryNotWaiting         Code = "operation.not_recovering"
	RecoveryResolveAdmin       Code = "operation.resolve_admin"
	SchemaRevertUnavailable    Code = "rollback.schema_revert_unavailable"
	SchemaRevertFailed         Code = "rollback.schema_revert_failed"
	SchemaRevertTargetMismatch Code = "rollback.schema_revert_target_mismatch"

	// Image, host, and adoption preflight/barrier categories.
	ImageInspectionFailed      Code = "image.inspection_failed"
	ImagePullFailed            Code = "image.pull_failed"
	ImageProvenanceFailed      Code = "image.provenance_failed"
	DockerUnavailable          Code = "engine.docker_unavailable"
	AdoptionPreflightFailed    Code = "adoption.preflight_failed"
	AdoptionBarrierUnavailable Code = "adoption.barrier_unavailable"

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

	// Rollout fallback and final verification fixed evidence codes.
	RolloutFailed                       Code = "rollout.failed"
	RolloutHealthDeadline               Code = "rollout.health_deadline"
	RolloutUpdateDeadline               Code = "rollout.update_deadline"
	RolloutUpdateIncomplete             Code = "rollout.update_incomplete"
	RolloutUpdatedInspectFailed         Code = "rollout.updated_inspect_failed"
	RolloutUpdateStatusUnavailable      Code = "rollout.update_status_unavailable"
	RolloutServiceInspectBeforeUpdate   Code = "rollout.service_inspect_before_update"
	RolloutServiceChangedBeforeUpdate   Code = "rollout.service_changed_before_update"
	RolloutPreviousUpdateUnsettled      Code = "rollout.previous_update_unsettled"
	RolloutServiceUpdateUncertain       Code = "rollout.service_update_uncertain"
	RolloutServiceStatusUnavailable     Code = "rollout.service_status_unavailable"
	RolloutServiceIdentityChanged       Code = "rollout.service_identity_changed"
	RolloutVerifiedServiceChanged       Code = "rollout.verified_service_changed"
	RolloutFinalVerificationUnavailable Code = "rollout.final_verification_unavailable"
	RolloutFinalHealthFailed            Code = "rollout.final_health_failed"
	RolloutFinalDrainFailed             Code = "rollout.final_drain_failed"

	// Hook and rollout failure categories.
	PreDeployBackupFailed   Code = "deploy.pre_backup_failed"
	PostDeployBackupFailed  Code = "deploy.post_backup_failed"
	PreDeployCommandFailed  Code = "deploy.pre_command_failed"
	PostDeployCommandFailed Code = "deploy.post_command_failed"
	RolloutFailedCleanedUp  Code = "rollout.failed_cleaned_up"

	// Backup and restore fixed categories and refusals.
	BackupRefusalRunning        Code = "backup.already_running"
	BackupRefusalUnknown        Code = "backup.unknown"
	BackupRefusalCredentials    Code = "backup.credentials_unavailable"
	BackupRefusalStorage        Code = "backup.storage_unavailable"
	BackupRefusalNotFound       Code = "backup.not_found"
	BackupRefusalInvalidSidecar Code = "backup.sidecar_invalid"
	BackupRefusalVolumeName     Code = "backup.volume_name_invalid"
	BackupRefusalVolumeExists   Code = "backup.target_volume_exists"
	BackupRefusalCommandBackup  Code = "backup.is_command_backup"
	BackupRefusalVolumeBackup   Code = "backup.is_volume_backup"
	BackupRefusalCommands       Code = "backup.commands_unavailable"
	BackupRefusalKey            Code = "backup.key_unavailable"
	RestoreUnavailable          Code = "restore.unavailable"
	RestoreFailed               Code = "restore.failed"
	RestoreChecksumMismatch     Code = "restore.checksum_mismatch"
	RestoreDecryptFailed        Code = "restore.decrypt_failed"
	RestoreJournalFailed        Code = "restore.journal_failed"

	// Prune fixed categories.
	PruneImageInventoryUnavailable     Code = "prune.image_inventory_unavailable"
	PruneContainerInventoryUnavailable Code = "prune.container_inventory_unavailable"
	PruneServiceInventoryUnavailable   Code = "prune.service_inventory_unavailable"
	PruneContainerImageUnknown         Code = "prune.container_image_unknown"
	PruneServiceImageUnknown           Code = "prune.service_image_unknown"
	PruneReleaseHistoryUnavailable     Code = "prune.release_history_unavailable"
	PruneHookInventoryUnavailable      Code = "prune.hook_inventory_unavailable"
	PruneHookRemovalFailed             Code = "prune.hook_removal_failed"
	PruneImageIdentityChanged          Code = "prune.image_identity_changed"
	PruneImageRemovalFailed            Code = "prune.image_removal_failed"
	PruneImageJournalFailed            Code = "prune.image_journal_failed"

	// Ingress, Cloudflare, and Access fixed categories and refusals.
	IngressReplaceAdmin                  Code = "ingress.replace_admin"
	CloudflareSecretUnavailable          Code = "cloudflare.secret_unavailable"
	CloudflareTokenCheckFailed           Code = "cloudflare.token_check_failed"
	CloudflareUnavailable                Code = "cloudflare.unavailable"
	CloudflareReconnectRequired          Code = "cloudflare.reconnect_required"
	CloudflareAccountUnknown             Code = "cloudflare.account_unknown"
	CloudflareAccountConflict            Code = "cloudflare.account_conflict"
	TunnelForeignManaged                 Code = "tunnel.foreign_managed"
	TunnelNotRemoteManaged               Code = "tunnel.not_remote_managed"
	IngressHostnameConflict              Code = "ingress.hostname_conflict"
	IngressPublishFailed                 Code = "ingress.publish_failed"
	IngressNotConfigured                 Code = "ingress.not_configured"
	TunnelTokenUnavailable               Code = "tunnel.token_unavailable"
	TunnelTokenRemovalFailed             Code = "tunnel.token_removal_failed"
	ConnectorRemovalFailed               Code = "connector.removal_failed"
	ConnectorUnconfirmed                 Code = "connector.unconfirmed"
	IngressStateRecordingFailed          Code = "ingress.state_recording_failed"
	IngressNotApplied                    Code = "ingress.not_applied"
	IngressChanged                       Code = "ingress.changed"
	AccessTeamRequired                   Code = "access.team_required"
	AccessAppsPermission                 Code = "access.apps_permission"
	AccessOrganizationsPermission        Code = "access.organizations_permission"
	ManagedAccessAppsPermission          Code = "access.managed_apps_permission"
	ManagedAccessOrganizationsPermission Code = "access.managed_organizations_permission"
	AccessUnavailable                    Code = "access.unavailable"
	AccessHostnameConflict               Code = "access.hostname_conflict"
	AccessUpdateFailed                   Code = "access.update_failed"
	AccessTokenRevocationFailed          Code = "access.token_revocation_failed"

	// Compensation fixed categories.
	CompensationIntentsUnavailable   Code = "compensation.intents_unavailable"
	CompensationServiceChanged       Code = "compensation.service_changed"
	CompensationRestoreUpdateFailed  Code = "compensation.restore_update_failed"
	CompensationHealthDeadline       Code = "compensation.health_deadline"
	CompensationCreatedRemovalFailed Code = "compensation.created_removal_failed"
	CompensationFailed               Code = "compensation.failed"

	// Compose, connector, manifest, destroy, handoff, remove, restore, run,
	// scale, exec, session, secret-guard and unit fixed categories and refusals.
	ComposeStatefulRecreateAdmin   Code = "compose.stateful_recreate_admin"
	ComposeFileInvalid             Code = "compose.file_invalid"
	ComposeFileNotComposeApp       Code = "compose.file_not_compose"
	ComposeUnavailable             Code = "compose.unavailable"
	ComposeProjectFilesUnavailable Code = "compose.project_files_unavailable"
	ComposeNetworkUnavailable      Code = "compose.network_unavailable"
	OverlayNetworkUnavailable      Code = "network.overlay_unavailable"
	ComposeJournalFailed           Code = "compose.journal_failed"
	ComposeRestartFailed           Code = "compose.restart_failed"
	ComposeDeployFailed            Code = "compose.deploy_failed"
	ComposeProjectNoFiles          Code = "compose.project_no_files"
	ComposeSourceUnavailable       Code = "compose.source_unavailable"
	ComposeDeployInterrupted       Code = "compose.deploy_interrupted"
	RegistryCredentialUnavailable  Code = "registry.credential_unavailable"
	ComposeEnvWriteFailed          Code = "compose.env_write_failed"
	ComposeSecretWriteFailed       Code = "compose.secret_write_failed"
	ScaleImageAppOnly              Code = "scale.image_app_only"
	ExecRoleForImageApp            Code = "exec.role_for_image_app"
	ExecServiceRequired            Code = "exec.service_required"
	ComposeNoRoles                 Code = "compose.no_roles"
	LogDriverUnavailable           Code = "compose.log_driver_unavailable"
	ComposeStatefulGuard           Code = "compose.stateful_guard"

	ConnectorReplaceFailed   Code = "connector.replace_failed"
	ConnectorReplaceRecovery Code = "connector.replace_recovery"

	ManifestVersionUnsupported Code = "manifest.version_unsupported"
	ManifestLocalChanges       Code = "manifest.local_changes"
	InvalidProjectOrNetwork    Code = "manifest.invalid_project_or_network"
	SavedReleaseInvalid        Code = "release.saved_invalid"

	DestroyAdminRequired   Code = "destroy.admin_required"
	DestroyConfirmInvalid  Code = "destroy.confirm_invalid"
	DestroyInterrupted     Code = "destroy.interrupted"
	ContainerRemovalFailed Code = "destroy.container_removal_failed"
	TunnelRecordFailed     Code = "destroy.tunnel_record_failed"

	HandoffParkStateFailed        Code = "handoff.park_state_failed"
	HandoffParkHelperFailed       Code = "handoff.park_helper_failed"
	HandoffParkStopFailed         Code = "handoff.park_stop_failed"
	HandoffParkContainersRunning  Code = "handoff.park_containers_running"
	HandoffParkVolumesUnavailable Code = "handoff.park_volumes_unavailable"
	HandoffParkInterrupted        Code = "handoff.park_interrupted"
	HandoffPullStateFailed        Code = "handoff.pull_state_failed"
	HandoffPullInterrupted        Code = "handoff.pull_interrupted"
	HandoffStartState             Code = "handoff.start_state"
	HandoffStartAppNotWaiting     Code = "handoff.start_app_not_waiting"
	HandoffStartReleaseMismatch   Code = "handoff.start_release_mismatch"
	HandoffReplicaOffPin          Code = "handoff.replica_off_pin"
	HandoffImagesUnconfirmed      Code = "handoff.images_unconfirmed"
	HandoffDoneOperationMismatch  Code = "handoff.done_operation_mismatch"
	HandoffResetNotDone           Code = "handoff.reset_not_done"
	HandoffAppRunning             Code = "handoff.app_running"
	HandoffAppNotReady            Code = "handoff.app_not_ready"
	HandoffSealState              Code = "handoff.seal_state"
	HandoffSealNotDone            Code = "handoff.seal_not_done"
	HandoffSealChanged            Code = "handoff.seal_changed"
	HandoffAppNotRunning          Code = "handoff.app_not_running"
	HandoffPurgeState             Code = "handoff.purge_state"
	HandoffPurgeVolumeFailed      Code = "handoff.purge_volume_failed"
	HandoffPurgeInterrupted       Code = "handoff.purge_interrupted"
	MigrateOneServerOnly          Code = "handoff.one_server_only"

	PreviousUpdateUnsettled   Code = "runtime.previous_update_unsettled"
	ScaleUpdatePaused         Code = "scale.update_paused"
	ScaleRollbackPaused       Code = "scale.rollback_paused"
	ScaleHealthUnavailable    Code = "scale.health_unavailable"
	ScaleConnectorEveryServer Code = "scale.connector_every_server"
	ScaleRoleEveryServer      Code = "scale.role_every_server"

	RemoveAdminRequired       Code = "remove.admin_required"
	RemoveAppRequired         Code = "remove.app_required"
	RemoveConnectorUseIngress Code = "remove.connector_use_ingress"
	RemoveInterrupted         Code = "remove.interrupted"
	RemoveServiceFailed       Code = "remove.service_failed"
	RemoveVolumeFailed        Code = "remove.volume_failed"
	RemoveComposeFailed       Code = "remove.compose_failed"
	RemoveStateFailed         Code = "remove.state_failed"
	RemoveJournalFailed       Code = "remove.journal_failed"

	RestoreAdminRequired      Code = "restore.admin_required"
	RestoreArgsRequired       Code = "restore.args_required"
	RestoreInterrupted        Code = "restore.interrupted"
	RestoreInterruptedCleaned Code = "restore.interrupted_cleaned"
	RestoreCommandInterrupted Code = "restore.command_interrupted"
	CommandRoleOrServiceOnly  Code = "command.role_or_service_only"
	CommandServiceForCompose  Code = "command.service_for_compose"
	CommandRoleForImage       Code = "command.role_for_image"
	CommandRoleRequired       Code = "command.role_required"

	RunReturnedNonzero Code = "run.nonzero"

	SecretGuardHistoryUnavailable Code = "secret_guard.history_unavailable"

	SessionTargetUnavailable Code = "session.target_unavailable"
	AdminRequired            Code = "auth.admin_required"
	AgentStopping            Code = "agent.stopping"
	SessionEndedOpening      Code = "session.ended_opening"
	SessionKindInvalid       Code = "session.kind_invalid"
	SessionAppRequired       Code = "session.app_required"
	SessionCommandRequired   Code = "session.command_required"
	SessionCommandNUL        Code = "session.command_nul"
	SessionSizeNeedsTTY      Code = "session.size_needs_tty"
	SessionRoleOrService     Code = "session.role_or_service"
	SessionServiceExecOnly   Code = "session.service_exec_only"
	SessionTimeoutRunOnly    Code = "session.timeout_run_only"

	UnitRemovalFailed Code = "deploy.unit_removal_failed"

	OneOffContainersUnavailable Code = "run.oneoff_containers_unavailable"
	SecretRedactionUnavailable  Code = "run.secret_redaction_unavailable"
	OperationCancelled          Code = "operation.cancelled"
	OneOffUncertainCategory     Code = "oneoff.outcome_uncertain"

	RemovingManagedRolesUnavailable Code = "deploy.removing_managed_roles_unavailable"
	InvalidBoundService             Code = "deploy.invalid_bound_service"
	PriorImageIdentityUnavailable   Code = "deploy.prior_image_identity_unavailable"
	PriorImageNotPinned             Code = "deploy.prior_image_not_pinned"
	PriorImageCredentialUnavailable Code = "deploy.prior_image_credential_unavailable"
	ServiceNameUnavailable          Code = "deploy.service_name_unavailable"
	MigrationSourceJournalFailed    Code = "deploy.migration_source_journal_failed"
	PostDeployCompletionInterrupted Code = "deploy.post_deploy_completion_interrupted"
	OperationOwnershipUnavailable   Code = "operation.ownership_unavailable"
	OperationUnavailable            Code = "operation.unavailable"
	ExecPreparationFailed           Code = "exec.preparation_failed"
	ExecJournalFailed               Code = "exec.journal_failed"
	ExecReturnedNonzero             Code = "exec.nonzero"

	RolloutRecoveryRequired     Code = "rollout.recovery_required"
	PostDeployUncertain         Code = "deploy.post_deploy_uncertain"
	SchemaRevertUncertain       Code = "schema_revert.outcome_uncertain"
	OperationInterruptedCleaned Code = "operation.interrupted_cleaned"
	UnsupportedRecoveryStep     Code = "recovery.unsupported_step"
	OneOffRecoveryRequired      Code = "recovery.oneoff_required"
	VerifiedReleaseInspection   Code = "recovery.verified_release_inspection"
	ServiceRecoveryRequired     Code = "recovery.service_required"
	ServiceUpdateRecovery       Code = "recovery.service_update"
	ServiceHealthRecovery       Code = "recovery.service_health"
	ServiceDrainRecovery        Code = "recovery.service_drain"
	ServiceJournalRecovery      Code = "recovery.service_journal"
	ExecOutcomeUncertain        Code = "exec.outcome_uncertain"
	VerificationUnavailable     Code = "deploy.verification_unavailable"
	ReleaseRecordingFailed      Code = "deploy.release_recording_failed"
	ExecResultUnavailable       Code = "exec.result_unavailable"
	RunJournalRecovery          Code = "run.journal_recovery"
	RunResultUnavailable        Code = "run.result_unavailable"
)

// Parameterised codes. These are not registered in fixedDefinitions, so Fixed
// refuses to manufacture a message for them.
const (
	WorkloadSecretAbsent            Code = "workload.secret_absent"
	WorkloadSecretManagedCredential Code = "workload.secret_managed_credential"
	WorkloadSecretRegistryPassword  Code = "workload.secret_registry_password"
	RoleHealthMissing               Code = "deploy.role_health_missing"
	AdoptVolumeChange               Code = "adoption.volume_change"
	AdoptHealthUnknown              Code = "adoption.health_unknown"
	RunTimedOut                     Code = "run.timeout"
	RolloutTaskExited               Code = "rollout.task_exited"

	ServerUnreachable             Code = "server.unreachable"
	ServerNodeRefused             Code = "server.refused"
	ServerNodeMismatch            Code = "server.mismatch"
	ServerNodeUnsupported         Code = "server.unsupported"
	ServerNodeUnregistered        Code = "server.unregistered"
	ServerNodeBehind              Code = "server.behind"
	ServerNodeDrained             Code = "server.drained"
	ServerNodePaused              Code = "server.paused"
	ServerArchUnknownCode         Code = "server.arch_unknown"
	ServerArchMismatchCode        Code = "server.arch_mismatch"
	PlacementServerNotJoined      Code = "placement.server_not_joined"
	PlacementServerMissingLabel   Code = "placement.server_missing_label"
	PlacementServerDuplicateLabel Code = "placement.server_duplicate_label"
	PlacementNoMatchingServer     Code = "placement.no_matching_server"
	PlacementDataRequiresServer   Code = "placement.data_requires_server"
	PlacementDataMove             Code = "placement.data_move"
	PlacementUnlabelledMount      Code = "placement.unlabelled_mount"
	PlacementUnlabelledPlace      Code = "placement.unlabelled_place"
	NameTaken                     Code = "name.taken"
	NameTooLong                   Code = "name.too_long"
	NetworkNameShared             Code = "network.name_conflict"
	DeployKeepNotDeployed         Code = "deploy.keep_not_deployed"
	DeployKeepChanged             Code = "deploy.keep_changed"
	ScaleReplicasChanged          Code = "scale.replicas_changed"
	DeployStatefulStayCompose     Code = "deploy.stateful_stay_compose"
	DeployStatefulKeepProject     Code = "deploy.stateful_keep_project"

	ComposeBuildRefused           Code = "compose.build_refused"
	ComposePublicPort             Code = "compose.public_port"
	ComposeBindRoot               Code = "compose.bind_in_root"
	ComposeVolumeBindRoot         Code = "compose.volume_bind_in_root"
	ComposeExistingVolumeBindRoot Code = "compose.existing_volume_bind_in_root"
	ComposeForeignDir             Code = "compose.foreign_files"
	ComposeVolumeConfig           Code = "compose.volume_config"
	ComposeHostVolume             Code = "compose.host_volume"
	ComposeHostPrivileged         Code = "compose.host_privileged"
	ComposeHostNet                Code = "compose.host_network"
	ComposeHostPid                Code = "compose.host_pid"
	ComposeHostIpc                Code = "compose.host_ipc"
	ComposeHostUts                Code = "compose.host_uts"
	ComposeHostUserNS             Code = "compose.host_user"
	ComposeHostCgroupNS           Code = "compose.host_cgroup"
	ComposeHostCapabilities       Code = "compose.host_capabilities"
	ComposeHostDeviceMap          Code = "compose.host_devices"
	ComposeHostSecurityOpt        Code = "compose.host_security_opt"
	ComposeHostEnvFile            Code = "compose.host_env_file"
	ComposeHostBindPath           Code = "compose.host_path"
	ComposeHostSharedContainer    Code = "compose.host_shared_container"
	ComposeHostSecret             Code = "compose.host_secret"
	ComposeHostConfig             Code = "compose.host_config"
	ComposeStatefulRecreate       Code = "compose.stateful_recreate"
	ComposeStatefulRemove         Code = "compose.stateful_remove"
	ComposeStatefulScaleDown      Code = "compose.stateful_scale_down"
	ComposeStatefulRemoveFlag     Code = "compose.stateful_remove_flag"
	ComposeServiceExit            Code = "compose.service_exited"
	ComposeServiceRestart         Code = "compose.service_restarted"
	ComposeServiceUnhealthyCode   Code = "compose.service_unhealthy"
	ComposeServiceTimeout         Code = "compose.service_not_ready"
	ComposeAdoptServiceChange     Code = "compose.adoption_service_change"
	ComposeAdoptVolumeChange      Code = "compose.adoption_volume_change"
	ComposeClaimTaken             Code = "compose.claim_taken"
	ComposeInvalidName            Code = "compose.invalid_name"
	ComposeSharedProject          Code = "compose.shared_project"
	ComposeNoContainer            Code = "compose.no_running_container"

	RolloutStartAttemptsExhausted    Code = "rollout.start_attempts_exhausted"
	RolloutReadinessCheckUnavailable Code = "rollout.readiness_unavailable"
	RolloutReadinessWrongStatus      Code = "rollout.readiness_status"
	RolloutReadinessPortNoHTTP       Code = "rollout.readiness_no_http"
	RolloutStoppedFirst              Code = "rollout.stopped_first"
	CommandExited                    Code = "command.exited"
	CommandTimedOut                  Code = "command.timed_out"
	CommandRefusalEvidence           Code = "command.refusal"
	RolloutTaskOOM                   Code = "rollout.task_oom"
	RolloutTaskUnhealthy             Code = "rollout.task_unhealthy"
	RolloutTaskRejected              Code = "rollout.task_rejected"
	RolloutTaskFailed                Code = "rollout.task_failed"
	RolloutTaskDeadline              Code = "rollout.task_deadline"
	RolloutCombinedEvidence          Code = "rollout.combined_evidence"
	OneOffKilled                     Code = "oneoff.killed"
	OneOffTimedOut                   Code = "oneoff.timed_out"
	OneOffExited                     Code = "oneoff.exited"
	OneOffOutcomeUncertain           Code = "oneoff.uncertain"
	BackupHookEvidence               Code = "backup.hook_failed"
	OperationCancelledBy             Code = "operation.cancelled_by"
	ManifestMinVersion               Code = "manifest.min_version"
	RetainedVolumeUnreachableCode    Code = "remove.retained_volume_unreachable"
	RetainedVolumeInUseCode          Code = "remove.retained_volume_in_use"
	SecretGuardAppStateUnknown       Code = "secret_guard.app_state_unknown"
	SessionTerminalSizeOutOfRange    Code = "session.terminal_size_out_of_range"
)

type fixedSpec struct {
	code             Code
	text             string
	advice           string
	kind             kind
	step             bool
	private          bool
	operationPrivate bool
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
	{code: PlacementCheckFailed, text: "placement check failed", kind: actionable},

	{code: AdoptServiceName, text: "adoption requires a service name for every role", kind: actionable},
	{code: AdoptBindingConflict, text: "service is already bound to another app or role", kind: actionable},
	{code: AdoptGlobalService, text: "cannot adopt a global service; adopt a replicated service", advice: "adopt a replicated service", kind: actionable},
	{code: AdoptZeroReplicas, text: "cannot adopt a service scaled to zero; scale it up before adopting", advice: "scale it up before adopting", kind: actionable},
	{code: AdoptRunningImage, text: "running image must be a pinned digest from the configured repository", kind: actionable},
	{code: AdoptDifferentDigests, text: "roles run different image digests", kind: actionable},
	{code: AdoptHealth, text: "adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)", advice: "declare health on the role (adoption ignores image HEALTHCHECK)", kind: actionable},
	{code: AdoptPublishedPorts, text: "cannot adopt a service with published ports; remove its published ports before adopting", advice: "remove its published ports before adopting", kind: actionable},
	{code: AdoptHostMount, text: "cannot adopt a service with host or non-volume mounts; use named Docker volumes instead", advice: "use named Docker volumes instead", kind: actionable},
	{code: AdoptRuntime, text: "cannot adopt a service with an unsupported runtime or container isolation", kind: actionable},
	{code: AdoptContainerSettings, text: "cannot adopt a service with unsafe or unsupported container settings", kind: actionable},
	{code: AdoptNetwork, text: "cannot adopt a service unless it is attached only to the environment overlay network", kind: actionable},
	{code: AdoptVolumeMismatch, text: "adoption would change a volume; align the manifest first", advice: "align the manifest first", kind: actionable},
	{code: AdoptNotHealthy, text: "adoption service is not healthy", kind: actionable},
	{code: AdoptSelector, text: "adoption selector must match the running digest", kind: actionable},
	{code: AdoptRoleMode, text: "the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it", advice: "set replicas in place of every_server to adopt it", kind: actionable},

	{code: RoleModeSwitch, text: "a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again", advice: "remove the app with kedgr remove, then deploy it again", kind: actionable},
	{code: BoundServiceUnavailable, text: "bound service unavailable", kind: category},
	{code: BoundServiceOwnershipChanged, text: "bound service ownership changed", kind: category},
	{code: PriorServiceHealthUnverified, text: "prior service health cannot be verified", kind: category},
	{code: RolePreflightFailed, text: "role preflight failed", kind: category},
	{code: VolumeCreateFailed, text: "volume create failed on the app's server", kind: category},
	{code: KeepVersionKind, text: "keep_version applies to a deploy", kind: actionable, operationPrivate: true},
	{code: KeepVersionExclude, text: "keep_version and version are exclusive", kind: actionable, operationPrivate: true},
	{code: KeepVersionImage, text: "keep_version applies to an image app", kind: actionable, operationPrivate: true},
	{code: KeepDigestAlone, text: "keep_digest applies with keep_version", kind: actionable, operationPrivate: true},
	{code: ComposePlanFailed, text: "compose plan failed", kind: category},
	{code: ComposeConfigInvalid, text: "compose configuration invalid", kind: category},
	{code: ComposeUpFailed, text: "compose up failed", kind: category},
	{code: ComposeReadyHoldFailed, text: "Compose project did not stay ready long enough", kind: category},
	{code: ComposeHostnameService, text: "published Compose service is not defined", kind: actionable},
	{code: ComposeHostnameReplicas, text: "published Compose service must have at least one replica", kind: actionable},
	{code: ComposeHostnameNetwork, text: "published Compose service must join the shared network", kind: actionable},
	{code: ComposeHostnameTarget, text: "published Compose service has no usable running container on the shared network", kind: actionable},
	{code: ComposeHostnameName, text: "published Compose service has an invalid container name", kind: actionable},
	{code: ComposeServiceRequired, text: "name the Compose service as service", kind: actionable, operationPrivate: true},
	{code: CommandAppNotInManifest, text: "app is not in the manifest", kind: actionable, operationPrivate: true},
	{code: AppNotDeployed, text: "app is not deployed", kind: actionable},
	{code: RunCommandRequired, text: "run requires a command after --", kind: actionable},
	{code: RunTimeoutInvalid, text: "timeout must be from 1s to 24h", kind: actionable},
	{code: RunImageAppOnly, text: "run is for image apps; use exec --service", kind: actionable},
	{code: RunRoleRequired, text: "the app has several roles: name one with --role", kind: actionable},
	{code: RunRoleUnknown, text: "role is not a role of the app", kind: actionable},
	{code: RunPreflightFailed, text: "run preflight failed", kind: category, operationPrivate: true},
	{code: RestoreCommandFailed, text: "restore command failed", kind: category},
	{code: RemovePreflightFailed, text: "remove preflight failed", kind: category},
	{code: DestroyPreflightFailed, text: "destroy preflight failed", kind: category},

	{code: RollbackNoMigration, text: "no recorded migration to revert", kind: actionable},
	{code: RollbackSourceMissing, text: "migration source unavailable", kind: category},
	{code: RollbackNoRevertCommand, text: "schema revert command unavailable", kind: actionable},
	{code: RollbackSourceImage, text: "source image unavailable", kind: category},
	{code: RollbackSourceNotPinned, text: "source image is not pinned", kind: actionable},
	{code: RollbackTargetMissing, text: "schema revert target unavailable", kind: category},
	{code: RollbackNoEarlierRelease, text: "rollback release unavailable", kind: category},
	{code: RollbackRevertCompose, text: "schema revert cannot roll back to a Compose release", kind: actionable},
	{code: RollbackNewerRelease, text: "a newer release followed the migration; use --to", advice: "use --to", kind: actionable},
	{code: RollbackBadRevertCommand, text: "invalid schema revert command", kind: actionable},
	{code: RollbackAdminRequired, text: "schema revert requires administrator access", kind: actionable},
	{code: RecoveryNotWaiting, text: "operation is not waiting for recovery", kind: actionable},
	{code: RecoveryResolveAdmin, text: "resolving recovery requires administrator access", kind: actionable},
	{code: SchemaRevertUnavailable, text: "schema revert unavailable", kind: category},
	{code: SchemaRevertFailed, text: "schema revert failed", kind: category},
	{code: SchemaRevertTargetMismatch, text: "schema revert did not reach target", kind: category},

	{code: ImageInspectionFailed, text: "image inspection failed", kind: category},
	{code: ImagePullFailed, text: "image pull failed", kind: category},
	{code: ImageProvenanceFailed, text: "image provenance recording failed", kind: category},
	{code: DockerUnavailable, text: "Docker unavailable", kind: category},
	{code: AdoptionPreflightFailed, text: "adoption preflight failed", kind: category},
	{code: AdoptionBarrierUnavailable, text: "verification barrier unavailable", kind: category, private: true},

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

	{code: RolloutFailed, text: "rollout failed", kind: evidence},
	{code: RolloutHealthDeadline, text: "deploy deadline exceeded before the task was healthy", kind: evidence},
	{code: RolloutUpdateDeadline, text: "deploy deadline exceeded before the service update completed", kind: evidence},
	{code: RolloutUpdateIncomplete, text: "service update did not complete", kind: evidence},
	{code: RolloutUpdatedInspectFailed, text: "updated service cannot be verified", kind: evidence},
	{code: RolloutUpdateStatusUnavailable, text: "update status unavailable", kind: evidence},
	{code: RolloutServiceInspectBeforeUpdate, text: "service inspection failed before update", kind: evidence},
	{code: RolloutServiceChangedBeforeUpdate, text: "service changed before update", kind: evidence},
	{code: RolloutPreviousUpdateUnsettled, text: "deploy deadline exceeded before the previous service update settled", kind: evidence},
	{code: RolloutServiceUpdateUncertain, text: "service update outcome is uncertain", kind: evidence},
	{code: RolloutServiceStatusUnavailable, text: "service status unavailable", kind: evidence},
	{code: RolloutServiceIdentityChanged, text: "service identity changed during rollout", kind: evidence},
	{code: RolloutVerifiedServiceChanged, text: "service changed after verification", kind: evidence},
	{code: RolloutFinalVerificationUnavailable, text: "final verification unavailable", kind: evidence},
	{code: RolloutFinalHealthFailed, text: "final health verification failed", kind: evidence},
	{code: RolloutFinalDrainFailed, text: "final drain verification failed", kind: evidence},

	{code: PreDeployBackupFailed, text: "pre-deploy backup failed", kind: category},
	{code: PostDeployBackupFailed, text: "post-deploy backup failed", kind: category},
	{code: PreDeployCommandFailed, text: "pre-deploy command failed", kind: category},
	{code: PostDeployCommandFailed, text: "post-deploy command failed", kind: category},
	{code: RolloutFailedCleanedUp, text: "rollout failed and was cleaned up", kind: category},

	{code: BackupRefusalRunning, text: "a backup of this volume is already running", kind: actionable},
	{code: BackupRefusalUnknown, text: "unknown backup", kind: actionable},
	{code: BackupRefusalCredentials, text: "backup credentials unavailable", kind: category},
	{code: BackupRefusalStorage, text: "backup storage unavailable", kind: category},
	{code: BackupRefusalNotFound, text: "backup not found", kind: category},
	{code: BackupRefusalInvalidSidecar, text: "backup sidecar invalid", kind: category},
	{code: BackupRefusalVolumeName, text: "invalid volume name", kind: actionable},
	{code: BackupRefusalVolumeExists, text: "target volume already exists; choose an unused name", advice: "choose an unused name", kind: actionable},
	{code: BackupRefusalCommandBackup, text: "this is a command backup; restore it with --exec", advice: "restore it with --exec", kind: actionable},
	{code: BackupRefusalVolumeBackup, text: "this is a volume backup; restore it with --into", advice: "restore it with --into", kind: actionable},
	{code: BackupRefusalCommands, text: "commands unavailable", kind: category},
	{code: BackupRefusalKey, text: "backup key unavailable", kind: category},
	{code: RestoreUnavailable, text: "restore unavailable", kind: category},
	{code: RestoreFailed, text: "restore failed", kind: category},
	{code: RestoreChecksumMismatch, text: "backup checksum mismatch", kind: category},
	{code: RestoreDecryptFailed, text: "backup could not be decrypted", kind: category},
	{code: RestoreJournalFailed, text: "restore journal failed", kind: category},

	{code: PruneImageInventoryUnavailable, text: "image inventory unavailable", kind: category},
	{code: PruneContainerInventoryUnavailable, text: "container inventory unavailable", kind: category},
	{code: PruneServiceInventoryUnavailable, text: "service inventory unavailable", kind: category},
	{code: PruneContainerImageUnknown, text: "container image unknown", kind: category},
	{code: PruneServiceImageUnknown, text: "service image unknown", kind: category},
	{code: PruneReleaseHistoryUnavailable, text: "release history unavailable", kind: category},
	{code: PruneHookInventoryUnavailable, text: "hook inventory unavailable", kind: category},
	{code: PruneHookRemovalFailed, text: "hook removal failed", kind: category, private: true},
	{code: PruneImageIdentityChanged, text: "image identity changed", kind: category, private: true},
	{code: PruneImageRemovalFailed, text: "image removal failed", kind: category},
	{code: PruneImageJournalFailed, text: "image journal failed", kind: category, private: true},

	{code: IngressReplaceAdmin, text: "replacing existing routes or records requires administrator access", kind: actionable},
	{code: CloudflareSecretUnavailable, text: "Cloudflare API token secret unavailable", kind: category},
	{code: CloudflareTokenCheckFailed, text: "Cloudflare token check failed", kind: category},
	{code: CloudflareUnavailable, text: "Cloudflare unavailable", kind: category},
	{code: CloudflareReconnectRequired, text: "managed Cloudflare credential does not cover the required account or zones; run kedgr cloudflare connect", advice: "run kedgr cloudflare connect", kind: actionable},
	{code: CloudflareAccountUnknown, text: "Cloudflare account unknown. Set ingress.cloudflare.account_id or run kedgr cloudflare connect.", advice: "Set ingress.cloudflare.account_id or run kedgr cloudflare connect.", kind: actionable},
	{code: CloudflareAccountConflict, text: "The managed Cloudflare credential and applied ingress use different accounts. Review kedgr cloudflare status and kedgr ingress status.", advice: "Review kedgr cloudflare status and kedgr ingress status.", kind: actionable},
	{code: TunnelForeignManaged, text: "tunnel is managed by another hosted environment", kind: actionable},
	{code: TunnelNotRemoteManaged, text: "tunnel is not remotely managed", kind: actionable},
	{code: IngressHostnameConflict, text: "ingress hostname conflict", kind: category},
	{code: IngressPublishFailed, text: "ingress publish failed", kind: category},
	{code: IngressNotConfigured, text: "managed ingress is not configured", kind: actionable},
	{code: TunnelTokenUnavailable, text: "tunnel token unavailable", kind: category},
	{code: TunnelTokenRemovalFailed, text: "tunnel token removal failed", kind: category},
	{code: ConnectorRemovalFailed, text: "connector removal failed", kind: category},
	{code: ConnectorUnconfirmed, text: "ingress removal stopped before any change: Docker did not confirm the connector's services", kind: actionable},
	{code: IngressStateRecordingFailed, text: "ingress state recording failed", kind: category},
	{code: IngressNotApplied, text: "managed ingress is not applied; run ingress apply", advice: "run ingress apply", kind: actionable},
	{code: IngressChanged, text: "managed ingress changed; run ingress apply", advice: "run ingress apply", kind: actionable},
	{code: AccessTeamRequired, text: "Cloudflare Zero Trust needs a team name; set up Zero Trust for this account", advice: "set up Zero Trust for this account", kind: actionable},
	{code: AccessAppsPermission, text: "Cloudflare Access needs Apps and Policies Edit permission", kind: actionable},
	{code: AccessOrganizationsPermission, text: "Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission", kind: actionable},
	{code: ManagedAccessAppsPermission, text: "Cloudflare Access needs Apps and Policies Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential", advice: "run kedgr cloudflare connect at an interactive terminal to update the managed credential", kind: actionable},
	{code: ManagedAccessOrganizationsPermission, text: "Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential", advice: "run kedgr cloudflare connect at an interactive terminal to update the managed credential", kind: actionable},
	{code: AccessUnavailable, text: "Cloudflare Access is unavailable", kind: category},
	{code: AccessHostnameConflict, text: "Cloudflare Access configuration conflicts with this hostname", kind: category},
	{code: AccessUpdateFailed, text: "Cloudflare Access update failed", kind: category},
	{code: AccessTokenRevocationFailed, text: "Cloudflare Access token revocation failed", kind: category},

	{code: CompensationIntentsUnavailable, text: "compensation: could not read the operation's intents", kind: category},
	{code: CompensationServiceChanged, text: "compensation: service changed outside Kedgr", kind: category},
	{code: CompensationRestoreUpdateFailed, text: "compensation: restore update failed", kind: category},
	{code: CompensationHealthDeadline, text: "compensation: previous release did not become healthy before the deadline", kind: category},
	{code: CompensationCreatedRemovalFailed, text: "compensation: created service could not be removed", kind: category},
	{code: CompensationFailed, text: "compensation: failed", kind: category},

	{code: ComposeStatefulRecreateAdmin, text: "recreating a stateful app requires administrator access", kind: actionable},
	{code: ComposeFileInvalid, text: "compose file must be non-empty UTF-8 text of at most 512 KiB without NUL", kind: actionable},
	{code: ComposeFileNotComposeApp, text: "compose file is for compose apps only", kind: actionable},
	{code: ComposeUnavailable, text: "Compose unavailable", kind: category},
	{code: ComposeProjectFilesUnavailable, text: "compose project files unavailable", kind: category},
	{code: ComposeNetworkUnavailable, text: "Compose network unavailable or name mismatch", kind: category},
	{code: OverlayNetworkUnavailable, text: "overlay network unavailable", kind: category},
	{code: ComposeJournalFailed, text: "compose journal failed", kind: category},
	{code: ComposeRestartFailed, text: "compose restart failed", kind: category},
	{code: ComposeDeployFailed, text: "compose deploy failed", kind: category},
	{code: ComposeProjectNoFiles, text: "compose project has no deployed files", kind: actionable},
	{code: ComposeSourceUnavailable, text: "compose source unavailable for rollback", kind: category},
	{code: ComposeDeployInterrupted, text: "compose deploy interrupted", kind: actionable},
	{code: RegistryCredentialUnavailable, text: "registry credential unavailable", kind: category, operationPrivate: true},
	{code: ComposeEnvWriteFailed, text: "environment value cannot be written to a Compose environment file", kind: actionable},
	{code: ComposeSecretWriteFailed, text: "secret value cannot be written to a Compose environment file", kind: actionable},
	{code: ScaleImageAppOnly, text: "scale is for image apps", kind: actionable},
	{code: ExecRoleForImageApp, text: "use --role for an image app", kind: actionable},
	{code: ExecServiceRequired, text: "the app has several services: name one with --service", kind: actionable},
	{code: ComposeNoRoles, text: "compose apps have no roles", kind: actionable},
	{code: LogDriverUnavailable, text: "the server's log driver could not be read", kind: category, operationPrivate: true},
	{code: ComposeStatefulGuard, text: "Compose could not apply the change without replacing or removing a container of a stateful app; deploy with --allow-recreate and an admin token", advice: "deploy with --allow-recreate and an admin token", kind: actionable},

	{code: ConnectorReplaceFailed, text: "connector replacement failed", kind: category},
	{code: ConnectorReplaceRecovery, text: "connector replacement recovery required", kind: category},

	{code: ManifestVersionUnsupported, text: "this manifest needs a newer Kedgr release: upgrade it with kedgr setup", advice: "upgrade it with kedgr setup", kind: actionable, operationPrivate: true},
	{code: ManifestLocalChanges, text: "the manifest has local changes: commit them first", advice: "commit them first", kind: actionable},
	{code: InvalidProjectOrNetwork, text: "invalid project or network", kind: actionable},
	{code: SavedReleaseInvalid, text: "saved release invalid", kind: category, operationPrivate: true},

	{code: DestroyAdminRequired, text: "destroying an environment requires administrator access", kind: actionable},
	{code: DestroyConfirmInvalid, text: "confirmation must name the project and the environment, as project/environment", kind: actionable},
	{code: DestroyInterrupted, text: "destroy interrupted; run destroy again", advice: "run destroy again", kind: actionable},
	{code: ContainerRemovalFailed, text: "container removal failed", kind: category},
	{code: TunnelRecordFailed, text: "tunnel record failed", kind: category},

	{code: HandoffParkStateFailed, text: "the move's stop could not be recorded", kind: category},
	{code: HandoffParkHelperFailed, text: "the probe helper could not be removed for the move", kind: category},
	{code: HandoffParkStopFailed, text: "an app could not be stopped for the move", kind: category},
	{code: HandoffParkContainersRunning, text: "containers of the environment are still running", kind: category},
	{code: HandoffParkVolumesUnavailable, text: "the volumes of the environment could not be read", kind: category},
	{code: HandoffParkInterrupted, text: "the move's stop was interrupted: run kedgr migrate again", advice: "run kedgr migrate again", kind: actionable},
	{code: HandoffPullStateFailed, text: "the move's image pull could not be recorded", kind: category},
	{code: HandoffPullInterrupted, text: "the move's image pull was interrupted: run kedgr migrate again", advice: "run kedgr migrate again", kind: actionable},
	{code: HandoffStartState, text: "the move is not starting its apps here", kind: actionable, operationPrivate: true},
	{code: HandoffStartAppNotWaiting, text: "the app is not waiting to start", kind: actionable, operationPrivate: true},
	{code: HandoffStartReleaseMismatch, text: "the release is not the app's recorded release", kind: actionable, operationPrivate: true},
	{code: HandoffReplicaOffPin, text: "a service of the app lacks a container, and its image reference on this server does not name the image recorded for the move; remove the service's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", advice: "remove the service's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", kind: actionable},
	{code: HandoffImagesUnconfirmed, text: "the app's containers could not be confirmed to run the images recorded for the move; remove the app's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", advice: "remove the app's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", kind: actionable},
	{code: HandoffDoneOperationMismatch, text: "the operation did not start the app from its recorded release", kind: actionable, operationPrivate: true},
	{code: HandoffResetNotDone, text: "the app is not marked done", kind: actionable, operationPrivate: true},
	{code: HandoffAppRunning, text: "the app is running", kind: actionable, operationPrivate: true},
	{code: HandoffAppNotReady, text: "the app isn't ready on the new server, or its state couldn't be read; fix the cause, or remove all services of an image app or all containers of a Compose app there, keep the volumes, then run kedgr migrate again", advice: "fix the cause, or remove all services of an image app or all containers of a Compose app there, keep the volumes, then run kedgr migrate again", kind: actionable, operationPrivate: true},
	{code: HandoffSealState, text: "the move is not waiting for its seal here", kind: actionable, operationPrivate: true},
	{code: HandoffSealNotDone, text: "an app of the environment has not started yet", kind: actionable, operationPrivate: true},
	{code: HandoffSealChanged, text: "the environment changed while it was checked: run kedgr migrate again", advice: "run kedgr migrate again", kind: actionable, operationPrivate: true},
	{code: HandoffAppNotRunning, text: "an app of the environment is not running on this server", kind: actionable, operationPrivate: true},
	{code: HandoffPurgeState, text: "the move holds no completion here", kind: actionable, operationPrivate: true},
	{code: HandoffPurgeVolumeFailed, text: "a volume of the moved copy could not be removed: run kedgr migrate --cleanup again", advice: "run kedgr migrate --cleanup again", kind: actionable, operationPrivate: true},
	{code: HandoffPurgeInterrupted, text: "the purge of the moved volumes was interrupted: run kedgr migrate --cleanup again", advice: "run kedgr migrate --cleanup again", kind: actionable},
	{code: MigrateOneServerOnly, text: "kedgr migrate moves an environment whose cluster has one server", kind: actionable},

	{code: PreviousUpdateUnsettled, text: "deadline exceeded before the previous service update settled", kind: category},
	{code: ScaleUpdatePaused, text: "the service's last update is paused; deploy or restart the app before scaling", advice: "deploy or restart the app before scaling", kind: actionable},
	{code: ScaleRollbackPaused, text: "the service's last rollback is paused; deploy or restart the app before scaling", advice: "deploy or restart the app before scaling", kind: actionable},
	{code: ScaleHealthUnavailable, text: "Kedgr cannot read the health of this service's containers on other servers until they carry its labels; run kedgr restart first, which replaces them, or deploy the app if the role is stopped", advice: "run kedgr restart first, which replaces them, or deploy the app if the role is stopped", kind: actionable},
	{code: ScaleConnectorEveryServer, text: "the connector runs on every matching server; change its placement instead", advice: "change its placement instead", kind: actionable},
	{code: ScaleRoleEveryServer, text: "the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server", advice: "set placement.per_server in the manifest to change how many run on each server", kind: actionable},

	{code: RemoveAdminRequired, text: "removing an app requires administrator access", kind: actionable},
	{code: RemoveAppRequired, text: "app name required", kind: actionable},
	{code: RemoveConnectorUseIngress, text: "use ingress apply without an ingress block to remove managed ingress", kind: actionable},
	{code: RemoveInterrupted, text: "remove interrupted; run remove again", advice: "run remove again", kind: actionable},
	{code: RemoveServiceFailed, text: "service removal failed", kind: category},
	{code: RemoveVolumeFailed, text: "volume removal failed", kind: category},
	{code: RemoveComposeFailed, text: "compose down failed", kind: category},
	{code: RemoveStateFailed, text: "app state removal failed", kind: category},
	{code: RemoveJournalFailed, text: "remove journal failed", kind: category},

	{code: RestoreAdminRequired, text: "restoring a backup requires administrator access", kind: actionable},
	{code: RestoreArgsRequired, text: "a backup key and a new volume name are required", kind: actionable},
	{code: RestoreInterrupted, text: "restore interrupted; remove the new volume if it exists and run restore again", advice: "remove the new volume if it exists and run restore again", kind: actionable},
	{code: RestoreInterruptedCleaned, text: "restore interrupted; no partial volume is left", kind: category},
	{code: RestoreCommandInterrupted, text: "restore interrupted; the command may have loaded part of the backup", kind: actionable},
	{code: CommandRoleOrServiceOnly, text: "name a role or a service, not both", kind: actionable, operationPrivate: true},
	{code: CommandServiceForCompose, text: "use service for a Compose app", kind: actionable, operationPrivate: true},
	{code: CommandRoleForImage, text: "use role for an image app", kind: actionable, operationPrivate: true},
	{code: CommandRoleRequired, text: "role required for an app with several roles", kind: actionable, operationPrivate: true},

	{code: RunReturnedNonzero, text: "run returned nonzero", kind: category},

	{code: SecretGuardHistoryUnavailable, text: "the recorded releases cannot be read, so nothing is generated", kind: actionable, operationPrivate: true},

	{code: SessionTargetUnavailable, text: "exec target unavailable", kind: category, operationPrivate: true},
	{code: AdminRequired, text: "administrator required", kind: category, operationPrivate: true},
	{code: AgentStopping, text: "the agent is stopping", kind: category, operationPrivate: true},
	{code: SessionEndedOpening, text: "the session ended while it opened", kind: category, operationPrivate: true},
	{code: SessionKindInvalid, text: "kind must be exec or run", kind: actionable, operationPrivate: true},
	{code: SessionAppRequired, text: "app is required", kind: actionable, operationPrivate: true},
	{code: SessionCommandRequired, text: "command is required", kind: actionable, operationPrivate: true},
	{code: SessionCommandNUL, text: "command must not contain a NUL byte", kind: actionable, operationPrivate: true},
	{code: SessionSizeNeedsTTY, text: "size needs tty", kind: actionable, operationPrivate: true},
	{code: SessionRoleOrService, text: "role and service are exclusive", kind: actionable, operationPrivate: true},
	{code: SessionServiceExecOnly, text: "service is only for exec", kind: actionable, operationPrivate: true},
	{code: SessionTimeoutRunOnly, text: "timeout is only for run", kind: actionable, operationPrivate: true},

	{code: UnitRemovalFailed, text: "the release is applied, but a service left from a higher per_server could not be removed; deploy again", advice: "deploy again", kind: actionable},

	{code: OneOffContainersUnavailable, text: "one-off containers unavailable", kind: category, private: true},
	{code: SecretRedactionUnavailable, text: "secret redaction unavailable", kind: category, private: true},
	{code: OperationCancelled, text: "operation cancelled", kind: category},
	{code: OneOffUncertainCategory, text: "one-off outcome uncertain", kind: category},

	{code: RemovingManagedRolesUnavailable, text: "removing managed roles unavailable", kind: category},
	{code: InvalidBoundService, text: "invalid bound service", kind: category},
	{code: PriorImageIdentityUnavailable, text: "prior image identity unavailable", kind: category},
	{code: PriorImageNotPinned, text: "prior image is not pinned", kind: category},
	{code: PriorImageCredentialUnavailable, text: "prior image credential unavailable", kind: category},
	{code: ServiceNameUnavailable, text: "service name is unavailable", kind: category},
	{code: MigrationSourceJournalFailed, text: "migration source journal failed", kind: category},
	{code: PostDeployCompletionInterrupted, text: "post-deploy completion was interrupted", kind: category},
	{code: OperationOwnershipUnavailable, text: "operation ownership unavailable", kind: category, private: true},
	{code: OperationUnavailable, text: "operation unavailable", kind: category, private: true},
	{code: ExecPreparationFailed, text: "exec preparation failed", kind: category, private: true},
	{code: ExecJournalFailed, text: "exec journal failed", kind: category, private: true},
	{code: ExecReturnedNonzero, text: "exec returned nonzero", kind: category},

	{code: RolloutRecoveryRequired, text: "rollout recovery required", kind: category},
	{code: PostDeployUncertain, text: "post-deploy command outcome uncertain", kind: category},
	{code: SchemaRevertUncertain, text: "schema revert outcome uncertain", kind: category},
	{code: OperationInterruptedCleaned, text: "operation interrupted and cleaned up", kind: category},
	{code: UnsupportedRecoveryStep, text: "unsupported recovery step", kind: category},
	{code: OneOffRecoveryRequired, text: "one-off recovery required", kind: category},
	{code: VerifiedReleaseInspection, text: "verified release requires inspection", kind: category},
	{code: ServiceRecoveryRequired, text: "service recovery required", kind: category},
	{code: ServiceUpdateRecovery, text: "service update requires recovery", kind: category},
	{code: ServiceHealthRecovery, text: "service health requires recovery", kind: category},
	{code: ServiceDrainRecovery, text: "service drain requires recovery", kind: category},
	{code: ServiceJournalRecovery, text: "service journal requires recovery", kind: category},
	{code: ExecOutcomeUncertain, text: "exec outcome uncertain", kind: category},
	{code: VerificationUnavailable, text: "verification unavailable", kind: category, private: true},
	{code: ReleaseRecordingFailed, text: "release recording failed", kind: category, private: true},
	{code: ExecResultUnavailable, text: "exec result unavailable", kind: category, private: true},
	{code: RunJournalRecovery, text: "run journal requires recovery", kind: category, private: true},
	{code: RunResultUnavailable, text: "run result unavailable", kind: category, private: true},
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
	AdoptVolumeChange:               {kind: actionable, allowsAdvice: true},
	AdoptHealthUnknown:              {kind: actionable, allowsAdvice: true},
	RunTimedOut:                     {kind: actionable},
	RolloutTaskExited:               {kind: evidence},

	ServerUnreachable:             {kind: actionable},
	ServerNodeRefused:             {kind: actionable},
	ServerNodeMismatch:            {kind: actionable},
	ServerNodeUnsupported:         {kind: actionable},
	ServerNodeUnregistered:        {kind: actionable},
	ServerNodeBehind:              {kind: actionable, allowsAdvice: true},
	ServerNodeDrained:             {kind: actionable, allowsAdvice: true},
	ServerNodePaused:              {kind: actionable, allowsAdvice: true},
	ServerArchUnknownCode:         {kind: actionable},
	ServerArchMismatchCode:        {kind: actionable, allowsAdvice: true},
	PlacementServerNotJoined:      {kind: actionable, allowsAdvice: true},
	PlacementServerMissingLabel:   {kind: actionable, allowsAdvice: true},
	PlacementServerDuplicateLabel: {kind: actionable, allowsAdvice: true},
	PlacementNoMatchingServer:     {kind: actionable},
	PlacementDataRequiresServer:   {kind: actionable},
	PlacementDataMove:             {kind: actionable},
	PlacementUnlabelledMount:      {kind: actionable, allowsAdvice: true},
	PlacementUnlabelledPlace:      {kind: actionable, allowsAdvice: true},
	NameTaken:                     {kind: actionable},
	NameTooLong:                   {kind: actionable, allowsAdvice: true},
	NetworkNameShared:             {kind: actionable},
	DeployKeepNotDeployed:         {kind: actionable},
	DeployKeepChanged:             {kind: actionable, allowsAdvice: true},
	ScaleReplicasChanged:          {kind: actionable},
	DeployStatefulStayCompose:     {kind: actionable},
	DeployStatefulKeepProject:     {kind: actionable},

	ComposeBuildRefused:           {kind: actionable},
	ComposePublicPort:             {kind: actionable, allowsAdvice: true},
	ComposeBindRoot:               {kind: actionable, allowsAdvice: true},
	ComposeVolumeBindRoot:         {kind: actionable, allowsAdvice: true},
	ComposeExistingVolumeBindRoot: {kind: actionable, allowsAdvice: true},
	ComposeForeignDir:             {kind: actionable, allowsAdvice: true},
	ComposeVolumeConfig:           {kind: actionable, allowsAdvice: true},
	ComposeHostVolume:             {kind: actionable, allowsAdvice: true},
	ComposeHostPrivileged:         {kind: actionable, allowsAdvice: true},
	ComposeHostNet:                {kind: actionable, allowsAdvice: true},
	ComposeHostPid:                {kind: actionable, allowsAdvice: true},
	ComposeHostIpc:                {kind: actionable, allowsAdvice: true},
	ComposeHostUts:                {kind: actionable, allowsAdvice: true},
	ComposeHostUserNS:             {kind: actionable, allowsAdvice: true},
	ComposeHostCgroupNS:           {kind: actionable, allowsAdvice: true},
	ComposeHostCapabilities:       {kind: actionable, allowsAdvice: true},
	ComposeHostDeviceMap:          {kind: actionable, allowsAdvice: true},
	ComposeHostSecurityOpt:        {kind: actionable, allowsAdvice: true},
	ComposeHostEnvFile:            {kind: actionable, allowsAdvice: true},
	ComposeHostBindPath:           {kind: actionable, allowsAdvice: true},
	ComposeHostSharedContainer:    {kind: actionable, allowsAdvice: true},
	ComposeHostSecret:             {kind: actionable, allowsAdvice: true},
	ComposeHostConfig:             {kind: actionable, allowsAdvice: true},
	ComposeStatefulRecreate:       {kind: actionable, allowsAdvice: true},
	ComposeStatefulRemove:         {kind: actionable, allowsAdvice: true},
	ComposeStatefulScaleDown:      {kind: actionable, allowsAdvice: true},
	ComposeStatefulRemoveFlag:     {kind: actionable},
	ComposeServiceExit:            {kind: actionable},
	ComposeServiceRestart:         {kind: actionable},
	ComposeServiceUnhealthyCode:   {kind: actionable},
	ComposeServiceTimeout:         {kind: actionable},
	ComposeAdoptServiceChange:     {kind: actionable, allowsAdvice: true},
	ComposeAdoptVolumeChange:      {kind: actionable, allowsAdvice: true},
	ComposeClaimTaken:             {kind: actionable},
	ComposeInvalidName:            {kind: actionable},
	ComposeSharedProject:          {kind: actionable},
	ComposeNoContainer:            {kind: actionable},

	RolloutStartAttemptsExhausted:    {kind: evidence},
	RolloutReadinessCheckUnavailable: {kind: evidence},
	RolloutReadinessWrongStatus:      {kind: evidence},
	RolloutReadinessPortNoHTTP:       {kind: evidence},
	RolloutStoppedFirst:              {kind: evidence},
	CommandExited:                    {kind: evidence},
	CommandTimedOut:                  {kind: evidence},
	CommandRefusalEvidence:           {kind: evidence},
	RolloutTaskOOM:                   {kind: evidence},
	RolloutTaskUnhealthy:             {kind: evidence},
	RolloutTaskRejected:              {kind: evidence},
	RolloutTaskFailed:                {kind: evidence},
	RolloutTaskDeadline:              {kind: evidence},
	RolloutCombinedEvidence:          {kind: evidence},
	OneOffKilled:                     {kind: evidence},
	OneOffTimedOut:                   {kind: evidence},
	OneOffExited:                     {kind: evidence},
	OneOffOutcomeUncertain:           {kind: evidence},
	BackupHookEvidence:               {kind: evidence},
	OperationCancelledBy:             {kind: evidence},
	ManifestMinVersion:               {kind: actionable, allowsAdvice: true},
	RetainedVolumeUnreachableCode:    {kind: actionable},
	RetainedVolumeInUseCode:          {kind: actionable, allowsAdvice: true},
	SecretGuardAppStateUnknown:       {kind: actionable},
	SessionTerminalSizeOutOfRange:    {kind: actionable},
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
			code:             def.code,
			text:             def.text,
			advice:           def.advice,
			kind:             def.kind,
			private:          def.private,
			operationPrivate: def.operationPrivate,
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
