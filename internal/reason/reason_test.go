package reason

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
)

type lookalikeReason struct {
	code Code
	text string
}

func (l lookalikeReason) Code() Code    { return l.code }
func (l lookalikeReason) Text() string  { return l.text }
func (l lookalikeReason) Error() string { return l.text }

type expectedFixedSpec struct {
	code       string
	text       string
	advice     string
	actionable bool
}

var expectedFixedVocabulary = [...]expectedFixedSpec{
	{"operation.failed", "operation failed", "", false},
	{"rollback.release_retired", "rollback release is outside retained history; choose a release from kedgr history", "choose a release from kedgr history", true},
	{"registry.image_resolution_denied", "image resolution failed: registry refused the credentials", "", true},
	{"registry.image_resolution_missing", "image resolution failed: image tag not found", "", true},
	{"registry.image_resolution_timeout", "image resolution failed: timeout", "", true},
	{"registry.image_resolution_failed", "image resolution failed: check failed", "", true},
	{"placement.check_failed", "placement check failed", "", true},

	{"adoption.service_name", "adoption requires a service name for every role", "", true},
	{"adoption.binding_conflict", "service is already bound to another app or role", "", true},
	{"adoption.global_service", "cannot adopt a global service; adopt a replicated service", "adopt a replicated service", true},
	{"adoption.zero_replicas", "cannot adopt a service scaled to zero; scale it up before adopting", "scale it up before adopting", true},
	{"adoption.running_image", "running image must be a pinned digest from the configured repository", "", true},
	{"adoption.different_digests", "roles run different image digests", "", true},
	{"adoption.health", "adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)", "declare health on the role (adoption ignores image HEALTHCHECK)", true},
	{"adoption.published_ports", "cannot adopt a service with published ports; remove its published ports before adopting", "remove its published ports before adopting", true},
	{"adoption.host_mount", "cannot adopt a service with host or non-volume mounts; use named Docker volumes instead", "use named Docker volumes instead", true},
	{"adoption.runtime", "cannot adopt a service with an unsupported runtime or container isolation", "", true},
	{"adoption.container_settings", "cannot adopt a service with unsafe or unsupported container settings", "", true},
	{"adoption.network", "cannot adopt a service unless it is attached only to the environment overlay network", "", true},
	{"adoption.volume_mismatch", "adoption would change a volume; align the manifest first", "align the manifest first", true},
	{"adoption.not_healthy", "adoption service is not healthy", "", true},
	{"adoption.selector", "adoption selector must match the running digest", "", true},
	{"adoption.role_mode", "the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it", "set replicas in place of every_server to adopt it", true},

	{"deploy.role_mode_switch", "a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again", "remove the app with kedgr remove, then deploy it again", true},
	{"deploy.bound_service_unavailable", "bound service unavailable", "", false},
	{"deploy.bound_service_ownership_changed", "bound service ownership changed", "", false},
	{"deploy.prior_service_health_unverified", "prior service health cannot be verified", "", false},
	{"deploy.role_preflight_failed", "role preflight failed", "", false},
	{"deploy.volume_create_failed", "volume create failed on the app's server", "", false},
	{"deploy.keep_version_kind", "keep_version applies to a deploy", "", true},
	{"deploy.keep_version_exclude", "keep_version and version are exclusive", "", true},
	{"deploy.keep_version_image", "keep_version applies to an image app", "", true},
	{"deploy.keep_digest_alone", "keep_digest applies with keep_version", "", true},
	{"compose.plan_failed", "compose plan failed", "", false},
	{"compose.config_invalid", "compose configuration invalid", "", false},
	{"compose.up_failed", "compose up failed", "", false},
	{"compose.ready_hold_failed", "Compose project did not stay ready long enough", "", false},
	{"compose.hostname_service", "published Compose service is not defined", "", true},
	{"compose.hostname_replicas", "published Compose service must have at least one replica", "", true},
	{"compose.hostname_network", "published Compose service must join the shared network", "", true},
	{"compose.hostname_target", "published Compose service has no usable running container on the shared network", "", true},
	{"compose.hostname_name", "published Compose service has an invalid container name", "", true},
	{"compose.service_required", "name the Compose service as service", "", true},
	{"command.app_not_in_manifest", "app is not in the manifest", "", true},
	{"app.not_deployed", "app is not deployed", "", true},
	{"run.command_required", "run requires a command after --", "", true},
	{"run.timeout_invalid", "timeout must be from 1s to 24h", "", true},
	{"run.image_app_only", "run is for image apps; use exec --service", "", true},
	{"run.role_required", "the app has several roles: name one with --role", "", true},
	{"run.role_unknown", "role is not a role of the app", "", true},
	{"run.preflight_failed", "run preflight failed", "", false},
	{"restore.command_failed", "restore command failed", "", false},
	{"remove.preflight_failed", "remove preflight failed", "", false},
	{"destroy.preflight_failed", "destroy preflight failed", "", false},

	{"rollback.no_migration", "no recorded migration to revert", "", true},
	{"rollback.source_missing", "migration source unavailable", "", false},
	{"rollback.no_revert_command", "schema revert command unavailable", "", true},
	{"rollback.source_image", "source image unavailable", "", false},
	{"rollback.source_not_pinned", "source image is not pinned", "", true},
	{"rollback.target_missing", "schema revert target unavailable", "", false},
	{"rollback.no_earlier_release", "rollback release unavailable", "", false},
	{"rollback.revert_compose", "schema revert cannot roll back to a Compose release", "", true},
	{"rollback.newer_release", "a newer release followed the migration; use --to", "use --to", true},
	{"rollback.bad_revert_command", "invalid schema revert command", "", true},
	{"rollback.admin_required", "schema revert requires administrator access", "", true},
	{"operation.not_recovering", "operation is not waiting for recovery", "", true},
	{"operation.resolve_admin", "resolving recovery requires administrator access", "", true},
	{"rollback.schema_revert_unavailable", "schema revert unavailable", "", false},
	{"rollback.schema_revert_failed", "schema revert failed", "", false},
	{"rollback.schema_revert_target_mismatch", "schema revert did not reach target", "", false},

	{"image.inspection_failed", "image inspection failed", "", false},
	{"image.pull_failed", "image pull failed", "", false},
	{"image.provenance_failed", "image provenance recording failed", "", false},
	{"engine.docker_unavailable", "Docker unavailable", "", false},
	{"adoption.preflight_failed", "adoption preflight failed", "", false},
	{"adoption.barrier_unavailable", "verification barrier unavailable", "", false},

	{"deploy.version", "deploy failed before the rollout: version selection", "", false},
	{"deploy.stateful", "deploy failed before the rollout: stateful designation", "", false},
	{"deploy.plan", "deploy failed before the rollout: deployment plan", "", false},
	{"deploy.reservation", "deploy failed before the rollout: name reservation", "", false},
	{"deploy.prepare", "deploy failed before the rollout: execution preparation", "", false},
	{"deploy.image_inspect", "deploy failed before the rollout: image inspection", "", false},
	{"deploy.image_pull", "deploy failed before the rollout: image pull", "", false},
	{"deploy.image_provenance", "deploy failed before the rollout: image provenance recording", "", false},
	{"deploy.bindings", "deploy failed before the rollout: binding lookup", "", false},
	{"deploy.roles", "deploy failed before the rollout: managed role reconciliation", "", false},
	{"deploy.budget", "deploy failed before the rollout: startup budget", "", false},
	{"deploy.drain", "deploy failed before the rollout: drain configuration", "", false},
	{"deploy.role_health", "deploy failed before the rollout: role health configuration", "", false},
	{"deploy.role_readiness", "deploy failed before the rollout: role readiness configuration", "", false},
	{"deploy.recovery_budget", "deploy failed before the rollout: recovery budget", "", false},
	{"deploy.role_spec", "deploy failed before the rollout: role specification", "", false},
	{"deploy.naming", "deploy failed before the rollout: service naming", "", false},
	{"deploy.bound_inspect", "deploy failed before the rollout: bound service inspection", "", false},
	{"deploy.bound_identity", "deploy failed before the rollout: bound service identity", "", false},
	{"deploy.bound_spec", "deploy failed before the rollout: bound service specification", "", false},
	{"deploy.bound_owner", "deploy failed before the rollout: bound service ownership", "", false},
	{"deploy.prior_health_config", "deploy failed before the rollout: previous service health configuration", "", false},
	{"deploy.prior_release", "deploy failed before the rollout: previous release lookup", "", false},
	{"deploy.prior_budget", "deploy failed before the rollout: previous release startup budget", "", false},
	{"deploy.prior_image", "deploy failed before the rollout: previous image identity", "", false},
	{"deploy.prior_pin", "deploy failed before the rollout: previous image pin", "", false},
	{"deploy.prior_health", "deploy failed before the rollout: previous service health", "", false},
	{"deploy.prior_credentials", "deploy failed before the rollout: previous image credentials", "", false},
	{"deploy.service_name", "deploy failed before the rollout: service name availability", "", false},
	{"deploy.surplus", "deploy failed before the rollout: surplus service preflight", "", false},
	{"deploy.routes", "deploy failed before the rollout: ingress target lookup", "", false},
	{"deploy.publish_check", "deploy failed before the rollout: ingress preflight", "", false},
	{"deploy.volumes", "deploy failed before the rollout: remote volume preparation", "", false},
	{"deploy.migration_source", "deploy failed before the rollout: migration source recording", "", false},
	{"deploy.pre", "deploy failed before the rollout: pre-deploy command preparation", "", false},
	{"deploy.connector", "deploy failed before the rollout: connector replacement", "", false},
	{"deploy.post", "deploy failed after the rollout: post-deploy command preparation", "", false},
	{"deploy.publish", "deploy failed after the rollout: ingress publishing", "", false},
	{"deploy.surplus_removal", "deploy failed after the rollout: surplus service removal", "", false},
	{"deploy.interrupted", "deploy failed after the rollout: post-deploy completion", "", false},
	{"deploy.rollout", "deploy failed: service rollout", "", false},
	{"deploy.image_prepare", "deploy failed before the rollout: image preparation", "", false},
	{"adoption.recheck", "adoption failed: service recheck", "", false},
	{"adoption.manifest", "adoption failed: manifest recording", "", false},
	{"adoption.settings", "adoption failed: settings recording", "", false},
	{"adoption.publish_check", "adoption failed: ingress preflight", "", false},
	{"adoption.barrier", "adoption failed: verification barrier recording", "", false},
	{"adoption.publish", "adoption failed: ingress publishing", "", false},
	{"compose.manifest", "deploy failed before the rollout: compose manifest validation", "", false},
	{"compose.availability", "deploy failed before the rollout: compose availability", "", false},
	{"compose.budget", "deploy failed before the rollout: compose startup budget", "", false},
	{"compose.staging", "deploy failed before the rollout: compose staging files", "", false},
	{"compose.environment", "deploy failed before the rollout: compose environment preparation", "", false},
	{"compose.plan", "deploy failed before the rollout: compose plan", "", false},
	{"compose.blockers", "deploy failed before the rollout: compose plan blockers", "", false},
	{"compose.adoption", "deploy failed before the rollout: compose adoption alignment", "", false},
	{"compose.publish_check", "deploy failed before the rollout: compose ingress preflight", "", false},
	{"compose.source", "deploy failed before the rollout: compose source recording", "", false},
	{"compose.install", "deploy failed before the rollout: compose project installation", "", false},
	{"compose.settings", "deploy failed before the rollout: compose settings recording", "", false},
	{"compose.run_intent", "deploy failed before the rollout: compose run recording", "", false},
	{"compose.run_receipt", "deploy failed before the rollout: compose run receipt", "", false},
	{"compose.handoff_config", "deploy failed before the rollout: compose handoff configuration", "", false},
	{"compose.handoff_pins", "deploy failed before the rollout: compose handoff pins", "", false},
	{"compose.handoff_images", "deploy failed before the rollout: compose handoff images", "", false},
	{"compose.handoff_tags", "deploy failed before the rollout: compose handoff tagging", "", false},
	{"compose.adoption_install", "deploy failed before the rollout: compose adoption installation", "", false},
	{"compose.result", "deploy failed: compose result recording", "", false},
	{"compose.up", "deploy failed: compose up", "", false},
	{"compose.readiness", "deploy failed: compose readiness", "", false},
	{"compose.publish", "deploy failed after the rollout: compose ingress publishing", "", false},
	{"compose.placement", "deploy failed before the rollout: compose placement", "", false},
	{"compose.overlay", "deploy failed before the rollout: compose overlay network", "", false},
	{"compose.configuration", "deploy failed before the rollout: compose configuration", "", false},
	{"compose.networks", "deploy failed before the rollout: compose networks", "", false},
	{"compose.hostnames", "deploy failed before the rollout: compose hostnames", "", false},
	{"compose.reservation", "deploy failed before the rollout: compose name reservation", "", false},
	{"compose.hashes", "deploy failed before the rollout: compose configuration hashes", "", false},
	{"compose.containers", "deploy failed before the rollout: compose container inventory", "", false},
	{"compose.volumes", "deploy failed before the rollout: compose volume inventory", "", false},
	{"compose.registry", "deploy failed before the rollout: compose registry credentials", "", false},
	{"restart.compose_lookup", "restart failed: compose project lookup", "", false},
	{"restart.compose_run", "restart failed: compose restart", "", false},
	{"restart.applied", "restart failed: applied manifest lookup", "", false},
	{"restart.bindings", "restart failed: binding lookup", "", false},
	{"restart.prepare", "restart failed: service preparation", "", false},
	{"restart.previous_update", "restart failed: previous service update completion", "", false},
	{"restart.previous_state", "restart failed: previous service update state", "", false},
	{"scale.kind", "scale failed: application kind check", "", false},
	{"scale.placement", "scale failed: placement check", "", false},
	{"scale.applied", "scale failed: applied manifest lookup", "", false},
	{"scale.bindings", "scale failed: binding lookup", "", false},
	{"scale.prepare", "scale failed: service preparation", "", false},
	{"scale.previous_update", "scale failed: previous service update completion", "", false},
	{"scale.previous_state", "scale failed: previous service update state", "", false},
	{"rollback.release", "rollback failed before the rollout: release selection", "", false},
	{"rollback.migration", "rollback failed: migration lookup", "", false},
	{"rollback.stateful", "rollback failed: stateful designation", "", false},
	{"rollback.placement", "rollback failed: placement", "", false},
	{"rollback.mode", "rollback failed: role mode", "", false},
	{"rollback.command_placement", "rollback failed: command placement", "", false},
	{"rollback.reservation", "rollback failed: name reservation", "", false},
	{"rollback.image", "rollback failed: revert image preparation", "", false},
	{"rollback.target", "rollback failed: schema target verification", "", false},
	{"rollback.command", "rollback failed: schema revert command preparation", "", false},
	{"rollback.enter", "rollback failed: schema revert entry", "", false},
	{"run.authorization", "run failed: authorization", "", false},
	{"run.prepare", "run failed: command preparation", "", false},
	{"run.placement", "run failed: command placement", "", false},
	{"run.capability", "run failed: container capability check", "", false},
	{"run.redaction", "run failed: secret redaction", "", false},
	{"run.execution", "run failed: command execution", "", false},
	{"run.command_timeout", "run failed: command timeout", "", false},
	{"exec.authorization", "exec failed: authorization", "", false},
	{"exec.target", "exec failed: container lookup", "", false},
	{"exec.redaction", "exec failed: secret redaction", "", false},
	{"exec.recording", "exec failed: command recording", "", false},
	{"exec.execution", "exec failed: command execution", "", false},
	{"restore.check", "restore failed: backup preflight", "", false},
	{"restore.reservation", "restore failed: name reservation", "", false},
	{"restore.recording", "restore failed: restore recording", "", false},
	{"restore.volume", "restore failed: volume restoration", "", false},
	{"restore.command_prepare", "restore failed: restore command preparation", "", false},
	{"restore.command", "restore failed: restore command execution", "", false},
	{"restore.result", "restore failed: restore result recording", "", false},
	{"remove.check", "remove failed: application preflight", "", false},
	{"remove.blockers", "remove failed: removal blockers", "", false},
	{"remove.compose_targets", "remove failed: compose removal bookkeeping", "", false},
	{"remove.publish", "remove failed: ingress publishing", "", false},
	{"remove.service", "remove failed: service removal", "", false},
	{"remove.volume", "remove failed: volume removal", "", false},
	{"remove.compose", "remove failed: compose down", "", false},
	{"remove.compose_volumes", "remove failed: compose volume inventory", "", false},
	{"remove.retained_owner", "remove failed: retained volume ownership", "", false},
	{"remove.retained", "remove failed: retained data recording", "", false},
	{"remove.recording", "remove failed: application removal recording", "", false},
	{"destroy.check", "destroy failed: authorization and confirmation", "", false},
	{"destroy.blockers", "destroy failed: removal blockers", "", false},
	{"destroy.tunnel_recording", "destroy failed: tunnel retention recording", "", false},
	{"destroy.tunnel", "destroy failed: tunnel removal recording", "", false},
	{"destroy.claims", "destroy failed: claim reconciliation", "", false},
	{"destroy.inventory", "destroy failed: container inventory", "", false},
	{"destroy.drain", "destroy failed: container drain", "", false},
	{"destroy.containers", "destroy failed: container removal", "", false},
	{"destroy.prune", "destroy failed: image pruning", "", false},
	{"ingress.authorization", "ingress failed: authorization", "", false},
	{"ingress.manifest", "ingress failed: manifest validation", "", false},
	{"ingress.network", "ingress failed: network names", "", false},
	{"ingress.lookup", "ingress failed: managed ingress lookup", "", false},
	{"ingress.targets", "ingress failed: ingress target lookup", "", false},
	{"ingress.removal_plan", "ingress failed: removal planning", "", false},
	{"ingress.plan", "ingress failed: publication planning", "", false},
	{"ingress.conflicts", "ingress failed: hostname conflict check", "", false},
	{"ingress.connector", "ingress failed: connector preparation", "", false},
	{"ingress.tunnel", "ingress failed: tunnel creation", "", false},
	{"ingress.ownership", "ingress failed: tunnel ownership", "", false},
	{"ingress.recording", "ingress failed: ingress recording", "", false},
	{"ingress.access", "ingress failed: access intent recording", "", false},
	{"ingress.token", "ingress failed: tunnel token preparation", "", false},
	{"ingress.publish", "ingress failed: ingress publishing", "", false},
	{"ingress.remove_publish", "ingress failed: ingress removal publishing", "", false},
	{"ingress.remove_connector", "ingress failed: connector removal", "", false},
	{"ingress.remove_recording", "ingress failed: ingress removal recording", "", false},
	{"ingress.remove_token", "ingress failed: tunnel token removal", "", false},
	{"pull.state", "handoff pull failed: handoff state check", "", false},
	{"pull.apps", "handoff pull failed: handoff app lookup", "", false},
	{"pull.manifest", "handoff pull failed: recorded manifest lookup", "", false},
	{"pull.pin", "handoff pull failed: image pin validation", "", false},
	{"pull.credentials", "handoff pull failed: registry credentials", "", false},
	{"pull.image", "handoff pull failed: image preparation", "", false},
	{"pull.progress", "handoff pull failed: handoff progress recording", "", false},
	{"pull.interrupted", "handoff pull failed: interrupted image preparation", "", false},
	{"park.state", "park failed: handoff state check", "", false},
	{"park.apps", "park failed: handoff app lookup", "", false},
	{"park.helper", "park failed: probe helper removal", "", false},
	{"park.stop", "park failed: service stop", "", false},
	{"park.drain", "park failed: container drain", "", false},
	{"park.volumes", "park failed: volume inventory", "", false},
	{"park.recording", "park failed: park recording", "", false},
	{"park.interrupted", "park failed: interrupted service stop", "", false},
	{"prune.authorization", "prune failed: authorization", "", false},
	{"prune.ownership", "prune failed: operation ownership", "", false},
	{"prune.inventory", "prune failed: image inventory", "", false},
	{"prune.history", "prune failed: release history lookup", "", false},
	{"prune.hooks", "prune failed: hook inventory", "", false},
	{"prune.hook_removal", "prune failed: hook removal", "", false},
	{"prune.image_identity", "prune failed: image identity verification", "", false},
	{"prune.image_removal", "prune failed: image removal", "", false},
	{"prune.image_recording", "prune failed: image removal recording", "", false},
	{"operation.dispatch", "operation failed: operation dispatch", "", false},
	{"operation.cancellation", "operation failed: cancellation", "", false},
	{"operation.resolution", "operation failed: recovery resolution", "", false},
	{"operation.recovery_resolved", "recovery resolved by admin", "", false},
	{"operation.preflight_failed", "operation preflight failed", "", false},
	{"deploy.preflight_failed", "deployment preflight failed", "", false},

	{"rollout.failed", "rollout failed", "", false},
	{"rollout.health_deadline", "deploy deadline exceeded before the task was healthy", "", false},
	{"rollout.update_deadline", "deploy deadline exceeded before the service update completed", "", false},
	{"rollout.update_incomplete", "service update did not complete", "", false},
	{"rollout.updated_inspect_failed", "updated service cannot be verified", "", false},
	{"rollout.update_status_unavailable", "update status unavailable", "", false},
	{"rollout.service_inspect_before_update", "service inspection failed before update", "", false},
	{"rollout.service_changed_before_update", "service changed before update", "", false},
	{"rollout.previous_update_unsettled", "deploy deadline exceeded before the previous service update settled", "", false},
	{"rollout.service_update_uncertain", "service update outcome is uncertain", "", false},
	{"rollout.service_status_unavailable", "service status unavailable", "", false},
	{"rollout.service_identity_changed", "service identity changed during rollout", "", false},
	{"rollout.verified_service_changed", "service changed after verification", "", false},
	{"rollout.final_verification_unavailable", "final verification unavailable", "", false},
	{"rollout.final_health_failed", "final health verification failed", "", false},
	{"rollout.final_drain_failed", "final drain verification failed", "", false},

	{"deploy.pre_backup_failed", "pre-deploy backup failed", "", false},
	{"deploy.post_backup_failed", "post-deploy backup failed", "", false},
	{"deploy.pre_command_failed", "pre-deploy command failed", "", false},
	{"deploy.post_command_failed", "post-deploy command failed", "", false},
	{"rollout.failed_cleaned_up", "rollout failed and was cleaned up", "", false},

	{"backup.already_running", "a backup of this volume is already running", "", true},
	{"backup.unknown", "unknown backup", "", true},
	{"backup.credentials_unavailable", "backup credentials unavailable", "", false},
	{"backup.storage_unavailable", "backup storage unavailable", "", false},
	{"backup.not_found", "backup not found", "", false},
	{"backup.sidecar_invalid", "backup sidecar invalid", "", false},
	{"backup.volume_name_invalid", "invalid volume name", "", true},
	{"backup.target_volume_exists", "target volume already exists; choose an unused name", "choose an unused name", true},
	{"backup.is_command_backup", "this is a command backup; restore it with --exec", "restore it with --exec", true},
	{"backup.is_volume_backup", "this is a volume backup; restore it with --into", "restore it with --into", true},
	{"backup.commands_unavailable", "commands unavailable", "", false},
	{"backup.key_unavailable", "backup key unavailable", "", false},
	{"restore.unavailable", "restore unavailable", "", false},
	{"restore.failed", "restore failed", "", false},
	{"restore.checksum_mismatch", "backup checksum mismatch", "", false},
	{"restore.decrypt_failed", "backup could not be decrypted", "", false},
	{"restore.journal_failed", "restore journal failed", "", false},

	{"prune.image_inventory_unavailable", "image inventory unavailable", "", false},
	{"prune.container_inventory_unavailable", "container inventory unavailable", "", false},
	{"prune.service_inventory_unavailable", "service inventory unavailable", "", false},
	{"prune.container_image_unknown", "container image unknown", "", false},
	{"prune.service_image_unknown", "service image unknown", "", false},
	{"prune.release_history_unavailable", "release history unavailable", "", false},
	{"prune.hook_inventory_unavailable", "hook inventory unavailable", "", false},
	{"prune.hook_removal_failed", "hook removal failed", "", false},
	{"prune.image_identity_changed", "image identity changed", "", false},
	{"prune.image_removal_failed", "image removal failed", "", false},
	{"prune.image_journal_failed", "image journal failed", "", false},

	{"ingress.replace_admin", "replacing existing routes or records requires administrator access", "", true},
	{"cloudflare.secret_unavailable", "Cloudflare API token secret unavailable", "", false},
	{"cloudflare.token_check_failed", "Cloudflare token check failed", "", false},
	{"cloudflare.unavailable", "Cloudflare unavailable", "", false},
	{"cloudflare.reconnect_required", "managed Cloudflare credential does not cover the required account or zones; run kedgr cloudflare connect", "run kedgr cloudflare connect", true},
	{"cloudflare.account_unknown", "Cloudflare account unknown. Set ingress.cloudflare.account_id or run kedgr cloudflare connect.", "Set ingress.cloudflare.account_id or run kedgr cloudflare connect.", true},
	{"cloudflare.account_conflict", "The managed Cloudflare credential and applied ingress use different accounts. Review kedgr cloudflare status and kedgr ingress status.", "Review kedgr cloudflare status and kedgr ingress status.", true},
	{"tunnel.foreign_managed", "tunnel is managed by another hosted environment", "", true},
	{"tunnel.not_remote_managed", "tunnel is not remotely managed", "", true},
	{"ingress.hostname_conflict", "ingress hostname conflict", "", false},
	{"ingress.publish_failed", "ingress publish failed", "", false},
	{"ingress.not_configured", "managed ingress is not configured", "", true},
	{"tunnel.token_unavailable", "tunnel token unavailable", "", false},
	{"tunnel.token_removal_failed", "tunnel token removal failed", "", false},
	{"connector.removal_failed", "connector removal failed", "", false},
	{"connector.unconfirmed", "ingress removal stopped before any change: Docker did not confirm the connector's services", "", true},
	{"ingress.state_recording_failed", "ingress state recording failed", "", false},
	{"ingress.not_applied", "managed ingress is not applied; run ingress apply", "run ingress apply", true},
	{"ingress.changed", "managed ingress changed; run ingress apply", "run ingress apply", true},
	{"access.team_required", "Cloudflare Zero Trust needs a team name; set up Zero Trust for this account", "set up Zero Trust for this account", true},
	{"access.apps_permission", "Cloudflare Access needs Apps and Policies Edit permission", "", true},
	{"access.organizations_permission", "Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission", "", true},
	{"access.managed_apps_permission", "Cloudflare Access needs Apps and Policies Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential", "run kedgr cloudflare connect at an interactive terminal to update the managed credential", true},
	{"access.managed_organizations_permission", "Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential", "run kedgr cloudflare connect at an interactive terminal to update the managed credential", true},
	{"access.unavailable", "Cloudflare Access is unavailable", "", false},
	{"access.hostname_conflict", "Cloudflare Access configuration conflicts with this hostname", "", false},
	{"access.update_failed", "Cloudflare Access update failed", "", false},
	{"access.token_revocation_failed", "Cloudflare Access token revocation failed", "", false},

	{"compensation.intents_unavailable", "compensation: could not read the operation's intents", "", false},
	{"compensation.service_changed", "compensation: service changed outside Kedgr", "", false},
	{"compensation.restore_update_failed", "compensation: restore update failed", "", false},
	{"compensation.health_deadline", "compensation: previous release did not become healthy before the deadline", "", false},
	{"compensation.created_removal_failed", "compensation: created service could not be removed", "", false},
	{"compensation.failed", "compensation: failed", "", false},

	{"compose.stateful_recreate_admin", "recreating a stateful app requires administrator access", "", true},
	{"compose.file_invalid", "compose file must be non-empty UTF-8 text of at most 512 KiB without NUL", "", true},
	{"compose.file_not_compose", "compose file is for compose apps only", "", true},
	{"compose.unavailable", "Compose unavailable", "", false},
	{"compose.project_files_unavailable", "compose project files unavailable", "", false},
	{"compose.network_unavailable", "Compose network unavailable or name mismatch", "", false},
	{"network.overlay_unavailable", "overlay network unavailable", "", false},
	{"compose.journal_failed", "compose journal failed", "", false},
	{"compose.restart_failed", "compose restart failed", "", false},
	{"compose.deploy_failed", "compose deploy failed", "", false},
	{"compose.project_no_files", "compose project has no deployed files", "", true},
	{"compose.source_unavailable", "compose source unavailable for rollback", "", false},
	{"compose.deploy_interrupted", "compose deploy interrupted", "", true},
	{"registry.credential_unavailable", "registry credential unavailable", "", false},
	{"compose.env_write_failed", "environment value cannot be written to a Compose environment file", "", true},
	{"compose.secret_write_failed", "secret value cannot be written to a Compose environment file", "", true},
	{"scale.image_app_only", "scale is for image apps", "", true},
	{"exec.role_for_image_app", "use --role for an image app", "", true},
	{"exec.service_required", "the app has several services: name one with --service", "", true},
	{"compose.no_roles", "compose apps have no roles", "", true},
	{"compose.log_driver_unavailable", "the server's log driver could not be read", "", false},
	{"compose.stateful_guard", "Compose could not apply the change without replacing or removing a container of a stateful app; deploy with --allow-recreate and an admin token", "deploy with --allow-recreate and an admin token", true},

	{"connector.replace_failed", "connector replacement failed", "", false},
	{"connector.replace_recovery", "connector replacement recovery required", "", false},

	{"manifest.version_unsupported", "this manifest needs a newer Kedgr release: upgrade it with kedgr setup", "upgrade it with kedgr setup", true},
	{"manifest.local_changes", "the manifest has local changes: commit them first", "commit them first", true},
	{"manifest.invalid_project_or_network", "invalid project or network", "", true},
	{"release.saved_invalid", "saved release invalid", "", false},

	{"destroy.admin_required", "destroying an environment requires administrator access", "", true},
	{"destroy.confirm_invalid", "confirmation must name the project and the environment, as project/environment", "", true},
	{"destroy.interrupted", "destroy interrupted; run destroy again", "run destroy again", true},
	{"destroy.container_removal_failed", "container removal failed", "", false},
	{"destroy.tunnel_record_failed", "tunnel record failed", "", false},

	{"handoff.park_state_failed", "the move's stop could not be recorded", "", false},
	{"handoff.park_helper_failed", "the probe helper could not be removed for the move", "", false},
	{"handoff.park_stop_failed", "an app could not be stopped for the move", "", false},
	{"handoff.park_containers_running", "containers of the environment are still running", "", false},
	{"handoff.park_volumes_unavailable", "the volumes of the environment could not be read", "", false},
	{"handoff.park_interrupted", "the move's stop was interrupted: run kedgr migrate again", "run kedgr migrate again", true},
	{"handoff.pull_state_failed", "the move's image pull could not be recorded", "", false},
	{"handoff.pull_interrupted", "the move's image pull was interrupted: run kedgr migrate again", "run kedgr migrate again", true},
	{"handoff.start_state", "the move is not starting its apps here", "", true},
	{"handoff.start_app_not_waiting", "the app is not waiting to start", "", true},
	{"handoff.start_release_mismatch", "the release is not the app's recorded release", "", true},
	{"handoff.replica_off_pin", "a service of the app lacks a container, and its image reference on this server does not name the image recorded for the move; remove the service's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", "remove the service's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", true},
	{"handoff.images_unconfirmed", "the app's containers could not be confirmed to run the images recorded for the move; remove the app's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", "remove the app's containers on this server, then run kedgr migrate again, with --abort when the old server is restoring", true},
	{"handoff.done_operation_mismatch", "the operation did not start the app from its recorded release", "", true},
	{"handoff.reset_not_done", "the app is not marked done", "", true},
	{"handoff.app_running", "the app is running", "", true},
	{"handoff.app_not_ready", "the app isn't ready on the new server, or its state couldn't be read; fix the cause, or remove all services of an image app or all containers of a Compose app there, keep the volumes, then run kedgr migrate again", "fix the cause, or remove all services of an image app or all containers of a Compose app there, keep the volumes, then run kedgr migrate again", true},
	{"handoff.seal_state", "the move is not waiting for its seal here", "", true},
	{"handoff.seal_not_done", "an app of the environment has not started yet", "", true},
	{"handoff.seal_changed", "the environment changed while it was checked: run kedgr migrate again", "run kedgr migrate again", true},
	{"handoff.app_not_running", "an app of the environment is not running on this server", "", true},
	{"handoff.purge_state", "the move holds no completion here", "", true},
	{"handoff.purge_volume_failed", "a volume of the moved copy could not be removed: run kedgr migrate --cleanup again", "run kedgr migrate --cleanup again", true},
	{"handoff.purge_interrupted", "the purge of the moved volumes was interrupted: run kedgr migrate --cleanup again", "run kedgr migrate --cleanup again", true},
	{"handoff.one_server_only", "kedgr migrate moves an environment whose cluster has one server", "", true},

	{"runtime.previous_update_unsettled", "deadline exceeded before the previous service update settled", "", false},
	{"scale.update_paused", "the service's last update is paused; deploy or restart the app before scaling", "deploy or restart the app before scaling", true},
	{"scale.rollback_paused", "the service's last rollback is paused; deploy or restart the app before scaling", "deploy or restart the app before scaling", true},
	{"scale.health_unavailable", "Kedgr cannot read the health of this service's containers on other servers until they carry its labels; run kedgr restart first, which replaces them, or deploy the app if the role is stopped", "run kedgr restart first, which replaces them, or deploy the app if the role is stopped", true},
	{"scale.connector_every_server", "the connector runs on every matching server; change its placement instead", "change its placement instead", true},
	{"scale.role_every_server", "the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server", "set placement.per_server in the manifest to change how many run on each server", true},

	{"remove.admin_required", "removing an app requires administrator access", "", true},
	{"remove.app_required", "app name required", "", true},
	{"remove.connector_use_ingress", "use ingress apply without an ingress block to remove managed ingress", "", true},
	{"remove.interrupted", "remove interrupted; run remove again", "run remove again", true},
	{"remove.service_failed", "service removal failed", "", false},
	{"remove.volume_failed", "volume removal failed", "", false},
	{"remove.compose_failed", "compose down failed", "", false},
	{"remove.state_failed", "app state removal failed", "", false},
	{"remove.journal_failed", "remove journal failed", "", false},

	{"restore.admin_required", "restoring a backup requires administrator access", "", true},
	{"restore.args_required", "a backup key and a new volume name are required", "", true},
	{"restore.interrupted", "restore interrupted; remove the new volume if it exists and run restore again", "remove the new volume if it exists and run restore again", true},
	{"restore.interrupted_cleaned", "restore interrupted; no partial volume is left", "", false},
	{"restore.command_interrupted", "restore interrupted; the command may have loaded part of the backup", "", true},
	{"command.role_or_service_only", "name a role or a service, not both", "", true},
	{"command.service_for_compose", "use service for a Compose app", "", true},
	{"command.role_for_image", "use role for an image app", "", true},
	{"command.role_required", "role required for an app with several roles", "", true},

	{"run.nonzero", "run returned nonzero", "", false},

	{"secret_guard.history_unavailable", "the recorded releases cannot be read, so nothing is generated", "", true},

	{"session.target_unavailable", "exec target unavailable", "", false},
	{"auth.admin_required", "administrator required", "", false},
	{"agent.stopping", "the agent is stopping", "", false},
	{"session.ended_opening", "the session ended while it opened", "", false},
	{"session.kind_invalid", "kind must be exec or run", "", true},
	{"session.app_required", "app is required", "", true},
	{"session.command_required", "command is required", "", true},
	{"session.command_nul", "command must not contain a NUL byte", "", true},
	{"session.size_needs_tty", "size needs tty", "", true},
	{"session.role_or_service", "role and service are exclusive", "", true},
	{"session.service_exec_only", "service is only for exec", "", true},
	{"session.timeout_run_only", "timeout is only for run", "", true},

	{"deploy.unit_removal_failed", "the release is applied, but a service left from a higher per_server could not be removed; deploy again", "deploy again", true},

	{"run.oneoff_containers_unavailable", "one-off containers unavailable", "", false},
	{"run.secret_redaction_unavailable", "secret redaction unavailable", "", false},
	{"operation.cancelled", "operation cancelled", "", false},
	{"oneoff.outcome_uncertain", "one-off outcome uncertain", "", false},

	{"deploy.removing_managed_roles_unavailable", "removing managed roles unavailable", "", false},
	{"deploy.invalid_bound_service", "invalid bound service", "", false},
	{"deploy.prior_image_identity_unavailable", "prior image identity unavailable", "", false},
	{"deploy.prior_image_not_pinned", "prior image is not pinned", "", false},
	{"deploy.prior_image_credential_unavailable", "prior image credential unavailable", "", false},
	{"deploy.service_name_unavailable", "service name is unavailable", "", false},
	{"deploy.migration_source_journal_failed", "migration source journal failed", "", false},
	{"deploy.post_deploy_completion_interrupted", "post-deploy completion was interrupted", "", false},
	{"operation.ownership_unavailable", "operation ownership unavailable", "", false},
	{"operation.unavailable", "operation unavailable", "", false},
	{"exec.preparation_failed", "exec preparation failed", "", false},
	{"exec.journal_failed", "exec journal failed", "", false},
	{"exec.nonzero", "exec returned nonzero", "", false},

	{"rollout.recovery_required", "rollout recovery required", "", false},
	{"deploy.post_deploy_uncertain", "post-deploy command outcome uncertain", "", false},
	{"schema_revert.outcome_uncertain", "schema revert outcome uncertain", "", false},
	{"operation.interrupted_cleaned", "operation interrupted and cleaned up", "", false},
	{"recovery.unsupported_step", "unsupported recovery step", "", false},
	{"recovery.oneoff_required", "one-off recovery required", "", false},
	{"recovery.verified_release_inspection", "verified release requires inspection", "", false},
	{"recovery.service_required", "service recovery required", "", false},
	{"recovery.service_update", "service update requires recovery", "", false},
	{"recovery.service_health", "service health requires recovery", "", false},
	{"recovery.service_drain", "service drain requires recovery", "", false},
	{"recovery.service_journal", "service journal requires recovery", "", false},
	{"exec.outcome_uncertain", "exec outcome uncertain", "", false},
	{"deploy.verification_unavailable", "verification unavailable", "", false},
	{"deploy.release_recording_failed", "release recording failed", "", false},
	{"exec.result_unavailable", "exec result unavailable", "", false},
	{"run.journal_recovery", "run journal requires recovery", "", false},
	{"run.result_unavailable", "run result unavailable", "", false},
}

var expectedFixedEvidence = map[Code]bool{
	RolloutFailed:                       true,
	RolloutHealthDeadline:               true,
	RolloutUpdateDeadline:               true,
	RolloutUpdateIncomplete:             true,
	RolloutUpdatedInspectFailed:         true,
	RolloutUpdateStatusUnavailable:      true,
	RolloutServiceInspectBeforeUpdate:   true,
	RolloutServiceChangedBeforeUpdate:   true,
	RolloutPreviousUpdateUnsettled:      true,
	RolloutServiceUpdateUncertain:       true,
	RolloutServiceStatusUnavailable:     true,
	RolloutServiceIdentityChanged:       true,
	RolloutVerifiedServiceChanged:       true,
	RolloutFinalVerificationUnavailable: true,
	RolloutFinalHealthFailed:            true,
	RolloutFinalDrainFailed:             true,
}

func TestFixedReasonVocabulary(t *testing.T) {
	if len(fixedDefinitions) == 0 {
		t.Fatal("fixedDefinitions is empty")
	}

	// Verify Reason has no exported fields and does not implement json.Unmarshaler.
	rt := reflect.TypeOf(Reason{})
	for i := range rt.NumField() {
		if rt.Field(i).IsExported() {
			t.Errorf("Reason field %q must be unexported", rt.Field(i).Name)
		}
	}
	if reflect.TypeOf((*Reason)(nil)).Implements(reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()) {
		t.Error("Reason must not implement json.Unmarshaler")
	}

	wantByCode := make(map[Code]expectedFixedSpec, len(expectedFixedVocabulary))
	for _, want := range expectedFixedVocabulary {
		c := Code(want.code)
		if _, dup := wantByCode[c]; dup {
			t.Fatalf("duplicate code %q in expectedFixedVocabulary", want.code)
		}
		wantByCode[c] = want
	}

	seenCodes := make(map[Code]bool, len(fixedDefinitions))
	seenStepTexts := make(map[string]Code)

	for _, def := range fixedDefinitions {
		if def.code == "" {
			t.Errorf("empty code in fixedDefinitions: %+v", def)
		}
		if len(def.code) > MaxCodeBytes {
			t.Errorf("code %q length %d exceeds MaxCodeBytes (%d)", def.code, len(def.code), MaxCodeBytes)
		}
		if !isPrintableASCII(string(def.code)) {
			t.Errorf("code %q is not printable ASCII", def.code)
		}
		if seenCodes[def.code] {
			t.Errorf("duplicate fixed code %q", def.code)
		}
		seenCodes[def.code] = true

		if def.kind != category && def.kind != actionable && def.kind != evidence {
			t.Errorf("fixed code %q has invalid kind %d", def.code, def.kind)
		}
		if def.text == "" {
			t.Errorf("fixed code %q has empty text", def.code)
		}
		if !isPrintableASCII(def.text) {
			t.Errorf("fixed code %q text %q is not printable ASCII", def.code, def.text)
		}
		if len(def.text) > MaxExplanationBytes {
			t.Errorf("fixed code %q text length %d exceeds MaxExplanationBytes (%d)", def.code, len(def.text), MaxExplanationBytes)
		}
		if def.advice != "" {
			if len(def.advice) > MaxAdviceBytes {
				t.Errorf("fixed code %q advice length %d exceeds MaxAdviceBytes (%d)", def.code, len(def.advice), MaxAdviceBytes)
			}
			if !isPrintableASCII(def.advice) {
				t.Errorf("fixed code %q advice %q is not printable ASCII", def.code, def.advice)
			}
			if !strings.HasSuffix(def.text, def.advice) {
				t.Errorf("fixed code %q text %q does not end with advice %q", def.code, def.text, def.advice)
			}
			if strings.Count(def.text, def.advice) != 1 {
				t.Errorf("fixed code %q advice %q appears %d times in %q", def.code, def.advice, strings.Count(def.text, def.advice), def.text)
			}
		}

		if _, ok := wantByCode[def.code]; !ok {
			t.Errorf("unexpected extra fixed code %q in fixedDefinitions", def.code)
		}

		if def.kind == category && def.code != OperationFailed {
			if prev, dup := seenStepTexts[def.text]; dup {
				t.Errorf("duplicate step text %q shared by %q and %q", def.text, prev, def.code)
			}
			seenStepTexts[def.text] = def.code
		}
	}

	// Verify every expected code is present with exact literal, text, advice and classification.
	for _, want := range expectedFixedVocabulary {
		c := Code(want.code)
		if !seenCodes[c] {
			t.Errorf("missing fixed code %q from fixedDefinitions", want.code)
		}
		got := Fixed(c)
		if got.IsZero() {
			t.Errorf("Fixed(%q) returned zero", want.code)
		}
		if got.Code() != c || got.Text() != want.text || got.Error() != want.text || got.Advice() != want.advice || got.Actionable() != want.actionable {
			t.Errorf("Fixed(%q) = {code:%q text:%q advice:%q actionable:%v}; want {code:%q text:%q advice:%q actionable:%v}",
				want.code, got.Code(), got.Text(), got.Advice(), got.Actionable(),
				want.code, want.text, want.advice, want.actionable)
		}
		if got.Evidence() != expectedFixedEvidence[c] {
			t.Errorf("Fixed(%q).Evidence() = %v, want %v", want.code, got.Evidence(), expectedFixedEvidence[c])
		}
		if !got.FitsExplanation() {
			t.Errorf("Fixed(%q).FitsExplanation() = false, want true", want.code)
		}
	}

	if len(fixedDefinitions) != len(expectedFixedVocabulary) {
		t.Errorf("len(fixedDefinitions) = %d, want %d", len(fixedDefinitions), len(expectedFixedVocabulary))
	}

	// Unknown and parameterised codes must never manufacture a message.
	fallback := Fixed(OperationFailed)
	for _, bad := range []Code{
		"",
		"unknown.code",
		"secret LATE_DB is not set",
		"deploy.plan ",
		"DEPLOY.PLAN",
		WorkloadSecretAbsent,
		WorkloadSecretManagedCredential,
		WorkloadSecretRegistryPassword,
		RoleHealthMissing,
		RunTimedOut,
		RolloutTaskExited,
	} {
		got := Fixed(bad)
		if got != fallback {
			t.Errorf("Fixed(%q) = %+v, want fallback %+v", bad, got, fallback)
		}
	}
}

func TestReasonConstructorsRejectInvalidOperands(t *testing.T) {
	fallback := Fixed(OperationFailed)

	// Valid endpoints for secret constructors.
	for _, name := range []string{"A", "_", "_0", "LATE_DB", "a_1_Z"} {
		if got := MissingSecret(name); got.Code() != WorkloadSecretAbsent || got.Text() != "secret "+name+" is not set" || !got.Actionable() || got.Evidence() {
			t.Errorf("MissingSecret(%q) = %+v", name, got)
		}
		if got := ManagedCredential(name); got.Code() != WorkloadSecretManagedCredential || got.Text() != "secret "+name+" is a managed Cloudflare credential, not a workload secret" || !got.Actionable() {
			t.Errorf("ManagedCredential(%q) = %+v", name, got)
		}
		if got := RegistryPassword(name); got.Code() != WorkloadSecretRegistryPassword || got.Text() != "secret "+name+" is a registry password, not a workload secret" || !got.Actionable() {
			t.Errorf("RegistryPassword(%q) = %+v", name, got)
		}
	}

	// Invalid secret names: empty, malformed, controls, non-ASCII, credential-shaped, oversized.
	invalidSecrets := []string{
		"",
		"1BAD",
		"BAD-NAME",
		"BAD.NAME",
		"BAD NAME",
		"A\nB",
		"A\rB",
		"A\tB",
		"A\x00B",
		"A\x1fB",
		"SECRET_Ω",
		"café",
		"bty.proj.env.secret-token",
		"postgres://user:pass@host/db",
		"Bearer tok123",
		"ghp_abc123\ninjected",
		strings.Repeat("A", MaxCategoryBytes),
	}
	for _, bad := range invalidSecrets {
		for _, tc := range []struct {
			name string
			fn   func(string) Reason
		}{
			{"MissingSecret", MissingSecret},
			{"ManagedCredential", ManagedCredential},
			{"RegistryPassword", RegistryPassword},
		} {
			got := tc.fn(bad)
			label := fmt.Sprintf("%q", bad)
			if len(bad) > 64 {
				label = fmt.Sprintf("len=%d", len(bad))
			}
			if got != fallback {
				t.Errorf("%s(%s) = %+v, want fallback %+v", tc.name, label, got, fallback)
			}
			if bad != "" && strings.Contains(got.Text(), bad) {
				t.Errorf("%s leaked invalid operand %s", tc.name, label)
			}
		}
	}

	// Valid endpoints for RoleHealthcheck (1-byte and 63-byte manifest identifiers).
	maxID := "a" + strings.Repeat("b", 61) + "9"
	for _, tc := range []struct{ app, role string }{
		{"a", "0"},
		{"web", "worker"},
		{"my-app_1", "bg_job-2"},
		{maxID, maxID},
	} {
		got := RoleHealthcheck(tc.app, tc.role)
		want := "role " + tc.app + "/" + tc.role + " has no health check; set health on the role or add a HEALTHCHECK to its image"
		if got.Code() != RoleHealthMissing || got.Text() != want || !got.Actionable() || !got.FitsExplanation() {
			t.Errorf("RoleHealthcheck(%q, %q) = %+v, want %q", tc.app, tc.role, got, want)
		}
	}

	// Invalid operands for RoleHealthcheck.
	tooLongID := strings.Repeat("a", 64)
	for _, tc := range []struct{ app, role string }{
		{"", "main"},
		{"web", ""},
		{"Web", "main"},
		{"web", "Main"},
		{"-web", "main"},
		{"_web", "main"},
		{"web", "-main"},
		{"web.1", "main"},
		{"web/1", "main"},
		{"web main", "main"},
		{"web\nmain", "main"},
		{"web\x00", "main"},
		{"wéb", "main"},
		{"web", "café"},
		{tooLongID, "main"},
		{"web", tooLongID},
		{"Bearer tok", "main"},
		{"postgres://u:p@h/d", "main"},
	} {
		got := RoleHealthcheck(tc.app, tc.role)
		if got != fallback {
			t.Errorf("RoleHealthcheck(%q, %q) = %+v, want fallback %+v", tc.app, tc.role, got, fallback)
		}
	}

	// Valid endpoints for RunTimeout (1s..24h).
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{time.Second, "run timed out after 1s"},
		{90 * time.Second, "run timed out after 1m30s"},
		{24 * time.Hour, "run timed out after 24h0m0s"},
	} {
		got := RunTimeout(tc.d)
		if got.Code() != RunTimedOut || got.Text() != tc.want || !got.Actionable() || !got.FitsExplanation() || got.Advice() != "" {
			t.Errorf("RunTimeout(%v) = %+v, want %q", tc.d, got, tc.want)
		}
	}

	// Invalid durations for RunTimeout.
	for _, d := range []time.Duration{
		time.Duration(math.MinInt64),
		-time.Second,
		0,
		time.Nanosecond,
		500 * time.Millisecond,
		999 * time.Millisecond,
		24*time.Hour + time.Nanosecond,
		25 * time.Hour,
		time.Duration(math.MaxInt64),
	} {
		if got := RunTimeout(d); got != fallback {
			t.Errorf("RunTimeout(%v) = %+v, want fallback %+v", d, got, fallback)
		}
	}

	// TaskExit valid and invalid operands.
	if got := TaskExit("web", 1); got.Code() != RolloutTaskExited || got.Text() != "role web: task exited with code 1" || !got.Evidence() || got.Actionable() || !got.FitsExplanation() {
		t.Errorf("TaskExit(web, 1) = %+v", got)
	}
	if got := TaskExit("main", 0); got.Code() != RolloutTaskExited || got.Text() != "role main: task exited with code 0" || !got.Evidence() {
		t.Errorf("TaskExit(main, 0) = %+v", got)
	}
	for _, tc := range []struct {
		role string
		exit int
	}{
		{"", 1},
		{"BAD", 1},
		{"web/1", 1},
		{tooLongID, 1},
		{"web", -1},
	} {
		if got := TaskExit(tc.role, tc.exit); got != fallback {
			t.Errorf("TaskExit(%q, %d) = %+v, want fallback %+v", tc.role, tc.exit, got, fallback)
		}
	}

	// Private internal fixed category masks to "operation failed" in PublicText while preserving stored Text.
	priv := Fixed(OperationPreflightFailed)
	if priv.Text() != "operation preflight failed" || priv.PublicText() != "operation failed" || priv.Actionable() || priv.Evidence() {
		t.Errorf("Fixed(OperationPreflightFailed) = {text:%q public:%q actionable:%v evidence:%v}", priv.Text(), priv.PublicText(), priv.Actionable(), priv.Evidence())
	}
	if pub := MissingSecret("LATE_DB"); pub.PublicText() != pub.Text() {
		t.Errorf("MissingSecret.PublicText() = %q, want %q", pub.PublicText(), pub.Text())
	}
	if zero := (Reason{}); zero.PublicText() != "" {
		t.Errorf("zero.PublicText() = %q, want empty", zero.PublicText())
	}
}

func TestLongSecretRefusalKeepsTheCategory(t *testing.T) {
	longName := strings.Repeat("A", 16384)
	cases := []struct {
		name   string
		fn     func(string) Reason
		code   Code
		prefix string
		suffix string
	}{
		{"missing", MissingSecret, WorkloadSecretAbsent, "secret ", " is not set"},
		{"managed credential", ManagedCredential, WorkloadSecretManagedCredential, "secret ", " is a managed Cloudflare credential, not a workload secret"},
		{"registry password", RegistryPassword, WorkloadSecretRegistryPassword, "secret ", " is a registry password, not a workload secret"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 16,384-character secret name keeps full error, valid code, and reports FitsExplanation() == false.
			got := tc.fn(longName)
			want := tc.prefix + longName + tc.suffix
			if got.Code() != tc.code {
				t.Fatalf("code = %q, want %q", got.Code(), tc.code)
			}
			if got.Error() != want || got.Text() != want {
				t.Fatalf("len(text) = %d, want %d (must not truncate)", len(got.Text()), len(want))
			}
			if !got.Actionable() {
				t.Error("expected Actionable() == true")
			}
			if got.FitsExplanation() {
				t.Error("expected FitsExplanation() == false for 16,384-char secret name")
			}

			// Exact 300-byte and 301-byte explanation boundaries.
			frameLen := len(tc.prefix) + len(tc.suffix)
			fitName := strings.Repeat("B", MaxExplanationBytes-frameLen)
			fit := tc.fn(fitName)
			if len(fit.Text()) != MaxExplanationBytes {
				t.Fatalf("fit len = %d, want %d", len(fit.Text()), MaxExplanationBytes)
			}
			if !fit.FitsExplanation() {
				t.Errorf("300-byte explanation reported FitsExplanation() == false")
			}

			overName := strings.Repeat("B", MaxExplanationBytes-frameLen+1)
			over := tc.fn(overName)
			if len(over.Text()) != MaxExplanationBytes+1 {
				t.Fatalf("over len = %d, want %d (must not truncate)", len(over.Text()), MaxExplanationBytes+1)
			}
			if over.Code() != tc.code {
				t.Errorf("301-byte code = %q, want %q", over.Code(), tc.code)
			}
			if over.FitsExplanation() {
				t.Errorf("301-byte explanation reported FitsExplanation() == true")
			}

			// Admission bound: the longest secret name an api.MaxRequestBody request can carry
			// must fit within MaxCategoryBytes, and exact MaxCategoryBytes / +1 boundaries hold.
			admittedName := strings.Repeat("C", api.MaxRequestBody)
			admitted := tc.fn(admittedName)
			if admitted.Code() != tc.code || len(admitted.Text()) != api.MaxRequestBody+frameLen || admitted.FitsExplanation() {
				t.Errorf("api.MaxRequestBody (%d) secret name failed storage bound compatibility: code=%q len=%d fits=%v",
					api.MaxRequestBody, admitted.Code(), len(admitted.Text()), admitted.FitsExplanation())
			}

			exactMaxName := strings.Repeat("D", MaxCategoryBytes-frameLen)
			exactMax := tc.fn(exactMaxName)
			if exactMax.Code() != tc.code || len(exactMax.Text()) != MaxCategoryBytes || exactMax.FitsExplanation() {
				t.Errorf("exact MaxCategoryBytes failed: code=%q len=%d fits=%v", exactMax.Code(), len(exactMax.Text()), exactMax.FitsExplanation())
			}

			overMaxName := strings.Repeat("D", MaxCategoryBytes-frameLen+1)
			overMax := tc.fn(overMaxName)
			if overMax != Fixed(OperationFailed) {
				t.Errorf("MaxCategoryBytes+1 = {code:%q len:%d}, want fallback %q", overMax.Code(), len(overMax.Text()), OperationFailed)
			}
		})
	}
}

func TestReasonExtractionPreservesProvenance(t *testing.T) {
	var zero Reason
	if !zero.IsZero() || zero.Actionable() || zero.Evidence() || zero.FitsExplanation() || zero.Code() != "" || zero.Text() != "" || zero.Error() != "" || zero.Advice() != "" {
		t.Fatalf("zero Reason has unexpected properties: %+v", zero)
	}
	ev := Reason{code: DeployPlan, text: "role web: task exited with code 1", kind: evidence}
	if ev.IsZero() || ev.Actionable() || !ev.Evidence() || !ev.FitsExplanation() {
		t.Fatalf("evidence Reason has unexpected properties: %+v", ev)
	}
	nonPrintable := Reason{code: DeployPlan, text: "role web: bad\nline", kind: evidence}
	if nonPrintable.FitsExplanation() {
		t.Fatal("non-printable text reported FitsExplanation() == true")
	}

	direct := MissingSecret("LATE_DB")
	fixed := Fixed(DeployPlan)
	retired := Fixed(ReleaseRetired)

	for _, tc := range []struct {
		name string
		err  error
		want Reason
	}{
		{"direct parameterised", direct, direct},
		{"direct fixed", fixed, fixed},
		{"direct fixed with advice", retired, retired},
		{"wrapped once", fmt.Errorf("planning failed: %w", direct), direct},
		{"wrapped twice", fmt.Errorf("outer: %w", fmt.Errorf("inner: %w", fixed)), fixed},
		{"joined after plain", errors.Join(errors.New("plain"), direct), direct},
		{"joined before plain", errors.Join(retired, errors.New("plain")), retired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := From(tc.err)
			if !ok || got != tc.want {
				t.Fatalf("From(%v) = (%+v, %v), want (%+v, true)", tc.err, got, ok, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"zero value", Reason{}},
		{"wrapped zero value", fmt.Errorf("wrapped: %w", Reason{})},
		{"plain spelling fixed generic", errors.New("operation failed")},
		{"plain spelling fixed step", errors.New("deploy failed before the rollout: deployment plan")},
		{"plain spelling fixed refusal", errors.New("rollback release is outside retained history; choose a release from kedgr history")},
		{"plain spelling missing secret", errors.New("secret LATE_DB is not set")},
		{"plain spelling role health", errors.New("role web/main has no health check; set health on the role or add a HEALTHCHECK to its image")},
		{"plain spelling run timeout", errors.New("run timed out after 1s")},
		{"wrapped plain spelling", fmt.Errorf("plan: %w", errors.New("secret LATE_DB is not set"))},
		{"lookalike interface type", lookalikeReason{code: DeployPlan, text: "deploy failed before the rollout: deployment plan"}},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			got, ok := From(tc.err)
			if ok || !got.IsZero() {
				t.Fatalf("From(%v) = (%+v, %v), want (zero, false)", tc.err, got, ok)
			}
		})
	}
}

func TestReasonAdviceIsPartOfTextOnce(t *testing.T) {
	withAdvice := []struct {
		name       string
		r          Reason
		wantAdvice string
	}{
		{
			name:       "fixed refusal with guidance",
			r:          Fixed(ReleaseRetired),
			wantAdvice: "choose a release from kedgr history",
		},
		{
			name:       "parameterised refusal with guidance",
			r:          RoleHealthcheck("web", "worker"),
			wantAdvice: "set health on the role or add a HEALTHCHECK to its image",
		},
	}
	for _, tc := range withAdvice {
		t.Run(tc.name, func(t *testing.T) {
			if tc.r.Advice() != tc.wantAdvice {
				t.Fatalf("Advice() = %q, want %q", tc.r.Advice(), tc.wantAdvice)
			}
			if tc.r.Error() != tc.r.Text() {
				t.Fatalf("Error() %q != Text() %q", tc.r.Error(), tc.r.Text())
			}
			if !strings.HasSuffix(tc.r.Text(), tc.wantAdvice) {
				t.Fatalf("Text() %q does not end with Advice() %q", tc.r.Text(), tc.wantAdvice)
			}
			if count := strings.Count(tc.r.Text(), tc.wantAdvice); count != 1 {
				t.Fatalf("Advice() %q appears %d times in Text() %q, want 1", tc.wantAdvice, count, tc.r.Text())
			}
			if !tc.r.FitsExplanation() {
				t.Fatalf("expected FitsExplanation() == true for %q", tc.r.Text())
			}
		})
	}

	withoutAdvice := []struct {
		name string
		r    Reason
	}{
		{"fixed step", Fixed(DeployPlan)},
		{"missing secret", MissingSecret("LATE_DB")},
		{"run timeout", RunTimeout(5 * time.Second)},
	}
	for _, tc := range withoutAdvice {
		t.Run(tc.name, func(t *testing.T) {
			if tc.r.Advice() != "" {
				t.Fatalf("Advice() = %q, want empty", tc.r.Advice())
			}
			if tc.r.Error() != tc.r.Text() {
				t.Fatalf("Error() %q != Text() %q", tc.r.Error(), tc.r.Text())
			}
		})
	}
}

func TestCutoverReasonConstructors(t *testing.T) {
	t.Run("ManifestVersionTooOld", func(t *testing.T) {
		if got := ManifestVersionTooOld("v1.2.3-rc.1", "0.9.0"); got.Code() != ManifestMinVersion || got.Text() != "this manifest needs Kedgr v1.2.3-rc.1 or newer; this agent runs 0.9.0: upgrade it with kedgr setup" || got.Advice() != "upgrade it with kedgr setup" {
			t.Fatalf("ManifestVersionTooOld valid = %+v", got)
		}
		if got := ManifestVersionTooOld("2.0.0", "v1.0.0+build.7"); got.Code() != ManifestMinVersion || got.Text() != "this manifest needs Kedgr 2.0.0 or newer; this agent runs v1.0.0+build.7: upgrade it with kedgr setup" {
			t.Fatalf("ManifestVersionTooOld build metadata = %+v", got)
		}
		longNeed := "2.0.0-alpha." + strings.Repeat("a", 60)
		longHave := "v1.0.0+build." + strings.Repeat("b", 60)
		if got := ManifestVersionTooOld(longNeed, longHave); got.Code() != ManifestMinVersion || got.Text() != "this manifest needs Kedgr "+longNeed+" or newer; this agent runs "+longHave+": upgrade it with kedgr setup" {
			t.Fatalf("ManifestVersionTooOld long version (>64 bytes) = %+v", got)
		}
		for _, bad := range [][2]string{{"", "1.0.0"}, {"1.0.0", ""}, {"bad", "1.0.0"}, {"1.0.0", "1.0.0-"}, {"1.0.0", "1.0.0\nsecret"}, {"1.0.0+meta", "0.9.0"}} {
			if got := ManifestVersionTooOld(bad[0], bad[1]); got.Code() != ManifestVersionUnsupported {
				t.Fatalf("ManifestVersionTooOld(%q, %q) = %s, want %s", bad[0], bad[1], got.Code(), ManifestVersionUnsupported)
			}
		}
	})

	t.Run("SecretGuardAppState", func(t *testing.T) {
		if got := SecretGuardAppState("api"); got.Code() != SecretGuardAppStateUnknown || got.Text() != "the state of app api cannot be established, so nothing is generated" {
			t.Fatalf("SecretGuardAppState valid = %+v", got)
		}
		if got := SecretGuardAppState("BAD APP"); got.Code() != SecretGuardHistoryUnavailable {
			t.Fatalf("SecretGuardAppState invalid = %s, want %s", got.Code(), SecretGuardHistoryUnavailable)
		}
	})

	t.Run("SessionTerminalSize", func(t *testing.T) {
		for _, bad := range [][2]uint16{{0, 80}, {1001, 80}, {24, 0}, {24, 1001}, {0, 1001}} {
			if got := SessionTerminalSize(bad[0], bad[1]); got.Code() != SessionTerminalSizeOutOfRange {
				t.Fatalf("SessionTerminalSize(%d, %d) = %+v, want %s", bad[0], bad[1], got, SessionTerminalSizeOutOfRange)
			}
		}
		if got := SessionTerminalSize(0, 1001); got.Text() != "terminal size 0x1001 is out of range" {
			t.Fatalf("SessionTerminalSize(0, 1001) text = %q", got.Text())
		}
		for _, valid := range [][2]uint16{{1, 1}, {24, 80}, {1000, 1000}} {
			if got := SessionTerminalSize(valid[0], valid[1]); got.Code() != OperationFailed {
				t.Fatalf("SessionTerminalSize(%d, %d) for valid size = %+v, want %s", valid[0], valid[1], got, OperationFailed)
			}
		}
	})

	if got := RetainedVolumeUnreachable("app_data", "srv-1"); got.Code() != RetainedVolumeUnreachableCode || got.Text() != "retained volume app_data remains on server srv-1 and could not be reached" {
		t.Fatalf("RetainedVolumeUnreachable valid = %+v", got)
	}
	if got := RetainedVolumeUnreachable("-bad", "srv-1"); got.Code() != RemoveVolumeFailed {
		t.Fatalf("RetainedVolumeUnreachable invalid volume = %s, want %s", got.Code(), RemoveVolumeFailed)
	}
	if got := RetainedVolumeUnreachable("app_data", "bad server"); got.Code() != RemoveVolumeFailed {
		t.Fatalf("RetainedVolumeUnreachable invalid server = %s, want %s", got.Code(), RemoveVolumeFailed)
	}

	if got := RetainedVolumeInUse("app_data", "srv-1"); got.Code() != RetainedVolumeInUseCode || got.Text() != "volume app_data on srv-1 is in use; stop what uses it and run the removal again" || got.Advice() != "stop what uses it and run the removal again" {
		t.Fatalf("RetainedVolumeInUse valid = %+v", got)
	}
	if got := RetainedVolumeInUse("-bad", "srv-1"); got.Code() != RemoveVolumeFailed {
		t.Fatalf("RetainedVolumeInUse invalid volume = %s, want %s", got.Code(), RemoveVolumeFailed)
	}
	if got := RetainedVolumeInUse("app_data", "bad server"); got.Code() != RemoveVolumeFailed {
		t.Fatalf("RetainedVolumeInUse invalid server = %s, want %s", got.Code(), RemoveVolumeFailed)
	}
}
