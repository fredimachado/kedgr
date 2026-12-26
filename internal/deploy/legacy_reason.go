package deploy

import (
	"regexp"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// Historical dynamic recognisers retained for legacy operations with NULL reason_meta.
// All literals are frozen independently of live renderers.
var (
	networkNameMessage          = regexp.MustCompile(`^network name [a-z0-9][a-z0-9_-]{0,126} is shared by roles [a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62} and [a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62}$`)
	dockerNameMessage           = regexp.MustCompile(`^name [A-Za-z0-9][A-Za-z0-9._-]{0,200} (is taken by another project or environment on this server|is longer than 63 characters; shorten the project, environment, app or role)$`)
	composeClaimConflictMessage = regexp.MustCompile(`^Compose (project|(networks|volumes)\.[A-Za-z0-9_.-]{1,128}|services\.[A-Za-z0-9_.-]{1,128}\.network_mode) name is taken by another project or environment on this server$`)
	invalidComposeNameMessage   = regexp.MustCompile(`^Compose (project|(networks|volumes)\.[A-Za-z0-9_.-]{1,128}) name is not a valid Docker name of at most 128 characters$`)
	sharedComposeProjectMessage = regexp.MustCompile(`^Compose project [a-z0-9][a-z0-9_-]{0,200} is shared by apps [a-z0-9][a-z0-9_-]{0,62} and [a-z0-9][a-z0-9_-]{0,62}$`)
	roleHealthcheckPattern      = regexp.MustCompile(`^role [a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62} has no health check; set health on the role or add a HEALTHCHECK to its image$`)
	runTimedOut                 = regexp.MustCompile(`^run timed out after [0-9a-z.]{2,24}$`)
	keepChangedMessage          = regexp.MustCompile(`^app [a-z0-9][a-z0-9_-]{0,62} changed since its version was read: it runs sha256:[0-9a-f]{12} now, not sha256:[0-9a-f]{12}; deploy it again$`)
	secretMessage               = regexp.MustCompile(`^secret [A-Za-z_][A-Za-z0-9_]* (is not set|is a registry password, not a workload secret|is a managed Cloudflare credential, not a workload secret)$`)
	placementMessage            = regexp.MustCompile(`^app [a-z0-9][a-z0-9_-]{0,62}(: server [a-z0-9][a-z0-9_-]{0,62} (has not joined the cluster(; set it up with kedgr setup)?|has no kedgr\.server label; set it up with kedgr setup)|: a node other than server [a-z0-9][a-z0-9_-]{0,62} carries its kedgr\.server label; remove the label there|( role [a-z0-9][a-z0-9_-]{0,62})?: no ready, active server matches its placement| has data and must name its server in a cluster of several servers)$`)
	dataMessage                 = regexp.MustCompile(`^app [a-z0-9][a-z0-9_-]{0,62}( keeps its data on server [A-Za-z0-9][A-Za-z0-9._-]{0,252}; moving it to [a-z0-9][a-z0-9_-]{0,62} is not supported\. Back up its volumes, remove the app with its volumes, then deploy it on [a-z0-9][a-z0-9_-]{0,62} and restore|: volume [a-zA-Z0-9][a-zA-Z0-9_.-]{0,127} on server [A-Za-z0-9][A-Za-z0-9._-]{0,252} was not created by Kedgr and may hold (this app's data; Kedgr will not place the app on [a-z0-9][a-z0-9_-]{0,62}|data; Kedgr will not mount it)\. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide)$`)
	retainedVolumeMessage       = regexp.MustCompile(`^retained volume [a-zA-Z0-9][a-zA-Z0-9_.-]{0,127} remains on server [A-Za-z0-9][A-Za-z0-9._-]{0,252} and could not be reached$`)
	retainedVolumeInUseMessage  = regexp.MustCompile(`^volume [a-zA-Z0-9][a-zA-Z0-9_.-]{0,127} on [A-Za-z0-9][A-Za-z0-9._-]{0,252} is in use; stop what uses it and run the removal again$`)
	composeMessage              = regexp.MustCompile(`^(service [A-Za-z0-9][A-Za-z0-9._-]{0,127} (exited with code -?[0-9]{1,3}|restarted \(last exit code unavailable\)|is unhealthy|not ready after [0-9]{1,6}s|publishes port [0-9]{1,5}(-[0-9]{1,5})? on all interfaces; bind it to a private address|builds an image; Compose apps deploy images only|binds a path inside the server's Compose directory; use a named volume or a path outside it|(runs privileged|uses the host (network|pid|ipc|uts|user|cgroup) namespace|adds capabilities|maps host devices|relaxes security options|reads an env_file from the host|mounts host path [ -~]{1,200}|shares container [ -~]{1,200}|reads a host file through (secret|config) [A-Za-z0-9][A-Za-z0-9._-]{0,127}); deploy it with an admin token)|volume [A-Za-z0-9][A-Za-z0-9._-]{0,127} uses a host-access driver; deploy it with an admin token|volume [A-Za-z0-9_.-]{1,128} binds a path inside the server's Compose directory; use a named volume or a path outside it|volume [A-Za-z0-9][A-Za-z0-9_.-]{0,127} binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first|volume [A-Za-z0-9_.-]{1,128} keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name|stateful app [a-z0-9][a-z0-9_-]{0,62} would (recreate|remove) [A-Za-z0-9][A-Za-z0-9._-]{0,127}; deploy with --allow-recreate and an admin token|stateful app [a-z0-9][a-z0-9_-]{0,62} would scale [A-Za-z0-9][A-Za-z0-9._-]{0,127} down from [0-9]{1,6} to [0-9]{1,6} containers; deploy with --allow-recreate and an admin token|removing stateful app [a-z0-9][a-z0-9_-]{0,62} needs --allow-recreate|stateful app [a-z0-9][a-z0-9_-]{0,62} must stay a stateful Compose app; keep kind: compose and stateful: true, or have an admin run kedgr stateful clear [a-z0-9][a-z0-9_-]{0,62}|stateful app [a-z0-9][a-z0-9_-]{0,62} must keep its Compose project; keep project_name, or have an admin run kedgr stateful clear [a-z0-9][a-z0-9_-]{0,62}|adoption would change (service|volume) [A-Za-z0-9][A-Za-z0-9._-]{0,127}; align the manifest first|no running container for [a-z0-9][a-z0-9_-]{0,62}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127})?)$`)

	// serverMessage is the text of an engine.ServerError, including the historical ServerBehind
	// protocol-1 Compose refusal. The name is one ServerNames gives: a kedgr.server label,
	// a node's hostname, or a node ID prefix.
	serverMessage = regexp.MustCompile(`^server [A-Za-z0-9][A-Za-z0-9._-]{0,252} (is unreachable|refused the agent's node token|answers as another node|runs a node this agent does not support|has no kedgr node|runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup|did not report its CPU architecture|runs a different CPU architecture; backups there are not supported yet)$`)
)

// Frozen historical public failure categories: external failures that identify the error category
// while keeping the step reason for legacy rows with NULL reason_meta.
var legacyPublicCategories = map[string]struct{}{
	"compensation: could not read the operation's intents":                      {},
	"compensation: service changed outside Kedgr":                               {},
	"compensation: restore update failed":                                       {},
	"compensation: previous release did not become healthy before the deadline": {},
	"compensation: created service could not be removed":                        {},
	"compensation: failed":                                                      {},
	"operation cancelled":                                                       {},
	"Cloudflare Access is unavailable":                                          {},
	"Cloudflare Access configuration conflicts with this hostname":              {},
	"Cloudflare Access update failed":                                           {},
	"Cloudflare Access token revocation failed":                                 {},
	"migration source unavailable":                                              {},
	"source image unavailable":                                                  {},
	"schema revert target unavailable":                                          {},
	"rollback release unavailable":                                              {},
	"Cloudflare API token secret unavailable":                                   {},
	"Cloudflare token check failed":                                             {},
	"Cloudflare unavailable":                                                    {},
	"ingress hostname conflict":                                                 {},
	"ingress publish failed":                                                    {},
	"tunnel token unavailable":                                                  {},
	"tunnel token removal failed":                                               {},
	"connector removal failed":                                                  {},
	"ingress state recording failed":                                            {},
	"connector replacement failed":                                              {},
	"connector replacement recovery required":                                   {},
	"bound service unavailable":                                                 {},
	"the release is applied, but a service left from a higher per_server could not be removed; deploy again": {},
	"service identity changed during rollout":                      {},
	"service changed after verification":                           {},
	"run returned nonzero":                                         {},
	"deadline exceeded before the previous service update settled": {},
	"Compose unavailable":                                          {},
	"compose project files unavailable":                            {},
	"compose configuration invalid":                                {},
	"Compose network unavailable or name mismatch":                 {},
	"overlay network unavailable":                                  {},
	"compose plan failed":                                          {},
	"compose journal failed":                                       {},
	"compose up failed":                                            {},
	"Compose project did not stay ready long enough":               {},
	"compose restart failed":                                       {},
	"compose deploy failed":                                        {},
	"compose source unavailable for rollback":                      {},
	"remove preflight failed":                                      {},
	"bound service ownership changed":                              {},
	"service removal failed":                                       {},
	"volume removal failed":                                        {},
	"compose down failed":                                          {},
	"app state removal failed":                                     {},
	"remove journal failed":                                        {},
	"destroy preflight failed":                                     {},
	"container removal failed":                                     {},
	"image removal failed":                                         {},
	"tunnel record failed":                                         {},
	"restore unavailable":                                          {},
	"restore failed":                                               {},
	"backup checksum mismatch":                                     {},
	"backup could not be decrypted":                                {},
	"restore journal failed":                                       {},
	"restore interrupted; no partial volume is left":               {},
	"restore command failed":                                       {},
	"pre-deploy backup failed":                                     {},
	"post-deploy backup failed":                                    {},
	"the move's stop could not be recorded":                        {},
	"the probe helper could not be removed for the move":           {},
	"an app could not be stopped for the move":                     {},
	"containers of the environment are still running":              {},
	"the volumes of the environment could not be read":             {},
	"the move's image pull could not be recorded":                  {},
	"image pull failed":                                            {},
	"volume create failed on the app's server":                     {},
	"backup credentials unavailable":                               {},
	"backup storage unavailable":                                   {},
	"backup not found":                                             {},
	"backup sidecar invalid":                                       {},
	"commands unavailable":                                         {},
	"backup key unavailable":                                       {},
}

// Frozen historical fixed public refusals recognised by PublicMessage for legacy rows.
var legacyPublicRefusals = map[string]struct{}{
	"image resolution failed: registry refused the credentials": {},
	"image resolution failed: image tag not found":              {},
	"image resolution failed: timeout":                          {},
	"image resolution failed: check failed":                     {},

	"Cloudflare Zero Trust needs a team name; set up Zero Trust for this account":                                                                                                     {},
	"Cloudflare Access needs Apps and Policies Edit permission":                                                                                                                       {},
	"Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission":                                                                                           {},
	"Cloudflare Access needs Apps and Policies Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential":                             {},
	"Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission; run kedgr cloudflare connect at an interactive terminal to update the managed credential": {},

	"invalid project or network":                                                                               {},
	"no recorded migration to revert":                                                                          {},
	"schema revert command unavailable":                                                                        {},
	"source image is not pinned":                                                                               {},
	"schema revert cannot roll back to a Compose release":                                                      {},
	"rollback release is outside retained history; choose a release from kedgr history":                        {},
	"a newer release followed the migration; use --to":                                                         {},
	"invalid schema revert command":                                                                            {},
	"schema revert requires administrator access":                                                              {},
	"operation is not waiting for recovery":                                                                    {},
	"resolving recovery requires administrator access":                                                         {},
	"replacing existing routes or records requires administrator access":                                       {},
	"managed Cloudflare credential does not cover the required account or zones; run kedgr cloudflare connect": {},
	"tunnel is not remotely managed":                                                                           {},
	"tunnel is managed by another hosted environment":                                                          {},
	"managed ingress is not configured":                                                                        {},
	"managed ingress is not applied; run ingress apply":                                                        {},
	"managed ingress changed; run ingress apply":                                                               {},
	"a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again": {},
	"the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it":                      {},
	"run requires a command after --":                                                                                        {},
	"timeout must be from 1s to 24h":                                                                                         {},
	"run is for image apps; use exec --service":                                                                              {},
	"the app has several roles: name one with --role":                                                                        {},
	"role is not a role of the app":                                                                                          {},
	"the service's last update is paused; deploy or restart the app before scaling":                                          {},
	"the service's last rollback is paused; deploy or restart the app before scaling":                                        {},
	"recreating a stateful app requires administrator access":                                                                {},
	"compose file must be non-empty UTF-8 text of at most 512 KiB without NUL":                                               {},
	"compose file is for compose apps only":                                                                                  {},
	"published Compose service is not defined":                                                                               {},
	"published Compose service must have at least one replica":                                                               {},
	"published Compose service must join the shared network":                                                                 {},
	"published Compose service has no usable running container on the shared network":                                        {},
	"published Compose service has an invalid container name":                                                                {},
	"compose project has no deployed files":                                                                                  {},
	"compose deploy interrupted":                                                                                             {},
	"environment value cannot be written to a Compose environment file":                                                      {},
	"secret value cannot be written to a Compose environment file":                                                           {},
	"scale is for image apps":                                                                                                {},
	"the connector runs on every matching server; change its placement instead":                                              {},
	"the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server": {},
	"use --role for an image app":                                                                                            {},
	"the app has several services: name one with --service":                                                                  {},
	"compose apps have no roles":                                                                                             {},
	"Compose could not apply the change without replacing or removing a container of a stateful app; deploy with --allow-recreate and an admin token": {},
	"removing an app requires administrator access":                                  {},
	"app name required":                                                              {},
	"use ingress apply without an ingress block to remove managed ingress":           {},
	"app is not deployed":                                                            {},
	"remove interrupted; run remove again":                                           {},
	"destroying an environment requires administrator access":                        {},
	"confirmation must name the project and the environment, as project/environment": {},
	"destroy interrupted; run destroy again":                                         {},
	"restoring a backup requires administrator access":                               {},
	"a backup key and a new volume name are required":                                {},
	"restore interrupted; remove the new volume if it exists and run restore again":  {},
	"restore interrupted; the command may have loaded part of the backup":            {},
	"the manifest has local changes: commit them first":                              {},
	"the move's stop was interrupted: run kedgr migrate again":                       {},
	"the move's image pull was interrupted: run kedgr migrate again":                 {},
	"kedgr migrate moves an environment whose cluster has one server":                {},
	"placement check failed":                                                         {},

	// Frozen historical backup refusals (actionable half; categories live in legacyPublicCategories).
	"a backup of this volume is already running": {},
	"unknown backup":      {},
	"invalid volume name": {},
	"target volume already exists; choose an unused name": {},
	"this is a command backup; restore it with --exec":    {},
	"this is a volume backup; restore it with --into":     {},

	// Frozen historical adoption refusals.
	"adoption requires a service name for every role":                                                   {},
	"service is already bound to another app or role":                                                   {},
	"cannot adopt a global service; adopt a replicated service":                                         {},
	"cannot adopt a service scaled to zero; scale it up before adopting":                                {},
	"running image must be a pinned digest from the configured repository":                              {},
	"roles run different image digests":                                                                 {},
	"adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)": {},
	"cannot adopt a service with published ports; remove its published ports before adopting":           {},
	"cannot adopt a service with host or non-volume mounts; use named Docker volumes instead":           {},
	"cannot adopt a service with an unsupported runtime or container isolation":                         {},
	"cannot adopt a service with unsafe or unsupported container settings":                              {},
	"cannot adopt a service unless it is attached only to the environment overlay network":              {},
	"adoption would change a volume; align the manifest first":                                          {},
	"adoption service is not healthy":                                                                   {},
	"adoption selector must match the running digest":                                                   {},
}

// Frozen historical operation errors permitted by safeOperationError for legacy rows,
// kept separate from PublicMessage so legacy refusal recognition preserves its historical boundary.
var legacySafeOperationErrors = map[string]struct{}{
	"pre-deploy command failed":               {},
	"one-off outcome uncertain":               {},
	"post-deploy command failed":              {},
	"post-deploy command outcome uncertain":   {},
	"rollout recovery required":               {},
	"rollout failed and was cleaned up":       {},
	"schema revert unavailable":               {},
	"schema revert failed":                    {},
	"schema revert did not reach target":      {},
	"schema revert outcome uncertain":         {},
	"operation interrupted and cleaned up":    {},
	"post-deploy completion was interrupted":  {},
	"unsupported recovery step":               {},
	"one-off recovery required":               {},
	"verified release requires inspection":    {},
	"service recovery required":               {},
	"service update requires recovery":        {},
	"service health requires recovery":        {},
	"service drain requires recovery":         {},
	"service journal requires recovery":       {},
	"exec outcome uncertain":                  {},
	"exec returned nonzero":                   {},
	"deployment preflight failed":             {},
	"unsafe or incompatible service":          {},
	"service name is unavailable":             {},
	"recovery resolved by admin":              {},
	"Docker unavailable":                      {},
	"image inventory unavailable":             {},
	"container inventory unavailable":         {},
	"service inventory unavailable":           {},
	"container image unknown":                 {},
	"service image unknown":                   {},
	"release history unavailable":             {},
	"hook inventory unavailable":              {},
	"invalid bound service":                   {},
	"prior service health cannot be verified": {},
	"prior image identity unavailable":        {},
	"prior image is not pinned":               {},
	"prior image credential unavailable":      {},
	"removing managed roles unavailable":      {},
	"role preflight failed":                   {},
	"image inspection failed":                 {},
	"image provenance recording failed":       {},
	"adoption preflight failed":               {},
	"migration source journal failed":         {},
}

// PublicMessage reports whether s is a frozen historical refusal text that may be shown to clients
// when projecting legacy operations written without typed reason metadata.
func PublicMessage(s string) bool {
	if publicFailureCategory(s) {
		return true
	}
	if _, ok := legacyPublicRefusals[s]; ok {
		return true
	}
	return composeClaimConflictMessage.MatchString(s) ||
		dockerNameMessage.MatchString(s) ||
		invalidComposeNameMessage.MatchString(s) ||
		sharedComposeProjectMessage.MatchString(s) ||
		networkNameMessage.MatchString(s) ||
		roleHealthcheckPattern.MatchString(s) ||
		runTimedOut.MatchString(s) ||
		composeMessage.MatchString(s) ||
		keepChangedMessage.MatchString(s) ||
		secretMessage.MatchString(s) ||
		serverMessage.MatchString(s) ||
		placementMessage.MatchString(s) ||
		dataMessage.MatchString(s) ||
		retainedVolumeMessage.MatchString(s) ||
		retainedVolumeInUseMessage.MatchString(s)
}

// publicFailureCategory identifies historical external failure categories that keep their step reason.
func publicFailureCategory(s string) bool {
	_, ok := legacyPublicCategories[s]
	return ok
}

// OperationMessages projects an operation's public (category, explanation) pair.
// Typed records project directly without consulting the frozen legacy vocabulary;
// legacy rows with zero Public delegate to the isolated historical reader.
func OperationMessages(o state.Operation) (category, explanation string) {
	if !o.Public.IsZero() {
		category = o.Public.Category().OperationCategoryText()
		explanation = o.Public.Reason().Text()
		if explanation == "" && o.State == "failed" {
			if category != "" {
				explanation = category
			} else {
				explanation = "operation failed"
			}
		}
		return category, explanation
	}
	return LegacyOperationError(o.Err), LegacyOperationReason(o.State, o.Err, o.Reason)
}

// LegacyOperationError projects a stored legacy operation's error string using the frozen historical vocabulary.
func LegacyOperationError(errText string) string {
	if errText == "" {
		return ""
	}
	if _, ok := legacySafeOperationErrors[errText]; ok {
		return errText
	}
	if PublicMessage(errText) {
		return errText
	}
	return "operation failed"
}

// LegacyOperationReason projects a stored legacy operation's reason string using the frozen historical rules.
func LegacyOperationReason(stateName, errText, reasonText string) string {
	if safe := legacySafeReason(reasonText); safe != "" {
		return safe
	}
	if stateName != "failed" {
		return ""
	}
	if category := LegacyOperationError(errText); category != "" {
		return category
	}
	return "operation failed"
}

func legacySafeReason(s string) string {
	if len(s) > reason.MaxExplanationBytes {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return ""
		}
	}
	return s
}
