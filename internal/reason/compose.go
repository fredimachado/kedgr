package reason

import (
	"strconv"
	"strings"

	"kedgr/internal/dockername"
)

const (
	composePortAdvice             = "bind it to a private address"
	composeBindRootAdvice         = "use a named volume or a path outside it"
	composeExistingBindRootAdvice = "move its data out of that directory and remove the volume first"
	composeForeignFilesAdvice     = "move them out, then deploy again"
	composeVolumeConfigAdvice     = "restore its driver, options and labels in the file, or give the volume a new name"
	composeHostAccessAdvice       = "deploy it with an admin token"
	composeStatefulAllowAdvice    = "deploy with --allow-recreate and an admin token"
	composeAdoptAlignAdvice       = "align the manifest first"
	hiddenHostPath                = "(path not shown)"
	hiddenComposeName             = "(name not shown)"
	hiddenComposePort             = "(not shown)"
)

// ComposeBuildText formats the Compose build blocker sentence without validating
// service. It is for local, never-stored CLI display only; stored and served
// refusals must use ComposeBuild.
func ComposeBuildText(service string) string {
	return "service " + service + " builds an image; Compose apps deploy images only"
}

func ComposeBuild(service string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code: ComposeBuildRefused,
		text: ComposeBuildText(service),
		kind: actionable,
	}
}

// ComposePortText formats the Compose public-port blocker sentence without
// validating service or port. It is for local, never-stored CLI display only;
// stored and served refusals must use ComposePort.
func ComposePortText(service, port string) string {
	return "service " + service + " publishes port " + port + " on all interfaces; " + composePortAdvice
}

// ComposePort names a published port. The caller gives "" for a port that is a secret, and the text says it is not shown.
func ComposePort(service, port string) Reason {
	if port == "" {
		port = hiddenComposePort
	} else if !validPortOrRange(port) {
		return Fixed(ComposePlanFailed)
	}
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposePublicPort,
		text:   ComposePortText(service, port),
		advice: composePortAdvice,
		kind:   actionable,
	}
}

func ComposeBindInRoot(service string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeBindRoot,
		text:   "service " + service + " binds a path inside the server's Compose directory; " + composeBindRootAdvice,
		advice: composeBindRootAdvice,
		kind:   actionable,
	}
}

func ComposeVolumeBindInRoot(volumeKey string) Reason {
	if !validComposeKey(volumeKey) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeVolumeBindRoot,
		text:   "volume " + volumeKey + " binds a path inside the server's Compose directory; " + composeBindRootAdvice,
		advice: composeBindRootAdvice,
		kind:   actionable,
	}
}

// ComposeVolumeName is how a plan and a reason name a volume: by its Docker name, or by its Compose key when name is "",
// which the caller gives for a name that may hold a secret. key is "" for a volume the Compose file does not declare.
func ComposeVolumeName(name, key string) string {
	switch {
	case name != "":
		return name
	case key == "":
		return hiddenComposeName
	}
	return key + " " + hiddenComposeName
}

// ComposeExistingVolumeBindInRoot names the volume as ComposeVolumeName does.
func ComposeExistingVolumeBindInRoot(volume, key string) Reason {
	if volume != "" && !dockername.Valid(volume) || key != "" && !validComposeKey(key) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeExistingVolumeBindRoot,
		text:   "volume " + ComposeVolumeName(volume, key) + " binds a path inside the server's Compose directory, which the next deploy replaces; " + composeExistingBindRootAdvice,
		advice: composeExistingBindRootAdvice,
		kind:   actionable,
	}
}

// ComposeForeignFiles names dir, a project directory whose path Kedgr built. The caller never gives the name of what is
// in it: that is outside text.
func ComposeForeignFiles(dir string) Reason {
	return Reason{
		code:   ComposeForeignDir,
		text:   "project directory " + safeHostDisplay(dir) + " holds files Kedgr did not write; " + composeForeignFilesAdvice,
		advice: composeForeignFilesAdvice,
		kind:   actionable,
	}
}

func ComposeVolumeConfigChanged(volumeKey string) Reason {
	if !validComposeKey(volumeKey) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeVolumeConfig,
		text:   "volume " + volumeKey + " keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; " + composeVolumeConfigAdvice,
		advice: composeVolumeConfigAdvice,
		kind:   actionable,
	}
}

func ComposeHostAccessVolume(volumeKey string) Reason {
	if !validComposeKey(volumeKey) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeHostVolume,
		text:   "volume " + volumeKey + " uses a host-access driver; " + composeHostAccessAdvice,
		advice: composeHostAccessAdvice,
		kind:   actionable,
	}
}

func ComposePrivileged(service string) Reason {
	return composeServiceHostAccess(ComposeHostPrivileged, service, "runs privileged")
}

func ComposeHostNetwork(service string) Reason {
	return composeServiceHostAccess(ComposeHostNet, service, "uses the host network namespace")
}

func ComposeHostPID(service string) Reason {
	return composeServiceHostAccess(ComposeHostPid, service, "uses the host pid namespace")
}

func ComposeHostIPC(service string) Reason {
	return composeServiceHostAccess(ComposeHostIpc, service, "uses the host ipc namespace")
}

func ComposeHostUTS(service string) Reason {
	return composeServiceHostAccess(ComposeHostUts, service, "uses the host uts namespace")
}

func ComposeHostUser(service string) Reason {
	return composeServiceHostAccess(ComposeHostUserNS, service, "uses the host user namespace")
}

func ComposeHostCgroup(service string) Reason {
	return composeServiceHostAccess(ComposeHostCgroupNS, service, "uses the host cgroup namespace")
}

func ComposeCapAdd(service string) Reason {
	return composeServiceHostAccess(ComposeHostCapabilities, service, "adds capabilities")
}

func ComposeHostDevices(service string) Reason {
	return composeServiceHostAccess(ComposeHostDeviceMap, service, "maps host devices")
}

func ComposeRelaxedSecurity(service string) Reason {
	return composeServiceHostAccess(ComposeHostSecurityOpt, service, "relaxes security options")
}

func ComposeEnvFile(service string) Reason {
	return composeServiceHostAccess(ComposeHostEnvFile, service, "reads an env_file from the host")
}

// ComposeHostPath names a host path. The caller gives "" for a path that may hold a secret, and the text says it is not
// shown.
func ComposeHostPath(service, path string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeHostBindPath,
		text:   "service " + service + " mounts host path " + safeHostDisplay(path) + "; " + composeHostAccessAdvice,
		advice: composeHostAccessAdvice,
		kind:   actionable,
	}
}

// ComposeSharesContainer names a container as ComposeHostPath names a path.
func ComposeSharesContainer(service, container string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeHostSharedContainer,
		text:   "service " + service + " shares container " + safeHostDisplay(container) + "; " + composeHostAccessAdvice,
		advice: composeHostAccessAdvice,
		kind:   actionable,
	}
}

func ComposeHostSecretFile(service, secret string) Reason {
	if !validComposeServiceName(service) || !validComposeKey(secret) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeHostSecret,
		text:   "service " + service + " reads a host file through secret " + secret + "; " + composeHostAccessAdvice,
		advice: composeHostAccessAdvice,
		kind:   actionable,
	}
}

func ComposeHostConfigFile(service, config string) Reason {
	if !validComposeServiceName(service) || !validComposeKey(config) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeHostConfig,
		text:   "service " + service + " reads a host file through config " + config + "; " + composeHostAccessAdvice,
		advice: composeHostAccessAdvice,
		kind:   actionable,
	}
}

func StatefulRecreate(app, service string) Reason {
	return composeStatefulServiceAction(ComposeStatefulRecreate, app, service, "recreate")
}

func StatefulRemove(app, service string) Reason {
	return composeStatefulServiceAction(ComposeStatefulRemove, app, service, "remove")
}

func StatefulScaleDown(app, service string, from, to int) Reason {
	if !validIdentifier(app) || !validComposeServiceName(service) || from <= to || to < 0 || from > 999999 {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeStatefulScaleDown,
		text:   "stateful app " + app + " would scale " + service + " down from " + strconv.Itoa(from) + " to " + strconv.Itoa(to) + " containers; " + composeStatefulAllowAdvice,
		advice: composeStatefulAllowAdvice,
		kind:   actionable,
	}
}

func StatefulRemovalNeedsFlag(app string) Reason {
	if !validIdentifier(app) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: ComposeStatefulRemoveFlag,
		text: "removing stateful app " + app + " needs --allow-recreate",
		kind: actionable,
	}
}

func ComposeServiceExited(service string, code int) Reason {
	if !validComposeServiceName(service) || code < -1 || code > 255 {
		return Fixed(ComposeUpFailed)
	}
	return Reason{
		code: ComposeServiceExit,
		text: "service " + service + " exited with code " + strconv.Itoa(code),
		kind: actionable,
	}
}

func ComposeServiceRestarted(service string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposeUpFailed)
	}
	return Reason{
		code: ComposeServiceRestart,
		text: "service " + service + " restarted (last exit code unavailable)",
		kind: actionable,
	}
}

func ComposeServiceUnhealthy(service string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposeUpFailed)
	}
	return Reason{
		code: ComposeServiceUnhealthyCode,
		text: "service " + service + " is unhealthy",
		kind: actionable,
	}
}

func ComposeServiceNotReady(service string, seconds int64) Reason {
	if !validComposeServiceName(service) || seconds < 0 || seconds > 999999 {
		return Fixed(ComposeUpFailed)
	}
	return Reason{
		code: ComposeServiceTimeout,
		text: "service " + service + " not ready after " + strconv.FormatInt(seconds, 10) + "s",
		kind: actionable,
	}
}

func ComposeAdoptionServiceChange(service string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeAdoptServiceChange,
		text:   "adoption would change service " + service + "; " + composeAdoptAlignAdvice,
		advice: composeAdoptAlignAdvice,
		kind:   actionable,
	}
}

// ComposeAdoptionVolumeChange names the volume as ComposeVolumeName does.
func ComposeAdoptionVolumeChange(volume, key string) Reason {
	if volume != "" && !dockername.Valid(volume) || !validComposeKey(key) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   ComposeAdoptVolumeChange,
		text:   "adoption would change volume " + ComposeVolumeName(volume, key) + "; " + composeAdoptAlignAdvice,
		advice: composeAdoptAlignAdvice,
		kind:   actionable,
	}
}

func ComposeClaimConflict(label string) Reason {
	if !validComposeClaimLabel(label) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code: ComposeClaimTaken,
		text: "Compose " + label + " name is taken by another project or environment on this server",
		kind: actionable,
	}
}

func ComposeInvalidProjectName() Reason {
	return Reason{
		code: ComposeInvalidName,
		text: "Compose project name is not a valid Docker name of at most 128 characters",
		kind: actionable,
	}
}

func ComposeInvalidVolumeName(key string) Reason {
	if !validComposeKey(key) {
		return Fixed(ComposeConfigInvalid)
	}
	return Reason{
		code: ComposeInvalidName,
		text: "Compose volumes." + key + " name is not a valid Docker name of at most 128 characters",
		kind: actionable,
	}
}

func ComposeInvalidNetworkName(key string) Reason {
	if !validComposeKey(key) {
		return Fixed(ComposeConfigInvalid)
	}
	return Reason{
		code: ComposeInvalidName,
		text: "Compose networks." + key + " name is not a valid Docker name of at most 128 characters",
		kind: actionable,
	}
}

func ComposeProjectShared(project, firstApp, secondApp string) Reason {
	if !validComposeProjectName(project) || !validIdentifier(firstApp) || !validIdentifier(secondApp) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code: ComposeSharedProject,
		text: "Compose project " + project + " is shared by apps " + firstApp + " and " + secondApp,
		kind: actionable,
	}
}

func ComposeNoRunningContainer(app, service string) Reason {
	if !validIdentifier(app) {
		return Fixed(OperationFailed)
	}
	if service == "" {
		return Reason{
			code: ComposeNoContainer,
			text: "no running container for " + app,
			kind: actionable,
		}
	}
	if !validComposeServiceName(service) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: ComposeNoContainer,
		text: "no running container for " + app + "/" + service,
		kind: actionable,
	}
}

// validComposeServiceName enforces Compose's service-name grammar
// (^[a-zA-Z0-9][a-zA-Z0-9_.-]*$, matching internal/engine/compose.go) under
// the 128-byte cap via dockername.Valid.
func validComposeServiceName(s string) bool {
	return dockername.Valid(s)
}

// validComposeClaimLabel accepts only the sanitized Compose claim labels produced
// by composeClaimLabels and secretguard: "project", "volumes.<key>",
// "networks.<key>", or "services.<key>.network_mode".
func validComposeClaimLabel(s string) bool {
	if s == "project" {
		return true
	}
	if key, ok := strings.CutPrefix(s, "volumes."); ok {
		return validComposeKey(key)
	}
	if key, ok := strings.CutPrefix(s, "networks."); ok {
		return validComposeKey(key)
	}
	if rest, ok := strings.CutPrefix(s, "services."); ok {
		if key, ok := strings.CutSuffix(rest, ".network_mode"); ok {
			return validComposeKey(key)
		}
	}
	return false
}

// validComposeProjectName matches ^[a-z0-9][a-z0-9_-]{0,200}$.
func validComposeProjectName(s string) bool {
	if len(s) == 0 || len(s) > 201 {
		return false
	}
	b0 := s[0]
	if (b0 < 'a' || b0 > 'z') && (b0 < '0' || b0 > '9') {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func composeServiceHostAccess(code Code, service, detail string) Reason {
	if !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   code,
		text:   "service " + service + " " + detail + "; " + composeHostAccessAdvice,
		advice: composeHostAccessAdvice,
		kind:   actionable,
	}
}

func composeStatefulServiceAction(code Code, app, service, verb string) Reason {
	if !validIdentifier(app) || !validComposeServiceName(service) {
		return Fixed(ComposePlanFailed)
	}
	return Reason{
		code:   code,
		text:   "stateful app " + app + " would " + verb + " " + service + "; " + composeStatefulAllowAdvice,
		advice: composeStatefulAllowAdvice,
		kind:   actionable,
	}
}

func safeHostDisplay(s string) string {
	if s == "" || len(s) > 200 || !isPrintableASCII(s) {
		return hiddenHostPath
	}
	return s
}

// validComposeKey matches ^[A-Za-z0-9_.-]{1,128}$.
func validComposeKey(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !isASCIIAlphaNum(b) && b != '_' && b != '.' && b != '-' {
			return false
		}
	}
	return true
}

// validPortOrRange matches ^[0-9]{1,5}(-[0-9]{1,5})?$.
func validPortOrRange(s string) bool {
	if lo, hi, hasDash := strings.Cut(s, "-"); hasDash {
		return validPortNumber(lo) && validPortNumber(hi)
	}
	return validPortNumber(s)
}

func validPortNumber(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
