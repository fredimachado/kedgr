package reason

import (
	"strconv"
	"strings"

	"kedgr/internal/dockername"
	"kedgr/internal/scope"
)

const (
	serverBehindAdvice         = "upgrade it with kedgr setup"
	serverPausedAdvice         = "set it active again with Docker on a manager"
	serverMissingLabelAdvice   = "set it up with kedgr setup"
	serverDuplicateLabelAdvice = "remove the label there"
	unlabelledVolumeAdvice     = `Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
	dockerNameTooLongAdvice    = "shorten the project, environment, app or role"
	keepChangedAdvice          = "deploy it again"
	adoptHealthAdvice          = "add one to the service"
	noAttachment               = ", and Docker lets no container join the environment's network there"
)

func ServerUnavailable(server string) Reason {
	return serverFaultReason(ServerUnreachable, server, " is unreachable", "")
}

func ServerRefused(server string) Reason {
	return serverFaultReason(ServerNodeRefused, server, " refused the agent's node token", "")
}

func ServerMismatch(server string) Reason {
	return serverFaultReason(ServerNodeMismatch, server, " answers as another node", "")
}

func ServerUnsupported(server string) Reason {
	return serverFaultReason(ServerNodeUnsupported, server, " runs a node this agent does not support", "")
}

func ServerUnregistered(server string) Reason {
	return serverFaultReason(ServerNodeUnregistered, server, " has no kedgr node", "")
}

func ServerBehind(server string) Reason {
	return serverFaultReason(ServerNodeBehind, server, " runs an older kedgr node that cannot run Compose; "+serverBehindAdvice, serverBehindAdvice)
}

// ServerDrained and ServerPaused say why a container that Swarm does not run cannot start on server.
func ServerDrained(server string) Reason {
	advice := "activate it with kedgr server activate " + server
	return serverFaultReason(ServerNodeDrained, server, " is drained"+noAttachment+"; "+advice, advice)
}

func ServerPaused(server string) Reason {
	return serverFaultReason(ServerNodePaused, server, " is paused"+noAttachment+". Kedgr does not pause servers, so "+serverPausedAdvice, serverPausedAdvice)
}

func ServerArchUnknown(server string) Reason {
	return serverFaultReason(ServerArchUnknownCode, server, " did not report its CPU architecture", "")
}

// ServerArchMismatch is for a server whose kedgr node is too old to let a backup or a restore run that server's own binary.
func ServerArchMismatch(server string) Reason {
	advice := "update Kedgr there with kedgr setup --server " + server + ", then try again"
	return serverFaultReason(ServerArchMismatchCode, server, " runs a different CPU architecture; "+advice, advice)
}

func serverFaultReason(code Code, server, suffix, advice string) Reason {
	if !validResolvedServer(server) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code:   code,
		text:   "server " + server + suffix,
		advice: advice,
		kind:   actionable,
	}
}

// AdoptionHealthUnknown is for a service that runs on another server than the agent's, whose health neither that server
// nor Swarm reports.
func AdoptionHealthUnknown(server string) Reason {
	if !validResolvedServer(server) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code:   AdoptHealthUnknown,
		text:   "cannot tell whether the service is healthy on server " + server + ": it has no health check of its own; " + adoptHealthAdvice,
		advice: adoptHealthAdvice,
		kind:   actionable,
	}
}

func ServerNotJoined(app, server string) Reason {
	if !validIdentifier(app) || !validIdentifier(server) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code:   PlacementServerNotJoined,
		text:   "app " + app + ": server " + server + " has not joined the cluster; " + serverMissingLabelAdvice,
		advice: serverMissingLabelAdvice,
		kind:   actionable,
	}
}

func ServerMissingLabel(app, server string) Reason {
	if !validIdentifier(app) || !validIdentifier(server) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code:   PlacementServerMissingLabel,
		text:   "app " + app + ": server " + server + " has no kedgr.server label; " + serverMissingLabelAdvice,
		advice: serverMissingLabelAdvice,
		kind:   actionable,
	}
}

func ServerDuplicateLabel(app, server string) Reason {
	if !validIdentifier(app) || !validIdentifier(server) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code:   PlacementServerDuplicateLabel,
		text:   "app " + app + ": a node other than server " + server + " carries its kedgr.server label; " + serverDuplicateLabelAdvice,
		advice: serverDuplicateLabelAdvice,
		kind:   actionable,
	}
}

func NoMatchingServer(app, role string) Reason {
	if !validIdentifier(app) {
		return Fixed(PlacementCheckFailed)
	}
	if role == "" {
		return Reason{
			code: PlacementNoMatchingServer,
			text: "app " + app + ": no ready, active server matches its placement",
			kind: actionable,
		}
	}
	if !validIdentifier(role) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code: PlacementNoMatchingServer,
		text: "app " + app + " role " + role + ": no ready, active server matches its placement",
		kind: actionable,
	}
}

func DataRequiresServer(app string) Reason {
	if !validIdentifier(app) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code: PlacementDataRequiresServer,
		text: "app " + app + " has data and must name its server in a cluster of several servers",
		kind: actionable,
	}
}

func DataMove(app, from, to string) Reason {
	if !validIdentifier(app) || !validResolvedServer(from) || !validIdentifier(to) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code: PlacementDataMove,
		text: "app " + app + " keeps its data on server " + from + "; moving it to " + to + " is not supported. Back up its volumes, remove the app with its volumes, then deploy it on " + to + " and restore",
		kind: actionable,
	}
}

func UnlabelledVolume(app, volume, server, proposed string) Reason {
	if !validIdentifier(app) || !dockername.Valid(volume) || !validResolvedServer(server) {
		return Fixed(PlacementCheckFailed)
	}
	if proposed == "" {
		return Reason{
			code:   PlacementUnlabelledMount,
			text:   "app " + app + ": volume " + volume + " on server " + server + " was not created by Kedgr and may hold data; Kedgr will not mount it. " + unlabelledVolumeAdvice,
			advice: unlabelledVolumeAdvice,
			kind:   actionable,
		}
	}
	if !validIdentifier(proposed) {
		return Fixed(PlacementCheckFailed)
	}
	return Reason{
		code:   PlacementUnlabelledPlace,
		text:   "app " + app + ": volume " + volume + " on server " + server + " was not created by Kedgr and may hold this app's data; Kedgr will not place the app on " + proposed + ". " + unlabelledVolumeAdvice,
		advice: unlabelledVolumeAdvice,
		kind:   actionable,
	}
}

func DockerNameTaken(name string) Reason {
	if !validDockerClaimName(name) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: NameTaken,
		text: "name " + name + " is taken by another project or environment on this server",
		kind: actionable,
	}
}

func DockerNameTooLong(name string) Reason {
	if !validDockerClaimName(name) || len(name) <= 63 {
		return Fixed(OperationFailed)
	}
	return Reason{
		code:   NameTooLong,
		text:   "name " + name + " is longer than 63 characters; " + dockerNameTooLongAdvice,
		advice: dockerNameTooLongAdvice,
		kind:   actionable,
	}
}

func NetworkNameConflict(name, app1, role1, app2, role2 string) Reason {
	if !validNetworkAlias(name) || !validIdentifier(app1) || !validIdentifier(role1) || !validIdentifier(app2) || !validIdentifier(role2) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: NetworkNameShared,
		text: "network name " + name + " is shared by roles " + app1 + "/" + role1 + " and " + app2 + "/" + role2,
		kind: actionable,
	}
}

func KeepNotDeployed(app string) Reason {
	if !validIdentifier(app) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: DeployKeepNotDeployed,
		text: "app " + app + " is not deployed yet: give --version " + app + "=REF",
		kind: actionable,
	}
}

func KeepChanged(app, current, requested string) Reason {
	if !validIdentifier(app) {
		return Fixed(OperationFailed)
	}
	curShort, ok := shortVerifiedDigest(current)
	if !ok {
		return Fixed(OperationFailed)
	}
	reqShort, ok := shortVerifiedDigest(requested)
	if !ok {
		return Fixed(OperationFailed)
	}
	return Reason{
		code:   DeployKeepChanged,
		text:   "app " + app + " changed since its version was read: it runs " + curShort + " now, not " + reqShort + "; " + keepChangedAdvice,
		advice: keepChangedAdvice,
		kind:   actionable,
	}
}

// ReplicasChanged refuses a scale of role that expected want configured replicas and found have.
func ReplicasChanged(role string, have, want int) Reason {
	if !validIdentifier(role) || have < 0 || want < 0 {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: ScaleReplicasChanged,
		text: "role " + role + " has " + strconv.Itoa(have) + " replicas, not " + strconv.Itoa(want) + "; nothing was changed",
		kind: actionable,
	}
}

func StatefulStayCompose(app string) Reason {
	if !validIdentifier(app) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: DeployStatefulStayCompose,
		text: "stateful app " + app + " must stay a stateful Compose app; keep kind: compose and stateful: true, or have an admin run kedgr stateful clear " + app,
		kind: actionable,
	}
}

func StatefulKeepProject(app string) Reason {
	if !validIdentifier(app) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: DeployStatefulKeepProject,
		text: "stateful app " + app + " must keep its Compose project; keep project_name, or have an admin run kedgr stateful clear " + app,
		kind: actionable,
	}
}

func RetainedVolumeUnreachable(volume, server string) Reason {
	if !dockername.Valid(volume) || !validResolvedServer(server) {
		return Fixed(RemoveVolumeFailed)
	}
	text := "retained volume " + volume + " remains on server " + server + " and could not be reached"
	if len(text) > MaxCategoryBytes {
		return Fixed(RemoveVolumeFailed)
	}
	return Reason{
		code: RetainedVolumeUnreachableCode,
		text: text,
		kind: actionable,
	}
}

func RetainedVolumeInUse(volume, server string) Reason {
	const advice = "stop what uses it and run the removal again"
	if !dockername.Valid(volume) || !validResolvedServer(server) {
		return Fixed(RemoveVolumeFailed)
	}
	text := "volume " + volume + " on " + server + " is in use; " + advice
	if len(text) > MaxCategoryBytes {
		return Fixed(RemoveVolumeFailed)
	}
	return Reason{
		code:   RetainedVolumeInUseCode,
		text:   text,
		advice: advice,
		kind:   actionable,
	}
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isLowerAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isLowerHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

// validResolvedServer delegates to scope's single resolved-server grammar.
func validResolvedServer(s string) bool {
	return scope.ValidResolvedServer(s)
}

// validDockerClaimName matches ^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$.
func validDockerClaimName(s string) bool {
	return validHostOrClaim(s, 201)
}

func validHostOrClaim(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen || !isASCIIAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if !isASCIIAlphaNum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// validNetworkAlias matches ^[a-z0-9][a-z0-9_-]{0,126}$.
func validNetworkAlias(s string) bool {
	if len(s) == 0 || len(s) > 127 || !isLowerAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if !isLowerAlphaNum(b) && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// shortVerifiedDigest validates a full sha256 digest (with optional repo@ prefix)
// and returns the 12-hex prefix ("sha256:<12hex>") derived from it.
func shortVerifiedDigest(v string) (string, bool) {
	if repo, rest, hasAt := strings.Cut(v, "@"); hasAt {
		if len(repo) == 0 || strings.ContainsRune(rest, '@') {
			return "", false
		}
		for i := range len(repo) {
			if repo[i] <= 0x20 || repo[i] > 0x7e {
				return "", false
			}
		}
		v = rest
	}
	hex, ok := strings.CutPrefix(v, "sha256:")
	if !ok || len(hex) != 64 {
		return "", false
	}
	for i := range len(hex) {
		if !isLowerHex(hex[i]) {
			return "", false
		}
	}
	return "sha256:" + hex[:12], true
}
