package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/metrics"
	"kedgr/internal/session"
	"kedgr/internal/state"
	"kedgr/internal/telemetry"
)

type envRoute struct {
	pattern, method, scope, kind string
	body                         reflect.Type
	optionalBody, gateDryRun     bool
	describeTarget               bool
	summary                      func(string, []string, summaryBody) string
	lane                         routeLane
	handle                       func(*routeRuntime, routeCall)
}

type routeLane uint8

const (
	ordinaryRoute routeLane = iota
	legacyReadRoute
	approvalRoute
	sessionRoute
	queryRoute // answers about a change and changes nothing: never held, never planned, and records no token use
)

type routeCall struct {
	w       http.ResponseWriter
	r       *http.Request
	actor   deploy.Actor
	scope   string
	rest    []string
	row     *envRoute
	readCtx context.Context
	// run is the deploy run the original request names in its query. Only the request the client sent carries one: a replay or
	// a planning call builds its routeCall in serveOrdinary and has none.
	run state.RunLease
}

func (call routeCall) stateActor() state.Actor {
	return state.Actor{ID: call.actor.ID, Name: call.actor.Name, Remote: call.actor.Remote}
}

func recordRouteAudit(ctx context.Context, store *state.Store, actor state.Actor, action, outcome, route string) {
	// The change may already have happened; keep a bounded window after the client has gone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCloseTime)
	defer cancel()
	if err := store.RecordAudit(ctx, actor, action, outcome); err != nil {
		logctx.From(ctx, nil).WarnContext(ctx, "audit record failed", "route", route)
	}
}

type routeRuntime struct {
	c         Config
	e         *engine.Engine
	collector *metrics.Collector
	// remote is the collector of each registered server, by Swarm node ID.
	remote    map[string]*metrics.Collector
	d         *deploy.Controller
	tel       *telemetry.Exporter
	sched     *jobs.Scheduler
	backups   *Backups
	lim       *limits
	keep      func() func(map[string]string) bool
	tokens    *tokenSource
	gate      *approvalGate
	transfers *transferSet
}

type readRouteBody[T any] func() (T, error)

func jsonRoute[T any](row envRoute, endpoint func(*routeRuntime, routeCall, readRouteBody[T])) envRoute {
	row.body = reflect.TypeFor[T]()
	if endpoint == nil {
		return row
	}
	row.handle = func(rt *routeRuntime, call routeCall) {
		endpoint(rt, call, func() (T, error) {
			var value T
			var err error
			if call.row.optionalBody {
				err = decodeOptionalBody(call.w, call.r, &value)
			} else {
				err = decodeBody(call.w, call.r, &value)
			}
			return value, err
		})
	}
	return row
}

// envRoutes is read-only after init.
var envRoutes []envRoute

func init() {
	// A handler can call back into route lookup.
	envRoutes = declaredRoutes()
}

func declaredRoutes() []envRoute {
	return []envRoute{
		jsonRoute[api.ImageLookup](envRoute{pattern: "images/resolve", method: "POST", scope: "admin"}, (*routeRuntime).handleImageResolve),
		jsonRoute[api.ImageTagsRequest](envRoute{pattern: "images/tags", method: "POST", scope: "admin"}, (*routeRuntime).handleImageTags),
		jsonRoute[api.DeployRequest](envRoute{pattern: "deploys", method: "POST", scope: "deploy", kind: "deploy", gateDryRun: true, summary: summarizeDeploy}, (*routeRuntime).handleAdmission),
		jsonRoute[api.ApplyRequest](envRoute{pattern: "apply", method: "POST", scope: "deploy", kind: "apply", gateDryRun: true, summary: fixedSummary("apply the environment settings")}, (*routeRuntime).handleApply),
		jsonRoute[api.DeployRequest](envRoute{pattern: "rollback", method: "POST", scope: "deploy", kind: "rollback", gateDryRun: true, summary: summarizeRollback}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "restart", method: "POST", scope: "deploy", kind: "restart", gateDryRun: true, summary: summarizeApp}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "scale", method: "POST", scope: "deploy", kind: "scale", gateDryRun: true, summary: summarizeScale}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "exec", method: "POST", scope: "admin", kind: "exec", gateDryRun: true, summary: summarizeExec}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "run", method: "POST", scope: "admin", kind: "run", gateDryRun: true, summary: summarizeApp}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "prune", method: "POST", scope: "admin", kind: "prune", gateDryRun: true, summary: summarizeKind}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "remove", method: "POST", scope: "admin", kind: "remove", gateDryRun: true, summary: summarizeRemove}, (*routeRuntime).handleAdmission),
		jsonRoute[api.DeployRequest](envRoute{pattern: "destroy", method: "POST", scope: "admin", kind: "destroy", gateDryRun: true, summary: fixedSummary("destroy the environment")}, (*routeRuntime).handleAdmission),
		{pattern: "operations/{id}", method: "GET", scope: "read", handle: (*routeRuntime).handleOperation},
		// A command whose answer was lost finds the operation it admitted by its request id.
		{pattern: "requests/{id}", method: "GET", scope: "deploy", handle: (*routeRuntime).handleRequestOperation},
		{pattern: "operations/{id}/output", method: "GET", scope: "admin", handle: (*routeRuntime).handleOutput},
		{pattern: "operations/{id}/events", method: "GET", scope: "read", handle: (*routeRuntime).handleEvents},
		// Failure evidence can contain the app's own output.
		{pattern: "operations/{id}/diagnostics", method: "GET", scope: "deploy", handle: (*routeRuntime).handleDiagnostics},
		jsonRoute[api.ResolveRequest](envRoute{pattern: "operations/{id}/resolve", method: "POST", scope: "admin", kind: "recovery resolve", gateDryRun: true, summary: summarizeTarget}, (*routeRuntime).handleResolve),
		jsonRoute[api.DryRunRequest](envRoute{pattern: "stateful/{app}/clear", method: "POST", scope: "admin", kind: "stateful clear", gateDryRun: true, summary: summarizeTarget}, (*routeRuntime).handleStatefulClear),
		// A cancel needs only the operation in the path.
		jsonRoute[api.DryRunRequest](envRoute{pattern: "operations/{id}/cancel", method: "POST", scope: "deploy", kind: "cancel", gateDryRun: true, summary: summarizeTarget, optionalBody: true}, (*routeRuntime).handleCancel),
		{pattern: "history", method: "GET", scope: "read", handle: (*routeRuntime).handleEnvironmentHistory},
		{pattern: "history/{app}", method: "GET", scope: "read", handle: (*routeRuntime).handleHistory},
		{pattern: "history/{app}/diff", method: "GET", scope: "read", handle: (*routeRuntime).handleHistoryDiff},
		{pattern: "wait/{app}", method: "GET", scope: "read", handle: (*routeRuntime).handleWait},
		{pattern: "applied/{app}", method: "GET", scope: "read", handle: (*routeRuntime).handleApplied},
		{pattern: "audit", method: "GET", scope: "read", handle: (*routeRuntime).handleAudit},
		{pattern: "whoami", method: "GET", scope: "read", handle: (*routeRuntime).handleWhoami},
		jsonRoute[api.AuthorizationQuery](envRoute{pattern: "authorization", method: "POST", scope: "read", lane: queryRoute}, (*routeRuntime).handleAuthorization),
		{pattern: "lock", method: "GET", scope: "read", handle: (*routeRuntime).handleLockStatus},
		jsonRoute[api.LockRequest](envRoute{pattern: "lock/acquire", method: "POST", scope: "deploy", kind: "lock acquire", gateDryRun: true, summary: summarizeKind}, (*routeRuntime).handleLockAcquire),
		jsonRoute[api.LockRequest](envRoute{pattern: "lock/release", method: "POST", scope: "deploy", kind: "lock release", gateDryRun: true, summary: summarizeKind}, (*routeRuntime).handleLockRelease),

		// For other methods on the collection, the expected method is POST.
		{pattern: "secrets", method: "GET", scope: "admin", handle: (*routeRuntime).handleSecretList},
		jsonRoute[api.SecretRequest](envRoute{pattern: "secrets", method: "POST", scope: "admin", kind: "secret set", gateDryRun: true, summary: summarizeName}, (*routeRuntime).handleSecretSet),
		jsonRoute[api.SecretImport](envRoute{pattern: "secrets/import", method: "POST", scope: "admin", kind: "secret import", gateDryRun: true, summary: summarizeImport}, (*routeRuntime).handleSecretImport),
		jsonRoute[api.SecretGenerate](envRoute{pattern: "secrets/generate", method: "POST", scope: "admin", kind: "secret generate", gateDryRun: true, summary: summarizeName}, (*routeRuntime).handleSecretGenerate),
		jsonRoute[api.SecretsGenerateDeclared](envRoute{pattern: "secrets/generate-declared", method: "POST", scope: "admin", kind: "secret generate declared", gateDryRun: true, summary: fixedSummary("generate the declared secrets")}, (*routeRuntime).handleSecretsGenerateDeclared),
		// DELETE applies even when the name matches one of the literal POST paths.
		jsonRoute[api.SecretRequest](envRoute{pattern: "secrets/{name}", method: "DELETE", scope: "admin", kind: "secret delete", gateDryRun: true, summary: summarizeTarget}, (*routeRuntime).handleSecretDelete),
		{pattern: "cloudflare/credential", method: "GET", scope: "admin", handle: (*routeRuntime).handleCloudflareCredential},
		jsonRoute[api.DeployRequest](envRoute{pattern: "ingress/apply", method: "POST", scope: "deploy", kind: "ingress apply", gateDryRun: true, summary: summarizeKind}, (*routeRuntime).handleIngressApply),
		{pattern: "ingress/status", method: "GET", scope: "read", handle: (*routeRuntime).handleIngressStatus},
		{pattern: "checks", method: "GET", scope: "read", handle: (*routeRuntime).handleChecks},
		{pattern: "cluster/checks", method: "GET", scope: "read", handle: (*routeRuntime).handleClusterChecks},
		jsonRoute[api.AcceptPublicPortsRequest](envRoute{pattern: "cluster/checks/public_ports/accept", method: "POST", scope: "admin"}, (*routeRuntime).handleAcceptPublicPorts),
		{pattern: "jobs", method: "GET", scope: "read", handle: (*routeRuntime).handleJobs},
		{pattern: "jobs/{name}/runs", method: "GET", scope: "read", handle: (*routeRuntime).handleJobRuns},
		{pattern: "jobs/{name}/run", method: "POST", scope: "deploy", kind: "job run", summary: summarizeTarget, describeTarget: true, handle: (*routeRuntime).handleJobRun},
		{pattern: "jobs/{name}/cancel", method: "POST", scope: "deploy", kind: "job cancel", summary: summarizeTarget, describeTarget: true, handle: (*routeRuntime).handleJobCancel},
		// Failed runs can disclose output unavailable to a read token.
		{pattern: "jobs/{name}/logs", method: "GET", scope: "deploy", handle: (*routeRuntime).handleJobLogs},
		{pattern: "backups", method: "GET", scope: "read", handle: (*routeRuntime).handleBackups},
		{pattern: "backups/{name}/runs", method: "GET", scope: "read", handle: (*routeRuntime).handleBackupRuns},
		{pattern: "backups/{name}/run", method: "POST", scope: "deploy", kind: "backup run", summary: summarizeTarget, describeTarget: true, handle: (*routeRuntime).handleBackupRun},
		{pattern: "state-backup", method: "POST", scope: "admin", kind: "state backup run", summary: summarizeKind, handle: (*routeRuntime).handleStateBackupRun},
		{pattern: "state-backup/runs", method: "GET", scope: "read", handle: (*routeRuntime).handleStateBackupRuns},
		jsonRoute[api.RestoreRequest](envRoute{pattern: "restore", method: "POST", scope: "admin", kind: "restore", gateDryRun: true, summary: summarizeRestore}, (*routeRuntime).handleRestore),
		jsonRoute[api.DryRunRequest](envRoute{pattern: "key/rotate", method: "POST", scope: "admin"}, (*routeRuntime).serveKeyRotate),
		// A move: only a person's admin token moves the environment, and its status records no token use.
		{pattern: "handoff", method: "GET", scope: "admin", lane: queryRoute, handle: (*routeRuntime).handleHandoffStatus},
		{pattern: "handoff/images", method: "GET", scope: "admin", lane: queryRoute, handle: (*routeRuntime).handleHandoffImages},
		{pattern: "handoff/state", method: "GET", scope: "admin", handle: (*routeRuntime).handleHandoffState},
		{pattern: "handoff/volumes/{name}/archive", method: "GET", scope: "admin", handle: (*routeRuntime).handleHandoffArchive},
		jsonRoute[api.HandoffImportStart](envRoute{pattern: "handoff/volumes/{name}/import", method: "POST", scope: "admin", lane: sessionRoute}, (*routeRuntime).serveHandoffImport),
		jsonRoute[api.HandoffPark](envRoute{pattern: "handoff/park", method: "POST", scope: "admin", kind: "handoff park", summary: fixedSummary("stop the environment for a move")}, (*routeRuntime).handlePark),
		jsonRoute[api.HandoffPull](envRoute{pattern: "handoff/images/pull", method: "POST", scope: "admin", kind: "handoff pull", summary: fixedSummary("pull the images of a move")}, (*routeRuntime).handlePull),
		jsonRoute[api.HandoffStart](envRoute{pattern: "handoff/apps/{app}/start", method: "POST", scope: "admin", kind: "handoff start", summary: fixedSummary("start an app of a move")}, (*routeRuntime).handleStart),
		{pattern: "handoff/inventory", method: "GET", scope: "admin", lane: queryRoute, handle: (*routeRuntime).handleInventory},
		jsonRoute[api.HandoffRetire](envRoute{pattern: "handoff/retire", method: "POST", scope: "admin", kind: "handoff retire", summary: fixedSummary("hand the environment over to the new server")}, (*routeRuntime).handleRetire),
		jsonRoute[api.HandoffActivate](envRoute{pattern: "handoff/activate", method: "POST", scope: "admin", kind: "handoff activate", summary: fixedSummary("take over the environment on the new server")}, (*routeRuntime).handleActivate),
		jsonRoute[api.HandoffAttempt](envRoute{pattern: "handoff/purge", method: "POST", scope: "admin", kind: "handoff purge", summary: fixedSummary("remove the moved copy's volumes")}, (*routeRuntime).handlePurge),
		jsonRoute[api.HandoffAttempt](envRoute{pattern: "handoff/seal", method: "POST", scope: "admin", kind: "handoff seal", summary: fixedSummary("seal the completion of a move")}, (*routeRuntime).handleSeal),
		{pattern: "handoff/completion", method: "GET", scope: "admin", lane: queryRoute, handle: (*routeRuntime).handleCompletion},
		jsonRoute[api.HandoffComplete](envRoute{pattern: "handoff/complete", method: "POST", scope: "admin", kind: "handoff complete", summary: fixedSummary("record that a move finished")}, (*routeRuntime).handleComplete),
		jsonRoute[api.HandoffDone](envRoute{pattern: "handoff/apps/{app}/done", method: "POST", scope: "admin", kind: "handoff done", summary: fixedSummary("mark an app of a move started")}, (*routeRuntime).handleAppDone),
		jsonRoute[api.HandoffAttempt](envRoute{pattern: "handoff/apps/{app}/reset", method: "POST", scope: "admin", kind: "handoff reset", summary: fixedSummary("take back an app's start in a move")}, (*routeRuntime).handleAppReset),
		jsonRoute[api.HandoffAttempt](envRoute{pattern: "handoff/resume", method: "POST", scope: "admin", kind: "handoff resume", summary: fixedSummary("give up a stopped move")}, (*routeRuntime).handleResume),
		jsonRoute[api.HandoffAttempt](envRoute{pattern: "handoff/discard", method: "POST", scope: "admin", kind: "handoff discard", summary: fixedSummary("discard what a move imported")}, (*routeRuntime).handleDiscard),
		jsonRoute[session.Request](envRoute{pattern: "sessions", method: "POST", scope: "admin", lane: sessionRoute}, (*routeRuntime).serveSession),
		{pattern: "alerts/test", method: "POST", scope: "deploy", kind: "alerts test", summary: summarizeKind, handle: (*routeRuntime).handleAlertsTest},

		// For other methods on the collection, the expected method is POST.
		{pattern: "tokens", method: "GET", scope: "admin", handle: (*routeRuntime).handleTokens},
		jsonRoute[api.TokenCreateRequest](envRoute{pattern: "tokens", method: "POST", scope: "admin"}, (*routeRuntime).handleTokenCreate),
		jsonRoute[api.DryRunRequest](envRoute{pattern: "tokens/{name}", method: "DELETE", scope: "admin", optionalBody: true}, (*routeRuntime).handleTokenRevoke),

		{pattern: "approvals", method: "GET", scope: "read", lane: approvalRoute, handle: (*routeRuntime).handleApprovals},
		{pattern: "approvals/{id}/approve", method: "POST", scope: "admin", lane: approvalRoute, handle: (*routeRuntime).handleApprove},
		jsonRoute[api.RejectRequest](envRoute{pattern: "approvals/{id}/reject", method: "POST", scope: "admin", lane: approvalRoute, optionalBody: true}, (*routeRuntime).handleReject),

		{pattern: "agent", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleAgent},
		{pattern: "cluster/environments", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleHostedEnvironments},
		{pattern: "apps", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleApps},
		{pattern: "apps/{app}", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleApp},
		{pattern: "apps/{app}/logs", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleAppLogs},
		{pattern: "df", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleDF},
		// A Docker read: the read lane bounds it with readTimeout through call.readCtx.
		{pattern: "servers", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleServers},
		{pattern: "doctor", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleDoctor},
		{pattern: "stats", method: "GET", scope: "read", lane: legacyReadRoute, handle: (*routeRuntime).handleStats},
	}
}

// findEnvRoute prefers an exact method match, falling back to the last matching path for wrong methods.
func findEnvRoute(rest []string, method string, changesOnly bool) *envRoute {
	var fallback *envRoute
	for i := range envRoutes {
		row := &envRoutes[i]
		if changesOnly && row.kind == "" || !matchesRoute(row.pattern, rest) {
			continue
		}
		if row.method == method {
			return row
		}
		fallback = row
	}
	return fallback
}

func matchesRoute(pattern string, rest []string) bool {
	i := 0
	for segment := range strings.SplitSeq(pattern, "/") {
		if i == len(rest) {
			return false
		}
		if segment != rest[i] && (!strings.HasPrefix(segment, "{") || !strings.HasSuffix(segment, "}")) {
			return false
		}
		i++
	}
	return i == len(rest)
}

type summaryBody struct {
	App, Version, KeepDigest, Role, Name, Key, Into, Service string
	CloudflareAction                                         string
	KeepVersion, Volumes                                     bool
	Replicas, CurrentReplicas                                *int
	TargetRelease                                            int64
	HasCommand                                               bool
	SecretCount                                              int
}

// shownRest is rest as a held change may show it, with redact applied to every parameter of the route. A route with
// describeTarget looks its target up only when it runs, so a target that no manifest could declare is not shown at all.
func shownRest(rest []string, method string, redact func(string) string) []string {
	row := findEnvRoute(rest, method, true)
	if row == nil {
		return rest
	}
	shown := slices.Clone(rest)
	for i, segment := range strings.Split(row.pattern, "/") {
		switch {
		case !strings.HasPrefix(segment, "{"):
		case row.describeTarget && !manifest.ValidIdentifier(rest[i]):
			shown[i] = "[invalid name]"
		default:
			shown[i] = redact(rest[i])
		}
	}
	return shown
}

// summarize is the one line that says what a held request does. redact hides the secret values in every text the line takes
// from the request, before the line cuts it: what is left of a cut value no longer matches.
func summarize(rest []string, method string, body []byte, redact func(string) string) string {
	row := findEnvRoute(rest, method, true)
	if row == nil {
		return "change"
	}
	var b summaryBody
	switch row.body {
	case reflect.TypeFor[api.DeployRequest]():
		var r api.DeployRequest
		_ = json.Unmarshal(body, &r) //nolint:errcheck // The route validates the body; this decode only builds a summary.
		b.App, b.Version, b.KeepDigest, b.Role = r.App, r.Version, r.KeepDigest, r.Role
		b.KeepVersion, b.Volumes, b.Replicas, b.TargetRelease = r.KeepVersion, r.Volumes, r.Replicas, r.TargetRelease
		b.Service, b.CurrentReplicas = r.Service, r.CurrentReplicas
	case reflect.TypeFor[api.RestoreRequest]():
		var r api.RestoreRequest
		_ = json.Unmarshal(body, &r) //nolint:errcheck // The route validates the body; this decode only builds a summary.
		b.App, b.Key, b.Into, b.HasCommand = r.App, r.Key, r.Into, len(r.Command) > 0
		if r.Role != nil {
			b.Role = *r.Role
		}
		if r.Service != nil {
			b.Service = *r.Service
		}
	case reflect.TypeFor[api.SecretRequest]():
		var r api.SecretRequest
		_ = json.Unmarshal(body, &r) //nolint:errcheck // The route validates the body; this decode only builds a summary.
		if r.Name != nil {
			b.Name = *r.Name
		}
		if r.Cloudflare != nil {
			b.CloudflareAction = r.Cloudflare.Action
		}
	case reflect.TypeFor[api.SecretGenerate]():
		var r api.SecretGenerate
		_ = json.Unmarshal(body, &r) //nolint:errcheck // The route validates the body; this decode only builds a summary.
		b.Name = r.Name
	case reflect.TypeFor[api.SecretImport]():
		var r api.SecretImport
		_ = json.Unmarshal(body, &r) //nolint:errcheck // The route validates the body; this decode only builds a summary.
		b.SecretCount = len(r.Secrets)
	}
	fields := reflect.ValueOf(&b).Elem()
	for i := range fields.NumField() {
		if field := fields.Field(i); field.Kind() == reflect.String {
			field.SetString(redact(field.String()))
		}
	}
	return row.summary(row.kind, shownRest(rest, method, redact), b)
}

func summarizeKind(kind string, _ []string, _ summaryBody) string {
	return kind
}

func summarizeTarget(kind string, rest []string, b summaryBody) string {
	if b.CloudflareAction != "" {
		return strings.TrimSpace("cloudflare credential " + cleanText(b.CloudflareAction, 40) + " " + cleanText(rest[1], 80))
	}
	return kind + " " + cleanText(rest[1], 80)
}

func summarizeName(kind string, _ []string, b summaryBody) string {
	if b.CloudflareAction != "" {
		return strings.TrimSpace("cloudflare credential " + cleanText(b.CloudflareAction, 40) + " " + cleanText(b.Name, 80))
	}
	return kind + " " + cleanText(b.Name, 80)
}

func summarizeApp(kind string, _ []string, b summaryBody) string {
	return kind + " " + b.appWithRole()
}

func (b summaryBody) appWithRole() string {
	app := cleanText(b.App, 80)
	if b.Role != "" {
		app += "/" + cleanText(b.Role, 40)
	}
	return app
}

func summarizeDeploy(_ string, _ []string, b summaryBody) string {
	if b.KeepVersion && b.Version == "" {
		if b.KeepDigest != "" {
			return "deploy " + cleanText(b.App, 80) + " (keeps " + cleanText(deploy.ShortDigest(b.KeepDigest), 80) + ")"
		}
		return "deploy " + cleanText(b.App, 80) + " (keeps the current version)"
	}
	return strings.TrimSpace("deploy " + cleanText(b.App, 80) + " " + cleanText(deploy.ShortDigest(b.Version), 80))
}

func summarizeRollback(_ string, _ []string, b summaryBody) string {
	if b.TargetRelease > 0 {
		return "rollback " + cleanText(b.App, 80) + " to release " + strconv.FormatInt(b.TargetRelease, 10)
	}
	return "rollback " + cleanText(b.App, 80)
}

func summarizeScale(_ string, _ []string, b summaryBody) string {
	summary := "scale " + b.appWithRole()
	if b.CurrentReplicas != nil {
		summary += " from " + strconv.Itoa(*b.CurrentReplicas)
	}
	if b.Replicas != nil {
		summary += " to " + strconv.Itoa(*b.Replicas)
	}
	return summary
}

func summarizeExec(_ string, _ []string, b summaryBody) string {
	if b.Service != "" {
		return "exec " + cleanText(b.App, 80) + "/" + cleanText(b.Service, 40)
	}
	return "exec " + b.appWithRole()
}

func summarizeRemove(_ string, _ []string, b summaryBody) string {
	if b.Volumes {
		return "remove " + cleanText(b.App, 80) + " and its volumes"
	}
	return "remove " + cleanText(b.App, 80)
}

func summarizeRestore(_ string, _ []string, b summaryBody) string {
	if b.HasCommand {
		// Command arguments may hold a secret.
		service := ""
		if b.Service != "" {
			service = "/" + cleanText(b.Service, 40)
		}
		return "restore " + cleanText(b.Key, 100) + " into a command on " + b.appWithRole() + service
	}
	return "restore " + cleanText(b.Key, 100) + " into " + cleanText(b.Into, 60)
}

func summarizeImport(_ string, _ []string, b summaryBody) string {
	if b.SecretCount == 1 {
		return "secret import 1 secret"
	}
	return "secret import " + strconv.Itoa(b.SecretCount) + " secrets"
}

func fixedSummary(text string) func(string, []string, summaryBody) string {
	return func(string, []string, summaryBody) string { return text }
}
