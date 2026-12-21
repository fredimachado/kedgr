package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/metrics"
	"kedgr/internal/reason"
	"kedgr/internal/state"
	"kedgr/internal/telemetry"
)

func OpenDeployment(c Config, e *engine.Engine) (*deploy.Controller, error) {
	if c.StateDir == "" && c.KeyFile == "" {
		return nil, nil
	}
	s, err := state.Open(c.StateDir, c.KeyFile, c.Environment)
	if err != nil {
		return nil, err
	}
	controller := &deploy.Controller{Store: s, Environment: c.Environment, Project: c.Project, Protected: c.Protected, CloudflareURL: c.CloudflareAPIURL, StateDir: c.StateDir}
	// One Compose, the configured one, runs every Compose command on the agent's server: the controller's and the
	// engine's in-process Host's alike (4d).
	compose := engine.Compose{Command: c.composeCommand(), Host: dockerHost(c.DockerSocket)}
	controller.Compose = compose
	if e != nil {
		controller.Engine = e.Cluster()
		e.Hosts().UseCompose(compose)
		controller.Hosts = deploy.EngineHosts(e.Hosts())
	}
	return controller, nil
}
func HandlerWithRuntime(c Config, e *engine.Engine, col *metrics.Collector, d *deploy.Controller) http.Handler {
	return NewDeploymentHandler(c, e, col, d)
}
func NewDeploymentHandler(c Config, e *engine.Engine, col *metrics.Collector, d *deploy.Controller) http.Handler {
	return NewDeploymentHandlerWithTelemetry(c, e, col, d, nil)
}

// NewDeploymentHandlerWithTelemetry is NewDeploymentHandler for an agent that exports telemetry, so that the doctor reports
// the export. tel may be nil.
func NewDeploymentHandlerWithTelemetry(c Config, e *engine.Engine, col *metrics.Collector, d *deploy.Controller, tel *telemetry.Exporter) http.Handler {
	return NewDeploymentHandlerWithJobs(c, e, col, d, tel, nil)
}

// NewDeploymentHandlerWithJobs is NewDeploymentHandlerWithTelemetry for an agent that runs jobs on demand. sched may be
// nil, in which case a request to run a job is refused as unavailable.
func NewDeploymentHandlerWithJobs(c Config, e *engine.Engine, col *metrics.Collector, d *deploy.Controller, tel *telemetry.Exporter, sched *jobs.Scheduler) http.Handler {
	return NewDeploymentHandlerWithBackups(c, e, col, d, tel, sched, nil)
}

// NewDeploymentHandlerWithBackups is NewDeploymentHandlerWithJobs for an agent that backs up volumes. backups may be nil, in
// which case the backup routes answer that backups are unavailable.
func NewDeploymentHandlerWithBackups(c Config, e *engine.Engine, col *metrics.Collector, d *deploy.Controller, tel *telemetry.Exporter, sched *jobs.Scheduler, backups *Backups) http.Handler {
	return newDeploymentHandler(c, e, col, d, tel, sched, backups, newLimits(), nil, nil, nil)
}

// newDeploymentHandler is NewDeploymentHandlerWithBackups with the stream limits of the hosted environment the handler serves,
// and the transfers its runtime closes and joins at shutdown. A nil transfers is a set of the handler's own.
func newDeploymentHandler(c Config, e *engine.Engine, col *metrics.Collector, d *deploy.Controller, tel *telemetry.Exporter, sched *jobs.Scheduler, backups *Backups, lim *limits, keep func() func(map[string]string) bool, transfers *transferSet, remote map[string]*metrics.Collector) http.Handler {
	tokens := newTokenSource(c, storeOf(d))
	gate := &approvalGate{c: c, d: d, tokens: tokens}
	if transfers == nil {
		transfers = newTransferSet()
	}
	rt := &routeRuntime{c: c, e: e, collector: col, remote: remote, d: d, tel: tel, sched: sched, backups: backups,
		lim: lim, keep: keep, tokens: tokens, gate: gate, transfers: transfers}
	gate.serve = rt.serveOrdinary
	// The handler sees the path after the environment, as mount gives it.
	return serveAPI(c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := restOf(r.URL.Path)
		row := findEnvRoute(rest, r.Method, false)
		if row == nil || row.lane == legacyReadRoute {
			rt.serveRead(routeCall{w: w, r: r, rest: rest, row: row})
			return
		}
		required, method := row.scope, row.method
		w.Header().Set("Content-Type", "application/json")
		actor, scope, status := callerOf(tokens, r, recordsUse(row))
		if status != http.StatusOK {
			refuseToken(w, status)
			return
		}
		// An agent token never makes or revokes a token, whatever its scope, so an AI agent cannot mint access. The refusal comes
		// before the scope and the hold: the request is never held for a person to approve, and it is refused on an unprotected
		// environment too.
		if rest[0] == "tokens" && r.Method != "GET" && actor.Agent {
			writeError(w, 403, "forbidden", "an agent token cannot manage tokens")
			return
		}
		// Moving the environment, or reading what a move would carry, is a person's: an agent token is refused before the
		// scope and the hold, never held for approval.
		if rest[0] == "handoff" && actor.Agent {
			writeError(w, 403, "forbidden", "an agent token cannot move the environment")
			return
		}
		if row.pattern == "cluster/checks/public_ports/accept" && actor.Agent {
			writeError(w, 403, "forbidden", "an agent token cannot accept public ports")
			return
		}
		if !scopeAllows(scope, required) {
			writeError(w, 403, "forbidden", "forbidden")
			return
		}
		if r.Method != method {
			writeError(w, 405, "method_not_allowed", "method not allowed")
			return
		}
		// The run query is checked on the request the client sent, before the approval gate can hold it: a held request is
		// planned and replayed without its query.
		run, err := parseRunLease(r.URL.RawQuery, row)
		if err != nil {
			writeError(w, 400, "bad_request", "invalid request")
			return
		}
		if rest[0] == "images" && actor.Agent {
			writeError(w, 403, "forbidden", "forbidden")
			return
		}
		if d == nil || d.Store == nil {
			writeError(w, 503, "state_unavailable", "state unavailable")
			return
		}
		// A closed move answers every change but the move's own routes.
		if r.Method != "GET" && row.lane != queryRoute && rest[0] != "handoff" {
			if refusal := closedRefusal(r.Context(), d.Store); refusal != nil {
				writeAPIError(w, refusal)
				return
			}
		}
		call := routeCall{w: w, r: r, actor: actor, scope: scope, rest: rest, row: row, run: run}
		if row.lane == approvalRoute || row.lane == sessionRoute || row.lane == queryRoute {
			row.handle(rt, call)
			return
		}
		// The state key is a person's to replace, on any environment: an agent token is refused, never held for approval.
		if actor.Agent && rest[0] == "key" {
			writeError(w, 403, "forbidden", "an agent token cannot rotate the state key")
			return
		}
		// An agent token on a protected environment does not change it: the request is held until a person approves it.
		if actor.Agent && method != "GET" && gate.hold(w, r, actor, rest) {
			return
		}
		row.handle(rt, call)
	}))
}

// serveOrdinary resolves a route again when the approval gate plans or replays a request.
func (rt *routeRuntime) serveOrdinary(w http.ResponseWriter, r *http.Request, actor deploy.Actor, rest []string) {
	row := findEnvRoute(rest, r.Method, false)
	if row == nil || row.method != r.Method || row.lane != ordinaryRoute {
		writeError(w, 501, "unavailable", "operation unavailable")
		return
	}
	row.handle(rt, routeCall{w: w, r: r, actor: actor, rest: rest, row: row})
}

func (rt *routeRuntime) handleAcceptPublicPorts(call routeCall, read readRouteBody[api.AcceptPublicPortsRequest]) {
	w, r := call.w, call.r
	if _, err := read(); err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	ctx := r.Context()
	if refusedByHandoff(w, rt.d.Store.Gate(ctx)) {
		return
	}
	outcome := "failed"
	defer func() {
		recordRouteAudit(ctx, rt.d.Store, call.stateActor(), "checks_accept_public_ports", outcome, "checks_accept_public_ports")
	}()
	if rt.c.acceptPublicPorts == nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	result, err := rt.c.acceptPublicPorts(ctx)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	outcome = "succeeded"
	writeReadResult(w, result, nil)
}

func (rt *routeRuntime) handleLockStatus(call routeCall) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	l, err := d.Store.Lock(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		json.NewEncoder(w).Encode(api.LockStatus{Locked: false}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	if err != nil {
		operationError(w, err)
		return
	}
	status := api.LockStatus{Acquired: &l.Acquired, Holder: &l.Holder, Locked: true, OperationID: &l.OperationID, Reason: &l.Reason}
	if l.Run != nil {
		status.Run = &api.LockRun{Apps: l.Run.Apps, Done: l.Run.Done}
	}
	json.NewEncoder(w).Encode(status) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleLockAcquire(call routeCall, read readRouteBody[api.LockRequest]) {
	rt.changeLock(call, read, false, func(req api.LockRequest) error {
		return rt.d.Store.AcquireManual(call.r.Context(), call.stateActor(), call.actor.Name, req.Message)
	})
}

func (rt *routeRuntime) handleLockRelease(call routeCall, read readRouteBody[api.LockRequest]) {
	rt.changeLock(call, read, true, func(req api.LockRequest) error {
		ctx, actor := call.r.Context(), call.stateActor()
		switch {
		case req.Lease != "":
			return rt.d.Store.ReleaseLease(ctx, actor, req.Lease)
		case call.actor.Admin:
			// An admin's release is the override: it also ends another actor's idle run lease.
			return rt.d.Store.ReleaseIdle(ctx, actor)
		default:
			return rt.d.Store.ReleaseManual(ctx, actor)
		}
	})
}

// changeLock serves lock acquire and lock release. Only a release may name a run lease.
func (rt *routeRuntime) changeLock(call routeCall, read readRouteBody[api.LockRequest], takesLease bool, change func(api.LockRequest) error) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	req, err := read()
	if err != nil || (req.Lease != "" && (!takesLease || !api.ValidLease(req.Lease))) {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if req.DryRun {
		_, lockErr := d.Store.Lock(ctx)
		if lockErr != nil && !errors.Is(lockErr, sql.ErrNoRows) {
			operationError(w, lockErr)
			return
		}
		plan := api.LockPlan{Action: call.row.kind, CurrentlyLocked: lockErr == nil, Message: req.Message}
		json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	err = change(req)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.OK{OK: true}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleSecretList(call routeCall) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	rows, err := d.Store.Secrets(ctx)
	if err != nil {
		operationError(w, err)
		return
	}
	out := make([]api.SecretInfo, 0, len(rows))
	for _, v := range rows {
		out = append(out, api.SecretInfo{Name: v.Name, Registry: v.Registry})
	}
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleSecretSet(call routeCall, read readRouteBody[api.SecretRequest]) {
	rt.changeSecret(call, read, false)
}

func (rt *routeRuntime) handleSecretDelete(call routeCall, read readRouteBody[api.SecretRequest]) {
	rt.changeSecret(call, read, true)
}

func (rt *routeRuntime) changeSecret(call routeCall, read readRouteBody[api.SecretRequest], deleting bool) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	sa := call.stateActor()
	wire, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if wire.Cloudflare != nil {
		rt.changeCloudflareSecret(call, wire, deleting)
		return
	}
	var req struct {
		DryRun                bool
		Name, Registry, Value string
	}
	if wire.DryRun != nil {
		req.DryRun = *wire.DryRun
	}
	if wire.Name != nil {
		req.Name = *wire.Name
	}
	if wire.Registry != nil {
		req.Registry = *wire.Registry
	}
	if wire.Value != nil {
		req.Value = *wire.Value
	}
	if deleting {
		req.Name = call.rest[1]
	}
	if req.Name == "" {
		writeError(w, 400, "bad_request", "name required")
		return
	}
	if req.Name == manifest.TunnelTokenSecret {
		writeError(w, 400, "bad_request", manifest.TunnelTokenSecret+" is reserved for managed ingress")
		return
	}
	// A set that names no registry keeps the one the stored secret has, so rotating a registry password does not turn
	// it into a plain secret.
	exists := false
	if req.DryRun || (!deleting && req.Registry == "") {
		stored, listErr := d.Store.Secrets(ctx)
		if listErr != nil {
			operationError(w, listErr)
			return
		}
		for _, info := range stored {
			if info.Name == req.Name {
				exists = true
				if !deleting && req.Registry == "" {
					req.Registry = info.Registry
				}
			}
		}
	}
	if req.DryRun {
		if cred, credErr := d.Store.CloudflareCredential(ctx); credErr != nil {
			operationError(w, credErr)
			return
		} else if cred.SecretName == req.Name && (cred.Current != nil || cred.Previous != nil) {
			operationError(w, state.CloudflareSecretError{Name: req.Name})
			return
		}
		plan := api.SecretPlan{Action: call.row.kind, Name: req.Name, Exists: exists}
		if !deleting {
			plan.Registry = &req.Registry
			if req.Registry != "" {
				if names, listErr := d.RegistryServices(ctx, req.Registry); listErr != nil {
					plan.ServicesError = listErr.Error()
				} else {
					services := append([]string{}, names...)
					plan.Services = &services
				}
			}
		}
		json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	if deleting {
		err = d.Store.DeleteSecret(ctx, sa, req.Name)
	} else {
		err = d.Store.PutSecret(ctx, sa, state.SecretInfo{Name: req.Name, Registry: req.Registry}, []byte(req.Value))
	}
	if err != nil {
		operationError(w, err)
		return
	}
	if deleting || req.Registry == "" {
		json.NewEncoder(w).Encode(api.SecretSetResult{OK: true}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	// A registry password: Swarm keeps its own copy with each service that pulls from the registry.
	answer := api.SecretSetResult{OK: true, Registry: req.Registry}
	refreshed, refreshErr := d.RefreshRegistryAuth(ctx, req.Registry)
	outcome := "succeeded"
	if refreshErr != nil {
		answer.ServicesError = refreshErr.Error()
		outcome = "failed"
	} else {
		services := append([]api.RegistryRefresh{}, refreshed...)
		answer.Services = &services
		for _, s := range refreshed {
			if !s.Updated {
				outcome = "failed"
			}
		}
	}
	if refreshErr != nil || len(refreshed) > 0 {
		recordRouteAudit(ctx, d.Store, sa, "registry_auth_refresh:"+req.Registry, outcome, "registry_auth_refresh")
	}
	json.NewEncoder(w).Encode(answer) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleChecks(call routeCall) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	rows, err := d.Store.Checks(ctx)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	out := make([]api.CheckState, 0, len(rows))
	for _, row := range rows {
		out = append(out, api.CheckState{Name: row.Name, State: row.State, Detail: row.Detail, Since: row.Since})
	}
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleClusterChecks(call routeCall) {
	w := call.w
	if rt.c.clusterCheckRows == nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	rows, err := rt.c.clusterCheckRows(call.r.Context())
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	json.NewEncoder(w).Encode(rows) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleAlertsTest(call routeCall) {
	w, ctx, c, d := call.w, call.r.Context(), rt.c, rt.d
	sa := call.stateActor()
	results, sendErr := sendTestAlert(ctx, c, d.Store)
	outcome := "succeeded"
	if sendErr != nil {
		outcome = "failed"
	}
	for _, res := range results {
		if !res.OK {
			outcome = "failed"
		}
	}
	if err := d.Store.RecordAudit(ctx, sa, "alerts_test", outcome); err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	if sendErr != nil {
		alertError(w, sendErr)
		return
	}
	json.NewEncoder(w).Encode(api.AlertTestResult{Channels: results}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleAdmission(call routeCall, read readRouteBody[api.DeployRequest]) {
	w := call.w
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	req.Kind = call.row.kind
	if adminOptions(req) && !call.actor.Admin {
		writeError(w, 403, "forbidden", "forbidden")
		return
	}
	rt.planOrAdmit(call, req)
}

func (rt *routeRuntime) handleApply(call routeCall, read readRouteBody[api.ApplyRequest]) {
	w := call.w
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	result, err := rt.d.ApplySettings(call.r.Context(), call.actor, req)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(result) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleRestore(call routeCall, read readRouteBody[api.RestoreRequest]) {
	w := call.w
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	req := api.DeployRequest{Kind: "restore", RestoreKey: body.Key, RestoreInto: body.Into, App: body.App,
		Command: body.Command, DryRun: body.DryRun, RequestID: body.RequestID}
	if body.Service != nil {
		req.Service = *body.Service
	}
	if body.Role != nil {
		req.Role = *body.Role
	}
	if body.Timeout != nil {
		req.Timeout = *body.Timeout
	}
	if !req.DryRun && req.RequestID == "" {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			writeError(w, 503, "unavailable", "operation unavailable")
			return
		}
		req.RequestID = hex.EncodeToString(random[:])
	}
	rt.planOrAdmit(call, req)
}

func (rt *routeRuntime) handleIngressApply(call routeCall, read readRouteBody[api.DeployRequest]) {
	w := call.w
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	req.Kind = "ingress"
	req.App = manifest.ConnectorAppName
	if req.ReplaceExisting && !call.actor.Admin {
		writeError(w, 403, "forbidden", "forbidden")
		return
	}
	rt.planOrAdmit(call, req)
}

func (rt *routeRuntime) handleIngressStatus(call routeCall) {
	status, err := rt.d.IngressStatus(call.r.Context())
	if err != nil {
		writeError(call.w, 503, "unavailable", "ingress status unavailable")
		return
	}
	json.NewEncoder(call.w).Encode(status) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) planOrAdmit(call routeCall, body api.DeployRequest) {
	req := deploy.Request{DeployRequest: body}.InRun(call.run)
	w, r, actor := call.w, call.r, call.actor
	ctx := r.Context()
	if req.DryRun {
		plan, err := rt.d.Plan(ctx, actor, req)
		if err != nil {
			operationError(w, err)
			return
		}
		if req.Kind == "deploy" && !planning(r) && r.URL.Query().Get("diff") == "fields" {
			writeDeployFieldPreview(w, plan)
			return
		}
		json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	op, _, err := rt.d.Admit(ctx, actor, req)
	if err != nil {
		operationError(w, err)
		return
	}
	rt.writeAccepted(call, op)
}

// writeAccepted answers an admitted operation with its events URL.
func (rt *routeRuntime) writeAccepted(call routeCall, op state.Operation) {
	w := call.w
	path := apiPrefix(rt.c) + "operations/" + op.ID + "/events"
	// A resent admission names its lease too, as Admit answers it with the operation it admitted first.
	accepted := api.OperationAccepted{OperationID: op.ID, EventsURL: path, Lease: call.run.LeaseOf(op.ID)}
	w.Header().Set("Location", path)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(accepted) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleOperation(call routeCall) {
	w, ctx, id := call.w, call.r.Context(), call.rest[1]
	d := rt.d
	op, err := d.Store.Operation(ctx, id)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(publicOperation(op)) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleRequestOperation answers the operation the caller's own token admitted under a request id. Another actor's operation
// answers as unknown, as AdmissionForRequest refuses it, so a guessed id reveals nothing.
func (rt *routeRuntime) handleRequestOperation(call routeCall) {
	w, ctx, id := call.w, call.r.Context(), call.rest[1]
	if !api.ValidRequestID(id) {
		writeError(w, 400, "bad_request", "invalid request id")
		return
	}
	op, err := rt.d.Store.OperationForRequest(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && op.ActorID != call.actor.ID {
		writeError(w, 404, "not_found", "operation not found")
		return
	}
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(publicOperation(op)) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleOutput(call routeCall) {
	w, ctx, id := call.w, call.r.Context(), call.rest[1]
	d := rt.d
	op, err := d.Store.Operation(ctx, id)
	if err != nil {
		operationError(w, err)
		return
	}
	if op.Kind != "exec" && op.Kind != "run" {
		writeError(w, 404, "not_found", "not found")
		return
	}
	intents, err := d.Store.Intents(ctx, op.ID)
	if err != nil {
		operationError(w, err)
		return
	}
	for _, i := range intents {
		if i.Kind == "exec" && i.Phase == "finished" {
			var output api.OperationOutput
			if json.Unmarshal(i.Receipt, &output) != nil {
				writeError(w, 503, "unavailable", "output unavailable")
				return
			}
			json.NewEncoder(w).Encode(output) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
			return
		}
	}
	writeError(w, 404, "not_found", "output unavailable")
}

func (rt *routeRuntime) handleDiagnostics(call routeCall) {
	w, ctx, id := call.w, call.r.Context(), call.rest[1]
	d := rt.d
	op, err := d.Store.Operation(ctx, id)
	if err != nil {
		operationError(w, err)
		return
	}
	items, err := d.Store.Diagnostics(ctx, op.ID)
	if err != nil {
		writeError(w, 503, "unavailable", "diagnostics unavailable")
		return
	}
	if len(items) == 0 && op.State != "failed" {
		writeError(w, 404, "not_found", "no diagnostics for this operation")
		return
	}
	if items == nil {
		items = []json.RawMessage{}
	}
	json.NewEncoder(w).Encode(api.Diagnostics{OperationID: op.ID, Reason: publicOperationReason(op), Diagnostics: items}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleResolve(call routeCall, read readRouteBody[api.ResolveRequest]) {
	w, ctx, id := call.w, call.r.Context(), call.rest[1]
	d, actor := rt.d, call.actor
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !validReason(req.Reason) {
		writeError(w, 400, "bad_request", "reason required")
		return
	}
	report, err := d.ResolveRecovery(ctx, actor, id, req.Reason, req.DryRun)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(report) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleStatefulClear removes an app's stateful designation, so a later deploy may drop stateful: true or change the
// app's kind. A dry run reports whether the app is designated and changes nothing.
func (rt *routeRuntime) handleStatefulClear(call routeCall, read readRouteBody[api.DryRunRequest]) {
	w, ctx, app := call.w, call.r.Context(), call.rest[1]
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !manifest.ValidAppName(app) {
		writeError(w, 400, "bad_request", "invalid app name")
		return
	}
	answer := api.StatefulClear{App: app}
	if req.DryRun {
		answer.Designated, err = rt.d.Store.IsStateful(ctx, app)
	} else {
		answer.Cleared, err = rt.d.Store.ClearStateful(ctx, call.stateActor(), app)
		answer.Designated = answer.Cleared
	}
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(answer) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleCancel(call routeCall, read readRouteBody[api.DryRunRequest]) {
	w, ctx, id := call.w, call.r.Context(), call.rest[1]
	d, actor := rt.d, call.actor
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	plan, err := d.Cancel(ctx, actor, id, req.DryRun)
	var refused deploy.CancelRefused
	if errors.As(err, &refused) {
		writeError(w, 409, "cancel_refused", string(refused))
		return
	}
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleEvents(call routeCall) {
	streamOperation(call.w, call.r, rt.d.Store, call.rest[1], rt.lim)
}

func (rt *routeRuntime) handleWait(call routeCall) {
	w, r, app := call.w, call.r, call.rest[1]
	timeout := 2 * time.Minute
	if raw := r.URL.Query().Get("timeout"); raw != "" {
		var err error
		timeout, err = time.ParseDuration(raw)
		if err != nil || timeout <= 0 || timeout > 10*time.Minute {
			writeError(w, 400, "bad_request", "invalid wait timeout")
			return
		}
	}
	waitCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if err := rt.d.Wait(waitCtx, app, r.URL.Query().Get("role")); err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.WaitResult{Status: "healthy"}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleApplied(call routeCall) {
	w, ctx, app := call.w, call.r.Context(), call.rest[1]
	d := rt.d
	// The release the app runs now: kedgr deploy asks before it deploys an app that keeps its version.
	release, err := d.Store.Applied(ctx, app)
	if errors.Is(err, sql.ErrNoRows) {
		// A distinct code, so a client never takes the 404 of an agent without this route for an app that was never deployed.
		writeError(w, 404, "not_deployed", "app is not deployed")
		return
	}
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.AppliedRelease{ID: release.ID, Digest: release.Digest, Tag: release.Tag}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleHistoryDiff(call routeCall) {
	w, r, app := call.w, call.r, call.rest[1]
	// What release `release` of the app changes compared with release `base`, or with the release before it.
	id, base, ok := historyDiffIDs(r.URL.Query())
	if !ok {
		writeError(w, 400, "bad_request", "release and base must be release numbers")
		return
	}
	diff, err := rt.d.DiffReleases(r.Context(), app, id, base)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(diff) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleHistory(call routeCall) {
	w, ctx, app := call.w, call.r.Context(), call.rest[1]
	d := rt.d
	rows, err := d.Store.History(ctx, app)
	if err != nil {
		operationError(w, err)
		return
	}
	out := make([]api.HistoryEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, publicRelease(r))
	}
	failures, err := d.Store.DeployHistory(ctx, app)
	if err != nil {
		operationError(w, err)
		return
	}
	for _, op := range failures {
		reason := safeReason(op.Reason)
		if reason == "" && op.State == "failed" {
			// Legacy history rows omit Err; fetch it only when a public reason is missing.
			stored, err := d.Store.Operation(ctx, op.OperationID)
			if err != nil {
				operationError(w, err)
				return
			}
			reason = publicOperationReason(stored)
		}
		row := api.HistoryEntry{OperationID: op.OperationID, Kind: op.Kind, App: op.App, Commit: op.Commit, State: op.State, Created: op.Started, Tag: op.Tag, Reason: reason, Modified: op.Modified, SchemaBefore: op.SchemaBefore, SchemaAfter: op.SchemaAfter}
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleAudit(call routeCall) {
	w, ctx := call.w, call.r.Context()
	d := rt.d
	rows, err := d.Store.AuditLog(ctx, 100)
	if err != nil {
		operationError(w, err)
		return
	}
	out := make([]api.AuditEntry, 0, len(rows))
	for _, a := range rows {
		out = append(out, api.AuditEntry{OperationID: a.OperationID, ActorID: a.ActorID, ActorName: a.ActorName, Remote: a.Remote, Action: a.Action, Outcome: a.Outcome, Time: a.Time, Tag: a.Tag})
	}
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func publicRelease(r state.Release) api.HistoryEntry {
	return api.HistoryEntry{ID: r.ID, App: r.App, Digest: r.Digest, Commit: r.Commit, Created: r.Created, OperationID: r.OperationID, Tag: r.Tag, Modified: r.Modified, SchemaBefore: r.SchemaBefore, SchemaAfter: r.SchemaAfter}
}

// historyDiffIDs reads the release numbers of a history diff: release is required, base is optional and means the release
// before it when it is left out.
func historyDiffIDs(q url.Values) (id, base int64, ok bool) {
	id, err := strconv.ParseInt(q.Get("release"), 10, 64)
	if err != nil || id < 1 {
		return 0, 0, false
	}
	if raw := q.Get("base"); raw != "" {
		if base, err = strconv.ParseInt(raw, 10, 64); err != nil || base < 1 {
			return 0, 0, false
		}
	}
	return id, base, true
}

// routeScope is the route table of the deployment API. rest is the path after the environment. It returns the scope the
// route needs and the one HTTP method it takes. ok is false for a path that is not one of these routes. Every route whose
// method is not GET changes something, except a queryRoute row, which only answers about a change.
func routeScope(rest []string, httpMethod string) (required, method string, ok bool) {
	row := findEnvRoute(rest, httpMethod, false)
	if row == nil || row.lane == legacyReadRoute {
		return "", "", false
	}
	return row.scope, row.method, true
}

// authenticate finds the token a request carries and the actor it stands for, and records the token's use. status is as
// tokenSource.identify gives it: 200 when the request is authenticated.
func authenticate(tokens *tokenSource, r *http.Request) (actor deploy.Actor, scope string, status int) {
	return callerOf(tokens, r, true)
}

// callerOf finds the token a request carries and the actor it stands for. record is false for a route that must change
// nothing, which verifies the token without recording its use.
func callerOf(tokens *tokenSource, r *http.Request, record bool) (actor deploy.Actor, scope string, status int) {
	var token tokenEntry
	if record {
		token, status = tokens.identify(r)
	} else {
		token, _, status = tokens.verify(r)
	}
	if status != http.StatusOK {
		return deploy.Actor{}, "", status
	}
	sum, _ := token.sum()
	return tokenActor(token.Token, sum, r.RemoteAddr), token.Scope, http.StatusOK
}

// recordsUse reports whether a request to row records its token's use. Only a query route does not: it changes nothing,
// token_use included.
func recordsUse(row *envRoute) bool { return row == nil || row.lane != queryRoute }

// tokenActor is the actor a token stands for. sum is the SHA-256 of the token's value, which is also its digest. The actor's
// ID is a fingerprint of the digest, so the ID never reveals what verifies the token.
func tokenActor(t Token, sum [32]byte, remote string) deploy.Actor {
	id := tokenID(sum)
	name := t.Name
	if name == "" {
		name = "token:" + id[:12]
	}
	return deploy.Actor{ID: id, Name: name, Remote: remote, Admin: t.Scope == "admin", Agent: t.Agent}
}

func (rt *routeRuntime) handleSecretImport(call routeCall, read readRouteBody[api.SecretImport]) {
	serveSecretImport(call.w, call.r, rt.d, call.stateActor(), read)
}

// serveSecretImport answers POST secrets/import. A dry run plans the import by its names alone. A real import stores every
// entry in one transaction, so a failure stores none. A name stored as a registry password is refused: a plain write would
// turn that password into a plain secret.
func serveSecretImport(w http.ResponseWriter, r *http.Request, d *deploy.Controller, sa state.Actor, read readRouteBody[api.SecretImport]) {
	ctx := r.Context()
	req, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if err := api.CheckSecretImport(req.Secrets); err != nil {
		writeError(w, 400, "bad_request", err.Error())
		return
	}
	// Sorted, so the plan and the audit rows come out in the same order every time.
	sort.Slice(req.Secrets, func(i, j int) bool { return req.Secrets[i].Name < req.Secrets[j].Name })
	if req.DryRun {
		names := make([]string, 0, len(req.Secrets))
		for _, e := range req.Secrets {
			names = append(names, e.Name)
		}
		create, replace, err := d.Store.ClassifySecrets(ctx, names)
		if err != nil {
			secretImportError(w, err)
			return
		}
		json.NewEncoder(w).Encode(api.SecretImportPlan{Action: "secret import", Create: create, Replace: replace}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	writes := make([]state.SecretWrite, 0, len(req.Secrets))
	for _, e := range req.Secrets {
		writes = append(writes, state.SecretWrite{Name: e.Name, Value: []byte(e.Value)})
	}
	created, replaced, err := d.Store.PutSecrets(ctx, sa, writes)
	if err != nil {
		secretImportError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.SecretImportResult{Created: created, Replaced: replaced}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// secretImportError answers a failed import. A registry password name gets a refusal that says what to use instead; any other
// failure is answered as operationError answers it.
func secretImportError(w http.ResponseWriter, err error) {
	var rs state.RegistrySecretError
	if errors.As(err, &rs) {
		writeError(w, 400, "bad_request", rs.Name+" is a registry password: use secret set --registry")
		return
	}
	operationError(w, err)
}

func writeDeployFieldPreview(w http.ResponseWriter, plan api.DeployPlan) {
	if plan.DiffBase == nil || plan.Diff == nil {
		writeError(w, http.StatusBadRequest, "operation_failed", "deploy field comparison unavailable")
		return
	}
	fields := plan.Diff.Fields
	if fields == nil {
		fields = []deploy.DiffField{}
	}
	response := api.DeployFieldPreview{DeployPlan: plan, ReleaseDiff: api.ReleaseDiff{Base: *plan.DiffBase, Fields: fields}}
	data, err := json.Marshal(response)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "operation_failed", "deploy field comparison unavailable")
		return
	}
	if len(data) >= api.MaxDeployDiffResponse { // Leave room for the final newline.
		writeError(w, http.StatusBadRequest, "operation_failed", "deploy field preview exceeds response limit")
		return
	}
	writeReadResult(w, response, nil)
}

func operationError(w http.ResponseWriter, err error) {
	var public *api.Error
	if errors.As(err, &public) {
		writeAPIError(w, public)
		return
	}
	// 410, not 409: a lost lease does not come back, so a client that waits for the lock on a 409 must not wait for it.
	if errors.Is(err, state.ErrLeaseLost) {
		writeError(w, 410, "lease_lost", "the deploy run no longer holds the deploy lock")
		return
	}
	if errors.Is(err, state.ErrConflict) {
		writeError(w, 409, "conflict", "environment or request conflict")
		return
	}
	var cfSecret state.CloudflareSecretError
	if errors.As(err, &cfSecret) {
		writeError(w, 409, "conflict", "secret is a managed Cloudflare credential")
		return
	}
	var regSecret state.RegistrySecretError
	if errors.As(err, &regSecret) {
		writeError(w, 409, "conflict", "secret is a registry password")
		return
	}
	if r, ok := reason.From(err); ok {
		writeAPIError(w, api.OperationFailure(r.PublicText(), r))
		return
	}
	var r deploy.Refusal
	if errors.As(err, &r) {
		writeAPIError(w, api.OperationFailure(string(r), err))
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "not found")
		return
	}
	writeAPIError(w, err)
}

// closedRefusal is the answer to a change while a move holds the environment closed, or nil while it does not. The texts are
// fixed; they name no address. A row it cannot read refuses nothing here: the route keeps its own refusal order, and the
// write that follows checks the gate again in its transaction.
func closedRefusal(ctx context.Context, s *state.Store) *api.Error {
	h, ok, err := s.Handoff(ctx)
	switch {
	case err != nil || !ok || !h.Closed():
		return nil
	case h.Phase == state.HandoffStopping || h.Phase == state.HandoffParked:
		return api.NewError(http.StatusConflict, api.CodeEnvironmentMoving, "the environment is stopped for a move to another server: run kedgr migrate again, or kedgr migrate --abort", state.ErrMoving)
	}
	return api.NewError(http.StatusConflict, api.CodeEnvironmentMoving, "the environment moved to another server", state.ErrMoving)
}

// handoffRefusal is the answer to a refusal of the handoff gate: 409 environment_moving with the gate's fixed text.
func handoffRefusal(err error) (*api.Error, bool) {
	for _, gate := range []error{state.ErrMoving, state.ErrArriving, state.ErrRestoring} {
		if errors.Is(err, gate) {
			return api.NewError(http.StatusConflict, api.CodeEnvironmentMoving, gate.Error(), err), true
		}
	}
	return nil, false
}

// refusedByHandoff answers and reports true when the handoff gate refuses a write, or cannot be read. A route calls it before
// the checks that need a manifest or Docker; the store refuses the write again when it records it.
func refusedByHandoff(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if refusal, ok := handoffRefusal(err); ok {
		writeAPIError(w, refusal)
		return true
	}
	writeError(w, 503, "state_unavailable", "state unavailable")
	return true
}

func publicOperation(o state.Operation) api.Operation {
	return api.Operation{ID: o.ID, State: o.State, Kind: o.Kind, App: o.App, Commit: o.Commit, Started: o.Started, Error: safeOperationError(o), Reason: publicOperationReason(o), SchemaBefore: o.SchemaBefore, SchemaAfter: o.SchemaAfter}
}

func publicOperationReason(o state.Operation) string {
	if reason := safeReason(o.Reason); reason != "" {
		return reason
	}
	if o.State != "failed" {
		return ""
	}
	if category := safeOperationError(o); category != "" {
		return category
	}
	return "operation failed"
}

// safeReason returns a failure reason when it is the public kind the deploy package writes: at most 300 bytes
// of printable ASCII. Anything else is dropped rather than shown.
func safeReason(reason string) string {
	if len(reason) > 300 {
		return ""
	}
	for _, r := range reason {
		if r < 0x20 || r > 0x7e {
			return ""
		}
	}
	return reason
}

func safeOperationError(o state.Operation) string {
	switch o.Err {
	case "":
		return ""
	case "pre-deploy command failed", "one-off outcome uncertain", "post-deploy command failed", "post-deploy command outcome uncertain", "rollout recovery required", "rollout failed and was cleaned up", "rollback release unavailable", "schema revert unavailable", "schema revert failed", "schema revert did not reach target", "schema revert outcome uncertain", "operation interrupted and cleaned up", "post-deploy completion was interrupted", "unsupported recovery step", "one-off recovery required", "verified release requires inspection", "service recovery required", "service update requires recovery", "service health requires recovery", "service drain requires recovery", "service journal requires recovery", "exec outcome uncertain", "exec returned nonzero", "deployment preflight failed", "image pull failed", "unsafe or incompatible service", "service name is unavailable", "recovery resolved by admin", "Docker unavailable", "image inventory unavailable", "container inventory unavailable", "service inventory unavailable", "container image unknown", "service image unknown", "release history unavailable", "hook inventory unavailable", "bound service unavailable", "invalid bound service", "bound service ownership changed", "prior service health cannot be verified", "prior image identity unavailable", "prior image is not pinned", "prior image credential unavailable", "removing managed roles unavailable", "role preflight failed", "image inspection failed", "image provenance recording failed", "adoption preflight failed", "migration source journal failed", "Cloudflare API token secret unavailable", "Cloudflare token check failed", "Cloudflare unavailable", "tunnel is not remotely managed", "ingress hostname conflict", "ingress publish failed", "managed ingress is not configured", "tunnel token unavailable", "tunnel token removal failed", "connector removal failed", "ingress state recording failed", "managed ingress is not applied; run ingress apply", "managed ingress changed; run ingress apply":
		return o.Err
	default:
		if deploy.PublicMessage(o.Err) {
			return o.Err
		}
		return "operation failed"
	}
}

// validReason reports whether s is 1 to 200 bytes of valid UTF-8 without control characters.
func validReason(s string) bool {
	if s == "" || len(s) > 200 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func streamOperation(w http.ResponseWriter, r *http.Request, s *state.Store, id string, lim *limits) {
	if _, err := s.Operation(r.Context(), id); err != nil {
		operationError(w, err)
		return
	}
	var after uint64
	var err error
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		after, err = strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, 400, "bad_request", "invalid event cursor")
			return
		}
	}
	select {
	case lim.watchers <- struct{}{}:
		defer func() { <-lim.watchers }()
	default:
		writeError(w, 503, "too_many_followers", "too many followers")
		return
	}
	f, ok := w.(http.Flusher)
	if !ok {
		writeError(w, 500, "stream_unavailable", "stream unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		op, err := s.Operation(r.Context(), id)
		if err != nil {
			return
		}
		events, err := s.EventsAfter(r.Context(), id, after, 100)
		if err != nil {
			return
		}
		for _, ev := range events {
			after = ev.ID
			if ev.Kind == "rollout" && r.URL.Query().Get("progress") != "1" {
				continue
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
			payload, marshalErr := json.Marshal(ev.Data)
			if marshalErr != nil {
				return
			}
			kind := ev.Kind
			for _, ch := range kind {
				if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' {
					kind = "progress"
					break
				}
			}
			if _, err = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, kind, payload); err != nil {
				return
			}
			f.Flush()
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		}
		if op.State != "running" && len(events) < 100 {
			latest, err := s.Operation(r.Context(), id)
			if err != nil || r.Context().Err() != nil {
				return
			}
			if latest.State != op.State {
				continue
			}
			op = latest
			result, _ := json.Marshal(api.TerminalEvent{Status: op.State, Operation: publicOperation(op)}) //nolint:errcheck // The public operation contains strings and valid stored timestamps.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = fmt.Fprintf(w, "event: terminal\ndata: %s\n\n", result)
			f.Flush()
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
			return
		}
		if op.State != "running" && len(events) == 100 {
			continue
		}

		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		case <-heartbeat.C:
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err = fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			f.Flush()
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		}
	}
}
