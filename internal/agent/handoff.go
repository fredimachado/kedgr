package agent

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// fileTokens is the configuration file's tokens, as a park carries them to the server the environment moves to.
func fileTokens(tokens []Token) []state.FileToken {
	out := make([]state.FileToken, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, state.FileToken{Name: t.Name, Digest: t.Digest, Scope: t.Scope, Agent: t.Agent})
	}
	return out
}

// handleHandoffStatus answers GET handoff: the environment's move, if any, and what a move would take. It records no token
// use. Whenever a new move can begin (no move, or a sealed arrival here) the apps and volumes are read live, as a park would
// record them; during an unfinished move the recorded ones are what it shows, each with the release a handoff start runs.
// Only GET handoff?running=1, the one query it accepts, checks the workloads of a restoring source or an arrived target
// (plan-39 n1): each Compose app costs a config and a ps run.
func (rt *routeRuntime) handleHandoffStatus(call routeCall) {
	w, r := call.w, call.r
	ctx, d := r.Context(), rt.d
	entry, _, status := rt.tokens.verify(r)
	if status != http.StatusOK {
		refuseToken(w, status)
		return
	}
	// ParseQuery reports a malformed pair that URL.Query would drop, so only the one known query is accepted (review S5-F6).
	query, err := url.ParseQuery(r.URL.RawQuery)
	running := err == nil && len(query) == 1 && len(query["running"]) == 1 && query.Get("running") == "1"
	if err != nil || len(query) != 0 && !running {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	sole, ok := rt.soleHost(call)
	if !ok {
		return
	}
	origin := originConfig
	if entry.origin == originAPI {
		origin = "state"
	}
	protected, err := d.EffectiveProtected(ctx)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	network, _ := doctorNetwork(ctx, rt.c, d)
	out := api.HandoffStatus{KeyID: d.Store.KeyID(), Network: network, Protected: protected,
		Caller: api.HandoffCaller{Scope: entry.Scope, Agent: entry.Agent, Origin: origin}, Apps: []api.HandoffAppStatus{}, Volumes: []api.HandoffVolumeStatus{}}
	h, ok, err := d.Store.Handoff(ctx)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	var apps []state.HandoffApp
	if ok {
		since := h.Since
		out.Phase, out.Side, out.Attempt, out.From, out.To, out.Since = string(h.Phase), string(h.Side), h.Attempt, h.From, h.To, &since
		out.Completed = h.Completed()
		if h.Side == state.HandoffSource && h.Phase == state.HandoffMoved {
			out.Receipt = base64.StdEncoding.EncodeToString(h.Receipt)
		}
	}
	recorded := ok && (h.Side != state.HandoffTarget || h.Phase != state.HandoffArrived || !out.Completed)
	starting := recorded && (h.Phase == state.HandoffArrived || h.Phase == state.HandoffRestoring)
	if recorded {
		if apps, err = d.Store.HandoffApps(ctx); err != nil {
			writeError(w, 503, "state_unavailable", "state unavailable")
			return
		}
		vols, err := d.Store.HandoffVolumes(ctx)
		if err != nil {
			writeError(w, 503, "state_unavailable", "state unavailable")
			return
		}
		for _, v := range vols {
			out.Volumes = append(out.Volumes, api.HandoffVolumeStatus{Name: v.Name, Movable: true, Status: v.Status, Size: v.Size, SHA256: v.SHA256})
		}
		// The volumes a move leaves stay on the source, so they are read live there in every phase (review S2-F23).
		if h.Side == state.HandoffSource {
			stays, err := d.HandoffStays(ctx, apps, vols)
			if errors.Is(err, deploy.ErrPurgeRunning) {
				writeAPIError(w, err)
				return
			}
			if err != nil {
				writeError(w, 503, "unavailable", "the volumes could not be read")
				return
			}
			for _, v := range stays {
				out.Volumes = append(out.Volumes, api.HandoffVolumeStatus{Name: v.Name, Reason: v.Reason})
			}
			slices.SortFunc(out.Volumes, func(a, b api.HandoffVolumeStatus) int { return strings.Compare(a.Name, b.Name) })
		}
	} else {
		live, vols, stays, err := d.HandoffInventory(ctx)
		var refusal *api.Error
		if errors.As(err, &refusal) {
			writeAPIError(w, refusal)
			return
		}
		if err != nil {
			writeError(w, 503, "unavailable", "the apps could not be read")
			return
		}
		apps = live
		for _, v := range vols {
			out.Volumes = append(out.Volumes, api.HandoffVolumeStatus{Name: v.Name, Movable: true})
		}
		// A claimed volume a move leaves where it is shows with its fixed reason (amendment A9-1).
		for _, v := range stays {
			out.Volumes = append(out.Volumes, api.HandoffVolumeStatus{Name: v.Name, Reason: v.Reason})
		}
		slices.SortFunc(out.Volumes, func(a, b api.HandoffVolumeStatus) int { return strings.Compare(a.Name, b.Name) })
	}
	// Each reason is a fixed text of deploy.HandoffCheck; "" is an app a handoff start can start again.
	checks := d.HandoffCheck(ctx, sole, apps)
	out.PinsChecked = true
	for _, a := range apps {
		chk := checks[a.Name]
		s := api.HandoffAppStatus{Name: a.Name, Release: a.Release, Compose: a.Compose, Stateful: a.Stateful, Pulled: a.Pulled,
			Done: a.Done, Restarted: a.Restarted, Startable: chk.Reason == "", Reason: chk.Reason,
			Servers: chk.Servers, Labels: chk.Labels}
		if recorded {
			s.Target = d.HandoffTarget(ctx, sole, a)
		}
		if running && starting {
			s.Running, s.Reconcile = d.HandoffProgress(ctx, sole, a)
		}
		out.Apps = append(out.Apps, s)
	}
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleHandoffImages answers GET handoff/images: whether a move can reproduce each applied app, read live. It records no
// token use.
func (rt *routeRuntime) handleHandoffImages(call routeCall) {
	w, r := call.w, call.r
	if _, _, status := rt.tokens.verify(r); status != http.StatusOK {
		refuseToken(w, status)
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	images, err := rt.d.HandoffImages(r.Context())
	var refusal *api.Error
	if errors.As(err, &refusal) {
		writeAPIError(w, refusal)
		return
	}
	if err != nil {
		writeError(w, 503, "unavailable", "the apps could not be read")
		return
	}
	json.NewEncoder(w).Encode(images) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handlePark stops the environment for a move. Controller.Park resolves the request id first, then records the move, so the
// gate closes before anything stops: then it stops the service workers, closes the interactive sessions, and admits the park
// operation. A retry keeps the app list the first park recorded.
func (rt *routeRuntime) handlePark(call routeCall, read readRouteBody[api.HandoffPark]) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !api.ValidRequestID(body.RequestID) {
		writeError(w, 400, "bad_request", "invalid request id")
		return
	}
	if !api.ValidAgentAddr(body.From) || !api.ValidAgentAddr(body.To) {
		writeError(w, 409, "conflict", "invalid move address")
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	req := deploy.Request{DeployRequest: api.DeployRequest{Kind: "park", RequestID: body.RequestID}}.InRun(call.run)
	op, err := d.Park(ctx, call.actor, req, body.From, body.To, fileTokens(rt.c.Tokens), func() {
		if d.HandoffChanged != nil {
			d.HandoffChanged(ctx)
		}
		d.ParkSessions(ctx)
	})
	if errors.Is(err, state.ErrEarlierMove) {
		writeError(w, 409, "conflict", state.ErrEarlierMove.Error())
		return
	}
	if err != nil {
		operationError(w, err)
		return
	}
	rt.writeAccepted(call, op)
}

// handlePull admits the pull of a move's images on its parked target and answers with the operation at once; the pull may
// take minutes.
func (rt *routeRuntime) handlePull(call routeCall, read readRouteBody[api.HandoffPull]) {
	w := call.w
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !api.ValidRequestID(body.RequestID) {
		writeError(w, 400, "bad_request", "invalid request id")
		return
	}
	req := deploy.Request{DeployRequest: api.DeployRequest{RequestID: body.RequestID}}.InRun(call.run)
	op, err := rt.d.HandoffPull(call.r.Context(), call.actor, req, body.Attempt)
	if err != nil {
		operationError(w, err)
		return
	}
	rt.writeAccepted(call, op)
}

// handleStart admits a handoff start of a recorded app on an arrived target or a restoring source and answers with the
// operation at once (amendments A6-6, A8-3, A8-11).
func (rt *routeRuntime) handleStart(call routeCall, read readRouteBody[api.HandoffStart]) {
	w, app := call.w, call.rest[2]
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !api.ValidRequestID(body.RequestID) {
		writeError(w, 400, "bad_request", "invalid request id")
		return
	}
	if !manifest.ValidAppName(app) {
		writeError(w, 400, "bad_request", "invalid app name")
		return
	}
	req := deploy.Request{DeployRequest: api.DeployRequest{RequestID: body.RequestID, App: app, TargetRelease: body.ReleaseID}}.InRun(call.run)
	op, err := rt.d.HandoffStart(call.r.Context(), call.actor, req, body.Attempt)
	if err != nil {
		operationError(w, err)
		return
	}
	rt.writeAccepted(call, op)
}

// handleAppDone marks a recorded app started on a restoring source or an arrived target. On a source the last app ends the
// move, so the service workers may run again.
func (rt *routeRuntime) handleAppDone(call routeCall, read readRouteBody[api.HandoffDone]) {
	w, ctx, d, app := call.w, call.r.Context(), rt.d, call.rest[2]
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !manifest.ValidAppName(app) {
		writeError(w, 400, "bad_request", "invalid app name")
		return
	}
	if err := d.HandoffAppDone(ctx, call.stateActor(), body.Attempt, app, body.Operation); err != nil {
		operationError(w, err)
		return
	}
	if d.HandoffChanged != nil {
		d.HandoffChanged(ctx)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAppReset takes back the done mark of an arrived target's app whose workload is lost.
func (rt *routeRuntime) handleAppReset(call routeCall, read readRouteBody[api.HandoffAttempt]) {
	w, app := call.w, call.rest[2]
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if !manifest.ValidAppName(app) {
		writeError(w, 400, "bad_request", "invalid app name")
		return
	}
	if err := rt.d.HandoffAppReset(call.r.Context(), call.stateActor(), body.Attempt, app); err != nil {
		operationError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleInventory answers GET handoff/inventory with the seal of what a parked target holds, once every app is pulled and
// every volume imported (plan-39 N39-4). It writes nothing and records no token use.
func (rt *routeRuntime) handleInventory(call routeCall) {
	w, r := call.w, call.r
	if _, _, status := rt.tokens.verify(r); status != http.StatusOK {
		refuseToken(w, status)
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	seal, err := rt.d.Store.Inventory(r.Context())
	if errors.Is(err, state.ErrConflict) {
		writeError(w, 409, "conflict", "the copy here is not complete")
		return
	}
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	json.NewEncoder(w).Encode(api.HandoffSealed{Seal: seal}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleRetire is the fence on a parked source: given the target's inventory, it moves to moved and answers the receipt
// the target activates with (plan-39 C39-1, N39-4). A retry on a moved source returns the stored receipt.
func (rt *routeRuntime) handleRetire(call routeCall, read readRouteBody[api.HandoffRetire]) {
	w := call.w
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	receipt, err := rt.d.Store.RetireHandoff(call.r.Context(), call.stateActor(), body.Attempt, body.Inventory)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.HandoffSealed{Seal: receipt}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleActivate lets a parked target take over with the source's receipt. The row becomes arrived, which is not closed,
// so the service workers run again. Then the discarded copies an install kept aside and next-* uploads of abandoned
// attempts are removed; a failure there is logged and does not fail the activation, and a retried activate, which changes
// nothing, removes them again (council PB-F4).
func (rt *routeRuntime) handleActivate(call routeCall, read readRouteBody[api.HandoffActivate]) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	if err := d.Store.ActivateHandoff(ctx, call.stateActor(), body.Attempt, body.Receipt); err != nil {
		operationError(w, err)
		return
	}
	if err := d.Store.RemoveDiscardedCopies(); err != nil {
		logctx.From(ctx, nil).WarnContext(ctx, "discarded state copies not removed")
	}
	if d.HandoffChanged != nil {
		d.HandoffChanged(ctx)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePurge removes, on a moved source whose completion is stored, the volumes the move copied, then clears the move
// (plan-39 N39-7). A volume someone made since under a recorded name is kept, and GET handoff shows it as foreign. Docker
// can take minutes to delete a volume, so the purge is an operation that goes on when the request ends. One that ends
// within purgeAnswer answers here, as an agent without the operation does; a longer one answers 202 with the operation.
func (rt *routeRuntime) handlePurge(call routeCall, read readRouteBody[api.HandoffAttempt]) {
	w := call.w
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	req := deploy.Request{DeployRequest: api.DeployRequest{RequestID: rand.Text()}}.InRun(call.run)
	op, err := rt.d.HandoffPurge(call.r.Context(), call.actor, req, body.Attempt)
	if err != nil {
		operationError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(call.r.Context(), purgeAnswer)
	defer cancel()
	tick := time.NewTicker(purgePoll)
	defer tick.Stop()
	for {
		now, err := rt.d.Store.Operation(ctx, op.ID)
		switch {
		case ctx.Err() != nil && (err != nil || now.State == "running"):
			rt.writeAccepted(call, op)
			return
		case err != nil:
			writeError(w, 503, "state_unavailable", "state unavailable")
			return
		case now.State == "succeeded":
			w.WriteHeader(http.StatusNoContent)
			return
		case now.State != "running":
			writeAPIError(w, api.OperationFailure(cmp.Or(publicOperationReason(now), safeOperationError(now), "operation failed"), nil))
			return
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

// purgeAnswer is how long POST handoff/purge waits for its operation, and purgePoll how often it reads it. The CLI gives
// up on an answer after 20 seconds.
const (
	purgeAnswer = 10 * time.Second
	purgePoll   = 100 * time.Millisecond
)

// handleSeal seals and stores an arrived target's completion, or returns the one stored for the attempt (amendments A8-6,
// A8-10, A8-13).
func (rt *routeRuntime) handleSeal(call routeCall, read readRouteBody[api.HandoffAttempt]) {
	w := call.w
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	seal, err := rt.d.SealHandoff(call.r.Context(), body.Attempt)
	if err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.HandoffSealed{Seal: seal}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleCompletion answers GET handoff/completion with the seal an arrived target stored for its own attempt. It checks
// nothing live and changes nothing, so a dry run may call it. It records no token use.
func (rt *routeRuntime) handleCompletion(call routeCall) {
	w, r := call.w, call.r
	if _, _, status := rt.tokens.verify(r); status != http.StatusOK {
		refuseToken(w, status)
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	h, ok, err := rt.d.Store.Handoff(r.Context())
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	if !ok || h.Side != state.HandoffTarget || h.Phase != state.HandoffArrived || !h.Completed() {
		writeError(w, 409, "conflict", "the move holds no seal here")
		return
	}
	json.NewEncoder(w).Encode(api.HandoffSealed{Seal: h.Completion}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// handleComplete stores on a moved or cleared source the target's completion of the attempt (plan-39 N39-7). Only then
// may the source's copy be purged.
func (rt *routeRuntime) handleComplete(call routeCall, read readRouteBody[api.HandoffComplete]) {
	w, ctx := call.w, call.r.Context()
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	if err := rt.d.Store.AcceptCompletion(ctx, call.stateActor(), body.Attempt, body.Completion); err != nil {
		operationError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleResume gives up a move that has not passed its fence: the apps start again through handoff starts, and the service
// workers run again.
func (rt *routeRuntime) handleResume(call routeCall, read readRouteBody[api.HandoffAttempt]) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	if _, ok := rt.soleHost(call); !ok {
		return
	}
	if err = d.Store.ResumeHandoff(ctx, call.stateActor(), body.Attempt); err != nil {
		operationError(w, err)
		return
	}
	if d.HandoffChanged != nil {
		d.HandoffChanged(ctx)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handoffDoctorCheck is the doctor's row for a move, with fixed text and the stored addresses, which a park validated. An
// environment that no move holds has none.
func handoffDoctorCheck(ctx context.Context, s *state.Store) (api.Check, bool) {
	h, ok, err := s.Handoff(ctx)
	if err != nil {
		return api.Check{Name: "handoff", Detail: "unavailable"}, true
	}
	if !ok {
		return api.Check{}, false
	}
	var detail string
	switch {
	case h.Side == state.HandoffTarget && h.Phase == state.HandoffParked:
		detail = "a copy arriving from " + h.From + ": run kedgr migrate again to finish the move"
	case h.Side == state.HandoffTarget && h.Phase == state.HandoffArrived:
		apps, err := s.HandoffApps(ctx)
		if err != nil {
			return api.Check{Name: "handoff", Detail: "unavailable"}, true
		}
		for _, a := range apps {
			if !a.Done {
				detail = "arrived from " + h.From + "; starting the apps: run kedgr migrate again to finish"
			}
		}
	case h.Phase == state.HandoffStopping || h.Phase == state.HandoffParked:
		detail = "stopped for a move to " + h.To + " since " + h.Since.UTC().Format(time.RFC3339) + ": run kedgr migrate again, or kedgr migrate --abort"
	case h.Phase == state.HandoffMoved && h.Completed():
		detail = "moved to " + h.To + ", which has taken over: remove this copy with kedgr migrate --cleanup"
	case h.Phase == state.HandoffMoved:
		detail = "moved to " + h.To + ": run kedgr migrate again to finish the move on the new server"
	case h.Phase == state.HandoffCleared:
		detail = "moved to " + h.To + "; its volumes here were removed: run kedgr migrate --cleanup to finish removing it"
	case h.Phase == state.HandoffRestoring:
		detail = "restoring after a stopped move: run kedgr migrate --abort to finish starting the apps"
	}
	if detail == "" {
		return api.Check{}, false
	}
	return api.Check{Name: "handoff", Detail: detail}, true
}

// soleHost is the Host a move runs on: the agent's, when the environment's cluster has one server. Otherwise it answers
// the fixed refusal and reports false. A handoff route asks it before it reads the move's state, closes a worker or builds
// an archiver (plan section 2.7).
func (rt *routeRuntime) soleHost(call routeCall) (deploy.Host, bool) {
	h, err := rt.d.SoleHost(call.r.Context())
	if err != nil {
		operationError(call.w, err)
		return nil, false
	}
	return h, true
}
