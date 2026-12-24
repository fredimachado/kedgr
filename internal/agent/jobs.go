package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/schedule"
	"kedgr/internal/state"
)

// NewJobs returns the scheduler of an agent with state and Docker, or nil for an agent without either. Its jobs come from
// the running manifest. log receives operational messages, which never contain secrets.
func NewJobs(c Config, e *engine.Engine, d *deploy.Controller, log *slog.Logger) *jobs.Scheduler {
	if e == nil || d == nil || d.Store == nil {
		return nil
	}
	hs := e.Hosts()
	store := d.Store
	return &jobs.Scheduler{
		Env:   c.Environment,
		Store: store,
		Manifest: func(ctx context.Context) (manifest.Manifest, error) {
			m, err := runningManifest(ctx, store)
			return m, err
		},
		Runner: jobs.RunnerFunc(d.RunJob),
		ExecRunning: func(ctx context.Context, x jobs.LingeringExec) (bool, error) {
			server := x.Server
			if server == "" {
				server = hs.AgentServer()
			}
			host, err := hs.Host(ctx, server)
			if serverGone(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			return host.ExecRunning(ctx, x.ID)
		},
		Log: log,
	}
}

// serverGone reports whether err, a failed host lookup, says that no node of the cluster has the server's name, or that the
// one that has it is not registered. Nobody can ever answer for an exec there, and waiting for an answer would hold its job
// until the agent restarts, so the exec counts as ended, as one that Docker no longer holds does. Any other fault, such as a
// server that is unreachable or runs an unsupported node, can pass. A server that is only renamed counts as gone too.
func serverGone(err error) bool {
	var unknown *engine.UnknownServerError
	var fault *engine.ServerError
	return errors.As(err, &unknown) || errors.As(err, &fault) && fault.Fault == engine.ServerUnregistered
}

// appJobs returns the jobs of the running manifest that belong to an app of the inventory, or nil when there are
// none or the manifest cannot be read. An image app is listed under its manifest name, and a Compose app under its
// Compose project name.
func appJobs(ctx context.Context, d *deploy.Controller, app api.App, now time.Time) []api.JobStatus {
	if d == nil || d.Store == nil {
		return nil
	}
	m, err := runningManifest(ctx, d.Store)
	if err != nil {
		return nil
	}
	name := manifestAppName(m, d.Environment, app.Ref)
	if name == "" {
		return nil
	}
	list, err := jobs.Statuses(ctx, d.Store, m, name, now)
	if err != nil || len(list) == 0 {
		return nil
	}
	return list
}

// manifestAppName returns the name the manifest gives the app of an inventory entry, or "" when it names none. An image app is
// listed under its manifest name, and a Compose app under its Compose project name.
func manifestAppName(m manifest.Manifest, environment string, ref api.AppRef) string {
	for n, a := range m.Apps {
		switch {
		case ref.Kind == "image" && a.Kind == "image" && n == ref.Name,
			ref.Kind == "compose" && a.Kind == "compose" && m.ComposeProject(environment, n) == ref.Name:
			return n
		}
	}
	return ""
}

// appBackups returns the backups of the running manifest that belong to an app of the inventory, with their ages, or nil
// when there are none or the manifest cannot be read.
func appBackups(ctx context.Context, d *deploy.Controller, app api.App, now time.Time) []api.BackupStatus {
	if d == nil || d.Store == nil {
		return nil
	}
	m, err := runningManifest(ctx, d.Store)
	if err != nil {
		return nil
	}
	name := manifestAppName(m, d.Environment, app.Ref)
	if name == "" {
		return nil
	}
	list, err := backupStatuses(ctx, d.Store, m, name, now)
	if err != nil || len(list) == 0 {
		return nil
	}
	return list
}

// jobCheck reports failures and scheduled occurrences that have not been handled.
func jobCheck(store *state.Store, name string, sched schedule.Schedule, firstSeen time.Time, now func() time.Time) monitor.Check {
	return monitor.NewFunc("job:"+name, 30*time.Second, 1, func(ctx context.Context) monitor.Result {
		last, err := store.LastJobRuns(ctx)
		if err != nil {
			return monitor.Result{State: monitor.Unknown, Detail: "job runs unavailable"}
		}
		occurrence, err := store.LastJobOccurrence(ctx, name)
		if err != nil {
			return monitor.Result{State: monitor.Unknown, Detail: "job runs unavailable"}
		}
		run, ok := last[name]
		if ok && run.Status == "failed" {
			return monitor.Result{State: monitor.Critical, Detail: run.Detail + jobs.LogsHint(name, run)}
		}
		baseline := firstSeen
		if !occurrence.IsZero() && sched.Next(occurrence.Add(-time.Minute)).Equal(occurrence) {
			baseline = occurrence
		}
		if detail := missedRuns(sched, baseline, now()); detail != "" {
			return monitor.Result{State: monitor.Warning, Detail: detail}
		}
		if !ok {
			return monitor.Result{State: monitor.Unknown, Detail: "not run yet"}
		}
		return monitor.Result{State: monitor.OK, Detail: "last run succeeded"}
	})
}

// maxMissedRuns bounds the walk over a job's missed runs, which every run of its check repeats.
const maxMissedRuns = 100

// missedRuns describes the scheduled runs after baseline that are past their deadline at now, or returns "" when there are
// none.
func missedRuns(sched schedule.Schedule, baseline, now time.Time) string {
	var first, latest time.Time
	n := 0
	for slot := sched.Next(baseline); !slot.IsZero() && now.After(occurrenceDeadline(sched, slot)); slot = sched.Next(slot) {
		if n == maxMissedRuns {
			return fmt.Sprintf("missed more than %d scheduled runs since %s", maxMissedRuns, first.UTC().Format(time.RFC3339))
		}
		if n == 0 {
			first = slot
		}
		latest = slot
		n++
	}
	switch n {
	case 0:
		return ""
	case 1:
		return "missed scheduled run at " + first.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("missed %d scheduled runs, the latest at %s (first at %s)", n, latest.UTC().Format(time.RFC3339), first.UTC().Format(time.RFC3339))
}

func (rt *routeRuntime) handleJobs(call routeCall) {
	w, ctx := call.w, call.r.Context()
	d := rt.d
	m, err := runningManifest(ctx, d.Store)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	list, err := jobs.Statuses(ctx, d.Store, m, "", time.Now())
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	json.NewEncoder(w).Encode(list) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleJobRuns(call routeCall) {
	w, r, rest := call.w, call.r, call.rest
	ctx, d := r.Context(), rt.d
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			writeError(w, 400, "bad_request", "invalid limit")
			return
		}
		limit = n
	}
	runs, err := d.Store.JobRuns(ctx, rest[1], limit)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	if len(runs) == 0 {
		// A job with no runs is known only through the manifest.
		if m, err := runningManifest(ctx, d.Store); err != nil {
			writeError(w, 404, "not_found", "not found")
			return
		} else if _, ok := m.Jobs[rest[1]]; !ok {
			writeError(w, 404, "not_found", "not found")
			return
		}
	}
	out := make([]api.JobRun, 0, len(runs))
	for _, run := range runs {
		out = append(out, jobs.RunStatus(run))
	}
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleJobLogs(call routeCall) {
	w, r, rest := call.w, call.r, call.rest
	ctx, d := r.Context(), rt.d
	var id int64
	if v := r.URL.Query().Get("run"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			writeError(w, 400, "bad_request", "invalid run")
			return
		}
		id = n
	}
	run, output, err := d.Store.JobOutput(ctx, rest[1], id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "no output kept")
		return
	}
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	logs := api.JobLogs{Job: run.Job, RunID: run.ID, Status: run.Status, Detail: run.Detail, Output: output}
	if !run.Finished.IsZero() {
		logs.Finished = &run.Finished
	}
	json.NewEncoder(w).Encode(logs) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleJobCancel(call routeCall) {
	w, ctx, rest := call.w, call.r.Context(), call.rest
	d, sched, actor := rt.d, rt.sched, call.stateActor()
	if sched == nil {
		writeError(w, 503, "jobs_unavailable", "jobs unavailable")
		return
	}
	// A job has at most one run at a time, so its name says which run to stop.
	err := sched.Cancel(ctx, rest[1], actor.Name)
	switch {
	case errors.Is(err, jobs.ErrUnknownJob):
		writeError(w, 404, "not_found", "not found")
		return
	case errors.Is(err, jobs.ErrJobNotRunning):
		recordRouteAudit(ctx, d.Store, actor, "job_cancel:"+rest[1], "refused", "job_cancel")
		writeError(w, 409, "cancel_refused", "job is not running")
		return
	case err != nil:
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	recordRouteAudit(ctx, d.Store, actor, "job_cancel:"+rest[1], "accepted", "job_cancel")
	json.NewEncoder(w).Encode(api.JobCancelled{Job: rest[1], Accepted: true}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleJobRun(call routeCall) {
	w, ctx, rest := call.w, call.r.Context(), call.rest
	d, sched, actor := rt.d, rt.sched, call.stateActor()
	if refusedByHandoff(w, d.Store.Gate(ctx)) {
		return
	}
	if sched == nil {
		writeError(w, 503, "jobs_unavailable", "jobs unavailable")
		return
	}
	id, err := sched.Start(ctx, rest[1], "manual")
	refusal, moving := handoffRefusal(err)
	switch {
	case moving:
		writeAPIError(w, refusal)
		return
	case errors.Is(err, jobs.ErrUnknownJob):
		writeError(w, 404, "not_found", "not found")
		return
	case errors.Is(err, jobs.ErrJobRunning):
		writeError(w, 409, "conflict", "job is already running")
		return
	case err != nil:
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	// The run itself is audited as the job; this records who asked for it.
	recordRouteAudit(ctx, d.Store, actor, "job_start:"+rest[1], "started", "job_start")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(api.JobStarted{RunID: id}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}
