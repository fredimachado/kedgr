package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/logctx"
	"kedgr/internal/metrics"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/telemetry"
)

// Shared is what the agent has once and every hosted environment of the process uses.
type Shared struct {
	Engine *engine.Engine
	// Collector samples the agent's own server, and Collectors each registered server, by Swarm node ID.
	Collector  *metrics.Collector
	Collectors map[string]*metrics.Collector
	Log        *slog.Logger
	// Hostname, if set, reads the machine's hostname in place of os.Hostname. Tests use it.
	Hostname func() (string, error)
}

func (sh Shared) hostname() (string, error) {
	if sh.Hostname != nil {
		return sh.Hostname()
	}
	return os.Hostname()
}

// Runtime is one hosted environment while the agent runs: its state, controller, reports, monitor, scheduler, backups and
// telemetry, and the handler of its API.
type Runtime struct {
	Config  Config
	Handler http.Handler

	log        *slog.Logger
	deployment *deploy.Controller
	reports    *Reports
	monitoring *Monitoring
	scheduler  *jobs.Scheduler
	backups    *Backups
	exporter   *telemetry.Exporter
	// transfers are the move's transfers in flight, which shutdown closes and joins before the store closes.
	transfers *transferSet
	// hosted is every hosted environment of this agent, set at Open. visible uses it to hide containers whose labels name
	// another one.
	hosted []scope.ID
	// peerClaims is the claims-only view of the other hosted environments, set at Open. Stats, the stats stream and export
	// read it once per sample. Nil, or an error from it, is fail-closed.
	peerClaims func(context.Context) (map[state.Claim]bool, error)

	// Set by Start. Close waits for each worker that was started.
	cancel                                context.CancelFunc
	reportsDone, recoveryDone, exportDone chan struct{}
	opsEnded                              bool
	service                               serviceWorkers
	// workCtx is the life of the workers, set by Start. applyPhase starts the service workers under it.
	workCtx context.Context
}

// serviceWorkers are the monitor, the scheduler and the backups. They have their own cancel, so they can stop and start
// again while the rest of the environment runs.
type serviceWorkers struct {
	mu                    sync.Mutex
	cancel                context.CancelFunc
	monitorDone, jobsDone chan struct{}
}

// OpenRuntime opens the environment's state and builds its controller, its workers and its handler. It starts nothing: no
// goroutine runs, nothing reads Docker and nothing is recovered until Start.
func OpenRuntime(sh Shared, c Config) (*Runtime, error) {
	if c.StateDir == "" || c.KeyFile == "" {
		return nil, errors.New("a hosted environment needs state_dir and key_file")
	}
	d, err := OpenDeployment(c, sh.Engine)
	if err != nil {
		return nil, err
	}
	logger := environmentLogger(sh.Log, c)
	log := infoSink(logger)
	d.Log = logger
	r := &Runtime{Config: c, log: logger, deployment: d, transfers: newTransferSet()}
	r.monitoring = NewMonitoring(c, sh.Engine, d, log)
	r.reports = NewReports(c, d.Store, logger)
	r.reports.wakeAppChecks = func() { r.monitoring.wakeChecks("drift:", "down:", "restarts:") }
	// The observer is set before recovery, so an operation that recovery ends is reported too.
	d.Observer = r.reports
	// The checks at the end of a deploy reach each role's port from the overlay helper the monitor keeps.
	d.Reacher = r.monitoring
	// A move stops the service workers and removes the helper before it stops the apps, and starts the workers again when
	// it is given up or finished.
	d.HandoffChanged = r.applyPhase
	d.DropProbeHelper = r.monitoring.dropHelper
	r.scheduler = NewJobs(c, sh.Engine, d, logger)
	r.backups = NewBackups(c, sh.Engine, d, r.scheduler, r.monitoring.HelperImage, logger)
	r.exporter = NewTelemetry(c, sh.Collector, d, log)
	handler := newDeploymentHandler(c, sh.Engine, sh.Collector, d, r.exporter, r.scheduler, r.backups, newLimits(), r.keep, r.transfers, sh.Collectors)
	r.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		handler.ServeHTTP(w, req.WithContext(logctx.With(req.Context(), logger)))
	})
	return r, nil
}

func environmentLogger(logger *slog.Logger, c Config) *slog.Logger {
	if logger == nil {
		return nil
	}
	return logger.With("project", c.Project, "environment", c.Environment)
}

func infoSink(logger *slog.Logger) func(string) {
	if logger == nil {
		return nil
	}
	return func(msg string) { logger.Info(msg) }
}

// keep returns a filter over one claims snapshot, for one stats response, stream emission or export.
func (r *Runtime) keep() func(map[string]string) bool {
	own := r.ownClaims()
	foreign, ok := r.foreignClaims()
	return func(labels map[string]string) bool {
		return r.shown(labels, own, foreign, ok)
	}
}

// visible reports whether a container belongs in this environment's stats and export. Tests call it once per container;
// stats, the stream and export call keep so they read claims once per sample.
func (r *Runtime) visible(labels map[string]string) bool {
	return r.keep()(labels)
}

// shown is the filter for one claims snapshot.
func (r *Runtime) shown(labels map[string]string, own, foreign map[state.Claim]bool, ok bool) bool {
	if !ok {
		return r.ownContainer(labels, own)
	}
	if name := labels["com.docker.swarm.service.name"]; name != "" {
		claim := state.Claim{Kind: state.ClaimService, Name: name}
		if foreign[claim] {
			return false
		}
		if own[claim] {
			return true
		}
	}
	if name := labels["com.docker.compose.project"]; name != "" && foreign[state.Claim{Kind: state.ClaimComposeProject, Name: name}] {
		return false
	}
	id := r.Config.ID()
	if id.Owns(labels) {
		return true
	}
	for _, other := range r.hosted {
		if other != id && other.Owns(labels) {
			return false
		}
	}
	return true
}

func (r *Runtime) ownClaims() map[state.Claim]bool {
	out := map[state.Claim]bool{}
	if r.deployment == nil || r.deployment.Store == nil {
		return out
	}
	claims, err := r.deployment.Store.Claims(logctx.With(context.Background(), r.log))
	if err != nil {
		return out
	}
	for _, c := range claims {
		out[c] = true
	}
	return out
}

func (r *Runtime) foreignClaims() (map[state.Claim]bool, bool) {
	if r.peerClaims == nil {
		return nil, false
	}
	f, err := r.peerClaims(logctx.With(context.Background(), r.log))
	if err != nil {
		return nil, false
	}
	return f, true
}

func (r *Runtime) ownContainer(labels map[string]string, own map[state.Claim]bool) bool {
	if name := labels["com.docker.swarm.service.name"]; name != "" {
		return own[state.Claim{Kind: state.ClaimService, Name: name}]
	}
	if name := labels["com.docker.compose.project"]; name != "" {
		return own[state.Claim{Kind: state.ClaimComposeProject, Name: name}]
	}
	return r.Config.ID().Owns(labels)
}

// Start recovers the environment's operations and starts its workers under ctx. Requests are served only after it. When it
// fails, Close still releases what it started.
func (r *Runtime) Start(ctx context.Context) error {
	ctx = r.startContext(ctx)
	if err := r.recoverForStart(ctx); err != nil {
		return errors.New(StartupRecovery.String())
	}
	r.startWorkers(ctx)
	return nil
}

func (r *Runtime) startContext(ctx context.Context) context.Context {
	ctx, r.cancel = context.WithCancel(logctx.With(ctx, r.log))
	return ctx
}

func (r *Runtime) recoverForStart(ctx context.Context) error {
	logger := logctx.From(ctx, r.log)
	r.reportsDone = make(chan struct{})
	go func() {
		defer close(r.reportsDone)
		r.reports.Run(ctx)
	}()
	recoveryCtx, done := context.WithTimeout(ctx, 30*time.Second)
	err := r.deployment.Recover(recoveryCtx)
	done()
	if err != nil && !errors.Is(err, deploy.ErrRecoveryPending) {
		return err
	}
	// Recover reports the first move into recovery_required as success, so the lock is checked as well.
	if op, activeErr := r.deployment.Store.Active(ctx); activeErr == nil && op.State == "recovery_required" {
		r.deployment.OperationLogger(op).InfoContext(ctx, recoveryNotice(op.ID))
	} else if errors.Is(err, deploy.ErrRecoveryPending) {
		logger.InfoContext(ctx, recoveryNotice(""))
	}
	// A running agent owns no interactive session of an earlier process: their containers go, in whatever state they are.
	cleanupCtx, cleaned := context.WithTimeout(ctx, 30*time.Second)
	err = r.deployment.RemoveOrphanSessions(cleanupCtx)
	cleaned()
	if err != nil {
		logger.InfoContext(ctx, "session and job container cleanup failed")
	}
	return nil
}

func (r *Runtime) startWorkers(ctx context.Context) {
	r.recoveryDone = make(chan struct{})
	go func() {
		defer close(r.recoveryDone)
		retryRecovery(ctx, 10*time.Second, r.deployment.Store.Active, r.deployment.Recover)
	}()
	r.workCtx = ctx
	// Once per process, whatever the phase: a killed agent leaves its backup helpers and runs behind.
	r.backups.cleanup(ctx)
	r.applyPhase(ctx)
	if r.exporter != nil {
		r.exportDone = make(chan struct{})
		go func() {
			defer close(r.exportDone)
			r.exporter.Run(ctx)
		}()
	}
}

// applyPhase runs the service workers while no move holds the environment closed, and stops and joins them while one
// does. A row it cannot read leaves them as they are. It does nothing before Start. It works under the workers' own
// context, not the caller's: a route calls it after its transition commits, when the client may already be gone.
func (r *Runtime) applyPhase(context.Context) {
	if r.workCtx == nil {
		return
	}
	ctx := r.workCtx
	h, ok, err := r.deployment.Store.Handoff(ctx)
	if err != nil {
		logctx.From(ctx, r.log).InfoContext(ctx, "handoff state unavailable: the monitor, scheduler and backups are left as they are")
		return
	}
	if ok && h.Closed() {
		r.stopServiceWorkers()
		return
	}
	r.startServiceWorkers(r.workCtx)
}

// startServiceWorkers starts the monitor, the scheduler and the backups under a context of their own, derived from ctx. It
// does nothing while they run, or once ctx has ended, so a late start cannot outlive Close.
func (r *Runtime) startServiceWorkers(ctx context.Context) {
	w := &r.service
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil || ctx.Err() != nil {
		return
	}
	ctx, w.cancel = context.WithCancel(ctx)
	w.monitorDone = make(chan struct{})
	go func() {
		defer close(w.monitorDone)
		r.monitoring.Run(ctx)
	}()
	w.jobsDone = make(chan struct{})
	go func() {
		defer close(w.jobsDone)
		r.scheduler.Run(ctx)
	}()
	r.backups.startSchedules(ctx)
}

// stopServiceWorkers cancels the monitor, the scheduler and the backups, and waits for them to end and record their runs.
// It does nothing when they do not run.
func (r *Runtime) stopServiceWorkers() {
	w := &r.service
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel == nil {
		return
	}
	w.cancel()
	r.backups.Wait()
	awaitWorker(w.jobsDone)
	awaitWorker(w.monitorDone)
	w.cancel, w.jobsDone, w.monitorDone = nil, nil, nil
}

// CloseSessions closes the open interactive sessions: http.Server.Shutdown does not track a connection a handler took over.
// It closes the move's transfers too, for the same reason.
func (r *Runtime) CloseSessions(ctx context.Context) {
	r.deployment.CloseSessions(logctx.With(ctx, r.log))
	r.transfers.closeAll()
}

// Close stops what Start started and then closes the state, last started first. It may follow a failed Start, and an
// OpenRuntime without Start.
func (r *Runtime) Close() {
	r.stop()
	r.wait()
	r.closeStore()
}

func (r *Runtime) stop() {
	if r.transfers != nil {
		r.transfers.closeAll()
	}
	if r.reports != nil {
		r.reports.stopRetries()
	}
	if r.cancel != nil {
		r.cancel()
	}
}

func (r *Runtime) wait() {
	// A transfer writes the store as it ends: stop closed it, and it is joined before anything else.
	if r.transfers != nil {
		r.transfers.wait()
	}
	// The workers stop before the store closes. The last export is flushed after the monitor's stop, and the runs of the
	// scheduler and the backups end and are recorded.
	awaitWorker(r.exportDone)
	r.stopServiceWorkers()
	awaitWorker(r.recoveryDone)
	// Requests have stopped. Give running operations time to record their outcomes and queue their alerts.
	if r.deployment != nil {
		waitCtx, cancelWait := context.WithTimeout(logctx.With(context.Background(), r.log), operationGrace)
		r.opsEnded = r.deployment.Drain(waitCtx) == nil
		cancelWait()
	}
	// Flush queued records and join alert sends before closing the store.
	r.waitReports()
}

func (r *Runtime) waitReports() {
	if r.reports != nil {
		r.reports.closeAdmission()
		r.reports.Wait()
	}
	awaitWorker(r.reportsDone)
}

func (r *Runtime) closeStore() {
	if r.deployment == nil || r.deployment.Store == nil {
		return
	}
	// The store is closed only when no operation is left running: one that is would write to a closed store. It is left open
	// otherwise, as it is when the agent is killed, and the next start recovers the operation.
	if r.opsEnded {
		r.deployment.Store.Close() //nolint:errcheck // Operations have ended and shutdown has no caller to report to.
		return
	}
	logctx.From(context.Background(), r.log).Info("operations still running at exit: they are recovered at the next start")
}

// awaitWorker waits for a worker that Start started; done is nil for one that was not.
func awaitWorker(done chan struct{}) {
	if done != nil {
		<-done
	}
}

// operationGrace is how long a stopping agent lets a running operation record its outcome before it leaves it to the recovery of the
// next start.
const operationGrace = 30 * time.Second

func retryRecovery(ctx context.Context, interval time.Duration, active func(context.Context) (state.Operation, error), recover func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// A tick can be waiting when the context ends, and select picks between two ready cases at random.
			if ctx.Err() != nil {
				return
			}
			attempt, done := context.WithTimeout(ctx, 30*time.Second)
			op, err := active(attempt)
			if err == nil && op.State == "recovery_required" {
				_ = recover(attempt) //nolint:errcheck // A later tick retries while the operation still requires recovery.
			}
			done()
		}
	}
}

// recoveryNotice is the line printed at startup while an operation waits for recovery. id is empty when it is unknown.
func recoveryNotice(id string) string {
	if id == "" {
		id = "OPERATION_ID"
	}
	return fmt.Sprintf(`deployment recovery required; check "kedgr lock status" and resolve with "kedgr recovery resolve %s -m REASON"`, id)
}
