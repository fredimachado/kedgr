package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"kedgr/internal/deploy"
	"kedgr/internal/logctx"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/telemetry"
)

// Reports tells the alert channel and the telemetry backend about operations. It is the deploy controller's observer. Every
// operation, of every kind, becomes two log records when telemetry is configured. A deploy or a rollback that ends the way
// alerts.deploys says becomes one message on every alert channel. Neither ever makes an operation wait: the records are queued
// and the messages are sent in the background. Messages that reach no channel are retried before failure is logged.
type Reports struct {
	cfg   Config
	store *state.Store
	logs  *telemetry.Logs
	log   *slog.Logger

	// sendMu serializes sender admission with closing it before the runtime joins the senders.
	sendMu sync.Mutex
	closed bool
	wg     sync.WaitGroup

	retryCtx      context.Context
	stopRetries   context.CancelFunc
	wakeAppChecks func()
}

// NewReports returns the observer of an agent with state. log receives operational messages, which never contain a secret; it
// may be nil.
func NewReports(c Config, s *state.Store, log *slog.Logger) *Reports {
	retryCtx, stopRetries := context.WithCancel(context.Background())
	return &Reports{
		cfg:         c,
		store:       s,
		log:         log,
		retryCtx:    retryCtx,
		stopRetries: stopRetries,
		logs: &telemetry.Logs{
			Project: c.Project,
			Env:     c.Environment,
			Config:  func(ctx context.Context) (*telemetry.Config, error) { return telemetryConfig(ctx, s) },
			Log:     log,
		},
	}
}

// Run sends the queued telemetry records until ctx ends, and then the ones still queued.
func (r *Reports) Run(ctx context.Context) { r.logs.Run(ctx) }

// Wait returns once the alert messages that were started have been sent or have failed.
func (r *Reports) Wait() { r.wg.Wait() }

// closeAdmission prevents new senders from registering before the final Wait.
func (r *Reports) closeAdmission() {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	r.closed = true
}

// OperationStarted queues the start record of an operation.
func (r *Reports) OperationStarted(ctx context.Context, e deploy.OperationEvent) {
	r.logs.Emit(ctx, operationRecord(r.cfg.ID(), e, e.Started, e.Kind+" started"))
}

// OperationEnded queues the end record of an operation and, for a deploy or rollback the policy lets through, sends the
// message. An operation that already ended as recovery_required and is decided later has its second end recorded and not
// alerted: the channel heard of the failure when it first ended.
func (r *Reports) OperationEnded(ctx context.Context, e deploy.OperationEvent) {
	// Docker may have sent all its events before the applied release and bindings were committed. A move's handoff_start
	// commits them as a rollback does.
	if r.wakeAppChecks != nil && (e.Kind == "deploy" || e.Kind == "rollback" || e.Kind == "handoff_start") && e.State != "recovery_required" {
		r.wakeAppChecks()
	}
	r.logs.Emit(ctx, operationRecord(r.cfg.ID(), e, e.Ended, e.Kind+" "+strings.ReplaceAll(e.State, "_", " ")))
	if !alertableKind(e) {
		return
	}
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	if r.closed {
		return
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.alert(ctx, e)
	}()
}

// alert sends the message of e when the manifest that decides it asks for one.
func (r *Reports) alert(ctx context.Context, e deploy.OperationEvent) {
	ctx = context.WithoutCancel(ctx)
	configCtx, cancel := context.WithTimeout(ctx, alertTimeout)
	defer cancel()
	logger := logctx.From(ctx, r.log)
	m := e.Manifest
	if m == nil {
		latest, err := settingsManifest(configCtx, r.store)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return
		case err != nil:
			logger.InfoContext(ctx, "deploy alert not sent: "+errAlertConfig.Error())
			return
		}
		m = &latest
	}
	if m.Alerts == nil || !wantsDeployAlert(m.Alerts.Deploys, e) {
		return
	}
	notifiers := alertNotifiers(configCtx, r.cfg, r.store, *m.Alerts)
	if len(notifiers) == 0 {
		return
	}
	alert := deployAlert(r.cfg.ID(), e)
	backoff := 2 * time.Second
	const attempts = 3
	for attempt := 1; ; attempt++ {
		sendCtx, cancelSend := context.WithTimeout(ctx, alertTimeout)
		err := notifiers.Notify(sendCtx, alert)
		cancelSend()
		if err == nil {
			return
		}
		var partial *monitor.DeliveryError
		if attempt < attempts && !errors.As(err, &partial) {
			timer := time.NewTimer(deployAlertRetryDelay(err, backoff))
			select {
			case <-timer.C:
			case <-r.retryCtx.Done():
			}
			timer.Stop()
			if r.retryCtx.Err() == nil {
				backoff *= 2
				continue
			}
		}
		// The failure names the channel, never its URL or token.
		logger.InfoContext(ctx, "deploy alert not sent: "+err.Error())
		return
	}
}

// deployAlertRetryDelay uses the longest Retry-After when several channels are rate limited.
func deployAlertRetryDelay(err error, backoff time.Duration) time.Duration {
	wait := -time.Second
	// Notify joins the channel errors when all channels fail.
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, failure := range joined.Unwrap() {
			var retry *monitor.RetryAfterError
			if errors.As(failure, &retry) {
				wait = max(wait, retry.Wait)
			}
		}
	}
	if wait >= 0 {
		return wait
	}
	return backoff
}

// alertTimeout bounds one alert attempt.
const alertTimeout = 15 * time.Second

// alertableKind reports whether the end of e could reach the alert channel at all: a deploy or a rollback, and not the later
// end of an operation that was reported when it first ended as recovery_required.
func alertableKind(e deploy.OperationEvent) bool {
	return (e.Kind == "deploy" || e.Kind == "rollback") && !e.Resumed
}

// wantsDeployAlert is the policy of alerts.deploys: failed (also when empty) sends a message when a deploy or
// rollback ended as failed, rolled_back, interrupted or recovery_required, all sends one for a success too, and none sends
// none.
func wantsDeployAlert(deploys string, e deploy.OperationEvent) bool {
	if !alertableKind(e) {
		return false
	}
	switch deploys {
	case "none":
		return false
	case "all":
		return true
	}
	return e.State != "succeeded"
}

// deployAlert is the alert of a finished deploy or rollback: the fields a webhook gets, and the text Telegram gets. The detail
// is the public reason for a failure, and the version for a success.
func deployAlert(id scope.ID, e deploy.OperationEvent) monitor.Alert {
	detail := oneLine(e.Version)
	if e.State != "succeeded" {
		detail = deployReason(e)
	}
	return monitor.Alert{Project: id.Project, Environment: id.Environment, Kind: "deploy", Name: oneLine(e.App), State: e.State, Detail: detail, Since: e.Ended, Text: deployAlertText(id, e)}
}

// deployReason is the public reason a deploy or rollback did not succeed, or empty.
func deployReason(e deploy.OperationEvent) string {
	if e.Public.IsZero() {
		return ""
	}
	category, explanation := operationMessages(state.Operation{State: e.State, Public: e.Public})
	if explanation != "" {
		return explanation
	}
	return category
}

// deployAlertText is the message of a finished deploy or rollback: the environment, the app and its version, who asked, and
// how long it took, and for a failure the public reason and the command that shows the operation's evidence. It holds no
// output of the application, only the reason the deploy package wrote.
func deployAlertText(id scope.ID, e deploy.OperationEvent) string {
	version := oneLine(e.Version)
	head := fmt.Sprintf("%s: %s", oneLine(id.String()), oneLine(e.App))
	tail := fmt.Sprintf("by %s in %s", oneLine(e.Actor), e.Ended.Sub(e.Started).Round(time.Second))
	rollback := e.Kind == "rollback"
	if e.State == "succeeded" {
		if rollback {
			return fmt.Sprintf("✅ %s rolled back to %s %s", head, version, tail)
		}
		return fmt.Sprintf("✅ %s %s deployed %s", head, version, tail)
	}
	reason := deployReason(e)
	var what string
	switch {
	case rollback && version != "":
		what = "rollback to " + version
	case rollback:
		what = "rollback"
	default:
		what = version
	}
	outcome := map[string]string{"failed": "failed", "rolled_back": "rolled back", "interrupted": "interrupted", "recovery_required": "needs recovery"}[e.State]
	if outcome == "" {
		outcome = e.State
	}
	line := "🔴 " + head
	if what != "" {
		line += " " + what
	}
	line += " " + outcome
	if reason != "" {
		line += ": " + reason
	}
	return fmt.Sprintf("%s\n%s\nkedgr diagnostics %s -e %s --project %s", line, tail, oneLine(e.OperationID), oneLine(id.Environment), oneLine(id.Project))
}

// oneLine turns every control character into a space, so a name cannot add a line to a message.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// operationRecord is the log record of one operation start or end. Attributes whose value is unknown are left out.
func operationRecord(id scope.ID, e deploy.OperationEvent, at time.Time, body string) telemetry.LogRecord {
	rec := telemetry.LogRecord{Time: at, Severity: telemetry.SeverityInfo, Body: body}
	switch e.State {
	case "failed", "rolled_back", "interrupted", "recovery_required":
		rec.Severity = telemetry.SeverityWarn
	}
	for _, a := range [][2]string{
		{scope.LabelProject, id.Project},
		{scope.LabelEnvironment, id.Environment},
		{"kedgr.app", e.App},
		{"kedgr.operation.id", e.OperationID},
		{"kedgr.operation.kind", e.Kind},
		{"kedgr.version", e.Version},
		{"kedgr.image.digest", e.Digest},
		{"kedgr.operation.state", e.State},
		{"kedgr.actor", e.Actor},
	} {
		if a[1] != "" {
			rec.Attrs = append(rec.Attrs, telemetry.String(a[0], a[1]))
		}
	}
	if !e.Ended.IsZero() {
		rec.Attrs = append(rec.Attrs, telemetry.Int("kedgr.operation.duration_ms", e.Ended.Sub(e.Started).Milliseconds()))
	}
	return rec
}

var _ deploy.Observer = (*Reports)(nil)
