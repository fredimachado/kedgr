package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// OperationEvent is what the agent tells the alert channel and the telemetry backend about an operation.
type OperationEvent struct {
	OperationID, Environment, Kind, App, Actor string
	// Version is the tag asked for, else the short digest. Empty when unknown.
	Version string
	// Digest is the image digest (sha256:...) that runs or would have run. Empty when unknown.
	Digest string
	// State is "running" for a start and the final state for an end.
	State string
	// Public carries the typed category and explanation of a failure. Zero for starts, successes and legacy rows.
	Public reason.Record
	// legacy carries the pre-migration operation snapshot only when a legacy row (zero Public)
	// finishes or resolves while keeping its historical explanation. Unexported so callers cannot forge strings.
	legacy  *state.Operation
	Started time.Time
	// Ended is zero for a start.
	Ended time.Time
	// Resumed marks the end of an operation that had already ended as recovery_required: a person or a later recovery
	// decided it. The alert channel was told when it first ended, so it does not hear it again.
	Resumed bool
	// Manifest is the manifest that decides the alert policy, when the controller knows it. Nil: the environment's stored settings.
	Manifest *manifest.Manifest
}

// Messages projects the event's public (category, explanation) through OperationMessages,
// preserving carried-forward historical explanations on legacy rows whose Public record is zero.
func (e OperationEvent) Messages() (category, explanation string) {
	if !e.Public.IsZero() {
		return OperationMessages(state.Operation{State: e.State, Public: e.Public})
	}
	if e.legacy != nil {
		return OperationMessages(*e.legacy)
	}
	return "", ""
}

// Observer hears operation starts and ends. A call must return quickly: an observer that sends something does it in the
// background. ctx carries no deadline of the operation.
type Observer interface {
	OperationStarted(ctx context.Context, e OperationEvent)
	OperationEnded(ctx context.Context, e OperationEvent)
}

// target is what an operation acts on, as far as the controller knows it when the operation ends. Manifest decides the alert
// policy, Image is the image the plan pinned and Tag the tag asked for. Every field may be empty.
type target struct {
	Manifest   *manifest.Manifest
	Image, Tag string
}

// finish records an operation's outcome before reporting it. A failed write leaves the operation running.
func (c *Controller) finish(ctx context.Context, op state.Operation, o state.Outcome, t target) error {
	o = conclude(ctx, o)
	if err := c.reportHistoryMaintenance(ctx, c.Store.Finish(ctx, op.ID, o)); err != nil {
		return err
	}
	c.reportEnd(ctx, op, o, t)
	return nil
}

func (c *Controller) finishWorker(ctx context.Context, op state.Operation, o state.Outcome, t target) {
	if err := c.finish(ctx, op, o, t); err != nil {
		logctx.From(ctx, c.Log).ErrorContext(ctx, "operation finish write failed")
	}
}

func (c *Controller) reportHistoryMaintenance(ctx context.Context, err error) error {
	var pending *state.CommittedMaintenanceError
	if !errors.As(err, &pending) {
		return err
	}
	logctx.From(ctx, c.Log).InfoContext(ctx, pending.Error())
	return nil
}

func (c *Controller) runtimeRecovery(ctx context.Context, phase string, publicCat reason.Reason, cause error) state.Outcome {
	c.logRuntimeFailure(ctx, "service operation requires recovery", phase, cause)
	return recoveryOutcome(publicCat, state.Outcome{})
}

// runtimeUnwritten is the outcome of a restart or scale of a service that Swarm got no write for: there is nothing to
// recover. cause is a beforeServiceMutation.
func (c *Controller) runtimeUnwritten(ctx context.Context, kind string, cause error) state.Outcome {
	c.logRuntimeFailure(ctx, "service operation failed before its write", "update", cause)
	var out state.Outcome
	if errors.Is(cause, errServiceInspectBeforeUpdate) || errors.Is(cause, errServiceChangedBeforeUpdate) {
		out = withEvidence(out, rolloutFallback(cause))
	}
	return failedOutcomeAt(runtimeFailureStep(kind, stepRestartPrepare, stepScalePrepare), runtimePreflightCategory(cause), out)
}

// runtimePreflightCategory is what a restart or scale that wrote nothing tells of cause: only a scale's own refusals are
// named.
func runtimePreflightCategory(cause error) reason.Reason {
	if r, ok := reason.From(cause); ok {
		switch r.Code() {
		case reason.ScaleReplicasChanged, reason.ScaleUpdatePaused, reason.ScaleRollbackPaused, reason.ScaleHealthUnavailable:
			return r
		}
	}
	return reason.Fixed(reason.OperationPreflightFailed)
}

func (c *Controller) logRuntimeFailure(ctx context.Context, message, phase string, cause error) {
	var journalErr intentJournalError
	if errors.As(cause, &journalErr) {
		phase = "journal"
	}
	category := "failed"
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		category = "deadline_exceeded"
	case errors.Is(ctx.Err(), context.Canceled):
		category = "canceled"
	case errors.Is(cause, errServiceChangedBeforeUpdate):
		category = "service_changed"
	case errors.Is(cause, errServiceUpdateUncertain):
		category = "outcome_uncertain"
	case errors.Is(cause, errNativeUpdateIncomplete):
		category = "native_update_incomplete"
	case phase == "journal":
		category = "state_write_failed"
	case errors.Is(cause, errServiceInspectBeforeUpdate), phase == "drain", phase == "completion":
		category = "inspection_failed"
	}
	logctx.From(ctx, c.Log).InfoContext(ctx, message, "phase", phase, "error_category", category)
}

// reportEnd logs the committed end and tells the observer. op is the operation as it was before the end.
func (c *Controller) reportEnd(ctx context.Context, op state.Operation, o state.Outcome, t target) {
	logctx.From(ctx, c.Log).InfoContext(ctx, "operation ended", "state", o.State)
	if c.Observer == nil {
		return
	}
	tag, digest := t.Tag, imageDigest(t.Image)
	if o.Release != nil {
		if o.Release.Tag != "" {
			tag = o.Release.Tag
		}
		if d := imageDigest(o.Release.Digest); d != "" {
			digest = d
		}
	}
	if tag == "" && digest == "" {
		var req struct {
			Version    string `json:"version"`
			VersionTag string `json:"version_tag"`
		}
		_ = json.Unmarshal(op.PublicRequest, &req) //nolint:errcheck // The committed outcome determines the event; version metadata is optional.
		tag, digest = versionParts(req.Version)
		if req.VersionTag != "" {
			tag = req.VersionTag
		}
	}
	e := c.event(op, o.State, tag, digest)
	if o.State != "succeeded" {
		e.Public, e.legacy = c.committedObserverReason(ctx, op, o)
	}
	e.Ended = time.Now()
	e.Resumed = op.State == "recovery_required"
	e.Manifest = t.Manifest
	c.Observer.OperationEnded(context.WithoutCancel(ctx), e)
}

// committedObserverReason reads the effective committed operation so the observer
// consumes the exact typed record or legacy fields persisted by Finish or ResolveRecovery,
// including retained explanations after automatic recovery or admin resolution.
func (c *Controller) committedObserverReason(ctx context.Context, op state.Operation, o state.Outcome) (reason.Record, *state.Operation) {
	if c.Store != nil {
		if committed, err := c.Store.Operation(context.WithoutCancel(ctx), op.ID); err == nil {
			if !committed.Public.IsZero() {
				return committed.Public, nil
			}
			if committed.Err != "" || committed.Reason != "" {
				return reason.Record{}, &committed
			}
			return reason.Record{}, nil
		}
	}
	return o.Public, nil
}

// started logs admission and tells the observer. req is the request that was admitted.
func (c *Controller) started(ctx context.Context, op state.Operation, req Request) {
	logctx.From(ctx, c.Log).InfoContext(ctx, "operation started")
	if c.Observer == nil {
		return
	}
	tag, digest := versionParts(req.Version)
	if req.VersionTag != "" {
		tag = req.VersionTag
	}
	if req.recordTag != "" {
		tag = req.recordTag
	}
	c.Observer.OperationStarted(context.WithoutCancel(ctx), c.event(op, "running", tag, digest))
}

// event builds the event of an operation that has this tag and digest.
func (c *Controller) event(op state.Operation, st, tag, digest string) OperationEvent {
	version := tag
	if version == "" {
		version = ShortDigest(digest)
	}
	return OperationEvent{OperationID: op.ID, Environment: c.Environment, Kind: op.Kind, App: op.App, Actor: operationActor(op), Version: version, Digest: digest, State: st, Started: op.Started}
}

// OperationLogger adds the persisted identity of op to the environment logger.
func (c *Controller) OperationLogger(op state.Operation) *slog.Logger {
	return logctx.From(context.Background(), c.Log).With("operation_id", op.ID, "operation_kind", op.Kind, "actor", operationActor(op))
}

func operationActor(op state.Operation) string {
	if op.ActorName != "" {
		return op.ActorName
	}
	return op.ActorID
}

// digestOf returns the sha256 digest of an image reference, or of a bare digest. Anything without one gives "".
func imageDigest(ref string) string {
	if _, d, found := strings.Cut(ref, "@"); found {
		return d
	}
	if strings.HasPrefix(ref, "sha256:") {
		return ref
	}
	return ""
}

// versionParts splits the version of a request, which is a tag, a digest, or an image reference with either, into its tag and
// its digest. Either may be empty.
func versionParts(v string) (tag, digest string) {
	switch digest = imageDigest(v); {
	case v == "":
	case !strings.ContainsAny(v, "/@:"):
		tag = v
	case strings.Contains(v, "/") || strings.Contains(v, "@"):
		tag = requestedTag(v)
	}
	return tag, digest
}
