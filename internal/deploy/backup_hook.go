package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// BackupResult is the outcome of a backup that ran for a deploy hook.
type BackupResult struct {
	RunID  int64
	Status string // succeeded or failed
	// Detail says why a run failed: the step that failed and a short cause, such as "upload failed: access denied".
	Detail string
	// Category is the typed stage assigned by the backup producer for a failed run.
	Category reason.BackupCategory
}

// BackupRunner runs a backup hook and waits for it. The manifest carries the applied or verified target app. Its errors are
// backup.Refusal values when the backup could not start, and then no run was made.
type BackupRunner interface {
	RunBackup(ctx context.Context, m manifest.Manifest, name string) (BackupResult, error)
}

// hookFailureText is the public error of an operation whose hook failed: when is "pre" or "post".
func hookFailureText(err error, when string) reason.Reason {
	var f *oneOffFailure
	if errors.As(err, &f) && f.diagnostic.Kind == "backup" {
		switch when {
		case "pre":
			return reason.Fixed(reason.PreDeployBackupFailed)
		case "post":
			return reason.Fixed(reason.PostDeployBackupFailed)
		default:
			return reason.Fixed(reason.OperationFailed)
		}
	}
	// A command whose server cannot be used, by its placement, never ran: the refusal says why.
	if r, ok := reason.From(err); ok {
		return r
	}
	switch when {
	case "pre":
		return reason.Fixed(reason.PreDeployCommandFailed)
	case "post":
		return reason.Fixed(reason.PostDeployCommandFailed)
	default:
		return reason.Fixed(reason.OperationFailed)
	}
}

// runBackupHook runs the backup of a `backup:` hook and waits for it. kind is "pre_hook" or "post_hook" and index is the
// hook's 1-based position in its list. A backup that does not succeed is a failure that carries a diagnostic of kind
// "backup" with the run's detail. A backup whose app is not deployed is skipped, and the step says so.
func (c *Controller) runBackupHook(ctx context.Context, opID string, p preparedPlan, kind string, index int, name string) error {
	step := func(text string) {
		if data, err := json.Marshal(api.StepEvent{Step: text}); err == nil {
			_ = c.Store.AppendEvent(ctx, opID, state.Event{Kind: "step", Data: data}) //nolint:errcheck // The backup result determines the hook outcome; this event only reports progress.
		}
	}
	fail := func(cat reason.BackupCategory, detail string) error {
		if detail == "" {
			detail = cat.Text()
		}
		return &oneOffFailure{
			err:        fmt.Errorf("%s failed: backup %s", kind, name),
			diagnostic: Diagnostic{Kind: "backup", Name: name, Role: kind, Index: index, Error: detail, Captured: time.Now().UTC()},
			public:     reason.BackupHookStage(kind == "post_hook", name, cat),
		}
	}
	b, known := p.Request.Manifest.Backups[name]
	if !known {
		return fail(reason.BackupUnknown, "")
	}
	if c.Backups == nil {
		return fail(reason.BackupRunnerUnavailable, "")
	}
	var applied manifest.Manifest
	if kind == "post_hook" && b.App == p.Request.App {
		applied = p.Request.Manifest
	} else {
		release, err := c.Store.Applied(ctx, b.App)
		if errors.Is(err, sql.ErrNoRows) {
			step("backup " + name + " skipped: app " + b.App + " is not deployed")
			return nil
		}
		if err != nil {
			return fail(reason.BackupStateUnavailable, "")
		}
		if json.Unmarshal(release.Manifest, &applied) != nil {
			return fail(reason.BackupAppliedManifestUnavailable, "")
		}
	}
	target, ok := applied.Apps[b.App]
	if !ok {
		return fail(reason.BackupAppliedAppUnavailable, "")
	}
	claims, err := c.Store.Claims(ctx)
	if err != nil {
		return fail(reason.BackupStateUnavailable, "")
	}
	owns := func(kind, name string) bool {
		return slices.Contains(claims, state.Claim{Kind: kind, Name: name})
	}
	if target.Kind == "compose" {
		project := applied.ComposeProject(c.Environment, b.App)
		if !owns(state.ClaimComposeProject, project) {
			return fail(reason.BackupTargetNotOwned, "")
		}
		if len(b.Command) == 0 {
			volumes, err := c.ComposeVolumeNames(ctx, applied, b.App)
			if err != nil || volumes[b.Volume] == "" || !owns(state.ClaimVolume, volumes[b.Volume]) {
				return fail(reason.BackupTargetNotOwned, "")
			}
		}
	} else if target.Kind == "image" && len(b.Command) == 0 {
		mounted := false
		for _, role := range target.Roles {
			for _, raw := range role.Volumes {
				mount, err := manifest.ParseMount(raw)
				if err == nil && mount.Source == b.Volume && owns(state.ClaimVolume, applied.VolumeName(c.Environment, mount.Source)) {
					mounted = true
				}
			}
		}
		if !mounted {
			return fail(reason.BackupTargetNotOwned, "")
		}
	} else if target.Kind != "image" {
		return fail(reason.BackupAppliedAppUnavailable, "")
	}
	backupManifest := p.Request.Manifest
	backupManifest.Project = applied.Project
	backupManifest.Apps = maps.Clone(p.Request.Manifest.Apps)
	backupManifest.Apps[b.App] = target
	if err = cancelledBy(ctx); err != nil {
		return err
	}
	step("backup " + name + " started")
	runCtx, stop := interruptible(ctx)
	if kind == "post_hook" {
		runCtx = jobs.WithVerifiedRelease(runCtx, jobs.VerifiedRelease{App: p.Request.App, Image: p.Image, Tag: p.Identity.Version, Manifest: p.Request.Manifest})
	}
	res, err := c.Backups.RunBackup(runCtx, backupManifest, name)
	stop()
	if cancel := cancelledBy(ctx); cancel != nil {
		return cancel
	}
	var refusal backup.Refusal
	switch {
	case err != nil:
		if cat, ok := backup.CategoryOf(err); ok {
			return fail(cat, err.Error())
		}
		if errors.As(err, &refusal) {
			return fail(reason.BackupCouldNotRun, refusal.Error())
		}
		return fail(reason.BackupCouldNotRun, "")
	case res.Status != "succeeded":
		cat := res.Category
		detail := res.Detail
		if cat.IsZero() {
			if detail == "" {
				cat = reason.BackupFailed
			} else {
				cat = reason.BackupCouldNotRun
			}
		}
		if detail == "" {
			detail = reason.BackupFailed.Text()
		}
		return fail(cat, detail)
	}
	step(fmt.Sprintf("backup %s succeeded (run %d)", name, res.RunID))
	return nil
}
