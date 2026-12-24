package backup

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

type cmdRunnerFunc func(ctx context.Context, m manifest.Manifest, kind, name, id string, job manifest.Job, st jobs.Streams) (jobs.Outcome, error)

func (f cmdRunnerFunc) RunCommand(ctx context.Context, m manifest.Manifest, kind, name, id string, job manifest.Job, st jobs.Streams) (jobs.Outcome, error) {
	return f(ctx, m, kind, name, id, job, st)
}

// TestEveryBackupRefusalMapsToBackupCategory guards that every fixed refusal in
// backup's refusals slice maps via CategoryOf (bare and wrapped) to a non-zero
// BackupCategory with matching exact text, and unknown errors return false.
func TestEveryBackupRefusalMapsToBackupCategory(t *testing.T) {
	seen := make(map[reason.BackupCategory]Refusal, len(refusals))
	for _, r := range refusals {
		cat, ok := CategoryOf(r)
		if !ok || cat.IsZero() {
			t.Fatalf("CategoryOf(%q) = (%v, %v), want mapped non-zero category", r, cat, ok)
		}
		if cat.Text() != string(r) {
			t.Fatalf("CategoryOf(%q).Text() = %q, want %q", r, cat.Text(), string(r))
		}
		if prev, dup := seen[cat]; dup {
			t.Fatalf("refusals %q and %q map to the same category %v", prev, r, cat)
		}
		seen[cat] = r

		wrapped := fmt.Errorf("wrapped: %w", r)
		if wcat, wok := CategoryOf(wrapped); !wok || wcat != cat {
			t.Fatalf("CategoryOf(wrapped %q) = (%v, %v), want (%v, true)", r, wcat, wok, cat)
		}
		pr, pok := PublicReason(r)
		if !pok || pr.Text() != string(r) {
			t.Fatalf("PublicReason(%q) = (%+v, %v), want text %q", r, pr, pok, string(r))
		}
		if wpr, wpok := PublicReason(wrapped); !wpok || wpr != pr {
			t.Fatalf("PublicReason(wrapped %q) = (%+v, %v), want %+v", r, wpr, wpok, pr)
		}
		if plainPr, plainOk := PublicReason(errors.New(string(r))); plainOk {
			t.Fatalf("PublicReason(errors.New(%q)) = %+v, want false", r, plainPr)
		}
	}

	// archiverRefusal preserves backup-prefixed Error() while keeping underlying typed server/arch reason.
	namedArch := archiverRefusal("uploads", reason.ServerArchMismatch("b"))
	if namedArch.Error() != "backup uploads: server b runs a different CPU architecture; update Kedgr there with kedgr setup --server b, then try again" {
		t.Fatalf("archiverRefusal arch text = %q", namedArch.Error())
	}
	if pr, ok := PublicReason(namedArch); !ok || pr.Code() != reason.ServerArchMismatchCode {
		t.Fatalf("PublicReason(archiverRefusal arch) = (%+v, %v)", pr, ok)
	}
	namedSrv := archiverRefusal("uploads", &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable})
	if pr, ok := PublicReason(namedSrv); !ok || pr.Code() != reason.ServerUnreachable {
		t.Fatalf("PublicReason(archiverRefusal server) = (%+v, %v)", pr, ok)
	}
	// A command backup or restore on a drained or paused server keeps the text that says so.
	for _, r := range []reason.Reason{reason.ServerDrained("b"), reason.ServerPaused("b")} {
		if pr, ok := PublicReason(r); !ok || pr != r {
			t.Fatalf("PublicReason(%q) = (%+v, %v)", r.Text(), pr, ok)
		}
	}
	if pr, ok := PublicReason(&engine.ServerError{Server: "bad server", Fault: engine.ServerUnreachable}); ok {
		t.Fatalf("PublicReason accepted invalid server name: %+v", pr)
	}

	for _, other := range []error{
		nil,
		errors.New("dial tcp 10.0.0.5: connection refused"),
		Refusal("backup main-db: unknown destination"),
		ErrChecksumMismatch,
		ErrNotMounted,
	} {
		if cat, ok := CategoryOf(other); ok || !cat.IsZero() {
			t.Fatalf("CategoryOf(%v) = (%v, %v), want (0, false)", other, cat, ok)
		}
	}
}

func TestBackupRunnerSetsTypedStageCategory(t *testing.T) {
	ctx := context.Background()

	t.Run("preparation failure", func(t *testing.T) {
		g := newRig(t)
		b := g.m.Backups["uploads"]
		b.Before = "prep"
		g.m.Backups["uploads"] = b
		g.runner.Jobs = nil
		res, err := g.runner.Run(ctx, g.m, "uploads", "hook")
		if err != nil || res.Run.Status != "failed" || res.Category != reason.BackupStagePreparation || !strings.HasPrefix(res.Run.Detail, "preparation failed:") {
			t.Fatalf("prep failure = %+v, %v", res, err)
		}
	})

	t.Run("archive failure", func(t *testing.T) {
		g := newRig(t)
		g.archive("partial")
		g.docker.exit = 3
		res, err := g.runner.Run(ctx, g.m, "uploads", "hook")
		if err != nil || res.Run.Status != "failed" || res.Category != reason.BackupStageArchive || !strings.HasPrefix(res.Run.Detail, "archive failed:") {
			t.Fatalf("archive failure = %+v, %v", res, err)
		}
	})

	t.Run("upload failure", func(t *testing.T) {
		g := newRig(t)
		g.archive("archive data")
		g.objs.failPut = archiveSuffix
		res, err := g.runner.Run(ctx, g.m, "uploads", "hook")
		if err != nil || res.Run.Status != "failed" || res.Category != reason.BackupStageUpload || !strings.HasPrefix(res.Run.Detail, "upload failed:") {
			t.Fatalf("upload failure = %+v, %v", res, err)
		}
	})

	t.Run("sidecar failure", func(t *testing.T) {
		g := newRig(t)
		g.archive("archive data")
		g.objs.failPut = sidecarSuffix
		res, err := g.runner.Run(ctx, g.m, "uploads", "hook")
		if err != nil || res.Run.Status != "failed" || res.Category != reason.BackupStageSidecar || !strings.HasPrefix(res.Run.Detail, "sidecar failed:") {
			t.Fatalf("sidecar failure = %+v, %v", res, err)
		}
	})

	t.Run("command failure", func(t *testing.T) {
		g := newRig(t)
		g.m.Backups["dump"] = manifest.Backup{App: "files", Command: []string{"pg_dump"}, Destination: "offsite"}
		exit := 2
		g.runner.Commands = cmdRunnerFunc(func(_ context.Context, _ manifest.Manifest, _, _, _ string, _ manifest.Job, _ jobs.Streams) (jobs.Outcome, error) {
			return jobs.Outcome{Exit: &exit}, nil
		})
		res, err := g.runner.Run(ctx, g.m, "dump", "hook")
		if err != nil || res.Run.Status != "failed" || res.Category != reason.BackupStageCommand || !strings.HasPrefix(res.Run.Detail, "command failed:") {
			t.Fatalf("command failure = %+v, %v", res, err)
		}
	})
}
