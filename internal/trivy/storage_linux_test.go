//go:build linux

package trivy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestScannerDetectsFullFilesystemBeforeCleanup(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "scanner")
	record := filepath.Join(dir, "records.jsonl")
	probes := 0
	r := Runner{Dir: root, Socket: filepath.Join(dir, "docker.sock"), extraEnv: []string{
		"KEDGR_TEST_TRIVY_BIN=" + writeFakeTrivyWrapper(t, dir),
		"KEDGR_TEST_RECORD_FILE=" + record,
		"KEDGR_TEST_CREATE_TMPFILE=1", "KEDGR_TEST_EXIT_CODE=1", "KEDGR_TEST_STDERR_BYTES=100",
	}, availableBlocks: func(path string) (uint64, error) {
		probes++
		if path != root {
			t.Errorf("space probe path=%q, want scanner root %q", path, root)
		}
		recs := readRecords(t, record)
		if len(recs) != 1 {
			t.Fatalf("scanner invocations=%d, want 1", len(recs))
		}
		marker := filepath.Join(recs[0].TmpDir, "export-part.tar")
		if data, err := os.ReadFile(marker); err != nil || string(data) != "temporary-image-layer" {
			t.Errorf("export marker before space probe=%q, %v", data, err)
		}
		return 0, nil
	}}
	findings, err := r.Scan(context.Background(), testImageID)
	if err != ErrStorage || findings != nil {
		t.Errorf("exhausted scan: findings=%v error=%v, want nil, %v", findings, err, ErrStorage)
	}
	if probes != 1 {
		t.Errorf("space probes=%d, want 1 before cleanup", probes)
	}
	entries, err := os.ReadDir(filepath.Join(root, "tmp"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary root after exhausted scan=%v, %v, want empty", entries, err)
	}
}

func TestScannerFreeSpaceRequiresPositiveEvidence(t *testing.T) {
	for _, form := range []string{"scan", "update"} {
		for _, tc := range []struct {
			name     string
			blocks   uint64
			probeErr error
		}{
			{name: "free_blocks", blocks: 1},
			{name: "lookup_failure", probeErr: errors.New("private filesystem diagnostic")},
			{name: "exhausted"},
		} {
			t.Run(form+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				root := filepath.Join(dir, "scanner")
				probes := 0
				r := Runner{Dir: root, Socket: filepath.Join(dir, "docker.sock"), extraEnv: []string{
					"KEDGR_TEST_TRIVY_BIN=" + writeFakeTrivyWrapper(t, dir), "KEDGR_TEST_EXIT_CODE=1",
				}, availableBlocks: func(path string) (uint64, error) {
					probes++
					if path != root {
						t.Errorf("probe path=%q, want %q", path, root)
					}
					return tc.blocks, tc.probeErr
				}}
				want := ErrInvocation
				var findings []Finding
				var err error
				if form == "update" {
					err = r.Update(context.Background())
					want = ErrDatabase
				} else {
					findings, err = r.Scan(context.Background(), testImageID)
				}
				if tc.blocks == 0 && tc.probeErr == nil {
					want = ErrStorage
				}
				// Scan's launched-exit category unwraps to ErrInvocation. All public
				// text stays fixed, including failed block lookups with diagnostics.
				if !errors.Is(err, want) || err.Error() != want.Error() || findings != nil {
					t.Errorf("%s: findings=%v error=%v, want nil, %v", form, findings, err, want)
				}
				if want == ErrStorage && err != ErrStorage {
					t.Errorf("exhaustion error=%v, want exact ErrStorage", err)
				}
				if probes != 1 {
					t.Errorf("space probes=%d, want 1", probes)
				}
			})
		}
	}
}

func TestScannerSpaceCheckPreservesFailurePriority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result procResult
		want   error
	}{
		{name: "success"},
		{name: "priority", result: procResult{childStatus: statusPriorityFailed}, want: ErrPriority},
		{name: "invalid_child_arguments", result: procResult{childStatus: statusInvalidArgs}, want: ErrInvocation},
		{name: "output_overflow", result: procResult{overflow: true}, want: ErrOutputLimit},
		{name: "cancellation", want: context.Canceled},
		{name: "deadline", want: ErrTimeout},
		{name: "pipe_timeout", result: procResult{pipeTimeout: true}, want: ErrInvocation},
		{name: "exec_failure", result: procResult{childStatus: statusExecFailed}, want: ErrInvocation},
		{name: "launch_failure", result: procResult{waitErr: errors.New("private launch diagnostic")}, want: ErrInvocation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				root := filepath.Join(t.TempDir(), "scanner")
				probes, runs := 0, 0
				r := Runner{Dir: root, Socket: filepath.Join(root, "docker.sock"), updateTimeout: time.Minute,
					availableBlocks: func(string) (uint64, error) { probes++; return 0, nil },
					runProc: func(ctx context.Context, _ procSpec) procResult {
						runs++
						res := tc.result
						if tc.name != "success" && res.waitErr == nil {
							res.waitErr = &exec.ExitError{}
							res.exitCode = 1
						}
						if tc.name == "cancellation" {
							cancel()
						}
						if tc.name == "deadline" {
							started := time.Now()
							<-ctx.Done()
							if elapsed := time.Since(started); elapsed != time.Minute {
								t.Errorf("virtual deadline elapsed=%v, want 1m", elapsed)
							}
						}
						return res
					}}
				if err := r.Update(ctx); err != tc.want {
					t.Errorf("Update error=%v, want %v", err, tc.want)
				}
				if runs != 1 || probes != 0 {
					t.Errorf("process runs=%d probes=%d, want 1/0", runs, probes)
				}
				entries, err := os.ReadDir(filepath.Join(root, "tmp"))
				if err != nil || len(entries) != 0 {
					t.Fatalf("temporary root=%v, %v, want empty", entries, err)
				}
			})
		})
	}
}
