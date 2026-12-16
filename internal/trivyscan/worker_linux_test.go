//go:build linux

package trivyscan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"kedgr/internal/trivy"
)

func TestWorkerRefusesSymlinkScannerRoot(t *testing.T) {
	outside := t.TempDir()
	files := map[string]string{
		filepath.Join(outside, "tmp", "scan-abandoned", "export.tar"): "outside export",
		filepath.Join(outside, "cache", "db", "trivy.db"):             "outside database",
	}
	for path, value := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(t.TempDir(), "scanner")
	if err := os.Symlink(outside, root); err != nil {
		t.Fatal(err)
	}
	w, _ := defaultWorkerFixture(root, 2, time.UTC, trivy.Runner{Dir: root})
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	if err := w.Load(now); err != nil {
		t.Fatal(err)
	}
	snap := w.Snapshot()
	if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage {
		t.Errorf("symlink root health = %s/%s, want failed/unavailable storage", snap.Status, snap.Reason)
	}
	if err := trivy.ValidateReport(snap, now); err != nil {
		t.Errorf("invalid health: %v", err)
	}
	for path, value := range files {
		if data, err := os.ReadFile(path); err != nil || string(data) != value {
			t.Errorf("outside file changed: %s: %q, %v", path, data, err)
		}
	}
}
