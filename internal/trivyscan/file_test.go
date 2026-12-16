package trivyscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"kedgr/internal/trivy"
)

// successRecord is a valid record of one successful scan of imgA with one
// finding, claimed at slot and finished at finished.
func successRecord(slot, finished, next time.Time) record {
	return record{
		Version: 1,
		Claimed: slot,
		Report: trivy.Report{
			Version:     1,
			Server:      "agent",
			NodeID:      "node-agent",
			Slot:        slot,
			Finished:    finished,
			Next:        next,
			LastSuccess: finished,
			Status:      trivy.Succeeded,
			Images: []trivy.Image{
				{
					ID:     imgA,
					Owners: []trivy.Workload{{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}},
					Findings: []trivy.Finding{
						{Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL"},
					},
				},
			},
		},
	}
}

// paddedRecord returns r's JSON followed by legal trailing whitespace up to
// size bytes, so a reader that truncates at the limit still sees a whole record.
func paddedRecord(t *testing.T, r record, size int) []byte {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > size {
		t.Fatalf("record is %d bytes, larger than the %d-byte pad target", len(data), size)
	}
	return append(data, bytes.Repeat([]byte(" "), size-len(data))...)
}

// cutRecord returns r's JSON cut off offset bytes after the first marker.
func cutRecord(t *testing.T, r record, marker string, offset int) []byte {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(data, []byte(marker))
	if i < 0 || i+offset >= len(data) {
		t.Fatalf("marker %q not found inside %s", marker, data)
	}
	return data[:i+offset]
}

func TestRecordRoundTripAndCorruptRejection(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 2, 5, 0, 0, time.UTC)
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	next := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)

	if _, err := loadRecord(dir, now); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing state loadRecord() error = %v, want fs.ErrNotExist", err)
	}

	want := successRecord(slot, now, next)

	if err := saveRecord(dir, want); err != nil {
		t.Fatalf("saveRecord() error = %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, stateFileName))
		if err != nil {
			t.Fatalf("stat state file: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("state file mode = %04o, want 0600", got)
		}
	}

	got, err := loadRecord(dir, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("loadRecord() error = %v", err)
	}
	if got.Version != 1 || !got.Claimed.Equal(slot) || got.Report.Status != trivy.Succeeded || len(got.Report.Images) != 1 {
		t.Fatalf("loadRecord() = %+v, want %+v", got, want)
	}

	// Verify no leftover temp files remain in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != stateFileName {
		t.Fatalf("dir entries = %v, want only %s", entries, stateFileName)
	}

	// Corrupt JSON must be rejected.
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}
	if _, err := loadRecord(dir, now.Add(time.Minute)); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("corrupt state loadRecord() error = %v, want non-NotExist error", err)
	}

	// Missing required fields must be rejected.
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatalf("write incomplete state: %v", err)
	}
	if _, err := loadRecord(dir, now.Add(time.Minute)); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("incomplete state loadRecord() error = %v, want non-NotExist error", err)
	}
}

func TestRecordRejectsOversizeAndPartialWrites(t *testing.T) {
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	finished := slot.Add(5 * time.Minute)
	valid := successRecord(slot, finished, slot.Add(24*time.Hour))
	at := finished.Add(time.Minute)

	t.Run("exactly_at_limit_loads", func(t *testing.T) {
		dir := t.TempDir()
		data := paddedRecord(t, valid, maxRecordBytes)
		if err := os.WriteFile(filepath.Join(dir, stateFileName), data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := loadRecord(dir, at)
		if err != nil {
			t.Fatalf("loadRecord() of a %d-byte record error = %v, want nil", len(data), err)
		}
		if !got.Claimed.Equal(slot) || got.Report.Status != trivy.Succeeded || len(got.Report.Images) != 1 || len(got.Report.Images[0].Findings) != 1 {
			t.Fatalf("loadRecord() = %+v, want the padded success record", got)
		}
	})

	for _, tc := range []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{"one_byte_over_limit", func(t *testing.T) []byte { return paddedRecord(t, valid, maxRecordBytes+1) }},
		{"cut_inside_claimed", func(t *testing.T) []byte { return cutRecord(t, valid, `"claimed":"`, 15) }},
		{"cut_inside_finding", func(t *testing.T) []byte { return cutRecord(t, valid, `"CVE-2026-0001"`, 6) }},
		{"cut_before_outer_closing_brace", func(t *testing.T) []byte {
			data, err := json.Marshal(valid)
			if err != nil {
				t.Fatal(err)
			}
			return data[:len(data)-1]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, stateFileName), tc.data(t), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := loadRecord(dir, at)
			if !errors.Is(err, errInvalidRecord) || errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("loadRecord() = %+v, %v; want errInvalidRecord", got, err)
			}
		})
	}
}
