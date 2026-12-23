package trivyscan

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unicode/utf8"

	"kedgr/internal/fsretry"
	"kedgr/internal/strictjson"
	"kedgr/internal/trivy"
)

const (
	stateFileName  = "state.json"
	maxRecordBytes = trivy.MaxReportBytes + 4096
	// reportGrowthBytes is what a finished scan's report leaves free below trivy.MaxReportBytes. Later copies of the
	// report carry the same images with more around them: a moved schedule, a failure reason, longer timestamps and a
	// new server name. Past the limit every reader would refuse them.
	reportGrowthBytes = 512
)

var (
	errInvalidRecord = errors.New("invalid trivy state record")
	errStorage       = errors.New("trivy storage unavailable")
)

type futureClaim struct {
	claimed   time.Time
	visibleAt time.Time
}

type record struct {
	Version int          `json:"version"`
	Claimed time.Time    `json:"claimed"`
	Report  trivy.Report `json:"report"`
}

func readRecord(dir string) (record, error) {
	if dir == "" {
		return record{}, errInvalidRecord
	}
	path := filepath.Join(dir, stateFileName)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, fs.ErrNotExist
	}
	if err != nil {
		return record{}, errStorage
	}
	if !info.Mode().IsRegular() {
		return record{}, errInvalidRecord
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return record{}, fs.ErrNotExist
		}
		return record{}, errStorage
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return record{}, errInvalidRecord
	}

	data, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return record{}, errStorage
	}
	if len(data) > maxRecordBytes || !utf8.Valid(data) {
		return record{}, errInvalidRecord
	}

	var wire struct {
		Version *int            `json:"version"`
		Claimed json.RawMessage `json:"claimed"`
		Report  json.RawMessage `json:"report"`
	}
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return record{}, errInvalidRecord
	}
	if wire.Version == nil || *wire.Version != 1 || !trivy.ValidTimestampSyntax(wire.Claimed) || len(wire.Report) == 0 {
		return record{}, errInvalidRecord
	}
	var claimed time.Time
	if err := json.Unmarshal(wire.Claimed, &claimed); err != nil {
		return record{}, errInvalidRecord
	}

	var report trivy.Report
	if err := json.Unmarshal(wire.Report, &report); err != nil {
		return record{}, errInvalidRecord
	}

	claimed = claimed.UTC()
	if report.Status == trivy.Pending {
		if !claimed.IsZero() {
			return record{}, errInvalidRecord
		}
	} else if claimed.IsZero() || claimed.Before(report.Slot) {
		return record{}, errInvalidRecord
	}

	r := record{Version: 1, Claimed: claimed, Report: report}
	at := recordVisibleAt(r)
	if at.IsZero() {
		at = report.Next
	}
	if err := trivy.ValidateReport(report, at); err != nil {
		return record{}, errInvalidRecord
	}
	return r, nil
}

func saveRecord(dir string, r record) error {
	if dir == "" || r.Version != 1 {
		return errInvalidRecord
	}
	// The reader bounds the report by itself, below the limit of the whole record.
	report, err := json.Marshal(r.Report)
	if err != nil || len(report) > trivy.MaxReportBytes {
		return errInvalidRecord
	}
	r.Claimed = r.Claimed.UTC()
	data, err := json.Marshal(r)
	if err != nil || len(data) > maxRecordBytes {
		return errInvalidRecord
	}

	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return errStorage
		}
	case err != nil:
		return errStorage
	case !info.IsDir():
		return errStorage
	}

	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return errStorage
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()             //nolint:errcheck // The failed write, chmod, sync, close or rename decides the result.
			_ = fsretry.Remove(tmpName) //nolint:errcheck // Best-effort cleanup of the unpublished temporary file.
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return errStorage
	}
	if _, err := tmp.Write(data); err != nil {
		return errStorage
	}
	if err := tmp.Sync(); err != nil {
		return errStorage
	}
	if err := tmp.Close(); err != nil {
		return errStorage
	}
	if err := fsretry.Rename(tmpName, filepath.Join(dir, stateFileName)); err != nil {
		return errStorage
	}
	renamed = true
	if err := syncDir(dir); err != nil {
		return errStorage
	}
	return nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func loadRecord(dir string, now time.Time) (record, error) {
	r, err := readRecord(dir)
	if err != nil {
		return record{}, err
	}
	if now.IsZero() || recordVisibleAt(r).After(now) {
		return record{}, errInvalidRecord
	}
	return r, nil
}

func recordVisibleAt(r record) time.Time {
	at := r.Claimed
	for _, candidate := range []time.Time{r.Report.Slot, r.Report.Finished, r.Report.LastSuccess} {
		if candidate.After(at) {
			at = candidate
		}
	}
	return at
}
