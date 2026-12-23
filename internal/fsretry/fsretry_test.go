package fsretry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRetryStopsOnceTheCallSucceeds(t *testing.T) {
	checkRetry(t, 3, nil, isHeld, 4, 7*time.Millisecond)
}

func TestRetryReportsARefusalThatOutlastsTheBudget(t *testing.T) {
	checkRetry(t, 10000, nil, isHeld, 27, 2*time.Second)
}

func TestRetryReturnsOtherErrorsAtOnce(t *testing.T) {
	err := errors.New("other failure")
	checkRetry(t, 0, err, isHeld, 1, 0)
}

var (
	errHeld    = errors.New("file held")
	errRunaway = errors.New("retry exceeded 10000 calls")
)

func isHeld(err error) bool {
	return errors.Is(err, errHeld)
}

func checkRetry(t *testing.T, refusals int, result error, isRefused func(error) bool, wantCalls int, wantPaused time.Duration) {
	t.Helper()
	calls := 0
	var lastErr error
	op := func() error {
		calls++
		switch {
		case calls > 10000:
			lastErr = errRunaway
		case calls <= refusals:
			lastErr = fmt.Errorf("attempt %d: %w", calls, errHeld)
		default:
			lastErr = result
		}
		return lastErr
	}
	var paused time.Duration
	got := retry(op, isRefused, func(d time.Duration) { paused += d })
	if got != lastErr || calls != wantCalls || paused != wantPaused {
		t.Errorf("retry = (%v, %d calls, %s paused), want (%v, %d calls, %s paused)",
			got, calls, paused, lastErr, wantCalls, wantPaused)
	}
}

func TestRemove(t *testing.T) {
	dir := t.TempDir()

	file := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(file, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Remove(file); err != nil {
		t.Fatalf("Remove(file) = %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file still exists after Remove: %v", err)
	}

	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(sub, "keep.txt")
	if err := os.WriteFile(nested, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Remove(sub); err == nil {
		t.Fatal("Remove(non-empty dir) succeeded, want error")
	}
	if got, err := os.ReadFile(nested); err != nil || string(got) != "keep" {
		t.Fatalf("nested file after failed Remove(dir) = (%q, %v), want (\"keep\", nil)", got, err)
	}
}
