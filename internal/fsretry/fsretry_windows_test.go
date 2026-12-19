//go:build windows

package fsretry

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
)

func TestRefusedKnowsWhatWindowsSaysForAHeldFile(t *testing.T) {
	cases := []struct {
		name string
		call func(string, string, string) error
	}{
		{"held destination", func(_, held, other string) error {
			return os.Rename(other, held) //nolint:forbidigo // Inspect the raw OS error without retrying it.
		}},
		{"held source", func(dir, held, _ string) error {
			return os.Rename(held, filepath.Join(dir, "renamed")) //nolint:forbidigo // Inspect the raw OS error without retrying it.
		}},
		{"directory with a held file", func(dir, _, _ string) error {
			return os.Rename(dir, dir+"-renamed") //nolint:forbidigo // Inspect the raw OS error without retrying it.
		}},
		{"remove directory with a held file", func(dir, _, _ string) error {
			return os.RemoveAll(dir)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "dir")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			held := writeFixture(t, dir, "held", "old")
			other := writeFixture(t, root, "other", "new")
			hold(t, held)
			if err := tc.call(dir, held, other); err == nil || !refused(err) {
				t.Fatalf("refused(%v) should report a refusal", err)
			}
		})
	}
	t.Run("missing source", func(t *testing.T) {
		dir := t.TempDir()
		err := os.Rename(filepath.Join(dir, "missing"), filepath.Join(dir, "destination")) //nolint:forbidigo // Inspect the raw OS error without retrying it.
		if !errors.Is(err, os.ErrNotExist) || refused(err) {
			t.Fatalf("expected a missing-source error that is not a refusal, got %v", err)
		}
	})
}

func TestRenameKeepsTryingWhileTheFileIsHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		source := writeFixture(t, dir, "source", "new")
		destination := writeFixture(t, dir, "destination", "old")
		hold(t, destination)

		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- Rename(source, destination) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Rename returned before any retry: %v", err)
		default:
		}
		var err error
		select {
		case err = <-done:
		case <-time.After(time.Minute):
			t.Fatal("Rename did not finish")
		}
		var linkErr *os.LinkError
		if !errors.As(err, &linkErr) || !refused(err) {
			t.Fatalf("Rename = %T %v, want *os.LinkError wrapping a Windows refusal", err, err)
		}
		if elapsed := time.Since(start); elapsed != 2*time.Second {
			t.Errorf("Rename elapsed = %s, want 2s", elapsed)
		}
		if data, err := os.ReadFile(destination); err != nil || string(data) != "old" {
			t.Errorf("destination = %q, %v, want old content", data, err)
		}
		if _, err := os.Stat(source); err != nil {
			t.Errorf("source should still exist: %v", err)
		}
	})
}

func TestRemoveAllKeepsTryingWhileAFileIsHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		held := writeFixture(t, dir, "held", "old")
		hold(t, held)

		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- RemoveAll(dir) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("RemoveAll returned before any retry: %v", err)
		default:
		}
		var err error
		select {
		case err = <-done:
		case <-time.After(time.Minute):
			t.Fatal("RemoveAll did not finish")
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("RemoveAll = %v, want ERROR_SHARING_VIOLATION", err)
		}
		if elapsed := time.Since(start); elapsed != 2*time.Second {
			t.Errorf("RemoveAll elapsed = %s, want 2s", elapsed)
		}
		if _, err := os.Stat(held); err != nil {
			t.Errorf("held file should still exist: %v", err)
		}
	})
}

func writeFixture(t *testing.T, dir, name, contents string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func hold(t *testing.T, path string) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() {
		if err := windows.CloseHandle(handle); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(release)
	return release
}
