// Package dirtest makes a directory unreadable for a test, on every OS the tests run on.
package dirtest

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Unlistable makes every listing of dir fail until the test ends: it holds dir open without sharing it.
func Unlistable(t *testing.T, dir string) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := windows.CloseHandle(handle); err != nil {
			t.Error(err)
		}
	})
}
