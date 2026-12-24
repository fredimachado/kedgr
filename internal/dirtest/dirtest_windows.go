// Package dirtest sets up the directories a test needs, on every OS the tests run on.
package dirtest

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// Junction makes link a directory junction to the folder target until the test ends. It needs no special rights.
func Junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v (%s)", err, out)
	}
	// Cleanups run last first, so this removes the junction before the temporary folders it points into.
	t.Cleanup(func() { _ = os.Remove(link) })
}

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
