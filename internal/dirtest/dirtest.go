// Package dirtest sets up the directories a test needs, on every OS the tests run on.
package dirtest

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"testing"
)

// Junction makes link a directory junction to the folder target until the test ends. It needs no special rights. Junctions
// are a Windows feature, so elsewhere the test is skipped.
func Junction(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("directory junctions are a Windows feature")
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v (%s)", err, out)
	}
	// Cleanups run last first, so this removes the junction before the temporary folders it points into.
	t.Cleanup(func() {
		if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Error(err)
		}
	})
}
