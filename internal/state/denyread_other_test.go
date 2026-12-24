//go:build !windows

package state

import (
	"os"
	"testing"
)

// denyRead keeps the file at path from being opened until allow is called. It skips the test as root, which opens any file.
func denyRead(t *testing.T, path string) (allow func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can open a file of mode 0000")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Chmod(path, 0600); err != nil {
			t.Error(err)
		}
	}
}
