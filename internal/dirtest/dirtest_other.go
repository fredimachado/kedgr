//go:build !windows

// Package dirtest makes a directory unreadable for a test, on every OS the tests run on.
package dirtest

import (
	"os"
	"testing"
)

// Unlistable makes every listing of dir fail until the test ends. Root reads any directory, so the test is skipped for it.
func Unlistable(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("requires directory permissions enforced against a non-root user")
	}
	if err := os.Chmod(dir, 0300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Error(err)
		}
	})
}
