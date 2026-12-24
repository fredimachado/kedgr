//go:build unix

package manifest

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Opening a pipe with no writer waits for one, so each call below returns only if the pipe is never opened.
func TestHasAliasReturnsWhereAManifestFileIsAPipe(t *testing.T) {
	const aliases = "aliases:\n  version: history api\n"
	pipe := func(t *testing.T, path string) {
		t.Helper()
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"kedgr.yml", "kedgr.dev.yml"} {
		for _, linked := range []bool{false, true} {
			name := file
			if linked {
				name += " linked"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				if file != "kedgr.yml" {
					if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(aliases), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				path := filepath.Join(dir, file)
				if linked {
					target := filepath.Join(t.TempDir(), "pipe")
					pipe(t, target)
					if err := os.Symlink(target, path); err != nil {
						t.Fatal(err)
					}
				} else {
					pipe(t, path)
				}
				if HasAlias(dir, "dev", "version") {
					t.Error("a pipe gave an alias")
				}
			})
		}
	}
}
