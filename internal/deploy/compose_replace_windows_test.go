//go:build windows

package deploy

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestReplaceProjectDirKeepsTryingWhileAStagedFileIsHeld(t *testing.T) {
	c := &Controller{StateDir: t.TempDir()}
	stage, err := c.newComposeDir(".plan-")
	if err != nil {
		t.Fatal(err)
	}
	held := writeComposeFixture(t, stage)
	hold(t, held)
	checkHeldComposeReplacement(t, c, stage, "shop-test-db", held)
}

func TestReplaceProjectDirKeepsTryingWhileAnOldFileIsHeld(t *testing.T) {
	const project = "shop-test-db"
	c := &Controller{StateDir: t.TempDir()}
	stage, err := c.newComposeDir(".plan-")
	if err != nil {
		t.Fatal(err)
	}
	dir := c.composeDir(project)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	held := writeComposeFixture(t, dir)
	hold(t, held)
	checkHeldComposeReplacement(t, c, stage, project, held)
}

// The retries pause in real time, so this takes the whole budget. A call that
// gave up at the first refusal would return far sooner.
func checkHeldComposeReplacement(t *testing.T, c *Controller, stage, project, held string) {
	t.Helper()
	start := time.Now()
	if _, err := c.replaceProjectDir(stage, project); !errors.Is(err, errComposeFiles) {
		t.Fatalf("replaceProjectDir = %v, want %v", err, errComposeFiles)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("replaceProjectDir elapsed = %s, want it to keep trying", elapsed)
	}
	if _, err := os.Stat(held); err != nil {
		t.Errorf("held Compose file should still exist: %v", err)
	}
}

func writeComposeFixture(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(path, []byte("services: {}\n"), 0600); err != nil {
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
