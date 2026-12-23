//go:build windows

package agentclient

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The retries pause in real time, so this takes the whole budget. A write that
// gave up at the first refusal would return far sooner.
func TestWriteConfigKeepsTryingWhileTheConfigIsHeld(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cli.json")
	const original = `{"projects":{"shop":{"environments":{"prod":{"url":"http://127.0.0.1:7710","token_env":"SHOP_PROD"}}}}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	prod := config.Projects["shop"].Environments["prod"]
	hold(t, path)
	if _, err := config.Put("shop", "test", Environment{URL: "http://127.0.0.1:7711", TokenEnv: "SHOP_TEST"}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	err = WriteConfig(path, config)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("WriteConfig = %v, want ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION", err)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("WriteConfig elapsed = %s, want it to keep trying", elapsed)
	}
	got, err := ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	envs := got.Projects["shop"].Environments
	if len(got.Projects) != 1 || len(envs) != 1 || envs["prod"] != prod {
		t.Errorf("config = %+v, want only the original shop/prod entry", got)
	}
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
