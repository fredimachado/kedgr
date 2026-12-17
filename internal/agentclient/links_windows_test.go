//go:build windows

package agentclient

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func TestProjectLinksKeepNativeWindowsPaths(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	links := ProjectLinks{"shop": dir + `\Mixed Case\日本語\..\checkout`, "blog": `\\server\share\kedgr\.kedgr`}
	if err := WriteProjectLinks(config, links); err != nil {
		t.Fatal(err)
	}
	got, err := ReadProjectLinks(config)
	if err != nil || !reflect.DeepEqual(got, links) {
		t.Fatalf("native paths = %v, %v", got, err)
	}
	for _, path := range []string{`C:checkout`, `\checkout`, `/checkout`} {
		if err := WriteProjectLinks(config, ProjectLinks{"shop": path}); err == nil {
			t.Errorf("accepted non-absolute Windows path %q", path)
		}
	}
}

func TestFailedProjectLinksReplacementKeepsTheOriginal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		config := filepath.Join(dir, "config.json")
		original := ProjectLinks{"shop": dir}
		if err := WriteProjectLinks(config, original); err != nil {
			t.Fatal(err)
		}
		path := linksPath(config)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		release := hold(t, path)
		done := make(chan error, 1)
		go func() { done <- WriteProjectLinks(config, ProjectLinks{"blog": dir}) }()
		synctest.Wait()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("replacement succeeded while original held")
			}
		case <-time.After(time.Minute):
			t.Fatal("replacement did not finish")
		}
		release()
		after, err := os.ReadFile(path)
		if err != nil || string(after) != string(before) {
			t.Fatalf("failed replacement changed original: %q, %v", after, err)
		}
		got, err := ReadProjectLinks(config)
		if err != nil || !reflect.DeepEqual(got, original) {
			t.Fatalf("original links = %v, %v", got, err)
		}
	})
}
