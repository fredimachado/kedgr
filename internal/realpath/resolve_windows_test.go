package realpath

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/dirtest"
)

func TestWithoutDevicePrefix(t *testing.T) {
	for in, want := range map[string]string{
		`\\?\C:\dev\kedgr.exe`:           `C:\dev\kedgr.exe`,
		`\\?\UNC\server\share\kedgr.exe`: `\\server\share\kedgr.exe`,
	} {
		if got := withoutDevicePrefix(in); got != want {
			t.Errorf("withoutDevicePrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveFollowsAJunctionToAPathLongerThanMaxPath(t *testing.T) {
	root := tree(t)
	long := filepath.Join(root, strings.Repeat("a", 100), strings.Repeat("b", 100), strings.Repeat("c", 100))
	if err := os.MkdirAll(long, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(long, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dirtest.Junction(t, filepath.Join(root, "junc"), filepath.Dir(filepath.Dir(long)))
	rel, err := filepath.Rel(filepath.Dir(filepath.Dir(long)), long)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(filepath.Join(root, "junc", rel, "file"))
	if want := filepath.Join(long, "file"); err != nil || got != want {
		t.Errorf("Resolve = %q, %v, want %q", got, err, want)
	}
}
