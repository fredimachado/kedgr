package realpath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"kedgr/internal/dirtest"
)

// tree makes real/sub/file in a new folder and returns the folder, with its own links already followed.
func tree(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "real", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "sub", "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestResolveFollowsDirectoryJunctions(t *testing.T) {
	root := tree(t)
	dirtest.Junction(t, filepath.Join(root, "junc"), filepath.Join(root, "real"))
	dirtest.Junction(t, filepath.Join(root, "again"), filepath.Join(root, "junc"))
	for _, tc := range []struct{ path, want string }{
		{"junc", "real"},
		{"junc/sub", "real/sub"},
		{"junc/sub/file", "real/sub/file"},
		{"again", "real"},
		{"again/sub/file", "real/sub/file"},
	} {
		got, err := Resolve(filepath.Join(root, tc.path))
		if want := filepath.Join(root, tc.want); err != nil || got != want {
			t.Errorf("Resolve(%s) = %q, %v, want %q", tc.path, got, err, want)
		}
	}
}

func TestResolveReportsAPathThatIsNotThere(t *testing.T) {
	root := tree(t)
	dirtest.Junction(t, filepath.Join(root, "junc"), filepath.Join(root, "real"))
	gone := filepath.Join(root, "gone")
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	dirtest.Junction(t, filepath.Join(root, "dangling"), gone)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"missing", "junc/missing", "junc/sub/missing/file", "dangling", "dangling/file"} {
		if got, err := Resolve(filepath.Join(root, path)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Resolve(%s) = %q, %v, want fs.ErrNotExist", path, got, err)
		}
	}
}

// Only a path that filepath.EvalSymlinks cannot follow is asked of Windows, which would answer with an absolute path and
// with the folder behind a mapped or subst drive.
func TestResolveAnswersAsEvalSymlinksWhereThatFollowsEveryLink(t *testing.T) {
	root := tree(t)
	t.Chdir(root)
	path := filepath.Join("real", "sub", "file")
	if got, err := Resolve(path); err != nil || got != path {
		t.Errorf("Resolve(%s) = %q, %v, want it unchanged", path, got, err)
	}
}
