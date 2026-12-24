package keycopy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/fsretry"
	"kedgr/internal/scope"
)

func listing(t *testing.T, root string) []string {
	t.Helper()
	var entries []string
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// On Windows the times in a directory listing can be out of date.
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		entries = append(entries, path+" "+info.Mode().String()+" "+info.ModTime().String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestKept(t *testing.T) {
	key := testKey(50)
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, kedgr, keys, file string)
		want bool
	}{
		{"private", func(*testing.T, string, string, string) {}, true},
		{"shared .kedgr", func(t *testing.T, kedgr, _, _ string) { share(t, kedgr, true) }, true},
		{"shared keys", func(t *testing.T, _, keys, _ string) { share(t, keys, true) }, false},
		{"shared file", func(t *testing.T, _, _, file string) { share(t, file, false) }, false},
		{"no copy", func(t *testing.T, kedgr, _, file string) {
			share(t, kedgr, true)
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"other bytes", func(t *testing.T, kedgr, _, file string) {
			share(t, kedgr, true)
			if err := os.WriteFile(file, testKey(51), 0600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"longer file", func(t *testing.T, _, _, file string) {
			if err := os.WriteFile(file, append(testKey(50), 0), 0600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"linked .kedgr", func(t *testing.T, kedgr, _, _ string) { moveBehindLink(t, kedgr) }, false},
		{"linked keys", func(t *testing.T, _, keys, _ string) { moveBehindLink(t, keys) }, false},
		{"linked file", func(t *testing.T, _, _, file string) {
			if err := fsretry.Rename(file, file+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(file+".old", file); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("file symlinks unavailable: %v", err)
				}
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			file, _, err := Save(home, testID, key)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(t, filepath.Join(home, ".kedgr"), filepath.Dir(file), file)
			before := listing(t, home)
			path, ok := Kept(home, testID, key)
			if ok != tc.want || ok && path != file || !ok && path != "" {
				t.Errorf("kept = %q, %v; want %v", path, ok, tc.want)
			}
			if after := listing(t, home); !slices.Equal(before, after) {
				t.Errorf("entries changed from %v to %v", before, after)
			}
		})
	}
}

func moveBehindLink(t *testing.T, dir string) {
	t.Helper()
	if err := fsretry.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := plantLink(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyARefusedFolderIsErrNotPrivate(t *testing.T) {
	key := testKey(54)
	failSync := func(t *testing.T) {
		realSync := syncDir
		t.Cleanup(func() { syncDir = realSync })
		syncDir = func(*os.File) error { return errors.New("injected sync failure") }
	}
	for _, tc := range []struct {
		name   string
		edit   func(t *testing.T, kedgr string)
		reason string
		want   bool
	}{
		{"shared .kedgr", func(t *testing.T, kedgr string) { share(t, kedgr, true) }, ".kedgr is not a private folder of yours", true},
		{"shared keys", func(t *testing.T, kedgr string) { share(t, filepath.Join(kedgr, "keys"), true) }, "keys is not a private folder of yours", true},
		{"failed sync after publication", func(t *testing.T, _ string) { failSync(t) }, "injected sync failure", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			// Another key's copy makes the folders, so a failed sync comes after the file is published.
			if _, _, err := Save(home, testID, testKey(55)); err != nil {
				t.Fatal(err)
			}
			tc.edit(t, filepath.Join(home, ".kedgr"))
			_, _, err := Save(home, testID, key)
			if err == nil || !strings.HasSuffix(err.Error(), tc.reason) || errors.Is(err, ErrNotPrivate) != tc.want {
				t.Errorf("save: %v, ErrNotPrivate %v; want %v", err, errors.Is(err, ErrNotPrivate), tc.want)
			}
			// Kept alone cannot tell a copy whose save failed after publication from an earlier one.
			if _, ok := Kept(home, testID, key); ok == tc.want {
				t.Errorf("published copy = %v, want %v", ok, !tc.want)
			}
		})
	}
}

func TestKeptCreatesNothing(t *testing.T) {
	home := t.TempDir()
	if path, ok := Kept(home, testID, testKey(52)); ok || path != "" {
		t.Fatalf("kept = %q, %v in an empty home", path, ok)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("home has %d entries, %v", len(entries), err)
	}
}

func TestKeptRefusesInvalidInput(t *testing.T) {
	home := t.TempDir()
	key := testKey(53)
	if _, _, err := Save(home, testID, key); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(home))
	for _, tc := range []struct {
		home string
		id   scope.ID
		key  []byte
	}{
		{"", testID, key}, {filepath.Base(home), testID, key},
		{home, scope.ID{Project: "../x", Environment: "prod"}, key}, {home, testID, key[:31]},
	} {
		if path, ok := Kept(tc.home, tc.id, tc.key); ok || path != "" {
			t.Errorf("kept = %q, %v for home %q and %s", path, ok, tc.home, tc.id)
		}
	}
}
