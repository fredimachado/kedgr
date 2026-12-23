package trivy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestRunnerRootResolvesParents(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent, alias := filepath.Join(base, "real"), filepath.Join(base, "alias")
	if err := os.MkdirAll(filepath.Join(parent, "scanner", "tmp", "scan-abandoned"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	linkedRoot := filepath.Join(parent, "linked")
	if err := os.Symlink(filepath.Join(parent, "scanner"), linkedRoot); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, dir, want string }{
		{"no alias", filepath.Join(parent, "scanner"), filepath.Join(parent, "scanner")},
		{"aliased parent", filepath.Join(alias, "scanner"), filepath.Join(parent, "scanner")},
		{"missing root", filepath.Join(alias, "new"), filepath.Join(parent, "new")},
		{"missing parents", filepath.Join(alias, "a", "b", "new"), filepath.Join(parent, "a", "b", "new")},
		{"root itself is a link", filepath.Join(alias, "linked"), linkedRoot},
	} {
		if got, err := (Runner{Dir: tc.dir}).cleanRoot(); err != nil || got != tc.want {
			t.Errorf("%s: root = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	for _, dir := range []string{"", "relative", filepath.Join("relative", "scanner")} {
		if got, err := (Runner{Dir: dir}).cleanRoot(); !errors.Is(err, ErrStorage) {
			t.Errorf("root of %q = %q, %v; want a storage refusal", dir, got, err)
		}
	}

	if err := (Runner{Dir: filepath.Join(alias, "a", "new")}).CleanTemp(); err != nil {
		t.Errorf("cleaning a missing folder: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "a")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cleaning created a folder: %v", err)
	}
	abandoned := filepath.Join(parent, "scanner", "tmp", "scan-abandoned")
	if err := (Runner{Dir: filepath.Join(alias, "linked")}).CleanTemp(); !errors.Is(err, ErrStorage) {
		t.Errorf("cleaning a linked root = %v, want a storage refusal", err)
	}
	if _, err := os.Lstat(abandoned); err != nil {
		t.Errorf("cleaning followed a linked root: %v", err)
	}
	if err := (Runner{Dir: filepath.Join(alias, "scanner")}).CleanTemp(); err != nil {
		t.Errorf("cleaning under an aliased parent: %v", err)
	}
	if _, err := os.Lstat(abandoned); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("abandoned files remain under an aliased parent: %v", err)
	}
}
