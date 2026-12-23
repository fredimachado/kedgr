package engine

import (
	"os"
	"path/filepath"
	"testing"

	"kedgr/internal/dirtest"
)

// A project's directory holds nothing foreign when every entry is compose.yaml or dot-named: Compose keeps its own files
// in its home, which Run makes the directory.
func TestForeignComposeFiles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  bool
	}{
		{"an earlier release's directory", []string{"compose.yaml", ".env"}, false},
		{"a node's directory", []string{"compose.yaml", ".env", ".kedgr-committed"}, false},
		{"Compose's cache and provider metadata", []string{"compose.yaml", ".env", ".cache/docker-compose/oci/a/compose.yaml", ".docker/compose/providers/p.json"}, false},
		{"a replacement cut short", []string{".env"}, false},
		{"a file", []string{"compose.yaml", ".env", "notes.txt"}, true},
		{"a directory", []string{"compose.yaml", ".env", "data/rows.db"}, true},
		{"another Compose file", []string{"compose.yaml", "compose.yml"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range tc.files {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := ForeignComposeFiles(dir); err != nil || got != tc.want {
				t.Fatalf("ForeignComposeFiles = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
	t.Run("absent, or not a directory", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "file")
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
		paths := []string{filepath.Join(dir, "absent"), file}
		link := filepath.Join(dir, "link")
		if err := os.Symlink(dir, link); err == nil { // Windows may not allow a symlink.
			paths = append(paths, link)
		}
		for _, p := range paths {
			if got, err := ForeignComposeFiles(p); got || err != nil {
				t.Errorf("ForeignComposeFiles(%s) = %v, %v; want none", filepath.Base(p), got, err)
			}
		}
	})
	t.Run("unlistable", func(t *testing.T) {
		dir := t.TempDir()
		dirtest.Unlistable(t, dir)
		if got, err := ForeignComposeFiles(dir); err == nil {
			t.Fatalf("ForeignComposeFiles of a directory it cannot list = %v, nil", got)
		}
	})
}
