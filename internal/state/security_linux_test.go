//go:build linux

package state

import (
	"os"
	"path/filepath"
	"testing"
)

const strictKeyMode = true

func TestDatabaseRejectsRedirects(t *testing.T) {
	for _, name := range []string{"state.db", "state.db-wal", "state.db-shm", "state.db-journal"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			key := filepath.Join(dir, "key")
			if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if name != "state.db" {
				// The sidecar check must run even when state.db is absent.
				AllowFreshDatabase(t, dir)
			}
			if s, err := Open(dir, key, "test"); err == nil {
				s.Close()
				t.Fatal("accepted symlink")
			}
			b, _ := os.ReadFile(target)
			if string(b) != "untouched" {
				t.Fatal("target changed")
			}
		})
	}
}

// An unfinished database is removed, never opened, so an unsafe one is replaced without following or writing through it.
func TestOpenReplacesAnUnsafeUnfinishedDatabase(t *testing.T) {
	for name, plant := range map[string]func(target, creating string) error{
		"symlink":   os.Symlink,
		"hard link": os.Link,
		"open mode": func(_, creating string) error {
			if err := os.WriteFile(creating, []byte("planted"), 0600); err != nil {
				return err
			}
			return os.Chmod(creating, 0666)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, key := emptyState(t)
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := plant(target, filepath.Join(dir, "state.db.creating")); err != nil {
				t.Fatal(err)
			}
			AllowFreshDatabase(t, dir)
			s, err := Open(dir, key, "test")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "untouched" {
				t.Errorf("target = %q, %v", b, err)
			}
			if err := checkPrivateFile(filepath.Join(dir, "state.db")); err != nil {
				t.Errorf("state.db: %v", err)
			}
			if files := stateFiles(t, dir); len(files) != 1 {
				t.Errorf("the state directory holds %d files, want only state.db", len(files))
			}
		})
	}
}
func TestDatabaseRejectsHardLink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	os.WriteFile(key, make([]byte, 32), 0600)
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("untouched"), 0600)
	if err := os.Link(target, filepath.Join(dir, "state.db")); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, key, "test"); err == nil {
		s.Close()
		t.Fatal("accepted hard link")
	}
}
