//go:build kedgr_e2e

package credtest

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"kedgr/internal/credstore"
)

func TestCloudflareFixtureStoreSharesOnlyItsDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "session")
	service := "synthetic-service/../with separators"
	a, err := NewFiles(dir, service)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewFiles(dir, service)
	if err != nil {
		t.Fatal(err)
	}
	key := credstore.Key{URL: "https://test.invalid/", Project: "../project", Environment: "env", Variable: "../session"}
	if err := a.Set(key, "credential-sentinel-one"); err != nil {
		t.Fatal("save failed")
	}
	if got, err := b.Get(key); err != nil || got != "credential-sentinel-one" {
		t.Fatal("independent store did not see saved credential")
	}
	if err := b.Set(key, "credential-sentinel-two"); err != nil {
		t.Fatal("replacement failed")
	}
	withoutSlash := key
	withoutSlash.URL = "https://test.invalid"
	if got, err := a.Get(withoutSlash); err != nil || got != "credential-sentinel-two" {
		t.Fatal("replacement or canonical account key not shared")
	}
	otherDir, err := NewFiles(filepath.Join(t.TempDir(), "session"), service)
	if err != nil {
		t.Fatal(err)
	}
	otherService, err := NewFiles(dir, service+"-other")
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []*Files{otherDir, otherService} {
		if _, err := store.Get(key); !errors.Is(err, credstore.ErrNotFound) {
			t.Fatal("directory or service isolation failed")
		}
	}
	for _, field := range []string{"url", "project", "environment", "variable"} {
		different := key
		switch field {
		case "url":
			different.URL += "other"
		case "project":
			different.Project += "other"
		case "environment":
			different.Environment += "other"
		case "variable":
			different.Variable += "other"
		}
		if _, err := b.Get(different); !errors.Is(err, credstore.ErrNotFound) {
			t.Fatalf("%s isolation failed", field)
		}
	}
	if err := otherService.Set(key, "unrelated-credential-sentinel"); err != nil {
		t.Fatal(err)
	}
	if removed, err := b.Delete(key); err != nil || !removed {
		t.Fatal("shared deletion failed")
	}
	if _, err := a.Get(key); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatal("deleted credential remained visible")
	}
	if removed, err := a.Delete(key); err != nil || removed {
		t.Fatal("absent deletion failed")
	}
	if got, err := otherService.Get(key); err != nil || got != "unrelated-credential-sentinel" {
		t.Fatal("deletion changed another namespace")
	}
	if a.Name() != "test file store" {
		t.Fatal("unexpected fixture store name")
	}
	if err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != dir && strings.Contains(path[len(dir):], "credential-sentinel") {
			t.Error("credential leaked into file name")
		}
		if path != dir {
			name := strings.TrimSuffix(entry.Name(), ".credential")
			if len(name) != 64 || strings.Trim(name, "0123456789abcdef") != "" {
				t.Error("store used a raw service, key or temporary file name")
			}
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			want := os.FileMode(0600)
			if entry.IsDir() {
				want = 0700
			}
			if info.Mode().Perm() != want {
				t.Errorf("fixture permissions %o, want %o", info.Mode().Perm(), want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFilesRefuseInvalidLocationsAndReturnSafeErrors(t *testing.T) {
	for _, tc := range []struct{ dir, service string }{{"", "service"}, {"relative", "service"}, {t.TempDir(), ""}} {
		if _, err := NewFiles(tc.dir, tc.service); !errors.Is(err, credstore.ErrUnavailable) {
			t.Fatal("invalid store accepted")
		}
	}
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFiles(dir, "service"); !errors.Is(err, credstore.ErrUnavailable) {
			t.Fatal("store accepted a public scenario directory")
		}
	}
	dir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(dir, []byte("path-secret-sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFiles(dir, "service"); !errors.Is(err, credstore.ErrUnavailable) || strings.Contains(err.Error(), "path-secret-sentinel") {
		t.Fatal("unsafe constructor failure")
	}
	store, err := NewFiles(filepath.Join(t.TempDir(), "private"), "service")
	if err != nil {
		t.Fatal(err)
	}
	key := credstore.Key{Variable: "key-secret-sentinel"}
	// A directory at the credential path makes reads, writes and deletion fail.
	path := store.path(key)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "child"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, getErr := store.Get(key)
	setErr := store.Set(key, "value-secret-sentinel")
	_, deleteErr := store.Delete(key)
	for _, err := range []error{getErr, setErr, deleteErr} {
		if !errors.Is(err, credstore.ErrUnavailable) {
			t.Fatal("store failure not classified")
		}
		for _, secret := range []string{dir, key.Variable, "value-secret-sentinel"} {
			if strings.Contains(err.Error(), secret) {
				t.Fatal("store error exposed private material")
			}
		}
	}
}
