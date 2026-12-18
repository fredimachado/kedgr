//go:build kedgr_e2e

package credtest

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"kedgr/internal/credstore"
	"kedgr/internal/fsretry"
)

// Files is an explicitly isolated, test-only credential store shared by CLI processes.
// It deliberately has no OS credential-store fallback.
type Files struct{ dir string }

var errFilesUnavailable = fmt.Errorf("%w: test credential file operation failed", credstore.ErrUnavailable)

// NewFiles opens a synthetic service namespace under an absolute private scenario directory.
func NewFiles(dir, service string) (*Files, error) {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Dir(filepath.Clean(dir)) == filepath.Clean(dir) || service == "" {
		return nil, errFilesUnavailable
	}
	if err := privateFilesDirectory(dir); err != nil {
		return nil, errFilesUnavailable
	}
	namespace := sha256.Sum256([]byte(service))
	path := filepath.Join(dir, fmt.Sprintf("%x", namespace))
	if err := privateFilesDirectory(path); err != nil {
		return nil, errFilesUnavailable
	}
	return &Files{dir: path}, nil
}

func privateFilesDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return errFilesUnavailable
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errFilesUnavailable
	}
	// Windows enforces access through the scenario directory's ACL, not Unix mode bits.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return errFilesUnavailable
	}
	return nil
}

// Name identifies the fixture without disclosing a private path or namespace.
func (s *Files) Name() string { return "test file store" }

func (s *Files) path(k credstore.Key) string {
	name := sha256.Sum256([]byte(k.Account()))
	return filepath.Join(s.dir, fmt.Sprintf("%x.credential", name))
}

// Get reads the same account key used by Memory and the OS store.
func (s *Files) Get(k credstore.Key) (string, error) {
	value, err := os.ReadFile(s.path(k))
	if errors.Is(err, os.ErrNotExist) {
		return "", credstore.ErrNotFound
	}
	if err != nil {
		return "", errFilesUnavailable
	}
	return string(value), nil
}

// Set atomically replaces one credential, keeping partial writes out of other processes.
func (s *Files) Set(k credstore.Key, value string) error {
	file, err := os.CreateTemp(s.dir, ".credential-*")
	if err != nil {
		return errFilesUnavailable
	}
	name := file.Name()
	defer func() {
		_ = fsretry.Remove(name) //nolint:errcheck // The save error determines failure; after successful rename this path is absent.
	}()
	_, writeErr := file.WriteString(value)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errFilesUnavailable
	}
	if err := fsretry.Rename(name, s.path(k)); err != nil {
		return errFilesUnavailable
	}
	return nil
}

// Delete removes only the selected service and account's credential.
func (s *Files) Delete(k credstore.Key) (bool, error) {
	err := fsretry.Remove(s.path(k))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errFilesUnavailable
	}
	return true, nil
}
