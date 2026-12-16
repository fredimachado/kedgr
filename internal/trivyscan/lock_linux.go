//go:build linux

package trivyscan

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockScannerDir(dir string) (*os.File, error) {
	if dir == "" {
		return nil, errStorage
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, errStorage
		}
	} else if err != nil || !info.IsDir() {
		return nil, errStorage
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errStorage
	}
	f := os.NewFile(uintptr(fd), dir)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close() //nolint:errcheck // The failed ownership acquisition determines the result; close releases the descriptor.
		return nil, errStorage
	}
	return f, nil
}
