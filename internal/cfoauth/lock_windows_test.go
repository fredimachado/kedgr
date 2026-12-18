//go:build windows

package cfoauth

import (
	"errors"

	"golang.org/x/sys/windows"
)

func tryLockSession(path string) (func() error, bool, error) {
	f, err := openLockFile(path)
	if err != nil {
		return nil, false, err
	}
	var ov windows.Overlapped
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)
	if err == nil {
		return makeWindowsUnlock(f), true, nil
	}
	closeQuiet(f)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return nil, false, nil
	}
	return nil, false, err
}
