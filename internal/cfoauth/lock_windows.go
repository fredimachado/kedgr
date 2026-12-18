//go:build windows

package cfoauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

func ensureLockDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return errors.New("lock directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid lock directory")
	}
	return nil
}

func openLockFile(path string) (*os.File, error) {
	if err := ensureLockDir(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
}

func unlockFileHandle(h windows.Handle) {
	var ov windows.Overlapped
	if err := windows.UnlockFileEx(h, 0, 1, 0, &ov); err != nil {
		return
	}
}

func makeWindowsUnlock(f *os.File) func() error {
	var once sync.Once
	return func() error {
		var retErr error
		once.Do(func() {
			var ov windows.Overlapped
			uErr := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ov)
			cErr := f.Close()
			if uErr != nil {
				retErr = uErr
			} else {
				retErr = cErr
			}
		})
		return retErr
	}
}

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

func lockSession(ctx context.Context, path string) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := openLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("open session lock: %w", err)
	}
	h := windows.Handle(f.Fd())

	var ov windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov); err == nil {
		return makeWindowsUnlock(f), nil
	} else if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		closeQuiet(f)
		return nil, fmt.Errorf("acquire session lock: %w", err)
	}

	ch := make(chan error, 1)
	var (
		mu       sync.Mutex
		canceled atomic.Bool
	)
	go func() {
		var blockOv windows.Overlapped
		lockErr := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &blockOv)
		mu.Lock()
		wasCanceled := canceled.Load()
		if wasCanceled {
			if lockErr == nil {
				unlockFileHandle(h)
			}
			closeQuiet(f)
		}
		mu.Unlock()
		ch <- lockErr
	}()

	select {
	case lockErr := <-ch:
		if lockErr != nil {
			closeQuiet(f)
			return nil, fmt.Errorf("acquire session lock: %w", lockErr)
		}
		return makeWindowsUnlock(f), nil
	case <-ctx.Done():
		mu.Lock()
		canceled.Store(true)
		select {
		case lockErr := <-ch:
			if lockErr == nil {
				unlockFileHandle(h)
			}
			closeQuiet(f)
		default:
			// Waiter goroutine still holds handle and will unlock + close once LockFileEx returns.
		}
		mu.Unlock()
		return nil, ctx.Err()
	}
}
