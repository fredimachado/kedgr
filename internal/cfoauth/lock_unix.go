//go:build unix

package cfoauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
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
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func unlockFlock(fd int) {
	if err := unix.Flock(fd, unix.LOCK_UN); err != nil {
		return
	}
}

func makeFlockUnlock(f *os.File) func() error {
	var once sync.Once
	return func() error {
		var retErr error
		once.Do(func() {
			uErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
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
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		return makeFlockUnlock(f), true, nil
	}
	closeQuiet(f)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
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
	fd := int(f.Fd())

	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err == nil {
		return makeFlockUnlock(f), nil
	} else if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
		closeQuiet(f)
		return nil, fmt.Errorf("acquire session lock: %w", err)
	}

	ch := make(chan error, 1)
	var (
		mu       sync.Mutex
		canceled atomic.Bool
	)
	go func() {
		for {
			lockErr := unix.Flock(fd, unix.LOCK_EX)
			if errors.Is(lockErr, unix.EINTR) {
				if canceled.Load() {
					closeQuiet(f)
					ch <- context.Canceled
					return
				}
				continue
			}
			mu.Lock()
			wasCanceled := canceled.Load()
			if wasCanceled {
				if lockErr == nil {
					unlockFlock(fd)
				}
				closeQuiet(f)
			}
			mu.Unlock()
			ch <- lockErr
			return
		}
	}()

	select {
	case lockErr := <-ch:
		if lockErr != nil {
			closeQuiet(f)
			return nil, fmt.Errorf("acquire session lock: %w", lockErr)
		}
		return makeFlockUnlock(f), nil
	case <-ctx.Done():
		mu.Lock()
		canceled.Store(true)
		select {
		case lockErr := <-ch:
			if lockErr == nil {
				unlockFlock(fd)
			}
			closeQuiet(f)
		default:
			// Waiter goroutine still holds fd and will release + close once Flock returns.
		}
		mu.Unlock()
		return nil, ctx.Err()
	}
}
