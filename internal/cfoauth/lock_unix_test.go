//go:build unix

package cfoauth

import (
	"errors"

	"golang.org/x/sys/unix"
)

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
