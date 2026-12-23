//go:build windows

package fsretry

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// A handle opened without sharing delete causes access denied when replacing
// a file or renaming its directory, and a sharing violation when moving or
// deleting the held file itself.
func refused(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

// sleep pauses in real time, because it waits for another program. time.Sleep
// inside a testing/synctest bubble only moves the fake clock, which can use up
// the budget before the holder has run. A goroutine in a system call is not
// idle to synctest, so the clock stands still and synctest.Wait waits for it.
func sleep(d time.Duration) {
	windows.SleepEx(uint32(d.Milliseconds()), false)
}
