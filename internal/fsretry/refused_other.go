//go:build !windows

package fsretry

import "time"

func refused(error) bool { return false }

// Nothing is refused here, so nothing ever pauses.
func sleep(time.Duration) {}
