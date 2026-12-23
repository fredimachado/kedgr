package monitor

import "sync/atomic"

// repanicRuntimeErrors makes execute let a runtime.Error leave it. A test turns it on, because a recovered fault hides a
// broken fake, and on Windows it can corrupt memory (golang/go#81238).
var repanicRuntimeErrors atomic.Bool

// RepanicRuntimeErrorsForTest sets whether a check's runtime.Error leaves the monitor instead of reporting unknown, and
// returns the previous setting. It is for tests only.
func RepanicRuntimeErrorsForTest(on bool) (was bool) {
	return repanicRuntimeErrors.Swap(on)
}
