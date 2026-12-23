// Package testalloc measures how much memory a call allocates, for tests that bound it.
package testalloc

import (
	"math"
	"runtime"
	"testing"
)

const maxRuns = 10

// Bytes runs run until one run allocates at most limit bytes, at most ten times, and returns the least a run
// allocated, including memory already reclaimed. What other goroutines allocate meanwhile can only add to a run, so
// they have to disturb every one to push the result over limit. run must build whatever a call consumes, such as a
// reader or a decode target, so every run does the same work. No collection is forced: it does not change the total,
// and on a loaded machine it can wait for a very long time.
func Bytes(tb testing.TB, limit uint64, run func()) uint64 {
	tb.Helper()
	least := uint64(math.MaxUint64)
	var before, after runtime.MemStats
	for range maxRuns {
		runtime.ReadMemStats(&before)
		run()
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
		if least <= limit {
			break
		}
	}
	return least
}
