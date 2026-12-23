package testalloc

import (
	"fmt"
	"testing"
)

var sink, otherSink []byte

const size, other = 64 << 10, 8 << 20

func TestBytesRunsOnceWithinTheLimit(t *testing.T) {
	runs := 0
	got := Bytes(t, 2*size, func() {
		runs++
		sink = make([]byte, size)
	})
	if runs != 1 || got < size || got > 2*size {
		t.Fatalf("Bytes = %d after %d runs, want at least %d after 1", got, runs, size)
	}
}

// Another goroutine's allocations are part of the process total while they happen during a run.
func TestBytesLeavesOutOtherGoroutines(t *testing.T) {
	for _, noisy := range []int{1, 9} {
		t.Run(fmt.Sprintf("noisy=%d", noisy), func(t *testing.T) {
			runs := 0
			got := Bytes(t, 2*size, func() {
				runs++
				sink = make([]byte, size)
				if runs <= noisy {
					done := make(chan struct{})
					go func() {
						otherSink = make([]byte, other)
						close(done)
					}()
					<-done
				}
			})
			if runs != noisy+1 || got < size || got > 2*size {
				t.Fatalf("Bytes = %d after %d runs, want at least %d after %d", got, runs, size, noisy+1)
			}
		})
	}
}

func TestBytesReportsARunThatStaysOverTheLimit(t *testing.T) {
	runs := 0
	got := Bytes(t, size/2, func() {
		runs++
		sink = make([]byte, size)
	})
	if runs != 10 || got < size {
		t.Fatalf("Bytes = %d after %d runs, want at least %d after 10", got, runs, size)
	}
}
