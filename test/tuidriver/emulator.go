//go:build unix

package main

import (
	"io"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"
)

func newEmulator(cols, rows int) *vt.SafeEmulator {
	em := vt.NewSafeEmulator(cols, rows)
	// vt v0.1.0 accepts margins outside the screen; stale frames can set them after a resize.
	em.RegisterCsiHandler('r', func(params ansi.Params) bool {
		top, _, _ := params.Param(0, 1)
		bottom, _, _ := params.Param(1, em.Emulator.Height())
		return top > em.Emulator.Height() || bottom > em.Emulator.Height()
	})
	em.RegisterCsiHandler('s', func(params ansi.Params) bool {
		left, _, _ := params.Param(0, 1)
		right, _, _ := params.Param(1, em.Emulator.Width())
		return left > em.Emulator.Width() || right > em.Emulator.Width()
	})
	// Advertise Synchronized Output (?2026) so Bubble Tea v2 brackets each frame
	// in CSI ? 2026 h … CSI ? 2026 l. vt v0.1.0 omits ?2026 from resetModes() and
	// would otherwise reply ModeNotRecognized (0).
	em.RegisterCsiHandler(ansi.Command('?', '$', 'p'), func(params ansi.Params) bool {
		if n, _, ok := params.Param(0, 0); ok && ansi.DECMode(n) == ansi.ModeSynchronizedOutput {
			_, _ = io.WriteString(em.InputPipe(), ansi.ReportMode(ansi.ModeSynchronizedOutput, ansi.ModeReset))
			return true
		}
		return false
	})
	return em
}
