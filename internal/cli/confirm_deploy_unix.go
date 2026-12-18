//go:build unix

package cli

import (
	"context"
	"io"
	"os"

	"github.com/charmbracelet/x/term"
	"golang.org/x/sys/unix"
)

func readTerminalConfirmation(ctx context.Context, in *os.File, out io.Writer, prompt string) (string, error) {
	state, err := term.MakeRaw(in.Fd())
	if err != nil {
		return "", err
	}
	defer term.Restore(in.Fd(), state) //nolint:errcheck // The entered confirmation, cancellation, or input error determines the result.
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		return "", err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); _, _ = unix.Write(p[1], []byte{1}) }) //nolint:errcheck // The pipe stays open and empty until this single wake byte; cancellation determines the result.
	defer func() {
		if !stop() {
			<-done
		}
		unix.Close(p[0]) //nolint:errcheck // The poll and input result is already known before releasing this read handle.
		unix.Close(p[1]) //nolint:errcheck // The callback has finished and the poll result is already known.
	}()
	if err := writeConfirmationPrompt(ctx, out, prompt); err != nil {
		return "", err
	}
	fds := []unix.PollFd{{Fd: int32(in.Fd()), Events: unix.POLLIN}, {Fd: int32(p[0]), Events: unix.POLLIN}}
	var line confirmationLine
	for {
		_, err := unix.Poll(fds, -1)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", err
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) == 0 {
			continue
		}
		var b [1]byte
		n, err := unix.Read(int(in.Fd()), b[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", io.EOF
		}
		end, err := line.add(b[0], out)
		if err != nil {
			return "", err
		}
		if end {
			return line.answer(), nil
		}
	}
}
