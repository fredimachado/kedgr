package setup

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// interruptHeld runs the script that script builds around hold, a command that never ends by itself, and cancels the run
// while the shell is in hold. hold waits for one line at a time, and the lines go on after the cancellation, so the shell
// always reaches the end of a command after the signal, which is where it runs its trap.
func interruptHeld(t *testing.T, r *Local, script func(hold string) string) error {
	t.Helper()
	dir := t.TempDir()
	// Opened read-write, a FIFO opens without a peer, and closing it ends a read that waits.
	open := func(name string) *os.File {
		path := filepath.Join(dir, name)
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	held, next := open("held"), open("next")
	hold := "while :; do echo held > " + shellQuote(held.Name()) + "; read line; done < " + shellQuote(next.Name())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, script(hold), nil)
		ended <- err
	}()
	reached := make(chan struct{})
	go func() {
		lines := bufio.NewScanner(held)
		if !lines.Scan() {
			return
		}
		close(reached)
		<-ctx.Done()
		for {
			if _, err := next.WriteString("\n"); err != nil || !lines.Scan() {
				return
			}
		}
	}()
	select {
	case <-reached:
	case err := <-ended:
		t.Fatalf("the script ended before it was interrupted: %v", err)
	}
	cancel()
	return <-ended
}

// An interrupted cluster credential write starts the agent it stopped, and Run waits for that.
func TestInterruptedLocalScriptRestartsTheAgent(t *testing.T) {
	dir, tools := shellFixture(t)
	calls := filepath.Join(dir, "calls")
	shellTool(t, tools, "systemctl", `
if [ "$1" = show ]; then echo active; else echo "$*" >> "$CALLS"; fi
`)
	shellTool(t, tools, "kedgr", `echo healthy >> "$CALLS"`)
	t.Setenv("PATH", tools+":"+os.Getenv("PATH"))
	t.Setenv("CALLS", calls)
	r, err := NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	err = interruptHeld(t, r, func(hold string) string {
		return strings.ReplaceAll(clusterWriterScript("# held", "true", listenIP+":7700", "", hold, 60), binPath, filepath.Join(tools, "kedgr"))
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
	got, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if want := "stop kedgr\nstart kedgr\nhealthy\n"; string(got) != want {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestLocalScriptIgnoringTheSignalIsKilled(t *testing.T) {
	err := interruptHeld(t, &Local{grace: time.Millisecond}, func(hold string) string { return "trap '' TERM\n" + hold })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}
