//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

// detachTerminal keeps an interactive shell from taking over the terminal the tests run in.
func detachTerminal(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
