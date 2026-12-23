// Package gittest replaces one answer of git, so tests can see what a failed command does to a deploy.
package gittest

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ReplaceHeadLookup puts a git first in PATH that runs lookup when it is asked for the commit HEAD names and hands every
// other command to the installed git. Both sh and cmd.exe run lookup, so it may use only what they share, such as echo
// and exit.
func ReplaceHeadLookup(t testing.TB, lookup string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	// HEAD is the sixth argument of: git -C DIR rev-parse --verify --quiet HEAD.
	name, script := "git", "#!/bin/sh\nif [ \"$6\" != HEAD ]; then exec \""+git+"\" \"$@\"; fi\n"+lookup+"\n"
	if runtime.GOOS == "windows" {
		name, script = "git.cmd", "@echo off\r\nif \"%6\"==\"HEAD\" goto lookup\r\n\""+git+"\" %*\r\nexit\r\n:lookup\r\n"+strings.ReplaceAll(lookup, "\n", "\r\n")+"\r\n"
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
