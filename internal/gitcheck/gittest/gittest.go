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
	// HEAD is the sixth argument of: git -C DIR rev-parse --verify --quiet HEAD.
	replace(t, "6", "HEAD", lookup)
}

// ReplaceStatus is ReplaceHeadLookup for git status.
func ReplaceStatus(t testing.TB, lookup string) {
	t.Helper()
	// status is the fourth argument of: git -C DIR --literal-pathspecs status --porcelain=v1 -z --untracked-files=all -- FILE.
	replace(t, "4", "status", lookup)
}

// ReplaceIgnoreLookup is ReplaceHeadLookup for the question whether git ignores a file. On Windows the replaced git cannot
// run every command of a comparison with HEAD, because cmd.exe reads some of their arguments itself.
func ReplaceIgnoreLookup(t testing.TB, lookup string) {
	t.Helper()
	// check-ignore is the third argument of: git -C DIR check-ignore --quiet -- FILE.
	replace(t, "3", "check-ignore", lookup)
}

// replace runs lookup for the git commands whose argument at position is word.
func replace(t testing.TB, position, word, lookup string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	name, script := "git", "#!/bin/sh\nif [ \"$"+position+"\" != "+word+" ]; then exec \""+git+"\" \"$@\"; fi\n"+lookup+"\n"
	if runtime.GOOS == "windows" {
		name, script = "git.cmd", "@echo off\r\nif \"%"+position+"\"==\""+word+"\" goto lookup\r\n\""+git+"\" %*\r\nexit\r\n:lookup\r\n"+strings.ReplaceAll(lookup, "\n", "\r\n")+"\r\n"
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
