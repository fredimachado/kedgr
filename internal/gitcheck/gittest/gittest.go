// Package gittest runs git for tests, away from the developer's repositories and Git configuration. It also replaces one
// answer of git, so tests can see what a failed command does to a deploy.
package gittest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// homeVariables name the folders where git looks for the developer's settings, ignore rules and attributes.
var homeVariables = []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME"}

// Git exports GIT_DIR and the like to a hook and to git rebase -x. They leave the test process before any test runs, so
// code under test that starts a program cannot pass them on, in parallel tests too.
func init() {
	for _, entry := range os.Environ() {
		if isGitVariable(entry) {
			name, _, _ := strings.Cut(entry, "=")
			if err := os.Unsetenv(name); err != nil {
				panic(err)
			}
		}
	}
}

func isGitVariable(entry string) bool {
	return strings.HasPrefix(strings.ToUpper(entry), "GIT_")
}

// Env is the environment of the test process for a git that finds only the repository it is started in and none of the
// developer's settings.
func Env(t testing.TB) []string {
	t.Helper()
	home := t.TempDir()
	env := slices.DeleteFunc(os.Environ(), isGitVariable)
	for _, name := range homeVariables {
		env = append(env, name+"="+home)
	}
	// A commit otherwise leaves a git running in the background, which changes .git and the temporary folder under a test
	// (#888). Older gits only know gc.auto. A file, because git 2.25 does not know GIT_CONFIG_COUNT.
	config := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(config, []byte("[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+config)
}

// Command prepares git in dir with Env. Every git that a test starts comes from here; TestGitStartsOnlyInGittest checks it.
func Command(t testing.TB, dir string, args ...string) *exec.Cmd {
	t.Helper()
	// A caller may set Cancel, which needs a command made with a context.
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = Env(t)
	return cmd
}

// Run runs git in dir and returns its output without the space around it. A failure ends the test.
func Run(t testing.TB, dir string, args ...string) string {
	t.Helper()
	out, err := Command(t, dir, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// Init makes dir a repository with an identity, and gives the test an empty home folder, because the git of gitcheck reads
// the settings there. The test is skipped when git is not installed.
func Init(t testing.TB, dir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	home := t.TempDir()
	for _, name := range homeVariables {
		t.Setenv(name, home)
	}
	Run(t, dir, "init", "-q")
	// Written as a file because each git config call starts a process, which is slow on Windows.
	config, err := os.OpenFile(filepath.Join(dir, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.WriteString("[user]\n\temail = test@example.com\n\tname = Test\n[core]\n\tautocrlf = false\n"); err != nil {
		t.Fatal(err)
	}
	if err := config.Close(); err != nil {
		t.Fatal(err)
	}
}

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
