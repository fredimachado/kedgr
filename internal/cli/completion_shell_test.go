package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// shellCompletions are lines completed by every shell that is installed. The lines that complete no command complete a
// file name, with the shell's own file completion.
var shellCompletions = []struct{ line, want string }{
	{"kedgr de", "deploy describe destroy"},
	{"kedgr secret ", "delete generate import list rm set"},
	{"kedgr deploy --d", "--detailed-exitcode --diff --dry-run"},
	{"kedgr setup --listen 10.0.0.1:7710 --lo", "--local"},
	{"kedgr deploy --config onl", "only-file.txt"},
	{"kedgr key id onl", "only-file.txt"},
	{"./kedgr de", "deploy describe destroy"},
}

// completionShell is a temporary directory to complete in, and the environment a shell needs to find the built CLI.
type completionShell struct {
	dir string
	env []string
}

// newCompletionShell builds the CLI. The directory it completes in holds only-file.txt and a kedgr of its own, which leaves
// the file ran behind when something runs it.
func newCompletionShell(t *testing.T) completionShell {
	t.Helper()
	bin := t.TempDir()
	name := "kedgr"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	build := exec.Command("go", "build", "-race=false", "-buildvcs=false", "-o", filepath.Join(bin, name), "../../cmd/kedgr")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	s := completionShell{dir: t.TempDir()}
	writeFiles(t, s.dir, map[string]string{"only-file.txt": "", "kedgr": "#!/bin/sh\n: >ran\n", "kedgr.cmd": "@echo off\r\ntype nul >ran\r\n"})
	if err := os.Chmod(filepath.Join(s.dir, "kedgr"), 0o700); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	// Windows PowerShell started from PowerShell 7 cannot load its own modules with the inherited PSModulePath.
	s.env = slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(strings.ToUpper(v), "PSMODULEPATH=") })
	s.env = append(s.env, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+home, "XDG_CONFIG_HOME="+home,
		"XDG_DATA_HOME="+home, "HISTFILE="+filepath.Join(home, "history"), "TERM=dumb",
		"KEDGR_CONFIG="+filepath.Join(home, "missing.json"), "KEDGR_TOKEN_STORE=none")
	return s
}

func (s completionShell) run(t *testing.T, stdin string, env []string, exe string, args ...string) string {
	t.Helper()
	cmd := exec.Command(exe, args...)
	cmd.Dir, cmd.Env = s.dir, append(slices.Clone(s.env), env...)
	cmd.Stdin = strings.NewReader(stdin)
	detachTerminal(cmd)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v\nstdout %s\nstderr %s", exe, err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func (s completionShell) read(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n"), "\n")
}

// ranNothing checks that completing ran neither the directory's kedgr nor a command a typed word names.
func (s completionShell) ranNothing(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "ran" || strings.HasPrefix(e.Name(), "PWN") {
			t.Errorf("completion ran a command that left %s", e.Name())
		}
	}
}

func lookShell(t *testing.T, name string) string {
	t.Helper()
	exe, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed", name)
	}
	// System32\bash.exe starts a Linux distribution, not a shell of this system.
	if root := os.Getenv("SystemRoot"); runtime.GOOS == "windows" && name == "bash" && strings.HasPrefix(strings.ToLower(exe), strings.ToLower(root)+`\`) {
		t.Skipf("%s: %s is the WSL launcher", name, exe)
	}
	return exe
}

func TestCompletionInShells(t *testing.T) {
	s := newCompletionShell(t)
	// bash completes through readline: each line is typed, completed with Tab, and kept as a comment, which history lists.
	t.Run("bash", func(t *testing.T) {
		exe := lookShell(t, "bash")
		writeFiles(t, s.dir, map[string]string{"rc.sh": `eval "$(kedgr completion bash)"
complete -p kedgr >registered
eval "real$(declare -f _kedgr_complete)"
_kedgr_complete() {
	real_kedgr_complete "$@"
	printf '%s\n' "${COMPREPLY[*]-}" >>replies
}
`})
		lines := make([]string, 0, len(shellCompletions)+5)
		for _, c := range shellCompletions {
			lines = append(lines, c.line)
		}
		// Words that would run a command if the script evaluated them.
		hostile := []string{
			"kedgr deploy -e \"a $(>PWN1)\" --dr",
			"kedgr deploy $(>PWN3) -e 'q' --js",
			// bash 5.2 calls no program's completion on a line with a backtick, so these only must run nothing.
			"kedgr deploy -e \"`>PWN2`\" --dr",
			"kedgr deploy --config `>PWN4` --js",
			"kedgr deploy \"$(>PWN5)",
		}
		lines = append(lines, hostile...)
		var input strings.Builder
		for _, line := range lines {
			input.WriteString(line + "\t\x01#\nhistory 2 >>typed\n")
		}
		s.run(t, input.String()+"exit 0\n", nil, exe, "--noprofile", "--rcfile", "rc.sh", "+m", "-i")
		if got, want := strings.Join(s.read(t, "registered"), "\n"), "complete -o default -F _kedgr_complete kedgr"; got != want {
			t.Errorf("registered %q, want %q", got, want)
		}
		var typed []string
		for _, line := range s.read(t, "typed") {
			if _, after, ok := strings.Cut(line, "  #"); ok {
				typed = append(typed, after)
			}
		}
		replies := s.read(t, "replies")
		if len(typed) != len(lines) || len(replies) < len(shellCompletions) {
			t.Fatalf("typed %q, replies %q", typed, replies)
		}
		for i, c := range shellCompletions {
			if c.want == "only-file.txt" {
				// No reply: readline completes the file name.
				if replies[i] != "" || !strings.HasSuffix(typed[i], " only-file.txt ") {
					t.Errorf("%q: replies %q, line %q", c.line, replies[i], typed[i])
				}
			} else if replies[i] != c.want {
				t.Errorf("%q: %q, want %q", c.line, replies[i], c.want)
			}
		}
		for i, want := range []string{"--dry-run ", "--json "} {
			if got := typed[len(shellCompletions)+i]; !strings.HasSuffix(got, want) {
				t.Errorf("%q: line %q, want it to end with %q", hostile[i], got, want)
			}
		}
		s.ranNothing(t)
	})
	// zsh completes only in a terminal, so the function is called with what the completion system gives it.
	t.Run("zsh", func(t *testing.T) {
		exe := lookShell(t, "zsh")
		const script = `compdef() { [[ $2 == kedgr ]] && registered=$1 }
compadd() { shift; print -r -- "$@" }
_default() { print -r -- only-file.txt }
eval "$(kedgr completion zsh)"
words=("${(@s: :)LINE}")
CURRENT=$#words
PREFIX=$words[CURRENT]
${registered:?no completion is registered for kedgr}
`
		for _, c := range shellCompletions {
			if got := strings.TrimSpace(s.run(t, "", []string{"LINE=" + c.line}, exe, "-f", "-c", script)); got != c.want {
				t.Errorf("%q: %q, want %q", c.line, got, c.want)
			}
		}
		s.run(t, "", []string{"LINE=kedgr $(>PWN1) `>PWN2` 'q' $(>PWN3)"}, exe, "-f", "-c", script)
		s.ranNothing(t)
	})
	t.Run("fish", func(t *testing.T) {
		exe := lookShell(t, "fish")
		complete := func(line string) string {
			out := s.run(t, "", []string{"LINE=" + line}, exe, "--no-config", "-c", `kedgr completion fish | source; complete -C "$LINE"`)
			var got []string
			for row := range strings.Lines(out) {
				name, _, _ := strings.Cut(strings.TrimSuffix(row, "\n"), "\t")
				got = append(got, name)
			}
			slices.Sort(got)
			return strings.Join(got, " ")
		}
		for _, c := range shellCompletions {
			if got := complete(c.line); got != c.want {
				t.Errorf("%q: %q, want %q", c.line, got, c.want)
			}
		}
		complete("kedgr deploy (touch PWN1) --config $(touch PWN2) -e '`' --js")
		s.ranNothing(t)
	})
	for _, name := range []string{"pwsh", "powershell"} {
		t.Run(name, func(t *testing.T) {
			exe := lookShell(t, name)
			lines := make([]string, 0, len(shellCompletions)+3)
			for _, c := range shellCompletions {
				lines = append(lines, c.line)
			}
			lines = append(lines,
				"kedgr.exe de",
				"kedgr deploy -e \"a $(Set-Content PWN1 x) ' b\" --dr",
				"kedgr deploy $(Set-Content PWN2 x) --config 'q' -e `$x --js")
			writeFiles(t, s.dir, map[string]string{
				"lines.txt": strings.Join(lines, "\n") + "\n",
				"complete.ps1": `kedgr completion powershell | Out-String | Invoke-Expression
foreach ($line in Get-Content -LiteralPath lines.txt) {
    $found = TabExpansion2 -inputScript $line -cursorColumn $line.Length
    @($found.CompletionMatches | ForEach-Object { $_.CompletionText -replace '^\.[\\/]' }) -join ' '
}
`,
			})
			args := []string{"-NoProfile", "-NonInteractive", "-File", "complete.ps1"}
			if runtime.GOOS == "windows" {
				args = append([]string{"-ExecutionPolicy", "Bypass"}, args...)
			}
			got := strings.Split(strings.TrimSuffix(strings.ReplaceAll(s.run(t, "", nil, exe, args...), "\r\n", "\n"), "\n"), "\n")
			want := make([]string, 0, len(lines))
			for _, c := range shellCompletions {
				want = append(want, c.want)
			}
			want = append(want, "deploy describe destroy", "--dry-run", "--json")
			if len(got) != len(want) {
				t.Fatalf("output %q", got)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("%q: %q, want %q", lines[i], got[i], want[i])
				}
			}
			s.ranNothing(t)
		})
	}
}
