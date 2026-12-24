package gittest

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func commitAll(t *testing.T, dir string) {
	t.Helper()
	Run(t, dir, "add", "-A")
	Run(t, dir, "commit", "-q", "-m", "change")
}

// contents returns every file below dir, the ones in .git included.
func contents(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestInheritedRepositoryStaysUnchanged(t *testing.T) {
	other := t.TempDir()
	Init(t, other)
	writeFile(t, filepath.Join(other, "kedgr.yml"), "project: other\n")
	commitAll(t, other)
	before := contents(t, other)
	for _, name := range []string{"config", "HEAD", "index"} {
		if before[filepath.Join(other, ".git", name)] == "" {
			t.Fatalf("the second repository has no %s to compare", name)
		}
	}
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(other, ".git", "index"))

	dir := t.TempDir()
	// Deferred because a git that obeys GIT_DIR can end the test before its last command.
	defer func() {
		if after := contents(t, other); !maps.Equal(before, after) {
			for path, content := range after {
				if old, ok := before[path]; !ok || old != content {
					t.Errorf("%s changed from %q to %q", path, old, content)
				}
			}
			for path := range before {
				if _, ok := after[path]; !ok {
					t.Errorf("%s is gone", path)
				}
			}
			t.Error("a helper changed the repository that GIT_DIR names")
		}
	}()
	Run(t, dir, "init", "-q")
	Run(t, dir, "config", "user.name", "Second")
	Run(t, dir, "config", "user.email", "second@example.com")
	writeFile(t, filepath.Join(dir, "kedgr.yml"), "project: demo\n")
	commitAll(t, dir)
	if got := Run(t, dir, "show", "HEAD:kedgr.yml"); got != "project: demo" {
		t.Errorf("the helper committed %q", got)
	}
}

// git 2.25 starts gc --auto after every commit, whatever gc.auto says, so only the setting shows that it ends at once.
func TestCommitLeavesNoGitRunning(t *testing.T) {
	dir := t.TempDir()
	Init(t, dir)
	for name, want := range map[string]string{"maintenance.auto": "false", "gc.auto": "0"} {
		out, err := Command(t, dir, "config", "--get", name).Output()
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	writeFile(t, filepath.Join(dir, "kedgr.yml"), "project: demo\n")
	Run(t, dir, "add", "-A")
	trace := filepath.Join(t.TempDir(), "trace")
	cmd := Command(t, dir, "commit", "-q", "-m", "change")
	cmd.Env = append(cmd.Env, "GIT_TRACE="+trace)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
	data, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); !strings.Contains(got, "built-in: git commit") || strings.Contains(got, "maintenance run") {
		t.Errorf("want a commit that starts no maintenance, traced:\n%s", got)
	}
}

func TestDeveloperConfigurationIsNotRead(t *testing.T) {
	home := t.TempDir()
	config := filepath.Join(home, ".gitconfig")
	writeFile(t, config, "[init]\n\tdefaultBranch = developer\n[core]\n\tautocrlf = true\n[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = kedgr-no-such-program\n")
	if err := os.MkdirAll(filepath.Join(home, "git"), 0700); err != nil {
		t.Fatal(err)
	}
	// Git reads this file without any setting that names it.
	writeFile(t, filepath.Join(home, "git", "ignore"), "*.yml\n")
	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME"} {
		t.Setenv(name, home)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", config)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.bare")
	t.Setenv("GIT_CONFIG_VALUE_0", "true")

	dir := t.TempDir()
	Run(t, dir, "init", "-q")
	if branch := Run(t, dir, "symbolic-ref", "--short", "HEAD"); branch == "developer" {
		t.Error("init.defaultBranch of the developer named the branch")
	}
	if out, err := Command(t, dir, "config", "--get", "core.autocrlf").Output(); err == nil {
		t.Errorf("core.autocrlf of the developer applies: %s", out)
	}
	Run(t, dir, "config", "user.name", "Test")
	Run(t, dir, "config", "user.email", "test@example.com")
	writeFile(t, filepath.Join(dir, "kedgr.yml"), "project: demo\n")
	commitAll(t, dir)
	if got := Run(t, dir, "ls-files"); got != "kedgr.yml" {
		t.Errorf("committed files: %q", got)
	}
	Run(t, dir, "config", "--global", "user.name", "Global")
	if data, err := os.ReadFile(config); err != nil || strings.Contains(string(data), "Global") {
		t.Errorf("git config --global wrote the developer's file: %q, %v", data, err)
	}
}

func TestProcessStartsWithoutGitVariables(t *testing.T) {
	if os.Getenv("KEDGR_GITTEST_CHILD") == "1" {
		for _, entry := range os.Environ() {
			if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "GIT_") {
				t.Errorf("%s is set", name)
			}
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessStartsWithoutGitVariables$")
	missing := filepath.Join(t.TempDir(), "missing")
	cmd.Env = append(os.Environ(), "KEDGR_GITTEST_CHILD=1", "GIT_DIR="+missing, "GIT_WORK_TREE="+missing)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("a test process that inherits GIT_DIR: %v\n%s", err, out)
	}
}
