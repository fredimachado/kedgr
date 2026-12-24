package gitcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/gitcheck/gittest"
)

// newRepo makes a repository in a temporary directory with one identity, so commits need no global config.
func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gittest.Init(t, dir)
	return dir
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gittest.Run(t, dir, args...)
}

// write puts content into dir/name, creating its directories.
func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// commit records every file of dir in one commit and returns its full id.
func commit(t *testing.T, dir string) string {
	t.Helper()
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "change")
	return gitIn(t, dir, "rev-parse", "HEAD")
}

func inspect(t *testing.T, dir string, files ...string) Checkout {
	t.Helper()
	co, err := Inspect(context.Background(), dir, files)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	return co
}

func TestOutsideAWorkTreeReportsNoCheckout(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "kedgr.yml", "project: demo\n")
	co := inspect(t, dir, "kedgr.yml")
	if co.InWorkTree || co.Head != "" || co.Changed != nil {
		t.Fatalf("outside a work tree: %+v", co)
	}
}

func TestInspectSeesOnlyTheTestRepository(t *testing.T) {
	other := newRepo(t)
	write(t, other, "kedgr.yml", "project: other\n")
	commit(t, other)
	home := t.TempDir()
	write(t, home, "ignored", "*.prod.yml\n")
	write(t, home, ".gitconfig", "[core]\n\texcludesFile = "+filepath.ToSlash(filepath.Join(home, "ignored"))+"\n")
	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME"} {
		t.Setenv(name, home)
	}
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)

	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	head := commit(t, dir)
	write(t, dir, "kedgr.prod.yml", "project: demo\n")
	co := inspect(t, dir, "kedgr.yml", "kedgr.prod.yml")
	if co.Head != head {
		t.Errorf("HEAD %s, want %s of the test's repository", co.Head, head)
	}
	if want := []string{"kedgr.prod.yml"}; !reflect.DeepEqual(co.Changed, want) {
		t.Errorf("changed %v, want %v; the developer's ignore rules must not apply", co.Changed, want)
	}
}

func TestMissingGitReportsNoCheckout(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	commit(t, dir)
	write(t, dir, "kedgr.yml", "project: edited\n")
	t.Setenv("PATH", t.TempDir())
	co := inspect(t, dir, "kedgr.yml")
	if co.InWorkTree || co.Head != "" || co.Changed != nil {
		t.Fatalf("without git: %+v", co)
	}
}

// replaceSearch makes search the way gitcheck finds git, and returns the installed git for it to answer with.
func replaceSearch(t *testing.T, search func(git string) (string, error)) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	original := findGit
	t.Cleanup(func() { findGit = original })
	findGit = func() (string, error) { return search(git) }
}

func TestEachCallSearchesForGitOnce(t *testing.T) {
	dir := newRepo(t)
	// The attributes file makes CompareCaptured run every kind of command it has.
	write(t, dir, ".gitattributes", "kedgr.yml -text\n")
	write(t, dir, "kedgr.yml", "project: demo\n")
	head := commit(t, dir)
	searches := 0
	replaceSearch(t, func(git string) (string, error) {
		searches++
		return git, nil
	})
	// A command that searches for git by name cannot start now.
	t.Setenv("PATH", t.TempDir())

	co, err := Inspect(context.Background(), dir, []string{"kedgr.yml"})
	if err != nil || co.Head != head || len(co.Changed) != 0 || searches != 1 {
		t.Errorf("Inspect: %+v, error %v, %d searches", co, err, searches)
	}
	searches = 0
	id, err := Capture(context.Background(), dir)
	if err != nil || id.Head != head || id.GitDir == "" || searches != 1 {
		t.Errorf("Capture: %+v, error %v, %d searches", id, err, searches)
	}
	searches = 0
	changed, err := CompareCaptured(context.Background(), dir, head, []CapturedFile{{Path: "kedgr.yml", Present: true, Bytes: []byte("project: demo\n")}})
	if err != nil || len(changed) != 0 || searches != 1 {
		t.Errorf("CompareCaptured: changed %v, error %v, %d searches", changed, err, searches)
	}
}

// CompareCaptured is left out: on Windows it polls on a timer for Git's processes to exit, which a fake clock runs out
// before real processes can.
func TestSearchForGitIsOutsideTheDeadline(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	head := commit(t, dir)
	synctest.Test(t, func(t *testing.T) {
		replaceSearch(t, func(git string) (string, error) {
			<-time.After(2 * gitTimeout)
			return git, nil
		})
		co, err := Inspect(context.Background(), dir, []string{"kedgr.yml"})
		if err != nil || co.Head != head {
			t.Errorf("Inspect: %+v, error %v", co, err)
		}
		id, err := Capture(context.Background(), dir)
		if err != nil || id.Head != head || id.GitDir == "" {
			t.Errorf("Capture: %+v, error %v", id, err)
		}
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestSlowReadOfGitOutputSucceeds(t *testing.T) {
	want := gitIn(t, newRepo(t), "--version")
	git, err := findGit()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		cmd := command(context.Background(), git, "--version")
		cmd.Stdout = writerFunc(func(p []byte) (int, error) {
			// The fake clock moves only after git has exited, when the wait for its output is running.
			if out.Len() == 0 {
				<-time.After(5 * time.Second)
			}
			return out.Write(p)
		})
		if err := cmd.Run(); err != nil || strings.TrimSpace(out.String()) != want {
			t.Errorf("output %q, error %v, want %q", out.String(), err, want)
		}
	})
}

func TestCleanCheckoutReportsHeadAndNoChanges(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	write(t, dir, "notes.txt", "scratch\n")
	head := commit(t, dir)
	co := inspect(t, dir, "kedgr.yml", "kedgr.prod.yml")
	if !co.InWorkTree || co.Head != head || len(co.Changed) != 0 {
		t.Fatalf("clean checkout: %+v, want head %s", co, head)
	}
}

func TestEditedOverlayIsChanged(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	write(t, dir, "kedgr.prod.yml", "env: {plain: {A: \"1\"}}\n")
	commit(t, dir)
	write(t, dir, "kedgr.prod.yml", "env: {plain: {A: \"2\"}}\n")
	co := inspect(t, dir, "kedgr.yml", "kedgr.prod.yml")
	if !reflect.DeepEqual(co.Changed, []string{"kedgr.prod.yml"}) {
		t.Fatalf("changed = %v, want the overlay only", co.Changed)
	}
}

func TestUntrackedComposeFileIsChanged(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	commit(t, dir)
	write(t, dir, "compose.yaml", "services: {}\n")
	co := inspect(t, dir, "kedgr.yml", "compose.yaml")
	if !reflect.DeepEqual(co.Changed, []string{"compose.yaml"}) {
		t.Fatalf("changed = %v, want the untracked Compose file", co.Changed)
	}
}

func TestUnrelatedChangesAreNotReported(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	write(t, dir, "README.md", "readme\n")
	commit(t, dir)
	write(t, dir, "README.md", "edited\n")
	write(t, dir, "scratch.txt", "new\n")
	co := inspect(t, dir, "kedgr.yml")
	if !co.InWorkTree || len(co.Changed) != 0 {
		t.Fatalf("unrelated changes reported: %+v", co)
	}
}

func TestPathsAreRelativeToTheManifestDir(t *testing.T) {
	root := newRepo(t)
	manifestDir := filepath.Join(root, "deploy", "prod")
	write(t, root, "kedgr.yml", "project: root\n")
	write(t, manifestDir, "kedgr.yml", "project: demo\n")
	write(t, manifestDir, "compose/app.yaml", "services: {}\n")
	commit(t, root)
	// A change at the repository root, outside the manifest directory, is not the manifest's change.
	write(t, root, "kedgr.yml", "project: edited\n")
	co := inspect(t, manifestDir, "kedgr.yml", "compose/app.yaml")
	if !co.InWorkTree || len(co.Changed) != 0 {
		t.Fatalf("root change reported for a subdirectory manifest: %+v", co)
	}
	write(t, manifestDir, "compose/app.yaml", "services: {x: {}}\n")
	write(t, manifestDir, "kedgr.yml", "project: edited\n")
	co = inspect(t, manifestDir, "kedgr.yml", "compose/app.yaml")
	if !reflect.DeepEqual(co.Changed, []string{"compose/app.yaml", "kedgr.yml"}) {
		t.Fatalf("changed = %v, want the two manifest files relative to the manifest directory", co.Changed)
	}
}

func TestRepositoryWithoutCommitsReportsUntrackedFiles(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	co := inspect(t, dir, "kedgr.yml")
	if !co.InWorkTree || co.Head != "" || !reflect.DeepEqual(co.Changed, []string{"kedgr.yml"}) {
		t.Fatalf("no commit yet: %+v", co)
	}
}

func TestFailedHeadLookupIsAnError(t *testing.T) {
	for _, tc := range []struct{ name, lookup, want string }{
		{"another status", "exit 3", "exit status 3"},
		{"another status with a message", "echo canary-secret>&2\nexit 128", "exit status 128"},
		{"status 1 with a message", "echo canary-secret>&2\nexit 1", "exit status 1"},
		{"status 1 with an answer", "echo canary-secret\nexit 1", "exit status 1"},
		{"success without an answer", "echo canary-secret>&2\nexit 0", "no answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := newRepo(t)
			write(t, dir, "kedgr.yml", "project: demo\n")
			commit(t, dir)
			gittest.ReplaceHeadLookup(t, tc.lookup)
			// The whole text is compared, so nothing git printed can be in it.
			want := "git HEAD lookup failed (git rev-parse --verify HEAD): " + tc.want
			co, err := Inspect(context.Background(), dir, []string{"kedgr.yml"})
			if err == nil || err.Error() != want || !reflect.DeepEqual(co, Checkout{}) {
				t.Errorf("Inspect: %+v, error %v, want %s", co, err, want)
			}
			id, err := Capture(context.Background(), dir)
			if err == nil || err.Error() != want || id != (Identity{}) {
				t.Errorf("Capture: %+v, error %v, want %s", id, err, want)
			}
		})
	}
}

// The error of a failed git status is what git said, else its exit status.
func TestFailedStatusSaysWhy(t *testing.T) {
	for _, tc := range []struct{ name, status, want string }{
		{"with a message", "echo fatal: index file corrupt>&2\nexit 128", "fatal: index file corrupt"},
		{"without a message", "exit 3", "exit status 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := newRepo(t)
			write(t, dir, "kedgr.yml", "project: demo\n")
			commit(t, dir)
			gittest.ReplaceStatus(t, tc.status)
			co, err := Inspect(context.Background(), dir, []string{"kedgr.yml"})
			if want := "git status: " + tc.want; err == nil || err.Error() != want || !reflect.DeepEqual(co, Checkout{}) {
				t.Errorf("Inspect: %+v, error %v, want %s", co, err, want)
			}
		})
	}
}

// A git that cannot start is named as such, without the path it was looked for at.
func TestGitThatDoesNotStartIsAnError(t *testing.T) {
	dir := newRepo(t)
	replaceSearch(t, func(string) (string, error) { return filepath.Join(dir, "no-git"), nil })
	if _, err := Inspect(context.Background(), dir, []string{"kedgr.yml"}); err == nil || err.Error() != "git could not be started" {
		t.Errorf("Inspect: error %v", err)
	}
}

// Only the package's own limit is reported as one: a caller's cancel or deadline keeps its own text.
func TestLimitIsToldFromTheCallersEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		outer, cancel := limit(context.Background(), gitTimeout)
		defer cancel()
		inner, cancelInner := limit(outer, gitTimeout)
		defer cancelInner()
		if err := ended(inner); err != nil {
			t.Errorf("before the limit: %v", err)
		}
		<-inner.Done()
		if err := ended(inner); err == nil || err.Error() != "git did not finish within 60 s" || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != 60*time.Second {
			t.Errorf("after %v: %v", time.Since(started), err)
		}
		caller, cancelCaller := context.WithTimeout(context.Background(), time.Second)
		defer cancelCaller()
		bounded, cancelBounded := limit(caller, gitTimeout)
		defer cancelBounded()
		<-bounded.Done()
		if err := ended(bounded); err != context.DeadlineExceeded {
			t.Errorf("after the caller's deadline: %v", err)
		}
	})
}

func TestStoppedCommandIsAnError(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		replace    func(testing.TB, string)
		run        func(ctx context.Context, git, dir string) error
	}{
		{"HEAD", "git HEAD lookup failed (git rev-parse --verify HEAD): ", gittest.ReplaceHeadLookup, func(ctx context.Context, _, dir string) error {
			co, err := Inspect(ctx, dir, nil)
			if !reflect.DeepEqual(co, Checkout{}) {
				t.Errorf("Inspect: %+v", co)
			}
			return err
		}},
		{"status", "git status: ", gittest.ReplaceStatus, func(ctx context.Context, _, dir string) error {
			co, err := Inspect(ctx, dir, []string{"kedgr.yml"})
			if !reflect.DeepEqual(co, Checkout{}) {
				t.Errorf("Inspect: %+v", co)
			}
			return err
		}},
		{"ignored", "git ignore lookup failed (git check-ignore \"kedgr.prod.yml\"): ", gittest.ReplaceIgnoreLookup, func(ctx context.Context, git, dir string) error {
			_, err := ignoredFile(ctx, git, dir, "kedgr.prod.yml")
			return err
		}},
	} {
		for _, end := range []struct {
			name  string
			cause error
			is    error
			text  string
		}{
			{"canceled", nil, context.Canceled, "context canceled"},
			// A command's context names the signal that canceled it.
			{"interrupted", errors.New("interrupt"), context.Canceled, "context canceled"},
			{"over the limit", limitError(gitTimeout), context.DeadlineExceeded, "git did not finish within 60 s"},
		} {
			t.Run(tc.name+"/"+end.name, func(t *testing.T) {
				err := stopCommand(t, end.cause, tc.replace, tc.run)
				if want := tc.want + end.text; !errors.Is(err, end.is) || err.Error() != want {
					t.Errorf("error %v, want %s", err, want)
				}
			})
		}
	}
}

// stopCommand ends the context of run with cause while the replaced git command, which has already printed a message, is
// running, and returns run's error.
func stopCommand(t *testing.T, cause error, replace func(testing.TB, string), run func(ctx context.Context, git, dir string) error) error {
	t.Helper()
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	commit(t, dir)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	replace(t, fmt.Sprintf("echo canary-secret>&2\n\"%s\" \"-test.run=^TestCheckoutFilterHelper$\" -- %s >%s 2>&1\nexit 1", exe, listener.Addr(), os.DevNull))
	git, err := findGit()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	accepted := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		// The command is running. It ends with status 1 whether it is killed (on Windows) or ends when the connection closes.
		cancel(cause)
		if err == nil {
			err = conn.Close()
		}
		accepted <- err
	}()
	stopped := run(ctx, git, dir)
	listener.Close()
	if err := <-accepted; err != nil {
		t.Errorf("the command did not start: %v", err)
	}
	return stopped
}

func TestCheckoutLineEndingsDoNotCount(t *testing.T) {
	// The comparison reads git's output in chunks, and lines of three bytes make some chunks end between CR and LF.
	lf := "project: demo\n" + strings.Repeat("#\n", 60_000)
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	for _, tc := range []struct{ name, autocrlf, attributes, worktree string }{
		{"LF committed under autocrlf=true", "true", "", lf},
		{"CRLF committed under autocrlf=input", "input", "", crlf},
		{"CRLF committed under eol=lf", "false", "* text=auto eol=lf\n", crlf},
		{"a lone CR committed at the end", "false", "", lf + "#\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := newRepo(t)
			gitIn(t, dir, "config", "core.autocrlf", tc.autocrlf)
			if tc.attributes != "" {
				write(t, dir, ".gitattributes", tc.attributes)
			}
			write(t, dir, "kedgr.yml", tc.worktree)
			head := commit(t, dir)
			if co := inspect(t, dir, "kedgr.yml"); len(co.Changed) != 0 {
				t.Fatalf("git status reports %v", co.Changed)
			}
			for _, captured := range []struct {
				name, content string
				changed       bool
			}{
				{"as committed", tc.worktree, false},
				{"edited", tc.worktree + "protected: true\n", true},
				{"a lone CR at the end", tc.worktree + "\r", true},
				{"a lone CR for a line break", strings.Replace(lf, "\n", "\r", 1), true},
			} {
				changed, err := CompareCaptured(context.Background(), dir, head, []CapturedFile{{Path: "kedgr.yml", Present: true, Bytes: []byte(captured.content)}})
				if err != nil || (len(changed) != 0) != captured.changed {
					t.Errorf("%s: changed %v, error %v, want changed %v", captured.name, changed, err, captured.changed)
				}
			}
		})
	}
}

func TestIgnoredFilesDoNotCount(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, ".gitignore", "kedgr.prod.yml\n")
	write(t, dir, "kedgr.yml", "project: demo\n")
	commit(t, dir)
	write(t, dir, "kedgr.prod.yml", "env: {}\n")
	co := inspect(t, dir, "kedgr.yml", "kedgr.prod.yml")
	if len(co.Changed) != 0 {
		t.Fatalf("ignored overlay reported: %v", co.Changed)
	}
}

func TestCapturedIgnoredFilesCountOnlyWhenTracked(t *testing.T) {
	const overlay = "env: {}\n"
	for _, tc := range []struct {
		name, ignore, content string
		stage, commit         bool
		want                  []string
	}{
		{name: "ignored", ignore: "kedgr.prod.yml\n", content: overlay},
		{name: "in an ignored directory", ignore: "deploy/\n", content: overlay},
		{name: "untracked", ignore: "other\n", content: overlay, want: []string{"kedgr.prod.yml"}},
		{name: "ignored and staged", ignore: "kedgr.prod.yml\n", content: overlay, stage: true, want: []string{"kedgr.prod.yml"}},
		{name: "ignored, in HEAD and edited", ignore: "kedgr.prod.yml\n", content: overlay + "# edit\n", stage: true, commit: true, want: []string{"kedgr.prod.yml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newRepo(t)
			dir := filepath.Join(root, "deploy")
			write(t, root, ".gitignore", tc.ignore)
			head := commit(t, root)
			write(t, dir, "kedgr.prod.yml", overlay)
			if tc.stage {
				gitIn(t, dir, "add", "-f", "kedgr.prod.yml")
			}
			if tc.commit {
				head = commit(t, root)
			}
			changed, err := CompareCaptured(context.Background(), dir, head, []CapturedFile{{Path: "kedgr.prod.yml", Present: true, Bytes: []byte(tc.content)}})
			if err != nil || !reflect.DeepEqual(changed, tc.want) {
				t.Errorf("changed %v, error %v, want %v", changed, err, tc.want)
			}
		})
	}
}

func TestCapturedFileOfASubmoduleCounts(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	head := commit(t, dir)
	// Git does not say whether a file of a submodule is ignored: check-ignore ends with status 128.
	gitIn(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+head+",module")
	write(t, dir, "module/compose.yaml", "services: {}\n")
	changed, err := CompareCaptured(context.Background(), dir, head, []CapturedFile{{Path: "module/compose.yaml", Present: true, Bytes: []byte("services: {}\n")}})
	if err != nil || !reflect.DeepEqual(changed, []string{"module/compose.yaml"}) {
		t.Errorf("changed %v, error %v, want the file of the submodule", changed, err)
	}
}

func TestCapturedLinksAreFollowed(t *testing.T) {
	const committed, edited = "env: {}\n", "env: {} # edit\n"
	outside := t.TempDir()
	write(t, outside, "ignored.yml", committed)
	for _, tc := range []struct {
		name, input, link, target string
		change                    func(t *testing.T, root string)
		changed                   bool
	}{
		{name: "a file", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../shared/kedgr.yml"},
		{name: "a file by its full path", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "ROOT/shared/kedgr.yml", changed: true},
		{name: "a folder", input: "sub/kedgr.yml", link: "deploy/sub", target: "../shared"},
		{name: "an edited file", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../shared/kedgr.yml", changed: true, change: func(t *testing.T, root string) {
			write(t, root, "shared/kedgr.yml", edited)
		}},
		{name: "a file with a hidden edit", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../shared/kedgr.yml", changed: true, change: func(t *testing.T, root string) {
			gitIn(t, root, "update-index", "--assume-unchanged", "shared/kedgr.yml")
			write(t, root, "shared/kedgr.yml", edited)
		}},
		{name: "an edited file of a folder", input: "sub/kedgr.yml", link: "deploy/sub", target: "../shared", changed: true, change: func(t *testing.T, root string) {
			write(t, root, "shared/kedgr.yml", edited)
		}},
		{name: "an untracked file", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../shared/new.yml", changed: true, change: func(t *testing.T, root string) {
			write(t, root, "shared/new.yml", committed)
		}},
		{name: "an ignored file", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../shared/ignored.yml", change: func(t *testing.T, root string) {
			write(t, root, "shared/ignored.yml", committed)
		}},
		{name: "a file outside", input: "kedgr.yml", link: "deploy/kedgr.yml", target: filepath.Join(outside, "ignored.yml"), changed: true},
		{name: "a missing file", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../shared/missing.yml", changed: true},
		{name: "a file of a submodule", input: "kedgr.yml", link: "deploy/kedgr.yml", target: "../module/kedgr.yml", changed: true, change: func(t *testing.T, root string) {
			gitIn(t, root, "update-index", "--add", "--cacheinfo", "160000,"+gitIn(t, root, "rev-parse", "HEAD")+",module")
			write(t, root, "module/kedgr.yml", committed)
		}},
		{name: "an ignored link to a file outside", input: "kedgr.dev.yml", link: "deploy/kedgr.dev.yml", target: filepath.Join(outside, "ignored.yml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newRepo(t)
			gitIn(t, root, "config", "core.symlinks", "true")
			write(t, root, ".gitignore", "ignored.yml\ndeploy/kedgr.dev.yml\n")
			write(t, root, "shared/kedgr.yml", committed)
			write(t, root, "deploy/other.yml", committed)
			if err := os.Symlink(filepath.FromSlash(strings.Replace(tc.target, "ROOT", root, 1)), filepath.Join(root, filepath.FromSlash(tc.link))); err != nil {
				if runtime.GOOS == "windows" {
					t.Skip("symlinks need developer mode on Windows")
				}
				t.Fatal(err)
			}
			head := commit(t, root)
			if tc.change != nil {
				tc.change(t, root)
			}
			// The manifest directory can be reached through a link too, and is the current directory by default.
			dir := filepath.Join(t.TempDir(), "manifest")
			if err := os.Symlink(filepath.Join(root, "deploy"), dir); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			content, err := os.ReadFile(filepath.FromSlash(tc.input))
			if err != nil {
				content = []byte(committed) // The link leads nowhere now, but was read before.
			}
			var want []string
			if tc.changed {
				want = []string{tc.input}
			}
			changed, err := CompareCaptured(context.Background(), ".", head, []CapturedFile{{Path: tc.input, Present: true, Bytes: content}})
			if err != nil || !reflect.DeepEqual(changed, want) {
				t.Errorf("changed %v, error %v, want %v", changed, err, want)
			}
		})
	}
}

func TestCapturedLinksAreFollowedAsHeadHasThem(t *testing.T) {
	const committed = "env: {}\n"
	type link struct{ name, target string }
	for _, tc := range []struct {
		name, input string
		links       []link
		hidden      string // This link is marked assume-unchanged.
		moved       link   // This link gets another target after the commit.
		changed     bool
	}{
		{name: "moved folder", input: "sub/kedgr.yml", links: []link{{"sub", "../one"}}, moved: link{"sub", "../two"}, changed: true},
		{name: "moved folder with the same bytes", input: "sub/kedgr.yml", links: []link{{"sub", "../one"}}, moved: link{"sub", "../same"}},
		{name: "moved and hidden file", input: "kedgr.yml", links: []link{{"kedgr.yml", "../one/kedgr.yml"}}, hidden: "kedgr.yml", moved: link{"kedgr.yml", "../two/kedgr.yml"}, changed: true},
		{name: "middle of the path", input: "env/sub/deep/kedgr.yml", links: []link{{"env/sub", "../../one"}}},
		{name: "moved in the middle of the path", input: "env/sub/deep/kedgr.yml", links: []link{{"env/sub", "../../one"}}, moved: link{"env/sub", "../../two"}, changed: true},
		{name: "link to a link", input: "sub/kedgr.yml", links: []link{{"next", "../one"}, {"sub", "next"}}},
		{name: "link to a moved link", input: "sub/kedgr.yml", links: []link{{"next", "../one"}, {"sub", "next"}}, moved: link{"next", "../two"}, changed: true},
		{name: "parent folder inside the repository", input: "sub/kedgr.yml", links: []link{{"sub", "../two/../one/./deep/.."}}},
		{name: "parent folder of a linked folder", input: "sub/kedgr.yml", links: []link{{"next", "../one/deep"}, {"sub", "next/.."}}},
		{name: "parent folder of the repository", input: "sub/kedgr.yml", links: []link{{"sub", "../../one"}}, changed: true},
		{name: "loop", input: "sub/kedgr.yml", links: []link{{"next", "sub"}, {"sub", "next"}}, changed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newRepo(t)
			gitIn(t, root, "config", "core.symlinks", "true")
			for folder, content := range map[string]string{"one": committed, "two": "env: {} # two\n", "same": committed} {
				write(t, root, folder+"/kedgr.yml", content)
				write(t, root, folder+"/deep/kedgr.yml", content)
			}
			write(t, root, "deploy/env/other.yml", committed)
			dir := filepath.Join(root, "deploy")
			create := func(l link) {
				if err := os.Symlink(filepath.FromSlash(l.target), filepath.Join(dir, filepath.FromSlash(l.name))); err != nil {
					if runtime.GOOS == "windows" {
						t.Skip("symlinks need developer mode on Windows")
					}
					t.Fatal(err)
				}
			}
			for _, l := range tc.links {
				create(l)
			}
			head := commit(t, root)
			if tc.hidden != "" {
				gitIn(t, dir, "update-index", "--assume-unchanged", tc.hidden)
			}
			if tc.moved.name != "" {
				if err := os.Remove(filepath.Join(dir, filepath.FromSlash(tc.moved.name))); err != nil {
					t.Fatal(err)
				}
				create(tc.moved)
			}
			content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.input)))
			if err != nil {
				content = []byte(committed) // The path leads nowhere now, but was read before.
			}
			var want []string
			if tc.changed {
				want = []string{tc.input}
			}
			changed, err := CompareCaptured(context.Background(), dir, head, []CapturedFile{{Path: tc.input, Present: true, Bytes: content}})
			if err != nil || !reflect.DeepEqual(changed, want) {
				t.Errorf("changed %v, error %v, want %v", changed, err, want)
			}
		})
	}
}

func TestIgnoreLookupThatDoesNotRunIsAnError(t *testing.T) {
	dir := newRepo(t)
	if _, err := ignoredFile(context.Background(), filepath.Join(dir, "no-git"), dir, "kedgr.yml"); err == nil || err.Error() != "git ignore lookup failed (git check-ignore \"kedgr.yml\"): git could not be started" {
		t.Errorf("without git: error %v", err)
	}
}

func TestDeletedTrackedFileCounts(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	write(t, dir, "kedgr.prod.yml", "env: {}\n")
	commit(t, dir)
	if err := os.Remove(filepath.Join(dir, "kedgr.prod.yml")); err != nil {
		t.Fatal(err)
	}
	co := inspect(t, dir, "kedgr.yml", "kedgr.prod.yml")
	if !reflect.DeepEqual(co.Changed, []string{"kedgr.prod.yml"}) {
		t.Fatalf("changed = %v, want the deleted overlay", co.Changed)
	}
}

func TestNamesAreTakenLiterally(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "kedgr.yml", "project: demo\n")
	write(t, dir, "kedgr[1].yml", "a\n")
	write(t, dir, "kedgr1.yml", "b\n")
	commit(t, dir)
	write(t, dir, "kedgr1.yml", "edited\n")
	co := inspect(t, dir, "kedgr[1].yml")
	if len(co.Changed) != 0 {
		t.Fatalf("a glob matched another file: %v", co.Changed)
	}
}

func TestCancelledCheckoutReleasesView(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "file", "content\n")
	write(t, dir, ".gitattributes", "file filter=blocked\n")
	head := commit(t, dir)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := fmt.Sprintf("\"%s\" -test.run=^TestCheckoutFilterHelper$ -- %s", filepath.ToSlash(exe), listener.Addr())
	gitIn(t, dir, "config", "filter.blocked.smudge", command)
	gitIn(t, dir, "config", "filter.blocked.required", "true")
	tempRoot := t.TempDir()
	t.Setenv("TMP", tempRoot)
	t.Setenv("TEMP", tempRoot)
	t.Setenv("TMPDIR", tempRoot)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := CompareCaptured(ctx, dir, head, []CapturedFile{{Path: "file", Present: true, Bytes: []byte("content\n")}})
		result <- err
	}()
	type accepted struct {
		conn net.Conn
		err  error
	}
	connections := make(chan accepted)
	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := listener.Accept()
		select {
		case connections <- accepted{conn, err}:
		case <-done:
			if conn != nil {
				conn.Close()
			}
		}
	}()
	var conn net.Conn
	select {
	case incoming := <-connections:
		if incoming.err != nil {
			t.Fatal(incoming.err)
		}
		conn = incoming.conn
	case err := <-result:
		t.Fatalf("comparison ended before filter started: %v", err)
	}
	defer conn.Close()
	cancel()
	err = <-result
	if !errors.Is(err, context.Canceled) || err.Error() != "checkout input conversion unavailable: context canceled" {
		t.Fatalf("cancellation: %v", err)
	}
	entries, err := os.ReadDir(tempRoot)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary checkout remains: %v, %v", entries, err)
	}
}

func TestCheckoutFilterHelper(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-2] != "--" {
		return
	}
	conn, err := net.Dial("tcp", os.Args[len(os.Args)-1])
	if err != nil {
		os.Exit(2)
	}
	defer conn.Close()
	_, _ = io.Copy(io.Discard, conn)
}

func TestConfigResultCancellationAndNoMatch(t *testing.T) {
	dir := newRepo(t)
	noMatch := gittest.Command(t, dir, "config", "--get", "kedgr-nonexistent.value").Run()
	if exit, ok := noMatch.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("expected absent config: %v", noMatch)
	}
	if err := configResult(context.Background(), noMatch, &attributeBuffer{}, &checkoutComparison{}); err != nil {
		t.Fatalf("absent config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := configResult(ctx, noMatch, &attributeBuffer{}, &checkoutComparison{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled exit 1: %v", err)
	}
}
