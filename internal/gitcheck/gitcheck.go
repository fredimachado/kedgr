// Package gitcheck asks git whether the files a deploy reads have local changes, so a release can record the commit it was
// really deployed from.
package gitcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Checkout is what git says about the files a deploy reads.
type Checkout struct {
	InWorkTree bool     // false outside a work tree or when git is not installed
	Head       string   // the full commit HEAD names; "" when the repository has no commit yet
	Changed    []string // the given files that are modified, staged, deleted or untracked, relative to dir, sorted
}

// Identity identifies the checkout around a read of deploy inputs. GitDir distinguishes linked worktrees.
type Identity struct {
	GitAvailable bool
	InWorkTree   bool
	Head         string
	GitDir       string
	gitDirInfo   os.FileInfo
	workDirInfo  os.FileInfo
}

// Same reports whether two captures refer to the same Git availability, worktree and revision.
func (id Identity) Same(other Identity) bool {
	if id.GitAvailable != other.GitAvailable || id.InWorkTree != other.InWorkTree || id.Head != other.Head || id.GitDir != other.GitDir {
		return false
	}
	return !id.InWorkTree || os.SameFile(id.gitDirInfo, other.gitDirInfo) && os.SameFile(id.workDirInfo, other.workDirInfo)
}

// Capture reads checkout identity without inspecting file status. Call it before reading deploy inputs.
func Capture(ctx context.Context, dir string) (Identity, error) {
	git, err := findGit()
	if err != nil {
		return Identity{}, nil
	}
	id := Identity{GitAvailable: true}
	co, err := inspectWith(ctx, git, dir, nil)
	if err != nil {
		return Identity{}, err
	}
	id.InWorkTree, id.Head = co.InWorkTree, co.Head
	if !id.InWorkTree {
		return id, nil
	}
	ctx, cancel := limit(ctx, gitTimeout)
	defer cancel()
	gitDir, _, err := run(ctx, git, dir, "rev-parse", "--absolute-git-dir")
	if err != nil || strings.TrimSpace(gitDir) == "" {
		return Identity{}, fmt.Errorf("checkout identity unavailable")
	}
	id.GitDir = filepath.Clean(strings.TrimSpace(gitDir))
	id.gitDirInfo, err = capturedFileInfo(id.GitDir)
	if err != nil {
		return Identity{}, fmt.Errorf("checkout identity unavailable")
	}
	id.workDirInfo, err = capturedFileInfo(dir)
	if err != nil {
		return Identity{}, fmt.Errorf("checkout identity unavailable")
	}
	return id, nil
}

// capturedFileInfo takes the identity from an open handle; os.Stat defers it on Windows.
func capturedFileInfo(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

// gitTimeout bounds an individual Git operation. It only stops a git that hangs: a slow disk on a loaded machine can keep a
// good git status busy for longer than 20 s.
const gitTimeout = 60 * time.Second

// compareTimeout bounds a comparison even when it needs many Git operations.
const compareTimeout = 2 * time.Minute

// waitDelay bounds the wait for a command's output to close, counted from git's exit or the end of its context. A loaded
// machine can need several seconds to read the last of it.
const waitDelay = 10 * time.Second

// limitError is why a context ended that one of the limits above ended.
type limitError time.Duration

func (l limitError) Error() string {
	return fmt.Sprintf("git did not finish within %.0f s", time.Duration(l).Seconds())
}

func (limitError) Unwrap() error { return context.DeadlineExceeded }

// limit bounds ctx by one of the limits above.
func limit(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, d, limitError(d))
}

// ended is why ctx ended: a limitError, or the caller's own cancel or deadline. It is nil while ctx lasts.
func ended(ctx context.Context) error {
	var l limitError
	if errors.As(context.Cause(ctx), &l) {
		return l
	}
	return ctx.Err()
}

var errNotStarted = errors.New("git could not be started")

// gitFailure words err, the failure of cmd under ctx. message is what git itself said, for a command whose message may be
// shown. Once ctx has ended, neither the message nor err says why the command failed: err can be the failed kill, or the
// status 1 of a killed process on Windows, which some commands use as an answer. So err is dropped then, except errJobDrain.
func gitFailure(ctx context.Context, cmd *exec.Cmd, message string, err error) error {
	if end := ended(ctx); end != nil {
		if errors.Is(err, errJobDrain) {
			return errors.Join(end, errJobDrain)
		}
		return end
	}
	if message = strings.TrimSpace(message); message != "" {
		return errors.New(message)
	}
	if cmd.Process == nil {
		return errNotStarted
	}
	return err
}

// findGit searches PATH for git. A search can take seconds on a loaded machine, so each exported call searches once,
// before its deadline starts, and hands the path to every command it runs.
var findGit = func() (string, error) { return exec.LookPath("git") }

// command prepares a run of git from the path findGit returned.
func command(ctx context.Context, git string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, git, args...)
	cmd.WaitDelay = waitDelay
	return cmd
}

// notRepository is git's message for a directory outside any repository. Any other failure is an error.
const notRepository = "not a git repository"

// Inspect asks git about the files a deploy reads, in dir. Files that do not exist are ignored. It never fails because git
// is missing or dir is not in a work tree; it reports InWorkTree false instead.
func Inspect(ctx context.Context, dir string, files []string) (Checkout, error) {
	git, err := findGit()
	if err != nil {
		return Checkout{}, nil
	}
	return inspectWith(ctx, git, dir, files)
}

// inspectWith is Inspect with git already found.
func inspectWith(ctx context.Context, git, dir string, files []string) (Checkout, error) {
	ctx, cancel := limit(ctx, gitTimeout)
	defer cancel()
	inside, stderr, err := run(ctx, git, dir, "rev-parse", "--is-inside-work-tree")
	if err != nil {
		if strings.Contains(stderr, notRepository) {
			return Checkout{}, nil
		}
		return Checkout{}, err
	}
	if strings.TrimSpace(inside) != "true" {
		return Checkout{}, nil
	}
	co := Checkout{InWorkTree: true}
	if co.Head, err = headCommit(ctx, git, dir); err != nil {
		return Checkout{}, err
	}
	if len(files) == 0 {
		return co, nil
	}
	// Porcelain paths are relative to the repository root, so the directory's place in it is taken off each one.
	prefix, _, err := run(ctx, git, dir, "rev-parse", "--show-prefix")
	if err != nil {
		return Checkout{}, err
	}
	pathspecs := make([]string, 0, len(files))
	for _, f := range files {
		pathspecs = append(pathspecs, path.Clean(filepath.ToSlash(f)))
	}
	status, _, err := runCommand(ctx, git, dir, true, append([]string{"--literal-pathspecs", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--"}, pathspecs...)...)
	if err != nil {
		return Checkout{}, fmt.Errorf("git status: %w", err)
	}
	co.Changed = changedPaths(status, strings.TrimRight(prefix, "\r\n"))
	return co, nil
}

// headCommit returns the full commit HEAD names, or "" when the repository has no commit yet. Git reports that with exit
// status 1 and no output. Any other failure is an error, so a deploy never skips the comparison with HEAD because of it.
// The error names the command to run instead of repeating git's message, which can carry data.
func headCommit(ctx context.Context, git, dir string) (string, error) {
	out, stderr, err := run(ctx, git, dir, "rev-parse", "--verify", "--quiet", "HEAD")
	head := strings.TrimSpace(out)
	var exit *exec.ExitError
	switch {
	case err == nil && head != "":
		return head, nil
	case err == nil:
		err = errors.New("no answer")
	case errors.As(err, &exit) && exit.ExitCode() == 1 && out == "" && stderr == "":
		return "", nil
	}
	return "", fmt.Errorf("git HEAD lookup failed (git rev-parse --verify HEAD): %w", err)
}

// maxLinks is the number of links that Linux follows on the way to one file.
const maxLinks = 40

// headTarget follows the links on the way to rootName as HEAD has them and returns the path they lead to, with its entry in
// the HEAD tree. The links on disk prove nothing: git status for a file below a linked folder does not report that the link
// was changed. ok is false when they lead outside the repository, are absolute, or loop.
func headTarget(ctx context.Context, git, root, head, rootName string) (target, entry string, ok bool, err error) {
	links := 0
	for rest := strings.Split(rootName, "/"); len(rest) > 0; {
		name, next := rest[0], path.Join(target, rest[0])
		rest = rest[1:]
		if next == ".." {
			return "", "", false, nil
		}
		if name == "" || name == "." || name == ".." {
			target, entry = next, ""
			continue
		}
		if entry, err = headEntry(ctx, git, root, head, next); err != nil {
			return "", "", false, err
		}
		if !strings.HasPrefix(entry, linkMode) {
			target = next
			continue
		}
		link, _, err := run(ctx, git, root, "cat-file", "blob", head+":"+next)
		if err != nil {
			return "", "", false, fmt.Errorf("checkout link unavailable: %w", err)
		}
		// A colon or a backslash makes a path absolute on Windows, and no input path may have one.
		if links++; links > maxLinks || path.IsAbs(link) || strings.ContainsAny(link, "\\:") {
			return "", "", false, nil
		}
		rest = append(strings.Split(link, "/"), rest...)
	}
	return target, entry, true, nil
}

// linkMode starts the entry of a symbolic link in a tree.
const linkMode = "120000 "

// headEntry returns the entry of rootName in the HEAD tree, "" for none.
func headEntry(ctx context.Context, git, root, head, rootName string) (string, error) {
	entry, _, err := run(ctx, git, root, "--literal-pathspecs", "ls-tree", "-z", head, "--", rootName)
	if err != nil {
		return "", fmt.Errorf("checkout tree unavailable: %w", err)
	}
	return entry, nil
}

// ignoredFile reports whether git ignores name, a path from the repository's root. Git doesn't ignore a file that is in the
// index. check-ignore refuses --literal-pathspecs, but it matches the ignore rules with the path as written. It only looks up
// the index with name as a pattern, so a name with a wildcard can at worst be reported as not ignored. Git gives no answer for
// a file in a submodule or below a linked folder, and only a clear answer makes a file ignored.
func ignoredFile(ctx context.Context, git, root, name string) (bool, error) {
	_, _, err := run(ctx, git, root, "check-ignore", "--quiet", "--", name)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit):
		return false, nil
	}
	return false, fmt.Errorf("git ignore lookup failed (git check-ignore %q): %w", name, err)
}

// CapturedFile is one input as read by the caller. Absent optional files have Present false.
type CapturedFile struct {
	Path    string
	Present bool
	Bytes   []byte
}

var errJobDrain = errors.New("checkout process cleanup could not be confirmed")

// CompareCaptured reports inputs whose captured contents do not match the given HEAD tree. An ignored file that is neither in
// the tree nor in the index is not reported.
func CompareCaptured(ctx context.Context, dir, head string, files []CapturedFile) (changed []string, err error) {
	git, err := findGit()
	if err != nil {
		return nil, fmt.Errorf("checkout prefix unavailable: %w", errNotStarted)
	}
	ctx, cancel := limit(ctx, compareTimeout)
	defer cancel()
	prefix, _, err := run(ctx, git, dir, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, fmt.Errorf("checkout prefix unavailable: %w", err)
	}
	prefix = strings.TrimRight(prefix, "\r\n")
	root, _, err := run(ctx, git, dir, "rev-parse", "--show-toplevel")
	if err != nil || strings.TrimRight(root, "\r\n") == "" {
		return nil, fmt.Errorf("checkout root unavailable")
	}
	root = strings.TrimRight(root, "\r\n")
	gitDir, _, err := run(ctx, git, dir, "rev-parse", "--absolute-git-dir")
	if err != nil || strings.TrimRight(gitDir, "\r\n") == "" {
		return nil, fmt.Errorf("checkout git directory unavailable")
	}
	gitDir = strings.TrimRight(gitDir, "\r\n")
	temp, err := os.MkdirTemp("", "kedgr-git-view-")
	if err != nil {
		return nil, fmt.Errorf("checkout view unavailable: %w", err)
	}
	defer func() {
		if errors.Is(err, errJobDrain) {
			changed = nil
			err = errors.Join(err, fmt.Errorf("checkout view retained: %s", temp))
			return
		}
		if cleanupErr := os.RemoveAll(temp); cleanupErr != nil {
			changed = nil
			err = errors.Join(err, fmt.Errorf("checkout view cleanup failed: %w", cleanupErr))
		}
	}()
	view := filepath.Join(temp, "worktree")
	if err := os.Mkdir(view, 0700); err != nil {
		return nil, fmt.Errorf("checkout view unavailable: %w", err)
	}
	hooks := filepath.Join(temp, "hooks")
	if err := os.Mkdir(hooks, 0700); err != nil {
		return nil, fmt.Errorf("checkout view unavailable: %w", err)
	}
	env := append(environment(), "GIT_INDEX_FILE="+filepath.Join(temp, "index"), "KEDGR_GIT_SOURCE_ROOT="+root)
	args := []string{"-C", view, "--git-dir=" + gitDir, "--work-tree=" + view, "-c", "core.splitIndex=false", "-c", "core.sparseCheckout=false", "-c", "core.hooksPath=" + hooks}
	conversionArgs, err := sourceConversionConfig(ctx, git, root)
	if err != nil {
		return nil, err
	}
	args = append(args, conversionArgs...)
	readCtx, cancelRead := limit(ctx, gitTimeout)
	cmd := command(readCtx, git, append(append([]string{}, args...), "read-tree", head)...)
	cmd.Dir, cmd.Env = view, env
	diagnostics := &checkoutComparison{}
	cmd.Stdout, cmd.Stderr = diagnostics, diagnostics
	if err := runConversion(readCtx, cmd); err != nil {
		err = gitFailure(readCtx, cmd, "", err)
		cancelRead()
		return nil, fmt.Errorf("checkout view unavailable: %w", err)
	}
	cancelRead()
	if diagnostics.different {
		return nil, fmt.Errorf("checkout view reported diagnostics")
	}
	attributes := make(map[string]bool)
	for _, f := range files {
		name := f.Path
		if name == "" || name != path.Clean(name) || name == "." || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || strings.Contains(name, ":") {
			return nil, fmt.Errorf("invalid checkout input path")
		}
		rootName := prefix + name
		entry, err := headEntry(ctx, git, root, head, rootName)
		if err == nil && f.Present && (entry == "" || strings.HasPrefix(entry, linkMode)) {
			// HEAD has a link here, or nothing because a folder on the way is one.
			var ok bool
			if rootName, entry, ok, err = headTarget(ctx, git, root, head, rootName); err == nil && !ok {
				changed = append(changed, name)
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		if entry == "" {
			if f.Present {
				ignored, err := ignoredFile(ctx, git, root, rootName)
				if err != nil {
					return nil, err
				}
				if !ignored {
					changed = append(changed, name)
				}
			}
			continue
		}
		parts := strings.Split(entry, "\x00")
		if len(parts) != 2 || parts[1] != "" {
			return nil, fmt.Errorf("invalid checkout tree entry")
		}
		fields := strings.SplitN(parts[0], "\t", 2)
		if len(fields) != 2 || fields[1] != rootName {
			return nil, fmt.Errorf("invalid checkout tree path")
		}
		meta := strings.Fields(fields[0])
		if len(meta) != 3 || meta[1] != "blob" || len(meta[2]) < 40 {
			return nil, fmt.Errorf("invalid checkout tree object")
		}
		if !f.Present || (meta[0] != "100644" && meta[0] != "100755") {
			changed = append(changed, name)
			continue
		}
		if err := checkoutAttributes(ctx, git, root, view, head, rootName, attributes); err != nil {
			return nil, err
		}
		match, err := matchesCheckout(ctx, git, view, args, env, rootName, meta[2], f.Bytes)
		if err != nil {
			return nil, fmt.Errorf("checkout input conversion unavailable: %w", err)
		}
		if !match {
			changed = append(changed, name)
		}
	}
	return changed, nil
}

// sourceConversionConfig keeps relative Git conversion settings rooted at the source checkout.
func sourceConversionConfig(ctx context.Context, git, root string) ([]string, error) {
	config := func(args ...string) ([]byte, error) {
		ctx, cancel := limit(ctx, gitTimeout)
		defer cancel()
		cmd := command(ctx, git, append([]string{"-C", root, "config", "--null"}, args...)...)
		cmd.Env = environment()
		output := &attributeBuffer{}
		diagnostics := &checkoutComparison{}
		cmd.Stdout, cmd.Stderr = output, diagnostics
		err := configResult(ctx, cmd.Run(), output, diagnostics)
		if err != nil {
			return nil, err
		}
		if output.Len() == 0 {
			return nil, nil
		}
		if output.Bytes()[output.Len()-1] != 0 {
			return nil, fmt.Errorf("invalid checkout conversion configuration")
		}
		return output.Bytes(), nil
	}
	var args []string
	attr, err := config("--path", "--get", "core.attributesFile")
	if err != nil {
		return nil, err
	}
	if len(attr) > 0 {
		value := string(attr[:len(attr)-1])
		if strings.ContainsRune(value, 0) {
			return nil, fmt.Errorf("invalid checkout conversion configuration")
		}
		if value != "" && !filepath.IsAbs(value) {
			if filepath.VolumeName(root) != "" && filepath.VolumeName(value) == "" && os.IsPathSeparator(value[0]) {
				value = filepath.VolumeName(root) + value
			} else {
				value = filepath.Join(root, value)
			}
		}
		args = append(args, "-c", "core.attributesFile="+value)
	}
	filters, err := config("--get-regexp", `^filter\..*\.(smudge|process)$`)
	if err != nil {
		return nil, err
	}
	commands := make(map[string]string)
	for _, record := range bytes.Split(filters, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		key, value, ok := bytes.Cut(record, []byte{'\n'})
		if !ok || len(key) == 0 {
			return nil, fmt.Errorf("invalid checkout conversion configuration")
		}
		commands[string(key)] = string(value)
	}
	keys := make([]string, 0, len(commands))
	for key := range commands {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if commands[key] == "" {
			continue
		}
		// Filters may invoke Git, which must see the source rather than the private view.
		args = append(args, "-c", key+`=cd -- "$KEDGR_GIT_SOURCE_ROOT" && unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_PARAMETERS GIT_PREFIX KEDGR_GIT_SOURCE_ROOT && `+commands[key])
	}
	return args, nil
}

// configResult distinguishes a missing setting from a cancelled Git lookup.
func configResult(ctx context.Context, err error, output *attributeBuffer, diagnostics *checkoutComparison) error {
	if end := ended(ctx); end != nil {
		return fmt.Errorf("checkout conversion configuration unavailable: %w", end)
	}
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 && output.Len() == 0 && !diagnostics.different {
		return nil
	}
	if err != nil || output.tooLarge || diagnostics.different {
		return fmt.Errorf("checkout conversion configuration unavailable")
	}
	if output.Len() == 0 {
		return fmt.Errorf("invalid checkout conversion configuration")
	}
	return nil
}

// checkoutAttributes supplies the HEAD attribute files because older Git does not
// consult the index for absent worktree attributes when running cat-file.
func checkoutAttributes(ctx context.Context, git, root, view, head, name string, done map[string]bool) error {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		attr := path.Join(dir, ".gitattributes")
		if !done[attr] {
			entry, _, err := run(ctx, git, root, "--literal-pathspecs", "ls-tree", "-z", head, "--", attr)
			if err != nil {
				return fmt.Errorf("checkout attributes unavailable: %w", err)
			}
			if entry != "" {
				parts := strings.Split(entry, "\x00")
				if len(parts) != 2 || parts[1] != "" {
					return fmt.Errorf("invalid checkout attributes entry")
				}
				fields := strings.SplitN(parts[0], "\t", 2)
				if len(fields) != 2 || fields[1] != attr {
					return fmt.Errorf("invalid checkout attributes path")
				}
				meta := strings.Fields(fields[0])
				if len(meta) != 3 || (meta[0] != "100644" && meta[0] != "100755") || meta[1] != "blob" {
					return fmt.Errorf("unsupported checkout attributes")
				}
				attrCtx, cancelAttr := limit(ctx, gitTimeout)
				cmd := command(attrCtx, git, "-C", root, "cat-file", "blob", meta[2])
				cmd.Env = environment()
				output := &attributeBuffer{}
				diagnostics := &checkoutComparison{}
				cmd.Stdout, cmd.Stderr = output, diagnostics
				if err := cmd.Run(); err != nil {
					err = gitFailure(attrCtx, cmd, "", err)
					cancelAttr()
					return fmt.Errorf("checkout attributes unavailable: %w", err)
				}
				cancelAttr()
				if output.tooLarge || diagnostics.different {
					return fmt.Errorf("checkout attributes unavailable")
				}
				target := filepath.Join(view, filepath.FromSlash(attr))
				if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
					return fmt.Errorf("checkout attributes unavailable: %w", err)
				}
				if err := os.WriteFile(target, output.Bytes(), 0600); err != nil {
					return fmt.Errorf("checkout attributes unavailable: %w", err)
				}
			}
			done[attr] = true
		}
		if dir == "." {
			break
		}
	}
	return nil
}

// attributeBuffer caps files copied into the temporary Git view.
type attributeBuffer struct {
	bytes.Buffer
	tooLarge bool
}

func (b *attributeBuffer) Write(p []byte) (int, error) {
	const maxAttributes = 1 << 20
	n := len(p)
	if n > maxAttributes-b.Len() {
		b.tooLarge = true
		p = p[:maxAttributes-b.Len()]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

// matchesCheckout compares streamed checkout output without retaining filter output. CRLF and LF are equal: where git
// converts line endings it calls a file clean with either of them, and a checkout writes only one. The inputs are YAML, whose
// reader normalizes line breaks, so a difference in them alone never changes what is deployed.
func matchesCheckout(ctx context.Context, git, view string, args, env []string, name, object string, captured []byte) (bool, error) {
	ctx, cancel := limit(ctx, gitTimeout)
	defer cancel()
	cmd := command(ctx, git, append(append([]string{}, args...), "cat-file", "--filters", "--path="+name, object)...)
	cmd.Dir, cmd.Env = view, env
	output := &lineBreaks{to: checkoutComparison{expected: crlfToLF(captured)}}
	diagnostics := &checkoutComparison{}
	cmd.Stdout, cmd.Stderr = output, diagnostics
	if err := runConversion(ctx, cmd); err != nil {
		return false, gitFailure(ctx, cmd, "", err)
	}
	if diagnostics.different {
		return false, fmt.Errorf("checkout conversion reported diagnostics")
	}
	if output.cr {
		output.to.compare([]byte{'\r'})
	}
	return !output.to.different && output.to.offset == len(output.to.expected), nil
}

func crlfToLF(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }

// lineBreaks passes a stream on with each CRLF as LF.
type lineBreaks struct {
	to checkoutComparison
	cr bool // the last byte was a CR and is not passed on yet, because the next write can start with its LF
}

func (l *lineBreaks) Write(p []byte) (int, error) {
	n := len(p)
	if l.cr {
		p = append([]byte{'\r'}, p...)
	}
	p, l.cr = bytes.CutSuffix(p, []byte{'\r'})
	l.to.compare(crlfToLF(p))
	return n, nil
}

type checkoutComparison struct {
	expected  []byte
	offset    int
	different bool
}

func (c *checkoutComparison) Write(p []byte) (int, error) {
	c.compare(p)
	return len(p), nil
}

func (c *checkoutComparison) compare(p []byte) {
	remaining := len(c.expected) - c.offset
	if len(p) > remaining {
		c.different = true
		p = p[:remaining]
	}
	if !bytes.Equal(p, c.expected[c.offset:c.offset+len(p)]) {
		c.different = true
	}
	c.offset += len(p)
}

// changedPaths reads the NUL-separated entries of git status --porcelain=v1 -z. Each is "XY path", and a rename or a copy
// is followed by the path it came from, which is not a change of its own. The paths are made relative to prefix, the
// directory inside the repository, and a path outside it is left out.
func changedPaths(status, prefix string) []string {
	var changed []string
	entries := strings.Split(status, "\x00")
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		if len(entry) < 4 {
			continue
		}
		code, name := entry[:2], entry[3:]
		if strings.ContainsAny(code, "RC") {
			i++
		}
		if strings.HasPrefix(name, prefix) {
			changed = append(changed, strings.TrimPrefix(name, prefix))
		}
	}
	sort.Strings(changed)
	return changed
}

// run runs git in dir and returns its standard output and error output. It runs with a minimal environment: the search path
// and the home directory, and the variables that keep its output and its locking predictable. GIT_DIR and the like are left
// out, so git finds the repository of dir and no other. A failure is worded by gitFailure, without git's own message.
func run(ctx context.Context, git, dir string, args ...string) (stdout, stderr string, err error) {
	return runCommand(ctx, git, dir, false, args...)
}

// runCommand is run, whose failure has git's own message when showMessage is set.
func runCommand(ctx context.Context, git, dir string, showMessage bool, args ...string) (stdout, stderr string, err error) {
	ctx, cancel := limit(ctx, gitTimeout)
	defer cancel()
	cmd := command(ctx, git, append([]string{"-C", dir}, args...)...)
	cmd.Env = environment()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err = cmd.Run(); err != nil {
		message := ""
		if showMessage {
			message = errOut.String()
		}
		err = gitFailure(ctx, cmd, message, err)
	}
	return out.String(), errOut.String(), err
}

// environment is what git runs with. GIT_OPTIONAL_LOCKS=0 keeps status from rewriting the index.
func environment() []string {
	env := []string{"LC_ALL=C", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0"}
	for _, name := range []string{"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "XDG_CONFIG_HOME"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}
