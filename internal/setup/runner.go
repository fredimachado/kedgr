// Package setup prepares a server for the agent: it connects to the server, checks it, and makes sure Docker, Swarm and the
// shared network are in place. It runs shell scripts as root through a Runner, over the operator's own ssh client or on the
// server itself. Every step checks before it acts, so a second run on a server that is set up changes nothing.
package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kedgr/internal/sshhost"
)

// Runner runs shell scripts as root on the server being set up.
type Runner interface {
	// Run runs script with sh as root (through sudo -n when the login is not root). stdin, when not nil, is the script's
	// standard input, for uploads. It returns the exit code for a completed script; err reports a runner or transport failure.
	Run(ctx context.Context, script string, stdin io.Reader) (Result, error)
	// Target is what the output calls the server: "ops@s1", or "this server" for --local.
	Target() string
}

// SudoSetter is implemented by runners that can wrap their scripts in sudo. Connect turns it on when the login is not root.
type SudoSetter interface {
	SetSudo(bool)
}

// Result is what a script printed and the exit code it ended with.
type Result struct {
	Stdout, Stderr []byte
	Code           int
}

// maxCaptured is how much of each output stream is kept: the tail, because the end of an installer's output is what says why
// it failed.
const maxCaptured = 1 << 20

const pipeGrace = 5 * time.Second

// localGrace is how long an interrupted script on this server may clean up before it is killed. The shell runs its trap only
// after the current command ends, which can be a stop of kedgr.service: the unit sets no TimeoutStopSec, so systemd's default
// lets that take 90 seconds. The rest is for starting the agent again.
const localGrace = 2 * time.Minute

// shellQuote quotes s as one word for sh: in single quotes, where each embedded single quote ends the quoting, is escaped
// with a backslash and starts it again. Inside single quotes nothing is special, so $, backticks, backslashes and newlines
// stay as they are.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// stageParent is where a sudo script's standard input is staged: memory-backed /dev/shm, in a private folder removed when the
// command ends. A key or a token is staged there.
var stageParent = "/dev/shm"

// diskStageParent is where an input StageOnDisk marks is staged instead, in the same private folder: a moved state can be
// larger than /dev/shm holds. The same owner and mode checks apply to it.
var diskStageParent = "/var/tmp"

// diskInput is standard input to stage under diskStageParent.
type diskInput struct{ io.Reader }

// StageOnDisk marks r as an input a sudo script takes from disk-backed staging. Only the upload of a moved state uses it; a
// secret such as a key or a token stays in memory.
func StageOnDisk(r io.Reader) io.Reader { return diskInput{r} }

// inputStage is where stdin is staged for a sudo script: "" for no input.
func inputStage(stdin io.Reader) string {
	switch stdin.(type) {
	case nil:
		return ""
	case diskInput:
		return diskStageParent
	}
	return stageParent
}

// stageFailed is the exit code of a run whose input could not be staged. No script that takes input uses 125, and 255 is ssh's own.
const stageFailed = 125

// stagedCommand is the sh command line the login user's shell runs for a sudo script that takes standard input. sudo's
// log_input records what sudo relays to the command, so the value never passes through sudo: the login user copies it into a
// private folder on parent, sudo runs with /dev/null as its input, and the root shell takes its own input from the staged
// file. The folder is removed when the command ends; the exit code is the script's, or stageFailed when staging failed.
//
// The stager and the script are separate arguments, each quoted once, so the login shell parses only single-quoted words.
// The umask applies only to staging: sudo would apply the union of the caller's umask and its own to the script.
//
// The root shell opens the staged file by path, so no other user may be able to rename the private folder away and put their
// own in its place: the parent must belong to root or the login user, and be sticky or writable only by its owner. The
// checks use find, not stat, because GNU and BSD stat differ.
//
// A moved state staged on disk would outlive a stager killed before its EXIT trap runs, so on diskStageParent the stager
// opens the private file, then removes it and its folder before it copies anything in: the state lives only in an unnamed
// file the kernel frees with the stager. The root shell opens it as /proc/<stager>/fd/3 (review S6-F5).
func stagedCommand(parent, script string) string {
	fail := func(text string) string {
		return "{ echo " + shellQuote(text) + " >&2; exit " + strconv.Itoa(stageFailed) + "; }"
	}
	stager := "p=" + shellQuote(parent) + "\n" +
		"if [ -d \"$p\" ] && [ -z \"$(find -H \"$p\" -maxdepth 0 \\( -user 0 -o -user \"$(id -u)\" \\) " +
		"\\( -perm -1000 -o \\( ! -perm -020 ! -perm -002 \\) \\) -print 2>/dev/null)\" ]; then\n" +
		"  echo " + shellQuote("setup will not stage its input in "+parent+": it must belong to root or the login user, and be sticky or writable only by its owner") + " >&2\n" +
		"  exit " + strconv.Itoa(stageFailed) + "\n" +
		"fi\n" +
		"d=$(umask 077 && mktemp -d \"$p/kedgr-in.XXXXXXXX\" 2>/dev/null) || " + fail("setup could not stage its input in "+parent) + "\n" +
		"trap 'rm -rf \"$d\"' EXIT\n" +
		"trap 'exit 129' HUP INT TERM\n"
	if parent == diskStageParent {
		stager += "(umask 077 && : >\"$d/in\") 2>/dev/null || " + fail("setup could not stage its input") + "\n" +
			"exec 3>>\"$d/in\"\n" +
			"rm -f \"$d/in\" && rmdir \"$d\" || " + fail("setup could not stage its input") + "\n" +
			"[ -e \"/proc/$$/fd/3\" ] || " + fail("setup could not stage its input") + "\n" +
			"cat >&3 2>/dev/null || " + fail("setup could not stage its input") + "\n" +
			"sudo -n sh -c \"$1\" sh \"/proc/$$/fd/3\" </dev/null\n"
	} else {
		stager += "(umask 077 && cat >\"$d/in\") 2>/dev/null || " + fail("setup could not stage its input") + "\n" +
			"sudo -n sh -c \"$1\" sh \"$d/in\" </dev/null\n"
	}
	root := "exec <\"$1\"\nshift\n" + script
	return "sh -c " + shellQuote(stager) + " sh " + shellQuote(root)
}

// remoteCommand is the command line the server's shell runs for a script: sh -c SCRIPT, through sudo -n when sudo is set. A
// sudo script with standard input runs staged in stage (stagedCommand); stage is "" for a script without input.
func remoteCommand(sudo bool, stage, script string) string {
	cmd := "sh -c " + shellQuote(script)
	switch {
	case sudo && stage != "":
		return stagedCommand(stage, script)
	case sudo:
		return "sudo -n " + cmd
	}
	return cmd
}

// sshArgs is the argument list of the ssh process for a script on dest. The destination follows "--", so it can never be an
// option, and BatchMode keeps ssh from ever asking for a password.
func sshArgs(dest string, sudo bool, stage, script string) []string {
	return []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", "-T", "--", dest, remoteCommand(sudo, stage, script)}
}

// localArgs is the command and arguments that run a script on this server: sh -c directly for root, sudo -n sh -c otherwise,
// staged as on a server reached over SSH when the script takes standard input.
func localArgs(sudo bool, stage, script string) (string, []string) {
	switch {
	case sudo && stage != "":
		return "sh", []string{"-c", stagedCommand(stage, script)}
	case sudo:
		return "sudo", []string{"-n", "sh", "-c", script}
	}
	return "sh", []string{"-c", script}
}

// SSH runs scripts through the operator's own ssh client, found on PATH, so keys, agents, jump hosts and host key checks
// behave as they do for ssh itself. It never asks for a password and never stores a key.
type SSH struct {
	Dest string
	// Program is the ssh executable.
	Program   string
	sudo      bool
	connected bool
	login     Login
}

// NewSSH checks dest and finds ssh on PATH.
func NewSSH(dest string) (*SSH, error) {
	if !sshhost.Valid(dest) {
		return nil, fmt.Errorf("invalid host %q: use USER@SERVER or SERVER", dest)
	}
	program, err := exec.LookPath("ssh")
	if err != nil {
		return nil, errors.New("ssh was not found on PATH: install an OpenSSH client")
	}
	return &SSH{Dest: dest, Program: program}, nil
}

func (r *SSH) Target() string { return r.Dest }

func (r *SSH) SetSudo(v bool) { r.sudo = v }

// SSHTransportError reports a failed SSH connection without exposing remote output.
type SSHTransportError struct {
	Target string
	reason string
}

func (e *SSHTransportError) Error() string {
	return "SSH connection to " + e.Target + " failed" + e.reason
}

func (r *SSH) Run(ctx context.Context, script string, stdin io.Reader) (Result, error) {
	return r.run(ctx, r.sudo, script, stdin)
}

func (r *SSH) runSSHLogin(ctx context.Context, script string) (Result, error) {
	return r.run(ctx, false, script, nil)
}

func (r *SSH) runLogin(ctx context.Context, script string) (Result, error) {
	return r.runSSHLogin(ctx, script)
}

func (r *SSH) connectedLogin() (Login, bool) { return r.login, r.connected }

func (r *SSH) setConnectedLogin(l Login) { r.login, r.connected = l, true }

func (r *SSH) run(ctx context.Context, sudo bool, script string, stdin io.Reader) (Result, error) {
	if !sshhost.Valid(r.Dest) {
		return Result{}, fmt.Errorf("invalid host %q: use USER@SERVER or SERVER", r.Dest)
	}
	res, err := runProcess(ctx, r.Program, sshArgs(r.Dest, sudo, inputStage(stdin), script), stdin)
	if err != nil {
		return res, err
	}
	if res.Code != 255 {
		return res, nil
	}
	reason := ""
	switch {
	case strings.Contains(string(res.Stderr), "Host key verification failed"):
		reason = ": Host key verification failed; connect once with ssh " + r.Dest + " to check and accept the server's host key"
	case strings.Contains(string(res.Stderr), "Permission denied ("):
		reason = ": Permission denied: the server refused key login, and setup never types a password; " + loginGuide
	case strings.Contains(string(res.Stderr), "Connection refused"):
		reason = ": Connection refused"
	case strings.Contains(string(res.Stderr), "Connection timed out") || strings.Contains(string(res.Stderr), "Operation timed out") ||
		strings.Contains(string(res.Stderr), "Timeout, server ") && strings.Contains(string(res.Stderr), " not responding."):
		reason = ": Connection timed out"
	}
	return Result{}, &SSHTransportError{Target: r.Dest, reason: reason}
}

// Local runs scripts on this server: sh -c directly when it runs as root, sudo -n sh -c otherwise.
type Local struct {
	grace     time.Duration // localGrace, or shorter in a test
	sudo      bool
	connected bool
	login     Login
}

// NewLocal checks that this is a Linux server.
func NewLocal() (*Local, error) { return newLocal(runtime.GOOS) }

func newLocal(goos string) (*Local, error) {
	if goos != "linux" {
		return nil, errors.New("--local sets up the server the command runs on, which must run Linux")
	}
	return &Local{grace: localGrace}, nil
}

func (r *Local) Target() string { return "this server" }

func (r *Local) SetSudo(v bool) { r.sudo = v }

func (r *Local) Run(ctx context.Context, script string, stdin io.Reader) (Result, error) {
	name, args := localArgs(r.sudo, inputStage(stdin), script)
	return runProcessWithGrace(ctx, r.grace, name, args, stdin)
}

func (r *Local) runLogin(ctx context.Context, script string) (Result, error) {
	name, args := localArgs(false, "", script)
	return runProcessWithGrace(ctx, r.grace, name, args, nil)
}

func (r *Local) connectedLogin() (Login, bool) { return r.login, r.connected }

func (r *Local) setConnectedLogin(l Login) { r.login, r.connected = l, true }

// runProcess runs name with args and captures the tail of both output streams. A non-zero exit is a Result; a process that
// could not start is an error. A canceled ctx kills it at once.
func runProcess(ctx context.Context, name string, args []string, stdin io.Reader) (Result, error) {
	return runProcessWithGrace(ctx, 0, name, args, stdin)
}

// runProcessWithGrace is runProcess, but a canceled ctx first sends SIGTERM, so that a script's traps run, and kills the
// process only when it is still running after grace. The grace is not cmd.WaitDelay, because that also bounds the wait for a
// background child that holds the pipes after the process has ended.
func runProcessWithGrace(ctx context.Context, grace time.Duration, name string, args []string, stdin io.Reader) (Result, error) {
	killCtx, kill := context.WithCancel(context.WithoutCancel(ctx))
	defer kill()
	cmd := exec.CommandContext(killCtx, name, args...)
	cmd.WaitDelay = pipeGrace
	cmd.Stdin = stdin
	stdout, stderr := &tailBuffer{max: maxCaptured}, &tailBuffer{max: maxCaptured}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	err := cmd.Start()
	if err == nil {
		stop := context.AfterFunc(ctx, func() {
			if grace > 0 {
				cmd.Process.Signal(syscall.SIGTERM) //nolint:errcheck // The process has ended, or it is sudo's, which only root may signal.
				select {
				case <-time.After(grace):
				case <-killCtx.Done():
				}
			}
			kill()
		})
		err = cmd.Wait()
		stop()
	}
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return res, ctx.Err()
	case err == nil:
	case errors.As(err, &exit):
		res.Code = exit.ExitCode()
		if res.Code < 0 {
			res.Code = 1
		}
	default:
		return res, err
	}
	return res, nil
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) Bytes() []byte { return bytes.Clone(t.buf) }

// Login is who setup runs as on the server.
type Login struct {
	User string
	Sudo bool
}

// loginGuide names the user guide section that sets up key login and sudo without a password. Hints name the
// section, not a URL: the website's page addresses are not part of this repository.
const loginGuide = `see "Log in with a key, and sudo without a password" in the user guide`

const loginScript = `uid=$(id -u) || exit 1
user=$(id -un) || exit 1
if [ "$uid" != 0 ]; then
    sudo -n true || exit 10
fi
printf '%s\n%s\n' "$uid" "$user"
`

// loginRunner runs the login probe without sudo so Connect inspects the actual login account even if sudo was already enabled.
type loginRunner interface {
	runLogin(ctx context.Context, script string) (Result, error)
}

// loginCache lets an already-connected Runner reuse its established Login on subsequent Connect calls without a second probe.
type loginCache interface {
	connectedLogin() (Login, bool)
	setConnectedLogin(Login)
}

// Connect selects whether subsequent scripts require sudo after one login probe.
func Connect(ctx context.Context, r Runner) (Login, error) {
	if lc, ok := r.(loginCache); ok {
		if login, connected := lc.connectedLogin(); connected {
			return login, nil
		}
	}
	var res Result
	var err error
	if lr, ok := r.(loginRunner); ok {
		res, err = lr.runLogin(ctx, loginScript)
	} else {
		res, err = r.Run(ctx, loginScript, nil)
	}
	if err != nil {
		return Login{}, fmt.Errorf("could not run commands on %s: %w", r.Target(), err)
	}
	if res.Code == 10 {
		return Login{}, errors.New("the account must be root or able to run sudo without a password; " + loginGuide)
	}
	if res.Code != 0 {
		return Login{}, fmt.Errorf("could not run commands on %s: %s", r.Target(), failureOutput(res))
	}
	lines := strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")
	if len(lines) != 2 || lines[0] == "" || strings.Trim(lines[0], "0123456789") != "" || !ValidLogin(lines[1]) {
		return Login{}, fmt.Errorf("could not tell which account runs on %s", r.Target())
	}
	uid, err := strconv.ParseUint(lines[0], 10, 64)
	if err != nil {
		return Login{}, fmt.Errorf("could not tell which account runs on %s", r.Target())
	}
	login := Login{User: lines[1], Sudo: uid != 0}
	if setter, ok := r.(SudoSetter); ok {
		setter.SetSudo(login.Sudo)
	}
	if lc, ok := r.(loginCache); ok {
		lc.setConnectedLogin(login)
	}
	return login, nil
}

// failureText is the last line a failed script printed to stderr, or its exit code. It never shows stdout, which can hold a
// part of a private file that the script was reading.
func failureText(res Result) string {
	if lines := nonEmptyLines(res.Stderr); len(lines) > 0 {
		return clean(lines[len(lines)-1])
	}
	return fmt.Sprintf("exit code %d", res.Code)
}

// failureOutput is failureText for a script that reports its failure on stdout: without stderr, it is the last line of stdout.
// Only the callers in TestStdoutReporters use it, because their scripts print no file, key, token or configuration.
func failureOutput(res Result) string {
	if len(nonEmptyLines(res.Stderr)) > 0 {
		return failureText(res)
	}
	return failureText(Result{Stderr: res.Stdout, Code: res.Code})
}

func nonEmptyLines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// ValidLogin reports whether s is a single non-empty login name with no whitespace, control characters or leading dash.
func ValidLogin(s string) bool {
	if s == "" || len(s) > 64 || strings.HasPrefix(s, "-") {
		return false
	}
	fields := strings.Fields(s)
	return len(fields) == 1 && fields[0] == s && clean(s) == s
}

// clean makes text from the server safe to print: control characters become spaces.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
}
