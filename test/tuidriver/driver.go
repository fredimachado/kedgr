//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"
	"github.com/creack/pty"
)

// step is one line of the script. Exactly one of the action fields is set; Timeout limits a wait.
type step struct {
	WaitText   string   `json:"wait_text,omitempty"`
	WaitGone   string   `json:"wait_gone,omitempty"`
	Timeout    string   `json:"timeout,omitempty"`
	Keys       []string `json:"keys,omitempty"`
	Type       string   `json:"type,omitempty"`
	Resize     string   `json:"resize,omitempty"`
	Sleep      string   `json:"sleep,omitempty"`
	Snapshot   string   `json:"snapshot,omitempty"`
	ExpectExit *int     `json:"expect_exit,omitempty"`
}

// describe names a step for the results.
func (s step) describe() string {
	switch {
	case s.WaitText != "":
		return "wait_text " + strconv.Quote(s.WaitText)
	case s.WaitGone != "":
		return "wait_gone " + strconv.Quote(s.WaitGone)
	case len(s.Keys) > 0:
		return "keys " + strings.Join(s.Keys, " ")
	case s.Type != "":
		return "type"
	case s.Resize != "":
		return "resize " + s.Resize
	case s.Sleep != "":
		return "sleep " + s.Sleep
	case s.Snapshot != "":
		return "snapshot " + s.Snapshot
	case s.ExpectExit != nil:
		return "expect_exit " + strconv.Itoa(*s.ExpectExit)
	}
	return "empty step"
}

// stepResult is what the results file says of a step.
type stepResult struct {
	Index   int    `json:"index"`
	Step    string `json:"step"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Elapsed string `json:"elapsed"`
}

// redactor replaces the values of secrets in what the driver writes, and finds them in what the program prints.
type redactor struct{ values []string }

func (r *redactor) apply(s string) string {
	for _, v := range r.values {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	return s
}

func (r *redactor) contains(s string) bool {
	for _, v := range r.values {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func (r *redactor) longest() int {
	n := 0
	for _, v := range r.values {
		n = max(n, len(v))
	}
	return n
}

var errSecretShown = errors.New("a secret value appeared in the program's output")

var tokenVar = regexp.MustCompile(`^KEDGR_.*TOKEN.*$`)

// newRedactor collects the values of every KEDGR_*TOKEN* variable and of the named variables.
// KEDGR_TOKEN_STORE is a typed store selector, not a secret; automatic matching skips it, but
// an explicit name in names (--redact-env) still includes its value.
func newRedactor(environ, names []string) *redactor {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	r := &redactor{}
	seen := map[string]bool{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" || seen[v] {
			continue
		}
		if want[k] || (tokenVar.MatchString(k) && k != "KEDGR_TOKEN_STORE") {
			seen[v] = true
			r.values = append(r.values, v)
		}
	}
	return r
}

// session is a program running in a pseudo-terminal, with an emulated screen that shows what it drew.
type session struct {
	cmd      *exec.Cmd
	ptmx     *os.File
	em       *vt.SafeEmulator
	rd       *redactor
	exited   chan struct{}
	pumpDone chan struct{}
	screenCh chan struct{}

	// screenMu orders the writers of the emulator (the pump, resize) and the copy of its cells that a reader takes. The
	// emulator locks each call on its own, but hands out pointers to its cells, which a reader would use after the lock.
	screenMu sync.Mutex
	framer   syncFramer

	mu       sync.Mutex
	exitCode int
	leaked   bool
	err      error
	tail     []byte
	stopping atomic.Bool
}

// splitCommand splits a command line into words, with single and double quotes and backslashes as a shell does.
func splitCommand(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	var quote rune
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped = true
			inWord = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inWord = true
		case r == ' ' || r == '\t' || r == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("unterminated quote in command")
	}
	if inWord {
		words = append(words, cur.String())
	}
	if len(words) == 0 {
		return nil, errors.New("empty command")
	}
	return words, nil
}

func parseSize(s string) (cols, rows int, err error) {
	w, h, ok := strings.Cut(strings.ToLower(s), "x")
	if !ok {
		return 0, 0, fmt.Errorf("size %q is not COLSxROWS", s)
	}
	cols, err1 := strconv.Atoi(w)
	rows, err2 := strconv.Atoi(h)
	if err1 != nil || err2 != nil || cols < 10 || rows < 3 || cols > 1000 || rows > 1000 {
		return 0, 0, fmt.Errorf("size %q is not COLSxROWS", s)
	}
	return cols, rows, nil
}

// startSession runs argv in a pseudo-terminal of the given size.
// The terminal models a person, regardless of whether the driver runs in CI.
func startSession(argv, extraEnv []string, cols, rows int, rd *redactor) (*session, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	env := make([]string, 0, len(os.Environ())+len(extraEnv)+3)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CI=") || strings.HasPrefix(kv, "TERM=") || strings.HasPrefix(kv, "COLORTERM=") || strings.HasPrefix(kv, "NO_COLOR=") ||
			strings.HasPrefix(kv, "SSH_TTY=") || strings.HasPrefix(kv, "TERM_PROGRAM=") || strings.HasPrefix(kv, "WT_SESSION=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "TERM=xterm-256color", "COLORTERM=truecolor")
	env = append(env, extraEnv...)
	cmd.Env = env
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	s := &session{cmd: cmd, ptmx: ptmx, rd: rd, exited: make(chan struct{}), pumpDone: make(chan struct{}), screenCh: make(chan struct{}, 1)}
	s.em = newSessionEmulator(cols, rows, func(err error) {
		if !s.stopping.Load() {
			s.setPumpErr(err)
		}
	})
	// What the emulator answers to the program's questions (cursor position, device attributes) goes back to the program.
	go func() { _, _ = io.Copy(ptmx, s.em) }()
	go s.pump()
	go func() {
		err := cmd.Wait()
		code := 0
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			code = ee.ExitCode()
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code = 128 + int(ws.Signal())
			}
		case err != nil:
			code = -1
		}
		s.mu.Lock()
		s.exitCode = code
		s.mu.Unlock()
		close(s.exited)
	}()
	return s, nil
}

var (
	syncStart = []byte(ansi.SetModeSynchronizedOutput)
	syncEnd   = []byte(ansi.ResetModeSynchronizedOutput)
)

// defaultMaxSyncFrameBytes caps a synchronized update, both markers included, so a
// program that opens CSI ? 2026 h and never closes it cannot grow memory without
// bound. It is the driver's own limit, not a bound derived from the cell count: one
// cell can hold any number of combining characters.
const defaultMaxSyncFrameBytes = 64 << 20

// syncFramer holds bytes between CSI ? 2026 h and CSI ? 2026 l so each
// synchronized frame is written to the emulator in one step under screenMu.
// Bytes outside a bracket are applied as they arrive.
type syncFramer struct {
	inSync     bool
	buf        []byte
	searchFrom int
	carry      []byte
	maxBytes   int
	frames     atomic.Int64
}

func (f *syncFramer) limit() int {
	if f.maxBytes > 0 {
		return f.maxBytes
	}
	return defaultMaxSyncFrameBytes
}

func (f *syncFramer) feed(chunk []byte, apply func([]byte)) error {
	data := chunk
	if !f.inSync && len(f.carry) > 0 {
		data = append(append([]byte(nil), f.carry...), chunk...)
		f.carry = f.carry[:0]
	}
	for len(data) > 0 {
		if !f.inSync {
			if i := bytes.Index(data, syncStart); i >= 0 {
				if i > 0 {
					apply(data[:i])
				}
				f.inSync = true
				f.buf = append(f.buf[:0], syncStart...)
				f.searchFrom = len(syncStart)
				data = data[i+len(syncStart):]
				continue
			}
			if keep := trailingPrefixLen(data, syncStart); keep > 0 {
				if cut := len(data) - keep; cut > 0 {
					apply(data[:cut])
				}
				f.carry = append(f.carry[:0], data[len(data)-keep:]...)
			} else {
				apply(data)
			}
			return nil
		}

		start := max(f.searchFrom-(len(syncEnd)-1), len(syncStart))
		f.buf = append(f.buf, data...)
		data = nil
		// The frame ends with its closing marker; while it is open, it is all of buf.
		end, closed := len(f.buf), false
		if rel := bytes.Index(f.buf[start:], syncEnd); rel >= 0 {
			end, closed = start+rel+len(syncEnd), true
		}
		if end > f.limit() {
			f.inSync = false
			f.buf = nil
			f.searchFrom = 0
			return fmt.Errorf("synchronized output frame exceeded %d bytes", f.limit())
		}
		if !closed {
			f.searchFrom = end
			continue
		}
		f.frames.Add(1)
		apply(f.buf[:end])
		var rem []byte
		if end < len(f.buf) {
			rem = append([]byte(nil), f.buf[end:]...)
		}
		f.inSync = false
		f.buf = f.buf[:0]
		f.searchFrom = 0
		data = rem
	}
	return nil
}

func (f *syncFramer) flush(apply func([]byte)) {
	if len(f.carry) > 0 {
		apply(f.carry)
		f.carry = f.carry[:0]
	}
	if len(f.buf) > 0 {
		apply(f.buf)
		f.buf = f.buf[:0]
	}
	f.inSync = false
	f.searchFrom = 0
}

// trailingPrefixLen returns the length of the longest proper suffix of data
// that is a prefix of marker.
func trailingPrefixLen(data, marker []byte) int {
	limit := min(len(data), len(marker)-1)
	for n := limit; n > 0; n-- {
		if bytes.Equal(data[len(data)-n:], marker[:n]) {
			return n
		}
	}
	return 0
}

func (s *session) apply(data []byte) {
	if len(data) == 0 {
		return
	}
	s.screenMu.Lock()
	_, err := s.em.Write(data)
	s.screenMu.Unlock()
	if err != nil && !s.stopping.Load() {
		s.setPumpErr(fmt.Errorf("write emulator: %w", err))
	}
	if s.screenCh != nil {
		select {
		case s.screenCh <- struct{}{}:
		default:
		}
	}
}

// pump feeds what the program writes to the emulated screen and looks for secrets in it.
// Output before the program enables Synchronized Output (?2026) is published as it arrives.
// In Bubble Tea v2.0.9, the renderer starts with syncdUpdates false and writes the initial
// view on the first render tick immediately after sending DECRQM ?2026 (tea.go:1426-1427),
// before the terminal's reply can be read back by the event loop (tea.go:794-801); only
// subsequent frames are bracketed in CSI ? 2026 h … CSI ? 2026 l.
func (s *session) pump() { s.pumpFrom(s.ptmx) }

func (s *session) setPumpErr(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
	if s.screenCh != nil {
		select {
		case s.screenCh <- struct{}{}:
		default:
		}
	}
}

func (s *session) pumpErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// end marks the session as over and returns what failed it while it ran. Both happen under mu, so that no failure is recorded
// in between: what goes wrong afterwards comes from ending the session.
func (s *session) end() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopping.Store(true)
	if s.leaked {
		return errSecretShown
	}
	return s.err
}

func (s *session) pumpFrom(r io.Reader) {
	if s.pumpDone != nil {
		defer close(s.pumpDone)
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			s.scan(buf[:n])
			if ferr := s.framer.feed(buf[:n], s.apply); ferr != nil {
				s.setPumpErr(ferr)
				return
			}
		}
		if err != nil {
			s.framer.flush(s.apply)
			return
		}
	}
}

// scan marks the session as leaking when a secret is in the output, even when it is cleared from the screen at once. It keeps
// the end of the previous chunk, so a secret split between two reads is found too.
func (s *session) scan(chunk []byte) {
	if len(s.rd.values) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data := append(append([]byte(nil), s.tail...), chunk...)
	if s.rd.contains(string(data)) {
		s.leaked = true
	}
	keep := min(s.rd.longest(), len(data))
	s.tail = append(s.tail[:0], data[len(data)-keep:]...)
}

func (s *session) hasLeaked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.leaked
}

// text is the screen as plain lines.
func (s *session) text() []string { return plainText(s.grab()) }

// html is the screen as a page.
func (s *session) html(title string) string { return renderHTML(s.grab(), title) }

// grab copies the screen, so that it can be read while the program goes on drawing.
func (s *session) grab() *grid {
	s.screenMu.Lock()
	defer s.screenMu.Unlock()
	return copyScreen(s.em)
}

// screenText is the screen as one string.
func (s *session) screenText() string { return strings.Join(s.text(), "\n") }

func (s *session) send(b []byte) error {
	_, err := s.ptmx.Write(b)
	return err
}

func (s *session) resize(cols, rows int) error {
	if err := pty.Setsize(s.ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}); err != nil {
		return err
	}
	s.screenMu.Lock()
	s.em.Resize(cols, rows)
	s.screenMu.Unlock()
	return nil
}

func (s *session) running() bool {
	select {
	case <-s.exited:
		return false
	default:
		return true
	}
}

// stop ends the program if it is still running and releases the terminal.
func (s *session) stop() {
	s.stopping.Store(true)
	if s.running() {
		_ = s.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-s.exited:
		case <-time.After(3 * time.Second):
			_ = s.cmd.Process.Kill()
			<-s.exited
		}
	}
	_ = s.ptmx.Close()
	// Closing the emulator itself races with the goroutine that reads its answers; closing its pipe ends that goroutine.
	if c, ok := s.em.InputPipe().(io.Closer); ok {
		_ = c.Close()
	}
}

// runner runs a script against a session and writes what it finds to a directory.
type runner struct {
	s    *session
	out  string
	rd   *redactor
	logf func(string, ...any)
}

func (r *runner) write(name, content string) error {
	return os.WriteFile(filepath.Join(r.out, name), []byte(r.rd.apply(content)), 0o600)
}

// snapshot writes the screen as NAME.txt and NAME.html.
func (r *runner) snapshot(name string) error {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid snapshot name %q", name)
	}
	if err := r.s.pumpErr(); err != nil {
		return err
	}
	g := r.s.grab()
	txt := strings.Join(plainText(g), "\n") + "\n"
	if err := r.write(name+".txt", txt); err != nil {
		return err
	}
	return r.write(name+".html", renderHTML(g, name))
}

// wait polls the screen until cond holds.
func (r *runner) wait(ctx context.Context, timeout time.Duration, desc string, cond func(string) bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if r.s.hasLeaked() {
			return errSecretShown
		}
		if err := r.s.pumpErr(); err != nil {
			return err
		}
		if cond(r.s.screenText()) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for %s", timeout, desc)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func stepTimeout(s step, def time.Duration) (time.Duration, error) {
	if s.Timeout == "" {
		return def, nil
	}
	return time.ParseDuration(s.Timeout)
}

// do runs one step.
func (r *runner) do(ctx context.Context, s step) error {
	switch {
	case s.WaitText != "":
		d, err := stepTimeout(s, 10*time.Second)
		if err != nil {
			return err
		}
		return r.wait(ctx, d, "text "+strconv.Quote(s.WaitText), func(t string) bool { return strings.Contains(t, s.WaitText) })
	case s.WaitGone != "":
		d, err := stepTimeout(s, 10*time.Second)
		if err != nil {
			return err
		}
		return r.wait(ctx, d, "text "+strconv.Quote(s.WaitGone)+" to go", func(t string) bool { return !strings.Contains(t, s.WaitGone) })
	case len(s.Keys) > 0:
		for _, k := range s.Keys {
			b, err := keyBytes(k)
			if err != nil {
				return err
			}
			if err = r.s.send(b); err != nil {
				return err
			}
			// A short pause between keys: the program sees them one at a time, as from a person. After Esc it is longer, so
			// that the next key is not read as an Alt combination or part of an escape sequence.
			if b[0] == 0x1b && len(b) == 1 {
				time.Sleep(200 * time.Millisecond)
			} else {
				time.Sleep(30 * time.Millisecond)
			}
		}
		return nil
	case s.Type != "":
		for _, c := range s.Type {
			if err := r.s.send([]byte(string(c))); err != nil {
				return err
			}
			time.Sleep(10 * time.Millisecond)
		}
		return nil
	case s.Resize != "":
		cols, rows, err := parseSize(s.Resize)
		if err != nil {
			return err
		}
		return r.s.resize(cols, rows)
	case s.Sleep != "":
		d, err := time.ParseDuration(s.Sleep)
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
		return nil
	case s.Snapshot != "":
		return r.snapshot(s.Snapshot)
	case s.ExpectExit != nil:
		d, err := stepTimeout(s, 10*time.Second)
		if err != nil {
			return err
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-r.s.exited:
		default:
			// A pump that stopped on an error no longer reads, so the program can block on a full terminal and never exit.
			pumpDone := r.s.pumpDone
			for running := true; running; {
				select {
				case <-r.s.exited:
					running = false
				case <-pumpDone:
					if err := r.s.pumpErr(); err != nil {
						return err
					}
					pumpDone = nil
				case <-timer.C:
					return fmt.Errorf("the program did not exit within %s", d)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		if r.s.pumpDone != nil {
			select {
			case <-r.s.pumpDone:
			default:
				select {
				case <-r.s.pumpDone:
				case <-timer.C:
					return fmt.Errorf("the program output did not finish draining within %s", d)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		if err := r.s.pumpErr(); err != nil {
			return err
		}
		r.s.mu.Lock()
		code := r.s.exitCode
		r.s.mu.Unlock()
		if code != *s.ExpectExit {
			return fmt.Errorf("the program exited with %d, expected %d", code, *s.ExpectExit)
		}
		return nil
	}
	return errors.New("a step needs one of wait_text, wait_gone, keys, type, resize, sleep, snapshot or expect_exit")
}

// config is what the command line asks for.
type config struct {
	command    string
	size       string
	script     string
	out        string
	timeout    time.Duration
	redactEnv  []string
	env        []string
	progressTo io.Writer
	// beforeEnd lets a test record a failure after the last step and before the session ends.
	beforeEnd func(*session)
}

// run runs the script and returns the exit code of the driver: 0 when every step worked, 1 when a step failed or a secret was on
// the screen, 2 for a bad invocation.
func run(c config, stderr io.Writer) int {
	argv, err := splitCommand(c.command)
	if err != nil {
		fmt.Fprintln(stderr, "tuidriver:", err)
		return 2
	}
	cols, rows, err := parseSize(c.size)
	if err != nil {
		fmt.Fprintln(stderr, "tuidriver:", err)
		return 2
	}
	raw, err := os.ReadFile(c.script)
	if err != nil {
		fmt.Fprintln(stderr, "tuidriver: cannot read the script")
		return 2
	}
	var steps []step
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&steps); err != nil {
		fmt.Fprintln(stderr, "tuidriver: invalid script:", err)
		return 2
	}
	if err = os.MkdirAll(c.out, 0o700); err != nil {
		fmt.Fprintln(stderr, "tuidriver: cannot create the output directory")
		return 2
	}
	rd := newRedactor(os.Environ(), c.redactEnv)
	s, err := startSession(argv, c.env, cols, rows, rd)
	if err != nil {
		fmt.Fprintln(stderr, "tuidriver: cannot start the program:", rd.apply(err.Error()))
		return 1
	}
	defer s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	r := &runner{s: s, out: c.out, rd: rd}
	results := make([]stepResult, 0, len(steps))
	code := 0
	record := func(desc string, start time.Time, err error) {
		i := len(results)
		res := stepResult{Index: i, Step: desc, OK: err == nil, Elapsed: time.Since(start).Round(time.Millisecond).String()}
		if err != nil {
			res.Error = rd.apply(err.Error())
			name := fmt.Sprintf("FAILED-%d", i)
			// Redaction misses a value that the screen wraps, styles or escapes, so a screen that may hold one is not written. The copy
			// comes before the check: the pump looks for secrets before it draws, so hasLeaked then covers all that is in the copy.
			g := s.grab()
			screen := strings.Join(plainText(g), "\n")
			// The text is checked too: the pump does not see a value that the program styles in parts.
			if s.hasLeaked() || rd.contains(screen) {
				screen = "the screen is left out because a secret was shown"
			} else {
				_ = r.write(name+".html", renderHTML(g, name))
			}
			_ = r.write(name+".txt", res.Step+": "+res.Error+"\n\n"+screen+"\n")
			fmt.Fprintf(stderr, "tuidriver: step %d (%s) failed: %s\n", i, res.Step, res.Error)
			code = 1
		}
		results = append(results, res)
	}
	for _, st := range steps {
		start := time.Now()
		err := r.do(ctx, st)
		if err == nil && s.hasLeaked() {
			err = errSecretShown
		}
		if err == nil {
			err = s.pumpErr()
		}
		record(st.describe(), start, err)
		if err != nil {
			break
		}
	}
	if c.beforeEnd != nil {
		c.beforeEnd(s)
	}
	// A failure can arrive after the last step has looked for one.
	if err := s.end(); err != nil && code == 0 {
		record("end of session", time.Now(), err)
	}
	name := "steps.json"
	if abs1, e1 := filepath.Abs(c.script); e1 == nil {
		if abs2, e2 := filepath.Abs(filepath.Join(c.out, name)); e2 == nil && abs1 == abs2 {
			name = "steps-result.json"
		}
	}
	if b, err := json.MarshalIndent(map[string]any{"ok": code == 0, "steps": results}, "", "  "); err == nil {
		_ = r.write(name, string(b)+"\n")
	}
	return code
}
