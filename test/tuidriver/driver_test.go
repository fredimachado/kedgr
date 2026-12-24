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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// fakeTUI is a small Bubble Tea program the tests drive: a counter moved by down, text typed in, the size of the terminal, a
// coloured line, and on t it prints the value of KEDGR_FAKE_TOKEN. It exits with code 3 on q.
type fakeTUI struct {
	cursor, w, h int
	typed        string
	leak         bool
}

func (f *fakeTUI) Init() tea.Cmd { return nil }

func (f *fakeTUI) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		f.w, f.h = m.Width, m.Height
	case tea.KeyPressMsg:
		switch s := m.String(); s {
		case "q":
			return f, tea.Quit
		case "down":
			f.cursor++
		case "t":
			f.leak = true
		case "enter", "esc", "tab", "shift+tab", "up", "left", "right":
			f.typed += "<" + s + ">"
		default:
			f.typed += s
		}
	}
	return f, nil
}

func (f *fakeTUI) View() tea.View {
	red := lipgloss.NewStyle().Foreground(lipgloss.Color("#ff0000")).Bold(true).Render("RED BOLD")
	blue := lipgloss.NewStyle().Background(lipgloss.Color("#0000ff")).Foreground(lipgloss.Color("#ffffff")).Render("WHITE ON BLUE")
	lines := []string{"FAKE TUI", fmt.Sprintf("cursor: %d", f.cursor), "typed: " + f.typed, fmt.Sprintf("size: %dx%d", f.w, f.h), red + " " + blue, "wide: 日本語 end"}
	if f.leak {
		lines = append(lines, "token: "+os.Getenv("KEDGR_FAKE_TOKEN"))
	}
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	return v
}

// TestFakeTUIProcess is the program the other tests start, in a separate process, through the test binary.
func TestFakeTUIProcess(t *testing.T) {
	if os.Getenv("TUIDRIVER_FAKE") != "1" {
		t.Skip("only runs as the program under test")
	}
	if _, err := tea.NewProgram(&fakeTUI{}).Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(3)
}

func fakeConfig(t *testing.T, script string) (config, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "steps.json")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	return config{
		command: os.Args[0] + " -test.run=^TestFakeTUIProcess$",
		size:    "100x30", script: path, out: out, timeout: 30 * time.Second,
		env: []string{"TUIDRIVER_FAKE=1"},
	}, out
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDriveChildDoesNotInheritCI(t *testing.T) {
	t.Setenv("CI", "true")
	for _, tc := range []struct {
		name, command, want string
		env                 []string
	}{
		{"default", `sh -c 'echo CI=${CI-unset}'`, "CI=unset", nil},
		{"explicit command", `env CI=true sh -c 'echo CI=${CI-unset}'`, "CI=true", nil},
		{"explicit driver environment", `sh -c 'echo CI=${CI-unset}'`, "CI=true", []string{"CI=true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, out := fakeConfig(t, `[{"expect_exit":0},{"snapshot":"environment"}]`)
			c.command = tc.command
			c.env = append(c.env, tc.env...)
			var stderr bytes.Buffer
			if code := run(c, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			if got := strings.TrimSpace(read(t, filepath.Join(out, "environment.txt"))); got != tc.want {
				t.Fatalf("child environment = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDriveWaitKeysTypeResizeSnapshotExit(t *testing.T) {
	c, out := fakeConfig(t, `[
		{"wait_text": "FAKE TUI", "timeout": "15s"},
		{"snapshot": "first"},
		{"keys": ["down", "down"]},
		{"wait_text": "cursor: 2"},
		{"type": "ab"},
		{"keys": ["enter", "tab", "shift+tab", "esc"]},
		{"wait_text": "typed: ab<enter><tab><shift+tab><esc>"},
		{"resize": "80x24"},
		{"wait_text": "size: 80x24"},
		{"sleep": "100ms"},
		{"snapshot": "second"},
		{"keys": ["q"]},
		{"expect_exit": 3}
	]`)
	var stderr bytes.Buffer
	if code := run(c, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	first := read(t, filepath.Join(out, "first.txt"))
	if !strings.Contains(first, "FAKE TUI") || !strings.Contains(first, "cursor: 0") || !strings.Contains(first, "size: 100x30") || !strings.Contains(first, "wide: 日本語 end") {
		t.Fatalf("first.txt:\n%s", first)
	}
	if strings.Contains(first, " \n") {
		t.Fatal("trailing spaces were not trimmed")
	}
	if second := read(t, filepath.Join(out, "second.txt")); !strings.Contains(second, "size: 80x24") {
		t.Fatalf("second.txt:\n%s", second)
	}
	page := read(t, filepath.Join(out, "first.html"))
	for _, want := range []string{"color:#ff0000", "font-weight:bold", "background:#0000ff", "color:#ffffff", "background:#0d1117", "monospace", "RED BOLD"} {
		if !strings.Contains(page, want) {
			t.Errorf("first.html lacks %q", want)
		}
	}
	var results struct {
		OK    bool         `json:"ok"`
		Steps []stepResult `json:"steps"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(out, "steps.json"))), &results); err != nil {
		t.Fatal(err)
	}
	if !results.OK || len(results.Steps) != 13 {
		t.Fatalf("results %+v", results)
	}
	for _, s := range results.Steps {
		if !s.OK || s.Elapsed == "" {
			t.Errorf("step %+v", s)
		}
	}
}

func TestDriveFailedWaitWritesSnapshotAndFails(t *testing.T) {
	c, out := fakeConfig(t, `[{"wait_text": "FAKE TUI"}, {"wait_text": "never shown", "timeout": "300ms"}, {"snapshot": "unreached"}]`)
	var stderr bytes.Buffer
	if code := run(c, &stderr); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), "timed out") {
		t.Fatalf("stderr %q", stderr.String())
	}
	failed := read(t, filepath.Join(out, "FAILED-1.txt"))
	if !strings.Contains(failed, "never shown") || !strings.Contains(failed, "FAKE TUI") {
		t.Fatalf("FAILED-1.txt:\n%s", failed)
	}
	if _, err := os.Stat(filepath.Join(out, "FAILED-1.html")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "unreached.txt")); err == nil {
		t.Fatal("a step ran after the failure")
	}
	var results struct {
		OK    bool         `json:"ok"`
		Steps []stepResult `json:"steps"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(out, "steps.json"))), &results); err != nil || results.OK || len(results.Steps) != 2 || results.Steps[1].OK || results.Steps[1].Error == "" {
		t.Fatalf("results %+v %v", results, err)
	}
}

func TestDriveWaitGoneAndExitCodeMismatch(t *testing.T) {
	c, _ := fakeConfig(t, `[{"wait_text": "FAKE TUI"}, {"keys": ["x"]}, {"wait_text": "typed: x"}, {"wait_gone": "no such text"}, {"keys": ["q"]}, {"expect_exit": 0}]`)
	var stderr bytes.Buffer
	if code := run(c, &stderr); code != 1 || !strings.Contains(stderr.String(), "exited with 3, expected 0") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}

func TestDriveRedactsTokensAndFailsWhenOneIsOnScreen(t *testing.T) {
	const token = "bty.prod.0123456789abcdef-secret"
	t.Setenv("KEDGR_FAKE_TOKEN", token)
	t.Setenv("OTHER_SECRET_NAME", "other-secret-value-9876")
	c, out := fakeConfig(t, `[{"wait_text": "FAKE TUI"}, {"snapshot": "clean"}, {"keys": ["t"]}, {"sleep": "500ms"}, {"snapshot": "leaky"}]`)
	c.redactEnv = []string{"OTHER_SECRET_NAME"}
	var stderr bytes.Buffer
	if code := run(c, &stderr); code != 1 {
		t.Fatalf("exit %d (a token on the screen must fail the run): %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "secret value appeared") {
		t.Fatalf("stderr %q", stderr.String())
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no output files: %v", err)
	}
	for _, e := range entries {
		body := read(t, filepath.Join(out, e.Name()))
		if strings.Contains(body, token) || strings.Contains(body, "other-secret-value-9876") {
			t.Errorf("%s holds a secret", e.Name())
		}
	}
	if strings.Contains(stderr.String(), token) {
		t.Error("stderr holds the token")
	}
}

func TestRedactorAppliesToNamedVariables(t *testing.T) {
	r := newRedactor([]string{"KEDGR_ADMIN_TOKEN_X=aaa111", "KEDGR_TOKEN=bbb222", "PATH=/bin", "MINE=ccc333", "EMPTY=", "KEDGR_OTHER=ddd444"}, []string{"MINE", "EMPTY"})
	got := r.apply("aaa111 bbb222 /bin ccc333 ddd444")
	if got != "[redacted] [redacted] /bin [redacted] ddd444" {
		t.Fatalf("%q", got)
	}
	if !r.contains("xx bbb222") || r.contains("clean") {
		t.Fatal("contains")
	}
}

// KEDGR_TOKEN_STORE is a typed store selector (e2e exports none), not a secret. Automatic
// KEDGR_*TOKEN* matching must leave it alone so a UI that draws "none" is not a false leak;
// --redact-env still opts it in.
func TestRedactorSkipsTokenStoreUnlessNamed(t *testing.T) {
	r := newRedactor([]string{"KEDGR_TOKEN_STORE=none", "KEDGR_FAKE_TOKEN=real-secret-xyz"}, nil)
	got := r.apply("store is none and secret is real-secret-xyz")
	if got != "store is none and secret is [redacted]" {
		t.Fatalf("auto: %q", got)
	}
	if r.contains("none") {
		t.Fatal("KEDGR_TOKEN_STORE=none must not be treated as a secret automatically")
	}
	if !r.contains("real-secret-xyz") {
		t.Fatal("genuine KEDGR_*TOKEN* values must still be redacted")
	}

	named := newRedactor([]string{"KEDGR_TOKEN_STORE=none"}, []string{"KEDGR_TOKEN_STORE"})
	if !named.contains("none") || named.apply("none") != "[redacted]" {
		t.Fatal("--redact-env KEDGR_TOKEN_STORE must still redact its value")
	}
}

func TestKeyBytes(t *testing.T) {
	for name, want := range map[string]string{
		"enter": "\r", "esc": "\x1b", "tab": "\t", "shift+tab": "\x1b[Z", "up": "\x1b[A", "down": "\x1b[B", "left": "\x1b[D", "right": "\x1b[C",
		"pgup": "\x1b[5~", "pgdown": "\x1b[6~", "home": "\x1b[H", "end": "\x1b[F", "backspace": "\x7f", "space": " ",
		"ctrl+c": "\x03", "ctrl+u": "\x15", "alt+x": "\x1bx", "q": "q", "/": "/", "?": "?", "é": "é",
	} {
		got, err := keyBytes(name)
		if err != nil || string(got) != want {
			t.Errorf("%s: %q %v, want %q", name, got, err, want)
		}
	}
	for _, bad := range []string{"", "nokey", "ctrl+", "ctrl+ab"} {
		if _, err := keyBytes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSplitCommand(t *testing.T) {
	got, err := splitCommand(`kedgr ui -e "my env" --config 'a b.json' plain\ word`)
	if err != nil || strings.Join(got, "|") != "kedgr|ui|-e|my env|--config|a b.json|plain word" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", `a "b`, "a\\"} {
		if _, err := splitCommand(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseSize(t *testing.T) {
	if c, r, err := parseSize("120x40"); err != nil || c != 120 || r != 40 {
		t.Fatal(c, r, err)
	}
	for _, bad := range []string{"", "120", "ax4", "5x5", "9999x40"} {
		if _, _, err := parseSize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInvalidScriptIsRefused(t *testing.T) {
	c, _ := fakeConfig(t, `[{"wait_txt": "typo"}]`)
	var stderr bytes.Buffer
	if code := run(c, &stderr); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

// The screen can be read while the program is still drawing on it: the driver's pump writes the emulator in one goroutine and a
// step reads it in another, and the race detector must see no overlap.
func TestScreenReadWhileTheProgramDraws(t *testing.T) {
	s, err := startSession([]string{"sh", "-c", `i=0; while :; do printf '\033[Hline %d\033[K\n' $i; i=$((i+1)); done`}, nil, 40, 10, &redactor{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = s.screenText()
		_ = s.html("x")
	}
}

// gatedReader delivers chunks one at a time on Read. Before returning chunk i,
// it closes reached[i] (which proves pump finished processing chunk i-1) and
// waits for release[i] or stop.
type gatedReader struct {
	chunks  [][]byte
	reached []chan struct{}
	release []chan struct{}
	stop    chan struct{}
	once    sync.Once
	idx     int
	offset  int
}

func newGatedReader(chunks ...[]byte) *gatedReader {
	n := len(chunks)
	reached := make([]chan struct{}, n+1)
	release := make([]chan struct{}, n+1)
	for i := range n + 1 {
		reached[i] = make(chan struct{})
		release[i] = make(chan struct{})
	}
	return &gatedReader{chunks: chunks, reached: reached, release: release, stop: make(chan struct{})}
}

func (g *gatedReader) closeAll() {
	g.once.Do(func() { close(g.stop) })
}

func (g *gatedReader) Read(p []byte) (int, error) {
	if g.offset == 0 && g.idx < len(g.reached) {
		close(g.reached[g.idx])
		select {
		case <-g.release[g.idx]:
		case <-g.stop:
			return 0, io.EOF
		}
	}
	if g.idx >= len(g.chunks) {
		return 0, io.EOF
	}
	n := copy(p, g.chunks[g.idx][g.offset:])
	g.offset += n
	if g.offset >= len(g.chunks[g.idx]) {
		g.idx++
		g.offset = 0
	}
	return n, nil
}

func waitChan(t *testing.T, ch <-chan struct{}, what string, onTimeout func()) {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		if onTimeout != nil {
			onTimeout()
		}
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestPumpHoldsSynchronizedFrameAcrossChunks(t *testing.T) {
	gr := newGatedReader(
		[]byte("READY\r\n"),
		[]byte("\x1b[?20"),
		[]byte("26h\x1b[2;1HHEADER\r\nROW-1\r\n"),
		[]byte("ROW-2\r\nROW-3\r\n\x1b[?20"),
		[]byte("26l"),
	)
	s := &session{em: newEmulator(80, 24), rd: &redactor{}, exited: make(chan struct{})}
	pumpDone := make(chan struct{})
	t.Cleanup(func() {
		gr.closeAll()
		<-pumpDone
		if c, ok := s.em.InputPipe().(io.Closer); ok {
			_ = c.Close()
		}
	})
	go func() {
		defer close(pumpDone)
		s.pumpFrom(gr)
	}()

	advance := func(step int) {
		t.Helper()
		waitChan(t, gr.reached[step], fmt.Sprintf("read %d", step), gr.closeAll)
		close(gr.release[step])
		waitChan(t, gr.reached[step+1], fmt.Sprintf("pump after chunk %d", step), gr.closeAll)
	}

	// Chunk 0: unbracketed text appears immediately.
	advance(0)
	if got := s.screenText(); !strings.Contains(got, "READY") {
		t.Fatalf("unbracketed chunk did not appear:\n%s", got)
	}

	// Chunks 1..3: inside CSI ? 2026 h … (with markers split across chunks),
	// neither wait_text nor snapshot may see a partial frame.
	outDir := t.TempDir()
	r := &runner{s: s, out: outDir, rd: &redactor{}}
	for _, step := range []int{1, 2, 3} {
		advance(step)
		txt := s.screenText()
		for _, forbidden := range []string{"HEADER", "ROW-1", "ROW-2", "ROW-3"} {
			if strings.Contains(txt, forbidden) {
				t.Fatalf("after chunk %d, screen exposed partial frame containing %q:\n%s", step, forbidden, txt)
			}
		}
		snapName := fmt.Sprintf("mid-%d", step)
		if err := r.snapshot(snapName); err != nil {
			t.Fatal(err)
		}
		if snap := read(t, filepath.Join(outDir, snapName+".txt")); strings.Contains(snap, "HEADER") || strings.Contains(snap, "ROW-1") {
			t.Fatalf("snapshot %s exposed partial frame:\n%s", snapName, snap)
		}
	}

	// Chunk 4: completes CSI ? 2026 l; the whole frame appears together.
	advance(4)
	if err := r.wait(context.Background(), 2*time.Second, "ROW-3", func(txt string) bool {
		return strings.Contains(txt, "ROW-3")
	}); err != nil {
		t.Fatalf("wait after closing bracket: %v\n%s", err, s.screenText())
	}
	if err := r.snapshot("done"); err != nil {
		t.Fatal(err)
	}
	doneSnap := read(t, filepath.Join(outDir, "done.txt"))
	for _, want := range []string{"READY", "HEADER", "ROW-1", "ROW-2", "ROW-3"} {
		if !strings.Contains(doneSnap, want) {
			t.Fatalf("complete snapshot lacks %q:\n%s", want, doneSnap)
		}
	}
}

func TestPumpFlushesUnclosedSynchronizedFrameOnEOFAndCap(t *testing.T) {
	t.Run("eof", func(t *testing.T) {
		s := &session{em: newEmulator(80, 24), rd: &redactor{}, exited: make(chan struct{})}
		t.Cleanup(func() {
			if c, ok := s.em.InputPipe().(io.Closer); ok {
				_ = c.Close()
			}
		})
		s.pumpFrom(bytes.NewReader([]byte("\x1b[?2026h\x1b[1;1HBEFORE-EXIT")))
		if got := s.screenText(); !strings.Contains(got, "BEFORE-EXIT") {
			t.Fatalf("unclosed frame was not flushed on EOF:\n%s", got)
		}
	})

	t.Run("cap", func(t *testing.T) {
		pad := bytes.Repeat([]byte(" "), 64)
		chunk := append([]byte("\x1b[?2026h"), pad...)
		chunk = append(chunk, []byte("\x1b[1;1HOVERFLOW")...)
		gr := newGatedReader(chunk)
		s := &session{em: newEmulator(80, 24), rd: &redactor{}, exited: make(chan struct{}), framer: syncFramer{maxBytes: 64}}
		pumpDone := make(chan struct{})
		t.Cleanup(func() {
			gr.closeAll()
			<-pumpDone
			if c, ok := s.em.InputPipe().(io.Closer); ok {
				_ = c.Close()
			}
		})
		go func() {
			defer close(pumpDone)
			s.pumpFrom(gr)
		}()
		waitChan(t, gr.reached[0], "cap read 0", gr.closeAll)
		close(gr.release[0])
		waitChan(t, pumpDone, "pump stop on cap", gr.closeAll)
		if got := s.screenText(); strings.Contains(got, "OVERFLOW") {
			t.Fatalf("partial frame was published after hitting cap:\n%s", got)
		}
		r := &runner{s: s, out: t.TempDir(), rd: &redactor{}}
		err := r.wait(context.Background(), 2*time.Second, "OVERFLOW", func(txt string) bool {
			return strings.Contains(txt, "OVERFLOW")
		})
		if err == nil || !strings.Contains(err.Error(), "64 bytes") {
			t.Fatalf("wait err = %v, want cap error naming 64 bytes", err)
		}
		if err := r.snapshot("after-cap"); err == nil || !strings.Contains(err.Error(), "64 bytes") {
			t.Fatalf("snapshot err = %v, want cap error naming 64 bytes", err)
		}
	})
}

func TestEmulatorAdvertisesSynchronizedOutput(t *testing.T) {
	em := newEmulator(80, 24)
	replyCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := em.Read(buf)
		replyCh <- string(buf[:n])
	}()
	t.Cleanup(func() {
		if c, ok := em.InputPipe().(io.Closer); ok {
			_ = c.Close()
		}
	})
	if _, err := em.Write([]byte(ansi.RequestModeSynchronizedOutput)); err != nil {
		t.Fatal(err)
	}
	want := ansi.ReportMode(ansi.ModeSynchronizedOutput, ansi.ModeReset)
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case got := <-replyCh:
		if got != want {
			t.Fatalf("DECRQM ?2026 reply = %q, want %q", got, want)
		}
	case <-timer.C:
		t.Fatal("timed out waiting for DECRQM ?2026 reply")
	}
}

func TestSyncFramerCountsBeforeApply(t *testing.T) {
	var f syncFramer
	var seen int64
	if err := f.feed([]byte("\x1b[?2026hFRAME\x1b[?2026l"), func([]byte) {
		seen = f.frames.Load()
	}); err != nil {
		t.Fatal(err)
	}
	if seen != 1 {
		t.Fatalf("frames visible inside apply = %d, want 1", seen)
	}
}

func waitScreen(t *testing.T, s *session, desc string, cond func(string) bool) {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		if err := s.pumpErr(); err != nil {
			t.Fatalf("pump error while waiting for %s: %v", desc, err)
		}
		if cond(s.screenText()) {
			return
		}
		select {
		case <-s.screenCh:
		case <-s.pumpDone:
			if cond(s.screenText()) {
				return
			}
			t.Fatalf("pump ended before %s appeared:\n%s", desc, s.screenText())
		case <-timer.C:
			t.Fatalf("timed out waiting for %s:\n%s", desc, s.screenText())
		}
	}
}

func TestDriveBubbleTeaBracketsFramesWithSynchronizedOutput(t *testing.T) {
	// Even inside SSH or Apple Terminal without WT_SESSION, startSession's
	// synthetic PTY must let Bubble Tea v2 query and enable synchronized output (?2026).
	if prev, had := os.LookupEnv("WT_SESSION"); had {
		t.Cleanup(func() { _ = os.Setenv("WT_SESSION", prev) })
	}
	if err := os.Unsetenv("WT_SESSION"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_TTY", "/dev/pts/0")
	t.Setenv("TERM_PROGRAM", "Apple_Terminal")
	s, err := startSession([]string{os.Args[0], "-test.run=^TestFakeTUIProcess$"}, []string{"TUIDRIVER_FAKE=1"}, 100, 30, &redactor{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	waitScreen(t, s, "FAKE TUI", func(txt string) bool {
		return strings.Contains(txt, "FAKE TUI")
	})
	if err := s.send([]byte("\x1b[B")); err != nil {
		t.Fatal(err)
	}
	waitScreen(t, s, "cursor: 1", func(txt string) bool {
		return strings.Contains(txt, "cursor: 1")
	})
	if got := s.framer.frames.Load(); got == 0 {
		t.Fatalf("Bubble Tea did not bracket frames with CSI ? 2026 h/l (sync frames = %d)", got)
	}
	if err := s.send([]byte("q")); err != nil {
		t.Fatal(err)
	}
	waitChan(t, s.exited, "child exit after q", nil)
}

func TestEmulatorWriteAndReplyErrorsFailSession(t *testing.T) {
	t.Run("reply_write_error", func(t *testing.T) {
		s := &session{rd: &redactor{}, exited: make(chan struct{})}
		s.em = newSessionEmulator(80, 24, s.setPumpErr)
		if c, ok := s.em.InputPipe().(io.Closer); ok {
			_ = c.Close()
		}
		s.apply([]byte(ansi.RequestModeSynchronizedOutput))
		if err := s.pumpErr(); err == nil || !strings.Contains(err.Error(), "synchronized output") {
			t.Fatalf("pumpErr = %v, want synchronized output reply error", err)
		}
		r := &runner{s: s, out: t.TempDir(), rd: &redactor{}}
		if err := r.snapshot("broken-reply"); err == nil || !strings.Contains(err.Error(), "synchronized output") {
			t.Fatalf("snapshot err = %v, want synchronized output reply error", err)
		}
	})

	t.Run("emulator_write_error", func(t *testing.T) {
		s := &session{em: newEmulator(80, 24), rd: &redactor{}, exited: make(chan struct{})}
		_ = s.em.Close()
		s.apply([]byte("HELLO"))
		if err := s.pumpErr(); err == nil || !strings.Contains(err.Error(), "write emulator") {
			t.Fatalf("pumpErr = %v, want write emulator error", err)
		}
	})
}

func TestExpectExitWaitsForPumpFlushBeforeSnapshot(t *testing.T) {
	zero := 0

	t.Run("waits_for_pump_done", func(t *testing.T) {
		exited := make(chan struct{})
		close(exited)
		gr := newGatedReader([]byte("\x1b[?2026h\x1b[1;1HHELD-UNTIL-EOF"))
		s := &session{em: newEmulator(80, 24), rd: &redactor{}, exited: exited, pumpDone: make(chan struct{})}
		t.Cleanup(func() {
			gr.closeAll()
			<-s.pumpDone
			if c, ok := s.em.InputPipe().(io.Closer); ok {
				_ = c.Close()
			}
		})
		go s.pumpFrom(gr)
		waitChan(t, gr.reached[0], "pump ready", gr.closeAll)

		// While pumpDone is still open, expect_exit must not succeed just because exited closed.
		outDir := t.TempDir()
		r := &runner{s: s, out: outDir, rd: &redactor{}}
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := r.do(cancelledCtx, step{ExpectExit: &zero}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expect_exit with open pumpDone and cancelled ctx = %v, want context.Canceled", err)
		}

		// Once pump delivers the held bracketed output and drains to EOF, expect_exit
		// succeeds and an immediate snapshot sees the final text.
		errCh := make(chan error, 1)
		go func() {
			errCh <- r.do(context.Background(), step{ExpectExit: &zero})
		}()
		close(gr.release[0])
		waitChan(t, gr.reached[1], "pump EOF gate", gr.closeAll)
		close(gr.release[1])
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("expect_exit after pump flush: %v", err)
			}
		case <-timer.C:
			gr.closeAll()
			t.Fatal("timed out waiting for expect_exit")
		}
		if err := r.snapshot("after-exit"); err != nil {
			t.Fatal(err)
		}
		if got := read(t, filepath.Join(outDir, "after-exit.txt")); !strings.Contains(got, "HELD-UNTIL-EOF") {
			t.Fatalf("snapshot after expect_exit lacks final flushed output:\n%s", got)
		}
	})

	t.Run("subprocess_bracketed_final_frame", func(t *testing.T) {
		dir := t.TempDir()
		scriptPath := filepath.Join(dir, "steps.json")
		if err := os.WriteFile(scriptPath, []byte(`[{"expect_exit": 0}, {"snapshot": "final"}]`), 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "out")
		c := config{
			command: `sh -c 'printf "\033[?2026h\033[1;1HLAST-BRACKETED-FRAME\033[?2026l"'`,
			size:    "80x24", script: scriptPath, out: out, timeout: 15 * time.Second,
		}
		var stderr bytes.Buffer
		if code := run(c, &stderr); code != 0 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		if got := read(t, filepath.Join(out, "final.txt")); !strings.Contains(got, "LAST-BRACKETED-FRAME") {
			t.Fatalf("final.txt lacks bracketed exit output:\n%s", got)
		}
	})
}

// The last step has looked for failures before the results are collected, so one recorded in between must still fail the run.
func TestRunReportsAFailureRecordedAfterTheLastStep(t *testing.T) {
	const token = "bty.prod.0123456789abcdef-late"
	t.Setenv("KEDGR_FAKE_TOKEN", token)
	const ready = `[{"wait_text": "READY"}]`
	pumpFailure := func(s *session) { s.setPumpErr(errors.New("pump failed late")) }
	for _, tc := range []struct {
		name, script string
		late         func(*session)
		code, steps  int
		want         string // in the error of the last result
	}{
		{"nothing", ready, func(*session) {}, 0, 1, ""},
		{"pump failure", ready, pumpFailure, 1, 2, "pump failed late"},
		{"secret", ready, func(s *session) { s.scan([]byte(token)) }, 1, 2, "secret value appeared"},
		{"a step already failed", `[{"snapshot": ".hidden"}]`, pumpFailure, 1, 1, "invalid snapshot name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, out := fakeConfig(t, tc.script)
			c.command = `sh -c 'echo READY; read x'`
			c.beforeEnd = tc.late
			var stderr bytes.Buffer
			if code := run(c, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("exit %d, want %d with %q: %s", code, tc.code, tc.want, stderr.String())
			}
			var results struct {
				OK    bool         `json:"ok"`
				Steps []stepResult `json:"steps"`
			}
			if err := json.Unmarshal([]byte(read(t, filepath.Join(out, "steps.json"))), &results); err != nil {
				t.Fatal(err)
			}
			if results.OK != (tc.code == 0) || len(results.Steps) != tc.steps {
				t.Fatalf("results %+v", results)
			}
			if last := results.Steps[tc.steps-1]; last.OK != (tc.code == 0) || !strings.Contains(last.Error, tc.want) {
				t.Fatalf("last result %+v", last)
			}
		})
	}
}

// CI keeps the files of a failed run, and a screen can hold a secret in a form that redacting the written file does not find.
func TestDriveFailureLeavesTheScreenOutAfterASecretWasShown(t *testing.T) {
	const secret = "late&secret"
	t.Setenv("LATE_SECRET", secret)
	// What the pump does with output that arrives after the last step.
	late := func(s *session) {
		s.scan([]byte(secret))
		s.apply([]byte(secret))
	}
	for _, tc := range []struct {
		name, size, command, script string
		late                        func(*session)
	}{
		{"failing step", "100x30", `sh -c 'printf "late&secret"; read x'`, `[{"wait_text": "never shown"}]`, nil},
		{"after the last step", "100x30", `sh -c 'echo READY; read x'`, `[{"wait_text": "READY"}]`, late},
		{"cut at the edge", "20x5", `sh -c 'printf "............late&secret"; read x'`, `[{"wait_text": "never shown"}]`, nil},
		{"two styles", "100x30", `sh -c 'printf "late&\033[1msecret"; read x'`, `[{"wait_text": "secret"}, {"snapshot": ".hidden"}]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, out := fakeConfig(t, tc.script)
			c.size, c.command, c.beforeEnd = tc.size, tc.command, tc.late
			c.redactEnv = []string{"LATE_SECRET"}
			var stderr bytes.Buffer
			if code := run(c, &stderr); code != 1 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			entries, err := os.ReadDir(out)
			if err != nil {
				t.Fatal(err)
			}
			said := false
			for _, e := range entries {
				body := read(t, filepath.Join(out, e.Name()))
				// No part of the value either: not escaped, and not cut where the screen wraps or the style changes.
				if strings.Contains(body, "late&") {
					t.Errorf("%s holds the secret:\n%s", e.Name(), body)
				}
				if strings.HasSuffix(e.Name(), ".html") {
					t.Errorf("%s was written", e.Name())
				}
				said = said || strings.Contains(body, "the screen is left out because a secret was shown")
			}
			if !said {
				t.Error("no file says why the screen is left out")
			}
			if strings.Contains(stderr.String(), "late&") {
				t.Errorf("stderr holds the secret: %s", stderr.String())
			}
		})
	}
}

func TestExpectExitWatchesThePumpWhileTheProgramRuns(t *testing.T) {
	zero := 0
	expect := step{ExpectExit: &zero, Timeout: "10s"}

	t.Run("pump stopped at the limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			gr := newGatedReader([]byte(ansi.SetModeSynchronizedOutput + strings.Repeat(" ", 64)))
			defer gr.closeAll()
			s := &session{rd: &redactor{}, exited: make(chan struct{}), pumpDone: make(chan struct{}), framer: syncFramer{maxBytes: 64}}
			go s.pumpFrom(gr)
			start := time.Now()
			result := make(chan error, 1)
			go func() { result <- (&runner{s: s}).do(context.Background(), expect) }()
			synctest.Wait()
			close(gr.release[0])
			err := <-result
			if waited := time.Since(start); err == nil || !strings.Contains(err.Error(), "exceeded 64 bytes") || waited != 0 {
				t.Fatalf("expect_exit after %s = %v, want the limit's error at once", waited, err)
			}
		})
	})

	t.Run("pump ended without an error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &session{rd: &redactor{}, exited: make(chan struct{}), pumpDone: make(chan struct{})}
			result := make(chan error, 1)
			go func() { result <- (&runner{s: s}).do(context.Background(), expect) }()
			close(s.pumpDone)
			synctest.Wait()
			select {
			case err := <-result:
				t.Fatalf("expect_exit returned before the program exited: %v", err)
			default:
			}
			close(s.exited)
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	})
}

func TestSyncFramerLimitDoesNotDependOnReadBoundaries(t *testing.T) {
	const limit = 64
	for _, size := range []int{limit, limit + 1, limit + len(ansi.ResetModeSynchronizedOutput)} {
		t.Run(fmt.Sprintf("frame of %d bytes", size), func(t *testing.T) {
			pad := strings.Repeat("x", size-len(ansi.SetModeSynchronizedOutput)-len(ansi.ResetModeSynchronizedOutput))
			frame := []byte(ansi.SetModeSynchronizedOutput + pad + ansi.ResetModeSynchronizedOutput)
			// A split at 0 is the whole frame in one read.
			for split := range frame {
				f := syncFramer{maxBytes: limit}
				var applied []byte
				var err error
				for _, chunk := range [][]byte{frame[:split], frame[split:]} {
					if err = f.feed(chunk, func(b []byte) { applied = append(applied, b...) }); err != nil {
						break
					}
				}
				if size <= limit {
					if err != nil || !bytes.Equal(applied, frame) {
						t.Fatalf("split at %d: error %v, applied %q", split, err, applied)
					}
				} else if err == nil || err.Error() != "synchronized output frame exceeded 64 bytes" || len(applied) != 0 {
					t.Fatalf("split at %d: error %v, applied %d bytes", split, err, len(applied))
				}
			}
		})
	}
}
