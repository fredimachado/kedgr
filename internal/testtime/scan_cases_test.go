package testtime

import (
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func requireSites(t *testing.T, got, want []waitSite) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got sites:\n%#v\nwant:\n%#v", got, want)
	}
}

func TestWaitAPIs(t *testing.T) {
	const path = "internal/sample/apis_test.go"
	src := `package sample

import (
	"context"
	"testing"
	"time"
)

func TestCoveredConstructors(t *testing.T) {
	time.Sleep(time.Millisecond)
	_ = time.After(time.Second)
	_ = time.AfterFunc(time.Second, func() {})
	_ = time.NewTimer(time.Second)
	_ = time.Tick(time.Second)
	_ = time.NewTicker(time.Second)
	_, _ = context.WithTimeout(context.Background(), time.Second)
	_, _ = context.WithTimeoutCause(context.Background(), time.Second, nil)
	_, _ = context.WithDeadline(context.Background(), time.Time{})
	_, _ = context.WithDeadlineCause(context.Background(), time.Time{}, nil)
	_ = (time.After)(time.Second)
	go time.Sleep(time.Millisecond)
	defer time.Sleep(time.Millisecond)
}
`
	got, err := fileWaits(path, []byte(src))
	if err != nil {
		t.Fatalf("fileWaits: %v", err)
	}
	want := []waitSite{
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.Sleep"}, line: 10},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.After"}, line: 11},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.AfterFunc"}, line: 12},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.NewTimer"}, line: 13},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.Tick"}, line: 14},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.NewTicker"}, line: 15},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "context.WithTimeout"}, line: 16},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "context.WithTimeoutCause"}, line: 17},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "context.WithDeadline"}, line: 18},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "context.WithDeadlineCause"}, line: 19},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.After"}, line: 20},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.Sleep"}, line: 21},
		{key: waitKey{path: path, owner: "TestCoveredConstructors", api: "time.Sleep"}, line: 22},
	}
	requireSites(t, got, want)
}

func TestWaitBindings(t *testing.T) {
	t.Run("ordinary_and_renamed_and_shadowed", func(t *testing.T) {
		const path = "internal/sample/bindings_test.go"
		src := `package sample

import (
	c2 "context"
	"testing"
	st "testing/synctest"
	"time"
	t2 "time"
)

type fakeClock struct{}

func (fakeClock) After(d int) {}
func (fakeClock) Test(t *testing.T, fn func(*testing.T)) { fn(t) }

func TestBindingResolution(t *testing.T) {
	_ = time.After(time.Second)
	_ = t2.NewTimer(time.Second)
	_, _ = c2.WithTimeout(c2.Background(), time.Second)

	// Renamed synctest.Test grants a bubble.
	st.Test(t, func(t *testing.T) {
		_ = time.After(time.Second)
	})

	// Shadowed local variable named time must not report.
	{
		time := fakeClock{}
		time.After(1)
	}

	// Shadowed local variable named st must not grant a bubble.
	{
		st := fakeClock{}
		st.Test(t, func(t *testing.T) {
			_ = t2.After(time.Second)
		})
	}

	// Unrelated selector and function value must not report.
	var other fakeClock
	other.After(1)
	fn := time.After
	_ = fn(time.Second)
}
`
		got, err := fileWaits(path, []byte(src))
		if err != nil {
			t.Fatalf("fileWaits: %v", err)
		}
		want := []waitSite{
			{key: waitKey{path: path, owner: "TestBindingResolution", api: "time.After"}, line: 17},
			{key: waitKey{path: path, owner: "TestBindingResolution", api: "time.NewTimer"}, line: 18},
			{key: waitKey{path: path, owner: "TestBindingResolution", api: "context.WithTimeout"}, line: 19},
			{key: waitKey{path: path, owner: "TestBindingResolution", api: "time.After"}, line: 36},
		}
		requireSites(t, got, want)
	})

	t.Run("dot_imports_and_shadowing", func(t *testing.T) {
		const path = "internal/sample/dot_test.go"
		src := `package sample

import (
	. "context"
	"testing"
	. "testing/synctest"
	. "time"
)

func TestDotBindings(t *testing.T) {
	_ = After(Second)
	_, _ = WithTimeout(Background(), Second)
	Test(t, func(t *testing.T) {
		_ = After(Second)
	})
	{
		After := func(int) {}
		After(1)
	}
	{
		Test := func(t *testing.T, fn func(*testing.T)) { fn(t) }
		Test(t, func(t *testing.T) {
			_ = NewTimer(Second)
		})
	}
}
`
		got, err := fileWaits(path, []byte(src))
		if err != nil {
			t.Fatalf("fileWaits: %v", err)
		}
		want := []waitSite{
			{key: waitKey{path: path, owner: "TestDotBindings", api: "time.After"}, line: 11},
			{key: waitKey{path: path, owner: "TestDotBindings", api: "context.WithTimeout"}, line: 12},
			{key: waitKey{path: path, owner: "TestDotBindings", api: "time.NewTimer"}, line: 23},
		}
		requireSites(t, got, want)
	})
}

func TestWaitBubbleBoundary(t *testing.T) {
	const path = "internal/sample/bubble_test.go"
	src := `package sample

import (
	"testing"
	"testing/synctest"
	"time"
)

type runner struct{}

func (runner) Test(t *testing.T, fn func(*testing.T)) { fn(t) }
func makeT(t *testing.T, _ <-chan time.Time) *testing.T { return t }

func TestBoundaries(t *testing.T) {
	_ = time.After(time.Second)

	synctest.Test(t, func(t *testing.T) {
		_ = time.After(time.Second)
		go func() {
			_ = time.NewTimer(time.Second)
		}()
	})

	// Sibling wait after the bubble.
	_ = time.NewTicker(time.Second)

	// Parenthesized callback is still recognized.
	synctest.Test(t, (func(t *testing.T) {
		_ = time.After(time.Second)
	}))

	// Sibling non-bubble callback.
	t.Run("sibling", func(t *testing.T) {
		_ = time.After(time.Second)
	})

	// Wait evaluated in the first argument of synctest.Test is outside the bubble.
	synctest.Test(makeT(t, time.After(time.Second)), func(t *testing.T) {
		_ = time.NewTimer(time.Second)
	})

	// synctest.Wait alone does not grant a bubble.
	synctest.Wait()
	_ = time.AfterFunc(time.Second, func() {})

	// Local method named Test does not grant a bubble.
	var r runner
	r.Test(t, func(t *testing.T) {
		_ = time.Tick(time.Second)
	})

	// Named callback used both inside synctest.Test and directly stays reported.
	shared := func(t *testing.T) {
		_ = time.NewTimer(time.Second)
	}
	synctest.Test(t, shared)
	shared(t)
}
`
	got, err := fileWaits(path, []byte(src))
	if err != nil {
		t.Fatalf("fileWaits: %v", err)
	}
	want := []waitSite{
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.After"}, line: 15},
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.NewTicker"}, line: 25},
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.After"}, line: 34},
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.After"}, line: 38},
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.AfterFunc"}, line: 44},
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.Tick"}, line: 49},
		{key: waitKey{path: path, owner: "TestBoundaries", api: "time.NewTimer"}, line: 54},
	}
	requireSites(t, got, want)
}

func TestWaitLoopConditions(t *testing.T) {
	t.Run("tui_and_variants", func(t *testing.T) {
		const path = "internal/sample/loops_test.go"
		src := `package sample

import (
	"testing"
	"testing/synctest"
	"time"
	t2 "time"
)

type fakeNow struct{}

func (fakeNow) Now() time.Time { return time.Time{} }

func TestTUIOutsideBubble(t *testing.T) {
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		break
	}
}

func TestTUIInsideBubble(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			break
		}
	})
}

func TestLoopVariants(t *testing.T) {
	start := time.Now()
	deadline := start.Add(time.Second)
	ok := true

	for time.Since(start) < time.Second {
		break
	}
	for time.Until(deadline) > 0 {
		break
	}
	for ok && t2.Now().Before(deadline) {
		break
	}
	for func() bool { return time.Now().Before(deadline) }() {
		break
	}
	for func() bool {
		for time.Now().Before(deadline) {
			return false
		}
		return false
	}() {
		break
	}
	{
		time := fakeNow{}
		for time.Now().Before(deadline) {
			break
		}
	}
}
`
		got, err := fileWaits(path, []byte(src))
		if err != nil {
			t.Fatalf("fileWaits: %v", err)
		}
		want := []waitSite{
			{key: waitKey{path: path, owner: "TestTUIOutsideBubble", api: "time.Now (loop)"}, line: 16},
			{key: waitKey{path: path, owner: "TestLoopVariants", api: "time.Since (loop)"}, line: 35},
			{key: waitKey{path: path, owner: "TestLoopVariants", api: "time.Until (loop)"}, line: 38},
			{key: waitKey{path: path, owner: "TestLoopVariants", api: "time.Now (loop)"}, line: 41},
			{key: waitKey{path: path, owner: "TestLoopVariants", api: "time.Now (loop)"}, line: 44},
			{key: waitKey{path: path, owner: "TestLoopVariants", api: "time.Now (loop)"}, line: 48},
		}
		requireSites(t, got, want)
	})

	t.Run("dot_import_loop", func(t *testing.T) {
		const path = "internal/sample/dot_loops_test.go"
		src := `package sample

import (
	"testing"
	. "time"
)

func TestDotLoops(t *testing.T) {
	start := Now()
	deadline := start.Add(Second)
	for Since(start) < Second {
		break
	}
	for Until(deadline) > 0 {
		break
	}
	for Now().Before(deadline) {
		break
	}
}
`
		got, err := fileWaits(path, []byte(src))
		if err != nil {
			t.Fatalf("fileWaits: %v", err)
		}
		want := []waitSite{
			{key: waitKey{path: path, owner: "TestDotLoops", api: "time.Since (loop)"}, line: 11},
			{key: waitKey{path: path, owner: "TestDotLoops", api: "time.Until (loop)"}, line: 14},
			{key: waitKey{path: path, owner: "TestDotLoops", api: "time.Now (loop)"}, line: 17},
		}
		requireSites(t, got, want)
	})
}

func TestWaitTimestampReads(t *testing.T) {
	const path = "internal/sample/timestamps_test.go"
	src := `package sample

import (
	"context"
	"testing"
	"time"
)

func items(time.Time) []int { return nil }

func TestPlainTimestamps(t *testing.T) {
	start := time.Now()
	deadline := start.Add(time.Second)
	_ = time.Since(start)
	_ = time.Until(deadline)
	_, _ = context.Background().Deadline()

	if time.Now().Before(deadline) {
		_ = time.Since(start)
	}

	for initT := time.Now(); initT.IsZero(); initT = time.Now() {
		_ = time.Now()
		_ = time.Since(start)
		_ = time.Until(deadline)
	}

	for _, x := range items(time.Now()) {
		_ = x
	}
}
`
	got, err := fileWaits(path, []byte(src))
	if err != nil {
		t.Fatalf("fileWaits: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got unexpected timestamp findings: %#v", got)
	}
}

func TestWaitDeclarationOwnership(t *testing.T) {
	const path = "internal/sample/ownership_test.go"
	src := `package sample

import "time"

type alpha struct{}
type beta struct{}

func (alpha) wait() {
	_ = time.After(time.Second)
}

func (*beta) wait() {
	_ = time.After(time.Second)
}

func init() {
	_ = time.NewTimer(time.Second)
}

var namedPkg = func() <-chan time.Time {
	return time.After(time.Second)
}

var _ = func() int {
	var local = time.NewTicker(time.Second)
	local.Stop()
	return 0
}()

func TestMultipleAndNested() {
	_ = time.After(time.Second)
	fn := func() {
		_ = time.After(time.Second)
	}
	fn()
}
`
	got, err := fileWaits(path, []byte(src))
	if err != nil {
		t.Fatalf("fileWaits: %v", err)
	}
	want := []waitSite{
		{key: waitKey{path: path, owner: "alpha.wait", api: "time.After"}, line: 9},
		{key: waitKey{path: path, owner: "beta.wait", api: "time.After"}, line: 13},
		{key: waitKey{path: path, owner: "init", api: "time.NewTimer"}, line: 17},
		{key: waitKey{path: path, owner: "namedPkg", api: "time.After"}, line: 21},
		{key: waitKey{path: path, owner: "init", api: "time.NewTicker"}, line: 25},
		{key: waitKey{path: path, owner: "TestMultipleAndNested", api: "time.After"}, line: 31},
		{key: waitKey{path: path, owner: "TestMultipleAndNested", api: "time.After"}, line: 33},
	}
	requireSites(t, got, want)
}

func TestWaitDeadlineConstruction(t *testing.T) {
	const path = "internal/sample/deadlines_test.go"
	src := `package sample

import (
	"testing"
	"testing/synctest"
	"time"
	t2 "time"
)

type fakeConn struct{}

func (fakeConn) SetDeadline(time.Time) error      { return nil }
func (fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (fakeConn) Deadline() (time.Time, bool)      { return time.Time{}, false }

type otherClock struct{}

func (otherClock) Now() time.Time { return time.Time{} }

func TestDeadlines(t *testing.T, fwd time.Time) {
	var c fakeConn
	_ = c.SetDeadline(time.Now())
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	_ = c.SetWriteDeadline((t2.Now()).Add(time.Second))

	// Forwarding, clearing, getters, unrelated Now and plain timestamps are ignored.
	_ = c.SetDeadline(fwd)
	_ = c.SetReadDeadline(time.Time{})
	_, _ = c.Deadline()
	var o otherClock
	_ = c.SetWriteDeadline(o.Now())
	_ = time.Now().Add(time.Second)

	// Inside a bubble, deadline construction is exempted.
	synctest.Test(t, func(t *testing.T) {
		_ = c.SetDeadline(time.Now().Add(time.Second))
	})
}
`
	got, err := fileWaits(path, []byte(src))
	if err != nil {
		t.Fatalf("fileWaits: %v", err)
	}
	want := []waitSite{
		{key: waitKey{path: path, owner: "TestDeadlines", api: "SetDeadline"}, line: 23},
		{key: waitKey{path: path, owner: "TestDeadlines", api: "SetReadDeadline"}, line: 24},
		{key: waitKey{path: path, owner: "TestDeadlines", api: "SetWriteDeadline"}, line: 25},
	}
	requireSites(t, got, want)
}

func TestWaitSourceDiscovery(t *testing.T) {
	waitFile := func(tag, pkg string) []byte {
		var b strings.Builder
		if tag != "" {
			b.WriteString("//go:build ")
			b.WriteString(tag)
			b.WriteString("\n\n")
		}
		b.WriteString("package ")
		b.WriteString(pkg)
		b.WriteString("\n\nimport \"time\"\n\nfunc wait() { _ = time.After(time.Second) }\n")
		return []byte(b.String())
	}

	root := fstest.MapFS{
		"go.mod": &fstest.MapFile{Data: []byte("module kedgr\n\ngo 1.25.8\n")},
		// Included files across platforms, build tags, external test package, and non-internal dirs.
		"internal/plat/win_test.go":    &fstest.MapFile{Data: waitFile("windows", "plat")},
		"internal/plat/linux_test.go":  &fstest.MapFile{Data: waitFile("linux", "plat")},
		"internal/plat/darwin_test.go": &fstest.MapFile{Data: waitFile("darwin", "plat")},
		"internal/plat/unix_test.go":   &fstest.MapFile{Data: waitFile("unix", "plat")},
		"internal/plat/ext_test.go":    &fstest.MapFile{Data: waitFile("", "plat_test")},
		"internal/plat/e2e_test.go":    &fstest.MapFile{Data: waitFile("kedgr_e2e", "plat")},
		"test/driver/driver_test.go":   &fstest.MapFile{Data: waitFile("", "driver")},
		// Excluded: production file, excluded dirs, nested module root, symlinks.
		"internal/plat/prod.go":            &fstest.MapFile{Data: waitFile("", "plat")},
		".git/hooks_test.go":               &fstest.MapFile{Data: waitFile("", "git")},
		".hidden/hidden_test.go":           &fstest.MapFile{Data: waitFile("", "hidden")},
		"_scratch/scratch_test.go":         &fstest.MapFile{Data: waitFile("", "scratch")},
		"vendor/dep/dep_test.go":           &fstest.MapFile{Data: waitFile("", "dep")},
		"third_party/lib/lib_test.go":      &fstest.MapFile{Data: waitFile("", "lib")},
		"internal/plat/testdata/x_test.go": &fstest.MapFile{Data: waitFile("", "x")},
		"nested/go.mod":                    &fstest.MapFile{Data: []byte("module nested\n")},
		"nested/sub_test.go":               &fstest.MapFile{Data: waitFile("", "nested")},
		"internal/plat/link_test.go":       &fstest.MapFile{Data: waitFile("", "plat"), Mode: fs.ModeSymlink},
	}

	got, err := scanWaits(root)
	if err != nil {
		t.Fatalf("scanWaits: %v", err)
	}
	want := []waitSite{
		{key: waitKey{path: "internal/plat/darwin_test.go", owner: "wait", api: "time.After"}, line: 7},
		{key: waitKey{path: "internal/plat/e2e_test.go", owner: "wait", api: "time.After"}, line: 7},
		{key: waitKey{path: "internal/plat/ext_test.go", owner: "wait", api: "time.After"}, line: 5},
		{key: waitKey{path: "internal/plat/linux_test.go", owner: "wait", api: "time.After"}, line: 7},
		{key: waitKey{path: "internal/plat/unix_test.go", owner: "wait", api: "time.After"}, line: 7},
		{key: waitKey{path: "internal/plat/win_test.go", owner: "wait", api: "time.After"}, line: 7},
		{key: waitKey{path: "test/driver/driver_test.go", owner: "wait", api: "time.After"}, line: 5},
	}
	requireSites(t, got, want)
}

type failingFS struct {
	base     fstest.MapFS
	failOpen string
}

func (f failingFS) Open(name string) (fs.File, error) {
	if name == f.failOpen {
		return nil, errors.New("injected read failure")
	}
	return f.base.Open(name)
}

func TestWaitScanRefusesIncompleteInput(t *testing.T) {
	validWait := []byte("package p\nimport \"time\"\nfunc f() { _ = time.After(0) }\n")

	t.Run("missing_go_mod", func(t *testing.T) {
		root := fstest.MapFS{
			"internal/p/a_test.go": &fstest.MapFile{Data: validWait},
		}
		got, err := scanWaits(root)
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("wrong_module_root", func(t *testing.T) {
		root := fstest.MapFS{
			"go.mod":               &fstest.MapFile{Data: []byte("module other\n")},
			"internal/p/a_test.go": &fstest.MapFile{Data: validWait},
		}
		got, err := scanWaits(root)
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("empty_tree", func(t *testing.T) {
		root := fstest.MapFS{
			"go.mod":          &fstest.MapFile{Data: []byte("module kedgr\n")},
			"internal/p/a.go": &fstest.MapFile{Data: validWait},
		}
		got, err := scanWaits(root)
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("traversal_or_read_error", func(t *testing.T) {
		root := failingFS{
			base: fstest.MapFS{
				"go.mod":               &fstest.MapFile{Data: []byte("module kedgr\n")},
				"internal/p/a_test.go": &fstest.MapFile{Data: validWait},
				"internal/p/b_test.go": &fstest.MapFile{Data: validWait},
			},
			failOpen: "internal/p/b_test.go",
		}
		got, err := scanWaits(root)
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("invalid_go_syntax", func(t *testing.T) {
		root := fstest.MapFS{
			"go.mod":               &fstest.MapFile{Data: []byte("module kedgr\n")},
			"internal/p/a_test.go": &fstest.MapFile{Data: validWait},
			"internal/p/b_test.go": &fstest.MapFile{Data: []byte("package p\nfunc broken( {\n")},
		}
		got, err := scanWaits(root)
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("malformed_import", func(t *testing.T) {
		got, err := fileWaits("internal/p/bad_import_test.go", []byte("package p\nimport \"\"\n"))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("unavailable_required_package", func(t *testing.T) {
		got, err := fileWaitsWithImports("internal/p/a_test.go", validWait, clockImports{})
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("ambiguous_clock_binding_skipped_key", func(t *testing.T) {
		src := `package p
import "time"
func f() { _ = UnknownMap{time.After(0): 1} }
`
		got, err := fileWaits("internal/p/ambig_test.go", []byte(src))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("ambiguous_clock_binding_skipped_key_dot_import", func(t *testing.T) {
		src := `package p
import . "time"
func f() { _ = UnknownMap{After(0): 1} }
`
		got, err := fileWaits("internal/p/ambig_dot_test.go", []byte(src))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("ambiguous_clock_binding_duplicate_import", func(t *testing.T) {
		src := `package p
import (
	t "example.com/other"
	t "time"
)
func f() { _ = t.After(0) }
`
		got, err := fileWaits("internal/p/dup_test.go", []byte(src))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("ambiguous_clock_binding_skipped_synctest", func(t *testing.T) {
		src := `package p
import (
	"testing"
	"testing/synctest"
	"time"
)
func f(t *testing.T) {
	_ = UnknownMap{synctest.Test(t, func(t *testing.T) { _ = time.After(0) }): 1}
}
`
		got, err := fileWaits("internal/p/ambig_synctest_test.go", []byte(src))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("ambiguous_clock_binding_dot_collision", func(t *testing.T) {
		src := `package p
import (
	. "example.com/other"
	. "time"
)
func f() { _ = After(0) }
`
		got, err := fileWaits("internal/p/dot_collision_test.go", []byte(src))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})

	t.Run("traversal_error_on_dir", func(t *testing.T) {
		root := failingFS{
			base: fstest.MapFS{
				"go.mod":               &fstest.MapFile{Data: []byte("module kedgr\n")},
				"internal/a/a_test.go": &fstest.MapFile{Data: validWait},
				"internal/b/b_test.go": &fstest.MapFile{Data: validWait},
			},
			failOpen: "internal/b",
		}
		got, err := scanWaits(root)
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
	})
}

func TestWaitDiagnosticsUsePhysicalLocations(t *testing.T) {
	t.Run("line_directive_cannot_alter_finding_location", func(t *testing.T) {
		const realPath = "internal/sample/physical_test.go"
		src := `package sample
import "time"
//line fake/redirected.go:999
func TestPhysical() {
	_ = time.After(time.Second)
}
`
		got, err := fileWaits(realPath, []byte(src))
		if err != nil {
			t.Fatalf("fileWaits: %v", err)
		}
		want := []waitSite{
			{key: waitKey{path: realPath, owner: "TestPhysical", api: "time.After"}, line: 5},
		}
		requireSites(t, got, want)
	})

	t.Run("bad_source_uses_physical_location_and_hides_canary", func(t *testing.T) {
		const (
			realPath = "internal/sample/secret_bad_test.go"
			canary   = "KEDGR_SECRET_CANARY_987654"
		)
		src := "package sample\n//line fake/redirected.go:999\nconst tok = \"" + canary + "\" ???\n"
		got, err := fileWaits(realPath, []byte(src))
		if err == nil || len(got) != 0 {
			t.Fatalf("got (%v, %v), want error and no sites", got, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, realPath+":3") {
			t.Fatalf("error %q does not report physical location %s:3", msg, realPath)
		}
		for _, forbidden := range []string{"fake/redirected.go", "999", canary} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("error %q leaked %q", msg, forbidden)
			}
		}
	})
}
