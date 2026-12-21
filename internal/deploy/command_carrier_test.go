package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type unlabelledVolumeRun struct {
	*runFake
	vol string
}

func (r unlabelledVolumeRun) VolumeExists(_ context.Context, name string) (bool, error) {
	if name == r.vol {
		return false, &engine.StatusError{NotKedgrs: true}
	}
	return false, nil
}
func (r unlabelledVolumeRun) CreateVolume(_ context.Context, name string, _ map[string]string) error {
	r.log("create volume " + name)
	return nil
}

type failingHostsStub struct {
	base Host
	err  error
}

func (h failingHostsStub) Host(context.Context, string) (Host, error)       { return nil, h.err }
func (h failingHostsStub) Servers(context.Context) ([]string, error)        { return []string{"srv-a"}, nil }
func (h failingHostsStub) AgentServer() string                              { return "agent" }
func (h failingHostsStub) ServerOf(context.Context, string) (string, error) { return "", h.err }

func TestRunCommandPreservesTypedRefusals(t *testing.T) {
	ctx := context.Background()

	t.Run("missing app returns typed CommandAppNotInManifest", func(t *testing.T) {
		c, _ := jobFixture(t)
		out, err := c.RunCommand(ctx, imageJobManifest(), "job", "report", "1", manifest.Job{App: "ghost", Command: []string{"true"}}, jobs.Streams{})
		want := reason.Fixed(reason.CommandAppNotInManifest)
		if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != want || out.Detail != want.Text() {
			t.Fatalf("outcome = %+v err = %v, want Refusal=%+v Detail=%q", out, err, want, want.Text())
		}
	})

	t.Run("prepareRun refusals return typed Refusal and matching Detail", func(t *testing.T) {
		c, _ := jobFixture(t)
		m := imageJobManifest()
		for _, tc := range []struct {
			name string
			job  manifest.Job
			want reason.Reason
		}{
			{"app not deployed", manifest.Job{App: "other", Role: "web", Command: []string{"true"}}, reason.Fixed(reason.AppNotDeployed)},
			{"unknown role", manifest.Job{App: "web", Role: "ghost", Command: []string{"true"}}, reason.Fixed(reason.RunRoleUnknown)},
		} {
			out, err := c.RunCommand(ctx, m, "job", "report", "2", tc.job, jobs.Streams{})
			if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != tc.want || out.Detail != tc.want.Text() {
				t.Fatalf("%s: outcome = %+v err = %v, want Refusal=%+v", tc.name, out, err, tc.want)
			}
		}
	})

	t.Run("oneOffHost unlabelled mounted volume returns typed UnlabelledVolume after prepareRun succeeds", func(t *testing.T) {
		m := runManifest("web")
		web := m.Apps["web"].Roles["web"]
		web.Placement = onServer("b")
		web.Volumes = []string{"data:/data"}
		m.Apps["web"].Roles["web"] = web
		c, fa, _ := runFixture(t, m)
		fb := newRunFake()
		c.Engine = listedRun{fa, []engine.Node{
			readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
			readyNode("n2", "host-b", map[string]string{"kedgr.server": "b"}),
		}}
		c.Hosts = namedServers{
			agent: "a",
			hosts: map[string]Host{
				"a": holdingRun{fa, ""},
				"b": unlabelledVolumeRun{runFake: fb, vol: "proj-test_data"},
			},
			nodes: map[string]string{"n1": "a", "n2": "b"},
		}
		out, err := c.RunCommand(ctx, m, "job", "report", "3", manifest.Job{App: "web", Role: "web", Command: []string{"true"}, Timeout: "1m"}, jobs.Streams{})
		want := reason.UnlabelledVolume("web", "proj-test_data", "b", "")
		if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != want || out.Detail != want.Text() {
			t.Fatalf("oneOffHost unlabelled volume: outcome = %+v err = %v, want Refusal=%+v Detail=%q", out, err, want, want.Text())
		}
		if fa.callList() != "" || fb.callList() != "" {
			t.Fatalf("no container or volume should be created after oneOffHost refusal: a=%q b=%q", fa.callList(), fb.callList())
		}
	})

	t.Run("Compose missing container returns typed ComposeNoRunningContainer", func(t *testing.T) {
		c, f := jobFixture(t)
		f.composeOf = nil
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "4", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{})
		want := reason.ComposeNoRunningContainer("db", "postgres")
		if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != want || out.Detail != want.Text() {
			t.Fatalf("missing container: outcome = %+v err = %v, want Refusal=%+v", out, err, want)
		}
	})

	t.Run("Compose several services returns typed ComposeServiceRequired", func(t *testing.T) {
		c, f := jobFixture(t)
		f.composeOf = []engine.ComposeContainer{
			{ID: "c1", Service: "postgres", State: "running", Number: 1},
			{ID: "c2", Service: "redis", State: "running", Number: 1},
		}
		out, err := c.RunCommand(ctx, composeJobManifest(), "job", "dump", "5", manifest.Job{App: "db", Command: []string{"true"}}, jobs.Streams{})
		want := reason.Fixed(reason.ComposeServiceRequired)
		if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != want || out.Detail != want.Text() {
			t.Fatalf("several services: outcome = %+v err = %v, want Refusal=%+v", out, err, want)
		}
	})

	t.Run("Compose site server fault returns typed ServerUnreachable", func(t *testing.T) {
		c, f := jobFixture(t)
		srvA := "srv-a"
		m := manifest.Manifest{Project: "proj", Apps: map[string]manifest.App{"db": {Kind: "compose", Placement: &manifest.Placement{Server: &srvA}}}}
		c.Hosts = failingHostsStub{base: f, err: &engine.ServerError{Server: "srv-a", Fault: engine.ServerUnreachable}}
		out, err := c.RunCommand(ctx, m, "job", "dump", "6", manifest.Job{App: "db", Service: "postgres", Command: []string{"true"}}, jobs.Streams{})
		want := reason.ServerNotJoined("db", "srv-a")
		if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != want || out.Detail != want.Text() {
			t.Fatalf("compose site fault: outcome = %+v err = %v, want Refusal=%+v", out, err, want)
		}
	})

	t.Run("ordinary private transport error stays an error with no Refusal or Excerpt", func(t *testing.T) {
		c, f := jobFixture(t)
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execErr = errors.New("socket reset by peer")
		out, err := c.RunCommand(ctx, composeJobManifest(), "job", "dump", "7", manifest.Job{App: "db", Service: "postgres", Command: []string{"true"}}, jobs.Streams{})
		if err == nil || !out.Refusal.IsZero() || out.Detail != "" || !out.Excerpt.IsZero() || out.Exit != nil {
			t.Fatalf("private error: outcome = %+v err = %v", out, err)
		}
	})

	t.Run("successful command has exit 0, zero Refusal, and zero Excerpt", func(t *testing.T) {
		c, f := jobFixture(t)
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 0
		f.execTail = "ignored stderr\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "job", "dump", "8", manifest.Job{App: "db", Service: "postgres", Command: []string{"true"}}, jobs.Streams{})
		if err != nil || out.Exit == nil || *out.Exit != 0 || !out.Refusal.IsZero() || !out.Excerpt.IsZero() || out.Output != "" {
			t.Fatalf("success: outcome = %+v err = %v", out, err)
		}
	})
}

func TestEvidenceRequiresCompleteCaptureInventory(t *testing.T) {
	ctx := context.Background()

	t.Run("complete inventory redacts secret in both Output and Excerpt", func(t *testing.T) {
		c, f := jobFixture(t)
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1
		// jobFixture stores secret TOKEN=s3cret.
		f.execTail = "line 1\npg_restore: failed with s3cret token\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "1", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if strings.Contains(out.Output, "s3cret") || strings.Contains(out.Excerpt.Text(), "s3cret") {
			t.Fatalf("secret leaked: Output=%q Excerpt=%q", out.Output, out.Excerpt.Text())
		}
		if out.Excerpt.Text() != "pg_restore: failed with [redacted] token" {
			t.Fatalf("Excerpt = %q, want redacted line", out.Excerpt.Text())
		}
	})

	t.Run("successfully read empty inventory still produces Excerpt", func(t *testing.T) {
		s := openStore(t)
		c, f := jobFixtureWithStore(t, s)
		// Remove TOKEN so the store reads an empty inventory cleanly.
		if err := s.DeleteSecret(ctx, state.Actor{ID: "admin"}, "TOKEN"); err != nil {
			t.Fatal(err)
		}
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1
		f.execTail = "pg_restore: error: relation missing\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "2", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if out.Output != "pg_restore: error: relation missing\n" || out.Excerpt.Text() != "pg_restore: error: relation missing" {
			t.Fatalf("empty inventory: Output=%q Excerpt=%q", out.Output, out.Excerpt.Text())
		}
	})

	t.Run("unavailable secret inventory returns empty Output and zero Excerpt", func(t *testing.T) {
		c, f := jobFixture(t)
		c.Store = nil
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1
		f.execTail = "pg_restore: error: might contain secret\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "3", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if out.Output != "" || !out.Excerpt.IsZero() {
			t.Fatalf("unavailable inventory kept output: Output=%q Excerpt=%q", out.Output, out.Excerpt.Text())
		}
	})

	t.Run("secret crossing the tail line boundary and excerpt length boundary is redacted before cutting", func(t *testing.T) {
		c, f := jobFixture(t)
		const multiSecret = "BOUNDARY_SECRET_HEAD\nBOUNDARY_SECRET_TAIL"
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "MULTI"}, []byte(multiSecret)); err != nil {
			t.Fatal(err)
		}
		const edgeSecret = "EDGE_SECRET_VALUE_9876543210"
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "EDGE"}, []byte(edgeSecret)); err != nil {
			t.Fatal(err)
		}
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1

		// 1. Secret spanning lines across the 200-line tail boundary.
		var tailBuf strings.Builder
		tailBuf.WriteString("prefix " + multiSecret + "\n")
		for range diagnosticLogLines - 1 {
			tailBuf.WriteString("ok line\n")
		}
		f.execTail = tailBuf.String()
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "4", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if strings.Contains(out.Output, "BOUNDARY_SECRET_TAIL") || strings.Contains(out.Output, "BOUNDARY_SECRET_HEAD") {
			t.Fatalf("multiline secret crossing diagnosticLogLines boundary leaked into Output: %q", out.Output)
		}

		// 2. Secret crossing the 280-byte CommandExcerpt truncation boundary on the final line.
		f.execTail = strings.Repeat("a", 270) + edgeSecret + "\n"
		out, err = c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "5", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if strings.Contains(out.Excerpt.Text(), "EDGE_SECRET") || strings.Contains(out.Output, "EDGE_SECRET") {
			t.Fatalf("secret crossing 280-byte excerpt boundary leaked: Output=%q Excerpt=%q", out.Output, out.Excerpt.Text())
		}
		if !strings.Contains(out.Excerpt.Text(), "[redacted]") {
			t.Fatalf("expected [redacted] in Excerpt, got %q", out.Excerpt.Text())
		}
	})

	t.Run("task excerpt capture with complete inventory redacts secrets in Err and rejected Message", func(t *testing.T) {
		f := newDiagFake()
		c, s := diagController(t, f)
		const secretVal = "TASK_CAPTURE_SECRET_5512"
		if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "DB_PASS"}, []byte(secretVal)); err != nil {
			t.Fatal(err)
		}
		ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: "failed with " + secretVal})
		if ex.IsZero() || strings.Contains(ex.Text(), secretVal) || !strings.Contains(ex.Text(), "[redacted]") {
			t.Fatalf("Err excerpt = %q, want redacted non-zero excerpt", ex.Text())
		}
		msgEx := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Message: "rejected: " + secretVal})
		if msgEx.IsZero() || strings.Contains(msgEx.Text(), secretVal) || !strings.Contains(msgEx.Text(), "[redacted]") {
			t.Fatalf("Message excerpt = %q, want redacted non-zero excerpt", msgEx.Text())
		}
		// Non-failed task Message is never read as an excerpt.
		runningEx := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "running", Message: "started"})
		if !runningEx.IsZero() {
			t.Fatalf("running task Message produced excerpt %q, want zero", runningEx.Text())
		}
	})

	t.Run("task excerpt capture with empty inventory read succeeds", func(t *testing.T) {
		f := newDiagFake()
		c, _ := diagController(t, f)
		ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: "no suitable node"})
		if ex.Text() != "no suitable node" {
			t.Fatalf("empty inventory task excerpt = %q, want %q", ex.Text(), "no suitable node")
		}
	})

	t.Run("task excerpt capture returns zero when inventory read fails", func(t *testing.T) {
		c := &Controller{Store: nil}
		ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: "contains POSSIBLE_SECRET_999"})
		if !ex.IsZero() {
			t.Fatalf("nil store produced task excerpt %q, want zero", ex.Text())
		}
	})

	t.Run("task excerpt capture returns zero on partial secret read failure", func(t *testing.T) {
		dir := t.TempDir()
		s := openStoreAt(t, dir)
		// Name the good secret so it sorts before the corrupted row in ORDER BY name, ensuring
		// redactionValues reads and accumulates a valid secret before hitting the later error.
		if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "A_GOOD"}, []byte("GOOD_SECRET_111")); err != nil {
			t.Fatal(err)
		}
		if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "Z_CORRUPT"}, []byte("CORRUPT_SECRET_222")); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, `UPDATE secrets SET sealed = X'deadbeef' WHERE name = 'Z_CORRUPT'`); err != nil {
			t.Fatal(err)
		}
		c := &Controller{Store: s}
		ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: "boom GOOD_SECRET_111 and CORRUPT_SECRET_222"})
		if !ex.IsZero() {
			t.Fatalf("partial secret read failure produced task excerpt %q, want zero", ex.Text())
		}
	})

	t.Run("task excerpt secret crossing the 100-byte excerpt boundary is redacted before cutting", func(t *testing.T) {
		f := newDiagFake()
		c, s := diagController(t, f)
		const edgeSecret = "TASK_EDGE_SECRET_9876543210"
		if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "EDGE"}, []byte(edgeSecret)); err != nil {
			t.Fatal(err)
		}
		ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: strings.Repeat("a", 90) + edgeSecret})
		if ex.IsZero() || strings.Contains(ex.Text(), "TASK_EDGE") || len(ex.Text()) > 100 {
			t.Fatalf("boundary task excerpt = %q (len %d), want <= 100 bytes with zero secret prefix", ex.Text(), len(ex.Text()))
		}
		if !strings.Contains(ex.Text(), "[redacted]") {
			t.Fatalf("expected [redacted] in boundary task excerpt, got %q", ex.Text())
		}
		// Even when the secret starts at byte 95, zero prefix of the secret leaks.
		exTight := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: strings.Repeat("a", 95) + edgeSecret})
		if exTight.IsZero() || strings.Contains(exTight.Text(), "TASK") || len(exTight.Text()) > 100 {
			t.Fatalf("tight boundary task excerpt = %q (len %d), want <= 100 bytes with zero secret prefix", exTight.Text(), len(exTight.Text()))
		}
	})

	t.Run("plain, JSON-escaped and Go-quoted secrets are redacted in command and task capture with surrounding text unchanged", func(t *testing.T) {
		c, f := jobFixture(t)
		const (
			quoteSecret = `abc"def`
			ctrlSecret  = "tok\x01end"
		)
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "QSEC"}, []byte(quoteSecret)); err != nil {
			t.Fatal(err)
		}
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "CSEC"}, []byte(ctrlSecret)); err != nil {
			t.Fatal(err)
		}
		jsonQuote, err := json.Marshal(quoteSecret)
		if err != nil {
			t.Fatal(err)
		}
		jsonCtrl, err := json.Marshal(ctrlSecret)
		if err != nil {
			t.Fatal(err)
		}
		goQuotedCtrl := strconv.Quote(ctrlSecret)

		line := fmt.Sprintf(`plain=%s json=%s jctrl=%s go=%s ok`, quoteSecret, string(jsonQuote), string(jsonCtrl), goQuotedCtrl)
		wantLine := `plain=[redacted] json="[redacted]" jctrl="[redacted]" go="[redacted]" ok`

		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1
		f.execTail = line + "\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "6", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if out.Output != wantLine+"\n" || out.Excerpt.Text() != wantLine {
			t.Fatalf("command capture escaped secrets:\n Output = %q\n Excerpt= %q\n want   = %q", out.Output, out.Excerpt.Text(), wantLine)
		}

		// Task capture redacts the same plain, JSON-escaped and Go-quoted forms with surrounding text intact.
		ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: line})
		if ex.Text() != wantLine {
			t.Fatalf("task capture escaped secrets = %q, want %q", ex.Text(), wantLine)
		}
	})

	t.Run("expansion in discarded first line does not truncate the final line of command tail", func(t *testing.T) {
		c, f := jobFixture(t)
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "SHORT"}, []byte("s3cret")); err != nil {
			t.Fatal(err)
		}
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1
		// Total length is 6 + 65523 + 7 = 65536 == diagnosticLogBytes. Replacing s3cret with [redacted]
		// expands the discarded first line by 4 bytes, which must not cut the final line.
		f.execTail = "s3cret" + strings.Repeat("x", 65523) + "\nfatal\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "7", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if out.Output != "fatal\n" || out.Excerpt.Text() != "fatal" {
			t.Fatalf("expanded discarded line truncated tail: Output=%q Excerpt=%q, want %q / %q", out.Output, out.Excerpt.Text(), "fatal\n", "fatal")
		}

		// Expansion in retained lines over 64 KiB keeps the final lines within diagnosticLogBytes.
		f.execTail = "first\n" + strings.Repeat("s3cret", 11000) + "\nfatal\n"
		out, err = c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "8", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if len(out.Output) > diagnosticLogBytes || !strings.HasSuffix(out.Output, "\nfatal\n") || out.Excerpt.Text() != "fatal" {
			t.Fatalf("expanded retained tail lost final line: len=%d suffix=%q Excerpt=%q", len(out.Output), out.Output[max(0, len(out.Output)-20):], out.Excerpt.Text())
		}
	})
}
