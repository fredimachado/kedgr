package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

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

	t.Run("oneOffHost server fault returns typed ServerUnreachable", func(t *testing.T) {
		c, f := jobFixture(t)
		srvA := "srv-a"
		m := runManifest("web")
		web := m.Apps["web"].Roles["web"]
		web.Placement = &manifest.Placement{Server: &srvA}
		m.Apps["web"].Roles["web"] = web
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "rel-srv", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: runDigest, Manifest: raw}}); err != nil {
			t.Fatal(err)
		}
		c.Hosts = failingHostsStub{base: f, err: &engine.ServerError{Server: "srv-a", Fault: engine.ServerUnreachable}}
		out, err := c.RunCommand(ctx, m, "job", "report", "3", manifest.Job{App: "web", Role: "web", Command: []string{"true"}, Timeout: "1m"}, jobs.Streams{})
		want := reason.Fixed(reason.PlacementCheckFailed)
		if err != nil || out.Exit != nil || out.TimedOut || !out.Excerpt.IsZero() || out.Refusal != want || out.Detail != want.Text() {
			t.Fatalf("oneOffHost fault: outcome = %+v err = %v, want Refusal=%+v", out, err, want)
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
}
