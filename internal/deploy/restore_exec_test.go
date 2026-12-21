package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

const dumpKey = "db/command/main-db/20261116T100000Z-1.gz"

// execRestoreController is a controller that runs the image app web and the Compose app db, with a running postgres container,
// and a restorer that stands for the agent's.
func execRestoreController(t *testing.T, r *fakeRestorer) (*Controller, *jobFake) {
	t.Helper()
	return execRestoreControllerWithStore(t, r, openStore(t))
}

func execRestoreControllerWithStore(t *testing.T, r *fakeRestorer, store *state.Store) (*Controller, *jobFake) {
	t.Helper()
	m := runManifest("web")
	m.Apps["db"] = manifest.App{Kind: "compose"}
	c, f, s := runFixtureWithStore(t, m, store)
	raw, _ := json.Marshal(m)
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "seed-db", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(context.Background(), op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: runDigest, Tag: "v1", Manifest: raw}}); err != nil {
		t.Fatal(err)
	}
	jf := &jobFake{runFake: f}
	jf.composeOf = []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}}
	c.Engine = jf
	c.Hosts = hostOf(jf)
	c.Restorer = r
	return c, jf
}

func execRestoreRequest(id string) Request {
	return Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "restore", RestoreKey: dumpKey, App: "db", Service: "postgres", Command: []string{"pg_restore", "--clean", "-d", "scratch"}}}
}

func TestRestoreIntoACommandRunsUnderTheLockAndAuditedAndFeedsTheCommand(t *testing.T) {
	r := &fakeRestorer{block: make(chan struct{})}
	var release sync.Once
	c, _ := execRestoreControllerWithStore(t, r, openDurableStore(t))
	op, created, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("x1"))
	t.Cleanup(func() { release.Do(func() { close(r.block) }) })
	if err != nil || !created || op.Kind != "restore" {
		t.Fatalf("admit: %+v %v %v", op, created, err)
	}
	if _, _, err = admit(t, c, context.Background(), restoreAdmin, Request{DeployRequest: api.DeployRequest{RequestID: "x2", Kind: "prune"}}); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("a second operation during the restore: %v", err)
	}
	release.Do(func() { close(r.block) })
	done := waitOperation(t, c, op.ID)
	if done.State != "succeeded" || done.Err != "" {
		t.Fatalf("operation: %+v", done)
	}
	if len(r.execJobs) != 1 || r.execJobs[0].App != "db" || r.execJobs[0].Service != "postgres" || r.execJobs[0].Role != "" ||
		!slices.Equal(r.execJobs[0].Command, []string{"pg_restore", "--clean", "-d", "scratch"}) || r.execJobs[0].Timeout != "" {
		t.Fatalf("jobs: %+v", r.execJobs)
	}
	if !slices.Equal(r.opIDs, []string{op.ID}) {
		t.Fatalf("operations %v", r.opIDs)
	}
	steps := stepsOf(t, c.Store, op.ID)
	if len(steps) != 2 || !strings.Contains(steps[0], "restoring") || !strings.Contains(steps[0], "db") || !strings.Contains(steps[1], "restored") {
		t.Fatalf("steps: %v", steps)
	}
	audit, _ := c.Store.AuditLog(context.Background(), 10)
	found := false
	for _, a := range audit {
		found = found || a.Action == "restore" && a.ActorName == "ops"
	}
	if !found {
		t.Fatalf("audit: %+v", audit)
	}
}

func TestRestoreIntoACommandOfAnImageAppNamesItsRole(t *testing.T) {
	r := &fakeRestorer{}
	c, _ := execRestoreController(t, r)
	req := Request{DeployRequest: api.DeployRequest{RequestID: "x1", Kind: "restore", RestoreKey: dumpKey, App: "web", Role: "web", Command: []string{"restore-tool"}, Timeout: "2h"}}
	op, _, err := admit(t, c, context.Background(), restoreAdmin, req)
	if err != nil {
		t.Fatal(err)
	}
	if done := waitOperation(t, c, op.ID); done.State != "succeeded" {
		t.Fatalf("operation: %+v", done)
	}
	if len(r.execJobs) != 1 || r.execJobs[0].Role != "web" || r.execJobs[0].Service != "" || r.execJobs[0].Timeout != "2h" {
		t.Fatalf("jobs: %+v", r.execJobs)
	}
}

func TestRestoreIntoACommandRefusesWhatCannotWorkBeforeAnythingIsLocked(t *testing.T) {
	r := &fakeRestorer{}
	c, jf := execRestoreControllerWithStore(t, r, openDurableStore(t))
	for name, tc := range map[string]struct {
		mutate func(*Request)
		actor  Actor
		want   string
	}{
		"not an administrator":    {func(*Request) {}, Actor{ID: "ci", Name: "ci"}, errRestoreAdmin.Text()},
		"into and a command":      {func(q *Request) { q.RestoreInto = "restored" }, restoreAdmin, errRestoreArgs.Text()},
		"no key":                  {func(q *Request) { q.RestoreKey = "" }, restoreAdmin, errRestoreArgs.Text()},
		"no app":                  {func(q *Request) { q.App = "" }, restoreAdmin, errRestoreArgs.Text()},
		"unknown app":             {func(q *Request) { q.App = "ghost" }, restoreAdmin, errRunNotDeployed.Text()},
		"role of a Compose app":   {func(q *Request) { q.Service, q.Role = "", "web" }, restoreAdmin, "use service for a Compose app"},
		"service of an image app": {func(q *Request) { q.App, q.Role, q.Service = "web", "", "web" }, restoreAdmin, "use role for an image app"},
		"role and service":        {func(q *Request) { q.Role = "web" }, restoreAdmin, "name a role or a service, not both"},
		"bad timeout":             {func(q *Request) { q.Timeout = "soon" }, restoreAdmin, errRunTimeout.Text()},
	} {
		req := execRestoreRequest("x-" + name)
		tc.mutate(&req)
		_, _, err := admit(t, c, context.Background(), tc.actor, req)
		var refusal Refusal
		if !errors.As(err, &refusal) || refusal.Text() != tc.want {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	jf.composeOf = nil
	if _, _, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("x-none")); err == nil || err.Error() != "no running container for db/postgres" {
		t.Errorf("no running container: %v", err)
	}
	if len(r.execChecks) != 0 && len(r.execJobs) != 0 {
		t.Fatalf("a refused restore reached the command: %v", r.execJobs)
	}
	if active, err := c.Store.Active(context.Background()); err == nil {
		t.Fatalf("a refused restore holds the lock: %+v", active)
	}
}

func TestRestoreIntoACommandRefusesAVolumeBackup(t *testing.T) {
	r := &fakeRestorer{checkErr: backup.ErrVolumeBackup}
	c, _ := execRestoreController(t, r)
	_, _, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("x1"))
	if got, ok := reason.From(err); !ok || got.Text() != string(backup.ErrVolumeBackup) {
		t.Fatalf("admission: %v", err)
	}
	// And restore into a volume refuses a command backup.
	r.checkErr = backup.ErrCommandBackup
	_, _, err = admit(t, c, context.Background(), restoreAdmin, restoreRequest("x2"))
	if got, ok := reason.From(err); !ok || got.Text() != string(backup.ErrCommandBackup) {
		t.Fatalf("restore into a volume: %v", err)
	}
}

func TestRestoreIntoACommandDryRunShowsWhereItRunsAndChangesNothing(t *testing.T) {
	r := &fakeRestorer{}
	c, _ := execRestoreController(t, r)
	req := execRestoreRequest("x1")
	req.DryRun = true
	plan, err := c.Plan(context.Background(), restoreAdmin, req)
	if err != nil || plan.Restore == nil {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	p := plan.Restore
	if p.Key != dumpKey || p.Into != "" || p.Backup != "main-db" || p.Target != "db service postgres" || !slices.Equal(p.Command, req.Command) || p.Size != 12 {
		t.Fatalf("restore plan: %+v", p)
	}
	if len(r.execJobs) != 0 {
		t.Fatalf("a dry run restored: %v", r.execJobs)
	}
	req.App, req.Service, req.Role = "web", "", "web"
	if plan, err = c.Plan(context.Background(), restoreAdmin, req); err != nil || plan.Restore.Target != "web role web" {
		t.Fatalf("plan of an image app: %+v %v", plan.Restore, err)
	}
}

func TestAFailedRestoreCommandReportsItsExitCodeAndTheEndOfItsStderr(t *testing.T) {
	code := 1
	const stderr = "pg_restore: error: first\npg_restore: error: could not connect, café\n"
	r := &fakeRestorer{
		execOutput: jobs.Outcome{
			Exit:    &code,
			Output:  stderr,
			Excerpt: reason.CaptureCommandExcerpt(reason.NewRedactor(func(s string) string { return s }).Redact(stderr)),
		},
	}
	r.execErr = &backup.CommandError{Outcome: r.execOutput, Timeout: time.Hour}
	c, _ := execRestoreController(t, r)
	op, _, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("x1"))
	if err != nil {
		t.Fatal(err)
	}
	done := waitOperation(t, c, op.ID)
	if done.State != "failed" || done.Err != errRestoreCommandFailed.Text() || !PublicMessage(done.Err) {
		t.Fatalf("operation: %+v", done)
	}
	if done.Reason != "command exited with code 1: pg_restore: error: could not connect, caf?" || safeReasonOK(done.Reason) == false {
		t.Fatalf("reason %q", done.Reason)
	}
	steps := stepsOf(t, c.Store, op.ID)
	if len(steps) < 3 || steps[len(steps)-2] != "pg_restore: error: first" || steps[len(steps)-1] != "pg_restore: error: could not connect, café" {
		t.Fatalf("steps: %q", steps)
	}

	// Negative case: Output string alone without a captured Excerpt must not enter the public reason.
	rStringOnly := &fakeRestorer{
		execOutput: jobs.Outcome{Exit: &code, Output: stderr},
	}
	rStringOnly.execErr = &backup.CommandError{Outcome: rStringOnly.execOutput, Timeout: time.Hour}
	c2, _ := execRestoreController(t, rStringOnly)
	op2, _, err := admit(t, c2, context.Background(), restoreAdmin, execRestoreRequest("x2"))
	if err != nil {
		t.Fatal(err)
	}
	done2 := waitOperation(t, c2, op2.ID)
	if done2.State != "failed" || done2.Err != errRestoreCommandFailed.Text() || done2.Reason != "command exited with code 1" {
		t.Fatalf("string-only Output promoted into reason: %+v", done2)
	}
}

// safeReasonOK is the rule of the reason the API shows: printable ASCII, 300 bytes at most.
func safeReasonOK(s string) bool {
	if len(s) > 300 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

func TestARestoreIntoACommandThatTimedOutOrCouldNotRunSaysSo(t *testing.T) {
	ref285 := reason.UnlabelledVolume("web", "myproject-production_database", "worker", "")
	if len(ref285.Text()) != 285 {
		t.Fatalf("expected 285-byte refusal fixture, got %d (%q)", len(ref285.Text()), ref285.Text())
	}
	refOver300 := reason.MissingSecret(strings.Repeat("A", 320))
	if len(refOver300.Text()) <= reason.MaxExplanationBytes {
		t.Fatalf("expected >300-byte refusal fixture, got %d", len(refOver300.Text()))
	}
	for name, tc := range map[string]struct {
		err    error
		want   string
		reason string
	}{
		"timed out":     {&backup.CommandError{Outcome: jobs.Outcome{TimedOut: true}, Timeout: time.Hour}, errRestoreCommandFailed.Text(), "command timed out after 1h0m0s"},
		"not run":       {&backup.CommandError{Outcome: jobs.Outcome{Refusal: reason.ComposeNoRunningContainer("db", "postgres"), Detail: "no running container for db/postgres"}}, errRestoreCommandFailed.Text(), "no running container for db/postgres"},
		"refusal 285b":  {&backup.CommandError{Outcome: jobs.Outcome{Refusal: ref285, Detail: ref285.Text()}}, errRestoreCommandFailed.Text(), ref285.Text()[:280]},
		"refusal >300b": {&backup.CommandError{Outcome: jobs.Outcome{Refusal: refOver300, Detail: refOver300.Text()}}, errRestoreCommandFailed.Text(), refOver300.Text()[:280]},
		"detail only":   {&backup.CommandError{Outcome: jobs.Outcome{Detail: "no running container for db/postgres"}}, errRestoreCommandFailed.Text(), "restore failed: restore command execution"},
		"checksum":      {backup.ErrChecksumMismatch, "backup checksum mismatch", "restore failed: restore command execution"},
		"decrypt":       {backup.ErrDecrypt, "backup could not be decrypted", "restore failed: restore command execution"},
		"unexpected":    {errors.New("/secret/path exploded"), "restore failed", "restore failed: restore command execution"},
	} {
		r := &fakeRestorer{execErr: tc.err}
		c, _ := execRestoreController(t, r)
		op, _, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("x1"))
		if err != nil {
			t.Fatal(err)
		}
		done := waitOperation(t, c, op.ID)
		if done.State != "failed" || done.Err != tc.want || done.Reason != tc.reason {
			t.Errorf("%s: %+v", name, done)
		}
	}
}

func TestAnInterruptedRestoreIntoACommandSaysTheCommandMayHaveLoadedPartOfTheBackup(t *testing.T) {
	r := &fakeRestorer{block: make(chan struct{}), entered: make(chan struct{})}
	c, _ := execRestoreControllerWithStore(t, r, openDurableStore(t))
	op, _, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("x1"))
	if err != nil {
		t.Fatal(err)
	}
	releaseAtEnd(t, r)
	waitForRestore(t, r)
	if err = c.Recover(context.Background()); err != nil {
		t.Fatalf("recover: %v", err)
	}
	got, _ := c.Store.Operation(context.Background(), op.ID)
	if got.State != "interrupted" || got.Err != errRestoreExecInterrupted.Text() || !PublicMessage(got.Err) {
		t.Fatalf("recovered: %+v", got)
	}
	if _, err = c.Store.Active(context.Background()); err == nil {
		t.Fatal("the lock is still held")
	}
}

type failingVolumeRun struct {
	holdingRun
}

func (r failingVolumeRun) CreateVolume(context.Context, string, map[string]string) error {
	return errors.New("remote disk full")
}

type runCommandRestorer struct {
	*fakeRestorer
	c *Controller
	m manifest.Manifest
}

func (r *runCommandRestorer) RestoreCommand(ctx context.Context, operationID, _ string, job manifest.Job) (jobs.Outcome, error) {
	out, err := r.c.RunCommand(ctx, r.m, "restore", "main-db", operationID, job, jobs.Streams{Stdin: strings.NewReader("dump")})
	if err != nil {
		return out, err
	}
	if !out.Refusal.IsZero() || out.TimedOut || (out.Exit != nil && *out.Exit != 0) {
		return out, &backup.CommandError{Outcome: out, Timeout: time.Hour}
	}
	return out, nil
}

func TestRestoreCommandBoundaryRefusals(t *testing.T) {
	t.Run("remote volume creation failure through oneOffHost reaches restore reason", func(t *testing.T) {
		m := runManifest("main")
		role := m.Apps["web"].Roles["main"]
		role.Placement, role.Volumes = onServer("b"), []string{"data:/data"}
		m.Apps["web"].Roles["main"] = role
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
				"b": failingVolumeRun{holdingRun{fb, ""}},
			},
			nodes: map[string]string{"n1": "a", "n2": "b"},
		}
		c.Restorer = &runCommandRestorer{fakeRestorer: &fakeRestorer{}, c: c, m: m}

		req := Request{DeployRequest: api.DeployRequest{
			RequestID:  "restore-vol-create",
			Kind:       "restore",
			RestoreKey: dumpKey,
			App:        "web",
			Role:       "main",
			Command:    []string{"pg_restore"},
		}}
		op, _, err := admit(t, c, context.Background(), restoreAdmin, req)
		if err != nil {
			t.Fatal(err)
		}
		done := waitOperation(t, c, op.ID)
		const want = "volume create failed on the app's server"
		if done.State != "failed" || done.Err != errRestoreCommandFailed.Text() || done.Reason != want {
			t.Fatalf("restore on remote CreateVolume failure = {state:%q err:%q reason:%q}, want {failed %q %q}",
				done.State, done.Err, done.Reason, errRestoreCommandFailed.Text(), want)
		}
	})

	for _, tc := range []struct {
		name  string
		setup func(*manifest.Manifest)
	}{
		{
			name: "missing workload secret in prepareRun shows run preflight failed",
			setup: func(m *manifest.Manifest) {
				app := m.Apps["web"]
				app.Env.Secret = []manifest.SecretVar{{Var: "DB_URL", Secret: "MISSING_SECRET"}}
				m.Apps["web"] = app
			},
		},
		{
			name: "missing registry credential in prepareRun shows run preflight failed",
			setup: func(m *manifest.Manifest) {
				m.Registries = map[string]manifest.Registry{
					"docker.io": {Username: "robot", PasswordSecret: "MISSING_REG"},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := runManifest("main")
			tc.setup(&m)
			c, _, _ := runFixture(t, m)
			c.Restorer = &runCommandRestorer{fakeRestorer: &fakeRestorer{}, c: c, m: m}

			req := Request{DeployRequest: api.DeployRequest{
				RequestID:  "restore-prep-" + tc.name,
				Kind:       "restore",
				RestoreKey: dumpKey,
				App:        "web",
				Role:       "main",
				Command:    []string{"pg_restore"},
			}}
			op, _, err := admit(t, c, context.Background(), restoreAdmin, req)
			if err != nil {
				t.Fatal(err)
			}
			done := waitOperation(t, c, op.ID)
			const want = "run preflight failed"
			if done.State != "failed" || done.Err != errRestoreCommandFailed.Text() || done.Reason != want {
				t.Fatalf("restore on %s = {state:%q err:%q reason:%q}, want {failed %q %q}",
					tc.name, done.State, done.Err, done.Reason, errRestoreCommandFailed.Text(), want)
			}
		})
	}

	t.Run("private reason placed in Outcome.Refusal is rejected", func(t *testing.T) {
		r := &fakeRestorer{
			execErr: &backup.CommandError{
				Outcome: jobs.Outcome{Refusal: reason.Fixed(reason.ExecJournalFailed)},
				Timeout: time.Hour,
			},
		}
		c, _ := execRestoreController(t, r)
		op, _, err := admit(t, c, context.Background(), restoreAdmin, execRestoreRequest("restore-private-refusal"))
		if err != nil {
			t.Fatal(err)
		}
		done := waitOperation(t, c, op.ID)
		const wantStep = "restore failed: restore command execution"
		if done.State != "failed" || done.Err != errRestoreCommandFailed.Text() || done.Reason != wantStep {
			t.Fatalf("private refusal in Outcome.Refusal = {state:%q err:%q reason:%q}, want {failed %q %q}",
				done.State, done.Err, done.Reason, errRestoreCommandFailed.Text(), wantStep)
		}
	})
}
