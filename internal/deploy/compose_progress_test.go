package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

const (
	pullingStep  = "step: pulling images and starting services"
	startingStep = "step: starting services"
	waitingStep  = "step: waiting for services to be ready"
)

// progressStream is every event of an operation in order: the text of a step, the service and status of a milestone, and
// the kind of any other event.
func progressStream(t *testing.T, s *state.Store, opID string) []string {
	t.Helper()
	events, err := s.EventsAfter(context.Background(), opID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range events {
		switch ev.Kind {
		case "step":
			var data api.StepEvent
			if err := json.Unmarshal(ev.Data, &data); err != nil {
				t.Fatal(err)
			}
			out = append(out, "step: "+data.Step)
		case "rollout":
			var data api.RolloutEvent
			if err := json.Unmarshal(ev.Data, &data); err != nil {
				t.Fatal(err)
			}
			out = append(out, data.Role+" "+data.Status)
		default:
			out = append(out, ev.Kind)
		}
	}
	return out
}

func wantStream(t *testing.T, s *state.Store, opID string, want ...string) {
	t.Helper()
	if got := progressStream(t, s, opID); !slices.Equal(got, want) {
		t.Fatalf("events\n%q\nwant\n%q", got, want)
	}
}

func TestComposeDeployReportsItsProgress(t *testing.T) {
	const psWeb0Job = psWeb0 + "\n" + psJob
	for _, tc := range []struct {
		name       string
		containers []engine.ComposeContainer
		ps         []string
		want       []string
	}{
		{"changed image", []engine.ComposeContainer{keptComposeContainer("c1", "database", "hash-old-000000000000")}, nil,
			[]string{"accepted", pullingStep, waitingStep, "database started", "database ready", "succeeded"}},
		{"unchanged", []engine.ComposeContainer{keptComposeContainer("c1", "database", "hash-0000000000000001")}, nil,
			[]string{"accepted", pullingStep, waitingStep, "database started", "database ready", "succeeded"}},
		{"ready on a later poll", nil, []string{psRunning + "\n" + psWeb0, psRunning + "\n" + psWeb0, psRunning + "\n" + psWeb},
			[]string{"accepted", pullingStep, waitingStep, "database started", "web started", "database ready", "web ready", "succeeded"}},
		{"seen on a later poll", nil, []string{psWeb0, psWeb0Job, psWeb + "\n" + psJob},
			[]string{"accepted", pullingStep, waitingStep, "web started", "job started", "job ready", "web ready", "succeeded"}},
		{"finished one-shot", nil, []string{psJob + "\n" + psWeb},
			[]string{"accepted", pullingStep, waitingStep, "job started", "web started", "job ready", "web ready", "succeeded"}},
		{"one replica still starting", nil, []string{psWeb + "\n" + psWeb0, psWeb + "\n" + psWeb0 + "\n" + psRunning, psWeb + "\n" + psRunning},
			[]string{"accepted", pullingStep, waitingStep, "web started", "database started", "database ready", "web ready", "succeeded"}},
		{"unhealthy", nil, []string{psRunning + "\n" + psWeb0, psRunning + "\n" + psWebU},
			[]string{"accepted", pullingStep, waitingStep, "database started", "web started", "database ready", "failed"}},
		{"failed one-shot", nil, []string{psBad},
			[]string{"accepted", pullingStep, waitingStep, "bad started", "failed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne, ps: tc.ps}, newComposeDocker(tc.containers...))
			op := deployCompose(t, c, Actor{ID: "ci"}, composeReq("progress", composeFileOne, composeApp(false)))
			wantStream(t, s, op.ID, tc.want...)
			// A late report finds the operation ended, so the terminal event stays the last one.
			c.reportStep(context.Background(), op.ID, "late")
			wantStream(t, s, op.ID, tc.want...)
		})
	}
}

func TestComposeRollbackReportsItsProgress(t *testing.T) {
	c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne}, newComposeDocker())
	for _, file := range []string{composeFileOne, composeFileTwo} {
		if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq(digestOf(file), file, composeApp(false))); got.State != "succeeded" {
			t.Fatalf("deploy %s: %s", got.State, got.Err)
		}
	}
	op := deployCompose(t, c, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", Manifest: composeApp(false)}})
	wantStream(t, s, op.ID, "accepted", pullingStep, waitingStep, "database started", "database ready", "succeeded")
}

// What stops before up says nothing of a start, and what stops at up says nothing of a wait.
func TestComposeRefusalReportsOnlyWhatRan(t *testing.T) {
	t.Run("stateful recreate", func(t *testing.T) {
		c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne}, newComposeDocker(keptComposeContainer("c1", "database", "hash-old-000000000000")))
		op := deployCompose(t, c, Actor{ID: "ci"}, composeReq("recreate", composeFileOne, composeApp(true)))
		wantStream(t, s, op.ID, "accepted", "blocked", "failed")
	})
	t.Run("preflight", func(t *testing.T) {
		c, s := composeController(t, &fakeCompose{config: "not json", hashes: hashOne}, newComposeDocker())
		op := deployCompose(t, c, Actor{ID: "ci"}, composeReq("preflight", composeFileOne, composeApp(false)))
		wantStream(t, s, op.ID, "accepted", "failed")
	})
	t.Run("adoption", func(t *testing.T) {
		c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne}, newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001")))
		req := composeReq("adopt", composeFileOne, composeApp(false))
		req.Adopt = true
		op := deployCompose(t, c, Actor{ID: "admin", Admin: true}, req)
		wantStream(t, s, op.ID, "accepted", "succeeded")
	})
	t.Run("up fails", func(t *testing.T) {
		c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne, upErr: errors.New("exit status 1")}, newComposeDocker())
		op := deployCompose(t, c, Actor{ID: "ci"}, composeReq("up", composeFileOne, composeApp(false)))
		wantStream(t, s, op.ID, "accepted", pullingStep, "failed")
	})
	t.Run("guard after up", func(t *testing.T) {
		c, s, runner, docker, first := statefulDeployed(t)
		runner.onUp = func(context.Context) {
			docker.containers = []engine.ComposeContainer{keptComposeContainer("c2", "database", "hash-0000000000000001")}
		}
		op := deployCompose(t, c, Actor{ID: "ci"}, composeReq("replaced", composeFileOne, composeApp(true)))
		wantGuardFailure(t, s, op, first)
		wantStream(t, s, op.ID, "accepted", pullingStep, "failed")
	})
}

func TestComposeRestartReportsNoProgress(t *testing.T) {
	c, s := composeController(t, &fakeCompose{config: configOne, hashes: hashOne}, newComposeDocker())
	if got := deployCompose(t, c, Actor{ID: "ci"}, composeReq("first", composeFileOne, composeApp(false))); got.State != "succeeded" {
		t.Fatalf("deploy %s: %s", got.State, got.Err)
	}
	op := deployCompose(t, c, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "restart", App: "db", Kind: "restart"}})
	wantStream(t, s, op.ID, "accepted", "succeeded")
}

func TestComposeProgressThatCannotBeRecordedFailsNothing(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	failureProbeSQL(t, dir, `CREATE TRIGGER refuse_progress BEFORE INSERT ON events WHEN NEW.kind IN ('step','rollout') BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	c, _ := composeControllerWithStore(t, &fakeCompose{config: configOne, hashes: hashOne, ps: []string{psWeb0, psWeb}}, newComposeDocker(), s)
	op := deployCompose(t, c, Actor{ID: "ci"}, composeReq("refused", composeFileOne, composeApp(false)))
	if op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	wantStream(t, s, op.ID, "accepted", "succeeded")
}

// The hold counts from the observation, not from the end of its report.
func TestComposeReadyHoldIgnoresASlowReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		docker := newComposeDocker()
		c := Controller{Compose: &fakeCompose{ps: []string{psWeb}}, Engine: docker, Hosts: hostOf(docker)}
		start, reports := time.Now(), 0
		slow := func(context.Context, map[string][]composeObservation) {
			if reports++; reports == 1 {
				<-time.After(time.Second)
			}
		}
		err := c.waitComposeOn(t.Context(), c.agentSite("shop-db"), "shop-db", t.TempDir(), nil, start, start.Add(time.Minute), time.Minute, slow)
		checkComposeWaitResult(t, err, nil)
		if got := time.Since(start); reports < 2 || got != rolloutMonitor {
			t.Fatalf("ready after %v and %d reports, want %v", got, reports, rolloutMonitor)
		}
	})
}

func TestHandoffStartReportsOnlyItsServices(t *testing.T) {
	stream := func(t *testing.T, f *startFixture) []string {
		t.Helper()
		op, err := f.ctrl.Store.OperationForRequest(context.Background(), "start")
		if err != nil || op.Kind != handoffStartKind {
			t.Fatalf("operation %+v: %v", op, err)
		}
		return progressStream(t, f.ctrl.Store, op.ID)
	}
	t.Run("named services", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.docker.local = map[string]bool{dbPin: true, workerPin: true}
		f.runner.mu.Lock()
		f.runner.ps = []string{psRunning + "\n" + psWorker + "\n" + `{"ID":"old-1","Service":"old","State":"exited","ExitCode":1}`}
		f.runner.mu.Unlock()
		if failed := f.start("start", startPins); failed != "" {
			t.Fatalf("handoff start %s", failed)
		}
		want := []string{"accepted", startingStep, waitingStep, "database started", "worker started", "database ready", "worker ready", "succeeded"}
		if got := stream(t, f); !slices.Equal(got, want) {
			t.Fatalf("events\n%q\nwant\n%q", got, want)
		}
	})
	t.Run("no service", func(t *testing.T) {
		f := newStartFixture(t, false)
		if failed := f.start("start", map[string]string{}); failed != "" {
			t.Fatalf("handoff start %s", failed)
		}
		if got := stream(t, f); !slices.Equal(got, []string{"accepted", "succeeded"}) {
			t.Fatalf("events %q", got)
		}
	})
}
