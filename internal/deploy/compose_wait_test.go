package deploy

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func up(health string) composeObservation {
	return composeObservation{replica: api.Replica{State: "running", Health: health}}
}

func TestComposeVerdict(t *testing.T) {
	zero, three := 0, 3
	finished := composeObservation{replica: api.Replica{State: "exited", ExitCode: &zero}}
	tests := []struct {
		name     string
		services map[string][]composeObservation
		ready    bool
		pending  string
		failure  reason.Reason
	}{
		{"no containers", nil, true, "", reason.Reason{}},
		{"running without a health check", map[string][]composeObservation{"web": {up("none")}}, true, "", reason.Reason{}},
		{"running and healthy", map[string][]composeObservation{"web": {up("healthy")}}, true, "", reason.Reason{}},
		{"a finished one-shot", map[string][]composeObservation{"job": {finished}, "web": {up("healthy")}}, true, "", reason.Reason{}},
		{"still starting", map[string][]composeObservation{"web": {up("starting")}}, false, "web", reason.Reason{}},
		{"created", map[string][]composeObservation{"web": {{replica: api.Replica{State: "created"}}}}, false, "web", reason.Reason{}},
		{"exit code unknown", map[string][]composeObservation{"job": {{incomplete: true}}}, false, "", reason.Reason{}},
		{"failure wins over incomplete", map[string][]composeObservation{"job": {{incomplete: true}}, "z": {{failure: reason.ComposeServiceExited("z", 3)}}}, false, "", reason.ComposeServiceExited("z", 3)},
		{"failure wins over pending", map[string][]composeObservation{"a": {up("starting")}, "z": {{failure: reason.ComposeServiceExited("z", 2)}}}, false, "", reason.ComposeServiceExited("z", 2)},
		{"first pending by name", map[string][]composeObservation{"b": {up("starting")}, "a": {up("starting")}}, false, "a", reason.Reason{}},
		{"first failure by name", map[string][]composeObservation{"z": {{failure: reason.ComposeServiceUnhealthy("z")}}, "a": {{failure: reason.ComposeServiceExited("a", 3)}}}, false, "", reason.ComposeServiceExited("a", 3)},
		{"one of two replicas pending", map[string][]composeObservation{"web": {up("healthy"), up("starting")}}, false, "web", reason.Reason{}},
	}
	for _, tt := range tests {
		ready, pending, failure := composeVerdict(tt.services)
		if ready != tt.ready || pending != tt.pending {
			t.Errorf("%s: ready %v pending %q, want %v %q", tt.name, ready, pending, tt.ready, tt.pending)
		}
		if failure != tt.failure {
			t.Errorf("%s: failure %v, want %v", tt.name, failure, tt.failure)
		}
	}
	for _, tt := range []struct {
		name, psCode string
		inspectCode  *int
		want         error
	}{
		{"both exit codes missing", "", nil, errComposeUp},
		{"null exit codes", `,"ExitCode":null`, nil, errComposeUp},
		{"inspect supplies zero", "", &zero, nil},
		{"inspect supplies failure", "", &three, reason.ComposeServiceExited("worker", 3)},
		{"stale zero does not fill a missing result", `,"ExitCode":0`, nil, errComposeUp},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ps := `{"ID":"` + workerID + `","Service":"worker","State":"exited"` + tt.psCode + `}`
				docker := &composeWaitDocker{composeDocker: newComposeDocker(), inspect: func(id string) (engine.ContainerSnapshot, error) {
					return engine.ContainerSnapshot{ID: id, State: "exited", ExitCode: tt.inspectCode, RestartCount: &zero}, nil
				}}
				c := Controller{Compose: &fakeCompose{ps: []string{ps}}, Engine: docker, Hosts: hostOf(docker), rolloutHold: zeroTestRolloutHold()}
				checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), time.Now(), time.Now().Add(time.Second), time.Second), tt.want)
			})
		})
	}
}

const (
	psBad  = `{"ID":"bad","ExitCode":3,"Health":"","Service":"bad","State":"exited","Status":"Exited (3) 3 seconds ago"}`
	psJob  = `{"ID":"job","ExitCode":0,"Health":"","Service":"job","State":"exited","Status":"Exited (0) 3 seconds ago"}`
	psWeb  = `{"ID":"web","ExitCode":0,"Health":"healthy","Service":"web","State":"running","Status":"Up 3 seconds (healthy)"}`
	psWeb0 = `{"ID":"web-starting","ExitCode":0,"Health":"starting","Service":"web","State":"running","Status":"Up 1 second (health: starting)"}`
	psWebU = `{"ID":"web-unhealthy","ExitCode":0,"Health":"unhealthy","Service":"web","State":"running","Status":"Up 5 seconds (unhealthy)"}`
)

func TestParseComposePS(t *testing.T) {
	check := func(name string, got map[string][]api.Replica) {
		t.Helper()
		if len(got) != 3 || len(got["bad"]) != 1 || len(got["job"]) != 1 || len(got["web"]) != 1 {
			t.Fatalf("%s: %+v", name, got)
		}
		bad, job, web := got["bad"][0], got["job"][0], got["web"][0]
		if bad.State != "exited" || bad.ExitCode == nil || *bad.ExitCode != 3 || bad.Health != "none" {
			t.Errorf("%s: bad %+v", name, bad)
		}
		if !job.FinishedOneShot() {
			t.Errorf("%s: job %+v is not a finished one-shot", name, job)
		}
		if web.State != "running" || web.Health != "healthy" || web.ExitCode != nil {
			t.Errorf("%s: web %+v", name, web)
		}
	}
	got, err := parseComposePS([]byte(psBad + "\n" + psJob + "\n" + psWeb + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	check("lines", got)
	got, err = parseComposePS([]byte("[" + psBad + "," + psJob + "," + psWeb + "]"))
	if err != nil {
		t.Fatal(err)
	}
	check("array", got)
	for _, blank := range []string{"", "\n", "  \n\n"} {
		if got, err = parseComposePS([]byte(blank)); err != nil || len(got) != 0 {
			t.Errorf("blank %q: %v %v", blank, got, err)
		}
	}
	for _, bad := range []string{"not json", psWeb + "\nnot json", `{"State":"running"}`, `[{"State":"running"}]`} {
		if _, err = parseComposePS([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	zero, three := 0, 3
	for _, tt := range []struct {
		name, field string
		want        *int
	}{
		{"omitted", "", nil},
		{"null", `,"ExitCode":null`, nil},
		{"zero", `,"ExitCode":0`, &zero},
		{"three", `,"ExitCode":3`, &three},
	} {
		row := `{"ID":"` + workerID + `","Service":"job","State":"exited"` + tt.field + `}`
		for name, input := range map[string]string{"lines": row + "\n", "array": "[" + row + "]"} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				got, err := parseComposePS([]byte(input))
				if err != nil || len(got["job"]) != 1 {
					t.Fatalf("got %+v, %v", got, err)
				}
				r := got["job"][0]
				if r.ExitCode == nil && tt.want != nil || r.ExitCode != nil && (tt.want == nil || *r.ExitCode != *tt.want) {
					t.Errorf("unexpected exit code in %+v", r)
				}
				if r.ContainerID != workerID {
					t.Errorf("container ID %q, want %q", r.ContainerID, workerID)
				}
			})
		}
	}
}

// composeOutcome deploys composeFileOne with the polls of ps the test gives and returns the finished operation.
func composeOutcome(t *testing.T, runner *fakeCompose) (*Controller, string, string) {
	t.Helper()
	return composeOutcomeWithStore(t, runner, openStore(t))
}

func composeOutcomeWithStore(t *testing.T, runner *fakeCompose, s *state.Store) (*Controller, string, string) {
	t.Helper()
	c, s := composeControllerWithStore(t, runner, newComposeDocker(), s)
	op, _, err := admit(t, c, context.Background(), Actor{ID: "ci"}, composeReq("wait", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State == "succeeded" {
		if _, err := s.Applied(context.Background(), "db"); err != nil {
			t.Fatalf("no release recorded: %v", err)
		}
	}
	return c, got.State, got.Err
}

func TestComposeDeploySucceedsWithFinishedOneShot(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{psJob + "\n" + psWeb}}
	_, state, err := composeOutcome(t, runner)
	if state != "succeeded" {
		t.Fatalf("deploy %s: %s", state, err)
	}
	if got := strings.Join(runner.upArgs, " "); got != "up -d --remove-orphans" {
		t.Fatalf("up args %q", got)
	}
	if runner.psRuns() == 0 {
		t.Fatal("no ps poll judged the containers")
	}
}

func TestComposeDeployFailsWhenOneShotFails(t *testing.T) {
	for _, tt := range []struct{ name, row, want string }{
		{"exited", `{"ID":"job","ExitCode":1,"Service":"job","State":"exited"}`, "service job exited with code 1"},
		{"dead", `{"ID":"job","Service":"job","State":"dead"}`, "service job exited with code -1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{tt.row + "\n" + psWeb}}
			c, state, err := composeOutcome(t, runner)
			if state != "failed" || err != tt.want {
				t.Fatalf("deploy %s: %q, want %q", state, err, tt.want)
			}
			if rel, e := c.Store.Applied(context.Background(), "db"); e == nil {
				t.Fatalf("release recorded for a failed deploy: %+v", rel)
			}
		})
	}
}

func TestComposeDeployFailsWhenUnhealthy(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{psWebU}}
	_, state, err := composeOutcome(t, runner)
	if state != "failed" || err != "service web is unhealthy" {
		t.Fatalf("deploy %s: %q", state, err)
	}
}

func TestComposeDeployReadsAgainBeforeCallingAProjectReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const jobRunning = `{"ID":"job-running","ExitCode":0,"Health":"","Service":"job","State":"running"}`
		const jobFailed = `{"ID":"job-running","ExitCode":3,"Health":"","Service":"job","State":"exited"}`
		runner := &fakeCompose{ps: []string{jobRunning + "\n" + psWeb, jobFailed + "\n" + psWeb}}
		engine1 := newComposeDocker()
		c := Controller{Compose: runner, Engine: engine1, Hosts: hostOf(engine1)}
		checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), time.Now(), time.Now().Add(time.Minute), time.Minute),
			reason.ComposeServiceExited("job", 3))
	})
}

func TestComposeDeployWaitsForStartingService(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{psWeb0, psWeb}}
	_, state, err := composeOutcome(t, runner)
	if state != "succeeded" {
		t.Fatalf("deploy %s: %s", state, err)
	}
	if n := runner.psRuns(); n < 2 {
		t.Fatalf("%d ps polls, want at least 2", n)
	}
}

func TestComposeDeployTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engine2 := newComposeDocker()
		c := Controller{Compose: &fakeCompose{ps: []string{psWeb0}}, Engine: engine2, Hosts: hostOf(engine2)}
		start := time.Now()
		checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), start, start.Add(time.Second), time.Second),
			reason.ComposeServiceNotReady("web", 1))
		if took := time.Since(start); took != time.Second {
			t.Fatalf("the wait took %v for a 1s budget", took)
		}
	})
}

func TestComposeDeployRetriesAPSThatFails(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{psWeb}, psFails: 2}
	_, state, err := composeOutcomeWithStore(t, runner, openDurableStore(t))
	if state != "succeeded" || runner.psRuns() <= runner.psFails {
		t.Fatalf("deploy %s: %q after %d polls", state, err, runner.psRuns())
	}
}

func TestComposeDeployFailsWhenPSFailsUntilTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := Controller{Compose: &fakeCompose{ps: []string{psWeb}, psFails: 1 << 30}}
		checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), time.Now(), time.Now().Add(time.Second), time.Second), errComposeUp)
	})
}

func TestComposeDeployFailsWhenPSOutputIsGarbage(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{"not json"}}
	_, state, err := composeOutcome(t, runner)
	if state != "failed" || err != errComposeUp.Text() {
		t.Fatalf("deploy %s: %q", state, err)
	}
}

var composeHoldRefusal = reason.Fixed(reason.ComposeReadyHoldFailed)

func TestComposeWaitMessagesArePublic(t *testing.T) {
	for _, s := range []string{"service job exited with code 1", "service web exited with code -1", "service web is unhealthy", "service web not ready after 120s", "service a.b-c_1 not ready after 1s", composeHoldRefusal.Text(), "service worker restarted (last exit code unavailable)"} {
		if !PublicMessage(s) {
			t.Errorf("%q is not public", s)
		}
	}
	for _, s := range []string{"service web exited with code 1234", "service web not ready after s", "service web is unhealthy; rm -rf", "service  is unhealthy",
		"service worker restarted (last exit code unavailable) detail", "service -worker restarted (last exit code unavailable)"} {
		if PublicMessage(s) {
			t.Errorf("%q is public", s)
		}
	}
}

const (
	workerID           = "bd1d07291e78b59bc4ebd04a5b7059c3c394111ed8f6022c35b2efef27aa70a6"
	psWorker           = `{"ID":"` + workerID + `","Service":"worker","State":"running"}`
	psWorkerFailed     = `{"ID":"` + workerID + `","Service":"worker","State":"exited","ExitCode":3}`
	psWorkerRestarting = `{"ID":"` + workerID + `","Service":"worker","State":"restarting","ExitCode":0}`
)

type composeWaitDocker struct {
	*composeDocker
	inspect func(string) (engine.ContainerSnapshot, error)
	history func(string, time.Time, time.Time) (int, bool, error)
}

func (d *composeWaitDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	return d.inspect(id)
}

func (d *composeWaitDocker) LastContainerExitCode(_ context.Context, id string, since, until time.Time) (int, bool, error) {
	if d.history == nil {
		return 0, false, errors.New("history unavailable")
	}
	return d.history(id, since, until)
}

func TestComposeFinalInspectSeesOrdinaryExit(t *testing.T) {
	for _, tt := range []struct{ name, ps string }{
		{"inspect sees exit at boundary", psWorker},
		{"ps exit survives newer running state", psWorkerFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				zero, three := 0, 3
				start := time.Now()
				docker := &composeWaitDocker{composeDocker: newComposeDocker(), inspect: func(id string) (engine.ContainerSnapshot, error) {
					if id != workerID {
						t.Errorf("inspecting %q, want %q", id, workerID)
					}
					if tt.ps == psWorker && time.Since(start) >= rolloutMonitor {
						return engine.ContainerSnapshot{ID: id, State: "exited", RestartCount: &zero, ExitCode: &three}, nil
					}
					return engine.ContainerSnapshot{ID: id, State: "running", Running: true, Health: "none", RestartCount: &zero}, nil
				}}
				c := Controller{Compose: &fakeCompose{ps: []string{tt.ps}}, Engine: docker, Hosts: hostOf(docker)}
				checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), start, start.Add(time.Minute), time.Minute),
					reason.ComposeServiceExited("worker", 3))
				wantElapsed := time.Duration(0)
				if tt.ps == psWorker {
					wantElapsed = rolloutMonitor
				}
				if got := time.Since(start); got != wantElapsed {
					t.Errorf("verdict after %v, want %v", got, wantElapsed)
				}
			})
		})
	}
}

func TestComposeConfirmationChecksQueuedProjectEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const siblingID = "other-worker-replica"
		// Replicas of one service are inspected in ps order, so the worker has already read as running when the die event arrives.
		const sibling = `{"ID":"` + siblingID + `","Service":"worker","State":"running"}`
		runner := &fakeCompose{config: configOne, hashes: hashOne, ps: []string{psWorker + "\n" + sibling}}
		c, store := composeController(t, runner, newComposeDocker())
		c.rolloutHold = nil
		paceWith(t, time.Hour, time.Hour, 0)
		docker := &evComposeDocker{composeDocker: newComposeDocker(), events: make(chan engine.Event, 2)}
		c.Engine = docker
		c.Hosts = hostOf(docker)
		req := composeReq("confirmation-event", composeFileOne, composeApp(false))
		project := req.Manifest.ComposeProject(c.Environment, req.App)
		var firstReady, diedAt time.Time
		docker.inspect = func(id string) (engine.ContainerSnapshot, error) {
			snapshot := runningComposeSnapshot(id)
			if id == workerID {
				if firstReady.IsZero() {
					firstReady = time.Now()
				}
				if !diedAt.IsZero() {
					code := 3
					snapshot.State, snapshot.Running, snapshot.ExitCode = "exited", false, &code
				}
			} else if id == siblingID && time.Since(firstReady) == rolloutMonitor && diedAt.IsZero() {
				event := engine.Event{Type: "container", Action: "die", ID: workerID, Time: time.Now(),
					Attributes: map[string]string{"com.docker.compose.project": project, "exitCode": "3"}}
				if match := docker.matcher(); match == nil || !match(event) {
					t.Fatal("the wait ignores a die event of its project")
				}
				diedAt = event.Time
				docker.events <- event
				docker.events <- event
			}
			return snapshot, nil
		}

		ctx, actor := t.Context(), Actor{ID: "ci"}
		op, _, err := store.Admit(ctx, state.Admission{RequestID: req.RequestID, ActorID: actor.ID, Kind: "deploy", App: req.App, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		out := c.runCompose(ctx, op, actor, req, false)
		if err := store.Finish(ctx, op.ID, out); err != nil {
			t.Fatal(err)
		}
		if diedAt.IsZero() {
			t.Fatal("the worker did not die during the confirmation poll")
		}
		if out.State != "failed" || out.Public.Category().Text() != "service worker exited with code 3" {
			t.Errorf("deploy %s: %q, want failure with service worker exited with code 3", out.State, out.Public.Category().Text())
		}
		if releases, err := store.History(ctx, req.App); err != nil || len(releases) != 0 {
			t.Errorf("recorded %d releases, want none (history error: %v)", len(releases), err)
		}
		if len(docker.events) != 0 || time.Since(diedAt) != 0 {
			t.Errorf("confirmation left %d queued events and returned %v after the worker died", len(docker.events), time.Since(diedAt))
		}
	})
}

func TestComposeRestartingFailsOnFirstPoll(t *testing.T) {
	zero, three := 0, 3
	for _, tt := range []struct {
		name, ps, state string
		code            *int
		history         bool
		want            reason.Reason
	}{
		{"known code", psWorkerRestarting, "restarting", &three, false, reason.ComposeServiceExited("worker", 3)},
		{"known zero", psWorkerRestarting, "restarting", &zero, false, reason.ComposeServiceExited("worker", 0)},
		{"omitted inspect code", psWorkerRestarting, "restarting", nil, true, reason.ComposeServiceExited("worker", 17)},
		{"null inspect code", psWorker, "restarting", nil, true, reason.ComposeServiceExited("worker", 17)},
		{"running after ps saw restarting", psWorkerRestarting, "running", &zero, true, reason.ComposeServiceExited("worker", 17)},
		{"unavailable history", psWorkerRestarting, "restarting", nil, false, reason.ComposeServiceRestarted("worker")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				upStarted := start.Add(-time.Second)
				historyCalls := 0
				docker := &composeWaitDocker{composeDocker: newComposeDocker(), inspect: func(id string) (engine.ContainerSnapshot, error) {
					return engine.ContainerSnapshot{ID: id, State: tt.state, Running: true, Health: "none", ExitCode: tt.code, RestartCount: &zero}, nil
				}, history: func(id string, since, until time.Time) (int, bool, error) {
					historyCalls++
					if id != workerID || !since.Equal(upStarted) || !until.Equal(start) {
						t.Errorf("history request for %q from %v to %v, want worker and current up window", id, since, until)
					}
					if tt.history {
						return 17, true, nil
					}
					return 0, false, errors.New("history unavailable")
				}}
				runner := &fakeCompose{ps: []string{tt.ps}}
				c := Controller{Compose: runner, Engine: docker, Hosts: hostOf(docker)}
				checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), upStarted, upStarted.Add(time.Minute), time.Minute), tt.want)
				if elapsed, polls := time.Since(start), runner.psRuns(); elapsed != 0 || polls != 1 {
					t.Errorf("restart verdict after %v and %d polls, want one immediate poll", elapsed, polls)
				}
				wantCalls := 0
				if tt.code == nil || tt.state == "running" {
					wantCalls = 1
				}
				if historyCalls != wantCalls {
					t.Errorf("history queried %d times, want %d", historyCalls, wantCalls)
				}
			})
		})
	}
}

func TestComposeRestartSinceUp(t *testing.T) {
	for _, tt := range []struct {
		name          string
		state         string
		start, finish time.Duration
		want          error
		wantHistory   bool
	}{
		{"running after restart", "running", 2 * time.Second, time.Second, reason.ComposeServiceExited("worker", 17), true},
		{"retained running container", "running", -time.Second, -2 * time.Second, nil, false},
		{"retained exit after up", "exited", -time.Second, time.Second, nil, false},
		{"exited after restart", "exited", time.Second, 2 * time.Second, reason.ComposeServiceExited("worker", 0), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				upStarted := start.Add(-3 * time.Second)
				zero, two := 0, 2
				finished := upStarted.Add(tt.finish)
				historyCalled := false
				docker := &composeWaitDocker{composeDocker: newComposeDocker(), inspect: func(id string) (engine.ContainerSnapshot, error) {
					return engine.ContainerSnapshot{ID: id, State: tt.state, Running: tt.state == "running", Health: "none", ExitCode: &zero,
						RestartCount: &two, StartedAt: upStarted.Add(tt.start).Format(time.RFC3339Nano), FinishedAt: &finished}, nil
				}, history: func(id string, since, until time.Time) (int, bool, error) {
					historyCalled = true
					if !since.Equal(upStarted) || !until.Equal(start) {
						t.Errorf("history from %v to %v, want %v to %v", since, until, upStarted, start)
					}
					code, found := map[string]int{workerID: 17, "other-worker-replica": 42}[id]
					return code, found, nil
				}}
				c := Controller{Compose: &fakeCompose{ps: []string{psWorker}}, Engine: docker, Hosts: hostOf(docker)}
				checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), upStarted, upStarted.Add(time.Minute), time.Minute), tt.want)
				if historyCalled != tt.wantHistory {
					t.Errorf("history queried: %v, want %v", historyCalled, tt.wantHistory)
				}
			})
		})
	}
}

func TestComposeIncompleteRestartObservation(t *testing.T) {
	t.Run("unavailable inspect restarts hold", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			paceWith(t, time.Second, time.Hour, 0)
			zero := 0
			start := time.Now()
			docker := &composeWaitDocker{composeDocker: newComposeDocker(), inspect: func(id string) (engine.ContainerSnapshot, error) {
				if time.Since(start) == time.Second {
					return engine.ContainerSnapshot{}, errors.New("inspect unavailable")
				}
				return engine.ContainerSnapshot{ID: id, State: "running", Running: true, Health: "none", RestartCount: &zero}, nil
			}}
			c := Controller{Compose: &fakeCompose{ps: []string{psWorker}}, Engine: docker, Hosts: hostOf(docker)}
			checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), start, start.Add(time.Minute), time.Minute), nil)
			if got, want := time.Since(start), rolloutMonitor+2*time.Second; got != want {
				t.Errorf("confirmed readiness after %v, want %v after inspect gap", got, want)
			}
		})
	})
	t.Run("sibling failure wins", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			docker := &composeWaitDocker{composeDocker: newComposeDocker(), inspect: func(string) (engine.ContainerSnapshot, error) {
				return engine.ContainerSnapshot{}, errors.New("inspect unavailable")
			}}
			const siblingFailed = `{"ID":"sibling","Service":"z","State":"exited","ExitCode":3}`
			c := Controller{Compose: &fakeCompose{ps: []string{psWorker + "\n" + siblingFailed}}, Engine: docker, Hosts: hostOf(docker)}
			checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), time.Now(), time.Now().Add(time.Minute), time.Minute),
				reason.ComposeServiceExited("z", 3))
		})
	})
}

func TestProjectEventsMatchContainersOfTheProject(t *testing.T) {
	match := projectEvents("shop-db")
	mine := engine.Event{Type: "container", Action: "die", Attributes: map[string]string{"com.docker.compose.project": "shop-db"}}
	other := engine.Event{Type: "container", Action: "die", Attributes: map[string]string{"com.docker.compose.project": "other"}}
	resync := engine.Event{Type: engine.ResyncType, Action: engine.ResyncAction}
	if !match(mine) || !match(resync) || match(other) || match(engine.Event{Type: "container", Action: "die"}) {
		t.Fatal("the project match is wrong")
	}
}

func TestServiceEventsMatchTheServiceByIDOrLabel(t *testing.T) {
	match := serviceEvents("s1")
	byLabel := engine.Event{Type: "container", Attributes: map[string]string{"com.docker.swarm.service.id": "s1"}}
	byID := engine.Event{Type: "service", ID: "s1"}
	if !match(byLabel) || !match(byID) || match(engine.Event{Type: "service", ID: "s2"}) || match(engine.Event{Type: "container", ID: "s1"}) {
		t.Fatal("the service match is wrong")
	}
}

// evComposeDocker is a Compose engine that also hears Docker's events, with the feed driven by the test.
type evComposeDocker struct {
	*composeDocker
	events  chan engine.Event
	mu      sync.Mutex
	match   func(engine.Event) bool
	inspect func(string) (engine.ContainerSnapshot, error)
}

func (e *evComposeDocker) InspectContainer(ctx context.Context, id string) (engine.ContainerSnapshot, error) {
	if e.inspect != nil {
		return e.inspect(id)
	}
	return e.composeDocker.InspectContainer(ctx, id)
}

func (e *evComposeDocker) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	e.mu.Lock()
	e.match = match
	e.mu.Unlock()
	return e.events, func() {}
}

func (e *evComposeDocker) EventsLive() bool { return true }

func (e *evComposeDocker) matcher() func(engine.Event) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.match
}

func startComposeWait(t *testing.T, runner *fakeCompose, hold *time.Duration) (*evComposeDocker, chan error) {
	t.Helper()
	// Outside the confirmation boundary, the live feed is the only way to prompt another poll within the budget.
	paceWith(t, 500*time.Millisecond, time.Hour, 0)
	docker := &evComposeDocker{composeDocker: newComposeDocker(), events: make(chan engine.Event, 4)}
	c := Controller{Engine: docker, Hosts: hostOf(docker), Compose: runner, rolloutHold: hold}
	dir, upStarted := t.TempDir(), time.Now()
	deadline := upStarted.Add(time.Minute)
	done := goWait(t, t.Context(), func(ctx context.Context) error {
		return c.waitCompose(ctx, "shop-db", dir, upStarted, deadline, time.Minute)
	})
	synctest.Wait()
	return docker, done
}

// A handoff's wait hears only its named services: an unnamed service that sends an event during every ready poll would
// otherwise void each ready result until the deadline. The resync still wakes it, and an ordinary wait still hears the
// whole project (review S4-F10).
func TestHandoffWaitIgnoresEventsOfUnnamedServices(t *testing.T) {
	event := func(project, service string) engine.Event {
		return engine.Event{Type: "container", Action: "health_status", Attributes: map[string]string{"com.docker.compose.project": project, "com.docker.compose.service": service}}
	}
	named := waitEvents("shop-db", []string{"database"})
	if !named(event("shop-db", "database")) || named(event("shop-db", "old")) || named(event("other", "database")) || !named(engine.Event{Type: engine.ResyncType, Action: engine.ResyncAction}) {
		t.Fatal("the handoff wait's event match is wrong")
	}
	if all := waitEvents("shop-db", nil); !all(event("shop-db", "old")) || all(event("other", "old")) {
		t.Fatal("the ordinary wait's event match is wrong")
	}
	synctest.Test(t, func(t *testing.T) {
		paceWith(t, 500*time.Millisecond, time.Hour, 0)
		docker := &evComposeDocker{composeDocker: newComposeDocker(), events: make(chan engine.Event, 4)}
		runner := &fakeCompose{ps: []string{psRunning}}
		// After each of the first 20 polls, the retained service old reports its health, as Docker sends what the wait
		// listens to. A wait that hears it voids each ready poll and polls again at once, in the same fake instant, so the
		// events stop after 20 polls rather than spin the test forever; the poll count shows the regression.
		runner.onPS = func(_ context.Context, poll int) error {
			if match := docker.matcher(); poll <= 20 && match != nil && match(event("shop-db", "old")) {
				select {
				case docker.events <- event("shop-db", "old"):
				default:
				}
			}
			return nil
		}
		c := Controller{Engine: docker, Hosts: hostOf(docker), Compose: runner, rolloutHold: zeroTestRolloutHold()}
		upStarted := time.Now()
		dir := t.TempDir() // on the test goroutine: the worker below never calls t.Fatal (review S4-F14)
		done := goWait(t, t.Context(), func(ctx context.Context) error {
			return c.waitComposeServices(ctx, "shop-db", dir, []string{"database"}, upStarted, upStarted.Add(time.Minute), time.Minute)
		})
		select {
		case err := <-done:
			checkComposeWaitResult(t, err, nil)
		case <-time.After(2 * time.Minute):
			t.Fatal("the wait did not end") // failure only, in fake time
		}
		if polls := runner.psRuns(); polls != 1 {
			t.Fatalf("the wait polled %d times, want its first ready poll to end it", polls)
		}
	})
}

func sendComposeHealth(t *testing.T, docker *evComposeDocker) {
	t.Helper()
	ev := engine.Event{Type: "container", Action: "health_status", Attributes: map[string]string{"com.docker.compose.project": "shop-db"}}
	if match := docker.matcher(); match == nil || !match(ev) {
		t.Fatal("the wait ignores a health event of its project")
	}
	docker.events <- ev
	synctest.Wait()
}

func checkComposeWaitResult(t *testing.T, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("wait returned %v, want %v", got, want)
	}
}

func requireComposeWaitResult(t *testing.T, done <-chan error, want error) {
	t.Helper()
	select {
	case err := <-done:
		checkComposeWaitResult(t, err, want)
	default:
		t.Fatalf("the wait has not returned, want %v", want)
	}
}

func requireComposeWaiting(t *testing.T, done <-chan error, when string) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("wait returned %v %s", err, when)
	default:
	}
}

func TestComposeWaitEndsAtAHealthEventOfTheProject(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runner := &fakeCompose{ps: []string{psWeb0, psWeb}}
		docker, done := startComposeWait(t, runner, zeroTestRolloutHold())
		requireComposeWaiting(t, done, "while the service was starting")
		sendComposeHealth(t, docker)
		requireComposeWaitResult(t, done, nil)
	})
}

type composeObservationAt struct {
	at    time.Time
	polls int
	ended bool
	err   error
}

// observeComposeAfter records the worker state at a virtual boundary.
func observeComposeAfter(t *testing.T, runner *fakeCompose, done <-chan error, delay time.Duration) composeObservationAt {
	t.Helper()
	observed := make(chan composeObservationAt, 1)
	time.AfterFunc(delay, func() {
		state := composeObservationAt{at: time.Now(), polls: runner.psRuns()}
		select {
		case state.err = <-done:
			state.ended = true
		default:
		}
		observed <- state
	})
	select {
	case value := <-observed:
		return value
	case <-time.After(testWait):
		t.Fatal("boundary observation did not occur")
	}
	return composeObservationAt{}
}

func TestComposeRequiresFullReadyHold(t *testing.T) {
	t.Run("event before boundary", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			runner := &fakeCompose{ps: []string{psWeb}}
			start := time.Now()
			docker, done := startComposeWait(t, runner, nil)
			requireComposeWaiting(t, done, "before the readiness hold ended")
			polls := runner.psRuns()
			<-time.After(2 * time.Second)
			sendComposeHealth(t, docker)
			if runner.psRuns() <= polls {
				t.Fatal("the event did not wake a poll during the hold")
			}
			before := observeComposeAfter(t, runner, done, rolloutMonitor-2*time.Second-time.Millisecond)
			if before.ended {
				t.Fatalf("wait returned %v before the readiness hold ended", before.err)
			}
			if elapsed := before.at.Sub(start); elapsed != rolloutMonitor-time.Millisecond {
				t.Fatalf("observation at %v", elapsed)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(testWait):
				t.Fatal("wait did not finish")
			}
			if elapsed := time.Since(start); elapsed != rolloutMonitor {
				t.Fatalf("hold ended after %v", elapsed)
			}
			if runner.psRuns() <= before.polls {
				t.Fatal("the hold ended without a fresh poll")
			}
		})
	})
	t.Run("read crossing boundary", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			started := make(chan struct{}, 1)
			var releaseOnce sync.Once
			runner := &fakeCompose{onPS: func(ctx context.Context, poll int) error {
				if poll == 2 {
					started <- struct{}{}
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			}}
			docker, done := startComposeWait(t, runner, nil)
			t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
			ev := engine.Event{Type: "container", Action: "health_status", Attributes: map[string]string{"com.docker.compose.project": "shop-db"}}
			time.AfterFunc(rolloutMonitor-time.Second, func() { docker.events <- ev })
			select {
			case <-started:
			case <-time.After(testWait):
				t.Fatal("second poll did not start")
			}
			time.AfterFunc(2*time.Second, func() { releaseOnce.Do(func() { close(release) }) })
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(testWait):
				t.Fatal("wait did not finish")
			}
			if runner.psRuns() <= 2 {
				t.Fatal("a poll begun before the boundary confirmed readiness when it finished afterward")
			}
		})
	})
}

func TestComposeReadyHoldRestartsAfterGap(t *testing.T) {
	for _, tt := range []struct {
		name string
		gap  string
		err  error
	}{
		{name: "pending service", gap: psWeb0},
		{name: "transient ps error", gap: psWeb, err: errors.New("compose could not run")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gapObserved := make(chan struct{}, 1)
				runner := &fakeCompose{ps: []string{psWeb, psWeb, tt.gap, psWeb}, onPS: func(_ context.Context, poll int) error {
					if poll == 3 {
						gapObserved <- struct{}{}
						return tt.err
					}
					return nil
				}}
				docker, done := startComposeWait(t, runner, nil)
				sendComposeHealth(t, docker)
				ev := engine.Event{Type: "container", Action: "health_status", Attributes: map[string]string{"com.docker.compose.project": "shop-db"}}
				time.AfterFunc(2*time.Second, func() { docker.events <- ev })
				select {
				case <-gapObserved:
				case <-time.After(testWait):
					t.Fatal("gap poll did not start")
				}
				synctest.Wait()
				requireComposeWaiting(t, done, "after the gap interrupted the hold")
				sendComposeHealth(t, docker)
				recoveryStart := time.Now()
				polls := runner.psRuns()
				beforeOld := observeComposeAfter(t, runner, done, rolloutMonitor-time.Second)
				if beforeOld.ended {
					t.Fatalf("wait returned %v before the replacement hold ended", beforeOld.err)
				}
				if beforeOld.polls != polls {
					t.Fatal("the previous hold still scheduled a poll after the gap")
				}
				sendComposeHealth(t, docker)
				if runner.psRuns() <= polls {
					t.Fatal("the event did not wake a poll after recovery")
				}
				before := observeComposeAfter(t, runner, done, time.Second-time.Millisecond)
				if before.ended {
					t.Fatalf("wait returned %v before the replacement hold ended", before.err)
				}
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(testWait):
					t.Fatal("wait did not finish")
				}
				if elapsed := time.Since(recoveryStart); elapsed != rolloutMonitor {
					t.Fatalf("replacement hold ended after %v", elapsed)
				}
				if runner.psRuns() <= before.polls {
					t.Fatal("the replacement hold ended without a fresh poll")
				}
			})
		})
	}
}

func TestComposeExitDuringReadyHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const running = psWorker
		const failed = `{"ID":"` + workerID + `","Service":"worker","State":"exited","ExitCode":1}`
		runner := &fakeCompose{ps: []string{running, running, failed}}
		docker, done := startComposeWait(t, runner, nil)
		sendComposeHealth(t, docker)
		sendComposeHealth(t, docker)
		requireComposeWaitResult(t, done, reason.ComposeServiceExited("worker", 1))
	})
}

func TestComposeDeadlineCutsOffReadyHold(t *testing.T) {
	for _, tt := range []struct{ name, ps string }{{"ready project", psWeb}, {"empty project", ""}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				engine3 := newComposeDocker()
				c := Controller{Compose: &fakeCompose{ps: []string{tt.ps}}, Engine: engine3, Hosts: hostOf(engine3)}
				checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), time.Now(), time.Now().Add(time.Second), time.Second), composeHoldRefusal)
			})
		})
	}
	t.Run("up consumed budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			runner := &fakeCompose{}
			engine4 := newComposeDocker()
			c := Controller{Compose: runner, Engine: engine4, Hosts: hostOf(engine4)}
			checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), time.Now().Add(-time.Second), time.Now(), time.Second), errComposeUp)
			if runner.psRuns() != 0 {
				t.Fatal("started a readiness read after the budget was spent")
			}
		})
	})
	t.Run("late confirmation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			paceWith(t, time.Hour, time.Hour, 0)
			var readExpired bool
			var readAt time.Time
			deadline := time.Now().Add(rolloutMonitor + time.Second)
			runner := &fakeCompose{onPS: func(ctx context.Context, poll int) error {
				if poll == 2 {
					// Model a read that returns valid output despite the deadline passing in flight.
					<-ctx.Done()
					readExpired = ctx.Err() == context.DeadlineExceeded
					readAt = time.Now()
				}
				return nil
			}}
			engine5 := newComposeDocker()
			c := Controller{Compose: runner, Engine: engine5, Hosts: hostOf(engine5)}
			checkComposeWaitResult(t, c.waitCompose(t.Context(), "shop-db", t.TempDir(), deadline.Add(-rolloutMonitor-time.Second), deadline, rolloutMonitor+time.Second), composeHoldRefusal)
			if !readExpired || !readAt.Equal(deadline) {
				t.Fatalf("confirmation read expired at %v, want %v", readAt, deadline)
			}
		})
	})
}
