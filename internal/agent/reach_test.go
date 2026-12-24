package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/monitor"
)

// reachHelper is a helper of the fake Docker whose published port is served by an httptest server that answers each probe
// with answer, and records the probes it got.
type reachHelper struct {
	*helperManager
	docker *hfDocker
	clock  *hfClock
	mu     sync.Mutex
	probes []monitor.HelperProbe
	answer map[string]any
}

func newReachHelper(t *testing.T) *reachHelper {
	t.Helper()
	r := &reachHelper{docker: newHfDocker(), clock: &hfClock{t: time.Unix(1_700_000_000, 0)}, answer: map[string]any{"ok": true, "detail": "connected"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var p monitor.HelperProbe
		if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		r.mu.Lock()
		r.probes = append(r.probes, p)
		answer := r.answer
		r.mu.Unlock()
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	r.helperManager = newHfHelper(r.docker, writeAgentBinary(t, "one"), r.clock)
	r.client = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}}
	return r
}

func TestReachStartsTheHelperAndProbesTheServicePort(t *testing.T) {
	r := newReachHelper(t)
	if err := r.Reach(context.Background(), "lab-net", "demo-api-web", 8080); err != nil {
		t.Fatal(err)
	}
	want := []monitor.HelperProbe{{Kind: monitor.KindTCP, Target: "demo-api-web:8080", TimeoutMS: 3000}}
	if !reflect.DeepEqual(r.probes, want) {
		t.Fatalf("probes %+v, want %+v", r.probes, want)
	}
	if c := r.docker.only(t); !c.running {
		t.Fatal("the helper is not running")
	}
}

func TestReachReportsAPortThatDoesNotAnswerAsNotAnswering(t *testing.T) {
	r := newReachHelper(t)
	r.answer = map[string]any{"ok": false, "detail": "connection refused"}
	err := r.Reach(context.Background(), "lab-net", "demo-api-web", 8080)
	if err == nil || errors.Is(err, deploy.ErrReachUnavailable) {
		t.Fatalf("err %v: want a plain error for a port that does not answer", err)
	}
}

func TestReachSaysWhenTheHelperCannotRun(t *testing.T) {
	r := newReachHelper(t)
	delete(r.docker.networks, "lab-net")
	err := r.Reach(context.Background(), "lab-net", "demo-api-web", 8080)
	if !errors.Is(err, deploy.ErrReachUnavailable) {
		t.Fatalf("err %v: want ErrReachUnavailable", err)
	}
	if len(r.probes) != 0 {
		t.Fatalf("probes %+v with no helper", r.probes)
	}
}

func TestReachIgnoresTheOneMinuteLimitOfTheMonitor(t *testing.T) {
	r := newReachHelper(t)
	ctx := context.Background()
	// The monitor just found no service probe and removed nothing; its next run is a minute away.
	if err := r.remove(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Reach(ctx, "lab-net", "demo-api-web", 8080); err != nil {
		t.Fatalf("a deploy right after a monitor run: %v", err)
	}
	if r.docker.createCount() != 1 {
		t.Fatalf("%d helpers created, want 1", r.docker.createCount())
	}
}

func TestTheHelperThatACheckStartedStaysForTheLeaseAndIsRemovedAfterIt(t *testing.T) {
	r := newReachHelper(t)
	w := &Monitoring{helper: r.helperManager}
	ctx := context.Background()
	if err := r.Reach(ctx, "lab-net", "demo-api-web", 8080); err != nil {
		t.Fatal(err)
	}
	// The monitor sees no service probe in the manifest. It leaves the helper while a deploy's check may still need it.
	r.clock.t = r.clock.t.Add(2 * time.Minute)
	w.maintainHelper(ctx, nil)
	if len(r.docker.containers) != 1 {
		t.Fatal("the helper was removed inside its lease")
	}
	r.clock.t = r.clock.t.Add(helperLease)
	w.maintainHelper(ctx, nil)
	if len(r.docker.containers) != 0 {
		t.Fatal("the helper stayed after its lease with no service probe")
	}
}

func TestACheckRenewsTheLeaseOfTheHelper(t *testing.T) {
	r := newReachHelper(t)
	ctx := context.Background()
	if err := r.Reach(ctx, "lab-net", "demo-api-web", 8080); err != nil {
		t.Fatal(err)
	}
	r.clock.t = r.clock.t.Add(helperLease - time.Minute)
	if err := r.Reach(ctx, "lab-net", "demo-api-web", 8080); err != nil {
		t.Fatal(err)
	}
	r.clock.t = r.clock.t.Add(helperLease - time.Minute)
	if err := r.remove(ctx); err != nil || len(r.docker.containers) != 1 {
		t.Fatalf("remove: %v, %d containers: the second check renewed the lease", err, len(r.docker.containers))
	}
	if r.docker.createCount() != 1 {
		t.Fatalf("%d helpers created, want 1", r.docker.createCount())
	}
}

// faultyDocker answers an inspect of the container, or of the image, with a server error.
type faultyDocker struct {
	*hfDocker
	container, image bool
}

func (f faultyDocker) InspectContainerDetail(ctx context.Context, ref string) (engine.ContainerDetail, error) {
	if f.container {
		return engine.ContainerDetail{}, &engine.StatusError{Code: http.StatusInternalServerError}
	}
	return f.hfDocker.InspectContainerDetail(ctx, ref)
}

func (f faultyDocker) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	if f.image {
		return engine.Image{}, &engine.StatusError{Code: http.StatusInternalServerError}
	}
	return f.hfDocker.InspectImage(ctx, ref)
}

// Running tells whether the next check keeps the helper that runs, as the check itself then shows, and only reads. What
// Docker cannot tell counts as running.
func TestRunningTellsWhetherTheNextCheckKeepsTheHelper(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// change alters the state after a check started the helper.
		change func(t *testing.T, r *reachHelper)
		want   bool
		fails  bool // the next check fails, so it shows nothing about the helper
	}{
		{"a helper that runs", func(*testing.T, *reachHelper) {}, true, false},
		{"its lease has ended", func(_ *testing.T, r *reachHelper) { r.clock.t = r.clock.t.Add(2 * helperLease) }, true, false},
		{"no helper", func(t *testing.T, r *reachHelper) {
			if err := r.removeForHandoff(ctx); err != nil {
				t.Fatal(err)
			}
		}, false, false},
		{"a stopped helper", func(t *testing.T, r *reachHelper) { r.docker.only(t).running = false }, false, false},
		{"a restarted agent, without the token", func(t *testing.T, r *reachHelper) { r.token, r.id, r.port = "", "", "" }, false, false},
		{"a helper that did not answer", func(t *testing.T, r *reachHelper) { _ = r.lost(ctx, "not answering") }, false, false},
		{"another agent binary, whose image is not there", func(t *testing.T, r *reachHelper) {
			exe := writeAgentBinary(t, "two")
			r.exe = func() (string, error) { return exe, nil }
		}, false, false},
		{"a replaced network", func(_ *testing.T, r *reachHelper) {
			r.docker.networks["lab-net"] = engine.Network{ID: "net-2", Name: "lab-net", Attachable: true}
		}, false, false},
		{"a network Docker does not show", func(_ *testing.T, r *reachHelper) { delete(r.docker.networks, "lab-net") }, true, true},
		{"an unreadable container", func(_ *testing.T, r *reachHelper) { r.host = faultyDocker{hfDocker: r.docker, container: true} }, true, true},
		{"an unreadable image", func(_ *testing.T, r *reachHelper) { r.host = faultyDocker{hfDocker: r.docker, image: true} }, true, true},
		{"no Docker", func(_ *testing.T, r *reachHelper) { r.host = nil }, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReachHelper(t)
			if err := r.Reach(ctx, "lab-net", "demo-api-web", 8080); err != nil {
				t.Fatal(err)
			}
			tc.change(t, r)
			r.docker.calls = nil
			token, lease := r.token, r.leaseUntil
			if got := (&Monitoring{helper: r.helperManager}).Running(ctx, "lab-net"); got != tc.want {
				t.Errorf("Running %t, want %t", got, tc.want)
			}
			for _, call := range r.docker.calls {
				if call != "InspectNetwork" && call != "InspectImage" && call != "InspectContainerDetail" {
					t.Errorf("Running called %s", call)
				}
			}
			if r.token != token || r.leaseUntil != lease {
				t.Error("Running changed the token or the lease")
			}
			err := r.Reach(ctx, "lab-net", "demo-api-web", 8080)
			if (err != nil) != tc.fails {
				t.Fatalf("the next check: %v", err)
			}
			if kept := r.docker.createCount() == 0; !tc.fails && kept != tc.want {
				t.Errorf("the next check kept the helper: %t, Running said %t", kept, tc.want)
			}
		})
	}
}

func TestGetProbesThePathOnTheHelper(t *testing.T) {
	r := newReachHelper(t)
	r.answer = map[string]any{"ok": true, "detail": "HTTP 204"}
	if err := r.Get(context.Background(), "lab-net", "demo-api-web", 8080, "/healthz", 204); err != nil {
		t.Fatal(err)
	}
	want := []monitor.HelperProbe{{Kind: monitor.KindHTTP, Target: "demo-api-web:8080", Path: "/healthz", Expect: []int{204}, TimeoutMS: 3000}}
	if !reflect.DeepEqual(r.probes, want) {
		t.Fatalf("probes %+v, want %+v", r.probes, want)
	}
}

func TestGetReportsTheStatusTheRoleAnswered(t *testing.T) {
	r := newReachHelper(t)
	r.answer = map[string]any{"ok": false, "detail": "HTTP 404"}
	err := r.Get(context.Background(), "lab-net", "demo-api-web", 8080, "/healthz", 200)
	var wrong *deploy.WrongStatus
	if !errors.As(err, &wrong) || wrong.Got != 404 {
		t.Fatalf("err %v: want WrongStatus 404", err)
	}
	r.answer = map[string]any{"ok": false, "detail": "connection refused"}
	err = r.Get(context.Background(), "lab-net", "demo-api-web", 8080, "/healthz", 200)
	if err == nil || errors.As(err, &wrong) || errors.Is(err, deploy.ErrReachUnavailable) {
		t.Fatalf("err %v: want a plain error for a port that does not answer", err)
	}
}

func TestGetSaysWhenTheHelperCannotRun(t *testing.T) {
	r := newReachHelper(t)
	delete(r.docker.networks, "lab-net")
	err := r.Get(context.Background(), "lab-net", "demo-api-web", 8080, "/healthz", 200)
	if !errors.Is(err, deploy.ErrReachUnavailable) {
		t.Fatalf("err %v: want ErrReachUnavailable", err)
	}
	if len(r.probes) != 0 {
		t.Fatalf("probes %+v with no helper", r.probes)
	}
}
