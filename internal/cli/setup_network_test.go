package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/setup"
)

type networkCheckHost struct {
	*joinFakeHost
	mu           sync.Mutex
	availability string
	availCode    int
	listenAddr   string
	listenCode   int
	dialCode     int
	dialCodes    []int
	dialRun      func(context.Context) (setup.Result, error)
	stopCode     int
	dialCalls    int
	stopCalls    int
	availCalls   int
	events       *[]string
	eventsMu     *sync.Mutex
}

func (h *networkCheckHost) logEvent(action string) {
	if h.events == nil {
		return
	}
	host := "box"
	if h.isManager {
		host = "mgr"
	}
	h.eventsMu.Lock()
	*h.events = append(*h.events, host+":"+action)
	h.eventsMu.Unlock()
}

func (h *networkCheckHost) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	var in []byte
	if stdin != nil {
		var err error
		in, err = io.ReadAll(stdin)
		if err != nil {
			return setup.Result{}, err
		}
	}
	switch {
	case strings.Contains(script, " agent swarm-join "):
		h.logEvent("swarm-join")
	case strings.Contains(script, " agent node-label"):
		h.logEvent("node-label")
	case strings.Contains(script, "docker node inspect -f '{{.Spec.Availability}}'"):
		h.mu.Lock()
		h.availCalls++
		avail, code := h.availability, h.availCode
		h.mu.Unlock()
		h.logEvent("availability")
		if code != 0 {
			return setup.Result{Code: code}, nil
		}
		if avail == "" {
			return setup.Result{Stdout: []byte("\n")}, nil
		}
		return setup.Result{Stdout: []byte(avail + "\n")}, nil
	case strings.Contains(script, " agent overlay-check listen "):
		h.mu.Lock()
		addr, code := h.listenAddr, h.listenCode
		h.mu.Unlock()
		h.logEvent("listen")
		if code != 0 {
			return setup.Result{Code: code}, nil
		}
		return setup.Result{Stdout: []byte(addr + "\n")}, nil
	case strings.Contains(script, " agent overlay-check dial "):
		h.mu.Lock()
		h.dialCalls++
		code := h.dialCode
		if len(h.dialCodes) > 0 {
			idx := min(h.dialCalls-1, len(h.dialCodes)-1)
			code = h.dialCodes[idx]
		}
		fn := h.dialRun
		h.mu.Unlock()
		_, after, _ := strings.Cut(script, " agent overlay-check dial ")
		h.logEvent("dial:" + strings.TrimSpace(after))
		if fn != nil {
			return fn(ctx)
		}
		return setup.Result{Code: code}, nil
	case strings.Contains(script, " agent overlay-check stop"):
		h.mu.Lock()
		h.stopCalls++
		code := h.stopCode
		h.mu.Unlock()
		h.logEvent("stop")
		return setup.Result{Code: code}, nil
	}
	return h.joinFakeHost.Run(ctx, script, bytes.NewReader(in))
}

func findStep(t *testing.T, report setupReport, name string) setup.StepResult {
	t.Helper()
	for _, s := range report.Steps {
		if s.Step == name {
			return s
		}
	}
	t.Fatalf("step %q not found in %+v", name, report.Steps)
	return setup.StepResult{}
}

func newNetworkCheckCluster(t *testing.T, member bool) (dir string, mgr, box *networkCheckHost, rec map[string]*recordingRunner, events *[]string) {
	t.Helper()
	const overlay = `servers:
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
  api1:
    ssh: ops@api1
    address: 172.31.250.11
`
	dir = writeClusterManifest(t, overlay)
	const nodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, nodeID)
	mgrBase := &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"}
	boxBase := &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: nodeID}
	if member {
		fake.managerNodes[nodeID] = map[string]string{"kedgr.server": "api1"}
		fake.nodeVersions[nodeID] = 3
		boxBase.base.probe = strings.ReplaceAll(boxBase.base.probe, "swarm=inactive false", "swarm=active false")
	}
	var ev []string
	var evMu sync.Mutex
	mgr = &networkCheckHost{joinFakeHost: mgrBase, availability: "active", listenAddr: "10.0.1.1", events: &ev, eventsMu: &evMu}
	box = &networkCheckHost{joinFakeHost: boxBase, listenAddr: "10.0.1.9", events: &ev, eventsMu: &evMu}
	rec = withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	return dir, mgr, box, rec, &ev
}

func TestJoinChecksTrafficRightAfterTheJoin(t *testing.T) {
	dir, _, _, rec, events := newNetworkCheckCluster(t, false)
	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	netStep := findStep(t, report, "network")
	if netStep.Status != setup.StatusOK || netStep.Detail != "p5net carries traffic to pg (encrypted)" {
		t.Fatalf("network step = %+v, want ok p5net carries traffic to pg (encrypted)", netStep)
	}
	wantOrder := []string{
		"box:swarm-join",
		"mgr:availability",
		"box:listen",
		"mgr:dial:'p5net' '10.0.1.9'",
		"box:stop",
		"mgr:node-label",
	}
	if strings.Join(*events, " -> ") != strings.Join(wantOrder, " -> ") {
		t.Fatalf("event order = %v\nwant          %v", *events, wantOrder)
	}
	// Every dial takes the lock on the agent's server first, and nothing else takes it.
	const lock = "/run/kedgr-overlay-check.lock"
	wantDial := "exec 9>" + lock + "\nflock 9 || exit 3\n'/usr/local/bin/kedgr' agent overlay-check dial 'p5net' '10.0.1.9'"
	for host, r := range rec {
		for _, sc := range r.scripts {
			switch {
			case strings.Contains(sc, " agent overlay-check dial "):
				if sc != wantDial {
					t.Errorf("%s dial script = %q, want %q", host, sc, wantDial)
				}
			case strings.Contains(sc, lock):
				t.Errorf("%s takes the dial's lock outside the dial: %q", host, sc)
			}
		}
	}
}

func TestJoinFailsWhenNoTrafficCrosses(t *testing.T) {
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	synctest.Test(t, func(t *testing.T) {
		dir, mgr, box, rec, _ := newNetworkCheckCluster(t, false)
		mgr.dialCode = 1

		start := time.Now()
		code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
		elapsed := time.Since(start)
		if code != 1 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		if elapsed != 30*time.Second {
			t.Fatalf("elapsed = %v, want 30s (overlayCheckTimeout)", elapsed)
		}
		var report setupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("decode report: %v\n%s", err, out)
		}
		last := report.Steps[len(report.Steps)-1]
		want := "no traffic crosses p5net between this server and pg: allow ESP (IP protocol 50) and 4789/udp between the servers; the server joined the Swarm but has no labels yet, so only roles without a server or labels can be placed on it"
		if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
			t.Fatalf("last step = %+v\nwant failed network %q", last, want)
		}
		if box.stopCalls != 1 {
			t.Errorf("stopCalls = %d, want 1", box.stopCalls)
		}
		if mgr.dialCalls < 2 {
			t.Errorf("dialCalls = %d, want polling across timeout", mgr.dialCalls)
		}
		for _, sc := range rec["ops@pg"].scripts {
			if strings.Contains(sc, " agent node-label") {
				t.Fatalf("node-label script sent after failed network step: %q", sc)
			}
		}
	})
}

func TestNetworkStepSkipsADrainedServer(t *testing.T) {
	dir, mgr, _, rec, _ := newNetworkCheckCluster(t, true)
	mgr.availability = "drain"

	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	netStep := findStep(t, report, "network")
	want := "this server is drained, so no traffic check can run on it: activate it with kedgr server activate, then run setup again"
	if netStep.Status != setup.StatusSkipped || netStep.Detail != want {
		t.Fatalf("network step = %+v, want skipped %q", netStep, want)
	}
	for host, r := range rec {
		for _, sc := range r.scripts {
			if strings.Contains(sc, "overlay-check") {
				t.Fatalf("%s ran overlay-check on drained server: %q", host, sc)
			}
		}
	}
}

func TestNetworkStepSkipsAPausedServer(t *testing.T) {
	dir, mgr, _, rec, _ := newNetworkCheckCluster(t, true)
	mgr.availability = "pause"

	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	netStep := findStep(t, report, "network")
	want := "this server is paused, so no traffic check can run on it: Kedgr does not pause servers, so set it active again with Docker on a manager, then run setup again"
	if netStep.Status != setup.StatusSkipped || netStep.Detail != want {
		t.Fatalf("network step = %+v, want skipped %q", netStep, want)
	}
	if strings.Contains(netStep.Detail, "kedgr server activate") {
		t.Fatalf("paused detail must not name kedgr server activate: %q", netStep.Detail)
	}
	for host, r := range rec {
		for _, sc := range r.scripts {
			if strings.Contains(sc, "overlay-check") {
				t.Fatalf("%s ran overlay-check on paused server: %q", host, sc)
			}
		}
	}
}

func TestNetworkStepNeedsAReadableAvailability(t *testing.T) {
	for _, tc := range []struct {
		name  string
		avail string
		code  int
	}{
		{"empty", "", 0},
		{"unknown word", "offline", 0},
		{"inspect failed", "active", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, mgr, _, rec, _ := newNetworkCheckCluster(t, true)
			mgr.availability = tc.avail
			mgr.availCode = tc.code

			code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "could not read this server's availability on pg"
			if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v, want failed network %q", last, want)
			}
			for host, r := range rec {
				for _, sc := range r.scripts {
					if strings.Contains(sc, "overlay-check") {
						t.Fatalf("%s ran overlay-check with unreadable availability: %q", host, sc)
					}
				}
			}
		})
	}
}

func TestNoTrafficOnAMemberWithAnotherDockerBuildNamesBothBuilds(t *testing.T) {
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	synctest.Test(t, func(t *testing.T) {
		dir, mgr, box, _, _ := newNetworkCheckCluster(t, true)
		box.base.probe = strings.ReplaceAll(box.base.probe, `docker_build="6a43e3d" "Docker Engine - Community"`, `docker_build="29.9.3-0ubuntu1" ""`)
		mgr.dialCode = 1

		start := time.Now()
		code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
		elapsed := time.Since(start)
		if code != 1 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		if elapsed != 30*time.Second {
			t.Fatalf("elapsed = %v, want 30s", elapsed)
		}
		var report setupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("decode report: %v\n%s", err, out)
		}
		last := report.Steps[len(report.Steps)-1]
		want := "no traffic crosses p5net between this server and pg: this server runs Docker 29.9.3 (29.9.3-0ubuntu1) and pg runs Docker 29.9.3 (6a43e3d, Docker Engine - Community), so run the same Docker build on both servers; also allow ESP (IP protocol 50) and 4789/udp between the servers"
		if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
			t.Fatalf("last step = %+v\nwant failed network %q", last, want)
		}
	})
}

func TestJoinTrafficCheckNamesTheOpenPortsForAPlainNetwork(t *testing.T) {
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	plainOptions := `network_options={"com.docker.network.driver.overlay.vxlanid_list":"4097"}`

	t.Run("no traffic names 4789/udp only", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dir, mgr, _, _, _ := newNetworkCheckCluster(t, false)
			mgr.base.probe += "\n" + plainOptions + "\n"
			mgr.overlayMTU = "1450"
			mgr.dialCode = 1

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "no traffic crosses p5net between this server and pg: allow 4789/udp between the servers; the server joined the Swarm but has no labels yet, so only roles without a server or labels can be placed on it"
			if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v\nwant failed network %q", last, want)
			}
		})
	})

	t.Run("passing plain network omits encrypted suffix", func(t *testing.T) {
		dir, mgr, _, _, _ := newNetworkCheckCluster(t, false)
		mgr.base.probe += "\n" + plainOptions + "\n"
		mgr.overlayMTU = "1450"

		code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
		if code != 0 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		var report setupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("decode report: %v\n%s", err, out)
		}
		netStep := findStep(t, report, "network")
		if netStep.Status != setup.StatusOK || netStep.Detail != "p5net carries traffic to pg" {
			t.Fatalf("network step = %+v, want ok p5net carries traffic to pg", netStep)
		}
	})
}

func TestJoinTrafficCheckAgainstAnOlderAgentBinary(t *testing.T) {
	for _, exitCode := range []int{2, 127} {
		t.Run("exit_"+string(rune('0'+exitCode/100))+string(rune('0'+(exitCode/10)%10))+string(rune('0'+exitCode%10)), func(t *testing.T) {
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			synctest.Test(t, func(t *testing.T) {
				dir, mgr, box, _, _ := newNetworkCheckCluster(t, false)
				mgr.dialCode = exitCode

				start := time.Now()
				code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
				elapsed := time.Since(start)
				if code != 1 || errout != "" {
					t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
				}
				if elapsed != 0 || mgr.dialCalls != 1 {
					t.Fatalf("retried on exit %d: elapsed=%v dialCalls=%d", exitCode, elapsed, mgr.dialCalls)
				}
				if box.stopCalls != 1 {
					t.Errorf("stopCalls = %d, want 1", box.stopCalls)
				}
				var report setupReport
				if err := json.Unmarshal([]byte(out), &report); err != nil {
					t.Fatalf("decode report: %v\n%s", err, out)
				}
				last := report.Steps[len(report.Steps)-1]
				want := "the agent's server runs a kedgr without the traffic check; set up the agent's server first"
				if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
					t.Fatalf("last step = %+v, want failed network %q", last, want)
				}
			})
		})
	}
}

func TestJoinDryRunStartsNoTrafficCheck(t *testing.T) {
	dir, mgr, _, rec, _ := newNetworkCheckCluster(t, false)

	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--dry-run", "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	netStep := findStep(t, report, "network")
	want := "would check that p5net carries traffic to pg"
	if netStep.Status != setup.StatusSkipped || netStep.Detail != want {
		t.Fatalf("network step = %+v, want skipped %q", netStep, want)
	}
	if mgr.availCalls != 0 {
		t.Fatalf("dry run of unjoined server read availability %d times, want 0", mgr.availCalls)
	}
	for host, r := range rec {
		for _, sc := range r.scripts {
			if strings.Contains(sc, "overlay-check") || strings.Contains(sc, "Spec.Availability") {
				t.Fatalf("%s ran %q during dry run", host, sc)
			}
		}
	}
}

func TestNetworkStepFailsWhenCleanupFails(t *testing.T) {
	dir, _, box, _, _ := newNetworkCheckCluster(t, false)
	box.stopCode = 1

	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 1 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	last := report.Steps[len(report.Steps)-1]
	want := "could not remove the traffic check's container on this server"
	if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
		t.Fatalf("last step = %+v, want failed network %q", last, want)
	}
}

func TestNetworkStepStopsListenerWhenListenFails(t *testing.T) {
	dir, _, box, _, _ := newNetworkCheckCluster(t, false)
	box.listenCode = 3

	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 1 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	last := report.Steps[len(report.Steps)-1]
	if last.Step != "network" || last.Status != setup.StatusFailed {
		t.Fatalf("last step = %+v, want failed network", last)
	}
	if box.stopCalls != 1 {
		t.Fatalf("stopCalls = %d, want 1 after failed listen", box.stopCalls)
	}
}

func TestNetworkStepBoundsStalledDialToTimeout(t *testing.T) {
	const (
		wantCouldNotRun = "could not run the traffic check on pg"
		wantNoTraffic   = "no traffic crosses p5net between this server and pg: allow ESP (IP protocol 50) and 4789/udp between the servers; the server joined the Swarm but has no labels yet, so only roles without a server or labels can be placed on it"
	)
	for _, tc := range []struct {
		name       string
		failRotate bool
		want       string
		makeFn     func() func(context.Context) (setup.Result, error)
	}{
		{
			name: "stalled dial cancelled at 30s",
			want: wantCouldNotRun,
			makeFn: func() func(context.Context) (setup.Result, error) {
				return func(ctx context.Context) (setup.Result, error) {
					<-ctx.Done()
					return setup.Result{}, ctx.Err()
				}
			},
		},
		{
			name:       "stalled dial with pending rotation keeps rotation suffix",
			failRotate: true,
			want:       wantCouldNotRun + "; a join token rotation is pending",
			makeFn: func() func(context.Context) (setup.Result, error) {
				return func(ctx context.Context) (setup.Result, error) {
					<-ctx.Done()
					return setup.Result{}, ctx.Err()
				}
			},
		},
		{
			name: "late success after deadline is rejected",
			want: wantCouldNotRun,
			makeFn: func() func(context.Context) (setup.Result, error) {
				return func(ctx context.Context) (setup.Result, error) {
					<-ctx.Done()
					return setup.Result{Code: 0}, nil
				}
			},
		},
		{
			name: "one exit 1 followed by stalled dial reports no traffic",
			want: wantNoTraffic,
			makeFn: func() func(context.Context) (setup.Result, error) {
				calls := 0
				return func(ctx context.Context) (setup.Result, error) {
					calls++
					if calls == 1 {
						return setup.Result{Code: 1}, nil
					}
					<-ctx.Done()
					return setup.Result{}, ctx.Err()
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			synctest.Test(t, func(t *testing.T) {
				dir, mgr, box, _, _ := newNetworkCheckCluster(t, false)
				mgr.fake.failRotate = tc.failRotate
				mgr.dialRun = tc.makeFn()
				// Parent timeout > 30s ensures an unbounded dial fails cleanly instead of hanging.
				parentCtx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
				defer cancel()

				start := time.Now()
				code, out, errout := runSetupCtx(parentCtx, "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
				elapsed := time.Since(start)
				if code != 1 || errout != "" {
					t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
				}
				if elapsed != 30*time.Second {
					t.Fatalf("elapsed = %v, want 30s", elapsed)
				}
				var report setupReport
				if err := json.Unmarshal([]byte(out), &report); err != nil {
					t.Fatalf("decode report: %v\n%s", err, out)
				}
				last := report.Steps[len(report.Steps)-1]
				if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != tc.want {
					t.Fatalf("last step = %+v\nwant failed network %q", last, tc.want)
				}
				if box.stopCalls != 1 {
					t.Fatalf("stopCalls = %d, want 1", box.stopCalls)
				}
			})
		})
	}
}

func TestNetworkStepReportsPendingRotationOnFailure(t *testing.T) {
	t.Run("failed traffic check carries pending rotation suffix", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		synctest.Test(t, func(t *testing.T) {
			dir, mgr, _, _, _ := newNetworkCheckCluster(t, false)
			mgr.fake.failRotate = true
			mgr.dialCode = 1

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "no traffic crosses p5net between this server and pg: allow ESP (IP protocol 50) and 4789/udp between the servers; the server joined the Swarm but has no labels yet, so only roles without a server or labels can be placed on it; a join token rotation is pending"
			if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v\nwant failed network %q", last, want)
			}
		})
	})

	t.Run("failed cleanup carries pending rotation suffix", func(t *testing.T) {
		dir, mgr, box, _, _ := newNetworkCheckCluster(t, false)
		mgr.fake.failRotate = true
		box.stopCode = 1

		code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
		if code != 1 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		var report setupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("decode report: %v\n%s", err, out)
		}
		last := report.Steps[len(report.Steps)-1]
		want := "could not remove the traffic check's container on this server; a join token rotation is pending"
		if last.Step != "network" || last.Status != setup.StatusFailed || last.Detail != want {
			t.Fatalf("last step = %+v\nwant failed network %q", last, want)
		}
	})
}
