package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/setup/setuptest"
	"kedgr/internal/state"
)

const cleanupAttempt = "00000000000000c1"

// cleanupHarness is kedgr migrate --cleanup against an old server a finished move left behind: its setup scripts answered
// by setuptest.Server, its agent by a fakeMoveAgent, and a local CLI entry that names the new server.
type cleanupHarness struct {
	t      *testing.T
	srv    *setuptest.Server
	agent  *fakeMoveAgent
	config string // the local CLI configuration
	dir    string // the manifest directory
}

// newCleanupHarness is the old server of a finished move, its volumes still there. With last, the environment is the only
// one the server hosts; otherwise a peer stays.
func newCleanupHarness(t *testing.T, last bool) *cleanupHarness {
	t.Helper()
	row := movingRow()
	row.Volumes = append(row.Volumes, api.HandoffVolumeStatus{Name: "shop-dev-cache", Movable: true})
	a := newFakeMoveAgent(t, row)
	a.foreign = map[string]bool{"shop-dev-cache": true}
	newServer := "10.0.0.9:7710"
	a.locked(func() {
		r := &a.row
		r.Phase, r.Side, r.Attempt, r.From, r.To, r.Completed = "moved", "source", cleanupAttempt, a.addr(), newServer, true
	})
	// What kedgr agent handoff-state says; it carries no completion, which the agent shows instead.
	srv := cleanupServer(t, a.addr(), last, state.Handoff{Phase: state.HandoffMoved, Side: state.HandoffSource, Attempt: cleanupAttempt})
	a.onPurge = func() { srv.Locked(func(s *setuptest.Server) { s.Handoff.Handoff.Phase = state.HandoffCleared }) }
	return cleanupHarnessOn(t, srv, a, "http://"+newServer)
}

// cleanupServer is a server whose agent listens at listen and hosts shop/dev, whose state holds the move h. With last,
// the environment is the only one it hosts; otherwise a peer stays.
func cleanupServer(t *testing.T, listen string, last bool, h state.Handoff) *setuptest.Server {
	t.Helper()
	hosted := []agent.Hosted{{Project: "shop", Environment: "dev", StateDir: "/var/lib/kedgr/environments/shop/dev/state",
		KeyFile: "/var/lib/kedgr/environments/shop/dev/key", Tokens: []agent.Token{{Digest: strings.Repeat("a", 64), Scope: "admin"}}}}
	if !last {
		hosted = append(hosted, agent.Hosted{Project: "peer", Environment: "dev", StateDir: "/peer/state", KeyFile: "/peer/key",
			Tokens: []agent.Token{{Digest: strings.Repeat("b", 64), Scope: "admin"}}})
	}
	raw, err := json.Marshal(agent.File{Listen: listen, Cluster: agent.ClusterConfig{StateDir: "/var/lib/kedgr/cluster/state",
		KeyFile: "/var/lib/kedgr/cluster/key"}, Environments: hosted})
	if err != nil {
		t.Fatal(err)
	}
	probe := state.HandoffProbe{HasRow: true, KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}, Handoff: h}
	srv := setuptest.NewServer(t, append(raw, '\n'), probe)
	if !last {
		srv.Peers = [][2]string{{"/peer/state", "/peer/key"}}
	}
	return srv
}

// cleanupHarnessOn is kedgr migrate --cleanup against srv, reached as ops@old, whose agent is a, with a local CLI entry
// that names url.
func cleanupHarnessOn(t *testing.T, srv *setuptest.Server, a *fakeMoveAgent, url string) *cleanupHarness {
	t.Helper()
	h := &cleanupHarness{t: t, srv: srv, agent: a, config: filepath.Join(t.TempDir(), "config.json"), dir: t.TempDir()}
	h.entry(url)
	t.Setenv("CLEANUP_TOKEN", "secret-token")

	runner, build, home, input, tokens := newSetupRunner, setupBuild, KeyHome, hiddenInput, agentclient.TokenStore
	t.Cleanup(func() {
		newSetupRunner, setupBuild, KeyHome, hiddenInput, agentclient.TokenStore = runner, build, home, input, tokens
	})
	newSetupRunner = func(host string, local bool) (setup.Runner, error) {
		if host != "ops@old" || local {
			t.Errorf("cleanup reached %q (local %v), want ops@old", host, local)
		}
		return srv, nil
	}
	setupBuild = func() setup.Build { t.Error("cleanup selected an install binary"); return setup.Build{} }
	KeyHome = func() (string, error) { t.Error("cleanup looked up a home for a key copy"); return "", errNoKeyHome }
	hiddenInput = func() (func(context.Context) ([]byte, error), bool) {
		t.Error("cleanup tried to prompt for a secret")
		return nil, false
	}
	agentclient.TokenStore = credtest.NewMemory()
	return h
}

// entry writes the local CLI entry for shop/dev with url.
func (h *cleanupHarness) entry(url string) {
	h.t.Helper()
	body := fmt.Sprintf(`{"projects":{"shop":{"environments":{"dev":{"url":%q,"token_env":"CLEANUP_TOKEN"}}}}}`, url)
	if err := os.WriteFile(h.config, []byte(body), 0600); err != nil {
		h.t.Fatal(err)
	}
}

// run is one kedgr migrate --cleanup with --json, and its exit code and report.
func (h *cleanupHarness) run(extra ...string) (int, migrateReport) {
	h.t.Helper()
	code, out, errout := h.runText(append([]string{"--json"}, extra...)...)
	var report migrateReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		h.t.Fatalf("exit %d, no report: %v; out %q, errout %q", code, err, out, errout)
	}
	return code, report
}

func (h *cleanupHarness) runText(extra ...string) (int, string, string) {
	h.t.Helper()
	args := []string{"--cleanup", "--host", "ops@old", "-e", "dev", "--project", "shop", "--manifest-dir", h.dir}
	if h.config != "" {
		args = append(args, "--config", h.config)
	}
	args = append(args, extra...)
	var out, errout bytes.Buffer
	code := runMigrateWithContext(context.Background(), args, &out, &errout)
	if strings.Contains(out.String()+errout.String(), "secret-token") {
		h.t.Fatalf("the token reached the output: %q %q", out.String(), errout.String())
	}
	return code, out.String(), errout.String()
}

func TestCleanupStepLinesShowTheirDuration(t *testing.T) {
	t.Setenv("TERM", "dumb")
	t.Setenv("NO_COLOR", "1")
	h := newCleanupHarness(t, false)
	var out, errout bytes.Buffer
	old := stderrTerminal
	stderrTerminal = func(w io.Writer) bool { return w == &out || w == &errout }
	t.Cleanup(func() { stderrTerminal = old })
	args := []string{"--cleanup", "--host", "ops@old", "-e", "dev", "--project", "shop", "--manifest-dir", h.dir, "--config", h.config}
	if code := runMigrateWithContext(context.Background(), args, &out, &errout); code != 0 {
		t.Fatalf("cleanup exit %d: stdout %q, stderr %q", code, out.String(), errout.String())
	}
	steps, _, found := strings.Cut(out.String(), "\ncleanup of shop/dev:")
	if !found || steps == "" {
		t.Fatalf("missing cleanup steps or summary: %q", out.String())
	}
	duration := regexp.MustCompile(`\(\d+\.\ds\)$`)
	for _, line := range strings.Split(steps, "\n") {
		if !duration.MatchString(line) {
			t.Errorf("cleanup step has no duration: %q", line)
		}
	}
}

// failure is the report's failed step's detail.
func failure(r migrateReport) string {
	for _, s := range r.Steps {
		if s.Status == setup.StatusFailed {
			return s.Step + ": " + s.Detail
		}
	}
	return ""
}

// converged checks that the copy is gone and the move cleared on the agent.
func (h *cleanupHarness) converged(last bool) {
	h.t.Helper()
	h.serverConverged(last)
	h.agent.locked(func() {
		if h.agent.row.Phase != "cleared" {
			h.t.Fatalf("the move was not cleared: %+v", h.agent.row)
		}
	})
}

// serverConverged checks that the copy is gone: no record, no state, and the configuration and service as the path leaves
// them.
func (h *cleanupHarness) serverConverged(last bool) {
	h.t.Helper()
	h.srv.Locked(func(s *setuptest.Server) {
		if s.RemovalRecord != nil || s.DecomRecord != nil || s.StateDB || s.StateID != "" || s.KeyID != "" {
			h.t.Fatalf("records or state left: %+v", s)
		}
		if last {
			if s.Config != nil || s.Retired == nil || s.Active || s.Enabled {
				h.t.Fatalf("the agent was not retired: config %q, retired %v, active %v, enabled %v", s.Config, s.Retired != nil, s.Active, s.Enabled)
			}
			return
		}
		var cfg agent.File
		if err := json.Unmarshal(s.Config, &cfg); err != nil {
			h.t.Fatal(err)
		}
		if len(cfg.Environments) != 1 || cfg.Environments[0].Project != "peer" || !s.Active || s.Guard != "confirmed" {
			h.t.Fatalf("after the removal: config %s, active %v, guard %q", s.Config, s.Active, s.Guard)
		}
	})
}

// A cleanup cut after the mutation of each of its steps converges when it is run again, and a third run finds nothing to
// clean up (plan-39 slice 9).
func TestCleanupInterruptedAfterEachStep(t *testing.T) {
	for _, last := range []bool{false, true} {
		probe := newCleanupHarness(t, last)
		seedLeftovers(probe)
		if code, r := probe.run(); code != 0 {
			t.Fatalf("last=%v: an uninterrupted cleanup failed: %s", last, failure(r))
		}
		probe.converged(last)
		mutations := slices.Clone(probe.srv.Mutations)
		want := "containers,removal record,stage,swap,restart,removal record,state,directories,clear removal record"
		if last {
			want = "containers,decommission record,service,retire,state,directories,clear decommission record"
		}
		if got := strings.Join(mutations, ","); got != want {
			t.Fatalf("last=%v: mutations %s, want %s", last, got, want)
		}
		type cut struct {
			name  string
			at    int  // the server mutation whose answer is lost
			purge bool // the purge's answer is lost instead
		}
		cuts := []cut{{name: "purge", purge: true}}
		for i, m := range mutations {
			cuts = append(cuts, cut{name: fmt.Sprintf("%d %s", i+1, m), at: i + 1})
		}
		for _, c := range cuts {
			t.Run(fmt.Sprintf("last=%v %s", last, c.name), func(t *testing.T) {
				h := newCleanupHarness(t, last)
				seedLeftovers(h)
				if c.purge {
					h.agent.drop, h.agent.dropAfter = "POST handoff/purge", true
				}
				h.srv.LoseAt = c.at
				if code, r := h.run(); code != 1 {
					t.Fatalf("the interrupted run exited %d: %+v", code, r)
				}
				if code, r := h.run(); code != 0 {
					t.Fatalf("the second run failed: %s", failure(r))
				}
				h.converged(last)
				if len(h.srv.Containers) != 0 {
					t.Fatal("cleanup kept one-off containers after retrying")
				}
				if len(h.srv.Dirs) != 0 {
					t.Fatalf("cleanup kept directories after retrying: %v", h.srv.Dirs)
				}
				code, r := h.run()
				if code != 0 || !slices.Contains(r.Messages, cleanupNothing(scope.ID{Project: "shop", Environment: "dev"})) {
					t.Fatalf("the third run: exit %d, messages %q, %s", code, r.Messages, failure(r))
				}
			})
		}
	}
}

// Cleanup refuses while the move is not finished on the new server, and asks no purge (plan-39 N39-1, N39-7).
func TestCleanupRefusedWhileTargetIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase state.HandoffPhase
	}{
		{"parked", state.HandoffParked},
		{"stopping", state.HandoffStopping},
		{"moved without the new server's completion", state.HandoffMoved}, // partly started, or a lost retire answer
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, false)
			h.srv.Locked(func(s *setuptest.Server) { s.Handoff.Handoff.Phase = tc.phase })
			h.agent.locked(func() { h.agent.row.Phase, h.agent.row.Completed = string(tc.phase), false })
			code, r := h.run()
			if code != 1 || failure(r) != "check: "+setup.ErrMoveNotFinished.Error() {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if len(h.srv.Mutations) != 0 || slices.Contains(h.agent.requests(), "POST handoff/purge") {
				t.Fatalf("mutations %q, agent requests %q", h.srv.Mutations, h.agent.requests())
			}
		})
	}
}

// Cleanup refuses while the local CLI entry still names the old server, by its normalised address, and asks no purge
// (plan-39 N39-7, R5-7, n3).
func TestCleanupRefusedWhileEntryNamesOldServer(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		port80    bool // the old agent listens on port 80
		want      error
	}{
		{name: "same address", url: "http://%s", want: setup.ErrEntryNamesThisServer},
		{name: "path prefix", url: "http://%s/kedgr", want: setup.ErrEntryNamesThisServer},
		{name: "default port", url: "http://127.0.0.1", port80: true, want: setup.ErrEntryNamesThisServer},
		{name: "host name", url: "http://localhost:7710", want: setup.ErrEntryNamesHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, false)
			url := tc.url
			if strings.Contains(url, "%s") {
				url = fmt.Sprintf(url, h.agent.addr())
			}
			h.entry(url)
			if tc.port80 {
				h.srv.Locked(func(s *setuptest.Server) {
					s.Config = bytes.Replace(s.Config, []byte(`"listen":"`+h.agent.addr()+`"`), []byte(`"listen":"127.0.0.1:80"`), 1)
				})
			}
			code, r := h.run()
			if code != 1 || failure(r) != "check: "+tc.want.Error() {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if len(h.srv.Mutations) != 0 || slices.Contains(h.agent.requests(), "POST handoff/purge") {
				t.Fatalf("mutations %q, agent requests %q", h.srv.Mutations, h.agent.requests())
			}
		})
	}
}

// The last environment on the old server retires its agent, after the purge, which lists a volume it kept.
func TestCleanupLastEnvironmentDecommissions(t *testing.T) {
	h := newCleanupHarness(t, true)
	if code, r := h.run("--dry-run"); code != 0 || len(h.srv.Mutations) != 0 || slices.Contains(h.agent.requests(), "POST handoff/purge") {
		t.Fatalf("dry run: exit %d, %s, mutations %q", code, failure(r), h.srv.Mutations)
	}
	code, r := h.run()
	if code != 0 || !r.OK || !r.Cleanup {
		t.Fatalf("exit %d, report %+v", code, r)
	}
	h.converged(true)
	if !slices.Contains(r.Messages, "volume shop-dev-cache "+cleanupKeptVolume) {
		t.Fatalf("messages %q", r.Messages)
	}
	var steps []string
	for _, s := range r.Steps {
		steps = append(steps, s.Step)
	}
	if got, want := strings.Join(steps, ","), "connect,records,probe,check,containers,purge,check,service,config,state,directories,finish"; got != want {
		t.Fatalf("steps %s, want %s", got, want)
	}
}

// A copy cleanup did not leave half removed, hosted without state or state without an entry, is refused before any change.
func TestCleanupRefusesAPartialCopy(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*setuptest.Server)
	}{
		{"hosted without state", func(s *setuptest.Server) { s.StateDB = false }},
		{"state without an entry", func(s *setuptest.Server) { s.Config = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, false)
			h.srv.Locked(tc.edit)
			code, r := h.run()
			want := "probe: " + cleanupPartial(scope.ID{Project: "shop", Environment: "dev"}).Error()
			if code != 1 || failure(r) != want {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if len(h.srv.Mutations) != 0 || slices.Contains(h.agent.requests(), "POST handoff/purge") {
				t.Fatalf("mutations %q, agent requests %q", h.srv.Mutations, h.agent.requests())
			}
		})
	}
}

// setupRemove runs kedgr setup --remove --purge's steps on the harness's server, the answer of its lose-th mutation lost
// (0: none), and returns the failed step and its text.
func (h *cleanupHarness) setupRemove(lose int) string {
	h.t.Helper()
	h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = lose })
	s := &setup.Session{R: h.srv, Opts: setup.Options{Project: "shop", Env: "dev", CLIConfig: h.config}}
	failed := ""
	setup.Run(context.Background(), s, setup.RemovalSteps(true), func(r setup.StepResult) {
		if r.Status == setup.StatusFailed {
			failed = r.Step + ": " + r.Detail
		}
	})
	return failed
}

// serverSnapshot is what a refused run must leave as it was: the records, the environment's files and state, the agent
// configuration, the service, and the mutations so far.
func (h *cleanupHarness) serverSnapshot() string {
	h.t.Helper()
	var snap string
	h.srv.Locked(func(s *setuptest.Server) {
		snap = fmt.Sprintf("removal %q decom %q state %q key %q db %v config %q retired %q active %v enabled %v mutations %q",
			s.RemovalRecord, s.DecomRecord, s.StateID, s.KeyID, s.StateDB, s.Config, s.Retired, s.Active, s.Enabled, s.Mutations)
	})
	return snap
}

// A removal record kedgr setup --remove wrote is not a cleanup's: cleanup refuses it and touches nothing, so an
// environment that never moved keeps its state and key (review S9-F1).
func TestCleanupRefusesAnOrdinaryRemoval(t *testing.T) {
	h := newCleanupHarness(t, false)
	// The environment never moved, and kedgr setup --remove --purge was cut after it wrote its record.
	h.srv.Locked(func(s *setuptest.Server) {
		s.Handoff = state.HandoffProbe{KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
	})
	if failed := h.setupRemove(1); !strings.HasPrefix(failed, "check: ") {
		t.Fatalf("the cut removal failed at %q", failed)
	}
	before := h.serverSnapshot()
	if !strings.Contains(before, `mutations ["removal record"]`) {
		t.Fatalf("the cut removal left %s", before)
	}
	code, r := h.run()
	const want = "records: an unfinished kedgr setup --remove of shop/dev is recorded on this server: finish it with kedgr setup --remove"
	if code != 1 || failure(r) != want {
		t.Fatalf("exit %d, failure %q", code, failure(r))
	}
	if after := h.serverSnapshot(); after != before || len(h.agent.requests()) != 0 {
		t.Fatalf("the refused cleanup changed the server:\n%s\n%s\nagent requests %q", before, after, h.agent.requests())
	}
}

// kedgr setup --remove refuses a removal record a cleanup wrote, and changes nothing: only cleanup finishes it (review
// S9-F1).
func TestSetupRemoveRefusesACleanupRecord(t *testing.T) {
	h := newCleanupHarness(t, false)
	h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = 1 }) // the cleanup's removal record
	if code, _ := h.run(); code != 1 {
		t.Fatalf("the cut cleanup exited %d", code)
	}
	before := h.serverSnapshot()
	const want = "check: kedgr migrate --cleanup started removing shop/dev from this server: finish it with kedgr migrate --cleanup"
	if failed := h.setupRemove(0); failed != want {
		t.Fatalf("setup --remove failed at %q, want %q", failed, want)
	}
	if after := h.serverSnapshot(); after != before {
		t.Fatalf("the refused removal changed the server:\n%s\n%s", before, after)
	}
}

// A cleanup resumed from its record checks the local CLI entry again, against the address the record holds, before any
// change: agent.json may be retired by then. With the entry fixed, the retry converges (review S9-F2).
func TestCleanupResumeRechecksTheEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		last bool
		lose int // the server mutation whose answer the first run loses
	}{
		{"removal record", false, 1},
		{"decommission record", true, 1},
		{"decommission after agent.json is retired", true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, tc.last)
			h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = tc.lose })
			if code, r := h.run(); code != 1 {
				t.Fatalf("the cut cleanup exited %d: %+v", code, r)
			}
			h.entry("http://" + h.agent.addr())
			before := h.serverSnapshot()
			code, r := h.run()
			if code != 1 || failure(r) != "entry: "+setup.ErrEntryNamesThisServer.Error() {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if after := h.serverSnapshot(); after != before {
				t.Fatalf("the refused retry changed the server:\n%s\n%s", before, after)
			}
			h.entry("http://10.0.0.9:7710")
			if code, r := h.run(); code != 0 {
				t.Fatalf("the retry with the new server's entry failed: %s", failure(r))
			}
			h.converged(tc.last)
		})
	}
}

// The address a cleanup records is its identity. A cleanup resumed after the old agent's listen address changed in
// agent.json, which still exists, is refused before any change: the local entry is checked against both addresses, and
// an entry that names neither still meets a refusal of the changed address (review S9-F2 r2).
func TestCleanupResumeRefusesAChangedListen(t *testing.T) {
	const moved = "127.0.0.1:7799"
	for _, last := range []bool{false, true} {
		for _, tc := range []struct {
			name, entry, want string
		}{
			{"entry follows the new port", "http://" + moved, "entry: " + setup.ErrEntryNamesThisServer.Error()},
			{"entry names the new server", "http://10.0.0.9:7710", "entry: " + setup.ErrListenChanged.Error()},
		} {
			t.Run(fmt.Sprintf("last=%v %s", last, tc.name), func(t *testing.T) {
				h := newCleanupHarness(t, last)
				h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = 1 })
				if code, r := h.run(); code != 1 {
					t.Fatalf("the cut cleanup exited %d: %+v", code, r)
				}
				h.srv.Locked(func(s *setuptest.Server) {
					edited := bytes.Replace(s.Config, []byte(`"listen":"`+h.agent.addr()+`"`), []byte(`"listen":"`+moved+`"`), 1)
					if bytes.Equal(edited, s.Config) {
						t.Fatalf("the listen address is not in %s", s.Config)
					}
					s.Config = edited
				})
				h.entry(tc.entry)
				before := h.serverSnapshot()
				code, r := h.run()
				if code != 1 || failure(r) != tc.want {
					t.Fatalf("exit %d, failure %q, want %q", code, failure(r), tc.want)
				}
				if after := h.serverSnapshot(); after != before {
					t.Fatalf("the refused retry changed the server:\n%s\n%s", before, after)
				}
			})
		}
	}
}

// The volumes the purge kept are named even when the purge's answer is lost or the state that holds them is gone by the
// retry: cleanup reads them from the cleared move before it removes anything, keeps them in its record, and refuses
// rather than finish without them (review S9-F4).
func TestCleanupNamesKeptVolumes(t *testing.T) {
	const kept = "volume shop-dev-cache " + cleanupKeptVolume
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v purge answer lost", last), func(t *testing.T) {
			h := newCleanupHarness(t, last)
			h.agent.drop, h.agent.dropAfter = "POST handoff/purge", true
			if code, _ := h.run(); code != 1 {
				t.Fatalf("the cut cleanup exited %d", code)
			}
			code, r := h.run()
			if code != 0 || !slices.Contains(r.Messages, kept) {
				t.Fatalf("retry: exit %d, messages %q, %s", code, r.Messages, failure(r))
			}
			h.converged(last)
		})
		t.Run(fmt.Sprintf("last=%v state removed before the retry", last), func(t *testing.T) {
			h := newCleanupHarness(t, last)
			h.agent.drop, h.agent.dropAfter = "POST handoff/purge", true
			if code, _ := h.run(); code != 1 {
				t.Fatalf("the cut cleanup exited %d", code)
			}
			// The retry is cut after it removed the state, which the agent's answer came from.
			stateAt := 6
			if last {
				stateAt = 4
			}
			h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = stateAt })
			if code, r := h.run(); code != 1 || !strings.Contains(h.serverSnapshot(), `db false`) {
				t.Fatalf("the second run: exit %d, %s; %s", code, failure(r), h.serverSnapshot())
			}
			h.agent.locked(func() { h.agent.down = true })
			code, r := h.run()
			if code != 0 || !slices.Contains(r.Messages, kept) {
				t.Fatalf("the last retry: exit %d, messages %q, %s", code, r.Messages, failure(r))
			}
			h.converged(last)
		})
		t.Run(fmt.Sprintf("last=%v the read after the purge fails", last), func(t *testing.T) {
			h := newCleanupHarness(t, last)
			purged := h.agent.onPurge
			h.agent.onPurge = func() { purged(); h.agent.down = true }
			code, r := h.run()
			if code != 1 || failure(r) != "purge: could not confirm which volumes the purge kept, so cleanup stopped before removing the environment's state: check that kedgr.service runs on the old server and run kedgr migrate --cleanup again" {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") {
				t.Fatalf("the server changed without the kept volumes: %s", m)
			}
			h.agent.locked(func() { h.agent.down = false })
			code, r = h.run()
			if code != 0 || !slices.Contains(r.Messages, kept) {
				t.Fatalf("retry: exit %d, messages %q, %s", code, r.Messages, failure(r))
			}
			h.converged(last)
		})
	}
}

// Cleanup removes the environment's state only after a complete answer names the volumes the purge kept: a GET handoff
// whose "volumes" is absent or null is refused and the state stays, while an explicit [] lets the cleanup finish
// (review S9-F4 r2).
func TestCleanupRequiresTheKeptVolumesList(t *testing.T) {
	for _, last := range []bool{false, true} {
		for _, as := range []string{"absent", "null"} {
			t.Run(fmt.Sprintf("last=%v volumes %s", last, as), func(t *testing.T) {
				h := newCleanupHarness(t, last)
				h.agent.locked(func() { h.agent.volumesAs = as })
				code, r := h.run()
				if code != 1 || failure(r) != "purge: "+cleanupKeptUnknown {
					t.Fatalf("exit %d, failure %q", code, failure(r))
				}
				if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") || !strings.Contains(m, "db true") {
					t.Fatalf("the server changed without the kept volumes: %s", m)
				}
			})
		}
		t.Run(fmt.Sprintf("last=%v volumes []", last), func(t *testing.T) {
			h := newCleanupHarness(t, last)
			h.agent.locked(func() { h.agent.row.Volumes, h.agent.foreign = []api.HandoffVolumeStatus{}, nil })
			code, r := h.run()
			if code != 0 || len(r.Messages) != 0 {
				t.Fatalf("exit %d, messages %q, %s", code, r.Messages, failure(r))
			}
			h.converged(last)
		})
	}
}

// A kept volume whose name holds the environment's token is refused before cleanup records anything: a retry from the
// record would have no token to redact it with. Neither the record nor any report holds the token (review S9-F6 r2).
func TestCleanupRefusesAKeptVolumeNamingTheToken(t *testing.T) {
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v", last), func(t *testing.T) {
			h := newCleanupHarness(t, last)
			h.agent.locked(func() {
				h.agent.row.Volumes = append(h.agent.row.Volumes, api.HandoffVolumeStatus{Name: "data-secret-token", Movable: true})
				h.agent.foreign["data-secret-token"] = true
			})
			code, r := h.run() // run fails the test if the output holds the token
			if code != 1 || failure(r) != "purge: "+cleanupKeptNamesToken {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") || strings.Contains(m, "secret-token") {
				t.Fatalf("the refused run changed the server: %s", m)
			}
		})
	}
}

// A kept volume whose name is not a Docker volume name is refused before cleanup records anything (review S9-F4; the
// mutant that dropped the name check survived).
func TestCleanupRefusesAnInvalidKeptVolumeName(t *testing.T) {
	h := newCleanupHarness(t, false)
	h.agent.locked(func() {
		h.agent.row.Volumes = append(h.agent.row.Volumes, api.HandoffVolumeStatus{Name: "not a volume", Movable: true})
		h.agent.foreign["not a volume"] = true
	})
	code, r := h.run()
	if code != 1 || failure(r) != "purge: "+cleanupKeptUnknown {
		t.Fatalf("exit %d, failure %q", code, failure(r))
	}
	if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") {
		t.Fatalf("the refused run changed the server: %s", m)
	}
}

// A cleared source gives every volume the move recorded a terminal outcome, purged or foreign, and lists a volume the move
// left with its reason and no outcome. An entry in neither form, such as a movable volume with no outcome, leaves the kept
// list unknown, so cleanup refuses before it records anything; a volume the move left still passes (review FX-F1).
func TestCleanupRefusesAVolumeWithoutAnOutcome(t *testing.T) {
	for _, tc := range []struct {
		name string
		vol  api.HandoffVolumeStatus
	}{
		{"movable without status", api.HandoffVolumeStatus{Name: "shop-dev-data", Movable: true}},
		{"movable importing", api.HandoffVolumeStatus{Name: "shop-dev-data", Movable: true, Status: "importing"}},
		{"movable done", api.HandoffVolumeStatus{Name: "shop-dev-data", Movable: true, Status: "done"}},
		{"movable purged with a reason", api.HandoffVolumeStatus{Name: "shop-dev-data", Movable: true, Reason: "created outside this environment", Status: "purged"}},
		{"movable with a reason and no status", api.HandoffVolumeStatus{Name: "shop-dev-data", Movable: true, Reason: "created outside this environment"}},
		{"left with an outcome", api.HandoffVolumeStatus{Name: "shared", Reason: "created outside this environment", Status: "foreign"}},
		{"left without a reason", api.HandoffVolumeStatus{Name: "shared"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, false)
			purged := h.agent.onPurge
			h.agent.onPurge = func() {
				purged()
				for i, v := range h.agent.row.Volumes {
					if v.Name == tc.vol.Name {
						h.agent.row.Volumes[i] = tc.vol
					}
				}
			}
			code, r := h.run()
			if code != 1 || failure(r) != "purge: "+cleanupKeptUnknown {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") || !strings.Contains(m, "db true") {
				t.Fatalf("the server changed without the kept volumes: %s", m)
			}
		})
	}
	t.Run("left with its reason", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		h.agent.locked(func() {
			if v := h.agent.row.Volumes[1]; v.Name != "shared" || v.Movable || v.Reason == "" || v.Status != "" {
				t.Fatalf("the harness lists no volume the move left: %+v", h.agent.row.Volumes)
			}
		})
		code, r := h.run()
		if code != 0 {
			t.Fatalf("exit %d, %s", code, failure(r))
		}
		h.converged(false)
	})
}

// pollAtOnce takes the wait between two reads of an operation out of the test.
func pollAtOnce(t *testing.T) {
	t.Helper()
	poll := operationPoll
	operationPoll = 0
	t.Cleanup(func() { operationPoll = poll })
}

// purgeRequests are the agent's requests from the purge on.
func (h *cleanupHarness) purgeRequests() []string {
	h.t.Helper()
	calls := h.agent.requests()
	at := slices.Index(calls, "POST handoff/purge")
	if at < 0 {
		h.t.Fatalf("no purge was sent: %q", calls)
	}
	return calls[at:]
}

// stoppedAtPurge checks that a cleanup stopped at its purge with want, and that the old copy is untouched.
func (h *cleanupHarness) stoppedAtPurge(want string) {
	h.t.Helper()
	code, r := h.run()
	if code != 1 || r.StoppedAt != "purge" || failure(r) != "purge: "+want {
		h.t.Fatalf("exit %d, stopped at %q, failure %q, want %q", code, r.StoppedAt, failure(r), want)
	}
	if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") || !strings.Contains(m, "db true") {
		h.t.Fatalf("the server changed without a finished purge: %s", m)
	}
}

// A purge that takes long answers 202, and cleanup waits for its operation: it reads the kept volumes, and removes the
// state, only after the operation succeeded. A purge that failed stops cleanup with the agent's reason (#462).
func TestCleanupWaitsForPurge(t *testing.T) {
	pollAtOnce(t)
	read := "GET operations/" + purgeOperation
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v", last), func(t *testing.T) {
			h := newCleanupHarness(t, last)
			h.agent.purgeReads = 3
			code, r := h.run()
			if code != 0 || !slices.Contains(r.Messages, "volume shop-dev-cache "+cleanupKeptVolume) {
				t.Fatalf("exit %d, messages %q, %s", code, r.Messages, failure(r))
			}
			if got, want := h.purgeRequests(), []string{"POST handoff/purge", read, read, read, "GET handoff"}; !slices.Equal(got, want) {
				t.Fatalf("requests %q, want %q", got, want)
			}
			h.converged(last)
		})
	}
	t.Run("one line for a person", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		h.agent.purgeReads = 3
		code, out, errout := h.runText()
		if code != 0 || strings.Count(out, "removed the volumes the move copied") != 1 || strings.Contains(out+errout, purgeOperation) {
			t.Fatalf("exit %d, out %q, errout %q", code, out, errout)
		}
	})
	const reason = "a volume of the moved copy could not be removed: run kedgr migrate --cleanup again"
	for _, tc := range []struct {
		name, err, reason, want string
	}{
		{"failed with a reason", "operation failed", reason, reason},
		{"failed with a reason that holds the token", "operation failed", "refused for secret-token", "refused for [redacted]"},
		{"failed with a reason that is not printable", "operation failed", "bad\x1b[2J", "operation failed"},
		{"failed with no text", "", "", errOperationFailed.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, false)
			h.agent.purgeReads = 2
			h.agent.purgeEnd = &api.Operation{ID: purgeOperation, Kind: "handoff_purge", State: "failed", Error: tc.err, Reason: tc.reason}
			h.stoppedAtPurge(tc.want)
			if got, want := h.purgeRequests(), []string{"POST handoff/purge", read, read}; !slices.Equal(got, want) {
				t.Fatalf("requests %q, want %q", got, want)
			}
		})
	}
}

// Only the agent's 204, or its 202 for an operation that then succeeds, shows that the purge finished. Any other success
// stops cleanup before it removes anything.
func TestCleanupRefusesAnUnconfirmedPurge(t *testing.T) {
	pollAtOnce(t)
	id, events := purgeAccepted.OperationID, purgeAccepted.EventsURL
	valid := fmt.Sprintf(`{"operation_id":%q,"events_url":%q}`, id, events)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"200", 200, valid},
		{"201", 201, valid},
		{"205", 205, ""},
		{"a page", 202, "<html>accepted</html>"},
		{"nothing", 202, ""},
		{"null", 202, "null"},
		{"an empty object", 202, "{}"},
		{"a list", 202, "[" + valid + "]"},
		{"two objects", 202, valid + valid},
		{"no operation", 202, fmt.Sprintf(`{"events_url":%q}`, events)},
		{"no events", 202, fmt.Sprintf(`{"operation_id":%q}`, id)},
		{"a null operation", 202, fmt.Sprintf(`{"operation_id":null,"events_url":%q}`, events)},
		{"a number", 202, fmt.Sprintf(`{"operation_id":7,"events_url":%q}`, events)},
		{"another case", 202, fmt.Sprintf(`{"Operation_ID":%q,"events_url":%q}`, id, events)},
		{"a repeated member", 202, fmt.Sprintf(`{"operation_id":%q,"operation_id":%q,"events_url":%q}`, id, id, events)},
		{"an extra member", 202, fmt.Sprintf(`{"operation_id":%q,"events_url":%q,"done":true}`, id, events)},
		{"an ID the agent never makes", 202, `{"operation_id":"op1","events_url":"/v1/projects/shop/environments/dev/operations/op1/events"}`},
		{"another operation's events", 202, fmt.Sprintf(`{"operation_id":%q,"events_url":"/v1/projects/shop/environments/dev/operations/op1/events"}`, id)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, false)
			h.agent.ops[purgeOperation] = api.Operation{ID: purgeOperation, Kind: "handoff_purge", State: "succeeded"}
			h.agent.purgeRaw = func(w http.ResponseWriter) {
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body) //nolint:errcheck // The client reports a broken answer.
			}
			h.stoppedAtPurge("the agent did not confirm that it removed the volumes the move copied: run kedgr migrate --cleanup again")
			if got := h.purgeRequests(); len(got) != 1 {
				t.Fatalf("requests %q, want nothing after the purge", got)
			}
		})
	}
}

// Both mixed pairs work. An agent from before the operation answers 204, and nothing is polled. A released CLI takes any
// success, so also a 202, for a finished purge and reads the kept volumes at once: that read refuses a move that is not
// cleared yet, before either removal path starts, and takes one that is.
func TestCleanupPurgeCompatibility(t *testing.T) {
	t.Run("old agent", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		if code, r := h.run(); code != 0 {
			t.Fatalf("exit %d, %s", code, failure(r))
		}
		if got, want := h.purgeRequests(), []string{"POST handoff/purge", "GET handoff"}; !slices.Equal(got, want) {
			t.Fatalf("requests %q, want %q", got, want)
		}
		h.converged(false)
	})
	for _, at := range []string{"removing", "every volume done", "cleared"} {
		t.Run("released CLI, "+at, func(t *testing.T) {
			cleared := at == "cleared"
			h := newCleanupHarness(t, false)
			h.agent.purgeReads = 1
			a := h.agent.agent()
			c := &cleanupRun{agent: func(string) (handoffAgent, error) { return a, nil }}
			// v3.3.1 sends the purge with call, which refuses no success.
			if err := a.call(t.Context(), http.MethodPost, "handoff/purge", "", api.HandoffAttempt{Attempt: cleanupAttempt}, nil); err != nil {
				t.Fatal(err)
			}
			if at != "removing" {
				h.agent.locked(h.agent.clearPurged)
			}
			if at == "every volume done" {
				h.agent.locked(func() { h.agent.row.Phase = "moved" })
			}
			found := setup.CleanupCopy{TargetCopy: setup.TargetCopy{Probe: state.HandoffProbe{Handoff: state.Handoff{Attempt: cleanupAttempt}}}}
			kept, err := c.keptVolumes(t.Context(), found)
			if cleared && (err != nil || !slices.Equal(kept, []string{"shop-dev-cache"})) {
				t.Fatalf("kept volumes %q %v, want the replaced one", kept, err)
			}
			if !cleared && (err == nil || err.Error() != cleanupKeptUnknown) {
				t.Fatalf("kept volumes %q %v during the purge, want them refused", kept, err)
			}
		})
	}
}

// tokenRefusedText is what cleanup says when the old server refuses the token, with the harness entry's variable.
const tokenRefusedText = "the old server does not accept the token of the local CLI configuration: it knows only tokens from before the move. " +
	"For this command only, set CLEANUP_TOKEN to an admin token from before the move (the variable is read before the credential store), " +
	"then run kedgr migrate --cleanup again"

// Each request cleanup makes to the old server's agent names the token as the cause when the agent answers 401, and only
// then: any other refusal keeps its own text (#460).
func TestCleanupNamesARefusedToken(t *testing.T) {
	for _, tc := range []struct {
		name  string
		step  string
		edit  func(h *cleanupHarness, status int)
		other string // the text of another refusal; %d is its status
	}{
		{"the completion", "check", func(h *cleanupHarness, status int) {
			h.agent.refused = map[string]int{"GET handoff": status}
		}, "agent returned HTTP %d: refused"},
		{"the purge", "purge", func(h *cleanupHarness, status int) {
			h.agent.refused = map[string]int{"POST handoff/purge": status}
		}, "agent returned HTTP %d: refused"},
		{"the purge's operation", "purge", func(h *cleanupHarness, status int) {
			h.agent.purgeReads, h.agent.refused = 1, map[string]int{"GET operations/" + purgeOperation: status}
		}, "agent returned HTTP %d: refused"},
		{"the kept volumes after the purge", "purge", func(h *cleanupHarness, status int) {
			purged := h.agent.onPurge
			h.agent.onPurge = func() { purged(); h.agent.refused = map[string]int{"GET handoff": status} }
		}, cleanupKeptUnknown},
		{"the kept volumes of a cleared copy", "check", func(h *cleanupHarness, status int) {
			h.srv.Locked(func(s *setuptest.Server) { s.Handoff.Handoff.Phase = state.HandoffCleared })
			h.agent.refused = map[string]int{"GET handoff": status}
		}, cleanupKeptUnknown},
	} {
		for _, status := range []int{401, 403, 409, 503} {
			t.Run(fmt.Sprintf("%s %d", tc.name, status), func(t *testing.T) {
				h := newCleanupHarness(t, false)
				h.agent.locked(func() { tc.edit(h, status) })
				want := strings.ReplaceAll(tc.other, "%d", fmt.Sprint(status))
				if status == 401 {
					want = tokenRefusedText
				}
				code, r := h.run()
				if code != 1 || r.StoppedAt != tc.step || failure(r) != tc.step+": "+want {
					t.Fatalf("exit %d, stopped at %q, failure %q, want %q", code, r.StoppedAt, failure(r), want)
				}
				if m := h.serverSnapshot(); !strings.Contains(m, "mutations []") || !strings.Contains(m, "db true") {
					t.Fatalf("the refused run changed the server: %s", m)
				}
			})
		}
	}
}

// After a token change on the new server the credential store holds a token the old server never knew. The way the refusal
// names works: the entry's variable, set to a token from before the move, is read before the store (#460).
func TestCleanupTakesAnOlderTokenFromTheVariable(t *testing.T) {
	h := newCleanupHarness(t, false)
	t.Setenv("CLEANUP_TOKEN", "")
	entry := agentclient.Environment{URL: "http://10.0.0.9:7710", TokenEnv: "CLEANUP_TOKEN"}
	if err := agentclient.TokenStore.Set(agentclient.StoreKey("shop", "dev", entry), "rotated-token"); err != nil {
		t.Fatal(err)
	}
	if code, r := h.run(); code != 1 || failure(r) != "check: "+tokenRefusedText {
		t.Fatalf("exit %d, failure %q", code, failure(r))
	}
	if len(h.srv.Mutations) != 0 || len(posts(h.agent)) != 0 {
		t.Fatalf("mutations %q, agent requests %q", h.srv.Mutations, h.agent.requests())
	}
	t.Setenv("CLEANUP_TOKEN", "secret-token")
	if code, r := h.run(); code != 0 {
		t.Fatalf("exit %d: %s", code, failure(r))
	}
	h.converged(false)
}

// noEntry leaves the local CLI configuration without shop/dev, or without any file, and the token variable unset.
func (h *cleanupHarness) noEntry(file bool) {
	h.t.Helper()
	if !file {
		if err := os.Remove(h.config); err != nil {
			h.t.Fatal(err)
		}
	} else if err := os.WriteFile(h.config, []byte(`{"projects":{}}`), 0600); err != nil {
		h.t.Fatal(err)
	}
	h.t.Setenv("CLEANUP_TOKEN", "")
}

// Cleanup resolves the environment from --project and -e without credentials, reads the records and probes the server
// first, and needs the local entry's token only to ask the old agent: an already clean server, or a recorded
// decommission whose agent is stopped, needs no entry; a purge without a token is refused with fixed text before any
// request (review S9-F3).
func TestCleanupNeedsATokenOnlyToAskTheAgent(t *testing.T) {
	id := scope.ID{Project: "shop", Environment: "dev"}
	for _, file := range []bool{true, false} {
		t.Run(fmt.Sprintf("clean server, config file %v", file), func(t *testing.T) {
			h := newCleanupHarness(t, false)
			h.srv.Locked(func(s *setuptest.Server) { s.Config, s.StateDB = nil, false })
			h.noEntry(file)
			code, r := h.run()
			if code != 0 || !slices.Contains(r.Messages, cleanupNothing(id)) {
				t.Fatalf("exit %d, messages %q, %s", code, r.Messages, failure(r))
			}
			if len(h.agent.requests()) != 0 {
				t.Fatalf("agent requests %q", h.agent.requests())
			}
		})
		t.Run(fmt.Sprintf("recorded decommission, agent stopped, config file %v", file), func(t *testing.T) {
			h := newCleanupHarness(t, true)
			h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = 2 }) // the agent service is stopped
			if code, _ := h.run(); code != 1 {
				t.Fatalf("the cut cleanup exited %d", code)
			}
			h.agent.locked(func() { h.agent.down = true })
			h.noEntry(file)
			if code, r := h.run(); code != 0 {
				t.Fatalf("the resumed decommission failed: %s", failure(r))
			}
			h.converged(true)
		})
		t.Run(fmt.Sprintf("purge without a token, config file %v", file), func(t *testing.T) {
			h := newCleanupHarness(t, false)
			h.noEntry(file)
			code, r := h.run()
			const want = "check: cleanup needs this environment's token from the local CLI configuration to ask the move's agents: nothing was removed"
			if code != 1 || failure(r) != want {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if len(h.agent.requests()) != 0 || len(h.srv.Mutations) != 0 {
				t.Fatalf("agent requests %q, mutations %q", h.agent.requests(), h.srv.Mutations)
			}
		})
	}
	t.Run("token variable unset", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		t.Setenv("CLEANUP_TOKEN", "")
		code, r := h.run()
		if code != 1 || !strings.HasPrefix(failure(r), "check: cleanup needs this environment's token") {
			t.Fatalf("exit %d, failure %q", code, failure(r))
		}
		if len(h.agent.requests()) != 0 || len(h.srv.Mutations) != 0 {
			t.Fatalf("agent requests %q, mutations %q", h.agent.requests(), h.srv.Mutations)
		}
	})
}

// noConfigLocation leaves the run without any location for a local CLI configuration: no --config, and KEDGR_CONFIG and
// every variable os.UserConfigDir reads are empty. The token variable is unset.
func (h *cleanupHarness) noConfigLocation() {
	h.t.Helper()
	for _, name := range []string{agentclient.ConfigEnv, "HOME", "XDG_CONFIG_HOME", "AppData", "CLEANUP_TOKEN"} {
		h.t.Setenv(name, "")
	}
	if _, err := agentclient.ConfigPath("", false); err == nil {
		h.t.Fatal("a configuration location is still known")
	}
	h.config = ""
}

// Cleanup with --project and -e needs no location for the local CLI configuration until it must infer the project or ask
// the old agent: an already clean server and a recorded decommission whose agent is stopped finish over SSH alone, a purge
// is refused with the token text, and a run without --project is refused with fixed text that says why (review S9-F3 r2).
func TestCleanupNeedsNoConfigLocation(t *testing.T) {
	id := scope.ID{Project: "shop", Environment: "dev"}
	t.Run("clean server", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		h.srv.Locked(func(s *setuptest.Server) { s.Config, s.StateDB = nil, false })
		h.noConfigLocation()
		code, r := h.run()
		if code != 0 || !slices.Contains(r.Messages, cleanupNothing(id)) {
			t.Fatalf("exit %d, messages %q, %s", code, r.Messages, failure(r))
		}
		if len(h.agent.requests()) != 0 {
			t.Fatalf("agent requests %q", h.agent.requests())
		}
	})
	t.Run("recorded decommission, agent stopped", func(t *testing.T) {
		h := newCleanupHarness(t, true)
		h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = 2 }) // the agent service is stopped
		if code, _ := h.run(); code != 1 {
			t.Fatalf("the cut cleanup exited %d", code)
		}
		h.agent.locked(func() { h.agent.down = true })
		h.noConfigLocation()
		if code, r := h.run(); code != 0 {
			t.Fatalf("the resumed decommission failed: %s", failure(r))
		}
		h.converged(true)
	})
	t.Run("purge", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		h.noConfigLocation()
		code, r := h.run()
		if code != 1 || failure(r) != "check: "+cleanupNeedsToken {
			t.Fatalf("exit %d, failure %q", code, failure(r))
		}
		if len(h.agent.requests()) != 0 || len(h.srv.Mutations) != 0 {
			t.Fatalf("agent requests %q, mutations %q", h.agent.requests(), h.srv.Mutations)
		}
	})
	t.Run("a given-up move's copy", func(t *testing.T) {
		p := newParkedCleanupHarness(t, false)
		p.noConfigLocation()
		code, r := p.run()
		if code != 1 || failure(r) != "check: "+cleanupNeedsToken {
			t.Fatalf("exit %d, failure %q", code, failure(r))
		}
		if len(p.agent.requests())+len(p.src.requests()) != 0 || len(p.srv.Mutations) != 0 {
			t.Fatalf("agent requests %q %q, mutations %q", p.agent.requests(), p.src.requests(), p.srv.Mutations)
		}
	})
	t.Run("no --project", func(t *testing.T) {
		h := newCleanupHarness(t, false)
		h.noConfigLocation()
		var out, errout bytes.Buffer
		code := runMigrateWithContext(context.Background(), []string{"--cleanup", "--host", "ops@old", "-e", "dev", "--manifest-dir", h.dir},
			&out, &errout)
		if code != 1 || !strings.Contains(errout.String(), cleanupNeedsProject) {
			t.Fatalf("exit %d, out %q, errout %q", code, out.String(), errout.String())
		}
		if len(h.agent.requests()) != 0 || len(h.srv.Mutations) != 0 {
			t.Fatalf("agent requests %q, mutations %q", h.agent.requests(), h.srv.Mutations)
		}
	})
}

// A dry run of a moved copy's cleanup stops after the purge it would ask, and says what would follow: the copy's removal on
// a server that keeps other environments, or the agent's retirement on its last one. It changes nothing (review S9-F5).
func TestCleanupDryRunPreviewsRemovalOrDecommission(t *testing.T) {
	for _, tc := range []struct {
		last bool
		want string
	}{
		{false, "remove: would remove shop/dev from this server after the purge"},
		{true, "decommission: would retire this server's agent after the purge: stop and disable kedgr.service, move agent.json aside, and remove shop/dev"},
	} {
		t.Run(fmt.Sprintf("last=%v", tc.last), func(t *testing.T) {
			h := newCleanupHarness(t, tc.last)
			code, r := h.run("--dry-run")
			if code != 0 || !r.OK || len(r.Steps) == 0 {
				t.Fatalf("exit %d, %s", code, failure(r))
			}
			final := r.Steps[len(r.Steps)-1]
			if got := final.Step + ": " + final.Detail; got != tc.want || final.Status != setup.StatusWouldChange {
				t.Fatalf("last step %q (%s), want %q", got, final.Status, tc.want)
			}
			if len(h.srv.Mutations) != 0 || slices.Contains(h.agent.requests(), "POST handoff/purge") {
				t.Fatalf("mutations %q, agent requests %q", h.srv.Mutations, h.agent.requests())
			}
		})
	}
}

// A cleanup record that does not parse into one of its kinds, an unknown kind or a cleanup without its listen address,
// is refused with fixed text where it is read, and nothing is touched (review S9-F1, owner's constraint A).
func TestCleanupRefusesAnUnparsedRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		last bool
		edit func(*setuptest.Server)
	}{
		{"removal of an unknown kind", false, func(s *setuptest.Server) {
			s.RemovalRecord = bytes.Replace(s.RemovalRecord, []byte(`"Kind":"moved"`), []byte(`"Kind":"other"`), 1)
		}},
		{"removal without its listen address", false, func(s *setuptest.Server) {
			s.RemovalRecord = regexp.MustCompile(`"Listen":"[^"]*",?`).ReplaceAll(s.RemovalRecord, nil)
		}},
		{"decommission without its listen address", true, func(s *setuptest.Server) {
			s.DecomRecord = regexp.MustCompile(`"Listen":"[^"]*",?`).ReplaceAll(s.DecomRecord, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCleanupHarness(t, tc.last)
			h.srv.Locked(func(s *setuptest.Server) { s.LoseAt = 1 })
			if code, _ := h.run(); code != 1 {
				t.Fatalf("the cut cleanup exited %d", code)
			}
			h.srv.Locked(tc.edit)
			before := h.serverSnapshot()
			code, r := h.run()
			if code != 1 || failure(r) != "records: could not read the cleanup records" {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			if after := h.serverSnapshot(); after != before {
				t.Fatalf("the refused run changed the server:\n%s\n%s", before, after)
			}
		})
	}
}
