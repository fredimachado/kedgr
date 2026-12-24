package cli

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/setup"
)

const (
	staleNodeID = "nodeapi100000000000000001"
	// A run that stopped before its own daemon-reload leaves systemd with the old unit.
	nodeRestartCommand = "systemctl daemon-reload && systemctl restart kedgr-node 2>&1"
	nodeStartCommand   = "systemctl daemon-reload && systemctl start kedgr-node 2>&1"
)

// staleNodeFixture is a joined worker whose files all match. The agent refuses a node that has not restarted since one
// of them changed, as it does when node.json holds a token the old process never read.
func staleNodeFixture(t *testing.T, serverDigest string) (string, *nodeFakeHost, *nodeFakeHost, map[string]*recordingRunner) {
	t.Helper()
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	fake := newJoinClusterFake(t, staleNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		serverDigest: serverDigest,
	}
	box := makeExistingNodeBox(t, fake, staleNodeID, "")
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
		box.mu.Lock()
		defer box.mu.Unlock()
		state := "current"
		if box.nodeStale {
			state = "refused"
		}
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: state}}, nil
	})
	return dir, mgr, box, rec
}

func nodeReport(t *testing.T, dir string, extra ...string) (int, setup.StepResult) {
	t.Helper()
	args := append([]string{"-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json"}, extra...)
	code, out, errout := runSetupCtx(t.Context(), args...)
	reports := decodeSetupReports(t, out)
	if len(reports) != 1 {
		t.Fatalf("exit %d, stderr %q\n%s", code, errout, out)
	}
	return code, findTrivyReportStep(t, reports[0], "node")
}

func TestNodeStepRestartsAStaleService(t *testing.T) {
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	synctest.Test(t, func(t *testing.T) {
		dir, mgr, box, rec := staleNodeFixture(t, testNodeDigest)
		box.nodeStale = true

		code, step := nodeReport(t, dir)
		if code != 0 || step.Status != setup.StatusChanged || step.Detail != "restarted kedgr-node" {
			t.Fatalf("exit %d, node step = %+v, want changed / restarted kedgr-node", code, step)
		}
		if len(box.restartConfigs) != 1 || box.nodeConfigWrites != 0 || mgr.registerCount != 0 {
			t.Fatalf("restarts=%d config writes=%d registrations=%d, want one restart alone", len(box.restartConfigs), box.nodeConfigWrites, mgr.registerCount)
		}

		if !slices.Contains(rec["ops@api1"].scripts, nodeRestartCommand) {
			t.Errorf("restart was not sent as %q", nodeRestartCommand)
		}

		code, step = nodeReport(t, dir)
		if code != 0 || step.Status != setup.StatusOK || step.Detail != "kedgr-node is current" || len(box.restartConfigs) != 1 {
			t.Fatalf("rerun: exit %d, node step = %+v, restarts=%d", code, step, len(box.restartConfigs))
		}
	})
}

func TestNodeStepFinishesARunInterruptedBeforeTheRestart(t *testing.T) {
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	synctest.Test(t, func(t *testing.T) {
		dir, mgr, box, _ := staleNodeFixture(t, "")
		box.dropRestart = true

		code, step := nodeReport(t, dir)
		if code != 1 || step.Status != setup.StatusFailed || !strings.Contains(step.Detail, "ssh disconnected") {
			t.Fatalf("interrupted run: exit %d, node step = %+v", code, step)
		}
		if box.nodeConfigWrites != 1 || len(box.restartConfigs) != 0 {
			t.Fatalf("interrupted run: config writes=%d restarts=%d", box.nodeConfigWrites, len(box.restartConfigs))
		}

		code, step = nodeReport(t, dir)
		if code != 0 || step.Status != setup.StatusChanged || step.Detail != "restarted kedgr-node" {
			t.Fatalf("next run: exit %d, node step = %+v, want changed / restarted kedgr-node", code, step)
		}
		if len(box.restartConfigs) != 1 || mgr.registerCount != 1 {
			t.Fatalf("next run: restarts=%d registrations=%d", len(box.restartConfigs), mgr.registerCount)
		}
	})
}

func TestNodeStepDryRunOfAStaleService(t *testing.T) {
	for _, tc := range []struct {
		name            string
		active          bool
		detail, command string
	}{
		{"running", true, "would restart kedgr-node", nodeRestartCommand},
		// The unit keeps the timestamp of its last start, so a stopped one can look older than its files.
		{"stopped", false, "would update kedgr-node", nodeStartCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, box, _ := staleNodeFixture(t, testNodeDigest)
			box.nodeStale, box.nodeActive = true, tc.active

			code, step := nodeReport(t, dir, "--dry-run", "--verbose")
			if code != 0 || step.Status != setup.StatusWouldChange || step.Detail != tc.detail {
				t.Fatalf("exit %d, node step = %+v, want would-change %q", code, step, tc.detail)
			}
			if step.Commands == nil || !slices.Contains(*step.Commands, tc.command) {
				t.Errorf("node step commands = %v, want %q", step.Commands, tc.command)
			}
			if len(box.restartConfigs) != 0 || box.startedNode {
				t.Error("dry run started or restarted kedgr-node")
			}
		})
	}
}
