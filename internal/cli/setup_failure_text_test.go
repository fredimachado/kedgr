package cli

import (
	"context"
	"io"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/setup"
)

// partialOutputRunner fails the script that contains marker after it printed stdout, with nothing on stderr.
type partialOutputRunner struct {
	setup.Runner
	marker, stdout string
	failed         bool
}

func (r *partialOutputRunner) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	if !strings.Contains(script, r.marker) {
		return r.Runner.Run(ctx, script, stdin)
	}
	r.failed = true
	return setup.Result{Stdout: []byte(r.stdout), Code: 1}, nil
}

func TestNodeSetupReportsFailuresWithoutPrivateOutput(t *testing.T) {
	const printed = `{"token_digest":"private-file-content"}`
	for name, tc := range map[string]struct {
		host, marker, want string
	}{
		"agent.json read":  {"ops@pg", "cat /etc/kedgr/agent.json", "the agent's server is not set up"},
		"node.json write":  {"ops@api1", "chmod 0640", "writing /etc/kedgr/node.json: exit code 1"},
		"node unit write":  {"ops@api1", "kedgr-node.service.XXXXXX", "installing /etc/systemd/system/kedgr-node.service: exit code 1"},
		"binary swap":      {"ops@api1", "mv -f /usr/local/bin/kedgr.new", "activating /usr/local/bin/kedgr: exit code 1"},
		"node-label":       {"ops@pg", " agent node-label", "exit code 1"},
		"systemctl enable": {"ops@api1", "systemctl enable kedgr-node", "enabling kedgr-node: " + strings.ReplaceAll(printed, `"`, `\"`)},
		"systemctl start":  {"ops@api1", "systemctl start kedgr-node", "starting kedgr-node: " + strings.ReplaceAll(printed, `"`, `\"`)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeClusterManifest(t, twoServerNodeOverlay)
			const joinNodeID = "nodeapi100000000000000001"
			fake := newJoinClusterFake(t, joinNodeID)
			hosts := map[string]setup.Runner{
				"ops@pg": &nodeFakeHost{
					joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				},
				"ops@api1": &nodeFakeHost{
					joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), fake: fake, nodeID: joinNodeID},
				},
			}
			r := &partialOutputRunner{Runner: hosts[tc.host], marker: tc.marker, stdout: printed}
			hosts[tc.host] = r
			withRecordedRunners(t, hosts)
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) { return nil, nil })

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || !r.failed || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, script failed %v, want %q\nstdout:\n%s\nstderr:\n%s", code, r.failed, tc.want, out, errout)
			}
			if !strings.Contains(tc.want, "private-file-content") && strings.Contains(out+errout, "private-file-content") {
				t.Errorf("the failed script's output is shown:\n%s%s", out, errout)
			}
		})
	}
}
