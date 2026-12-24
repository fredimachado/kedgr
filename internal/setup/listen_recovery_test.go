package setup

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/credstore"
)

const (
	recoveredIP     = "172.31.250.11"
	recoveryCommand = "kedgr setup -e ENV --host USER@SERVER --listen NEW:PORT"
	recoveryGuide   = "; see \"The server's address changed\" in the user guide"
	oldAddressGone  = "the agent listens on " + listenIP + ":7710, an address this server no longer has"
)

// readdressedAgent is a server with an installed agent whose address went from listenIP to addrs.
func readdressedAgent(t *testing.T, exe string, addrs ...string) *agentFake {
	t.Helper()
	f := setUpAgent(t, exe)
	f.prevCfg = true
	f.probe = without(f.probe, "addr=")
	for _, a := range addrs {
		f.probe = append(f.probe, "addr="+a+"/24")
	}
	return f
}

// moveTo asks an ordinary setup for the agent at ip:port.
func moveTo(ip string, port int) func(*Options) {
	return func(o *Options) { o.AllowListenMove, o.ListenIP, o.ListenPort = true, net.ParseIP(ip), port }
}

func stagedAgentFile(t *testing.T, f *agentFake) string {
	t.Helper()
	c, ok := f.find("cat > " + configPath + ".new")
	if !ok {
		t.Fatal("no agent configuration was staged")
	}
	return string(c.stdin)
}

func TestListenRecovery(t *testing.T) {
	exe := elfFile(t, emX86)
	for _, tc := range []struct {
		name, listen string
		port         int
	}{
		{"same port", recoveredIP + ":7710", 7710},
		{"another port", recoveredIP + ":7712", 7712},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := readdressedAgent(t, exe, recoveredIP)
			cli := filepath.Join(t.TempDir(), "cli.json")
			run := func(dry bool) []StepResult {
				t.Helper()
				f.calls, f.changes, f.restarts = nil, nil, 0
				s := agentSession(t, f, exe, dry, func(o *Options) {
					moveTo(recoveredIP, tc.port)(o)
					o.CLIConfig = cli
				})
				got, ok := runSteps(s)
				if !ok {
					t.Fatalf("dry=%v: %+v", dry, got)
				}
				return got
			}

			got := run(true)
			if r := stepOf(t, got, "config"); r.Status != StatusWouldChange || !strings.Contains(r.Detail, "listen "+tc.listen) {
				t.Errorf("preview = %+v", r)
			}
			if len(f.changes) != 0 {
				t.Errorf("the preview changed the server: %q", f.changes)
			}

			run(false)
			staged := stagedAgentFile(t, f)
			if want := strings.Replace(f.config, listenIP+":7710", tc.listen, 1); staged != want {
				t.Errorf("staged configuration = %s\nwant %s", staged, want)
			}
			if f.restarts != 1 {
				t.Errorf("restarts = %d, want 1", f.restarts)
			}

			f.config = staged
			got = run(false)
			if stepOf(t, got, "config").Status != StatusOK || stepOf(t, got, "service").Status != StatusOK || f.restarts != 0 {
				t.Errorf("a repeated run changed the agent: %s", statuses(got))
			}
		})
	}
}

func TestListenRecoveryRefusals(t *testing.T) {
	exe := elfFile(t, emX86)
	notMoved := "the agent listens on " + listenIP + ":7710; setup does not move it"
	missing := oldAddressGone + ": give the address back, or move the agent with " + recoveryCommand + recoveryGuide
	conflict := func(ip string) string {
		return oldAddressGone + ", and the manifest gives " + ip + " for it: correct the server's address in the manifest, then move the agent with " + recoveryCommand + recoveryGuide
	}
	noListen := func(manifestIP string) func(*Options) {
		return func(o *Options) {
			o.AllowListenMove, o.ListenIP, o.ListenPort = true, nil, 0
			o.DefaultListenIP = net.ParseIP(manifestIP)
		}
	}
	for _, tc := range []struct {
		name  string
		addrs []string
		mod   func(*Options)
		busy  bool
		want  string
	}{
		// Controls: the refusals that a move must not weaken.
		{name: "the server still has the old address", addrs: []string{listenIP, recoveredIP}, mod: moveTo(recoveredIP, 7710), want: notMoved},
		{name: "the server's addresses are unknown", mod: moveTo(recoveredIP, 7710), want: notMoved},
		{name: "only the port differs", addrs: []string{recoveredIP}, mod: moveTo(listenIP, 7711), want: notMoved},
		{name: "a run that may not move the agent", addrs: []string{recoveredIP}, mod: func(o *Options) {
			moveTo(recoveredIP, 7710)(o)
			o.AllowListenMove = false
		}, want: notMoved},

		{name: "no --listen", addrs: []string{recoveredIP}, mod: noListen(""), want: missing},
		{name: "the old --listen again", addrs: []string{recoveredIP}, mod: moveTo(listenIP, 7710), want: missing},
		{name: "only the manifest names the new address", addrs: []string{recoveredIP}, mod: noListen(recoveredIP), want: missing},
		{name: "the manifest names the old address", addrs: []string{recoveredIP}, mod: noListen(listenIP), want: conflict(listenIP)},
		{name: "--listen differs from the manifest", addrs: []string{recoveredIP}, mod: func(o *Options) {
			moveTo(recoveredIP, 7710)(o)
			o.DefaultListenIP = net.ParseIP("172.31.250.12")
		}, want: conflict("172.31.250.12")},
		{name: "address is still the old one under a new kedgr_address", addrs: []string{recoveredIP}, mod: func(o *Options) {
			moveTo(recoveredIP, 7710)(o)
			o.DefaultListenIP, o.SwarmIP = net.ParseIP(recoveredIP), net.ParseIP(listenIP)
		}, want: listenIP + " is not assigned to this server: the manifest's address for it must be one of its addresses"},
		{name: "the new address is not the server's", addrs: []string{recoveredIP}, mod: moveTo("172.31.250.12", 7710),
			want: "172.31.250.12 is not assigned to this server: --listen needs one of its addresses"},
		{name: "the new address is public", addrs: []string{"8.8.8.8"}, mod: moveTo("8.8.8.8", 7710), want: "the agent configuration would not be valid: listen address must be a loopback, private, or VPN IP"},
		{name: "the new address is in use while the agent runs", addrs: []string{recoveredIP}, mod: moveTo(recoveredIP, 7710), busy: true,
			want: "listen address " + recoveredIP + ":7710 is already in use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := readdressedAgent(t, exe, tc.addrs...)
			answer := "free\n"
			if tc.busy {
				answer = "busy\n"
			}
			s := agentSession(t, &listenReply{agentFake: f, result: Result{Stdout: []byte(answer)}}, exe, false, tc.mod)
			got, ok := runSteps(s)
			if ok || statuses(got) != "connect=ok check=failed" || lastResult(got).Detail != tc.want {
				t.Errorf("got %+v\nwant %s", got, tc.want)
			}
			if len(f.changes) != 0 {
				t.Errorf("the server changed before the refusal: %q", f.changes)
			}
		})
	}
}

func TestListenRecoveryRegistrations(t *testing.T) {
	exe := elfFile(t, emX86)
	const (
		others = "setup cannot move an agent with other registered servers"
		unread = "setup could not verify that no other server is registered, so it did not move the agent: give the server its old address back and upgrade the agent, or see \"The server's address changed\" in the user guide"
	)
	registered := &Result{Stdout: []byte("[\"abcdefghijklmnopqrstuvwxy\"]\n")}
	broken := &Result{Code: 1, Stderr: []byte("private diagnostic\n")}
	for _, tc := range []struct {
		name      string
		ids       *Result
		dry       bool
		trivy     TrivyChoice
		noCluster bool
		want      string // "" when the agent moves
	}{
		{name: "none"},
		{name: "one", ids: registered, want: others},
		{name: "one, dry run", ids: registered, dry: true, want: others},
		{name: "one, with a Trivy flag", ids: registered, trivy: TrivyChoice{Disable: true}, want: others},
		{name: "unreadable", ids: broken, want: unread},
		{name: "an agent without a cluster section has none", ids: broken, noCluster: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := readdressedAgent(t, exe, recoveredIP)
			f.registeredIDs = tc.ids
			if tc.noCluster {
				f.config = editConfigJSON(t, f.config, func(fields map[string]json.RawMessage) { delete(fields, "cluster") })
			}
			s := agentSession(t, f, exe, tc.dry, func(o *Options) {
				moveTo(recoveredIP, 7710)(o)
				o.Trivy = tc.trivy
			})
			got, ok := runSteps(s)
			if tc.want == "" {
				if !ok || !strings.Contains(stagedAgentFile(t, f), recoveredIP+":7710") {
					t.Fatalf("the agent did not move: %+v", got)
				}
				return
			}
			if ok || statuses(got) != "connect=ok check=failed" || lastResult(got).Detail != tc.want {
				t.Errorf("got %+v\nwant %s", got, tc.want)
			}
			if len(f.changes) != 0 {
				t.Errorf("the server changed before the refusal: %q", f.changes)
			}
		})
	}
}

func TestFailedListenRecoveryKeepsTheLocalEntryAndToken(t *testing.T) {
	exe := elfFile(t, emX86)
	oldURL, newURL := "http://"+listenIP+":7710", "http://"+recoveredIP+":7710"
	cli, before := writeCarryFixture(t, oldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(oldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	f := readdressedAgent(t, exe, recoveredIP)
	f.config, _ = existingConfig(t, func(c *agent.Config) {
		c.Tokens = []agent.Token{{Name: "admin", Scope: "admin", Digest: agent.Digest(carryOldToken)}}
	})
	f.waits = []int{1, 1} // neither the moved agent nor the restored one answers
	mod := func(o *Options) {
		moveTo(recoveredIP, 7710)(o)
		o.CLIConfig, o.Tokens = cli, store
	}

	got, ok := runSteps(agentSession(t, f, exe, false, mod))
	if ok || lastResult(got).Step != "service" || !strings.Contains(lastResult(got).Detail, "the new agent did not come up; the previous one was put back, but it does not answer either") {
		t.Fatalf("got %+v", got)
	}
	after, err := os.ReadFile(cli)
	if err != nil || string(after) != string(before) {
		t.Errorf("the CLI configuration changed: %s (%v)", after, err)
	}
	if token, err := store.Memory.Get(carryKey(oldURL)); err != nil || token != carryOldToken {
		t.Errorf("the saved token is gone: %v", err)
	}
	if store.Sets() != 0 || store.Deletes() != 0 {
		t.Errorf("the credential store changed: %d sets, %d deletes", store.Sets(), store.Deletes())
	}

	if got, ok := runSteps(agentSession(t, f, exe, false, mod)); !ok {
		t.Fatalf("the same command did not finish the move: %+v", got)
	}
	if got := readCarryURL(t, cli); got != newURL {
		t.Errorf("URL = %q, want %q", got, newURL)
	}
	if token, err := store.Memory.Get(carryKey(newURL)); err != nil || token != carryOldToken {
		t.Errorf("the saved token did not move: %v", err)
	}
	if _, err := store.Memory.Get(carryKey(oldURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Errorf("old account: %v, want ErrNotFound", err)
	}
}
