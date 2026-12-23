package setup

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

const printedFile = `{"tokens":[{"digest":"private-file-content"}]}`

// partialReadRunner fails scripts the way a read that breaks off does: a part of the output, exit 1 and no diagnostic.
type partialReadRunner struct {
	Runner
	fail   func(call int, script string) bool
	stdout string
	calls  int
	failed string
}

func (r *partialReadRunner) Run(ctx context.Context, script string, stdin io.Reader) (Result, error) {
	r.calls++
	if r.fail(r.calls, script) {
		r.failed = script
		if stdin != nil {
			if _, err := io.Copy(io.Discard, stdin); err != nil {
				return Result{}, err
			}
		}
		return Result{Stdout: []byte(r.stdout), Code: 1}, nil
	}
	return r.Runner.Run(ctx, script, stdin)
}

// Every script of a run fails in turn, so a new step is covered without a new case.
func TestFailedScriptsDoNotShowWhatTheyPrinted(t *testing.T) {
	exe := elfFile(t, emX86)
	key := writeKey(t, []byte(strings.Repeat("k", 32)))
	// These two have nothing private to print and report their failures on stdout.
	reportsOnStdout := map[string]bool{loginScript: true, enableScript: true}
	for name, flow := range map[string]struct {
		server func() *agentFake
		opts   func(*Options)
	}{
		"first install": {func() *agentFake { return freshAgentServer(t) }, func(o *Options) { o.KeyFile = key }},
		"upgrade": {func() *agentFake {
			f := setUpAgent(t, exe)
			f.probe = with(without(f.probe, "bin_sha="), "bin_sha="+strings.Repeat("9", 64))
			return f
		}, func(o *Options) { o.NewToken = true }},
	} {
		t.Run(name, func(t *testing.T) {
			run := func(i int) (*partialReadRunner, []StepResult, bool) {
				r := &partialReadRunner{Runner: flow.server(), stdout: printedFile, fail: func(call int, _ string) bool { return call == i }}
				got, ok := runSteps(agentSession(t, r, exe, false, flow.opts))
				return r, got, ok
			}
			whole, got, ok := run(0)
			if !ok {
				t.Fatalf("no script failed: %+v", got)
			}
			read, shown := false, 0
			for i := 1; i <= whole.calls; i++ {
				r, got, _ := run(i)
				report, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				leaked := strings.Contains(string(report), "private-file-content")
				if leaked != reportsOnStdout[r.failed] {
					t.Errorf("shown = %v for the script %q: %+v", leaked, r.failed, lastResult(got))
				}
				if leaked {
					shown++
				}
				if r.failed == "cat "+configPath {
					read = true
					if last := lastResult(got); last.Status != StatusFailed || last.Detail != "reading "+configPath+": exit code 1" {
						t.Errorf("failed read = %+v", last)
					}
				}
			}
			if shown == 0 {
				t.Error("no script that reports on stdout failed")
			}
			if name == "upgrade" && !read {
				t.Error("the run never read the agent configuration")
			}
		})
	}
}

func TestFailedConfigReadsOutsideTheAgentSteps(t *testing.T) {
	exe := elfFile(t, emX86)
	for name, tc := range map[string]struct {
		script string
		run    func(Runner) error
	}{
		"cluster step": {"cat " + configPath, func(r Runner) error {
			s := &Session{agentR: r, agentFacts: &Facts{AgentConfig: true, ServiceActive: true, SwarmState: "active", SwarmManager: true},
				Opts: Options{NewAgentRunner: func() (Runner, error) { return r, nil }, AgentServer: "pg", AgentAddress: listenIP}}
			_, _, err := nodeClusterStep(t.Context(), s)
			return err
		}},
		"cluster credential": {"cat " + configPath, func(r Runner) error {
			return SetClusterSecret(t.Context(), r, "NAME", []byte("value"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := &partialReadRunner{Runner: setUpAgent(t, exe), stdout: printedFile, fail: func(_ int, script string) bool { return script == tc.script }}
			err := tc.run(r)
			if r.failed == "" || err == nil || strings.Contains(err.Error(), "private-file-content") {
				t.Fatalf("failed %q, err %v", r.failed, err)
			}
		})
	}
}

// A login shell or a forced command that turns the login away says why on stdout, and so does a script that ends in 2>&1.
func TestFailuresReportedOnStdoutKeepTheirText(t *testing.T) {
	const reason = "This account is currently not available."
	noNetwork := probeWith(map[string]string{"network": ""})
	for name, tc := range map[string]struct {
		script string
		run    func(Runner) error
	}{
		"login": {loginScript, func(r Runner) error { _, err := Connect(t.Context(), r); return err }},
		"network": {networkCreateScript("p5net"), func(r Runner) error {
			s := &Session{R: r, Opts: Options{Network: "p5net", ListenIP: net.ParseIP(listenIP)}}
			_, _, err := networkStep(t.Context(), s)
			return err
		}},
		"stopping the node": {"systemctl disable --now " + nodeUnitName + " 2>&1", func(r Runner) error {
			_, _, err := leaveNodeStep(t.Context(), &Session{R: r})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			server := &nodeProbeServer{fakeServer: newServer(noNetwork)}
			r := &partialReadRunner{Runner: server, stdout: reason + "\n", fail: func(_ int, script string) bool { return script == tc.script }}
			err := tc.run(r)
			if r.failed == "" || err == nil || !strings.HasSuffix(err.Error(), ": "+reason) {
				t.Fatalf("failed %q, err %v", r.failed, err)
			}
		})
	}
}

// nodeProbeServer runs kedgr-node.
type nodeProbeServer struct{ *fakeServer }

func (s *nodeProbeServer) Run(ctx context.Context, script string, stdin io.Reader) (Result, error) {
	if script == probeNodeBoxScript {
		return Result{Stdout: []byte("node_active=active\nnode_enabled=enabled\nnode_config=\n")}, nil
	}
	return s.fakeServer.Run(ctx, script, stdin)
}

// stdoutReporters are the only functions that may show a failed script's stdout, with how often each does and why its script
// has nothing private to print there. A script that prints a file, a key, a token or a configuration never belongs here.
var stdoutReporters = map[string]struct {
	uses int
	why  string
}{
	"Connect -> failureOutput":      {1, "a login shell or a forced command refuses the login on stdout; the script prints the user ID and name"},
	"changeMerged -> failureOutput": {1, "the scripts of the callers below end in 2>&1"},
	"networkStep -> changeMerged":   {1, "docker network create prints a network ID"},
	"serviceStep -> changeMerged":   {1, "systemctl enable prints the links it made"},
	"leaveNodeStep -> changeMerged": {1, "systemctl disable prints the links it removed"},
	"nodeStep -> changeMerged":      {3, "systemctl enable, start and restart print links and job results"},
}

func TestStdoutReporters(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			owner, node := "package level", ast.Node(decl)
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner, node = fn.Name.Name, fn.Body
			}
			ast.Inspect(node, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && (id.Name == "failureOutput" || id.Name == "changeMerged") {
					got[owner+" -> "+id.Name]++
				}
				return true
			})
		}
	}
	want := map[string]int{}
	for use, rule := range stdoutReporters {
		want[use] = rule.uses
	}
	if !maps.Equal(got, want) {
		t.Errorf("functions that show a failed script's stdout:\n%v\nwant:\n%v\nadd one to stdoutReporters only when its script has nothing private to print", got, want)
	}
}
