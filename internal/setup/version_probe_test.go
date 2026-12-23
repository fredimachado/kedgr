package setup

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

const silentAgent = "the installed agent did not answer within 10 seconds"

func TestSetupStopsWhenTheAgentVersionCannotBeRead(t *testing.T) {
	exe := elfFile(t, emX86)
	for name, tc := range map[string]struct {
		code int
		want string
	}{
		"the binary hangs":     {124, "reading the agent version: " + silentAgent},
		"timeout does not run": {125, "reading the agent version: the timeout command does not work on the server: exit code 125"},
	} {
		for _, dry := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", dry run"}[dry], func(t *testing.T) {
				f := setUpAgent(t, exe)
				f.probe = with(without(f.probe, "bin_sha="), "bin_sha="+strings.Repeat("9", 64))
				f.versionCode = tc.code
				s := agentSession(t, f, exe, dry, func(o *Options) {
					o.Build = Build{OS: "linux", Arch: "amd64", Path: exe, Version: "v1.2.3", Release: true}
				})
				got, ok := runSteps(s)
				if last := lastResult(got); ok || last.Status != StatusFailed || last.Detail != tc.want {
					t.Fatalf("got %+v, want %q", last, tc.want)
				}
				if s.staged.Binary || len(f.changes) != 0 {
					t.Errorf("staged = %v, changes = %q", s.staged.Binary, f.changes)
				}

				f.versionCode, f.version = 0, "kedgr v1.3.0 linux/amd64\n"
				if v, err := s.serverVersion(t.Context()); err != nil || v != "v1.3.0" {
					t.Errorf("the next read gives %q, %v; want the version, not the kept failure", v, err)
				}
			})
		}
	}
}

func TestAgentThatEndsWithAnErrorHasNoVersion(t *testing.T) {
	f := &agentFake{versionCode: 3}
	s := &Session{R: f}
	if v, err := s.serverVersion(t.Context()); err != nil || v != "" {
		t.Fatalf("version %q, %v", v, err)
	}
}

func TestNodeProtocolProbeIsLimited(t *testing.T) {
	for name, tc := range map[string]struct {
		res  Result
		err  error
		want string
	}{
		"hangs":      {res: Result{Code: 124}, want: "reading the agent's node protocol: " + silentAgent},
		"no command": {res: Result{Code: 2}, want: olderProtocolRefusal},
		"older":      {res: Result{Stdout: []byte("0\n")}, want: olderProtocolRefusal},
		"cancelled":  {err: context.Canceled, want: "reading the agent's node protocol: context canceled"},
		"transport":  {err: &SSHTransportError{Target: "ops@s1"}, want: "SSH connection to ops@s1 failed"},
	} {
		t.Run(name, func(t *testing.T) {
			r := &erroringResult{res: tc.res, err: tc.err}
			s := &Session{agentR: r, agentFacts: &Facts{AgentConfig: true, ServiceActive: true, SwarmState: "active", SwarmManager: true},
				Opts: Options{CheckAgentProtocol: true, NewAgentRunner: func() (Runner, error) { return nil, errors.New("already connected") }}}
			err := checkAgentProtocol(t.Context(), s)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if len(r.scripts) != 1 || !strings.Contains(r.scripts[0], "timeout --kill-after=1s 10s "+binPath+" agent node-protocol ") {
				t.Errorf("scripts %q", r.scripts)
			}
		})
	}
}

type erroringResult struct {
	res     Result
	err     error
	scripts []string
}

func (*erroringResult) Target() string { return "ops@s1" }
func (r *erroringResult) Run(_ context.Context, script string, _ io.Reader) (Result, error) {
	r.scripts = append(r.scripts, script)
	return r.res, r.err
}
