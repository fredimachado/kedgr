package setup

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type framedProbeCall struct {
	script string
	stdin  []byte
}

type framedProbeRunner struct {
	calls            []framedProbeCall
	hasV2            bool
	installSucceed   bool
	installBecomesV2 bool
	doctorOut        string
	serversOut       string
}

func (r *framedProbeRunner) Target() string { return "ops@s1" }

func (r *framedProbeRunner) Run(_ context.Context, script string, stdin io.Reader) (Result, error) {
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	r.calls = append(r.calls, framedProbeCall{script: script, stdin: in})
	switch {
	case strings.HasPrefix(script, "# check framed setup probe"):
		if r.hasV2 {
			return Result{Code: 0}, nil
		}
		return Result{Code: 1, Stderr: []byte("a framed-probe-capable Kedgr build is needed\n")}, nil
	case strings.HasPrefix(script, "# install setup probe"):
		if !r.installSucceed {
			return Result{Code: 1, Stderr: []byte("cannot install probe\n")}, nil
		}
		if r.installBecomesV2 {
			r.hasV2 = true
		}
		return Result{Code: 0}, nil
	case strings.Contains(script, "agent setup-probe doctor"):
		return Result{Code: 0, Stdout: []byte(r.doctorOut)}, nil
	case strings.Contains(script, "agent setup-probe servers"):
		return Result{Code: 0, Stdout: []byte(r.serversOut)}, nil
	}
	return Result{Code: 0}, nil
}

func TestFramedProbeRefusesV1WithoutSendingToken(t *testing.T) {
	const tok = "bty.v1-probe-secret"

	t.Run("doctorOnServer refuses without installable binary and never sends token", func(t *testing.T) {
		r := &framedProbeRunner{hasV2: false}
		s := &Session{
			R:    r,
			F:    &Facts{Arch: "amd64"},
			Opts: Options{Project: "shop", Env: "p5", ListenIP: net.ParseIP("127.0.0.1"), ListenPort: 7710, Build: Build{OS: "darwin", Arch: "arm64"}},
		}
		_, err := s.doctorOnServer(t.Context(), "127.0.0.1:7710", tok)
		if err == nil {
			t.Fatal("expected refusal when server only has a v1 probe")
		}
		if !strings.Contains(err.Error(), "kedgr-setup-probe/2") || !strings.Contains(err.Error(), "upgrade") {
			t.Fatalf("expected upgrade guidance, got: %v", err)
		}
		if strings.Contains(err.Error(), tok) {
			t.Fatalf("error leaked token: %v", err)
		}
		for i, c := range r.calls {
			if strings.Contains(string(c.stdin), tok) || strings.Contains(c.script, tok) {
				t.Fatalf("call %d sent token to server with v1-only probe: script=%q", i, c.script)
			}
			if strings.Contains(c.script, "agent setup-probe doctor") {
				t.Fatalf("call %d invoked setup-probe doctor without a v2 probe", i)
			}
		}
	})

	t.Run("serversOnAgent refuses without installable binary and never sends token", func(t *testing.T) {
		r := &framedProbeRunner{hasV2: false}
		s := &Session{
			agentR:     r,
			agentFacts: &Facts{Arch: "amd64"},
			Opts:       Options{Project: "shop", Env: "p5", Build: Build{OS: "darwin", Arch: "arm64"}},
		}
		_, err := s.serversOnAgent(t.Context(), "127.0.0.1:7710", tok)
		if err == nil {
			t.Fatal("expected refusal when agent server only has a v1 probe")
		}
		if !strings.Contains(err.Error(), "kedgr-setup-probe/2") || !strings.Contains(err.Error(), "upgrade") {
			t.Fatalf("expected upgrade guidance, got: %v", err)
		}
		if strings.Contains(err.Error(), tok) {
			t.Fatalf("error leaked token: %v", err)
		}
		for i, c := range r.calls {
			if strings.Contains(string(c.stdin), tok) || strings.Contains(c.script, tok) {
				t.Fatalf("call %d sent token to agent server with v1-only probe: script=%q", i, c.script)
			}
			if strings.Contains(c.script, "agent setup-probe servers") {
				t.Fatalf("call %d invoked setup-probe servers without a v2 probe", i)
			}
		}
	})
}

func TestFramedProbeInstallsCurrentProbeWhenMissing(t *testing.T) {
	const tok = "bty.install-probe-secret"
	bin := elfFile(t, emX86)
	for _, arch := range []string{"x86_64", "aarch64"} {
		t.Run("agent source from raw "+arch, func(t *testing.T) {
			x86, arm := elfFile(t, emX86), elfFile(t, emArm)
			want, worker := x86, "aarch64"
			if arch == "aarch64" {
				want, worker = arm, "x86_64"
			}
			r := &framedProbeRunner{installSucceed: true, installBecomesV2: true, serversOut: `[]`}
			s := &Session{agentR: r, agentFacts: &Facts{Arch: arch}, F: &Facts{Arch: worker}, Opts: Options{Binary: LocalBinaries(x86, arm)}}
			if _, err := s.serversOnAgent(t.Context(), "127.0.0.1:7710", tok); err != nil {
				t.Fatal(err)
			}
			if len(r.calls) != 4 || !bytes.Equal(r.calls[1].stdin, mustRead(t, want)) || len(r.calls[0].stdin) != 0 || len(r.calls[2].stdin) != 0 || string(r.calls[3].stdin) != tok+"\n"+ClusterSecretEnd {
				t.Fatalf("wrong probe source or token ordering: %+v", r.calls)
			}
			for i := 0; i < 3; i++ {
				if bytes.Contains(r.calls[i].stdin, []byte(tok)) || strings.Contains(r.calls[i].script, tok) {
					t.Fatal("token sent before probe was verified")
				}
			}
		})
	}

	t.Run("serversOnAgent installs v2 probe then sends framed token", func(t *testing.T) {
		r := &framedProbeRunner{
			hasV2:            false,
			installSucceed:   true,
			installBecomesV2: true,
			serversOut:       `[{"name":"pg","role":"manager","agent":true,"state":"ready","availability":"active","node":"agent"}]`,
		}
		s := &Session{
			agentR:     r,
			agentFacts: &Facts{Arch: "amd64"},
			Opts:       Options{Project: "shop", Env: "p5", Binary: LocalBinaries(bin)},
		}
		rows, err := s.serversOnAgent(t.Context(), "127.0.0.1:7710", tok)
		if err != nil {
			t.Fatalf("serversOnAgent failed after installing probe: %v", err)
		}
		if len(rows) != 1 || rows[0].Name != "pg" {
			t.Fatalf("unexpected rows: %+v", rows)
		}
		if len(r.calls) != 4 {
			t.Fatalf("expected 4 calls (check, install, recheck, servers), got %d", len(r.calls))
		}
		if !strings.HasPrefix(r.calls[0].script, "# check framed setup probe") || len(r.calls[0].stdin) != 0 {
			t.Fatalf("call 0 should check probe with empty stdin: %q", r.calls[0].script)
		}
		if !strings.HasPrefix(r.calls[1].script, "# install setup probe") || !strings.Contains(r.calls[1].script, guardProbePath) {
			t.Fatalf("call 1 should install probe to %s: %q", guardProbePath, r.calls[1].script)
		}
		if !strings.HasPrefix(r.calls[2].script, "# check framed setup probe") || len(r.calls[2].stdin) != 0 {
			t.Fatalf("call 2 should re-verify v2 probe: %q", r.calls[2].script)
		}
		if !strings.Contains(r.calls[3].script, "kedgr-setup-probe/2") || strings.Contains(r.calls[3].script, "kedgr-setup-probe/1") {
			t.Fatalf("call 3 must require kedgr-setup-probe/2 only: %q", r.calls[3].script)
		}
		if string(r.calls[3].stdin) != tok+"\n"+ClusterSecretEnd {
			t.Fatalf("call 3 stdin = %q, want framed token", r.calls[3].stdin)
		}
	})

	t.Run("installed binary still advertising v1 is refused without sending token", func(t *testing.T) {
		r := &framedProbeRunner{
			hasV2:            false,
			installSucceed:   true,
			installBecomesV2: false,
			doctorOut:        doctorBody(okChecks()),
		}
		s := &Session{
			R:    r,
			F:    &Facts{Arch: "amd64"},
			Opts: Options{Project: "shop", Env: "p5", ListenIP: net.ParseIP("127.0.0.1"), ListenPort: 7710, Binary: LocalBinaries(bin)},
		}
		_, err := s.doctorOnServer(t.Context(), "127.0.0.1:7710", tok)
		if err == nil || !strings.Contains(err.Error(), "kedgr-setup-probe/2") {
			t.Fatalf("expected v2 upgrade refusal, got %v", err)
		}
		for i, c := range r.calls {
			if strings.Contains(string(c.stdin), tok) {
				t.Fatalf("call %d leaked token on stdin", i)
			}
		}
	})
}

func TestFramedProbeShellRejectsV1AndPrefersV2(t *testing.T) {
	dir, tools := shellFixture(t)
	const tok = "bty.shell-secret-token"
	received := filepath.Join(dir, "v1-received")
	v2Received := filepath.Join(dir, "v2-received")

	shellTool(t, tools, "timeout", `shift 2; exec "$@"`)
	shellTool(t, tools, "kedgr", `
if [ "$1" = agent ] && [ "$2" = setup-probe ] && [ "$3" = version ]; then
  printf 'kedgr-setup-probe/1\n'
  exit 0
fi
cat > `+shellQuote(received)+`
exit 0
`)

	// Only v1 probe present: checkFramedProbeScript must fail and never invoke v1 with token.
	checkScript := strings.ReplaceAll(checkFramedProbeScript(), binPath, filepath.Join(tools, "kedgr"))
	if err := runShell(t, checkScript, "", tools, dir); err == nil {
		t.Fatal("checkFramedProbeScript accepted a kedgr-setup-probe/1 binary")
	}

	// Even if selectFramedProbeScript + exec runs with stdin, v1 must never be executed or read stdin.
	execScript := strings.ReplaceAll(
		selectFramedProbeScript()+"exec "+probeAsAgent+`"$probe_bin" agent setup-probe doctor --listen '127.0.0.1:7710' --scope 'shop/p5'`,
		binPath, filepath.Join(tools, "kedgr"),
	)
	if err := runShell(t, execScript, tok+"\n"+ClusterSecretEnd, tools, dir); err == nil {
		t.Fatal("selectFramedProbeScript accepted a kedgr-setup-probe/1 binary")
	}
	if _, err := os.Stat(received); err == nil {
		t.Fatal("v1 probe was executed and received stdin")
	}

	// Install a v2 probe at guardProbePath alongside the v1 binPath: v2 must be chosen, v1 untouched.
	shellTool(t, tools, "kedgr.setup-probe", `
if [ "$1" = agent ] && [ "$2" = setup-probe ] && [ "$3" = version ]; then
  printf 'kedgr-setup-probe/2\n'
  exit 0
fi
cat > `+shellQuote(v2Received)+`
exit 0
`)
	if err := runShell(t, checkScript, "", tools, dir); err != nil {
		t.Fatalf("checkFramedProbeScript rejected v2 guard probe: %v", err)
	}
	if err := runShell(t, execScript, tok+"\n"+ClusterSecretEnd, tools, dir); err != nil {
		t.Fatalf("selectFramedProbeScript failed with v2 guard probe: %v", err)
	}
	if _, err := os.Stat(received); err == nil {
		t.Fatal("v1 probe received stdin when v2 guard probe was available")
	}
	got, err := os.ReadFile(v2Received)
	if err != nil || string(got) != tok+"\n"+ClusterSecretEnd {
		t.Fatalf("v2 probe stdin = %q, err = %v", got, err)
	}
}
