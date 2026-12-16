package setup

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProbeCapturesIngressInspectFailure(t *testing.T) {
	for _, tc := range []struct{ name, inspect, want string }{
		{"failure with stderr", `echo '[{"Subnet":"10.1.0.0/24"}]'; echo 'daemon timed out' >&2; exit 1`, "ingress_error=daemon timed out"},
		{"failure without stderr", `exit 1`, "ingress_error=inspect exited 1"},
		{"successful empty IPAM", `echo '[]'`, "ingress_subnets=[]"},
		{"successful IPAM with warning", `echo 'warning' >&2; echo '[{"Subnet":"10.1.0.0/24"}]'`, `ingress_subnets=[{"Subnet":"10.1.0.0/24"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, tools := shellFixture(t)
			shellTool(t, tools, "ip", `echo "2: eth0 inet 192.168.50.5/24 scope global eth0"`)
			shellTool(t, tools, "systemctl", `case "$1" in is-active) echo active;; is-enabled) echo enabled;; esac`)
			shellTool(t, tools, "docker", `case "$1 $2" in
				"info --format") echo 'active true';;
				"network inspect") case "$*" in *ingress) `+tc.inspect+`;; *) echo 'overlay swarm true p5net [{"Subnet":"172.20.0.0/24"}]';; esac;;
				*) echo 'Docker version 29.9.3, build test';;
			esac`)
			script, _, _ := strings.Cut(probeCommand("p5net"), "f=/etc/kedgr/agent.json")
			cmd := exec.Command("sh", "-c", script+"\nexit 0\n")
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("probe: %v: %s", err, out)
			}
			if !strings.Contains(string(out), tc.want+"\n") {
				t.Errorf("probe output = %q, want %q", out, tc.want)
			}
			if tc.name == "failure with stderr" && strings.Contains(string(out), "ingress_subnets=") {
				t.Errorf("failed inspect supplied subnet: %q", out)
			}
		})
	}
}

func TestProbePreservesDockerBuildJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const buildJSON = `"6a43e3d" "Docker Engine\\Community"`
	var buildLine string
	for _, line := range strings.Split(probeCommand("p5net"), "\n") {
		if strings.Contains(line, "docker_build=") {
			buildLine = line
			break
		}
	}
	if buildLine == "" {
		t.Fatal("Docker build query missing")
	}
	cmd := exec.Command("sh", "-c", "docker() { printf '%s\\n' "+shellQuote(buildJSON)+"; }; t=; "+buildLine)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build probe: %v: %s", err, out)
	}
	if want := "docker_build=" + buildJSON + "\n"; string(out) != want {
		t.Fatalf("build probe output = %q, want %q; preserve JSON bytes with fixed-format printf", out, want)
	}
	f := ParseFacts("docker_version=29.9.3\n" + string(out))
	if _, ok := f.DockerBuild(); ok || f.DockerBuildRead {
		t.Fatal("platform grammar accepted a literal backslash")
	}
}

func TestProbePreservesNetworkOptionsJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const optionsJSON = `{"encrypted":"","other":"back\\slash"}`
	var optionsLine string
	for _, line := range strings.Split(probeCommand("p5net"), "\n") {
		if strings.Contains(line, "network_options=") {
			optionsLine = line
			break
		}
	}
	if optionsLine == "" {
		t.Fatal("network options query missing")
	}
	cmd := exec.Command("sh", "-c", "docker() { printf '%s\\n' "+shellQuote(optionsJSON)+"; }; t=; "+optionsLine)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("options probe: %v: %s", err, out)
	}
	if want := "network_options=" + optionsJSON + "\n"; string(out) != want {
		t.Fatalf("options probe output=%q want %q", out, want)
	}
	if got := ParseFacts(string(out)).NetworkOptions["other"]; got != `back\slash` {
		t.Fatalf("option=%q", got)
	}
}

// localtimeFragment is the probe's /etc/localtime block, reading path instead.
func localtimeFragment(t *testing.T, path string) string {
	t.Helper()
	script := probeCommand("p5net")
	start := strings.Index(script, "/etc/localtime")
	end := strings.Index(script, "\ntb=")
	if start < 0 || end < start {
		t.Fatal("probe localtime block missing")
	}
	start = strings.LastIndex(script[:start], "\n") + 1
	return "set -f\n" + strings.ReplaceAll(script[start:end], "/etc/localtime", shellQuote(path)) + "\nexit 0\n"
}

func TestProbeCopiesBoundedLocaltime(t *testing.T) {
	// The server probe targets Linux and depends on GNU stat and base64 flags.
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux probe tools")
	}
	root, tools := shellFixture(t)
	newYork := goZoneTZif(t, "America/New_York")
	zoneinfo := filepath.Join(root, "zoneinfo", "America")
	if err := os.MkdirAll(zoneinfo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zoneinfo, "New_York"), newYork, 0o644); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(root, "copied")
	if err := os.WriteFile(copied, newYork, 0o644); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(root, "linked")
	if err := os.Symlink(filepath.Join(zoneinfo, "New_York"), linked); err != nil {
		t.Fatal(err)
	}
	// A valid zone padded past the limit still parses, so only the remote cap keeps it out.
	oversized := filepath.Join(root, "oversized")
	if err := os.WriteFile(oversized, append(bytes.Clone(newYork), make([]byte, 64<<10)...), 0o644); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(root, "unreadable")
	if err := os.WriteFile(unreadable, newYork, 0o000); err != nil {
		t.Fatal(err)
	}
	failingTools := filepath.Join(root, "failing")
	if err := os.Mkdir(failingTools, 0o700); err != nil {
		t.Fatal(err)
	}
	shellTool(t, failingTools, "base64", "cat >/dev/null; exit 1")

	run := func(t *testing.T, path, extraPath string) string {
		t.Helper()
		cmd := exec.Command("sh", "-c", localtimeFragment(t, path))
		cmd.Env = append(os.Environ(), "PATH="+extraPath+tools+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("probe: %v: %s", err, out)
		}
		return string(out)
	}

	t.Run("regular copy supplies its rules", func(t *testing.T) {
		out := run(t, copied, "")
		if strings.Contains(out, "zone_name=") {
			t.Fatalf("copy claimed a zone name: %q", out)
		}
		f := ParseFacts(out)
		if f.ZoneLocation == nil {
			t.Fatalf("copy supplied no rules: %q", out)
		}
		summer := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC).In(f.ZoneLocation).Format("-0700 MST")
		winter := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC).In(f.ZoneLocation).Format("-0700 MST")
		if summer != "-0400 EDT" || winter != "-0500 EST" {
			t.Fatalf("copied rules give %q and %q", summer, winter)
		}
	})
	t.Run("symlink keeps its name", func(t *testing.T) {
		out := run(t, linked, "")
		if f := ParseFacts(out); f.ZoneName != "America/New_York" || strings.Contains(out, "zone_tzif=") {
			t.Fatalf("symlink output = %q", out)
		}
	})
	t.Run("oversized copy is not sent", func(t *testing.T) {
		if out := run(t, oversized, ""); strings.Contains(out, "zone_tzif=") {
			t.Fatalf("oversized copy sent %d bytes of output", len(out))
		}
	})
	t.Run("unreadable copy is not sent", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a mode 000 file")
		}
		if out := run(t, unreadable, ""); strings.Contains(out, "zone_tzif=") || strings.Contains(out, "zone_name=") {
			t.Fatalf("unreadable copy output = %q", out)
		}
	})
	t.Run("failed encoding is not sent", func(t *testing.T) {
		if out := run(t, copied, failingTools+":"); strings.Contains(out, "zone_tzif=") {
			t.Fatalf("failed encoding output = %q", out)
		}
	})
	t.Run("failed read is not sent", func(t *testing.T) {
		readTools := filepath.Join(root, "read-failure")
		if err := os.Mkdir(readTools, 0o700); err != nil {
			t.Fatal(err)
		}
		shellTool(t, readTools, "head", `/usr/bin/head "$@"; exit 1`)
		if out := run(t, copied, readTools+":"); strings.Contains(out, "zone_tzif=") {
			t.Fatal("failed read emitted a zone fact")
		}
	})
	t.Run("growth after size observation is bounded", func(t *testing.T) {
		growthTools := filepath.Join(root, "growth")
		if err := os.Mkdir(growthTools, 0o700); err != nil {
			t.Fatal(err)
		}
		readPath := filepath.Join(root, "read-bytes")
		shellTool(t, growthTools, "stat", "echo "+strconv.Itoa(len(newYork)))
		shellTool(t, growthTools, "head", `/usr/bin/head "$@" > `+shellQuote(readPath)+`; cat `+shellQuote(readPath))
		if out := run(t, oversized, growthTools+":"); strings.Contains(out, "zone_tzif=") {
			t.Fatal("growing copy emitted a zone fact")
		}
		info, err := os.Stat(readPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() != 65537 {
			t.Fatalf("read %d bytes after growth, want 65537", info.Size())
		}
	})
	t.Run("missing file sends nothing", func(t *testing.T) {
		if out := run(t, filepath.Join(root, "absent"), ""); out != "" {
			t.Fatalf("missing file output = %q", out)
		}
	})
}

func TestProbeEmitsClockAndZone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	_, tail, ok := strings.Cut(probeCommand("p5net"), "f=/etc/kedgr/agent.json")
	if !ok {
		t.Fatal("probe tail missing")
	}
	cmd := exec.Command("sh", "-c", "f=/etc/kedgr/agent.json"+tail)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe tail: %v: %s", err, out)
	}
	f := ParseFacts(string(out))
	if f.ServerTime.IsZero() || f.ZoneOffset == "" || f.ZoneAbbr == "" {
		t.Fatalf("missing clock/zone from real probe: time=%v off=%q abbr=%q\nraw:\n%s", f.ServerTime, f.ZoneOffset, f.ZoneAbbr, out)
	}
}
