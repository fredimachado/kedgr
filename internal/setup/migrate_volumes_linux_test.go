//go:build linux

package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The volume check runs the helper whenever systemd reports Docker's service active, with or without a docker command on
// the PATH: the helper talks to the socket. A server whose service is not active answers no-docker only when nothing shows
// Docker there (no unit, nothing at the socket, no docker command), and docker-stopped on any sign of it. Neither answer
// runs Docker or the helper, so nothing contacts Docker while it is not active (review F2, R471-F1).
func TestVolumeCheckScriptUnderSh(t *testing.T) {
	const isActive, catUnit = "systemctl is-active docker\n", "systemctl cat docker.service\n"
	helper := "kedgr agent handoff-volumes SOCKET name1 name2\n"
	for name, tc := range map[string]struct {
		docker, unit, socket, helper bool
		active                       string
		want, ran                    string
	}{
		"nothing at all":                  {active: "inactive\n", helper: true, want: "no-docker\n", ran: isActive + catUnit},
		"no CLI, unit present, inactive":  {unit: true, active: "inactive\n", helper: true, want: "docker-stopped\n", ran: isActive + catUnit},
		"no CLI, no unit, socket present": {socket: true, active: "inactive\n", helper: true, want: "docker-stopped\n", ran: isActive + catUnit},
		"a CLI alone, inactive":           {docker: true, active: "inactive\n", helper: true, want: "docker-stopped\n", ran: isActive + catUnit},
		"Docker stopped":                  {docker: true, unit: true, socket: true, active: "inactive\n", helper: true, want: "docker-stopped\n", ran: isActive + catUnit},
		"active service, no CLI":          {unit: true, socket: true, active: "active\n", helper: true, want: "the helper's line\n", ran: isActive + helper},
		"no helper":                       {docker: true, unit: true, socket: true, active: "active\n", want: "no-helper\n", ran: isActive},
		"the helper":                      {docker: true, unit: true, socket: true, active: "active\n", helper: true, want: "the helper's line\n", ran: isActive + helper},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			ran := filepath.Join(dir, "ran")
			socket := filepath.Join(dir, "docker.sock")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			fake := func(path, name, body string) {
				t.Helper()
				script := "#!/bin/sh\nprintf '%s\\n' " + shellQuote(name) + "\" $*\" >> " + shellQuote(ran) + "\n" + body
				if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			unit := "exit 1\n"
			if tc.unit {
				unit = "printf '[Unit]\\n'\n"
			}
			fake(filepath.Join(bin, "systemctl"), "systemctl",
				"case $1 in is-active) printf '%s' "+shellQuote(tc.active)+" ;; cat) "+unit+" ;; *) exit 9 ;; esac\n")
			if tc.docker {
				fake(filepath.Join(bin, "docker"), "docker", "")
			}
			if tc.socket {
				if err := os.WriteFile(socket, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			kedgr := filepath.Join(dir, "kedgr")
			if tc.helper {
				fake(kedgr, "kedgr", "printf 'the helper'\"'\"'s line\\n'\n")
			}
			cmd := exec.Command("/bin/sh", "-c", volumeCheckScript("h="+shellQuote(kedgr)+"\n", socket, []string{"name1", "name2"}))
			cmd.Env = []string{"PATH=" + bin}
			out, err := cmd.Output()
			if err != nil || string(out) != tc.want {
				t.Fatalf("script answered %q, %v, want %q", out, err, tc.want)
			}
			log, err := os.ReadFile(ran)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if got := strings.ReplaceAll(string(log), socket, "SOCKET"); got != tc.ran {
				t.Fatalf("ran %q, want %q", got, tc.ran)
			}
		})
	}
}

// nodeLabelsScript never calls Docker while systemd says Docker is not active: nothing showing Docker answers inactive,
// any sign of installed Docker (unit, socket, or CLI) answers docker-stopped. When active, inactive Swarm answers
// inactive, active Swarm inspects self, and unknown Swarm states or missing docker CLI exit non-zero.
func TestNodeLabelsScriptUnderSh(t *testing.T) {
	const isActive, catUnit = "systemctl is-active docker\n", "systemctl cat docker.service\n"
	for name, tc := range map[string]struct {
		active   string
		docker   bool
		unit     bool
		socket   bool
		swarm    string
		inspect  string
		want     string
		wantFail bool
		wantRan  string
	}{
		"no Docker at all": {
			active: "inactive\n", want: "inactive\n",
			wantRan: isActive + catUnit,
		},
		"Docker stopped, unit present": {
			active: "inactive\n", unit: true, want: "docker-stopped\n",
			wantRan: isActive + catUnit,
		},
		"Docker stopped, socket present": {
			active: "inactive\n", socket: true, want: "docker-stopped\n",
			wantRan: isActive + catUnit,
		},
		"Docker stopped, CLI present": {
			active: "inactive\n", docker: true, want: "docker-stopped\n",
			wantRan: isActive + catUnit,
		},
		"Docker active, Swarm inactive": {
			active: "active\n", docker: true, swarm: "inactive\n", want: "inactive\n",
			wantRan: isActive + "docker --host unix://SOCKET info --format {{.Swarm.LocalNodeState}}\n",
		},
		"Docker active, Swarm active": {
			active: "active\n", docker: true, swarm: "active\n", inspect: `{"tier":"api"}` + "\n", want: `{"tier":"api"}` + "\n",
			wantRan: isActive + "docker --host unix://SOCKET info --format {{.Swarm.LocalNodeState}}\ndocker --host unix://SOCKET node inspect self --format {{json .Spec.Labels}}\n",
		},
		"Docker active, Swarm error": {
			active: "active\n", docker: true, swarm: "error\n", wantFail: true,
			wantRan: isActive + "docker --host unix://SOCKET info --format {{.Swarm.LocalNodeState}}\n",
		},
		"Docker active, no docker CLI": {
			active: "active\n", docker: false, wantFail: true,
			wantRan: isActive,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			ran := filepath.Join(dir, "ran")
			socket := filepath.Join(dir, "docker.sock")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			fake := func(path, name, body string) {
				t.Helper()
				script := "#!/bin/sh\nprintf '%s\\n' " + shellQuote(name) + "\" $*\" >> " + shellQuote(ran) + "\n" + body
				if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			unit := "exit 1\n"
			if tc.unit {
				unit = "printf '[Unit]\\n'\n"
			}
			fake(filepath.Join(bin, "systemctl"), "systemctl",
				"case $1 in is-active) printf '%s' "+shellQuote(tc.active)+" ;; cat) "+unit+" ;; *) exit 9 ;; esac\n")
			if tc.docker {
				fake(filepath.Join(bin, "docker"), "docker",
					"case $3 in info) printf '%s' "+shellQuote(tc.swarm)+" ;; node) printf '%s' "+shellQuote(tc.inspect)+" ;; *) exit 9 ;; esac\n")
			}
			if tc.socket {
				if err := os.WriteFile(socket, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("/bin/sh", "-c", nodeLabelsScript(socket))
			cmd.Env = []string{"PATH=" + bin}
			out, err := cmd.Output()
			if tc.wantFail {
				if err == nil {
					t.Fatalf("script succeeded with %q, want failure", out)
				}
			} else if err != nil || string(out) != tc.want {
				t.Fatalf("script answered %q, %v, want %q", out, err, tc.want)
			}
			log, err := os.ReadFile(ran)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if got := strings.ReplaceAll(string(log), socket, "SOCKET"); got != tc.wantRan {
				t.Fatalf("ran %q, want %q", got, tc.wantRan)
			}
		})
	}
}
