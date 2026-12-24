package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kedgr/internal/scope"
	"kedgr/internal/state"
)

var decomConfig = []byte(decomConfigOf(removalHostedJSON("alpha", "dev", "/custom/target", "1")))

// decomConfigOf is an agent configuration hosting the given environments.
func decomConfigOf(hosted ...string) string {
	return `{"listen":"127.0.0.1:7710","cluster":{"state_dir":"/var/lib/kedgr/cluster/state","key_file":"/var/lib/kedgr/cluster/key"},"environments":[` +
		strings.Join(hosted, ",") + "]}\n"
}

const decomRefusal = "the files at the recorded paths now belong to another installation: keep /etc/kedgr/decommission-alpha.dev.json and remove what is left by hand"

// decomServer is a stateful server for decommission: the agent configuration, the environment's files by identity
// ("device inode", "" when absent), the service and the record. A script whose first line is lose runs, then its answer
// is lost once; a script whose first line is fail fails once without running.
type decomServer struct {
	t                      *testing.T
	config, retired        []byte
	state, key, next, prev string
	keyID                  string // the ID of the key the key file holds now
	stateDB                bool
	handoff                state.HandoffProbe
	active, enabled        bool
	record                 []byte
	lose, fail             string
	after                  map[string]func(d *decomServer) // run once after the script with this first line succeeds
	recheckEdit            func(string) string             // rewrites the re-check's answer, when set
	recheckCode            int                             // the re-check's exit code
	mutations              []string
	stateRuns              int

	// What only a hosted environment's retirement reads.
	removal    []byte // the removal record
	guard      string // the activation guard's state
	apps       string // has-applied-apps' answer, "empty" by default
	helperCode int    // the exit code of handoff-state, when not 0
	registered Result // server-ids' answer
	socket     string // the configured Docker socket
	dockerDown bool
	swarm      string // docker info's answer: the node state and ID
	nodes      Result // docker node ls' answer
}

func newDecomServer(t *testing.T) *decomServer {
	return &decomServer{t: t, config: bytes.Clone(decomConfig), state: "12 34", key: "12 35", keyID: "c42f09266aabacab", stateDB: true,
		handoff: clearedSource(movedAttempt), active: true, enabled: true, apps: "empty", registered: Result{Stdout: []byte("[]\n")},
		socket: dockerSocket, swarm: "active " + ownNode + "\n", nodes: Result{Stdout: []byte(ownNode + "\n")}}
}

const (
	ownNode   = "abcdefghijklmnopqrstuvwxy"
	otherNode = "zyxwvutsrqponmlkjihgfedcb"
)

func clearedSource(attempt string) state.HandoffProbe {
	return state.HandoffProbe{HasRow: true, Handoff: state.Handoff{Phase: state.HandoffCleared, Side: state.HandoffSource, Attempt: attempt},
		KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
}

func (*decomServer) Target() string { return "fixture" }

func (d *decomServer) Run(_ context.Context, script string, stdin io.Reader) (Result, error) {
	d.t.Helper()
	first, _, _ := strings.Cut(script, "\n")
	if d.fail != "" && first == d.fail {
		d.fail = ""
		return Result{Code: 1}, nil
	}
	res, err := d.answer(first, script, stdin)
	if hook := d.after[first]; hook != nil {
		delete(d.after, first)
		hook(d)
	}
	if d.lose != "" && first == d.lose {
		d.lose = ""
		return Result{}, &SSHTransportError{Target: "fixture"}
	}
	return res, err
}

func (d *decomServer) answer(first, script string, stdin io.Reader) (Result, error) {
	d.t.Helper()
	out := func(s string) (Result, error) { return Result{Stdout: []byte(s)}, nil }
	or := func(v, absent string) string {
		if v == "" {
			return absent
		}
		return v
	}
	switch {
	case script == loginScript:
		return out("0\nroot\n")
	case first == "# inspect removal configuration":
		if d.config == nil {
			return Result{Code: 1}, nil
		}
		return out("present\n")
	case script == "cat "+configPath:
		return Result{Stdout: d.config}, nil
	case first == "# read removal guard state":
		if d.guard == "" {
			return Result{Code: 3}, nil
		}
		return out(d.guard + "\n")
	case first == "# read cleanup records":
		presence := map[bool]string{true: "present\n", false: "absent\n"}
		return out(presence[d.record != nil] + presence[d.removal != nil])
	case first == "# read removal record":
		return Result{Stdout: d.removal}, nil
	case first == "# inspect cleanup configuration":
		return out(map[bool]string{true: "present\n", false: "absent\n"}[d.config != nil])
	case first == "# inspect agent service":
		return out(map[bool]string{true: "stopped\n", false: "running\n"}[!d.active && !d.enabled])
	case first == "# check applied apps":
		if !d.stateDB || !strings.Contains(script, "'/custom/target/state'") {
			return Result{Code: 1}, nil
		}
		return out(d.apps + "\n")
	case strings.HasSuffix(script, " agent server-ids"):
		if d.config == nil {
			d.t.Fatal("server-ids was asked without a live agent.json")
		}
		return d.registered, nil
	case first == "# verify removal Docker service":
		if d.socket != dockerSocket && !strings.Contains(script, "socket="+shellQuote(d.socket)+"\n") {
			d.t.Fatalf("Docker was not checked at %s: %q", d.socket, script)
		}
		return Result{Code: map[bool]int{true: 3}[d.dockerDown]}, nil
	case strings.HasPrefix(script, dockerCLI(d.socket, 30)) && !d.dockerDown:
		if strings.Contains(script, "node ls") {
			return d.nodes, nil
		}
		if strings.HasSuffix(script, " info --format '{{.Swarm.LocalNodeState}} {{.Swarm.NodeID}}'") {
			return out(d.swarm)
		}
		d.t.Fatalf("unexpected Docker command: %q", script)
	case first == "# read handoff state":
		if d.helperCode != 0 {
			return Result{Code: d.helperCode}, nil
		}
		if !d.stateDB || !strings.Contains(script, "'/custom/target/state'") {
			return Result{Code: 1}, nil
		}
		line, err := EncodeHandoffState(d.handoff)
		return Result{Stdout: line}, err
	case first == "# inspect removal paths":
		if d.state == "" || d.key == "" {
			return Result{Code: 1}, nil
		}
		return out(d.state + "\n" + d.key + "\n" + or(d.next, "absent") + "\n" + or(d.prev, "absent") + "\n/\n")
	case first == "# read decommission record":
		if d.record == nil {
			return Result{Code: 3}, nil
		}
		return Result{Stdout: d.record}, nil
	case first == "# write decommission record":
		if d.record != nil {
			return Result{Code: 1}, nil
		}
		b, err := io.ReadAll(stdin)
		if err != nil {
			d.t.Fatal(err)
		}
		d.record = b
		d.mutations = append(d.mutations, "record")
		return Result{}, nil
	case first == "# recheck decommission":
		hash := func(b []byte) string {
			if b == nil {
				return "absent"
			}
			return configDigest(b)
		}
		db := map[bool]string{true: "yes", false: "no"}[d.stateDB]
		reply := hash(d.config) + "\n" + hash(d.retired) + "\n" + or(d.state, "absent") + "\n" + or(d.key, "absent") + "\n" +
			or(d.next, "absent") + "\n" + or(d.prev, "absent") + "\n"
		// The key file's key ID, read by the agent's helper when the key file is there. When it is read, and how, the
		// script itself is tested under sh (TestDecommissionRecheckScriptReadsTheKeyIDSafely).
		if strings.Contains(script, "agent handoff-key-id 'alpha' 'dev' '/custom/target/key'") {
			keyID := "absent"
			if d.key != "" {
				keyID = d.keyID
			}
			reply += keyID + "\n"
		}
		reply += db + "\n"
		if d.recheckEdit != nil {
			reply = d.recheckEdit(reply)
		}
		return Result{Code: d.recheckCode, Stdout: []byte(reply)}, nil
	case first == "# stop agent service":
		if !d.active && !d.enabled {
			return out("clean\n")
		}
		d.active, d.enabled = false, false
		d.mutations = append(d.mutations, "service")
		return out("changed\n")
	case first == "# retire agent config":
		if !strings.Contains(script, "/etc/kedgr/agent.json.retired-20261128T020000Z") {
			d.t.Fatalf("config retired to the wrong path: %q", script)
		}
		if d.config == nil && d.retired != nil {
			return out("clean\n")
		}
		d.config, d.retired = nil, d.config
		d.mutations = append(d.mutations, "config")
		return out("changed\n")
	case first == "# remove state and keys":
		d.stateRuns++
		recorded := d.config
		if d.retired != nil {
			recorded = d.retired
		}
		if !strings.Contains(script, "dest='/custom/target/state.purge-"+configDigest(recorded)+"'") {
			d.t.Fatalf("state removed to the wrong path: %q", script)
		}
		if strings.Contains(script, "\npreview=true\n") {
			return out("changed\n")
		}
		if d.state == "" && d.key == "" && d.next == "" && d.prev == "" {
			return out("clean\n")
		}
		d.state, d.stateDB, d.key, d.next, d.prev = "", false, "", "", ""
		d.mutations = append(d.mutations, "state")
		return out("changed\n")
	case first == "# clear decommission record":
		// Only the record as root writes it is deleted: a private regular file with one link.
		if !strings.Contains(script, "  *\" 0 600 1 regular file\") rm -- \"$file\";;\n  *) exit 1;;\n") {
			d.t.Fatalf("the record is deleted without checking it: %q", script)
		}
		d.record = nil
		d.mutations = append(d.mutations, "clear")
		return Result{}, nil
	}
	d.t.Fatalf("unexpected remote command: %q", script)
	return Result{}, nil
}

func decomOpts() Options {
	return Options{Project: "alpha", Env: "dev", Now: func() time.Time {
		return time.Date(2026, 11, 28, 12, 0, 0, 0, time.FixedZone("AEST", 10*60*60))
	}}
}

// runDecommission runs DecommissionSteps and returns the session, the step that failed and its text.
func runDecommission(d *decomServer, dry bool) (*Session, string, string) {
	return runDecommissionOf(d, dry, testMoved)
}

// newHostedServer is a server that hosts only alpha/dev, which never moved and has no applied apps.
func newHostedServer(t *testing.T) *decomServer {
	d := newDecomServer(t)
	d.handoff = state.HandoffProbe{KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
	return d
}

func arrivedTarget() state.HandoffProbe {
	p := clearedSource(movedAttempt)
	p.Handoff.Phase, p.Handoff.Side = state.HandoffArrived, state.HandoffTarget
	return p
}

// hostedOpts names a local CLI configuration of the test's own, whose alpha/dev entry is this server's.
func hostedOpts(t *testing.T) Options {
	t.Helper()
	opts := decomOpts()
	opts.Local, opts.CLIConfigGiven = true, true
	opts.CLIConfig = filepath.Join(t.TempDir(), "config.json")
	writeLocal(t, opts, hostedLocal)
	return opts
}

const hostedLocal = `{"projects":{"alpha":{"environments":{"dev":{"url":"http://127.0.0.1:7710","token_env":"TARGET_TOKEN"}}},` +
	`"peer":{"environments":{"dev":{"url":"http://127.0.0.1:7710","token_env":"PEER_TOKEN"}}}}}`

func writeLocal(t *testing.T, opts Options, body string) {
	t.Helper()
	if err := os.WriteFile(opts.CLIConfig, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func readLocal(t *testing.T, opts Options) string {
	t.Helper()
	b, err := os.ReadFile(opts.CLIConfig)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// retire runs kedgr setup --remove --purge --retire-agent's steps and returns their results by step and the failure as
// "step: detail".
func retire(d *decomServer, opts Options, dry bool) (map[string]StepResult, string) {
	got, failed := map[string]StepResult{}, ""
	Run(context.Background(), &Session{R: d, Opts: opts, DryRun: dry}, DecommissionSteps(MovedCopy{Kind: HostedCopy}), func(r StepResult) {
		got[r.Step] = r
		if r.Status == StatusFailed {
			failed = r.Step + ": " + r.Detail
		}
	})
	return got, failed
}

// runDecommissionOf is runDecommission of the cleanup moved.
func runDecommissionOf(d *decomServer, dry bool, moved MovedCopy) (*Session, string, string) {
	s := &Session{R: d, Opts: decomOpts(), DryRun: dry}
	var step, detail string
	Run(context.Background(), s, DecommissionSteps(moved), func(r StepResult) {
		if r.Status == StatusFailed {
			step, detail = r.Step, r.Detail
		}
	})
	return s, step, detail
}

func (d *decomServer) checkDone() {
	d.t.Helper()
	if d.config != nil || !bytes.Equal(d.retired, decomConfig) || d.state != "" || d.key != "" || d.next != "" || d.prev != "" ||
		d.active || d.enabled || d.record != nil {
		d.t.Fatalf("not decommissioned: %+v", d)
	}
}

func (d *decomServer) checkMutations(want string) {
	d.t.Helper()
	if got := strings.Join(d.mutations, ","); got != want {
		d.t.Fatalf("mutations = %q, want %q", got, want)
	}
}

// A decommission whose answer is lost after any step finishes on a re-run; a dry run changes nothing (plan-39 slice 7).
func TestDecommissionInterruptedAfterEachStep(t *testing.T) {
	d := newDecomServer(t)
	if _, step, detail := runDecommission(d, true); step != "" {
		t.Fatalf("dry run failed at %s: %s", step, detail)
	}
	d.checkMutations("")
	if _, step, detail := runDecommission(d, false); step != "" {
		t.Fatalf("decommission failed at %s: %s", step, detail)
	}
	d.checkMutations("record,service,config,state,clear")
	d.checkDone()

	for _, lost := range []string{"# write decommission record", "# stop agent service", "# retire agent config", "# remove state and keys"} {
		t.Run(lost, func(t *testing.T) {
			d := newDecomServer(t)
			d.lose = lost
			if _, step, _ := runDecommission(d, false); step == "" {
				t.Fatal("a lost answer was not reported")
			}
			if _, step, detail := runDecommission(d, false); step != "" {
				t.Fatalf("re-run failed at %s: %s", step, detail)
			}
			d.checkMutations("record,service,config,state,clear")
			d.checkDone()
		})
	}
	t.Run("# clear decommission record", func(t *testing.T) {
		d := newDecomServer(t)
		d.lose = "# clear decommission record"
		if _, step, _ := runDecommission(d, false); step != "finish" {
			t.Fatalf("a lost answer failed at %q", step)
		}
		d.checkDone()
	})
}

// A server reinstalled at the same paths after the config step is refused before anything else changes (N39-8).
func TestDecommissionRefusesReinstalledServer(t *testing.T) {
	d := newDecomServer(t)
	d.fail = "# remove state and keys"
	if _, step, _ := runDecommission(d, false); step != "state" {
		t.Fatalf("first run failed at %q", step)
	}
	d.config, d.state, d.handoff = []byte(`{"listen":"127.0.0.1:7710","environments":[]}`), "12 99", clearedSource(earlierAttempt)
	d.mutations = nil
	// The first destructive step of the re-run re-checks the recorded files and refuses.
	if _, step, detail := runDecommission(d, false); step != "service" || detail != decomRefusal {
		t.Fatalf("re-run = %s %q", step, detail)
	}
	d.checkMutations("")
}

// The service step already re-checks every recorded identity, not only the configuration's hash: a reinstall with a
// byte-identical agent.json but other state, key or rotation files is refused before systemctl runs (R5-8, A9-3).
func TestDecommissionServiceStepChecksAllIdentities(t *testing.T) {
	for name, reinstall := range map[string]func(d *decomServer){
		"new state":               func(d *decomServer) { d.state = "12 99" },
		"new key":                 func(d *decomServer) { d.key = "12 98" },
		"another cleared attempt": func(d *decomServer) { d.handoff = clearedSource(earlierAttempt) },
		"another state key":       func(d *decomServer) { d.handoff.KeyID = "0123456789abcdef" },
		"state that is not moved": func(d *decomServer) {
			d.handoff = state.HandoffProbe{KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
		},
		"the same attempt, not cleared": func(d *decomServer) { d.handoff.Handoff.Phase = state.HandoffMoved },
		"a .next after the check":       func(d *decomServer) { d.next = "12 97" },
		"a .prev after the check":       func(d *decomServer) { d.prev = "12 96" },
		"another config":                func(d *decomServer) { d.config = append(bytes.Clone(decomConfig), '\n') },
		"config retired elsewhere":      func(d *decomServer) { d.config, d.retired = nil, []byte("{}") },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			d.fail = "# stop agent service"
			if _, step, _ := runDecommission(d, false); step != "service" {
				t.Fatalf("first run failed at %q", step)
			}
			reinstall(d)
			d.mutations = nil
			if _, step, detail := runDecommission(d, false); step != "service" || detail != decomRefusal {
				t.Fatalf("re-run = %s %q", step, detail)
			}
			d.checkMutations("")
			if !d.active || !d.enabled {
				t.Fatal("the service was stopped")
			}
		})
	}
}

// Exactly one of agent.json and its retired path holds the recorded configuration whenever a step may change anything: the
// config step's rename leaves one or the other, never both or neither. Either layout is refused before systemctl runs
// (review S7-F2).
func TestDecommissionNeedsExactlyOneConfig(t *testing.T) {
	for name, layout := range map[string]func(d *decomServer){
		"both present": func(d *decomServer) { d.retired = bytes.Clone(decomConfig) },
		"both absent":  func(d *decomServer) { d.config = nil },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			d.fail = "# stop agent service"
			if _, step, _ := runDecommission(d, false); step != "service" {
				t.Fatalf("first run failed at %q", step)
			}
			layout(d)
			d.mutations = nil
			if _, step, detail := runDecommission(d, false); step != "service" || detail != decomRefusal {
				t.Fatalf("re-run = %s %q", step, detail)
			}
			d.checkMutations("")
			if !d.active || !d.enabled {
				t.Fatal("the service was stopped")
			}
		})
	}
}

// A key written over in place keeps its inode, so its identity alone cannot tell it apart: the re-check also reads the key
// file's public key ID on the server and refuses one other than the recorded key's (review S7-F3).
func TestDecommissionRefusesAKeyReplacedInPlace(t *testing.T) {
	// "absent" stands for an answer that says the key is gone although its identity was read.
	for _, keyID := range []string{"0123456789abcdef", "absent"} {
		t.Run(keyID, func(t *testing.T) {
			d := newDecomServer(t)
			d.fail = "# stop agent service"
			if _, step, _ := runDecommission(d, false); step != "service" {
				t.Fatalf("first run failed at %q", step)
			}
			d.keyID = keyID
			d.mutations = nil
			if _, step, detail := runDecommission(d, false); step != "service" || detail != decomRefusal {
				t.Fatalf("re-run = %s %q", step, detail)
			}
			d.checkMutations("")
			if !d.active || d.key != "12 35" {
				t.Fatal("the service was stopped or the key removed")
			}
		})
	}
}

// Each destructive step re-checks the recorded files, so a reinstall between two steps of one run is refused by the next
// step before it changes anything (N39-8).
func TestDecommissionEachStepRechecks(t *testing.T) {
	for _, tc := range []struct{ after, refusedAt, done string }{
		{"# stop agent service", "config", "record,service"},
		{"# retire agent config", "state", "record,service,config"},
	} {
		t.Run(tc.after, func(t *testing.T) {
			d := newDecomServer(t)
			d.after = map[string]func(d *decomServer){tc.after: func(d *decomServer) { d.state = "12 99" }}
			if _, step, detail := runDecommission(d, false); step != tc.refusedAt || detail != decomRefusal {
				t.Fatalf("decommission = %s %q, want %s", step, detail, tc.refusedAt)
			}
			d.checkMutations(tc.done)
			if d.state != "12 99" {
				t.Fatal("the new state was removed")
			}
		})
	}
}

// The re-check reads its answer by position and accepts only a complete one: a failed or partial answer stops the step
// before it changes anything.
func TestDecommissionRecheckNeedsACompleteAnswer(t *testing.T) {
	for name, edit := range map[string]func(d *decomServer){
		"a line missing":   func(d *decomServer) { d.recheckEdit = func(s string) string { return s[strings.Index(s, "\n")+1:] } },
		"a line too many":  func(d *decomServer) { d.recheckEdit = func(s string) string { return s + "absent\n" } },
		"no final newline": func(d *decomServer) { d.recheckEdit = func(s string) string { return strings.TrimSuffix(s, "\n") } },
		"text after the last line": func(d *decomServer) {
			d.recheckEdit = func(s string) string { return s + "absent" }
		},
		"another state.db": func(d *decomServer) {
			d.recheckEdit = func(s string) string { return strings.TrimSuffix(s, "yes\n") + "maybe\n" }
		},
		"a full answer that failed": func(d *decomServer) { d.recheckCode = 1 },
		"no answer":                 func(d *decomServer) { d.fail = "# recheck decommission" },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			edit(d)
			if _, step, detail := runDecommission(d, false); step != "service" || detail != "could not check the recorded paths before the next step" {
				t.Fatalf("decommission = %s %q", step, detail)
			}
			d.checkMutations("record")
		})
	}
}

// A record at this environment's path that names another environment is refused, not resumed.
func TestDecommissionRefusesARecordForAnotherEnvironment(t *testing.T) {
	d := newDecomServer(t)
	d.fail = "# stop agent service"
	runDecommission(d, false)
	other := strings.Replace(string(d.record), `"Environment":"dev"`, `"Environment":"prod"`, 1)
	if other == string(d.record) {
		t.Fatalf("the edit did not apply to %s", d.record)
	}
	if _, err := decodeDecommissionRecord([]byte(other)); err != nil {
		t.Fatalf("the other environment's record is not valid: %v", err)
	}
	d.record, d.mutations = []byte(other), nil
	if _, step, detail := runDecommission(d, false); step != "check" || detail != "invalid decommission record" {
		t.Fatalf("decommission = %s %q", step, detail)
	}
	d.checkMutations("")
}

// The state step treats each path on its own: a re-run after the state directory went finishes with the key, and the
// mirror case finishes too (R5-6).
func TestDecommissionStateStepPerPath(t *testing.T) {
	for name, gone := range map[string]func(d *decomServer){
		"state gone": func(d *decomServer) { d.state, d.stateDB = "", false },
		"key gone":   func(d *decomServer) { d.key = "" },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			d.fail = "# remove state and keys"
			if _, step, _ := runDecommission(d, false); step != "state" {
				t.Fatalf("first run failed at %q", step)
			}
			gone(d)
			if _, step, detail := runDecommission(d, false); step != "" {
				t.Fatalf("re-run failed at %s: %s", step, detail)
			}
			d.checkDone()
		})
	}
}

// Decommission starts only for the last hosted environment, once its move is cleared; nothing is written otherwise.
func TestDecommissionRefusedBeforeCleared(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(d *decomServer)
		want string
	}{
		"moved, not cleared": {func(d *decomServer) { d.handoff.Handoff.Phase = state.HandoffMoved },
			"the new server has not finished taking over this environment: run kedgr migrate first"},
		"never moved": {func(d *decomServer) {
			d.handoff = state.HandoffProbe{KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
		},
			"alpha/dev on this server has not moved: use kedgr setup --remove"},
		"another environment hosted": {func(d *decomServer) {
			d.config = []byte(decomConfigOf(removalHostedJSON("alpha", "dev", "/custom/target", "1"), removalHostedJSON("peer", "dev", "/peer", "2")))
		}, "this server hosts other environments, so its agent stays: remove only this copy"},
		"not hosted": {func(d *decomServer) {
			d.config = []byte(decomConfigOf(removalHostedJSON("peer", "dev", "/peer", "2")))
		}, "alpha/dev is not hosted on this server"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			tc.edit(d)
			if _, step, detail := runDecommission(d, false); step != "check" || detail != tc.want {
				t.Fatalf("decommission = %s %q, want check %q", step, detail, tc.want)
			}
			d.checkMutations("")
		})
	}
}

// A cleared source whose key ID breaks the key-ID grammar is an answer setup cannot read: the check refuses it before the
// record is written or the service is touched (review S7-F4).
func TestDecommissionRefusesAMalformedKeyID(t *testing.T) {
	for _, keyID := range []string{"", "C42F09266AABACAB", "c42f0926"} {
		t.Run(keyID, func(t *testing.T) {
			d := newDecomServer(t)
			d.handoff.KeyID = keyID
			if _, step, detail := runDecommission(d, false); step != "check" || detail != errHandoffState.Error() {
				t.Fatalf("decommission = %s %q", step, detail)
			}
			d.checkMutations("")
			if d.record != nil || !d.active || !d.enabled {
				t.Fatal("the record was written or the service touched")
			}
		})
	}
}

// A <key>.prev left by an earlier rotation is recorded at check and removed with the rest; one replaced after the check
// is refused (A9-3).
func TestDecommissionKeyPrevFromRotation(t *testing.T) {
	d := newDecomServer(t)
	d.prev = "12 37"
	d.fail = "# stop agent service"
	if _, step, _ := runDecommission(d, false); step != "service" {
		t.Fatalf("first run failed at %q", step)
	}
	var rec map[string]json.RawMessage
	if err := json.Unmarshal(d.record, &rec); err != nil || string(rec["PrevIdentity"]) != `{"Device":12,"Inode":37}` || string(rec["NextIdentity"]) != "null" {
		t.Fatalf("record %s (%v)", d.record, err)
	}
	if _, step, detail := runDecommission(d, false); step != "" {
		t.Fatalf("re-run failed at %s: %s", step, detail)
	}
	d.checkDone()

	replaced := newDecomServer(t)
	replaced.prev = "12 37"
	replaced.fail = "# stop agent service"
	runDecommission(replaced, false)
	replaced.prev = "12 38"
	replaced.mutations = nil
	if _, step, detail := runDecommission(replaced, false); step != "service" || detail != decomRefusal {
		t.Fatalf("a replaced .prev = %s %q", step, detail)
	}
	replaced.checkMutations("")
}

// The record is decoded strictly: every field, no unknown one, valid paths, digests and identities.
func TestDecommissionRecordDecodesStrictly(t *testing.T) {
	d := newDecomServer(t)
	d.fail = "# stop agent service"
	runDecommission(d, false)
	good := d.record
	if rec, err := decodeDecommissionRecord(good); err != nil || rec.ID != (scope.ID{Project: "alpha", Environment: "dev"}) {
		t.Fatalf("decode = %+v, %v", rec, err)
	}
	for name, edit := range map[string]func(string) string{
		"unknown field": func(s string) string { return strings.Replace(s, `{"ID"`, `{"Extra":1,"ID"`, 1) },
		"missing field": func(s string) string { return strings.Replace(s, `"NextIdentity":null,`, "", 1) },
		"null state": func(s string) string {
			return strings.Replace(s, `"StateIdentity":{"Device":12,"Inode":34}`, `"StateIdentity":null`, 1)
		},
		"relative state":   func(s string) string { return strings.Replace(s, `"/custom/target/state"`, `"custom/state"`, 1) },
		"short config SHA": func(s string) string { return strings.Replace(s, configDigest(decomConfig), "abc", 1) },
		"bad attempt":      func(s string) string { return strings.Replace(s, movedAttempt, "xyz", 1) },
		"bad retired path": func(s string) string { return strings.Replace(s, "agent.json.retired-20261128T020000Z", "other", 1) },
		"zero inode":       func(s string) string { return strings.Replace(s, `"Inode":35`, `"Inode":0`, 1) },
		"bad key id":       func(s string) string { return strings.Replace(s, "c42f09266aabacab", "C42F", 1) },
		"duplicate key":    func(s string) string { return strings.Replace(s, `{"ID"`, `{"KeyID":"c42f09266aabacab","ID"`, 1) },
		"no creation time": func(s string) string {
			return strings.Replace(s, `"Created":"2026-11-28T02:00:00Z"`, `"Created":"0001-01-01T00:00:00Z"`, 1)
		},
		"another ID":         func(s string) string { return strings.Replace(s, `"Environment":"dev"`, `"Environment":"Dev"`, 1) },
		"identity w/o inode": func(s string) string { return strings.Replace(s, `{"Device":12,"Inode":35}`, `{"Device":12}`, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := edit(string(good))
			if bad == string(good) {
				t.Fatalf("the edit did not apply to %s", good)
			}
			if _, err := decodeDecommissionRecord([]byte(bad)); err == nil {
				t.Fatalf("decoded %s", bad)
			}
		})
	}
}

// A decommission starts its record only for the copy the cleanup checked, and the record keeps the old agent's listen
// address, which a resumed cleanup checks the local entry against once agent.json is retired (review S9-F2).
func TestDecommissionRecordsTheCleanup(t *testing.T) {
	for name, moved := range map[string]MovedCopy{
		"no cleanup":      {},
		"another attempt": {Kind: ClearedCopy, Attempt: "00112233445566aa", Listen: "127.0.0.1:7710", Kept: []string{}},
		"another listen":  {Kind: ClearedCopy, Attempt: movedAttempt, Listen: "127.0.0.2:7710", Kept: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			s := &Session{R: d, Opts: decomOpts()}
			var failed string
			Run(context.Background(), s, DecommissionSteps(moved), func(r StepResult) {
				if r.Status == StatusFailed {
					failed = r.Step + ": " + r.Detail
				}
			})
			if failed != "check: the copy on this server is not the one cleanup checked: run kedgr migrate --cleanup again" {
				t.Fatalf("failed %q", failed)
			}
			d.checkMutations("")
		})
	}
	d := newDecomServer(t)
	kept := MovedCopy{Kind: ClearedCopy, Attempt: movedAttempt, Listen: "127.0.0.1:7710", Kept: []string{"alpha-dev-cache"}}
	Run(context.Background(), &Session{R: d, Opts: decomOpts()}, DecommissionSteps(kept)[:2], func(StepResult) {})
	rec, err := decodeDecommissionRecord(d.record)
	if err != nil || rec.Attempt != movedAttempt || rec.Listen != "127.0.0.1:7710" || len(rec.Kept) != 1 || rec.Kept[0] != "alpha-dev-cache" {
		t.Fatalf("record %s: %+v, %v", d.record, rec, err)
	}
}

// A parked target copy given up by its source decommissions the way a cleared one does, and converges after its answer
// is lost at any step. The record names the copy's kind (plan-472 slice 1).
func TestDecommissionOfAParkedTargetCopy(t *testing.T) {
	parked := func(t *testing.T) *decomServer {
		d := newDecomServer(t)
		d.handoff.Handoff.Phase, d.handoff.Handoff.Side = state.HandoffParked, state.HandoffTarget
		return d
	}
	d := parked(t)
	if _, step, detail := runDecommissionOf(d, true, testParked); step != "" {
		t.Fatalf("dry run failed at %s: %s", step, detail)
	}
	d.checkMutations("")
	var check StepResult
	s := &Session{R: d, Opts: decomOpts()}
	Run(context.Background(), s, DecommissionSteps(testParked)[:2], func(r StepResult) { check = r })
	if want := "alpha/dev is a stopped copy of a move given up and is the last environment on this server"; check.Status != StatusOK || check.Detail != want {
		t.Fatalf("check = %+v, want %q", check, want)
	}
	if rec, err := decodeDecommissionRecord(d.record); err != nil || rec.Kind != ParkedTargetCopy {
		t.Fatalf("record %s: %v", d.record, err)
	}
	if _, step, detail := runDecommissionOf(d, false, testParked); step != "" {
		t.Fatalf("decommission failed at %s: %s", step, detail)
	}
	d.checkMutations("record,service,config,state,clear")
	d.checkDone()

	for _, lost := range []string{"# write decommission record", "# stop agent service", "# retire agent config", "# remove state and keys"} {
		t.Run(lost, func(t *testing.T) {
			d := parked(t)
			d.lose = lost
			if _, step, _ := runDecommissionOf(d, false, testParked); step == "" {
				t.Fatal("a lost answer was not reported")
			}
			if _, step, detail := runDecommissionOf(d, false, testParked); step != "" {
				t.Fatalf("re-run failed at %s: %s", step, detail)
			}
			d.checkMutations("record,service,config,state,clear")
			d.checkDone()
		})
	}
}

// Each step's re-check holds the state to the kind the record names: once a parked copy's decommission is recorded, a
// state.db that now reads as a cleared source of the same attempt, or as a parked target of another attempt, stops the
// next step before it changes anything (plan-472 I0).
func TestDecommissionRecheckKeepsTheRecordedKind(t *testing.T) {
	for name, now := range map[string]state.Handoff{
		"a cleared source":         {Phase: state.HandoffCleared, Side: state.HandoffSource, Attempt: movedAttempt},
		"another attempt's parked": {Phase: state.HandoffParked, Side: state.HandoffTarget, Attempt: earlierAttempt},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDecomServer(t)
			d.handoff.Handoff.Phase, d.handoff.Handoff.Side = state.HandoffParked, state.HandoffTarget
			d.after = map[string]func(d *decomServer){"# write decommission record": func(d *decomServer) { d.handoff.Handoff = now }}
			if _, step, detail := runDecommissionOf(d, false, testParked); step != "service" || detail != decomRefusal {
				t.Fatalf("decommission = %s %q", step, detail)
			}
			d.checkMutations("record")
		})
	}
}

const hostedAttempt = `"Kind":"hosted","Attempt":""`

// The record of a hosted environment's retirement can hold neither a move's attempt nor kept volumes, and it is never a
// removal record. The move kinds still need their attempt.
func TestHostedCopyRecord(t *testing.T) {
	d := newHostedServer(t)
	d.fail = "# stop agent service"
	if _, failed := retire(d, hostedOpts(t), false); failed != "service: the server could not run the cleanup step" {
		t.Fatalf("failed %q", failed)
	}
	good := string(d.record)
	rec, err := decodeDecommissionRecord(d.record)
	if err != nil || rec.Kind != HostedCopy || rec.Attempt != "" || rec.Kept == nil || len(rec.Kept) != 0 || rec.Listen != "127.0.0.1:7710" {
		t.Fatalf("record %s: %+v, %v", good, rec, err)
	}
	for name, edit := range map[string][2]string{
		"an attempt":                  {hostedAttempt, `"Kind":"hosted","Attempt":"` + movedAttempt + `"`},
		"no attempt member":           {hostedAttempt, `"Kind":"hosted"`},
		"null kept":                   {`"Kept":[]`, `"Kept":null`},
		"a kept volume":               {`"Kept":[]`, `"Kept":["alpha-dev-cache"]`},
		"a bad listen address":        {`"Listen":"127.0.0.1:7710"`, `"Listen":"localhost:7710"`},
		"a bad key ID":                {"c42f09266aabacab", ""},
		"a moved copy, no attempt":    {hostedAttempt, `"Kind":"moved","Attempt":""`},
		"a parked copy, no attempt":   {hostedAttempt, `"Kind":"parked-target","Attempt":""`},
		"no kind and no move attempt": {hostedAttempt, `"Attempt":""`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(good, edit[0], edit[1], 1)
			if bad == good {
				t.Fatalf("the edit did not apply to %s", good)
			}
			if _, err := decodeDecommissionRecord([]byte(bad)); err == nil {
				t.Fatalf("decoded %s", bad)
			}
		})
	}
	t.Run("not a removal record", func(t *testing.T) {
		r, opts := newRemovalRunner(t)
		r.stageErr = true
		runRemoval(r, opts, true, false)
		var ordinary removal
		if err := decodeRemovalRecord(r.record, &ordinary); err != nil {
			t.Fatal(err)
		}
		added := strings.Replace(string(r.record), "{", `{`+hostedAttempt+`,"Listen":"127.0.0.1:7710","Kept":[],`, 1)
		if err := decodeRemovalRecord([]byte(added), new(removal)); err == nil {
			t.Fatalf("decoded %s", added)
		}
		ordinary.Origin = cleanupRemoval{moved: rec.moved()}
		if raw, err := encodeRemovalRecord(ordinary); err == nil {
			t.Fatalf("encoded %s", raw)
		}
		if err := checkMovedCopy(rec.moved(), "", "127.0.0.1:7710"); err == nil {
			t.Fatal("a cleanup accepted a hosted environment")
		}
	})
}

// Only a server's last environment, empty and with no unfinished move, is retired with its agent. A refusal, and a
// preview, change nothing.
func TestHostedDecommissionAdmission(t *testing.T) {
	const (
		cleanupFirst = "check: alpha/dev has moved to another server: use kedgr migrate --cleanup"
		unfinished   = "check: alpha/dev has an unfinished move: finish it with kedgr migrate first"
	)
	row := func(side state.HandoffSide, phase state.HandoffPhase) func(*decomServer) {
		return func(d *decomServer) {
			d.handoff = clearedSource(movedAttempt)
			d.handoff.Handoff.Side, d.handoff.Handoff.Phase = side, phase
		}
	}
	for name, tc := range map[string]struct {
		edit func(d *decomServer)
		want string // the failure; "" when admitted
	}{
		"never moved": {func(*decomServer) {}, ""},
		"arrived":     {func(d *decomServer) { d.handoff = arrivedTarget() }, ""},
		"another environment hosted": {func(d *decomServer) {
			d.config = []byte(decomConfigOf(removalHostedJSON("alpha", "dev", "/custom/target", "1"), removalHostedJSON("peer", "dev", "/peer", "2")))
		}, "check: this server hosts other environments, so its agent stays: omit --retire-agent to remove only alpha/dev"},
		"not hosted": {func(d *decomServer) {
			d.config = []byte(decomConfigOf(removalHostedJSON("peer", "dev", "/peer", "2")))
		}, "check: alpha/dev is not hosted on this server"},
		"applied apps": {func(d *decomServer) { d.apps = "applied" },
			"check: alpha/dev still has applied apps. Run kedgr destroy --project alpha -e dev --confirm alpha/dev --allow-recreate first"},
		"arrived, applied apps": {func(d *decomServer) { d.handoff, d.apps = arrivedTarget(), "applied" },
			"check: alpha/dev still has applied apps. Run kedgr destroy --project alpha -e dev --confirm alpha/dev --allow-recreate first"},
		"moving": {func(d *decomServer) { d.apps = "moving" }, "check: " + movingRefusal(scope.ID{Project: "alpha", Environment: "dev"}).Error()},
		"parked target": {row(state.HandoffTarget, state.HandoffParked),
			"check: alpha/dev is the stopped copy of a move to this server: finish the move with kedgr migrate or, if the move was given up, remove this copy with kedgr migrate --cleanup"},
		"cleared source":    {row(state.HandoffSource, state.HandoffCleared), cleanupFirst},
		"moved source":      {row(state.HandoffSource, state.HandoffMoved), cleanupFirst},
		"stopping source":   {row(state.HandoffSource, state.HandoffStopping), unfinished},
		"parked source":     {row(state.HandoffSource, state.HandoffParked), unfinished},
		"restoring source":  {row(state.HandoffSource, state.HandoffRestoring), unfinished},
		"arrived source":    {row(state.HandoffSource, state.HandoffArrived), unfinished},
		"unknown phase":     {row(state.HandoffTarget, "other"), unfinished},
		"no handoff helper": {func(d *decomServer) { d.helperCode = 2 }, "check: " + ErrHelperTooOld.Error()},
		"handoff helper fails": {func(d *decomServer) { d.helperCode = 1 },
			"check: could not read whether alpha/dev is the stopped copy of a move to this server: nothing was changed"},
		"no key ID":     {func(d *decomServer) { d.handoff.KeyID = "" }, "check: " + errHandoffState.Error()},
		"guard running": {func(d *decomServer) { d.guard = "pending" }, "check: the activation guard is still running. Retry removal after it finishes"},
		"unsafe paths":  {func(d *decomServer) { d.key = "" }, "check: could not verify the removal state, key paths or unused destination"},
	} {
		t.Run(name, func(t *testing.T) {
			d, opts := newHostedServer(t), hostedOpts(t)
			tc.edit(d)
			for _, dry := range []bool{true, false} {
				got, failed := retire(d, opts, dry)
				if failed != tc.want {
					t.Fatalf("dry run %t failed %q, want %q", dry, failed, tc.want)
				}
				if tc.want != "" || dry {
					d.checkMutations("")
					if !d.active || !d.enabled || readLocal(t, opts) != hostedLocal {
						t.Fatal("a refusal or a preview changed something")
					}
				}
				if tc.want != "" {
					continue
				}
				want := "alpha/dev has no applied apps and is the last environment on this server"
				if name == "arrived" {
					want += ". Run kedgr migrate --cleanup on the old server first."
				}
				if got["check"].Detail != want {
					t.Fatalf("check = %q, want %q", got["check"].Detail, want)
				}
			}
			if tc.want == "" {
				d.checkMutations("record,service,config,state,clear")
				d.checkDone()
			}
		})
	}
	t.Run("unreadable local configuration", func(t *testing.T) {
		d, opts := newHostedServer(t), hostedOpts(t)
		writeLocal(t, opts, "malformed")
		if _, failed := retire(d, opts, false); !strings.HasPrefix(failed, "check: ") {
			t.Fatalf("failed %q", failed)
		}
		d.checkMutations("")
	})
}

// The agent is retired only when it is the only server: none is registered with it, and the Swarm is off or holds this
// node alone. An answer that does not say so refuses.
func TestHostedDecommissionCluster(t *testing.T) {
	const (
		others = "check: this cluster has other servers, so its agent stays: take each one out with kedgr setup --leave -e dev --server NAME first, or with kedgr server remove NAME -e dev when it is down"
		unread = "check: could not verify that this is the cluster's only server. Check Docker on the server, and upgrade an older agent with kedgr setup"
	)
	answer := func(s string) Result { return Result{Stdout: []byte(s)} }
	for name, tc := range map[string]struct {
		edit func(d *decomServer)
		want string
	}{
		"alone":     {func(*decomServer) {}, ""},
		"Swarm off": {func(d *decomServer) { d.swarm, d.nodes = "inactive \n", Result{Code: 1} }, ""},
		"another socket": {func(d *decomServer) {
			d.socket = "/custom/docker.sock"
			d.config = bytes.Replace(d.config, []byte(`{"listen"`), []byte(`{"docker_socket":"/custom/docker.sock","listen"`), 1)
		}, ""},
		"registered only": {func(d *decomServer) { d.registered = answer(`["` + otherNode + `"]` + "\n") }, others},
		"registered, Swarm off": {func(d *decomServer) {
			d.registered, d.swarm = answer(`["`+otherNode+`"]`+"\n"), "inactive \n"
		}, others},
		"joined only":         {func(d *decomServer) { d.nodes = answer(ownNode + "\n" + otherNode + "\n") }, others},
		"another node alone":  {func(d *decomServer) { d.nodes = answer(otherNode + "\n") }, unread},
		"no nodes":            {func(d *decomServer) { d.nodes = answer("") }, unread},
		"malformed node":      {func(d *decomServer) { d.nodes = answer(ownNode + "\nother\n") }, unread},
		"cut node list":       {func(d *decomServer) { d.nodes = answer(ownNode) }, unread},
		"node ls fails":       {func(d *decomServer) { d.nodes = Result{Code: 1} }, unread},
		"node ls warns":       {func(d *decomServer) { d.nodes.Stderr = []byte("warning\n") }, unread},
		"no own node":         {func(d *decomServer) { d.swarm = "active \n" }, unread},
		"locked Swarm":        {func(d *decomServer) { d.swarm = "locked \n" }, unread},
		"pending Swarm":       {func(d *decomServer) { d.swarm = "pending " + ownNode + "\n" }, unread},
		"no Swarm answer":     {func(d *decomServer) { d.swarm = "\n" }, unread},
		"more after inactive": {func(d *decomServer) { d.swarm = "inactive unexpected\n" }, unread},
		"two Swarm answers":   {func(d *decomServer) { d.swarm = "inactive \nactive " + ownNode + "\n" }, unread},
		"Docker down":         {func(d *decomServer) { d.dockerDown = true }, unread},
		"no server-ids":       {func(d *decomServer) { d.registered = Result{Code: 2} }, unread},
		"null registrations":  {func(d *decomServer) { d.registered = answer("null\n") }, unread},
		"empty registrations": {func(d *decomServer) { d.registered = answer("") }, unread},
	} {
		t.Run(name, func(t *testing.T) {
			d, opts := newHostedServer(t), hostedOpts(t)
			tc.edit(d)
			_, failed := retire(d, opts, true)
			d.checkMutations("")
			if failed != tc.want {
				t.Fatalf("preview failed %q, want %q", failed, tc.want)
			}
			if _, failed = retire(d, opts, false); failed != tc.want {
				t.Fatalf("failed %q, want %q", failed, tc.want)
			}
			if tc.want != "" {
				d.checkMutations("")
			}
		})
	}
	t.Run("a lost connection stays one", func(t *testing.T) {
		d := newHostedServer(t)
		d.lose = "exec setpriv --reuid=kedgr --regid=kedgr --clear-groups '/usr/local/bin/kedgr' agent server-ids"
		if _, failed := retire(d, hostedOpts(t), false); !strings.Contains(failed, "SSH connection to fixture failed") {
			t.Fatalf("failed %q", failed)
		}
	})
}

// A retirement is finished only by the command that began it, in both directions.
func TestDecommissionCommandOwnership(t *testing.T) {
	const (
		cleanupOwns = "kedgr migrate --cleanup started removing alpha/dev from this server: finish it with kedgr migrate --cleanup"
		setupOwns   = "kedgr setup --remove --purge --retire-agent started retiring this server's agent with alpha/dev: finish it with that command"
	)
	cut := func(t *testing.T, d *decomServer, moved MovedCopy, opts Options) {
		t.Helper()
		d.fail = "# stop agent service"
		Run(context.Background(), &Session{R: d, Opts: opts}, DecommissionSteps(moved), func(StepResult) {})
		if d.record == nil {
			t.Fatal("the cut run left no record")
		}
		d.mutations = nil
	}
	parked := clearedSource(movedAttempt)
	parked.Handoff.Phase, parked.Handoff.Side = state.HandoffParked, state.HandoffTarget
	for name, tc := range map[string]struct {
		moved   MovedCopy
		handoff state.HandoffProbe
	}{"cleared": {testMoved, clearedSource(movedAttempt)}, "parked": {testParked, parked}} {
		t.Run(name+" is cleanup's", func(t *testing.T) {
			d, opts := newDecomServer(t), hostedOpts(t)
			d.handoff = tc.handoff
			cut(t, d, tc.moved, opts)
			for _, dry := range []bool{true, false} {
				if _, failed := retire(d, opts, dry); failed != "check: "+cleanupOwns {
					t.Fatalf("setup failed %q", failed)
				}
			}
			d.checkMutations("")
			if rec, err := ReadCleanupRecord(context.Background(), &Session{R: d, Opts: opts}); err != nil || rec.(DecommissionRecord).Moved.Kind != tc.moved.Kind {
				t.Fatalf("cleanup reads %+v, %v", rec, err)
			}
			if _, step, detail := runDecommissionOf(d, false, tc.moved); step != "" {
				t.Fatalf("cleanup failed at %s: %s", step, detail)
			}
			d.checkDone()
		})
	}
	t.Run("hosted is setup's", func(t *testing.T) {
		d, opts := newHostedServer(t), hostedOpts(t)
		cut(t, d, MovedCopy{Kind: HostedCopy}, opts)
		if rec, err := ReadCleanupRecord(context.Background(), &Session{R: d, Opts: opts}); rec != nil || err == nil || err.Error() != setupOwns {
			t.Fatalf("cleanup reads %+v, %v", rec, err)
		}
		for _, moved := range []MovedCopy{testMoved, testParked} {
			if _, step, detail := runDecommissionOf(d, false, moved); step != "check" || detail != setupOwns {
				t.Fatalf("cleanup failed at %s: %s", step, detail)
			}
		}
		d.checkMutations("")
		if !d.active || !d.enabled {
			t.Fatal("the service was stopped")
		}
	})
	t.Run("a removal record", func(t *testing.T) {
		r, opts := newRemovalRunner(t)
		r.stageErr = true
		runRemoval(r, opts, true, false)
		var rec removal
		if err := decodeRemovalRecord(r.record, &rec); err != nil {
			t.Fatal(err)
		}
		rec.Origin = cleanupRemoval{moved: testMoved}
		moved, err := encodeRemovalRecord(rec)
		if err != nil {
			t.Fatal(err)
		}
		for want, record := range map[string][]byte{
			cleanupOwns: moved,
			"an unfinished kedgr setup --remove of alpha/dev is recorded on this server: finish it with kedgr setup --remove": r.record,
		} {
			d := newHostedServer(t)
			d.removal = record
			if _, failed := retire(d, hostedOpts(t), false); failed != "check: "+want {
				t.Fatalf("failed %q, want %q", failed, want)
			}
			d.checkMutations("")
		}
	})
	t.Run("both records", func(t *testing.T) {
		d, opts := newHostedServer(t), hostedOpts(t)
		cut(t, d, MovedCopy{Kind: HostedCopy}, opts)
		d.removal = []byte("{}")
		if _, failed := retire(d, opts, false); !strings.Contains(failed, "keep both and finish the cleanup by hand") {
			t.Fatalf("failed %q", failed)
		}
		d.checkMutations("")
	})
}

// A retirement cut after any step finishes when the same command runs again. Once the agent is stopped, nothing outside
// the recorded files can hold that up.
func TestHostedDecommissionResume(t *testing.T) {
	steps := []string{"# write decommission record", "# stop agent service", "# retire agent config", "# remove state and keys"}
	for _, handoff := range []state.HandoffProbe{newHostedServer(t).handoff, arrivedTarget()} {
		for _, lost := range steps {
			t.Run(string(handoff.Handoff.Phase)+lost, func(t *testing.T) {
				d, opts := newHostedServer(t), hostedOpts(t)
				d.handoff, d.lose = handoff, lost
				if _, failed := retire(d, opts, false); !strings.Contains(failed, "SSH connection to fixture failed") {
					t.Fatalf("a lost answer gave %q", failed)
				}
				// The agent stays up until its stop, so Docker still has to answer before that one.
				d.dockerDown = lost != steps[0]
				if d.dockerDown {
					d.registered, d.nodes = Result{Code: 1}, Result{Code: 1}
				}
				if _, failed := retire(d, opts, false); failed != "" {
					t.Fatalf("re-run failed %q", failed)
				}
				d.checkMutations("record,service,config,state,clear")
				d.checkDone()
				if after := readLocal(t, opts); strings.Contains(after, "TARGET_TOKEN") || !strings.Contains(after, "PEER_TOKEN") {
					t.Fatalf("local configuration %s", after)
				}
			})
		}
	}

	for name, tc := range map[string]struct {
		change func(d *decomServer)
		want   string
	}{
		"a deployed app": {func(d *decomServer) { d.apps = "applied" },
			"service: alpha/dev still has applied apps. Run kedgr destroy --project alpha -e dev --confirm alpha/dev --allow-recreate first"},
		"a move begun":      {func(d *decomServer) { d.apps = "moving" }, "service: " + movingRefusal(scope.ID{Project: "alpha", Environment: "dev"}).Error()},
		"a moved copy":      {func(d *decomServer) { d.handoff = clearedSource(movedAttempt) }, "service: alpha/dev has moved to another server: use kedgr migrate --cleanup"},
		"another state key": {func(d *decomServer) { d.handoff.KeyID = "0123456789abcdef" }, "service: " + decomRefusal},
		"another environment": {func(d *decomServer) {
			d.config = []byte(decomConfigOf(removalHostedJSON("alpha", "dev", "/custom/target", "1"), removalHostedJSON("peer", "dev", "/peer", "2")))
		}, "service: " + decomRefusal},
		"a server joined": {func(d *decomServer) { d.nodes.Stdout = []byte(ownNode + "\n" + otherNode + "\n") },
			"check: this cluster has other servers, so its agent stays: take each one out with kedgr setup --leave -e dev --server NAME first, or with kedgr server remove NAME -e dev when it is down"},
	} {
		t.Run(name+" before the stop", func(t *testing.T) {
			d, opts := newHostedServer(t), hostedOpts(t)
			d.fail = "# stop agent service"
			retire(d, opts, false)
			d.mutations = nil
			tc.change(d)
			if _, failed := retire(d, opts, false); failed != tc.want {
				t.Fatalf("failed %q, want %q", failed, tc.want)
			}
			d.checkMutations("")
			if !d.active || !d.enabled || readLocal(t, opts) != hostedLocal {
				t.Fatal("the agent was stopped or the local entry changed")
			}
		})
	}

	t.Run("the state cannot be read after the stop", func(t *testing.T) {
		d, opts := newHostedServer(t), hostedOpts(t)
		d.fail = "# retire agent config"
		retire(d, opts, false)
		d.checkMutations("record,service")
		d.helperCode = 1
		if _, failed := retire(d, opts, false); failed != "service: "+errHandoffState.Error() {
			t.Fatalf("failed %q, want no claim about changes", failed)
		}
		d.checkMutations("record,service")
		d.helperCode = 0
		if _, failed := retire(d, opts, false); failed != "" {
			t.Fatalf("re-run failed %q", failed)
		}
		d.checkDone()
	})

	const elsewhere = `{"projects":{"alpha":{"environments":{"dev":{"url":"http://127.0.0.2:7710","token_env":"TARGET_TOKEN"}}}}}`
	const absent = `{"projects":{"peer":{"environments":{"dev":{"url":"http://127.0.0.1:7710","token_env":"PEER_TOKEN"}}}}}`
	for name, tc := range map[string]struct{ local, status, detail string }{
		"another server's entry": {elsewhere, StatusSkipped, "kedgr context remove --project alpha -e dev --config"},
		"no entry":               {absent, StatusOK, "alpha/dev has no local CLI entry"},
	} {
		t.Run(name, func(t *testing.T) {
			d, opts := newHostedServer(t), hostedOpts(t)
			writeLocal(t, opts, tc.local)
			got, failed := retire(d, opts, false)
			if failed != "" || got["cli_config"].Status != tc.status || !strings.Contains(got["cli_config"].Detail, tc.detail) || readLocal(t, opts) != tc.local {
				t.Fatalf("failed %q, cli_config %+v, local %s", failed, got["cli_config"], readLocal(t, opts))
			}
			d.checkDone()
		})
	}
	t.Run("the local update fails", func(t *testing.T) {
		d, opts := newHostedServer(t), hostedOpts(t)
		d.after = map[string]func(*decomServer){"# remove state and keys": func(*decomServer) { writeLocal(t, opts, "malformed") }}
		if _, failed := retire(d, opts, false); !strings.HasPrefix(failed, "cli_config: server cleanup finished, but the local CLI configuration could not be updated") {
			t.Fatalf("failed %q", failed)
		}
		d.checkMutations("record,service,config,state")
		writeLocal(t, opts, hostedLocal)
		if got, failed := retire(d, opts, false); failed != "" || got["cli_config"].Status != StatusChanged {
			t.Fatalf("re-run failed %q, cli_config %+v", failed, got["cli_config"])
		}
		d.checkMutations("record,service,config,state,clear")
		d.checkDone()
	})
}
