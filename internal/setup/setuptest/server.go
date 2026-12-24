// Package setuptest provides a stateful fake server for tests of setup's cleanup steps run from another package
// (plan-39 slice 9). The fake answers the scripts of MovedRemovalSteps, DecommissionSteps and the cleanup probes from a
// model of the server: the agent configuration and its staging copies, the activation guard, the two cleanup records,
// the environment's files, its state and the agent service.
package setuptest

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

const configPath = "/etc/kedgr/agent.json"

// Container is an entry in the fake Docker daemon's inventory.
type Container struct {
	ID, Name, Status string
	Labels           map[string]string
}

// Server is the old server a finished move left behind. Every field is guarded by its lock; a test changes one through
// Locked.
type Server struct {
	t  testing.TB
	mu sync.Mutex

	Config, Prev, Staged, Retired []byte // agent.json and its .prev, .new and retired copies; nil is absent
	Guard                         string // the activation guard's state file; "" is absent
	RemovalRecord, DecomRecord    []byte // the two cleanup records; nil is absent
	StateID, KeyID                string // the environment's state directory and key file as "device inode"; "" is absent
	StateDB                       bool   // the state directory holds a state.db
	Handoff                       state.HandoffProbe
	KeyIDOfKey                    string      // the key ID the key file holds
	Active, Enabled               bool        // the agent service
	Peers                         [][2]string // the state directory and key file of each other environment agent.json hosts

	Containers    []Container
	RefuseRemove  map[string]bool
	StartOnRemove string // ID of a container that starts before Docker handles its removal
	Dirs          map[string]bool
	ProjectPeer   bool

	// LoseAt makes the answer of the LoseAt-th mutation (from 1) fail as a lost SSH connection after the mutation ran.
	LoseAt    int
	Mutations []string // the mutations in order
}

// NewServer is a server whose agent configuration is config, with the environment's files, state and running agent.
func NewServer(t testing.TB, config []byte, handoff state.HandoffProbe) *Server {
	return &Server{t: t, Config: config, StateID: "12 34", KeyID: "12 35", StateDB: true, Handoff: handoff,
		KeyIDOfKey: handoff.KeyID, Active: true, Enabled: true}
}

// Locked runs fn under the server's lock.
func (s *Server) Locked(fn func(*Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

// Target names the fake.
func (*Server) Target() string { return "fixture" }

// Run answers one script.
func (s *Server) Run(_ context.Context, script string, stdin io.Reader) (setup.Result, error) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(script) > 16<<10 {
		s.t.Fatalf("script is %d bytes, exceeds 16 KiB", len(script))
	}
	for _, c := range s.Containers {
		if strings.Contains(script, c.ID) {
			s.t.Fatal("script contains a container ID")
		}
	}
	before := len(s.Mutations)
	res, err := s.answer(script, stdin)
	if s.LoseAt > 0 && before < s.LoseAt && len(s.Mutations) >= s.LoseAt {
		s.LoseAt = 0
		return setup.Result{}, &setup.SSHTransportError{Target: "fixture"}
	}
	return res, err
}

func (s *Server) mutate(name string) { s.Mutations = append(s.Mutations, name) }

func (s *Server) listOneOffs() (setup.Result, error) {
	// Ignore the filters so cleanup has to decide from the inspected labels.
	var b strings.Builder
	fmt.Fprintln(&b, len(s.Containers))
	for _, c := range s.Containers {
		fmt.Fprintln(&b, c.ID)
	}
	enc := json.NewEncoder(&b)
	for _, c := range s.Containers {
		label := func(key string) *string {
			if value, ok := c.Labels[key]; ok {
				return &value
			}
			return nil
		}
		if err := enc.Encode(map[string]any{
			"id": c.ID, "name": c.Name, "status": c.Status,
			"project": label(scope.LabelProject), "environment": label(scope.LabelEnvironment), "oneoff": label("kedgr.oneoff"),
		}); err != nil {
			return setup.Result{}, err
		}
	}
	return out(b.String())
}

func (s *Server) removeOneOffs(script, input string) (setup.Result, error) {
	ids, ok := strings.CutSuffix(input, "\nend\n")
	if !ok {
		return setup.Result{Code: 3}, nil
	}
	requested := strings.Split(ids, "\n")
	_, command, ok := strings.Cut(script, " container rm")
	if !ok {
		s.t.Fatal("one-off removal did not run docker container rm")
	}
	args, _, _ := strings.Cut(command, "\n")
	var force bool
	for _, arg := range strings.Fields(args) {
		flag, value, hasValue := strings.Cut(arg, "=")
		if flag != "--force" && flag != "-f" {
			continue
		}
		force = true
		if hasValue {
			var err error
			if force, err = strconv.ParseBool(value); err != nil {
				return setup.Result{Code: 1}, nil
			}
		}
	}
	for i, c := range s.Containers {
		if c.ID == s.StartOnRemove && slices.Contains(requested, c.ID) {
			s.Containers[i].Status = "running"
			break
		}
	}
	before := len(s.Containers)
	code := 0
	s.Containers = slices.DeleteFunc(s.Containers, func(c Container) bool {
		if !slices.Contains(requested, c.ID) {
			return false
		}
		if (c.Status == "running" && !force) || s.RefuseRemove[c.ID] {
			code = 1
			return false
		}
		return true
	})
	if len(s.Containers) != before {
		s.mutate("containers")
	}
	return setup.Result{Code: code}, nil
}

func (s *Server) removeEnvironmentDirs(script string) (setup.Result, error) {
	const root = "/var/lib/kedgr/environments"
	_, loop, hasLoop := strings.Cut(script, "\nfor dir in ")
	paths, _, hasBody := strings.Cut(loop, "; do\n")
	if !hasLoop || !hasBody || paths == "" {
		s.t.Fatal("directory cleanup script did not name its directories")
	}
	var output strings.Builder
	changed := false
	for _, quoted := range strings.Fields(paths) {
		dir := strings.Trim(quoted, "'")
		if !s.Dirs[dir] {
			output.WriteString("absent\n")
			continue
		}
		nonempty := s.StateID != "" || s.KeyID != ""
		if path.Dir(dir) == root {
			nonempty = s.ProjectPeer
			for other, present := range s.Dirs {
				if present && path.Dir(other) == dir {
					nonempty = true
				}
			}
		}
		if nonempty {
			output.WriteString("kept\n")
			continue
		}
		delete(s.Dirs, dir)
		changed = true
		output.WriteString("removed\n")
	}
	if changed {
		s.mutate("directories")
	}
	return out(output.String())
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func out(text string) (setup.Result, error) { return setup.Result{Stdout: []byte(text)}, nil }

// readFile is the answer of setup's guarded read of a root file: exit 3 when it is absent.
func readFile(b []byte) (setup.Result, error) {
	if b == nil {
		return setup.Result{Code: 3}, nil
	}
	return setup.Result{Stdout: b}, nil
}

func presence(present bool) string {
	if present {
		return "present\n"
	}
	return "absent\n"
}

func or(v, absent string) string {
	if v == "" {
		return absent
	}
	return v
}

func (s *Server) answer(script string, stdin io.Reader) (setup.Result, error) {
	s.t.Helper()
	first, _, _ := strings.Cut(script, "\n")
	input := func() []byte {
		s.t.Helper()
		if stdin == nil {
			s.t.Fatalf("command received no stdin: %q", script)
		}
		b, err := io.ReadAll(stdin)
		if err != nil {
			s.t.Fatalf("reading stdin: %v", err)
		}
		return b
	}
	switch {
	case strings.Contains(script, "uid=$(id -u)"):
		// A new run logs in. A guard left pending by a swap whose run went away has meanwhile fired and restored the
		// previous configuration.
		if s.Guard == "pending" {
			s.Config, s.Guard = s.Prev, "restored"
		}
		return out("0\nroot\n")
	case first == "# read cleanup records":
		return out(presence(s.DecomRecord != nil) + presence(s.RemovalRecord != nil))
	case first == "# inspect cleanup configuration":
		return out(presence(s.Config != nil))
	case first == "# inspect removal configuration":
		if s.Config == nil {
			return setup.Result{Code: 1}, nil
		}
		return out("present\n")
	case script == "cat "+configPath:
		return setup.Result{Stdout: s.Config}, nil
	case first == "# hosted path probe":
		if s.StateDB {
			return out("state_db=yes\n")
		}
		return out("")
	case first == "# read handoff state":
		if !s.StateDB {
			return setup.Result{Code: 1}, nil
		}
		line, err := setup.EncodeHandoffState(s.Handoff)
		return setup.Result{Stdout: line}, err
	case first == "# check applied apps":
		return out("empty\n")
	case first == "# read removal record":
		return readFile(s.RemovalRecord)
	case first == "# read decommission record":
		return readFile(s.DecomRecord)
	case first == "# read removal guard state":
		if s.Guard == "" {
			return setup.Result{Code: 3}, nil
		}
		return out(s.Guard + "\n")
	case first == "# read previous removal configuration":
		return readFile(s.Prev)
	case first == "# inspect removal paths":
		if s.StateID == "" || s.KeyID == "" {
			return setup.Result{Code: 1}, nil
		}
		return out(s.StateID + "\n" + s.KeyID + "\nabsent\nabsent\n" + s.peerPaths() + "/\n")
	case first == "# verify removal Docker service":
		return setup.Result{}, nil
	case first == "# list one-off containers":
		return s.listOneOffs()
	case first == "# remove one-off containers":
		return s.removeOneOffs(script, string(input()))
	case first == "# remove environment directories":
		return s.removeEnvironmentDirs(script)
	case first == "# write removal record":
		s.RemovalRecord = input()
		s.mutate("removal record")
		return out("")
	case first == "# write decommission record":
		if s.DecomRecord != nil {
			return setup.Result{Code: 1}, nil
		}
		s.DecomRecord = input()
		s.mutate("decommission record")
		return out("")
	case strings.Contains(script, "cat > "+configPath+".new\n"):
		s.Staged = input()
		s.mutate("stage")
		return out("")
	case first == "# prepare setup probe":
		return out("")
	case strings.Contains(script, "mv -f "+configPath+".new "+configPath):
		// The swap keeps the live configuration as .prev and arms the guard.
		input()
		s.Prev, s.Config, s.Staged, s.Guard = s.Config, s.Staged, nil, "pending"
		s.mutate("swap")
		return out("prev_cfg=yes\n")
	case strings.Contains(script, "systemctl restart kedgr"):
		s.Guard = "confirmed"
		s.mutate("restart")
		return out("")
	case first == "# recheck decommission":
		return out(s.recheck(script))
	case first == "# inspect agent service":
		return out(map[bool]string{true: "stopped\n", false: "running\n"}[!s.Active && !s.Enabled])
	case strings.HasSuffix(script, " agent server-ids"):
		if s.Config == nil {
			s.t.Fatal("server-ids was asked without a live agent.json")
		}
		return out("[]\n")
	case strings.HasPrefix(script, "timeout 30 docker ") && strings.Contains(script, " info --format "):
		return out("inactive \n") // a server whose Swarm is off
	case first == "# stop agent service":
		if !s.Active && !s.Enabled {
			return out("clean\n")
		}
		s.Active, s.Enabled = false, false
		s.mutate("service")
		return out("changed\n")
	case first == "# retire agent config":
		if s.Config == nil && s.Retired != nil {
			return out("clean\n")
		}
		s.Config, s.Retired = nil, s.Config
		s.mutate("retire")
		return out("changed\n")
	case first == "# remove state and keys":
		if strings.Contains(script, "\npreview=true\n") {
			return out("changed\n")
		}
		if s.StateID == "" && s.KeyID == "" {
			return out("clean\n")
		}
		s.StateID, s.KeyID, s.StateDB = "", "", false
		s.mutate("state")
		return out("changed\n")
	case first == "# clear removal record":
		s.RemovalRecord = nil
		s.mutate("clear removal record")
		return out("")
	case first == "# clear decommission record":
		s.DecomRecord = nil
		s.mutate("clear decommission record")
		return out("")
	}
	s.t.Fatalf("unexpected remote command: %q", script)
	return setup.Result{}, nil
}

// peerPaths is what the path inspection prints of the other environments agent.json hosts: each one's state directory,
// key and rotation files, each ending with NUL.
func (s *Server) peerPaths() string {
	var b strings.Builder
	for _, peer := range s.Peers {
		for _, p := range []string{peer[0], peer[1], peer[1] + ".next", peer[1] + ".prev"} {
			b.WriteString(p + "\x00")
		}
	}
	return b.String()
}

// recheck is the decommission re-check's answer: the digests of agent.json and its retired copy, the identities of the
// state directory, key and rotation files, the key file's key ID when the script asks the helper for it, and whether a
// state.db is there.
func (s *Server) recheck(script string) string {
	hash := func(b []byte) string {
		if b == nil {
			return "absent"
		}
		return digest(b)
	}
	reply := hash(s.Config) + "\n" + hash(s.Retired) + "\n" + or(s.StateID, "absent") + "\n" + or(s.KeyID, "absent") + "\nabsent\nabsent\n"
	if strings.Contains(script, " agent handoff-key-id ") {
		reply += or(map[bool]string{true: s.KeyIDOfKey}[s.KeyID != ""], "absent") + "\n"
	}
	return reply + map[bool]string{true: "yes", false: "no"}[s.StateDB] + "\n"
}
