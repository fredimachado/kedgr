package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

// decommission is the record of a server's agent being retired with the last environment it hosted (plan-39 slice 7,
// C39-15, N39-8, §10 A9-3): a copy a finished move cleared, the stopped copy of a move given up, or a HostedCopy.
// Root writes it once, at check, before anything changes. rc.1 wrote it without Kind.
type decommission struct {
	ID                         scope.ID
	ConfigSHA                  string // configDigest(agent.json) when the record was written
	StateDir, KeyFile          string
	StateIdentity, KeyIdentity fileIdentity
	NextIdentity, PrevIdentity *fileIdentity // nil: absent at check
	KeyID                      string        // the state's key id, from the probe
	Kind                       CopyKind      // the copy this decommission removes (MovedCopy)
	Attempt                    string        // the handoff's attempt
	Listen                     string        // the agent's listen address from agent.json, normalised (MovedCopy)
	Kept                       []string      // the volumes the purge kept (MovedCopy)
	RetiredPath                string        // where the config step moves agent.json
	Created                    time.Time
}

func decommissionRecordPath(id scope.ID) string {
	return agentConfigDir + "/decommission-" + id.Slug() + ".json"
}

// moved is what the command that wrote the record checked.
func (d decommission) moved() MovedCopy {
	return MovedCopy{Kind: d.Kind, Attempt: d.Attempt, Listen: d.Listen, Kept: d.Kept}
}

// purge is the removal the state step runs: the purge of the recorded state and keys, with the agent already stopped.
func (d decommission) purge() removal {
	return removal{ID: d.ID, StateDir: d.StateDir, KeyFile: d.KeyFile, StateIdentity: d.StateIdentity, KeyIdentity: d.KeyIdentity,
		NextIdentity: d.NextIdentity, PrevIdentity: d.PrevIdentity, CandidateSHA: d.ConfigSHA, Activated: true,
		Origin: cleanupRemoval{moved: d.moved()}}
}

// DecommissionSteps retire the agent of a server with its last environment: they record what they will remove, stop and
// disable the agent, move agent.json aside, remove the state, keys and empty directories, and delete the record.
// A re-run resumes from the record. Steps that change recorded files first recheck their identities.
//
// moved is what the cleanup checked, which the record keeps (review S9-F2, S9-F4). For kedgr setup --retire-agent it is only
// the kind HostedCopy: the check step makes the copy to record, and a last step removes the local CLI entry.
func DecommissionSteps(moved MovedCopy) []Step {
	steps := []Step{
		{"connect", connectStep},
		{"check", func(ctx context.Context, s *Session) (string, string, error) { return checkDecommission(ctx, s, moved) }},
		{"service", decommissionServiceStep},
		{"config", retireConfigStep},
		{"state", decommissionStateStep},
		{"directories", removeEnvironmentDirsStep},
	}
	if moved.Kind == HostedCopy {
		steps = append(steps, Step{"cli_config", retireCLIConfigStep})
	}
	return append(steps, Step{"finish", finishDecommission})
}

func checkDecommission(ctx context.Context, s *Session, moved MovedCopy) (string, string, error) {
	id := scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env}
	if !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) || id.CheckLength() != nil {
		return "", "", errors.New("cleanup requires a valid project and environment")
	}
	hosted := moved.Kind == HostedCopy
	if hosted {
		if err := refusePendingRemoval(ctx, s, id); err != nil {
			return "", "", err
		}
	}
	if rec, err := readDecommissionRecord(ctx, s.R, id); err != nil {
		return "", "", err
	} else if rec != nil {
		// A record says which command began the retirement, and only that command finishes it.
		switch {
		case hosted && rec.Kind != HostedCopy:
			return "", "", CleanupRemovalPending(id)
		case !hosted && rec.Kind == HostedCopy:
			return "", "", retirementPending(id)
		case hosted:
			if err := recheckRetirementCluster(ctx, s); err != nil {
				return "", "", err
			}
		}
		s.decommission = rec
		purge := rec.purge()
		s.removal = &purge
		return StatusOK, "resuming the decommission recorded in " + decommissionRecordPath(id), nil
	}
	cfg, err := loadRemovalConfig(ctx, s)
	if err != nil {
		return "", "", err
	}
	h := s.hosted()
	if h == nil {
		return "", "", fmt.Errorf("%s is not hosted on this server", id)
	}
	if len(cfg.Environments) != 1 && hosted {
		return "", "", fmt.Errorf("this server hosts other environments, so its agent stays: omit --retire-agent to remove only %s", id)
	}
	if len(cfg.Environments) != 1 {
		return "", "", errors.New("this server hosts other environments, so its agent stays: remove only this copy")
	}
	if _, err := settledRemovalGuard(ctx, s.R); err != nil {
		return "", "", err
	}
	p, err := s.movedCopy(ctx, id, h.StateDir, moved.Kind)
	if err != nil {
		return "", "", err
	}
	if hosted {
		moved, err = admitHosted(ctx, s, cfg)
	} else {
		err = checkMovedCopy(moved, p.Handoff.Attempt, cfg.Listen)
	}
	if err != nil {
		return "", "", err
	}
	now := s.Opts.now()
	rec := decommission{ID: id, ConfigSHA: configDigest(s.existingRaw), StateDir: h.StateDir, KeyFile: h.KeyFile,
		KeyID: p.KeyID, Kind: moved.Kind, Attempt: moved.Attempt, Listen: moved.Listen, Kept: append([]string{}, moved.Kept...), RetiredPath: configPath + ".retired-" + now.Format(removalTime), Created: now}
	seen, err := inspectRemovalPaths(ctx, s.R, rec.purge(), *cfg)
	if err != nil {
		return "", "", err
	}
	rec.StateIdentity, rec.KeyIdentity, rec.NextIdentity, rec.PrevIdentity = seen.StateIdentity, seen.KeyIdentity, seen.NextIdentity, seen.PrevIdentity
	if !s.DryRun {
		if err := writeDecommissionRecord(ctx, s.R, rec); err != nil {
			return "", "", err
		}
	}
	s.decommission = &rec
	purge := rec.purge()
	s.removal = &purge
	if moved.Kind == ParkedTargetCopy {
		return StatusOK, id.String() + " is a stopped copy of a move given up and is the last environment on this server", nil
	}
	if hosted {
		detail := id.String() + " has no applied apps and is the last environment on this server"
		if p.HasRow {
			// The old server's cleanup reads the local entry and may read this state, which retiring removes.
			detail += ". Run kedgr migrate --cleanup on the old server first."
		}
		return StatusOK, detail, nil
	}
	return StatusOK, id.String() + " has moved and is the last environment on this server", nil
}

// errDecommissionMismatch is the refusal of a re-check that finds other files at the recorded paths.
func errDecommissionMismatch(id scope.ID) error {
	return fmt.Errorf("the files at the recorded paths now belong to another installation: keep %s and remove what is left by hand", decommissionRecordPath(id))
}

// recheckDecommission runs before each destructive step. Every recorded path that still exists must hold what the record
// says: exactly one of agent.json and the retired copy exists, and it hashes to ConfigSHA; the state directory, key and
// rotation files have their recorded identities, and a key or rotation file that was absent at check must still be
// absent; a state.db is the recorded kind of copy, of the recorded attempt and key, and a HostedCopy still has no applied
// apps. A state, key or rotation path that is gone counts as done (plan-39 N39-8, R5-8, §10 A9-3).
func (s *Session) recheckDecommission(ctx context.Context) error {
	return s.recheckDecommissionAt(ctx, configPath)
}

// recheckDecommissionAt is recheckDecommission with the live agent configuration at cfg, which a test sets to a path of its
// own (review S7-F9).
func (s *Session) recheckDecommissionAt(ctx context.Context, cfg string) error {
	d := *s.decommission
	q := shellQuote
	identity := func(id *fileIdentity) string {
		if id == nil {
			return "absent"
		}
		return fmt.Sprintf("%d %d", id.Device, id.Inode)
	}
	script := "# recheck decommission\nset -eu\n" + removalStat + `
ident() {
  stat_entry "$1"
  if [ "$entry" = absent ]; then v=absent; else set -- $entry; v="$1 $2"; fi
}
digest() {
  stat_entry "$1"
  if [ "$entry" = absent ]; then v=absent; else v=$(sha256sum -- "$1"); v=${v%% *}; fi
}
`
	// One line per path, in this order: agent.json, the retired copy, the state directory, the key and rotation files,
	// then whether a state.db is there.
	const line = "\nprintf '%s\\n' \"$v\"\n"
	script += "digest " + q(cfg) + line + "digest " + q(d.RetiredPath) + line
	for _, path := range hostedRemovalPaths(d.StateDir, d.KeyFile) {
		script += "ident " + q(path) + line
	}
	// A key written over in place keeps its inode, so the agent's helper also reads the public ID of the key the file holds
	// now; the key itself never leaves the server (review S7-F3). The helper opens the path only when it still has the
	// recorded identity and is a regular file: a FIFO there would block the open, and anything else is refused as "other"
	// before it is read (review S7-F6).
	key := q(d.KeyFile)
	script += "ident " + key + "\nif [ \"$v\" = absent ]; then :\nelif [ \"$v\" = " + q(identity(&d.KeyIdentity)) + " ] && [ -f " + key +
		" ] && [ ! -L " + key + " ]; then\n" + s.helperBinary() +
		"v=$(" + agentHelper + "handoff-key-id " + q(d.ID.Project) + " " + q(d.ID.Environment) + " " + key + ")\nelse v=other\nfi" + line
	script += "ident " + q(d.StateDir+"/state.db") + "\nif [ \"$v\" = absent ]; then printf 'no\\n'; else printf 'yes\\n'; fi\n"
	res, err := s.R.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return err
	}
	want := []string{d.ConfigSHA, d.ConfigSHA, identity(&d.StateIdentity), identity(&d.KeyIdentity), identity(d.NextIdentity), identity(d.PrevIdentity),
		d.KeyID}
	seen := strings.Split(string(res.Stdout), "\n")
	if err != nil || res.Code != 0 || len(res.Stderr) != 0 || len(seen) != len(want)+2 || seen[len(want)+1] != "" {
		return errors.New("could not check the recorded paths before the next step")
	}
	stateDB := seen[len(want)]
	if stateDB != "yes" && stateDB != "no" {
		return errors.New("could not check the recorded paths before the next step")
	}
	for i, w := range want {
		if seen[i] != "absent" && seen[i] != w {
			return errDecommissionMismatch(d.ID)
		}
	}
	// The config step's rename leaves the configuration at exactly one of the two paths: both, or neither, is no state
	// this run left, and no step may go on from it (review S7-F2).
	if (seen[0] == "absent") == (seen[1] == "absent") {
		return errDecommissionMismatch(d.ID)
	}
	// The key's identity and its key ID come from two looks at one path: a key that exists has its ID read.
	if (seen[3] == "absent") != (seen[6] == "absent") {
		return errDecommissionMismatch(d.ID)
	}
	if stateDB == "yes" {
		var p state.HandoffProbe
		if d.Kind == HostedCopy {
			p, err = s.hostedCopy(ctx, d.ID, d.StateDir)
			if errors.Is(err, errCopyUnread) { // the agent may be stopped by now
				err = errHandoffState
			}
		} else {
			p, err = s.handoffState(ctx, d.StateDir)
		}
		if err != nil {
			return err
		}
		if !d.Kind.holds(p) || d.Kind != HostedCopy && p.Handoff.Attempt != d.Attempt || p.KeyID != d.KeyID {
			return errDecommissionMismatch(d.ID)
		}
	}
	return nil
}

const serviceFunctions = `
inactive() {
  case "$(systemctl show -p ActiveState --value kedgr.service)" in inactive|failed) return 0;; *) return 1;; esac
}
disabled() {
  [ "$(systemctl is-enabled kedgr.service 2>/dev/null || true)" = disabled ]
}
`

// stopServiceScript stops and disables the agent, and prints clean when it already was. Only an explicit "disabled"
// counts as disabled: an answer it cannot read, or another state such as enabled-runtime, fails the check (review S7-F1).
const stopServiceScript = "# stop agent service\nset -eu\n" + serviceFunctions + `if inactive && disabled; then printf 'clean\n'; exit 0; fi
systemctl stop kedgr.service
systemctl disable kedgr.service >/dev/null 2>&1
inactive
disabled
printf 'changed\n'
`

func decommissionServiceStep(ctx context.Context, s *Session) (string, string, error) {
	if err := s.recheckDecommission(ctx); err != nil {
		return "", "", err
	}
	if s.DryRun {
		return StatusWouldChange, "would stop and disable kedgr.service", nil
	}
	switch out, err := runCleanupScript(ctx, s.R, stopServiceScript); {
	case err != nil:
		return "", "", err
	case out == "changed":
		return StatusChanged, "stopped and disabled kedgr.service", nil
	case out == "clean":
		return StatusOK, "kedgr.service is already stopped and disabled", nil
	}
	return "", "", errors.New("could not stop and disable kedgr.service")
}

func retireConfigStep(ctx context.Context, s *Session) (string, string, error) {
	if err := s.recheckDecommission(ctx); err != nil {
		return "", "", err
	}
	d := s.decommission
	if s.DryRun {
		return StatusWouldChange, "would move " + configPath + " to " + d.RetiredPath, nil
	}
	script := "# retire agent config\nset -eu\ncfg=" + shellQuote(configPath) + "\ndest=" + shellQuote(d.RetiredPath) + "\n" + `
if [ ! -e "$cfg" ] && [ -e "$dest" ]; then printf 'clean\n'; exit 0; fi
mv -nT -- "$cfg" "$dest"
[ ! -e "$cfg" ] || exit 1
[ -e "$dest" ] || exit 1
sync -- ` + agentConfigDir + `
printf 'changed\n'
`
	switch out, err := runCleanupScript(ctx, s.R, script); {
	case err != nil:
		return "", "", err
	case out == "changed":
		return StatusChanged, "moved " + configPath + " to " + d.RetiredPath, nil
	case out == "clean":
		return StatusOK, configPath + " is already at " + d.RetiredPath, nil
	}
	return "", "", errors.New("could not move " + configPath + " aside")
}

// decommissionStateStep removes the state directory and the key and rotation files the way a removal purges them: each
// path on its own, an absent one counting as done (R5-6).
func decommissionStateStep(ctx context.Context, s *Session) (string, string, error) {
	if err := s.recheckDecommission(ctx); err != nil {
		return "", "", err
	}
	return removeStateStep(ctx, s)
}

func finishDecommission(ctx context.Context, s *Session) (string, string, error) {
	d := s.decommission
	if s.DryRun {
		return StatusWouldChange, "would delete the decommission record", nil
	}
	script := "# clear decommission record\nset -eu\n" + removalStat +
		"file=" + shellQuote(decommissionRecordPath(d.ID)) + "\n" + `
stat_entry "$file"
case "$entry" in
  absent) ;;
  *" 0 600 1 regular file") rm -- "$file";;
  *) exit 1;;
esac
sync -- ` + agentConfigDir + "\n"
	if out, err := runCleanupScript(ctx, s.R, script); err != nil {
		return "", "", fmt.Errorf("the server is decommissioned, but deleting %s is unconfirmed: %w", decommissionRecordPath(d.ID), err)
	} else if out != "" {
		return "", "", fmt.Errorf("the server is decommissioned, but %s could not be deleted", decommissionRecordPath(d.ID))
	}
	return StatusChanged, "deleted the decommission record: kedgr no longer runs on this server", nil
}

// runCleanupScript runs a cleanup script and returns its output with the final newline removed. A transport failure is returned as it is;
// any other failure is an error with no server text.
func runCleanupScript(ctx context.Context, r Runner, script string) (string, error) {
	res, err := r.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return "", err
	}
	if err != nil || res.Code != 0 || len(res.Stderr) != 0 {
		return "", errors.New("the server could not run the cleanup step")
	}
	return strings.TrimSuffix(string(res.Stdout), "\n"), nil
}

func readDecommissionRecord(ctx context.Context, r Runner, id scope.ID) (*decommission, error) {
	raw, err := readRemovalFile(ctx, r, "decommission record", decommissionRecordPath(id), "0")
	if err != nil || raw == nil {
		return nil, err
	}
	rec, err := decodeDecommissionRecord(raw)
	if err != nil || rec.ID != id {
		return nil, errors.New("invalid decommission record")
	}
	return &rec, nil
}

var keyIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func decodeDecommissionRecord(raw []byte) (decommission, error) {
	invalid := errors.New("invalid decommission record")
	var rec decommission
	if err := strictjson.Unmarshal(raw, &rec); err != nil {
		return rec, invalid
	}
	var fields map[string]json.RawMessage
	var kind struct{ Kind *string }
	if err := json.Unmarshal(raw, &fields); err != nil || json.Unmarshal(raw, &kind) != nil {
		return rec, invalid
	}
	// rc.1 wrote 14 fields, without Kind, and only for a cleared copy (plan-472 D2).
	switch {
	case kind.Kind != nil && len(fields) == 15:
	case kind.Kind == nil && len(fields) == 14:
		rec.Kind = ClearedCopy
	default:
		return rec, invalid
	}
	for name, value := range fields {
		if bytes.Equal(value, []byte("null")) && name != "NextIdentity" && name != "PrevIdentity" {
			return rec, invalid
		}
	}
	for _, name := range []string{"StateIdentity", "KeyIdentity", "NextIdentity", "PrevIdentity"} {
		if bytes.Equal(fields[name], []byte("null")) {
			continue
		}
		var identity struct{ Device, Inode *uint64 }
		if err := json.Unmarshal(fields[name], &identity); err != nil || identity.Device == nil || identity.Inode == nil || *identity.Inode == 0 {
			return rec, invalid
		}
	}
	stamp, ok := strings.CutPrefix(rec.RetiredPath, configPath+".retired-")
	if _, err := time.Parse(removalTime, stamp); !ok || err != nil {
		return rec, invalid
	}
	id := rec.ID
	if !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) || id.CheckLength() != nil ||
		!removalPathOK(rec.StateDir) || !removalPathOK(rec.KeyFile) || !validHexID(rec.ConfigSHA) ||
		!keyIDPattern.MatchString(rec.KeyID) || !rec.moved().valid() || rec.Created.IsZero() {
		return rec, invalid
	}
	return rec, nil
}

// writeDecommissionRecord writes the record once: a record already there is never replaced (mv -n), and the write is
// synced before the check step reports.
func writeDecommissionRecord(ctx context.Context, r Runner, rec decommission) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return errors.New("could not encode the decommission record")
	}
	file := decommissionRecordPath(rec.ID)
	script := "# write decommission record\nset -eu\numask 077\n" +
		"tmp=$(mktemp " + shellQuote(file+".XXXXXX") + ")\n" +
		"trap 'rm -f -- \"$tmp\"' EXIT\ncat > \"$tmp\"\n" +
		fmt.Sprintf("[ \"$(wc -c < \"$tmp\")\" -eq %d ]\n", len(raw)) +
		"sync -- \"$tmp\"\nmv -nT -- \"$tmp\" " + shellQuote(file) + "\n" +
		"[ ! -e \"$tmp\" ] || exit 1\n" +
		"sync -- " + shellQuote(agentConfigDir) + "\n"
	res, err := r.Run(ctx, script, bytes.NewReader(raw))
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return err
	}
	if err != nil || res.Code != 0 {
		return errors.New("could not write the decommission record")
	}
	return nil
}

// movedAway reports a source whose environment runs on another server: only kedgr migrate --cleanup removes that copy.
func movedAway(p state.HandoffProbe) bool {
	return p.HasRow && p.Handoff.Side == state.HandoffSource &&
		(p.Handoff.Phase == state.HandoffMoved || p.Handoff.Phase == state.HandoffCleared)
}

// hostedCopy returns the probe of an environment that may be retired with its agent: no applied apps and no open move.
func (s *Session) hostedCopy(ctx context.Context, id scope.ID, stateDir string) (state.HandoffProbe, error) {
	apps, p, err := checkRemovalApps(ctx, s, id, agent.Hosted{StateDir: stateDir}, false)
	switch {
	case err != nil:
	case apps != appsEmpty:
		err = appliedRefusal(id)
	case p == nil:
		err = ErrHelperTooOld
	case !ValidKeyID(p.KeyID):
		err = errHandoffState
	case movedAway(*p):
		err = fmt.Errorf("%s has moved to another server: use kedgr migrate --cleanup", id)
	case !HostedCopy.holds(*p):
		err = fmt.Errorf("%s has an unfinished move: finish it with kedgr migrate first", id)
	default:
		return *p, nil
	}
	return state.HandoffProbe{}, err
}

// admitHosted checks what a retirement needs besides an empty environment, and returns the copy to record.
func admitHosted(ctx context.Context, s *Session, cfg *agent.File) (MovedCopy, error) {
	if err := checkRetirementCluster(ctx, s.R, cfg.DockerSocket, s.Opts.Env); err != nil {
		return MovedCopy{}, err
	}
	if err := checkRemovalCLIConfig(s); err != nil {
		return MovedCopy{}, err
	}
	listen, err := NormalListen(cfg.Listen)
	return MovedCopy{Kind: HostedCopy, Listen: listen, Kept: []string{}}, err
}

// recheckRetirementCluster repeats the cluster check of a resumed retirement until the agent is stopped and disabled.
// After that the server is down, and a Docker that does not answer must not keep the retirement from finishing.
func recheckRetirementCluster(ctx context.Context, s *Session) error {
	out, err := runCleanupScript(ctx, s.R, "# inspect agent service\nset -eu\n"+serviceFunctions+
		"if inactive && disabled; then printf 'stopped\\n'; else printf 'running\\n'; fi\n")
	if err != nil || out == "stopped" {
		return err
	}
	// Without agent.json the server-ids helper has no answer, and the recheck before each step decides.
	if present, err := loadCleanupConfig(ctx, s); err != nil || !present {
		return err
	}
	return checkRetirementCluster(ctx, s.R, s.existing.DockerSocket, s.Opts.Env)
}

// checkRetirementCluster refuses unless no server is registered and the Swarm is off or holds only this node.
func checkRetirementCluster(ctx context.Context, r Runner, socket, env string) error {
	const unread = "could not verify that this is the cluster's only server. Check Docker on the server, and upgrade an older agent with kedgr setup"
	others := fmt.Errorf("this cluster has other servers, so its agent stays: take each one out with kedgr setup --leave -e %s --server NAME first, or with kedgr server remove NAME -e %s when it is down", env, env)
	registered, err := readRegisteredNodeIDs(ctx, r)
	if err != nil {
		return preserveTransport(err, unread)
	}
	if len(registered) != 0 {
		return others
	}
	if socket == "" {
		socket = dockerSocket
	}
	if ready, err := removalDockerReady(ctx, r, socket); err != nil || !ready {
		return preserveTransport(err, unread)
	}
	info, err := readRemovalDocker(ctx, r, dockerCLI(socket, 30), "info --format '{{.Swarm.LocalNodeState}} {{.Swarm.NodeID}}'")
	if info == "inactive \n" { // no node ID
		return nil
	}
	own, active := strings.CutPrefix(info, "active ")
	own, whole := strings.CutSuffix(own, "\n")
	if !active || !whole || !state.ValidNodeID(own) {
		return preserveTransport(err, unread)
	}
	list, err := readRemovalDocker(ctx, r, dockerCLI(socket, 30), "node ls --format '{{.ID}}'")
	nodes, valid := removalDockerLines(list, state.ValidNodeID)
	if !valid || !slices.Contains(nodes, own) {
		return preserveTransport(err, unread)
	}
	if len(nodes) != 1 {
		return others
	}
	return nil
}

func retireCLIConfigStep(ctx context.Context, s *Session) (string, string, error) {
	var err error
	if s.Opts.ListenIP, s.Opts.ListenPort, err = ParseListen(s.decommission.Listen); err != nil {
		return "", "", err
	}
	return removeCLIEntry(ctx, s)
}
