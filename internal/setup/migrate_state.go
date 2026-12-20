package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"kedgr/internal/agent"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

// TargetCopy is what the target server holds of the environment a move installs.
type TargetCopy struct {
	Hosted, OnlyHosted, ServiceActive, HasState bool
	Probe                                       state.HandoffProbe // what the state says of a move; zero without state
}

// ProbeTarget reads what the target holds of the environment: whether the agent configuration hosts it, and alone, whether
// the agent runs, and, when there is a state.db, what it says of a move (kedgr agent handoff-state).
func ProbeTarget(ctx context.Context, s *Session) (TargetCopy, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return TargetCopy{}, err
	}
	file, err := s.loadConfig(ctx, true)
	if err != nil {
		return TargetCopy{}, err
	}
	t := TargetCopy{ServiceActive: f.ServiceActive, Hosted: s.hosted() != nil}
	t.OnlyHosted = t.Hosted && file != nil && len(file.Environments) == 1
	stateDir, keyPath := s.paths()
	pf, err := probePaths(ctx, s.R, stateDir, keyPath)
	if err != nil {
		return TargetCopy{}, err
	}
	if t.HasState = pf.StateDB; t.HasState {
		if t.Probe, err = s.handoffState(ctx, stateDir); err != nil {
			return TargetCopy{}, err
		}
	}
	return t, nil
}

// serverHostnameScript prints the server's kernel host name, matching Go's os.Hostname on Linux.
const serverHostnameScript = "# read server hostname\nuname -n\n"

// kernelHostnamePattern accepts the server hostname grammar (matching internal/deploy resolvedServer) so a broken or
// unexpected probe response never reaches a public refusal message.
var kernelHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// ProbeServerName returns the name the target server's agent will have: existing agent.json's server when set (setup
// never renames it), else Opts.Server, else the server's kernel host name read over the session's runner.
func ProbeServerName(ctx context.Context, s *Session) (string, error) {
	if s.existing == nil && !s.configRead && s.F != nil && s.F.AgentConfig {
		if _, err := s.loadConfig(ctx, true); err != nil {
			return "", err
		}
	}
	if s.existing != nil && s.existing.Server != "" {
		return s.existing.Server, nil
	}
	if s.Opts.Server != "" {
		return s.Opts.Server, nil
	}
	res, err := s.R.Run(ctx, serverHostnameScript, nil)
	if err != nil {
		return "", fmt.Errorf("could not read the hostname of %s: %w", s.R.Target(), err)
	}
	if res.Code != 0 {
		return "", fmt.Errorf("could not read the hostname of %s", s.R.Target())
	}
	name := strings.TrimSuffix(string(res.Stdout), "\n")
	if !kernelHostnamePattern.MatchString(name) {
		return "", fmt.Errorf("could not read the hostname of %s", s.R.Target())
	}
	return name, nil
}

// LabelsUnchecked is an answer of the node label check that leaves the labels unread without changing anything on the
// server: a dry run reports it and goes on, a real run refuses with it. Its text is fixed.
type LabelsUnchecked struct{ text string }

func (e *LabelsUnchecked) Error() string { return e.text }

// ErrLabelsDockerStopped is the answer of ProbeNodeLabels when Docker is installed on the new server but not running.
var ErrLabelsDockerStopped = &LabelsUnchecked{"Docker does not run on the new server, so its node labels could not be checked"}

// ProbeNodeLabels reads the target server's current Swarm node labels over the session's runner.
// A server that shows no sign of Docker, or has an inactive Swarm, returns an empty map and no error; one with Docker
// installed but not active returns ErrLabelsDockerStopped. No error carries what the server printed.
func ProbeNodeLabels(ctx context.Context, s *Session) (map[string]string, error) {
	if s.existing == nil && !s.configRead && s.F != nil && s.F.AgentConfig {
		if _, err := s.loadConfig(ctx, true); err != nil {
			return nil, err
		}
	}
	socket := dockerSocket
	if s.existing != nil && s.existing.DockerSocket != "" {
		socket = s.existing.DockerSocket
	}
	res, err := s.R.Run(ctx, nodeLabelsScript(socket), nil)
	if err != nil {
		return nil, fmt.Errorf("could not read the node labels on %s: %w", s.R.Target(), err)
	}
	unread := fmt.Errorf("could not read the node labels on %s", s.R.Target())
	if res.Code != 0 {
		return nil, unread
	}
	switch string(res.Stdout) {
	case "inactive\n":
		return map[string]string{}, nil
	case "docker-stopped\n":
		return nil, ErrLabelsDockerStopped
	}
	labels, err := decodeNodeLabels(res.Stdout)
	if err != nil {
		return nil, unread
	}
	return labels, nil
}

// nodeLabelsScript reads this node's Swarm labels without contacting Docker while its service is not active. When
// Docker is not active, the answer is inactive only when nothing shows Docker on the server (no unit, nothing at the
// socket path, no docker command), and docker-stopped on any sign of it, matching volumeCheckScript.
func nodeLabelsScript(socket string) string {
	host := shellQuote("unix://" + socket)
	return "# read node labels\nset -f\n" +
		"if [ \"$(systemctl is-active docker 2>/dev/null)\" != active ]; then\n" +
		"  if systemctl cat docker.service >/dev/null 2>&1 || [ -e " + shellQuote(socket) + " ] || command -v docker >/dev/null 2>&1; then\n" +
		"    printf 'docker-stopped\\n'\n" +
		"  else\n" +
		"    printf 'inactive\\n'\n" +
		"  fi\n" +
		"  exit 0\n" +
		"fi\n" +
		"command -v docker >/dev/null 2>&1 || exit 1\n" +
		"t=\n" +
		"command -v timeout >/dev/null 2>&1 && t=\"timeout 30\"\n" +
		"state=$($t docker --host " + host + " info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)\n" +
		"if [ \"$state\" != active ]; then\n" +
		"  if [ \"$state\" = inactive ]; then\n" +
		"    printf 'inactive\\n'\n" +
		"    exit 0\n" +
		"  fi\n" +
		"  exit 1\n" +
		"fi\n" +
		"exec $t docker --host " + host + " node inspect self --format '{{json .Spec.Labels}}'\n"
}

func decodeNodeLabels(out []byte) (map[string]string, error) {
	trimmed := bytes.TrimSpace(out)
	if bytes.Equal(trimmed, []byte("null")) {
		return map[string]string{}, nil
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("not a JSON object")
	}
	var raw map[string]*string
	if err := strictjson.Unmarshal(trimmed, &raw); err != nil {
		return nil, err
	}
	labels := make(map[string]string, len(raw))
	for k, v := range raw {
		if v == nil {
			return nil, errors.New("null label value")
		}
		labels[k] = *v
	}
	return labels, nil
}

// VolumesUnchecked is an answer of the volume check that leaves the volumes unread without changing anything on the
// server: a dry run reports it and goes on, a real run refuses with it. Its text is fixed.
type VolumesUnchecked struct{ text string }

func (e *VolumesUnchecked) Error() string { return e.text }

// The answers of ProbeVolumes that leave the volumes unchecked.
var (
	ErrVolumesDockerStopped = &VolumesUnchecked{"Docker does not run on the new server, so its volumes could not be checked"}
	ErrVolumesNoHelper      = &VolumesUnchecked{"the kedgr on the new server cannot check its volumes"}
)

// errVolumeName refuses a name the volume check cannot pass to the helper.
var errVolumeName = errors.New("the old server names a volume that is not a Docker volume name")

// ProbeVolumes reads, without changing anything, which of names the server's Docker holds, each mapped to its move label as
// HeldVolume.Attempt gives it (plan-471). In one script it reads whether Docker's service is active, and only then runs, as
// root, the handoff-volumes helper of the binary helperBinary picks on the Docker socket agent.json names. A server that
// shows no sign of Docker holds none; one with Docker not active leaves the volumes unchecked. It never reads the cached
// Facts: Docker may have stopped since they were read. No error carries what the server printed.
func ProbeVolumes(ctx context.Context, s *Session, names []string) (map[string]string, error) {
	for _, n := range names {
		if !ValidKeptVolume(n) {
			return nil, errVolumeName
		}
	}
	socket := dockerSocket
	if s.existing != nil && s.existing.DockerSocket != "" {
		socket = s.existing.DockerSocket
	}
	res, err := s.R.Run(ctx, volumeCheckScript(s.helperBinary(), socket, names), nil)
	if err != nil {
		return nil, fmt.Errorf("could not read the volumes on %s: %w", s.R.Target(), err)
	}
	unread := fmt.Errorf("%w on %s", errVolumesUnread, s.R.Target())
	switch {
	case res.Code == 2, res.Code == 127:
		// A kedgr without the helper refuses the subcommand with exit 2; exec answers 127 for a missing binary.
		return nil, ErrVolumesNoHelper
	case res.Code != 0:
		return nil, unread
	}
	switch string(res.Stdout) {
	case "no-docker\n":
		return map[string]string{}, nil
	case "docker-stopped\n":
		return nil, ErrVolumesDockerStopped
	case "no-helper\n":
		return nil, ErrVolumesNoHelper
	}
	held, err := decodeHeldVolumes(res.Stdout, names)
	if err != nil {
		return nil, unread
	}
	return held, nil
}

// volumeCheckScript is the root script ProbeVolumes runs; pick is helperBinary's choice. An active service runs the helper,
// which talks to the socket, whether or not a docker command is on the PATH. Otherwise the answer is no-docker only when
// nothing shows Docker on the server: no unit systemd knows, nothing at the socket path, no docker command. A missing
// command alone does not show that no daemon runs (review R471-F1). systemctl is-active and cat, and a test of the socket
// path, start no socket-activated Docker, so nothing contacts Docker while it is not active.
func volumeCheckScript(pick, socket string, names []string) string {
	script := "# read move volumes\nset -f\n" +
		"if [ \"$(systemctl is-active docker 2>/dev/null)\" != active ]; then\n" +
		"  if systemctl cat docker.service >/dev/null 2>&1 || [ -e " + shellQuote(socket) + " ] || command -v docker >/dev/null 2>&1; then\n" +
		"    printf 'docker-stopped\\n'\n" +
		"  else\n" +
		"    printf 'no-docker\\n'\n" +
		"  fi\n" +
		"  exit 0\n" +
		"fi\n" +
		pick +
		"[ -x \"$h\" ] || { printf 'no-helper\\n'; exit 0; }\n" +
		"exec \"$h\" agent " + HandoffVolumesCommand + " " + shellQuote(socket)
	for _, n := range names {
		script += " " + shellQuote(n)
	}
	return script + "\n"
}

// HandoffVolumesCommand is the root helper of kedgr agent that answers ProbeVolumes (internal/cli/handoff_volumes.go).
const HandoffVolumesCommand = "handoff-volumes"

// agentHelper runs a helper of the binary helperBinary chose, as the agent user.
const agentHelper = "setpriv --reuid=kedgr --regid=kedgr --clear-groups \"$h\" agent "

// helperBinary is the shell that sets h to the kedgr the helpers run (review S6-F1). A run that plans a new binary stages
// it as kedgr.new, and activation promotes it only after the install, so a fresh server has no live kedgr while the
// helpers run, and a server being upgraded has an older one. The helpers then run kedgr.new while it is executable and
// has the SHA-256 the plan verified, on a re-run before activation too; otherwise they run the live binary.
func (s *Session) helperBinary() string {
	pick := "h=" + binPath + "\n"
	if p := s.binary; !p.installed && p.digest.hex != "" {
		next := binPath + ".new"
		pick += "if [ -x " + next + " ] && [ \"$(sha256sum " + next + " | cut -d ' ' -f 1)\" = " + shellQuote(p.digest.hex) + " ]; then h=" +
			next + "; fi\n"
	}
	return pick
}

// ErrHelperTooOld is the answer of a server whose kedgr has no handoff-state helper: an older binary refuses the unknown
// subcommand with exit 2, and exec answers 127 when there is no binary (plan-39 slice 8, review S6-F7).
var ErrHelperTooOld = errors.New("the server's kedgr is too old to report this environment: upgrade it with kedgr setup")

// ErrHelperNeedsRealRun is the answer instead when this run plans a new binary but verified no digest for it, as a dry
// run of a release does, since it reads nothing from the release site, and an executable kedgr.new is staged on the
// server: it may well answer, but only a real run can check it (review S6-F10). With nothing staged, a real run would
// stop at the same old helper, so the answer stays ErrHelperTooOld (review S6-F11).
var ErrHelperNeedsRealRun = errors.New("the kedgr staged on the server can only be checked by a real run: run again without --dry-run")

// stagedBinaryScript tests, without running or reading it, whether an executable kedgr.new is staged. It answers by what it
// prints, never by its exit code: sudo -n refusing the script exits 1 before the test runs (review S6-F12).
const stagedBinaryScript = "# staged binary probe\nif [ -x " + binPath + ".new ]; then printf 'staged\\n'; else printf 'absent\\n'; fi\n"

// handoffState runs kedgr agent handoff-state on the environment's state and reads its line.
func (s *Session) handoffState(ctx context.Context, stateDir string) (state.HandoffProbe, error) {
	script := "# read handoff state\n" + s.helperBinary() + "exec " + agentHelper + "handoff-state " + shellQuote(s.Opts.Project) + " " + shellQuote(s.Opts.Env) +
		" " + shellQuote(stateDir)
	res, err := s.R.Run(ctx, script, nil)
	if err != nil {
		return state.HandoffProbe{}, err
	}
	switch res.Code {
	case 0:
	case 2, 127:
		if p := s.binary; p.src == nil || p.installed || p.digest.hex != "" {
			return state.HandoffProbe{}, ErrHelperTooOld
		}
		staged, err := s.R.Run(ctx, stagedBinaryScript, nil)
		switch {
		case err != nil:
			return state.HandoffProbe{}, err
		case staged.Code != 0:
			return state.HandoffProbe{}, errHandoffState
		case string(staged.Stdout) == "staged\n":
			return state.HandoffProbe{}, ErrHelperNeedsRealRun
		case string(staged.Stdout) == "absent\n":
			return state.HandoffProbe{}, ErrHelperTooOld
		}
		return state.HandoffProbe{}, errHandoffState
	default:
		return state.HandoffProbe{}, errHandoffState
	}
	return decodeHandoffState(res.Stdout)
}

// The refusals of a moved state's install.
var (
	errStateClaimed = errors.New("a stopped copy of an earlier attempt still holds imported volumes: run kedgr migrate again to discard them")
	errStateExists  = errors.New("the server already has state for this environment; migrate never replaces it")
	errStateUpload  = errors.New("the moved state did not arrive whole; nothing was installed")
)

// stateSHA256 is the grammar of Opts.StateSHA256.
var stateSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// installMovedState puts Opts.State in place as the environment's state.db, by what the target holds (plan-39 slice 6):
//
//  1. no state: upload state.db.part, check its SHA-256, adopt it as the target's copy, publish it as state.db
//     (handoff-publish renames it and syncs the directory);
//  2. the copy of this attempt, parked on the target: it is already installed, and handoff-publish syncs the directory
//     again;
//  3. a parked copy of an earlier attempt that imported nothing: upload state.db.next-<attempt>, check and adopt it while
//     the agent runs, then stop the agent and swap it in, keeping the old copy as state.db.discarded-<earlier attempt>. A
//     re-run uploads again over a leftover .next and repeats the swap, which picks up where it stopped (C39-16);
//  4. the same with imported volumes: refused;
//  5. any other state: refused.
//
// It reports whether it changed the server, and what it did.
func (s *Session) installMovedState(ctx context.Context) (bool, string, error) {
	if !ValidMoveAttempt(s.Opts.StateAttempt) || !stateSHA256.MatchString(s.Opts.StateSHA256) {
		return false, "", errors.New("the moved state has no valid attempt and SHA-256")
	}
	stateDir, keyPath := s.paths()
	pf, err := probePaths(ctx, s.R, stateDir, keyPath)
	if err != nil {
		return false, "", err
	}
	if !pf.StateDB {
		if err := s.uploadState(ctx, stateDir, ""); err != nil {
			return false, "", err
		}
		return true, "installed the state from the source", nil
	}
	p, err := s.handoffState(ctx, stateDir)
	if err != nil {
		return false, "", err
	}
	parkedTarget := p.HasRow && p.Handoff.Phase == state.HandoffParked && p.Handoff.Side == state.HandoffTarget
	switch {
	case parkedTarget && p.Handoff.Attempt == s.Opts.StateAttempt:
		// The run that put it there may have failed before its directory sync; publish again, which only syncs.
		if err := s.publishInstalledState(ctx, stateDir); err != nil {
			return false, "", err
		}
		return false, "the state from the source is already installed", nil
	case parkedTarget && p.Importing+p.Done > 0:
		return false, "", errStateClaimed
	case parkedTarget:
		if err := s.uploadState(ctx, stateDir, p.Handoff.Attempt); err != nil {
			return false, "", err
		}
		return true, "replaced a stopped copy of an earlier attempt", nil
	}
	return false, "", errStateExists
}

// uploadState is the script of cases 1 and 3. Without earlier it uploads state.db.part and publishes it as state.db; with
// it, it uploads state.db.next-<attempt>, then stops the agent and swaps the copy in. The state is staged on disk
// (StageOnDisk): it can be larger than memory-backed staging holds. Each step runs only after the one before it
// succeeded; an agent the script stopped is started again on every exit path. The script never prints the state.
func (s *Session) uploadState(ctx context.Context, stateDir, earlier string) error {
	if s.DryRun {
		s.Log.Would("upload the moved state to " + stateDir)
		return nil
	}
	script := movedStateScript(s.helperBinary(), scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env}, stateDir, s.Opts.StateAttempt, s.Opts.StateSHA256, earlier)
	res, err := s.R.Run(ctx, script, StageOnDisk(bytes.NewReader(s.Opts.State)))
	if err != nil {
		return fmt.Errorf("installing the moved state: %w", err)
	}
	switch res.Code {
	case 0:
		return nil
	case movedStateCut:
		return errStateUpload
	case movedStateExists:
		return errStateExists
	}
	return errors.New("installing the moved state failed: run kedgr migrate again")
}

// publishInstalledState runs handoff-publish on a copy already in place: with no state.db.part beside it, the helper
// syncs the state directory, so a rename an earlier run made becomes durable (review S6-F4).
func (s *Session) publishInstalledState(ctx context.Context, stateDir string) error {
	if s.DryRun {
		return nil
	}
	script := "# publish moved state\n" + s.helperBinary() + "exec " + agentHelper + "handoff-publish " + shellQuote(s.Opts.Project) + " " +
		shellQuote(s.Opts.Env) + " " + shellQuote(stateDir)
	res, err := s.R.Run(ctx, script, nil)
	if err != nil {
		return fmt.Errorf("installing the moved state: %w", err)
	}
	if res.Code != 0 {
		return errors.New("installing the moved state failed: run kedgr migrate again")
	}
	return nil
}

// The exit codes of movedStateScript that setup names.
const (
	movedStateCut    = 3 // the upload does not have the SHA-256 the source reported
	movedStateExists = 4 // a state.db appeared before the rename: handoff-publish exits with it
)

// movedStateScript is the root script uploadState runs. Its standard input is the state. pick is helperBinary's choice of
// the binary its helpers run.
func movedStateScript(pick string, id scope.ID, stateDir, attempt, sha, earlier string) string {
	q, helper := shellQuote, agentHelper
	file := q(stateDir + "/state.db.part")
	if earlier != "" {
		file = q(stateDir + "/state.db.next-" + attempt)
	}
	// An adopt interrupted with the copy open leaves SQLite's sidecars beside it; the copy and its sidecars go as a unit
	// (review S6-F2). The live state.db is never named here.
	script := "set -e\numask 077\n" + pick +
		"f=" + file + "\n" +
		"rm -f \"$f\" \"$f-wal\" \"$f-shm\" \"$f-journal\"\n" +
		"cat > \"$f\"\n" +
		"chown kedgr:kedgr \"$f\"\n" +
		"chmod 0600 \"$f\"\n" +
		"[ \"$(sha256sum \"$f\" | cut -d ' ' -f 1)\" = " + q(sha) + " ] || { rm -f \"$f\"; exit " + fmt.Sprint(movedStateCut) + "; }\n" +
		helper + "handoff-adopt " + q(id.Project) + " " + q(id.Environment) + " \"$f\" " + q(attempt) + " " + q(sha) + "\n"
	if earlier == "" {
		// handoff-publish refuses an existing state.db with movedStateExists, renames, and syncs the directory before it
		// succeeds (review S6-F4).
		return script + helper + "handoff-publish " + q(id.Project) + " " + q(id.Environment) + " " + q(stateDir) + "\n"
	}
	return script +
		"was=$(systemctl is-active kedgr 2>/dev/null || true)\n" +
		"trap 'if [ \"$was\" = active ]; then systemctl start kedgr; fi' EXIT\n" +
		"systemctl stop kedgr\n" +
		helper + "handoff-swap " + q(id.Project) + " " + q(id.Environment) + " " + q(stateDir) + " " + q(attempt) + " " + q(earlier) + "\n"
}

// movedTokenStep gives the hosted entry of a moved environment exactly the file tokens its state holds, read from the
// installed state: the source's tokens, so every client keeps working after the move. Nothing is created or printed
// (plan-39 C39-9).
func (s *Session) movedTokenStep(ctx context.Context) (string, string, error) {
	if s.DryRun {
		return StatusWouldChange, "would keep the tokens of the moved environment", nil
	}
	stateDir, _ := s.paths()
	p, err := s.handoffState(ctx, stateDir)
	if err != nil {
		return "", "", err
	}
	if len(p.Tokens) == 0 {
		return "", "", errors.New("the moved state holds no tokens")
	}
	s.movedTokens = make([]agent.Token, 0, len(p.Tokens))
	for _, t := range p.Tokens {
		s.movedTokens = append(s.movedTokens, agent.Token{Name: t.Name, Digest: t.Digest, Scope: t.Scope, Agent: t.Agent})
	}
	return StatusOK, fmt.Sprintf("kept the %d %s of the moved environment", len(p.Tokens), plural(len(p.Tokens), "token", "tokens")), nil
}
