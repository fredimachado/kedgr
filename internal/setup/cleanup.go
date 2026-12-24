package setup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// The records PendingCleanup reports.
const (
	CleanupDecommission = "decommission" // a decommission record: DecommissionSteps resume from it
	CleanupRemoval      = "removal"      // a removal record: MovedRemovalSteps resume from it
	CleanupNone         = "none"
)

// PendingCleanup reads, without changing anything, which cleanup record the server holds for the session's environment
// (plan-39 slice 9 step 2, placed in slice 7). Both records at once is refused: no cleanup writes the second while the
// first is pending.
func PendingCleanup(ctx context.Context, s *Session) (string, error) {
	id := scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env}
	if !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) || id.CheckLength() != nil {
		return "", errors.New("cleanup requires a valid project and environment")
	}
	script := "# read cleanup records\nset -eu\n" + removalStat +
		"for file in " + shellQuote(decommissionRecordPath(id)) + " " + shellQuote(removalRecordPath(id)) + "; do\n" + `  stat_entry "$file"
  case "$entry" in
    absent) printf 'absent\n';;
    *" 0 600 1 regular file") printf 'present\n';;
    *) exit 1;;
  esac
done
`
	res, err := s.R.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return "", err
	}
	if err != nil || res.Code != 0 || len(res.Stderr) != 0 {
		return "", errors.New("could not read the cleanup records")
	}
	switch string(res.Stdout) {
	case "absent\nabsent\n":
		return CleanupNone, nil
	case "present\nabsent\n":
		return CleanupDecommission, nil
	case "absent\npresent\n":
		return CleanupRemoval, nil
	case "present\npresent\n":
		return "", fmt.Errorf("the server holds both %s and %s: keep both and finish the cleanup by hand", decommissionRecordPath(id), removalRecordPath(id))
	}
	return "", errors.New("could not read the cleanup records")
}

// CopyKind is which copy of an environment a cleanup record names, and so which command began the cleanup.
type CopyKind string

const (
	// ClearedCopy is the old server's copy, which a finished move cleared. It is the only kind rc.1 records hold.
	ClearedCopy CopyKind = "moved"
	// ParkedTargetCopy is the new server's stopped copy of a move its source gave up.
	ParkedTargetCopy CopyKind = "parked-target"
	// HostedCopy is a last environment kedgr setup --retire-agent retires with the agent. No removal record names it.
	HostedCopy CopyKind = "hosted"
)

// holds reports whether p, what the state says of the move, is a copy of kind k.
func (k CopyKind) holds(p state.HandoffProbe) bool {
	switch k {
	case ClearedCopy:
		return p.HasRow && p.Handoff.Side == state.HandoffSource && p.Handoff.Phase == state.HandoffCleared
	case ParkedTargetCopy:
		return p.HasRow && p.Handoff.Side == state.HandoffTarget && p.Handoff.Phase == state.HandoffParked
	case HostedCopy:
		// The probe does not say whether an arrival is completed. That the environment has no applied apps stands in for it.
		return !p.HasRow || p.Handoff.Side == state.HandoffTarget && p.Handoff.Phase == state.HandoffArrived
	}
	return false
}

// MovedCopy is what kedgr migrate --cleanup writes into the record of the removal or decommission it starts, so that a
// cleanup cut short resumes only as a cleanup (review S9-F1, S9-F2): which copy it is, the attempt of the copy's move, and
// the listen address of the agent of the server being cleaned, from agent.json, normalised, taken before a decommission
// retires agent.json. A resumed cleanup checks the local CLI entry against that address. Kept are the volumes the purge
// kept, which the cleared move names until the state that holds it is removed (review S9-F4); a parked copy keeps none.
type MovedCopy struct {
	Kind    CopyKind
	Attempt string
	Listen  string
	Kept    []string // never nil
}

func (m MovedCopy) valid() bool {
	listen, err := NormalListen(m.Listen)
	if err != nil || listen != m.Listen || !api.ValidAgentAddr(listen) || m.Kept == nil {
		return false
	}
	if m.Kind == HostedCopy {
		return m.Attempt == "" && len(m.Kept) == 0
	}
	if !ValidMoveAttempt(m.Attempt) {
		return false
	}
	switch m.Kind {
	case ClearedCopy:
	case ParkedTargetCopy:
		// A parked copy's volumes are removed by its agent's discard, which keeps none.
		if len(m.Kept) != 0 {
			return false
		}
	default:
		return false
	}
	for _, name := range m.Kept {
		if !ValidKeptVolume(name) {
			return false
		}
	}
	return true
}

// dockerObjectName matches names of Docker volumes and containers.
var dockerObjectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)

// ValidKeptVolume reports whether name, a volume an agent says the purge kept, is a Docker volume name a record may hold.
func ValidKeptVolume(name string) bool { return dockerObjectName.MatchString(name) }

// NormalListen is listen, an address from agent.json, as the ADDRESS:PORT a cleanup records and compares an entry with.
func NormalListen(listen string) (string, error) {
	ip, port, err := ParseListen(listen)
	addr, ok := netip.AddrFromSlice(ip)
	if err != nil || !ok {
		// ParseListen's text names --listen; this address comes from agent.json.
		return "", errors.New("could not read the server's listen address")
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)).String(), nil
}

// ErrListenChanged refuses a resumed cleanup whose server's agent.json gives another listen address than the one the
// cleanup recorded. That address is the cleanup's identity: the local entry was checked against it (review S9-F2 r2).
var ErrListenChanged = errors.New("the agent on this server no longer listens at the address this cleanup recorded, so cleanup stopped before changing anything: keep the cleanup record and finish the cleanup by hand")

// OrdinaryRemovalPending refuses a cleanup of an environment whose recorded removal kedgr setup --remove started: that
// removal never needed a move, so cleanup touches nothing of it (review S9-F1).
func OrdinaryRemovalPending(id scope.ID) error {
	return fmt.Errorf("an unfinished kedgr setup --remove of %s is recorded on this server: finish it with kedgr setup --remove", id)
}

// CleanupRemovalPending refuses kedgr setup --remove of an environment whose recorded removal kedgr migrate --cleanup
// started: only cleanup knows the moved copy it checked (review S9-F1).
func CleanupRemovalPending(id scope.ID) error {
	return fmt.Errorf("kedgr migrate --cleanup started removing %s from this server: finish it with kedgr migrate --cleanup", id)
}

// retirementPending refuses a cleanup of an environment whose agent kedgr setup --retire-agent started retiring.
func retirementPending(id scope.ID) error {
	return fmt.Errorf("kedgr setup --remove --purge --retire-agent started retiring this server's agent with %s: finish it with that command", id)
}

// refusePendingRemoval refuses to retire an agent while a removal of its environment is recorded, or both records are.
func refusePendingRemoval(ctx context.Context, s *Session, id scope.ID) error {
	pending, err := PendingCleanup(ctx, s)
	if err != nil || pending != CleanupRemoval {
		return err
	}
	rec, err := readRemovalRecord(ctx, s.R, id)
	if err != nil || rec == nil {
		return err
	}
	if _, cleanup := rec.Origin.(cleanupRemoval); cleanup {
		return CleanupRemovalPending(id)
	}
	return OrdinaryRemovalPending(id)
}

// CleanupRecord is the cleanup record a server holds for an environment, parsed once where it is read: NoCleanupRecord,
// OrdinaryRemovalRecord, MovedRemovalRecord or DecommissionRecord. Code switches on the type.
type CleanupRecord interface{ cleanupRecord() }

// NoCleanupRecord: no cleanup is pending.
type NoCleanupRecord struct{}

// OrdinaryRemovalRecord: kedgr setup --remove started a removal, which only it finishes (review S9-F1).
type OrdinaryRemovalRecord struct{}

// MovedRemovalRecord: kedgr migrate --cleanup started removing a moved copy; MovedRemovalSteps(Moved) resume it.
type MovedRemovalRecord struct{ Moved MovedCopy }

// DecommissionRecord: kedgr migrate --cleanup started retiring the agent with the last environment; DecommissionSteps(Moved)
// resume it.
type DecommissionRecord struct{ Moved MovedCopy }

func (NoCleanupRecord) cleanupRecord()       {}
func (OrdinaryRemovalRecord) cleanupRecord() {}
func (MovedRemovalRecord) cleanupRecord()    {}
func (DecommissionRecord) cleanupRecord()    {}

// ReadCleanupRecord reads, without changing anything, which cleanup record the server holds for the session's
// environment (PendingCleanup) and parses it for kedgr migrate --cleanup. A record that does not parse is refused with
// fixed text, and so is a retirement kedgr setup started, which only setup finishes.
func ReadCleanupRecord(ctx context.Context, s *Session) (CleanupRecord, error) {
	kind, err := PendingCleanup(ctx, s)
	if err != nil {
		return nil, err
	}
	id := scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env}
	switch kind {
	case CleanupDecommission:
		rec, err := readDecommissionRecord(ctx, s.R, id)
		if err != nil || rec == nil {
			return nil, errors.New("could not read the cleanup records")
		}
		if rec.Kind == HostedCopy {
			return nil, retirementPending(id)
		}
		return DecommissionRecord{Moved: rec.moved()}, nil
	case CleanupRemoval:
		rec, err := readRemovalRecord(ctx, s.R, id)
		if err != nil || rec == nil {
			return nil, errors.New("could not read the cleanup records")
		}
		switch o := rec.Origin.(type) {
		case ordinaryRemoval:
			return OrdinaryRemovalRecord{}, nil
		case cleanupRemoval:
			return MovedRemovalRecord{Moved: o.moved}, nil
		}
	case CleanupNone:
		return NoCleanupRecord{}, nil
	}
	return nil, errors.New("could not read the cleanup records")
}

// checkMovedCopy refuses to start a cleanup record unless moved, what the cleanup checked, describes this copy: the
// attempt that cleared it and the listen address agent.json gives now, the one cleanup checked the local entry against.
func checkMovedCopy(moved MovedCopy, attempt, listen string) error {
	addr, err := NormalListen(listen)
	if err != nil {
		return err
	}
	if moved.Kind == HostedCopy || moved.Attempt != attempt || moved.Listen != addr || !moved.valid() {
		return errNotCheckedCopy
	}
	return nil
}

// errNotCheckedCopy refuses a cleanup of a copy other than the one kedgr migrate --cleanup checked.
var errNotCheckedCopy = errors.New("the copy on this server is not the one cleanup checked: run kedgr migrate --cleanup again")

// CleanupCopy is what kedgr migrate --cleanup reads of the server being cleaned before it changes anything (plan-39 slice 9
// step 3).
type CleanupCopy struct {
	TargetCopy
	Listen string // the agent's listen address from agent.json; "" when the server has no agent.json
}

// cleanupConfigScript says whether agent.json is there. loadRemovalConfig then checks the file and its staging paths.
const cleanupConfigScript = "# inspect cleanup configuration\nset -eu\n" + removalStat + "stat_entry " + configPath + "\n" +
	"if [ \"$entry\" = absent ]; then printf 'absent\\n'; else printf 'present\\n'; fi\n"

// ProbeCleanup reads, without changing anything, what the server holds of the session's environment: loadRemovalConfig
// when agent.json is there, then ProbeTarget, which then reads agent.json's environments instead of running setup's full
// probe (plan-39 slice 9 step 3).
func ProbeCleanup(ctx context.Context, s *Session) (CleanupCopy, error) {
	present, err := loadCleanupConfig(ctx, s)
	if err != nil {
		return CleanupCopy{}, err
	}
	if !present {
		s.F = &Facts{}
	}
	t, err := ProbeTarget(ctx, s)
	if err != nil {
		return CleanupCopy{}, err
	}
	c := CleanupCopy{TargetCopy: t}
	if s.existing != nil {
		c.Listen = s.existing.Listen
	}
	return c, nil
}

// loadCleanupConfig loads agent.json through loadRemovalConfig when the server has one, and reports whether it has.
func loadCleanupConfig(ctx context.Context, s *Session) (bool, error) {
	res, err := s.R.Run(ctx, cleanupConfigScript, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return false, err
	}
	answered := err == nil && res.Code == 0 && len(res.Stderr) == 0
	present := answered && string(res.Stdout) == "present\n"
	if !present && (!answered || string(res.Stdout) != "absent\n") {
		return false, errors.New("could not read whether the server has an agent configuration")
	}
	if present {
		if _, err := loadRemovalConfig(ctx, s); err != nil {
			return false, err
		}
	}
	return present, nil
}

// checkRecordedListen refuses listen, the address agent.json gives now, unless it is the one the cleanup recorded.
func checkRecordedListen(moved MovedCopy, listen string) error {
	addr, err := NormalListen(listen)
	if err != nil {
		return err
	}
	if addr != moved.Listen {
		return ErrListenChanged
	}
	return nil
}

// CheckResumedCleanup runs before a cleanup resumes from its record, and changes nothing. The recorded address is the
// cleanup's identity. While agent.json exists, the local entry is checked against its address and the recorded one, and
// its address must still be the recorded one. Once a decommission has retired agent.json, the recorded address stands
// alone (review S9-F2 r2).
func CheckResumedCleanup(ctx context.Context, s *Session, moved MovedCopy) error {
	present, err := loadCleanupConfig(ctx, s)
	if err != nil {
		return err
	}
	if err := CheckCleanupEntry(s.Opts, moved.Listen); err != nil || !present {
		return err
	}
	if err := CheckCleanupEntry(s.Opts, s.existing.Listen); err != nil {
		return err
	}
	return checkRecordedListen(moved, s.existing.Listen)
}

// The refusals of CheckCleanupEntry (plan-39 N39-7, R5-7, n3). Fixed guidance, no generated command.
var (
	ErrEntryNamesThisServer = errors.New("the local CLI configuration still points at this server: finish the move with kedgr migrate first")
	ErrEntryNamesHost       = errors.New("the local CLI configuration names its agent by host name, which cleanup cannot compare with this server: set the entry's URL to the agent's IP address first")
	errEntryURL             = errors.New("the local CLI configuration's URL for this environment is not a valid agent URL")
)

// CheckCleanupEntry refuses a cleanup while the local CLI entry for the session's environment names this server's agent,
// which listens at listen (agent.json). The entry's URL is normalised: its host must be an IP literal, its port is 80 when
// absent, and its path is ignored, so a prefixed URL still matches. No local configuration, or no entry, passes.
func CheckCleanupEntry(opts Options, listen string) error {
	normal, err := NormalListen(listen)
	if err != nil {
		return err
	}
	server := netip.MustParseAddrPort(normal)
	path, err := agentclient.ConfigPath(opts.CLIConfig, opts.CLIConfigGiven)
	if err != nil {
		// No location is known, so there is no local entry to compare, as in the removal's cli_config step.
		return nil
	}
	c, err := ReadCLIConfig(path)
	if err != nil {
		return err
	}
	entry, ok := c.Projects[opts.Project].Environments[opts.Env]
	if !ok {
		return nil
	}
	u, err := agentclient.ParseAgentURL(entry.URL)
	if err != nil {
		return errEntryURL
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return ErrEntryNamesHost
	}
	entryPort := uint64(80)
	if p := u.Port(); p != "" {
		if entryPort, err = strconv.ParseUint(p, 10, 16); err != nil {
			return errEntryURL
		}
	}
	if netip.AddrPortFrom(addr.Unmap().WithZone(""), uint16(entryPort)) == server {
		return ErrEntryNamesThisServer
	}
	return nil
}
