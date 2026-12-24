package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
)

// Where the agent lives on the server.
const (
	binPath        = nodeproto.InstalledBinary
	guardProbePath = binPath + ".setup-probe"
	agentConfigDir = "/etc/kedgr"
	configPath     = "/etc/kedgr/agent.json"
	unitPath       = "/etc/systemd/system/kedgr.service"
	dataDir        = "/var/lib/kedgr"
)

// AgentMarkers are the paths whose presence shows a Kedgr agent is installed on a Linux machine: the systemd unit, the
// configuration directory and the data directory.
func AgentMarkers() []string { return []string{unitPath, agentConfigDir, dataDir} }

// stdinLengthCheck refuses a short stdin capture under set -e before the script replaces a live file.
// file is a shell word naming the captured bytes, such as "$tmp" or a quoted path.
func stdinLengthCheck(file string, n int) string {
	return fmt.Sprintf("[ \"$(wc -c < %s)\" -eq %d ]\n", file, n)
}

// guardUnit names the transient rollback unit.
const guardUnit = "kedgr-activation-guard"

// guardPath holds the root-only guard script on tmpfs.
const guardPath = "/run/kedgr-activation-guard.sh"

// guardState and guardLock are shared by setup and the server timer.
const guardState = "/run/kedgr-activation-guard.state"
const guardLock = "/run/kedgr-activation-guard.lock"

const guardDecided = 3
const guardRecordFailed = 4
const swapBackupFailed = 5
const swapProbeFailed = 6

const backupFailedMarker = "swap=backup-failed"
const probeFailedMarker = "swap=probe-failed"

const recoveryUncertain = "setup may have started recovery; the server finishes it if it started, and the timer decides otherwise"

// guardDelay allows time for activation and its own rollback.
func guardDelay(secs int) int { return 2*secs + 60 }

// Staged says what a run left next to the live files for Activate to put in place: the binary as /usr/local/bin/kedgr.new
// and the configuration as /etc/kedgr/agent.json.new.
type Staged struct {
	Binary, Config    bool
	Added             *scope.ID
	PreviousStateDirs []string
}

// ActivateError is the failure of Activate: the new agent did not come up. Message already says what was put back and carries
// the agent's last log lines.
type ActivateError struct {
	Message       string
	ConfigOutcome ConfigOutcome
	Cause         error
}

func (e *ActivateError) Error() string { return e.Message }
func (e *ActivateError) Unwrap() error { return e.Cause }

// ConfigOutcome records what activation confirmed about the staged configuration.
type ConfigOutcome string

const (
	ConfigPrevious    ConfigOutcome = "previous"
	ConfigRetained    ConfigOutcome = "retained"
	ConfigUnconfirmed ConfigOutcome = "unconfirmed"
)

func activationFailure(err error, outcome ConfigOutcome) error {
	return &ActivateError{Message: err.Error(), Cause: err, ConfigOutcome: outcome}
}

const (
	probeAsAgent = "setpriv --reuid=kedgr --regid=kedgr --clear-groups "

	probeVersionV1 = "kedgr-setup-probe/1"
	probeVersionV2 = "kedgr-setup-probe/2"

	framedProbeUpgradeGuidance = "the server does not have a compatible setup probe (kedgr-setup-probe/2); upgrade kedgr on the agent's server or pass --binary with a current Linux build"
)

func probeCandidates(staged Staged) string {
	candidates := shellQuote(binPath) + " " + shellQuote(guardProbePath)
	if staged.Binary {
		candidates = shellQuote(binPath+".new") + " " + candidates
	}
	return candidates
}

func selectProbeScript(staged Staged) string {
	return `can_probe() (
  marker=$(mktemp) || exit 1
  trap 'rm -f "$marker"' EXIT
  ulimit -f 1 || exit 1
  timeout --kill-after=1s 3s ` + probeAsAgent + `"$1" agent setup-probe version </dev/null >"$marker" || exit 1
  printf '` + probeVersionV2 + `\n' | cmp -s - "$marker" || printf '` + probeVersionV1 + `\n' | cmp -s - "$marker"
)
for probe_bin in ` + probeCandidates(staged) + `; do
  if [ -x "$probe_bin" ] && can_probe "$probe_bin" 2>/dev/null; then break; fi
  probe_bin=
done
if [ -z "$probe_bin" ]; then echo 'a probe-capable Kedgr build is needed' >&2; exit 1; fi
`
}

func framedProbeCheckFunc() string {
	return `can_probe() (
  marker=$(mktemp) || exit 1
  trap 'rm -f "$marker"' EXIT
  ulimit -f 1 || exit 1
  timeout --kill-after=1s 3s ` + probeAsAgent + `"$1" agent setup-probe version </dev/null >"$marker" || exit 1
  printf '` + probeVersionV2 + `\n' | cmp -s - "$marker"
)
`
}

// checkFramedProbeScript checks without reading stdin whether a kedgr-setup-probe/2 binary is installed.
func checkFramedProbeScript() string {
	return "# check framed setup probe\n" + framedProbeCheckFunc() +
		"for probe_bin in " + probeCandidates(Staged{}) + "; do\n" +
		"  if [ -x \"$probe_bin\" ] && can_probe \"$probe_bin\" 2>/dev/null; then exit 0; fi\n" +
		"done\n" +
		"echo 'a framed-probe-capable Kedgr build is needed' >&2; exit 1\n"
}

// selectFramedProbeScript selects only a kedgr-setup-probe/2 binary for framed credential requests.
func selectFramedProbeScript() string {
	return framedProbeCheckFunc() +
		"for probe_bin in " + probeCandidates(Staged{}) + "; do\n" +
		"  if [ -x \"$probe_bin\" ] && can_probe \"$probe_bin\" 2>/dev/null; then break; fi\n" +
		"  probe_bin=\n" +
		"done\n" +
		"if [ -z \"$probe_bin\" ]; then echo 'a framed-probe-capable Kedgr build is needed' >&2; exit 1; fi\n"
}

// ensureFramedProbe confirms a kedgr-setup-probe/2 binary is available on r before sending any credential on stdin.
// If none is installed, it tries to install the current CLI's binary to guardProbePath the same way setup installs
// binaries; if that is not possible or fails, it returns fixed upgrade guidance without sending the token.
func (s *Session) ensureFramedProbe(ctx context.Context, r Runner, f *Facts) error {
	res, err := r.Run(ctx, checkFramedProbeScript(), nil)
	if err != nil {
		return err
	}
	if res.Code == 0 {
		return nil
	}
	if err := s.installFramedProbe(ctx, r, f); err != nil {
		var transport *SSHTransportError
		if errors.As(err, &transport) {
			return err
		}
		return errors.New(framedProbeUpgradeGuidance)
	}
	res, err = r.Run(ctx, checkFramedProbeScript(), nil)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return errors.New(framedProbeUpgradeGuidance)
	}
	return nil
}

// prepareProbeScript retains a capable executable across the live and previous binary renames.
func prepareProbeScript(staged Staged) string {
	return "# prepare setup probe\n" + selectProbeScript(staged) + "retained=" + shellQuote(guardProbePath) + "\n" + `
[ "$probe_bin" != "$retained" ] || exit 0
publish_failed() { echo 'cannot publish the setup probe' >&2; exit 1; }
tmp=$(mktemp "$retained.XXXXXX") || publish_failed
trap 'rm -f "$tmp"' EXIT
install -o root -g root -m 0755 -- "$probe_bin" "$tmp" && mv -fT -- "$tmp" "$retained" || publish_failed
`
}

// waitScript selects a client for a standalone health check without replacing the retained copy.
func waitScript(listen string, secs int) string {
	return selectProbeScript(Staged{}) + waitForProbe(listen, secs, "exit 0")
}

func waitScriptOnSuccess(probeBin, listen string, secs int, success string) string {
	return "probe_bin=" + shellQuote(probeBin) + "\n" + waitForProbe(listen, secs, success)
}

// waitForProbe uses the selected probe_bin for the whole wait.
func waitForProbe(listen string, secs int, success string) string {
	return waitScriptWithProbe(healthProbeCommand(listen, `"${probe}s"`), secs, success)
}

func healthProbeCommand(listen, timeout string) string {
	return probeAsAgent + "\"$probe_bin\" agent setup-probe health --listen " + shellQuote(listen) +
		" --timeout " + timeout + " </dev/null >/dev/null 2>&1"
}

func waitScriptWithProbe(probe string, secs int, success string) string {
	return fmt.Sprintf("end=$(( $(date +%%s) + %d ))\n", secs) +
		"while :; do\n" +
		"  active_state=$(systemctl show --property=ActiveState --value kedgr) || exit 1\n" +
		"  case \"$active_state\" in active|activating|reloading) ;; *) exit 1 ;; esac\n" +
		"  left=$((end - $(date +%s)))\n" +
		"  [ \"$left\" -gt 0 ] || break\n" +
		"  probe=$left; [ \"$probe\" -le 3 ] || probe=3\n" +
		"  if " + probe + "; then " + success + "; fi\n" +
		"  [ \"$(date +%s)\" -lt \"$end\" ] || break\n" +
		"  sleep 1\n" +
		"done\n" +
		"exit 1\n"
}

func wholeSeconds(d time.Duration) int {
	n := int((d + time.Second - 1) / time.Second)
	if n < 1 {
		n = 1
	}
	return n
}

// Activate puts a staged agent in place and restarts the service, then waits until the agent answers /healthz on its listen
// address. staged says which of the binary and the configuration the caller staged; a service with nothing staged is only
// restarted. The previous binary and configuration are kept as kedgr.prev and agent.json.prev for one generation.
// The caller prepares the retained probe unless a binary replacement captures previous state in the swap.
//
// If the agent does not answer within timeout, Activate restores the saved state, binary and configuration, restarts the
// service, and returns an *ActivateError with the agent's last log lines. When there was nothing to put back, which is the
// case on a first install, it stops the service and leaves it stopped.
//
// Only the agent's process restarts: no app is touched.
func Activate(ctx context.Context, r Runner, listen string, staged Staged, timeout time.Duration) error {
	secs := wholeSeconds(timeout)
	outcome := ConfigPrevious
	var out string
	armed := false
	prevBin, prevCfg := false, false
	guarded := func(err error) error {
		if armed {
			if prevCfg && outcome != ConfigPrevious {
				outcome = ConfigUnconfirmed
			}
			err = fmt.Errorf("%w; %s", err, guardText(prevBin || prevCfg, true, secs))
		}
		return activationFailure(err, outcome)
	}
	guard := guardScript(binPath, configPath, staged, listen, secs)
	if swap := swapScript(staged, secs, len(guard)); swap != "" {
		if err := ctx.Err(); err != nil {
			return activationFailure(fmt.Errorf("putting the new agent in place: %w", err), outcome)
		}
		res, err := r.Run(ctx, swap, strings.NewReader(guard))
		if err != nil {
			if staged.Config {
				outcome = ConfigUnconfirmed
			}
			return activationFailure(fmt.Errorf("putting the new agent in place: %w; %s", err, guardText(true, false, secs)), outcome)
		}
		if staged.prepareProbeInSwap() {
			if err := swapPreparationFailure(res); err != nil {
				return activationFailure(err, ConfigPrevious)
			}
		}
		if res.Code != 0 {
			if staged.Config {
				outcome = ConfigUnconfirmed
			}
			return activationFailure(fmt.Errorf("putting the new agent in place: %s; %s", failureText(res), guardText(true, false, secs)), outcome)
		}
		if staged.Config {
			outcome = ConfigRetained
		}
		armed = true
		out = string(res.Stdout)
	}
	prevBin = staged.Binary && strings.Contains(out, "prev_bin=yes")
	prevCfg = staged.Config && strings.Contains(out, "prev_cfg=yes")
	res, err := r.Run(ctx, restartScriptWithGuard(listen, secs, armed, staged.Added), nil)
	if err != nil {
		return guarded(fmt.Errorf("restarting the agent: %w", err))
	}
	detail := parseGuardReason(res.Stdout, staged.Added)
	if armed && res.Code == guardDecided {
		result := parseGuardState(res.Stdout)
		switch result {
		case guardRestored, guardRestoredDown, guardStopped, guardStopFailed, guardRestoreFailed:
			if detail == "" {
				var journalErr error
				detail, journalErr = journalTail(ctx, r)
				var transport *SSHTransportError
				if errors.As(journalErr, &transport) {
					outcomeErr := guardOutcome(result, prevCfg, outcome, detail)
					var ae *ActivateError
					if errors.As(outcomeErr, &ae) {
						ae.Message += "; " + journalErr.Error()
						ae.Cause = journalErr
						return ae
					}
					return activationFailure(journalErr, outcome)
				}
			}
		}
		return guardOutcome(result, prevCfg, outcome, detail)
	}
	if armed && res.Code == guardRecordFailed {
		if prevCfg {
			outcome = ConfigUnconfirmed
		}
		return &ActivateError{Message: "the agent answered but the server could not record it; the server's timer checks it", ConfigOutcome: outcome}
	}
	if res.Code == 0 {
		return nil
	}
	if detail == "" {
		detail, err = journalTail(ctx, r)
		var transport *SSHTransportError
		if err != nil && (staged.Added == nil || errors.As(err, &transport)) {
			return guarded(err)
		}
	}
	if !armed {
		res, err := r.Run(ctx, "systemctl stop kedgr", nil)
		if err != nil {
			return activationFailure(fmt.Errorf("stopping the agent: %w", err), outcome)
		}
		if res.Code != 0 {
			return activationFailure(fmt.Errorf("stopping the agent: %s", failureText(res)), outcome)
		}
		return &ActivateError{Message: withLog("the agent did not come up and is left stopped", detail), ConfigOutcome: outcome}
	}
	binArg, cfgArg := "no", "no"
	if prevBin {
		binArg = "yes"
	}
	if prevCfg {
		cfgArg = "yes"
	}
	res, err = r.Run(ctx, "/bin/sh "+guardPath+" "+binArg+" "+cfgArg+" now", nil)
	if err != nil {
		if prevCfg {
			outcome = ConfigUnconfirmed
		}
		return activationFailure(fmt.Errorf("%s: %w", withLog(recoveryUncertain, detail), err), outcome)
	}
	if reason := parseGuardReason(res.Stdout, staged.Added); reason != "" {
		detail = reason
	}
	result := parseGuardState(res.Stdout)
	if result == guardNoWord {
		if prevCfg {
			outcome = ConfigUnconfirmed
		}
		return &ActivateError{Message: withLog(recoveryUncertain, detail), ConfigOutcome: outcome}
	}
	return guardOutcome(result, prevCfg, outcome, detail)
}

func swapPreparationFailure(res Result) error {
	lines := strings.Split(string(res.Stdout), "\n")
	var action string
	switch {
	case res.Code == swapBackupFailed && slices.Contains(lines, backupFailedMarker):
		action = "backing up agent state"
	case res.Code == swapProbeFailed && slices.Contains(lines, probeFailedMarker):
		action = "preparing the setup probe"
	default:
		return nil
	}
	detail := lastLines(Result{Stderr: res.Stderr}, 3)
	if detail == "" {
		return errors.New(action + " failed")
	}
	return fmt.Errorf("%s: %s", action, detail)
}

type guardResult uint8

const (
	guardNoWord guardResult = iota
	guardRunning
	guardConfirmed
	guardKept
	guardRestored
	guardRestoredDown
	guardStopped
	guardStopFailed
	guardRestoreFailed
)

func parseGuardState(out []byte) guardResult {
	unknown := false
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch line {
		case "guard=running":
			return guardRunning
		case "guard=confirmed":
			return guardConfirmed
		case "guard=kept":
			return guardKept
		case "guard=restored":
			return guardRestored
		case "guard=restored-down":
			return guardRestoredDown
		case "guard=stopped":
			return guardStopped
		case "guard=stop-failed":
			return guardStopFailed
		case "guard=restore-failed":
			return guardRestoreFailed
		default:
			if strings.HasPrefix(line, "guard=") && line != "guard=" {
				unknown = true
			}
		}
	}
	if unknown {
		return guardRunning
	}
	return guardNoWord
}

func guardOutcome(result guardResult, prevCfg bool, outcome ConfigOutcome, journal string) error {
	switch result {
	case guardConfirmed, guardKept:
		return nil
	case guardRestored, guardRestoredDown:
		if prevCfg {
			outcome = ConfigPrevious
		}
		msg := "the new agent did not come up; the previous one was put back"
		if result == guardRestoredDown {
			msg += ", but it does not answer either"
		}
		return &ActivateError{Message: withLog(msg, journal), ConfigOutcome: outcome}
	case guardStopped:
		return &ActivateError{Message: withLog("the agent did not come up and is left stopped", journal), ConfigOutcome: outcome}
	case guardStopFailed, guardRestoreFailed:
		msg := "the agent did not come up and could not be stopped"
		if result == guardRestoreFailed {
			msg = "the new agent did not come up and the previous one could not be put back"
		}
		return &ActivateError{Message: withLog(msg, journal), ConfigOutcome: outcome}
	default:
		if prevCfg {
			outcome = ConfigUnconfirmed
		}
		return &ActivateError{Message: withLog("the server guard took over and its result is not known yet", journal), ConfigOutcome: outcome}
	}
}

// guardText describes the recovery that may still run on the server.
func guardText(kept, certain bool, secs int) string {
	action := "stops it"
	if kept {
		action = "puts the previous agent back"
	}
	prefix := "the server"
	if !certain {
		prefix = "the swap may have armed a guard: the server"
		action = "puts the previous agent back or stops it when there is none"
	}
	return fmt.Sprintf("%s restarts the agent %d seconds after the swap and %s if it does not answer", prefix, guardDelay(secs), action)
}

// stateHelpers writes a complete word atomically while the caller holds the lock.
func stateHelpers() string {
	return "set_state() { tmp=$(mktemp " + guardState + ".XXXXXX) || return 1; " +
		"printf '%s\\n' \"$1\" > \"$tmp\" && mv -f \"$tmp\" " + guardState + "; }\n"
}

func stateCheck(guard bool, report string) string {
	s := "state=$(cat " + guardState + " 2>/dev/null) || state=running\n"
	if guard {
		return s + "case \"$state\" in\n" +
			"  pending|recovering) ;;\n" +
			"  confirmed|kept|restored|restored-down|stopped|stop-failed|restore-failed) printf 'guard=%s\\n' \"$state\"; " + report + "exit 0 ;;\n" +
			"  *) printf 'guard=%s\\n' \"${state:-running}\"; exit 1 ;;\n" +
			"esac\n"
	}
	return s + "if [ \"$state\" = recovering ]; then exit 1; fi\n" +
		fmt.Sprintf("if [ \"$state\" != pending ]; then printf 'guard=%%s\\n' \"${state:-running}\"; %sexit %d; fi\n", report, guardDecided)
}

// armScript writes the guard from stdin and starts its timer.
func armScript(secs, size int) string {
	return fmt.Sprintf(`umask 077
(
  guard_tmp=$(mktemp %s.XXXXXX)
  trap 'rm -f "$guard_tmp"' EXIT
  cat > "$guard_tmp"
  [ "$(wc -c < "$guard_tmp")" -eq %d ]
  mv -f "$guard_tmp" %s
)
`, guardPath, size, guardPath) +
		"systemctl stop " + guardUnit + ".timer " + guardUnit + ".service >/dev/null 2>&1 || true\n" +
		"systemctl reset-failed " + guardUnit + ".timer " + guardUnit + ".service >/dev/null 2>&1 || true\n" +
		"exec 9>" + guardLock + "\nflock 9\nrm -f " + guardReason + "\n" + stateHelpers() + "set_state pending\n" +
		fmt.Sprintf("systemd-run --quiet --unit=%s --on-active=%ds --timer-property=AccuracySec=1s /bin/sh %s \"$prev_bin\" \"$prev_cfg\"\n", guardUnit, guardDelay(secs), guardPath)
}

// guardScript serializes a health decision and any recovery with setup.
func guardScript(bin, cfg string, staged Staged, listen string, secs int) string {
	var s strings.Builder
	reason, report, pending := "", "", ""
	if staged.Added != nil {
		reason, report = reasonHelpers(*staged.Added), "report_reason; "
		pending = " && ! validated_reason >/dev/null 2>&1"
	}
	s.WriteString("exec 9>" + guardLock + "\nflock 9 || exit 1\n" + stateHelpers() + reason + stateCheck(true, report))
	s.WriteString("up() { (\n" + restartScriptWithoutGuard(listen, secs) + "); }\n")
	s.WriteString("candidate_up() { (\n" + restartScriptForCandidate(listen, secs, staged.Added) + "); }\n")
	s.WriteString("result() { set_state \"$1\" || exit 1; systemctl stop " + guardUnit + ".timer >/dev/null 2>&1 || true; printf 'guard=%s\\n' \"$1\"; " + report + "}\n")
	s.WriteString("if [ \"$state\" = pending ] && [ \"${3:-}\" != now ]" + pending + " && candidate_up >/dev/null 2>&1; then result kept; exit 0; fi\n")
	s.WriteString("set_state recovering || exit 1\n")
	s.WriteString("if [ \"$1\" != yes ] && [ \"$2\" != yes ]; then if systemctl stop kedgr >/dev/null 2>&1; then result stopped; exit 0; else result stop-failed; exit 1; fi; fi\n")
	if staged.prepareProbeInSwap() {
		s.WriteString("if [ \"$1\" = yes ]; then\n")
		s.WriteString("systemctl stop kedgr >/dev/null 2>&1 || { result stop-failed; exit 1; }\n")
		s.WriteString(stateWork(staged.PreviousStateDirs, restoreState, "result restore-failed; exit 1"))
		s.WriteString("fi\n")
	}
	if staged.Binary {
		s.WriteString("if [ \"$1\" = yes ] && [ -e " + shellQuote(bin+".prev") + " ]; then mv -f " + shellQuote(bin+".prev") + " " + shellQuote(bin) + " >/dev/null 2>&1 || { result restore-failed; exit 1; }; fi\n")
	}
	if staged.Config {
		s.WriteString("if [ \"$2\" = yes ] && [ -e " + shellQuote(cfg+".prev") + " ]; then mv -f " + shellQuote(cfg+".prev") + " " + shellQuote(cfg) + " >/dev/null 2>&1 || { result restore-failed; exit 1; }; fi\n")
	}
	s.WriteString("if up >/dev/null 2>&1; then result restored; exit 0; else result restored-down; exit 1; fi\n")
	return s.String()
}

// swapScript arms the guard and puts staged files in place, keeping previous ones as .prev and printing which it kept.
// It is empty when nothing is staged.
func swapScript(staged Staged, secs, guardSize int) string {
	if !staged.Binary && !staged.Config {
		return ""
	}
	var s strings.Builder
	s.WriteString("set -e\nprev_bin=no; prev_cfg=no\n")
	for _, f := range []struct {
		enabled    bool
		path, name string
	}{{staged.Binary, binPath, "prev_bin"}, {staged.Config, configPath, "prev_cfg"}} {
		if f.enabled {
			s.WriteString("if [ -e " + f.path + " ]; then cp -p " + f.path + " " + f.path + ".prev; echo " + f.name + "=yes; " + f.name + "=yes; else rm -f " + f.path + ".prev; fi\n")
		}
	}
	if staged.prepareProbeInSwap() {
		s.WriteString(swapPreparationScript(staged))
	}
	s.WriteString(armScript(secs, guardSize))
	if staged.prepareProbeInSwap() {
		s.WriteString("trap - EXIT HUP INT TERM\n")
	}
	if staged.Binary {
		s.WriteString("mv -f " + binPath + ".new " + binPath + "\n")
	}
	if staged.Config {
		s.WriteString("mv -f " + configPath + ".new " + configPath + "\n")
	}
	return s.String()
}

// restartScript restarts the service and waits until the agent answers on listen, for secs seconds at most.
func restartScript(listen string, secs int) string {
	return restartScriptWithGuard(listen, secs, true, nil)
}

func restartScriptWithoutGuard(listen string, secs int) string {
	return restartScriptWithGuard(listen, secs, false, nil)
}

func restartScriptWithGuard(listen string, secs int, guarded bool, added *scope.ID) string {
	return restartScriptWithCandidateLimit(listen, secs, guarded, added, false)
}

func restartScriptForCandidate(listen string, secs int, added *scope.ID) string {
	return restartScriptWithCandidateLimit(listen, secs, false, added, true)
}

func restartScriptWithCandidateLimit(listen string, secs int, guarded bool, added *scope.ID, candidate bool) string {
	success := "exit 0"
	prefix := ""
	reason, report := "", ""
	if added != nil {
		reason, report = reasonHelpers(*added), "report_reason; "
	}
	if guarded {
		prefix = "exec 9>" + guardLock + "\n" + fmt.Sprintf("flock -w %d 9 || { echo guard=running; exit %d; }\n", secs, guardDecided) + stateHelpers() + reason + stateCheck(false, report)
		success = fmt.Sprintf("set_state confirmed || exit %d; systemctl stop %s.timer >/dev/null 2>&1 || true; exit 0", guardRecordFailed, guardUnit)
	} else {
		prefix = reason
	}
	probe := healthProbeCommand(listen, `"${probe}s"`)
	if added != nil {
		prefix += candidateProbe(listen, *added)
		prefix += "old_invocation=$(systemctl show --property=InvocationID --value kedgr 2>/dev/null) || exit 1\n"
		probe = `candidate_health "$probe"`
	}
	if candidate {
		// Bound repeated failed starts without limiting boot-time retries.
		prefix += "guard_health() {\n  if " + probe + "; then return 0; fi\n" +
			"  restarts=$(systemctl show --property=NRestarts --value kedgr) || exit 1\n" +
			"  case \"$restarts\" in ''|*[!0-9]*) return 1;; esac\n" +
			"  if [ \"$restarts\" -ge 5 ]; then\n" +
			"    substate=$(systemctl show --property=SubState --value kedgr) || exit 1\n" +
			"    [ \"$substate\" != auto-restart ] || exit 1\n  fi\n  return 1\n}\n"
		probe = "guard_health"
	}
	wait := "probe_bin=" + shellQuote(guardProbePath) + "\n" + waitScriptWithProbe(probe, secs, success)
	return prefix + "systemctl reset-failed kedgr >/dev/null 2>&1 || true\n" +
		"systemctl restart kedgr >/dev/null 2>&1 || exit 1\n" + wait
}

// activateScripts lists the swap when staged and the restart for a successful activation.
// A dry run lists them. The scripts that put the previous agent back, and the journal, run only when the new agent does not come
// up, so a dry run does not list them.
func activateScripts(staged Staged, listen string, timeout time.Duration) []string {
	var out []string
	secs := wholeSeconds(timeout)
	guard := guardScript(binPath, configPath, staged, listen, secs)
	if swap := swapScript(staged, secs, len(guard)); swap != "" {
		out = append(out, swap, restartScriptWithGuard(listen, secs, true, staged.Added))
		return out
	}
	return append(out, restartScriptWithoutGuard(listen, secs))
}

// journalTail keeps the last public messages for the failure report. -o cat omits journal metadata.
func journalTail(ctx context.Context, r Runner) (string, error) {
	res, err := r.Run(ctx, "journalctl -u kedgr -n 20 --no-pager -o cat 2>&1", nil)
	if err != nil {
		return "", fmt.Errorf("reading the agent's log: %w", err)
	}
	for _, stream := range []*[]byte{&res.Stdout, &res.Stderr} {
		lines := strings.Split(string(*stream), "\n")
		for i, line := range lines {
			lines[i] = clean(journalMessage(line))
		}
		*stream = []byte(strings.Join(lines, "\n"))
	}
	return lastLines(res, 20), nil
}

func journalMessage(line string) string {
	record := strings.TrimSpace(line)
	message, ok := line, true
	switch {
	case strings.HasPrefix(record, "{"):
		message, ok = journalJSONMessage(record)
	case strings.HasPrefix(record, "time="), strings.HasPrefix(record, "level="):
		message, ok = journalTextMessage(record)
	}
	if !ok {
		if strings.Contains(line, agent.StartupDiagnosticSeparator) {
			return ""
		}
		return line
	}
	public, _, _ := strings.Cut(message, agent.StartupDiagnosticSeparator)
	return public
}

func journalJSONMessage(line string) (string, bool) {
	if !json.Valid([]byte(line)) {
		return "", false
	}
	dec := json.NewDecoder(strings.NewReader(line))
	_, _ = dec.Token() //nolint:errcheck // The valid JSON record starts with an object.
	for dec.More() {
		key, _ := dec.Token() //nolint:errcheck // The validated object and preceding decoded values guarantee the next key.
		// slog emits the built-in message before user attributes, including any also named msg.
		if key == "msg" {
			var msg *string
			if err := dec.Decode(&msg); err == nil && msg != nil {
				return *msg, true
			}
			return "", false
		}
		var attr json.RawMessage
		if err := dec.Decode(&attr); err != nil {
			return "", false
		}
	}
	return "", false
}

func journalTextMessage(line string) (string, bool) {
	if strings.HasPrefix(line, "time=") {
		_, line, _ = strings.Cut(line, " ")
	}
	if !strings.HasPrefix(line, "level=") {
		return "", false
	}
	_, attrs, _ := strings.Cut(line, " ")
	value, ok := strings.CutPrefix(attrs, "msg=")
	if !ok || value == "" {
		return "", false
	}
	if value[0] == '"' {
		quoted, err := strconv.QuotedPrefix(value)
		if err != nil || len(quoted) < len(value) && value[len(quoted)] != ' ' {
			return "", false
		}
		msg, err := strconv.Unquote(quoted)
		return msg, err == nil
	}
	msg, _, _ := strings.Cut(value, " ")
	return msg, msg != "" && !strings.ContainsAny(msg, `"=`)
}

func withLog(msg, journal string) string {
	if journal == "" {
		return msg
	}
	return msg + ": " + journal
}
