package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"kedgr/deploy/systemd"
)

// unitContent is the unit file setup installs: exactly deploy/systemd/kedgr.service, with Unix line endings.
func unitContent() []byte { return bytes.ReplaceAll(systemd.Unit, []byte("\r\n"), []byte("\n")) }

// unitScript installs the unit that arrives on the script's standard input, and reloads systemd.
func unitScript(expectedBytes int) string {
	return "set -e\numask 022\n" +
		"tmp=$(mktemp " + unitPath + ".XXXXXX)\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"cat > \"$tmp\"\n" +
		stdinLengthCheck(`"$tmp"`, expectedBytes) +
		"chmod 0644 \"$tmp\"\n" +
		"mv -f \"$tmp\" " + unitPath + "\n" +
		"systemctl daemon-reload\n"
}

// enableScript makes kedgr.service start at boot.
const enableScript = "systemctl enable kedgr 2>&1"

// serviceStep installs the unit, enables the service and starts it, or restarts it when the binary, the configuration or the
// unit changed. It waits for the agent to answer and puts the previous agent back when it does not. Running apps are not
// touched: only the agent's process restarts.
func serviceStep(ctx context.Context, s *Session) (string, string, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	unit := unitContent()
	s.unitChanged = f.UnitSHA != sha256Hex(unit)
	var reasons []string
	if s.staged.Binary {
		reasons = append(reasons, "binary")
	}
	if s.staged.Config {
		reasons = append(reasons, "configuration")
	}
	if s.unitChanged {
		reasons = append(reasons, "unit")
	}
	enable := !f.ServiceEnabled || s.unitChanged
	if len(reasons) == 0 && f.ServiceActive && f.ServiceEnabled {
		return StatusOK, "kedgr.service is running and enabled", nil
	}
	first := f.UnitSHA == "" && !f.ServiceActive
	restart := len(reasons) > 0 || !f.ServiceActive
	staged := s.staged
	if staged.Binary {
		previous := s.existing
		if previous != nil && s.clusterAdded {
			legacy := *previous
			legacy.Cluster.StateDir = ""
			previous = &legacy
		}
		staged.PreviousStateDirs = previousStateDirs(previous)
	}
	wait := s.Opts.healthTimeout(s.hostedCount)
	var text string
	switch {
	case first:
		text = "install, enable and start kedgr.service"
	case len(reasons) > 0:
		text = "restart kedgr.service (" + strings.Join(reasons, ", ") + " changed)"
	case !f.ServiceActive:
		text = "start kedgr.service"
	default:
		text = "enable kedgr.service"
	}
	if s.DryRun {
		if restart && !staged.prepareProbeInSwap() {
			s.Log.Would(prepareProbeScript(staged))
		}
		if s.unitChanged {
			s.Log.Would(unitScript(len(unit)))
		}
		if enable {
			s.Log.Would(enableScript)
		}
		if restart {
			for _, sc := range activateScripts(staged, s.Opts.listen(), wait) {
				s.Log.Would(sc)
			}
		}
		return StatusWouldChange, "would " + text, nil
	}
	if restart && !staged.prepareProbeInSwap() {
		if _, err := s.change(ctx, "preparing the setup probe", prepareProbeScript(staged)); err != nil {
			return "", "", activationFailure(err, ConfigPrevious)
		}
		if err := ctx.Err(); err != nil {
			return "", "", activationFailure(fmt.Errorf("preparing the setup probe: %w", err), ConfigPrevious)
		}
	}
	if s.unitChanged {
		res, err := s.R.Run(ctx, unitScript(len(unit)), bytes.NewReader(unit))
		if err != nil {
			return "", "", fmt.Errorf("installing kedgr.service: %w", err)
		}
		if res.Code != 0 {
			return "", "", errors.New("installing kedgr.service: " + failureText(res))
		}
	}
	if enable {
		if _, err := s.changeMerged(ctx, "enabling kedgr.service", enableScript); err != nil {
			return "", "", err
		}
	}
	if restart {
		err := Activate(ctx, s.R, s.Opts.listen(), staged, wait)
		var ae *ActivateError
		switch {
		case err == nil:
			s.tokenLive()
		case errors.As(err, &ae):
			if ae.ConfigOutcome == ConfigRetained {
				s.tokenLive()
			}
			if ae.ConfigOutcome == ConfigUnconfirmed && s.Token != "" && s.newToken != nil && s.staged.Config {
				s.TokenUncertain = true
				return "", "", fmt.Errorf("%w; the token is shown in case the server kept the configuration", err)
			}
			return "", "", err
		default:
			return "", "", err
		}
	}
	return StatusChanged, past(text), nil
}

// tokenLive records that the configuration holding the token's digest is the server's live one.
func (s *Session) tokenLive() {
	if s.Token != "" && s.staged.Config {
		s.TokenLive = true
	}
}

// past turns the service step's plan into what happened.
func past(text string) string {
	switch {
	case strings.HasPrefix(text, "install, enable and start"):
		return "installed, enabled and started kedgr.service"
	case strings.HasPrefix(text, "restart"):
		return "restarted" + strings.TrimPrefix(text, "restart")
	case strings.HasPrefix(text, "start"):
		return "started" + strings.TrimPrefix(text, "start")
	}
	return "enabled" + strings.TrimPrefix(text, "enable")
}
