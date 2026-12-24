package setup

import (
	"context"
	"errors"
	"fmt"

	"kedgr/internal/agent"
	"kedgr/internal/scope"
	"kedgr/internal/strictjson"
)

var errLastHosted = errors.New("the last hosted environment and cannot be removed")

func withoutHosted(raw []byte, id scope.ID) ([]byte, agent.Hosted, error) {
	var original agent.File
	if err := strictjson.Unmarshal(raw, &original); err != nil {
		return nil, agent.Hosted{}, fmt.Errorf("%s cannot be read as an unambiguous agent configuration", configPath)
	}
	if err := original.Validate(); err != nil {
		return nil, agent.Hosted{}, fmt.Errorf("%s is not a valid agent configuration", configPath)
	}
	for i, target := range original.Environments {
		if target.Project != id.Project || target.Environment != id.Environment {
			continue
		}
		if len(original.Environments) == 1 {
			return nil, agent.Hosted{}, fmt.Errorf("%s is %w", id, errLastHosted)
		}
		ranges, err := environmentRanges(raw)
		if err != nil || len(ranges) != len(original.Environments) {
			return nil, agent.Hosted{}, errors.New("cannot locate the hosted environment entries")
		}

		start, end := ranges[i][0], ranges[i][1]
		if i+1 < len(ranges) {
			end = ranges[i+1][0]
		} else {
			start = ranges[i-1][1]
		}
		candidate := make([]byte, 0, len(raw)-(end-start))
		candidate = append(candidate, raw[:start]...)
		candidate = append(candidate, raw[end:]...)
		if _, _, err := decodeAgentConfig(candidate, false); err != nil {
			return nil, agent.Hosted{}, errors.New("the agent configuration after removal would be invalid")
		}
		return candidate, target, nil
	}
	return nil, agent.Hosted{}, fmt.Errorf("%s is not hosted on this server", id)
}

// The answers of has-applied-apps.
const (
	appsEmpty   = "empty"
	appsApplied = "applied"
	appsMoving  = "moving" // the environment is being moved away or has moved (plan-39 N39-9)
)

// appliedApps runs has-applied-apps on the environment's state as the agent user and returns its answer.
func appliedApps(ctx context.Context, r Runner, id scope.ID, stateDir string) (string, error) {
	script := "# check applied apps\nexec setpriv --reuid=kedgr --regid=kedgr --clear-groups /usr/local/bin/kedgr agent has-applied-apps " +
		shellQuote(id.Project) + " " + shellQuote(id.Environment) + " " + shellQuote(stateDir)
	res, err := r.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return "", err
	}
	if err == nil && ctx.Err() == nil {
		switch res.Code {
		case 0:
			switch answer := string(res.Stdout); answer {
			case appsEmpty + "\n", appsApplied + "\n", appsMoving + "\n":
				return answer[:len(answer)-1], nil
			}
		case 2, 127:
			return "", fmt.Errorf("could not verify applied apps for %s. If the installed agent is older, upgrade the server with kedgr setup", id)
		}
	}
	return "", fmt.Errorf("could not verify applied apps for %s", id)
}

// movingRefusal refuses to remove an environment that is being moved away or has moved: the move removes it.
func movingRefusal(id scope.ID) error {
	return fmt.Errorf("%s is being moved to another server or has moved: finish the move with kedgr migrate, then remove this copy with kedgr migrate --cleanup", id)
}

// appliedRefusal refuses to remove an environment that still has applied apps.
func appliedRefusal(id scope.ID) error {
	return fmt.Errorf("%s still has applied apps. Run kedgr destroy --project %s -e %s --confirm %s --allow-recreate first",
		id, id.Project, id.Environment, id)
}
