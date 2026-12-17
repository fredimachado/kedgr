package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"kedgr/internal/scope"
)

// ErrListingUnavailable means the agent does not have the hosted listing route.
var ErrListingUnavailable = errors.New("hosted listing unavailable")

// HostedEnvironments discovers names through the first eligible anchor that answers.
func HostedEnvironments(ctx context.Context, c *http.Client, configPath string, anchors []scope.ID) ([]scope.ID, error) {
	return HostedEnvironmentsWithResolver(ctx, c, anchors, func(id scope.ID) (*Target, error) {
		return ResolveContext(ctx, configPath, Selector{Project: id.Project, Environment: id.Environment})
	})
}

// HostedEnvironmentsWithResolver discovers names using each anchor's own resolution result.
func HostedEnvironmentsWithResolver(ctx context.Context, c *http.Client, anchors []scope.ID, resolve func(scope.ID) (*Target, error)) ([]scope.ID, error) {
	lastErr := errors.New("no eligible contexts")
	for _, id := range anchors {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target, resolveErr := resolve(id)
		if resolveErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var missing *MissingTokenError
			if errors.As(resolveErr, &missing) {
				lastErr = resolveErr
				continue
			}
			return nil, resolveErr
		}
		result, err := DoResult(ctx, c, target.Base, target.Prefix, target.Token, http.MethodGet, "cluster/environments", "", nil)
		if err != nil {
			if errors.Is(err, ErrInvalidResponse) {
				return nil, ErrInvalidResponse
			}
			return nil, errors.New(ConnectionMessage(target.Base, err, target.Redact))
		}
		switch result.Status {
		case http.StatusUnauthorized, http.StatusForbidden:
			lastErr = &HTTPStatusError{Status: result.Status}
			continue
		case http.StatusNotFound:
			return nil, ErrListingUnavailable
		case http.StatusOK:
		default:
			return nil, &HTTPStatusError{Status: result.Status}
		}
		var names []string
		if json.Unmarshal(result.Data, &names) != nil || names == nil {
			return nil, ErrInvalidResponse
		}
		ids := make([]scope.ID, 0, len(names))
		for _, name := range names {
			parsed, err := scope.Parse(name)
			if err != nil || parsed.CheckLength() != nil {
				return nil, ErrInvalidResponse
			}
			ids = append(ids, parsed)
		}
		return ids, nil
	}
	return nil, lastErr
}
