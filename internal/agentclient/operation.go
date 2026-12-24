package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"runtime"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/scope"
)

const operationRetryBudget = 2 * time.Minute

// ErrOperationUnreachable means the status retry budget expired without an answer.
var ErrOperationUnreachable = errors.New("operation status unavailable")

func operationURL(target *Target, id, suffix string) url.URL {
	prefix := target.Prefix + "operations/"
	address := *target.Base
	address.Path = prefix + id + suffix
	address.RawPath = (&url.URL{Path: prefix}).EscapedPath() + url.PathEscape(id) + suffix
	address.RawQuery, address.ForceQuery = "", false
	return address
}

// ValidOperationEventsURL checks that admission refers to the selected operation's events path.
func ValidOperationEventsURL(target *Target, accepted api.OperationAccepted) bool {
	events := accepted.EventsURL
	if accepted.OperationID == "" || strings.HasPrefix(events, "//") || path.Clean(events) != events {
		return false
	}
	scopePath := scope.ID{Project: target.Project, Environment: target.Env}.APIPath()
	endpoint := "operations/" + url.PathEscape(accepted.OperationID) + "/events"
	return events == scopePath+endpoint || events == target.Prefix+endpoint
}

// ReadOperation makes one status attempt. An HTTP refusal has a non-200 Result and no error.
func ReadOperation(ctx context.Context, client *http.Client, target *Target, id string) (api.Operation, Result, error) {
	address := operationURL(target, id, "")
	resp, err := Send(ctx, client, http.MethodGet, address.String(), target.Token, nil)
	if err != nil {
		return api.Operation{}, Result{}, err
	}
	defer resp.Body.Close() //nolint:errcheck // The completed response read determines the result.
	result := Result{Status: resp.StatusCode, Older: IsOlderAgent(resp)}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if result.Status != http.StatusOK {
		if err == nil && len(data) <= limit {
			result.Data = data
		}
		return api.Operation{}, result, nil
	}
	if len(data) > limit {
		return api.Operation{}, result, ErrInvalidResponse
	}
	if err != nil {
		return api.Operation{}, result, err
	}
	var operation api.Operation
	if json.Unmarshal(data, &operation) == nil {
		switch operation.State {
		case "running", "succeeded", "failed", "rolled_back", "interrupted", "recovery_required":
			result.Data = data
			return operation, result, nil
		}
	}
	return api.Operation{}, result, ErrInvalidResponse
}

// ReadOperationWithRetry retries transport errors within one budget, including the initial request.
func ReadOperationWithRetry(ctx context.Context, client *http.Client, target *Target, id string) (api.Operation, Result, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, operationRetryBudget, ErrOperationUnreachable)
	defer cancel()
	for retry := 1; ; retry++ {
		operation, result, err := ReadOperation(ctx, client, target, id)
		if err == nil || errors.Is(err, ErrInvalidResponse) {
			return operation, result, err
		}
		if cause := context.Cause(ctx); cause != nil {
			return api.Operation{}, result, cause
		}
		select {
		case <-ctx.Done():
			return api.Operation{}, result, context.Cause(ctx)
		case <-time.After(RetryBackoff(retry)):
		}
		if cause := context.Cause(ctx); cause != nil {
			return api.Operation{}, result, cause
		}
	}
}

// RetryBackoff is the wait before retry number n (1 is the first): 1s, 2s, 4s, 8s, then 15s.
func RetryBackoff(n int) time.Duration {
	d := time.Second << min(max(n-1, 0), 4)
	return min(d, 15*time.Second)
}

var powerShellSingleQuotes = strings.NewReplacer(
	"'", "''",
	"\u2018", "\u2018\u2018",
	"\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a",
	"\u201b", "\u201b\u201b",
)

func operationHintArg(word string, config bool) string {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
	if runtime.GOOS == "windows" {
		if !config && word != "" && strings.Trim(word, plain) == "" {
			return word
		}
		return "'" + powerShellSingleQuotes.Replace(word) + "'"
	}
	posixPlain := plain + "/:"
	if config {
		posixPlain += "~"
	}
	if word != "" && strings.Trim(word, posixPlain) == "" {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// OperationWatchHint formats recovery commands for an admitted operation. Callers redact the arguments before formatting.
func OperationWatchHint(reason, id, env, project, config string) string {
	suffix := fmt.Sprintf(" -e %s --project %s", operationHintArg(env, false), operationHintArg(project, false))
	if config != "" {
		suffix += " --config " + operationHintArg(config, true)
	}
	argID := operationHintArg(id, false)
	return fmt.Sprintf("watch %s; operation %s may continue\nfollow: kedgr follow %s%s\ninspect: kedgr diagnostics %s%s\ncancel: kedgr cancel %s%s\n",
		reason, id, argID, suffix, argID, suffix, argID, suffix)
}
