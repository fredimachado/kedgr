package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

// runFollow follows an admitted operation to its end; nothing is admitted again. An ID of an operation's form that the agent
// knows is followed by any token with the read scope, without a command's output, which may be another token's. Any other ID
// is a request ID: the operation this token admitted under it is followed as the command that sent it would have, which is
// how a change whose answer was lost is recovered.
func runFollow(ctx context.Context, client *http.Client, target *agentclient.Target, f commandFlags, out, errout io.Writer) int {
	const followUsage = "usage: follow OPERATION_ID|REQUEST_ID -e ENV [--json]"
	if len(f.pos) != 1 {
		return refuseUsage(errout, followUsage, "", !f.json)
	}
	id := f.pos[0]
	if !api.ValidRequestID(id) {
		return refuseUsage(errout, "invalid request id", followUsage, !f.json)
	}
	get := func(path string) (agentclient.Result, error) {
		return agentclient.DoResult(ctx, client, target.Base, target.Prefix, target.Token, "GET", path, "", nil)
	}
	var result, unknown agentclient.Result
	var err error
	// A request ID can have the same form, so an operation the agent does not know is looked up as one.
	byOperation := operationID.MatchString(id)
	if byOperation {
		result, err = get("operations/" + id)
		if err == nil && result.Status == http.StatusNotFound {
			unknown, byOperation = result, false
		}
	}
	if !byOperation {
		result, err = get("requests/" + url.PathEscape(id))
		// Request IDs need the deploy scope. A read token that named an unknown ID is told that, not that its scope is short.
		if err == nil && result.Status == http.StatusForbidden && unknown.Status != 0 {
			result = unknown
		}
	}
	if err != nil {
		printAgentRequestError(out, errout, *target, err, f.json, f.redactToken)
		return 1
	}
	if result.Status != http.StatusOK {
		printAgentRefusal(errout, safeSecretText(agentclient.Message(result.Status, result.Data), target.Token, f.redactToken), !f.json, result.Older)
		return 1
	}
	var op api.Operation
	if json.Unmarshal(result.Data, &op) != nil || op.ID == "" || op.Kind == "" {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	return watchOperation(ctx, client, target, op.ID, out, errout, f.json, op.Kind, operationWatchOptions{config: f.config, extraTokens: []string{f.redactToken}, noOutput: byOperation})
}
