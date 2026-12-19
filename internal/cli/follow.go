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

// runFollow finds the operation this token admitted under a request id and follows it to its end, as the command that sent it
// would have. It is how a change whose answer was lost is recovered: nothing is admitted again.
func runFollow(ctx context.Context, client *http.Client, target *agentclient.Target, f commandFlags, out, errout io.Writer) int {
	const followUsage = "usage: follow REQUEST_ID -e ENV [--json]"
	if len(f.pos) != 1 {
		return refuseUsage(errout, followUsage, "", !f.json)
	}
	id := f.pos[0]
	if !api.ValidRequestID(id) {
		return refuseUsage(errout, "invalid request id", followUsage, !f.json)
	}
	result, err := agentclient.DoResult(ctx, client, target.Base, target.Prefix, target.Token, "GET", "requests/"+url.PathEscape(id), "", nil)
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
	return watchOperation(ctx, client, target, op.ID, out, errout, f.json, op.Kind, operationWatchOptions{config: f.config, extraTokens: []string{f.redactToken}})
}
