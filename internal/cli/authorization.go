package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/manifest"
)

const authorizationUsage = "usage: authorization deploy -e ENV [--manifest-dir DIR] [--adopt] [--replace-existing] [--allow-recreate] [--json]"

// authorizationLines are the fixed human lines, by decision and reason.
var authorizationLines = map[[2]string]string{
	{api.DecisionAllowed, ""}:                           "allowed",
	{api.DecisionRequiresApproval, api.ReasonProtected}: "requires approval: the environment is protected, so a person approves this agent token's deploy",
	{api.DecisionDenied, api.ReasonToken}:               "denied: this token cannot deploy here",
	{api.DecisionDenied, api.ReasonAdminOption}:         "denied: --adopt, --replace-existing and --allow-recreate need an admin token",
}

// authorizationRefusals are the refusals of POST authorization whose message the CLI repeats, by status. They are the fixed
// texts the agent sends for this route. Any other answer is shown by its status alone, so text an agent or a proxy put in a
// body, such as an echo of the query, never reaches the output.
var authorizationRefusals = map[int][]string{
	http.StatusBadRequest:         {"invalid request", "unsupported action"},
	http.StatusUnauthorized:       {"unauthorized"},
	http.StatusMethodNotAllowed:   {"method not allowed"},
	http.StatusServiceUnavailable: {"state unavailable"},
}

// authorizationRefusal is the one line the CLI prints for a refused query.
func authorizationRefusal(status int, data []byte) string {
	var e api.Error
	if json.Unmarshal(data, &e) == nil && slices.Contains(authorizationRefusals[status], e.Message) {
		return fmt.Sprintf("agent returned HTTP %d: %s", status, e.Message)
	}
	return fmt.Sprintf("agent returned HTTP %d", status)
}

// runAuthorization runs "authorization deploy": it asks the agent what admission would decide now for a deploy by this
// token with these options and the protection the manifest declares. Exit 0 for any decision, 1 when there is none, 2 for a
// usage error.
func runAuthorization(ctx context.Context, client *http.Client, f commandFlags, target *agentclient.Target, out, errout io.Writer) int {
	// The merged manifest for the environment, as a deploy reads it, so an overlay's protected counts.
	m, err := manifest.Load(f.dir, f.env)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if !manifestMatchesTarget(errout, f.dir, m.Project, target.Project) {
		return 2
	}
	q := api.AuthorizationQuery{Action: api.ActionDeploy, Adopt: api.Flag(f.adopt), ReplaceExisting: api.Flag(f.replace), AllowRecreate: api.Flag(f.allowRecreate), ManifestProtected: api.Flag(m.Protected)}
	payload, _ := json.Marshal(q) //nolint:errcheck // The query holds only a string and booleans.
	result, err := askAgent(ctx, client, agentURL(target.Base, target.Prefix, "authorization"), target.Token, http.MethodPost, payload)
	switch {
	case err != nil:
		printAgentRequestError(out, errout, *target, err, f.json)
		return 1
	case result.Status == http.StatusNotFound:
		printAgentWithoutRoute(errout, !f.json)
		return 1
	case result.Status != http.StatusOK:
		printRefusal(errout, authorizationRefusal(result.Status, result.Data), !f.json)
		return 1
	}
	a, err := agentclient.ParseAuthorization(result.Data)
	if err != nil {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	if f.json {
		answer := api.AuthorizationAnswer{Decision: a.Decision, Reason: a.Reason, Caller: api.CallerInfo{Scope: a.Caller.Scope, Agent: a.Caller.Agent}}
		b, _ := json.MarshalIndent(answer, "", "  ") //nolint:errcheck // Strings and a boolean.
		fmt.Fprintln(out, string(b))
		return 0
	}
	fmt.Fprintln(out, authorizationLines[[2]string{a.Decision, a.Reason}])
	return 0
}
