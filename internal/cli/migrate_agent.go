package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

// handoffAgent sends a move's requests to one agent: the configured one, or the one on the server --host selected. Its
// token is the CLI entry's, which kedgr migrate sends to no other address (plan-39 A8-20).
type handoffAgent struct {
	c *http.Client
	t *agentclient.Target
	// readOperation reads an operation; nil is agentclient.ReadOperationWithRetry. A test whose agent stays away for good
	// reads once, which stands for the retries giving up, so it does not wait out their budget on the real clock.
	readOperation func(context.Context, *http.Client, *agentclient.Target, string) (api.Operation, agentclient.Result, error)
}

// handoffRefusal is an agent's answer other than success: its status and the agent's printable message, with the token
// redacted. Transport failures are errAgentUnreachable instead.
type handoffRefusal struct {
	status int
	text   string
}

func (e *handoffRefusal) Error() string { return e.text }

// errAgentUnreachable is any failure to reach an agent or read its answer. It shows nothing of the cause.
var errAgentUnreachable = errors.New("the agent could not be reached")

// errDiscardUnconfirmed is a discard answered with a success other than the agent's 204, as a proxy might answer: it does not
// show that the volumes the move imported are gone (R472-F3).
var errDiscardUnconfirmed = errors.New("the agent did not confirm that it removed the volumes this move imported")

// errPurgeUnconfirmed is a purge answered with a success that shows neither its end nor its operation.
var errPurgeUnconfirmed = errors.New("the agent did not confirm that it removed the volumes the move copied: run kedgr migrate --cleanup again")

// refusedWith reports whether err is the agent's refusal with status.
func refusedWith(err error, status int) bool {
	var refusal *handoffRefusal
	return errors.As(err, &refusal) && refusal.status == status
}

// call sends one request under the environment's prefix with body as JSON (none when nil), and decodes a 2xx answer into
// out when out is not nil.
func (a handoffAgent) call(ctx context.Context, method, path, query string, body, out any) error {
	r, err := a.do(ctx, method, path, query, body)
	if err != nil || out == nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(r.Data))
	if dec.Decode(out) != nil {
		return errAgentUnreachable
	}
	return nil
}

// do sends one request and returns a 2xx answer; anything else is errAgentUnreachable or a handoffRefusal.
func (a handoffAgent) do(ctx context.Context, method, path, query string, body any) (agentclient.Result, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return agentclient.Result{}, err
		}
	}
	r, err := agentclient.DoResult(ctx, a.c, a.t.Base, a.t.Prefix, a.t.Token, method, path, query, payload)
	if err != nil {
		return agentclient.Result{}, errAgentUnreachable
	}
	if r.Status < 200 || r.Status > 299 {
		return agentclient.Result{}, &handoffRefusal{status: r.Status, text: safeSecretText(agentclient.Message(r.Status, r.Data), a.t.Token)}
	}
	return r, nil
}

// status is GET handoff; running asks the agent to read the workloads of a starting copy too (plan-39 n1).
func (a handoffAgent) status(ctx context.Context, running bool) (api.HandoffStatus, error) {
	query := ""
	if running {
		query = "running=1"
	}
	var s api.HandoffStatus
	err := a.call(ctx, http.MethodGet, "handoff", query, nil, &s)
	return s, err
}

func (a handoffAgent) images(ctx context.Context) (api.HandoffImages, error) {
	var images api.HandoffImages
	err := a.call(ctx, http.MethodGet, "handoff/images", "", nil, &images)
	return images, err
}

// admit posts a request that the agent answers with an operation, and returns the operation's id.
func (a handoffAgent) admit(ctx context.Context, path string, body any) (string, error) {
	var accepted api.OperationAccepted
	if err := a.call(ctx, http.MethodPost, path, "", body, &accepted); err != nil {
		return "", err
	}
	if accepted.OperationID == "" {
		return "", errAgentUnreachable
	}
	return accepted.OperationID, nil
}

func (a handoffAgent) park(ctx context.Context, from, to, requestID string) (string, error) {
	return a.admit(ctx, "handoff/park", api.HandoffPark{From: from, To: to, RequestID: requestID})
}

func (a handoffAgent) pull(ctx context.Context, attempt, requestID string) (string, error) {
	return a.admit(ctx, "handoff/images/pull", api.HandoffPull{Attempt: attempt, RequestID: requestID})
}

func (a handoffAgent) start(ctx context.Context, app, attempt string, release int64, requestID string) (string, error) {
	return a.admit(ctx, "handoff/apps/"+app+"/start", api.HandoffStart{Attempt: attempt, ReleaseID: release, RequestID: requestID})
}

func (a handoffAgent) done(ctx context.Context, app, attempt, operation string) error {
	return a.call(ctx, http.MethodPost, "handoff/apps/"+app+"/done", "", api.HandoffDone{Attempt: attempt, Operation: operation}, nil)
}

func (a handoffAgent) reset(ctx context.Context, app, attempt string) error {
	return a.call(ctx, http.MethodPost, "handoff/apps/"+app+"/reset", "", api.HandoffAttempt{Attempt: attempt}, nil)
}

// sealed reads a sealed proof from a GET, or from a POST with body.
func (a handoffAgent) sealed(ctx context.Context, method, path string, body any) ([]byte, error) {
	var s api.HandoffSealed
	if err := a.call(ctx, method, path, "", body, &s); err != nil {
		return nil, err
	}
	if len(s.Seal) == 0 {
		return nil, errAgentUnreachable
	}
	return s.Seal, nil
}

func (a handoffAgent) inventory(ctx context.Context) ([]byte, error) {
	return a.sealed(ctx, http.MethodGet, "handoff/inventory", nil)
}

func (a handoffAgent) retire(ctx context.Context, attempt string, inventory []byte) ([]byte, error) {
	return a.sealed(ctx, http.MethodPost, "handoff/retire", api.HandoffRetire{Attempt: attempt, Inventory: inventory})
}

func (a handoffAgent) activate(ctx context.Context, attempt string, receipt []byte) error {
	return a.call(ctx, http.MethodPost, "handoff/activate", "", api.HandoffActivate{Attempt: attempt, Receipt: receipt}, nil)
}

func (a handoffAgent) seal(ctx context.Context, attempt string) ([]byte, error) {
	return a.sealed(ctx, http.MethodPost, "handoff/seal", api.HandoffAttempt{Attempt: attempt})
}

func (a handoffAgent) completion(ctx context.Context) ([]byte, error) {
	return a.sealed(ctx, http.MethodGet, "handoff/completion", nil)
}

func (a handoffAgent) complete(ctx context.Context, attempt string, completion []byte) error {
	return a.call(ctx, http.MethodPost, "handoff/complete", "", api.HandoffComplete{Attempt: attempt, Completion: completion}, nil)
}

func (a handoffAgent) resume(ctx context.Context, attempt string) error {
	return a.call(ctx, http.MethodPost, "handoff/resume", "", api.HandoffAttempt{Attempt: attempt}, nil)
}

// discard asks the agent to remove the volumes the move imported. The agent answers 204 once they are gone; any other
// success, as from a proxy, confirms nothing (R472-F3).
func (a handoffAgent) discard(ctx context.Context, attempt string) error {
	r, err := a.do(ctx, http.MethodPost, "handoff/discard", "", api.HandoffAttempt{Attempt: attempt})
	if err == nil && r.Status != http.StatusNoContent {
		return errDiscardUnconfirmed
	}
	return err
}

// parkRunning reports whether the agent's deploy lock is held by a park operation that still runs: a re-run must then wait
// for it (Table 1 row 3).
func (a handoffAgent) parkRunning(ctx context.Context) (bool, error) {
	var lock api.LockStatus
	if err := a.call(ctx, http.MethodGet, "lock", "", nil, &lock); err != nil {
		return false, err
	}
	if !lock.Locked || lock.OperationID == nil || *lock.OperationID == "" {
		return false, nil
	}
	op, err := a.operation(ctx, *lock.OperationID)
	if err != nil {
		return false, err
	}
	return op.Kind == "park" && op.State == "running", nil
}

// operation reads an operation, retrying a transport failure within the read's own budget: one dropped connection must not
// look like a failed operation to wait, which would restore the source before the fence or stop the run after it (council
// PB-F3). A run whose context ends gets its cause, not an unreachable agent.
func (a handoffAgent) operation(ctx context.Context, id string) (api.Operation, error) {
	read := a.readOperation
	if read == nil {
		read = agentclient.ReadOperationWithRetry
	}
	op, r, err := read(ctx, a.c, a.t, id)
	switch {
	case err != nil && ctx.Err() != nil:
		return api.Operation{}, context.Cause(ctx)
	case err != nil:
		return api.Operation{}, errAgentUnreachable
	case r.Status != http.StatusOK:
		return api.Operation{}, &handoffRefusal{status: r.Status, text: safeSecretText(agentclient.Message(r.Status, r.Data), a.t.Token)}
	}
	return op, nil
}

// operationPoll is how long wait leaves between two reads of a running operation.
var operationPoll = time.Second

// errOperationFailed is an admitted operation that ended other than succeeded and gave no public error.
var errOperationFailed = errors.New("the operation did not succeed")

// operationFailure is the error of an operation that ended other than succeeded: its public error, projected by the agent
// from the operation's typed reason record (or the frozen legacy reader for older rows), with the token redacted, or
// errOperationFailed (review S8-F5). A purge's error hides its category, so its reason, which says what to do, comes first.
func (a handoffAgent) operationFailure(op api.Operation) error {
	text := op.Error
	if op.Kind == "handoff_purge" && agentclient.PrintableMessage(op.Reason) {
		text = op.Reason
	}
	if text == "" {
		return errOperationFailed
	}
	return errors.New(safeSecretText(text, a.t.Token))
}

// wait reads the operation until it ends, and fails unless it succeeded.
func (a handoffAgent) wait(ctx context.Context, id string) error {
	for {
		op, err := a.operation(ctx, id)
		if err != nil {
			return err
		}
		switch op.State {
		case "succeeded":
			return nil
		case "running":
		default:
			return a.operationFailure(op)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(operationPoll):
		}
	}
}
