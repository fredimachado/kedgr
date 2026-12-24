package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

// The fixed texts of kedgr migrate --cleanup (plan-39 slice 9, C39-15).
const (
	cleanupKeptVolume  = "kept: this volume was replaced after the move"
	cleanupKeptUnknown = "could not confirm which volumes the purge kept, so cleanup stopped before removing the environment's state: check that kedgr.service runs on the old server and run kedgr migrate --cleanup again"
	// A kept volume's name is recorded, and a resumed cleanup has no token to redact it with (review S9-F6 r2).
	cleanupKeptNamesToken = "the old server's agent named a kept volume that contains this environment's token, so cleanup stopped before removing the environment's state: check the server's volumes by hand"
	// cleanupTokenRefused is the old server's 401; %s is the variable the local entry names. Its state is frozen since the
	// retire, so a token made on the new server later is unknown there (#460).
	cleanupTokenRefused = "the old server does not accept the token of the local CLI configuration: it knows only tokens from before the move. For this command only, set %s to an admin token from before the move (the variable is read before the credential store), then run kedgr migrate --cleanup again"
	cleanupNeedsToken   = "cleanup needs this environment's token from the local CLI configuration to ask the move's agents: nothing was removed"
	// The local CLI configuration is needed only to infer the project; --project or the manifest's project needs none.
	cleanupNeedsProject = "cleanup needs the local CLI configuration to find this environment's project, and no location for it is known: give --project, or --config or KEDGR_CONFIG"
	// A parked target copy is removed only once its source gave the move up (plan-472 A2). cleanupTokenNotBoth is a 401 from
	// either of its two servers: the first %s names the server, the second the variable the local entry names.
	cleanupTokenNotBoth  = "%s does not accept the token of the local CLI configuration: nothing was removed. For this command only, set %s to an admin token that both servers accept (the variable is read before the credential store), then run kedgr migrate --cleanup again"
	cleanupCopyUnknown   = "this server's agent did not confirm the stopped copy cleanup found, so nothing was removed: check that kedgr.service runs here and run kedgr migrate --cleanup again"
	cleanupNotFromSource = "the local CLI configuration does not name the server this copy was moved from, by the address the move recorded, so cleanup cannot confirm the move was given up: nothing was removed. If the environment has moved on to another server since, run kedgr migrate --cleanup again with --config and a second configuration file whose entry names the server this copy came from"
	cleanupSourceUnknown = "cleanup could not confirm with the server this copy was moved from that the move was given up: nothing was removed; run kedgr migrate --cleanup again once that server's agent answers"
	cleanupMoveOpen      = "the server this copy was moved from still holds the move: finish it with kedgr migrate, or give it up with kedgr migrate --abort, before cleanup removes this copy"
)

// cleanupCase is what cleanup does with the copy the state shows.
type cleanupCase int

const (
	cleanupCleared cleanupCase = iota // a cleared source: its volumes are gone, remove the copy
	cleanupMoved                      // a moved source: purge its volumes once its agent shows the completion
	cleanupParked                     // a parked target: discard what its move imported once the source shows it gave the move up
)

// kind is the copy the cleanup records.
func (c cleanupCase) kind() setup.CopyKind {
	if c == cleanupParked {
		return setup.ParkedTargetCopy
	}
	return setup.ClearedCopy
}

// sourceMove is the configured agent's GET handoff, parsed once where it enters: no row, or a coherent row.
type sourceMove struct {
	row                  bool
	side, phase, attempt string
}

// parseSourceMove accepts only an answer the agent can write (handleHandoffStatus in internal/agent/handoff.go, under the
// CHECKs of the handoff table in internal/state/schema.go). Every field of a row is checked, the required ones as well as the forbidden
// ones. Without a row, the fields the agent fills only from a move it recorded are forbidden too, in the answer and in each
// app and volume (showsRecordedMove); what it reads live is not checked. Anything else, including {} and null, which decode
// to the zero value, is refused (plan-472 F1, R472-F1, R472-F7).
func parseSourceMove(st api.HandoffStatus) (sourceMove, bool) {
	if !setup.ValidKeyID(st.KeyID) || st.Caller.Scope != "admin" || st.Caller.Agent {
		return sourceMove{}, false
	}
	if st.Phase == "" { // no row: every row field is absent
		return sourceMove{}, st.Side == "" && st.Attempt == "" && st.From == "" && st.To == "" && st.Since == nil && st.Receipt == "" &&
			!st.Completed && !showsRecordedMove(st)
	}
	// Which pairs carry a receipt, which may hold a completion, and which must (the schema's CHECKs on receipt, completion
	// and phase 'cleared'). The agent sends a receipt on a moved source only, and always there; completed is true exactly
	// when the row holds its completion.
	type rule struct{ receipt, completion, needsCompletion bool }
	rules := map[string]rule{
		"source/stopping": {}, "source/parked": {}, "source/restoring": {},
		"source/moved":   {receipt: true, completion: true},
		"source/cleared": {completion: true, needsCompletion: true},
		"target/parked":  {},
		"target/arrived": {completion: true},
	}
	r, known := rules[st.Side+"/"+st.Phase]
	ok := known && setup.ValidMoveAttempt(st.Attempt) && st.From != "" && st.To != "" && st.Since != nil &&
		(st.Receipt != "") == r.receipt &&
		(!st.Completed || r.completion) && (st.Completed || !r.needsCompletion)
	if !ok {
		return sourceMove{}, false
	}
	return sourceMove{row: true, side: st.Side, phase: st.Phase, attempt: st.Attempt}, true
}

// showsRecordedMove reports whether an app or a volume of the answer carries a field that no agent since v2.2.0-rc.1, the
// first with GET handoff, fills from what it reads live.
func showsRecordedMove(st api.HandoffStatus) bool {
	return slices.ContainsFunc(st.Apps, func(a api.HandoffAppStatus) bool {
		return a.Target != 0 || a.Pulled || a.Done || a.Running || a.Restarted || a.Reconcile != ""
	}) || slices.ContainsFunc(st.Volumes, func(v api.HandoffVolumeStatus) bool {
		return v.Status != "" || v.Size != 0 || v.SHA256 != ""
	})
}

// gaveUp reports whether the source can no longer use the parked copy of attempt: it holds no move, another attempt, or
// this attempt restoring on the source.
func (s sourceMove) gaveUp(attempt string) bool {
	return !s.row || s.attempt != attempt || s.side == "source" && s.phase == "restoring"
}

func cleanupNothing(id scope.ID) string {
	return "nothing to clean up: " + id.String() + " is not on this server"
}

func cleanupPartial(id scope.ID) error {
	return errors.New("the server holds a partial copy of " + id.String() + " that cleanup did not create: remove it by hand")
}

func cleanupNotMoved(id scope.ID) error {
	return errors.New(id.String() + " on this server has not moved: use kedgr setup --remove")
}

// cleanupRun is kedgr migrate --cleanup: it removes the environment's copy that a move left behind, from the old server
// of a finished move or from the new server of a move its source gave up. Records are read first, so a cleanup cut short
// resumes from its record (plan-39 slice 9, plan-472).
type cleanupRun struct {
	id    scope.ID
	s     *setup.Session
	agent func(listen string) (handoffAgent, error) // the server's agent at its agent.json address, with the local entry's token
	// source is the configured agent the local CLI entry names, and its ADDRESS:PORT ("" for a host name).
	source func() (handoffAgent, string, error)
	show   func(setup.StepResult)
	// tokenEnv is the variable the local entry names for its token, set once agent resolved the entry.
	tokenEnv string
	// What the run found and left to say.
	failed string
	lines  []string
}

// run returns whether the cleanup finished, or found nothing to clean up.
func (c *cleanupRun) run(ctx context.Context) bool {
	var recorded setup.CleanupRecord
	records := setup.Step{Name: "records", Run: func(ctx context.Context, s *setup.Session) (string, string, error) {
		var err error
		if recorded, err = setup.ReadCleanupRecord(ctx, s); err != nil {
			return "", "", err
		}
		switch recorded.(type) {
		case setup.OrdinaryRemovalRecord:
			// kedgr setup --remove started this removal, and only it finishes one (review S9-F1).
			return "", "", setup.OrdinaryRemovalPending(c.id)
		case setup.DecommissionRecord:
			return setup.StatusOK, "resuming the recorded decommission", nil
		case setup.MovedRemovalRecord:
			return setup.StatusOK, "resuming the recorded removal", nil
		}
		return setup.StatusOK, "no cleanup is pending", nil
	}}
	if !c.steps(ctx, c.s, []setup.Step{setup.ConnectStep(), records}) {
		return false
	}
	switch r := recorded.(type) {
	case setup.DecommissionRecord:
		return c.resume(ctx, r.Moved, setup.DecommissionSteps(r.Moved))
	case setup.MovedRemovalRecord:
		return c.resume(ctx, r.Moved, setup.MovedRemovalSteps(r.Moved))
	}
	var found setup.CleanupCopy
	nothing := false
	probe := setup.Step{Name: "probe", Run: func(ctx context.Context, s *setup.Session) (string, string, error) {
		var err error
		if found, err = setup.ProbeCleanup(ctx, s); err != nil {
			return "", "", err
		}
		switch {
		case !found.Hosted && !found.HasState:
			nothing = true
			return setup.StatusOK, cleanupNothing(c.id), nil
		case found.Hosted != found.HasState:
			return "", "", cleanupPartial(c.id)
		}
		return setup.StatusOK, "the server holds " + c.id.String(), nil
	}}
	if !c.steps(ctx, c.s, []setup.Step{probe}) {
		return false
	}
	if nothing {
		c.lines = append(c.lines, cleanupNothing(c.id))
		return true
	}
	var decision cleanupCase
	// What the removal or decommission records, so that a cut cleanup resumes as one (review S9-F1, S9-F2).
	moved := &setup.MovedCopy{Attempt: found.Probe.Handoff.Attempt}
	check := setup.Step{Name: "check", Run: func(ctx context.Context, s *setup.Session) (string, string, error) {
		var err error
		if decision, err = cleanupDecision(c.id, found.Probe); err != nil {
			return "", "", err
		}
		moved.Kind = decision.kind()
		if err := setup.CheckCleanupEntry(s.Opts, found.Listen); err != nil {
			return "", "", err
		}
		if moved.Listen, err = setup.NormalListen(found.Listen); err != nil {
			return "", "", err
		}
		switch decision {
		case cleanupMoved:
			if err := c.completed(ctx, found); err != nil {
				return "", "", err
			}
			return setup.StatusOK, "the move finished and its volumes are still here", nil
		case cleanupParked:
			if err := c.givenUp(ctx, found); err != nil {
				return "", "", err
			}
			// The discard keeps no volume.
			moved.Kept = []string{}
			return setup.StatusOK, "the old server gave up the move of this copy", nil
		}
		// Resolve the token and validate the kept-volume inventory before naming or removing containers.
		if moved.Kept, err = c.keptVolumes(ctx, found); err != nil {
			return "", "", err
		}
		return setup.StatusOK, "the move finished and its volumes are gone", nil
	}}
	if !c.steps(ctx, c.s, []setup.Step{check}) {
		return false
	}
	// A parked copy never started a container, so a one-off of this environment on its server predates the move and is
	// not this cleanup's to remove (plan-472 F6).
	steps := []setup.Step{c.discardStep(found)}
	if decision != cleanupParked {
		steps = []setup.Step{setup.OneOffContainersStep(), c.purgeStep(found, decision == cleanupMoved, moved)}
	}
	if !c.steps(ctx, c.s, steps) {
		return false
	}
	if decision == cleanupMoved && c.s.DryRun {
		// The removal refuses a copy the purge has not cleared, so a dry run cannot run its steps yet; it says which path
		// the live run takes (review S9-F5).
		preview := setup.StepResult{Step: "remove", Status: setup.StatusWouldChange, Detail: "would remove " + c.id.String() + " from this server after the purge"}
		if found.OnlyHosted {
			preview.Step, preview.Detail = "decommission", "would retire this server's agent after the purge: stop and disable kedgr.service, move agent.json aside, and remove "+c.id.String()
		}
		c.show(preview)
		return true
	}
	if found.OnlyHosted {
		return c.remove(ctx, moved.Kept, setup.DecommissionSteps(*moved))
	}
	return c.remove(ctx, moved.Kept, setup.MovedRemovalSteps(*moved))
}

// discardStep removes, through the new server's agent, the volumes the given-up move imported there. A refusal, as for a
// volume of the move's name that the move did not create, stops the cleanup before any change over SSH (plan-472 D4).
func (c *cleanupRun) discardStep(found setup.CleanupCopy) setup.Step {
	return setup.Step{Name: "discard", Run: func(ctx context.Context, s *setup.Session) (string, string, error) {
		if s.DryRun {
			return setup.StatusWouldChange, "would remove the volumes this move imported", nil
		}
		a, err := c.agent(found.Listen)
		if err != nil {
			return "", "", err
		}
		if err := a.discard(ctx, found.Probe.Handoff.Attempt); err != nil {
			return "", "", err
		}
		return setup.StatusChanged, "removed the volumes this move imported", nil
	}}
}

// purgeStep removes, through the old server's agent, the volumes a finished move copied, when purge says they are still
// there, and records the volumes the purge kept in moved.
func (c *cleanupRun) purgeStep(found setup.CleanupCopy, purge bool, moved *setup.MovedCopy) setup.Step {
	return setup.Step{Name: "purge", Run: func(ctx context.Context, s *setup.Session) (string, string, error) {
		status, detail := setup.StatusSkipped, "the move's volumes were already removed"
		if purge {
			if s.DryRun {
				return setup.StatusWouldChange, "would remove the volumes the move copied", nil
			}
			a, err := c.agent(found.Listen)
			if err != nil {
				return "", "", err
			}
			if err := a.purge(ctx, found.Probe.Handoff.Attempt); err != nil {
				return "", "", c.oldServerError(err)
			}
			// Record the volumes the purge kept before removing the state that names them.
			if moved.Kept, err = c.keptVolumes(ctx, found); err != nil {
				return "", "", err
			}
			status, detail = setup.StatusChanged, "removed the volumes the move copied"
		}
		return status, detail, nil
	}}
}

// resume finishes the removal or decommission a cleanup recorded. The local entry is checked again on every resume,
// against the address the record holds and, while agent.json exists, against its address, which must still be the
// recorded one (review S9-F2).
func (c *cleanupRun) resume(ctx context.Context, moved setup.MovedCopy, steps []setup.Step) bool {
	entry := setup.Step{Name: "entry", Run: func(ctx context.Context, s *setup.Session) (string, string, error) {
		if err := setup.CheckResumedCleanup(ctx, s, moved); err != nil {
			return "", "", err
		}
		return setup.StatusOK, "the local CLI configuration does not point at this server", nil
	}}
	if !c.steps(ctx, c.s, []setup.Step{entry}) {
		return false
	}
	return c.remove(ctx, moved.Kept, steps)
}

// cleanupDecision says, from what the state says of the move, which copy this is; it refuses a source copy whose move is
// not finished, and a copy that never moved. A moved copy is purged only once its agent shows the new server's completion
// (completed), and a parked target copy is removed only once its source gave the move up (givenUp).
func cleanupDecision(id scope.ID, p state.HandoffProbe) (cleanupCase, error) {
	h := p.Handoff
	switch {
	case p.HasRow && h.Side == state.HandoffTarget && h.Phase == state.HandoffParked:
		return cleanupParked, nil
	case !p.HasRow || h.Side != state.HandoffSource:
		return cleanupCleared, cleanupNotMoved(id)
	case h.Phase == state.HandoffCleared:
		return cleanupCleared, nil
	case h.Phase == state.HandoffMoved:
		return cleanupMoved, nil
	case h.Phase == state.HandoffStopping || h.Phase == state.HandoffParked:
		return cleanupCleared, setup.ErrMoveNotFinished
	}
	return cleanupCleared, cleanupNotMoved(id)
}

// givenUp refuses a parked target copy unless this server's agent shows the parked copy the state names, the local CLI
// entry names the server that copy came from by the address the move recorded, and that server's agent shows it gave the
// move up. It only reads: the state helper's line carries no from, so this server's agent is asked for it.
func (c *cleanupRun) givenUp(ctx context.Context, found setup.CleanupCopy) error {
	a, err := c.agent(found.Listen)
	if err != nil {
		return err
	}
	live, err := a.status(ctx, false)
	if err != nil {
		return c.parkedCopyError(err, "this server", cleanupCopyUnknown)
	}
	if live.Side != "target" || live.Phase != "parked" || live.Attempt != found.Probe.Handoff.Attempt {
		return errors.New(cleanupCopyUnknown)
	}
	src, addr, err := c.source()
	if err != nil {
		return err
	}
	if addr == "" || addr != live.From {
		return errors.New(cleanupNotFromSource)
	}
	st, err := src.status(ctx, false)
	if err != nil {
		return c.parkedCopyError(err, "the server this copy was moved from", cleanupSourceUnknown)
	}
	move, ok := parseSourceMove(st)
	if !ok {
		return errors.New(cleanupSourceUnknown)
	}
	if !move.gaveUp(live.Attempt) {
		return errors.New(cleanupMoveOpen)
	}
	return nil
}

// parkedCopyError is the refusal for err, a failed request to one of a parked copy's two servers: unknown, unless that
// server refused the token.
func (c *cleanupRun) parkedCopyError(err error, server, unknown string) error {
	if refusedWith(err, http.StatusUnauthorized) {
		return fmt.Errorf(cleanupTokenNotBoth, server, c.tokenEnv)
	}
	return errors.New(unknown)
}

// oldServerError is err, a failed request to the old server's agent, with its own text when the agent refused the token.
func (c *cleanupRun) oldServerError(err error) error {
	if refusedWith(err, http.StatusUnauthorized) {
		return fmt.Errorf(cleanupTokenRefused, c.tokenEnv)
	}
	return err
}

// completed refuses a moved copy whose agent does not hold the new server's completion of the move the state names. The
// state helper's line carries no completion, so the agent is asked (GET handoff), which changes nothing.
func (c *cleanupRun) completed(ctx context.Context, found setup.CleanupCopy) error {
	a, err := c.agent(found.Listen)
	if err != nil {
		return err
	}
	st, err := a.status(ctx, false)
	if err != nil {
		return c.oldServerError(err)
	}
	if st.Side != "source" || st.Phase != "moved" || st.Attempt != found.Probe.Handoff.Attempt || !st.Completed {
		return setup.ErrMoveNotFinished
	}
	return nil
}

// keptVolumes reads from the old server's agent the volumes the cleared move kept. Anything but the cleared move of the
// attempt the state names, with its list of volumes, is refused before cleanup removes anything: only a complete answer
// establishes that no volume was kept.
func (c *cleanupRun) keptVolumes(ctx context.Context, found setup.CleanupCopy) ([]string, error) {
	a, err := c.agent(found.Listen)
	if err != nil {
		return nil, err
	}
	// The status decodes into a fresh value, so a list left out or sent as null leaves Volumes nil, and [] makes it empty.
	st, err := a.status(ctx, false)
	if refusedWith(err, http.StatusUnauthorized) {
		return nil, c.oldServerError(err)
	}
	if err != nil || st.Volumes == nil || st.Side != "source" || st.Phase != "cleared" || st.Attempt != found.Probe.Handoff.Attempt {
		return nil, errors.New(cleanupKeptUnknown)
	}
	kept := []string{}
	for _, v := range st.Volumes {
		// A cleared source lists each volume the move recorded with its outcome, and each volume it left with its reason
		// and none. Any other entry leaves unknown whether that volume was kept (review FX-F1).
		recorded := v.Movable && v.Reason == "" && (v.Status == state.VolumePurged || v.Status == state.VolumeForeign)
		left := !v.Movable && v.Reason != "" && v.Status == ""
		if !recorded && !left {
			return nil, errors.New(cleanupKeptUnknown)
		}
		if v.Status != state.VolumeForeign {
			continue
		}
		if !setup.ValidKeptVolume(v.Name) {
			return nil, errors.New(cleanupKeptUnknown)
		}
		// The name is recorded, and a cleanup resumed from the record has no token to redact it with (review S9-F6 r2).
		if a.t.Token != "" && strings.Contains(v.Name, a.t.Token) {
			return nil, errors.New(cleanupKeptNamesToken)
		}
		kept = append(kept, v.Name)
	}
	return kept, nil
}

// remove names the volumes the purge kept, then runs the removal steps after the cleanup's own connect, on a session of
// their own that keeps the login.
func (c *cleanupRun) remove(ctx context.Context, kept []string, steps []setup.Step) bool {
	if len(steps) > 0 && steps[0].Name == "connect" {
		steps = steps[1:]
	}
	for _, name := range kept {
		c.lines = append(c.lines, "volume "+name+" "+cleanupKeptVolume)
	}
	s := &setup.Session{R: c.s.R, Opts: c.s.Opts, DryRun: c.s.DryRun, Log: c.s.Log, Login: c.s.Login}
	return c.steps(ctx, s, steps)
}

// steps runs steps on s and records the one that failed.
func (c *cleanupRun) steps(ctx context.Context, s *setup.Session, steps []setup.Step) bool {
	return setup.Run(ctx, s, steps, func(r setup.StepResult) {
		if r.Status == setup.StatusFailed {
			c.failed = r.Step
		}
		c.show(r)
	})
}

// cleanupAgent is the agent of the server being cleaned at listen, its agent.json address, under the environment's
// prefix, with token.
func cleanupAgent(id scope.ID, token, listen string) handoffAgent {
	t := &agentclient.Target{Project: id.Project, Env: id.Environment, Base: &url.URL{Scheme: "http", Host: listen}, Prefix: id.APIPath(),
		Token: token}
	return handoffAgent{c: agentclient.NewHTTPClient(), t: t}
}

// operationID is the form of the IDs an agent's store gives its operations.
var operationID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// purge asks the agent to remove the volumes the move copied, and returns once they are gone. The agent answers 204 for a
// purge that has ended, and 202 with its operation for one that goes on. An agent without the operation sends only 204.
func (a handoffAgent) purge(ctx context.Context, attempt string) error {
	r, err := a.do(ctx, http.MethodPost, "handoff/purge", "", api.HandoffAttempt{Attempt: attempt})
	if err != nil {
		return err
	}
	switch r.Status {
	case http.StatusNoContent:
		return nil
	case http.StatusAccepted:
		var accepted api.OperationAccepted
		if strictjson.Unmarshal(r.Data, &accepted) == nil && operationID.MatchString(accepted.OperationID) &&
			agentclient.ValidOperationEventsURL(a.t, accepted) {
			return a.wait(ctx, accepted.OperationID)
		}
	}
	return errPurgeUnconfirmed
}

// runCleanup is kedgr migrate --cleanup. The environment is resolved without credentials, and the local entry's token only
// when the run asks an agent (review S9-F3): the agent of the server being cleaned and, for a parked copy, also the agent
// of its source, which the entry names. The move carried the tokens, so the entry's token is valid on both unless it was
// made on the new server after the move, which an old server refuses (cleanupTokenRefused). The configuration's location is resolved only then, or to infer the project: a server cleanup can finish over SSH alone
// needs none, and a missing location counts as no entry (review S9-F3 r2).
func runCleanup(ctx context.Context, cmd migrateCommand, sel agentclient.Selector, out, errout io.Writer) int {
	f := cmd.f
	id, err := cleanupIdentity(cmd, sel)
	if err != nil {
		printRefusal(errout, terminalSafe(err.Error()), !f.asJSON)
		return 1
	}
	printBanner(errout, id, "on "+cmd.host, cmd.envFromVariable, !f.asJSON)
	report := migrateReport{Project: id.Project, Environment: id.Environment, DryRun: f.dry, Cleanup: true, Steps: []setup.StepResult{}}
	progress := migrateProgressLine(errout, f)
	words := !f.verbose && stderrTerminal(out)
	token := ""
	// Every step's detail is redacted with the token once it is resolved, as a move's are (review S8-F6).
	show := func(r setup.StepResult) {
		r.Detail = redactSecretText(r.Detail, token)
		report.Steps = append(report.Steps, r)
		if !f.asJSON {
			progress.Finish(out, r, words)
		}
	}
	sel.Project = id.Project
	var resolved *migrateSourceEntry
	entry := func() (migrateSourceEntry, error) {
		if resolved == nil {
			path, err := agentclient.ConfigPath(f.config, f.configGiven)
			if err != nil {
				return migrateSourceEntry{}, errors.New(cleanupNeedsToken)
			}
			src, err := migrateSource(ctx, path, sel)
			if err != nil || src.target.Token == "" {
				return migrateSourceEntry{}, errors.New(cleanupNeedsToken)
			}
			resolved, token = &src, src.target.Token
		}
		return *resolved, nil
	}
	c, err := newCleanupRun(cmd, id, entry, show, progress.Start, errout)
	if err != nil {
		progress.Close()
		printRefusal(errout, terminalSafe(err.Error()), !f.asJSON)
		return 1
	}
	report.OK = c.run(ctx)
	progress.Close()
	report.StoppedAt = c.failed
	for _, line := range c.lines {
		report.Messages = append(report.Messages, terminalSafe(line))
	}
	return finishMigrateReport(out, errout, report, f.asJSON, cmd.selector, token)
}

// cleanupIdentity is the environment cleanup works on: -e with --project or the manifest's project, which need no local
// entry, or else the one project whose local entry has that environment.
func cleanupIdentity(cmd migrateCommand, sel agentclient.Selector) (scope.ID, error) {
	project := cmd.f.project
	if project == "" && cmd.manifest != nil {
		project = cmd.manifest.Project
	}
	if project == "" {
		path, err := agentclient.ConfigPath(cmd.f.config, cmd.f.configGiven)
		if err != nil {
			return scope.ID{}, errors.New(cleanupNeedsProject)
		}
		details, err := agentclient.InspectTarget(agentclient.ChoiceValue{Value: path}, sel, "")
		if err != nil {
			return scope.ID{}, err
		}
		project = details.Project.Value
	}
	id := scope.ID{Project: project, Environment: cmd.f.env}
	if !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) {
		return scope.ID{}, errors.New("cleanup requires a valid project and environment")
	}
	return id, id.CheckLength()
}

// newCleanupRun reaches the server the command selected. entry resolves the local entry, and its token, when the run first
// asks an agent.
func newCleanupRun(cmd migrateCommand, id scope.ID, entry func() (migrateSourceEntry, error), show func(setup.StepResult),
	started func(string), errout io.Writer) (*cleanupRun, error) {
	runner, err := newSetupRunner(cmd.host, false)
	if err != nil {
		return nil, err
	}
	opts := setup.Options{Env: id.Environment, Project: id.Project, CLIConfig: cmd.f.config, CLIConfigGiven: cmd.f.configGiven, StepStarted: started}
	s := &setup.Session{R: runner, Opts: opts, DryRun: cmd.f.dry}
	if cmd.f.verbose {
		s.Log = setupCommandLog(errout, cmd.f.asJSON)
		s.R = setup.Recording(runner, s.Log)
	}
	c := &cleanupRun{id: id, s: s, show: show}
	c.agent = func(listen string) (handoffAgent, error) {
		e, err := entry()
		if err != nil {
			return handoffAgent{}, err
		}
		c.tokenEnv = e.entry.TokenEnv
		return cleanupAgent(id, e.target.Token, listen), nil
	}
	c.source = func() (handoffAgent, string, error) {
		e, err := entry()
		if err != nil {
			return handoffAgent{}, "", err
		}
		return handoffAgent{c: agentclient.NewHTTPClient(), t: e.target}, e.addr, nil
	}
	return c, nil
}
