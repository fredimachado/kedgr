package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"kedgr/internal/agentclient"
)

const exitOutcomeUnknown = 4

type operationWatchOptions struct {
	config      string
	extraTokens []string
	// noOutput never asks for the output of an exec or run, which needs the admin scope.
	noOutput bool
}

func watchLabel(cmd string) string {
	switch cmd {
	case "deploy", "rollback", "restart", "scale", "prune", "exec", "run", "remove", "destroy", "restore":
		return "following " + cmd
	case "ingress":
		return "following ingress apply"
	default:
		return "following operation"
	}
}

func watchHasOutput(cmd string) bool {
	return cmd == "exec" || cmd == "run"
}

func watchOperation(ctx context.Context, c *http.Client, target *agentclient.Target, id string, out, errout io.Writer, asJSON bool, cmd string, options ...operationWatchOptions) int {
	var config string
	var noOutput bool
	redact := []string{target.Token}
	for _, opt := range options {
		config, noOutput = opt.config, opt.noOutput
		redact = append(redact, opt.extraTokens...)
	}
	interactive := !asJSON && stderrTerminal(out)
	progress := newProgressLine(errout, !asJSON && stderrTerminal(errout))
	defer progress.Close()
	if !asJSON {
		progress.Start(watchLabel(cmd))
	}
	render := watchRender{
		out: out, errout: errout, progress: progress,
		cmd: cmd, env: target.Env, project: target.Project, config: config, id: id,
		redact: redact, asJSON: asJSON, interactive: interactive, noOutput: noOutput,
		finals: make(map[string]bool), started: make(map[string]bool), ready: make(map[string]bool),
	}
	interrupted := func() int {
		progress.Close()
		render.recovery("interrupted")
		if s, ok := context.Cause(ctx).(commandSignal); ok {
			return s.exitCode()
		}
		return 1
	}
	lost := func(message string, older bool) int {
		progress.Close()
		printAgentRefusal(errout, safeSecretText(message, redact...), !asJSON, older)
		render.recovery("lost")
		return exitOutcomeUnknown
	}
	var cursor uint64
	reader := watchReader{client: c, target: target, id: id}
	requestProgress := progress.enabled && (cmd == "deploy" || cmd == "rollback")
	for {
		last, stream, streamErr := reader.stream(ctx, cursor, requestProgress, render.accept)
		cursor = last
		if ctx.Err() != nil {
			return interrupted()
		}
		if stream.Status != 0 && stream.Status != http.StatusOK {
			return lost(agentclient.Message(stream.Status, stream.Data), stream.Older)
		}
		operation, status, statusErr := agentclient.ReadOperationWithRetry(ctx, c, target, id)
		if statusErr != nil || status.Status != http.StatusOK {
			switch {
			case ctx.Err() != nil:
				return interrupted()
			case errors.Is(statusErr, agentclient.ErrOperationUnreachable):
				return lost(agentclient.ErrOperationUnreachable.Error(), false)
			case statusErr != nil:
				return lost(agentclient.ErrInvalidResponse.Error(), false)
			default:
				return lost(agentclient.Message(status.Status, status.Data), status.Older)
			}
		}
		if state := operation.State; state != "running" {
			if streamErr != nil || !render.finals[state] {
				_, replay, replayErr := reader.stream(ctx, cursor, requestProgress, render.accept)
				if replayErr != nil || replay.Status != http.StatusOK || !render.finals[state] {
					progress.Close()
					fmt.Fprintf(errout, "incomplete event delivery for operation %s (state %s)\n", safeSecretText(id, redact...), state)
				}
			}
			progress.Close()
			var output *watchOutput
			switch {
			case !watchHasOutput(cmd):
			case noOutput:
				fmt.Fprintln(errout, "output not shown: following by operation ID does not fetch a command's output")
			default:
				var err error
				output, err = reader.output(ctx, state)
				if err != nil {
					fmt.Fprintln(errout, cmd+" output unavailable")
					return 1
				}
			}
			return render.finish(state, status.Data, output)
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return interrupted()
		}
	}
}
