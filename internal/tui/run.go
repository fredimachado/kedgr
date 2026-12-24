// Package tui is "kedgr ui": a full-screen terminal interface over the agent API. It reads what the CLI reads, with the CLI's
// configuration and token, and shows apps, logs, server meters and the changes AI agents have asked for.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"
)

const usage = "usage: ui [-e ENV] [--project NAME] [--config CONFIG]"

// ValueFlags lists the options understood by Run. Each consumes the following argument.
func ValueFlags() []string { return []string{"-e", "--config", "--project"} }

// Run is "kedgr ui [-e ENV] [--project NAME] [--config CONFIG]": it opens the interface on the terminal and returns when the
// person quits. It reads the configuration before checking for a terminal. No line it prints holds the token.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithUI(ctx, args, stdin, stdout, stderr, isTerminal, chooseFilteredContext, runDashboard)
}

type dashboardResult struct {
	code      int
	pickAgain bool
}

func runWithUI(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, terminal func(any) bool, choose func(context.Context, string, []targetChoice, string, string, io.Reader, io.Writer) (scope.ID, bool, error), dashboard func(context.Context, *agentclient.Target, io.Reader, io.Writer, io.Writer) dashboardResult) int {
	var env, config, project string
	var projectGiven, envGiven, configGiven bool
	flags := ValueFlags()
	for i := 0; i < len(args); i++ {
		if slices.Contains(flags, args[i]) {
			if i+1 == len(args) {
				return agentclient.RefuseUsage(stderr, fmt.Sprintf("missing value for %s", args[i]), usage)
			}
			i++
			if refusal := agentclient.FlagValueRefusal(args[i-1], args[i], func(word string) bool { return slices.Contains(flags, word) }); refusal != "" {
				return agentclient.RefuseUsage(stderr, refusal, usage)
			}
			switch args[i-1] {
			case "-e":
				env = args[i]
				envGiven = true
			case "--project":
				project = args[i]
				projectGiven = true
			default:
				config = args[i]
				configGiven = true
			}
		} else {
			return agentclient.RefuseUsage(stderr, fmt.Sprintf("unknown argument %s", args[i]), usage)
		}
	}
	env, envFromVariable := agentclient.EnvironmentName(env, envGiven)
	if (envGiven || envFromVariable) && !scope.ValidEnvironment(env) {
		if envFromVariable {
			return agentclient.RefuseUsage(stderr, "KEDGR_ENV is not a valid environment", usage)
		}
		return agentclient.RefuseUsage(stderr, "valid -e environment required", usage)
	}
	if projectGiven && !scope.ValidProject(project) {
		return agentclient.RefuseUsage(stderr, "valid --project required", usage)
	}
	path, err := agentclient.ConfigPath(config, configGiven)
	if err != nil {
		var usageErr agentclient.UsageError
		if errors.As(err, &usageErr) {
			return agentclient.RefuseUsage(stderr, err.Error(), usage)
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	pickAgain := false
	for {
		if !envGiven || pickAgain {
			config, err := agentclient.ReadConfig(path)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			if len(config.SortedIDs()) == 0 {
				fmt.Fprintln(stderr, "no contexts configured")
				return 1
			}
			if !pickAgain && envFromVariable && !projectGiven {
				name, ok, err := manifest.ProjectName(manifest.DefaultDir())
				if err != nil {
					fmt.Fprintln(stderr, "cannot read the project from the manifest")
					return 1
				}
				if ok {
					project = name
				}
			}
			choices := startupChoices(config, project, env)
			if len(choices) == 0 {
				fmt.Fprintln(stderr, "no contexts match the selected filters")
				return 1
			}
			id := choices[0].id
			if len(choices) > 1 || pickAgain {
				if !terminal(stdin) || !terminal(stdout) {
					fmt.Fprintln(stderr, "kedgr ui needs a terminal")
					return 1
				}
				var selected bool
				id, selected, err = choose(ctx, path, choices, project, env, stdin, stdout)
				if errors.Is(err, context.Canceled) {
					return 130
				}
				if err != nil {
					fmt.Fprintln(stderr, "ui stopped:", err)
					return 1
				}
				if !selected {
					return 0
				}
			}
			project, env = id.Project, id.Environment
		}
		target, err := agentclient.ResolveContext(ctx, path, agentclient.Selector{Project: project, Environment: env, ManifestDir: manifest.DefaultDir()})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if !terminal(stdin) || !terminal(stdout) {
			fmt.Fprintln(stderr, "kedgr ui needs a terminal")
			return 1
		}
		dashboardCtx, cancel := context.WithCancel(ctx)
		result := dashboard(dashboardCtx, target, stdin, stdout, stderr)
		cancel()
		if ctx.Err() != nil {
			return 130
		}
		if result.code != 0 || !result.pickAgain {
			return result.code
		}
		pickAgain = true
		project, env = "", ""
	}
}

func runDashboard(ctx context.Context, target *agentclient.Target, stdin io.Reader, stdout, stderr io.Writer) dashboardResult {
	model := NewModel(newClient(ctx, target), target.Env, time.Now)
	program := tea.NewProgram(model, tea.WithContext(ctx), tea.WithoutSignalHandler(), tea.WithInput(stdin), tea.WithOutput(stdout))
	_, err := program.Run()
	model.shutdown()
	return model.exitResult(err, stderr)
}

func (model *Model) exitResult(err error, stderr io.Writer) dashboardResult {
	if model.interrupted {
		return dashboardResult{code: 130}
	}
	if uiCancelled(err) {
		return dashboardResult{code: 130}
	}
	if err != nil {
		fmt.Fprintln(stderr, "ui stopped:", model.c.target.Redact(uiStoppedText(err)))
		return dashboardResult{code: 1}
	}
	return dashboardResult{pickAgain: model.pickAgain}
}

// uiCancelled reports whether a program ended because it was cancelled. The library also wraps a terminal failure in ErrProgramKilled, so only the bare error is a cancellation.
func uiCancelled(err error) bool {
	return errors.Is(err, context.Canceled) || err == tea.ErrProgramKilled
}

func uiStoppedText(err error) string {
	return strings.TrimPrefix(err.Error(), tea.ErrProgramKilled.Error()+": ")
}

// isTerminal reports whether a stream is a terminal.
func isTerminal(v any) bool {
	f, ok := v.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(f.Fd())
}
