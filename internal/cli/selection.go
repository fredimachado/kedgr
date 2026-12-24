package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"kedgr/internal/agentclient"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
)

type selectionInput struct {
	contexts                         []string
	project, env, config, dir        string
	projectGiven, envGiven, dirGiven bool
	aliasDir                         string
	intent                           *aliasIntent
	configGiven                      bool
}

type commandSelection struct {
	selector agentclient.Selector
	location agentclient.ChoiceValue
	envFrom  string
	linked   bool
}

func resolveSelection(command string, in selectionInput) (commandSelection, error) {
	var s commandSelection
	explicit := len(in.contexts) != 0
	if explicit {
		if in.intent != nil {
			return s, agentclient.UsageError("--context is not allowed for an alias")
		}
		if !slices.Contains([]string{
			"context current", "config validate", "deploy", "apply", "ps", "logs", "server list",
			"cloudflare connect", "cloudflare status", "cloudflare rotate", "cloudflare disconnect", "cloudflare use-manual",
		}, command) {
			return s, agentclient.UsageError("--context is not a selector for this command")
		}
		if len(in.contexts) != 1 || in.projectGiven || in.envGiven {
			return s, agentclient.UsageError("--context cannot be repeated or combined with --project or -e")
		}
		id, err := scope.Parse(in.contexts[0])
		if err != nil || id.CheckLength() != nil {
			return s, agentclient.UsageError("--context requires PROJECT/ENV")
		}
		if command == "context current" && in.dirGiven {
			return s, agentclient.UsageError("--manifest-dir is not allowed with context current --context")
		}
		s.selector.Project, s.selector.Environment = id.Project, id.Environment
		s.envFrom = "--context"
	} else {
		name, fromVariable := agentclient.EnvironmentName(in.env, in.envGiven)
		if fromVariable && !scope.ValidEnvironment(name) {
			return s, agentclient.UsageError("KEDGR_ENV is not a valid environment")
		}
		if !scope.ValidEnvironment(name) || (in.projectGiven && !scope.ValidProject(in.project)) {
			return s, agentclient.UsageError("valid environment and project selectors required")
		}
		if in.project != "" {
			if err := (scope.ID{Project: in.project, Environment: name}).CheckLength(); err != nil {
				return s, agentclient.UsageError(err.Error())
			}
		}
		var refusal strings.Builder
		if checkAliasIntent(&refusal, in.intent, name, in.project, in.config, in.dir, in.projectGiven, in.configGiven, in.dirGiven) != 0 {
			return s, errors.New(strings.TrimSuffix(refusal.String(), "\n"))
		}
		s.selector.Project, s.selector.Environment = in.project, name
		s.envFrom = "-e"
		if fromVariable {
			s.envFrom = "KEDGR_ENV"
		}
	}
	if explicit && in.dirGiven && in.dir == "" {
		return s, agentclient.UsageError("--manifest-dir requires a directory")
	}
	if !explicit {
		s.selector.ManifestDir = in.dir
		if !in.dirGiven {
			s.selector.ManifestDir = in.aliasDir
			if in.intent == nil {
				s.selector.ManifestDir = manifest.DefaultDir()
			}
		}
		if command == "config validate" {
			return s, nil
		}
	}
	location, err := agentclient.ConfigLocation(in.config, in.configGiven)
	if err != nil {
		return s, err
	}
	s.location = location
	if !explicit || (command != "config validate" && command != "deploy" && command != "apply" && command != "cloudflare connect") {
		return s, nil
	}
	if _, err := s.inspect(); err != nil {
		return s, err
	}
	if in.dirGiven {
		s.selector.ManifestDir, err = filepath.Abs(in.dir)
		return s, err
	}
	links, err := agentclient.ReadProjectLinks(s.location.Value)
	if err != nil {
		return s, err
	}
	s.selector.ManifestDir = links[s.selector.Project]
	if s.selector.ManifestDir == "" {
		return s, errors.New("no manifest directory is linked for this project; use context link from its checkout")
	}
	s.linked = true
	return s, nil
}

func (s commandSelection) inspect() (agentclient.TargetDetails, error) {
	details, err := agentclient.InspectTarget(s.location, s.selector, s.envFrom)
	if err == nil && s.envFrom == "--context" {
		details.Project.From = "--context"
	}
	return details, err
}

func (s commandSelection) target(ctx context.Context) (*agentclient.Target, error) {
	return agentclient.ResolveContext(ctx, s.location.Value, s.selector)
}

func checkSelectedProject(s commandSelection, have string) error {
	if s.envFrom != "--context" {
		return nil
	}
	err := agentclient.CheckManifestProject(s.selector.ManifestDir, have, s.selector.Project)
	if err == nil {
		return nil
	}
	message := terminalSafe(err.Error())
	if s.linked {
		message += "; use context link from its checkout"
	}
	return errors.New(message)
}

// localSourceError names the directory of an explicit --context selection when its manifest directory or a file in it
// cannot be read, and adds relinking guidance for a linked directory. It keeps the access error's own text. Any other error,
// and every error of a selection without --context, is returned unchanged: a manifest's problems and Kedgr's own refusals
// already say what is wrong.
func localSourceError(s commandSelection, err error) error {
	var access *fs.PathError
	if s.envFrom != "--context" || !errors.As(err, &access) {
		return err
	}
	if s.linked {
		return fmt.Errorf("linked manifest directory %s is unavailable: %s; use context link from its checkout", terminalSafe(s.selector.ManifestDir), terminalSafe(err.Error()))
	}
	return fmt.Errorf("manifest directory %s is unavailable: %s", terminalSafe(s.selector.ManifestDir), terminalSafe(err.Error()))
}

func bindSelectionFlags(fset *flag.FlagSet, in *selectionInput, withManifestDir bool) {
	fset.Func("context", "", func(value string) error {
		in.contexts = append(in.contexts, value)
		return nil
	})
	fset.StringVar(&in.project, "project", "", "")
	fset.StringVar(&in.env, "e", "", "")
	fset.StringVar(&in.config, "config", "", "")
	if withManifestDir {
		fset.StringVar(&in.dir, "manifest-dir", "", "")
	}
}

func recordSelectionVisits(fset *flag.FlagSet, in *selectionInput) {
	fset.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "e":
			in.envGiven = true
		case "project":
			in.projectGiven = true
		case "manifest-dir":
			in.dirGiven = true
		case "config":
			in.configGiven = true
		}
	})
}
