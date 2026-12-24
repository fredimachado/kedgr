package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/logs"
	"kedgr/internal/manifest"
	"kedgr/internal/redact"
)

// managedLogServices reads the services of the cluster, and managedLogContainers each container on the server that runs it.
type managedLogServices interface {
	InspectService(context.Context, string) (engine.ServiceSnapshot, error)
}

type managedLogContainers interface {
	ContainerEnv(context.Context, string) ([]string, error)
}

func managedLogSecrets(ctx context.Context, d *deploy.Controller, services managedLogServices, containers managedLogContainers, app api.App, ids []logs.Identity) ([]string, error) {
	if d == nil || d.Store == nil || (app.Ref.Kind != "swarm" && app.Ref.Kind != "image") {
		return nil, nil
	}
	bindings, err := d.Store.Bindings(ctx, "")
	if err != nil {
		return nil, err
	}
	var bindingApp string
	if app.Ref.Kind == "image" {
		roles := map[string]bool{}
		for _, b := range bindings {
			if b.App == app.Ref.Name {
				live, err := services.InspectService(ctx, b.Name)
				if err != nil || live.ID != b.ServiceID {
					return nil, errors.New("managed identity mismatch")
				}
				roles[b.Role] = true
			}
		}
		if len(roles) == 0 {
			return nil, errors.New("managed identity unavailable")
		}
		for _, id := range ids {
			if !roles[id.Role] {
				return nil, errors.New("managed role unavailable")
			}
		}
		bindingApp = app.Ref.Name
	} else {
		live, err := services.InspectService(ctx, app.Ref.Name)
		if err != nil {
			return nil, err
		}
		for _, b := range bindings {
			if b.Name == app.Ref.Name || b.ServiceID == live.ID {
				if b.Name != app.Ref.Name || b.ServiceID != live.ID {
					return nil, errors.New("managed identity mismatch")
				}
				bindingApp = b.App
				break
			}
		}
		if bindingApp == "" {
			var spec struct{ Labels map[string]string }
			if json.Unmarshal(live.Spec, &spec) != nil {
				return nil, errors.New("service identity unavailable")
			}
			if spec.Labels["kedgr.environment"] != "" || spec.Labels["kedgr.app"] != "" {
				return nil, errors.New("unbound managed service")
			}
			return nil, nil
		}
	}
	active, err := d.Store.Active(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("managed operation unavailable")
	}
	if err == nil && active.App == bindingApp {
		return nil, errors.New("managed operation in progress")
	}
	history, err := d.Store.History(ctx, bindingApp)
	if err != nil || len(history) == 0 {
		return nil, errors.New("managed configuration unavailable")
	}
	// secretNames are the secrets the releases read; variables are the containers' names that take their values.
	secretNames := map[string]bool{}
	variables := map[string]bool{}
	for _, release := range history {
		m, err := manifest.DecodeRelease(release.Manifest, bindingApp == manifest.ConnectorAppName)
		if err != nil {
			return nil, errors.New("managed configuration unavailable")
		}
		a, ok := m.Apps[bindingApp]
		if !ok {
			return nil, errors.New("managed configuration unavailable")
		}
		for _, name := range a.Env.SecretNames() {
			secretNames[name] = true
		}
		for _, name := range a.Env.SensitiveVars() {
			variables[name] = true
		}
	}
	historicalNames, err := d.Store.HistoricalSecretNames(ctx, bindingApp)
	if err != nil {
		return nil, errors.New("managed configuration unavailable")
	}
	for _, name := range historicalNames {
		secretNames[name] = true
	}
	historicalVars, err := d.Store.HistoricalSensitiveVars(ctx, bindingApp)
	if err != nil {
		return nil, errors.New("managed configuration unavailable")
	}
	for _, name := range historicalVars {
		variables[name] = true
	}
	var values []string
	add := func(value string) error {
		if value == "" {
			return nil
		}
		if strings.ContainsAny(value, "\r\n") {
			return errors.New("unsupported multiline secret")
		}
		values = append(values, value)
		return nil
	}
	for name := range secretNames {
		_, value, err := d.Store.CloudflareSecret(ctx, name)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("secret unavailable")
		}
		if err == nil {
			if err = add(string(value)); err != nil {
				return nil, err
			}
		}
	}
	for _, id := range ids {
		env, err := containers.ContainerEnv(ctx, id.ContainerID)
		if err != nil {
			return nil, errors.New("container configuration unavailable")
		}
		if len(secretNames) > 0 && env == nil {
			return nil, errors.New("container configuration unavailable")
		}
		for _, v := range env {
			name, value, ok := strings.Cut(v, "=")
			if ok && variables[name] {
				if err = add(value); err != nil {
					return nil, err
				}
			}
		}
	}
	return values, nil
}

const logSecretMarker = "[REDACTED]"

// minSecretRest is the shortest rest of a secret that is hidden at the start of a first line. An ordinary line can start
// with the last few characters of some secret, such as a "2", and must stay as it is. So up to 7 last characters of a
// secret can show, in the rare case that Docker split a line there and the read starts at the second piece.
const minSecretRest = 8

// newLogMatcher builds the matcher for the secrets of one request, whose lines all go through it.
func newLogMatcher(secrets []string) *redact.Matcher {
	values := make([][]byte, len(secrets))
	for i, s := range secrets {
		values[i] = []byte(s)
	}
	return redact.New(values)
}

// redactLogs hides the secrets in rows and keeps those whose redacted message matches re, so a filter cannot find a secret.
func redactLogs(rows []logs.Record, matcher *redact.Matcher, re *regexp.Regexp) []logs.Record {
	out := make([]logs.Record, 0, len(rows))
	for _, r := range rows {
		message := []byte(r.Message)
		if r.Truncated {
			message = []byte(strings.TrimSuffix(r.Message, logs.TruncationMarker))
		}
		var rest []redact.Span
		if r.First {
			if end := matcher.CutStart(message); end >= minSecretRest {
				rest = append(rest, redact.Span{End: end})
			}
		}
		if r.Truncated {
			r.Message = string(matcher.ReplaceCut(message, logSecretMarker, rest...)) + logs.TruncationMarker
		} else {
			r.Message = string(matcher.Replace(message, logSecretMarker, rest...))
		}
		if re == nil || re.MatchString(r.Message) {
			out = append(out, r)
		}
	}
	return out
}
