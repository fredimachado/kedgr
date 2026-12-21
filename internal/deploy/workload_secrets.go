package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"unicode/utf8"

	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// workloadSecret reads the value of a secret that an app's variables use, from env.secret or from a template. A secret that
// is not stored, or that holds a registry password or managed Cloudflare credential, returns a typed public reason naming it.
// Any other failure of the store, such as an I/O error or a value sealed with another key, is a plain error: it is not a missing secret.
func (c *Controller) workloadSecret(ctx context.Context, name string) ([]byte, error) {
	if c.Store == nil {
		return nil, errors.New("workload secret unavailable")
	}
	info, value, err := c.Store.Secret(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, reason.MissingSecret(name)
	}
	var cf state.CloudflareSecretError
	if errors.As(err, &cf) {
		return nil, reason.ManagedCredential(name)
	}
	if err != nil {
		return nil, errors.New("workload secret unavailable")
	}
	if info.Registry != "" {
		return nil, reason.RegistryPassword(name)
	}
	return value, nil
}

// resolveEnv is the variables an app's containers get: the one place that fills in an app's env. A secret it cannot get is
// the typed refusal workloadSecret gives; anything else is a plain error.
func (c *Controller) resolveEnv(ctx context.Context, env manifest.Env) ([]manifest.EnvVar, error) {
	vars, err := env.Resolve(func(name string) ([]byte, error) { return c.workloadSecret(ctx, name) })
	if r, ok := reason.From(err); ok {
		return nil, r
	}
	return vars, err
}

// redactionValues are the values no output may show: every stored secret, and the filled value of every template of every
// stored release, because a template's value is a secret as a whole. They come longest first, so a filled value is replaced
// whole before the secrets inside it are. A template whose secrets are not all stored never ran, so it adds nothing.
func (c *Controller) redactionValues(ctx context.Context) ([][]byte, error) {
	infos, err := c.Store.Secrets(ctx)
	if err != nil {
		return nil, err
	}
	stored := map[string][]byte{}
	var values [][]byte
	for _, info := range infos {
		_, value, e := c.Store.CloudflareSecret(ctx, info.Name)
		if e != nil {
			return nil, e
		}
		stored[info.Name] = value
		values = append(values, value)
	}
	get := func(name string) ([]byte, error) {
		if v, ok := stored[name]; ok {
			return v, nil
		}
		return nil, errors.New("not stored")
	}
	history, err := c.Store.History(ctx, "")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	addTemplate := func(template string) {
		if seen[template] {
			return
		}
		seen[template] = true
		vars, err := manifest.Env{Template: map[string]string{"VALUE": template}}.Resolve(get)
		if err == nil && len(vars) == 1 {
			values = append(values, []byte(vars[0].Value))
		}
	}
	for _, release := range history {
		m, e := manifest.DecodeRelease(release.Manifest, release.App == manifest.ConnectorAppName)
		if e != nil {
			// A release that cannot be read was never deployed with a template, and the stored secrets are redacted anyway.
			continue
		}
		for _, app := range m.Apps {
			for _, template := range app.Env.Template {
				addTemplate(template)
			}
		}
	}
	templates, err := c.Store.HistoricalTemplates(ctx)
	if err != nil {
		return nil, err
	}
	for _, template := range templates {
		addTemplate(template)
	}
	return expandRedactionValues(values), nil
}

// expandRedactionValues augments each raw secret value with its JSON-escaped (both default
// json.Marshal and non-HTML-escaped) and Go-quoted forms, stripped of surrounding quotes,
// deduplicated and ordered longest-first so longer forms are replaced before shorter ones
// contained in them.
func expandRedactionValues(values [][]byte) [][]byte {
	seen := make(map[string]bool, len(values)*2)
	out := make([][]byte, 0, len(values)*2)
	add := func(b []byte) {
		if len(b) == 0 {
			return
		}
		k := string(b)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, b)
	}
	for _, v := range values {
		if len(v) == 0 {
			continue
		}
		add(v)
		s := string(v)
		if utf8.Valid(v) {
			if jm, err := json.Marshal(s); err == nil && len(jm) >= 2 {
				add(jm[1 : len(jm)-1])
			}
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(s); err == nil {
				raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
				if len(raw) >= 2 {
					add(raw[1 : len(raw)-1])
				}
			}
		}
		if q := strconv.Quote(s); len(q) >= 2 {
			add([]byte(q[1 : len(q)-1]))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}
