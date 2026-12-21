package deploy

import (
	"context"
	"database/sql"
	"errors"
	"sort"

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

type secretInventoryStore interface {
	Secrets(context.Context) ([]state.SecretInfo, error)
	CloudflareSecret(context.Context, string) (state.SecretInfo, []byte, error)
	History(context.Context, string) ([]state.Release, error)
	HistoricalTemplates(context.Context) ([]string, error)
}

func (c *Controller) inventoryStore() secretInventoryStore {
	if c.secretInventory != nil {
		return c.secretInventory
	}
	if c.Store == nil {
		return nil
	}
	return c.Store
}

// redactionValues are the values no output may show: every stored secret, and the filled value of every template of every
// stored release, because a template's value is a secret as a whole. They come longest first, so a filled value is replaced
// whole before the secrets inside it are. A template whose secrets are not all stored never ran, so it adds nothing.
func (c *Controller) redactionValues(ctx context.Context) ([][]byte, error) {
	store := c.inventoryStore()
	if store == nil {
		return nil, errors.New("state unavailable")
	}
	infos, err := store.Secrets(ctx)
	if err != nil {
		return nil, err
	}
	stored := map[string][]byte{}
	var values [][]byte
	for _, info := range infos {
		_, value, e := store.CloudflareSecret(ctx, info.Name)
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
	history, err := store.History(ctx, "")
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
	templates, err := store.HistoricalTemplates(ctx)
	if err != nil {
		return nil, err
	}
	for _, template := range templates {
		addTemplate(template)
	}
	sort.SliceStable(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	return values, nil
}
