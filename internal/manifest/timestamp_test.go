package manifest

import (
	"slices"
	"strings"
	"testing"
)

// timestampFields is a manifest that writes VALUE, unquoted, where a string field takes free text.
const timestampFields = `project: demo
servers:
  edge:
    ssh: op@edge
    labels:
      since: VALUE
apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    env:
      plain:
        SINCE: VALUE
      template:
        BANNER: VALUE
    hooks:
      pre_deploy:
        - run: [echo, VALUE]
    migrations:
      version: [ver, VALUE]
      apply: [up, VALUE]
      revert: [down, "{target}", VALUE]
    roles:
      web:
        port: 8080
        command: [serve, VALUE]
        entrypoint: [run, VALUE]
        placement:
          labels:
            since: VALUE
        health:
          test: [CMD, echo, VALUE]
        logging:
          driver: json-file
          options:
            tag: VALUE
jobs:
  report:
    app: api
    role: web
    command: [report, VALUE]
backups:
  dump:
    app: api
    role: web
    command: [dump, VALUE]
    destination: store
destinations:
  store:
    type: s3
    bucket: kept
    access_key_secret: KEY
    secret_key_secret: SECRET
`

// timestampTexts reads back every VALUE of timestampFields.
func timestampTexts(m *Manifest) map[string]string {
	app := m.Apps["api"]
	web := app.Roles["web"]
	last := func(argv []string) string { return argv[len(argv)-1] }
	return map[string]string{
		"servers.labels":    m.Servers["edge"].Labels["since"],
		"env.plain":         app.Env.Plain["SINCE"],
		"env.template":      app.Env.Template["BANNER"],
		"hooks.run":         last(app.Hooks.PreDeploy[0].Run),
		"migrations.ver":    last(app.Migrations.Version),
		"migrations.apply":  last(app.Migrations.Apply),
		"migrations.revert": last(app.Migrations.Revert),
		"command":           last(web.Command),
		"entrypoint":        last(web.Entrypoint),
		"placement.labels":  web.Placement.Labels["since"],
		"health.test":       last(web.Health.Test),
		"logging.options":   web.Logging.Options["tag"],
		"jobs.command":      last(m.Jobs["report"].Command),
		"backups.command":   last(m.Backups["dump"].Command),
	}
}

// An unquoted date or time in a string field arrives as it is written.
func TestAnUnquotedTimestampStaysAsWritten(t *testing.T) {
	for _, value := range []string{
		"2026-01-01",
		"2026-1-2",
		"2026-01-01T00:00:00Z",
		"2026-01-01T10:20:30+02:00",
		"2026-01-01t10:20:30.500Z",
	} {
		t.Run(value, func(t *testing.T) {
			m, err := Load(writeFiles(t, map[string]string{"kedgr.yml": strings.ReplaceAll(timestampFields, "VALUE", value)}), "prod")
			if err != nil {
				t.Fatal(err)
			}
			for field, got := range timestampTexts(m) {
				if got != value {
					t.Errorf("%s: %q, want %q", field, got, value)
				}
			}
		})
	}
}

// The overlay's values arrive as written too: a key it replaces, a key it adds and a list it replaces. A label value takes no
// space, so the form with one is only in the fields that do.
func TestAnUnquotedTimestampOfAnOverlayStaysAsWritten(t *testing.T) {
	const at = "2026-01-02 10:20:30"
	m, err := Load(writeFiles(t, map[string]string{
		"kedgr.yml": strings.ReplaceAll(timestampFields, "VALUE", "base"),
		"kedgr.prod.yml": `servers:
  edge:
    labels:
      since: 2026-01-02
apps:
  api:
    env:
      plain:
        SINCE: ` + at + `
        ADDED: ` + at + `
    roles:
      web:
        command: [serve, ` + at + `]
`,
	}), "prod")
	if err != nil {
		t.Fatal(err)
	}
	app := m.Apps["api"]
	got := []string{m.Servers["edge"].Labels["since"], app.Env.Plain["SINCE"], app.Env.Plain["ADDED"], app.Roles["web"].Command[1]}
	if want := []string{"2026-01-02", at, at, at}; !slices.Equal(got, want) {
		t.Errorf("values %q, want %q", got, want)
	}
}

// Fields with a grammar of their own that a date satisfies.
func TestAnUnquotedDateInAFieldWithAGrammar(t *testing.T) {
	m, err := Load(writeFiles(t, map[string]string{"kedgr.yml": `project: 2026-01-01
apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    roles:
      web:
        user: 2026-01-01
backups:
  dump:
    app: api
    role: web
    command: [dump]
    destination: store
    prefix: 2026-01-01
destinations:
  store:
    type: s3
    region: 2026-01-01
    bucket: 2026-01-01
    access_key_secret: KEY
    secret_key_secret: SECRET
`}), "prod")
	if err != nil {
		t.Fatal(err)
	}
	store := m.Destinations["store"]
	for field, got := range map[string]string{"project": m.Project, "user": m.Apps["api"].Roles["web"].User, "prefix": m.Backups["dump"].Prefix, "region": store.Region, "bucket": store.Bucket} {
		if got != "2026-01-01" {
			t.Errorf("%s: %q, want 2026-01-01", field, got)
		}
	}
}
