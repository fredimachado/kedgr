package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// composeOperandFixture is a controller whose Compose app gives its variable TOKEN the stored secret value. Its Compose
// prints service for the service web, with ${TOKEN} filled in from the .env the agent staged and each $ of the value
// doubled, as `compose config` prints it (v5.5.1).
func composeOperandFixture(t *testing.T, value, service string) (*Controller, manifest.Manifest) {
	t.Helper()
	return composeSecretFixture(t, value, `{"services":{"web":`+service+`}}`, newComposeDocker())
}

// composeSecretFixture is composeOperandFixture for a whole configuration on docker.
func composeSecretFixture(t *testing.T, value, config string, docker *composeDocker) (*Controller, manifest.Manifest) {
	t.Helper()
	runner := &fakeCompose{hashes: "web hash-0000000000000001\n", configIn: filledConfig(t, config)}
	c, s := composeController(t, runner, docker)
	m := composeApp(false)
	giveToken(t, s, m, value)
	return c, m
}

// filledConfig answers a fakeCompose's `config` with config, ${TOKEN} filled in as composeOperandFixture says.
func filledConfig(t *testing.T, config string) func(dir string) string {
	line := regexp.MustCompile(`(?m)^TOKEN='(.*)'$`)
	return func(dir string) string {
		env, err := os.ReadFile(filepath.Join(dir, ".env"))
		found := line.FindSubmatch(env)
		if err != nil || found == nil {
			t.Errorf("no TOKEN in the staged .env: %v", err)
			return "{}"
		}
		return strings.ReplaceAll(config, "${TOKEN}", strings.ReplaceAll(string(found[1]), "$", "$$"))
	}
}

// giveToken stores value as the secret TOKEN and gives it to the app db of m as a variable.
func giveToken(t *testing.T, s *state.Store, m manifest.Manifest, value string) {
	t.Helper()
	putSecret(t, s, "TOKEN", value)
	app := m.Apps["db"]
	app.Env = manifest.Env{Secret: []manifest.SecretVar{{Var: "TOKEN", Secret: "TOKEN"}}}
	m.Apps["db"] = app
}

// TestComposeBlockersHideInterpolatedSecrets: a host path or a container name that holds a secret of the app is replaced
// whole in everything a refused deploy shows, whatever Compose made of the secret, and the refusal stays the same.
func TestComposeBlockersHideInterpolatedSecrets(t *testing.T) {
	const (
		canary          = "S3cr"
		hiddenPath      = "service web mounts host path (path not shown); deploy it with an admin token"
		hiddenContainer = "service web shares container (path not shown); deploy it with an admin token"
	)
	for _, tc := range []struct {
		name, secret, service string
		want                  []string
	}{
		{"bind source", "S3cr3t", `{"volumes":[{"type":"bind","source":"/srv/${TOKEN}/data","target":"/data"}]}`, []string{hiddenPath}},
		{"two bind sources", "S3cr3t", `{"volumes":[{"type":"bind","source":"/srv/${TOKEN}/a","target":"/a"},{"type":"bind","source":"/srv/${TOKEN}/b","target":"/b"}]}`, []string{hiddenPath, hiddenPath}},
		{"dollar", "S3cr$3t", `{"volumes":[{"type":"bind","source":"/srv/${TOKEN}","target":"/data"}]}`, []string{hiddenPath}},
		// Compose joins a relative source to the project directory and a source in ~ to the home directory, and cleans both.
		{"cleaned double slash", "S3cr//3t", `{"volumes":[{"type":"bind","source":"/srv/S3cr/3t","target":"/data"}]}`, []string{hiddenPath}},
		{"cleaned parent inside", "x/../S3cr", `{"volumes":[{"type":"bind","source":"/srv/S3cr","target":"/data"}]}`, []string{hiddenPath}},
		{"cleaned leading parent", "../S3cr", `{"volumes":[{"type":"bind","source":"/S3cr","target":"/data"}]}`, []string{hiddenPath}},
		{"home directory", "~/S3cr", `{"volumes":[{"type":"bind","source":"/home/run/S3cr","target":"/data"}]}`, []string{hiddenPath}},
		// "/srv/${TOKEN}:/data" in the short syntax: the secret's own colon ends the source.
		{"cut at a colon", "S3cr:/3t", `{"volumes":[{"type":"bind","source":"/srv/S3cr","target":"/3t"}]}`, []string{hiddenPath}},
		// "${TOKEN}" as a whole mount in the short syntax: the mode becomes read_only, the target is cleaned, and so is a
		// relative source.
		{"whole mount with a mode", "/srv/S3cr:/data:ro", `{"volumes":[{"type":"bind","source":"/srv/S3cr","target":"/data","read_only":true}]}`, []string{hiddenPath}},
		{"whole mount with a mode and an unclean target", "/srv/S3cr:/data/:ro", `{"volumes":[{"type":"bind","source":"/srv/S3cr","target":"/data","read_only":true}]}`, []string{hiddenPath}},
		{"whole mount with a mode and an unclean source", "/srv//S3cr:/data:ro", `{"volumes":[{"type":"bind","source":"/srv//S3cr","target":"/data","read_only":true}]}`, []string{hiddenPath}},
		{"whole mount with a relative source", "../S3cr/:/data", `{"volumes":[{"type":"bind","source":"/opt/S3cr","target":"/data"}]}`, []string{hiddenPath}},
		{"network_mode container", "S3cr3t", `{"network_mode":"container:db-${TOKEN}"}`, []string{hiddenContainer}},
		{"volumes_from container", "S3cr3t", `{"volumes_from":["container:${TOKEN}:ro"]}`, []string{hiddenContainer}},
		{"container cut at a colon", "S3cr:3t", `{"pid":"container:${TOKEN}"}`, []string{hiddenContainer}},
		{"no secret in the operands", "S3cr3t", `{"pid":"container:data-store","volumes":[{"type":"bind","source":"/srv/data","target":"/data"}]}`, []string{
			"service web shares container data-store; deploy it with an admin token",
			"service web mounts host path /srv/data; deploy it with an admin token",
		}},
		{"path like the start of a URL secret", "postgres://user:S3cr@host/db", `{"volumes":[{"type":"bind","source":"/srv/postgres","target":"/data"}]}`, []string{
			"service web mounts host path /srv/postgres; deploy it with an admin token",
		}},
		{"secret in the target only", "S3cr3t", `{"volumes":[{"type":"bind","source":"/srv/data","target":"/${TOKEN}"}]}`, []string{
			"service web mounts host path /srv/data; deploy it with an admin token",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, m := composeOperandFixture(t, tc.secret, tc.service)
			var log bytes.Buffer
			c.Log = slog.New(slog.NewJSONHandler(&log, nil))
			ctx := context.Background()
			dry := composeReq("operand-plan", composeFileOne, m)
			dry.DryRun = true
			plan, err := c.Plan(ctx, Actor{ID: "ci"}, dry)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(plan.Compose.Blockers, tc.want) {
				t.Errorf("plan blockers %q, want %q", plan.Compose.Blockers, tc.want)
			}
			op, _, err := admit(t, c, ctx, Actor{ID: "ci"}, composeReq("operand-deploy", composeFileOne, m))
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if got.State != "failed" || got.Err != tc.want[0] {
				t.Errorf("deploy %s: %q, want %q", got.State, got.Err, tc.want[0])
			}
			events, err := c.Store.EventsAfter(ctx, op.ID, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			var blocked []string
			for _, e := range events {
				if e.Kind == "blocked" {
					blocked = append(blocked, string(e.Data))
				}
			}
			var wantBlocked []string
			for _, text := range tc.want {
				wantBlocked = append(wantBlocked, string(reasonTextEvent(text)))
			}
			if !slices.Equal(blocked, wantBlocked) {
				t.Errorf("blocked events %q, want %q", blocked, wantBlocked)
			}
			for where, v := range map[string]any{"plan": plan, "events": events, "operation": got} {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(b, []byte(canary)) {
					t.Errorf("the %s shows the secret: %s", where, b)
				}
			}
			if strings.Contains(log.String(), canary) {
				t.Errorf("the agent log shows the secret: %s", log.String())
			}
		})
	}
}

// TestComposeBlockersHideOperandsWhenSecretsAreUnread: with no secret to compare with, no operand is known to be safe. The
// deploy is refused for the same reason as before.
func TestComposeBlockersHideOperandsWhenSecretsAreUnread(t *testing.T) {
	c, m := composeOperandFixture(t, "S3cr3t", `{"volumes":[{"type":"bind","source":"/srv/data","target":"/data"}]}`)
	c.secretInventory = failingSecretInventory{err: errors.New("secret inventory unavailable")}
	req := composeReq("operand-unread", composeFileOne, m)
	req.DryRun = true
	plan, err := c.Plan(context.Background(), Actor{ID: "ci"}, req)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"service web mounts host path (path not shown); deploy it with an admin token"}; !slices.Equal(plan.Compose.Blockers, want) {
		t.Fatalf("blockers %q, want %q", plan.Compose.Blockers, want)
	}
}

// TestHoldsComposeSecretIgnoresEmptyForms: an empty secret, and one that Compose cleans to nothing, are in no value.
func TestHoldsComposeSecretIgnoresEmptyForms(t *testing.T) {
	if holdsComposeSecret("/srv/data", "/srv/data:/data", [][]byte{nil, []byte("~/"), []byte("x/..")}) {
		t.Fatal("a path that holds no secret was reported")
	}
}
