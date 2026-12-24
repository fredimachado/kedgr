package manifest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// placementBase is a valid manifest with two servers, a and b, and no placement. A test adds its own apps and ingress.
const placementBase = `project: demo
network: demo
servers:
  a:
    ssh: ops@10.0.0.5
    address: 10.0.0.5
    agent: true
  b:
    ssh: ops@10.0.0.6
    address: 10.0.0.6
`

// decodePlacement decodes placementBase followed by body, which holds apps and, when it needs one, ingress.
func decodePlacement(t *testing.T, body string) (*Manifest, error) {
	t.Helper()
	return decodeDoc(yamlDoc(t, placementBase+body))
}

func mustPlacement(t *testing.T, body string) *Manifest {
	t.Helper()
	m, err := decodePlacement(t, body)
	if err != nil {
		t.Fatalf("the manifest is refused: %v", err)
	}
	return m
}

// placementShape is one manifest body of TestPlacementShapes and the one problem it has, at path, whose message is path,
// ": " and text. An empty path is a valid body.
type placementShape struct {
	name, body, path, text string
}

// imageApp is an image app api with role web, whose app block adds app and whose role block adds role. Each line of app
// and role is indented as a key of the app or of the role.
func imageApp(app, role string) string {
	return "apps:\n  api:\n    kind: image\n    image: ghcr.io/acme/api\n" + indent(app, "    ") +
		"    roles:\n      web:\n" + indent(role, "        ") + "        command: [\"serve\"]\n"
}

// composeApp is a Compose app db whose app block adds app.
func composeApp(app string) string {
	return "apps:\n  db:\n    kind: compose\n    file: db.yml\n" + indent(app, "    ")
}

// connector is image app api and a Cloudflare ingress whose block adds placement, indented as its key.
func connector(placement string) string {
	return imageApp("", "") + "ingress:\n  cloudflare:\n    account_id: abc\n    api_token_secret: CF_TOKEN\n" +
		"    image: cloudflare/cloudflared:2026.11.0\n" + indent(placement, "    ")
}

// indent is block with prefix before each line, and a line break after each; an empty block is empty.
func indent(block, prefix string) string {
	if block == "" {
		return ""
	}
	return prefix + strings.ReplaceAll(block, "\n", "\n"+prefix) + "\n"
}

// checkShapes checks each shape: a valid body decodes, and any other gives exactly its problem.
func checkShapes(t *testing.T, shapes []placementShape) {
	t.Helper()
	for _, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			_, err := decodePlacement(t, s.body)
			if s.path == "" {
				if err != nil {
					t.Fatalf("the manifest is refused: %v", err)
				}
				return
			}
			var ps Problems
			if !errors.As(err, &ps) {
				t.Fatalf("err = %v, want the problem %s: %s", err, s.path, s.text)
			}
			want := Problem{Path: s.path, Message: s.path + ": " + s.text}
			if len(ps) != 1 || ps[0].Path != want.Path || ps[0].Message != want.Message {
				t.Errorf("problems %#v, want only %#v", ps, want)
			}
		})
	}
}

// Placement sets exactly one of server and labels, wherever it is written. The connector's every_server takes labels or
// nothing.
func TestPlacementShapes(t *testing.T) {
	const exactlyOne = "set exactly one of server and labels"
	checkShapes(t, []placementShape{
		{name: "app server", body: imageApp("placement:\n  server: a", "")},
		{name: "app labels", body: imageApp("placement:\n  labels:\n    tier: web", "")},
		{name: "role server", body: imageApp("", "placement:\n  server: b")},
		{name: "compose server", body: composeApp("placement:\n  server: a")},
		{name: "connector server", body: connector("placement:\n  server: a")},
		{name: "connector labels", body: connector("placement:\n  labels:\n    tier: edge")},
		{name: "connector every server", body: connector("placement:\n  every_server: true")},
		{name: "connector every labelled server", body: connector("placement:\n  every_server: true\n  labels:\n    tier: edge")},
		{"app both", imageApp("placement:\n  server: a\n  labels:\n    tier: web", ""), "apps.api.placement", exactlyOne},
		{"app neither", imageApp("placement: {}", ""), "apps.api.placement", exactlyOne},
		{"app empty labels", imageApp("placement:\n  labels: {}", ""), "apps.api.placement", exactlyOne},
		{"role both", imageApp("", "placement:\n  server: a\n  labels:\n    tier: web"), "apps.api.roles.web.placement", exactlyOne},
		{"role neither", imageApp("", "placement: {}"), "apps.api.roles.web.placement", exactlyOne},
		{"compose neither", composeApp("placement: {}"), "apps.db.placement", exactlyOne},
		{"connector both", connector("placement:\n  server: a\n  labels:\n    tier: edge"), "ingress.cloudflare.placement", exactlyOne},
		{"connector neither", connector("placement: {}"), "ingress.cloudflare.placement", exactlyOne},
		{"connector every server on one", connector("placement:\n  every_server: true\n  server: a"), "ingress.cloudflare.placement", "every_server takes labels, not server"},
		// A key that is written counts, whatever its value.
		{"app server and empty labels", imageApp("placement:\n  server: a\n  labels: {}", ""), "apps.api.placement", exactlyOne},
		{"app empty server and labels", imageApp("placement:\n  server: \"\"\n  labels:\n    tier: web", ""), "apps.api.placement", exactlyOne},
		{"role server and empty labels", imageApp("", "placement:\n  server: b\n  labels: {}"), "apps.api.roles.web.placement", exactlyOne},
		{"role empty server and labels", imageApp("", "placement:\n  server: \"\"\n  labels:\n    tier: web"), "apps.api.roles.web.placement", exactlyOne},
		{"connector server and empty labels", connector("placement:\n  server: a\n  labels: {}"), "ingress.cloudflare.placement", exactlyOne},
		{"connector empty server and labels", connector("placement:\n  server: \"\"\n  labels:\n    tier: edge"), "ingress.cloudflare.placement", exactlyOne},
		{"connector every server on an empty one", connector("placement:\n  every_server: true\n  server: \"\""), "ingress.cloudflare.placement", "every_server takes labels, not server"},
	})
}

// PlacementNulls finds a server or labels written as null in each placement of a manifest sent in a request body.
func TestPlacementNullsInARequestBody(t *testing.T) {
	body := `{"apps":{"api":{"placement":{"server":"a","labels":null},"roles":{"web":{"placement":{"server":null,"labels":{"t":"x"}}},` +
		`"worker":{"placement":{"server":"b"}}}},"db":{"placement":{"server":"a"}}},` +
		`"ingress":{"cloudflare":{"placement":{"every_server":true,"server":null}}}}`
	var got []string
	for _, p := range PlacementNulls([]byte(body)) {
		got = append(got, p.Message)
	}
	want := []string{
		"apps.api.placement.labels: a placement selector is null; write it with a value or leave it out",
		"apps.api.roles.web.placement.server: a placement selector is null; write it with a value or leave it out",
		"ingress.cloudflare.placement.server: a placement selector is null; write it with a value or leave it out",
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems %q, want %q", got, want)
	}
	if ps := PlacementNulls([]byte(`{"apps":{"api":{"placement":null,"roles":{"web":{}}}}}`)); len(ps) != 0 {
		t.Errorf("a null placement block is an absent one: %v", ps)
	}
}

func TestPlacementNullsFindsEveryServer(t *testing.T) {
	const wantSuffix = ": a placement selector is null; write it with a value or leave it out"
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{
			name: "app level",
			body: `{"apps":{"api":{"placement":{"every_server":null,"labels":{"tier":"api"}},"roles":{"web":{}}}}}`,
			want: []string{"apps.api.placement.every_server" + wantSuffix},
		},
		{
			name: "role level",
			body: `{"apps":{"api":{"roles":{"web":{"placement":{"every_server":null,"labels":{"tier":"api"}}}}}}}`,
			want: []string{"apps.api.roles.web.placement.every_server" + wantSuffix},
		},
		{
			name: "connector unchanged",
			body: `{"ingress":{"cloudflare":{"placement":{"every_server":null,"labels":{"tier":"edge"}}}}}`,
			want: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, p := range PlacementNulls([]byte(tc.body)) {
				got = append(got, p.Message)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("problems %q, want %q", got, tc.want)
			}
		})
	}
}

// A placement's server is a key of servers, and with no servers there is none to name.
func TestPlacementNamesAServer(t *testing.T) {
	const oneOfServers = "must be one of the servers keys"
	checkShapes(t, []placementShape{
		{"app", imageApp("placement:\n  server: c", ""), "apps.api.placement.server", oneOfServers},
		{"role", imageApp("", "placement:\n  server: c"), "apps.api.roles.web.placement.server", oneOfServers},
		{"compose", composeApp("placement:\n  server: c"), "apps.db.placement.server", oneOfServers},
		{"empty", imageApp("placement:\n  server: \"\"", ""), "apps.api.placement.server", oneOfServers},
		{"connector", connector("placement:\n  server: c"), "ingress.cloudflare.placement.server", oneOfServers},
	})
	m := "project: demo\nnetwork: demo\n" + imageApp("placement:\n  server: a", "")
	_, err := decodeDoc(yamlDoc(t, m))
	var ps Problems
	want := Problem{Path: "apps.api.placement.server", Message: "apps.api.placement.server: " + oneOfServers}
	if !errors.As(err, &ps) || len(ps) != 1 || ps[0] != want {
		t.Errorf("a manifest without servers: %v, want only %#v", err, want)
	}
}

func TestRoleWhereResolves(t *testing.T) {
	m := mustPlacement(t, `apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    placement:
      server: a
    roles:
      web:
        placement:
          labels:
            tier: web
      worker: {}
      pinned:
        placement:
          server: b
  plain:
    kind: image
    image: ghcr.io/acme/plain
    roles:
      main:
        volumes: ["cache:/cache"]
        placement:
          server: a
      side: {}
  db:
    kind: compose
    file: db.yml
    placement:
      server: b
ingress:
  cloudflare:
    account_id: abc
    api_token_secret: CF_TOKEN
    image: cloudflare/cloudflared:2026.11.0
    placement:
      labels:
        tier: edge
      every_server: true
`)
	for _, c := range []struct {
		app, role string
		want      Where
	}{
		{"api", "web", OnLabels{Labels: labelsOf(map[string]string{"tier": "web"})}},
		{"api", "worker", OnServer{Server: "a"}},
		{"api", "pinned", OnServer{Server: "b"}},
		{"plain", "main", OnServer{Server: "a"}},
		{"plain", "side", Anywhere{}},
		{"db", "", OnServer{Server: "b"}},
		{"db", "postgres", OnServer{Server: "b"}},
	} {
		if got := m.RoleWhere(c.app, c.role); !SameWhere(got, c.want) {
			t.Errorf("RoleWhere(%s, %s) = %#v, want %#v", c.app, c.role, got, c.want)
		}
	}
	if got, want := m.ConnectorWhere(), (EveryServer{Labels: labelsOf(map[string]string{"tier": "edge"})}); !SameWhere(got, want) {
		t.Errorf("ConnectorWhere() = %#v, want %#v", got, want)
	}
	if got, ok := m.VolumeWhere("cache"); !ok || !SameWhere(got, OnServer{Server: "a"}) {
		t.Errorf("VolumeWhere(cache) = %#v, %v; want OnServer a", got, ok)
	}
	if got, ok := m.VolumeWhere("other"); ok {
		t.Errorf("VolumeWhere(other) = %#v, true; no role mounts it", got)
	}

	bare := mustPlacement(t, `apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    roles:
      web: {}
`)
	if got := bare.ConnectorWhere(); !SameWhere(got, Anywhere{}) {
		t.Errorf("ConnectorWhere() without ingress = %#v, want Anywhere", got)
	}
	if got := bare.RoleWhere("api", "web"); !SameWhere(got, Anywhere{}) {
		t.Errorf("RoleWhere without placement = %#v, want Anywhere", got)
	}
}

func TestSameWhere(t *testing.T) {
	ab := labelsOf(map[string]string{"a": "1", "b": "2"})
	ac := labelsOf(map[string]string{"a": "1", "c": "2"})
	for _, c := range []struct {
		a, b Where
		same bool
	}{
		{Anywhere{}, Anywhere{}, true},
		{OnServer{"a"}, OnServer{"a"}, true},
		{OnServer{"a"}, OnServer{"b"}, false},
		{OnLabels{ab}, OnLabels{labelsOf(map[string]string{"b": "2", "a": "1"})}, true},
		{OnLabels{ab}, OnLabels{ac}, false},
		{OnLabels{ab}, EveryServer{ab}, false},
		{EveryServer{}, EveryServer{}, true},
		{Anywhere{}, OnLabels{ab}, false},
		{OnLabels{ab}, Anywhere{}, false},
	} {
		if got := SameWhere(c.a, c.b); got != c.same {
			t.Errorf("SameWhere(%#v, %#v) = %v", c.a, c.b, got)
		}
	}
}

func TestLabelsAreSortedAndReserved(t *testing.T) {
	m := mustPlacement(t, `apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    placement:
      labels: {b: "1", a: "2"}
    roles:
      web: {}
`)
	w, ok := m.RoleWhere("api", "web").(OnLabels)
	if !ok {
		t.Fatalf("RoleWhere = %#v, want OnLabels", m.RoleWhere("api", "web"))
	}
	if got, want := w.Labels.Pairs(), []LabelPair{{"a", "2"}, {"b", "1"}}; !slices.Equal(got, want) {
		t.Errorf("Pairs() = %v, want %v", got, want)
	}
	checkShapes(t, []placementShape{{"kedgr.server", imageApp("placement:\n  labels:\n    kedgr.server: a", ""),
		"apps.api.placement.labels", "label keys starting with kedgr. are reserved"}})
}

// A Compose app runs on one server: its placement takes server only, and its roles take none.
func TestComposePlacementTakesAServer(t *testing.T) {
	const oneServer = "a Compose app runs on one server; use placement.server"
	checkShapes(t, []placementShape{
		{"labels", composeApp("placement:\n  labels:\n    tier: db"), "apps.db.placement.labels", oneServer},
		{"labels and server", composeApp("placement:\n  server: a\n  labels:\n    tier: db"), "apps.db.placement.labels", oneServer},
		{"empty labels and server", composeApp("placement:\n  server: a\n  labels: {}"), "apps.db.placement.labels", oneServer},
		{"reserved labels", composeApp("placement:\n  labels:\n    kedgr.server: a"), "apps.db.placement.labels", oneServer},
		{"role", composeApp("placement:\n  server: a\nroles:\n  postgres:\n    placement:\n      server: a"), "apps.db.roles.postgres.placement", oneServer},
	})
}

// With several servers, data is pinned: a Compose app, and an image role that mounts a volume, must resolve to one server.
// With one server there is nowhere else for it to be.
func TestDataNamesOneServer(t *testing.T) {
	const appData = "an app with data must name its server in a cluster of several servers"
	volume := "volumes: [\"data:/data\"]"
	checkShapes(t, []placementShape{
		{name: "compose on a server", body: composeApp("placement:\n  server: a")},
		{name: "volume role on the app's server", body: imageApp("placement:\n  server: a", volume)},
		{name: "volume role on its own server", body: imageApp("placement:\n  labels:\n    tier: web", volume+"\nplacement:\n  server: b")},
		{name: "role without volumes", body: imageApp("", "")},
		{"compose anywhere", composeApp(""), "apps.db.placement", appData},
		{"volume role anywhere", imageApp("", volume), "apps.api.roles.web.placement", appData},
		{"volume role on labels", imageApp("placement:\n  labels:\n    tier: web", volume), "apps.api.roles.web.placement", appData},
		{"volume role on its own labels", imageApp("", volume+"\nplacement:\n  labels:\n    tier: web"), "apps.api.roles.web.placement", appData},
		// One mistake is reported once: a placement that is itself wrong is not also reported for its data.
		{"volume role with an empty placement", imageApp("", volume+"\nplacement: {}"), "apps.api.roles.web.placement", "set exactly one of server and labels"},
		{"volume role under an empty app placement", imageApp("placement: {}", volume), "apps.api.placement", "set exactly one of server and labels"},
		{"compose on labels", composeApp("placement:\n  labels:\n    tier: db"), "apps.db.placement.labels", "a Compose app runs on one server; use placement.server"},
	})
	one := "project: demo\nnetwork: demo\nservers:\n  a:\n    ssh: ops@10.0.0.5\n"
	for _, body := range []string{composeApp(""), imageApp("", volume)} {
		if _, err := decodeDoc(yamlDoc(t, one+body)); err != nil {
			t.Errorf("one server: %v", err)
		}
	}
}

// A volume lives on one server, so every role that mounts it, in one app or several, runs on that server. The problem is
// reported once, at the later role in sorted order, naming the first.
func TestOneVolumeOneServer(t *testing.T) {
	role := func(name, server, volume string) string {
		s := "      " + name + ":\n        command: [\"serve\"]\n        volumes: [\"" + volume + ":/data\"]\n"
		if server != "" {
			s += "        placement:\n          server: " + server + "\n"
		}
		return s
	}
	app := func(name string, roles ...string) string {
		return "  " + name + ":\n    kind: image\n    image: ghcr.io/acme/" + name + "\n    roles:\n" + strings.Join(roles, "")
	}
	const elsewhere = "volume data is also mounted by apps.api.roles.a-web, which is placed elsewhere"
	checkShapes(t, []placementShape{
		{name: "one server for both roles", body: "apps:\n" + app("api", role("a-web", "a", "data"), role("b-worker", "a", "data"))},
		{name: "other volumes", body: "apps:\n" + app("api", role("a-web", "a", "data"), role("b-worker", "b", "cache"))},
		{"two roles of one app", "apps:\n" + app("api", role("a-web", "a", "data"), role("b-worker", "b", "data")), "apps.api.roles.b-worker.placement", elsewhere},
		{"two apps", "apps:\n" + app("api", role("a-web", "a", "data")) + app("jobs", role("run", "b", "data")), "apps.jobs.roles.run.placement", elsewhere},
		{"a role anywhere is reported for its data only", "apps:\n" + app("api", role("a-web", "a", "data"), role("b-worker", "", "data")), "apps.api.roles.b-worker.placement", "an app with data must name its server in a cluster of several servers"},
		{"three roles, two elsewhere", "apps:\n" + app("api", role("a-web", "a", "data"), role("b-worker", "a", "data"), role("c-cron", "b", "data")), "apps.api.roles.c-cron.placement", elsewhere},
	})
	// A role is reported once, however many of its volumes conflict, and still decides where its other volumes are:
	// b-worker conflicts over data and logs and is reported once; c-cron, which mounts cache elsewhere, is reported against
	// b-worker.
	mounts := func(name, server string, volumes ...string) string {
		return "      " + name + ":\n        command: [\"serve\"]\n        volumes: [\"" + strings.Join(volumes, "\", \"") +
			"\"]\n        placement:\n          server: " + server + "\n"
	}
	_, err := decodePlacement(t, "apps:\n"+app("api", mounts("a-web", "a", "data:/data", "logs:/logs"),
		mounts("b-worker", "b", "data:/data", "logs:/logs", "cache:/cache"), mounts("c-cron", "a", "cache:/cache")))
	var ps Problems
	if !errors.As(err, &ps) {
		t.Fatalf("err = %v, want two problems", err)
	}
	want := []Problem{
		{Path: "apps.api.roles.b-worker.placement", Message: "apps.api.roles.b-worker.placement: " + elsewhere},
		{Path: "apps.api.roles.c-cron.placement", Message: "apps.api.roles.c-cron.placement: volume cache is also mounted by apps.api.roles.b-worker, which is placed elsewhere"},
	}
	if !slices.Equal(ps, want) {
		t.Errorf("problems %#v, want %#v", ps, want)
	}
	one := "project: demo\nnetwork: demo\n"
	for _, body := range []string{
		"apps:\n" + app("api", role("a-web", "", "data"), role("b-worker", "", "data")),
		"apps:\n" + app("api", role("a-web", "", "data")) + app("jobs", role("run", "", "data")),
	} {
		m, err := decodeDoc(yamlDoc(t, one+body))
		if err != nil {
			t.Fatalf("roles anywhere: %v", err)
		}
		if w, ok := m.VolumeWhere("data"); !ok || !SameWhere(w, Anywhere{}) {
			t.Errorf("VolumeWhere(data) = %#v, %v; want Anywhere", w, ok)
		}
	}
}

// every_server runs one connector on each matching server, so it takes the place of replicas.
func TestEveryServerReplacesReplicas(t *testing.T) {
	checkShapes(t, []placementShape{
		{name: "replicas without every_server", body: connector("replicas: 2\nplacement:\n  labels:\n    tier: edge")},
		{"replicas with every_server", connector("replicas: 2\nplacement:\n  every_server: true"), "ingress.cloudflare.replicas", "every_server replaces replicas"},
	})
}

// A label key follows Docker's label grammar and stays out of kedgr.*, and a value is 1 to 128 of the characters Swarm's
// constraint parser accepts in a value (swarmkit manager/constraint valuePattern), less whitespace, in every placement
// that takes labels.
func TestPlacementLabels(t *testing.T) {
	const (
		reserved = "label keys starting with kedgr. are reserved"
		badKey   = "invalid label key"
		badValue = `invalid label value: use 1 to 128 letters, digits or :-_.*()?+[]\^$|/`
		unquoted = "label values are strings; quote it"
	)
	long := strings.Repeat("v", 128)
	checkShapes(t, []placementShape{
		{name: "dotted key", body: imageApp("placement:\n  labels:\n    zone.eu-1: a", "")},
		{name: "longest value", body: imageApp("placement:\n  labels:\n    tier: "+long, "")},
		{name: "Swarm's punctuation", body: imageApp("placement:\n  labels:\n    tier: \"a:b-c_d.e*f(g)h?i+j[k]l\\\\m^n$o|p/Q\"", "")},
		{"unicode value", imageApp("placement:\n  labels:\n    city: São_Paulo", ""), "apps.api.placement.labels.city", badValue},
		{"value with @", imageApp("placement:\n  labels:\n    tier: api@blue", ""), "apps.api.placement.labels.tier", badValue},
		{"value with !", imageApp("placement:\n  labels:\n    tier: \"a!b\"", ""), "apps.api.placement.labels.tier", badValue},
		{"reserved", imageApp("placement:\n  labels:\n    kedgr.role: a", ""), "apps.api.placement.labels", reserved},
		{"upper case key", imageApp("placement:\n  labels:\n    Tier: a", ""), "apps.api.placement.labels", badKey},
		{"key ending in a dot", imageApp("placement:\n  labels:\n    tier.: a", ""), "apps.api.placement.labels", badKey},
		{"empty value", imageApp("placement:\n  labels:\n    tier: \"\"", ""), "apps.api.placement.labels.tier", badValue},
		{"long value", imageApp("placement:\n  labels:\n    tier: "+long+"v", ""), "apps.api.placement.labels.tier", badValue},
		{"value with =", imageApp("placement:\n  labels:\n    tier: a=b", ""), "apps.api.placement.labels.tier", badValue},
		{"value with a space", imageApp("placement:\n  labels:\n    tier: a b", ""), "apps.api.placement.labels.tier", badValue},
		{"value with a tab", imageApp("placement:\n  labels:\n    tier: \"a\tb\"", ""), "apps.api.placement.labels.tier", badValue},
		{"two reserved keys", imageApp("placement:\n  labels:\n    kedgr.a: x\n    kedgr.b: y", ""), "apps.api.placement.labels", reserved},
		{"role", imageApp("", "placement:\n  labels:\n    kedgr.role: a"), "apps.api.roles.web.placement.labels", reserved},
		{"connector", connector("placement:\n  labels:\n    tier: \"\""), "ingress.cloudflare.placement.labels.tier", badValue},
		{"connector every server", connector("placement:\n  every_server: true\n  labels:\n    Tier: a"), "ingress.cloudflare.placement.labels", badKey},
		// YAML reads an unquoted 1 or true as a number or a boolean, so a label value is quoted.
		{name: "quoted number", body: imageApp("placement:\n  labels:\n    rack: \"1\"", "")},
		{"unquoted number", imageApp("placement:\n  labels:\n    rack: 1", ""), "apps.api.placement.labels.rack", unquoted},
		{"unquoted boolean", imageApp("", "placement:\n  labels:\n    gpu: true"), "apps.api.roles.web.placement.labels.gpu", unquoted},
		{"unquoted number on every server", connector("placement:\n  every_server: true\n  labels:\n    rack: 1.5"), "ingress.cloudflare.placement.labels.rack", unquoted},
		// A list or a mapping is not a string either.
		{"sequence", imageApp("placement:\n  labels:\n    zone: [a, b]", ""), "apps.api.placement.labels.zone", unquoted},
		{"block sequence", imageApp("", "placement:\n  labels:\n    zone:\n      - a"), "apps.api.roles.web.placement.labels.zone", unquoted},
		{"mapping", connector("placement:\n  labels:\n    zone:\n      eu: a"), "ingress.cloudflare.placement.labels.zone", unquoted},
	})
}

// A Connector manifest resolves the connector app's placement from ingress.cloudflare.placement, allows the reserved
// connector app name alongside ingress, and allows a server entry without ssh. An older release without ingress reads
// as Anywhere.
func TestConnectorRoleWhereAndStoredRelease(t *testing.T) {
	old, err := DecodeRelease([]byte(connectorStored), true)
	if err != nil {
		t.Fatalf("older connector release refused: %v", err)
	}
	if got := old.RoleWhere(ConnectorAppName, "connector"); !SameWhere(got, Anywhere{}) {
		t.Fatalf("older release RoleWhere = %#v, want Anywhere", got)
	}

	const appJSON = `"apps":{"ingress":{"kind":"image","image":"docker.io/cloudflare/cloudflared","roles":{"connector":{"replicas":1}},"env":{"secret":["TUNNEL_TOKEN"]}}}`
	const cfHead = `"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared:2026.11.0"`

	for _, tc := range []struct {
		name string
		raw  string
		want Where
	}{
		{
			name: "server",
			raw:  `{"project":"demo","network":"demo","servers":{"edge":{}},"ingress":{"cloudflare":{` + cfHead + `,"placement":{"server":"edge"}}},` + appJSON + `}`,
			want: OnServer{Server: "edge"},
		},
		{
			name: "labels",
			raw:  `{"project":"demo","network":"demo","ingress":{"cloudflare":{` + cfHead + `,"placement":{"labels":{"tier":"edge"}}}},` + appJSON + `}`,
			want: OnLabels{Labels: labelsOf(map[string]string{"tier": "edge"})},
		},
		{
			name: "every_server",
			raw:  `{"project":"demo","network":"demo","ingress":{"cloudflare":{` + cfHead + `,"placement":{"every_server":true,"labels":{"tier":"edge"}}}},` + appJSON + `}`,
			want: EveryServer{Labels: labelsOf(map[string]string{"tier": "edge"})},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := DecodeRelease([]byte(tc.raw), true)
			if err != nil {
				t.Fatalf("DecodeRelease(connector=true) refused: %v", err)
			}
			if err := m.Validate(); err != nil {
				t.Fatalf("Validate() on Connector manifest refused: %v", err)
			}
			if got := m.RoleWhere(ConnectorAppName, "connector"); !SameWhere(got, tc.want) {
				t.Fatalf("RoleWhere = %#v, want %#v", got, tc.want)
			}
			var ps Problems
			if _, err := DecodeRelease([]byte(tc.raw), false); !errors.As(err, &ps) || !slices.ContainsFunc(ps, func(p Problem) bool {
				return strings.Contains(p.Message, "app name ingress is reserved")
			}) {
				t.Fatalf("non-connector DecodeRelease accepted or missed reserved name: %v (%#v)", err, ps)
			}
		})
	}
}

// A user-defined image app named "ingress" (stored before the name was reserved) keeps its own
// placement even when Connector is set from the app name during rollback, diff, or drift (F1).
func TestUserIngressAppKeepsPlacementWithoutIngressBlock(t *testing.T) {
	raw := `{"project":"demo","network":"demo","servers":{"edge":{"ssh":"ops@10.0.0.1"}},"apps":{"ingress":{"kind":"image","image":"ghcr.io/acme/ingress","placement":{"server":"edge"},"roles":{"web":{"replicas":1}}}}}`
	m, err := DecodeRelease([]byte(raw), true)
	if err != nil {
		t.Fatalf("DecodeRelease(user ingress app): %v", err)
	}
	if got, want := m.RoleWhere(ConnectorAppName, "web"), (OnServer{Server: "edge"}); !SameWhere(got, want) {
		t.Fatalf("RoleWhere(user ingress app) = %#v, want %#v", got, want)
	}
}

func TestRoleEveryServerResolves(t *testing.T) {
	m := mustPlacement(t, `apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    placement:
      every_server: true
      labels:
        zone: eu
        tier: api
    roles:
      web: {}
      pinned:
        placement:
          server: b
  all:
    kind: image
    image: ghcr.io/acme/all
    placement:
      every_server: true
    roles:
      agent: {}
  mixed:
    kind: image
    image: ghcr.io/acme/mixed
    roles:
      labelled:
        placement:
          every_server: true
          labels:
            tier: worker
      every:
        placement:
          every_server: true
`)
	for _, c := range []struct {
		app, role string
		want      Where
	}{
		{"api", "web", EveryServer{Labels: labelsOf(map[string]string{"tier": "api", "zone": "eu"})}},
		{"api", "pinned", OnServer{Server: "b"}},
		{"all", "agent", EveryServer{}},
		{"mixed", "labelled", EveryServer{Labels: labelsOf(map[string]string{"tier": "worker"})}},
		{"mixed", "every", EveryServer{}},
	} {
		if got := m.RoleWhere(c.app, c.role); !SameWhere(got, c.want) {
			t.Errorf("RoleWhere(%s, %s) = %#v, want %#v", c.app, c.role, got, c.want)
		}
	}
}

func TestRoleEveryServerRefusals(t *testing.T) {
	const (
		replacesReplicas = "every_server replaces replicas"
		takesLabels      = "every_server takes labels, not server"
		noVolumes        = "every_server is for a role without volumes"
		composeOne       = "a Compose app runs on one server; use placement.server"
		exactlyOne       = "set exactly one of server and labels"
	)
	checkShapes(t, []placementShape{
		{"replicas with role every_server", imageApp("", "replicas: 2\nplacement:\n  every_server: true"), "apps.api.roles.web.replicas", replacesReplicas},
		{"replicas with app every_server", imageApp("placement:\n  every_server: true", "replicas: 2"), "apps.api.roles.web.replicas", replacesReplicas},
		{"app every_server with server", imageApp("placement:\n  every_server: true\n  server: a", ""), "apps.api.placement", takesLabels},
		{"role every_server with server", imageApp("", "placement:\n  every_server: true\n  server: a"), "apps.api.roles.web.placement", takesLabels},
		{"role every_server with rw volume on two servers", imageApp("", "volumes: [\"data:/data:rw\"]\nplacement:\n  every_server: true"), "apps.api.roles.web.volumes", noVolumes},
		{"role every_server with ro volume on two servers", imageApp("", "volumes: [\"data:/data:ro\"]\nplacement:\n  every_server: true"), "apps.api.roles.web.volumes", noVolumes},
		{"app every_server with volume on two servers", imageApp("placement:\n  every_server: true", "volumes: [\"data:/data\"]"), "apps.api.roles.web.volumes", noVolumes},
		{"compose app every_server", composeApp("placement:\n  every_server: true"), "apps.db.placement.every_server", composeOne},
		{"app every_server false alone", imageApp("placement:\n  every_server: false", ""), "apps.api.placement", exactlyOne},
		{"role every_server false alone", imageApp("", "placement:\n  every_server: false"), "apps.api.roles.web.placement", exactlyOne},
	})
	// Volumes are also refused on a single-server cluster.
	one := "project: demo\nnetwork: demo\nservers:\n  a:\n    ssh: ops@10.0.0.5\n"
	_, err := decodeDoc(yamlDoc(t, one+imageApp("", "volumes: [\"data:/data:ro\"]\nplacement:\n  every_server: true")))
	var ps Problems
	want := Problem{Path: "apps.api.roles.web.volumes", Message: "apps.api.roles.web.volumes: " + noVolumes}
	if !errors.As(err, &ps) || len(ps) != 1 || ps[0] != want {
		t.Errorf("single-server volume with every_server: %v, want only %#v", err, want)
	}
}

func TestEveryServerRoleKeepsNoDefaultReplicas(t *testing.T) {
	raw := `{
		"project": "demo",
		"network": "demo",
		"servers": {
			"a": {"ssh": "ops@10.0.0.5", "address": "10.0.0.5", "agent": true},
			"b": {"ssh": "ops@10.0.0.6", "address": "10.0.0.6"}
		},
		"apps": {
			"api": {
				"kind": "image",
				"image": "ghcr.io/acme/api",
				"placement": {"every_server": true, "labels": {"tier": "api"}},
				"roles": {
					"web": {"command": ["serve"]},
					"pinned": {"command": ["work"], "placement": {"server": "b"}}
				}
			}
		}
	}`
	m, err := DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatalf("first DecodeJSON: %v", err)
	}
	if m.Apps["api"].Roles["web"].Replicas != nil {
		t.Fatalf("every_server role Replicas = %v, want nil", *m.Apps["api"].Roles["web"].Replicas)
	}
	if pinned := m.Apps["api"].Roles["pinned"].Replicas; pinned == nil || *pinned != 1 {
		t.Fatalf("pinned sibling Replicas = %v, want 1", pinned)
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := DecodeJSON(encoded); err != nil {
		t.Fatalf("second DecodeJSON (agent re-check): %v", err)
	}
}

func TestPerServerResolves(t *testing.T) {
	body := `apps:
  appwide:
    kind: image
    image: ghcr.io/acme/api
    placement:
      every_server: true
      per_server: 3
    roles:
      web:
        command: ["serve"]
      override_one:
        command: ["work"]
        placement:
          every_server: true
      override_two:
        command: ["work"]
        placement:
          every_server: true
          per_server: 2
      pinned:
        command: ["pin"]
        placement:
          server: b
  roleonly:
    kind: image
    image: ghcr.io/acme/api
    roles:
      three:
        command: ["serve"]
        placement:
          every_server: true
          per_server: 3
      one:
        command: ["serve"]
        placement:
          every_server: true
          per_server: 1
      absent:
        command: ["serve"]
        placement:
          every_server: true
      plain:
        command: ["serve"]
  db:
    kind: compose
    file: db.yml
    placement:
      server: a
`
	m := mustPlacement(t, body)
	for _, tc := range []struct {
		app, role string
		want      int
	}{
		{"appwide", "web", 3},
		{"appwide", "override_one", 1},
		{"appwide", "override_two", 2},
		{"appwide", "pinned", 1},
		{"roleonly", "three", 3},
		{"roleonly", "one", 1},
		{"roleonly", "absent", 1},
		{"roleonly", "plain", 1},
		{"db", "web", 1},
		{"unknown", "web", 1},
		{"appwide", "unknown", 1},
	} {
		if got := m.RoleUnits(tc.app, tc.role); got != tc.want {
			t.Errorf("RoleUnits(%q, %q) = %d, want %d", tc.app, tc.role, got, tc.want)
		}
	}
}

func loadPlacementYAML(t *testing.T, body string) (*Manifest, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(placementBase+body), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := LoadDetailed(dir, "prod")
	if err != nil {
		return nil, err
	}
	return res.Manifest, nil
}

func TestPerServerRefusals(t *testing.T) {
	const (
		needsEvery = "per_server needs every_server: true"
		outOfRange = "must be from 1 to 10"
		composeOne = "a Compose app runs on one server; use placement.server"
	)
	shapes := []placementShape{
		{name: "app per_server 1 valid", body: imageApp("placement:\n  every_server: true\n  per_server: 1", "")},
		{name: "app per_server 10 valid", body: imageApp("placement:\n  every_server: true\n  per_server: 10", "")},
		{name: "role per_server 1 valid", body: imageApp("", "placement:\n  every_server: true\n  per_server: 1")},
		{name: "role per_server 10 valid", body: imageApp("", "placement:\n  every_server: true\n  per_server: 10")},
		{"app per_server without every_server", imageApp("placement:\n  per_server: 2", ""), "apps.api.placement.per_server", needsEvery},
		{"app per_server with labels only", imageApp("placement:\n  labels:\n    tier: api\n  per_server: 2", ""), "apps.api.placement.per_server", needsEvery},
		{"role per_server without every_server", imageApp("", "placement:\n  per_server: 2"), "apps.api.roles.web.placement.per_server", needsEvery},
		{"role per_server with every_server false", imageApp("", "placement:\n  every_server: false\n  per_server: 2"), "apps.api.roles.web.placement.per_server", needsEvery},
		{"app per_server 0", imageApp("placement:\n  every_server: true\n  per_server: 0", ""), "apps.api.placement.per_server", outOfRange},
		{"app per_server negative", imageApp("placement:\n  every_server: true\n  per_server: -1", ""), "apps.api.placement.per_server", outOfRange},
		{"app per_server 11", imageApp("placement:\n  every_server: true\n  per_server: 11", ""), "apps.api.placement.per_server", outOfRange},
		{"role per_server 0", imageApp("", "placement:\n  every_server: true\n  per_server: 0"), "apps.api.roles.web.placement.per_server", outOfRange},
		{"role per_server 11", imageApp("", "placement:\n  every_server: true\n  per_server: 11"), "apps.api.roles.web.placement.per_server", outOfRange},
		{"compose app per_server", composeApp("placement:\n  per_server: 2"), "apps.db.placement.per_server", composeOne},
		{"compose role placement with per_server", composeApp("placement:\n  server: a\nroles:\n  web:\n    placement:\n      every_server: true\n      per_server: 2"), "apps.db.roles.web.placement", composeOne},
	}
	checkShapes(t, shapes)
	for _, s := range shapes {
		t.Run("YAML/"+s.name, func(t *testing.T) {
			_, err := loadPlacementYAML(t, s.body)
			if s.path == "" {
				if err != nil {
					t.Fatalf("LoadDetailed refused valid manifest: %v", err)
				}
				return
			}
			var ps Problems
			if !errors.As(err, &ps) {
				t.Fatalf("LoadDetailed err = %v, want problem %s: %s", err, s.path, s.text)
			}
			want := Problem{Path: s.path, Message: s.path + ": " + s.text}
			if len(ps) != 1 || ps[0].Path != want.Path || ps[0].Message != want.Message {
				t.Errorf("LoadDetailed problems %#v, want only %#v", ps, want)
			}
		})
	}
}

func TestPerServerIsRefusedOnTheConnector(t *testing.T) {
	body := connector("placement:\n  every_server: true\n  per_server: 2")
	check := func(t *testing.T, err error) {
		t.Helper()
		var ps Problems
		if !errors.As(err, &ps) {
			t.Fatalf("err = %v, want unknown field problem", err)
		}
		if len(ps) != 1 || ps[0].Path != "ingress.cloudflare.placement.per_server" || !strings.Contains(ps[0].Message, "per_server") {
			t.Errorf("problems = %#v, want problem at ingress.cloudflare.placement.per_server naming per_server", ps)
		}
	}
	t.Run("JSON", func(t *testing.T) {
		_, err := decodePlacement(t, body)
		check(t, err)
	})
	t.Run("YAML", func(t *testing.T) {
		_, err := loadPlacementYAML(t, body)
		check(t, err)
	})
	t.Run("connector label value still requires quoting", func(t *testing.T) {
		_, err := loadPlacementYAML(t, connector("placement:\n  every_server: true\n  labels:\n    tier: 1"))
		var ps Problems
		if !errors.As(err, &ps) || len(ps) != 1 || !strings.Contains(ps[0].Message, "quote it") {
			t.Fatalf("err = %v, want quote-it problem", err)
		}
	})
}

func TestPerServerNullIsRefused(t *testing.T) {
	const wantSuffix = ": a placement selector is null; write it with a value or leave it out"
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{
			name: "app level",
			body: `{"apps":{"api":{"placement":{"every_server":true,"per_server":null},"roles":{"web":{}}}}}`,
			want: []string{"apps.api.placement.per_server" + wantSuffix},
		},
		{
			name: "role level",
			body: `{"apps":{"api":{"roles":{"web":{"placement":{"every_server":true,"per_server":null}}}}}}`,
			want: []string{"apps.api.roles.web.placement.per_server" + wantSuffix},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, p := range PlacementNulls([]byte(tc.body)) {
				got = append(got, p.Message)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("problems %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRoleUnitsBoundsInvalidValues(t *testing.T) {
	for _, tc := range []struct {
		name      string
		perServer int
		want      int
	}{
		{name: "zero", perServer: 0, want: 1},
		{name: "negative", perServer: -1, want: 1},
		{name: "one", perServer: 1, want: 1},
		{name: "two", perServer: 2, want: 2},
		{name: "max", perServer: MaxPerServer, want: MaxPerServer},
		{name: "above max", perServer: MaxPerServer + 1, want: 1},
		{name: "huge", perServer: 4_000_000_000, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.perServer
			m := &Manifest{
				Project: "demo",
				Apps: map[string]App{
					"api": {
						Kind:  "image",
						Image: "ghcr.io/acme/api",
						Roles: map[string]Role{
							"web": {
								Placement: &Placement{EveryServer: true, PerServer: &n},
							},
						},
					},
				},
			}
			if got := m.RoleUnits("api", "web"); got != tc.want {
				t.Errorf("RoleUnits(per_server=%d) = %d, want %d", tc.perServer, got, tc.want)
			}
		})
	}
}
