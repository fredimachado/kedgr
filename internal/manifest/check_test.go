package manifest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// uncheckedManifest decodes JSON into a Manifest without validating it, as Check is given one.
func uncheckedManifest(t *testing.T, data []byte) *Manifest {
	t.Helper()
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

func TestCheckReportsEveryProblem(t *testing.T) {
	m := uncheckedManifest(t, brokenManifest(t,
		"apps.api.roles.web.port", float64(70000),
		"backups.data.destination", "nope"))
	got := m.Check()
	want := Problems{
		{Path: "apps.api.roles.web.port", Message: "app api role web: invalid settings"},
		{Path: "backups.data.destination", Message: "backup data: unknown destination"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	err := m.Validate()
	if err == nil || err.Error() != "app api role web: invalid settings" {
		t.Fatalf("Validate: %v", err)
	}
	var ps Problems
	if !errors.As(err, &ps) || len(ps) != 2 {
		t.Fatalf("Validate does not carry the problems: %#v", err)
	}
}

func TestAValidManifestHasNoProblems(t *testing.T) {
	m := uncheckedManifest(t, brokenManifest(t))
	if got := m.Check(); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Every mistake of the pinned cases says where it is, and the decoder gives the same paths as Check.
func TestEveryProblemHasAPath(t *testing.T) {
	for _, c := range firstMessageCases() {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeJSON(brokenManifest(t, c.edits...))
			var ps Problems
			if !errors.As(err, &ps) || len(ps) == 0 {
				t.Fatalf("not Problems: %#v", err)
			}
			for _, p := range ps {
				if p.Path == "" {
					t.Errorf("no path: %+v", p)
				}
			}
		})
	}
}

// A mistake is reported where it is, once: what depends on a broken value is not checked again.
func TestCheckDoesNotCascade(t *testing.T) {
	cases := []struct {
		name  string
		edits []any
		paths []string
	}{
		{"a bad kind", []any{"apps.api.kind", "vm", "apps.api.roles.web.hostnames", []any{"a.example.com"}}, []string{"apps.api.kind"}},
		{"an app that depends on itself", []any{"apps.api.depends_on", []any{"api"}}, []string{"apps.api.depends_on"}},
		{"an unknown dependency", []any{"apps.api.depends_on", []any{"nope"}}, []string{"apps.api.depends_on"}},
		{"a backup of an unknown app", []any{"backups.data.app", "nope"}, []string{"backups.data.app"}},
		{"a job of an unknown app", []any{"jobs.seed.app", "nope"}, []string{"jobs.seed.app"}},
		{"a probe of nothing", []any{"probes", `json:{"p":{}}`}, []string{"probes.p"}},
		{"no apps", []any{"apps", "json:{}", "jobs", nil, "backups", nil}, []string{"apps"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, p := range uncheckedManifest(t, brokenManifest(t, c.edits...)).Check() {
				got = append(got, p.Path)
			}
			if !slices.Equal(got, c.paths) {
				t.Fatalf("got %v, want %v", got, c.paths)
			}
		})
	}
}

func TestCheckFindsSeveralMistakesOfOneApp(t *testing.T) {
	m := uncheckedManifest(t, brokenManifest(t,
		"apps.api.project_name", "Bad Name",
		"apps.api.deploy.deploy_timeout", "soon",
		"apps.api.deploy.retain", float64(0),
		"apps.api.roles.web.port", float64(70000),
		"apps.api.roles.web.replicas", float64(0)))
	var got []string
	for _, p := range m.Check() {
		got = append(got, p.Path)
	}
	want := []string{"apps.api.project_name", "apps.api.deploy.deploy_timeout", "apps.api.deploy.retain", "apps.api.roles.web.replicas", "apps.api.roles.web.port"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestProblemString(t *testing.T) {
	cases := []struct {
		p    Problem
		want string
	}{
		{Problem{Path: "apps.api.roles.web.port", Message: "app api role web: invalid settings", File: "kedgr.prod.yml", Line: 12, Column: 7}, "kedgr.prod.yml:12:7: apps.api.roles.web.port: app api role web: invalid settings"},
		{Problem{Path: "apps", Message: "at least one app is required", File: "kedgr.yml"}, "kedgr.yml: apps: at least one app is required"},
		{Problem{Path: "apps.api.depends_on", Message: "apps.api.depends_on: unknown app \"x\"", File: "kedgr.yml", Line: 5, Column: 3}, "kedgr.yml:5:3: apps.api.depends_on: unknown app \"x\""},
		{Problem{Path: "alerts.telegram.chat_id", Message: "alerts.telegram: chat_id must be a numeric chat ID or a @channel name", File: "kedgr.yml", Line: 5, Column: 3}, "kedgr.yml:5:3: alerts.telegram: chat_id must be a numeric chat ID or a @channel name"},
		{Problem{Message: "invalid JSON manifest"}, "invalid JSON manifest"},
		{Problem{Path: "wat", Message: "unknown field \"wat\"", File: "kedgr.yml", Line: 3}, "kedgr.yml:3: wat: unknown field \"wat\""},
	}
	for _, c := range cases {
		if got := c.p.String(); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestCheckComposeHostnames(t *testing.T) {
	type change func(map[string]any)
	entry := func(doc map[string]any) map[string]any {
		return doc["apps"].(map[string]any)["shop"].(map[string]any)["hostnames"].([]any)[0].(map[string]any)
	}
	cases := []struct {
		name, path string
		edit       change
	}{
		{"valid", "", func(map[string]any) {}},
		{"missing ingress", "apps.shop.hostnames.0.hostname", func(d map[string]any) { delete(d, "ingress") }},
		{"missing hostname", "apps.shop.hostnames.0.hostname", func(d map[string]any) { delete(entry(d), "hostname") }},
		{"invalid hostname", "apps.shop.hostnames.0.hostname", func(d map[string]any) { entry(d)["hostname"] = "bad/private" }},
		{"long hostname", "apps.shop.hostnames.0.hostname", func(d map[string]any) { entry(d)["hostname"] = strings.Repeat("a", 254) + ".com" }},
		{"missing service", "apps.shop.hostnames.0.service", func(d map[string]any) { delete(entry(d), "service") }},
		{"invalid service", "apps.shop.hostnames.0.service", func(d map[string]any) { entry(d)["service"] = "bad/private" }},
		{"missing port", "apps.shop.hostnames.0.port", func(d map[string]any) { delete(entry(d), "port") }},
		{"zero port", "apps.shop.hostnames.0.port", func(d map[string]any) { entry(d)["port"] = 0 }},
		{"negative port", "apps.shop.hostnames.0.port", func(d map[string]any) { entry(d)["port"] = -1 }},
		{"high port", "apps.shop.hostnames.0.port", func(d map[string]any) { entry(d)["port"] = 65536 }},
		{"low port", "", func(d map[string]any) { entry(d)["port"] = 1 }},
		{"maximum port", "", func(d map[string]any) { entry(d)["port"] = 65535 }},
		{"image app", "apps.shop.hostnames", func(d map[string]any) {
			a := d["apps"].(map[string]any)["shop"].(map[string]any)
			a["kind"] = "image"
			a["image"] = "nginx"
			a["roles"] = map[string]any{"web": map[string]any{}}
		}},
		{"empty image list", "apps.shop.hostnames", func(d map[string]any) {
			a := d["apps"].(map[string]any)["shop"].(map[string]any)
			a["kind"] = "image"
			a["image"] = "nginx"
			a["roles"] = map[string]any{"web": map[string]any{}}
			a["hostnames"] = []any{}
		}},
		{"role on compose", "apps.shop.roles.web.hostnames.0", func(d map[string]any) {
			d["apps"].(map[string]any)["shop"].(map[string]any)["roles"] = map[string]any{"web": map[string]any{"port": 80, "hostnames": []any{"role.example.com"}}}
		}},
		{"unknown kind", "apps.shop.kind", func(d map[string]any) { d["apps"].(map[string]any)["shop"].(map[string]any)["kind"] = "other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal([]byte(composeHostnameFixture), &doc); err != nil {
				t.Fatal(err)
			}
			tc.edit(doc)
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			got := uncheckedManifest(t, data).Check()
			if tc.path == "" {
				if len(got) != 0 {
					t.Fatalf("valid entry refused: %+v", got)
				}
				return
			}
			if !slices.ContainsFunc(got, func(p Problem) bool { return p.Path == tc.path }) {
				t.Fatalf("missing problem at %s: %+v", tc.path, got)
			}
			if strings.Contains(fmt.Sprint(got), "bad/private") {
				t.Fatalf("malformed value echoed: %+v", got)
			}
			if tc.name == "unknown kind" && len(got) != 1 {
				t.Fatalf("extra errors for unknown kind: %+v", got)
			}
		})
	}
	for _, other := range []string{"aaa", "zzz"} {
		for _, kind := range []string{"image", "compose"} {
			t.Run(other+"/"+kind, func(t *testing.T) {
				m := uncheckedManifest(t, []byte(composeHostnameFixture))
				raw := `{"kind":"compose","file":"compose.yml","hostnames":[{"hostname":"shop.example.com","service":"web","port":80}]}`
				if kind == "image" {
					raw = `{"kind":"image","image":"nginx","roles":{"web":{"port":80,"hostnames":["shop.example.com"]}}}`
				}
				var app App
				if err := json.Unmarshal([]byte(raw), &app); err != nil {
					t.Fatal(err)
				}
				m.Apps[other] = app
				got := m.Check()
				if len(got) != 1 || !strings.Contains(got[0].Path, "hostnames") {
					t.Fatalf("duplicate hostname accepted or misreported: %+v", got)
				}
			})
		}
	}
	for _, duplicate := range []bool{false, true} {
		t.Run(fmt.Sprintf("same service duplicate=%v", duplicate), func(t *testing.T) {
			raw := strings.Replace(composeHostnameFixture, `"port":8080}]`, `"port":8080},{"hostname":"other.example.com","service":"web","port":80}]`, 1)
			if duplicate {
				raw = strings.Replace(raw, "other.example.com", "shop.example.com", 1)
			}
			got := uncheckedManifest(t, []byte(raw)).Check()
			if (len(got) > 0) != duplicate {
				t.Fatalf("duplicate=%v problems=%+v", duplicate, got)
			}
		})
	}
}
