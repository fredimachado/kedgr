package tui

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/scope"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func TestUIStartupUsesPickerOnlyForMultipleEligibleContexts(t *testing.T) {
	c := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo": {Environments: map[string]agentclient.Environment{"dev": {URL: "http://localhost"}, "prod": {URL: "http://localhost"}}},
		"shop": {Environments: map[string]agentclient.Environment{"prod": {URL: "http://localhost"}}},
	}}
	for _, tc := range []struct {
		project, env string
		want         []scope.ID
	}{
		{"", "", []scope.ID{{Project: "demo", Environment: "dev"}, {Project: "demo", Environment: "prod"}, {Project: "shop", Environment: "prod"}}},
		{"demo", "", []scope.ID{{Project: "demo", Environment: "dev"}, {Project: "demo", Environment: "prod"}}},
		{"", "prod", []scope.ID{{Project: "demo", Environment: "prod"}, {Project: "shop", Environment: "prod"}}},
		{"shop", "prod", []scope.ID{{Project: "shop", Environment: "prod"}}},
		{"shop", "dev", nil},
	} {
		got := startupChoices(c, tc.project, tc.env)
		if len(got) != len(tc.want) {
			t.Fatalf("%s/%s: got %v", tc.project, tc.env, got)
		}
		for i, id := range tc.want {
			if got[i].id != id || !got[i].configured {
				t.Errorf("choice %d: %+v", i, got[i])
			}
		}
	}
	t.Setenv("KEDGR_ENV", "")
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "", "--config", "missing"}, strings.NewReader(""), &out, &errs); code != 2 {
		t.Errorf("explicit empty environment: %d %s", code, errs.String())
	}
	t.Chdir(t.TempDir())
	t.Setenv("UI_DEMO_TOKEN", "demo-token")
	t.Setenv("UI_SHOP_TOKEN", "shop-token")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "config.json")
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL, TokenEnv: "UI_DEMO_TOKEN"}}},
		"shop": {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL, TokenEnv: "UI_SHOP_TOKEN"}}},
	}}
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                string
		args                []string
		env                 string
		wantCode, wantPicks int
		wantID, wantToken   string
	}{
		{"multiple", nil, "", 0, 1, "shop/prod", "shop-token"},
		{"shell with multiple", nil, "prod", 0, 1, "shop/prod", "shop-token"},
		{"project filter", []string{"--project", "demo"}, "", 0, 0, "demo/prod", "demo-token"},
		{"shell filter", []string{"--project", "shop"}, "prod", 0, 0, "shop/prod", "shop-token"},
		{"explicit", []string{"-e", "prod", "--project", "demo"}, "", 0, 0, "demo/prod", "demo-token"},
		{"empty explicit", []string{"-e", ""}, "prod", 2, 0, "", ""},
		{"no match", []string{"--project", "other"}, "", 1, 0, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_ENV", tc.env)
			picks, dashboards := 0, 0
			var target *agentclient.Target
			choose := func(_ context.Context, _ string, choices []targetChoice, _, _ string, _ io.Reader, _ io.Writer) (scope.ID, bool, error) {
				picks++
				return choices[len(choices)-1].id, true, nil
			}
			dashboard := func(_ context.Context, got *agentclient.Target, _ io.Reader, _, _ io.Writer) dashboardResult {
				dashboards++
				target = got
				return dashboardResult{}
			}
			var output, errors bytes.Buffer
			args := append(append([]string{}, tc.args...), "--config", path)
			code := runWithUI(t.Context(), args, strings.NewReader(""), &output, &errors, func(any) bool { return true }, choose, dashboard)
			if code != tc.wantCode || picks != tc.wantPicks {
				t.Fatalf("code %d picks %d error %s", code, picks, errors.String())
			}
			if requests.Load() != 0 {
				t.Error("startup made an unexpected discovery request")
			}
			if tc.wantID == "" {
				if dashboards != 0 {
					t.Fatal("opened dashboard")
				}
			} else if dashboards != 1 || target.Project+"/"+target.Env != tc.wantID || target.Token != tc.wantToken {
				t.Errorf("dashboard target = %+v", target)
			}
		})
	}
	t.Setenv("KEDGR_ENV", "prod")
	if err := os.WriteFile("kedgr.yml", []byte("project: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	picks := 0
	choose := func(context.Context, string, []targetChoice, string, string, io.Reader, io.Writer) (scope.ID, bool, error) {
		picks++
		return scope.ID{}, false, nil
	}
	var chosen *agentclient.Target
	dashboard := func(_ context.Context, target *agentclient.Target, _ io.Reader, _, _ io.Writer) dashboardResult {
		chosen = target
		return dashboardResult{}
	}
	var manifestOut, manifestErr bytes.Buffer
	if code := runWithUI(t.Context(), []string{"--config", path}, strings.NewReader(""), &manifestOut, &manifestErr, func(any) bool { return true }, choose, dashboard); code != 0 || picks != 0 || chosen == nil || chosen.Project != "demo" {
		t.Errorf("manifest project: code %d picks %d target %+v error %s", code, picks, chosen, manifestErr.String())
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := agentclient.WriteConfig(empty, agentclient.Config{}); err != nil {
		t.Fatal(err)
	}
	var emptyOut, emptyErr bytes.Buffer
	if code := Run(t.Context(), []string{"--config", empty}, strings.NewReader(""), &emptyOut, &emptyErr); code != 1 || !strings.Contains(emptyErr.String(), "no contexts configured") {
		t.Errorf("empty configuration: %d %s", code, emptyErr.String())
	}
}

func TestStartupPickerOrdersRowsBySortedIDsWithinGroups(t *testing.T) {
	const urlA, urlB = "http://agent/a", "http://agent/b"
	t.Run("same group keeps project order", func(t *testing.T) {
		config := agentclient.Config{Projects: map[string]agentclient.Project{
			"demo":     {Environments: map[string]agentclient.Environment{"prod": {URL: urlA}}},
			"demo-two": {Environments: map[string]agentclient.Environment{"prod": {URL: urlA}}},
		}}
		m, selected := reviewPicker(t, startupChoices(config, "", ""), nil)
		view := ansi.Strip(m.View().Content)
		first, second := strings.Index(view, "demo/prod"), strings.Index(view, "demo-two/prod")
		if first < 0 || second <= first || selected.String() != "demo/prod" {
			t.Fatalf("initial selection = %v, view = %q", *selected, view)
		}
	})
	t.Run("host label groups different URLs", func(t *testing.T) {
		config := agentclient.Config{Projects: map[string]agentclient.Project{
			"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: urlA, Host: "rack-1"}}},
			"shop": {Environments: map[string]agentclient.Environment{"prod": {URL: urlB, Host: "rack-1"}}},
			"qa":   {Environments: map[string]agentclient.Environment{"prod": {URL: urlA}}},
			"bad":  {Environments: map[string]agentclient.Environment{"prod": {URL: urlB, Host: "bad label"}}},
		}}
		m, _ := reviewPicker(t, startupChoices(config, "", ""), nil)
		view := ansi.Strip(m.View().Content)
		lines := strings.Split(view, "\n")
		var grouped bool
		for i, line := range lines[:len(lines)-1] {
			if strings.Contains(line, "rack-1") && strings.Contains(line, "demo/prod") && strings.Contains(lines[i+1], "shop/prod") {
				grouped = true
			}
		}
		if !grouped || strings.Count(view, "rack-1") != 1 || !strings.Contains(view, urlA) || !strings.Contains(view, urlB) {
			t.Fatalf("grouped view = %q", view)
		}
		m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
		m.Update(tea.PasteMsg{Content: "shop"})
		if view := ansi.Strip(m.View().Content); !strings.Contains(view, "rack-1") || !strings.Contains(view, "shop/prod") || strings.Contains(view, "demo/prod") {
			t.Fatalf("filtered group = %q", view)
		}
	})
}

func TestFleetRowHandlesOperationReplies(t *testing.T) {
	const token = "fake-echoed-token"
	t.Setenv("PICKER_REPLY_TOKEN", token)
	for _, tc := range []struct{ name, id, kind, app, want string }{
		{"echoes the bearer", "op2", token, token, "[redacted] [redacted]: succeeded"},
		{"mismatched operation ID", "op1", "deploy", "web", "last operation unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "/v1/projects/demo/environments/prod/"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case prefix + "agent":
					io.WriteString(w, `{"project":"demo","environment":"prod"}`)
				case prefix + "apps":
					io.WriteString(w, `[{"ref":{"kind":"image","name":"web"},"roles":[{"replicas":[{"health":"healthy"}]}]}]`)
				case prefix + "audit":
					io.WriteString(w, `[{"operation_id":"op2"}]`)
				case prefix + "operations/op2":
					fmt.Fprintf(w, `{"id":%q,"kind":%q,"app":%q,"state":"succeeded"}`, tc.id, tc.kind, tc.app)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			path := filepath.Join(t.TempDir(), "config.json")
			config := agentclient.Config{Projects: map[string]agentclient.Project{
				"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL, TokenEnv: "PICKER_REPLY_TOKEN"}}},
			}}
			if err := agentclient.WriteConfig(path, config); err != nil {
				t.Fatal(err)
			}
			m, _ := reviewPicker(t, startupChoices(config, "", ""), nil)
			m.Update(tea.WindowSizeMsg{Width: 120, Height: 24})
			id := scope.ID{Project: "demo", Environment: "prod"}
			m.Update(fleetMsg{id: id, status: readFleetRow(path, server.Client())(ctx, id)})
			for _, line := range strings.Split(ansi.Strip(m.View().Content), "\n") {
				if strings.Contains(line, id.String()) {
					if strings.Contains(line, token) || !strings.Contains(line, "● healthy") || !strings.Contains(line, tc.want) {
						t.Errorf("row must keep health, show %q and hide the bearer: %q", tc.want, strings.ReplaceAll(line, token, "<echo>"))
					}
					return
				}
			}
			t.Error("configured row missing")
		})
	}
}

func TestUIPickerReadsStatusOnlyForConfiguredRowsWithTheirOwnToken(t *testing.T) {
	t.Setenv("UI_FLEET_DEMO_TOKEN", "demo-token")
	t.Setenv("UI_FLEET_NOCRED_TOKEN", "")
	t.Setenv("UI_FLEET_SHOP_TOKEN", "shop-token")
	const demo = "/p/v1/projects/demo/environments/prod/"
	const shop = "/p/v1/projects/shop/environments/prod/"
	var mu sync.Mutex
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.Path {
		case demo + "cluster/environments":
			io.WriteString(w, `["demo/prod","nocred/prod","shop/prod","remote/dev"]`)
		case demo + "agent":
			io.WriteString(w, `{"project":"demo","environment":"prod"}`)
		case demo + "apps":
			io.WriteString(w, `[{"ref":{"kind":"image","name":"web"},"roles":[{"replicas":[{"health":"healthy","state":"running"}]}]}]`)
		case demo + "audit":
			io.WriteString(w, `[]`)
		case shop + "agent":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	url := server.URL + "/p"
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo":   {Environments: map[string]agentclient.Environment{"prod": {URL: url, Host: "rack", TokenEnv: "UI_FLEET_DEMO_TOKEN"}}},
		"nocred": {Environments: map[string]agentclient.Environment{"prod": {URL: url, Host: "rack", TokenEnv: "UI_FLEET_NOCRED_TOKEN"}}},
		"shop":   {Environments: map[string]agentclient.Environment{"prod": {URL: url, Host: "rack", TokenEnv: "UI_FLEET_SHOP_TOKEN"}}},
	}}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	choices, notices, err := discoverChoices(ctx, path, startupChoices(config, "", ""), "", "")
	if err != nil || len(choices) != 4 {
		t.Fatalf("discovered choices = %+v, error = %v", choices, err)
	}
	m := newStartupPicker(ctx, choices, notices, new(scope.ID), readFleetRow(path, server.Client()))
	defer m.stopReads()
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	cmds := m.readCmds()
	if len(cmds) != 3 {
		t.Fatalf("got %d reads for 3 configured rows and one remote-only row", len(cmds))
	}
	for _, cmd := range cmds {
		m.Update(cmd())
	}
	want := []string{
		demo + "cluster/environments Bearer demo-token",
		demo + "agent Bearer demo-token",
		demo + "apps Bearer demo-token",
		demo + "audit Bearer demo-token",
		shop + "agent Bearer shop-token",
	}
	mu.Lock()
	got := slices.Clone(calls)
	mu.Unlock()
	if !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
	view := ansi.Strip(m.View().Content)
	for id, status := range map[string]string{"demo/prod": "● healthy", "nocred/prod": "no token", "shop/prod": "HTTP 500", "remote/dev": "not configured"} {
		var found bool
		for _, line := range strings.Split(view, "\n") {
			if strings.Contains(line, id) && strings.Contains(line, status) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected %s with %q in %q", id, status, view)
		}
	}
}

func TestUIPickerKeepsDiscoveredNamesBoundToTheirAgent(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("UI_DEMO_TOKEN", "")
	t.Setenv("UI_SHOP_TOKEN", "shop-token")
	t.Setenv("UI_REMOTE_TOKEN", "")
	var mu sync.Mutex
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, `["demo/prod","shop/prod","remote/dev"]`)
	}))
	defer server.Close()
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo":   {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL + "/a", TokenEnv: "UI_DEMO_TOKEN"}}},
		"shop":   {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL + "/a", TokenEnv: "UI_SHOP_TOKEN"}}},
		"remote": {Environments: map[string]agentclient.Environment{"dev": {URL: server.URL + "/b", TokenEnv: "UI_REMOTE_TOKEN"}}},
	}}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	got, _, err := discoverChoices(t.Context(), path, startupChoices(config, "", ""), "", "")
	if err != nil {
		t.Fatal(err)
	}
	var remote bool
	for _, choice := range got {
		if choice.id == (scope.ID{Project: "remote", Environment: "dev"}) && choice.url == server.URL+"/a" && !choice.configured {
			remote = true
		}
	}
	if !remote {
		t.Fatalf("remote name missing: %+v", got)
	}
	m, selected := reviewPicker(t, got, nil)
	for range 8 {
		m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	}
	view := ansi.Strip(m.View().Content)
	if !strings.Contains(view, "remote/dev at "+server.URL+"/a") || !strings.Contains(view, "not configured here") {
		t.Fatalf("remote-only instruction missing: %q", view)
	}
	for range 3 {
		m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	if *selected != (scope.ID{Project: "demo", Environment: "prod"}) {
		t.Fatalf("remote-only row became selectable: %v", *selected)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	if *selected != (scope.ID{Project: "shop", Environment: "prod"}) {
		t.Fatalf("selected %v", *selected)
	}
	var target *agentclient.Target
	choose := func(context.Context, string, []targetChoice, string, string, io.Reader, io.Writer) (scope.ID, bool, error) {
		return *selected, true, nil
	}
	dashboard := func(_ context.Context, got *agentclient.Target, _ io.Reader, _, _ io.Writer) dashboardResult {
		target = got
		return dashboardResult{}
	}
	var out, errs bytes.Buffer
	if code := runWithUI(t.Context(), []string{"--config", path}, strings.NewReader(""), &out, &errs, func(any) bool { return true }, choose, dashboard); code != 0 || target == nil || target.Project != "shop" || target.Token != "shop-token" {
		t.Fatalf("dashboard target: %+v, code %d, %s", target, code, errs.String())
	}
	for _, want := range []string{"remote/dev", "demo/prod"} {
		m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
		if selected.String() != want {
			t.Errorf("selected %v, want %s", *selected, want)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0] != "/a/v1/projects/shop/environments/prod/cluster/environments Bearer shop-token" {
		t.Errorf("discovery requests: %v", calls)
	}
}

func TestUIPickerKeepsConfiguredChoicesWhenListingIsUnavailable(t *testing.T) {
	t.Setenv("UI_DEMO_TOKEN", "demo-token")
	t.Setenv("UI_SHOP_TOKEN", "shop-token")
	for _, tc := range []struct {
		status int
		notice string
	}{{404, "Hosted listing unavailable; showing configured contexts."}, {401, "agent returned HTTP 401"}} {
		t.Run(tc.notice, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 404 && r.URL.Path == "/v1/projects/demo/environments/prod/agent" {
					_, _ = io.WriteString(w, `{"project":"demo","environment":"prod","version":"v0.8.0"}`)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			config := agentclient.Config{Projects: map[string]agentclient.Project{
				"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL, TokenEnv: "UI_DEMO_TOKEN"}}},
				"shop": {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL, TokenEnv: "UI_SHOP_TOKEN"}}},
			}}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := agentclient.WriteConfig(path, config); err != nil {
				t.Fatal(err)
			}
			choices, notices, err := discoverChoices(t.Context(), path, startupChoices(config, "", ""), "", "")
			if err != nil || len(choices) != 2 || len(notices) != 1 || !strings.Contains(notices[0], tc.notice) {
				t.Errorf("choices %v notices %v error %v", choices, notices, err)
			}
			if tc.status == 404 {
				target, err := agentclient.ResolveContext(t.Context(), path, agentclient.Selector{Project: "demo", Environment: "prod"})
				if err != nil {
					t.Fatal(err)
				}
				if err := agentclient.CheckContext(t.Context(), server.Client(), target); err != nil {
					t.Errorf("selected v0.8.0 context: %v", err)
				}
			}
		})
	}
}

func TestUIPickerDismissalDoesNotOpenDashboard(t *testing.T) {
	for _, tc := range []struct {
		key                    tea.KeyPressMsg
		dismissed, interrupted bool
	}{
		{tea.KeyPressMsg{Code: 'q', Text: "q"}, true, false},
		{tea.KeyPressMsg{Code: tea.KeyEscape}, true, false},
		{tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}, false, true},
	} {
		model := &startupPicker{}
		model.Update(tc.key)
		if model.dismissed != tc.dismissed || model.interrupted != tc.interrupted {
			t.Errorf("key %v: dismissed %t, interrupted %t", tc.key, model.dismissed, model.interrupted)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, selected, _ := chooseContext(ctx, "", nil, strings.NewReader(""), &bytes.Buffer{})
	if selected {
		t.Fatal("canceled picker selected a dashboard")
	}
	t.Setenv("KEDGR_ENV", "")
	path := filepath.Join(t.TempDir(), "config.json")
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: "http://localhost", TokenEnv: "UI_DEMO_TOKEN"}}},
		"shop": {Environments: map[string]agentclient.Environment{"prod": {URL: "http://localhost", TokenEnv: "UI_SHOP_TOKEN"}}},
	}}
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		err  error
		code int
	}{{nil, 0}, {context.Canceled, 130}} {
		calls := 0
		choose := func(context.Context, string, []targetChoice, string, string, io.Reader, io.Writer) (scope.ID, bool, error) {
			return scope.ID{}, false, tc.err
		}
		dashboard := func(context.Context, *agentclient.Target, io.Reader, io.Writer, io.Writer) dashboardResult {
			calls++
			return dashboardResult{}
		}
		var out, errs bytes.Buffer
		code := runWithUI(t.Context(), []string{"--config", path}, strings.NewReader(""), &out, &errs, func(any) bool { return true }, choose, dashboard)
		if code != tc.code || calls != 0 {
			t.Errorf("code %d dashboard calls %d", code, calls)
		}
	}
}
