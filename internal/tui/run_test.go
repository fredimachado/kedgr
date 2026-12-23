package tui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/scope"

	tea "charm.land/bubbletea/v2"
)

// isolatedUserConfig points the user configuration directory at a new directory for the rest of the test, clears
// KEDGR_CONFIG, and returns that directory as os.UserConfigDir reports it.
func isolatedUserConfig(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv(agentclient.ConfigEnv, "")
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("AppData", home)
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunRefusesBadArguments(t *testing.T) {
	t.Setenv(agentclient.EnvironmentEnv, "")
	for name, args := range map[string][]string{
		"unknown flag":  {"-e", "prod", "--config", "x", "--json"},
		"missing value": {"-e"},
		"bad env":       {"-e", "Prod!", "--config", "x"},
	} {
		var out, errs bytes.Buffer
		if code := Run(t.Context(), args, strings.NewReader(""), &out, &errs); code != 2 {
			t.Errorf("%s: code %d, stderr %q", name, code, errs.String())
		}
	}
}

func TestRunUsageRefusalsPrintUsage(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cli.json")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"demo":{"environments":{"dev":{"url":"http://127.0.0.1:1","token_env":"KEDGR_TEST_UI_TOKEN"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(agentclient.ConfigEnv, cfg)
	for _, tc := range []struct {
		name    string
		env     string
		args    []string
		refusal string
	}{
		{"missing value", "", []string{"-e"}, "missing value for -e"},
		{"invalid environment", "", []string{"-e", "INVALID"}, "valid -e environment required"},
		{"invalid KEDGR_ENV", "INVALID", nil, "KEDGR_ENV is not a valid environment"},
		{"invalid project", "", []string{"--project", "INVALID"}, "valid --project required"},
		{"empty config", "", []string{"--config", ""}, "--config requires a file"},
		{"unknown flag", "", []string{"--unknown"}, "unknown argument --unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(agentclient.EnvironmentEnv, tc.env)
			var out, errs bytes.Buffer
			code := Run(t.Context(), tc.args, strings.NewReader(""), &out, &errs)
			if code != 2 || out.Len() != 0 {
				t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errs.String())
			}
			if !strings.Contains(errs.String(), tc.refusal) {
				t.Errorf("stderr %q missing refusal %q", errs.String(), tc.refusal)
			}
			if !strings.Contains(errs.String(), usage) {
				t.Errorf("stderr %q missing usage line %q", errs.String(), usage)
			}
		})
	}
}

func TestRunTakesTheEnvironmentFromKedgrEnv(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cli.json")
	t.Setenv("KEDGR_TEST_UI_TOKEN", "bty.prod.secretsecretsecret")
	t.Setenv(agentclient.EnvironmentEnv, "prod")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"demo":{"environments":{"prod":{"url":"http://127.0.0.1:1","token_env":"KEDGR_TEST_UI_TOKEN"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"--config", cfg}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), "kedgr ui needs a terminal") {
		t.Fatalf("code %d, stderr %q", code, errs.String())
	}
}

func TestRunFindsTheDefaultConfigFile(t *testing.T) {
	dir := isolatedUserConfig(t)
	t.Setenv("KEDGR_TEST_UI_TOKEN", "bty.prod.secretsecretsecret")
	if err := os.MkdirAll(filepath.Join(dir, "kedgr"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `{"projects":{"demo":{"environments":{"prod":{"url":"http://127.0.0.1:1","token_env":"KEDGR_TEST_UI_TOKEN"}}}}}`
	if err := os.WriteFile(filepath.Join(dir, "kedgr", "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// Without a terminal the UI stops after the configuration is read, so the message shows that the file was found.
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "prod"}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), "kedgr ui needs a terminal") {
		t.Fatalf("code %d, stderr %q", code, errs.String())
	}
}

func TestRunNamesTheMissingDefaultFile(t *testing.T) {
	dir := isolatedUserConfig(t)
	var out, errs bytes.Buffer
	want := filepath.Join(dir, "kedgr", "config.json")
	if code := Run(t.Context(), []string{"-e", "prod"}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), want) {
		t.Fatalf("code %d, stderr %q", code, errs.String())
	}
}

func TestRunNeedsATerminal(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cli.json")
	t.Setenv("KEDGR_TEST_UI_TOKEN", "bty.prod.secretsecretsecret")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"demo":{"environments":{"prod":{"url":"http://127.0.0.1:1","token_env":"KEDGR_TEST_UI_TOKEN"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := Run(t.Context(), []string{"-e", "prod", "--config", cfg}, strings.NewReader(""), &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "kedgr ui needs a terminal") {
		t.Fatalf("code %d, stderr %q", code, errs.String())
	}
	if out.Len() != 0 || strings.Contains(errs.String(), "secretsecret") {
		t.Fatal("output holds something it should not")
	}
}

func TestRunLooksForTheProjectInTheCurrentDirectory(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "cli.json")
	t.Setenv("KEDGR_TEST_UI_TOKEN", "bty.prod.secretsecretsecret")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"demo":{"environments":{"prod":{"url":"http://127.0.0.1:1","token_env":"KEDGR_TEST_UI_TOKEN"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: other\nnetwork: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "prod", "--config", cfg}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), "no environment prod for project other in the CLI configuration") {
		t.Fatalf("code %d, stderr %q", code, errs.String())
	}
}

// switchWatchdog fails a context-switch test whose awaited event never comes. Success never waits for it.
const switchWatchdog = time.Minute

func awaitSwitch[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	watchdog := time.NewTimer(switchWatchdog)
	defer watchdog.Stop()
	select {
	case v := <-ch:
		return v
	case <-watchdog.C:
		t.Fatalf("watchdog: %s did not happen", what)
		var zero T
		return zero
	}
}

// keyFeed types into a program through a pipe, as a terminal would. Cleanup closes both ends, so neither a pending
// write nor the program's reader outlives the test.
type keyFeed struct {
	r      *os.File
	w      *os.File
	writes sync.WaitGroup
}

func newKeyFeed(t *testing.T) *keyFeed {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	k := &keyFeed{r: r, w: w}
	t.Cleanup(k.close)
	return k
}

func (k *keyFeed) close() {
	// Cleanup can run again after the program has joined.
	_ = k.r.Close()
	_ = k.w.Close()
	k.writes.Wait()
}

// send returns once the program has read every byte of keys.
func (k *keyFeed) send(t *testing.T, keys string) {
	t.Helper()
	written := make(chan error, 1)
	k.writes.Add(1)
	go func() {
		defer k.writes.Done()
		_, err := k.w.Write([]byte(keys))
		written <- err
	}()
	if err := awaitSwitch(t, written, "the program reading "+keys); err != nil {
		t.Fatal(err)
	}
}

var (
	switchDemoDev  = scope.ID{Project: "demo", Environment: "dev"}
	switchDemoProd = scope.ID{Project: "demo", Environment: "prod"}
	switchShopProd = scope.ID{Project: "shop", Environment: "prod"}
	switchNoCred   = scope.ID{Project: "nocred", Environment: "prod"}
)

type switchContext struct {
	id            scope.ID
	url, tokenEnv string
}

func writeSwitchConfig(t *testing.T, contexts ...switchContext) string {
	t.Helper()
	config := agentclient.Config{Projects: map[string]agentclient.Project{}}
	for _, c := range contexts {
		project := config.Projects[c.id.Project]
		if project.Environments == nil {
			project.Environments = map[string]agentclient.Environment{}
		}
		project.Environments[c.id.Environment] = agentclient.Environment{URL: c.url, TokenEnv: c.tokenEnv}
		config.Projects[c.id.Project] = project
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	return path
}

// switchFixture is a configuration of three contexts on three agent URLs, each with its own token, read from a
// directory without a manifest.
func switchFixture(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Setenv("UI_SWITCH_DEV_TOKEN", "dev-token")
	t.Setenv("UI_SWITCH_DEMO_TOKEN", "demo-token")
	t.Setenv("UI_SWITCH_SHOP_TOKEN", "shop-token")
	return writeSwitchConfig(t,
		switchContext{switchDemoDev, "http://127.0.0.1:1/dev", "UI_SWITCH_DEV_TOKEN"},
		switchContext{switchDemoProd, "http://127.0.0.1:1/demo", "UI_SWITCH_DEMO_TOKEN"},
		switchContext{switchShopProd, "http://127.0.0.1:2/shop", "UI_SWITCH_SHOP_TOKEN"},
	)
}

type pickAnswer struct {
	id       scope.ID
	selected bool
	err      error
}

type pickCall struct {
	project, env string
	ids          []scope.ID
}

// scriptedUI plays the picker and the dashboard for runWithUI. Each answer and result comes from its script in turn,
// and every call is recorded. It runs on the test goroutine.
type scriptedUI struct {
	t              *testing.T
	stdin          io.Reader
	stdout, stderr *bytes.Buffer
	answers        []pickAnswer
	results        []dashboardResult
	// onDashboard runs inside the dashboard call with its number, counted from 1.
	onDashboard func(n int)

	picks    []pickCall
	targets  []*agentclient.Target
	contexts []context.Context
	depths   []int
}

func newScriptedUI(t *testing.T, answers []pickAnswer, results []dashboardResult) *scriptedUI {
	return &scriptedUI{t: t, stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, answers: answers, results: results}
}

func (s *scriptedUI) choose(_ context.Context, _ string, choices []targetChoice, project, env string, in io.Reader, out io.Writer) (scope.ID, bool, error) {
	if in != s.stdin || out != io.Writer(s.stdout) {
		s.t.Error("the picker did not get the UI's terminal streams")
	}
	for i, ctx := range s.contexts {
		if ctx.Err() == nil {
			s.t.Errorf("the context of dashboard %d was live when the picker opened", i+1)
		}
	}
	var ids []scope.ID
	for _, choice := range choices {
		ids = append(ids, choice.id)
	}
	s.picks = append(s.picks, pickCall{project: project, env: env, ids: ids})
	if len(s.answers) == 0 {
		s.t.Error("the picker opened more often than scripted")
		return scope.ID{}, false, nil
	}
	answer := s.answers[0]
	s.answers = s.answers[1:]
	return answer.id, answer.selected, answer.err
}

func (s *scriptedUI) dashboard(ctx context.Context, target *agentclient.Target, in io.Reader, out, errOut io.Writer) dashboardResult {
	if in != s.stdin || out != io.Writer(s.stdout) || errOut != io.Writer(s.stderr) {
		s.t.Error("the dashboard did not get the UI's terminal streams")
	}
	if ctx.Err() != nil {
		s.t.Error("a dashboard started with an ended context")
	}
	s.depths = append(s.depths, runtime.Callers(0, make([]uintptr, 1024)))
	s.contexts = append(s.contexts, ctx)
	s.targets = append(s.targets, target)
	if s.onDashboard != nil {
		s.onDashboard(len(s.targets))
	}
	if len(s.results) == 0 {
		s.t.Error("a dashboard opened more often than scripted")
		return dashboardResult{}
	}
	result := s.results[0]
	s.results = s.results[1:]
	return result
}

func (s *scriptedUI) run(ctx context.Context, args ...string) int {
	return runWithUI(ctx, args, s.stdin, s.stdout, s.stderr, func(any) bool { return true }, s.choose, s.dashboard)
}

func (s *scriptedUI) opened() []string {
	var got []string
	for _, target := range s.targets {
		got = append(got, target.Project+"/"+target.Env)
	}
	return got
}

func TestUIResolvesFreshTargetsAfterSwitch(t *testing.T) {
	path := switchFixture(t)
	ui := newScriptedUI(t, []pickAnswer{{id: switchDemoProd, selected: true}, {id: switchShopProd, selected: true}}, []dashboardResult{{pickAgain: true}, {}})
	if code := ui.run(t.Context(), "--config", path); code != 0 {
		t.Fatalf("code %d, stderr %q", code, ui.stderr.String())
	}
	if len(ui.targets) != 2 {
		t.Fatalf("dashboards %v", ui.opened())
	}
	for i, want := range []struct{ id, url, token string }{
		{"demo/prod", "http://127.0.0.1:1/demo", "demo-token"},
		{"shop/prod", "http://127.0.0.1:2/shop", "shop-token"},
	} {
		got := ui.targets[i]
		if got.Project+"/"+got.Env != want.id || got.Base.String() != want.url || got.Token != want.token {
			t.Errorf("dashboard %d target %s at %s with token %q, want %+v", i+1, got.Project+"/"+got.Env, got.Base, got.Token, want)
		}
	}
	if ui.targets[0] == ui.targets[1] || ui.contexts[0] == ui.contexts[1] {
		t.Error("the second dashboard reused the first one's target or context")
	}
	if t.Context().Err() != nil || ui.contexts[1].Err() == nil {
		t.Error("the last dashboard's context must end with it while the UI's context lives on")
	}
}

func TestUIContextSwitchReusesTerminal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sequential terminal programs require console input on Windows; an anonymous pipe cannot cancel a pending read")
	}
	path := switchFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	feed := newKeyFeed(t)
	pickers := make(chan int, 2)
	dashboards := make(chan scope.ID, 2)
	var previous context.Context
	var n int
	choose := func(pctx context.Context, _ string, choices []targetChoice, _, _ string, in io.Reader, out io.Writer) (scope.ID, bool, error) {
		if previous != nil && previous.Err() == nil {
			return scope.ID{}, false, errors.New("previous dashboard context is still live")
		}
		var selected scope.ID
		m := newStartupPicker(pctx, choices, nil, &selected, nil)
		defer m.stopReads()
		n++
		pickers <- n
		_, err := tea.NewProgram(m, tea.WithContext(pctx), tea.WithoutSignalHandler(), tea.WithInput(in), tea.WithOutput(out)).Run()
		return selected, !m.dismissed, err
	}
	dashboard := func(dctx context.Context, target *agentclient.Target, in io.Reader, out, errOut io.Writer) dashboardResult {
		previous = dctx
		dashboards <- scope.ID{Project: target.Project, Environment: target.Env}
		return runDashboard(dctx, target, in, out, errOut)
	}
	codes := make(chan int, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		codes <- runWithUI(ctx, []string{"--config", path}, feed.r, io.Discard, io.Discard, func(any) bool { return true }, choose, dashboard)
	}()
	t.Cleanup(func() { cancel(); feed.close(); <-finished })
	awaitSwitch(t, pickers, "the initial picker")
	feed.send(t, "\r")
	awaitSwitch(t, dashboards, "the initial dashboard")
	feed.send(t, "c")
	select {
	case <-pickers:
	case code := <-codes:
		t.Fatalf("UI exited %d instead of reopening the picker", code)
	case <-time.After(switchWatchdog):
		t.Fatal("watchdog: the second picker did not open")
	}
	feed.send(t, "/shop\r")
	if got := awaitSwitch(t, dashboards, "the switched dashboard"); got != switchShopProd {
		t.Fatalf("second dashboard %v, want %v", got, switchShopProd)
	}
	feed.send(t, "q")
	if code := awaitSwitch(t, codes, "the UI quitting"); code != 0 {
		t.Fatalf("UI exited %d", code)
	}
}

func TestUIReopensPickerAfterDirectSelection(t *testing.T) {
	all := []scope.ID{switchDemoDev, switchDemoProd, switchShopProd}
	for _, tc := range []struct {
		name      string
		args      []string
		kedgrEnv  string
		manifest  string
		firstPick *pickCall
	}{
		{name: "explicit environment and project", args: []string{"-e", "prod", "--project", "demo"}},
		{name: "explicit environment", args: []string{"-e", "dev"}},
		{name: "project filter", args: []string{"--project", "demo"}, firstPick: &pickCall{project: "demo", ids: []scope.ID{switchDemoDev, switchDemoProd}}},
		{name: "shell environment and manifest project", kedgrEnv: "prod", manifest: "project: demo\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := switchFixture(t)
			t.Setenv(agentclient.EnvironmentEnv, tc.kedgrEnv)
			if tc.manifest != "" {
				if err := os.WriteFile("kedgr.yml", []byte(tc.manifest), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var answers []pickAnswer
			var want []pickCall
			if tc.firstPick != nil {
				answers = append(answers, pickAnswer{id: tc.firstPick.ids[0], selected: true})
				want = append(want, *tc.firstPick)
			}
			answers = append(answers, pickAnswer{id: switchShopProd, selected: true})
			want = append(want, pickCall{ids: all})
			ui := newScriptedUI(t, answers, []dashboardResult{{pickAgain: true}, {}})
			if code := ui.run(t.Context(), append(tc.args, "--config", path)...); code != 0 {
				t.Fatalf("code %d, stderr %q", code, ui.stderr.String())
			}
			if len(ui.picks) != len(want) {
				t.Fatalf("picker calls %+v, want %+v", ui.picks, want)
			}
			for i := range want {
				got := ui.picks[i]
				if got.project != want[i].project || got.env != want[i].env || !slices.Equal(got.ids, want[i].ids) {
					t.Errorf("picker %d got filters %q/%q and %v, want %+v", i+1, got.project, got.env, got.ids, want[i])
				}
			}
			if opened := ui.opened(); len(opened) != 2 || opened[1] != "shop/prod" {
				t.Errorf("dashboards %v", opened)
			}
		})
	}
	t.Run("single context", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv(agentclient.EnvironmentEnv, "")
		t.Setenv("UI_SWITCH_DEMO_TOKEN", "demo-token")
		path := writeSwitchConfig(t, switchContext{switchDemoProd, "http://127.0.0.1:1/demo", "UI_SWITCH_DEMO_TOKEN"})
		ui := newScriptedUI(t, []pickAnswer{{id: switchDemoProd, selected: true}, {}}, []dashboardResult{{pickAgain: true}, {pickAgain: true}})
		if code := ui.run(t.Context(), "--config", path); code != 0 {
			t.Fatalf("code %d, stderr %q", code, ui.stderr.String())
		}
		if len(ui.picks) != 2 || !slices.Equal(ui.picks[0].ids, []scope.ID{switchDemoProd}) || len(ui.targets) != 2 {
			t.Fatalf("one context must still reopen the picker: picks %+v, dashboards %v", ui.picks, ui.opened())
		}
	})
}

func TestUIRepeatedSwitchAndDismissal(t *testing.T) {
	t.Run("many switches, then dismissal", func(t *testing.T) {
		path := switchFixture(t)
		const switches = 12
		var answers []pickAnswer
		var results []dashboardResult
		for i := range switches {
			answers = append(answers, pickAnswer{id: []scope.ID{switchDemoProd, switchShopProd}[i%2], selected: true})
			results = append(results, dashboardResult{pickAgain: true})
		}
		answers = append(answers, pickAnswer{})
		ui := newScriptedUI(t, answers, results)
		if code := ui.run(t.Context(), "--config", path); code != 0 {
			t.Fatalf("dismissal: code %d, stderr %q", code, ui.stderr.String())
		}
		if len(ui.targets) != switches || len(ui.picks) != switches+1 {
			t.Fatalf("%d dashboards and %d pickers", len(ui.targets), len(ui.picks))
		}
		for i, depth := range ui.depths {
			if depth != ui.depths[0] {
				t.Fatalf("dashboard %d ran %d frames deep, the first %d: each switch must not nest the next", i+1, depth, ui.depths[0])
			}
		}
	})
	for _, tc := range []struct {
		name       string
		answers    []pickAnswer
		results    []dashboardResult
		code       int
		dashboards int
		stderr     string
	}{
		{"interrupted picker", []pickAnswer{{id: switchDemoProd, selected: true}, {err: context.Canceled}}, []dashboardResult{{pickAgain: true}}, 130, 1, ""},
		{"interrupted dashboard", []pickAnswer{{id: switchDemoProd, selected: true}}, []dashboardResult{{code: 130}}, 130, 1, ""},
		{"failed dashboard", []pickAnswer{{id: switchDemoProd, selected: true}}, []dashboardResult{{code: 1}}, 1, 1, ""},
		{"failed picker", []pickAnswer{{id: switchDemoProd, selected: true}, {err: errors.New("terminal gone")}}, []dashboardResult{{pickAgain: true}}, 1, 1, "ui stopped: terminal gone"},
		{"failed resolution", []pickAnswer{{id: switchDemoProd, selected: true}, {id: switchNoCred, selected: true}}, []dashboardResult{{pickAgain: true}}, 1, 1, "nocred"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			switchFixture(t)
			t.Setenv("UI_SWITCH_NOCRED_TOKEN", "")
			path := writeSwitchConfig(t,
				switchContext{switchDemoProd, "http://127.0.0.1:1/demo", "UI_SWITCH_DEMO_TOKEN"},
				switchContext{switchNoCred, "http://127.0.0.1:1/nocred", "UI_SWITCH_NOCRED_TOKEN"},
			)
			ui := newScriptedUI(t, tc.answers, tc.results)
			if code := ui.run(t.Context(), "--config", path); code != tc.code || len(ui.targets) != tc.dashboards || !strings.Contains(ui.stderr.String(), tc.stderr) {
				t.Fatalf("code %d, dashboards %v, stderr %q", code, ui.opened(), ui.stderr.String())
			}
			if len(ui.answers) != 0 || len(ui.results) != 0 {
				t.Fatalf("unplayed script: answers %+v, results %+v", ui.answers, ui.results)
			}
		})
	}
	t.Run("configuration emptied before the return", func(t *testing.T) {
		path := switchFixture(t)
		ui := newScriptedUI(t, []pickAnswer{{id: switchDemoProd, selected: true}}, []dashboardResult{{pickAgain: true}})
		ui.onDashboard = func(int) {
			if err := agentclient.WriteConfig(path, agentclient.Config{}); err != nil {
				t.Error(err)
			}
		}
		if code := ui.run(t.Context(), "--config", path); code != 1 || !strings.Contains(ui.stderr.String(), "no contexts configured") || len(ui.picks) != 1 {
			t.Fatalf("code %d, pickers %d, stderr %q", code, len(ui.picks), ui.stderr.String())
		}
	})
}

// switchAgent is a fake agent whose agent read and stats stream stay open until their requests end, and say when.
type switchAgent struct {
	infoStarted, infoStopped, statsStarted, statsStopped chan struct{}
	logsStarted, logsStopped                             chan struct{}
}

func newSwitchAgent() *switchAgent {
	return &switchAgent{make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)}
}

// signalOnce never blocks the handler: the test reads only the first of each event.
func signalOnce(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (a *switchAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const prefix = "/v1/projects/demo/environments/prod/"
	started, stopped := a.infoStarted, a.infoStopped
	switch {
	case r.URL.Path == prefix+"agent":
	case r.URL.Path == prefix+"stats" && r.URL.Query().Get("watch") == "1":
		started, stopped = a.statsStarted, a.statsStopped
	case r.URL.Path == prefix+"apps/image:stream-app/logs":
		started, stopped = a.logsStarted, a.logsStopped
	default:
		http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		return
	}
	if started != a.infoStarted {
		// Headers now, so only the end of the request closes the stream.
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// A failed flush ends the request, which the test observes.
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
	}
	signalOnce(started)
	<-r.Context().Done()
	signalOnce(stopped)
}

// The picker holds the next selection until the old stream and pending request have ended.
func TestUIContextSwitchStopsStreams(t *testing.T) {
	for _, stream := range []string{"stats", "logs"} {
		t.Run(stream, func(t *testing.T) { testUIContextSwitchStopsStream(t, stream) })
	}
}

func testUIContextSwitchStopsStream(t *testing.T, stream string) {
	agent := newSwitchAgent()
	srv := httptest.NewServer(agent)
	t.Cleanup(srv.Close)
	t.Chdir(t.TempDir())
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Setenv("UI_SWITCH_DEMO_TOKEN", "demo-token")
	t.Setenv("UI_SWITCH_SHOP_TOKEN", "shop-token")
	path := writeSwitchConfig(t,
		switchContext{switchDemoProd, srv.URL, "UI_SWITCH_DEMO_TOKEN"},
		switchContext{switchShopProd, "http://127.0.0.1:1", "UI_SWITCH_SHOP_TOKEN"},
	)
	ctx, cancel := context.WithCancel(t.Context())
	keys := newKeyFeed(t)

	pickerOpened := make(chan bool, 1) // whether the first dashboard's context was still live
	answers := make(chan scope.ID)
	second := make(chan *agentclient.Target, 1)
	var first context.Context
	dashboard := func(dctx context.Context, target *agentclient.Target, in io.Reader, out, errOut io.Writer) dashboardResult {
		if first == nil {
			first = dctx
			if stream == "logs" {
				model := NewModel(newClient(dctx, target), target.Env, time.Now)
				model.logs.app = "image:stream-app"
				_, err := tea.NewProgram(model, tea.WithContext(dctx), tea.WithoutSignalHandler(), tea.WithInput(in), tea.WithOutput(out)).Run()
				model.shutdown()
				return model.exitResult(err, errOut)
			}
			return runDashboard(dctx, target, in, out, errOut)
		}
		select {
		case second <- target:
		case <-dctx.Done():
		}
		return dashboardResult{}
	}
	choose := func(cctx context.Context, _ string, _ []targetChoice, _, _ string, _ io.Reader, _ io.Writer) (scope.ID, bool, error) {
		select {
		case pickerOpened <- first != nil && first.Err() == nil:
		case <-cctx.Done():
			return scope.ID{}, false, cctx.Err()
		}
		select {
		case id := <-answers:
			return id, true, nil
		case <-cctx.Done():
			return scope.ID{}, false, cctx.Err()
		}
	}
	codes := make(chan int, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		codes <- runWithUI(ctx, []string{"-e", "prod", "--project", "demo", "--config", path}, keys.r, io.Discard, io.Discard, func(any) bool { return true }, choose, dashboard)
	}()
	t.Cleanup(func() {
		cancel()
		keys.close()
		<-finished
	})

	started, stopped := agent.statsStarted, agent.statsStopped
	if stream == "logs" {
		started, stopped = agent.logsStarted, agent.logsStopped
		keys.send(t, "2")
	} else {
		keys.send(t, "3")
	}
	awaitSwitch(t, started, "the first dashboard's "+stream+" stream")
	awaitSwitch(t, agent.infoStarted, "the first dashboard's agent read")
	keys.send(t, "c")
	if live := awaitSwitch(t, pickerOpened, "the picker after c"); live {
		t.Fatal("the picker opened while the first dashboard's context was live")
	}
	awaitSwitch(t, stopped, "the end of the old "+stream+" stream")
	awaitSwitch(t, agent.infoStopped, "the end of the old agent read")
	answers <- switchShopProd
	target := awaitSwitch(t, second, "the second dashboard")
	if target.Project != "shop" || target.Token != "shop-token" || target.Base.String() != "http://127.0.0.1:1" {
		t.Fatalf("second dashboard target %s/%s at %s", target.Project, target.Env, target.Base)
	}
	if code := awaitSwitch(t, codes, "the end of the UI"); code != 0 {
		t.Fatalf("code %d", code)
	}
}

// TestRunDashboardReportsHowItEnded drives a real dashboard over a pipe with each ending key.
func TestRunDashboardReportsHowItEnded(t *testing.T) {
	for _, tc := range []struct {
		name, keys string
		want       dashboardResult
	}{
		{"contexts", "c", dashboardResult{pickAgain: true}},
		{"quit", "q", dashboardResult{}},
		{"interrupt", "\x03", dashboardResult{code: 130}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("UI_SWITCH_DEMO_TOKEN", "demo-token")
			t.Setenv(agentclient.EnvironmentEnv, "")
			path := writeSwitchConfig(t, switchContext{switchDemoProd, "http://127.0.0.1:1", "UI_SWITCH_DEMO_TOKEN"})
			target, err := agentclient.ResolveContext(t.Context(), path, agentclient.Selector{Project: "demo", Environment: "prod"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			keys := newKeyFeed(t)
			results := make(chan dashboardResult, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				results <- runDashboard(ctx, target, keys.r, io.Discard, io.Discard)
			}()
			t.Cleanup(func() {
				cancel()
				keys.close()
				<-finished
			})
			keys.send(t, tc.keys)
			if got := awaitSwitch(t, results, "the end of the dashboard"); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// failInputReader ends the program the way a broken terminal does: the first Read fails.
type failInputReader struct{ err error }

func (r failInputReader) Read([]byte) (int, error) { return 0, r.err }

// TestUIPickerReportsTerminalReadFailure drives the real context picker through runWithUI with a failing input reader.
func TestUIPickerReportsTerminalReadFailure(t *testing.T) {
	path := switchFixture(t)
	var out, errs bytes.Buffer
	dashboards := 0
	dashboard := func(context.Context, *agentclient.Target, io.Reader, io.Writer, io.Writer) dashboardResult {
		dashboards++
		return dashboardResult{}
	}
	code := runWithUI(t.Context(), []string{"--config", path}, failInputReader{errors.New("read input: device gone")}, &out, &errs, func(any) bool { return true }, chooseFilteredContext, dashboard)
	if code != 1 || errs.String() != "ui stopped: read input: device gone\n" || dashboards != 0 {
		t.Fatalf("code %d dashboards %d stderr %q", code, dashboards, errs.String())
	}
}

// TestRunDashboardReportsTerminalReadFailure drives the real event loop with a failing input reader.
// A pending return to the picker must not win over the failure.
func TestRunDashboardReportsTerminalReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pickAgain bool
	}{
		{"idle", false},
		{"returning to picker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestModel(t, 120, 40)
			m.pickAgain = tc.pickAgain
			var errs bytes.Buffer
			inputErr := errors.New("read input: device gone with secret-token-value")
			_, err := tea.NewProgram(m, tea.WithContext(t.Context()), tea.WithoutSignalHandler(), tea.WithInput(failInputReader{inputErr}), tea.WithOutput(io.Discard)).Run()
			m.shutdown()
			got := m.exitResult(err, &errs)
			wantPrint := "ui stopped: read input: device gone with [redacted]\n"
			if got != (dashboardResult{code: 1}) || errs.String() != wantPrint {
				t.Fatalf("got %+v, stderr %q", got, errs.String())
			}
		})
	}
}
