package tui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/scope"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

func reviewPicker(t *testing.T, choices []targetChoice, notices []string) (*startupPicker, *scope.ID) {
	t.Helper()
	selected := new(scope.ID)
	m := newStartupPicker(t.Context(), choices, notices, selected, nil)
	t.Cleanup(m.stopReads)
	m.Init()
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	return m, selected
}

func linkedPickerChoices(t *testing.T) ([]targetChoice, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	root := filepath.VolumeName(path) + string(filepath.Separator)
	demo, shop := filepath.Join(root, "demo"), filepath.Join(root, "shop")
	if err := agentclient.WriteProjectLinks(path, agentclient.ProjectLinks{"demo": demo, "shop": shop, "remote": shop}); err != nil {
		t.Fatal(err)
	}
	choices, notice := addLinkDetails(path, []targetChoice{
		{id: scope.ID{Project: "demo", Environment: "dev"}, configured: true},
		{id: scope.ID{Project: "demo", Environment: "prod"}, configured: true},
		{id: scope.ID{Project: "shop", Environment: "prod"}, configured: true},
		{id: scope.ID{Project: "remote", Environment: "prod"}},
	})
	if notice != "" {
		t.Fatal(notice)
	}
	return choices, demo, shop
}

func assertPickerDirectory(t *testing.T, m *startupPicker, want string) {
	t.Helper()
	view := ansi.Strip(m.View().Content)
	if !strings.Contains(view, "Manifest directory: "+want) {
		t.Fatalf("missing directory %q: %q", want, view)
	}
}

func TestStartupPickerShowsHoveredManifestDirectory(t *testing.T) {
	choices, demo, shop := linkedPickerChoices(t)
	m, _ := reviewPicker(t, choices, nil)
	assertPickerDirectory(t, m, demo)
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	assertPickerDirectory(t, m, demo)
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	assertPickerDirectory(t, m, shop)
	if len(m.rows) != 3 || choices[3].directory != "" {
		t.Fatal("a link made the remote-only pair selectable")
	}
}

func TestStartupPickerKeepsDirectoryThroughRefreshAndFilter(t *testing.T) {
	choices, _, shop := linkedPickerChoices(t)
	m, selected := reviewPicker(t, choices, nil)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
	assertPickerDirectory(t, m, shop)
	m.Update(fleetMsg{id: choices[2].id, status: fleetStatus{failure: "no token"}})
	assertPickerDirectory(t, m, shop)
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m.Update(tea.PasteMsg{Content: "shop"})
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	assertPickerDirectory(t, m, shop)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.form.State != huh.StateCompleted || *selected != choices[2].id {
		t.Fatalf("selected %v in state %v", *selected, m.form.State)
	}
}

func TestStartupPickerKeepsHealthSeparateFromLinks(t *testing.T) {
	for _, directory := range []string{filepath.Join(filepath.VolumeName(t.TempDir())+string(filepath.Separator), "demo"), "unlinked", "link unavailable"} {
		choices := []targetChoice{
			{id: scope.ID{Project: "healthy", Environment: "prod"}, configured: true, directory: directory},
			{id: scope.ID{Project: "unhealthy", Environment: "prod"}, configured: true, directory: directory},
			{id: scope.ID{Project: "offline", Environment: "prod"}, configured: true, directory: directory},
			{id: scope.ID{Project: "missing", Environment: "prod"}, configured: true, directory: directory},
		}
		m, _ := reviewPicker(t, choices, nil)
		for i, health := range []string{"healthy", "unhealthy"} {
			m.Update(fleetMsg{id: choices[i].id, status: newFleetStatus(agentclient.ContextStatus{
				Apps:      []api.App{fleetTestApp(health, nil)},
				Operation: &api.Operation{Kind: "deploy", App: "web", State: "rolled_back"},
			}, nil)})
		}
		m.Update(fleetMsg{id: choices[2].id, status: fleetStatus{failure: "unreachable"}})
		m.Update(fleetMsg{id: choices[3].id, status: fleetStatus{failure: "no token"}})
		view := ansi.Strip(m.View().Content)
		for _, want := range []string{"● healthy", "✖ unhealthy", "unreachable", "no token", "web: rolled back"} {
			if !strings.Contains(view, want) {
				t.Fatalf("missing %q: %q", want, view)
			}
		}
		assertPickerDirectory(t, m, directory)
	}
}

func TestStartupPickerSurvivesBrokenProjectLinks(t *testing.T) {
	for _, broken := range []string{"malformed", "unreadable", "missing"} {
		t.Run(broken, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			links := filepath.Join(filepath.Dir(path), "config.links.json")
			if broken == "malformed" {
				if err := os.WriteFile(links, []byte(`{"secret-token":`), 0600); err != nil {
					t.Fatal(err)
				}
			} else if broken == "unreadable" {
				if err := os.Mkdir(links, 0700); err != nil {
					t.Fatal(err)
				}
			}
			choices, notice := addLinkDetails(path, []targetChoice{{id: scope.ID{Project: "demo", Environment: "prod"}, configured: true}})
			want := "link unavailable"
			var notices []string
			if broken == "missing" {
				want = "unlinked"
			} else {
				if notice == "" || strings.Contains(notice, "secret-token") {
					t.Fatalf("unsafe or absent notice: %q", notice)
				}
				notices = append(notices, notice)
			}
			m, selected := reviewPicker(t, choices, notices)
			assertPickerDirectory(t, m, want)
			drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
			if m.form.State != huh.StateCompleted || *selected != choices[0].id {
				t.Fatal("broken links prevented selection")
			}
			_, _, err := chooseFilteredContext(t.Context(), path, choices, "", "", strings.NewReader("q"), io.Discard)
			if err != nil && strings.Contains(err.Error(), "project links") {
				t.Fatalf("links error aborted the picker: %v", err)
			}
		})
	}
}

func TestStartupPickerFitsDirectoryAndNotices(t *testing.T) {
	choices, _, _ := linkedPickerChoices(t)
	for i := range choices {
		choices[i].directory = "/safe/\x1b[31m\n\t" + strings.Repeat("界", 100) + "TAIL"
	}
	var notices []string
	for range 20 {
		notices = append(notices, "Hosted listing unavailable; showing configured contexts.")
	}
	m, _ := reviewPicker(t, choices, notices)
	for _, size := range []tea.WindowSizeMsg{{Width: 80, Height: 24}, {Width: 120, Height: 40}} {
		m.Update(size)
		view := ansi.Strip(m.View().Content)
		if len(strings.Split(view, "\n")) >= size.Height {
			t.Fatalf("view leaves no spare row at height %d: %q", size.Height, view)
		}
		for _, line := range strings.Split(view, "\n") {
			if lipgloss.Width(line) > size.Width {
				t.Fatalf("line exceeds %d cells: %q", size.Width, line)
			}
		}
		if !strings.Contains(view, "Manifest directory: /safe/") || strings.ContainsAny(m.directoryLine(), "\x1b\n\t") {
			t.Fatalf("unsafe or missing detail: %q", view)
		}
	}
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m.Update(tea.PasteMsg{Content: "no-such-project"})
	if view := ansi.Strip(m.View().Content); !strings.Contains(view, "no match") || strings.Contains(view, "/safe/") {
		t.Fatalf("stale no-match detail: %q", view)
	}
}

func TestStartupPickerCancelsReadsWhenItCloses(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  tea.KeyPressMsg
	}{
		{"q", tea.KeyPressMsg{Code: 'q', Text: "q"}},
		{"Esc", tea.KeyPressMsg{Code: tea.KeyEscape}},
		{"Ctrl-C", tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}},
		{"Enter", tea.KeyPressMsg{Code: tea.KeyEnter}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				id := scope.ID{Project: "demo", Environment: "prod"}
				release := make(chan struct{})
				var started, cancelled bool
				read := func(ctx context.Context, _ scope.ID) fleetStatus {
					started = true
					select {
					case <-ctx.Done():
						cancelled = true
					case <-release:
					}
					return fleetStatus{}
				}
				m := newStartupPicker(t.Context(), []targetChoice{{id: id, configured: true}}, nil, new(scope.ID), read)
				var reads sync.WaitGroup
				defer func() {
					close(release)
					m.stopReads()
					reads.Wait()
				}()
				init := m.Init()
				if init == nil {
					t.Fatal("picker returned no initial command")
				}
				batch, ok := init().(tea.BatchMsg)
				if !ok || len(batch) != 2 {
					t.Fatalf("picker init must batch the form and the row read, got %d commands", len(batch))
				}
				done := make(chan tea.Msg, 1)
				reads.Go(func() { done <- batch[1]() })
				synctest.Wait()
				if !started || cancelled {
					t.Fatalf("before closing: started = %t, cancelled = %t", started, cancelled)
				}
				if tc.name == "Enter" {
					drivePicker(m, tc.key)
					if m.form.State != huh.StateCompleted || *m.selected != id {
						t.Fatalf("Enter submitted %v in state %v", *m.selected, m.form.State)
					}
				} else {
					_, quit := m.Update(tc.key)
					if quit == nil {
						t.Fatal("closing key returned no quit command")
					}
					if _, quits := quit().(tea.QuitMsg); !quits {
						t.Fatal("closing key did not quit")
					}
				}
				synctest.Wait()
				if !cancelled {
					t.Fatal("closing the picker did not cancel the read")
				}
				waitFleetMessage(t, done)
			})
		})
	}
}

func TestStartupPickerDrainsReadsBeforeClosing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cleaned := make(chan struct{})
		release := sync.OnceFunc(func() { close(cleaned) })
		cancelled := make(chan struct{})
		read := func(ctx context.Context, _ scope.ID) fleetStatus {
			select {
			case <-ctx.Done():
				close(cancelled)
				<-cleaned
			case <-cleaned:
			}
			return fleetStatus{}
		}
		checkPickerDrain(t, read, cancelled, release)
	})
}

func TestStartupPickerAbandonsBlockedSavedTokenLookup(t *testing.T) {
	t.Setenv("PICKER_BLOCKED_TOKEN", "")
	path := filepath.Join(t.TempDir(), "config.json")
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: "http://localhost", TokenEnv: "PICKER_BLOCKED_TOKEN"}}},
	}}
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		close bool
	}{{"close", true}, {"timeout", false}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const storeWait = 5 * time.Second
				entered, release := make(chan struct{}), make(chan struct{})
				store := credtest.NewMemory()
				store.OnCall, store.Block = func() { close(entered) }, release
				oldStore, oldWait := agentclient.TokenStore, agentclient.StoreWait
				agentclient.TokenStore, agentclient.StoreWait = store, storeWait
				m := newStartupPicker(t.Context(), startupChoices(config, "", ""), nil, new(scope.ID), readFleetRow(path, nil))
				var workers sync.WaitGroup
				defer func() {
					close(release)
					m.stopReads()
					workers.Wait()
					store.Wait()
					agentclient.TokenStore, agentclient.StoreWait = oldStore, oldWait
				}()
				m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
				if !strings.Contains(m.View().Content, "checking…") {
					t.Fatal("row must start in checking state")
				}
				cmd := m.readCmds()[0]
				result := make(chan tea.Msg, 1)
				start := time.Now()
				workers.Go(func() { result <- cmd() })
				select {
				case <-entered:
				case <-time.After(fleetTestWatchdog):
					t.Fatal("reader did not enter the saved-token lookup")
				}
				if tc.close {
					closed := make(chan tea.Msg, 1)
					workers.Go(func() {
						_, quit := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
						if quit == nil {
							closed <- nil
							return
						}
						closed <- quit()
					})
					if _, ok := waitFleetMessage(t, closed).(tea.QuitMsg); !ok {
						t.Fatal("q did not quit")
					}
					waitFleetMessage(t, result)
					if elapsed := time.Since(start); elapsed != 0 {
						t.Errorf("q took %s of virtual time, want immediate cancellation", elapsed)
					}
					return
				}
				m.Update(waitFleetMessage(t, result))
				if elapsed := time.Since(start); elapsed != storeWait {
					t.Errorf("row finished after %s, want the store timeout %s", elapsed, storeWait)
				}
				if view := ansi.Strip(m.View().Content); strings.Contains(view, "checking…") || !strings.Contains(view, "no token") {
					t.Errorf("timed-out row must show no token: %q", view)
				}
			})
		})
	}
}

func checkPickerDrain(t *testing.T, read fleetReader, observed <-chan struct{}, release func()) {
	t.Helper()
	id := scope.ID{Project: "demo", Environment: "prod"}
	m := newStartupPicker(t.Context(), []targetChoice{{id: id, configured: true}}, nil, new(scope.ID), read)
	finished := make(chan tea.Msg, 1)
	var workers sync.WaitGroup
	defer func() {
		release()
		m.stopReads()
		workers.Wait()
	}()
	cmd := m.readCmds()[0]
	workers.Go(func() { cmd() })
	synctest.Wait()
	workers.Go(func() {
		drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
		finished <- m.form.State
	})
	synctest.Wait()
	select {
	case <-observed:
	default:
		t.Fatal("reader did not signal the expected event")
	}
	select {
	case <-finished:
		t.Fatal("picker finished while a read still owned cleanup")
	default:
	}
	release()
	if state := waitFleetMessage(t, finished); state != huh.StateCompleted {
		t.Errorf("picker finished in state %v", state)
	}
}

func TestStartupPickerScrollsLongFilterWithinWidth(t *testing.T) {
	m, _ := reviewPicker(t, []targetChoice{{id: scope.ID{Project: "demo", Environment: "prod"}, configured: true}}, nil)
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	query := "start-" + strings.Repeat("界", 50) + "-end"
	m.Update(tea.PasteMsg{Content: query})
	check := func(want, hidden string) {
		t.Helper()
		for _, line := range strings.Split(ansi.Strip(m.View().Content), "\n") {
			if !strings.HasPrefix(line, "/") {
				continue
			}
			if lipgloss.Width(line) > 80 || !strings.Contains(line, want) || strings.Contains(line, hidden) {
				t.Errorf("query line = %q, want %q within 80 cells", line, want)
			}
			return
		}
		t.Error("query line missing")
	}
	check("-end", "start-")
	m.Update(tea.KeyPressMsg{Code: tea.KeyHome})
	check("start-", "-end")
	if m.query.Value() != query {
		t.Error("the query was truncated before matching")
	}
}

func drivePicker(m *startupPicker, key tea.KeyPressMsg) {
	_, cmd := m.Update(key)
	cmds := []tea.Cmd{cmd}
	for range 8 {
		var next []tea.Cmd
		for _, cmd := range cmds {
			if cmd == nil {
				continue
			}
			switch msg := cmd().(type) {
			case nil:
			case tea.BatchMsg:
				next = append(next, msg...)
			default:
				_, followup := m.Update(msg)
				if m.form.State != huh.StateNormal {
					return
				}
				next = append(next, followup)
			}
		}
		if len(next) == 0 {
			return
		}
		cmds = next
	}
}

func TestStartupPickerKeepsSelectionVisibleWithManyNotices(t *testing.T) {
	choices := []targetChoice{
		{id: scope.ID{Project: "demo", Environment: "prod"}, url: "http://agent", configured: true},
		{id: scope.ID{Project: "shop", Environment: "prod"}, url: "http://agent", configured: true},
	}
	for i := range 12 {
		choices = append(choices, targetChoice{id: scope.ID{Project: fmt.Sprintf("remote%02d", i), Environment: "dev"}, url: "http://agent"})
	}
	m, selected := reviewPicker(t, choices, nil)
	m.Update(fleetMsg{id: choices[1].id, status: fleetStatus{failure: "no token"}})
	for _, want := range []scope.ID{choices[0].id, choices[1].id} {
		view := ansi.Strip(m.View().Content)
		if len(strings.Split(view, "\n")) > 24 || !strings.Contains(view, want.String()) || *selected != want {
			t.Fatalf("selection %v is not visible in 80x24: %q", *selected, view)
		}
		m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	var views strings.Builder
	for range 48 {
		view := ansi.Strip(m.View().Content)
		if !strings.Contains(view, selected.String()) {
			t.Fatalf("selection disappeared while paging: %q", view)
		}
		views.WriteString(view)
		m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	}
	for i := range 12 {
		if name := fmt.Sprintf("remote%02d/dev", i); !strings.Contains(views.String(), name) {
			t.Errorf("notice %s was unreachable", name)
		}
	}
}

func TestStartupPickerShowsStatusOnItsRowAt80Columns(t *testing.T) {
	choices := []targetChoice{
		{id: scope.ID{Project: "demo", Environment: "prod"}, group: "rack-a", configured: true},
		{id: scope.ID{Project: "shop-" + strings.Repeat("x", 18), Environment: "prod"}, group: "rack-b" + strings.Repeat("b", 18), configured: true},
	}
	m, selected := reviewPicker(t, choices, nil)
	if view := ansi.Strip(m.View().Content); strings.Count(view, "checking…") != 2 {
		t.Errorf("unread rows: %q", view)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m.Update(fleetMsg{id: choices[0].id, status: fleetStatus{failure: "no token"}})
	setOperation := func(state string) {
		m.Update(fleetMsg{id: choices[1].id, status: newFleetStatus(agentclient.ContextStatus{
			Apps:      []api.App{fleetTestApp("healthy", nil)},
			Operation: &api.Operation{Kind: "deploy", App: "payments-worker", State: state},
		}, nil)})
	}
	setOperation("rolled_back")
	var demo, shop string
	for _, line := range strings.Split(ansi.Strip(m.View().Content), "\n") {
		if lipgloss.Width(line) > 80 {
			t.Errorf("line exceeds 80 cells: %q", line)
		}
		if strings.Contains(line, "demo/prod") {
			demo = line
		}
		if strings.Contains(line, "shop-") {
			shop = line
		}
	}
	if !strings.Contains(demo, "no token") || !strings.Contains(shop, "● healthy") || !strings.Contains(shop, "rolled back") {
		t.Errorf("rendered rows: demo = %q, shop = %q", demo, shop)
	}
	if *selected != choices[1].id {
		t.Errorf("selected %v after refresh, want %v", *selected, choices[1].id)
	}
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m.Update(tea.PasteMsg{Content: choices[1].group})
	setOperation("failed")
	if view := ansi.Strip(m.View().Content); strings.Contains(view, "demo/prod") || !strings.Contains(view, "failed") || !strings.Contains(view, "esc apply") {
		t.Errorf("view after a status message while filtering: %q", view)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	setOperation("interrupted")
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if view := ansi.Strip(m.View().Content); strings.Contains(view, "demo/prod") || !strings.Contains(view, "interrupted") {
		t.Errorf("view after refreshing the applied filter: %q", view)
	}
	drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.form.State != huh.StateCompleted || *selected != choices[1].id {
		t.Errorf("submitted %v in state %v, want %v", *selected, m.form.State, choices[1].id)
	}
}

func TestStartupPickerFilterDoesNotDismiss(t *testing.T) {
	choices := []targetChoice{
		{id: scope.ID{Project: "demo", Environment: "prod"}, url: "http://agent", configured: true},
		{id: scope.ID{Project: "qa", Environment: "prod"}, url: "http://agent", configured: true},
	}
	m, selected := reviewPicker(t, choices, nil)
	if view := ansi.Strip(m.View().Content); !strings.Contains(view, "/ filter") {
		t.Errorf("missing filter hint: %q", view)
	}
	for _, key := range []tea.KeyPressMsg{{Code: '/', Text: "/"}, {Code: 'q', Text: "q"}, {Code: 'a', Text: "a"}} {
		m.Update(key)
		if m.dismissed || m.interrupted {
			t.Fatalf("filter key %v dismissed the picker", key)
		}
	}
	if view := ansi.Strip(m.View().Content); !strings.Contains(view, "esc apply") || !strings.Contains(view, "qa/prod") || strings.Contains(view, "demo/prod") {
		t.Errorf("view while editing the filter = %q", view)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.dismissed || m.interrupted {
		t.Fatal("applying the filter dismissed the picker")
	}
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.refresh()
	if view := ansi.Strip(m.View().Content); !strings.Contains(view, "qa/prod") || strings.Contains(view, "demo/prod") {
		t.Errorf("filter view = %q", view)
	}
	drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.form.State != huh.StateCompleted || *selected != choices[1].id {
		t.Errorf("filter submitted %v in state %v, want %v", *selected, m.form.State, choices[1].id)
	}
	m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if !m.dismissed {
		t.Error("q outside filtering did not dismiss")
	}
}

func TestStartupPickerShowsNoMatchAndRecovers(t *testing.T) {
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: "http://agent/a", Host: "rack-a"}}},
		"qa":   {Environments: map[string]agentclient.Environment{"prod": {URL: "http://agent/b", Host: "rack-b"}}},
	}}
	choices := startupChoices(config, "", "")
	m, selected := reviewPicker(t, choices, nil)
	before := *selected
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	for range 2 {
		m.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	}
	view := ansi.Strip(m.View().Content)
	if !strings.Contains(view, "Choose a context\nno match") || strings.Contains(view, "demo/prod") || strings.Contains(view, "qa/prod") {
		t.Errorf("no-match view = %q", view)
	}
	drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.form.State != huh.StateNormal || *selected != before || m.dismissed {
		t.Fatalf("Enter on no match selected %v in state %v, dismissed = %t", *selected, m.form.State, m.dismissed)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	if after := ansi.Strip(m.View().Content); after != view || *selected != before {
		t.Errorf("Down on no match selected %v, view = %q", *selected, after)
	}
	for range 2 {
		m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	m.Update(tea.PasteMsg{Content: "rack-b"})
	if view := ansi.Strip(m.View().Content); !strings.Contains(view, "qa/prod") || strings.Contains(view, "demo/prod") {
		t.Errorf("view after entering the host label = %q", view)
	}
	drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.form.State != huh.StateCompleted || *selected != choices[1].id {
		t.Errorf("filter submitted %v in state %v, want %v", *selected, m.form.State, choices[1].id)
	}
}

func TestStartupPickerKeepsTheHoveredRowAcrossRefreshes(t *testing.T) {
	choices := []targetChoice{
		{id: scope.ID{Project: "demo", Environment: "prod"}, url: "http://agent", configured: true},
		{id: scope.ID{Project: "shop", Environment: "prod"}, url: "http://agent", configured: true},
	}
	m, selected := reviewPicker(t, choices, nil)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
	if got, ok := m.field.Hovered(); !ok || got != choices[1].id || *selected != choices[0].id {
		t.Fatalf("End hovered %v, bound value %v", got, *selected)
	}
	m.refresh()
	if *selected != choices[1].id {
		t.Errorf("refresh kept bound value %v, want hovered row %v", *selected, choices[1].id)
	}
	m.Update(tea.WindowSizeMsg{Width: 90, Height: 24})
	drivePicker(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.form.State != huh.StateCompleted || *selected != choices[1].id {
		t.Errorf("refresh submitted %v in state %v, want %v", *selected, m.form.State, choices[1].id)
	}
}

func TestStartupChoicesUseHostLabelsForPickerGroups(t *testing.T) {
	const url = "http://agent/a"
	for _, tc := range []struct{ host, want string }{
		{"rack-1", "rack-1"},
		{"", url},
		{"bad label", url},
	} {
		config := agentclient.Config{Projects: map[string]agentclient.Project{
			"demo": {Environments: map[string]agentclient.Environment{"prod": {URL: url, Host: tc.host}}},
		}}
		choices := startupChoices(config, "", "")
		if len(choices) != 1 || choices[0].group != tc.want || choices[0].url != url {
			t.Errorf("host %q: choices = %+v, want group %q and URL %q", tc.host, choices, tc.want, url)
		}
	}
}

func TestStartupPickerNoticeForUnconfiguredPair(t *testing.T) {
	choices := []targetChoice{
		{id: scope.ID{Project: "shop", Environment: "prod"}, url: "http://agent/a", configured: true},
		{id: scope.ID{Project: "remote", Environment: "dev"}, url: "http://agent/a"},
	}
	m, _ := reviewPicker(t, choices, nil)
	want := "remote/dev at http://agent/a: not configured; add it with kedgr context add"
	if len(m.noticeText) != 1 || m.noticeText[0] != want {
		t.Fatalf("notice = %q, want %q", m.noticeText, want)
	}
}

func TestStartupPickerNoticeForPairConfiguredOnAnotherAgent(t *testing.T) {
	t.Setenv("UI_DEMO_TOKEN", "")
	t.Setenv("UI_SHOP_TOKEN", "shop-secret-token")
	t.Setenv("UI_REMOTE_TOKEN", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `["demo/prod","shop/prod","remote/dev"]`)
	}))
	defer server.Close()
	config := agentclient.Config{Projects: map[string]agentclient.Project{
		"demo":   {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL + "/a", TokenEnv: "UI_DEMO_TOKEN"}}},
		"shop":   {Environments: map[string]agentclient.Environment{"prod": {URL: server.URL + "/a", TokenEnv: "UI_SHOP_TOKEN"}}},
		"remote": {Environments: map[string]agentclient.Environment{"dev": {URL: server.URL + "/b", TokenEnv: "UI_REMOTE_TOKEN"}}},
	}}
	path := filepath.Join(t.TempDir(), "O’Brien config.json")
	if err := agentclient.WriteConfig(path, config); err != nil {
		t.Fatal(err)
	}
	choices, notices, err := discoverChoices(context.Background(), path, startupChoices(config, "", ""), "", "")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := reviewPicker(t, choices, notices)
	want := "remote/dev at " + server.URL + "/a: not configured here; this config uses " + server.URL + "/b for it"
	found := false
	for _, notice := range m.noticeText {
		if notice == want {
			found = true
		}
		if strings.Contains(notice, "shop-secret-token") || strings.Contains(notice, "UI_SHOP_TOKEN") || strings.Contains(notice, "O’Brien") {
			t.Fatalf("notice exposed credential: %s", notice)
		}
	}
	if !found {
		t.Fatalf("notices = %q, want %q", m.noticeText, want)
	}
}
