package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"kedgr/internal/agentclient"
	"kedgr/internal/scope"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type targetChoice struct {
	id         scope.ID
	url        string
	group      string // Display and filter only.
	configured bool
	directory  string
}

func addLinkDetails(path string, choices []targetChoice) ([]targetChoice, string) {
	links, err := agentclient.ReadProjectLinks(path)
	for i := range choices {
		if !choices[i].configured {
			continue
		}
		switch {
		case err != nil:
			choices[i].directory = "link unavailable"
		case links[choices[i].id.Project] != "":
			choices[i].directory = links[choices[i].id.Project]
		default:
			choices[i].directory = "unlinked"
		}
	}
	if err != nil {
		return choices, err.Error()
	}
	return choices, ""
}

func startupChoices(c agentclient.Config, project, env string) []targetChoice {
	var choices []targetChoice
	for _, id := range c.SortedIDs() {
		if !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) || id.CheckLength() != nil {
			continue
		}
		if (project != "" && id.Project != project) || (env != "" && id.Environment != env) {
			continue
		}
		entry := c.Projects[id.Project].Environments[id.Environment]
		u, err := agentclient.ParseAgentURL(entry.URL)
		url := "<invalid URL>"
		if err == nil {
			url = u.String()
		}
		group := url
		if agentclient.ValidHostLabel(entry.Host) {
			group = entry.Host
		}
		choices = append(choices, targetChoice{id: id, url: url, group: group, configured: true})
	}
	return choices
}

func mergeHostedChoices(choices []targetChoice, url string, ids []scope.ID) []targetChoice {
	for _, id := range ids {
		found := false
		for _, choice := range choices {
			if choice.url == url && choice.id == id {
				found = true
				break
			}
		}
		if !found {
			choices = append(choices, targetChoice{id: id, url: url})
		}
	}
	return choices
}

func discoveryNotice(err error) string {
	if errors.Is(err, agentclient.ErrListingUnavailable) {
		return "Hosted listing unavailable; showing configured contexts."
	}
	return err.Error()
}

func chooseContext(ctx context.Context, path string, choices []targetChoice, stdin io.Reader, stdout io.Writer) (scope.ID, bool, error) {
	return chooseFilteredContext(ctx, path, choices, "", "", stdin, stdout)
}

func chooseFilteredContext(ctx context.Context, path string, choices []targetChoice, project, env string, stdin io.Reader, stdout io.Writer) (scope.ID, bool, error) {
	choices, notices, err := discoverChoices(ctx, path, choices, project, env)
	if err != nil {
		return scope.ID{}, false, err
	}
	choices, notice := addLinkDetails(path, choices)
	if notice != "" {
		notices = append(notices, notice)
	}
	client := agentclient.NewHTTPClient()
	defer client.CloseIdleConnections()
	var selected scope.ID
	model := newStartupPicker(ctx, choices, notices, &selected, readFleetRow(path, client))
	defer model.stopReads()
	if model.field == nil {
		return scope.ID{}, false, nil
	}
	_, err = tea.NewProgram(model, tea.WithContext(ctx), tea.WithoutSignalHandler(), tea.WithInput(stdin), tea.WithOutput(stdout)).Run()
	if model.interrupted {
		return scope.ID{}, false, context.Canceled
	}
	if model.dismissed {
		return scope.ID{}, false, nil
	}
	if uiCancelled(err) {
		return scope.ID{}, false, context.Canceled
	}
	if err != nil {
		return scope.ID{}, false, errors.New(uiStoppedText(err))
	}
	return selected, true, nil
}

func newStartupPicker(ctx context.Context, choices []targetChoice, notices []string, selected *scope.ID, read fleetReader) *startupPicker {
	m := &startupPicker{
		selected: selected, query: textinput.New(), notices: viewport.New(),
		statuses: make(map[scope.ID]fleetStatus), width: 80,
	}
	configured := make(map[scope.ID]string)
	for _, choice := range choices {
		if choice.configured {
			configured[choice.id] = choice.url
			m.rows = append(m.rows, choice)
		}
	}
	for _, choice := range choices {
		if choice.configured {
			continue
		}
		if url, found := configured[choice.id]; found {
			notices = append(notices, fmt.Sprintf("%s at %s: not configured here; this config uses %s for it", choice.id, choice.url, url))
		} else {
			notices = append(notices, fmt.Sprintf("%s at %s: not configured; add it with kedgr context add", choice.id, choice.url))
		}
	}
	if len(m.rows) == 0 {
		return &startupPicker{}
	}
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.read = read
	slices.SortStableFunc(m.rows, func(a, b targetChoice) int { return strings.Compare(a.group, b.group) })
	m.query.SetVirtualCursor(false)
	m.field = huh.NewSelect[scope.ID]().Title("Choose a context").Options(m.options()...).Value(selected)
	keymap := huh.NewDefaultKeyMap()
	keymap.Select.Filter.SetEnabled(false)
	m.form = huh.NewForm(huh.NewGroup(m.field)).WithKeyMap(keymap).WithShowHelp(true)
	m.form.SubmitCmd = tea.Quit
	m.form.CancelCmd = tea.Quit
	m.notices.SoftWrap = true
	for i := range notices {
		notices[i] = agentclient.TerminalSafe(notices[i])
	}
	m.noticeText = notices
	m.notices.SetContent(strings.Join(notices, "\n"))
	return m
}

func discoverChoices(ctx context.Context, path string, choices []targetChoice, project, env string) ([]targetChoice, []string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var urls []string
	groups := map[string][]scope.ID{}
	for _, choice := range choices {
		if _, err := agentclient.ParseAgentURL(choice.url); err != nil {
			continue
		}
		if _, ok := groups[choice.url]; !ok {
			urls = append(urls, choice.url)
		}
		groups[choice.url] = append(groups[choice.url], choice.id)
	}
	client := agentclient.NewHTTPClient()
	defer client.CloseIdleConnections()
	var notices []string
	for _, url := range urls {
		ids, err := agentclient.HostedEnvironments(ctx, client, path, groups[url])
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			notices = append(notices, url+": "+discoveryNotice(err))
			continue
		}
		var filtered []scope.ID
		for _, id := range ids {
			if (project == "" || id.Project == project) && (env == "" || id.Environment == env) {
				filtered = append(filtered, id)
			}
		}
		choices = mergeHostedChoices(choices, url, filtered)
	}
	return choices, notices, nil
}

type startupPicker struct {
	ctx                    context.Context
	cancel                 context.CancelFunc
	read                   fleetReader
	readMu                 sync.Mutex
	reads                  sync.WaitGroup
	form                   *huh.Form
	field                  *huh.Select[scope.ID]
	rows                   []targetChoice
	statuses               map[scope.ID]fleetStatus
	query                  textinput.Model
	filtering              bool
	selected               *scope.ID
	notices                viewport.Model
	noticeText             []string
	width, height          int
	dismissed, interrupted bool
}

func (m *startupPicker) visibleRows() []targetChoice {
	query := strings.ToLower(m.query.Value())
	if query == "" {
		return m.rows
	}
	var rows []targetChoice
	for _, row := range m.rows {
		if strings.Contains(strings.ToLower(row.group), query) || strings.Contains(strings.ToLower(row.id.String()), query) {
			rows = append(rows, row)
		}
	}
	return rows
}

func (m *startupPicker) options() []huh.Option[scope.ID] {
	rows := m.visibleRows()
	budget := max(m.width-4, 0)
	hostWidth, idWidth, outcomeWidth := fleetWidths(rows, budget)
	options := make([]huh.Option[scope.ID], 0, len(rows))
	for i, row := range rows {
		var host string
		if i == 0 || row.group != rows[i-1].group {
			host = sanitize(row.group)
		}
		health, outcome := "checking…", ""
		if status, ok := m.statuses[row.id]; ok {
			health, outcome = status.cells(outcomeWidth)
		}
		label := fit(host, hostWidth) + fleetGap + fit(row.id.String(), idWidth) + fleetGap + fit(health, fleetHealthWidth) + fleetGap + outcome
		options = append(options, huh.NewOption(clip(label, budget), row.id))
	}
	return options
}

// pickerRebuildMsg makes huh rebuild the group's cached view without interpreting a key.
type pickerRebuildMsg struct{}

func (m *startupPicker) refresh() {
	rows := m.visibleRows()
	if len(rows) == 0 {
		return // huh ignores empty options. The picker renders the empty result.
	}
	in := func(id scope.ID) bool {
		return slices.ContainsFunc(rows, func(row targetChoice) bool { return row.id == id })
	}
	keep := rows[0].id
	if id, ok := m.field.Hovered(); ok && in(id) {
		keep = id
	} else if in(*m.selected) {
		keep = *m.selected
	}
	*m.selected = keep
	m.field.Options(m.options()...)
	m.form.Update(pickerRebuildMsg{})
}

func (m *startupPicker) editFilter(msg tea.Msg) tea.Cmd {
	before := m.query.Value()
	var cmd tea.Cmd
	m.query, cmd = m.query.Update(msg)
	if m.query.Value() != before {
		m.refresh()
	}
	return cmd
}

func (m *startupPicker) Init() tea.Cmd {
	return tea.Batch(append([]tea.Cmd{m.form.Init()}, m.readCmds()...)...)
}

func (m *startupPicker) readCmds() []tea.Cmd {
	if m.read == nil {
		return nil
	}
	ids := make([]scope.ID, 0, len(m.rows))
	for _, row := range m.rows {
		ids = append(ids, row.id)
	}
	cmds := fleetCmds(m.ctx, ids, fleetReadLimit, m.read)
	for i, cmd := range cmds {
		cmds[i] = func() tea.Msg {
			m.readMu.Lock()
			if m.ctx.Err() != nil {
				m.readMu.Unlock()
				return nil
			}
			m.reads.Add(1)
			m.readMu.Unlock()
			defer m.reads.Done()
			return cmd()
		}
	}
	return cmds
}

func (m *startupPicker) stopReads() {
	if m.cancel != nil {
		// Cancel under the registration lock so commands starting later cannot join the group.
		m.readMu.Lock()
		m.cancel()
		m.readMu.Unlock()
		m.reads.Wait()
	}
}

func (m *startupPicker) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if len(m.noticeText) > 0 {
		defer func() {
			if m.height > 0 {
				m.notices.SetHeight(max(m.height-lipgloss.Height(m.pickerView())-2, 1))
			}
		}()
	}
	var filterCmd tea.Cmd
	if key, ok := msg.(tea.KeyPressMsg); ok {
		name := key.String()
		if name == "ctrl+c" {
			m.interrupted = true
			m.stopReads()
			return m, tea.Quit
		}
		if m.filtering {
			switch name {
			case "esc":
				m.filtering = false
				m.query.Blur()
				if len(m.visibleRows()) == 0 {
					m.query.Reset()
					m.refresh()
				}
				return m, nil
			case "up", "down", "enter":
				if len(m.visibleRows()) == 0 {
					return m, nil
				}
			default:
				return m, m.editFilter(key)
			}
		} else {
			switch name {
			case "esc", "q":
				m.dismissed = true
				m.stopReads()
				return m, tea.Quit
			case "/":
				m.filtering = true
				m.query.Focus()
				return m, nil
			case "pgdown":
				m.notices.PageDown()
				return m, nil
			case "pgup":
				m.notices.PageUp()
				return m, nil
			}
		}
	} else if m.filtering {
		filterCmd = m.editFilter(msg)
		if _, paste := msg.(tea.PasteMsg); paste {
			return m, filterCmd
		}
	}
	if m.form == nil {
		return m, nil
	}
	switch event := msg.(type) {
	case fleetMsg:
		m.statuses[event.id] = event.status
		m.refresh()
		return m, filterCmd
	case tea.WindowSizeMsg:
		m.width, m.height = event.Width, event.Height
		m.notices.SetWidth(event.Width)
		m.form.WithWidth(event.Width).WithHeight(min(max(event.Height-6, 4), 12))
		m.refresh()
	}
	_, cmd := m.form.Update(msg)
	if m.form.State != huh.StateNormal {
		m.stopReads()
	}
	return m, tea.Batch(filterCmd, cmd)
}

func (m *startupPicker) pickerView() string {
	var view string
	if m.filtering && len(m.visibleRows()) == 0 {
		view = "Choose a context\nno match"
	} else {
		view = m.form.View()
	}
	view += "\n" + m.directoryLine()
	if query := m.query.Value(); m.filtering || query != "" {
		view += "\n" + m.filterLine(query)
	}
	if m.filtering {
		return view + "\nesc apply"
	}
	return view + "\n/ filter"
}

func (m *startupPicker) directoryLine() string {
	id, ok := m.field.Hovered()
	if !ok {
		return ""
	}
	for _, row := range m.visibleRows() {
		if row.id == id {
			return clip("Manifest directory: "+sanitize(row.directory), m.width)
		}
	}
	return ""
}

func (m *startupPicker) filterLine(query string) string {
	width := max(m.width-1, 0)
	total := lipgloss.Width(query)
	if total <= width {
		return "/" + query
	}
	cursor := lipgloss.Width(string([]rune(query)[:m.query.Position()]))
	start := min(max(cursor-width+1, 0), total-width)
	visible := ansi.Cut(query, start, start+width)
	if lipgloss.Width(visible) > width {
		// Cut may keep the whole grapheme that straddles the left edge.
		first, _ := ansi.FirstGraphemeCluster(visible, ansi.GraphemeWidth)
		visible = strings.TrimPrefix(visible, first)
	}
	return "/" + visible
}

func (m *startupPicker) View() tea.View {
	if m.form == nil {
		return tea.NewView("")
	}
	view := m.pickerView()
	if len(m.noticeText) > 0 {
		view += "\nNotices (PgUp/PgDn):\n" + m.notices.View()
	}
	return tea.NewView(view)
}
