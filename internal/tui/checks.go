package tui

import (
	"strings"

	"kedgr/internal/api"

	tea "charm.land/bubbletea/v2"
)

type checksMsg struct {
	gen    int
	rows   []api.CheckState
	target *detailModel
	err    string
}

func (c *client) fetchChecks() tea.Cmd {
	return c.fetch("checks", "checks", "", func(data []byte) (tea.Msg, error) {
		rows, err := decodeJSON[[]api.CheckState](data)
		for i := range rows {
			rows[i].Name = c.target.Redact(rows[i].Name)
			rows[i].State = c.target.Redact(rows[i].State)
			rows[i].Detail = c.target.Redact(rows[i].Detail)
		}
		return checksMsg{rows: rows}, err
	})
}

func (m *Model) detailChecks() tea.Cmd {
	d := m.detail
	if d == nil {
		return nil
	}
	if _, managed := actionTarget(d.app); !managed || d.app.AppKey == "" {
		return nil
	}
	d.checksGen++
	gen := d.checksGen
	fetch := m.c.fetchChecks()
	return m.start("checks", func() tea.Msg {
		switch msg := fetch().(type) {
		case checksMsg:
			msg.target, msg.gen = d, gen
			return msg
		case errMsg:
			return checksMsg{target: d, gen: gen, err: msg.text}
		}
		return checksMsg{target: d, gen: gen, err: "checks unavailable"}
	})
}

func (d *detailModel) vulnerabilityLines(st styles, width int) []string {
	if _, managed := actionTarget(d.app); !managed || d.app.AppKey == "" {
		return nil
	}
	var rows []api.CheckState
	for _, row := range d.checks {
		name, ok := strings.CutPrefix(row.Name, "vulnerabilities:")
		if !ok {
			continue
		}
		app, role, ok := strings.Cut(name, "/")
		if !ok || app != d.app.AppKey {
			continue
		}
		for _, r := range d.app.Roles {
			if role == r.Name {
				rows = append(rows, row)
				break
			}
		}
	}
	lines := []string{st.section("Checks", plural(len(rows), "check"))}
	if d.checksErr != "" {
		lines = append(lines, st.warn.Render("  unavailable"))
	}
	if d.checks == nil && d.checksErr == "" {
		return append(lines, st.faint.Render("  loading"))
	}
	if len(rows) == 0 && d.checks != nil {
		return append(lines, st.faint.Render("  no checks"))
	}
	for _, row := range rows[:min(len(rows), 20)] {
		style := st.muted
		switch row.State {
		case "critical":
			style = st.err
		case "warning":
			style = st.warn
		case "ok":
			style = st.ok
		}
		text := clip(sanitize(row.Name), 128) + " " + clip(sanitize(row.State), 32) + ": " + clip(sanitize(row.Detail), 512)
		for _, line := range wrapIndent(text, max(width-2, 10), 0) {
			lines = append(lines, "  "+style.Render(line))
		}
	}
	if len(rows) > 20 {
		lines = append(lines, st.faint.Render("  more omitted"))
	}
	return lines
}
