package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"kedgr/internal/agentclient"
	"kedgr/internal/scope"
)

type contextListRow struct {
	Project      string `json:"project"`
	Environment  string `json:"environment"`
	URL          string `json:"url"`
	TokenEnv     string `json:"token_env"`
	TokenSet     bool   `json:"token_set"`
	TokenStored  bool   `json:"token_stored"`
	Check        string `json:"check,omitempty"`
	storedStatus string
}

type checkedAnchor struct {
	target *agentclient.Target
	err    error
}

type contextGroup struct {
	url    string
	labels []string
	rows   []contextListRow
	hosted []scope.ID
	notice string
}

func contextGroups(c agentclient.Config, rows []contextListRow) []contextGroup {
	var groups []contextGroup
	indexes := map[string]int{}
	for _, row := range rows {
		entry := c.Projects[row.Project].Environments[row.Environment]
		url := "<invalid context>"
		if u, err := agentclient.ParseAgentURL(entry.URL); err == nil {
			url = u.String()
		}
		i, ok := indexes[url]
		if !ok {
			i = len(groups)
			indexes[url] = i
			groups = append(groups, contextGroup{url: url})
		}
		g := &groups[i]
		g.rows = append(g.rows, row)
		if agentclient.ValidHostLabel(entry.Host) && !slices.Contains(g.labels, entry.Host) {
			g.labels = append(g.labels, entry.Host)
		}
	}
	slices.SortFunc(groups, func(a, b contextGroup) int { return strings.Compare(a.url, b.url) })
	for i := range groups {
		slices.Sort(groups[i].labels)
		slices.SortFunc(groups[i].rows, compareContextRows)
	}
	return groups
}

func compareContextRows(a, b contextListRow) int {
	if n := strings.Compare(a.Project, b.Project); n != 0 {
		return n
	}
	return strings.Compare(a.Environment, b.Environment)
}

func discoverContextGroups(ctx context.Context, client *http.Client, groups []contextGroup, anchors map[scope.ID]checkedAnchor) error {
	for i := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		g := &groups[i]
		if _, err := agentclient.ParseAgentURL(g.url); err != nil {
			continue
		}
		ids := make([]scope.ID, 0, len(g.rows))
		for _, row := range g.rows {
			ids = append(ids, scope.ID{Project: row.Project, Environment: row.Environment})
		}
		hosted, err := agentclient.HostedEnvironmentsWithResolver(ctx, client, ids, func(id scope.ID) (*agentclient.Target, error) {
			anchor, ok := anchors[id]
			if !ok {
				return nil, errors.New("invalid context")
			}
			return anchor.target, anchor.err
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			switch {
			case errors.Is(err, agentclient.ErrListingUnavailable):
				g.notice = "Hosted listing unavailable; showing configured contexts."
			case errors.Is(err, agentclient.ErrInvalidResponse):
				g.notice = "Hosted listing failed: invalid agent response"
			default:
				var status *agentclient.HTTPStatusError
				var missing *agentclient.MissingTokenError
				switch {
				case errors.As(err, &status):
					g.notice = fmt.Sprintf("Hosted listing failed: HTTP %d", status.Status)
				case errors.As(err, &missing):
					g.notice = "Hosted listing failed: no token"
				default:
					g.notice = "Hosted listing failed: agent connection failed or invalid context"
				}
			}
			continue
		}
		for _, id := range hosted {
			if !slices.Contains(ids, id) && !slices.Contains(g.hosted, id) {
				g.hosted = append(g.hosted, id)
			}
		}
		slices.SortFunc(g.hosted, func(a, b scope.ID) int { return strings.Compare(a.String(), b.String()) })
	}
	return nil
}

func printContextTree(out io.Writer, groups []contextGroup, links agentclient.ProjectLinks, checked bool) error {
	var b strings.Builder
	configured := map[string]bool{}
	for _, g := range groups {
		b.WriteString(terminalSafe(g.url))
		if len(g.labels) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(g.labels, ", "))
		}
		b.WriteByte('\n')
		rows := slices.Clone(g.rows)
		for _, row := range g.rows {
			configured[row.Project] = true
		}
		for _, id := range g.hosted {
			rows = append(rows, contextListRow{Project: id.Project, Environment: id.Environment, storedStatus: "unconfigured"})
		}
		slices.SortFunc(rows, compareContextRows)
		for _, row := range rows {
			dir := links[row.Project]
			if dir == "" {
				dir = "unlinked"
			}
			credential := row.storedStatus
			switch {
			case row.TokenSet:
				credential = "token set"
			case row.TokenStored:
				credential = "token stored"
			case row.storedStatus == "not stored":
				credential = "unconfigured"
			}
			fmt.Fprintf(&b, "  %s/%s  %s  %s", terminalSafe(row.Project), terminalSafe(row.Environment), terminalSafe(dir), credential)
			if checked && row.Check != "" {
				fmt.Fprintf(&b, "  %s", terminalSafe(row.Check))
			}
			b.WriteByte('\n')
		}
		if g.notice != "" {
			fmt.Fprintf(&b, "  %s\n", g.notice)
		}
	}
	var orphans []string
	for project := range links {
		if !configured[project] {
			orphans = append(orphans, project)
		}
	}
	slices.Sort(orphans)
	if len(orphans) > 0 {
		b.WriteString("Orphaned links\n")
		for _, project := range orphans {
			fmt.Fprintf(&b, "  %s  %s\n", project, terminalSafe(links[project]))
		}
	}
	if len(groups) == 0 && len(orphans) == 0 {
		b.WriteString("no contexts configured\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}
