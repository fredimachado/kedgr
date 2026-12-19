// Package relnotes renders Kedgr's operator-facing release notes.
package relnotes

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// PR is a pull request included in the release.
type PR struct {
	Number           int
	Title, URL, Body string
}

// Commit is a direct commit included in the release.
type Commit struct {
	Subject, URL string
}

// Render creates release Markdown in the order supplied for each section.
func Render(version, prevVersion string, prs []PR, commits []Commit) string {
	var upgrades, changes, other strings.Builder
	var internal []string
	for _, pr := range prs {
		link := fmt.Sprintf("[#%d](%s)", pr.Number, pr.URL)
		notes, actions := parseBlocks(pr.Body)
		hasAction := false
		for _, action := range actions {
			if strings.TrimSpace(action) == "NONE" {
				continue
			}
			fmt.Fprintf(&upgrades, "%s\n\n(%s)\n\n", action, link)
			hasAction = true
		}
		hasChange := false
		for _, note := range notes {
			if strings.TrimSpace(note) == "NONE" {
				continue
			}
			fmt.Fprintf(&changes, "%s\n\n(%s)\n\n", note, link)
			hasChange = true
		}
		if !hasChange && !hasAction && (len(notes) > 0 || len(actions) > 0) {
			internal = append(internal, link)
		}
		if len(notes) == 0 && len(actions) == 0 {
			fmt.Fprintf(&other, "- %s (%s)\n", pr.Title, link)
		}
	}
	for _, commit := range commits {
		fmt.Fprintf(&other, "- %s ([commit](%s))\n", commit.Subject, commit.URL)
	}

	var result strings.Builder
	if upgrades.Len() > 0 {
		result.WriteString("## Upgrade actions\n\n")
		result.WriteString(upgrades.String())
	}
	if changes.Len() > 0 {
		result.WriteString("## Changes\n\n")
		result.WriteString(changes.String())
	}
	if len(internal) > 0 {
		noun := "PRs"
		if len(internal) == 1 {
			noun = "PR"
		}
		fmt.Fprintf(&result, "## Internal\n\n%d internal %s (%s).\n\n", len(internal), noun, strings.Join(internal, ", "))
	}
	if other.Len() > 0 {
		result.WriteString("## Other changes\n\n")
		result.WriteString(other.String())
		result.WriteByte('\n')
	}
	if prevVersion != "" {
		fmt.Fprintf(&result, "**Full Changelog**: https://github.com/fredimachado/kedgr/compare/%s...%s\n", prevVersion, version)
	}
	return result.String()
}

var fenceLine = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")

// CheckReleaseNote requires a closed, nonempty release-note block, including NONE.
func CheckReleaseNote(body string) error {
	notes, _ := parseBlocks(body)
	if len(notes) == 0 {
		return errors.New("PR body needs a nonempty, closed release-note fence; use NONE for internal changes")
	}
	return nil
}

func parseBlocks(body string) (notes, upgrades []string) {
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	var fence, kind string
	var start int
	for i, line := range lines {
		match := fenceLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		run, info := match[1], strings.TrimSpace(match[2])
		if fence == "" {
			if run[0] == '`' && strings.Contains(info, "`") {
				continue
			}
			fence, kind, start = run, info, i+1
			continue
		}
		if !strings.HasPrefix(run, fence) || info != "" {
			continue
		}
		if kind == "release-note" || kind == "upgrade-action" {
			content := strings.Trim(strings.Join(lines[start:i], "\n"), "\n")
			if strings.TrimSpace(content) != "" {
				if kind == "release-note" {
					notes = append(notes, content)
				} else {
					upgrades = append(upgrades, content)
				}
			}
		}
		fence = ""
	}
	return notes, upgrades
}
