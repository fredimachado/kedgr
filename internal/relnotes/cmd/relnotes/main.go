// Command relnotes prints release notes for a tag, previews HEAD, or checks a PR body from stdin with -check.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"kedgr/internal/relnotes"
	"kedgr/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv("GITHUB_REPOSITORY"), os.Stdin, os.Stdout, os.Stderr, output))
}

func run(args []string, repo string, stdin io.Reader, stdout, stderr io.Writer, output func(string, ...string) (string, error)) int {
	var notes string
	var err error
	if len(args) == 1 && args[0] == "-check" {
		var body []byte
		body, err = io.ReadAll(stdin)
		if err == nil {
			err = relnotes.CheckReleaseNote(string(body))
		}
	} else {
		notes, err = render(args, repo, output)
	}
	if err == nil {
		_, err = io.WriteString(stdout, notes)
	}
	if err != nil {
		fmt.Fprintln(stderr, "relnotes:", err)
		return 1
	}
	return 0
}

var squashPR = regexp.MustCompile(` \(#([1-9][0-9]*)\)$`)

func render(args []string, repo string, output func(string, ...string) (string, error)) (string, error) {
	if len(args) > 1 {
		return "", errors.New("usage: relnotes [-check | tag]")
	}
	if repo == "" {
		return "", errors.New("set GITHUB_REPOSITORY to owner/repo")
	}

	var current string
	target := "HEAD"
	if len(args) == 1 {
		current = args[0]
		if _, ok := version.Compare(current, current); !version.IsRelease(current) || !ok {
			return "", fmt.Errorf("invalid release tag %q", current)
		}
		target = "refs/tags/" + current
	}

	tags, err := output("gh", "api", "--paginate", "--method", "GET", "repos/"+repo+"/releases",
		"--jq", ".[] | select(.draft | not) | .tag_name")
	if err != nil {
		return "", err
	}
	prev := previousTag(strings.Fields(tags), current)
	if current == "" {
		sha, err := output("git", "rev-parse", "--verify", target)
		if err != nil {
			return "", err
		}
		current = strings.TrimSpace(sha)
	}
	revisions := target
	if prev != "" {
		revisions = "refs/tags/" + prev + ".." + target
	}
	history, err := output("git", "log", "--first-parent", "--reverse", "--format=%H %s", revisions, "--")
	if err != nil {
		return "", err
	}

	var prs []relnotes.PR
	var commits []relnotes.Commit
	seen := make(map[string]bool)
	for line := range strings.Lines(history) {
		sha, subject, ok := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		if !ok {
			continue
		}
		match := squashPR.FindStringSubmatch(subject)
		if match == nil {
			commits = append(commits, relnotes.Commit{Subject: subject, URL: "https://github.com/" + repo + "/commit/" + sha})
			continue
		}
		number := match[1]
		if seen[number] {
			continue
		}
		body, err := output("gh", "api", "--method", "GET", "repos/"+repo+"/pulls/"+number,
			"--jq", "{number, title, url: .html_url, body}")
		if err != nil {
			return "", fmt.Errorf("read PR #%s: %w", number, err)
		}
		var pr relnotes.PR
		if err := json.Unmarshal([]byte(body), &pr); err != nil {
			return "", fmt.Errorf("decode PR #%s: %w", number, err)
		}
		prs = append(prs, pr)
		seen[number] = true
	}
	return relnotes.Render(current, prev, prs, commits), nil
}

// previousTag includes prereleases only when the target is a prerelease.
func previousTag(tags []string, current string) string {
	includePrereleases := isPrerelease(current)
	var prev string
	for _, tag := range tags {
		if !version.IsRelease(tag) || (!includePrereleases && isPrerelease(tag)) {
			continue
		}
		ceiling := current
		if ceiling == "" {
			ceiling = tag
		}
		if cmp, ok := version.Compare(tag, ceiling); !ok || current != "" && cmp >= 0 {
			continue
		}
		if cmp, _ := version.Compare(tag, prev); prev == "" || cmp > 0 {
			prev = tag
		}
	}
	return prev
}

func isPrerelease(tag string) bool {
	version, _, _ := strings.Cut(tag, "+")
	return strings.Contains(version, "-")
}

func output(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(exit.Stderr)))
		}
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return string(out), nil
}
