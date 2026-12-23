package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	repo       = "fredimachado/kedgr"
	prSubject  = "1111111111111111111111111111111111111111 Fix a redraw (#11)\n"
	pr11       = `{"number":11,"title":"Fix a redraw","url":"https://github.com/fredimachado/kedgr/pull/11"}`
	headSHA    = "4444444444444444444444444444444444444444"
	versionTag = "v0.10.0"
)

var releaseArgs = []string{"api", "--paginate", "--method", "GET", "repos/" + repo + "/releases",
	"--jq", ".[] | select(.draft | not) | .tag_name"}

type lookup struct {
	body string
	err  error
}

func TestRunChecksPRBody(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantCode   int
	}{
		{"missing", "Ordinary PR description.", 1},
		{"empty", "```release-note\n \t\n```", 1},
		{"NONE", "```release-note\nNONE\n```", 0},
		{"text", "```release-note\nFix deploy output.\n```", 0},
		{"inside another fence", "~~~markdown\n```release-note\nExample only.\n```\n~~~", 1},
		{"unclosed", "```release-note\nUnfinished.", 1},
		{"upgrade only", "```upgrade-action\nRestart the agent.\n```", 1},
		{"CRLF", "```release-note\r\nNONE\r\n```\r\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			output := func(name string, args ...string) (string, error) {
				t.Fatalf("check must not run external commands: %s %q", name, args)
				return "", nil
			}
			code := run([]string{"-check"}, "", strings.NewReader(tc.body), &stdout, &stderr, output)
			if code != tc.wantCode {
				t.Errorf("exit %d, want %d; stderr: %s", code, tc.wantCode, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty output", stdout.String())
			}
			if tc.wantCode == 0 && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty output", stderr.String())
			}
			if tc.wantCode != 0 && !strings.Contains(stderr.String(), "release-note") {
				t.Errorf("stderr = %q, want release-note guidance", stderr.String())
			}
		})
	}
}

func TestRunCheckReportsReadError(t *testing.T) {
	var stdout, stderr strings.Builder
	code := run([]string{"-check"}, "", iotest.ErrReader(errors.New("read failed")), &stdout, &stderr, nil)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "read failed") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

func fixtureOutput(t *testing.T, tags string, history map[string]string, prs map[string]lookup) func(string, ...string) (string, error) {
	t.Helper()
	return func(name string, args ...string) (string, error) {
		if name == "git" {
			switch args[0] {
			case "rev-parse":
				return headSHA + "\n", nil
			case "log":
				if args[3] != "--format=%H %s" {
					t.Fatalf("git log format %q, want SHA and subject", args[3])
				}
				log, ok := history[args[4]]
				if !ok {
					t.Fatalf("unexpected git log range %q", args[4])
				}
				return log, nil
			}
		}
		if name == "gh" {
			if slices.Equal(args, releaseArgs) {
				return tags, nil
			}
			number, ok := strings.CutPrefix(args[3], "repos/"+repo+"/pulls/")
			if pr, found := prs[number]; ok && found {
				return pr.body, pr.err
			}
		}
		t.Fatalf("unexpected command %s %q", name, args)
		return "", nil
	}
}

func TestRunIncludesDirectCommits(t *testing.T) {
	const direct = "2222222222222222222222222222222222222222 Update the examples"
	output := fixtureOutput(t, "v0.9.1\n"+versionTag+"\n", map[string]string{
		"refs/tags/v0.9.1..refs/tags/" + versionTag: prSubject + direct + "\n",
	}, map[string]lookup{"11": {body: pr11}})

	var stdout, stderr strings.Builder
	if code := run([]string{versionTag}, repo, nil, &stdout, &stderr, output); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}

	got, _, _ := strings.Cut(stdout.String(), "\n\n**Full Changelog**")
	const want = "## Other changes\n\n" +
		"- Fix a redraw ([#11](https://github.com/fredimachado/kedgr/pull/11))\n" +
		"- Update the examples ([commit](https://github.com/fredimachado/kedgr/commit/2222222222222222222222222222222222222222))"
	if got != want {
		t.Errorf("Other changes mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRunUsesStableBaseForStableNotes(t *testing.T) {
	const tags = "v0.9.1\nv0.10.0-rc.1\nv0.10.0-rc.2\nv0.10.0\n"
	const upgrade = "Upgrade the agent first."
	prs := map[string]lookup{"11": {body: `{"number":11,"title":"Upgrade","url":"https://github.com/fredimachado/kedgr/pull/11","body":"` +
		"```upgrade-action\\n" + upgrade + "\\n```" + `"}`}}

	for _, tc := range []struct {
		name, current, tags string
		history             map[string]string
		wantBase            string
		wantUpgrade         bool
	}{
		{
			name: "stable", current: versionTag, tags: tags,
			history: map[string]string{
				"refs/tags/v0.9.1..refs/tags/v0.10.0":       prSubject,
				"refs/tags/v0.10.0-rc.2..refs/tags/v0.10.0": "",
			},
			wantBase: "v0.9.1", wantUpgrade: true,
		},
		{
			name: "later RC", current: "v0.10.0-rc.2", tags: tags,
			history:  map[string]string{"refs/tags/v0.10.0-rc.1..refs/tags/v0.10.0-rc.2": ""},
			wantBase: "v0.10.0-rc.1",
		},
		{
			name: "first stable", current: "v0.9.1", tags: "v0.9.1-rc.1\nv0.9.1\n",
			history:     map[string]string{"refs/tags/v0.9.1": prSubject, "refs/tags/v0.9.1-rc.1..refs/tags/v0.9.1": ""},
			wantUpgrade: true,
		},
		{
			name: "preview", tags: "v0.9.1\nv0.10.0-rc.1\n",
			history:  map[string]string{"refs/tags/v0.9.1..HEAD": prSubject, "refs/tags/v0.10.0-rc.1..HEAD": ""},
			wantBase: "v0.9.1", wantUpgrade: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var args []string
			target := headSHA
			if tc.current != "" {
				args = []string{tc.current}
				target = tc.current
			}
			var stdout, stderr strings.Builder
			if code := run(args, repo, nil, &stdout, &stderr, fixtureOutput(t, tc.tags, tc.history, prs)); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			notes := stdout.String()
			hasUpgrade := strings.Contains(notes, "## Upgrade actions\n\n"+upgrade)
			if hasUpgrade != tc.wantUpgrade {
				t.Errorf("upgrade action present = %t, want %t, in:\n%s", hasUpgrade, tc.wantUpgrade, notes)
			}
			if tc.wantBase == "" {
				if strings.Contains(notes, "/compare/") {
					t.Errorf("first stable release has a compare link:\n%s", notes)
				}
			} else if want := "https://github.com/" + repo + "/compare/" + tc.wantBase + "..." + target; !strings.Contains(notes, want) {
				t.Errorf("missing compare link %s in:\n%s", want, notes)
			}
		})
	}
}

func TestRunDoesNotWritePartialNotes(t *testing.T) {
	for _, tc := range []struct {
		name string
		pr   lookup
		want string
	}{
		{"lookup error", lookup{err: errors.New("API unavailable")}, "read PR #12: API unavailable"},
		{"malformed JSON", lookup{body: "{"}, "decode PR #12:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			history := map[string]string{
				"refs/tags/v0.9.1..refs/tags/" + versionTag: prSubject + "3333333333333333333333333333333333333333 Fix a deploy (#12)\n",
			}
			fixture := fixtureOutput(t, "v0.9.1\n"+versionTag+"\n", history, map[string]lookup{"11": {body: pr11}, "12": tc.pr})
			var requests []string
			output := func(name string, args ...string) (string, error) {
				if name == "gh" && !slices.Equal(args, releaseArgs) {
					requests = append(requests, args[3])
				}
				return fixture(name, args...)
			}
			var stdout, stderr strings.Builder
			if code := run([]string{versionTag}, repo, nil, &stdout, &stderr, output); code == 0 {
				t.Error("got exit 0, want a failure")
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty output", stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr = %q, want diagnostic containing %q", stderr.String(), tc.want)
			}
			if want := "repos/" + repo + "/pulls/11,repos/" + repo + "/pulls/12"; strings.Join(requests, ",") != want {
				t.Errorf("PR lookups = %v, want %s", requests, want)
			}
		})
	}
}

func TestRunSkipsUnpublishedReleaseTag(t *testing.T) {
	// Published releases only: v3.1.0-rc.1 is a tag whose release run published nothing,
	// so gh omits it. Notes for v3.1.0-rc.2 must start at v3.0.0.
	const published = "v3.0.0\nv3.1.0-rc.2\n"
	const current = "v3.1.0-rc.2"
	history := map[string]string{
		"refs/tags/v3.0.0..refs/tags/" + current: prSubject,
	}
	var stdout, stderr strings.Builder
	if code := run([]string{current}, repo, nil, &stdout, &stderr, fixtureOutput(t, published, history, map[string]lookup{"11": {body: pr11}})); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	want := "https://github.com/" + repo + "/compare/v3.0.0..." + current
	if !strings.Contains(stdout.String(), want) {
		t.Errorf("missing compare link %s in:\n%s", want, stdout.String())
	}
}

func TestRunReportsReleaseListError(t *testing.T) {
	output := func(name string, args ...string) (string, error) {
		if name == "gh" && slices.Equal(args, releaseArgs) {
			return "", errors.New("API unavailable")
		}
		t.Fatalf("unexpected command %s %q", name, args)
		return "", nil
	}
	var stdout, stderr strings.Builder
	if code := run([]string{versionTag}, repo, nil, &stdout, &stderr, output); code == 0 {
		t.Error("got exit 0, want a failure")
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty output", stdout.String())
	}
	if !strings.Contains(stderr.String(), "API unavailable") {
		t.Errorf("stderr = %q, want diagnostic containing API unavailable", stderr.String())
	}
}

func TestPreviousTag(t *testing.T) {
	tags := []string{"v0.9.1", "v0.10.0-rc.10", "v0.10.0", "v0.10.0-rc.2", "v0.11.0", "vother", "9.0.0"}
	for _, tc := range []struct {
		current string
		want    string
	}{
		{"v0.10.0", "v0.9.1"},
		{"v0.10.0-rc.10", "v0.10.0-rc.2"},
		{"v0.9.1", ""},
		{"", "v0.11.0"},
	} {
		if got := previousTag(tags, tc.current); got != tc.want {
			t.Errorf("previousTag(tags, %q) = %q, want %q", tc.current, got, tc.want)
		}
	}
}
