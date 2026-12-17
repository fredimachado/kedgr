package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/manifest"
	kedgrskill "kedgr/skills/kedgr"
)

func TestSkillDrift(t *testing.T) {
	code, skill, errs := runCLI("skill", "print")
	if code != 0 || errs != "" {
		t.Fatalf("skill print exit %d, stderr %q", code, errs)
	}
	for _, problem := range skillCommandProblems(kedgrskill.Text) {
		t.Error(problem)
	}
	sections := regexp.MustCompile(`\(sections: ([^)]+)\)`).FindStringSubmatch(skill)
	if len(sections) == 0 {
		t.Fatal("skill docs section list is missing")
	}
	got := strings.Split(strings.ReplaceAll(sections[1], "`", ""), ", ")
	if want := manifest.SectionNames(); !slices.Equal(got, want) {
		t.Errorf("skill docs sections = %v, want %v", got, want)
	}

	_, example, found := strings.Cut(strings.ReplaceAll(skill, "\r\n", "\n"), "```yaml\n")
	example, _, closed := strings.Cut(example, "\n```")
	if !found || !closed {
		t.Fatal("skill example manifest fence is missing")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(example+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.Load(dir, "dev"); err != nil {
		t.Errorf("skill example manifest: %v", err)
	}
}

func TestEmbeddedSkillExplainsContextSelection(t *testing.T) {
	code, out, errs := runCLI("skill", "print")
	if code != 0 || errs != "" {
		t.Fatalf("skill print exit %d, stderr %q", code, errs)
	}
	for _, want := range []string{
		"kedgr context link", "kedgr context unlink --project shop", "config.links.json",
		"`context current`, `config validate`, `deploy`, `apply`, `ps`, `logs` and `server list`",
		"MCP selection requires an explicit `-e ENV`", "MCP does not use project links or `--context`",
		"linked manifest directory", "Words after `--`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("embedded skill missing %q", want)
		}
	}
}

func skillCommandProblems(skill string) []string {
	var problems []string
	check := func(line int, code string) {
		words := strings.Fields(code)
		if len(words) >= 2 && words[0] == "kedgr" {
			cmd := words[1]
			if err := checkSkillCommand(cmd, words[2:]); err != nil {
				problems = append(problems, fmt.Sprintf("SKILL.md:%d: kedgr %s: %v", line, cmd, err))
			}
		}
	}
	fenceLine := regexp.MustCompile("^(`{3,}|~{3,})(.*)$")
	backticks := regexp.MustCompile("`+")
	lines := strings.Split(skill, "\n")
	var fence, continued string
	var firstLine int
	for n, raw := range lines {
		line := strings.TrimSpace(raw)
		if marker := fenceLine.FindStringSubmatch(line); marker != nil {
			if fence == "" {
				fence = marker[1]
				continue
			}
			if strings.HasPrefix(marker[1], fence) && strings.TrimSpace(marker[2]) == "" {
				fence, continued = "", ""
				continue
			}
		}
		if fence == "" {
			markers := backticks.FindAllStringIndex(line, -1)
			for i := 0; i < len(markers); i++ {
				start, end := markers[i][0], markers[i][1]
				before := line[:start]
				if (len(before)-len(strings.TrimRight(before, `\`)))%2 != 0 {
					continue
				}
				next := slices.IndexFunc(markers[i+1:], func(marker []int) bool {
					return marker[1]-marker[0] == end-start
				})
				if next >= 0 {
					i += next + 1
					check(n+1, line[end:markers[i][0]])
				} else if end-start == 1 {
					return append(problems, fmt.Sprintf("SKILL.md:%d: inline code must open and close on one line", n+1))
				}
			}
			continue
		}
		if continued == "" {
			firstLine = n + 1
		}
		line = continued + line
		if prefix, ok := strings.CutSuffix(line, `\`); ok {
			continued = prefix + " "
			continue
		}
		check(firstLine, line)
		continued = ""
	}
	return problems
}

func checkSkillCommand(cmd string, args []string) error {
	if !slices.Contains(publicCommands, cmd) {
		return fmt.Errorf("unknown command %q", cmd)
	}
	if slices.Contains(readCommandNames, cmd) {
		return checkSkillReadFlags(cmd, args)
	}
	if !isDeploymentCommand(cmd) || (cmd == "config" && len(args) > 0 && args[0] == configSchemaSubcommand) {
		return nil
	}
	flags, err := parseDeploymentArgs(cmd, args)
	if err != nil {
		return err
	}
	if _, ok := changeKey(cmd, flags.pos); !ok {
		return fmt.Errorf("unknown subcommand in %q", strings.Join(args, " "))
	}
	if flag, key := refusedFlag(cmd, flags); flag != "" {
		return fmt.Errorf("%s is not a flag of %s", flag, key)
	}
	return nil
}

func checkSkillReadFlags(cmd string, args []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || isHelpFlag(arg) {
			continue
		}
		option, known := readFlags[arg]
		if !known || !option.appliesTo(cmd) {
			return fmt.Errorf("%s is not a flag of %s", arg, cmd)
		}
		if option.takesValue {
			i++
		}
	}
	return nil
}

const testSkillStamp = "<!-- kedgr skill, written by kedgr v1.2.3; kedgr skill install replaces this file -->"

func TestSkillPrint(t *testing.T) {
	stampCLI(t, "v1.2.3")
	code, out, errs := runCLI("skill", "print")
	if code != 0 || errs != "" {
		t.Fatalf("skill print exit %d, stderr %q", code, errs)
	}
	if _, body, ok := strings.Cut(out, "\n---\n"+testSkillStamp+"\n"); !strings.HasPrefix(out, "---\nname: kedgr\n") || !ok ||
		!strings.HasPrefix(body, "\n# Kedgr\n") || strings.Count(out, testSkillStamp) != 1 {
		t.Fatalf("skill print needs one CLI version stamp after the frontmatter, got %.400q", out)
	}
}

func TestSkillInstall(t *testing.T) {
	for _, where := range []string{"default", "dir", "user"} {
		t.Run(where, func(t *testing.T) {
			stampCLI(t, "v1.2.3")
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			t.Chdir(t.TempDir())
			args := []string{"skill", "install"}
			dir := filepath.Join(".agents", "skills")
			switch where {
			case "dir":
				dir = filepath.Join(t.TempDir(), "project skills")
				args = append(args, "--dir", dir)
			case "user":
				old := KeyHome
				home := t.TempDir()
				KeyHome = func() (string, error) { return home, nil }
				t.Cleanup(func() { KeyHome = old })
				dir = filepath.Join(home, dir)
				args = append(args, "--user")
			}
			path := filepath.Join(dir, "kedgr", "SKILL.md")
			code, out, errs := runCLI(args...)
			if code != 0 || errs != "" || !strings.Contains(out, path) || !strings.Contains(out, "--dir .claude/skills") {
				t.Fatalf("install exit %d, stdout %q, stderr %q, want path %s and Claude Code option", code, out, errs, path)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			_, printed, _ := runCLI("skill", "print")
			if !strings.Contains(string(got), testSkillStamp) || string(got) != printed {
				t.Fatal("installed skill differs from stamped print output")
			}
			if runtime.GOOS != "windows" {
				st, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if st.Mode().Perm() != 0644 {
					t.Errorf("file mode = %04o, want 0644", st.Mode().Perm())
				}
			}

			stampCLI(t, "v2.0.0")
			if where == "default" {
				crlf := strings.ReplaceAll(printed, "\n", "\r\n")
				if err := os.WriteFile(path, []byte(crlf), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if code, _, errs := runCLI(args...); code != 0 || errs != "" {
				t.Fatalf("reinstall exit %d, stderr %q", code, errs)
			}
			got, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.Replace(printed, "written by kedgr v1.2.3", "written by kedgr v2.0.0", 1); string(got) != want {
				t.Fatal("reinstall did not replace the skill with the new stamped version")
			}
		})
	}
}

func TestSkillInstallRefusesUnstampedFile(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"no marker", "# My skill\n"},
		{"marker below heading", "# My skill\n\n" + testSkillStamp + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSkillInstallRefusal(t, tc.body) })
	}
}

func checkSkillInstallRefusal(t *testing.T, body string) {
	t.Helper()
	t.Chdir(t.TempDir())
	path := filepath.Join(".agents", "skills", "kedgr", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	handWritten := "---\nname: kedgr\n---\n\n" + body
	if err := os.WriteFile(path, []byte(handWritten), 0644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI("skill", "install")
	if code != 1 || out != "" || !strings.Contains(errs, path) || !strings.Contains(errs, "was not written by kedgr skill install") {
		t.Errorf("refusal exit %d, stdout %q, stderr %q", code, out, errs)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != handWritten {
		t.Error("install changed the hand-written skill")
	}
}

func TestSkillUsage(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"install", "--bogus"},
		{"install", "--", "anything"},
		{"install", "--dir", "custom", "--user"},
		{"install", "--user", "--dir", "custom", "--help"},
		{"install", "--dir"},
		{"install", "-e", "prod"},
		{"install", "--config", "missing.json"},
		{"print", "--dir", "custom"},
		{"print", "--", "anything"},
	} {
		code, out, errs := runCLI(append([]string{"skill"}, args...)...)
		if code != 2 || out != "" || !strings.Contains(errs, "usage: kedgr skill "+args[0]) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q, want skill usage and exit 2", args, code, out, errs)
		}
	}
}
