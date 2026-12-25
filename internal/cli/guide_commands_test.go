package cli

import (
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// guideTable is one of the guide's hand-written command tables.
type guideTable struct {
	heading, flagsColumn string
	// prose holds the flags that no row has to repeat, each with the sentence of the guide that says so.
	prose map[string]string
}

var guideTables = []guideTable{
	{"#### Read", "Flags and arguments", map[string]string{
		"-e":        "commands that target one environment need `-e <env>`",
		"--project": "It picks the project with `--project`",
		"--config":  "`--config <file>` names another",
		"--json":    "Most commands take `--json`.",
	}},
	{"#### Change", "Flags it reads", map[string]string{
		"-e":        "Every one of these also reads `-e` and `--config`.",
		"--config":  "Every one of these also reads `-e` and `--config`.",
		"--json":    "All accept `--json` except `secret set` with no name.",
		"--project": "It picks the project with `--project`",
	}},
	{"#### Local (no agent)", "Flags", nil},
}

var (
	codeSpan    = regexp.MustCompile("`([^`]*)`")
	flagToken   = regexp.MustCompile(`\B--?[A-Za-z0-9][\w-]*`)
	commandWord = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	separator   = regexp.MustCompile(`^\|[ |:-]*-[ |:-]*$`) // the line under a table's header
)

// commandName splits a command line into the words that name the command, and says whether anything follows them.
func commandName(line string) (name string, argument bool) {
	words := strings.Fields(line)
	end := slices.IndexFunc(words, func(word string) bool { return !commandWord.MatchString(word) })
	if end < 0 {
		return strings.Join(words, " "), false
	}
	return strings.Join(words[:end], " "), true
}

// undocumented reports a form that needs no row: a helper of setup, or the first word of a family, such as context.
func undocumented(form string, forms map[string]map[string]bool) bool {
	if strings.HasPrefix(form, "agent setup-probe ") {
		return true
	}
	return len(forms[form]) == 0 && slices.ContainsFunc(slices.Collect(maps.Keys(forms)), func(other string) bool {
		return strings.HasPrefix(other, form+" ")
	})
}

// rowForms are the forms the first cell of a row names, and the names it has that are no form. A later single word, as in
// `server drain`, `activate`, replaces the last word of the first command. secret set and secret set NAME share their
// words, so the argument tells them apart.
func rowForms(cell string, byName map[string][]string) (found, unknown []string) {
	var first string
	var firstArgument bool
	for i, span := range codeSpan.FindAllStringSubmatch(cell, -1) {
		name, argument := commandName(span[1])
		if i == 0 {
			first, firstArgument = name, argument
		} else if !strings.Contains(name, " ") {
			name, argument = first[:strings.LastIndex(first, " ")+1]+name, firstArgument
		}
		candidates := byName[name]
		at := slices.IndexFunc(candidates, func(form string) bool {
			_, has := commandName(form)
			return len(candidates) == 1 || has == argument
		})
		if at < 0 {
			unknown = append(unknown, name)
		} else {
			found = append(found, candidates[at])
		}
	}
	return found, unknown
}

// commandTableDifferences says where the guide's command tables and forms disagree, each with the guide's line. A flag is
// missing when no row of its command names it, so that deploy <app> and deploy (no app) need not repeat each other.
func commandTableDifferences(guide string, forms map[string]map[string]bool) []string {
	byName := make(map[string][]string)
	for form := range forms {
		if !undocumented(form, forms) {
			name, _ := commandName(form)
			byName[name] = append(byName[name], form)
		}
	}
	lines := strings.Split(strings.ReplaceAll(guide, "\r\n", "\n"), "\n")
	var differences []string
	named := make(map[string]map[string]bool) // the flags each form's rows cover
	rowLine := make(map[string]int)           // the first row of each form
	for _, table := range guideTables {
		start := slices.Index(lines, table.heading)
		if start < 0 {
			continue // Every command of the table is reported as missing.
		}
		header, columns, command, flags := 0, 0, -1, -1
		for i := start + 1; i < len(lines) && !strings.HasPrefix(lines[i], "#"); i++ {
			if !strings.HasPrefix(lines[i], "|") || (i == header+1 && separator.MatchString(lines[i])) {
				continue
			}
			row := strings.TrimSpace(strings.ReplaceAll(lines[i], `\|`, "\x00"))
			cells := strings.Split(strings.TrimSuffix(row[1:], "|"), "|")
			for j := range cells {
				cells[j] = strings.TrimSpace(strings.ReplaceAll(cells[j], "\x00", "|"))
			}
			if command < 0 {
				header, columns = i, len(cells)
				command, flags = slices.Index(cells, "Command"), slices.Index(cells, table.flagsColumn)
				if command < 0 || flags < 0 {
					differences = append(differences, fmt.Sprintf("%d: the table needs the columns Command and %s", i+1, table.flagsColumn))
					break
				}
				continue
			}
			if len(cells) < columns {
				differences = append(differences, fmt.Sprintf("%d: the row has fewer cells than the header", i+1))
				continue
			}
			found, unknown := rowForms(cells[command], byName)
			if len(found)+len(unknown) == 0 {
				differences = append(differences, fmt.Sprintf("%d: the row names no command", i+1))
				continue
			}
			for _, name := range unknown {
				differences = append(differences, fmt.Sprintf("%d: unknown form %s", i+1, name))
			}
			var inCell []string
			for _, span := range codeSpan.FindAllStringSubmatch(cells[flags], -1) {
				inCell = append(inCell, flagToken.FindAllString(span[1], -1)...)
			}
			for _, form := range found {
				if named[form] == nil {
					named[form], rowLine[form] = make(map[string]bool), i+1
				}
				for _, flag := range inCell {
					named[form][flag] = true
				}
				for flag := range table.prose {
					named[form][flag] = true
				}
			}
			for _, flag := range inCell {
				takes := func(form string) bool { _, ok := forms[form][flag]; return ok }
				if len(found) > 0 && !slices.ContainsFunc(found, takes) {
					differences = append(differences, fmt.Sprintf("%d: %s: foreign flag %s", i+1, strings.Join(found, ", "), flag))
				}
			}
		}
	}
	section := slices.Index(lines, "### Commands") + 1
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		for _, form := range slices.Sorted(slices.Values(byName[name])) {
			if named[form] == nil {
				differences = append(differences, fmt.Sprintf("%d: missing form %s", section, form))
				continue
			}
			for _, flag := range slices.Sorted(maps.Keys(forms[form])) {
				if !named[form][flag] {
					differences = append(differences, fmt.Sprintf("%d: %s: missing flag %s", rowLine[form], form, flag))
				}
			}
		}
	}
	return differences
}

func TestCommandTableDifferences(t *testing.T) {
	const local, change = "#### Local (no agent)", "#### Change"
	type flags = map[string]bool
	for _, tc := range []struct {
		name, heading string
		rows          []string
		forms         map[string]flags
		want          []string
	}{
		{"missing row", local, []string{"| `ps` | |"}, map[string]flags{"ps": {}, "df": {}},
			[]string{"1: missing form df"}},
		{"unknown row", local, []string{"| `ps` | |", "| `nope` | `--all` |"}, map[string]flags{"ps": {}},
			[]string{"8: unknown form nope"}},
		{"missing flag", local, []string{"| `ps` | |"}, map[string]flags{"ps": {"--all": false}},
			[]string{"7: ps: missing flag --all"}},
		{"foreign flag", local, []string{"| `ps` | `--all`, `--nope` |"}, map[string]flags{"ps": {"--all": false}},
			[]string{"7: ps: foreign flag --nope"}},
		{"escaped pipe", local, []string{"| `follow <operation id\\|request id>` | `--scope read\\|deploy` |"},
			map[string]flags{"follow OPERATION_ID|REQUEST_ID": {"--scope": true, "--agent": false}},
			[]string{"7: follow OPERATION_ID|REQUEST_ID: missing flag --agent"}},
		{"only the long spelling", local, []string{"| `logs <app>` | `--follow` |"}, map[string]flags{"logs APP": {"--follow": false, "-f": false}},
			[]string{"7: logs APP: missing flag -f"}},
		{"only the short spelling", local, []string{"| `logs <app>` | `-f` |"}, map[string]flags{"logs APP": {"--follow": false, "-f": false}},
			[]string{"7: logs APP: missing flag --follow"}},
		{"several commands", local, []string{
			"| `server drain`, `activate`, `remove` | `--timeout` (`drain` only) |",
			"| `skill print`, `skill install` | `--dir DIR` or `--user` for install, `--nope` |",
		}, map[string]flags{
			"server drain NAME": {"--timeout": true}, "server activate NAME": {}, "server remove NAME": {},
			"skill print": {}, "skill install": {"--dir": true, "--user": false},
		}, []string{"8: skill print, skill install: foreign flag --nope"}},
		{"another spelling of the command", local, []string{"| `secret rm <NAME>` (or `delete`) | |"},
			map[string]flags{"secret rm NAME": {}, "secret delete NAME": {"--dry-run": false}},
			[]string{"7: secret delete NAME: missing flag --dry-run"}},
		{"with and without a name", local, []string{"| `secret set <NAME>` | `--registry` |", "| `secret set` (no name) | `--registry` |"},
			map[string]flags{"secret set": {"--manifest-dir": true}, "secret set NAME": {"--registry": true}},
			[]string{"8: secret set: foreign flag --registry", "8: secret set: missing flag --manifest-dir"}},
		{"two rows of one command", local, []string{"| `deploy <app>` | `--adopt` |", "| `deploy` (no app) | `--diff` |"},
			map[string]flags{"deploy": {"--adopt": false, "--diff": false, "--commit": true}},
			[]string{"7: deploy: missing flag --commit"}},
		{"helpers and families", local, []string{"| `ps` | |"},
			map[string]flags{"ps": {}, "context": {}, "context add": {}, "agent setup-probe health": {"--listen": true}},
			[]string{"1: missing form context add"}},
		{"covered by the table's prose", change, []string{"| `prune` | |", "| `lock status` | `--json` |"},
			map[string]flags{"prune": {"-e": true, "--config": true, "--json": false, "--project": true, "--dry-run": false}, "lock status": {}},
			[]string{"8: lock status: foreign flag --json", "7: prune: missing flag --dry-run"}},
		{"no prose for the table", local, []string{"| `ui` | |"}, map[string]flags{"ui": {"-e": true}},
			[]string{"7: ui: missing flag -e"}},
		{"digit in a flag", local, []string{"| `ps` | `--json2` |"}, map[string]flags{"ps": {"--json": false}},
			[]string{"7: ps: foreign flag --json2", "7: ps: missing flag --json"}},
		{"capital flag", local, []string{"| `ps` | `-V` |"}, map[string]flags{"ps": {}},
			[]string{"7: ps: foreign flag -V"}},
		{"row without a command", local, []string{"| `ps` | |", "| obsolete | `--bogus` |"}, map[string]flags{"ps": {}},
			[]string{"8: the row names no command"}},
		{"too few cells", local, []string{"| `ps`"}, map[string]flags{"ps": {}},
			[]string{"7: the row has fewer cells than the header", "1: missing form ps"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			column := guideTables[slices.IndexFunc(guideTables, func(table guideTable) bool { return table.heading == tc.heading })].flagsColumn
			guide := "### Commands\n\n" + tc.heading + "\n\n| Command | " + column + " |\n| --- | --- |\n" + strings.Join(tc.rows, "\n") + "\n"
			for ending, text := range map[string]string{"LF": guide, "CRLF": strings.ReplaceAll(guide, "\n", "\r\n")} {
				if got := commandTableDifferences(text, tc.forms); !slices.Equal(got, tc.want) {
					t.Errorf("%s: differences %q, want %q", ending, got, tc.want)
				}
			}
		})
	}
}

func TestCommandTableWithoutItsColumnsIsReported(t *testing.T) {
	guide := "### Commands\n\n#### Read\n\n| Command | Options |\n| --- | --- |\n| `ps` | |\n"
	want := []string{"5: the table needs the columns Command and Flags and arguments", "1: missing form ps"}
	if got := commandTableDifferences(guide, map[string]map[string]bool{"ps": {}}); !slices.Equal(got, want) {
		t.Errorf("differences %q, want %q", got, want)
	}
}

// guideForms is commandForms and checks accept public_ports, which shares its help with checks and takes no --cluster.
func guideForms(t *testing.T) map[string]map[string]bool {
	t.Helper()
	forms := commandForms(t)
	accept := maps.Clone(forms["checks"])
	delete(accept, "--cluster")
	forms["checks accept public_ports"] = accept
	return forms
}

func TestGuideCommandTables(t *testing.T) {
	text, err := os.ReadFile("../../docs/user-guide.md") // Read before the fixture changes the working directory.
	if err != nil {
		t.Fatal(err)
	}
	guide := string(text)
	for _, table := range guideTables {
		for flag, sentence := range table.prose {
			if !strings.Contains(guide, sentence) {
				t.Errorf("docs/user-guide.md: the rows of %q leave out %s, but the sentence that covers it is gone: %q", table.heading, flag, sentence)
			}
		}
	}
	flagValueFixture(t)
	for _, difference := range commandTableDifferences(guide, guideForms(t)) {
		t.Errorf("docs/user-guide.md:%s", difference)
	}
}
