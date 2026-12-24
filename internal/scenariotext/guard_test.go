// Package scenariotext checks that the end-to-end scenarios look for text that Kedgr still produces. A scenario that
// expects a text to be absent passes for ever once the code words it differently.
package scenariotext

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	scenarioFiles = "test/e2e/scenarios/*.sh"
	scenarioLib   = "test/e2e/lib.sh"
	exceptionFile = "test/e2e/tests/scenario-text.tsv"
)

// scenarioText is a text that a scenario looks for. It has no line number, so an edit above it changes nothing.
type scenarioText struct {
	scenario, text string
}

// textLines holds the lines each text is on.
type textLines map[scenarioText][]uint

func readScenarios(root fs.FS) (textLines, error) {
	names, err := fs.Glob(root, scenarioFiles)
	if err != nil {
		return nil, err
	}
	texts := textLines{}
	for _, name := range append(names, scenarioLib) {
		src, err := fs.ReadFile(root, name)
		if err != nil {
			return nil, err
		}
		checks, err := scenarioChecks(name, string(src))
		if err != nil {
			return nil, err
		}
		for _, check := range checks {
			key := scenarioText{name, check.text}
			texts[key] = append(texts[key], check.line)
		}
	}
	return texts, nil
}

// parseExceptions reads rows of a scenario, a text and the reason why no Kedgr source holds the text, divided by tabs.
func parseExceptions(data string) (textLines, error) {
	exceptions := textLines{}
	number := uint(0)
	for row := range strings.Lines(data) {
		number++
		fields := strings.Split(strings.TrimRight(row, "\r\n"), "\t")
		if len(fields) != 3 || slices.Contains(fields, "") {
			return nil, fmt.Errorf("%s:%d: want a scenario, a text and a reason, divided by tabs", exceptionFile, number)
		}
		key := scenarioText{fields[0], fields[1]}
		if exceptions[key] != nil {
			return nil, fmt.Errorf("%s:%d: %q of %s is listed twice", exceptionFile, number, key.text, key.scenario)
		}
		exceptions[key] = []uint{number}
	}
	return exceptions, nil
}

// textProblems compares the scenarios with the literals and the exceptions.
func textProblems(texts, exceptions textLines, literals []string) []string {
	var problems []string
	for key, lines := range texts {
		found, excepted := produced(key.text, literals), exceptions[key] != nil
		switch {
		case !found && !excepted:
			for _, line := range lines {
				problems = append(problems, fmt.Sprintf("%s:%d: no Kedgr source holds the text %q. Use the text that the code has now. "+
					"If the text comes from elsewhere, or if the code joins it from single words and names, add it to %s with the reason.",
					key.scenario, line, key.text, exceptionFile))
			}
		case found && excepted:
			problems = append(problems, fmt.Sprintf("%s:%d: a Kedgr source holds the text %q of %s. Remove this exception.",
				exceptionFile, exceptions[key][0], key.text, key.scenario))
		}
	}
	for key, lines := range exceptions {
		if texts[key] == nil {
			problems = append(problems, fmt.Sprintf("%s:%d: %s no longer looks for the text %q. Remove this exception.",
				exceptionFile, lines[0], key.scenario, key.text))
		}
	}
	slices.Sort(problems)
	return problems
}

// enoughRead fails when the guard would pass because it found nothing to compare. The floors are about half of what the
// repository held when the guard was written: 350 texts and 12,600 lines of text.
func enoughRead(texts textLines, literals []string) error {
	if len(texts) < 175 {
		return fmt.Errorf("found only %d texts in %s", len(texts), scenarioFiles)
	}
	if len(literals) < 6300 {
		return fmt.Errorf("found only %d lines of text in the code behind cmd/kedgr", len(literals))
	}
	return nil
}

func TestScenarioText(t *testing.T) {
	root := os.DirFS(filepath.Join("..", ".."))
	texts, err := readScenarios(root)
	if err != nil {
		t.Fatal(err)
	}
	literals, err := productionLiterals(root, "cmd/kedgr")
	if err = errors.Join(err, enoughRead(texts, literals)); err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(root, exceptionFile)
	if err != nil {
		t.Fatal(err)
	}
	exceptions, err := parseExceptions(string(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range textProblems(texts, exceptions, literals) {
		t.Error(problem)
	}
	t.Logf("compared %d texts with %d lines of text; %d exceptions", len(texts), len(literals), len(exceptions))
}
