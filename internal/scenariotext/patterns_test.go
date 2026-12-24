package scenariotext

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// textCheck is one fixed text that a scenario looks for in output.
type textCheck struct {
	line int
	text string
}

// assertions names the helpers of lib.sh and of the scenarios that take the text they look for as an argument.
var assertions = map[string]int{"expect_contains": 3, "expect_not_contains": 3, "expect_line": 3}

// scenarioChecks returns the texts in scope that a scenario looks for with an assertion, with grep, or with a pattern in
// [[ ]]. A text of two words is in scope only when it must be absent: a positive check fails by itself once the
// text is gone, and in most of its two-word texts one word is a name that the scenario chose.
func scenarioChecks(src string) ([]textCheck, error) {
	commands, err := shellCommands(src)
	if err != nil {
		return nil, err
	}
	var checks []textCheck
	for i, cmd := range commands {
		patterns, absent := commandPatterns(commands[i:])
		least := 3
		if absent {
			least = 2
		}
		for _, pattern := range patterns {
			for _, text := range fixedTexts(pattern) {
				if len(wordSpans(text)) >= least {
					checks = append(checks, textCheck{cmd.line, text})
				}
			}
		}
	}
	return checks, nil
}

// commandPatterns returns the patterns of the first command, with holes, and whether the scenario wants them absent.
// The later commands tell what a match leads to.
func commandPatterns(commands []shellCommand) (patterns []string, absent bool) {
	words := commands[0].words
	if n, ok := assertions[words[0]]; ok {
		if len(words) <= n {
			return nil, false
		}
		return words[n : n+1], words[0] == "expect_not_contains"
	}
	if i := slices.Index(words, "grep"); i >= 0 {
		return grepPatterns(words[i+1:]), matchFails(commands) != (words[0] == "!")
	}
	for i, word := range words[:len(words)-1] {
		if (word == "==" || word == "!=") && strings.Contains(words[i+1], hole) {
			// && and || divide a [[ ]] into several commands of the reader.
			last := slices.IndexFunc(commands, func(c shellCommand) bool { return slices.Contains(c.words, "]]") })
			return words[i+1 : i+2], matchFails(commands[max(last, 0):]) != (word == "!=")
		}
	}
	return nil, false
}

// matchFails reports whether the scenario fails when the first command succeeds, as in "if grep ...; then die" and
// "grep ... && die".
func matchFails(commands []shellCommand) bool {
	if len(commands) < 2 {
		return false
	}
	next := commands[1]
	if commands[0].end != "&&" && next.lead != "then" {
		return false
	}
	switch next.words[0] {
	case "die", "fail":
		return true
	case "exit", "return":
		return len(next.words) > 1 && next.words[1] != "0"
	}
	return false
}

// grepPatterns returns the patterns in the arguments of a grep. Patterns from a file are unknown.
func grepPatterns(args []string) []string {
	var patterns, operands []string
	fixed, extended, given := false, false, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
			continue
		}
		if strings.HasPrefix(arg, "--") {
			continue
		}
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'F':
				fixed = true
			case 'E', 'P':
				extended = true
			case 'e', 'f', 'm', 'A', 'B', 'C':
				value := arg[j+1:]
				if value == "" && i+1 < len(args) {
					i++
					value = args[i]
				}
				given = given || arg[j] == 'e' || arg[j] == 'f'
				if arg[j] == 'e' {
					patterns = append(patterns, value)
				}
				j = len(arg)
			}
		}
	}
	if !given && len(operands) > 0 {
		patterns = operands[:1]
	}
	if fixed {
		return patterns
	}
	var texts []string
	for _, pattern := range patterns {
		texts = append(texts, regexTexts(pattern, extended)...)
	}
	return texts
}

var basicOperator = regexp.MustCompile(`\\?[(){}|+?]`)

// regexTexts returns what each alternative of a grep expression matches, with a hole for each part that is not fixed.
// It returns nothing for an expression that Go cannot read.
func regexTexts(expr string, extended bool) []string {
	if !extended {
		// A basic expression has these operators only after a backslash.
		expr = basicOperator.ReplaceAllStringFunc(expr, func(s string) string {
			if len(s) == 2 {
				return s[1:]
			}
			return `\` + s
		})
	}
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	return alternatives(re)
}

func alternatives(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []string{""}
	case syntax.OpCapture:
		return alternatives(re.Sub[0])
	case syntax.OpAlternate:
		var texts []string
		for _, sub := range re.Sub {
			texts = append(texts, alternatives(sub)...)
		}
		return texts
	case syntax.OpConcat:
		texts := []string{""}
		for _, sub := range re.Sub {
			var longer []string
			for _, text := range texts {
				for _, next := range alternatives(sub) {
					longer = append(longer, text+next)
				}
			}
			texts = longer
		}
		return texts
	}
	return []string{hole}
}

var (
	// Two spaces, a tab or a border separate the columns of a table, which do not come from one text.
	textBreak = regexp.MustCompile(hole + `|[\n\t│]|  +`)
	// A field such as "state: succeeded" is a name and a value.
	fieldText = regexp.MustCompile(`^\W*\w+: \w+\W*$`)
)

// fixedTexts cuts a pattern at its holes, lines and columns. It leaves out fields and JSON, which are no messages.
func fixedTexts(pattern string) []string {
	var texts []string
	for _, text := range textBreak.Split(pattern, -1) {
		if !fieldText.MatchString(text) && !strings.Contains(text, `":`) {
			texts = append(texts, strings.TrimSpace(text))
		}
	}
	return texts
}
