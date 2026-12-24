package scenariotext

import (
	"errors"
	"fmt"
	"regexp"
	regexsyntax "regexp/syntax"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// hole stands for text that only a run decides: a shell expansion, a format verb, a value. No text in the repository
// contains U+FFFF, which is not a character.
const hole = "\uffff"

// textCheck is one fixed text that a scenario looks for in output.
type textCheck struct {
	line uint
	text string
}

// outcome tells what a scenario can do after a condition. Both bits are set when that depends on something else.
type outcome int

const (
	passes outcome = 1 << iota
	fails
)

// result holds the outcomes of a condition: when it is true and when it is false.
type result struct{ yes, no outcome }

func (r result) not() result { return result{r.no, r.yes} }

// left returns the result of the left side of && or ||, which decides alone in only one of its two cases.
func (r result) left(and bool) result {
	if and {
		return result{r.yes | r.no, r.no}
	}
	return result{r.yes, r.yes | r.no}
}

// wanted is the result of a command outside a condition. It counts as one that has to succeed.
var wanted = result{passes, fails}

// assertions names the helpers of lib.sh and of the scenarios that take the text they look for as an argument.
var assertions = map[string]struct {
	arg    int
	result result
}{
	"expect_contains":     {3, wanted},
	"expect_eq":           {2, wanted},
	"expect_line":         {3, wanted},
	"expect_not_contains": {3, wanted.not()},
}

// checkReader collects the texts in scope that a scenario looks for with an assertion, with grep or with [[ ]].
type checkReader struct {
	name   string
	checks []textCheck
	err    error
}

func scenarioChecks(name, src string) ([]textCheck, error) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(strings.ReplaceAll(src, "\r\n", "\n")), name)
	if err != nil {
		return nil, err
	}
	r := &checkReader{name: name}
	r.inside(file)
	return r.checks, r.err
}

// add takes the texts of a pattern. A text of two words is out of scope when the scenario surely fails without it: that
// check fails by itself once the text is gone, and in most such texts one word is a name that the scenario chose.
func (r *checkReader) add(pos syntax.Pos, pattern string, match result) {
	least := 2
	if match.no == fails {
		least = 3
	}
	for _, text := range fixedTexts(pattern) {
		if len(wordSpans(text)) >= least {
			r.checks = append(r.checks, textCheck{pos.Line(), text})
		}
	}
}

func (r *checkReader) unreadable(pos syntax.Pos, problem string) {
	r.err = errors.Join(r.err, fmt.Errorf("%s:%d: %s", r.name, pos.Line(), problem))
}

// inside reads the statements below a node, such as those of a function or of a substitution in a word.
func (r *checkReader) inside(node syntax.Node) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if stmt, ok := n.(*syntax.Stmt); ok {
			r.stmt(stmt, wanted)
			return false
		}
		return true
	})
}

func (r *checkReader) stmt(stmt *syntax.Stmt, res result) {
	if stmt.Negated {
		res = res.not()
	}
	for _, redirect := range stmt.Redirs {
		r.inside(redirect)
	}
	switch cmd := stmt.Cmd.(type) {
	case nil:
	case *syntax.BinaryCmd:
		if cmd.Op != syntax.AndStmt && cmd.Op != syntax.OrStmt {
			r.stmt(cmd.X, wanted)
		} else {
			and := cmd.Op == syntax.AndStmt
			left := res.left(and)
			if right := stmtOutcome(cmd.Y); right != passes {
				// "grep ... && die" is an if without the word.
				left = result{right, passes}
				if !and {
					left = left.not()
				}
			}
			r.stmt(cmd.X, left)
		}
		r.stmt(cmd.Y, res)
	case *syntax.Block:
		r.list(cmd.Stmts, res)
	case *syntax.Subshell:
		r.list(cmd.Stmts, res)
	case *syntax.IfClause:
		r.ifClause(cmd)
	case *syntax.WhileClause:
		// The loop has to end.
		end := wanted.not()
		if cmd.Until {
			end = wanted
		}
		r.list(cmd.Cond, end)
		r.list(cmd.Do, wanted)
	case *syntax.TestClause:
		r.inside(cmd)
		r.test(cmd.X, res)
	case *syntax.CallExpr:
		r.inside(cmd)
		r.call(cmd, res)
	default:
		r.inside(cmd)
	}
}

func (r *checkReader) list(stmts []*syntax.Stmt, last result) {
	for i, stmt := range stmts {
		if i == len(stmts)-1 {
			r.stmt(stmt, last)
		} else {
			r.stmt(stmt, wanted)
		}
	}
}

func (r *checkReader) ifClause(clause *syntax.IfClause) {
	r.list(clause.Cond, result{listOutcome(clause.Then), ifOutcome(clause.Else)})
	r.list(clause.Then, wanted)
	if clause.Else != nil {
		r.ifClause(clause.Else)
	}
}

// ifOutcome joins the branches of an if from one clause on. A final else is a clause without a condition.
func ifOutcome(clause *syntax.IfClause) outcome {
	switch {
	case clause == nil:
		return passes
	case len(clause.Cond) == 0:
		return listOutcome(clause.Then)
	}
	return listOutcome(clause.Then) | ifOutcome(clause.Else)
}

func listOutcome(stmts []*syntax.Stmt) outcome {
	all := passes
	for _, stmt := range stmts {
		one := stmtOutcome(stmt)
		if one == fails {
			return fails
		}
		all |= one
	}
	return all
}

// stmtOutcome tells whether a statement makes the scenario fail, as die and fail do.
func stmtOutcome(stmt *syntax.Stmt) outcome {
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(cmd.Args) > 0 && (cmd.Args[0].Lit() == "die" || cmd.Args[0].Lit() == "fail") {
			return fails
		}
	case *syntax.Block:
		return listOutcome(cmd.Stmts)
	case *syntax.IfClause:
		return ifOutcome(cmd)
	case *syntax.BinaryCmd:
		return stmtOutcome(cmd.X) | stmtOutcome(cmd.Y)
	}
	return passes
}

func (r *checkReader) test(expr syntax.TestExpr, res result) {
	switch e := expr.(type) {
	case *syntax.ParenTest:
		r.test(e.X, res)
	case *syntax.UnaryTest:
		if e.Op == syntax.TsNot {
			r.test(e.X, res.not())
		}
	case *syntax.BinaryTest:
		switch e.Op {
		case syntax.AndTest, syntax.OrTest:
			r.test(e.X, res.left(e.Op == syntax.AndTest))
			r.test(e.Y, res)
		case syntax.TsNoMatch:
			r.add(e.Pos(), wordText(e.Y.(*syntax.Word)), res.not())
		case syntax.TsMatch, syntax.TsMatchShort:
			r.add(e.Pos(), wordText(e.Y.(*syntax.Word)), res)
		case syntax.TsReMatch:
			r.regex(e.Pos(), wordText(e.Y.(*syntax.Word)), true, res)
		}
	}
}

func (r *checkReader) call(cmd *syntax.CallExpr, res result) {
	var words []string
	for _, arg := range cmd.Args {
		words = append(words, wordText(arg))
	}
	if len(words) == 0 {
		return
	}
	if a, ok := assertions[words[0]]; ok {
		if len(words) <= a.arg {
			r.unreadable(cmd.Pos(), fmt.Sprintf("%s has no argument %d", words[0], a.arg))
			return
		}
		r.add(cmd.Args[0].Pos(), words[a.arg], a.result)
	} else if i := slices.Index(words, "grep"); i >= 0 && i < len(words)-1 {
		r.grep(cmd.Args[0].Pos(), words[i+1:], res)
	}
}

// grep reads the patterns in the arguments of a grep. The patterns of a file are unknown.
func (r *checkReader) grep(pos syntax.Pos, args []string, match result) {
	var patterns []string
	flags := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			break
		}
		flags += arg[1:]
		if last := arg[len(arg)-1]; (last == 'e' || last == 'f') && len(args) > 0 {
			if last == 'f' {
				args[0] = hole
			}
			patterns, args = append(patterns, args[0]), args[1:]
		}
	}
	if len(patterns) == 0 && len(args) > 0 {
		patterns = args[:1]
	}
	if strings.Trim(strings.ReplaceAll(flags, "m1", ""), "EFacefilnoqrvx") != "" || len(patterns) == 0 {
		r.unreadable(pos, "the guard cannot read the arguments of this grep")
	}
	if len(patterns) > 1 {
		match = match.left(false)
	}
	for _, pattern := range patterns {
		if strings.Contains(flags, "F") {
			r.add(pos, pattern, match)
		} else {
			r.regex(pos, pattern, strings.Contains(flags, "E"), match)
		}
	}
}

// regexOperator finds escapes, signs that can be operators, and bracket lists, in which a sign is none.
var regexOperator = regexp.MustCompile(`\\.|\[\^?\]?(\[:\w+:\]|[^\]])*\]|[(){}|+?]`)

// regex takes the fixed parts of a regular expression. Groups and alternatives become holes before Go reads it, because
// its parser moves the common start of two alternatives out of them.
func (r *checkReader) regex(pos syntax.Pos, expr string, extended bool, match result) {
	expr = regexOperator.ReplaceAllStringFunc(expr, func(s string) string {
		sign := strings.TrimPrefix(s, `\`)
		basic := !extended && strings.Contains("(){}|+?", sign)
		if basic && s == sign {
			return `\` + s
		}
		if basic || extended && strings.Contains("()|", s) {
			// The expression can match without one of its parts, as the left side of || can fail.
			match = match.left(false)
			return hole
		}
		return s
	})
	re, err := regexsyntax.Parse(expr, regexsyntax.Perl)
	if err != nil {
		r.unreadable(pos, err.Error())
		return
	}
	r.add(pos, regexText(re), match)
}

func regexText(re *regexsyntax.Regexp) string {
	switch re.Op {
	case regexsyntax.OpLiteral:
		return string(re.Rune)
	case regexsyntax.OpBeginLine, regexsyntax.OpEndLine, regexsyntax.OpBeginText, regexsyntax.OpEndText:
		return ""
	case regexsyntax.OpConcat:
		text := ""
		for _, sub := range re.Sub {
			text += regexText(sub)
		}
		return text
	}
	return hole
}

var (
	shellEscape  = regexp.MustCompile(`(?s)\\(.)|[*?]`)
	quotedEscape = regexp.MustCompile("\\\\([\"\\\\$`])")
	ansiEscape   = strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\\`, `\`, `\'`, "'")
)

// wordText returns the text of a shell word. An expansion is a hole, and so is an unquoted * or ?, which matches any
// text in a shell pattern.
func wordText(word *syntax.Word) string {
	var b strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(shellEscape.ReplaceAllStringFunc(p.Value, func(s string) string {
				if s[0] == '\\' {
					return s[1:]
				}
				return hole
			}))
		case *syntax.SglQuoted:
			if p.Dollar {
				b.WriteString(ansiEscape.Replace(p.Value))
			} else {
				b.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			for _, part := range p.Parts {
				if lit, ok := part.(*syntax.Lit); ok {
					b.WriteString(quotedEscape.ReplaceAllString(lit.Value, "$1"))
				} else {
					b.WriteString(hole)
				}
			}
		default:
			b.WriteString(hole)
		}
	}
	return b.String()
}

var (
	// The message of a log line is a field with a quoted value, as in msg="docker call".
	quotedField = regexp.MustCompile(`\w+="([^"]*)"?`)
	// Two spaces, a tab or a border separate the columns of a table, which do not come from one text.
	textBreak = regexp.MustCompile(hole + `|[\n\t│]|  +`)
	// A field such as "state: succeeded" is a name and a value.
	fieldText = regexp.MustCompile(`^\W*\w+: \w+\W*$`)
)

// fixedTexts cuts a pattern at its holes, lines, columns and quoted fields. It leaves out fields and JSON, which are no
// messages.
func fixedTexts(pattern string) []string {
	var texts []string
	for _, text := range textBreak.Split(quotedField.ReplaceAllString(pattern, hole+"${1}"+hole), -1) {
		if !fieldText.MatchString(text) && !strings.Contains(text, `":`) {
			texts = append(texts, strings.TrimSpace(text))
		}
	}
	return texts
}
