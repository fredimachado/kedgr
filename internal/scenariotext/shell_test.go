package scenariotext

import (
	"errors"
	"fmt"
	"strings"
)

// hole stands for text that only a run decides: a shell expansion, a format verb, a value. No text in the repository
// contains U+FFFF, which is not a character.
const hole = "￿"

// shellCommand is one simple command of a script, with holes for the expansions in its words.
type shellCommand struct {
	line  int
	lead  string // the last keyword before the command, such as if or then
	words []string
	end   string // what ends the command: a newline, ; & | && || ( ) or nothing at the end of the script
}

// shellReader splits a script into simple commands. It knows quotes, expansions, comments, redirections and
// here-documents, and it reads the commands inside $(...). It checks no grammar.
type shellReader struct {
	src      string
	pos      int
	line     int
	heredocs []heredoc
	commands []shellCommand
}

type heredoc struct {
	end  string
	tabs bool // <<- ignores tabs before the end line
}

// shellError is the panic value that ends the reading of a script the reader cannot follow.
type shellError string

func shellCommands(src string) (commands []shellCommand, err error) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case shellError:
			err = errors.New(string(e))
		default:
			panic(e)
		}
	}()
	r := &shellReader{src: strings.ReplaceAll(src, "\r\n", "\n"), line: 1}
	r.list(false)
	return r.commands, nil
}

func (r *shellReader) has(s string) bool { return strings.HasPrefix(r.src[r.pos:], s) }

func (r *shellReader) take(n int) string {
	s := r.src[r.pos : r.pos+n]
	r.line += strings.Count(s, "\n")
	r.pos += n
	return s
}

// until takes the text before the next end and drops the end.
func (r *shellReader) until(end string) string {
	n := strings.Index(r.src[r.pos:], end)
	if n < 0 {
		r.unclosed(r.line, end)
	}
	text := r.take(n)
	r.take(len(end))
	return text
}

func (r *shellReader) unclosed(line int, want string) {
	panic(shellError(fmt.Sprintf("line %d: no closing %q", line, want)))
}

// list reads commands up to the end of the script or, in a substitution, up to its closing parenthesis.
func (r *shellReader) list(substitution bool) {
	start := r.line
	var cmd shellCommand
	finish := func(end string) {
		if len(cmd.words) > 0 {
			cmd.end = end
			r.commands = append(r.commands, cmd)
		}
		cmd = shellCommand{}
	}
	parens, cases := 0, 0
	for r.pos < len(r.src) {
		switch c := r.src[r.pos]; {
		case c == '\n':
			lead := cmd.lead
			finish(r.take(1))
			if cmd.words == nil {
				cmd.lead = lead
			}
			r.skipHeredocs()
		case r.has("\\\n"):
			r.take(2)
		case c == ' ' || c == '\t':
			r.take(1)
		case c == '#':
			for r.pos < len(r.src) && !r.has("\n") {
				r.take(1)
			}
		case r.has("((") && len(cmd.words) == 0:
			r.arithmetic("((")
		case r.has("<<<"):
			r.take(3)
			r.operand()
		case r.has("<<"):
			r.take(2)
			doc := heredoc{tabs: r.has("-")}
			if doc.tabs {
				r.take(1)
			}
			doc.end = r.operand()
			r.heredocs = append(r.heredocs, doc)
		case r.has("<(") || r.has(">("):
			r.take(2)
			r.list(true)
		case c == '<' || c == '>':
			r.take(1)
			if r.has(">") || r.has("&") || r.has("|") {
				r.take(1)
			}
			r.operand()
		case c == '(':
			parens++
			finish(r.take(1))
		case c == ')':
			finish(r.take(1))
			if parens > 0 {
				parens--
			} else if substitution && cases == 0 {
				return
			}
		case r.has("&&") || r.has("||"):
			finish(r.take(2))
		case c == ';' || c == '|' || c == '&':
			finish(r.take(1))
		default:
			line := r.line
			word := r.word()
			if len(cmd.words) == 0 {
				cmd.line = line
				switch word {
				case "if", "elif", "while", "until", "then", "else", "do", "{", "time":
					cmd.lead = word
					continue
				case "case":
					cases++
				case "esac":
					cases--
				}
			}
			cmd.words = append(cmd.words, word)
		}
	}
	finish("")
	if substitution {
		r.unclosed(start, ")")
	}
}

// operand reads the word after a redirection, which is no argument of the command.
func (r *shellReader) operand() string {
	for r.has(" ") {
		r.take(1)
	}
	return r.word()
}

func (r *shellReader) skipHeredocs() {
	for _, doc := range r.heredocs {
		start := r.line
		for {
			if r.pos == len(r.src) {
				r.unclosed(start, doc.end)
			}
			line, _, _ := strings.Cut(r.src[r.pos:], "\n")
			r.take(min(len(line)+1, len(r.src)-r.pos))
			if doc.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			if line == doc.end {
				break
			}
		}
	}
	r.heredocs = nil
}

// word reads one word. An unquoted * or ? becomes a hole, because it matches any text in a shell pattern.
func (r *shellReader) word() string {
	var b strings.Builder
	for r.pos < len(r.src) {
		switch c := r.src[r.pos]; {
		case strings.IndexByte(" \t\n;|&<>()", c) >= 0:
			return b.String()
		case r.has("\\\n"):
			r.take(2)
		case c == '\\' && r.pos+1 < len(r.src):
			b.WriteString(r.take(2)[1:])
		case c == '\'':
			r.take(1)
			b.WriteString(r.until("'"))
		case r.has("$'"):
			r.take(2)
			b.WriteString(r.ansi())
		case c == '"':
			b.WriteString(r.double())
		case c == '$' || c == '`':
			b.WriteString(r.expansion())
		case c == '*' || c == '?':
			r.take(1)
			b.WriteString(hole)
		default:
			b.WriteString(r.take(1))
		}
	}
	return b.String()
}

// ansi reads the rest of a $'...' word. An escape other than the common ones becomes a hole.
func (r *shellReader) ansi() string {
	start := r.line
	var b strings.Builder
	for r.pos < len(r.src) {
		switch c := r.take(1); c {
		case "'":
			return b.String()
		case `\`:
			switch e := r.take(min(1, len(r.src)-r.pos)); e {
			case "n":
				b.WriteString("\n")
			case "t":
				b.WriteString("\t")
			case `\`, `'`, `"`:
				b.WriteString(e)
			default:
				b.WriteString(hole)
			}
		default:
			b.WriteString(c)
		}
	}
	r.unclosed(start, "'")
	return ""
}

func (r *shellReader) double() string {
	start := r.line
	r.take(1)
	var b strings.Builder
	for r.pos < len(r.src) {
		switch c := r.src[r.pos]; {
		case c == '"':
			r.take(1)
			return b.String()
		case r.has("\\\n"):
			r.take(2)
		case r.has(`\"`) || r.has(`\\`) || r.has(`\$`) || r.has("\\`"):
			b.WriteString(r.take(2)[1:])
		case c == '$' || c == '`':
			b.WriteString(r.expansion())
		default:
			b.WriteString(r.take(1))
		}
	}
	r.unclosed(start, `"`)
	return ""
}

// expansion reads what a $ or a backquote starts. It returns a hole, or the $ itself when nothing expands.
func (r *shellReader) expansion() string {
	switch {
	case r.has("`"):
		r.take(1)
		r.until("`")
	case r.has("$(("):
		r.arithmetic("$((")
	case r.has("$("):
		r.take(2)
		r.list(true)
	case r.has("${"):
		start := r.line
		r.take(2)
		for !r.has("}") {
			switch {
			case r.pos+1 >= len(r.src):
				r.unclosed(start, "}")
			case r.has(`"`):
				r.double()
			case r.has("$"):
				r.expansion()
			case r.has(`\`):
				r.take(2)
			default:
				r.take(1)
			}
		}
		r.take(1)
	default:
		r.take(1)
		n := 0
		for r.pos+n < len(r.src) && isNameByte(r.src[r.pos+n]) {
			n++
		}
		if n == 0 && r.pos < len(r.src) && strings.IndexByte("@*#?$!-", r.src[r.pos]) >= 0 {
			n = 1
		}
		if n == 0 {
			return "$"
		}
		r.take(n)
	}
	return hole
}

func isNameByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

func (r *shellReader) arithmetic(open string) {
	start := r.line
	r.take(len(open))
	for depth := 0; depth > 0 || !r.has("))"); {
		switch {
		case r.pos == len(r.src):
			r.unclosed(start, "))")
		case r.has("("):
			depth++
		case r.has(")"):
			depth--
		}
		r.take(1)
	}
	r.take(2)
}
