package scenariotext

import (
	"math/bits"
	"regexp"
	"slices"
	"strings"
)

var plainWord = regexp.MustCompile(`^\pL[\pL'-]*\pL$`)

// wordSpans returns the byte ranges of the words in a text. A token with a digit or a sign in it, such as v1, a flag,
// key=value or a path, is a value and not a word.
func wordSpans(text string) [][2]int {
	var spans [][2]int
	at := 0
	for token := range strings.FieldsSeq(text) {
		at += strings.Index(text[at:], token)
		if word := strings.Trim(token, "\"'`()[]<>,.:;?!"); plainWord.MatchString(word) {
			start := at + strings.Index(token, word)
			spans = append(spans, [2]int{start, start + len(word)})
		}
		at += len(token)
	}
	return spans
}

// produced reports whether the literals account for a text. One literal must hold at least two of its words and at
// least half of them. Three or more words in a row that this literal leaves out must be produced in turn; fewer are
// taken for values, such as an app's name.
//
// Half, and not all, because a scenario often checks a short message with names in it or with another message around
// it, such as "error: ". Two, because one shared word proves nothing: "recreate web" would pass on "--allow-recreate".
func produced(text string, literals []string) bool {
	words := wordSpans(text)
	enough := max(2, (len(words)+1)/2)
	return slices.ContainsFunc(literals, func(literal string) bool {
		shared := 0
		for _, w := range words {
			if strings.Contains(literal, text[w[0]:w[1]]) {
				shared++
			}
		}
		if shared < enough {
			return false
		}
		held := heldWords(text, words, strings.Split(literal, hole))
		if bits.OnesCount64(held) < enough {
			return false
		}
		for from := 0; from < len(words); from++ {
			to := from
			for to < len(words) && held&(1<<to) == 0 {
				to++
			}
			if to-from >= 3 && !produced(text[words[from][0]:words[to-1][1]], literals) {
				return false
			}
			from = to
		}
		return true
	})
}

// heldWords returns which of the words, one bit each, lie in the fixed parts of a literal. The parts must be in the
// text whole and in order; only the start and the end of the text can cut one. A word after the 64th is never held.
func heldWords(text string, words [][2]int, parts []string) uint64 {
	inside := func(from, to int) uint64 {
		var held uint64
		for i, w := range words {
			if from <= w[0] && w[1] <= to {
				held |= 1 << i
			}
		}
		return held
	}
	most := func(a, b uint64) uint64 {
		if bits.OnesCount64(b) > bits.OnesCount64(a) {
			return b
		}
		return a
	}
	// follow finds the parts in text[at:], in order.
	follow := func(at int, parts []string) uint64 {
		var held, best uint64
		for _, part := range parts {
			// The end of the text can cut this part.
			for n := min(len(part), len(text)-at); n > 0; n-- {
				if strings.HasSuffix(text, part[:n]) {
					best = most(best, held|inside(len(text)-n, len(text)))
					break
				}
			}
			i := strings.Index(text[at:], part)
			if i < 0 {
				break
			}
			held |= inside(at+i, at+i+len(part))
			at += i + len(part)
			best = most(best, held)
		}
		return best
	}
	var best uint64
	for i, part := range parts {
		if strings.Contains(part, text) {
			return inside(0, len(text))
		}
		best = most(best, follow(0, parts[i:]))
		// The start of the text can cut this part.
		for n := min(len(part), len(text)) - 1; n > 0; n-- {
			if strings.HasSuffix(part, text[:n]) {
				best = most(best, inside(0, n)|follow(n, parts[i+1:]))
			}
		}
	}
	return best
}
