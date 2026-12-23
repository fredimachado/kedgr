package deploy

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxRegexSecretBytes caps the secret size compiled into an RE2 pattern; larger values
// (such as multi-kilobyte historical templates) use the linear streaming matcher with
// the exact same per-rune escape grammar.
const maxRegexSecretBytes = 1024

type secretSpan struct {
	start, end int
}

type secretEntry struct {
	raw       []byte
	re        *regexp.Regexp
	validUTF8 bool
	escapedRe *regexp.Regexp // non-nil only for invalid-UTF-8 byte secrets <= maxRegexSecretBytes
}

// secretMatcher finds every literal, JSON-escaped, or Go-escaped occurrence of every
// secret on the original input bytes, merges overlapping or touching spans, and replaces
// each merged span with "[redacted]" in a single pass.
//
// BenchmarkSecretMatcher64KiB (20 secrets of 32 bytes over 64 KiB JSON log with backslashes,
// i9-12900K, windows/amd64): ~30.5 ms/op, 201771 B/op, 13 allocs/op.
type secretMatcher struct {
	entries []secretEntry
}

func newSecretMatcher(secrets [][]byte) *secretMatcher {
	seen := make(map[string]bool, len(secrets))
	entries := make([]secretEntry, 0, len(secrets))
	for _, s := range secrets {
		if len(s) == 0 {
			continue
		}
		key := string(s)
		if seen[key] {
			continue
		}
		seen[key] = true
		entry := secretEntry{
			raw:       s,
			validUTF8: utf8.Valid(s),
		}
		if entry.validUTF8 && len(s) <= maxRegexSecretBytes {
			entry.re = regexp.MustCompile(buildSecretPattern(s))
		} else if !entry.validUTF8 && len(s) <= maxRegexSecretBytes {
			entry.escapedRe = regexp.MustCompile(buildInvalidUTF8EscapePattern(s))
		}
		entries = append(entries, entry)
	}
	return &secretMatcher{entries: entries}
}

// buildSecretPattern builds an escape-tolerant RE2 pattern for a valid UTF-8 secret.
// Every rune matches its JSON escapes (\uXXXX / surrogate pair \uD8xx\uDCxx, short escapes),
// Go escapes (\xNN per byte, \uXXXX, \UXXXXXXXX, octal \NNN per byte, short escapes),
// or its literal UTF-8 bytes. Escape alternatives precede the literal so a trailing
// escaped backslash (\\) is consumed completely rather than leaving a stray backslash.
func buildSecretPattern(secret []byte) string {
	var b strings.Builder
	b.Grow(len(secret) * 32)
	for i := 0; i < len(secret); {
		r, size := utf8.DecodeRune(secret[i:])
		writeRunePattern(&b, r, secret[i:i+size])
		i += size
	}
	return b.String()
}

func writeRunePattern(b *strings.Builder, r rune, raw []byte) {
	b.WriteString(`(?:`)
	// Escape alternatives (all start with '\').
	b.WriteString(`\\(?:`)
	first := true
	addAlt := func(alt string) {
		if !first {
			b.WriteByte('|')
		}
		first = false
		b.WriteString(alt)
	}
	if short, ok := shortEscapeToken(r); ok {
		addAlt(short)
	}
	if r <= 0xFFFF {
		addAlt("u" + hexFold(fmt.Sprintf("%04x", r)))
	} else {
		r1, r2 := utf16.EncodeRune(r)
		addAlt("u" + hexFold(fmt.Sprintf("%04x", r1)) + `\\u` + hexFold(fmt.Sprintf("%04x", r2)))
	}
	addAlt("U" + hexFold(fmt.Sprintf("%08x", r)))
	if len(raw) == 1 {
		addAlt("x" + hexFold(fmt.Sprintf("%02x", raw[0])))
		addAlt(fmt.Sprintf("%03o", raw[0]))
	}
	b.WriteByte(')')
	if len(raw) > 1 {
		b.WriteByte('|')
		for _, by := range raw {
			b.WriteString(`\\(?:x`)
			b.WriteString(hexFold(fmt.Sprintf("%02x", by)))
			b.WriteByte('|')
			fmt.Fprintf(b, "%03o", by)
			b.WriteByte(')')
		}
	}
	b.WriteByte('|')
	b.WriteString(regexp.QuoteMeta(string(raw)))
	b.WriteByte(')')
}

// buildInvalidUTF8EscapePattern matches Go byte-escaped forms (\xNN / \NNN, or rune escapes
// for valid runes) of a secret containing invalid UTF-8 bytes. Literal byte occurrences of
// such secrets are matched separately via bytes.Index because Go's regexp operates on UTF-8.
func buildInvalidUTF8EscapePattern(secret []byte) string {
	var b strings.Builder
	for i := 0; i < len(secret); {
		r, size := utf8.DecodeRune(secret[i:])
		if r == utf8.RuneError && size == 1 {
			by := secret[i]
			b.WriteString(`\\(?:x`)
			b.WriteString(hexFold(fmt.Sprintf("%02x", by)))
			b.WriteByte('|')
			fmt.Fprintf(&b, "%03o", by)
			b.WriteByte(')')
			i++
			continue
		}
		writeRunePattern(&b, r, secret[i:i+size])
		i += size
	}
	return b.String()
}

func shortEscapeToken(r rune) (string, bool) {
	switch r {
	case '"':
		return `"`, true
	case '\\':
		return `\\`, true
	case '/':
		return `/`, true
	case '\'':
		return `'`, true
	case '\a':
		return `a`, true
	case '\b':
		return `b`, true
	case '\f':
		return `f`, true
	case '\n':
		return `n`, true
	case '\r':
		return `r`, true
	case '\t':
		return `t`, true
	case '\v':
		return `v`, true
	default:
		return "", false
	}
}

func hexFold(lowerHex string) string {
	var b strings.Builder
	b.Grow(len(lowerHex) * 2)
	for i := 0; i < len(lowerHex); i++ {
		c := lowerHex[i]
		if c >= 'a' && c <= 'f' {
			b.WriteByte('[')
			b.WriteByte(c)
			b.WriteByte(c - 'a' + 'A')
			b.WriteByte(']')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (m *secretMatcher) findSpans(data []byte) []secretSpan {
	if m == nil || len(m.entries) == 0 || len(data) == 0 {
		return nil
	}
	hasBackslash := bytes.IndexByte(data, '\\') >= 0
	var spans []secretSpan
	for _, entry := range m.entries {
		if len(entry.raw) > len(data) {
			continue
		}
		spans = appendLiteralSpans(spans, data, entry.raw)
		switch {
		case !hasBackslash:
		case entry.re != nil:
			spans = appendPatternSpans(spans, data, entry.re, entry.raw)
		case entry.escapedRe != nil:
			spans = appendPatternSpans(spans, data, entry.escapedRe, entry.raw)
		case entry.validUTF8:
			spans = appendEscapedSpans(spans, data, entry.raw, 0, len(data))
		}
	}
	return mergeSpans(spans)
}

func appendLiteralSpans(spans []secretSpan, data, needle []byte) []secretSpan {
	for offset := 0; offset <= len(data)-len(needle); {
		i := bytes.Index(data[offset:], needle)
		if i < 0 {
			break
		}
		start := offset + i
		spans = append(spans, secretSpan{start: start, end: start + len(needle)})
		offset = start + 1
	}
	return spans
}

// appendPatternSpans appends the matches of re, the pattern of secret, and the escaped occurrences that start inside one.
// Those are matched by hand: the regexp engine costs up to the square of the secret's length at every start.
func appendPatternSpans(spans []secretSpan, data []byte, re *regexp.Regexp, secret []byte) []secretSpan {
	for _, loc := range re.FindAllIndex(data, -1) {
		spans = append(spans, secretSpan{start: loc[0], end: loc[1]})
		spans = appendEscapedSpans(spans, data, secret, loc[0]+1, loc[1])
	}
	return spans
}

// appendEscapedSpans appends the occurrences of secret that start in data[from:to]. It reads the same per-rune escape grammar
// as the regexps, but reads an escape only as an escape, so it can miss an occurrence with a literal backslash.
// appendLiteralSpans finds those that are literal throughout.
func appendEscapedSpans(spans []secretSpan, data, secret []byte, from, to int) []secretSpan {
	firstRune, firstSize := utf8.DecodeRune(secret)
	firstByte := secret[0]
	for i := from; i < to; i++ {
		if data[i] != firstByte && data[i] != '\\' {
			continue
		}
		if end, ok := matchEscapedSecretAt(data, i, secret, firstRune, firstSize); ok {
			spans = append(spans, secretSpan{start: i, end: end})
		}
	}
	return spans
}

func matchEscapedSecretAt(data []byte, pos int, secret []byte, firstRune rune, firstSize int) (int, bool) {
	next, ok := matchRuneEscapedAt(data, pos, firstRune, secret[:firstSize])
	if !ok {
		return 0, false
	}
	pos = next
	for si := firstSize; si < len(secret); {
		r, size := utf8.DecodeRune(secret[si:])
		next, ok = matchRuneEscapedAt(data, pos, r, secret[si:si+size])
		if !ok {
			return 0, false
		}
		pos = next
		si += size
	}
	return pos, true
}

func matchRuneEscapedAt(data []byte, pos int, r rune, raw []byte) (int, bool) {
	if pos >= len(data) {
		return 0, false
	}
	if data[pos] == '\\' {
		if end, ok := matchEscapeSequence(data, pos, r, raw); ok {
			return end, true
		}
	}
	if pos+len(raw) <= len(data) && bytes.Equal(data[pos:pos+len(raw)], raw) {
		return pos + len(raw), true
	}
	return 0, false
}

func matchEscapeSequence(data []byte, pos int, r rune, raw []byte) (int, bool) {
	rem := data[pos:]
	if len(rem) < 2 || rem[0] != '\\' {
		return 0, false
	}
	switch rem[1] {
	case '"', '\\', '/', '\'', 'a', 'b', 'f', 'n', 'r', 't', 'v':
		if short, ok := shortEscapeToken(r); ok {
			if (short == `\\` && rem[1] == '\\') || (len(short) == 1 && rem[1] == short[0]) {
				return pos + 2, true
			}
		}
	case 'u':
		if r <= 0xFFFF {
			if len(rem) >= 6 {
				if v, err := strconv.ParseUint(string(rem[2:6]), 16, 16); err == nil && rune(v) == r {
					return pos + 6, true
				}
			}
		} else if len(rem) >= 12 && rem[6] == '\\' && rem[7] == 'u' {
			r1, r2 := utf16.EncodeRune(r)
			v1, err1 := strconv.ParseUint(string(rem[2:6]), 16, 16)
			v2, err2 := strconv.ParseUint(string(rem[8:12]), 16, 16)
			if err1 == nil && err2 == nil && rune(v1) == r1 && rune(v2) == r2 {
				return pos + 12, true
			}
		}
	case 'U':
		if len(rem) >= 10 {
			if v, err := strconv.ParseUint(string(rem[2:10]), 16, 32); err == nil && rune(v) == r {
				return pos + 10, true
			}
		}
	}
	// Byte-level Go escapes (\xNN or \NNN per UTF-8 byte).
	cur := pos
	for _, want := range raw {
		next, ok := matchByteEscape(data, cur, want)
		if !ok {
			return 0, false
		}
		cur = next
	}
	return cur, true
}

func matchByteEscape(data []byte, pos int, want byte) (int, bool) {
	rem := data[pos:]
	if len(rem) < 4 || rem[0] != '\\' {
		return 0, false
	}
	if rem[1] == 'x' {
		v, err := strconv.ParseUint(string(rem[2:4]), 16, 8)
		return pos + 4, err == nil && byte(v) == want
	}
	if rem[1] >= '0' && rem[1] <= '7' && rem[2] >= '0' && rem[2] <= '7' && rem[3] >= '0' && rem[3] <= '7' {
		v, err := strconv.ParseUint(string(rem[1:4]), 8, 8)
		return pos + 4, err == nil && byte(v) == want
	}
	return 0, false
}

func mergeSpans(spans []secretSpan) []secretSpan {
	if len(spans) <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	merged := spans[:1]
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s.start <= last.end {
			if s.end > last.end {
				last.end = s.end
			}
		} else {
			merged = append(merged, s)
		}
	}
	return merged
}

var redactedMarker = []byte("[redacted]")

func (m *secretMatcher) replace(data []byte) []byte {
	spans := m.findSpans(data)
	if len(spans) == 0 {
		return data
	}
	var out bytes.Buffer
	out.Grow(len(data))
	prev := 0
	for _, s := range spans {
		out.Write(data[prev:s.start])
		out.Write(redactedMarker)
		prev = s.end
	}
	out.Write(data[prev:])
	return out.Bytes()
}

func (m *secretMatcher) redactAll(data []byte) string {
	return string(bytes.ToValidUTF8(m.replace(data), []byte("?")))
}

func (m *secretMatcher) redactOutput(data []byte) string {
	out := m.replace(data)
	if len(out) > 65536 {
		out = out[:65536]
	}
	return string(bytes.ToValidUTF8(out, []byte("?")))
}
