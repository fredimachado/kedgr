// Package redact finds and replaces known secret values in text that may hold them in an escaped form.
package redact

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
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

// Span is the range data[Start:End].
type Span struct {
	Start, End int
}

type entry struct {
	raw       []byte
	re        *regexp.Regexp
	validUTF8 bool
	escapedRe *regexp.Regexp // non-nil only for invalid-UTF-8 byte secrets <= maxRegexSecretBytes
}

// Matcher finds every literal, JSON-escaped, or Go-escaped occurrence of every
// secret on the original input bytes, merges overlapping or touching spans, and replaces
// each merged span with the caller's marker in a single pass.
//
// BenchmarkSecretMatcher64KiB in internal/deploy (20 secrets of 32 bytes over 64 KiB JSON log with backslashes,
// i9-12900K, windows/amd64): ~0.51 ms/op, 227907 B/op, 3903 allocs/op.
type Matcher struct {
	entries []entry
}

// New returns a Matcher for the non-empty secrets.
func New(secrets [][]byte) *Matcher {
	seen := make(map[string]bool, len(secrets))
	entries := make([]entry, 0, len(secrets))
	for _, s := range secrets {
		if len(s) == 0 {
			continue
		}
		key := string(s)
		if seen[key] {
			continue
		}
		seen[key] = true
		e := entry{
			raw:       s,
			validUTF8: utf8.Valid(s),
		}
		if e.validUTF8 && len(s) <= maxRegexSecretBytes {
			e.re = regexp.MustCompile(buildSecretPattern(s))
		} else if !e.validUTF8 && len(s) <= maxRegexSecretBytes {
			e.escapedRe = regexp.MustCompile(buildInvalidUTF8EscapePattern(s))
		}
		entries = append(entries, e)
	}
	return &Matcher{entries: entries}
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
	forms := runeEscapes(r)
	if len(raw) == 1 {
		forms = append(forms, byteEscapes(raw[0])...)
	}
	writeEscapePattern(b, forms)
	if len(raw) > 1 {
		b.WriteByte('|')
		for _, by := range raw {
			writeEscapePattern(b, byteEscapes(by))
		}
	}
	b.WriteByte('|')
	b.WriteString(regexp.QuoteMeta(string(raw)))
	b.WriteByte(')')
}

// writeEscapePattern matches any of forms, with hex digits in either case.
func writeEscapePattern(b *strings.Builder, forms []string) {
	b.WriteString(`\\(?:`)
	for i, form := range forms {
		if i > 0 {
			b.WriteByte('|')
		}
		pattern := regexp.QuoteMeta(form[1:])
		if len(form) > 2 { // the letter of a short escape such as \f is no hex digit
			pattern = hexFold(pattern)
		}
		b.WriteString(pattern)
	}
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
			writeEscapePattern(&b, byteEscapes(by))
			i++
			continue
		}
		writeRunePattern(&b, r, secret[i:i+size])
		i += size
	}
	return b.String()
}

// The short escape of shortEscapeRunes[i] is a backslash and shortEscapeTokens[i].
const (
	shortEscapeRunes  = "\"\\/'\a\b\f\n\r\t\v"
	shortEscapeTokens = `"\/'abfnrtv`
)

// runeEscapes are the JSON and Go escapes of a whole rune, with hex digits in lower case. decodeEscape reads them back.
func runeEscapes(r rune) []string {
	var forms []string
	if i := strings.IndexRune(shortEscapeRunes, r); i >= 0 {
		forms = append(forms, `\`+shortEscapeTokens[i:i+1])
	}
	if r <= 0xFFFF {
		forms = append(forms, fmt.Sprintf(`\u%04x`, r))
	} else {
		r1, r2 := utf16.EncodeRune(r)
		forms = append(forms, fmt.Sprintf(`\u%04x\u%04x`, r1, r2))
	}
	return append(forms, fmt.Sprintf(`\U%08x`, r))
}

// byteEscapes are the Go escapes of one byte, as runeEscapes.
func byteEscapes(b byte) []string {
	return []string{fmt.Sprintf(`\x%02x`, b), fmt.Sprintf(`\%03o`, b)}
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

// Spans returns the merged occurrences in data, in order.
func (m *Matcher) Spans(data []byte) []Span {
	if m == nil || len(m.entries) == 0 || len(data) == 0 {
		return nil
	}
	hasBackslash := bytes.IndexByte(data, '\\') >= 0
	var escaped [256]bool
	if hasBackslash {
		escaped = escapedBytes(data)
	}
	var spans []Span
	for _, entry := range m.entries {
		if len(entry.raw) > len(data) {
			continue
		}
		spans = appendLiteralSpans(spans, data, entry.raw)
		switch {
		case !hasBackslash:
		// Without an escape of one of its runes, a secret is there only literally. The regexps read an invalid byte as U+FFFD.
		case !bytes.ContainsRune(entry.raw, utf8.RuneError) &&
			!slices.ContainsFunc(entry.raw, func(b byte) bool { return escaped[b] }):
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

// escapedBytes is the set of the first bytes of what the escapes in data stand for.
func escapedBytes(data []byte) (set [256]bool) {
	for i, b := range data {
		if b != '\\' {
			continue
		}
		if r, isByte, size := decodeEscape(data[i:]); isByte {
			set[byte(r)] = true
		} else if size > 0 {
			set[utf8.AppendRune(nil, r)[0]] = true
		}
	}
	return set
}

func appendLiteralSpans(spans []Span, data, needle []byte) []Span {
	for offset := 0; offset <= len(data)-len(needle); {
		i := bytes.Index(data[offset:], needle)
		if i < 0 {
			break
		}
		start := offset + i
		spans = append(spans, Span{Start: start, End: start + len(needle)})
		offset = start + 1
	}
	return spans
}

// appendPatternSpans appends the matches of re, the pattern of secret, and the escaped occurrences that start inside one.
// Those are matched by hand: the regexp engine costs up to the square of the secret's length at every start.
func appendPatternSpans(spans []Span, data []byte, re *regexp.Regexp, secret []byte) []Span {
	for _, loc := range re.FindAllIndex(data, -1) {
		spans = append(spans, Span{Start: loc[0], End: loc[1]})
		spans = appendEscapedSpans(spans, data, secret, loc[0]+1, loc[1])
	}
	return spans
}

// appendEscapedSpans appends the occurrences of secret that start in data[from:to]. It reads the same per-rune escape grammar
// as the regexps, but reads an escape only as an escape, so it can miss an occurrence with a literal backslash.
// appendLiteralSpans finds those that are literal throughout.
func appendEscapedSpans(spans []Span, data, secret []byte, from, to int) []Span {
	firstRune, firstSize := utf8.DecodeRune(secret)
	firstByte := secret[0]
	for i := from; i < to; i++ {
		if data[i] != firstByte && data[i] != '\\' {
			continue
		}
		if end, ok := matchEscapedSecretAt(data, i, secret, firstRune, firstSize); ok {
			spans = append(spans, Span{Start: i, End: end})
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
	if v, isByte, size := decodeEscape(data[pos:]); size > 0 && !isByte {
		return pos + size, v == r
	}
	// Byte-level Go escapes (\xNN or \NNN per UTF-8 byte).
	for _, want := range raw {
		v, isByte, size := decodeEscape(data[pos:])
		if !isByte || byte(v) != want {
			return 0, false
		}
		pos += size
	}
	return pos, true
}

// decodeEscape reads the JSON or Go escape at the start of data. It stands for the rune r or, when isByte is set, for the
// one byte r. size is 0 when there is no escape.
func decodeEscape(data []byte) (r rune, isByte bool, size int) {
	if len(data) < 2 || data[0] != '\\' {
		return 0, false, 0
	}
	switch c := data[1]; {
	case c == 'u':
		v, ok := escapeDigits(data, 2, 6, 16)
		if !ok {
			return 0, false, 0
		}
		if !utf16.IsSurrogate(v) {
			return v, false, 6
		}
		if len(data) >= 8 && data[6] == '\\' && data[7] == 'u' {
			if low, ok := escapeDigits(data, 8, 12, 16); ok {
				if r := utf16.DecodeRune(v, low); r != utf8.RuneError {
					return r, false, 12
				}
			}
		}
	case c == 'U':
		if v, ok := escapeDigits(data, 2, 10, 16); ok && utf8.ValidRune(v) {
			return v, false, 10
		}
	case c == 'x':
		if v, ok := escapeDigits(data, 2, 4, 16); ok {
			return v, true, 4
		}
	case c >= '0' && c <= '7':
		if v, ok := escapeDigits(data, 1, 4, 8); ok && v <= 0xFF {
			return v, true, 4
		}
	default:
		if i := strings.IndexByte(shortEscapeTokens, c); i >= 0 {
			return rune(shortEscapeRunes[i]), false, 2
		}
	}
	return 0, false, 0
}

func escapeDigits(data []byte, start, end, base int) (rune, bool) {
	if len(data) < end {
		return 0, false
	}
	v, err := strconv.ParseUint(string(data[start:end]), base, 32)
	return rune(v), err == nil
}

// decodeEscapes decodes the start of data until it has limit bytes. The first n of them end at data[ends[n]].
func decodeEscapes(data []byte, limit int) (decoded []byte, ends []int) {
	ends = []int{0}
	for pos := 0; pos < len(data) && len(decoded) < limit; {
		r, isByte, size := decodeEscape(data[pos:])
		switch {
		case size == 0:
			decoded, size = append(decoded, data[pos]), 1
		case isByte:
			decoded = append(decoded, byte(r))
		default:
			decoded = utf8.AppendRune(decoded, r)
		}
		pos += size
		for len(ends) <= len(decoded) {
			ends = append(ends, pos)
		}
	}
	return decoded, ends
}

// isCutEscape reports whether a cut inside an escape of char, one rune or invalid byte, can leave rest. A cut before the
// escape leaves nothing of what precedes it, so an empty rest always fits. The last byte of a rune can be escaped by itself.
func isCutEscape(char, rest []byte) bool {
	for _, form := range charEscapes(char, char[len(char)-1]) {
		if len(rest) < len(form) && sameEscape(form, form[:len(form)-len(rest)]+string(rest)) {
			return true
		}
	}
	return false
}

// isEscapeStart reports whether a cut inside an escape of char, one rune or byte, can leave start before it. The first byte
// of a rune can be escaped by itself.
func isEscapeStart(char, start []byte) bool {
	for _, form := range charEscapes(char, char[0]) {
		if len(start) < len(form) && sameEscape(form, string(start)+form[len(start):]) {
			return true
		}
	}
	return false
}

// charEscapes are the escapes of char, one rune or invalid byte, and of b, one of its bytes.
func charEscapes(char []byte, b byte) []string {
	forms := byteEscapes(b)
	if utf8.Valid(char) {
		r, _ := utf8.DecodeRune(char)
		forms = append(forms, runeEscapes(r)...)
	}
	return forms
}

func sameEscape(a, b string) bool {
	r, isByte, size := decodeEscape([]byte(a))
	gotR, gotIsByte, gotSize := decodeEscape([]byte(b))
	return gotR == r && gotIsByte == isByte && gotSize == size
}

func mergeSpans(spans []Span) []Span {
	if len(spans) <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		return spans[i].End < spans[j].End
	})
	merged := spans[:1]
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s.Start <= last.End {
			if s.End > last.End {
				last.End = s.End
			}
		} else {
			merged = append(merged, s)
		}
	}
	return merged
}

// Replace returns data with marker in place of each span. The spans in also, such as one CutStart found, are merged with
// those of the secrets, because replacing one first would leave the rest of a secret that overlaps it.
func (m *Matcher) Replace(data []byte, marker string, also ...Span) []byte {
	return replaceSpans(data, append(m.Spans(data), also...), marker)
}

// ReplaceCut is Replace for data whose end was cut off, so it can end inside a secret or inside an escape of one.
func (m *Matcher) ReplaceCut(data []byte, marker string, also ...Span) []byte {
	spans := append(m.Spans(data), also...)
	if start := m.cutEnd(data); start < len(data) {
		spans = append(spans, Span{Start: start, End: len(data)})
	}
	return replaceSpans(data, spans, marker)
}

func replaceSpans(data []byte, spans []Span, marker string) []byte {
	if len(spans) == 0 {
		return data
	}
	var out bytes.Buffer
	out.Grow(len(data))
	prev := 0
	for _, s := range mergeSpans(spans) {
		out.Write(data[prev:s.Start])
		out.WriteString(marker)
		prev = s.End
	}
	out.Write(data[prev:])
	return out.Bytes()
}

// literalSuffixOverlap returns the length of the longest proper suffix of value that data starts with. For a suffix of
// n bytes, shorter[n-1] is the length of the next shorter one.
func literalSuffixOverlap(data, value []byte) (longest int, shorter []int) {
	n := min(len(data), len(value)-1)
	suffix := value[len(value)-n:]
	if n == 0 || bytes.IndexByte(suffix, data[0]) < 0 {
		return 0, nil
	}
	pattern := data[:n]
	fallback := prefixTable(pattern)
	matched := 0
	for _, b := range suffix {
		matched = matchByte(pattern, fallback, matched, b)
	}
	return matched, fallback
}

// maxEscapeBytes is the length of the longest escape of one rune, a surrogate pair.
const maxEscapeBytes = len(`\ud83d\ude00`)

// CutStart returns the end of the longest rest of a secret that data starts with, literal or in any escaped form, for data
// whose start was cut off. The cut can fall inside an escape, so the rest of one can come before the first whole one.
func (m *Matcher) CutStart(data []byte) int {
	size, furthest := 0, 0
	for _, e := range m.entries {
		size = max(size, len(e.raw))
		overlap, _ := literalSuffixOverlap(data, e.raw)
		furthest = max(furthest, overlap)
	}
	for start := range min(len(data), maxEscapeBytes-1) + 1 {
		decoded, ends := decodeEscapes(data[start:], size-1)
		for _, e := range m.entries {
			if n, ok := suffixAfterCut(data[:start], decoded, e.raw); ok {
				furthest = max(furthest, start+ends[n])
			}
		}
	}
	return furthest
}

// cutEnd returns the start of the longest beginning of a secret that data ends with, literal or in any escaped form, or
// len(data). It mirrors CutStart for data whose end was cut off.
func (m *Matcher) cutEnd(data []byte) int {
	start := len(data)
	for _, e := range m.entries {
		for i := max(0, len(data)-maxEscapeBytes*len(e.raw)); i < start; i++ {
			if data[i] != e.raw[0] && data[i] != '\\' {
				continue
			}
			if isSecretStart(data[i:], e.raw) && !endsBackslashEscape(data, i) || isLiteralStart(data[i:], e.raw) {
				start = i
			}
		}
	}
	return start
}

func isLiteralStart(data, secret []byte) bool {
	return len(data) < len(secret) && bytes.HasPrefix(secret, data)
}

// isSecretStart reports whether data, read with its escapes, is a proper beginning of secret. The last escape can be cut.
func isSecretStart(data, secret []byte) bool {
	for len(data) > 0 && len(secret) > 0 {
		r, isByte, size := decodeEscape(data)
		text := data[:1]
		switch {
		case size == 0:
			if data[0] == '\\' && len(data) < maxEscapeBytes {
				_, n := utf8.DecodeRune(secret)
				if isEscapeStart(secret[:n], data) {
					return true
				}
			}
			size = 1
		case isByte:
			text = []byte{byte(r)}
		default:
			text = utf8.AppendRune(nil, r)
		}
		if !bytes.HasPrefix(secret, text) {
			return false
		}
		data, secret = data[size:], secret[len(text):]
	}
	return len(secret) > 0
}

// endsBackslashEscape reports whether the backslash at data[i] begins no whole escape and comes after an odd number of
// others. It then ends the escape of a backslash, as in a path cut after "C:\\", and not a cut escape of a secret.
func endsBackslashEscape(data []byte, i int) bool {
	if _, _, size := decodeEscape(data[i:]); data[i] != '\\' || size > 0 {
		return false
	}
	return (i-len(bytes.TrimRight(data[:i], `\`)))%2 == 1
}

// suffixAfterCut returns the length of the longest proper suffix of value that decoded starts with and that comes
// after a rune whose cut escape is rest. That suffix can be empty.
func suffixAfterCut(rest, decoded, value []byte) (int, bool) {
	n, shorter := literalSuffixOverlap(decoded, value)
	var refused []byte
	for {
		before := value[:len(value)-n]
		_, size := utf8.DecodeLastRune(before)
		char := before[len(before)-size:]
		// In a periodic value such as "aaaa" every suffix comes after the same rune. Checking it once keeps this linear.
		if !bytes.Equal(char, refused) && isCutEscape(char, rest) {
			return n, true
		}
		if n == 0 {
			return 0, false
		}
		refused, n = char, shorter[n-1]
	}
}

// The fallback table preserves overlapping matches without comparing the same run of bytes repeatedly.
func prefixTable(pattern []byte) []int {
	table := make([]int, len(pattern))
	for i := 1; i < len(pattern); i++ {
		table[i] = matchByte(pattern, table, table[i-1], pattern[i])
	}
	return table
}

func matchByte(pattern []byte, fallback []int, matched int, b byte) int {
	for matched > 0 && pattern[matched] != b {
		matched = fallback[matched-1]
	}
	if pattern[matched] == b {
		matched++
	}
	return matched
}
