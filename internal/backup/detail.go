package backup

import (
	"strconv"
	"strings"
)

// LeftOut counts what a volume backup did not keep as it was: files that changed size while they were read, entries that
// vanished, and special files. The tags are the sidecar's.
type LeftOut struct {
	Changed  int `json:"changed_files"`
	Vanished int `json:"vanished_files"`
	Special  int `json:"special_files"`
}

// detailClauses are the clauses of a successful volume backup's run detail, in their order. The run keeps only the text, so
// detail writes it and parseDetail reads it back from this one table.
var detailClauses = []struct {
	one, many string
	count     func(*LeftOut) *int
}{
	{"file changed while archiving", "files changed while archiving", func(l *LeftOut) *int { return &l.Changed }},
	{"file vanished while archiving", "files vanished while archiving", func(l *LeftOut) *int { return &l.Vanished }},
	{"special file skipped", "special files skipped", func(l *LeftOut) *int { return &l.Special }},
}

const detailSeparator = "; "

// detail is the run detail for these counts: empty when all are zero.
func (l LeftOut) detail() string {
	var clauses []string
	for _, c := range detailClauses {
		switch n := *c.count(&l); {
		case n == 1:
			clauses = append(clauses, "1 "+c.one)
		case n > 1:
			clauses = append(clauses, strconv.Itoa(n)+" "+c.many)
		}
	}
	return strings.Join(clauses, detailSeparator)
}

// parseDetail reads the counts of a text that detail wrote. Any other text is not ok: what is read is written again and must
// give the same text, which fixes the order, the numbers and the singular.
func parseDetail(detail string) (LeftOut, bool) {
	var l LeftOut
	for clause := range strings.SplitSeq(detail, detailSeparator) {
		number, words, _ := strings.Cut(clause, " ")
		for _, c := range detailClauses {
			if words != c.one && words != c.many {
				continue
			}
			if n, err := strconv.Atoi(number); err == nil {
				*c.count(&l) = n
			}
		}
	}
	return l, detail != "" && l.detail() == detail
}

// IsSuccessDetail reports whether detail is one of the fixed texts of a successful volume backup.
func IsSuccessDetail(detail string) bool {
	_, ok := parseDetail(detail)
	return ok
}

// DetailWarns reports whether detail is such a text that names a changed or vanished file. Special files alone are normal.
func DetailWarns(detail string) bool {
	l, ok := parseDetail(detail)
	return ok && (l.Changed > 0 || l.Vanished > 0)
}
