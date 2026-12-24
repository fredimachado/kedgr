package backup

import (
	"strings"
	"testing"
)

func TestSuccessDetailWritesAndRecognisesEveryCombination(t *testing.T) {
	changed := []string{"", "1 file changed while archiving", "2 files changed while archiving"}
	vanished := []string{"", "1 file vanished while archiving", "12 files vanished while archiving"}
	special := []string{"", "1 special file skipped", "3 special files skipped"}
	counts := [3][3]int{{0, 1, 2}, {0, 1, 12}, {0, 1, 3}}
	for c, changedClause := range changed {
		for v, vanishedClause := range vanished {
			for s, specialClause := range special {
				var clauses []string
				for _, clause := range []string{changedClause, vanishedClause, specialClause} {
					if clause != "" {
						clauses = append(clauses, clause)
					}
				}
				want := strings.Join(clauses, "; ")
				left := LeftOut{Changed: counts[0][c], Vanished: counts[1][v], Special: counts[2][s]}
				if got := left.detail(); got != want {
					t.Errorf("%+v: detail %q, want %q", left, got, want)
				}
				if got := IsSuccessDetail(want); got != (want != "") {
					t.Errorf("IsSuccessDetail(%q) = %v", want, got)
				}
				if got := DetailWarns(want); got != (c > 0 || v > 0) {
					t.Errorf("DetailWarns(%q) = %v", want, got)
				}
			}
		}
	}
}

func TestSuccessDetailRefusesOtherTexts(t *testing.T) {
	const changed, vanished, special = "2 files changed while archiving", "1 file vanished while archiving", "3 special files skipped"
	for _, detail := range []string{
		"private helper output",
		"0 files changed while archiving", "0 files vanished while archiving", "0 special files skipped",
		"02 files changed while archiving", "+2 files changed while archiving", "-2 files changed while archiving",
		"99999999999999999999 files changed while archiving",
		"1 files changed while archiving", "2 file changed while archiving", "1 special files skipped",
		changed + "\n", "prefix " + changed, changed + ": private", changed + "; ", "; " + changed,
		changed + "; private", changed + "; 1 file restored", vanished + "; " + changed, special + "; " + vanished,
		changed + "; " + changed, changed + "," + vanished, changed + ";" + vanished,
	} {
		if IsSuccessDetail(detail) || DetailWarns(detail) {
			t.Errorf("%q was recognised: success %v, warns %v", detail, IsSuccessDetail(detail), DetailWarns(detail))
		}
	}
}
