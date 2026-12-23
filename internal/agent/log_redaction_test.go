package agent

import (
	"fmt"
	"regexp"
	"testing"

	"kedgr/internal/logs"
)

// redactRecords redacts rows as one request with these secrets does.
func redactRecords(rows []logs.Record, secrets []string, re *regexp.Regexp) []logs.Record {
	return redactLogs(rows, newLogMatcher(secrets), re)
}

func TestLogsHideOverlappingAndEscapedSecrets(t *testing.T) {
	ordinary := `pass word \ \\\" \u00e ` + "\xff"
	for _, tc := range []struct {
		name    string
		secrets []string
		line    string
		want    string
	}{
		{"secret that overlaps itself", []string{"123123"}, "id 123123123 end", "id [REDACTED] end"},
		{"two secrets that overlap", []string{"first-part", "part-second"}, "id first-part-second end", "id [REDACTED] end"},
		{"escaped quote", []string{`pass"word`}, `{"msg":"pass\"word","n":"\"q\""}`, `{"msg":"[REDACTED]","n":"\"q\""}`},
		{"escaped backslash", []string{`pass\word`}, `{"msg":"pass\\word","dir":"C:\\app"}`, `{"msg":"[REDACTED]","dir":"C:\\app"}`},
		{"HTML-safe escape", []string{"pass<word"}, `{"msg":"pass\u003cword","n":"\u003cb\u003e"}`, `{"msg":"[REDACTED]","n":"\u003cb\u003e"}`},
		{"accented letter", []string{"café123"}, `{"msg":"caf\u00e9123","n":"\u00e9"}`, `{"msg":"[REDACTED]","n":"\u00e9"}`},
		{"escaped secret that overlaps itself", []string{"<1<1<"}, `\u003c1\u003c1\u003c1\u003c end`, `[REDACTED] end`},
		{"part of the marker is a secret", []string{"value", "RED"}, "a value RED", "a [REDACTED] [REDACTED]"},
		{"short secret", []string{"7"}, `a7b \"x\" \u0041`, `a[REDACTED]b \"x\" \u0041`},
		{"no secret in the line", []string{`pass"word`, "é"}, ordinary, ordinary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redactRecords([]logs.Record{{Message: tc.line}}, tc.secrets, nil)
			if got[0].Message != tc.want {
				t.Fatalf("message = %q, want %q", got[0].Message, tc.want)
			}
		})
	}
}

func TestLogsHideASecretCutAtAnyPosition(t *testing.T) {
	cutLine := func(prefix string, secrets ...string) string {
		row := logs.Record{Message: prefix + logs.TruncationMarker, Truncated: true}
		return redactRecords([]logs.Record{row}, secrets, nil)[0].Message
	}
	for r, forms := range map[string][]string{
		`"`:  {`"`, `\"`, `\u0022`, `\U00000022`, `\x22`, `\042`},
		`\`:  {`\`, `\\`, `\u005c`, `\x5C`, `\134`},
		"<":  {`\u003c`, `\u003C`},
		"é":  {`é`, `\u00e9`, `\u00E9`, `\U000000e9`, `\xc3\xa9`, `\303\251`},
		"😀":  {`😀`, `\ud83d\ude00`, `\uD83D\uDE00`, `\U0001f600`, `\360\237\230\200`},
		"12": {`12`, `\u00312`},
	} {
		for _, form := range forms {
			for _, around := range []string{"%sword", "pass%sword", "pass%s", "a%[1]s%[1]sb%[1]s"} {
				secret, escaped := fmt.Sprintf(around, r), fmt.Sprintf(around, form)
				for cut := 1; cut < len(escaped); cut++ {
					if got, want := cutLine("safe "+escaped[:cut], "unrelated", secret), "safe [REDACTED]"+logs.TruncationMarker; got != want {
						t.Errorf("secret %q cut to %q: message = %q, want %q", secret, escaped[:cut], got, want)
					}
				}
			}
		}
	}
	for _, line := range []string{"", "safe ", `safe \"quoted\" x`, `dir C:\\`, `text \\u00`, `text \u004`, `text \z`, "text \xc3"} {
		if got := cutLine(line, `pass"word`, "\xa9x"); got != line+logs.TruncationMarker {
			t.Errorf("ordinary cut line %q became %q", line, got)
		}
	}
	if got, want := cutLine(`pass\"word and pass\"wo`, `pass"word`), "[REDACTED] and [REDACTED]"+logs.TruncationMarker; got != want {
		t.Errorf("whole and cut secret: message = %q, want %q", got, want)
	}
}

func TestLogGrepSeesOnlyRedactedText(t *testing.T) {
	secrets := []string{`pass"word`}
	rows := []logs.Record{
		{Message: `msg pass\"word`},
		{Message: `msg pass\"wo` + logs.TruncationMarker, Truncated: true},
	}
	if got := redactRecords(rows, secrets, regexp.MustCompile(`pass|wo`)); len(got) != 0 {
		t.Errorf("grep matched a secret: %+v", got)
	}
	got := redactRecords(rows, secrets, regexp.MustCompile(`\[REDACTED\]`))
	if len(got) != 2 || got[0].Message != "msg [REDACTED]" || got[1].Message != "msg [REDACTED]"+logs.TruncationMarker {
		t.Errorf("grep for the marker = %+v", got)
	}
}
