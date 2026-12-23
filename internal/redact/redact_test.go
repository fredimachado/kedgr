package redact

import (
	"strings"
	"testing"
)

// The other escape forms are tested with the diagnostics, in internal/deploy.
func TestMatcherAtTheRegexpSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		secret string
		input  string
		want   string
	}{
		{
			name:   "escaped secret above the limit overlaps itself",
			secret: strings.Repeat("ab", maxRegexSecretBytes),
			input:  `\u0061b` + strings.Repeat("ab", maxRegexSecretBytes) + ` end`,
			want:   `[redacted] end`,
		},
		{
			// A regexp run at every start inside a match takes many minutes here.
			name:   "secret of backslashes in a longer run of them",
			secret: strings.Repeat(`\`, maxRegexSecretBytes),
			input:  strings.Repeat(`\`, 8*maxRegexSecretBytes),
			want:   `[redacted]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := string(New([][]byte{[]byte(tc.secret)}).Replace([]byte(tc.input), "[redacted]"))
			if got != tc.want {
				t.Fatalf("Replace = %q, want %q", got, tc.want)
			}
		})
	}
}
