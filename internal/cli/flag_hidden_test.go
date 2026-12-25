package cli

import (
	"slices"
	"strings"
	"testing"
)

// TestRefusalHidesAttachedValue runs every command form with a command line it refuses. What is attached to a flag may be
// a secret, so no output may hold it.
func TestRefusalHidesAttachedValue(t *testing.T) {
	_, reached := flagValueFixture(t)
	const canary = "CANARY"
	for _, form := range completionForms {
		lines := [][]string{{"--zz=" + canary}, {"--zz " + canary}, {"--zz", canary}}
		for name, takesValue := range form.flags {
			if !takesValue {
				lines = append(lines, []string{name + "=" + canary}, []string{name + " " + canary})
			}
		}
		for _, line := range lines {
			for _, help := range [][]string{nil, {"--help"}} {
				args := slices.Concat(form.words, line, help)
				code, out, errs := runCLI(args...)
				if code != 2 || strings.Contains(out+errs, canary) {
					t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
				}
			}
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("a refused command line reached outside the CLI %d times", n)
	}
}

// The commands on the flag package refuse in its words, and report the first word that is wrong.
func TestFlagSetRefusalWithoutValue(t *testing.T) {
	flagValueFixture(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"setup", "--json=CANARY"}, "invalid boolean value for -json: parse error\n" + setupUsage},
		{[]string{"setup", "--json CANARY"}, "flag provided but not defined: -json\n" + setupUsage},
		{[]string{"setup", "--zz CANARY", "--help"}, "flag provided but not defined: -zz\n" + setupUsage},
		{[]string{"setup", "-e", "dev", "--zz", "--json=CANARY"}, "flag provided but not defined: -zz\n" + setupUsage},
		{[]string{"setup", "--json="}, `invalid boolean value "" for -json: parse error` + "\n" + setupUsage},
	} {
		if code, out, errs := runCLI(tc.args...); code != 2 || out != "" || errs != tc.want+"\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, want %q", tc.args, code, out, errs, tc.want+"\n")
		}
	}
}
