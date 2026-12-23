package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

func readComposeDiagnostic(t *testing.T, s *state.Store, id string) Diagnostic {
	t.Helper()
	items, err := s.Diagnostics(context.Background(), id)
	if err != nil || len(items) != 1 {
		t.Fatalf("stored %d diagnostics, want 1: %v", len(items), err)
	}
	var d Diagnostic
	if err := json.Unmarshal(items[0], &d); err != nil {
		t.Fatal(err)
	}
	if d.Kind != "compose" || d.Name != "up" || d.Captured.IsZero() || d.Captured.Location().String() != "UTC" || d.Container != "" || d.TaskID != "" || d.ExitCode != nil {
		t.Fatalf("unexpected Compose diagnostic fields: kind=%q name=%q captured=%v container=%q task=%q exit=%v", d.Kind, d.Name, d.Captured, d.Container, d.TaskID, d.ExitCode)
	}
	return d
}

func TestComposeUpDiagnosticKeepsFinalErrorWithLargeHistoricalTemplate(t *testing.T) {
	const final = "Docker could not start the executable\n"
	runner := &fakeCompose{config: configOne, hashes: hashOne, upErr: errors.New("exit status 1"),
		upStderr: strings.Repeat("!", engine.MaxComposeOutput+1-len(final)) + final}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "HISTORICAL"}, []byte(strings.Repeat("z", api.MaxSecretValue))); err != nil {
		t.Fatal(err)
	}
	m := composeApp(false)
	app := m.Apps["db"]
	app.Env.Template = map[string]string{"LARGE": strings.Repeat("${HISTORICAL}", 17)}
	m.Apps["db"] = app
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(composeFileOne), Manifest: b}}); err != nil {
		t.Fatal(err)
	}
	values, err := c.redactionValues(ctx)
	if err != nil || len(values) == 0 || len(values[0]) <= engine.MaxComposeOutput {
		t.Fatalf("fixture did not resolve a historical value larger than the stderr window: %v", err)
	}
	op := admitAndDrain(t, c, composeReq("historical-template-failure", composeFileOne, composeApp(false)))
	d := readComposeDiagnostic(t, s, op.ID)
	if !d.Truncated || !strings.HasSuffix(d.Logs, final) {
		t.Errorf("lost final Docker error: %d bytes and truncated=%t", len(d.Logs), d.Truncated)
	}
}

func TestComposeDiagnosticTailLimits(t *testing.T) {
	const rawLimit = engine.MaxComposeOutput
	const last = "last error\n"
	const tokenHex = "0123456789abcdef"
	const cutToken = "test." + tokenHex + tokenHex + tokenHex + tokenHex
	const tokenPrefix = "bty.shop.test."
	const marker = "[redacted]"
	overlappingBearers := tokenPrefix + strings.Repeat("a", 63) + tokenPrefix + strings.Repeat("c", 64)
	lines := strings.Repeat("line\n", 200)
	expanded := strings.Repeat(marker+" ", 6000)
	fillWindow := func(prefix string) string {
		return prefix + strings.Repeat("!", rawLimit+1-len(prefix)-len(last)) + last
	}
	for _, tc := range []struct {
		name, raw, want string
		secrets         []string
		truncated       bool
	}{
		{"200 lines", lines, lines, nil, false},
		{"201 lines", "old\n" + lines, lines, nil, true},
		{"unterminated line", lines + "last", lines[len("line\n"):] + "last", nil, true},
		{"UTF-8 byte cutoff", "界" + strings.Repeat("!", diagnosticLogBytes-1), strings.Repeat("!", diagnosticLogBytes-1), nil, true},
		{"UTF-8 repair", "bad\xffbytes", "badbytes", nil, false},
		{"UTF-8 repair exposes a managed secret", "denied fixture-\xffpassword\n", "denied " + marker + "\n", []string{"fixture-password"}, false},
		{"UTF-8 repair exposes a scoped bearer", "denied bty.shop.\xfftest." + strings.Repeat("b", 64) + "\n", "denied " + marker + "\n", nil, false},
		{"raw and UTF-8 repaired matches overlap", "denied fixture-\xffpassword work\n", "denied " + marker + "\n", []string{"fixture-password", "password work"}, false},
		{"raw secret contains invalid UTF-8", "denied fixture-\xffpassword\n", "denied " + marker + "\n", []string{"fixture-\xffpassword"}, false},
		{"overlapping literal occurrences", "one ababa two", "one " + marker + " two", []string{"aba"}, false},
		{"overlapping scoped bearers", "denied " + overlappingBearers + "\n", "denied " + marker + "\n", nil, false},
		{"expansion after redaction", strings.Repeat("x ", 6000), expanded[len(expanded)-diagnosticLogBytes:], []string{"x"}, true},
		{"literal suffix at raw edge", fillWindow("ret "), marker + " " + marker + last, []string{"secret", "!!"}, true},
		{"token prefix cut at raw edge", fillWindow(cutToken + " "), marker + " " + marker + last, []string{"!!"}, true},
		{"token payload cut at raw edge", fillWindow(tokenHex + " "), marker + " " + marker + last, []string{"!!"}, true},
		{"unrelated raw edge", fillWindow("wholly unrelated "), "holly unrelated " + marker + last, []string{"secret", "!!"}, true},
		{"escaped suffix at raw edge", fillWindow(`ss\"word `), marker + " " + marker + last, []string{`pass"word`, "!!"}, true},
		{"rest of an escape at raw edge", fillWindow(`3d\ude00word `), marker + " " + marker + last, []string{"pass😀word", "!!"}, true},
		{"escape of no secret at raw edge", fillWindow(`\\"holly unrelated `), `\"holly unrelated ` + marker + last, []string{`pass"word`, "!!"}, true},
		{"known left edge of an escaped suffix", `ss\"word end`, `ss\"word end`, []string{`pass"word`}, false},
		{"known left edge", "ret end", "ret end", []string{"secret"}, false},
		{"literal across byte cutoff", "z secret" + strings.Repeat("!", diagnosticLogBytes-2), "d]" + strings.Repeat("!", diagnosticLogBytes-2), []string{"secret"}, true},
		{"raw limit exact", fillWindow("")[1:], marker + last, []string{"!!"}, false},
		{"raw limit exceeded", fillWindow(""), marker + last, []string{"!!"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne, upErr: errors.New("exit status 1"), upStderr: tc.raw}
			c, s := composeController(t, runner, newComposeDocker())
			for i, value := range tc.secrets {
				if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: fmt.Sprintf("VALUE_%d", i)}, []byte(value)); err != nil {
					t.Fatal(err)
				}
			}
			op := admitAndDrain(t, c, composeReq("tail", composeFileOne, composeApp(false)))
			d := readComposeDiagnostic(t, s, op.ID)
			if d.Error != "" || d.Logs != tc.want || d.Truncated != tc.truncated {
				t.Errorf("logs start %q (%d bytes), error %q, truncated=%t; want %q (%d bytes), truncated=%t",
					d.Logs[:min(40, len(d.Logs))], len(d.Logs), d.Error, d.Truncated, tc.want[:min(40, len(tc.want))], len(tc.want), tc.truncated)
			}
		})
	}
}

func TestComposeCutInsideAnEscapedSecret(t *testing.T) {
	id := scope.ID{Project: "shop", Environment: "test"}
	overlap := func(data string, secrets ...string) int {
		values := make([][]byte, len(secrets))
		for i, secret := range secrets {
			values[i] = []byte(secret)
		}
		return composeCredentialEnds([]byte(data), values, newSecretMatcher(values), id, regexp.MustCompile(id.TokenExpression()), true)[0]
	}
	for r, forms := range map[string][]string{
		`"`:    {`\"`, `\u0022`, `\U00000022`, `\x22`, `\042`},
		`\`:    {`\\`, `\u005c`, `\x5C`, `\134`},
		"\n":   {`\n`, `\u000a`, `\u000A`, `\x0a`, `\012`},
		"\x01": {`\u0001`, `\U00000001`, `\x01`, `\001`},
		"é":    {`\u00e9`, `\u00E9`, `\U000000e9`, `\xc3\xa9`, `\303\251`},
		"😀":    {`\ud83d\ude00`, `\uD83D\uDE00`, `\U0001f600`, `\xf0\x9f\x98\x80`, `\360\237\230\200`},
		"\xff": {`\xff`, `\xFF`, `\377`},
	} {
		for _, form := range forms {
			for _, around := range []string{"%sword", "pass%sword", "pass%s", "a%[1]s%[1]sb%[1]s"} {
				secret, escaped := fmt.Sprintf(around, r), fmt.Sprintf(around, form)
				for cut := 1; cut < len(escaped); cut++ {
					data := escaped[cut:] + " end"
					if got, want := overlap(data, "", "?", secret), len(escaped)-cut; got != want {
						t.Errorf("secret %q cut to %q: the first %d bytes are redacted, want %d", secret, data, got, want)
					}
				}
				if got := overlap(" end", secret); got != 0 {
					t.Errorf("secret %q before the cut: the first %d bytes are redacted, want none", secret, got)
				}
			}
		}
	}
	for _, data := range []string{`\`, `\u`, `\ud83d`, "\xc3", `?\`, "z"} {
		if got := overlap(data, "", "?", "\xffz?", `ab\u`); got > len(data) {
			t.Errorf("%q: the first %d bytes are redacted", data, got)
		}
	}
	// Only the shorter of the two suffixes that fit has the cut escape before it in the secret.
	if got, want := overlap(`22z"z end`, `x-z"z`), len("22z"); got != want {
		t.Errorf("shorter suffix: the first %d bytes are redacted, want %d", got, want)
	}
}

func TestComposeUpDiagnosticFailsClosed(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, upErr: errors.New("exit status 1"), upStderr: "raw fixture marker"}
	c, s := composeControllerWithStore(t, runner, newComposeDocker(), openDurableStore(t))
	if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "PASSWORD"}, []byte("fixture-value")); err != nil {
		t.Fatal(err)
	}
	m := composeApp(false)
	app := m.Apps["db"]
	app.Env.Template = map[string]string{"URL": "example:${PASSWORD}"}
	m.Apps["db"] = app
	var removeErr error
	runner.onUp = func(ctx context.Context) {
		op, err := s.Active(ctx)
		if err == nil {
			err = s.DeleteOperationSecret(ctx, op.ID, "PASSWORD")
		}
		removeErr = err
	}
	op := admitAndDrain(t, c, composeReq("redaction-unavailable", composeFileOne, m))
	if runner.upRuns() != 1 || removeErr != nil {
		t.Fatalf("fixture did not remove the template secret during up: %v", removeErr)
	}
	if op.Err != "compose up failed" {
		t.Fatalf("operation error %q", op.Err)
	}
	d := readComposeDiagnostic(t, s, op.ID)
	if d.Error != "logs unavailable" || d.Logs != "" {
		t.Errorf("diagnostic error %q, logs %q", d.Error, d.Logs)
	}
}
