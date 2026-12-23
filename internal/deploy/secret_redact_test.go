package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func TestSecretMatcherEscapeFormsAndSurroundingText(t *testing.T) {
	for _, tc := range []struct {
		name    string
		secrets []string
		input   string
		want    string
	}{
		{
			name:    "JSON lowercase unicode escape",
			secrets: []string{"café123"},
			input:   `{"msg":"caf\u00e9123","ok":true}`,
			want:    `{"msg":"[redacted]","ok":true}`,
		},
		{
			name:    "JSON uppercase unicode escape",
			secrets: []string{"café123"},
			input:   `{"msg":"caf\u00E9123","ok":true}`,
			want:    `{"msg":"[redacted]","ok":true}`,
		},
		{
			name:    "mixed literal and escaped runes in one occurrence",
			secrets: []string{"café123"},
			input:   `before c\x61f\u00e9\061\U000000323 after`,
			want:    `before [redacted] after`,
		},
		{
			name:    "surrogate pair lowercase for rune above U+FFFF",
			secrets: []string{"hi😀ok"},
			input:   `{"emoji":"hi\ud83d\ude00ok"}`,
			want:    `{"emoji":"[redacted]"}`,
		},
		{
			name:    "surrogate pair uppercase for rune above U+FFFF",
			secrets: []string{"hi😀ok"},
			input:   `{"emoji":"hi\uD83D\uDE00ok"}`,
			want:    `{"emoji":"[redacted]"}`,
		},
		{
			name:    "Go UXXXXXXXX escape for rune above U+FFFF",
			secrets: []string{"hi😀ok"},
			input:   `val="hi\U0001f600ok" end`,
			want:    `val="[redacted]" end`,
		},
		{
			name:    "Go hex and octal byte escapes for ASCII and UTF-8",
			secrets: []string{"café123"},
			input:   `hex=\x63\x61\x66\xc3\xa9123 oct=\143\141\146\303\251123 done`,
			want:    `hex=[redacted] oct=[redacted] done`,
		},
		{
			name:    "JSON short escapes",
			secrets: []string{"a\"b\\c/d\be\ff\ng\rh\ti"},
			input:   `{"s":"a\"b\\c\/d\be\ff\ng\rh\ti"}`,
			want:    `{"s":"[redacted]"}`,
		},
		{
			name:    "Go short escapes",
			secrets: []string{"x\ay\vz'w"},
			input:   `go="x\ay\vz\'w" tail`,
			want:    `go="[redacted]" tail`,
		},
		{
			name:    "trailing backslash in JSON leaves closing quote intact",
			secrets: []string{`abc\`},
			input:   `{"k":"abc\\"}`,
			want:    `{"k":"[redacted]"}`,
		},
		{
			name:    "overlapping escaped secrets merge into one redaction with no leaked suffix",
			secrets: []string{`pass"word`, "word1234"},
			input:   `err="pass\"word1234" ok`,
			want:    `err="[redacted]" ok`,
		},
		{
			name:    "JSON-escaped secret overlaps itself",
			secrets: []string{"123123"},
			input:   `\u003123123123 end`,
			want:    `[redacted] end`,
		},
		{
			name:    "hex-escaped secret overlaps itself",
			secrets: []string{"123123"},
			input:   `\x3123123123 end`,
			want:    `[redacted] end`,
		},
		{
			name:    "octal-escaped secret overlaps itself",
			secrets: []string{"123123"},
			input:   `\06123123123 end`,
			want:    `[redacted] end`,
		},
		{
			name:    "secret in mixed escapes overlaps itself",
			secrets: []string{"123123"},
			input:   `1\0623\x312\u00331\U000000323 end`,
			want:    `[redacted] end`,
		},
		{
			name:    "escaped secret above the regexp size limit overlaps itself",
			secrets: []string{strings.Repeat("ab", maxRegexSecretBytes)},
			input:   `\u0061b` + strings.Repeat("ab", maxRegexSecretBytes) + ` end`,
			want:    `[redacted] end`,
		},
		{
			name:    "escaped secret with invalid UTF-8 overlaps itself",
			secrets: []string{"\xff1\xff1"},
			input:   `\xff1\3771\xff1 end`,
			want:    `[redacted] end`,
		},
		{
			name:    "escaped secret overlaps itself and another secret",
			secrets: []string{"123123", "3-tail"},
			input:   `\u003123123123-tail end`,
			want:    `[redacted] end`,
		},
		{
			name:    "literal secret with doubled backslashes overlaps itself",
			secrets: []string{`\\1\\1`},
			input:   `\\1\\1\\1 end`,
			want:    `[redacted] end`,
		},
		{
			// A regexp run at every start inside a match takes many minutes here.
			name:    "secret of backslashes in a longer run of them",
			secrets: []string{strings.Repeat(`\`, maxRegexSecretBytes)},
			input:   strings.Repeat(`\`, 8<<10),
			want:    `[redacted]`,
		},
		{
			name:    "touching spans merge into one redaction",
			secrets: []string{"first-sec", "second-sec"},
			input:   `prefix first-secsecond-sec suffix`,
			want:    `prefix [redacted] suffix`,
		},
		{
			name:    "plain, JSON-escaped and Go-quoted canaries preserve surrounding text",
			secrets: []string{`tok"1` + "\x01" + "é"},
			input:   `p=tok"1` + "\x01" + `é j="tok\"1\u0001\u00e9" q="tok\"1\x01é" end`,
			want:    `p=[redacted] j="[redacted]" q="[redacted]" end`,
		},
		{
			name:    "matching runs on original bytes not already-replaced output",
			secrets: []string{"inner-secret", "pre[redacted]post"},
			input:   `preinner-secretpost`,
			want:    `pre[redacted]post`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secrets := make([][]byte, len(tc.secrets))
			for i, s := range tc.secrets {
				secrets[i] = []byte(s)
			}
			got := redactAll([]byte(tc.input), secrets)
			if got != tc.want {
				t.Fatalf("redactAll = %q, want %q", got, tc.want)
			}
			gotBounded := redactOutput([]byte(tc.input), secrets)
			if gotBounded != tc.want {
				t.Fatalf("redactOutput = %q, want %q", gotBounded, tc.want)
			}
		})
	}
}

func TestCaptureAdaptersRedactUnicodeEscapesAndOverlappingSecrets(t *testing.T) {
	ctx := context.Background()
	c, f := jobFixture(t)
	for name, val := range map[string]string{
		"UNI":  "café123",
		"OV1":  `pass"word`,
		"OV2":  "word1234",
		"SURF": "hi😀ok",
	} {
		if err := c.Store.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: name}, []byte(val)); err != nil {
			t.Fatal(err)
		}
	}

	line := `{"u":"caf\u00e9123","o":"pass\"word1234","s":"hi\uD83D\uDE00ok"}`
	want := `{"u":"[redacted]","o":"[redacted]","s":"[redacted]"}`

	f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
	f.execExit = 1
	f.execTail = line + "\n"
	out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "9", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
	if err != nil || out.Exit == nil || *out.Exit != 1 {
		t.Fatalf("RunCommand = %+v, %v", out, err)
	}
	if out.Output != want+"\n" || out.Excerpt.Text() != want {
		t.Fatalf("command capture:\n Output = %q\n Excerpt= %q\n want   = %q", out.Output, out.Excerpt.Text(), want)
	}

	ex := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: line})
	if ex.Text() != want {
		t.Fatalf("task capture = %q, want %q", ex.Text(), want)
	}
}

func TestSecretMatcherHandlesQuotedAndJSONFormsFromStdlib(t *testing.T) {
	secret := "a\"b\\c/d\ne\tf\x01é😀"
	jsonBytes, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf("raw=%s json=%s go=%s ok", secret, string(jsonBytes), strconv.Quote(secret))
	want := `raw=[redacted] json="[redacted]" go="[redacted]" ok`
	if got := redactAll([]byte(input), [][]byte{[]byte(secret)}); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func BenchmarkSecretMatcher64KiB(b *testing.B) {
	secrets := make([][]byte, 20)
	for i := range secrets {
		secrets[i] = []byte(fmt.Sprintf("secret-%02d-value-with-32bytes-%03d", i, i*7))
	}
	// Realistic 64 KiB JSON log buffer containing backslashes and escaped quotes plus two hits.
	const line = `{"level":"info","msg":"handled \"request\" on /api/v1/items","path":"C:\\srv\\app"}` + "\n"
	var buf strings.Builder
	for buf.Len() < 64<<10 {
		buf.WriteString(line)
	}
	payload := []byte(buf.String()[:64<<10])
	copy(payload[1000:], []byte(`secret-05-value-with-32bytes-035`))
	copy(payload[50000:], []byte(`secret-19-value-with-32bytes-133`))

	matcher := newSecretMatcher(secrets)
	b.ResetTimer()
	b.ReportAllocs()
	for range b.N {
		_ = matcher.redactAll(payload)
	}
}
