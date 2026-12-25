package vault

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kedgr/scripts/vault/internal/fake"
)

const secretsNoteName = "kedgr shop/prod secrets"

func hiddenField(name, value string) map[string]any {
	return map[string]any{"name": name, "value": value, "type": float64(1)}
}

// secretsNote builds a personal Secure Note as bw lists it.
func secretsNote(id string, fields ...map[string]any) map[string]any {
	list := make([]any, len(fields))
	for i, field := range fields {
		list[i] = field
	}
	return map[string]any{
		"id": id, "name": secretsNoteName, "type": float64(2), "favorite": false, "reprompt": float64(1),
		"secureNote": map[string]any{"type": float64(0)}, "fields": list,
		"notes": secretsNoteText,
	}
}

func randomValue() string { return hex.EncodeToString(randomKey(32)) }

func newSecretEnv(t *testing.T, items ...map[string]any) *env {
	t.Helper()
	return newEnv(t, fakeState{Items: items, Kedgr: fake.Kedgr{Project: "shop"}})
}

func fieldValues(items []map[string]any) []string {
	var values []string
	for _, item := range items {
		fields, _ := item["fields"].([]any)
		for _, entry := range fields {
			field, _ := entry.(map[string]any)
			if value, _ := field["value"].(string); value != "" {
				values = append(values, value)
			}
		}
	}
	return values
}

// runSecret runs one secret command and checks that no secret value reaches a bw, kedgr or jq
// argument, stdout or stderr: the field values of the vault before and after the run, the
// piped input and what kedgr read. env.run reports the fakes' violations, which include a
// value or canary in a child's environment.
func (e *env) runSecret(t *testing.T, s script, args ...string) runResult {
	t.Helper()
	values := fieldValues(e.readState(t).Items)
	if pasted := fake.TrimLine(e.stdin); pasted != "" {
		values = append(values, pasted)
	}
	got := e.run(t, s, args...)
	values = append(values, fieldValues(got.state.Items)...)
	for _, set := range got.state.Kedgr.Received {
		if sent := fake.TrimLine(set.Stdin); sent != "" {
			values = append(values, sent)
		}
	}
	for i, value := range values {
		if strings.Contains(got.stdout, value) || strings.Contains(got.stderr, value) {
			t.Errorf("field value %d leaked in script output", i+1)
		}
		for _, calls := range [][]fakeCall{got.calls, got.jqCalls} {
			for j, call := range calls {
				for k, arg := range call.Args {
					if strings.Contains(arg, value) {
						t.Errorf("field value %d leaked in %s call %d argument %d", i+1, call.Tool, j+1, k+1)
					}
				}
			}
		}
	}
	return got
}

func toolCalls(calls []fakeCall, tool string, prefix ...string) int {
	count := 0
	for _, call := range calls {
		args := slices.DeleteFunc(slices.Clone(call.Args), func(arg string) bool { return arg == "--nointeraction" })
		if call.Tool == tool && len(args) >= len(prefix) && slices.Equal(args[:len(prefix)], prefix) {
			count++
		}
	}
	return count
}

func checkNoVaultWrite(t *testing.T, got runResult) {
	t.Helper()
	for _, command := range []string{"create", "edit", "delete"} {
		if n := toolCalls(got.calls, "bw", command); n != 0 {
			t.Errorf("%d bw %s calls; want none: %v", n, command, got.calls)
		}
	}
}

func checkSent(t *testing.T, got runResult, value string, args ...string) {
	t.Helper()
	if got.code != 0 || got.stdout != "" || got.stderr != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 0 and no output", got.code, got.stdout, got.stderr)
	}
	received := got.state.Kedgr.Received
	if len(received) != 1 || !slices.Equal(received[0].Args, args) {
		t.Fatalf("kedgr secret set calls %+v; want one with args %q", received, args)
	}
	if fake.TrimLine(received[0].Stdin) != value {
		t.Fatalf("kedgr read %d bytes; want the %d-byte vault value", len(fake.TrimLine(received[0].Stdin)), len(value))
	}
	checkNoVaultWrite(t, got)
}

func checkSecretRefused(t *testing.T, got runResult, stderr string) {
	t.Helper()
	if got.code != 1 || got.stdout != "" || got.stderr != stderr {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", got.code, got.stdout, got.stderr, stderr)
	}
	if n := toolCalls(got.calls, "kedgr", "secret", "set"); n != 0 {
		t.Fatalf("%d kedgr secret set calls; want none", n)
	}
	checkNoVaultWrite(t, got)
}

func TestFromVaultSendsTheVaultValue(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		// Quotes, $, % and ! would break a value that crossed a command line or a cmd.exe shim.
		value := `p@ss "w0rd" $HOME 'q' %PATH% !x! ^&|<> é ` + randomValue()
		e := newSecretEnv(t, secretsNote("note-1", hiddenField("A", randomValue()), hiddenField("B", value)))
		got := e.runSecret(t, s, "secret", "from-vault", "B", "-e", "prod")
		checkSent(t, got, value, "secret", "set", "B", "-e", "prod", "--project", "shop")
		if n := toolCalls(got.calls, "kedgr", "context", "current", "-e", "prod", "--json"); n != 1 {
			t.Errorf("%d kedgr context current calls; want 1: %v", n, got.calls)
		}
	})
}

func TestFromVaultPassesRegistry(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		value := randomValue()
		e := newSecretEnv(t, secretsNote("note-1", hiddenField("REGISTRY_PASSWORD", value)))
		got := e.runSecret(t, s, "secret", "from-vault", "REGISTRY_PASSWORD", "-e", "prod", "--registry", "ghcr.io")
		checkSent(t, got, value, "secret", "set", "REGISTRY_PASSWORD", "-e", "prod", "--project", "shop", "--registry", "ghcr.io")
	})
}

func TestFromVaultRefusals(t *testing.T) {
	t.Parallel()
	const note = `"` + secretsNoteName + `"`
	organization := secretsNote("note-1", hiddenField("B", randomValue()))
	organization["organizationId"] = "org-1"
	login := secretsNote("note-1", hiddenField("B", randomValue()))
	login["type"] = float64(1)
	for _, tc := range []struct {
		name   string
		items  []map[string]any
		stderr string
	}{
		{"no note", nil, "the vault has no item named " + note},
		{"NAME absent", []map[string]any{secretsNote("note-1", hiddenField("A", randomValue()))}, "B is not in " + note},
		{"NAME twice", []map[string]any{secretsNote("note-1", hiddenField("B", randomValue()), hiddenField("B", randomValue()))},
			note + " has 2 fields named B"},
		{"empty value", []map[string]any{secretsNote("note-1", hiddenField("B", ""))}, "the vault's value of B is empty"},
		{"line break", []map[string]any{secretsNote("note-1", hiddenField("B", "a\nb"))},
			"the vault's value of B has a line break: a Compose app cannot take one"},
		{"duplicate note", []map[string]any{
			secretsNote("note-1", hiddenField("B", randomValue())), secretsNote("note-2", hiddenField("B", randomValue())),
		}, "the vault has 2 items named " + note},
		{"login item", []map[string]any{login}, "the vault item " + note + " is not a personal Secure Note"},
		{"organization note", []map[string]any{organization}, "the vault item " + note + " is not a personal Secure Note"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t, tc.items...)
				got := e.runSecret(t, s, "secret", "from-vault", "B", "-e", "prod")
				checkSecretRefused(t, got, "kedgr-vault: "+tc.stderr+"\n")
			})
		})
	}
}

func TestFromVaultSizeBoundary(t *testing.T) {
	t.Parallel()
	const tooLong = "kedgr-vault: the vault's value of B is longer than 65536 bytes\n"
	for _, tc := range []struct {
		name  string
		value string
		sent  bool
	}{
		{"65536 bytes", strings.Repeat("x", 65536), true},
		{"65537 bytes", strings.Repeat("x", 65537), false},
		{"65536 bytes multi-byte", strings.Repeat("é", 32768), true},
		{"65537 bytes multi-byte", strings.Repeat("é", 32768) + "a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t, secretsNote("note-1", hiddenField("B", tc.value)))
				got := e.runSecret(t, s, "secret", "from-vault", "B", "-e", "prod")
				if tc.sent {
					checkSent(t, got, tc.value, "secret", "set", "B", "-e", "prod", "--project", "shop")
				} else {
					checkSecretRefused(t, got, tooLong)
				}
			})
		})
	}
}

func TestFromVaultRefusesTunnelToken(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newSecretEnv(t, secretsNote("note-1", hiddenField("TUNNEL_TOKEN", randomValue())))
		before := e.readState(t).Items
		got := e.runSecret(t, s, "secret", "from-vault", "TUNNEL_TOKEN", "-e", "prod")
		const want = "kedgr-vault: TUNNEL_TOKEN is reserved for managed ingress\n" + usage
		if got.code != 2 || got.stdout != "" || got.stderr != want || len(got.calls) != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 2, stderr %q, no calls",
				got.code, got.stdout, got.stderr, got.calls, want)
		}
		if !reflect.DeepEqual(got.state.Items, before) {
			t.Fatalf("items changed: %v", got.state.Items)
		}
	})
}

func TestFromVaultKedgrFails(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		value := randomValue()
		e := newEnv(t, fakeState{
			Items: []map[string]any{secretsNote("note-1", hiddenField("B", value))},
			Kedgr: fake.Kedgr{Project: "shop", FailSet: true},
		})
		got := e.runSecret(t, s, "secret", "from-vault", "B", "-e", "prod")
		const want = "agent connection failed at 127.0.0.1:1: connection refused\n" +
			"kedgr-vault: kedgr secret set failed with exit 1\n"
		if got.code != 1 || got.stdout != "" || got.stderr != want {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", got.code, got.stdout, got.stderr, want)
		}
		if received := got.state.Kedgr.Received; len(received) != 1 || fake.TrimLine(received[0].Stdin) != value {
			t.Fatalf("kedgr secret set calls %d; want one with the vault value", len(received))
		}
		checkNoVaultWrite(t, got)
	})
}

func TestFromVaultNeedsAProject(t *testing.T) {
	t.Parallel()
	const choose = "kedgr-vault: kedgr could not choose the project for -e prod: run this from the project folder\n"
	for _, tc := range []struct{ name, project, stderr string }{
		{"no project", "", "no project for this environment\n" + choose},
		{"invalid project", "Shop.Name", choose},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{
					Items: []map[string]any{secretsNote("note-1", hiddenField("B", randomValue()))},
					Kedgr: fake.Kedgr{Project: tc.project},
				})
				got := e.runSecret(t, s, "secret", "from-vault", "B", "-e", "prod")
				if got.code != 1 || got.stdout != "" || got.stderr != tc.stderr {
					t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", got.code, got.stdout, got.stderr, tc.stderr)
				}
				if n := toolCalls(got.calls, "bw"); n != 0 {
					t.Fatalf("%d bw calls; want none before the project is known: %v", n, got.calls)
				}
				if n := toolCalls(got.calls, "kedgr", "secret"); n != 0 {
					t.Fatalf("%d kedgr secret calls; want none", n)
				}
			})
		})
	}
}

func TestFromVaultUsage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, diagnostic string // diagnostic, when set, is the exact first stderr line
		args             []string
	}{
		{"no NAME", "", []string{"secret", "from-vault", "-e", "prod"}},
		{"invalid NAME", "", []string{"secret", "from-vault", "1BAD", "-e", "prod"}},
		{"no -e", "", []string{"secret", "from-vault", "B"}},
		{"registry flag as value", "kedgr-vault: --registry needs a value\n",
			[]string{"secret", "from-vault", "B", "-e", "prod", "--registry", "--replace"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t, secretsNote("note-1", hiddenField("B", randomValue())))
				got := e.runSecret(t, s, tc.args...)
				if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "kedgr-vault: ") ||
					!strings.HasSuffix(got.stderr, "\n"+usage) || len(got.calls) != 0 ||
					(tc.diagnostic != "" && got.stderr != tc.diagnostic+usage) {
					t.Fatalf("exit %d, stdout %q, stderr %q, calls %v", got.code, got.stdout, got.stderr, got.calls)
				}
			})
		})
	}
	t.Run("help", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			got := newSecretEnv(t).runSecret(t, s, "secret", "from-vault", "--help")
			if got.code != 0 || got.stdout != usage || got.stderr != "" || len(got.calls) != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q, calls %v", got.code, got.stdout, got.stderr, got.calls)
			}
		})
	})
}

var (
	shellUnset    = regexp.MustCompile(`(?m)^unset ((?:[^\n]*\\\n)*[^\n]*)$`)
	shellComment  = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
	shellAssigned = regexp.MustCompile(`(?m)(?:^|[\s;&|({])([a-z_][a-z0-9_]*)=|^[ \t]*for ([a-z_][a-z0-9_]*)\b`)
)

func TestShellUnsetsInheritedVariables(t *testing.T) {
	t.Parallel()
	ran := false
	for _, s := range scripts(t) {
		if s.name != "sh" {
			continue
		}
		ran = true
		source, err := os.ReadFile("kedgr-vault.sh")
		if err != nil {
			t.Fatal(err)
		}
		match := shellUnset.FindSubmatch(source)
		if match == nil {
			t.Fatal("kedgr-vault.sh has no top unset list")
		}
		unset := strings.Fields(strings.ReplaceAll(string(match[1]), "\\\n", " "))
		names := slices.Clone(unset)
		// The list must cover every name the script assigns, or that name keeps an inherited export.
		code := shellComment.ReplaceAllString(string(source), "")
		for _, m := range shellAssigned.FindAllStringSubmatch(code, -1) {
			if name := m[1] + m[2]; !slices.Contains(unset, name) {
				t.Errorf("kedgr-vault.sh assigns %s, which the top unset list misses", name)
				names = append(names, name)
			}
		}
		const canary = "kedgr-vault-canary"
		canaryEnv := func(items ...map[string]any) *env {
			e := newEnv(t, fakeState{Canary: canary, Items: items, Kedgr: fake.Kedgr{Project: "shop"}})
			for _, name := range names {
				// The upper-case names are bw and locale settings, which TestInheritedBwOutputVariables covers.
				if strings.ToLower(name) == name {
					e.extra[name] = canary + "-" + name
				}
			}
			return e
		}
		k := newSavedKey(t, shopProd)
		e := canaryEnv()
		st := vaultWith(k)
		st.Canary, st.Session = canary, e.readState(t).Session
		e.writeState(t, st)
		checkKeysOutput(t, e.run(t, s, "keys", "get"), 0, k.file+": saved")

		value := randomValue()
		got := canaryEnv(secretsNote("note-1", hiddenField("B", value))).runSecret(t, s, "secret", "from-vault", "B", "-e", "prod")
		checkSent(t, got, value, "secret", "set", "B", "-e", "prod", "--project", "shop")

		got = canaryEnv(secretsNote("note-1", hiddenField("B", randomValue()))).runSecret(t, s, "secret", "new", "B", "-e", "prod", "--replace")
		value = checkNewSent(t, got, "B", "secret", "set", "B", "-e", "prod", "--project", "shop")
		if !hexValue.MatchString(value) {
			t.Errorf("rotated value has %d characters; want 64 lowercase hex", len(value))
		}
	}
	if !ran {
		t.Skip("sh is unavailable")
	}
}

const secretsNoteText = "Copies of the secrets of the Kedgr environment shop/prod, one hidden field per secret, named after the Kedgr secret. Change a value here first, then store it in Kedgr."

var (
	hexValue = regexp.MustCompile(`^[0-9a-f]{64}$`)
	newArgs  = []string{"secret", "set", "DB_PASSWORD", "-e", "prod", "--project", "shop"}
)

// secretsNoteIn returns the one item named like the secrets note.
func secretsNoteIn(t *testing.T, st fakeState) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, item := range st.Items {
		if item["name"] == secretsNoteName {
			found = append(found, item)
		}
	}
	if len(found) != 1 {
		t.Fatalf("vault has %d items named %q; want 1: %v", len(found), secretsNoteName, st.Items)
	}
	return found[0]
}

// fieldsNamed returns the note's fields named name.
func fieldsNamed(item map[string]any, name string) []map[string]any {
	var found []map[string]any
	fields, _ := item["fields"].([]any)
	for _, entry := range fields {
		if field, _ := entry.(map[string]any); field["name"] == name {
			found = append(found, field)
		}
	}
	return found
}

// checkNewSent checks a successful secret new: the saved line, one hidden field NAME in the
// secrets note, kedgr given that value after the vault write, and returns the value.
func checkNewSent(t *testing.T, got runResult, name string, args ...string) string {
	t.Helper()
	want := "vault: saved " + name + ` in "` + secretsNoteName + `"` + "\n"
	if got.code != 0 || got.stdout != want || got.stderr != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 0, stdout %q", got.code, got.stdout, got.stderr, want)
	}
	fields := fieldsNamed(secretsNoteIn(t, got.state), name)
	if len(fields) != 1 || fields[0]["type"] != float64(1) {
		t.Fatalf("fields named %s: %v; want one hidden field", name, fields)
	}
	value, _ := fields[0]["value"].(string)
	received := got.state.Kedgr.Received
	if len(received) != 1 || !slices.Equal(received[0].Args, args) || fake.TrimLine(received[0].Stdin) != value {
		t.Fatalf("kedgr secret set calls %d; want one with args %q and the vault value", len(received), args)
	}
	write := slices.IndexFunc(got.calls, func(call fakeCall) bool {
		return call.Tool == "bw" && (slices.Contains(call.Args, "create") || slices.Contains(call.Args, "edit")) &&
			slices.Contains(call.Args, "item")
	})
	set := slices.IndexFunc(got.calls, func(call fakeCall) bool {
		return call.Tool == "kedgr" && slices.Equal(call.Args[:min(2, len(call.Args))], []string{"secret", "set"})
	})
	if write < 0 || set < write {
		t.Fatalf("calls %v; want the vault write before kedgr secret set", got.calls)
	}
	return value
}

func TestNewGeneratesHexByDefault(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		got := newSecretEnv(t).runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
		// The leak helper sees jq's arguments only through the fake jq.
		if s.name == "sh" && len(got.jqCalls) == 0 {
			t.Errorf("no jq calls were recorded; want the fake jq to record each one")
		}
		value := checkNewSent(t, got, "DB_PASSWORD", newArgs...)
		if !hexValue.MatchString(value) {
			t.Errorf("value has %d characters; want 64 lowercase hex", len(value))
		}
		if len(got.state.Folders) != 1 || got.state.Folders[0].Name != "Kedgr" {
			t.Fatalf("folders %+v; want one named Kedgr", got.state.Folders)
		}
		want := map[string]any{
			"id": secretsNoteIn(t, got.state)["id"], "organizationId": nil, "folderId": got.state.Folders[0].ID,
			"type": float64(2), "name": secretsNoteName, "notes": secretsNoteText, "favorite": false,
			"fields": []any{map[string]any{"name": "DB_PASSWORD", "value": value, "type": float64(1)}},
			"login":  nil, "secureNote": map[string]any{"type": float64(0)}, "card": nil, "identity": nil, "reprompt": float64(1),
		}
		if note := secretsNoteIn(t, got.state); !reflect.DeepEqual(note, want) {
			t.Fatalf("note %v; want %v", note, want)
		}
	})
}

func TestNewLengths(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		args    []string
		pattern string
	}{
		{"hex 16", []string{"--bytes", "16"}, `^[0-9a-f]{32}$`},
		{"hex 256", []string{"--bytes", "256"}, `^[0-9a-f]{512}$`},
		{"alnum 20", []string{"--format", "alnum", "--bytes", "20"}, `^[A-Za-z0-9]{20}$`},
		{"alnum default", []string{"--format", "alnum"}, `^[A-Za-z0-9]{32}$`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				got := newSecretEnv(t).runSecret(t, s, append([]string{"secret", "new", "DB_PASSWORD", "-e", "prod"}, tc.args...)...)
				if value := checkNewSent(t, got, "DB_PASSWORD", newArgs...); !regexp.MustCompile(tc.pattern).MatchString(value) {
					t.Fatalf("value has %d characters; want %s", len(value), tc.pattern)
				}
			})
		})
	}
}

func TestNewUsage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		diagnostic string // the exact first stderr line, without "kedgr-vault: "
		args       []string
	}{
		{"bytes 15", "invalid --bytes: use 16 to 256", []string{"DB_PASSWORD", "-e", "prod", "--bytes", "15"}},
		{"bytes 257", "invalid --bytes: use 16 to 256", []string{"DB_PASSWORD", "-e", "prod", "--bytes", "257"}},
		{"bytes x", "invalid --bytes: use 16 to 256", []string{"DB_PASSWORD", "-e", "prod", "--bytes", "x"}},
		{"bytes twice", "--bytes was given twice", []string{"DB_PASSWORD", "-e", "prod", "--bytes", "16", "--bytes", "16"}},
		{"format base64", "invalid --format: use hex or alnum", []string{"DB_PASSWORD", "-e", "prod", "--format", "base64"}},
		{"paste with format", "--paste cannot be combined with --format or --bytes",
			[]string{"DB_PASSWORD", "-e", "prod", "--paste", "--format", "hex"}},
		{"paste with bytes", "--paste cannot be combined with --format or --bytes",
			[]string{"DB_PASSWORD", "-e", "prod", "--paste", "--bytes", "32"}},
		{"no NAME", "expected a secret name", []string{"-e", "prod"}},
		{"no -e", "-e is required", []string{"DB_PASSWORD"}},
		{"-e twice", "-e was given twice", []string{"DB_PASSWORD", "-e", "prod", "-e", "prod"}},
		{"bad NAME", "invalid secret name", []string{"1BAD", "-e", "prod"}},
		{"second NAME", "unknown argument for secret new", []string{"DB_PASSWORD", "OTHER", "-e", "prod"}},
		{"unknown flag", "unknown argument for secret new", []string{"DB_PASSWORD", "-e", "prod", "--bogus"}},
		{"flag as value", "--registry needs a value", []string{"DB_PASSWORD", "-e", "prod", "--registry", "--replace"}},
		{"folder and no-folder", "--folder and --no-folder cannot be combined",
			[]string{"DB_PASSWORD", "-e", "prod", "--folder", "X", "--no-folder"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				args := append([]string{"secret", "new"}, tc.args...)
				got := newSecretEnv(t).runSecret(t, s, args...)
				want := "kedgr-vault: " + tc.diagnostic + "\n" + usage
				if got.code != 2 || got.stdout != "" || got.stderr != want || len(got.calls) != 0 {
					t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 2, stderr %q, no calls",
						got.code, got.stdout, got.stderr, got.calls, want)
				}
			})
		})
	}
}

// TestSecretTokensMatchOrdinally checks that the secret commands match flags, subcommands and fixed
// values ordinally. PowerShell's -ceq and -cin are culture-aware and ignore a soft hyphen, so the ps1
// script took --re<U+00AD>place for --replace where the sh script refuses it.
func TestSecretTokensMatchOrdinally(t *testing.T) {
	t.Parallel()
	shy := string(rune(0xad))
	for _, tc := range []struct {
		name, diagnostic string
		args             []string
	}{
		{"replace", "unknown argument for secret new", []string{"secret", "new", "DB_PASSWORD", "-e", "prod", "--re" + shy + "place"}},
		{"paste", "unknown argument for secret new", []string{"secret", "new", "DB_PASSWORD", "-e", "prod", "--pa" + shy + "ste"}},
		{"help", "unknown argument for secret new", []string{"secret", "new", "--he" + shy + "lp"}},
		{"format value", "invalid --format: use hex or alnum", []string{"secret", "new", "DB_PASSWORD", "-e", "prod", "--format", "he" + shy + "x"}},
		{"environment value", "invalid environment", []string{"secret", "new", "DB_PASSWORD", "-e", shy}},
		{"tunnel token", "invalid secret name", []string{"secret", "new", "TUNNEL" + shy + "_TOKEN", "-e", "prod", "--replace"}},
		{"from-vault registry", "unknown argument for secret from-vault",
			[]string{"secret", "from-vault", "DB_PASSWORD", "-e", "prod", "--regi" + shy + "stry", "ghcr.io"}},
		{"subcommand", "unknown secret command", []string{"secret", "ne" + shy + "w", "DB_PASSWORD", "-e", "prod"}},
		{"command", "unknown command", []string{"se" + shy + "cret", "new", "DB_PASSWORD", "-e", "prod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t, secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue())))
				got := e.runSecret(t, s, tc.args...)
				want := "kedgr-vault: " + tc.diagnostic + "\n" + usage
				if got.code != 2 || got.stdout != "" || got.stderr != want || len(got.calls) != 0 {
					t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 2, stderr %q, no calls",
						got.code, got.stdout, got.stderr, got.calls, want)
				}
			})
		})
	}
}

func TestNewRefusesTunnelToken(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newSecretEnv(t, secretsNote("note-1", hiddenField("TUNNEL_TOKEN", randomValue())))
		before := e.readState(t).Items
		got := e.runSecret(t, s, "secret", "new", "TUNNEL_TOKEN", "-e", "prod", "--replace")
		const want = "kedgr-vault: TUNNEL_TOKEN is reserved for managed ingress\n" + usage
		if got.code != 2 || got.stdout != "" || got.stderr != want || len(got.calls) != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 2, stderr %q, no calls",
				got.code, got.stdout, got.stderr, got.calls, want)
		}
		if !reflect.DeepEqual(got.state.Items, before) {
			t.Fatalf("items changed: %v", got.state.Items)
		}
	})
}

func TestNewPaste(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, stdin, value string }{
		{"crlf", "pasted-value\r\n", "pasted-value"},
		{"no newline", "pasted-value", "pasted-value"},
		{"utf-8", "pässwörd-é\n", "pässwörd-é"},
		// kedgr secret set keeps a leading U+FEFF, so the vault keeps it too.
		{"byte order mark", string(rune(0xfeff)) + "pasted-value" + "\n", string(rune(0xfeff)) + "pasted-value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t)
				e.stdin = tc.stdin
				got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--paste")
				if value := checkNewSent(t, got, "DB_PASSWORD", newArgs...); value != tc.value {
					t.Fatalf("vault value %q; want %q", value, tc.value)
				}
			})
		})
	}
}

func TestNewPasteRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, stdin, stderr string }{
		{"line break", "a\nb\n", "kedgr-vault: the value has a line break: a Compose app cannot take one\n"},
		{"empty", "\n", "kedgr-vault: no value entered\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t)
				e.stdin = tc.stdin
				checkSecretRefused(t, e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--paste"), tc.stderr)
			})
		})
	}
}

// TestNewPasteRefusesInvalidUTF8 checks that a pasted value that is not UTF-8 is refused before
// any write: a decoder would replace its bytes, so the vault would hold another value.
func TestNewPasteRefusesInvalidUTF8(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, stdin string }{
		{"stray byte", "a\xffb\n"},
		{"truncated sequence", "ab\xc3\n"},
		{"encoded surrogate", "\xed\xa0\x80x\n"},
		{"overlong encoding", "\xc0\x80x\n"},
	} {
		for _, replace := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s replace %v", tc.name, replace), func(t *testing.T) {
				t.Parallel()
				testKeysScripts(t, func(t *testing.T, s script) {
					e := newSecretEnv(t)
					args := []string{"secret", "new", "DB_PASSWORD", "-e", "prod", "--paste"}
					if replace {
						e = newSecretEnv(t, secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue())))
						args = append(args, "--replace")
					}
					e.stdin = tc.stdin
					before := e.readState(t).Items
					got := e.runSecret(t, s, args...)
					checkSecretRefused(t, got, "kedgr-vault: the value is not valid UTF-8\n")
					if !reflect.DeepEqual(got.state.Items, before) {
						t.Fatalf("items changed: %v", got.state.Items)
					}
				})
			})
		}
	}
}

func TestNewSizeBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		value string
		sent  bool
	}{
		{"65536 bytes", strings.Repeat("a", 65536), true},
		{"65537 bytes", strings.Repeat("a", 65537), false},
		{"65536 bytes multi-byte", strings.Repeat("é", 32768), true},
		{"65537 bytes multi-byte", strings.Repeat("é", 32768) + "a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t)
				e.stdin = tc.value + "\n"
				got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--paste")
				if !tc.sent {
					checkSecretRefused(t, got, "kedgr-vault: the value is longer than 65536 bytes\n")
				} else if value := checkNewSent(t, got, "DB_PASSWORD", newArgs...); value != tc.value {
					t.Fatalf("vault value has %d bytes; want %d", len(value), len(tc.value))
				}
			})
		})
	}
}

func TestNewRefusesAnExistingName(t *testing.T) {
	t.Parallel()
	const want = `kedgr-vault: DB_PASSWORD is already in "kedgr shop/prod secrets": pass --replace to rotate it` + "\n"
	for _, paste := range []bool{false, true} {
		t.Run(fmt.Sprintf("paste %v", paste), func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t, secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue())))
				args := []string{"secret", "new", "DB_PASSWORD", "-e", "prod"}
				if paste {
					// Read first, this input would be refused for its line break.
					e.stdin = "a\nb\n"
					args = append(args, "--paste")
				}
				before := e.readState(t).Items
				got := e.runSecret(t, s, args...)
				checkSecretRefused(t, got, want)
				if !reflect.DeepEqual(got.state.Items, before) {
					t.Fatalf("items changed: %v", got.state.Items)
				}
			})
		})
	}
}

func TestNewReplaceRotates(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		old := randomValue()
		a, c := hiddenField("A", randomValue()), hiddenField("C", randomValue())
		// A culture-aware comparison ignores the soft hyphen, so it would treat this field as DB_PASSWORD.
		softHyphen := hiddenField("DB\u00ad_PASSWORD", randomValue())
		note := secretsNote("note-1", a, hiddenField("DB_PASSWORD", old), softHyphen, c)
		note["notes"], note["folderId"] = "my own notes", "folder-9"
		note["attachments"] = []any{map[string]any{"id": "att-1", "fileName": "x.key", "size": "97"}}
		e := newEnv(t, fakeState{Items: []map[string]any{note}, Folders: []fakeFolder{{ID: "folder-9", Name: "Mine"}},
			Kedgr: fake.Kedgr{Project: "shop"}})
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace", "--folder", "Other")
		value := checkNewSent(t, got, "DB_PASSWORD", newArgs...)
		if value == old || !hexValue.MatchString(value) {
			t.Fatalf("value was not rotated to a new hex value")
		}
		after := secretsNoteIn(t, got.state)
		wantFields := []any{a, softHyphen, c, map[string]any{"name": "DB_PASSWORD", "value": value, "type": float64(1)}}
		if !reflect.DeepEqual(after["fields"], wantFields) {
			t.Errorf("fields %v; want the others kept in order and the new value last", after["fields"])
		}
		for _, key := range []string{"notes", "folderId", "attachments", "reprompt", "secureNote", "type"} {
			if !reflect.DeepEqual(after[key], note[key]) {
				t.Errorf("%s = %v; want %v", key, after[key], note[key])
			}
		}
		if n := toolCalls(got.calls, "bw", "edit", "item"); n != 1 || toolCalls(got.calls, "bw", "create") != 0 {
			t.Fatalf("calls %v; want one edit item and no create", got.calls)
		}
	})
}

func TestNewRefusesAnItemThatIsNotAPersonalNote(t *testing.T) {
	t.Parallel()
	organization := secretsNote("note-1")
	organization["organizationId"] = "org-1"
	login := secretsNote("note-1")
	login["type"] = float64(1)
	for name, item := range map[string]map[string]any{"login": login, "organization": organization} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newSecretEnv(t, item)
				before := e.readState(t).Items
				got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
				checkSecretRefused(t, got, `kedgr-vault: the vault item "kedgr shop/prod secrets" is not a personal Secure Note`+"\n")
				if !reflect.DeepEqual(got.state.Items, before) {
					t.Fatalf("items changed: %v", got.state.Items)
				}
			})
		})
	}
}

func TestNewAddsOmittedKeysBeforeEditing(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		other := map[string]any{"name": "OTHER", "value": randomValue(), "type": float64(0)}
		note := map[string]any{
			"id": "note-1", "name": secretsNoteName, "type": float64(2), "favorite": false, "reprompt": float64(0),
			"notes": "n", "fields": []any{other},
		}
		got := newSecretEnv(t, note).runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
		value := checkNewSent(t, got, "DB_PASSWORD", newArgs...)
		after := secretsNoteIn(t, got.state)
		want := map[string]any{
			"id": "note-1", "organizationId": nil, "folderId": nil, "type": float64(2), "name": secretsNoteName, "notes": "n",
			"favorite": false, "fields": []any{other, map[string]any{"name": "DB_PASSWORD", "value": value, "type": float64(1)}},
			"login": nil, "secureNote": map[string]any{"type": float64(0)}, "card": nil, "identity": nil, "reprompt": float64(0),
		}
		if !reflect.DeepEqual(after, want) {
			t.Fatalf("edited note %v; want %v", after, want)
		}
	})
}

func TestNewReadBackMismatchLeavesKedgrAlone(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{
			Items:     []map[string]any{secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue()))},
			EditKeeps: true, Kedgr: fake.Kedgr{Project: "shop"},
		})
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace")
		const want = "kedgr-vault: the vault did not keep the new value of DB_PASSWORD: Kedgr was not changed\n"
		if got.code != 1 || got.stdout != "" || got.stderr != want {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", got.code, got.stdout, got.stderr, want)
		}
		if n := toolCalls(got.calls, "kedgr", "secret", "set"); n != 0 {
			t.Fatalf("%d kedgr secret set calls; want none", n)
		}
	})
}

func TestNewBadEditShape(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{
			Items:   []map[string]any{secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue()))},
			Garbage: map[string]string{"edit item": "[]"}, Kedgr: fake.Kedgr{Project: "shop"},
		})
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace")
		const want = "kedgr-vault: bw could not update the note (unexpected output)\n"
		if got.code != 1 || got.stdout != "" || got.stderr != want || toolCalls(got.calls, "kedgr", "secret") != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 1, stderr %q, no kedgr secret call",
				got.code, got.stdout, got.stderr, got.calls, want)
		}
	})
}

func TestNewChecksTheNoteId(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newSecretEnv(t, secretsNote("x&calc", hiddenField("DB_PASSWORD", randomValue())))
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace")
		checkSecretRefused(t, got, "kedgr-vault: bw could not update the note (unexpected output)\n")
		if n := toolCalls(got.calls, "bw", "encode"); n != 0 {
			t.Fatalf("%d bw encode calls; want none before the id is checked", n)
		}
	})
}

func TestNewKedgrFailureKeepsTheVault(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{Kedgr: fake.Kedgr{Project: "shop", FailSet: true}})
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
		const want = "agent connection failed at 127.0.0.1:1: connection refused\n" +
			"kedgr-vault: kedgr secret set failed with exit 1: the vault keeps the new value of DB_PASSWORD. " +
			"Fix the cause, then run secret from-vault for DB_PASSWORD with the same -e and --registry.\n"
		saved := "vault: saved DB_PASSWORD in \"" + secretsNoteName + "\"\n"
		if got.code != 1 || got.stdout != saved || got.stderr != want {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stdout %q, stderr %q", got.code, got.stdout, got.stderr, saved, want)
		}
		fields := fieldsNamed(secretsNoteIn(t, got.state), "DB_PASSWORD")
		if len(fields) != 1 {
			t.Fatalf("fields %v; want the new value kept in the vault", fields)
		}
		value, _ := fields[0]["value"].(string)
		got.state.Kedgr.FailSet = false
		e.writeState(t, got.state)
		retry := e.runSecret(t, s, "secret", "from-vault", "DB_PASSWORD", "-e", "prod")
		if received := retry.state.Kedgr.Received; retry.code != 0 || len(received) != 2 || fake.TrimLine(received[1].Stdin) != value {
			t.Fatalf("retry exit %d, stderr %q, %d kedgr calls; want the vault value sent", retry.code, retry.stderr, len(received))
		}
	})
}

// storedList is the --project and -e of the secret list call secret new makes without --replace.
var storedList = []string{"secret", "list", "-e", "prod", "--project", "shop", "--json"}

// TestNewRefusesANameKedgrStores checks that secret new without --replace asks Kedgr which secrets it
// stores, and refuses a stored name before the value is made or read: a piped secret set replaces
// without asking, so keeping a copy of a stored secret would silently rotate it.
func TestNewRefusesANameKedgrStores(t *testing.T) {
	t.Parallel()
	const refusal = "kedgr-vault: DB_PASSWORD is already stored in Kedgr: pass --replace to rotate it\n"
	for _, tc := range []struct {
		name  string
		items []map[string]any
		paste bool
	}{
		{"no note", nil, false},
		{"no field", []map[string]any{secretsNote("note-1", hiddenField("OTHER", randomValue()))}, false},
		// The pasted input has a line break, so a read value would decide the message.
		{"before the paste", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{Items: tc.items, Kedgr: fake.Kedgr{Project: "shop", Stored: []string{"OTHER", "DB_PASSWORD"}}})
				args := []string{"secret", "new", "DB_PASSWORD", "-e", "prod"}
				if tc.paste {
					e.stdin = "a\nb\n"
					args = append(args, "--paste")
				}
				before := e.readState(t).Items
				got := e.runSecret(t, s, args...)
				checkSecretRefused(t, got, refusal)
				if !reflect.DeepEqual(got.state.Items, before) || len(got.state.Folders) != 0 {
					t.Fatalf("vault changed: items %v, folders %v", got.state.Items, got.state.Folders)
				}
				if n := toolCalls(got.calls, "kedgr", storedList...); n != 1 {
					t.Fatalf("%d secret list calls; want 1: %v", n, got.calls)
				}
			})
		})
	}
	t.Run("unlisted", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			// Names are compared exactly and ordinally: case, a suffix and a soft hyphen make other names.
			stored := []string{"db_password", "DB_PASSWORD_2", "DB_PASS" + string(rune(0xad)) + "WORD"}
			got := newEnv(t, fakeState{Kedgr: fake.Kedgr{Project: "shop", Stored: stored}}).
				runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
			checkNewSent(t, got, "DB_PASSWORD", newArgs...)
			list := slices.IndexFunc(got.calls, func(call fakeCall) bool { return call.Tool == "kedgr" && slices.Equal(call.Args, storedList) })
			write := slices.IndexFunc(got.calls, func(call fakeCall) bool { return call.Tool == "bw" && slices.Contains(call.Args, "create") })
			if list < 0 || write < 0 || list > write {
				t.Fatalf("secret list at %d, vault write at %d; want the list first: %v", list, write, got.calls)
			}
		})
	})
	t.Run("replace makes no list call", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			e := newEnv(t, fakeState{
				Items: []map[string]any{secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue()))},
				Kedgr: fake.Kedgr{Project: "shop", Stored: []string{"DB_PASSWORD"}},
			})
			got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace")
			checkNewSent(t, got, "DB_PASSWORD", newArgs...)
			if n := toolCalls(got.calls, "kedgr", "secret", "list"); n != 0 {
				t.Fatalf("%d secret list calls; want none with --replace", n)
			}
		})
	})
	for _, tc := range []struct {
		name   string
		kedgr  fake.Kedgr
		stderr string
	}{
		// With --json, kedgr prints an agent failure as one object on stdout; its reason is Kedgr's public text.
		{"list fails", fake.Kedgr{Project: "shop", FailList: true},
			"agent connection failed at 127.0.0.1:1: connection refused\nkedgr-vault: kedgr secret list failed with exit 1\n"},
		{"list fails with text", fake.Kedgr{Project: "shop", FailList: true, FailText: "agent down\n"},
			"kedgr-vault: kedgr secret list failed with exit 1\n"},
		{"list fails without a reason", fake.Kedgr{Project: "shop", FailList: true, FailText: `{"code":"agent_connection_failed"}` + "\n"},
			"kedgr-vault: kedgr secret list failed with exit 1\n"},
		{"list fails with a number reason", fake.Kedgr{Project: "shop", FailList: true, FailText: `{"reason":1}` + "\n"},
			"kedgr-vault: kedgr secret list failed with exit 1\n"},
		{"list fails with two objects", fake.Kedgr{Project: "shop", FailList: true, FailText: `{"reason":"a"}` + "\n" + `{"reason":"b"}` + "\n"},
			"kedgr-vault: kedgr secret list failed with exit 1\n"},
		{"list fails on stderr", fake.Kedgr{Project: "shop", FailList: true, FailErr: "no environment prod for project shop in the CLI configuration\n"},
			"no environment prod for project shop in the CLI configuration\nkedgr-vault: kedgr secret list failed with exit 1\n"},
		{"an object", fake.Kedgr{Project: "shop", ListText: `{"secrets":[{"name":"OTHER"}],"missing":[]}`},
			"kedgr-vault: kedgr secret list gave unexpected output\n"},
		{"not JSON", fake.Kedgr{Project: "shop", ListText: "no secrets\n"}, "kedgr-vault: kedgr secret list gave unexpected output\n"},
		{"null", fake.Kedgr{Project: "shop", ListText: "null\n"}, "kedgr-vault: kedgr secret list gave unexpected output\n"},
		{"a number name", fake.Kedgr{Project: "shop", ListText: `[{"name":1}]`}, "kedgr-vault: kedgr secret list gave unexpected output\n"},
		{"no name", fake.Kedgr{Project: "shop", ListText: `[{"registry":"ghcr.io"}]`}, "kedgr-vault: kedgr secret list gave unexpected output\n"},
		{"a string row", fake.Kedgr{Project: "shop", ListText: `["OTHER"]`}, "kedgr-vault: kedgr secret list gave unexpected output\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{Kedgr: tc.kedgr})
				e.stdin = "a\nb\n"
				got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--paste")
				checkSecretRefused(t, got, tc.stderr)
				if len(got.state.Items) != 0 || len(got.state.Folders) != 0 {
					t.Fatalf("vault changed: items %v, folders %v", got.state.Items, got.state.Folders)
				}
			})
		})
	}
}

func TestNewRegistryPassedThrough(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		got := newSecretEnv(t).runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--registry", "ghcr.io")
		checkNewSent(t, got, "DB_PASSWORD", append(slices.Clone(newArgs), "--registry", "ghcr.io")...)
		data, err := json.Marshal(got.state.Items)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "ghcr.io") {
			t.Fatalf("the registry reached the vault: %s", data)
		}
	})
}

func TestNewLockedVault(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newSecretEnv(t)
		e.session = false
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
		checkSecretRefused(t, got, "kedgr-vault: the vault is locked: unlock it with bw, set BW_SESSION, then run this again\n")
		if n := toolCalls(got.calls, "bw"); n != 1 {
			t.Fatalf("calls %v; want only bw status", got.calls)
		}
	})
}

func TestNewDuplicateNote(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newSecretEnv(t, secretsNote("note-1"), secretsNote("note-2"))
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
		checkSecretRefused(t, got, `kedgr-vault: the vault has 2 items named "kedgr shop/prod secrets"`+"\n")
	})
}

func TestNewFolderOptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		args        []string
		seed        []fakeFolder
		nullVirtual bool
		folder      string // name of the note's folder; "" means none
		creates     int    // create folder calls
		lists       int    // list folders calls
	}{
		{"default", nil, nil, false, "Kedgr", 1, 1},
		{"custom", []string{"--folder", "My Folder"}, nil, false, "My Folder", 1, 1},
		{"reuse", nil, []fakeFolder{{ID: "folder-7", Name: "Kedgr"}}, false, "Kedgr", 0, 1},
		{"none", []string{"--no-folder"}, nil, false, "", 0, 0},
		{"virtual entry with null id", []string{"--folder", "No Folder"}, nil, true, "No Folder", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{Folders: tc.seed, NullVirtualFolderID: tc.nullVirtual, Kedgr: fake.Kedgr{Project: "shop"}})
				got := e.runSecret(t, s, append([]string{"secret", "new", "DB_PASSWORD", "-e", "prod"}, tc.args...)...)
				checkNewSent(t, got, "DB_PASSWORD", newArgs...)
				var want any
				for _, folder := range got.state.Folders {
					if folder.Name == tc.folder {
						want = folder.ID
					}
				}
				if folderID := secretsNoteIn(t, got.state)["folderId"]; folderID != want {
					t.Errorf("folderId %v; want %v", folderID, want)
				}
				if n := toolCalls(got.calls, "bw", "create", "folder"); n != tc.creates {
					t.Errorf("%d create folder calls; want %d", n, tc.creates)
				}
				if n := toolCalls(got.calls, "bw", "list", "folders"); n != tc.lists {
					t.Errorf("%d list folders calls; want %d", n, tc.lists)
				}
				for _, call := range got.calls {
					if tc.folder != "" && slices.ContainsFunc(call.Args, func(arg string) bool { return strings.Contains(arg, tc.folder) }) {
						t.Errorf("the folder name reached an argument: %v", call)
					}
				}
			})
		})
	}
	// The folder lookup refuses before the value is made or read: pasted input that would itself be
	// refused for its line break must not decide the message.
	for _, tc := range []struct {
		name    string
		folders []fakeFolder
		paste   bool
		stderr  string
	}{
		{"duplicate", []fakeFolder{{ID: "folder-1", Name: "Kedgr"}, {ID: "folder-2", Name: "Kedgr"}}, false,
			`kedgr-vault: the vault has 2 folders named "Kedgr"` + "\n"},
		{"duplicate before the paste", []fakeFolder{{ID: "folder-1", Name: "Kedgr"}, {ID: "folder-2", Name: "Kedgr"}}, true,
			`kedgr-vault: the vault has 2 folders named "Kedgr"` + "\n"},
		{"bad folder id before the paste", []fakeFolder{{ID: "x&calc", Name: "Kedgr"}}, true,
			"kedgr-vault: bw could not list folders (unexpected output)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{Folders: tc.folders, Kedgr: fake.Kedgr{Project: "shop"}})
				args := []string{"secret", "new", "DB_PASSWORD", "-e", "prod"}
				if tc.paste {
					e.stdin = "a\nb\n"
					args = append(args, "--paste")
				}
				got := e.runSecret(t, s, args...)
				checkSecretRefused(t, got, tc.stderr)
				if len(got.state.Items) != 0 || len(got.state.Folders) != len(tc.folders) {
					t.Fatalf("vault changed: items %v, folders %v", got.state.Items, got.state.Folders)
				}
			})
		})
	}
}

func TestNewRefusesAnArchivedNote(t *testing.T) {
	t.Parallel()
	t.Run("archived", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			archived := secretsNote("note-1")
			archived["archived"] = true
			e := newSecretEnv(t, archived)
			got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
			checkSecretRefused(t, got, `kedgr-vault: the vault item "kedgr shop/prod secrets" is archived: unarchive it, then run this again`+"\n")
			if n := toolCalls(got.calls, "bw", "list", "items", "--search", secretsNoteName, "--archived"); n != 1 {
				t.Fatalf("calls %v; want one archived lookup", got.calls)
			}
		})
	})
	t.Run("present", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			got := newSecretEnv(t, secretsNote("note-1")).runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
			checkNewSent(t, got, "DB_PASSWORD", newArgs...)
			for _, call := range got.calls {
				if slices.Contains(call.Args, "--archived") {
					t.Fatalf("call %v; want no archived lookup when the note exists", call)
				}
			}
		})
	})
}

// jq 1.6 corrupts multi-byte characters in long raw input lines, which would store a broken value
// over the old one. The new value must reach the vault and kedgr byte for byte.
func TestNewReplaceStoresALargeMultiByteValue(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newSecretEnv(t, secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue())))
		want := strings.Repeat("é", 32768)
		e.stdin = want + "\n"
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace", "--paste")
		if value := checkNewSent(t, got, "DB_PASSWORD", newArgs...); value != want {
			t.Fatalf("vault value has %d bytes and differs; want the %d pasted bytes", len(value), len(want))
		}
	})
}

func TestNewNeedsBase64(t *testing.T) {
	t.Parallel()
	ran := false
	for _, s := range scripts(t) {
		if s.name != "sh" {
			continue
		}
		ran = true
		jq, err := exec.LookPath("jq")
		if err != nil {
			t.Fatal(err)
		}
		// Everything the script looks up before base64, and nothing else.
		dir := resolvedTempDir(t)
		for name, target := range map[string]string{"bw": fakeBWPath(), "kedgr": fakeToolPath("kedgr"), "jq": jq} {
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		e := newSecretEnv(t)
		e.path = dir
		got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod")
		const want = "kedgr-vault: base64 is not on PATH: the sh script needs base64\n"
		if got.code != 1 || got.stdout != "" || got.stderr != want || len(got.calls) != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 1, stderr %q, no calls",
				got.code, got.stdout, got.stderr, got.calls, want)
		}
	}
	if !ran {
		t.Skip("sh is unavailable")
	}
}

// TestNewRefusesAFailedEncoding checks that a base64 that fails or prints nothing stops the sh
// script before the write: an empty encoding would pass the UTF-8 check and store an empty value.
func TestNewRefusesAFailedEncoding(t *testing.T) {
	t.Parallel()
	ran := false
	for _, s := range scripts(t) {
		if s.name != "sh" {
			continue
		}
		ran = true
		// "fails" prints a valid encoding of "ABC" before failing, so only base64's status can catch it.
		for name, body := range map[string]string{"fails": "echo QUJD; exit 1", "prints nothing": "exit 0"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				dir := resolvedTempDir(t)
				if err := os.WriteFile(filepath.Join(dir, "base64"), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				e := newSecretEnv(t, secretsNote("note-1", hiddenField("DB_PASSWORD", randomValue())))
				e.path = dir + string(os.PathListSeparator) + e.path
				before := e.readState(t).Items
				got := e.runSecret(t, s, "secret", "new", "DB_PASSWORD", "-e", "prod", "--replace")
				checkSecretRefused(t, got, "kedgr-vault: could not encode the value\n")
				if !reflect.DeepEqual(got.state.Items, before) {
					t.Fatalf("items changed: %v", got.state.Items)
				}
			})
		}
	}
	if !ran {
		t.Skip("sh is unavailable")
	}
}
