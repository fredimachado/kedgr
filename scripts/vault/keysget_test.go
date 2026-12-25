package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/keycopy"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/scripts/vault/internal/fake"
)

var (
	shopProd  = scope.ID{Project: "shop", Environment: "prod"}
	shopStage = scope.ID{Project: "shop", Environment: "stage"}
	otherProd = scope.ID{Project: "other", Environment: "prod"}
)

const noSavedKeys = "kedgr-vault: the vault has no key copies for this selection: an archived note must be unarchived first\n"

// savedKey is a key with the name of its copy. The ID in the name is the real one.
type savedKey struct {
	id   scope.ID
	key  []byte
	file string
}

func newSavedKey(t *testing.T, id scope.ID) savedKey {
	t.Helper()
	// Printable raw bytes survive both native argument encoding and JSON logging.
	key := []byte(base64.StdEncoding.EncodeToString(randomKey(24)))
	keyID, err := state.KeyIDOfBytes(key)
	if err != nil {
		t.Fatal(err)
	}
	return savedKey{id: id, key: key, file: keycopy.FileName(id, keyID)}
}

// sortedKeys orders keys as the scripts print them.
func sortedKeys(keys ...savedKey) []savedKey {
	slices.SortFunc(keys, func(a, b savedKey) int { return strings.Compare(a.file, b.file) })
	return keys
}

func (k savedKey) path(home string) string { return filepath.Join(home, ".kedgr", "keys", k.file) }

// vaultWith holds one note per environment, with its keys attached.
func vaultWith(keys ...savedKey) fakeState {
	st := fakeState{Blobs: map[string][]byte{}}
	for _, k := range keys {
		attach(&st, k.id, k.file, k.key)
	}
	return st
}

func attach(st *fakeState, id scope.ID, file string, data []byte) {
	name := "kedgr " + id.String() + " key"
	att := fmt.Sprintf("att-%d", len(st.Blobs)+1)
	st.Blobs[att] = data
	entry := map[string]any{"id": att, "fileName": file}
	for _, item := range st.Items {
		if item["name"] == name {
			item["attachments"] = append(item["attachments"].([]any), entry)
			return
		}
	}
	st.Items = append(st.Items, map[string]any{
		"id": fmt.Sprintf("note-%d", len(st.Items)+1), "name": name, "type": float64(2), "attachments": []any{entry},
	})
}

func checkKept(t *testing.T, home string, keys ...savedKey) {
	t.Helper()
	for _, k := range keys {
		if path, ok := keycopy.Kept(home, k.id, k.key); !ok || path != k.path(home) {
			t.Errorf("keycopy does not accept the copy of %s: %q, %v", k.file, path, ok)
		}
		if _, created, err := keycopy.Save(home, k.id, k.key); created || err != nil {
			t.Errorf("a later save of %s: created %v, %v", k.file, created, err)
		}
	}
}

func checkNoKeyFiles(t *testing.T, home string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(home, ".kedgr")); !os.IsNotExist(err) {
		t.Errorf("the key folder is there: %v", err)
	}
}

func TestKeysGetBringsTheKeysToASecondMachine(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		keys := sortedKeys(newSavedKey(t, shopProd), newSavedKey(t, shopProd))
		e := newEnv(t, fakeState{})
		for _, k := range keys {
			if _, _, err := keycopy.Save(e.home, k.id, k.key); err != nil {
				t.Fatal(err)
			}
		}
		first := e.run(t, s, "keys")
		checkKeysOutput(t, first, 0, keys[0].file+": saved", keys[1].file+": saved")

		// The second machine has the same vault and an empty home folder.
		e = newEnv(t, first.state)
		for i, status := range []string{"saved", "already saved"} {
			got := e.run(t, s, "keys", "get")
			checkKeysOutput(t, got, 0, keys[0].file+": "+status, keys[1].file+": "+status)
			checkKept(t, e.home, keys...)
			if n := countBWCalls(got.calls, "get", "attachment"); n != 2*(i+1) {
				t.Errorf("%d downloads after run %d: %v", n, i+1, got.calls)
			}
			if !reflect.DeepEqual(got.state, first.state) {
				t.Error("keys get changed the vault")
			}
		}
	})
}

func TestKeysGetNeverReplacesAFile(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		keys := sortedKeys(newSavedKey(t, shopProd), newSavedKey(t, shopProd))
		e := newEnv(t, vaultWith(keys...))
		if _, _, err := keycopy.Save(e.home, keys[0].id, keys[0].key); err != nil {
			t.Fatal(err)
		}
		there := keys[0].path(e.home)
		other := randomKey(32)
		if err := os.WriteFile(there, other, 0o600); err != nil {
			t.Fatal(err)
		}
		got := e.run(t, s, "keys", "get")
		checkKeysOutput(t, got, 1, keys[0].file+": not saved: "+there+" is there and is not this key", keys[1].file+": saved")
		if now, err := os.ReadFile(there); err != nil || !bytes.Equal(now, other) {
			t.Errorf("the file that was there changed: %v", err)
		}
		checkKept(t, e.home, keys[1])
	})
}

func TestKeysGetRepairsNoFolder(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		k := newSavedKey(t, shopProd)
		e := newEnv(t, vaultWith(k))
		// On Windows the new folder inherits an access list, which is not private either.
		dir := filepath.Join(e.home, ".kedgr")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		checkKeysOutput(t, e.run(t, s, "keys", "get"), 1, k.file+": not saved: "+dir+" is not a private folder of yours")
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("the folder holds %v, %v", entries, err)
		}
	})
}

func TestKeysGetReportsWhatKedgrRefuses(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		wrong, short, good := newSavedKey(t, shopProd), newSavedKey(t, shopStage), newSavedKey(t, shopStage)
		wrong.key = newSavedKey(t, shopProd).key
		short.key = short.key[:31]
		e := newEnv(t, vaultWith(wrong, short, good))
		got := e.run(t, s, "keys", "get")
		lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
		if got.code != 1 || got.stderr != "" || len(lines) != 3 {
			t.Fatalf("exit %d, stdout %q, stderr %q", got.code, got.stdout, got.stderr)
		}
		// The rest of a refusal names the path of the download, which the script made up.
		for i, k := range sortedKeys(wrong, short, good) {
			ok := lines[i] == k.file+": saved"
			switch k.file {
			case wrong.file:
				ok = strings.HasPrefix(lines[i], k.file+": not saved: ") && strings.HasSuffix(lines[i], " of its name")
			case short.file:
				ok = strings.HasPrefix(lines[i], k.file+": not saved: ") && strings.HasSuffix(lines[i], "key must contain exactly 32 bytes")
			}
			if !ok {
				t.Errorf("line %d = %q", i+1, lines[i])
			}
		}
		checkKept(t, e.home, good)
	})
}

func TestKeysGetIgnoresWhatIsNoKeyOfTheEnvironment(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		k := newSavedKey(t, shopProd)
		st := vaultWith(k)
		attach(&st, shopProd, newSavedKey(t, otherProd).file, randomKey(32))
		attach(&st, shopProd, newSavedKey(t, shopStage).file, randomKey(32))
		attach(&st, shopProd, "readme.txt", []byte("text"))
		attach(&st, shopProd, k.file+".bak", randomKey(32))
		// Items that are not named exactly like a key note.
		for i, name := range []string{"kedgr shop/stage key (old)", "Kedgr shop/stage key", "kedgr shop/stage secrets", "kedgr shop/st_age key"} {
			st.Items = append(st.Items, map[string]any{"id": fmt.Sprintf("x-%d", i), "name": name, "type": float64(2),
				"attachments": []any{map[string]any{"id": "att-1", "fileName": newSavedKey(t, shopStage).file}}})
		}
		e := newEnv(t, st)
		got := e.run(t, s, "keys", "get")
		checkKeysOutput(t, got, 0, k.file+": saved")
		if n := countBWCalls(got.calls, "get", "attachment"); n != 1 {
			t.Errorf("%d downloads, want 1: %v", n, got.calls)
		}
	})
}

func TestKeysGetFilters(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		prod, stage, other := newSavedKey(t, shopProd), newSavedKey(t, shopStage), newSavedKey(t, otherProd)
		for _, tc := range []struct {
			args []string
			want []savedKey
		}{
			{nil, []savedKey{prod, stage, other}},
			{[]string{"--project", "shop"}, []savedKey{prod, stage}},
			{[]string{"-e", "prod"}, []savedKey{prod, other}},
			{[]string{"--project", "shop", "-e", "prod"}, []savedKey{prod}},
		} {
			e := newEnv(t, vaultWith(prod, stage, other))
			var lines []string
			for _, k := range sortedKeys(tc.want...) {
				lines = append(lines, k.file+": saved")
			}
			got := e.run(t, s, append([]string{"keys", "get"}, tc.args...)...)
			checkKeysOutput(t, got, 0, lines...)
			if n := countBWCalls(got.calls, "get", "attachment"); n != len(tc.want) {
				t.Errorf("%v: %d downloads, want %d", tc.args, n, len(tc.want))
			}
		}
	})
}

func TestKeysGetFindsNoKey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*fakeState)
		args []string
	}{
		{"empty vault", func(st *fakeState) { st.Items = nil }, nil},
		{"archived note", func(st *fakeState) { st.Items[0]["archived"] = true }, nil},
		{"note without attachments", func(st *fakeState) { delete(st.Items[0], "attachments") }, nil},
		{"other selection", func(*fakeState) {}, []string{"-e", "stage"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				st := vaultWith(newSavedKey(t, shopProd))
				tc.edit(&st)
				e := newEnv(t, st)
				checkKeysFailure(t, e.run(t, s, append([]string{"keys", "get"}, tc.args...)...), noSavedKeys, "status", "sync", "list")
				checkNoKeyFiles(t, e.home)
			})
		})
	}
}

func TestKeysGetAppliesTheRulesOfKeysPerEnvironment(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reason string
		edit         func(st *fakeState, k savedKey)
	}{
		{"duplicate note", `the vault has 2 items named "kedgr shop/prod key"`, func(st *fakeState, _ savedKey) {
			st.Items = append(st.Items, map[string]any{"id": "second", "name": "kedgr shop/prod key", "type": float64(2)})
		}},
		{"duplicate attachment", "the note has 2 attachments named FILE", func(st *fakeState, k savedKey) {
			attach(st, k.id, k.file, k.key)
		}},
		{"login", `the vault item "kedgr shop/prod key" is not a personal Secure Note`, func(st *fakeState, _ savedKey) {
			st.Items[0]["type"] = float64(1)
		}},
		{"organization", `the vault item "kedgr shop/prod key" is not a personal Secure Note`, func(st *fakeState, _ savedKey) {
			st.Items[0]["organizationId"] = "org-1"
		}},
		{"note ID", "bw could not list items (unexpected output)", func(st *fakeState, _ savedKey) {
			st.Items[0]["id"] = "a&b"
		}},
		{"attachment ID", "bw could not list items (unexpected output)", func(st *fakeState, _ savedKey) {
			st.Items[0]["attachments"].([]any)[0].(map[string]any)["id"] = "-x"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				prod, stage := newSavedKey(t, shopProd), newSavedKey(t, shopStage)
				st := vaultWith(prod, stage)
				tc.edit(&st, prod)
				e := newEnv(t, st)
				got := e.run(t, s, "keys", "get")
				checkKeysOutput(t, got, 1, prod.file+": not saved: "+strings.ReplaceAll(tc.reason, "FILE", prod.file), stage.file+": saved")
				checkKept(t, e.home, stage)
			})
		})
	}
}

func TestKeysGetBwFailures(t *testing.T) {
	t.Parallel()
	const canary = "kedgr-vault-canary-stderr"
	badAttachments := `[{"id":"one","name":"kedgr shop/prod key","type":2,"attachments":[{"id":"x"}]}]`
	for _, tc := range []struct {
		name, stderr string
		edit         func(*fakeState)
	}{
		{"list", "bw could not list items (exit 3)", func(st *fakeState) {
			st.Fail = map[string]fakeFailure{"list items": {Stderr: canary, Code: 3}}
		}},
		{"list shape", "bw could not list items (unexpected output)", func(st *fakeState) {
			st.Garbage = map[string]string{"list items": "{}"}
		}},
		{"attachment shape", "bw could not list items (unexpected output)", func(st *fakeState) {
			st.Garbage = map[string]string{"list items": badAttachments}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				st := vaultWith(newSavedKey(t, shopProd))
				tc.edit(&st)
				checkKeysFailure(t, newEnv(t, st).run(t, s, "keys", "get"), "kedgr-vault: "+tc.stderr+"\n", "status", "sync", "list")
			})
		})
	}
	t.Run("download", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			k := newSavedKey(t, shopProd)
			st := vaultWith(k)
			st.Fail = map[string]fakeFailure{"get attachment": {Stderr: canary, Code: 3}}
			e := newEnv(t, st)
			got := e.run(t, s, "keys", "get")
			checkKeysOutput(t, got, 1, k.file+": not saved: bw could not download the vault's copy (exit 3)")
			if n := toolCalls(got.calls, "kedgr"); n != 0 {
				t.Errorf("kedgr ran %d times without a download", n)
			}
		})
	})
}

func TestKeysGetReadsTheAnswerOfKedgr(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		answer fake.KeySave
		reason string // "" when the run stops
	}{
		{"refusal after a warning", fake.KeySave{Code: 1, Stderr: "warning: an alias\nthe \x1b[31mreason\n"}, "the [31mreason"},
		{"silent refusal", fake.KeySave{Code: 1}, "kedgr key save failed (exit 1)"},
		{"other exit", fake.KeySave{Code: 3, Stderr: "a reason\n"}, "kedgr key save failed (exit 3)"},
		{"no JSON", fake.KeySave{Stdout: "saved x\n"}, "kedgr key save failed (exit 0)"},
		{"no output", fake.KeySave{}, "kedgr key save failed (exit 0)"},
		{"other status", fake.KeySave{Stdout: `{"status":"kept","path":"x"}`}, "kedgr key save failed (exit 0)"},
		{"older kedgr", fake.KeySave{Code: 2, Stderr: "usage: key rotate -e ENV [--dry-run] [--json]\n"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				k := newSavedKey(t, shopProd)
				st := vaultWith(k)
				st.Kedgr.KeySave = &tc.answer
				got := newEnv(t, st).run(t, s, "keys", "get")
				if tc.reason != "" {
					checkKeysOutput(t, got, 1, k.file+": not saved: "+tc.reason)
					return
				}
				const want = "kedgr-vault: this kedgr has no key save: update it with kedgr update\n"
				if got.code != 1 || got.stdout != "" || got.stderr != want {
					t.Errorf("exit %d, stdout %q, stderr %q, want exit 1 and %q", got.code, got.stdout, got.stderr, want)
				}
			})
		})
	}
}

func TestKeysGetNeedsKedgrAndAnUnlockedVault(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		// A folder with every tool but kedgr.
		dir := t.TempDir()
		for _, tool := range []string{"bw", "jq"} {
			data, err := os.ReadFile(fakeToolPath(tool))
			if os.IsNotExist(err) && tool == "jq" {
				continue // Only the sh script needs it.
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(fakeToolPath(tool))), data, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		e := newEnv(t, vaultWith(newSavedKey(t, shopProd)))
		e.path = dir
		checkKeysFailure(t, e.run(t, s, "keys", "get"), "kedgr-vault: kedgr is not on PATH: install the Kedgr CLI\n")

		e = newEnv(t, vaultWith(newSavedKey(t, shopProd)))
		e.session = false
		checkKeysFailure(t, e.run(t, s, "keys", "get"),
			"kedgr-vault: the vault is locked: unlock it with bw, set BW_SESSION, then run this again\n", "status")
		checkNoKeyFiles(t, e.home)
	})
}

func TestKeysGetNeverLeaksKeyBytes(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		saved, refused := newSavedKey(t, shopProd), newSavedKey(t, shopStage)
		refused.key = newSavedKey(t, shopStage).key
		got := newEnv(t, vaultWith(saved, refused)).run(t, s, "keys", "get")
		if got.code != 1 || strings.Count(got.stdout, "\n") != 2 {
			t.Fatalf("exit %d, %d lines of output", got.code, strings.Count(got.stdout, "\n"))
		}
		for _, k := range []savedKey{saved, refused} {
			for _, text := range []string{string(k.key), hex.EncodeToString(k.key), base64.StdEncoding.EncodeToString(k.key)} {
				if strings.Contains(got.stdout+got.stderr, text) {
					t.Error("a key leaked in the output")
				}
				for _, call := range slices.Concat(got.calls, got.jqCalls) {
					if slices.ContainsFunc(call.Args, func(arg string) bool { return strings.Contains(arg, text) }) {
						t.Errorf("a key leaked in the arguments of %s", call.Tool)
					}
				}
			}
		}
	})
}

func TestKeysGetUsage(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		for _, tc := range []struct {
			args    []string
			message string
		}{
			{[]string{"--folder", "Ops"}, "unknown argument for keys get"},
			{[]string{"--no-folder"}, "unknown argument for keys get"},
			{[]string{"get"}, "unknown argument for keys get"},
			{[]string{"-e"}, "-e needs a value"},
			{[]string{"-e", "Prod"}, "invalid environment"},
			{[]string{"--project", "a.b"}, "invalid project"},
			{[]string{"-e", "prod", "-e", "prod"}, "-e was given twice"},
		} {
			got := newEnv(t, fakeState{}).run(t, s, append([]string{"keys", "get"}, tc.args...)...)
			if want := "kedgr-vault: " + tc.message + "\n" + usage; got.code != 2 || got.stdout != "" || got.stderr != want || len(got.calls) != 0 {
				t.Errorf("%v: exit %d, stdout %q, stderr %q, calls %v", tc.args, got.code, got.stdout, got.stderr, got.calls)
			}
		}
		// get is a command only as the first argument.
		got := newEnv(t, fakeState{}).run(t, s, "keys", "-e", "prod", "get")
		if want := "kedgr-vault: unknown argument for keys\n" + usage; got.code != 2 || got.stderr != want {
			t.Errorf("get after a flag: exit %d, stderr %q", got.code, got.stderr)
		}
	})
}
