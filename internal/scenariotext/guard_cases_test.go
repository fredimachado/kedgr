package scenariotext

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestProduced(t *testing.T) {
	const h = hole
	cases := []struct {
		name, text string
		literals   []string
		want       bool
	}{
		{"the literal itself", "app is not deployed", []string{"app is not deployed"}, true},
		{"part of a literal", "is not deployed", []string{"the app is not deployed yet"}, true},
		{"nothing to compare with", "app is not deployed", nil, false},
		{"a changed word", "app is not deployed", []string{"app is not running"}, false},
		{"a changed word in the middle", "the server gave up the move", []string{"the server took up the move"}, false},
		{"values in the verbs", "app web keeps its data on server api", []string{"app " + h + " keeps its data on server " + h}, true},
		{"the text starts in a value", "api2 is not drained", []string{"server " + h + " is not drained; drain it first"}, true},
		{"the text ends inside a part", "app web keeps its", []string{"app " + h + " keeps its data on server " + h}, true},
		{"parts in another order", "scaled down to two by the agent again", []string{"the agent again" + h + "scaled down to "}, false},
		{"a message inside another one", "error: ingress hostname conflict", []string{"ingress hostname conflict"}, true},
		{"only verbs", "app is not deployed", []string{h + ": " + h, h, ""}, false},
		{"one shared word", "would recreate db", []string{"use --allow-recreate", " would "}, false},
		{"less than half", "the volume is not empty and stays", []string{"the volume"}, false},
		{"two literals do not add up", "volume restore failed", []string{"volume " + h, h + " failed"}, false},
		{"the rest of a long text changed", "Docker does not run there, so its volumes stay unread", []string{"Docker does not run there, so " + h, "its volumes were unread"}, false},
		{"the rest of a long text is another message", "Docker does not run there, so its volumes stay unread", []string{"Docker does not run there, so " + h, "its volumes stay unread"}, true},
		{"letters outside ASCII", "läuft nicht mehr", []string{"der Agent läuft nicht mehr"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := produced(tc.text, tc.literals); got != tc.want {
				t.Fatalf("produced(%q, %q) = %t, want %t", tc.text, tc.literals, got, tc.want)
			}
		})
	}
}

func checkTexts(t *testing.T, src string) []string {
	t.Helper()
	checks, err := scenarioChecks("a.sh", src)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, check := range checks {
		texts = append(texts, check.text)
	}
	return texts
}

func TestScenarioChecks(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"assertions", `expect_contains "label" "$out" "one two three"; expect_not_contains 'label' "$out" 'gone away'; expect_line "l" "$out" "four five six"; expect_eq "seven eight nine" "ten eleven twelve" "$out"`, []string{"one two three", "gone away", "four five six", "ten eleven twelve"}},
		{"two words only when absent", `expect_contains "label" "$out" "one two"; expect_eq "label" "one two" "$out"`, nil},
		{"cut at a variable", `expect_contains "l" "$out" "app $app was not deployed ${x:-"a b"} to $(name "of it") at any time"`, []string{"was not deployed", "at any time"}},
		{"single words, fields and JSON", `expect_not_contains "l" "$o" gone; expect_not_contains "l" "$o" "state: failed"; expect_contains "l" "$o" '{"a": "one two three"}'`, nil},
		{"fields of a log line", `if grep -Fq 'msg="docker call"' f; then fail x; fi; grep -Eq '^time=[^ ]+ level=INFO msg="one two three .+ four five six ' f; expect_not_contains l "$o" 'msg="gone away" err="far away"'`, []string{"docker call", "one two three", "four five six", "gone away", "far away"}},
		{"columns", "expect_contains l \"$o\" \"NAME  one two three\tfour five six\"", []string{"one two three", "four five six"}},
		{"line breaks", "expect_contains l \"$o\" $'one two three\\nfour five six'", []string{"one two three", "four five six"}},
		{"escapes", `expect_not_contains l "$o" "gone \"far\" \$away"; expect_not_contains l "$o" gone\ away; expect_not_contains l "$o" $'don\'t go\naway'`, []string{`gone "far" $away`, "gone away", "don't go"}},
		{"fixed grep", `x | grep -Fxq -e 'one [two] three' -e 'four five six' - && y`, []string{"one [two] three", "four five six"}},
		{"grep behind another command", `wait_for up grep -Fq -- "one two three" "$log"`, []string{"one two three"}},
		{"basic expression", `grep '^one two three \(four\|five\) six seven eight$' f`, []string{"one two three", "six seven eight"}},
		{"extended expression", `grep -Eq '^one two\. three +[0-9]+ four five six|seven eight nine$' f`, []string{"one two. three", "four five six", "seven eight nine"}},
		{"alternatives with a common start", `grep -Eq 'one two three|one two four' f`, []string{"one two three", "one two four"}},
		{"groups", `grep -Eq '(^|x)one two three(ten eleven twelve|$)' f; [[ $o =~ (one\ two\ four) ]]`, []string{"one two three", "ten eleven twelve", "one two four"}},
		{"a group of alternatives with a common start", `if grep -Eq '^(not ready|not running)$' "$log"; then die x; fi`, []string{"not ready", "not running"}},
		{"plain signs in a basic expression", `grep -q 'is not HEAD (' f; grep 'one two three | {4}+ five?' f`, []string{"is not HEAD (", "one two three | {4}+ five?"}},
		{"escaped signs in an extended expression", `grep -E 'one \(two\) \| three\+ four' f`, []string{"one (two) | three+ four"}},
		{"no search", `command -v grep >/dev/null; grep -F 'one two three' f`, []string{"one two three"}},
		{"patterns from a file", `grep -F -f - -- "one two three"; ! grep -rlaFf 'my secret values' "$log"`, nil},
		{"shell patterns", `[[ $o == *'one two three'* && $o != x ]]; [[ $o == "four five six" ]]`, []string{"one two three", "four five six"}},
		{"in a substitution", "out=$(case $x in a) x ;; esac; adm logs | grep -F \"one two three\"); x=`grep -F 'four five six' f`", []string{"one two three", "four five six"}},
		{"in functions, loops and cases", `f() { for i in 1 2; do case $i in 1) grep -F 'one two three' f ;; esac; done; }; (grep -F 'four five six' f)`, []string{"one two three", "four five six"}},
		{"not in comments, here-documents or labels", "# grep 'one two three'\ncat <<YML <<-'END'\ngrep 'one two three'\nYML\n\tit's\n\tEND\nexpect_eq 'one two three' 1 1 # it's\ngrep -F 'four five six' <<<\"$o\"", []string{"four five six"}},
		{"after a here-document with a tab before its name", "cat <<-\tEOF\n\tx\n\tEOF\nexpect_not_contains l \"$o\" 'gone away'\n\ny", []string{"gone away"}},
		{"after a here-document with its name on the next line", "cat << \\\n  EOF\nx\nEOF\nexpect_not_contains l \"$o\" 'gone away'\n\ny", []string{"gone away"}},
		{"after an object as the default value", "opts=${1:-'{}'}\nexpect_not_contains l \"$o\" 'gone away'\n# Don't accept a stale answer", []string{"gone away"}},
		{"arithmetic", `n=$((1 << (2 + 3))); ((n++)); grep -F 'one two three' f`, []string{"one two three"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, src := range []string{tc.src, strings.ReplaceAll(tc.src, "\n", "\r\n")} {
				if got := checkTexts(t, src); !slices.Equal(got, tc.want) {
					t.Errorf("texts of %q:\n got %q\nwant %q", src, got, tc.want)
				}
			}
		})
	}
	checks, err := scenarioChecks("a.sh", "x='a\nb'\ncat <<E\n\nE\nexpect_line a \\\n  b 'one two three'\n")
	if err != nil || len(checks) != 1 || checks[0].line != 6 {
		t.Errorf("checks = %v, %v; want one on line 6", checks, err)
	}
	for src, want := range map[string]string{
		"\necho $(x":               "a.sh:2:6: ",
		"cat <<E\nx\n":             "a.sh:1:5: ",
		"x\ngrep -P 'one two' f":   "a.sh:2: the guard cannot read the arguments of this grep",
		"x | grep -A 2 'one two'":  "a.sh:1: the guard cannot read the arguments of this grep",
		"grep -q":                  "a.sh:1: the guard cannot read the arguments of this grep",
		"grep -E 'one [two' f":     "a.sh:1: error parsing regexp",
		"expect_contains l \"$o\"": "a.sh:1: expect_contains has no argument 3",
	} {
		if _, err := scenarioChecks("a.sh", src); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%q gave the error %v, want %q", src, err, want)
		}
	}
}

// Each condition looks for the texts "want it" and "gone away". A text of two words is read unless the scenario surely fails
// without it.
func TestConditions(t *testing.T) {
	gone, both := []string{"gone away"}, []string{"want it", "gone away"}
	cases := []struct {
		name, src string
		want      []string
	}{
		{"commands", "grep 'want it' f; ! grep 'gone away' f", gone},
		{"then fail", "if ! grep 'want it' f; then die x; elif grep 'gone away' f; then\n echo; fail x; fi", gone},
		{"else fail", "if grep 'want it' f; then :; else fail x; fi; if ! grep 'gone away' f; then :; else fail x; fi", gone},
		{"every branch without the text fails", "if grep 'want it' f; then :; elif x; then fail x; else die x; fi", nil},
		{"a branch without the text passes", "if grep 'want it' f; then :; elif x; then fail x; fi", both[:1]},
		{"no branch fails", "if grep 'want it' f; then x=1; fi", both[:1]},
		{"&& and || before fail", "grep 'want it' f || { echo; die x; }; grep 'gone away' f && fail x", gone},
		{"&& and || in a chain", "grep 'want it' f && ! grep 'gone away' f || die x", gone},
		{"|| hides a missing text", "grep 'want it' f || x || die x", both[:1]},
		{"scenario 138", `if x; then fail x; elif grep -Eq "want it|publish" <<<"$o"; then pass x; else fail x; fi`, both[:1]},
		{"scenario 139", `grep -E '^setup |want it|skipped' "$f" >"$g" || die x`, both[:1]},
		{"-e hides a missing text", "grep -F -e 'want it' -e x f || die x", both[:1]},
		{"-f hides a missing text", "grep -F -f 'my secret values' -e 'want it' f || die x", both[:1]},
		{"| in [[ ]] hides a missing text", `[[ $o =~ (want\ it|x) ]] || die x`, both[:1]},
		{"one expression", "grep -E '^[]|[:digit:](/]want it' f || die x; grep -e 'want it' f || die x", nil},
		{"&& in a then", "if ! grep 'want it' f || grep 'gone away' f; then fail x; fi", gone},
		{"a failure that depends on more", "grep 'gone away' f && { if x; then die x; fi; }", gone},
		{"pipe", "if ! x | grep 'want it'; then die x; fi; if x | grep 'gone away'; then die x; fi", gone},
		{"loops", "until grep 'want it' f; do x; done; while grep 'gone away' f; do x; done", gone},
		{"scenario 43", `if [[ $o == *"gone away"* || $o == *"$t"* || $o != *"want it"* ]] || ! awk '/x/' "$f"; then fail x; else pass x; fi`, gone},
		{"[[ ]] with else fail", `if [[ $o == *"want it"* && ( $o != *"gone away"* && -n $o ) ]]; then pass x; else fail x; fi`, gone},
		{"[[ ]] with !", `[[ ! $o == *"gone away"* ]] || die x; [[ ! $o != *"want it"* ]] || die x`, gone},
		{"|| in [[ ]] hides a missing text", `[[ $o == *"want it"* || -z $o ]] || die x`, both[:1]},
		{"&& in [[ ]] hides a missing text", `if [[ $o != *"want it"* && -n $t ]]; then fail x; fi`, both[:1]},
		{"a match that only may fail", `if [[ $o == *"gone away"* && -n $t ]]; then fail x; fi`, gone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkTexts(t, tc.src); !slices.Equal(got, tc.want) {
				t.Errorf("texts of %q:\n got %q\nwant %q", tc.src, got, tc.want)
			}
		})
	}
}

func TestProductionLiterals(t *testing.T) {
	file := func(src string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(src)} }
	root := fstest.MapFS{
		"cmd/kedgr/main.go": file("package main\r\n\r\nimport (\r\n\t\"fmt\"\r\n\t\"kedgr/internal/a\"\r\n)\r\n" +
			"const local = \"the \" + kind\r\n" +
			"func main() {\r\n\tfmt.Printf(\"%-10s has 100%% of %[1]q\\n\", local+\" agent\")\r\n" +
			"\tfmt.Println(\"app \" + fmt.Sprint(\"inner text\") + \" is gone\", `raw one\r\nraw two`)\r\n}\r\n"),
		"cmd/kedgr/kind.go":           file("package main; const (\n\tother, kind = 1, (\"local\")\n)\nvar _ = a.Name"),
		"cmd/kedgr/main_test.go":      file(`package main; const _ = "from a test"`),
		"internal/a/a_linux.go":       file("//go:build linux\n\npackage a; const Name = \"Linux name\""),
		"internal/a/a_windows.go":     file("//go:build windows\n\npackage a; func f() string { return \"Windows text\" }"),
		"internal/a/fixture.go":       file("//go:build kedgr_e2e\n\npackage a; const _ = \"fixture text\""),
		"internal/unused/unused.go":   file(`package unused; const _ = "from a package that is not imported"`),
		"cmd/other/main.go":           file(`package main; const _ = "from another command"`),
		"internal/a/testdata/data.go": file(`package data; const _ = "from test data"`),
	}
	got, err := productionLiterals(root, "cmd/kedgr")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Linux name", "Windows text", "app " + hole + " is gone", "inner text", "local", "raw one", "raw two",
		"the local", "the local agent", hole + " has 100% of " + hole,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("literals:\n got %q\nwant %q", got, want)
	}

	root["internal/a/broken.go"] = file("package a; func {")
	if _, err := productionLiterals(root, "cmd/kedgr"); err == nil {
		t.Error("a package that cannot be parsed was read without an error")
	}
	if _, err := productionLiterals(root, "cmd/missing"); err == nil {
		t.Error("a missing command was read without an error")
	}
}

func TestTextProblems(t *testing.T) {
	stale := scenarioText{"test/e2e/scenarios/a.sh", "the old words"}
	current := scenarioText{"test/e2e/scenarios/a.sh", "the new words"}
	texts := textLines{stale: {3, 9}, current: {5}}
	literals := []string{"the new words"}
	exceptions := func(rows string) textLines {
		t.Helper()
		parsed, err := parseExceptions(rows)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	const listed = "test/e2e/scenarios/a.sh\tthe old words\tDocker prints it.\r\n"
	cases := []struct {
		name, rows string
		want       []string
	}{
		{"listed", listed, nil},
		{"unlisted", "", []string{`a.sh:3: no Kedgr source holds the text "the old words"`, `a.sh:9: no Kedgr source holds the text "the old words"`}},
		{"listed but produced", listed + "test/e2e/scenarios/a.sh\tthe new words\tx\n", []string{`scenario-text.tsv:2: a Kedgr source holds the text "the new words"`}},
		{"listed but gone", listed + "test/e2e/scenarios/b.sh\tthe old words\tx\n", []string{`scenario-text.tsv:2: test/e2e/scenarios/b.sh no longer looks for the text "the old words"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := textProblems(texts, exceptions(tc.rows), literals)
			if !slices.EqualFunc(got, tc.want, strings.Contains) {
				t.Errorf("problems:\n got %q\nwant %q", got, tc.want)
			}
		})
	}
	for _, rows := range []string{"a\tb\n", "a\tb\t\n", "a\tb\tc\td\n", "\n", "a\tb\tc\na\tb\td\n"} {
		if _, err := parseExceptions(rows); err == nil {
			t.Errorf("exceptions %q were read without an error", rows)
		}
	}
	many := textLines{}
	for line := range 1000 {
		many[scenarioText{"a.sh", strings.Repeat("x", line)}] = []uint{uint(line)}
	}
	if enoughRead(many, nil) == nil || enoughRead(nil, make([]string, 100000)) == nil {
		t.Error("an empty side passes")
	}
}
