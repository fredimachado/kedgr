package testtime

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
)

func TestWaitBaselineRoundTrip(t *testing.T) {
	kLoop := waitKey{path: "internal/alpha/a_test.go", owner: "TestLoop", api: "time.Now (loop)"}
	kRep := waitKey{path: "internal/alpha/a_test.go", owner: "TestRepeat", api: "time.After"}
	kOther := waitKey{path: "internal/beta/b_test.go", owner: "rig.wait", api: "SetDeadline"}

	wantBytes := []byte(
		"internal/alpha/a_test.go\tTestLoop\ttime.Now (loop)\n" +
			"internal/alpha/a_test.go\tTestRepeat\ttime.After\n" +
			"internal/alpha/a_test.go\tTestRepeat\ttime.After\n" +
			"internal/beta/b_test.go\trig.wait\tSetDeadline\n",
	)

	firstSites := []waitSite{
		{key: kOther, line: 40},
		{key: kRep, line: 22},
		{key: kLoop, line: 10},
		{key: kRep, line: 15},
	}
	inv1, err := waitInventoryFor(firstSites, nil)
	if err != nil {
		t.Fatalf("waitInventoryFor(first): %v", err)
	}
	got1 := formatWaitBaseline(inv1)
	if !bytes.Equal(got1, wantBytes) {
		t.Fatalf("formatWaitBaseline(first):\ngot:\n%q\nwant:\n%q", got1, wantBytes)
	}

	// Reordered sites with shifted physical lines must serialize to identical bytes.
	secondSites := []waitSite{
		{key: kRep, line: 115},
		{key: kLoop, line: 210},
		{key: kRep, line: 122},
		{key: kOther, line: 340},
	}
	inv2, err := waitInventoryFor(secondSites, nil)
	if err != nil {
		t.Fatalf("waitInventoryFor(second): %v", err)
	}
	got2 := formatWaitBaseline(inv2)
	if !bytes.Equal(got2, got1) {
		t.Fatalf("second generation differed:\ngot:\n%q\nwant:\n%q", got2, got1)
	}

	parsed, err := parseWaitBaseline(got1)
	if err != nil {
		t.Fatalf("parseWaitBaseline: %v", err)
	}
	wantCounts := map[waitKey]int{
		kLoop:  1,
		kRep:   2,
		kOther: 1,
	}
	if !reflect.DeepEqual(parsed, wantCounts) {
		t.Fatalf("parsed counts = %#v, want %#v", parsed, wantCounts)
	}

	// Empty inventory and empty bytes round-trip cleanly.
	emptyInv, err := waitInventoryFor(nil, nil)
	if err != nil {
		t.Fatalf("waitInventoryFor(empty): %v", err)
	}
	emptyBytes := formatWaitBaseline(emptyInv)
	if len(emptyBytes) != 0 {
		t.Fatalf("formatWaitBaseline(empty) = %q, want empty", emptyBytes)
	}
	emptyParsed, err := parseWaitBaseline(emptyBytes)
	if err != nil {
		t.Fatalf("parseWaitBaseline(empty): %v", err)
	}
	if len(emptyParsed) != 0 {
		t.Fatalf("parseWaitBaseline(empty) = %#v, want empty", emptyParsed)
	}
}

func TestWaitBaselineRejectsInvalidRows(t *testing.T) {
	// Adjacent identical rows are valid and preserve multiplicity.
	repeated := []byte(
		"internal/a/a_test.go\tTestA\ttime.After\n" +
			"internal/a/a_test.go\tTestA\ttime.After\n",
	)
	counts, err := parseWaitBaseline(repeated)
	if err != nil {
		t.Fatalf("parseWaitBaseline(repeated): %v", err)
	}
	key := waitKey{path: "internal/a/a_test.go", owner: "TestA", api: "time.After"}
	if counts[key] != 2 {
		t.Fatalf("counts[%v] = %d, want 2", key, counts[key])
	}

	cases := map[string][]byte{
		"one_field":            []byte("internal/a/a_test.go\n"),
		"two_fields":           []byte("internal/a/a_test.go\tTestA\n"),
		"four_fields":          []byte("internal/a/a_test.go\tTestA\ttime.After\textra\n"),
		"blank_line":           []byte("internal/a/a_test.go\tTestA\ttime.After\n\n"),
		"only_newline":         []byte("\n"),
		"empty_path":           []byte("\tTestA\ttime.After\n"),
		"empty_owner":          []byte("internal/a/a_test.go\t\ttime.After\n"),
		"empty_api":            []byte("internal/a/a_test.go\tTestA\t\n"),
		"leading_space_path":   []byte(" internal/a/a_test.go\tTestA\ttime.After\n"),
		"invalid_owner_space":  []byte("internal/a/a_test.go\tTest A\ttime.After\n"),
		"invalid_owner_dots":   []byte("internal/a/a_test.go\ta..b\ttime.After\n"),
		"invalid_owner_digits": []byte("internal/a/a_test.go\t123bad\ttime.After\n"),
		"absolute_path":        []byte("/internal/a/a_test.go\tTestA\ttime.After\n"),
		"parent_traversal":     []byte("../a_test.go\tTestA\ttime.After\n"),
		"dot_prefix_path":      []byte("./internal/a/a_test.go\tTestA\ttime.After\n"),
		"backslash_path":       []byte("internal\\a\\a_test.go\tTestA\ttime.After\n"),
		"drive_letter_path":    []byte("C:/internal/a/a_test.go\tTestA\ttime.After\n"),
		"non_test_file_path":   []byte("internal/a/a.go\tTestA\ttime.After\n"),
		"unknown_api":          []byte("internal/a/a_test.go\tTestA\ttime.Bogus\n"),
		"plain_time_now_api":   []byte("internal/a/a_test.go\tTestA\ttime.Now\n"),
		"synctest_api":         []byte("internal/a/a_test.go\tTestA\ttesting/synctest.Test\n"),
		"path_out_of_order": []byte(
			"internal/b/b_test.go\tTestB\ttime.After\n" +
				"internal/a/a_test.go\tTestA\ttime.After\n",
		),
		"owner_out_of_order": []byte(
			"internal/a/a_test.go\tTestB\ttime.After\n" +
				"internal/a/a_test.go\tTestA\ttime.After\n",
		),
		"api_out_of_order": []byte(
			"internal/a/a_test.go\tTestA\ttime.NewTimer\n" +
				"internal/a/a_test.go\tTestA\ttime.After\n",
		),
		"crlf":               []byte("internal/a/a_test.go\tTestA\ttime.After\r\n"),
		"missing_final_lf":   []byte("internal/a/a_test.go\tTestA\ttime.After"),
		"utf8_bom":           append([]byte{0xEF, 0xBB, 0xBF}, []byte("internal/a/a_test.go\tTestA\ttime.After\n")...),
		"invalid_utf8_bytes": {0xff, '\t', 'A', '\t', 'B', '\n'},
	}

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := parseWaitBaseline(data)
			if err == nil {
				t.Fatalf("parseWaitBaseline(%s) succeeded with %#v, want error", name, got)
			}
		})
	}
}

func TestWaitComparison(t *testing.T) {
	kA1 := waitKey{path: "internal/a/a_test.go", owner: "TestA", api: "time.After"}
	kA2 := waitKey{path: "internal/a/a_test.go", owner: "TestB", api: "time.After"}
	kAApi := waitKey{path: "internal/a/a_test.go", owner: "TestA", api: "time.NewTimer"}
	kB := waitKey{path: "internal/b/b_test.go", owner: "TestOther", api: "context.WithTimeout"}

	t.Run("exact_multiplicity_one_two_three", func(t *testing.T) {
		current := waitInventory{
			kA1:   {10},
			kA2:   {20, 30},
			kAApi: {40, 50, 60},
		}
		listed := map[waitKey]int{
			kA1:   1,
			kA2:   2,
			kAApi: 3,
		}
		delta := compareWaits(current, listed)
		if len(delta.added) != 0 || len(delta.stale) != 0 {
			t.Fatalf("got delta %#v, want empty", delta)
		}
	})

	t.Run("new_file_new_owner_new_api", func(t *testing.T) {
		current := waitInventory{
			kA1:   {10},
			kA2:   {25},
			kAApi: {35},
			kB:    {12},
		}
		listed := map[waitKey]int{kA1: 1}
		delta := compareWaits(current, listed)
		wantAdded := []waitSite{
			{key: kAApi, line: 35},
			{key: kA2, line: 25},
			{key: kB, line: 12},
		}
		if !reflect.DeepEqual(delta.added, wantAdded) || len(delta.stale) != 0 {
			t.Fatalf("got delta %#v, want added=%#v stale=nil", delta, wantAdded)
		}
	})

	t.Run("increased_count_from_two_to_three", func(t *testing.T) {
		current := waitInventory{kA1: {30, 10, 20}}
		listed := map[waitKey]int{kA1: 2}
		delta := compareWaits(current, listed)
		wantAdded := []waitSite{{key: kA1, line: 30}}
		if !reflect.DeepEqual(delta.added, wantAdded) || len(delta.stale) != 0 {
			t.Fatalf("got delta %#v, want added=%#v stale=nil", delta, wantAdded)
		}
	})

	t.Run("reduced_count_three_to_one", func(t *testing.T) {
		current := waitInventory{kA1: {10}}
		listed := map[waitKey]int{kA1: 3}
		delta := compareWaits(current, listed)
		wantStale := []waitKey{kA1, kA1}
		if len(delta.added) != 0 || !reflect.DeepEqual(delta.stale, wantStale) {
			t.Fatalf("got delta %#v, want added=nil stale=%#v", delta, wantStale)
		}
	})

	t.Run("deleted_file", func(t *testing.T) {
		current := waitInventory{kA1: {10}}
		listed := map[waitKey]int{kA1: 1, kB: 2}
		delta := compareWaits(current, listed)
		wantStale := []waitKey{kB, kB}
		if len(delta.added) != 0 || !reflect.DeepEqual(delta.stale, wantStale) {
			t.Fatalf("got delta %#v, want added=nil stale=%#v", delta, wantStale)
		}
	})

	t.Run("equal_sized_replacement_same_file_and_cross_file", func(t *testing.T) {
		// Same file, different owner: file total stays 2, but keys differ.
		current := waitInventory{kA1: {10}, kA2: {20}}
		listed := map[waitKey]int{kA1: 2}
		delta := compareWaits(current, listed)
		wantAdded := []waitSite{{key: kA2, line: 20}}
		wantStale := []waitKey{kA1}
		if !reflect.DeepEqual(delta.added, wantAdded) || !reflect.DeepEqual(delta.stale, wantStale) {
			t.Fatalf("same-file replacement: got %#v, want added=%#v stale=%#v", delta, wantAdded, wantStale)
		}

		// Same owner, different API: file and owner total stays 1, but API differs.
		current2 := waitInventory{kAApi: {15}}
		listed2 := map[waitKey]int{kA1: 1}
		delta2 := compareWaits(current2, listed2)
		wantAdded2 := []waitSite{{key: kAApi, line: 15}}
		wantStale2 := []waitKey{kA1}
		if !reflect.DeepEqual(delta2.added, wantAdded2) || !reflect.DeepEqual(delta2.stale, wantStale2) {
			t.Fatalf("api replacement: got %#v, want added=%#v stale=%#v", delta2, wantAdded2, wantStale2)
		}
	})
}

func TestWaitExemptions(t *testing.T) {
	unixKey := waitKey{
		path:  "internal/cli/command_signal_unix_test.go",
		owner: "waitForSignalChild",
		api:   "time.NewTimer",
	}
	exemptions := map[waitKey]string{
		unixKey: "Bounds child.Wait while a real subprocess handles an OS signal.",
	}

	t.Run("allows_exact_single_match_only", func(t *testing.T) {
		adjOwner := waitKey{path: unixKey.path, owner: "adjacentHelper", api: unixKey.api}
		otherFile := waitKey{path: "internal/cli/command_signal_windows_test.go", owner: unixKey.owner, api: unixKey.api}
		otherAPI := waitKey{path: unixKey.path, owner: unixKey.owner, api: "time.After"}
		sites := []waitSite{
			{key: unixKey, line: 24},
			{key: adjOwner, line: 50},
			{key: otherFile, line: 24},
			{key: otherAPI, line: 28},
		}
		inv, err := waitInventoryFor(sites, exemptions)
		if err != nil {
			t.Fatalf("waitInventoryFor: %v", err)
		}
		if _, exists := inv[unixKey]; exists {
			t.Fatalf("exempted key %v still present in inventory", unixKey)
		}
		want := waitInventory{
			adjOwner:  {50},
			otherFile: {24},
			otherAPI:  {28},
		}
		if !reflect.DeepEqual(inv, want) {
			t.Fatalf("inventory = %#v, want %#v", inv, want)
		}
	})

	t.Run("rejects_second_matching_call", func(t *testing.T) {
		sites := []waitSite{
			{key: unixKey, line: 24},
			{key: unixKey, line: 30},
		}
		if inv, err := waitInventoryFor(sites, exemptions); err == nil {
			t.Fatalf("got inventory %#v, want error on second matching call", inv)
		}
	})

	t.Run("rejects_stale_exemption", func(t *testing.T) {
		if inv, err := waitInventoryFor(nil, exemptions); err == nil {
			t.Fatalf("got inventory %#v, want error on stale exemption", inv)
		}
	})

	t.Run("rejects_blank_reason", func(t *testing.T) {
		sites := []waitSite{{key: unixKey, line: 24}}
		for _, reason := range []string{"", "   \t\n"} {
			bad := map[waitKey]string{unixKey: reason}
			if inv, err := waitInventoryFor(sites, bad); err == nil {
				t.Fatalf("reason %q: got inventory %#v, want error", reason, inv)
			}
		}
	})

	t.Run("rejects_baseline_overlap", func(t *testing.T) {
		dir := t.TempDir()
		goldenPath := filepath.Join(dir, "real_waits.golden")
		overlapRow := unixKey.path + "\t" + unixKey.owner + "\t" + unixKey.api + "\n"
		if err := os.WriteFile(goldenPath, []byte(overlapRow), 0o644); err != nil {
			t.Fatal(err)
		}
		root := fstest.MapFS{
			"go.mod": &fstest.MapFile{Data: []byte("module kedgr\n")},
			unixKey.path: &fstest.MapFile{Data: []byte(
				"package cli\nimport \"time\"\nfunc waitForSignalChild() { _ = time.NewTimer(time.Second) }\n",
			)},
		}
		if err := reconcileWaitBaseline(root, goldenPath, exemptions, false); err == nil {
			t.Fatal("reconcileWaitBaseline(normal) succeeded on baseline/exemption overlap, want error")
		}
		if err := reconcileWaitBaseline(root, goldenPath, exemptions, true); err == nil {
			t.Fatal("reconcileWaitBaseline(update) succeeded on baseline/exemption overlap, want error")
		}
		got, err := os.ReadFile(goldenPath)
		if err != nil || string(got) != overlapRow {
			t.Fatalf("baseline modified on overlap refusal: %q, %v", got, err)
		}
	})
}

func TestWaitBaselineUpdate(t *testing.T) {
	makeRoot := func(body string) fstest.MapFS {
		return fstest.MapFS{
			"go.mod": &fstest.MapFile{Data: []byte("module kedgr\n")},
			"internal/a/a_test.go": &fstest.MapFile{Data: []byte(
				"package a\nimport \"time\"\n" + body,
			)},
		}
	}

	dir := t.TempDir()
	goldenPath := filepath.Join(dir, "real_waits.golden")

	twoWaits := makeRoot("func TestA() { _ = time.After(0); _ = time.After(0) }\n")

	// Missing normal input fails without creating the file.
	if err := reconcileWaitBaseline(twoWaits, goldenPath, nil, false); err == nil {
		t.Fatal("normal run succeeded with missing baseline, want error")
	}
	if _, err := os.Stat(goldenPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("normal run created baseline or unexpected stat err: %v", err)
	}

	// Initial creation writes canonical rows.
	if err := reconcileWaitBaseline(twoWaits, goldenPath, nil, true); err != nil {
		t.Fatalf("initial update: %v", err)
	}
	wantTwo := "internal/a/a_test.go\tTestA\ttime.After\ninternal/a/a_test.go\tTestA\ttime.After\n"
	got, err := os.ReadFile(goldenPath)
	if err != nil || string(got) != wantTwo {
		t.Fatalf("initial baseline = %q (%v), want %q", got, err, wantTwo)
	}

	// Normal run now passes, and unchanged update keeps exact bytes.
	if err := reconcileWaitBaseline(twoWaits, goldenPath, nil, false); err != nil {
		t.Fatalf("normal run after init: %v", err)
	}
	if err := reconcileWaitBaseline(twoWaits, goldenPath, nil, true); err != nil {
		t.Fatalf("unchanged update: %v", err)
	}
	got, err = os.ReadFile(goldenPath)
	if err != nil || string(got) != wantTwo {
		t.Fatalf("unchanged baseline = %q (%v), want %q", got, err, wantTwo)
	}

	// Attempted growth by a repeated row fails and preserves existing bytes.
	threeWaits := makeRoot("func TestA() { _ = time.After(0); _ = time.After(0); _ = time.After(0) }\n")
	if err := reconcileWaitBaseline(threeWaits, goldenPath, nil, true); err == nil {
		t.Fatal("update succeeded on repeated-row growth, want error")
	}
	got, err = os.ReadFile(goldenPath)
	if err != nil || string(got) != wantTwo {
		t.Fatalf("baseline changed after refused growth: %q (%v)", got, err)
	}

	// Mixed addition and removal (even when stale outnumbers added: 2 removed, 1 added) fails and preserves bytes.
	mixed := makeRoot("func TestB() { _ = time.NewTimer(0) }\n")
	if err := reconcileWaitBaseline(mixed, goldenPath, nil, true); err == nil {
		t.Fatal("update succeeded on mixed removal+addition, want error")
	}
	got, err = os.ReadFile(goldenPath)
	if err != nil || string(got) != wantTwo {
		t.Fatalf("baseline changed after refused mixed update: %q (%v)", got, err)
	}

	// Failed scan fails and preserves existing bytes.
	broken := fstest.MapFS{
		"go.mod":               &fstest.MapFile{Data: []byte("module kedgr\n")},
		"internal/a/a_test.go": &fstest.MapFile{Data: []byte("package a\nfunc broken( {\n")},
	}
	if err := reconcileWaitBaseline(broken, goldenPath, nil, true); err == nil {
		t.Fatal("update succeeded on broken source, want error")
	}
	got, err = os.ReadFile(goldenPath)
	if err != nil || string(got) != wantTwo {
		t.Fatalf("baseline changed after failed scan: %q (%v)", got, err)
	}

	// Deletion of one repeated row shrinks baseline by exactly one row.
	oneWait := makeRoot("func TestA() { _ = time.After(0) }\n")
	if err := reconcileWaitBaseline(oneWait, goldenPath, nil, false); err == nil {
		t.Fatal("normal run succeeded with stale repeated row, want error")
	}
	if err := reconcileWaitBaseline(oneWait, goldenPath, nil, true); err != nil {
		t.Fatalf("shrink 2->1 update: %v", err)
	}
	wantOne := "internal/a/a_test.go\tTestA\ttime.After\n"
	got, err = os.ReadFile(goldenPath)
	if err != nil || string(got) != wantOne {
		t.Fatalf("baseline after 2->1 = %q (%v), want %q", got, err, wantOne)
	}

	// Deletion of the final row shrinks baseline to empty.
	zeroWaits := makeRoot("func TestA() {}\n")
	if err := reconcileWaitBaseline(zeroWaits, goldenPath, nil, true); err != nil {
		t.Fatalf("shrink 1->0 update: %v", err)
	}
	got, err = os.ReadFile(goldenPath)
	if err != nil || len(got) != 0 {
		t.Fatalf("baseline after 1->0 = %q (%v), want empty", got, err)
	}
	if err := reconcileWaitBaseline(zeroWaits, goldenPath, nil, false); err != nil {
		t.Fatalf("normal run with empty baseline: %v", err)
	}

	// Malformed baseline is rejected in both normal and update modes with bytes preserved.
	malformed := "not-a-valid-row\n"
	if err := os.WriteFile(goldenPath, []byte(malformed), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := reconcileWaitBaseline(zeroWaits, goldenPath, nil, false); err == nil {
		t.Fatal("normal run accepted malformed baseline")
	}
	if err := reconcileWaitBaseline(zeroWaits, goldenPath, nil, true); err == nil {
		t.Fatal("update run accepted malformed baseline")
	}
	got, err = os.ReadFile(goldenPath)
	if err != nil || string(got) != malformed {
		t.Fatalf("malformed baseline modified: %q (%v)", got, err)
	}

	// Unreadable baseline (directory at golden path) is rejected in both modes.
	dirAsGolden := filepath.Join(dir, "dir_as_golden")
	if err := os.Mkdir(dirAsGolden, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := reconcileWaitBaseline(zeroWaits, dirAsGolden, nil, false); err == nil {
		t.Fatal("normal run accepted unreadable directory baseline")
	}
	if err := reconcileWaitBaseline(zeroWaits, dirAsGolden, nil, true); err == nil {
		t.Fatal("update run accepted unreadable directory baseline")
	}
}

func TestWaitBaselineWriteFailure(t *testing.T) {
	t.Run("rename_failure_onto_directory_cleans_temp_and_keeps_unrelated_files", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dir := t.TempDir()
			destDir := filepath.Join(dir, "real_waits.golden")
			if err := os.Mkdir(destDir, 0o755); err != nil {
				t.Fatal(err)
			}
			inside := filepath.Join(destDir, "keep.txt")
			if err := os.WriteFile(inside, []byte("keep-inside"), 0o644); err != nil {
				t.Fatal(err)
			}
			sibling := filepath.Join(dir, "other.txt")
			if err := os.WriteFile(sibling, []byte("keep-sibling"), 0o644); err != nil {
				t.Fatal(err)
			}

			err := writeWaitBaseline(destDir, []byte("internal/a/a_test.go\tTestA\ttime.After\n"))
			if err == nil {
				t.Fatal("writeWaitBaseline onto directory succeeded, want error")
			}

			if got, err := os.ReadFile(inside); err != nil || string(got) != "keep-inside" {
				t.Fatalf("inside file = %q (%v), want keep-inside", got, err)
			}
			if got, err := os.ReadFile(sibling); err != nil || string(got) != "keep-sibling" {
				t.Fatalf("sibling file = %q (%v), want keep-sibling", got, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".real_waits.golden.") {
					t.Fatalf("leftover temporary file %q after failed write", entry.Name())
				}
			}
		})
	})

	t.Run("temp_creation_failure_keeps_original_file_readable", func(t *testing.T) {
		dir := t.TempDir()
		original := filepath.Join(dir, "existing.golden")
		if err := os.WriteFile(original, []byte("original-content\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		unrelated := filepath.Join(dir, "unrelated.txt")
		if err := os.WriteFile(unrelated, []byte("unrelated-content"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Using an existing regular file as parent forces CreateTemp to fail on all OSes.
		err := writeWaitBaseline(filepath.Join(original, "child.golden"), []byte("new-content\n"))
		if err == nil {
			t.Fatal("writeWaitBaseline under file parent succeeded, want error")
		}
		if got, err := os.ReadFile(original); err != nil || string(got) != "original-content\n" {
			t.Fatalf("original file = %q (%v), want original-content", got, err)
		}
		if got, err := os.ReadFile(unrelated); err != nil || string(got) != "unrelated-content" {
			t.Fatalf("unrelated file = %q (%v), want unrelated-content", got, err)
		}
	})
}
