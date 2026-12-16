package trivy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func pinnedReport(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func scanRecord(severity, fixed string) map[string]any {
	return map[string]any{"VulnerabilityID": "GHSA-1234-abcd-5678", "PkgName": "lib", "InstalledVersion": "1", "FixedVersion": fixed, "Severity": severity}
}
func scanReport(t *testing.T, records ...map[string]any) []byte {
	t.Helper()
	return encoded(t, map[string]any{"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": map[string]any{"ImageID": imageID(1)}, "Results": []any{map[string]any{"Target": "alpine", "Class": "os-pkgs", "Vulnerabilities": records}}})
}
func TestParsePinnedTrivyReports(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		want     []Finding
	}{
		{"clean", "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc", []Finding{{Advisory: "CVE-2026-107891", Package: "musl", Installed: "1.2.5-r3", Fixed: "1.2.5-r4", Severity: "HIGH"}, {Advisory: "CVE-2026-107891", Package: "musl-utils", Installed: "1.2.5-r3", Fixed: "1.2.5-r4", Severity: "HIGH"}}},
		{"vulnerable", "sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7", []Finding{{Advisory: "CVE-2025-68121", Package: "stdlib", Installed: "v1.24.6", Fixed: "1.24.13, 1.25.7, 1.26.0-rc.3", Severity: "CRITICAL"}, {Advisory: "CVE-2026-140044", Package: "busybox", Installed: "1.37.0-r31", Fixed: "1.37.0-r32", Severity: "HIGH"}}},
		{"no-package", "sha256:024f72ecae673edb15e97a56739fd6c8a44a67f71bb8fcb729b1fa430c617b75", []Finding{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseImage(pinnedReport(t, tc.name), tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("findings = %+v, want %+v", got, tc.want)
			}
		})
	}
}
func TestParseImageRequiresMatchingImmutableID(t *testing.T) {
	good := pinnedReport(t, "no-package")
	id := "sha256:024f72ecae673edb15e97a56739fd6c8a44a67f71bb8fcb729b1fa430c617b75"
	for _, tc := range []struct {
		name     string
		data     []byte
		expected string
	}{
		{"matching malformed", bytes.Replace(good, []byte(id), []byte("sha256:123"), 1), "sha256:123"},
		{"mismatch", good, imageID(2)}, {"bad expected", good, "tag:latest"}, {"missing", bytes.Replace(good, []byte(`"ImageID"`), []byte(`"OtherID"`), 1), id}, {"bad image", bytes.Replace(good, []byte(id), []byte("sha256:123"), 1), id}, {"uppercase", bytes.Replace(good, []byte(id), []byte(strings.ToUpper(id)), 1), id}, {"missing metadata", []byte(`{"SchemaVersion":2,"ArtifactType":"container_image"}`), id},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseImage(tc.data, tc.expected)
			if err == nil || got != nil {
				t.Fatalf("accepted unproven identity: %+v, %v", got, err)
			}
		})
	}
}
func TestActionableIncludesUnfixedCritical(t *testing.T) {
	for _, tc := range []struct {
		severity, fixed string
		want            bool
	}{{"CRITICAL", "", true}, {"CRITICAL", " ", true}, {"HIGH", "", false}, {"HIGH", " \t\n ", false}, {"HIGH", ", ,", false}, {"HIGH", " 1.2, 2.0 ", true}, {"MEDIUM", "2", false}, {"LOW", "2", false}, {"UNKNOWN", "2", false}} {
		if got := Actionable(tc.severity, tc.fixed); got != tc.want {
			t.Errorf("Actionable(%q,%q) = %v, want %v", tc.severity, tc.fixed, got, tc.want)
		}
	}
	got, err := ParseImage(scanReport(t, scanRecord("CRITICAL", ""), scanRecord("UNKNOWN", "")), imageID(1))
	if err != nil || len(got) != 1 || got[0].Severity != "CRITICAL" {
		t.Fatalf("unfixed critical and UNKNOWN = %+v, %v", got, err)
	}
	omitted := scanRecord("CRITICAL", "")
	delete(omitted, "FixedVersion")
	findings, err := ParseImage(scanReport(t, omitted), imageID(1))
	if err != nil || len(findings) != 1 || findings[0].Fixed != "" {
		t.Fatalf("omitted critical fix = %+v, %v", findings, err)
	}

}
func TestInvalidTrivySeverityRefusesAssessment(t *testing.T) {
	for _, severity := range []string{"", "high", "UNRATED", "FUTURE"} {
		t.Run(severity, func(t *testing.T) {
			got, err := ParseImage(scanReport(t, scanRecord(severity, "2")), imageID(1))
			if err == nil || got != nil {
				t.Fatalf("accepted severity %q: %+v, %v", severity, got, err)
			}
		})
	}
	missing := scanRecord("HIGH", "2")
	delete(missing, "Severity")
	if _, err := ParseImage(scanReport(t, missing), imageID(1)); err == nil {
		t.Error("accepted missing severity")
	}
	got, err := ParseImage(scanReport(t, scanRecord("UNKNOWN", "")), imageID(1))
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("UNKNOWN = %+v, %v", got, err)
	}
}
func TestReportCannotHideFindingsInMalformedJSON(t *testing.T) {
	good := scanReport(t, scanRecord("HIGH", "2"))
	cases := map[string][]byte{
		"empty object": []byte(`{}`), "wrong schema": bytes.Replace(good, []byte(`"SchemaVersion":2`), []byte(`"SchemaVersion":3`), 1), "wrong artifact": bytes.Replace(good, []byte(`"container_image"`), []byte(`"filesystem"`), 1),
		"duplicate root":      bytes.Replace(good, []byte(`"SchemaVersion":2`), []byte(`"SchemaVersion":2,"SchemaVersion":2`), 1),
		"duplicate nested":    bytes.Replace(good, []byte(`"Severity":"HIGH"`), []byte(`"Severity":"HIGH","Severity":"LOW"`), 1),
		"duplicate unrelated": bytes.Replace(good, []byte(`"Metadata":{`), []byte(`"Metadata":{"Extra":{"a":1,"a":2},`), 1),
		"truncated":           good[:len(good)-2], "trailing document": append(bytes.Clone(good), []byte(` {}`)...), "null results": bytes.Replace(good, []byte(`"Results":[`), []byte(`"Results":null,"Other":[`), 1),
		"null result": scanReport(t, nil), "null vulnerabilities": scanReport(t), "wrong record type": bytes.Replace(good, []byte(`"InstalledVersion":"1"`), []byte(`"InstalledVersion":1`), 1),
		"unsafe record": bytes.Replace(good, []byte(`"PkgName":"lib"`), []byte(`"PkgName":"lib\nSENTINEL_SECRET"`), 1),
		"invalid utf8":  bytes.Replace(good, []byte(`"PkgName":"lib"`), append([]byte(`"PkgName":"`), 255, '"'), 1),
	}
	for _, key := range []string{"SchemaVersion", "ArtifactType", "Metadata", "ImageID", "Results", "Target", "Class", "Vulnerabilities", "Severity", "VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion"} {
		cases["case alias/"+key] = bytes.Replace(good, []byte(`"`+key+`"`), []byte(`"`+strings.ToLower(key)+`"`), 1)
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			previous := []Finding{{Advisory: "CVE-previous", Package: "lib", Installed: "0", Severity: "CRITICAL"}}
			retained := previous
			state := Succeeded
			findings, err := ParseImage(data, imageID(1))
			if err != nil {
				state = Failed
			} else {
				retained = findings
			}
			if state != Failed {
				t.Fatalf("malformed report reached caller success: %+v", findings)
			}
			if findings != nil || !reflect.DeepEqual(retained, previous) {
				t.Fatal("failed parse returned findings or cleared caller's prior assessment")
			}
			if strings.Contains(err.Error(), "SENTINEL_SECRET") {
				t.Fatal("parser error exposed raw input")
			}
		})
	}
	t.Run("byte bound", func(t *testing.T) {
		exact := append(bytes.Clone(good), bytes.Repeat([]byte(" "), 32*1024*1024-len(good))...)
		if _, err := ParseImage(exact, imageID(1)); err != nil {
			t.Fatal(err)
		}
		if got, err := ParseImage(append(exact, ' '), imageID(1)); err == nil || got != nil {
			t.Fatal("accepted stdout beyond 32 MiB")
		}
	})

	t.Run("record bound", func(t *testing.T) {
		records := make([]map[string]any, 16385)
		for n := range records {
			records[n] = scanRecord("HIGH", "2")
			records[n]["PkgName"] = fmt.Sprintf("lib%d", n)
		}
		if got, err := ParseImage(scanReport(t, records[:16384]...), imageID(1)); err != nil || len(got) != 16384 {
			t.Fatalf("exact record bound = %d, %v", len(got), err)
		}
		if got, err := ParseImage(scanReport(t, records...), imageID(1)); err == nil || got != nil {
			t.Fatal("accepted more than 16384 actionable findings")
		}
	})
	t.Run("unrelated fields", func(t *testing.T) {
		data := bytes.Replace(good, []byte(`"SchemaVersion":2`), []byte(`"SchemaVersion":2,"Description":"SENTINEL_SECRET","Unrelated":{"ok":true}`), 1)
		got, err := ParseImage(data, imageID(1))
		if err != nil || len(got) != 1 || strings.Contains(string(encoded(t, got)), "SENTINEL_SECRET") {
			t.Fatalf("unrelated fields = %+v, %v", got, err)
		}
	})
}
func TestFindingDetailIsBoundedAndSafe(t *testing.T) {
	a := scanRecord("HIGH", "3, 2")
	a["VulnerabilityID"] = "GHSA-z"
	b := scanRecord("CRITICAL", "4")
	b["VulnerabilityID"] = "GHSA-z"
	got, err := ParseImage(scanReport(t, a, b), imageID(1))
	want := []Finding{{Advisory: "GHSA-z", Package: "lib", Installed: "1", Fixed: "2, 3, 4", Severity: "CRITICAL"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("deduplicated findings = %+v, %v; want %+v", got, err, want)
	}

	overflowA := scanRecord("HIGH", strings.Repeat("a", 128))
	overflowB := scanRecord("HIGH", strings.Repeat("b", 128))
	if got, err := ParseImage(scanReport(t, overflowA, overflowB), imageID(1)); err == nil || got != nil {
		t.Fatal("accepted combined fixes exceeding 256 bytes")
	}
	high := Affected{ImageID: imageID(1), Finding: Finding{Advisory: "A-HIGH", Package: "lib", Installed: "1", Fixed: "3", Severity: "HIGH"}, Servers: []string{"beta"}}
	critical := Affected{ImageID: imageID(2), Finding: Finding{Advisory: "Z-CRITICAL", Package: "core", Installed: "1", Fixed: "2", Severity: "CRITICAL"}, Servers: []string{"beta", "alpha"}}
	duplicate := critical
	duplicate.Servers = []string{"gamma", "alpha"}
	duplicate.Finding.Fixed = "4"
	equal := critical
	equal.Servers = []string{"delta", "alpha"}
	detail := Detail([]Affected{high, critical, duplicate, equal}, true)
	if !strings.HasPrefix(detail, "2 critical, 1 high") || !strings.Contains(detail, "coverage incomplete") {
		t.Fatalf("missing counts or coverage: %q", detail)
	}
	if !strings.Contains(detail, "Z-CRITICAL") || strings.Index(detail, "Z-CRITICAL") > strings.Index(detail, "A-HIGH") {
		t.Fatalf("critical is not the first sample: %q", detail)
	}
	if strings.Count(detail, "Z-CRITICAL") != 2 || !strings.Contains(detail, "(fix 2) [alpha, beta, delta]") || !strings.Contains(detail, "(fix 4) [alpha, gamma]") {
		t.Fatalf("missing distinct fixes or deduplicated servers: %q", detail)
	}
	if detail != Detail([]Affected{equal, duplicate, critical, high}, true) {
		t.Fatal("detail depends on input order")
	}
	many := []Affected{}
	for n := 0; n < 4; n++ {
		f := high
		f.Finding.Advisory = "CVE-2026-" + string(rune('a'+n))
		many = append(many, f)
	}
	if got := Detail(many, false); strings.Contains(got, "CVE-2026-d") || !strings.HasPrefix(got, "0 critical, 4 high") {
		t.Errorf("sample bound or count: %q", got)
	}
	long := critical
	long.Finding.Package = strings.Repeat("界", 85)
	long.Finding.Installed = strings.Repeat("i", 128)
	long.Finding.Fixed = strings.Repeat("f", 256)
	long.Finding.Advisory = strings.Repeat("A", 128)
	output := Detail([]Affected{long}, false)
	if len(output) > 512 || !utf8.ValidString(output) {
		t.Fatalf("unsafe detail: %d bytes, valid UTF-8=%v", len(output), utf8.ValidString(output))
	}
	for n := 1; n <= 3; n++ {
		boundary := long
		boundary.Finding.Package = strings.Repeat("p", 256)
		boundary.Finding.Installed = strings.Repeat("i", n)
		boundary.Finding.Fixed = strings.Repeat("界", 85)
		text := Detail([]Affected{boundary}, false)
		if len(text) > 512 || !utf8.ValidString(text) {
			t.Errorf("detail cut a rune at alignment %d: %q", n, text)
		}
	}
	for _, field := range []string{"package", "server"} {
		dirty := critical
		dirty.Servers = []string{"alpha"}
		if field == "package" {
			dirty.Finding.Package = "\x1bSENTINEL_SECRET"
		} else {
			dirty.Servers = []string{"\nSENTINEL_SECRET"}
		}
		if got := Detail([]Affected{dirty}, false); strings.Contains(got, "SENTINEL_SECRET") || strings.ContainsAny(got, "\r\n\x1b") || !strings.Contains(got, "incomplete") {
			t.Errorf("unsafe %s detail: %q", field, got)
		}
	}
	if got := Detail(nil, false); got != "0 critical, 0 high" {
		t.Errorf("clean detail = %q", got)
	}
}

func scanWithResults(t *testing.T, results string) []byte {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal(scanReport(t, scanRecord("HIGH", "2")), &root); err != nil {
		t.Fatal(err)
	}
	root["Results"] = json.RawMessage(results)
	data := encoded(t, root)
	if len(data) > MaxStdoutBytes || !json.Valid(data) || !bytes.Contains(data, []byte(imageID(1))) {
		t.Fatal("scanner fixture must fit the byte limit and retain valid JSON and image identity")
	}
	return data
}

func scanResult(records string) string {
	return `{"Target":"alpine","Class":"os-pkgs","Vulnerabilities":` + records + `}`
}

func TestParseImageCountsRawVulnerabilities(t *testing.T) {
	for _, tc := range []struct {
		severity, fixed string
		want            int
	}{{"HIGH", "2", 1}, {"LOW", "", 0}, {"HIGH", "", 0}} {
		record := string(encoded(t, scanRecord(tc.severity, tc.fixed)))
		for _, split := range []bool{false, true} {
			for _, count := range []int{MaxFindings, MaxFindings + 1} {
				t.Run(fmt.Sprintf("%s/fix=%s/split=%t/count=%d", tc.severity, tc.fixed, split, count), func(t *testing.T) {
					first := count
					if split {
						first = count / 2
					}
					results := "[" + scanResult(jsonArray(record, first))
					if split {
						results += "," + scanResult(jsonArray(record, count-first))
					}
					data := scanWithResults(t, results+"]")
					if bytes.Count(data, []byte(`"VulnerabilityID"`)) != count {
						t.Fatal("fixture does not contain the intended raw vulnerability count")
					}
					got, err := ParseImage(data, imageID(1))
					if count > MaxFindings {
						if !errors.Is(err, errImageReport) || got != nil {
							t.Fatalf("overflow returned %d findings, %v; want nil and %v", len(got), err, errImageReport)
						}
						return
					}
					if err != nil || got == nil || len(got) != tc.want {
						t.Fatalf("at the limit: %+v, %v; want %d findings", got, err, tc.want)
					}
				})
			}
		}
	}
}

// The unchanged parser allocated 17.9 MB staging Results. Keep this ceiling
// separate from the vulnerability limit so either staging regression is caught.
const resultAllocationCeiling = 8 << 20

func TestParseImageStreamsResults(t *testing.T) {
	const empty = `{"Target":"alpine","Class":"os-pkgs"}`
	record := string(encoded(t, scanRecord("HIGH", "2")))
	valid := scanWithResults(t, "["+strings.Repeat(empty+",", MaxFindings)+scanResult("["+record+"]")+"]")
	got, err := ParseImage(valid, imageID(1))
	if err != nil || len(got) != 1 || got[0].Advisory != "GHSA-1234-abcd-5678" {
		t.Fatalf("finding in the final result: %+v, %v", got, err)
	}
	const count = 131072
	data := scanWithResults(t, "[null,"+strings.Repeat("{},", count-2)+"{}]")
	if bytes.Count(data, []byte("null")) != 1 || bytes.Count(data, []byte("{}")) != count-1 {
		t.Fatal("fixture must have one malformed result followed by tiny results")
	}
	allocated := allocatedBytes(t, func() { got, err = ParseImage(data, imageID(1)) })
	t.Logf("bytes=%d results=%d allocated=%d ceiling=%d", len(data), count, allocated, resultAllocationCeiling)
	if !errors.Is(err, errImageReport) || got != nil {
		t.Fatalf("malformed first result: %+v, %v", got, err)
	}
	if allocated > resultAllocationCeiling {
		t.Errorf("allocated %d bytes before refusing the first result; ceiling %d", allocated, resultAllocationCeiling)
	}
}

// This ceiling must catch vulnerability staging even when Results stays streamed.
const vulnerabilityAllocationCeiling = 4 << 20

func TestParseImageBoundsVulnerabilityAllocation(t *testing.T) {
	const count = 131072
	data := scanWithResults(t, "["+scanResult(jsonArray("null", count))+"]")
	if bytes.Count(data, []byte("null")) != count || bytes.Count(data, []byte(`"Class":"os-pkgs"`)) != 1 {
		t.Fatal("fixture must contain one valid result with the intended vulnerability count")
	}
	if _, err := ParseImage(scanReport(t, scanRecord("HIGH", "2")), imageID(1)); err != nil {
		t.Fatalf("warm valid decode: %v", err)
	}
	var got []Finding
	var err error
	allocated := allocatedBytes(t, func() { got, err = ParseImage(data, imageID(1)) })
	t.Logf("bytes=%d vulnerabilities=%d allocated=%d ceiling=%d", len(data), count, allocated, vulnerabilityAllocationCeiling)
	if !errors.Is(err, errImageReport) || got != nil {
		t.Fatalf("excess vulnerability records: %+v, %v", got, err)
	}
	if allocated > vulnerabilityAllocationCeiling {
		t.Errorf("allocated %d bytes refusing vulnerabilities; ceiling %d", allocated, vulnerabilityAllocationCeiling)
	}
}

func TestParseImageLimitsOnlyScannerRecords(t *testing.T) {
	record := string(encoded(t, scanRecord("HIGH", "2")))
	good := scanWithResults(t, "["+scanResult("["+record+"]")+"]")
	var root map[string]json.RawMessage
	if err := json.Unmarshal(good, &root); err != nil {
		t.Fatal(err)
	}
	root["Vulnerabilities"] = json.RawMessage(jsonArray("null", MaxFindings+1))
	root["Other"] = json.RawMessage(`{"Results":[{"Vulnerabilities":` + jsonArray("null", MaxFindings+1) + `}]}`)
	unrelated := encoded(t, root)
	delete(root, "Results")
	missing := encoded(t, root)
	escapeKeys := func(data []byte) []byte {
		data = bytes.ReplaceAll(data, []byte(`"Results"`), []byte(`"\u0052esults"`))
		return bytes.ReplaceAll(data, []byte(`"Vulnerabilities"`), []byte(`"\u0056ulnerabilities"`))
	}
	const empty = `{"Target":"alpine","Class":"os-pkgs"}`
	for _, tc := range []struct {
		name string
		data []byte
		want int
	}{
		{"unrelated arrays", unrelated, 1},
		{"missing results", missing, 0},
		{"empty results", scanWithResults(t, "[]"), 0},
		{"missing vulnerabilities", scanWithResults(t, "["+empty+"]"), 0},
		{"empty vulnerabilities", scanWithResults(t, "["+scanResult("[]")+"]"), 0},
		{"many empty results", scanWithResults(t, jsonArray(empty, MaxImages+1)), 0},
		{"escaped at limit", escapeKeys(scanWithResults(t, "["+scanResult(jsonArray(record, MaxFindings))+"]")), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseImage(tc.data, imageID(1))
			if err != nil || got == nil || len(got) != tc.want {
				t.Fatalf("scanner metadata and array control: %d findings, %v; want %d", len(got), err, tc.want)
			}
		})
	}
	over := escapeKeys(scanWithResults(t, "["+scanResult(jsonArray(record, MaxFindings+1))+"]"))
	if got, err := ParseImage(over, imageID(1)); !errors.Is(err, errImageReport) || got != nil {
		t.Fatalf("escaped overflow: %d findings, %v; want nil and %v", len(got), err, errImageReport)
	}
}

func TestDetailDeduplicatesAcrossImageIDs(t *testing.T) {
	f := Finding{Advisory: "CVE-2026-1601", Package: "lib", Installed: "1", Fixed: "2, 3", Severity: "CRITICAL"}
	rows := []Affected{{ImageID: imageID(1), Finding: f, Servers: []string{"beta", "alpha"}}, {ImageID: imageID(2), Finding: f, Servers: []string{"gamma", "beta"}}, {ImageID: imageID(3), Finding: f, Servers: []string{"alpha"}}}
	rows[1].Finding.Fixed = "3,2"
	before := encoded(t, rows)
	got := Detail(rows, false)
	if !strings.HasPrefix(got, "1 critical, 0 high") || strings.Count(got, f.Advisory) != 1 || !strings.Contains(got, "[alpha, beta, gamma]") {
		t.Fatalf("cross-image finding counted or sampled repeatedly: %q", got)
	}
	slices.Reverse(rows)
	if reversed := Detail(rows, false); reversed != got {
		t.Fatalf("reversed detail = %q, want %q", reversed, got)
	}
	slices.Reverse(rows)
	if !bytes.Equal(before, encoded(t, rows)) {
		t.Fatal("detail mutated source findings or server slices")
	}
}

func TestDetailKeepsDifferentFindingVersionsSeparate(t *testing.T) {
	base := Finding{Advisory: "CVE-A", Package: "lib", Installed: "1", Fixed: "2", Severity: "CRITICAL"}
	for _, tc := range []struct {
		name          string
		changed       Finding
		first, second string
	}{
		{"advisory", Finding{Advisory: "CVE-B", Package: "lib", Installed: "1", Fixed: "2", Severity: "CRITICAL"}, "CVE-A lib 1 (fix 2)", "CVE-B lib 1 (fix 2)"},
		{"package", Finding{Advisory: "CVE-A", Package: "zlib", Installed: "1", Fixed: "2", Severity: "CRITICAL"}, "CVE-A lib 1 (fix 2)", "CVE-A zlib 1 (fix 2)"},
		{"installed", Finding{Advisory: "CVE-A", Package: "lib", Installed: "2", Fixed: "2", Severity: "CRITICAL"}, "CVE-A lib 1 (fix 2)", "CVE-A lib 2 (fix 2)"},
		{"fixed", Finding{Advisory: "CVE-A", Package: "lib", Installed: "1", Fixed: "3", Severity: "CRITICAL"}, "CVE-A lib 1 (fix 2)", "CVE-A lib 1 (fix 3)"},
		{"no fix", Finding{Advisory: "CVE-A", Package: "lib", Installed: "1", Severity: "CRITICAL"}, "CVE-A lib 1 (no fix)", "CVE-A lib 1 (fix 2)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := []Affected{{ImageID: imageID(1), Finding: base, Servers: []string{"alpha"}}, {ImageID: imageID(1), Finding: tc.changed, Servers: []string{"beta"}}}
			got := Detail(rows, false)
			if !strings.HasPrefix(got, "2 critical, 0 high") || !strings.Contains(got, tc.first) || !strings.Contains(got, tc.second) || strings.Index(got, tc.first) > strings.Index(got, tc.second) {
				t.Fatalf("distinct %s findings lost or misordered: %q", tc.name, got)
			}
			slices.Reverse(rows)
			if reversed := Detail(rows, false); reversed != got {
				t.Fatalf("%s order changed detail: %q != %q", tc.name, reversed, got)
			}
		})
	}
}

func TestDetailEqualFindingUsesHighestSeverity(t *testing.T) {
	f := Finding{Advisory: "CVE-2026-1602", Package: "lib", Installed: "1", Fixed: "2", Severity: "HIGH"}
	rows := []Affected{{ImageID: imageID(1), Finding: f, Servers: []string{"alpha"}}, {ImageID: imageID(2), Finding: f, Servers: []string{"beta"}}}
	rows[1].Finding.Severity = "CRITICAL"
	got := Detail(rows, false)
	if !strings.HasPrefix(got, "1 critical, 0 high") || strings.Count(got, f.Advisory) != 1 || !strings.Contains(got, "[alpha, beta]") {
		t.Fatalf("equal finding did not keep highest severity: %q", got)
	}
	slices.Reverse(rows)
	if reversed := Detail(rows, false); reversed != got {
		t.Fatalf("highest severity depends on arrival order: %q != %q", reversed, got)
	}
}
