package manifest

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestReadinessReferenceNamesItsRelease(t *testing.T) {
	const path = "apps.<name>.roles.<role>.readiness"
	key, ok := keyAt(path)
	if !ok {
		t.Fatalf("Keys lacks %s", path)
	}
	want := "Not in a release yet: min_version can name the release that ships it once it is out."
	if key.Since != "unreleased" {
		want = fmt.Sprintf("Needs %s or later: set min_version to at least %s.", key.Since, key.Since)
	}
	_, tail, _ := strings.Cut(ReferenceMarkdown(), "| `readiness` |")
	row, _, _ := strings.Cut(tail, "\n")
	if !strings.Contains(strings.ReplaceAll(row, "`", ""), want) {
		t.Errorf("readiness reference row lacks %q", want)
	}
	docs, err := ReferenceText("roles")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, _ = strings.Cut(docs, "\n  readiness ")
	entry, _, _ := strings.Cut(tail, "\n  readiness.")
	if !strings.Contains(strings.Join(strings.Fields(entry), " "), want) {
		t.Errorf("kedgr docs roles readiness entry lacks %q", want)
	}
	node := at(t, schemaOf(t, false), "apps", "*", "roles", "*", "readiness")
	description, _ := node["description"].(string)
	if !strings.Contains(description, want) {
		t.Errorf("readiness schema description lacks %q", want)
	}
}

func TestReferenceNamesPublishedRelease(t *testing.T) {
	reference := ReferenceMarkdown()
	for key, release := range map[string]string{"secrets": "0.4.0", "depends_on": "0.2.0", "health.uptime": "0.9.0"} {
		_, tail, _ := strings.Cut(reference, "| `"+key+"` |")
		row, _, _ := strings.Cut(tail, "\n")
		want := fmt.Sprintf("Needs %s or later: set min_version to at least %s.", release, release)
		if !strings.Contains(strings.ReplaceAll(row, "`", ""), want) {
			t.Errorf("%s reference row lacks %q", key, want)
		}
	}
	_, tail, found := strings.Cut(reference, "| `project` |")
	row, _, _ := strings.Cut(tail, "\n")
	if !found || strings.Contains(row, "min_version") {
		t.Errorf("project should have a reference row without a release clause, got %q", row)
	}
}

func TestReferenceTextOfOneSection(t *testing.T) {
	got, err := ReferenceText("backups")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"retention.keep", "volume", "destination", "before"} {
		if !strings.Contains(got, want) {
			t.Errorf("the backups reference does not mention %s:\n%s", want, got)
		}
	}
	for _, other := range []string{"access_key_secret", "bot_token_secret", "deploy_timeout", "otlp_endpoint", "expect_status"} {
		if strings.Contains(got, other) {
			t.Errorf("the backups reference holds %s, a key of another section", other)
		}
	}
	if strings.Contains(got, "`") || strings.Contains(got, "| ---") {
		t.Errorf("the terminal reference holds Markdown:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if len(line) > 110 {
			t.Errorf("line of %d characters: %q", len(line), line)
		}
	}
	t.Run("apps", func(t *testing.T) {
		got, err := ReferenceText("apps")
		if err != nil {
			t.Fatal(err)
		}
		for key, phrases := range map[string][]string{
			"deploy_timeout": {"120s", "another replica of the new version to become healthy", "each increase in healthy replicas", "each verified role starts a fresh window"},
			"drain_timeout":  {"30s", "once kedgr confirms the new replicas are healthy", "plus 15 seconds", "swarm to complete the update", "old tasks to drain"},
		} {
			t.Run(key, func(t *testing.T) {
				_, tail, found := strings.Cut(got, "\n  deploy."+key+" ")
				if !found {
					t.Fatalf("apps reference lacks deploy.%s", key)
				}
				entry, _, _ := strings.Cut(tail, "\n  deploy.") // Both timeout entries precede another deploy key.
				entry = strings.Join(strings.Fields(entry), " ")
				for _, phrase := range phrases {
					if !strings.Contains(strings.ToLower(entry), phrase) {
						t.Errorf("deploy.%s entry %q lacks %q", key, entry, phrase)
					}
				}
			})
		}
	})
}

func TestReferenceTextOfEverything(t *testing.T) {
	got, err := ReferenceText("")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range Keys {
		var section Section
		for _, s := range Sections {
			if s.Name == k.Section {
				section = s
			}
		}
		if rel := strings.TrimPrefix(k.Path, section.Prefix); !strings.Contains(got, rel) {
			t.Errorf("the reference does not show %s", k.Path)
		}
	}
	for _, s := range Sections {
		if !strings.Contains(got, s.Title) {
			t.Errorf("the reference does not show the section %q", s.Title)
		}
	}
}

func TestReferenceTextOfAnUnknownSectionListsTheSections(t *testing.T) {
	_, err := ReferenceText("nope")
	if err == nil {
		t.Fatal("an unknown section is accepted")
	}
	if !strings.Contains(err.Error(), `unknown section or key "nope"`) {
		t.Errorf("error %q lacks the unknown-section wording", err)
	}
	for _, s := range Sections {
		if !strings.Contains(err.Error(), s.Name) {
			t.Errorf("the error %q does not list the section %s", err, s.Name)
		}
	}
}

func TestReferenceMarkdownTables(t *testing.T) {
	got := ReferenceMarkdown()
	for _, s := range Sections {
		if !strings.Contains(got, "#### ") || !strings.Contains(got, s.Title) {
			t.Errorf("no heading for the section %q", s.Title)
		}
	}
	if !strings.Contains(got, "| Key | Type | Default | Meaning |") || !strings.Contains(got, "| Key | Applies to | Type | Default | Meaning |") {
		t.Errorf("no table header:\n%s", got)
	}
	cols := 0
	for _, line := range strings.Split(got, "\n") {
		if !strings.HasPrefix(line, "|") {
			cols = 0
			continue
		}
		// A cell may hold a pipe as "\|". Every other pipe ends a cell.
		n := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|")
		if cols == 0 {
			cols = n
		}
		if n != cols {
			t.Errorf("a row has %d pipes where its table's header has %d: %s", n, cols, line)
		}
	}
	if strings.HasSuffix(got, "\n\n") || !strings.HasSuffix(got, "\n") {
		t.Errorf("the reference ends with %q", got[max(0, len(got)-5):])
	}
	if strings.Contains(got, "\r") {
		t.Error("the Markdown holds a carriage return")
	}
}

func TestSectionNames(t *testing.T) {
	names := SectionNames()
	for _, want := range []string{"top", "apps", "backups"} {
		if !slices.Contains(names, want) {
			t.Errorf("%v does not name %s", names, want)
		}
	}
}

func TestUpdateGuideReplacesOnlyTheBlock(t *testing.T) {
	doc := "intro\n" + GuideBegin + "\nSTALE-BLOCK\n" + GuideEnd + "\noutro\n"
	got, err := UpdateGuide(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "intro\n"+GuideBegin+"\n") || !strings.HasSuffix(got, GuideEnd+"\noutro\n") {
		t.Errorf("the text around the block changed:\n%s", got)
	}
	if strings.Contains(got, "STALE-BLOCK") || !strings.Contains(got, ReferenceMarkdown()) {
		t.Errorf("the block is not the reference:\n%s", got)
	}
	again, err := UpdateGuide(got)
	if err != nil || again != got {
		t.Errorf("a second update changed the text (err %v)", err)
	}
	crlf, err := UpdateGuide(strings.ReplaceAll(doc, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ReplaceAll(crlf, "\r\n", ""), "\n") || !strings.Contains(crlf, "\r\n") {
		t.Error("an update of a document with CRLF line endings does not keep them")
	}
	if strings.ReplaceAll(crlf, "\r\n", "\n") != got {
		t.Error("an update of a document with CRLF line endings differs from one with LF, apart from the line endings")
	}
}

func TestUpdateGuideNeedsBothMarkers(t *testing.T) {
	for name, doc := range map[string]string{
		"none":        "text\n",
		"no end":      GuideBegin + "\n",
		"no begin":    GuideEnd + "\n",
		"wrong order": GuideEnd + "\n" + GuideBegin + "\n",
	} {
		if _, err := UpdateGuide(doc); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestUserGuideReferenceIsCurrent keeps the reference of the user guide in step with Keys. The guide has CRLF line endings
// in a Windows checkout, which the comparison ignores.
func TestUserGuideReferenceIsCurrent(t *testing.T) {
	raw, err := os.ReadFile("../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, key := range Keys {
		if !strings.HasPrefix(key.Path, "ingress.cloudflare.access") && key.Path != "apps.<name>.roles.<role>.access" && key.Path != "apps.<name>.hostnames[].access" {
			continue
		}
		if key.Since != "3.2.0-rc.2" {
			t.Errorf("%s Since = %q, want 3.2.0-rc.2", key.Path, key.Since)
		}
		if !strings.Contains(doc, key.Description) {
			t.Errorf("guide lacks the registry description for %s", key.Path)
		}
	}
	want, err := UpdateGuide(doc)
	if err != nil {
		t.Fatal(err)
	}
	if want != doc {
		t.Error("the manifest reference in docs/user-guide.md is stale: run go generate ./internal/manifest")
	}
}

func TestAccessReferenceExamples(t *testing.T) {
	raw, err := os.ReadFile("../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, name := range []string{"image", "compose"} {
		t.Run(name, func(t *testing.T) {
			_, tail, found := strings.Cut(doc, "<!-- access-example: "+name+" -->\n```yaml\n")
			if !found {
				t.Fatal("missing documented Access example")
			}
			example, _, found := strings.Cut(tail, "\n```")
			if !found {
				t.Fatal("unclosed Access example")
			}
			dir := writeFiles(t, map[string]string{"kedgr.yml": example})
			m, err := Load(dir, "test")
			if err != nil {
				t.Fatal(err)
			}
			if name == "image" && (m.Apps["app"].Roles["web"].Access == nil || *m.Apps["app"].Roles["web"].Access != "family") {
				t.Fatal("image example must protect its role")
			}
			if name == "compose" && (len(m.Apps["app"].Hostnames) != 2 || (m.Apps["app"].Hostnames[0].Access == nil || *m.Apps["app"].Hostnames[0].Access != "family") || m.Apps["app"].Hostnames[1].Access != nil) {
				t.Fatal("Compose example must include protected and public hostnames")
			}
		})
	}
}

func TestIngressReferenceExplainsComposeHostnames(t *testing.T) {
	ingress, err := ReferenceText("ingress")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"apps.<name>.roles.<role>.hostnames", "apps.<name>.hostnames", "hostname", "service", "port"} {
		if !strings.Contains(ingress, want) {
			t.Errorf("docs ingress lacks %s", want)
		}
	}
	apps, err := ReferenceText("apps")
	if err != nil {
		t.Fatal(err)
	}
	const since = "3.2.0-rc.1"
	for _, suffix := range []string{"", "[].hostname", "[].service", "[].port"} {
		path := "apps.<name>.hostnames" + suffix
		k, ok := keyAt(path)
		if !ok {
			t.Errorf("%s missing: %+v", path, k)
			continue
		}
		if k.Since != since {
			t.Errorf("%s Since = %q, want %q", path, k.Since, since)
		}
		if !strings.Contains(apps, "hostnames"+suffix) {
			t.Errorf("docs apps lacks hostnames%s", suffix)
		}
	}
	if !strings.Contains(apps, "Needs 3.2.0-rc.1 or later") {
		t.Error("docs apps lacks Needs 3.2.0-rc.1 or later for compose hostnames")
	}
}
