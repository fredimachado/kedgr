package manifest

import (
	"strings"
	"testing"
)

func TestKeyText(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		query   string
		want    []string
		wantErr string
	}{
		{
			name:  "top-level",
			query: "project",
			want:  []string{"project", "Type", "name", "Required", "The project's name"},
		},
		{
			name:  "nested",
			query: "apps.web.roles.api.replicas",
			want: []string{
				"apps.<name>.roles.<role>.replicas",
				"Type", "integer",
				"Default", "1",
				"The number of replicas, at least 1",
			},
		},
		{
			name:  "list bare",
			query: "apps.web.hostnames.port",
			want:  []string{"apps.<name>.hostnames.port", "Type", "integer", "Required"},
		},
		{
			name:  "list brackets",
			query: "apps.web.hostnames[].port",
			want:  []string{"apps.<name>.hostnames.port", "integer"},
		},
		{
			name:  "list index",
			query: "apps.web.hostnames[0].port",
			want:  []string{"apps.<name>.hostnames.port", "integer"},
		},
		{
			name:  "literal next to placeholder",
			query: "apps.<name>.image",
			want:  []string{"apps.<name>.image", "Type", "string", "Required", "Applies", "image"},
		},
		{
			name:  "parent with children",
			query: "apps.web.roles.api.health",
			want: []string{
				"apps.<name>.roles.<role>.health",
				"Type", "map",
				"test", "list",
				"uptime", "duration",
				"interval", "duration",
			},
		},
		{
			name:    "unknown with suggestions",
			query:   "nope.replicas",
			wantErr: `unknown section or key "nope.replicas"`,
			want:    []string{"did you mean", "apps.NAME.roles.ROLE.replicas"},
		},
		{
			name:    "unknown without suggestions",
			query:   "nope",
			wantErr: `unknown section or key "nope"`,
			want:    []string{"the sections are", "apps", "roles", "ingress"},
		},
		{
			name:  "role placement only",
			query: "apps.web.roles.api.placement",
			want:  []string{"apps.<name>.roles.<role>.placement", "Type", "map"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := KeyText(tc.query)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("accepted %q:\n%s", tc.query, got)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error %q lacks %q", err, tc.wantErr)
				}
				for _, w := range tc.want {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error %q lacks %q", err, w)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("KeyText(%q): %v", tc.query, err)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("KeyText(%q) lacks %q:\n%s", tc.query, w, got)
				}
			}
		})
	}
}

func TestKeyTextBracketHostAndBadListIndex(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"[2001:db8::1]", "[::ffff:10.0.0.1]"} {
		q := "registries." + host + ".username"
		got, err := KeyText(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if !strings.HasPrefix(got, "registries.<host>.username\n") {
			t.Fatalf("%s: want username key title, got:\n%s", q, got)
		}
		if !strings.Contains(got, "Type      string") {
			t.Fatalf("%s lacks type:\n%s", q, got)
		}
	}
	if _, err := KeyText("apps.web.hostnames[foo].port"); err == nil {
		t.Fatal(`apps.web.hostnames[foo].port must be refused`)
	}
}

func TestKeyTextPlaceholderLeafChildren(t *testing.T) {
	t.Parallel()
	got, err := KeyText("apps.web.env.plain")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "<VAR>") || !strings.Contains(got, "string") {
		t.Fatalf("env.plain should list <VAR> string:\n%s", got)
	}
	got, err = KeyText("aliases")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "<alias>") || !strings.Contains(got, "string") {
		t.Fatalf("aliases should list <alias> string:\n%s", got)
	}
}

func queryForKey(path string) string {
	parts := strings.Split(path, ".")
	for i, p := range parts {
		if strings.HasSuffix(p, "[]") {
			parts[i] = strings.TrimSuffix(p, "[]")
			continue
		}
		if i := strings.LastIndexByte(p, '['); i >= 0 && strings.HasSuffix(p, "]") {
			inner := p[i+1 : len(p)-1]
			digits := true
			for _, r := range inner {
				if r < '0' || r > '9' {
					digits = false
					break
				}
			}
			if digits {
				parts[i] = p[:i]
			}
		}
		if len(parts[i]) >= 2 && parts[i][0] == '<' && parts[i][len(parts[i])-1] == '>' {
			switch name := parts[i][1 : len(parts[i])-1]; name {
			case "host":
				parts[i] = "ghcr.io"
			case "SECRET", "VAR":
				parts[i] = name
			default:
				parts[i] = strings.ToLower(name)
			}
		}
	}
	return strings.Join(parts, ".")
}

func walkDocsNodes(n *docsNode, fn func(*docsNode)) {
	if n.path != "" {
		fn(n)
	}
	for _, c := range n.children {
		walkDocsNodes(c, fn)
	}
}

func TestKeyTextDerivedFromKeys(t *testing.T) {
	t.Parallel()
	for _, k := range Keys {
		nodePath := strings.Join(normalizeDocsPath(k.Path), ".")
		got, err := KeyText(queryForKey(k.Path))
		if err != nil {
			t.Errorf("%s: %v", k.Path, err)
			continue
		}
		if !strings.HasPrefix(got, nodePath+"\n") {
			t.Errorf("%s: title want %q, got:\n%s", k.Path, nodePath, got)
		}
		if !strings.Contains(got, "Type      "+k.Type) {
			t.Errorf("%s: type %q missing in:\n%s", k.Path, k.Type, got)
		}
		node := docsTree().find(normalizeDocsPath(k.Path))
		if node == nil || node.key == nil {
			t.Errorf("%s: tree find missed the key", k.Path)
			continue
		}
		parentPath := ""
		if i := strings.LastIndexByte(nodePath, '.'); i >= 0 {
			parentPath = nodePath[:i]
		}
		if parentPath == "" {
			continue
		}
		parent := docsTree().find(normalizeDocsPath(parentPath))
		if parent == nil {
			continue
		}
		entries := parent.childEntries()
		childName := node.name
		if isPlaceholder(parent.name) {
			continue
		}
		if ph := findPlaceholderParentSeg(parent, node); ph != "" {
			childName = ph + "." + node.name
		}
		found := false
		for _, e := range entries {
			if e.name == childName {
				found = true
				if e.typ != k.Type {
					t.Errorf("%s under %s: Keys type %q want %q", k.Path, parentPath, e.typ, k.Type)
				}
			}
		}
		if !found && !isPlaceholder(node.name) && !strings.Contains(childName, ".") {
			t.Errorf("%s missing from parent %s Keys %v", childName, parentPath, entries)
		}
	}
}

func findPlaceholderParentSeg(parent, node *docsNode) string {
	for _, c := range parent.children {
		if !isPlaceholder(c.name) || len(c.children) == 0 {
			continue
		}
		for _, gc := range c.children {
			if gc == node {
				return c.name
			}
		}
	}
	return ""
}

func TestDocsNodeChildrenMatchKeys(t *testing.T) {
	t.Parallel()
	walkDocsNodes(docsTree(), func(node *docsNode) {
		want := map[string]string{}
		for _, c := range node.children {
			if isPlaceholder(c.name) && len(c.children) > 0 {
				for _, gc := range c.children {
					want[c.name+"."+gc.name] = nodeType(gc)
				}
				continue
			}
			want[c.name] = nodeType(c)
		}
		got := map[string]string{}
		for _, e := range node.childEntries() {
			got[e.name] = e.typ
		}
		if len(got) != len(want) {
			t.Errorf("%s: Keys got %v want %v", node.path, got, want)
			return
		}
		for name, typ := range want {
			if got[name] != typ {
				t.Errorf("%s: child %s type %q want %q", node.path, name, got[name], typ)
			}
		}
	})
}

func TestKeyTextFindsEveryKeyByItsOwnPath(t *testing.T) {
	t.Parallel()
	for _, k := range Keys {
		query := queryForKey(k.Path)
		got, err := KeyText(query)
		if err != nil {
			t.Errorf("%s via %q: %v", k.Path, query, err)
			continue
		}
		title := strings.Join(normalizeDocsPath(k.Path), ".")
		if !strings.HasPrefix(got, title+"\n") {
			t.Errorf("%s via %q: output lacks title %q:\n%s", k.Path, query, title, got)
		}
	}
}

func TestReferenceTextStillPrefersASection(t *testing.T) {
	t.Parallel()
	got, err := ReferenceText("apps")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "deploy.retain") || strings.Contains(got, "Type      ") {
		t.Errorf("docs apps should stay the section reference:\n%s", got)
	}
}

func TestKeyTextRefusesEmptyParts(t *testing.T) {
	t.Parallel()
	for _, q := range []string{"", ".", "apps..kind", ".."} {
		if _, err := KeyText(q); err == nil {
			t.Errorf("%q accepted", q)
		}
	}
}
