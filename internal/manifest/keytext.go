package manifest

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

type docsNode struct {
	name     string // the path's last part, without []: a literal or a <placeholder>
	path     string // the whole path, without []
	key      *Key   // nil for a parent that is no key itself
	children []*docsNode
}

var docsTree = sync.OnceValue(buildDocsTree)

func buildDocsTree() *docsNode {
	root := &docsNode{}
	for i := range Keys {
		k := &Keys[i]
		parent := root
		for _, part := range normalizeDocsPath(k.Path) {
			var child *docsNode
			for _, c := range parent.children {
				if c.name == part {
					child = c
					break
				}
			}
			if child == nil {
				path := part
				if parent.path != "" {
					path = parent.path + "." + part
				}
				child = &docsNode{name: part, path: path}
				parent.children = append(parent.children, child)
			}
			parent = child
		}
		parent.key = k
	}
	return root
}

// find returns the node that parts name below n. A literal child wins over a placeholder.
func (n *docsNode) find(parts []string) *docsNode {
	if len(parts) == 0 {
		return n
	}
	if parts[0] == "" {
		return nil
	}
	for _, c := range n.children {
		if c.name == parts[0] {
			if m := c.find(parts[1:]); m != nil {
				return m
			}
		}
	}
	for _, c := range n.children {
		if !isPlaceholder(c.name) {
			continue
		}
		most := 1
		if n.namesHoldDots() {
			most = len(parts)
		}
		for take := 1; take <= most; take++ {
			if m := c.find(parts[take:]); m != nil {
				return m
			}
		}
	}
	return nil
}

// namesHoldDots: NamePattern matches "a.b", or none (registries).
func (n *docsNode) namesHoldDots() bool {
	if n == nil || n.key == nil || n.key.NamePattern == "" {
		return true
	}
	re, err := regexp.Compile(n.key.NamePattern)
	return err == nil && re.MatchString("a.b")
}

func nodeType(n *docsNode) string {
	if n.key != nil {
		return n.key.Type
	}
	return "map"
}

// KeyText explains one manifest key path as written in a manifest. Nodes are every
// Key.Path and parent with [] removed; a literal child wins over a placeholder.
func KeyText(query string) (string, error) {
	query = strings.TrimSpace(query)
	in := normalizeDocsPath(query)
	if len(in) == 0 || hasEmptyPart(in) {
		return "", unknownDocsQuery(query, in)
	}
	node := docsTree().find(in)
	if node == nil || node.path == "" {
		return "", unknownDocsQuery(query, in)
	}
	var b strings.Builder
	b.WriteString(node.path + "\n")
	if k := node.key; k != nil {
		b.WriteString("\n")
		b.WriteString("  Type      " + k.Type + "\n")
		if k.Required {
			b.WriteString("  Required  yes\n")
		} else {
			b.WriteString("  Default   " + plain(k.defaultText()) + "\n")
		}
		if k.Applies != "" {
			b.WriteString("  Applies   " + k.Applies + " apps\n")
		}
		b.WriteString(strings.Join(wrap(plain(k.meaning()), "  ", textWidth), "\n") + "\n")
	}
	kids := node.childEntries()
	if len(kids) == 0 {
		return b.String(), nil
	}
	w := 0
	for _, c := range kids {
		w = max(w, len(c.name))
	}
	b.WriteString("\n  Keys\n")
	for _, c := range kids {
		b.WriteString("    " + pad(c.name, w) + "  " + c.typ + "\n")
	}
	return b.String(), nil
}

func hasEmptyPart(parts []string) bool {
	for _, p := range parts {
		if p == "" {
			return true
		}
	}
	return false
}

// normalizeDocsPath splits a path and strips only a trailing [] or [digits] on a part.
func normalizeDocsPath(path string) []string {
	if path == "" {
		return nil
	}
	parts := strings.Split(path, ".")
	for i, p := range parts {
		parts[i] = stripListMarker(p)
	}
	return parts
}

func stripListMarker(part string) string {
	if strings.HasSuffix(part, "[]") {
		return part[:len(part)-2]
	}
	i := strings.LastIndexByte(part, '[')
	if i < 0 || !strings.HasSuffix(part, "]") {
		return part
	}
	inner := part[i+1 : len(part)-1]
	for _, r := range inner {
		if r < '0' || r > '9' {
			return part
		}
	}
	return part[:i]
}

func isPlaceholder(p string) bool {
	return len(p) >= 2 && p[0] == '<' && p[len(p)-1] == '>'
}

type childEntry struct{ name, typ string }

func (n *docsNode) childEntries() []childEntry {
	var kids []childEntry
	for _, c := range n.children {
		if isPlaceholder(c.name) && len(c.children) > 0 {
			for _, gc := range c.children {
				kids = append(kids, childEntry{c.name + "." + gc.name, nodeType(gc)})
			}
			continue
		}
		kids = append(kids, childEntry{c.name, nodeType(c)})
	}
	return kids
}

func unknownDocsQuery(query string, in []string) error {
	msg := fmt.Sprintf("unknown section or key %q", query)
	if tips := suggestKeys(in); len(tips) > 0 {
		return fmt.Errorf("%s; did you mean %s?", msg, strings.Join(tips, ", "))
	}
	return fmt.Errorf("%s; the sections are %s", msg, strings.Join(SectionNames(), ", "))
}

func suggestKeys(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	last, tips, seen := in[len(in)-1], []string(nil), map[string]bool{}
	for _, k := range Keys {
		parts := normalizeDocsPath(k.Path)
		if len(parts) == 0 || parts[len(parts)-1] != last {
			continue
		}
		for i, p := range parts {
			if isPlaceholder(p) {
				parts[i] = strings.ToUpper(p[1 : len(p)-1])
			}
		}
		tip := strings.Join(parts, ".")
		if !seen[tip] {
			seen[tip] = true
			tips = append(tips, tip)
		}
		if len(tips) == 5 {
			break
		}
	}
	return tips
}
