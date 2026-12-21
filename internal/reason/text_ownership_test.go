package reason

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestReasonTextRendererOwnership ensures that exported ...Text display
// formatters in internal/reason are called only inside internal/reason itself
// and inside internal/deploy's exported local-CLI renderer functions.
// Stored and served refusals must use checked constructors instead.
func TestReasonTextRendererOwnership(t *testing.T) {
	textFuncs := exportedReasonTextFuncs(t)
	if len(textFuncs) == 0 {
		t.Fatal("expected at least one exported ...Text function in internal/reason")
	}

	allowed := map[string]map[string]bool{
		"internal/deploy/compose.go:BuildBlocker": {"ComposeBuildText": true},
		"internal/deploy/compose.go:PortBlocker":  {"ComposePortText": true},
	}

	root := filepath.Join("..", "..")
	seen := 0
	for _, top := range []string{"cmd", "internal"} {
		base := filepath.Join(root, top)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/reason/") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			seen++
			for _, problem := range reasonTextUsageProblems(fset, file, rel, textFuncs, allowed) {
				t.Error(problem)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	if seen == 0 {
		t.Fatal("ownership guard visited no production files")
	}

	t.Run("guard catches unapproved callers and function values", func(t *testing.T) {
		cases := []struct {
			name    string
			rel     string
			src     string
			wantErr bool
		}{
			{
				name: "allowed deploy exported renderer",
				rel:  "internal/deploy/compose.go",
				src:  `package deploy; import "kedgr/internal/reason"; func BuildBlocker(s string) string { return reason.ComposeBuildText(s) }`,
			},
			{
				name:    "unapproved package",
				rel:     "internal/agent/routes.go",
				src:     `package agent; import "kedgr/internal/reason"; func f(s string) string { return reason.ComposeBuildText(s) }`,
				wantErr: true,
			},
			{
				name:    "unexported helper in deploy",
				rel:     "internal/deploy/compose.go",
				src:     `package deploy; import "kedgr/internal/reason"; func helper(s string) string { return reason.ComposeBuildText(s) }`,
				wantErr: true,
			},
			{
				name:    "function value alias in deploy",
				rel:     "internal/deploy/compose.go",
				src:     `package deploy; import r "kedgr/internal/reason"; var fn = r.ComposePortText`,
				wantErr: true,
			},
			{
				name:    "dot import of reason",
				rel:     "internal/deploy/compose.go",
				src:     `package deploy; import . "kedgr/internal/reason"; func BuildBlocker(s string) string { return ComposeBuildText(s) }`,
				wantErr: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fset := token.NewFileSet()
				file, err := parser.ParseFile(fset, tc.rel, tc.src, parser.SkipObjectResolution)
				if err != nil {
					t.Fatal(err)
				}
				problems := reasonTextUsageProblems(fset, file, tc.rel, textFuncs, allowed)
				if tc.wantErr && len(problems) == 0 {
					t.Fatalf("expected ownership guard failure, got none")
				}
				if !tc.wantErr && len(problems) > 0 {
					t.Fatalf("unexpected ownership guard failures: %v", problems)
				}
			})
		}
	})
}

func exportedReasonTextFuncs(t *testing.T) map[string]bool {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]bool{}
	fset := token.NewFileSet()
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if ast.IsExported(fn.Name.Name) && strings.HasSuffix(fn.Name.Name, "Text") {
				funcs[fn.Name.Name] = true
			}
		}
	}
	return funcs
}

func reasonTextUsageProblems(fset *token.FileSet, file *ast.File, rel string, textFuncs map[string]bool, allowed map[string]map[string]bool) []string {
	var aliases []string
	var problems []string
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != "kedgr/internal/reason" {
			continue
		}
		if imp.Name == nil {
			aliases = append(aliases, "reason")
			continue
		}
		switch imp.Name.Name {
		case "_":
		case ".":
			problems = append(problems, fmt.Sprintf("%s: dot-import of kedgr/internal/reason is not allowed", fset.Position(imp.Pos())))
		default:
			aliases = append(aliases, imp.Name.Name)
		}
	}
	if len(aliases) == 0 {
		return problems
	}
	aliasSet := map[string]bool{}
	for _, a := range aliases {
		aliasSet[a] = true
	}

	checkNode := func(owner string, node ast.Node) {
		ast.Inspect(node, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !aliasSet[id.Name] {
				return true
			}
			name := sel.Sel.Name
			if !textFuncs[name] {
				return true
			}
			if owner != "" && allowed[rel+":"+owner][name] {
				return true
			}
			problems = append(problems, fmt.Sprintf("%s: %s.%s is for local CLI display renderers in internal/deploy only (found in %s)", fset.Position(sel.Pos()), id.Name, name, ownerOrTop(owner)))
			return true
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			owner := ""
			if d.Recv == nil && ast.IsExported(d.Name.Name) {
				owner = d.Name.Name
			}
			if d.Body != nil {
				checkNode(owner, d.Body)
			}
		default:
			checkNode("", d)
		}
	}
	return problems
}

func ownerOrTop(owner string) string {
	if owner == "" {
		return "non-exported/package scope"
	}
	return owner
}
