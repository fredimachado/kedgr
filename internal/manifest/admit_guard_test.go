package manifest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type admissionSite struct {
	File, Receiver, Function string
}

type siteRule struct {
	requireManifestCall string
	requireLocalCall    string
	requireMethodCall   string
	forbidCalls         []string
	forbidStrings       []string
}

var trackedAdmissionSites = []admissionSite{
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "check"},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "serverNode"},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "dataPinned"},
	{File: "internal/deploy/placement.go", Receiver: "", Function: "checkDataLocation"},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "retainedVolumeStays"},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "retainedComposeStays"},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "volumeStays"},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "composeDataStays"},
	{File: "internal/deploy/compose.go", Receiver: "Controller", Function: "checkComposeRetainedVolumes"},
	{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "labelledHost"},
	{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "matches"},
	{File: "internal/deploy/spec.go", Receiver: "", Function: "serviceSpec"},
	{File: "internal/deploy/ingress_ops.go", Receiver: "Controller", Function: "connectorCurrent"},
	{File: "internal/deploy/handoff.go", Receiver: "", Function: "handoffPlacement"},
	{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
	{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"},
	{File: "internal/setup/steps.go", Receiver: "", Function: "goArch"},
	{File: "internal/setup/node_join.go", Receiver: "Session", Function: "checkSameDockerBuild"},
	{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"},
}

var admissionSiteRules = map[admissionSite]siteRule{
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "check"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
	},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "serverNode"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
	},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "dataPinned"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
	},
	{File: "internal/deploy/placement.go", Receiver: "", Function: "checkDataLocation"}: {
		requireManifestCall: "Admit",
	},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "retainedVolumeStays"}: {
		requireLocalCall: "checkDataLocation",
		forbidCalls:      []string{"refuseMove"},
	},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "retainedComposeStays"}: {
		requireLocalCall: "checkDataLocation",
		forbidCalls:      []string{"refuseMove"},
	},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "volumeStays"}: {
		requireLocalCall: "checkDataLocation",
		forbidCalls:      []string{"refuseMove"},
	},
	{File: "internal/deploy/placement.go", Receiver: "Controller", Function: "composeDataStays"}: {
		requireLocalCall: "checkDataLocation",
		forbidCalls:      []string{"refuseMove"},
	},
	{File: "internal/deploy/compose.go", Receiver: "Controller", Function: "checkComposeRetainedVolumes"}: {
		requireLocalCall: "checkDataLocation",
		forbidCalls:      []string{"refuseMove"},
	},
	{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "labelledHost"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
	},
	{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "matches"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
	},
	{File: "internal/deploy/spec.go", Receiver: "", Function: "serviceSpec"}: {
		requireManifestCall: "Constraints",
		forbidCalls:         []string{"placementConstraints", "labelConstraints"},
		forbidStrings:       []string{"node.labels."},
	},
	{File: "internal/deploy/ingress_ops.go", Receiver: "Controller", Function: "connectorCurrent"}: {
		requireManifestCall: "Constraints",
		forbidCalls:         []string{"placementConstraints", "labelConstraints"},
		forbidStrings:       []string{"node.labels."},
	},
	{File: "internal/deploy/handoff.go", Receiver: "", Function: "handoffPlacement"}: {
		requireMethodCall: "NodeLabels",
		forbidCalls:       []string{"pinnedServers", "placementLabels", "EqualFold"},
	},
	{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"missingPlacementLabels", "EqualFold"},
	},
	{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"foreignVolumes"},
	},
	{File: "internal/setup/steps.go", Receiver: "", Function: "goArch"}: {
		requireManifestCall: "Admit",
	},
	{File: "internal/setup/node_join.go", Receiver: "Session", Function: "checkSameDockerBuild"}: {
		requireManifestCall: "Admit",
	},
	{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"}: {
		requireManifestCall: "Admit",
	},
}

var removedAdmissionHelpers = map[string][]string{
	"internal/deploy/placement.go":   {"hasLabels", "labelMatches"},
	"internal/deploy/spec.go":        {"placementConstraints", "labelConstraints"},
	"internal/deploy/handoff.go":     {"pinnedServers", "placementLabels"},
	"internal/cli/migrate_run.go":    {"missingPlacementLabels"},
	"internal/cli/migrate_decide.go": {"foreignVolumes"},
}

func TestPlacementAdmissionOwnership(t *testing.T) {
	byFile := map[string][]admissionSite{}
	var files []string
	for _, site := range trackedAdmissionSites {
		if _, seen := byFile[site.File]; !seen {
			files = append(files, site.File)
		}
		byFile[site.File] = append(byFile[site.File], site)
	}
	visited := 0
	for _, rel := range files {
		full := filepath.Join("..", "..", filepath.FromSlash(rel))
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, full, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, p := range admissionProblems(fset, file, byFile[rel]) {
			t.Error(p)
		}
		visited += len(byFile[rel])
	}
	for rel, forbidden := range removedAdmissionHelpers {
		if _, already := byFile[rel]; already {
			continue
		}
		full := filepath.Join("..", "..", filepath.FromSlash(rel))
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, full, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if ok && receiverTypeName(fn) == "" && slices.Contains(forbidden, fn.Name.Name) {
				t.Errorf("%s: legacy placement helper %s must be removed", fset.Position(fn.Pos()), fn.Name.Name)
			}
		}
	}
	if visited == 0 {
		t.Fatal("admission ownership guard visited no sites")
	}
}

func admissionProblems(fset *token.FileSet, file *ast.File, sites []admissionSite) []string {
	if len(sites) == 0 {
		return []string{"no admission sites supplied"}
	}
	manifestPkg := manifestImportName(file)
	decls := map[string]*ast.FuncDecl{}
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		decls[receiverTypeName(fn)+"."+fn.Name.Name] = fn
	}

	var problems []string
	fileKey := filepath.ToSlash(sites[0].File)
	for _, forbidden := range removedAdmissionHelpers[fileKey] {
		if fn, ok := decls["."+forbidden]; ok {
			problems = append(problems, fmt.Sprintf("%s: legacy placement helper %s must be removed", fset.Position(fn.Pos()), forbidden))
		}
	}

	for _, site := range sites {
		fn, ok := decls[site.Receiver+"."+site.Function]
		if !ok || fn.Body == nil {
			problems = append(problems, fmt.Sprintf("%s: expected admission site %s not found", site.File, formatSite(site)))
			continue
		}
		rule, ok := admissionSiteRules[site]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: no rule defined for %s", site.File, formatSite(site)))
			continue
		}
		problems = append(problems, checkSiteBody(fset, fn, site, rule, manifestPkg)...)
	}
	return problems
}

func checkSiteBody(fset *token.FileSet, fn *ast.FuncDecl, site admissionSite, rule siteRule, manifestPkg string) []string {
	var problems []string
	var hasManifestCall, hasLocalCall, hasMethodCall bool

	discardedCalls := map[*ast.CallExpr]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.ExprStmt:
			if call, ok := stmt.X.(*ast.CallExpr); ok {
				discardedCalls[call] = true
			}
		case *ast.AssignStmt:
			if len(stmt.Rhs) == 1 && allBlank(stmt.Lhs) {
				if call, ok := stmt.Rhs[0].(*ast.CallExpr); ok {
					discardedCalls[call] = true
				}
			}
		}
		return true
	})

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			pkg, name, isSelector := callTarget(node.Fun)
			if rule.requireManifestCall != "" && isSelector && manifestPkg != "" && pkg == manifestPkg && name == rule.requireManifestCall {
				if discardedCalls[node] {
					problems = append(problems, fmt.Sprintf("%s: %s discards the result of %s.%s", fset.Position(node.Pos()), formatSite(site), manifestPkg, rule.requireManifestCall))
				} else {
					hasManifestCall = true
				}
			}
			if rule.requireLocalCall != "" && !isSelector && name == rule.requireLocalCall {
				if discardedCalls[node] {
					problems = append(problems, fmt.Sprintf("%s: %s discards the result of %s", fset.Position(node.Pos()), formatSite(site), rule.requireLocalCall))
				} else {
					hasLocalCall = true
				}
			}
			if rule.requireMethodCall != "" && isSelector && name == rule.requireMethodCall {
				if discardedCalls[node] {
					problems = append(problems, fmt.Sprintf("%s: %s discards the result of %s", fset.Position(node.Pos()), formatSite(site), rule.requireMethodCall))
				} else {
					hasMethodCall = true
				}
			}
			if slices.Contains(rule.forbidCalls, name) {
				problems = append(problems, fmt.Sprintf("%s: %s must not call %s", fset.Position(node.Pos()), formatSite(site), name))
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				if val, err := strconv.Unquote(node.Value); err == nil {
					for _, bad := range rule.forbidStrings {
						if strings.Contains(val, bad) {
							problems = append(problems, fmt.Sprintf("%s: %s must not build %q directly", fset.Position(node.Pos()), formatSite(site), bad))
						}
					}
				}
			}
		}
		return true
	})

	if rule.requireManifestCall != "" && !hasManifestCall {
		problems = append(problems, fmt.Sprintf("%s: %s must call manifest.%s and use its result", fset.Position(fn.Pos()), formatSite(site), rule.requireManifestCall))
	}
	if rule.requireLocalCall != "" && !hasLocalCall {
		problems = append(problems, fmt.Sprintf("%s: %s must call %s and use its result", fset.Position(fn.Pos()), formatSite(site), rule.requireLocalCall))
	}
	if rule.requireMethodCall != "" && !hasMethodCall {
		problems = append(problems, fmt.Sprintf("%s: %s must call %s() and use its result", fset.Position(fn.Pos()), formatSite(site), rule.requireMethodCall))
	}
	return problems
}

func manifestImportName(file *ast.File) string {
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != "kedgr/internal/manifest" {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "." || imp.Name.Name == "_" {
				return ""
			}
			return imp.Name.Name
		}
		return "manifest"
	}
	return ""
}

func receiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return ""
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func callTarget(expr ast.Expr) (pkg, name string, isSelector bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		return "", e.Name, false
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			return id.Name, e.Sel.Name, true
		}
		return "", e.Sel.Name, true
	}
	return "", "", false
}

func allBlank(exprs []ast.Expr) bool {
	if len(exprs) == 0 {
		return false
	}
	for _, e := range exprs {
		id, ok := e.(*ast.Ident)
		if !ok || id.Name != "_" {
			return false
		}
	}
	return true
}

func formatSite(site admissionSite) string {
	if site.Receiver == "" {
		return site.Function
	}
	return site.Receiver + "." + site.Function
}
