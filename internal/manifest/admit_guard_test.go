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
	forbidLabelIndexCmp bool
	forbidPinTargetCmp  bool
	forbidDockerCmp     bool
	forbidDataPinPred   bool
	forbidVolumePred    bool
	forbidCPUCase       bool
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
		forbidLabelIndexCmp: true,
	},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "serverNode"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
		forbidLabelIndexCmp: true,
	},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "dataPinned"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
		forbidDataPinPred:   true,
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
		forbidLabelIndexCmp: true,
	},
	{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "matches"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
		forbidLabelIndexCmp: true,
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
		forbidLabelIndexCmp: true,
		forbidPinTargetCmp:  true,
	},
	{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"foreignVolumes"},
		forbidVolumePred:    true,
	},
	{File: "internal/setup/steps.go", Receiver: "", Function: "goArch"}: {
		requireManifestCall: "Admit",
		forbidCPUCase:       true,
	},
	{File: "internal/setup/node_join.go", Receiver: "Session", Function: "checkSameDockerBuild"}: {
		requireManifestCall: "Admit",
		forbidDockerCmp:     true,
	},
	{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"}: {
		requireManifestCall: "Admit",
		forbidDataPinPred:   true,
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

	discardedCalls := collectDiscardedCalls(fn.Body)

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
		case *ast.BinaryExpr:
			if rule.forbidLabelIndexCmp && (node.Op == token.EQL || node.Op == token.NEQ) {
				if isLabelsIndex(node.X) || isLabelsIndex(node.Y) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare node labels directly", fset.Position(node.Pos()), formatSite(site)))
				}
			}
			if rule.forbidPinTargetCmp && (node.Op == token.EQL || node.Op == token.NEQ) {
				if (isIdent(node.X, "target") && !isEmptyStringLit(node.Y)) || (isIdent(node.Y, "target") && !isEmptyStringLit(node.X)) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare server pins directly against target", fset.Position(node.Pos()), formatSite(site)))
				}
			}
			if rule.forbidDockerCmp && (node.Op == token.EQL || node.Op == token.NEQ) {
				if isDockerBuildExpr(node.X) || isDockerBuildExpr(node.Y) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare Docker builds directly", fset.Position(node.Pos()), formatSite(site)))
				}
			}
			if rule.forbidDataPinPred && (node.Op == token.LAND || node.Op == token.LOR) {
				if mentionsDataPinIdent(node) {
					problems = append(problems, fmt.Sprintf("%s: %s must not evaluate a local data-pin predicate", fset.Position(node.Pos()), formatSite(site)))
				}
			}
			if rule.forbidVolumePred && (node.Op == token.EQL || node.Op == token.NEQ) {
				if isIndexOf(node.X, "claims") || isIndexOf(node.Y, "claims") || isIndexOf(node.X, "held") || isIndexOf(node.Y, "held") {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare held volume claims directly", fset.Position(node.Pos()), formatSite(site)))
				}
			}
		case *ast.IndexExpr:
			if rule.forbidVolumePred && isIdent(node.X, "held") {
				problems = append(problems, fmt.Sprintf("%s: %s must not inspect held volumes directly", fset.Position(node.Pos()), formatSite(site)))
			}
		case *ast.AssignStmt:
			if rule.forbidDockerCmp && len(node.Rhs) == 1 && len(node.Lhs) == 2 {
				if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
					if _, name, isSel := callTarget(call.Fun); isSel && name == "DockerBuild" {
						if !isIdent(node.Lhs[1], "_") {
							problems = append(problems, fmt.Sprintf("%s: %s must let manifest.Admit decide Docker build readability", fset.Position(node.Pos()), formatSite(site)))
						}
					}
				}
			}
		case *ast.CaseClause:
			if rule.forbidCPUCase {
				for _, expr := range node.List {
					if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, err := strconv.Unquote(lit.Value); err == nil && (val == "amd64" || val == "arm64") {
							problems = append(problems, fmt.Sprintf("%s: %s must let manifest.Admit decide canonical CPU %q", fset.Position(expr.Pos()), formatSite(site), val))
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

// collectDiscardedCalls finds calls whose results are ignored directly (bare statement or _ = call())
// or bound to a local variable that is only assigned to _ and never read.
func collectDiscardedCalls(body *ast.BlockStmt) map[*ast.CallExpr]bool {
	discarded := map[*ast.CallExpr]bool{}
	varCall := map[string]*ast.CallExpr{}
	ignoredIdents := map[*ast.Ident]bool{}

	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.ExprStmt:
			if call, ok := stmt.X.(*ast.CallExpr); ok {
				discarded[call] = true
			}
		case *ast.AssignStmt:
			if len(stmt.Rhs) == 1 && allBlank(stmt.Lhs) {
				if call, ok := stmt.Rhs[0].(*ast.CallExpr); ok {
					discarded[call] = true
				}
				if id, ok := stmt.Rhs[0].(*ast.Ident); ok {
					ignoredIdents[id] = true
				}
			} else if len(stmt.Lhs) == 1 && len(stmt.Rhs) == 1 {
				if id, ok := stmt.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
					if call, ok := stmt.Rhs[0].(*ast.CallExpr); ok {
						varCall[id.Name] = call
						ignoredIdents[id] = true
					}
				}
			}
		}
		return true
	})

	if len(varCall) == 0 {
		return discarded
	}
	reads := map[string]int{}
	ast.Inspect(body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && !ignoredIdents[id] {
			if _, tracked := varCall[id.Name]; tracked {
				reads[id.Name]++
			}
		}
		return true
	})
	for name, call := range varCall {
		if reads[name] == 0 {
			discarded[call] = true
		}
	}
	return discarded
}

func isIdent(expr ast.Expr, name string) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && id.Name == name
}

func isEmptyStringLit(expr ast.Expr) bool {
	lit, ok := ast.Unparen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	v, err := strconv.Unquote(lit.Value)
	return err == nil && v == ""
}

func isLabelsIndex(expr ast.Expr) bool {
	idx, ok := ast.Unparen(expr).(*ast.IndexExpr)
	if !ok {
		return false
	}
	if sel, ok := idx.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Labels" {
		return true
	}
	return isIdent(idx.X, "nodeLabels")
}

func isIndexOf(expr ast.Expr, name string) bool {
	idx, ok := ast.Unparen(expr).(*ast.IndexExpr)
	return ok && isIdent(idx.X, name)
}

func isDockerBuildExpr(expr ast.Expr) bool {
	e := ast.Unparen(expr)
	if isIdent(e, "own") || isIdent(e, "theirs") {
		return true
	}
	if sel, ok := e.(*ast.SelectorExpr); ok {
		switch sel.Sel.Name {
		case "Version", "Commit", "Platform":
			return true
		}
	}
	return false
}

func mentionsDataPinIdent(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "HasData" || x.Sel.Name == "Pinned" {
				found = true
				return false
			}
		case *ast.Ident:
			if x.Name == "pinned" {
				found = true
				return false
			}
		}
		return true
	})
	return found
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

func TestPlacementAdmissionGuardDetectsBypasses(t *testing.T) {
	for _, tc := range []struct {
		name        string
		site        admissionSite
		src         string
		wantProblem string
	}{
		{
			name: "valid adapter with aliased manifest import passes",
			site: admissionSite{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"},
			src: `package setup
import m "kedgr/internal/manifest"
func nodePlacementStep() error {
	if m.Admit(m.DataPlacement{HasData: true, Pinned: false}, m.ServerFacts{Several: true}) != nil {
		return nil
	}
	return nil
}`,
		},
		{
			name: "missing admission call is flagged",
			site: admissionSite{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "check"},
			src: `package deploy
import "kedgr/internal/manifest"
func (pc placementView) check() error {
	_ = manifest.Anywhere{}
	return nil
}`,
			wantProblem: "placementView.check must call manifest.Admit and use its result",
		},
		{
			name: "local label matcher with EqualFold is flagged",
			site: admissionSite{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "matches"},
			src: `package deploy
import (
	"strings"
	"kedgr/internal/manifest"
)
func (pc placementView) matches() bool {
	if manifest.Admit(nil, manifest.ServerFacts{}) != nil {
		return false
	}
	return strings.EqualFold("a", "A")
}`,
			wantProblem: "placementView.matches must not call EqualFold",
		},
		{
			name: "reintroduced pin comparison is flagged",
			site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
			src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) placementRefusal() string {
	if manifest.Admit(nil, manifest.ServerFacts{}) != nil {
		return "bad"
	}
	srv, target := "a", "b"
	if srv != target {
		return "wrong"
	}
	return ""
}`,
			wantProblem: "migrateRun.placementRefusal must not compare server pins directly against target",
		},
		{
			name: "local Docker build comparison is flagged",
			site: admissionSite{File: "internal/setup/node_join.go", Receiver: "Session", Function: "checkSameDockerBuild"},
			src: `package setup
import "kedgr/internal/manifest"
func (s *Session) checkSameDockerBuild() (string, error) {
	if manifest.Admit(nil, manifest.ServerFacts{}) != nil {
		return "", nil
	}
	own, theirs := 1, 2
	if own == theirs {
		return "", nil
	}
	return "", nil
}`,
			wantProblem: "Session.checkSameDockerBuild must not compare Docker builds directly",
		},
		{
			name: "copied volume predicate is flagged",
			site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"},
			src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) volumeRefusal(held, claims map[string]string) string {
	if manifest.Admit(nil, manifest.ServerFacts{Held: held}) != nil {
		return "blocked"
	}
	if attempt, ok := held["v"]; ok && (claims["v"] == "" || attempt != claims["v"]) {
		return "blocked"
	}
	return ""
}`,
			wantProblem: "migrateRun.volumeRefusal must not inspect held volumes directly",
		},
		{
			name: "unused evaluator call beside a local predicate is flagged",
			site: admissionSite{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"},
			src: `package setup
import "kedgr/internal/manifest"
type appRow struct{ HasData, Pinned bool }
func nodePlacementStep(app appRow) error {
	reason := manifest.Admit(manifest.DataPlacement{HasData: app.HasData, Pinned: app.Pinned}, manifest.ServerFacts{Several: true})
	_ = reason
	if app.HasData && !app.Pinned {
		return nil
	}
	return nil
}`,
			wantProblem: "nodePlacementStep discards the result of manifest.Admit",
		},
		{
			name: "missing expected declaration is flagged",
			site: admissionSite{File: "internal/deploy/handoff.go", Receiver: "", Function: "handoffPlacement"},
			src: `package deploy
func unrelated() {}
`,
			wantProblem: "expected admission site handoffPlacement not found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, tc.site.File, tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse snippet: %v", err)
			}
			got := admissionProblems(fset, file, []admissionSite{tc.site})
			if tc.wantProblem == "" {
				if len(got) != 0 {
					t.Fatalf("problems = %q, want none", got)
				}
				return
			}
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.wantProblem) }) {
				t.Fatalf("problems = %q, want substring %q", got, tc.wantProblem)
			}
		})
	}
}
