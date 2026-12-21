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
	forbidLabelCmp      bool
	forbidPinCmp        bool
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
		forbidLabelCmp:      true,
		forbidPinCmp:        true,
	},
	{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "serverNode"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
		forbidLabelCmp:      true,
		forbidPinCmp:        true,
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
		forbidLabelCmp:      true,
	},
	{File: "internal/deploy/hosts.go", Receiver: "placementView", Function: "matches"}: {
		requireManifestCall: "Admit",
		forbidCalls:         []string{"hasLabels", "labelMatches", "EqualFold"},
		forbidLabelCmp:      true,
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
		forbidLabelCmp:      true,
		forbidPinCmp:        true,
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

// opRole classifies an expression or lexical binding by its role in placement admission:
// required placement values versus observed server facts.
type opRole uint32

const (
	opNone opRole = 0

	// Required placement values.
	opReqPin opRole = 1 << iota
	opReqLabelsMap
	opReqLabelsPairs
	opReqLabelPair
	opReqLabelKey
	opReqLabelVal
	opReqWhereLabels
	opReqRoleLabels
	opReqOnServer
	opReqClaimsMap
	opReqDiscard
	opReqCopyVolume
	opReqHasData
	opReqPinned
	opReqAgentBuild
	opReqSameDocker

	// Observed server facts.
	opObsFacts
	opObsNode
	opObsName
	opObsLabelsMap
	opObsLabelVal
	opObsLabelOK
	opObsLabelKeyOK
	opObsHeldMap
	opObsHeldVal
	opObsHeldOK
	opObsSeveral
	opObsOwnFacts
	opObsAgentFacts
	opObsOwnBuild
)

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
	fa := analyzeFunc(fn, manifestPkg)
	var problems []string
	var hasManifestCall, hasLocalCall, hasMethodCall bool

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			pkg, name, isSelector := callTarget(node.Fun)
			if rule.requireManifestCall != "" && isSelector && manifestPkg != "" && pkg == manifestPkg && name == rule.requireManifestCall {
				if fa.discarded[node] {
					problems = append(problems, fmt.Sprintf("%s: %s discards the result of %s.%s", fset.Position(node.Pos()), formatSite(site), manifestPkg, rule.requireManifestCall))
				} else {
					hasManifestCall = true
				}
			}
			if rule.requireLocalCall != "" && !isSelector && name == rule.requireLocalCall {
				if fa.discarded[node] {
					problems = append(problems, fmt.Sprintf("%s: %s discards the result of %s", fset.Position(node.Pos()), formatSite(site), rule.requireLocalCall))
				} else {
					hasLocalCall = true
				}
			}
			if rule.requireMethodCall != "" && isSelector && name == rule.requireMethodCall {
				if fa.discarded[node] {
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
			if node.Op == token.EQL || node.Op == token.NEQ {
				lr := fa.roleOf(node.X)
				rr := fa.roleOf(node.Y)
				if rule.forbidPinCmp && pairs(lr, rr, opReqPin, opObsName) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare server pins directly against observed server name", fset.Position(node.Pos()), formatSite(site)))
				}
				if rule.forbidLabelCmp && pairs(lr, rr, opReqLabelVal, opObsLabelVal) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare required and observed node labels directly", fset.Position(node.Pos()), formatSite(site)))
				}
				if rule.forbidDockerCmp && pairs(lr, rr, opReqAgentBuild, opObsOwnBuild) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare local and agent Docker builds directly", fset.Position(node.Pos()), formatSite(site)))
				}
				if rule.forbidVolumePred && pairs(lr, rr, opReqDiscard, opObsHeldVal) {
					problems = append(problems, fmt.Sprintf("%s: %s must not compare held volume attempts against discard claims directly", fset.Position(node.Pos()), formatSite(site)))
				}
			}
			if node.Op == token.LAND || node.Op == token.LOR {
				if rule.forbidDataPinPred {
					combined := fa.subtreeRoles(node)
					hasDataPin := combined&opReqHasData != 0 && combined&opReqPinned != 0
					hasPinSeveral := combined&opReqPinned != 0 && combined&opObsSeveral != 0
					if hasDataPin || hasPinSeveral {
						problems = append(problems, fmt.Sprintf("%s: %s must not evaluate a local data-and-pin admission predicate", fset.Position(node.Pos()), formatSite(site)))
					}
				}
				if rule.forbidVolumePred {
					lr := fa.subtreeRoles(node.X)
					rr := fa.subtreeRoles(node.Y)
					if pairs(lr, rr, opReqDiscard, opObsHeldOK|opObsHeldVal) {
						problems = append(problems, fmt.Sprintf("%s: %s must not combine held volume state with discard claims directly", fset.Position(node.Pos()), formatSite(site)))
					}
				}
			}
		case *ast.UnaryExpr:
			if rule.forbidLabelCmp && node.Op == token.NOT && fa.roleOf(node.X)&opObsLabelKeyOK != 0 {
				problems = append(problems, fmt.Sprintf("%s: %s must not check required label presence in observed node labels directly", fset.Position(node.Pos()), formatSite(site)))
			}
		case *ast.IfStmt:
			if rule.forbidLabelCmp && fa.roleOf(node.Cond)&opObsLabelKeyOK != 0 {
				problems = append(problems, fmt.Sprintf("%s: %s must not check required label presence in observed node labels directly", fset.Position(node.Pos()), formatSite(site)))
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

func pairs(a, b, wantA, wantB opRole) bool {
	return (a&wantA != 0 && b&wantB != 0) || (a&wantB != 0 && b&wantA != 0)
}

type lexicalBinding struct {
	name   string
	role   opRole
	active []*callAssignment
}

type callAssignment struct {
	call    *ast.CallExpr
	scopeID int
	used    bool
}

type funcAnalysis struct {
	manifestPkg string
	scopes      []map[string]*lexicalBinding
	scopeIDs    []int
	nextScopeID int
	identBind   map[*ast.Ident]*lexicalBinding
	allAssigns  []*callAssignment
	discarded   map[*ast.CallExpr]bool
}

func analyzeFunc(fn *ast.FuncDecl, manifestPkg string) *funcAnalysis {
	fa := &funcAnalysis{
		manifestPkg: manifestPkg,
		identBind:   map[*ast.Ident]*lexicalBinding{},
		discarded:   map[*ast.CallExpr]bool{},
	}
	fa.pushScope()
	fa.declareFields(fn.Recv)
	fa.declareFields(fn.Type.Params)
	fa.declareFields(fn.Type.Results)
	fa.walkStmts(fn.Body.List)
	fa.popScope()

	for _, ca := range fa.allAssigns {
		if !ca.used {
			fa.discarded[ca.call] = true
		}
	}

	// Propagate operand roles to a fixed point so backward facts (e.g. ServerFacts{Name: target})
	// and derived lookups (e.g. got, ok := facts.Labels[p.Key]) compose cleanly.
	for range 4 {
		if !fa.propagateRoles(fn.Body) {
			break
		}
	}
	return fa
}

func (fa *funcAnalysis) pushScope() {
	fa.nextScopeID++
	fa.scopes = append(fa.scopes, map[string]*lexicalBinding{})
	fa.scopeIDs = append(fa.scopeIDs, fa.nextScopeID)
}

func (fa *funcAnalysis) popScope() {
	fa.scopes = fa.scopes[:len(fa.scopes)-1]
	fa.scopeIDs = fa.scopeIDs[:len(fa.scopeIDs)-1]
}

func (fa *funcAnalysis) curScopeID() int {
	return fa.scopeIDs[len(fa.scopeIDs)-1]
}

func (fa *funcAnalysis) declare(id *ast.Ident, role opRole) *lexicalBinding {
	if id == nil || id.Name == "_" {
		return nil
	}
	cur := fa.scopes[len(fa.scopes)-1]
	if b, exists := cur[id.Name]; exists {
		b.role |= role
		fa.identBind[id] = b
		return b
	}
	b := &lexicalBinding{name: id.Name, role: role}
	cur[id.Name] = b
	fa.identBind[id] = b
	return b
}

func (fa *funcAnalysis) resolve(id *ast.Ident) *lexicalBinding {
	if id == nil || id.Name == "_" {
		return nil
	}
	for i := len(fa.scopes) - 1; i >= 0; i-- {
		if b, ok := fa.scopes[i][id.Name]; ok {
			fa.identBind[id] = b
			return b
		}
	}
	return nil
}

func (fa *funcAnalysis) declareFields(fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, f := range fields.List {
		role := fa.roleFromType(f.Type)
		for _, id := range f.Names {
			r := role | paramNameRole(id.Name)
			fa.declare(id, r)
		}
	}
}

func (fa *funcAnalysis) markRead(b *lexicalBinding) {
	if b == nil {
		return
	}
	for _, ca := range b.active {
		ca.used = true
	}
}

func (fa *funcAnalysis) killSameScopeCalls(b *lexicalBinding) {
	if b == nil || len(b.active) == 0 {
		return
	}
	sid := fa.curScopeID()
	kept := b.active[:0]
	for _, ca := range b.active {
		if ca.scopeID != sid {
			kept = append(kept, ca)
		}
	}
	b.active = kept
}

func (fa *funcAnalysis) walkStmts(stmts []ast.Stmt) {
	for _, stmt := range stmts {
		fa.walkStmt(stmt)
	}
}

func (fa *funcAnalysis) walkStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		fa.pushScope()
		fa.walkStmts(s.List)
		fa.popScope()
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok {
			fa.discarded[call] = true
			fa.walkExpr(call.Fun)
			for _, arg := range call.Args {
				fa.walkExpr(arg)
			}
			return
		}
		fa.walkExpr(s.X)
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, v := range vs.Values {
					fa.walkExpr(v)
				}
				typeRole := fa.roleFromType(vs.Type)
				var bindings []*lexicalBinding
				for _, id := range vs.Names {
					bindings = append(bindings, fa.declare(id, typeRole))
				}
				if len(vs.Values) == 1 {
					if call, ok := vs.Values[0].(*ast.CallExpr); ok {
						if allBlankIdents(vs.Names) {
							fa.discarded[call] = true
						} else {
							fa.bindCall(call, bindings, false)
						}
					}
				}
			}
		}
	case *ast.AssignStmt:
		fa.walkAssign(s)
	case *ast.IfStmt:
		fa.pushScope()
		fa.walkStmt(s.Init)
		fa.walkExpr(s.Cond)
		fa.walkStmt(s.Body)
		fa.walkStmt(s.Else)
		fa.popScope()
	case *ast.ForStmt:
		fa.pushScope()
		fa.walkStmt(s.Init)
		fa.walkExpr(s.Cond)
		fa.walkStmt(s.Post)
		fa.walkStmt(s.Body)
		fa.popScope()
	case *ast.RangeStmt:
		fa.pushScope()
		fa.walkExpr(s.X)
		fa.bindLHS(s.Key, s.Tok == token.DEFINE)
		fa.bindLHS(s.Value, s.Tok == token.DEFINE)
		fa.walkStmt(s.Body)
		fa.popScope()
	case *ast.SwitchStmt:
		fa.pushScope()
		fa.walkStmt(s.Init)
		fa.walkExpr(s.Tag)
		for _, item := range s.Body.List {
			cc, ok := item.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, e := range cc.List {
				fa.walkExpr(e)
			}
			fa.pushScope()
			fa.walkStmts(cc.Body)
			fa.popScope()
		}
		fa.popScope()
	case *ast.TypeSwitchStmt:
		fa.pushScope()
		fa.walkStmt(s.Init)
		var bindID *ast.Ident
		switch a := s.Assign.(type) {
		case *ast.ExprStmt:
			fa.walkExpr(a.X)
		case *ast.AssignStmt:
			for _, rhs := range a.Rhs {
				fa.walkExpr(rhs)
			}
			if len(a.Lhs) == 1 {
				if id, ok := a.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
					bindID = id
				}
			}
		}
		for _, item := range s.Body.List {
			cc, ok := item.(*ast.CaseClause)
			if !ok {
				continue
			}
			fa.pushScope()
			if bindID != nil {
				var role opRole
				for _, expr := range cc.List {
					role |= fa.roleFromType(expr)
				}
				fa.declare(bindID, role)
			}
			fa.walkStmts(cc.Body)
			fa.popScope()
		}
		fa.popScope()
	case *ast.SelectStmt:
		for _, item := range s.Body.List {
			cc, ok := item.(*ast.CommClause)
			if !ok {
				continue
			}
			fa.pushScope()
			fa.walkStmt(cc.Comm)
			fa.walkStmts(cc.Body)
			fa.popScope()
		}
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			fa.walkExpr(r)
		}
	case *ast.DeferStmt:
		fa.walkExpr(s.Call)
	case *ast.GoStmt:
		fa.walkExpr(s.Call)
	case *ast.SendStmt:
		fa.walkExpr(s.Chan)
		fa.walkExpr(s.Value)
	case *ast.IncDecStmt:
		fa.walkExpr(s.X)
	case *ast.LabeledStmt:
		fa.walkStmt(s.Stmt)
	}
}

func (fa *funcAnalysis) walkAssign(s *ast.AssignStmt) {
	if allBlank(s.Lhs) {
		for _, rhs := range s.Rhs {
			switch e := ast.Unparen(rhs).(type) {
			case *ast.CallExpr:
				fa.discarded[e] = true
				fa.walkExpr(e.Fun)
				for _, arg := range e.Args {
					fa.walkExpr(arg)
				}
			case *ast.Ident:
				// Blank-discarding a binding (`_ = reason`) does not consume it.
				fa.resolve(e)
			default:
				fa.walkExpr(rhs)
			}
		}
		return
	}

	for _, rhs := range s.Rhs {
		fa.walkExpr(rhs)
	}

	isCompound := s.Tok != token.ASSIGN && s.Tok != token.DEFINE
	var lhsBindings []*lexicalBinding
	storedNonLocal := false
	for _, lhs := range s.Lhs {
		if isCompound {
			fa.walkExpr(lhs)
			continue
		}
		b, nonLocal := fa.bindLHS(lhs, s.Tok == token.DEFINE)
		lhsBindings = append(lhsBindings, b)
		if nonLocal {
			storedNonLocal = true
		}
	}
	if isCompound {
		return
	}

	if len(s.Rhs) == 1 {
		if call, ok := ast.Unparen(s.Rhs[0]).(*ast.CallExpr); ok {
			fa.bindCall(call, lhsBindings, storedNonLocal)
			return
		}
	}
	for _, b := range lhsBindings {
		fa.killSameScopeCalls(b)
	}
}

func (fa *funcAnalysis) bindLHS(expr ast.Expr, define bool) (*lexicalBinding, bool) {
	if expr == nil {
		return nil, false
	}
	if id, ok := expr.(*ast.Ident); ok {
		if id.Name == "_" {
			return nil, false
		}
		if define {
			return fa.declare(id, opNone), false
		}
		b := fa.resolve(id)
		return b, b == nil
	}
	fa.walkExpr(expr)
	return nil, true
}

func (fa *funcAnalysis) bindCall(call *ast.CallExpr, bindings []*lexicalBinding, storedNonLocal bool) {
	var nonNil []*lexicalBinding
	for _, b := range bindings {
		if b != nil {
			fa.killSameScopeCalls(b)
			nonNil = append(nonNil, b)
		}
	}
	if storedNonLocal {
		return
	}
	if len(nonNil) == 0 {
		fa.discarded[call] = true
		return
	}
	ca := &callAssignment{call: call, scopeID: fa.curScopeID()}
	fa.allAssigns = append(fa.allAssigns, ca)
	for _, b := range nonNil {
		b.active = append(b.active, ca)
	}
}

func (fa *funcAnalysis) walkExpr(expr ast.Expr) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.Ident:
		b := fa.resolve(e)
		fa.markRead(b)
	case *ast.SelectorExpr:
		fa.walkExpr(e.X)
	case *ast.CallExpr:
		fa.walkExpr(e.Fun)
		for _, arg := range e.Args {
			fa.walkExpr(arg)
		}
	case *ast.IndexExpr:
		fa.walkExpr(e.X)
		fa.walkExpr(e.Index)
	case *ast.IndexListExpr:
		fa.walkExpr(e.X)
		for _, idx := range e.Indices {
			fa.walkExpr(idx)
		}
	case *ast.SliceExpr:
		fa.walkExpr(e.X)
		fa.walkExpr(e.Low)
		fa.walkExpr(e.High)
		fa.walkExpr(e.Max)
	case *ast.BinaryExpr:
		fa.walkExpr(e.X)
		fa.walkExpr(e.Y)
	case *ast.UnaryExpr:
		fa.walkExpr(e.X)
	case *ast.StarExpr:
		fa.walkExpr(e.X)
	case *ast.ParenExpr:
		fa.walkExpr(e.X)
	case *ast.TypeAssertExpr:
		fa.walkExpr(e.X)
	case *ast.CompositeLit:
		_, isMap := e.Type.(*ast.MapType)
		_, isArr := e.Type.(*ast.ArrayType)
		walkKeys := isMap || isArr || e.Type == nil
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if walkKeys {
					fa.walkExpr(kv.Key)
				}
				fa.walkExpr(kv.Value)
			} else {
				fa.walkExpr(elt)
			}
		}
	case *ast.FuncLit:
		fa.pushScope()
		fa.declareFields(e.Type.Params)
		fa.declareFields(e.Type.Results)
		fa.walkStmts(e.Body.List)
		fa.popScope()
	}
}

func (fa *funcAnalysis) addExprRole(expr ast.Expr, role opRole) bool {
	if expr == nil || role == opNone {
		return false
	}
	e := ast.Unparen(expr)
	if call, ok := e.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if _, name, _ := callTarget(call.Fun); name == "DockerBuild" || name == "string" {
			return fa.addExprRole(call.Args[0], role)
		}
	}
	if id, ok := e.(*ast.Ident); ok {
		if b := fa.identBind[id]; b != nil && b.role&role != role {
			b.role |= role
			return true
		}
	}
	return false
}

func (fa *funcAnalysis) propagateRoles(body *ast.BlockStmt) bool {
	changed := false
	set := func(id *ast.Ident, role opRole) {
		if id == nil || role == opNone {
			return
		}
		if b := fa.identBind[id]; b != nil && b.role&role != role {
			b.role |= role
			changed = true
		}
	}

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			litRole := fa.roleFromType(node.Type)
			for _, elt := range node.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				switch {
				case litRole&opObsFacts != 0:
					switch key.Name {
					case "Name":
						changed = fa.addExprRole(kv.Value, opObsName) || changed
					case "Labels":
						changed = fa.addExprRole(kv.Value, opObsLabelsMap) || changed
					case "Held":
						changed = fa.addExprRole(kv.Value, opObsHeldMap) || changed
					case "Docker":
						changed = fa.addExprRole(kv.Value, opObsOwnBuild) || changed
					case "Several":
						changed = fa.addExprRole(kv.Value, opObsSeveral) || changed
					}
				case litRole&opReqOnServer != 0 && key.Name == "Server":
					changed = fa.addExprRole(kv.Value, opReqPin) || changed
				case litRole&opReqWhereLabels != 0 && key.Name == "Labels":
					changed = fa.addExprRole(kv.Value, opReqLabelsMap) || changed
				case litRole&opReqCopyVolume != 0 && key.Name == "DiscardAttempt":
					changed = fa.addExprRole(kv.Value, opReqDiscard) || changed
					if idx, ok := ast.Unparen(kv.Value).(*ast.IndexExpr); ok {
						changed = fa.addExprRole(idx.X, opReqClaimsMap) || changed
					}
				case litRole&opReqSameDocker != 0 && key.Name == "Agent":
					changed = fa.addExprRole(kv.Value, opReqAgentBuild) || changed
				}
			}
		case *ast.CallExpr:
			pkg, name, isSel := callTarget(node.Fun)
			if isSel && pkg == fa.manifestPkg && name == "LabelsFromMap" && len(node.Args) == 1 {
				changed = fa.addExprRole(node.Args[0], opReqLabelsMap) || changed
			}
			if isSel && name == "Copy" && len(node.Args) == 2 {
				if fa.roleOf(node.Args[1])&opObsLabelsMap != 0 {
					changed = fa.addExprRole(node.Args[0], opObsLabelsMap) || changed
				}
			}
		case *ast.RangeStmt:
			xr := fa.roleOf(node.X)
			keyID, _ := node.Key.(*ast.Ident)
			valID, _ := node.Value.(*ast.Ident)
			if isServersCollection(node.X) {
				set(valID, opReqPin)
			}
			if isNodesCollection(node.X) || isNodeMap(node.X) {
				set(valID, opObsNode)
			}
			if sel, ok := ast.Unparen(node.X).(*ast.SelectorExpr); ok && sel.Sel.Name == "Labels" && xr&opObsLabelsMap == 0 && xr&opReqLabelsMap == 0 {
				set(valID, opReqRoleLabels)
			}
			if xr&opReqLabelsPairs != 0 {
				set(valID, opReqLabelPair)
			}
			if xr&opReqLabelsMap != 0 {
				set(keyID, opReqLabelKey)
				set(valID, opReqLabelVal)
			}
			if xr&opObsLabelsMap != 0 {
				set(valID, opObsLabelVal)
			}
			if xr&opObsHeldMap != 0 {
				set(valID, opObsHeldVal)
			}
			if xr&opReqClaimsMap != 0 {
				set(valID, opReqDiscard)
			}
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 {
				rhs := ast.Unparen(node.Rhs[0])
				switch e := rhs.(type) {
				case *ast.IndexExpr:
					mr := fa.roleOf(e.X)
					if len(node.Lhs) >= 1 {
						vID, _ := node.Lhs[0].(*ast.Ident)
						if isNodeMap(e.X) {
							set(vID, opObsNode)
						}
						if mr&opObsLabelsMap != 0 {
							set(vID, opObsLabelVal)
						}
						if mr&opObsHeldMap != 0 {
							set(vID, opObsHeldVal)
						}
						if mr&opReqLabelsMap != 0 {
							set(vID, opReqLabelVal)
						}
						if mr&opReqClaimsMap != 0 {
							set(vID, opReqDiscard)
						}
					}
					if len(node.Lhs) == 2 {
						okID, _ := node.Lhs[1].(*ast.Ident)
						if mr&opObsLabelsMap != 0 {
							role := opObsLabelOK
							if fa.roleOf(e.Index)&opReqLabelKey != 0 {
								role |= opObsLabelKeyOK
							}
							set(okID, role)
						}
						if mr&opObsHeldMap != 0 {
							set(okID, opObsHeldOK)
						}
					}
				case *ast.TypeAssertExpr:
					tr := fa.roleFromType(e.Type)
					if tr&opReqOnServer != 0 {
						if len(node.Lhs) >= 1 {
							id, _ := node.Lhs[0].(*ast.Ident)
							set(id, opReqOnServer)
						}
						if len(node.Lhs) == 2 {
							id, _ := node.Lhs[1].(*ast.Ident)
							set(id, opReqPinned)
						}
					}
				case *ast.CallExpr:
					_, name, isSel := callTarget(e.Fun)
					if isSel {
						switch name {
						case "serverName":
							if len(node.Lhs) >= 1 {
								id, _ := node.Lhs[0].(*ast.Ident)
								set(id, opObsName)
							}
						case "nodeLabels":
							if len(node.Lhs) >= 1 {
								id, _ := node.Lhs[0].(*ast.Ident)
								set(id, opObsLabelsMap)
							}
						case "heldVolumes":
							if len(node.Lhs) >= 1 {
								id, _ := node.Lhs[0].(*ast.Ident)
								set(id, opObsHeldMap)
							}
						case "ensureAgentProbe":
							if len(node.Lhs) >= 2 {
								id, _ := node.Lhs[1].(*ast.Ident)
								set(id, opObsAgentFacts)
							}
						case "facts":
							if len(node.Lhs) >= 1 {
								id, _ := node.Lhs[0].(*ast.Ident)
								set(id, opObsOwnFacts)
							}
						case "DockerBuild":
							if len(node.Lhs) >= 1 {
								id, _ := node.Lhs[0].(*ast.Ident)
								if sel, ok := e.Fun.(*ast.SelectorExpr); ok && (fa.roleOf(sel.X)&opObsAgentFacts != 0 || isIdent(sel.X, "af")) {
									set(id, opReqAgentBuild)
								} else {
									set(id, opObsOwnBuild)
								}
							}
						}
					}
				}
			}
			if len(node.Lhs) == len(node.Rhs) {
				for i := range node.Lhs {
					if id, ok := node.Lhs[i].(*ast.Ident); ok {
						set(id, fa.roleOf(node.Rhs[i]))
					}
				}
			}
		case *ast.ValueSpec:
			if len(node.Names) == len(node.Values) {
				for i := range node.Names {
					set(node.Names[i], fa.roleOf(node.Values[i]))
				}
			}
		}
		return true
	})
	return changed
}

func (fa *funcAnalysis) roleOf(expr ast.Expr) opRole {
	if expr == nil {
		return opNone
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if b := fa.identBind[e]; b != nil {
			return b.role
		}
		return opNone
	case *ast.UnaryExpr:
		return fa.roleOf(e.X)
	case *ast.CompositeLit:
		return fa.roleFromType(e.Type)
	case *ast.SelectorExpr:
		xr := fa.roleOf(e.X)
		switch e.Sel.Name {
		case "Name":
			if xr&opObsFacts != 0 {
				return opObsName
			}
		case "Labels":
			if xr&(opObsFacts|opObsNode) != 0 {
				return opObsLabelsMap
			}
			if xr&(opReqWhereLabels|opReqRoleLabels) != 0 {
				return opReqLabelsMap
			}
		case "Held":
			if xr&opObsFacts != 0 {
				return opObsHeldMap
			}
		case "Docker":
			if xr&opObsFacts != 0 {
				return opObsOwnBuild
			}
		case "Several":
			if xr&opObsFacts != 0 {
				return opObsSeveral
			}
		case "Server":
			if xr&opReqOnServer != 0 {
				return opReqPin
			}
		case "DiscardAttempt":
			return opReqDiscard
		case "Agent":
			if xr&opReqSameDocker != 0 {
				return opReqAgentBuild
			}
		case "HasData":
			return opReqHasData
		case "Pinned":
			return opReqPinned
		case "Key":
			if xr&opReqLabelPair != 0 {
				return opReqLabelKey
			}
		case "Value":
			if xr&opReqLabelPair != 0 {
				return opReqLabelVal
			}
		case "Version", "Commit", "Platform":
			return xr & (opObsOwnBuild | opReqAgentBuild)
		}
	case *ast.IndexExpr:
		mr := fa.roleOf(e.X)
		var out opRole
		if isNodeMap(e.X) {
			out |= opObsNode
		}
		if mr&opObsLabelsMap != 0 {
			out |= opObsLabelVal
		}
		if mr&opObsHeldMap != 0 {
			out |= opObsHeldVal
		}
		if mr&opReqLabelsMap != 0 {
			out |= opReqLabelVal
		}
		if mr&opReqClaimsMap != 0 {
			out |= opReqDiscard
		}
		return out
	case *ast.CallExpr:
		pkg, name, isSel := callTarget(e.Fun)
		if isSel {
			switch name {
			case "LabelsFromMap":
				if pkg == fa.manifestPkg {
					return opReqLabelsMap
				}
			case "NodeLabels", "Pairs":
				return opReqLabelsPairs
			case "serverFacts":
				return opObsFacts
			case "ToLower", "ToUpper", "TrimSpace":
				if len(e.Args) == 1 {
					return fa.roleOf(e.Args[0])
				}
			case "DockerBuild":
				if len(e.Args) == 1 {
					return fa.roleOf(e.Args[0])
				}
			}
		} else if name == "string" && len(e.Args) == 1 {
			return fa.roleOf(e.Args[0])
		}
	case *ast.BinaryExpr:
		if isSeveralNodesCheck(e) {
			return opObsSeveral
		}
	}
	return opNone
}

func (fa *funcAnalysis) subtreeRoles(node ast.Node) opRole {
	var out opRole
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && fa.isSharedEvaluatorCall(call) {
			return false
		}
		if expr, ok := n.(ast.Expr); ok {
			out |= fa.roleOf(expr)
		}
		return true
	})
	return out
}

func (fa *funcAnalysis) isSharedEvaluatorCall(call *ast.CallExpr) bool {
	pkg, name, isSel := callTarget(call.Fun)
	if isSel {
		return fa.manifestPkg != "" && pkg == fa.manifestPkg && (name == "Admit" || name == "Constraints")
	}
	return name == "checkDataLocation"
}

func (fa *funcAnalysis) roleFromType(expr ast.Expr) opRole {
	if expr == nil {
		return opNone
	}
	switch t := expr.(type) {
	case *ast.StarExpr:
		return fa.roleFromType(t.X)
	case *ast.ArrayType:
		if fa.roleFromType(t.Elt)&opReqLabelPair != 0 {
			return opReqLabelsPairs
		}
	case *ast.SelectorExpr:
		switch t.Sel.Name {
		case "ServerFacts":
			return opObsFacts
		case "Node":
			return opObsNode
		case "OnServer":
			return opReqOnServer
		case "OnLabels", "EveryServer":
			return opReqWhereLabels
		case "Labels":
			return opReqLabelsMap
		case "LabelPair":
			return opReqLabelPair
		case "CopyVolume":
			return opReqCopyVolume
		case "SameDocker":
			return opReqSameDocker
		}
	}
	return opNone
}

func paramNameRole(name string) opRole {
	switch name {
	case "server":
		return opReqPin
	case "held":
		return opObsHeldMap
	case "claims":
		return opReqClaimsMap
	default:
		return opNone
	}
}

func isServersCollection(expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		return e.Sel.Name == "Servers"
	case *ast.Ident:
		return e.Name == "servers"
	default:
		return false
	}
}

func isNodesCollection(expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		return e.Sel.Name == "nodes"
	case *ast.Ident:
		return e.Name == "nodes"
	default:
		return false
	}
}

func isNodeMap(expr ast.Expr) bool {
	if sel, ok := ast.Unparen(expr).(*ast.SelectorExpr); ok {
		return sel.Sel.Name == "node"
	}
	return false
}

func isSeveralNodesCheck(b *ast.BinaryExpr) bool {
	if b.Op != token.GEQ && b.Op != token.GTR {
		return false
	}
	call, ok := ast.Unparen(b.X).(*ast.CallExpr)
	if !ok || !isIdent(call.Fun, "len") || len(call.Args) != 1 {
		return false
	}
	arg := ast.Unparen(call.Args[0])
	if sel, ok := arg.(*ast.SelectorExpr); ok && sel.Sel.Name == "nodes" {
		return true
	}
	return isIdent(arg, "nodes")
}

func isIdent(expr ast.Expr, name string) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && id.Name == name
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

func allBlankIdents(ids []*ast.Ident) bool {
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if id == nil || id.Name != "_" {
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

type bypassFixture struct {
	name        string
	site        admissionSite
	src         string
	wantProblem string
}

var admissionGuardBypassFixtures = []bypassFixture{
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
		name: "target equality grouping passes",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) placementRefusal() string {
	target, _ := m.srv.serverName()
	facts := manifest.ServerFacts{Name: target}
	previousName := ""
	for _, a := range m.c.Apps {
		if target == previousName {
			continue
		}
		previousName = target
		for _, srv := range a.Servers {
			if manifest.Admit(manifest.OnServer{Server: srv}, facts) != nil {
				return "bad"
			}
		}
	}
	return ""
}`,
	},
	{
		name: "own build version emptiness check for diagnostic formatting passes",
		site: admissionSite{File: "internal/setup/node_join.go", Receiver: "Session", Function: "checkSameDockerBuild"},
		src: `package setup
import "kedgr/internal/manifest"
func (s *Session) checkSameDockerBuild() (string, error) {
	f, _ := s.facts()
	_, af, _ := s.ensureAgentProbe()
	own, _ := f.DockerBuild()
	theirs, _ := af.DockerBuild()
	if manifest.Admit(
		manifest.SameDocker{Agent: manifest.DockerBuild(theirs)},
		manifest.ServerFacts{Docker: manifest.DockerBuild(own)},
	) != nil {
		if own.Version == "" {
			return "; unknown Docker version", nil
		}
		return "; Docker mismatch", nil
	}
	return "", nil
}`,
	},
	{
		name: "verbose and HasData rendering check passes",
		site: admissionSite{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"},
		src: `package setup
import "kedgr/internal/manifest"
type appRow struct{ HasData, Pinned bool }
func nodePlacementStep(verbose bool, app appRow) error {
	if manifest.Admit(manifest.DataPlacement{HasData: app.HasData, Pinned: app.Pinned}, manifest.ServerFacts{Several: true}) != nil {
		if verbose && app.HasData {
			return errData
		}
		return errPlain
	}
	return nil
}`,
	},
	{
		name: "verbose combined with Admit call passes",
		site: admissionSite{File: "internal/setup/node_join.go", Receiver: "", Function: "nodePlacementStep"},
		src: `package setup
import "kedgr/internal/manifest"
type appRow struct{ HasData, Pinned bool }
func nodePlacementStep(verbose bool, app appRow) (string, string, error) {
	if verbose && manifest.Admit(
		manifest.DataPlacement{HasData: app.HasData, Pinned: app.Pinned},
		manifest.ServerFacts{Several: true},
	) != nil {
		return "", "", errData
	}
	return "", "", nil
}`,
	},
	{
		name: "storing Constraints result into map counts as use",
		site: admissionSite{File: "internal/deploy/spec.go", Receiver: "", Function: "serviceSpec"},
		src: `package deploy
import "kedgr/internal/manifest"
func serviceSpec(where manifest.Where) map[string][]string {
	placement := map[string][]string{}
	placement["Constraints"] = manifest.Constraints(where)
	return placement
}`,
	},
	{
		name: "standalone held lookup in error message passes",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) volumeRefusal(claims map[string]string) string {
	held, _ := m.srv.heldVolumes()
	facts := manifest.ServerFacts{Held: held}
	for _, name := range names {
		want := manifest.CopyVolume{Name: name, DiscardAttempt: claims[name]}
		if manifest.Admit(want, facts) != nil {
			if holder := held[name]; holder != "" {
				return "blocked by " + holder
			}
			return "blocked"
		}
	}
	return ""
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
		name: "reintroduced pin comparison against target is flagged",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) placementRefusal() string {
	target, _ := m.srv.serverName()
	if manifest.Admit(nil, manifest.ServerFacts{Name: target}) != nil {
		return "bad"
	}
	for _, a := range m.c.Apps {
		for _, srv := range a.Servers {
			if srv != target {
				return "wrong"
			}
		}
	}
	return ""
}`,
		wantProblem: "migrateRun.placementRefusal must not compare server pins directly against observed server name",
	},
	{
		name: "pin comparison against facts.Name beside used label Admit is flagged",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) placementRefusal() string {
	target, _ := m.srv.serverName()
	facts := manifest.ServerFacts{Name: target, Labels: map[string]string{"kedgr.server": target}}
	for _, a := range m.c.Apps {
		for _, srv := range a.Servers {
			if srv != facts.Name {
				return "wrong"
			}
		}
		for _, r := range a.Labels {
			want := manifest.OnLabels{Labels: manifest.LabelsFromMap(r.Labels)}
			if manifest.Admit(want, facts) != nil {
				return "missing"
			}
		}
	}
	return ""
}`,
		wantProblem: "migrateRun.placementRefusal must not compare server pins directly against observed server name",
	},
	{
		name: "local lookup matcher on facts.Labels is flagged",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) placementRefusal() string {
	target, _ := m.srv.serverName()
	facts := manifest.ServerFacts{Name: target, Labels: map[string]string{"kedgr.server": target}}
	for _, a := range m.c.Apps {
		for _, srv := range a.Servers {
			if manifest.Admit(manifest.OnServer{Server: srv}, facts) != nil {
				return "wrong"
			}
		}
		for _, r := range a.Labels {
			want := manifest.OnLabels{Labels: manifest.LabelsFromMap(r.Labels)}
			for _, p := range want.Labels.Pairs() {
				got, ok := facts.Labels[p.Key]
				if !ok || got != p.Value {
					return "missing"
				}
			}
		}
	}
	return ""
}`,
		wantProblem: "migrateRun.placementRefusal must not compare required and observed node labels directly",
	},
	{
		name: "local label matcher over pc.nodes beside empty-cluster Admit is flagged",
		site: admissionSite{File: "internal/deploy/placement.go", Receiver: "placementView", Function: "check"},
		src: `package deploy
import "kedgr/internal/manifest"
func (pc placementView) check(where manifest.Where) error {
	var matching []any
	switch w := where.(type) {
	case manifest.OnLabels, manifest.EveryServer:
		if len(pc.nodes) == 0 && manifest.Admit(w, manifest.ServerFacts{}) == manifest.InvalidRequirement {
			return errPlacementCheck
		}
		for _, n := range pc.nodes {
			matches := true
			for _, p := range w.NodeLabels().Pairs() {
				if n.Labels[p.Key] != p.Value {
					matches = false
					break
				}
			}
			if matches {
				matching = append(matching, n)
			}
		}
	}
	_ = matching
	return nil
}`,
		wantProblem: "placementView.check must not compare required and observed node labels directly",
	},
	{
		name: "local Docker build comparison is flagged",
		site: admissionSite{File: "internal/setup/node_join.go", Receiver: "Session", Function: "checkSameDockerBuild"},
		src: `package setup
import "kedgr/internal/manifest"
func (s *Session) checkSameDockerBuild() (string, error) {
	f, _ := s.facts()
	_, af, _ := s.ensureAgentProbe()
	own, _ := f.DockerBuild()
	theirs, _ := af.DockerBuild()
	if manifest.Admit(
		manifest.SameDocker{Agent: manifest.DockerBuild(theirs)},
		manifest.ServerFacts{Docker: manifest.DockerBuild(own)},
	) != nil {
		return "", nil
	}
	if own == theirs {
		return "", nil
	}
	return "", nil
}`,
		wantProblem: "Session.checkSameDockerBuild must not compare local and agent Docker builds directly",
	},
	{
		name: "copied volume predicate on held map is flagged",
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
		wantProblem: "migrateRun.volumeRefusal must not compare held volume attempts against discard claims directly",
	},
	{
		name: "copied held-attempt predicate on facts.Held beside used Admit is flagged",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) volumeRefusal(claims map[string]string) string {
	held, _ := m.srv.heldVolumes()
	facts := manifest.ServerFacts{Held: held}
	for _, name := range names {
		want := manifest.CopyVolume{Name: name, DiscardAttempt: claims[name]}
		if manifest.Admit(want, facts) != nil {
			return "admit"
		}
		if attempt, ok := facts.Held[name]; ok && (want.DiscardAttempt == "" || attempt != want.DiscardAttempt) {
			return "blocked"
		}
	}
	return ""
}`,
		wantProblem: "migrateRun.volumeRefusal must not compare held volume attempts against discard claims directly",
	},
	{
		name: "range loop over facts.Held beside used Admit is flagged",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "volumeRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) volumeRefusal(claims map[string]string) string {
	held, _ := m.srv.heldVolumes()
	facts := manifest.ServerFacts{Held: held}
	for _, name := range names {
		want := manifest.CopyVolume{Name: name, DiscardAttempt: claims[name]}
		if manifest.Admit(want, facts) != nil {
			return "admit"
		}
	}
	for name, attempt := range facts.Held {
		if claims[name] == "" || attempt != claims[name] {
			return migrateVolumeInTheWay
		}
	}
	return ""
}`,
		wantProblem: "migrateRun.volumeRefusal must not compare held volume attempts against discard claims directly",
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
		name: "discarded result sharing identifier name with consumed switch binding is flagged",
		site: admissionSite{File: "internal/cli/migrate_run.go", Receiver: "migrateRun", Function: "placementRefusal"},
		src: `package cli
import "kedgr/internal/manifest"
func (m *migrateRun) placementRefusal() string {
	target, _ := m.srv.serverName()
	facts := manifest.ServerFacts{Name: target, Labels: map[string]string{"kedgr.server": target}}
	for _, a := range m.c.Apps {
		for _, srv := range a.Servers {
			reason := manifest.Admit(manifest.OnServer{Server: srv}, facts)
			_ = reason
		}
		for _, r := range a.Labels {
			want := manifest.OnLabels{Labels: manifest.LabelsFromMap(r.Labels)}
			switch reason := manifest.Admit(want, facts).(type) {
			case nil:
			case manifest.MissingLabels:
				return render(reason)
			}
		}
	}
	return ""
}`,
		wantProblem: "migrateRun.placementRefusal discards the result of manifest.Admit",
	},
	{
		name: "missing expected declaration is flagged",
		site: admissionSite{File: "internal/deploy/handoff.go", Receiver: "", Function: "handoffPlacement"},
		src: `package deploy
func unrelated() {}
`,
		wantProblem: "expected admission site handoffPlacement not found",
	},
}

func TestPlacementAdmissionGuardDetectsBypasses(t *testing.T) {
	for _, tc := range admissionGuardBypassFixtures {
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
