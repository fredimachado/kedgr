package deploy

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// Outcome.State writes must choose a known non-failure state or pass through an approved
// failure constructor. This also covers new operation kinds outside the matrix.
func failureWrites(files []*ast.File, info *types.Info, outcome types.Type, constructors ...types.Object) []token.Pos {
	var found []token.Pos
	stateField := func(expr ast.Expr) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "State" {
			return false
		}
		selection := info.Selections[sel]
		if selection == nil {
			return false
		}
		receiver := selection.Recv()
		if ptr, ok := receiver.(*types.Pointer); ok {
			receiver = ptr.Elem()
		}
		return types.Identical(receiver, outcome)
	}
	allowed := func(expr ast.Expr) bool {
		value := info.Types[expr].Value
		if value == nil || value.Kind() != constant.String {
			return false
		}
		switch constant.StringVal(value) {
		case "", "succeeded", "running", "recovery_required", "rolled_back", "interrupted":
			return true
		}
		return false
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && slices.Contains(constructors, info.Defs[fn.Name]) {
				continue
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.CompositeLit:
					if !types.Identical(info.TypeOf(n), outcome) {
						break
					}
					for _, element := range n.Elts {
						field, ok := element.(*ast.KeyValueExpr)
						if !ok {
							found = append(found, element.Pos())
							continue
						}
						if key, ok := field.Key.(*ast.Ident); ok && key.Name == "State" && !allowed(field.Value) {
							found = append(found, field.Value.Pos())
						}
					}
				case *ast.AssignStmt:
					for i, lhs := range n.Lhs {
						if stateField(lhs) && (len(n.Lhs) != len(n.Rhs) || !allowed(n.Rhs[i])) {
							found = append(found, lhs.Pos())
						}
					}
				case *ast.UnaryExpr:
					if n.Op == token.AND && stateField(n.X) {
						found = append(found, n.Pos())
					}
				case *ast.CallExpr:
					if info.Types[n.Fun].IsType() && types.Identical(info.TypeOf(n), outcome) {
						found = append(found, n.Pos())
					}
				}
				return true
			})
		}
	}
	return found
}

type legacyCallSite struct {
	file string
	fn   string
}

func funcDeclName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	expr := fn.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		expr = idx.X
	}
	if idxList, ok := expr.(*ast.IndexListExpr); ok {
		expr = idxList.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// legacyFailureCalls counts direct calls to the transitional string constructors (failedAt,
// failedOutcomeAt) per (file, enclosing function), excluding the definitions themselves, and
// reports any non-call reference such as a function value or alias.
func legacyFailureCalls(fset *token.FileSet, files []*ast.File, info *types.Info, legacy ...types.Object) (map[legacyCallSite]int, []token.Pos) {
	counts := map[legacyCallSite]int{}
	var nonCalls []token.Pos
	for _, file := range files {
		name := filepath.Base(fset.File(file.Pos()).Name())
		for _, decl := range file.Decls {
			fnName := "<package>"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if slices.Contains(legacy, info.Defs[fn.Name]) {
					continue
				}
				fnName = funcDeclName(fn)
			}
			directCalls := map[*ast.Ident]bool{}
			ast.Inspect(decl, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					directCalls[fun] = true
				case *ast.SelectorExpr:
					directCalls[fun.Sel] = true
				}
				return true
			})
			ast.Inspect(decl, func(node ast.Node) bool {
				ident, ok := node.(*ast.Ident)
				if !ok {
					return true
				}
				obj := info.Uses[ident]
				if obj == nil || !slices.Contains(legacy, obj) {
					return true
				}
				if directCalls[ident] {
					counts[legacyCallSite{file: name, fn: fnName}]++
				} else {
					nonCalls = append(nonCalls, ident.Pos())
				}
				return true
			})
		}
	}
	return counts, nonCalls
}

func checkLegacyFailureBaseline(fset *token.FileSet, got map[legacyCallSite]int, nonCalls []token.Pos, baseline map[legacyCallSite]int) []string {
	var problems []string
	for _, pos := range nonCalls {
		problems = append(problems, fmt.Sprintf("%s: non-call reference to transitional failedAt/failedOutcomeAt; call failureAt/failureOutcomeAt directly", fset.Position(pos)))
	}
	sites := make([]legacyCallSite, 0, len(got))
	for site := range got {
		sites = append(sites, site)
	}
	sort.Slice(sites, func(i, j int) bool {
		if sites[i].file != sites[j].file {
			return sites[i].file < sites[j].file
		}
		return sites[i].fn < sites[j].fn
	})
	for _, site := range sites {
		count := got[site]
		want, ok := baseline[site]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s (%s): new caller of transitional failedAt/failedOutcomeAt (%d calls); use failureAt/failureOutcomeAt", site.file, site.fn, count))
			continue
		}
		if count > want {
			problems = append(problems, fmt.Sprintf("%s (%s): legacy failedAt/failedOutcomeAt call count grew from %d to %d; use failureAt/failureOutcomeAt", site.file, site.fn, want, count))
		}
	}
	return problems
}

// legacyFailureCallBaseline freezes the remaining unmigrated callers of failedAt/failedOutcomeAt
// by file and enclosing function. Subsequent slices shrink this table until slice 7 deletes the
// transitional constructors.
var legacyFailureCallBaseline = map[legacyCallSite]int{
	{file: "adopt.go", fn: "applyAdoptionRefusal"}:                      1,
	{file: "cancel.go", fn: "conclude"}:                                 1,
	{file: "compose.go", fn: "Controller.runCompose"}:                   1,
	{file: "compose.go", fn: "failedWith"}:                              2,
	{file: "compose_ingress.go", fn: "Controller.finishComposePublish"}: 1,
	{file: "controller.go", fn: "Controller.Recover"}:                   2,
	{file: "controller.go", fn: "Controller.recoverBarrier"}:            1,
	{file: "destroy.go", fn: "Controller.removeContainersAndImages"}:    4,
	{file: "destroy.go", fn: "Controller.runDestroy"}:                   3,
	{file: "execute.go", fn: "Controller.execute"}:                      3,
	{file: "execute.go", fn: "Controller.runDeploy"}:                    3,
	{file: "execute_phases.go", fn: "Controller.ensureDeployVolumes"}:   1,
	{file: "execute_phases.go", fn: "Controller.finishDeployRelease"}:   3,
	{file: "execute_phases.go", fn: "Controller.planRoleWork"}:          20,
	{file: "execute_phases.go", fn: "Controller.prepareDeployRoles"}:    9,
	{file: "execute_phases.go", fn: "Controller.rollDeployRoles"}:       1,
	{file: "execute_phases.go", fn: "Controller.runAdoption"}:           6,
	{file: "execute_phases.go", fn: "Controller.runDeployPre"}:          3,
	{file: "execute_phases.go", fn: "Controller.unwindDeploy"}:          1,
	{file: "handoff.go", fn: "Controller.runHandoffPull"}:               7,
	{file: "handoff.go", fn: "Controller.runPark"}:                      7,
	{file: "ingress_ops.go", fn: "Controller.runIngress"}:               4,
	{file: "ingress_ops.go", fn: "Controller.runIngressRemoval"}:        1,
	{file: "operations.go", fn: "Controller.rollRestartUnit"}:           3,
	{file: "operations.go", fn: "Controller.runExec"}:                   8,
	{file: "operations.go", fn: "Controller.runOperation"}:              9,
	{file: "remove.go", fn: "Controller.removeApp"}:                     6,
	{file: "remove.go", fn: "Controller.removeRetainedVolumes"}:         1,
	{file: "remove.go", fn: "Controller.runRemove"}:                     1,
	{file: "remove.go", fn: "removeFailure"}:                            2,
	{file: "resolve.go", fn: "Controller.ResolveRecovery"}:              1,
	{file: "restore.go", fn: "Controller.runRestore"}:                   7,
	{file: "restore.go", fn: "Controller.runRestoreCommand"}:            5,
	{file: "run.go", fn: "Controller.runRun"}:                           8,
	{file: "schema_revert.go", fn: "Controller.runSchemaRevert"}:        14,
	{file: "units.go", fn: "Controller.surplusUnits"}:                   3,
}

func TestControllerFailuresUseFailureConstructor(t *testing.T) {
	loaded, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports}, "kedgr/internal/deploy")
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(loaded) != 0 || len(loaded) != 1 {
		t.Fatal("load deploy package")
	}
	pkg := loaded[0]
	outcome := pkg.Imports["kedgr/internal/state"].Types.Scope().Lookup("Outcome").Type()
	scope := pkg.Types.Scope()
	for _, pos := range failureWrites(pkg.Syntax, pkg.TypesInfo, outcome, scope.Lookup("failureOutcomeAt"), scope.Lookup("failedOutcomeAt")) {
		t.Errorf("%s: construct failed outcomes through failureAt or failureOutcomeAt so every operation kind records its failed step", pkg.Fset.Position(pos))
	}

	gotLegacy, nonCalls := legacyFailureCalls(pkg.Fset, pkg.Syntax, pkg.TypesInfo, scope.Lookup("failedAt"), scope.Lookup("failedOutcomeAt"))
	for _, problem := range checkLegacyFailureBaseline(pkg.Fset, gotLegacy, nonCalls, legacyFailureCallBaseline) {
		t.Error(problem)
	}
}

func TestFailureConstructorGuardDetectsBypasses(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"literal", `return Outcome{State: "failed"}`, 1},
		{"constant alias", `const state = "failed"; return Outcome{State: state}`, 1},
		{"dynamic state", `state := "failed"; return Outcome{State: state}`, 1},
		{"assignment", `o := Outcome{}; o.State = "failed"; return o`, 1},
		{"tuple assignment", `o := Outcome{}; o.State, o.Reason = "failed", ""; return o`, 1},
		{"field address", `o := Outcome{}; p := &o.State; *p = "failed"; return o`, 1},
		{"conversion", `return Outcome(struct{State, Reason string}{State: "failed"})`, 1},
		{"successful outcome", `return Outcome{State: "succeeded"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "fixture.go", "package fixture; type Outcome struct{State, Reason string}; func operation() Outcome {"+tc.body+"}", 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
			pkg, err := new(types.Config).Check("fixture", fset, []*ast.File{file}, info)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(failureWrites([]*ast.File{file}, info, pkg.Scope().Lookup("Outcome").Type())); got != tc.want {
				t.Fatalf("found %d unguarded writes, want %d", got, tc.want)
			}
		})
	}

	checkFixture := func(t *testing.T, filename, src string, baseline map[legacyCallSite]int) []string {
		t.Helper()
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, filename, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
		pkg, err := new(types.Config).Check("fixture", fset, []*ast.File{file}, info)
		if err != nil {
			t.Fatal(err)
		}
		counts, nonCalls := legacyFailureCalls(fset, []*ast.File{file}, info, pkg.Scope().Lookup("failedAt"))
		return checkLegacyFailureBaseline(fset, counts, nonCalls, baseline)
	}

	t.Run("same-file substitution fails", func(t *testing.T) {
		src := `package fixture
type Outcome struct{ State string }
func failedAt(s string) Outcome { return Outcome{State: "failed"} }
func oldCaller() Outcome { return Outcome{State: "succeeded"} }
func newCaller() Outcome { return failedAt("x") }
`
		baseline := map[legacyCallSite]int{{file: "sample.go", fn: "oldCaller"}: 1}
		problems := checkFixture(t, "sample.go", src, baseline)
		if len(problems) != 1 || !strings.Contains(problems[0], "newCaller") {
			t.Fatalf("problems = %v, want 1 error naming newCaller", problems)
		}
	})

	t.Run("function alias and value references fail", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"local alias", `f := failedAt; return f("x")`},
			{"passed as argument", `use := func(fn func(string) Outcome) Outcome { return fn("x") }; return use(failedAt)`},
			{"parenthesized call", `return (failedAt)("x")`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				src := `package fixture
type Outcome struct{ State string }
func failedAt(s string) Outcome { return Outcome{State: "failed"} }
func oldCaller() Outcome { ` + tc.body + ` }
`
				baseline := map[legacyCallSite]int{{file: "sample.go", fn: "oldCaller"}: 1}
				problems := checkFixture(t, "sample.go", src, baseline)
				if len(problems) == 0 || !strings.Contains(problems[0], "non-call reference") {
					t.Fatalf("problems = %v, want non-call reference error", problems)
				}
			})
		}
	})

	t.Run("removed caller passes as baseline shrinks", func(t *testing.T) {
		src := `package fixture
type Outcome struct{ State string }
func failedAt(s string) Outcome { return Outcome{State: "failed"} }
func oldCaller() Outcome { return Outcome{State: "succeeded"} }
func shrunkCaller() Outcome { return failedAt("x") }
`
		baseline := map[legacyCallSite]int{
			{file: "sample.go", fn: "oldCaller"}:    1,
			{file: "sample.go", fn: "shrunkCaller"}: 2,
		}
		if problems := checkFixture(t, "sample.go", src, baseline); len(problems) != 0 {
			t.Fatalf("removed/shrunk callers failed: %v", problems)
		}
	})
}
