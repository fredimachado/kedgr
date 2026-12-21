package deploy

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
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

// legacyFailureCalls counts calls to the transitional string constructors (failedAt, failedOutcomeAt)
// per file, excluding the forwarding call inside failedAt itself.
func legacyFailureCalls(fset *token.FileSet, files []*ast.File, info *types.Info, legacy ...types.Object) map[string]int {
	counts := map[string]int{}
	for _, file := range files {
		name := filepath.Base(fset.File(file.Pos()).Name())
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && slices.Contains(legacy, info.Defs[fn.Name]) {
				continue
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				var obj types.Object
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					obj = info.Uses[fun]
				case *ast.SelectorExpr:
					obj = info.Uses[fun.Sel]
				}
				if obj != nil && slices.Contains(legacy, obj) {
					counts[name]++
				}
				return true
			})
		}
	}
	return counts
}

// legacyFailureCallBaseline freezes the remaining unmigrated callers of failedAt/failedOutcomeAt.
// Subsequent slices shrink this table until slice 7 deletes the transitional constructors.
var legacyFailureCallBaseline = map[string]int{
	"adopt.go":           1,
	"cancel.go":          1,
	"compose.go":         3,
	"compose_ingress.go": 1,
	"controller.go":      3,
	"destroy.go":         7,
	"execute.go":         7,
	"execute_phases.go":  44,
	"handoff.go":         14,
	"ingress_ops.go":     5,
	"operations.go":      20,
	"remove.go":          10,
	"resolve.go":         1,
	"restore.go":         12,
	"run.go":             8,
	"schema_revert.go":   14,
	"units.go":           3,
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

	gotLegacy := legacyFailureCalls(pkg.Fset, pkg.Syntax, pkg.TypesInfo, scope.Lookup("failedAt"), scope.Lookup("failedOutcomeAt"))
	for file, count := range gotLegacy {
		want, ok := legacyFailureCallBaseline[file]
		if !ok {
			t.Errorf("%s: new caller of transitional failedAt/failedOutcomeAt (%d calls); use failureAt/failureOutcomeAt", file, count)
			continue
		}
		if count > want {
			t.Errorf("%s: legacy failedAt/failedOutcomeAt call count grew from %d to %d; use failureAt/failureOutcomeAt", file, want, count)
		}
	}
	for file, want := range legacyFailureCallBaseline {
		if got := gotLegacy[file]; got != want {
			t.Errorf("%s: legacyFailureCallBaseline has %d, actual %d (update shrinking baseline)", file, want, got)
		}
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

	t.Run("detects new legacy constructor caller", func(t *testing.T) {
		fset := token.NewFileSet()
		src := `package fixture
type Outcome struct{ State string }
func failedAt(s string) Outcome { return Outcome{State: "failed"} }
func caller() Outcome { return failedAt("x") }
`
		file, err := parser.ParseFile(fset, "new_caller.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
		pkg, err := new(types.Config).Check("fixture", fset, []*ast.File{file}, info)
		if err != nil {
			t.Fatal(err)
		}
		counts := legacyFailureCalls(fset, []*ast.File{file}, info, pkg.Scope().Lookup("failedAt"))
		if counts["new_caller.go"] != 1 {
			t.Fatalf("legacyFailureCalls = %+v, want new_caller.go=1", counts)
		}
	})
}
