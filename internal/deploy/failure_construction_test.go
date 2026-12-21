package deploy

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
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
	for _, pos := range failureWrites(pkg.Syntax, pkg.TypesInfo, outcome, scope.Lookup("failedOutcomeAt")) {
		t.Errorf("%s: construct failed outcomes through failedAt or failedOutcomeAt so every operation kind records its failed step", pkg.Fset.Position(pos))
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
}
