package deploy

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"testing"
)

// Outcome.State writes must choose a known non-failure state or pass through an approved
// failure constructor. This also covers new operation kinds outside the matrix.
func failureWrites(files []*ast.File, info *types.Info, outcome types.Type, constructors ...types.Object) []token.Pos {
	var found []token.Pos
	stateFieldObj := resolveStructFieldObj(outcome, "State")
	if stateFieldObj == nil {
		return nil
	}
	allowed := func(expr ast.Expr) bool {
		value := info.Types[unwrapParens(expr)].Value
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
			walkLocalBindings(decl, info, func(b localBinding) {
				if !selectsFieldObj(b.target, info, stateFieldObj) {
					return
				}
				if b.isAddr || b.untrusted || b.multiRHS || b.rhs == nil || !allowed(b.rhs) {
					found = append(found, b.pos)
				}
			})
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
	loaded := loadGuardPackages(t)
	if _, ok := loaded["kedgr/cmd/kedgr"]; !ok {
		t.Fatal("shared module loader missed kedgr/cmd/kedgr")
	}
	deployPkg := loaded["kedgr/internal/deploy"]
	statePkg := loaded["kedgr/internal/state"]
	outcome := statePkg.Types.Scope().Lookup("Outcome").Type()
	failedOutcomeAtObj := deployPkg.Types.Scope().Lookup("failedOutcomeAt")
	for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
		pkg := loaded[pkgPath]
		for _, pos := range failureWrites(pkg.Syntax, pkg.TypesInfo, outcome, failedOutcomeAtObj) {
			t.Errorf("%s: construct failed outcomes through failedAt or failedOutcomeAt so every operation kind records its failed step", pkg.Fset.Position(pos))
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
		{"parenthesized field address", `o := Outcome{}; p := &(o.State); *p = "failed"; return o`, 1},
		{"promoted embedded field", `type wrap struct { Outcome }; var w wrap; w.State = "failed"; return w.Outcome`, 1},
		{"pointer alias", `type P = *Outcome; o := Outcome{}; var p P = &o; p.State = "failed"; return o`, 1},
		{"range write", `states := []string{"failed"}; var out Outcome; for _, out.State = range states {}; return out`, 1},
		{"conversion", `return Outcome(struct{State, Reason string}{State: "failed"})`, 1},
		{"successful outcome", `return Outcome{State: "succeeded"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "fixture.go", "package fixture; type Outcome struct{State, Reason string}; func operation() Outcome {"+tc.body+"}", 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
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
