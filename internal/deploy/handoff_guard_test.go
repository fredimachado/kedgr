package deploy_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// handoffHostTakers are the exported handoff methods that return no error, so they cannot return soleHost's refusal:
// each takes the Host that SoleHost returned to its caller instead (plan section 2.7).
var handoffHostTakers = map[string]bool{"HandoffProgress": true, "HandoffServers": true, "HandoffStartable": true, "HandoffTarget": true}

// soleHostFirst reports whether body starts with a soleHost call on recv whose error is returned at once: either
// `if _, err := recv.soleHost(ctx); err != nil { return ..., err }`, or `h, err := recv.soleHost(ctx)` followed by
// `if err != nil { return ..., err }`.
func soleHostFirst(recv string, body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	isCall := func(s ast.Stmt) bool {
		as, ok := s.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) != 2 {
			return false
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "soleHost" {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		errID, errOK := as.Lhs[1].(*ast.Ident)
		return ok && id.Name == recv && errOK && errID.Name == "err"
	}
	returnsErr := func(s *ast.IfStmt) bool {
		cond, ok := s.Cond.(*ast.BinaryExpr)
		if !ok || cond.Op != token.NEQ || len(s.Body.List) != 1 || s.Else != nil {
			return false
		}
		if x, ok := cond.X.(*ast.Ident); !ok || x.Name != "err" {
			return false
		}
		if y, ok := cond.Y.(*ast.Ident); !ok || y.Name != "nil" {
			return false
		}
		ret, ok := s.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return false
		}
		last, ok := ret.Results[len(ret.Results)-1].(*ast.Ident)
		return ok && last.Name == "err"
	}
	if s, ok := body.List[0].(*ast.IfStmt); ok {
		return s.Init != nil && isCall(s.Init) && returnsErr(s)
	}
	if !isCall(body.List[0]) || len(body.List) < 2 {
		return false
	}
	s, ok := body.List[1].(*ast.IfStmt)
	return ok && s.Init == nil && returnsErr(s)
}

// takesHost reports whether a function has a parameter of type Host.
func takesHost(fn *ast.FuncDecl) bool {
	for _, p := range fn.Type.Params.List {
		if id, ok := p.Type.(*ast.Ident); ok && id.Name == "Host" {
			return true
		}
	}
	return false
}

// controllerReceiver reports whether fn is a method of Controller, by pointer or by value, and the receiver's name, ""
// when it has none. A blank receiver is named "_", which no soleHost call can use.
func controllerReceiver(fn *ast.FuncDecl) (recv string, ok bool) {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return "", false
	}
	field := fn.Recv.List[0]
	typ := field.Type
	if star, isStar := typ.(*ast.StarExpr); isStar {
		typ = star.X
	}
	if id, isIdent := typ.(*ast.Ident); !isIdent || id.Name != "Controller" {
		return "", false
	}
	if len(field.Names) == 1 {
		recv = field.Names[0].Name
	}
	return recv, true
}

// handoffGuardProblems checks every exported Controller method of a parsed handoff file, whatever its receiver's form:
// it starts with soleHost and returns its refusal, or it is one of handoffHostTakers and takes a Host. A method without a
// receiver name cannot call soleHost, so it fails. takers records the takers found; guarded counts the guarded methods.
func handoffGuardProblems(fset *token.FileSet, f *ast.File, takers map[string]bool) (problems []string, guarded int) {
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || !fn.Name.IsExported() {
			continue
		}
		recv, ok := controllerReceiver(fn)
		if !ok {
			continue
		}
		switch {
		case handoffHostTakers[fn.Name.Name]:
			takers[fn.Name.Name] = true
			if !takesHost(fn) {
				problems = append(problems, fmt.Sprintf("%s: %s returns no error, so it takes the Host SoleHost returned to its caller", fset.Position(fn.Pos()), fn.Name.Name))
			}
		case recv != "" && soleHostFirst(recv, fn.Body):
			guarded++
		default:
			problems = append(problems, fmt.Sprintf("%s: %s does not start with a soleHost(ctx) call on its receiver and return its refusal", fset.Position(fn.Pos()), fn.Name.Name))
		}
	}
	return problems, guarded
}

// kedgr migrate moves an environment whose cluster has one server, and refuses before it reads or writes anything. Every
// exported Controller method of handoff*.go starts with a soleHost call whose refusal it returns; the three that return
// no error take the Host SoleHost returned to their caller (plan section 2.7).
func TestEveryHandoffEntryRefusesSeveralServers(t *testing.T) {
	files, err := filepath.Glob("handoff*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	guarded, takers := 0, map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		problems, n := handoffGuardProblems(fset, f, takers)
		for _, p := range problems {
			t.Error(p)
		}
		guarded += n
	}
	if got := slices.Sorted(maps.Keys(takers)); !slices.Equal(got, slices.Sorted(maps.Keys(handoffHostTakers))) {
		t.Errorf("the methods that take a Host are %v, want %v", got, slices.Sorted(maps.Keys(handoffHostTakers)))
	}
	if guarded == 0 {
		t.Error("no handoff entry found: the guard reads the wrong files")
	}
}
