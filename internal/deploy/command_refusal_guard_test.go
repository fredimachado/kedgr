package deploy_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"
)

// evidenceConstructorOwners maps each reviewed internal/reason evidence constructor
// to the sole production owner ("<pkgPath>.<Decl>" or "<pkgPath>.<Recv>.<Method>")
// permitted to reference it.
var evidenceConstructorOwners = map[string]string{
	"CommandRefusal":        "kedgr/internal/deploy.commandReason",
	"CaptureTaskExcerpt":    "kedgr/internal/deploy.taskExcerptCapturer.capture",
	"CaptureCommandExcerpt": "kedgr/internal/deploy.Controller.captureCommandTail",
}

func evidenceConstructorRefs(files []*ast.File, info *types.Info, pkgPath string, targets map[types.Object]string) map[string][]string {
	refs := map[string][]string{}
	for _, f := range files {
		for _, decl := range f.Decls {
			owner := pkgPath + "." + packageLevel
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name := fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					recv := fn.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					if id, ok := recv.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				}
				owner = pkgPath + "." + name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				obj := info.Uses[id]
				if obj == nil {
					return true
				}
				if ctorName, ok := targets[obj]; ok {
					refs[ctorName] = append(refs[ctorName], owner)
				}
				return true
			})
		}
	}
	return refs
}

func TestCommandRefusalOwnershipGuard(t *testing.T) {
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps,
	}
	loaded, err := packages.Load(cfg,
		"kedgr/internal/reason",
		"kedgr/internal/deploy",
		"kedgr/internal/agent",
		"kedgr/internal/backup",
		"kedgr/internal/jobs",
		"kedgr/internal/state",
		"kedgr/internal/cli",
	)
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(loaded) != 0 {
		t.Fatal("loading internal packages failed")
	}

	var reasonPkg *types.Package
	for _, pkg := range loaded {
		if pkg.PkgPath == "kedgr/internal/reason" {
			reasonPkg = pkg.Types
			break
		}
	}
	if reasonPkg == nil {
		t.Fatal("kedgr/internal/reason package not loaded")
	}

	targets := map[types.Object]string{}
	for name := range evidenceConstructorOwners {
		obj := reasonPkg.Scope().Lookup(name)
		if obj == nil {
			t.Fatalf("kedgr/internal/reason does not export %s", name)
		}
		targets[obj] = name
	}

	seen := map[string][]string{}
	for _, pkg := range loaded {
		if pkg.PkgPath == "kedgr/internal/reason" {
			continue
		}
		for ctor, owners := range evidenceConstructorRefs(pkg.Syntax, pkg.TypesInfo, pkg.PkgPath, targets) {
			seen[ctor] = append(seen[ctor], owners...)
		}
	}

	for _, ctor := range slices.Sorted(maps.Keys(evidenceConstructorOwners)) {
		wantOwner := evidenceConstructorOwners[ctor]
		owners := seen[ctor]
		if len(owners) == 0 {
			t.Errorf("reason.%s has no production reference; expected owner %s", ctor, wantOwner)
			continue
		}
		for _, got := range owners {
			if got != wantOwner {
				t.Errorf("unauthorized reference to reason.%s in %s; only %s may reference it", ctor, got, wantOwner)
			}
		}
	}

	// Negative bypass fixtures: verify the object-reference guard catches direct calls,
	// aliased imports, function values, and package-level bindings.
	t.Run("detects unauthorized CommandRefusal bypasses", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "direct call from unauthorized function",
				src: `package bypass
import "kedgr/internal/reason"
func sneak(r reason.Reason) reason.Reason { return reason.CommandRefusal(r) }
`,
			},
			{
				name: "aliased import call",
				src: `package bypass
import pub "kedgr/internal/reason"
func sneak(r pub.Reason) pub.Reason { return pub.CommandRefusal(r) }
`,
			},
			{
				name: "function value binding",
				src: `package bypass
import "kedgr/internal/reason"
func sneak(r reason.Reason) reason.Reason {
	fn := reason.CommandRefusal
	return fn(r)
}
`,
			},
			{
				name: "package-level binding",
				src: `package bypass
import "kedgr/internal/reason"
var promoted = reason.CommandRefusal
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset := token.NewFileSet()
				file, err := parser.ParseFile(fset, "bypass.go", tc.src, 0)
				if err != nil {
					t.Fatal(err)
				}
				info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
				conf := types.Config{
					Importer: importerFunc(func(path string) (*types.Package, error) {
						if path == "kedgr/internal/reason" {
							return reasonPkg, nil
						}
						return nil, nil
					}),
				}
				if _, err := conf.Check("kedgr/internal/bypass", fset, []*ast.File{file}, info); err != nil {
					t.Fatalf("typecheck bypass fixture: %v", err)
				}
				got := evidenceConstructorRefs([]*ast.File{file}, info, "kedgr/internal/bypass", targets)
				if len(got["CommandRefusal"]) == 0 {
					t.Fatalf("guard missed bypass %q", tc.name)
				}
			})
		}
	})
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
