package gittest

import (
	"errors"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// gitStarts returns each call of exec.Command and exec.CommandContext in the files of one package whose program is git: a
// constant, or a variable that the package sets to one or to the answer of exec.LookPath. It does not see a name that comes
// from a parameter, a field, a list, another function or another package, an exec.Cmd built by hand, a dot import of
// os/exec, or a git that a shell script or another program starts.
func gitStarts(fset *token.FileSet, files []*ast.File) []token.Position {
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	// Imports stay unresolved. Constants, variables and the names of the imports are known without them.
	config := types.Config{Importer: noImports{}, Error: func(error) {}}
	_, _ = config.Check(files[0].Name.Name, fset, files, info)

	execCall := func(expr ast.Expr) (*ast.CallExpr, string) {
		call, ok := ast.Unparen(expr).(*ast.CallExpr)
		if !ok {
			return nil, ""
		}
		selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return nil, ""
		}
		name, ok := selector.X.(*ast.Ident)
		if !ok {
			return nil, ""
		}
		if pkg, ok := info.Uses[name].(*types.PkgName); !ok || pkg.Imported().Path() != "os/exec" {
			return nil, ""
		}
		return call, selector.Sel.Name
	}
	holders := map[types.Object]bool{}
	isGit := func(expr ast.Expr) bool {
		expr = ast.Unparen(expr)
		if value := info.Types[expr].Value; value != nil && value.Kind() == constant.String {
			program := path.Base(strings.ReplaceAll(constant.StringVal(value), `\`, "/"))
			return strings.TrimSuffix(strings.ToLower(program), ".exe") == "git"
		}
		name, ok := expr.(*ast.Ident)
		return ok && holders[info.ObjectOf(name)]
	}
	hold := func(target, value ast.Expr) {
		name, ok := target.(*ast.Ident)
		if !ok || info.ObjectOf(name) == nil {
			return
		}
		call, function := execCall(value)
		if isGit(value) || function == "LookPath" && len(call.Args) == 1 && isGit(call.Args[0]) {
			holders[info.ObjectOf(name)] = true
		}
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				for i, value := range n.Rhs {
					hold(n.Lhs[i], value)
				}
			case *ast.ValueSpec:
				for i, value := range n.Values {
					hold(n.Names[i], value)
				}
			}
			return true
		})
	}

	var found []token.Position
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			expr, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			call, function := execCall(expr)
			program := map[string]int{"Command": 0, "CommandContext": 1}
			if i, ok := program[function]; ok && call == n && len(call.Args) > i && isGit(call.Args[i]) {
				found = append(found, fset.Position(call.Pos()))
			}
			return true
		})
	}
	return found
}

type noImports struct{}

func (noImports) Import(string) (*types.Package, error) { return nil, errors.New("not loaded") }

// isTestCode reports whether only tests use the file: a test file, one that imports testing, or one in test/, in
// scripts/vault/, whose Go code only tests the scripts there, or in a helper package such as cftest.
func isTestCode(name string, file *ast.File) bool {
	return strings.HasSuffix(name, "_test.go") || imports(file, "testing") || strings.HasPrefix(name, "test/") ||
		strings.HasPrefix(name, "scripts/vault/") || strings.HasSuffix(path.Dir(name), "test")
}

func imports(file *ast.File, name string) bool {
	return slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"`+name+`"` })
}

func TestGitStartsOnlyInGittest(t *testing.T) {
	const helper = "internal/gitcheck/gittest/gittest.go"
	module := os.DirFS(filepath.Join("..", "..", ".."))
	fset := token.NewFileSet()
	// The files of one package on every platform, by folder and package name.
	packages := map[[2]string][]*ast.File{}
	testCode := map[string]bool{}
	starters := 0
	err := fs.WalkDir(module, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := d.Name()
		if d.IsDir() {
			if name != "." && (strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") || base == "third_party" || base == "testdata") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(base, ".go") {
			return nil
		}
		source, err := fs.ReadFile(module, name)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, name, source, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if isTestCode(name, file) {
			testCode[name] = true
			if imports(file, "os/exec") {
				starters++
			}
		}
		key := [2]string{path.Dir(name), file.Name.Name}
		packages[key] = append(packages[key], file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Far below the numbers of today, so only a walk that misses most of the module fails here.
	if len(testCode) < 500 || starters < 30 {
		t.Fatalf("found %d files of test code, %d of them with os/exec", len(testCode), starters)
	}

	inHelper := 0
	for _, files := range packages {
		if !slices.ContainsFunc(files, func(file *ast.File) bool { return imports(file, "os/exec") }) {
			continue
		}
		for _, start := range gitStarts(fset, files) {
			switch {
			case start.Filename == helper:
				inHelper++
			case testCode[start.Filename]:
				t.Errorf("%s:%d: a test starts git itself, which can change the developer's repository; use gittest.Command, Run or Init", start.Filename, start.Line)
			}
		}
	}
	if inHelper != 1 {
		t.Errorf("found %d starts of git in %s, want the one in Command", inHelper, helper)
	}
}

func TestIsTestCode(t *testing.T) {
	for name, want := range map[string]bool{
		"internal/cli/deploy_test.go":          true,
		"internal/cloudflare/cftest/server.go": true,
		"test/faketrivy/main.go":               true,
		"scripts/vault/internal/fake/jq.go":    true,
		"internal/gitcheck/gitcheck.go":        false,
		"scripts/lowvaluetests/main.go":        false,
	} {
		if got := isTestCode(name, &ast.File{}); got != want {
			t.Errorf("%s: test code %v, want %v", name, got, want)
		}
	}
}

func TestGitStartsFindsEachForm(t *testing.T) {
	const head = "package p\nimport (\n\"context\"\n\"os/exec\"\n)\n"
	for _, tc := range []struct {
		name  string
		files []string
		want  int
	}{
		{"literal", []string{head + `func f() { exec.Command("git", "init") }`}, 1},
		{"with a context", []string{head + `func f() { exec.CommandContext(context.Background(), "git") }`}, 1},
		{"run in place", []string{head + `func f() error { return exec.Command("git").Run() }`}, 1},
		{"in a subtest", []string{head + `func f(t *testing.T) { t.Run("a", func(t *testing.T) { exec.Command("git") }) }`}, 1},
		{"renamed import", []string{"package p\nimport run \"os/exec\"\n" + `func f() { run.Command("git") }`}, 1},
		{"path of the program", []string{head + `func f() { exec.Command("/usr/bin/git"); exec.Command("C:\\Git\\git.exe") }`}, 2},
		{"local constant", []string{head + `func f() { const program = "git"; exec.Command(program) }`}, 1},
		{"constant of another file", []string{"package p\nconst program = \"g\" + \"it\"\n", head + `func f() { exec.Command(program) }`}, 1},
		{"variable", []string{head + `func f() { program := "git"; exec.Command(program) }`}, 1},
		{"variable set later", []string{head + "var program string\n" + `func f() { program = "git"; exec.Command(program) }`}, 1},
		{"found in PATH", []string{head + `func f() { program, err := exec.LookPath("git"); _ = err; exec.Command(program) }`}, 1},
		{"other programs", []string{head + `func f() { git := "sh"; exec.Command("go"); exec.Command(git); exec.LookPath("git") }`}, 0},
		{"another variable of the name", []string{head + `func f() { program := "git"; _ = program }; func g() { program := "sh"; exec.Command(program) }`}, 0},
		{"another package named exec", []string{"package p\nimport \"example.com/exec\"\n" + `func f() { exec.Command("git") }`}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			var files []*ast.File
			for _, source := range tc.files {
				file, err := parser.ParseFile(fset, "p.go", source, parser.SkipObjectResolution)
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, file)
			}
			if found := gitStarts(fset, files); len(found) != tc.want {
				t.Errorf("found %v, want %d", found, tc.want)
			}
		})
	}
}
