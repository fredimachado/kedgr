package scenariotext

import (
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const modulePrefix = "kedgr/"

// literalReader reads the string literals of a command and of the packages of this module that it imports, so fixtures
// and other commands do not count. It is also the importer of its own type checks, which fold constants across
// packages. Other modules stay unresolved, and the type errors from that are ignored.
type literalReader struct {
	root     fs.FS
	fset     *token.FileSet
	packages map[string]*types.Package
	lines    map[string]bool
	err      error
}

// productionLiterals returns the lines of text in the code behind a command, sorted. A format verb and an operand that
// is not constant are holes.
func productionLiterals(root fs.FS, command string) ([]string, error) {
	r := &literalReader{root: root, fset: token.NewFileSet(), packages: map[string]*types.Package{}, lines: map[string]bool{}}
	if _, err := r.Import(modulePrefix + command); err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(r.lines)), r.err
}

func (r *literalReader) Import(importPath string) (*types.Package, error) {
	dir, ok := strings.CutPrefix(importPath, modulePrefix)
	if !ok {
		return nil, errors.New("not in this module")
	}
	if pkg := r.packages[importPath]; pkg != nil {
		return pkg, nil
	}
	pkg, err := r.read(importPath, dir)
	if err != nil {
		// The type check that asked for the package ignores the error.
		r.err = errors.Join(r.err, err)
	}
	return pkg, err
}

func (r *literalReader) read(importPath, dir string) (*types.Package, error) {
	names, err := fs.Glob(r.root, dir+"/*.go")
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := fs.ReadFile(r.root, name)
		if err != nil {
			return nil, err
		}
		// The files of every platform count, so the result is the same on each one. Only the end-to-end tests build
		// the files with this tag.
		if strings.HasPrefix(string(src), "//go:build kedgr_e2e") {
			continue
		}
		file, err := parser.ParseFile(r.fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s has no Go files", dir)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: r, Error: func(error) {}}
	pkg, _ := conf.Check(importPath, r.fset, files, info) //nolint:errcheck // Packages of other modules are missing.
	r.packages[importPath] = pkg
	var visit func(ast.Node) bool
	visit = func(n ast.Node) bool {
		if _, ok := n.(*ast.ImportSpec); ok {
			return false
		}
		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		text, others, found := foldString(info, expr)
		if !found {
			return true
		}
		r.add(text)
		for _, other := range others {
			ast.Inspect(other, visit)
		}
		return false
	}
	for _, file := range files {
		ast.Inspect(file, visit)
	}
	return pkg, nil
}

// foldString returns the text of a constant string, or of a concatenation with a constant part. The other operands of
// the concatenation are holes in the text; they can hold literals of their own, such as the arguments of a call.
func foldString(info *types.Info, expr ast.Expr) (text string, others []ast.Expr, found bool) {
	if v := info.Types[expr].Value; v != nil && v.Kind() == constant.String {
		return constant.StringVal(v), nil, true
	}
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			text, err := strconv.Unquote(e.Value)
			return text, nil, err == nil
		}
	case *ast.ParenExpr:
		return foldString(info, e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", nil, false
		}
		for _, operand := range []ast.Expr{e.X, e.Y} {
			part, more, ok := foldString(info, operand)
			if !ok {
				part, more = hole, []ast.Expr{operand}
			}
			text, others, found = text+part, append(others, more...), found || ok
		}
		return text, others, found
	}
	return "", nil, false
}

var formatVerb = regexp.MustCompile(`%[-+# 0]*(\[\d+\])?(\d+|\*)?(\.(\d+|\*))?(\[\d+\])?[a-zA-Z%]`)

func (r *literalReader) add(text string) {
	text = formatVerb.ReplaceAllStringFunc(text, func(verb string) string {
		if verb == "%%" {
			return "%"
		}
		return hole
	})
	for line := range strings.Lines(text) {
		r.lines[strings.TrimRight(line, "\r\n")] = true
	}
}
