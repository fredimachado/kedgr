package scenariotext

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const modulePrefix = "kedgr/"

// literalReader reads the string literals of a command and of the packages of this module that it imports, so fixtures
// and other commands do not count.
type literalReader struct {
	root  fs.FS
	fset  *token.FileSet
	read  map[string]bool
	lines map[string]bool
}

// productionLiterals returns the lines of text in the code behind a command, sorted. A format verb and an operand that
// is no string constant of its package are holes.
func productionLiterals(root fs.FS, command string) ([]string, error) {
	r := &literalReader{root: root, fset: token.NewFileSet(), read: map[string]bool{}, lines: map[string]bool{}}
	if err := r.readPackage(command); err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(r.lines)), nil
}

func (r *literalReader) readPackage(dir string) error {
	if r.read[dir] {
		return nil
	}
	r.read[dir] = true
	names, err := fs.Glob(r.root, dir+"/*.go")
	if err != nil {
		return err
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := fs.ReadFile(r.root, name)
		if err != nil {
			return err
		}
		// The files of every platform count, so the result is the same on each one. Only the end-to-end tests build
		// the files with this tag.
		if strings.HasPrefix(string(src), "//go:build kedgr_e2e") {
			continue
		}
		file, err := parser.ParseFile(r.fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		return fmt.Errorf("%s has no Go files", dir)
	}
	constants := packageConstants(files)
	var visit func(ast.Node) bool
	visit = func(n ast.Node) bool {
		if _, ok := n.(*ast.ImportSpec); ok {
			return false
		}
		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		text, others, found := foldString(constants, expr)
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
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if imported, ok := strings.CutPrefix(path, modulePrefix); ok {
				if err := r.readPackage(imported); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// packageConstants returns the values of the constants that a package declares outside its functions.
func packageConstants(files []*ast.File) map[string]ast.Expr {
	constants := map[string]ast.Expr{}
	for _, file := range files {
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.CONST {
				for _, spec := range gen.Specs {
					value := spec.(*ast.ValueSpec)
					for i, expr := range value.Values {
						constants[value.Names[i].Name] = expr
					}
				}
			}
		}
	}
	return constants
}

// foldString returns the text of a string literal or constant, or of a concatenation with one. The other operands of the
// concatenation are holes in the text; they can hold literals of their own, such as the arguments of a call.
func foldString(constants map[string]ast.Expr, expr ast.Expr) (text string, others []ast.Expr, found bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			text, err := strconv.Unquote(e.Value)
			return text, nil, err == nil
		}
	case *ast.Ident:
		if value := constants[e.Name]; value != nil {
			return foldString(constants, value)
		}
	case *ast.ParenExpr:
		return foldString(constants, e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", nil, false
		}
		for _, operand := range []ast.Expr{e.X, e.Y} {
			part, more, ok := foldString(constants, operand)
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
