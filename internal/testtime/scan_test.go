package testtime

import (
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"io/fs"
	pathpkg "path"
	"strconv"
	"strings"
	"sync"
)

type waitKey struct {
	path  string
	owner string
	api   string
}

type waitSite struct {
	key  waitKey
	line int
}

type clockImports map[string]*types.Package

var (
	errPackageUnavailable = errors.New("package unavailable")
	requiredClockPackages = []string{"time", "context", "testing/synctest"}

	clockImportsOnce sync.Once
	cachedImports    clockImports
	cachedImportsErr error
)

var directWaitAPIs = map[string]bool{
	"time.Sleep":                true,
	"time.After":                true,
	"time.AfterFunc":            true,
	"time.NewTimer":             true,
	"time.Tick":                 true,
	"time.NewTicker":            true,
	"context.WithTimeout":       true,
	"context.WithTimeoutCause":  true,
	"context.WithDeadline":      true,
	"context.WithDeadlineCause": true,
}

var clockReadAPIs = map[string]bool{
	"time.Now":   true,
	"time.Since": true,
	"time.Until": true,
}

var deadlineSetterNames = map[string]bool{
	"SetDeadline":      true,
	"SetReadDeadline":  true,
	"SetWriteDeadline": true,
}

func (m clockImports) Import(path string) (*types.Package, error) {
	if pkg := m[path]; pkg != nil {
		return pkg, nil
	}
	return nil, errPackageUnavailable
}

func defaultClockImports() (clockImports, error) {
	clockImportsOnce.Do(func() {
		imp := importer.ForCompiler(token.NewFileSet(), "source", nil)
		if imp == nil {
			cachedImportsErr = errors.New("source importer unavailable")
			return
		}
		pkgs := make(clockImports, len(requiredClockPackages))
		for _, pkgPath := range requiredClockPackages {
			pkg, err := imp.Import(pkgPath)
			if err != nil || pkg == nil {
				cachedImportsErr = fmt.Errorf("load required standard library package %s failed", pkgPath)
				return
			}
			pkgs[pkgPath] = pkg
		}
		cachedImports = pkgs
	})
	return cachedImports, cachedImportsErr
}

func requireClockImports(imports clockImports) error {
	for _, pkgPath := range requiredClockPackages {
		if imports[pkgPath] == nil {
			return fmt.Errorf("missing required standard library package %s", pkgPath)
		}
	}
	return nil
}

func scanWaits(root fs.FS) ([]waitSite, error) {
	imports, err := defaultClockImports()
	if err != nil {
		return nil, err
	}
	return scanWaitsWithImports(root, imports)
}

func scanWaitsWithImports(root fs.FS, imports clockImports) ([]waitSite, error) {
	if root == nil {
		return nil, errors.New("module root is nil")
	}
	if err := requireClockImports(imports); err != nil {
		return nil, err
	}
	if err := verifyModuleRoot(root); err != nil {
		return nil, err
	}

	var sites []waitSite
	eligible := 0
	err := fs.WalkDir(root, ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("%s: traverse failed", path)
		}
		if path == "." {
			if !d.IsDir() {
				return errors.New(".: module root is not a directory")
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if shouldSkipDir(name) {
				return fs.SkipDir
			}
			if _, statErr := fs.Stat(root, path+"/go.mod"); statErr == nil {
				return fs.SkipDir
			} else if !errors.Is(statErr, fs.ErrNotExist) {
				return fmt.Errorf("%s: traverse failed", path)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return nil
		}

		eligible++
		src, readErr := fs.ReadFile(root, path)
		if readErr != nil {
			return fmt.Errorf("%s: read failed", path)
		}
		fileSites, fileErr := fileWaitsWithImports(path, src, imports)
		if fileErr != nil {
			return fileErr
		}
		sites = append(sites, fileSites...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if eligible == 0 {
		return nil, errors.New("no eligible Go test files found")
	}
	return sites, nil
}

func verifyModuleRoot(root fs.FS) error {
	data, err := fs.ReadFile(root, "go.mod")
	if err != nil {
		return errors.New("go.mod: missing or unreadable")
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := rawLine
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "module" {
			continue
		}
		mod := fields[1]
		if strings.HasPrefix(mod, "\"") || strings.HasPrefix(mod, "`") {
			unquoted, err := strconv.Unquote(mod)
			if err != nil {
				return errors.New("go.mod: invalid module directive")
			}
			mod = unquoted
		}
		if mod == "kedgr" {
			return nil
		}
		return errors.New("go.mod: module is not kedgr")
	}
	return errors.New("go.mod: missing module directive")
}

func shouldSkipDir(name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	switch name {
	case "vendor", "third_party", "testdata":
		return true
	}
	return false
}

func fileWaits(path string, src []byte) ([]waitSite, error) {
	imports, err := defaultClockImports()
	if err != nil {
		return nil, err
	}
	return fileWaitsWithImports(path, src, imports)
}

func fileWaitsWithImports(path string, src []byte, imports clockImports) ([]waitSite, error) {
	if err := requireClockImports(imports); err != nil {
		return nil, err
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, formatParseError(fset, path, err)
	}

	bindings, err := extractClockBindings(fset, path, file)
	if err != nil {
		return nil, err
	}
	if len(bindings.named) == 0 && len(bindings.dot) == 0 {
		return nil, nil
	}

	info := &types.Info{
		Defs:   make(map[*ast.Ident]types.Object),
		Uses:   make(map[*ast.Ident]types.Object),
		Scopes: make(map[ast.Node]*types.Scope),
	}
	config := types.Config{
		Importer: imports,
		Error:    func(error) {},
	}
	_, _ = config.Check(file.Name.Name, fset, []*ast.File{file}, info)

	bubbles := make(map[*ast.FuncLit]bool)
	var sites []waitSite
	var scanErr error

	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		if scanErr != nil {
			return false
		}
		if lit, ok := n.(*ast.FuncLit); ok && bubbles[lit] {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		api := calledAPI(call.Fun, info)
		if ambiguousClockCall(call, api, stack, file, info, bindings) {
			line := fset.PositionFor(call.Pos(), false).Line
			scanErr = fmt.Errorf("%s:%d: unresolved clock binding", path, line)
			return false
		}

		if api == "testing/synctest.Test" && len(call.Args) == 2 {
			if lit, ok := ast.Unparen(call.Args[1]).(*ast.FuncLit); ok {
				bubbles[lit] = true
			}
			return true
		}

		if api == "" {
			if setter := deadlineSetterAPI(call, info); setter != "" {
				sites = append(sites, waitSite{
					key: waitKey{
						path:  path,
						owner: waitOwner(stack),
						api:   setter,
					},
					line: fset.PositionFor(call.Pos(), false).Line,
				})
			}
			return true
		}

		if clockReadAPIs[api] {
			if !inForCondition(stack, call) {
				return true
			}
			api += " (loop)"
		} else if !directWaitAPIs[api] {
			return true
		}

		sites = append(sites, waitSite{
			key: waitKey{
				path:  path,
				owner: waitOwner(stack),
				api:   api,
			},
			line: fset.PositionFor(call.Pos(), false).Line,
		})
		return true
	})

	if scanErr != nil {
		return nil, scanErr
	}
	return sites, nil
}

func formatParseError(fset *token.FileSet, path string, err error) error {
	var el scanner.ErrorList
	if errors.As(err, &el) && len(el) > 0 {
		offset := el[0].Pos.Offset
		var tf *token.File
		fset.Iterate(func(f *token.File) bool {
			tf = f
			return false
		})
		if tf != nil && offset >= 0 && offset <= tf.Size() {
			line := tf.PositionFor(tf.Pos(offset), false).Line
			return fmt.Errorf("%s:%d: invalid Go syntax", path, line)
		}
	}
	return fmt.Errorf("%s: invalid Go syntax", path)
}

type clockBindings struct {
	named             map[string]string
	ambiguous         map[string]bool
	dot               map[string]bool
	hasOtherDotImport bool
}

func extractClockBindings(fset *token.FileSet, path string, file *ast.File) (clockBindings, error) {
	b := clockBindings{
		named:     make(map[string]string),
		ambiguous: make(map[string]bool),
		dot:       make(map[string]bool),
	}
	seenLocal := make(map[string]string, len(file.Imports))

	for _, imp := range file.Imports {
		if imp.Path == nil {
			line := fset.PositionFor(imp.Pos(), false).Line
			return b, fmt.Errorf("%s:%d: malformed import path", path, line)
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || impPath == "" || strings.ContainsAny(impPath, "\x00\r\n") {
			line := fset.PositionFor(imp.Pos(), false).Line
			return b, fmt.Errorf("%s:%d: malformed import path", path, line)
		}

		local := ""
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				continue
			case ".":
				if isClockPackage(impPath) {
					b.dot[impPath] = true
				} else {
					b.hasOtherDotImport = true
				}
				continue
			default:
				local = imp.Name.Name
			}
		} else {
			local = defaultImportName(impPath)
		}

		if prev, dup := seenLocal[local]; dup && (isClockPackage(prev) || isClockPackage(impPath)) {
			b.ambiguous[local] = true
		}
		seenLocal[local] = impPath
		if isClockPackage(impPath) {
			b.named[local] = impPath
		}
	}

	markTopLevelConflict := func(name string) {
		if name == "" || name == "_" {
			return
		}
		if _, ok := b.named[name]; ok {
			b.ambiguous[name] = true
		}
		for pkgPath := range b.dot {
			if isCandidateClockFunc(pkgPath, name) {
				b.ambiguous[name] = true
			}
		}
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil {
				markTopLevelConflict(d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					for _, id := range s.Names {
						markTopLevelConflict(id.Name)
					}
				case *ast.TypeSpec:
					if s.Name != nil {
						markTopLevelConflict(s.Name.Name)
					}
				}
			}
		}
	}
	return b, nil
}

func isClockPackage(pkgPath string) bool {
	switch pkgPath {
	case "time", "context", "testing/synctest":
		return true
	}
	return false
}

func defaultImportName(pkgPath string) string {
	switch pkgPath {
	case "time":
		return "time"
	case "context":
		return "context"
	case "testing/synctest":
		return "synctest"
	default:
		return pathpkg.Base(pkgPath)
	}
}

func isCandidateClockFunc(pkgPath, name string) bool {
	canonical := pkgPath + "." + name
	return canonical == "testing/synctest.Test" || directWaitAPIs[canonical] || clockReadAPIs[canonical]
}

func calledAPI(fun ast.Expr, info *types.Info) string {
	if fun == nil || info == nil {
		return ""
	}
	switch expr := ast.Unparen(fun).(type) {
	case *ast.SelectorExpr:
		xid, ok := ast.Unparen(expr.X).(*ast.Ident)
		if !ok {
			return ""
		}
		pkgName, ok := info.Uses[xid].(*types.PkgName)
		if !ok || pkgName.Imported() == nil {
			return ""
		}
		fn, ok := info.Uses[expr.Sel].(*types.Func)
		if !ok {
			return ""
		}
		return canonicalClockFunc(fn, pkgName.Imported().Path())
	case *ast.Ident:
		fn, ok := info.Uses[expr].(*types.Func)
		if !ok {
			return ""
		}
		return canonicalClockFunc(fn, "")
	default:
		return ""
	}
}

func canonicalClockFunc(fn *types.Func, expectedPkg string) string {
	if fn == nil || fn.Pkg() == nil {
		return ""
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() != nil {
		return ""
	}
	if fn.Parent() != fn.Pkg().Scope() {
		return ""
	}
	pkgPath := fn.Pkg().Path()
	if !isClockPackage(pkgPath) {
		return ""
	}
	if expectedPkg != "" && pkgPath != expectedPkg {
		return ""
	}
	return pkgPath + "." + fn.Name()
}

func ambiguousClockCall(call *ast.CallExpr, resolvedAPI string, stack []ast.Node, file *ast.File, info *types.Info, bindings clockBindings) bool {
	switch expr := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		xid, ok := ast.Unparen(expr.X).(*ast.Ident)
		if !ok {
			return false
		}
		pkgPath, isNamed := bindings.named[xid.Name]
		if !isNamed || !isCandidateClockFunc(pkgPath, expr.Sel.Name) {
			return false
		}
		if obj := info.Uses[xid]; obj != nil {
			if _, isPkg := obj.(*types.PkgName); !isPkg {
				return false
			}
			if bindings.ambiguous[xid.Name] {
				return true
			}
			return resolvedAPI == ""
		}
		if isLocallyShadowed(file, info, stack, xid.Name, xid.Pos()) {
			return false
		}
		return true
	case *ast.Ident:
		matchedPkg := ""
		for pkgPath := range bindings.dot {
			if isCandidateClockFunc(pkgPath, expr.Name) {
				matchedPkg = pkgPath
				break
			}
		}
		if matchedPkg == "" {
			return false
		}
		if obj := info.Uses[expr]; obj != nil {
			if obj.Pkg() == nil || obj.Parent() != obj.Pkg().Scope() {
				return false
			}
			if bindings.ambiguous[expr.Name] || bindings.hasOtherDotImport {
				return true
			}
			return resolvedAPI == ""
		}
		if isLocallyShadowed(file, info, stack, expr.Name, expr.Pos()) {
			return false
		}
		return true
	default:
		return false
	}
}

func isLocallyShadowed(file *ast.File, info *types.Info, stack []ast.Node, name string, pos token.Pos) bool {
	if fileScope := info.Scopes[file]; fileScope != nil {
		if scope := fileScope.Innermost(pos); scope != nil {
			if declaring, obj := scope.LookupParent(name, pos); obj != nil {
				// A dot-imported object is found in the file scope but belongs to its own package's scope.
				if _, isPkg := obj.(*types.PkgName); !isPkg && obj.Parent() == declaring {
					return true
				}
			}
		}
	}
	for i := len(stack) - 1; i >= 0; i-- {
		switch node := stack[i].(type) {
		case *ast.FuncDecl:
			if fieldListDeclares(node.Recv, name) || fieldListDeclares(node.Type.Params, name) || fieldListDeclares(node.Type.Results, name) {
				return true
			}
		case *ast.FuncLit:
			if fieldListDeclares(node.Type.Params, name) || fieldListDeclares(node.Type.Results, name) {
				return true
			}
		case *ast.BlockStmt:
			if stmtsDeclareBefore(node.List, name, pos) {
				return true
			}
		case *ast.IfStmt:
			if stmtDeclaresBefore(node.Init, name, pos) {
				return true
			}
		case *ast.ForStmt:
			if stmtDeclaresBefore(node.Init, name, pos) {
				return true
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE && (identMatchesBefore(node.Key, name, pos) || identMatchesBefore(node.Value, name, pos)) {
				return true
			}
		case *ast.SwitchStmt:
			if stmtDeclaresBefore(node.Init, name, pos) {
				return true
			}
		case *ast.TypeSwitchStmt:
			if stmtDeclaresBefore(node.Init, name, pos) || stmtDeclaresBefore(node.Assign, name, pos) {
				return true
			}
		case *ast.CommClause:
			if stmtDeclaresBefore(node.Comm, name, pos) {
				return true
			}
		}
	}
	return false
}

func fieldListDeclares(fields *ast.FieldList, name string) bool {
	if fields == nil {
		return false
	}
	for _, field := range fields.List {
		for _, id := range field.Names {
			if id.Name == name {
				return true
			}
		}
	}
	return false
}

func stmtsDeclareBefore(stmts []ast.Stmt, name string, pos token.Pos) bool {
	for _, stmt := range stmts {
		if stmt.Pos() >= pos {
			break
		}
		if stmtDeclaresBefore(stmt, name, pos) {
			return true
		}
	}
	return false
}

func stmtDeclaresBefore(stmt ast.Stmt, name string, pos token.Pos) bool {
	if stmt == nil || stmt.Pos() >= pos {
		return false
	}
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		if s.Tok != token.DEFINE {
			return false
		}
		for _, lhs := range s.Lhs {
			if identMatchesBefore(lhs, name, pos) {
				return true
			}
		}
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return false
		}
		for _, spec := range gd.Specs {
			switch sp := spec.(type) {
			case *ast.ValueSpec:
				for _, id := range sp.Names {
					if id.Pos() < pos && id.Name == name {
						return true
					}
				}
			case *ast.TypeSpec:
				if sp.Name != nil && sp.Name.Pos() < pos && sp.Name.Name == name {
					return true
				}
			}
		}
	}
	return false
}

func identMatchesBefore(expr ast.Expr, name string, pos token.Pos) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Pos() < pos && id.Name == name
}

func deadlineSetterAPI(call *ast.CallExpr, info *types.Info) string {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || !deadlineSetterNames[sel.Sel.Name] {
		return ""
	}
	if len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return ""
	}
	if !isNowDeadlineExpr(call.Args[0], info) {
		return ""
	}
	return sel.Sel.Name
}

func isNowDeadlineExpr(expr ast.Expr, info *types.Info) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	if calledAPI(call.Fun, info) == "time.Now" && len(call.Args) == 0 {
		return true
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Add" || len(call.Args) != 1 {
		return false
	}
	return isNowDeadlineExpr(sel.X, info)
}

func waitOwner(stack []ast.Node) string {
	for i := 0; i < len(stack); i++ {
		switch n := stack[i].(type) {
		case *ast.FuncDecl:
			if n.Recv != nil && len(n.Recv.List) > 0 {
				if recv := receiverTypeName(n.Recv.List[0].Type); recv != "" {
					return recv + "." + n.Name.Name
				}
			}
			return n.Name.Name
		case *ast.TypeSpec:
			if n.Name != nil && n.Name.Name != "_" {
				return n.Name.Name
			}
			return "init"
		case *ast.ValueSpec:
			if i+1 < len(stack) {
				child := stack[i+1]
				for idx, val := range n.Values {
					if val == child && idx < len(n.Names) {
						if n.Names[idx].Name != "_" {
							return n.Names[idx].Name
						}
						return "init"
					}
				}
			}
			for _, id := range n.Names {
				if id.Name != "_" {
					return id.Name
				}
			}
			return "init"
		}
	}
	return "init"
}

func receiverTypeName(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		case *ast.Ident:
			return e.Name
		default:
			return ""
		}
	}
}

func inForCondition(stack []ast.Node, n ast.Node) bool {
	child := n
	for i := len(stack) - 1; i >= 0; i-- {
		if loop, ok := stack[i].(*ast.ForStmt); ok && loop.Cond != nil && loop.Cond == child {
			return true
		}
		child = stack[i]
	}
	return false
}
