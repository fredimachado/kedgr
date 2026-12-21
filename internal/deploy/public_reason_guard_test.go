package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/tools/go/packages"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

var (
	guardPackagesOnce sync.Once
	guardPackagesMap  map[string]*packages.Package
	guardPackagesErr  error
)

// Central reviewed owner sets shared by production guard evaluations and bypass fixtures.
var (
	approvedOutcomePublicWriters = map[string]bool{
		"kedgr/internal/deploy.failedOutcomeAt":            true,
		"kedgr/internal/deploy.withEvidence":               true,
		"kedgr/internal/deploy.recoveryOutcome":            true,
		"kedgr/internal/deploy.interruptedOutcome":         true,
		"kedgr/internal/deploy.conclude":                   true,
		"kedgr/internal/deploy.Controller.ResolveRecovery": true,
	}
	approvedEventPublicWriters = map[string]bool{
		"kedgr/internal/deploy.Controller.reportEnd": true,
	}
	approvedCapturerCreators = map[string]bool{
		"kedgr/internal/deploy.Controller.newTaskExcerptCapturer": true,
		"kedgr/internal/deploy.Controller.captureRollout":         true,
	}
	rolloutClassificationEntries = map[string]bool{
		"kedgr/internal/deploy.rolloutFallback":            true,
		"kedgr/internal/deploy.finalRolloutFailure.Reason": true,
	}
	approvedJobsRefusalWriters = map[string]bool{
		"kedgr/internal/deploy.commandRefusal":        true,
		"kedgr/internal/backup.suppressCommandOutput": true,
	}
	approvedJobsExcerptWriters = map[string]bool{
		"kedgr/internal/deploy.Controller.runImageCommand":   true,
		"kedgr/internal/deploy.Controller.runComposeCommand": true,
		"kedgr/internal/backup.suppressCommandOutput":        true,
	}
)

// Canonical structured finding kinds for assertFindingsExact.
const (
	findingUnapprovedField  = "unapproved_field"
	findingFieldType        = "field_type"
	findingMissingField     = "missing_field"
	findingSignature        = "signature"
	findingFailedStateWrite = "failed_state_write"
	findingFieldWrite       = "field_write"
	findingUnauthorizedRef  = "unauthorized_ref"
	findingValueUse         = "value_use"
	findingParenCallee      = "paren_callee"
	findingUnreviewedExport = "unreviewed_export"
	findingPopulatedLiteral = "populated_literal"
	findingProvenance       = "provenance"
	findingSuppressNonZero  = "suppress_nonzero"
	findingRolloutText      = "rollout_text"
)

// Shared canonical allowed-replacement strings matched by exact equality in assertFindingsExact.
const (
	replPublicRecord               = "Public reason.Record"
	replFailedState                = "failedAt or failedOutcomeAt"
	replOutcomePublic              = "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome"
	replEventPublic                = "Controller.reportEnd"
	replLegacyOrTyped              = "typed reason.Reason constructors or deploy.OperationMessages for legacy rows"
	replOperationMessages          = "deploy.OperationEvent.Messages or agent.operationMessages (projection boundary only)"
	replRestoreDecoder             = "state.decodeOperationReason (storage compatibility decoder only)"
	replReviewedConstructors       = "use an existing checked constructor or add a reviewed entry to reviewedReasonConstructors"
	replInternalReasonConstructors = "use reviewed constructors in internal/reason"
	replRolloutIdentities          = "match typed sentinel identities via errors.Is or errors.As"
	replFinalFailureKind           = "closed finalFailureKind enum field only"
	replJobsRefusal                = "deploy.commandRefusal"
	replJobsExcerpt                = "deploy.Controller.runImageCommand, runComposeCommand, or backup.suppressCommandOutput"
	replCapturerCreators           = "Controller.newTaskExcerptCapturer or Controller.captureRollout"
	replCommandTailRedactor        = "redact the tail with the Controller.unboundedRedactor function before calling reason.CaptureCommandExcerpt"
	replTaskCapRedact              = "pass cap.redact(raw) directly to reason.CaptureTaskExcerpt"
	replCapturerInit               = "acquire redaction through Controller.unboundedRedactor or newSecretMatcher(c.redactionValues(ctx)) without reassignment"
	replSuppressExcerpt            = "assign zero value reason.CommandExcerpt{} only"
	replSuppressRefusal            = "assign zero value reason.Reason{} only (never derive Refusal from command output)"
	replCommandRefusalArg          = "pass f.Outcome.Refusal directly from the incoming *backup.CommandError (never a locally constructed or mutated jobs.Outcome)"
)

// loadGuardPackages loads every production package in module kedgr/... once,
// excluding tests and third_party. Shared by public_reason_guard_test.go and
// failure_construction_test.go.
func loadGuardPackages(t *testing.T) map[string]*packages.Package {
	t.Helper()
	guardPackagesOnce.Do(func() {
		cfg := &packages.Config{
			Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps,
		}
		loaded, err := packages.Load(cfg, "kedgr/...")
		if err != nil {
			guardPackagesErr = err
			return
		}
		if packages.PrintErrors(loaded) != 0 {
			guardPackagesErr = fmt.Errorf("loading kedgr/... failed")
			return
		}
		m := make(map[string]*packages.Package, len(loaded))
		for _, pkg := range loaded {
			if strings.Contains(pkg.PkgPath, "/third_party/") || strings.HasSuffix(pkg.PkgPath, "/third_party") {
				continue
			}
			m[pkg.PkgPath] = pkg
		}
		guardPackagesMap = m
	})
	if guardPackagesErr != nil {
		t.Fatal(guardPackagesErr)
	}
	return guardPackagesMap
}

const guardPackageLevel = "package-level declaration"

func declOwnerName(pkgPath string, decl ast.Decl) string {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		return pkgPath + "." + guardPackageLevel
	}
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
	return pkgPath + "." + name
}

type guardFinding struct {
	pos         token.Pos
	owner       string
	subject     string
	kind        string
	message     string
	replacement string
}

func (f guardFinding) format(fset *token.FileSet) string {
	return fmt.Sprintf("%s (%s) [%s %s]: %s; allowed replacement: %s", fset.Position(f.pos), f.owner, f.kind, f.subject, f.message, f.replacement)
}

type expectedFinding struct {
	file        string
	line        int
	subject     string
	kind        string
	replacement string
}

// assertFindingsExact compares got against want as structured values: file, exact line,
// offending subject, finding kind, and non-empty allowed replacement matched against
// f.replacement alone (never against f.message).
func assertFindingsExact(t *testing.T, fset *token.FileSet, label string, got []guardFinding, want []expectedFinding) {
	t.Helper()
	formatted := make([]string, len(got))
	for i, f := range got {
		formatted[i] = f.format(fset)
		if strings.TrimSpace(f.replacement) == "" {
			t.Errorf("%s: finding %d (%s) has empty allowed replacement", label, i, formatted[i])
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%s: got %d findings (%v), want %d", label, len(got), formatted, len(want))
	}
	used := make([]bool, len(got))
	for _, w := range want {
		if w.file == "" || w.line <= 0 || w.subject == "" || w.kind == "" || w.replacement == "" {
			t.Fatalf("%s: incomplete expectedFinding %+v; file, line, subject, kind, and replacement are all required", label, w)
		}
		matched := false
		for i, f := range got {
			if used[i] {
				continue
			}
			p := fset.Position(f.pos)
			if filepath.Base(p.Filename) == w.file &&
				p.Line == w.line &&
				f.subject == w.subject &&
				f.kind == w.kind &&
				f.replacement == w.replacement {
				used[i] = true
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("%s: missing expected finding {file:%q line:%d subject:%q kind:%q repl:%q} in %v",
				label, w.file, w.line, w.subject, w.kind, w.replacement, formatted)
		}
	}
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func identObject(info *types.Info, expr ast.Expr) types.Object {
	id, ok := unwrapParens(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	if obj := info.Uses[id]; obj != nil {
		return obj
	}
	return info.Defs[id]
}

func exprResolvesTo(info *types.Info, expr ast.Expr, target types.Object) bool {
	if target == nil {
		return false
	}
	switch fn := unwrapParens(expr).(type) {
	case *ast.Ident:
		return info.Uses[fn] == target
	case *ast.SelectorExpr:
		if sel := info.Selections[fn]; sel != nil && sel.Obj() == target {
			return true
		}
		return info.Uses[fn.Sel] == target
	default:
		return false
	}
}

func resolveStructFieldObj(structType types.Type, fieldName string) types.Object {
	if structType == nil {
		return nil
	}
	st, ok := types.Unalias(structType).Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	for i := range st.NumFields() {
		if f := st.Field(i); f.Name() == fieldName {
			return f
		}
	}
	return nil
}

func selectsFieldObj(expr ast.Expr, info *types.Info, targetObj types.Object) bool {
	if targetObj == nil {
		return false
	}
	sel, ok := unwrapParens(expr).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	selection := info.Selections[sel]
	return selection != nil && selection.Obj() == targetObj
}

// localBinding represents one write/binding to a local variable or field selector inside a
// function, unifying function parameters/receiver/results, AssignStmt (=, :=, op-assign),
// ValueSpec (both initialized and zero-initialized), RangeStmt key/value, IncDecStmt, and
// address-taking (&v).
type localBinding struct {
	pos        token.Pos
	target     ast.Expr
	obj        types.Object
	rhs        ast.Expr
	rhsIndex   int
	multiRHS   bool
	untrusted  bool
	isAddr     bool
	isParam    bool
	isZeroDecl bool
}

func emitFieldListBindings(fl *ast.FieldList, info *types.Info, visit func(localBinding)) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		for _, name := range field.Names {
			if name.Name == "_" {
				continue
			}
			visit(localBinding{pos: name.Pos(), target: name, obj: info.Defs[name], untrusted: true, isParam: true})
		}
	}
}

func emitBindingsForNode(n ast.Node, info *types.Info, visit func(localBinding)) {
	switch node := n.(type) {
	case *ast.FuncDecl:
		emitFieldListBindings(node.Recv, info, visit)
		if node.Type != nil {
			emitFieldListBindings(node.Type.Params, info, visit)
			emitFieldListBindings(node.Type.Results, info, visit)
		}
	case *ast.FuncLit:
		if node.Type != nil {
			emitFieldListBindings(node.Type.Params, info, visit)
			emitFieldListBindings(node.Type.Results, info, visit)
		}
	case *ast.AssignStmt:
		isOp := node.Tok != token.ASSIGN && node.Tok != token.DEFINE
		for i, lhs := range node.Lhs {
			b := localBinding{pos: lhs.Pos(), target: lhs, obj: identObject(info, lhs), rhsIndex: i}
			switch {
			case isOp:
				b.untrusted = true
			case len(node.Rhs) == len(node.Lhs):
				b.rhs = node.Rhs[i]
			case len(node.Rhs) == 1:
				b.rhs = node.Rhs[0]
				b.multiRHS = true
			default:
				b.untrusted = true
			}
			visit(b)
		}
	case *ast.ValueSpec:
		if len(node.Values) == 0 {
			for _, name := range node.Names {
				if name.Name == "_" {
					continue
				}
				visit(localBinding{pos: name.Pos(), target: name, obj: info.Defs[name], untrusted: true, isZeroDecl: true})
			}
			return
		}
		for i, name := range node.Names {
			if name.Name == "_" {
				continue
			}
			b := localBinding{pos: name.Pos(), target: name, obj: info.Defs[name], rhsIndex: i}
			switch {
			case len(node.Values) == len(node.Names):
				b.rhs = node.Values[i]
			case len(node.Values) == 1:
				b.rhs = node.Values[0]
				b.multiRHS = true
			default:
				b.untrusted = true
			}
			visit(b)
		}
	case *ast.RangeStmt:
		if node.Key != nil {
			if id, ok := unwrapParens(node.Key).(*ast.Ident); !ok || id.Name != "_" {
				visit(localBinding{pos: node.Key.Pos(), target: node.Key, obj: identObject(info, node.Key), untrusted: true})
			}
		}
		if node.Value != nil {
			if id, ok := unwrapParens(node.Value).(*ast.Ident); !ok || id.Name != "_" {
				visit(localBinding{pos: node.Value.Pos(), target: node.Value, obj: identObject(info, node.Value), untrusted: true})
			}
		}
	case *ast.IncDecStmt:
		visit(localBinding{pos: node.X.Pos(), target: node.X, obj: identObject(info, node.X), untrusted: true})
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			visit(localBinding{pos: node.Pos(), target: node.X, obj: identObject(info, node.X), untrusted: true, isAddr: true})
		}
	}
}

func walkLocalBindings(root ast.Node, info *types.Info, visit func(localBinding)) {
	ast.Inspect(root, func(n ast.Node) bool {
		emitBindingsForNode(n, info, visit)
		return true
	})
}

// typeContains performs a cycle-safe recursive traversal over t, testing match against
// each type before descending into named underlying types and compound containers.
func typeContains(t types.Type, match func(types.Type) bool) bool {
	seen := map[types.Type]bool{}
	var walk func(types.Type) bool
	walk = func(cur types.Type) bool {
		if cur == nil {
			return false
		}
		cur = types.Unalias(cur)
		if match(cur) {
			return true
		}
		if seen[cur] {
			return false
		}
		seen[cur] = true
		switch u := cur.(type) {
		case *types.Named:
			return walk(u.Underlying())
		case *types.Pointer:
			return walk(u.Elem())
		case *types.Slice:
			return walk(u.Elem())
		case *types.Array:
			return walk(u.Elem())
		case *types.Map:
			return walk(u.Key()) || walk(u.Elem())
		case *types.Chan:
			return walk(u.Elem())
		case *types.Struct:
			for i := range u.NumFields() {
				if walk(u.Field(i).Type()) {
					return true
				}
			}
		case *types.Signature:
			for i := range u.Results().Len() {
				if walk(u.Results().At(i).Type()) {
					return true
				}
			}
		}
		return false
	}
	return walk(t)
}

func containsStringType(t types.Type) bool {
	return typeContains(t, func(cur types.Type) bool {
		b, ok := cur.(*types.Basic)
		return ok && b.Kind() == types.String
	})
}

func containsTargetType(t types.Type, targets []types.Type) bool {
	return typeContains(t, func(cur types.Type) bool {
		for _, want := range targets {
			if types.Identical(cur, want) {
				return true
			}
		}
		return false
	})
}

type refCallForm uint8

const (
	refNotCall refCallForm = iota
	refDirectCall
	refParenCall
)

type targetRef struct {
	pos   token.Pos
	owner string
	label string
	kind  string
	call  refCallForm
}

// walkTargetRefs resolves every reference to an object in targets across files,
// deduplicating by position and classifying each reference's call form once.
func walkTargetRefs(files []*ast.File, info *types.Info, pkgPath string, targets map[types.Object]string) []targetRef {
	var refs []targetRef
	recorded := map[token.Pos]bool{}
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			callFormAt := map[token.Pos]refCallForm{}
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					callFormAt[fn.Pos()] = refDirectCall
				case *ast.SelectorExpr:
					callFormAt[fn.Sel.Pos()] = refDirectCall
				case *ast.ParenExpr:
					switch inner := unwrapParens(fn).(type) {
					case *ast.Ident:
						callFormAt[inner.Pos()] = refParenCall
					case *ast.SelectorExpr:
						callFormAt[inner.Sel.Pos()] = refParenCall
					}
				}
				return true
			})
			record := func(pos token.Pos, label, kind string) {
				if recorded[pos] {
					return
				}
				recorded[pos] = true
				refs = append(refs, targetRef{pos: pos, owner: owner, label: label, kind: kind, call: callFormAt[pos]})
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					if obj := info.Uses[node]; obj != nil {
						if label, ok := targets[obj]; ok {
							record(node.Pos(), label, "reference")
						}
					}
				case *ast.SelectorExpr:
					if sel := info.Selections[node]; sel != nil {
						if label, ok := targets[sel.Obj()]; ok {
							record(node.Sel.Pos(), label, "selection")
						}
					}
				}
				return true
			})
		}
	}
	return refs
}

func checkRefOwnership(refs []targetRef, allowed map[string]map[string]bool, replacements map[string]string) ([]guardFinding, map[string][]string) {
	var findings []guardFinding
	seen := map[string][]string{}
	for _, r := range refs {
		seen[r.label] = append(seen[r.label], r.owner)
		if !allowed[r.label][r.owner] {
			findings = append(findings, guardFinding{
				pos:         r.pos,
				owner:       r.owner,
				subject:     r.label,
				kind:        findingUnauthorizedRef,
				message:     fmt.Sprintf("unauthorized %s of %s", r.kind, r.label),
				replacement: replacements[r.label],
			})
		}
	}
	return findings, seen
}

func checkRefCallForm(refs []targetRef) []guardFinding {
	var findings []guardFinding
	for _, r := range refs {
		switch r.call {
		case refDirectCall:
			continue
		case refParenCall:
			findings = append(findings, guardFinding{
				pos:         r.pos,
				owner:       r.owner,
				subject:     r.label,
				kind:        findingParenCallee,
				message:     fmt.Sprintf("parenthesized callee hides guarded constructor %s", r.label),
				replacement: fmt.Sprintf("call %s(...) directly without parentheses", r.label),
			})
		default:
			findings = append(findings, guardFinding{
				pos:         r.pos,
				owner:       r.owner,
				subject:     r.label,
				kind:        findingValueUse,
				message:     fmt.Sprintf("guarded constructor %s used as a value instead of a direct call", r.label),
				replacement: fmt.Sprintf("call %s(...) directly without binding or passing as a value", r.label),
			})
		}
	}
	return findings
}

// fieldWrites finds every write, keyed/unkeyed composite literal, field address, or
// conversion targeting structType.fieldName outside allowedOwners. Selected field
// objects are resolved through types.Info.Selections.Obj(), catching promoted embedded
// fields, pointer aliases, and parenthesized selectors.
func fieldWrites(files []*ast.File, info *types.Info, pkgPath string, structType types.Type, fieldName string, allowedOwners map[string]bool, replacement string) []guardFinding {
	targetObj := resolveStructFieldObj(structType, fieldName)
	if targetObj == nil {
		return nil
	}
	subject := fmt.Sprintf("%s.%s", structType, fieldName)
	var out []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			if allowedOwners[owner] {
				continue
			}
			walkLocalBindings(decl, info, func(b localBinding) {
				if !selectsFieldObj(b.target, info, targetObj) {
					return
				}
				msg := fmt.Sprintf("write to %s", subject)
				if b.isAddr {
					msg = fmt.Sprintf("address taken of %s", subject)
				}
				out = append(out, guardFinding{
					pos:         b.pos,
					owner:       owner,
					subject:     subject,
					kind:        findingFieldWrite,
					message:     msg,
					replacement: replacement,
				})
			})
			ast.Inspect(decl, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.CompositeLit:
					if !types.Identical(info.TypeOf(n), structType) {
						break
					}
					for _, elem := range n.Elts {
						kv, ok := elem.(*ast.KeyValueExpr)
						if !ok {
							out = append(out, guardFinding{
								pos:         elem.Pos(),
								owner:       owner,
								subject:     subject,
								kind:        findingFieldWrite,
								message:     fmt.Sprintf("unkeyed composite literal sets %s", subject),
								replacement: replacement,
							})
							continue
						}
						if key, ok := kv.Key.(*ast.Ident); ok && key.Name == fieldName {
							out = append(out, guardFinding{
								pos:         kv.Value.Pos(),
								owner:       owner,
								subject:     subject,
								kind:        findingFieldWrite,
								message:     fmt.Sprintf("composite literal writes %s", subject),
								replacement: replacement,
							})
						}
					}
				case *ast.CallExpr:
					if info.Types[n.Fun].IsType() && types.Identical(info.TypeOf(n), structType) {
						out = append(out, guardFinding{
							pos:         n.Pos(),
							owner:       owner,
							subject:     subject,
							kind:        findingFieldWrite,
							message:     fmt.Sprintf("conversion constructs %s bypassing field guard for %s", structType, fieldName),
							replacement: replacement,
						})
					}
				}
				return true
			})
		}
	}
	return out
}

// checkStructAllowedFields validates a struct's fields against an explicit allowlist of
// permitted (fieldName -> exact type) entries. Any unapproved field whose type is or
// contains string (or any unapproved field at all when requireStrict is true) fails.
func checkStructAllowedFields(typ types.Type, structName string, allowed map[string]types.Type, requireStrict bool, replacement string) []guardFinding {
	st, ok := types.Unalias(typ).Underlying().(*types.Struct)
	if !ok {
		return []guardFinding{{
			owner:       structName,
			subject:     structName,
			kind:        findingFieldType,
			message:     fmt.Sprintf("%s is not a struct: %s", structName, typ),
			replacement: replacement,
		}}
	}
	var findings []guardFinding
	present := map[string]bool{}
	for i := range st.NumFields() {
		f := st.Field(i)
		present[f.Name()] = true
		fieldSubject := structName + "." + f.Name()
		if want, ok := allowed[f.Name()]; ok {
			if !types.Identical(f.Type(), want) {
				findings = append(findings, guardFinding{
					pos:         f.Pos(),
					owner:       structName,
					subject:     fieldSubject,
					kind:        findingFieldType,
					message:     fmt.Sprintf("%s has type %s, want %s", fieldSubject, f.Type(), want),
					replacement: replacement,
				})
			}
			continue
		}
		if requireStrict || containsStringType(f.Type()) {
			findings = append(findings, guardFinding{
				pos:         f.Pos(),
				owner:       structName,
				subject:     fieldSubject,
				kind:        findingUnapprovedField,
				message:     fmt.Sprintf("%s carries unapproved field %s (%s)", structName, f.Name(), f.Type()),
				replacement: replacement,
			})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(allowed)) {
		if !present[name] {
			findings = append(findings, guardFinding{
				owner:       structName,
				subject:     structName + "." + name,
				kind:        findingMissingField,
				message:     fmt.Sprintf("%s is missing required field %s (%s)", structName, name, allowed[name]),
				replacement: replacement,
			})
		}
	}
	return findings
}

func checkFailureSignatures(deployScope *types.Scope, outcomeType, reasonType types.Type) []guardFinding {
	var findings []guardFinding
	refusalObj := deployScope.Lookup("Refusal")
	if refusalObj == nil || !types.Identical(refusalObj.Type(), reasonType) {
		var pos token.Pos
		if refusalObj != nil {
			pos = refusalObj.Pos()
		}
		findings = append(findings, guardFinding{
			pos:         pos,
			owner:       "kedgr/internal/deploy.Refusal",
			subject:     "deploy.Refusal",
			kind:        findingSignature,
			message:     fmt.Sprintf("deploy.Refusal must alias reason.Reason, got %v", refusalObj),
			replacement: "type Refusal = reason.Reason",
		})
	}
	stepObj := deployScope.Lookup("failureStep")
	if stepObj == nil {
		return append(findings, guardFinding{
			owner:       "kedgr/internal/deploy.failureStep",
			subject:     "deploy.failureStep",
			kind:        findingSignature,
			message:     "deploy.failureStep not found",
			replacement: "keep deploy.failureStep enum",
		})
	}
	stepType := stepObj.Type()
	for _, want := range []struct {
		name   string
		params []types.Type
		result types.Type
	}{
		{"failedAt", []types.Type{stepType, reasonType}, outcomeType},
		{"failedOutcomeAt", []types.Type{stepType, reasonType, outcomeType}, outcomeType},
		{"withEvidence", []types.Type{outcomeType, reasonType}, outcomeType},
		{"recoveryOutcome", []types.Type{reasonType, outcomeType}, outcomeType},
		{"interruptedOutcome", []types.Type{reasonType, outcomeType}, outcomeType},
	} {
		subject := "deploy." + want.name
		obj := deployScope.Lookup(want.name)
		if obj == nil {
			findings = append(findings, guardFinding{
				owner:       "kedgr/internal/deploy." + want.name,
				subject:     subject,
				kind:        findingSignature,
				message:     fmt.Sprintf("%s not found", subject),
				replacement: "typed reason.Reason failure constructor",
			})
			continue
		}
		sig, ok := obj.Type().(*types.Signature)
		if !ok || sig.Params().Len() != len(want.params) || sig.Results().Len() != 1 || !types.Identical(sig.Results().At(0).Type(), want.result) {
			findings = append(findings, guardFinding{
				pos:         obj.Pos(),
				owner:       "kedgr/internal/deploy." + want.name,
				subject:     subject,
				kind:        findingSignature,
				message:     fmt.Sprintf("%s has signature %s", subject, obj.Type()),
				replacement: "concrete reason.Reason parameter and state.Outcome result",
			})
			continue
		}
		for i, wantParam := range want.params {
			if !types.Identical(sig.Params().At(i).Type(), wantParam) {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/deploy." + want.name,
					subject:     subject,
					kind:        findingSignature,
					message:     fmt.Sprintf("%s param %d has type %s, want %s", subject, i, sig.Params().At(i).Type(), wantParam),
					replacement: "concrete reason.Reason parameter",
				})
			}
		}
	}
	return findings
}

// collectLegacyReasonRule discovers every package-level object declared in the file that
// defines deploy.PublicMessage (legacy_reason.go), including OperationMessages, and
// restricts all references to reviewed historical-reader or projection boundaries.
func collectLegacyReasonRule(deployFiles []*ast.File, deployInfo *types.Info, deployScope, reasonScope *types.Scope) (map[types.Object]string, map[string]map[string]bool, map[string]string, error) {
	pubObj := deployScope.Lookup("PublicMessage")
	if pubObj == nil {
		return nil, nil, nil, fmt.Errorf("deploy.PublicMessage not found")
	}
	restoreObj := reasonScope.Lookup("Restore")
	if restoreObj == nil {
		return nil, nil, nil, fmt.Errorf("reason.Restore not found")
	}
	var legacyFile *ast.File
	for _, f := range deployFiles {
		if f.Pos() <= pubObj.Pos() && pubObj.Pos() <= f.End() {
			legacyFile = f
			break
		}
	}
	if legacyFile == nil {
		return nil, nil, nil, fmt.Errorf("could not locate AST file declaring deploy.PublicMessage")
	}

	legacyReaders := map[string]bool{
		"kedgr/internal/deploy.PublicMessage":         true,
		"kedgr/internal/deploy.publicFailureCategory": true,
		"kedgr/internal/deploy.LegacyOperationError":  true,
		"kedgr/internal/deploy.LegacyOperationReason": true,
		"kedgr/internal/deploy.legacySafeReason":      true,
	}
	targets := map[types.Object]string{restoreObj: "reason.Restore"}
	allowed := map[string]map[string]bool{
		"reason.Restore": {"kedgr/internal/state.decodeOperationReason": true},
	}
	replacements := map[string]string{
		"reason.Restore": "state.decodeOperationReason (storage compatibility decoder only)",
	}

	addDeclObj := func(id *ast.Ident) {
		if id == nil || id.Name == "_" {
			return
		}
		obj := deployInfo.Defs[id]
		if obj == nil {
			return
		}
		label := "deploy." + id.Name
		targets[obj] = label
		switch id.Name {
		case "OperationMessages":
			allowed[label] = map[string]bool{
				"kedgr/internal/deploy.OperationEvent.Messages": true,
				"kedgr/internal/agent.operationMessages":        true,
			}
			replacements[label] = "deploy.OperationEvent.Messages or agent.operationMessages (projection boundary only)"
		case "LegacyOperationError":
			allowed[label] = map[string]bool{
				"kedgr/internal/deploy.OperationMessages":     true,
				"kedgr/internal/deploy.LegacyOperationReason": true,
			}
			replacements[label] = "deploy.OperationMessages"
		case "LegacyOperationReason":
			allowed[label] = map[string]bool{
				"kedgr/internal/deploy.OperationMessages": true,
			}
			replacements[label] = "deploy.OperationMessages"
		default:
			allowed[label] = legacyReaders
			replacements[label] = "typed reason.Reason constructors or deploy.OperationMessages for legacy rows"
		}
	}

	for _, decl := range legacyFile.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				addDeclObj(d.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					for _, name := range s.Names {
						addDeclObj(name)
					}
				case *ast.TypeSpec:
					addDeclObj(s.Name)
				}
			}
		}
	}
	return targets, allowed, replacements, nil
}

// reviewedReasonConstructors is the complete reviewed allowlist of exported functions,
// methods, and function-valued variables in internal/reason whose result/type produces
// or contains Reason, Record, TaskExcerpt, or CommandExcerpt. Any new export fails Rule 4
// until explicitly reviewed and added here.
var reviewedReasonConstructors = map[string]bool{
	"Fixed":                           true,
	"From":                            true,
	"RecordOf":                        true,
	"Record.Category":                 true,
	"Record.Reason":                   true,
	"Restore":                         true,
	"MissingSecret":                   true,
	"ManagedCredential":               true,
	"RegistryPassword":                true,
	"RoleHealthcheck":                 true,
	"AdoptionVolumeChange":            true,
	"RunTimeout":                      true,
	"ManifestVersionTooOld":           true,
	"SecretGuardAppState":             true,
	"SessionTerminalSize":             true,
	"ServerUnavailable":               true,
	"ServerRefused":                   true,
	"ServerMismatch":                  true,
	"ServerUnsupported":               true,
	"ServerUnregistered":              true,
	"ServerBehind":                    true,
	"ServerArchUnknown":               true,
	"ServerArchMismatch":              true,
	"ServerNotJoined":                 true,
	"ServerMissingLabel":              true,
	"ServerDuplicateLabel":            true,
	"NoMatchingServer":                true,
	"DataRequiresServer":              true,
	"DataMove":                        true,
	"UnlabelledVolume":                true,
	"DockerNameTaken":                 true,
	"DockerNameTooLong":               true,
	"NetworkNameConflict":             true,
	"KeepNotDeployed":                 true,
	"KeepChanged":                     true,
	"StatefulStayCompose":             true,
	"StatefulKeepProject":             true,
	"RetainedVolumeUnreachable":       true,
	"RetainedVolumeInUse":             true,
	"ComposeBuild":                    true,
	"ComposePort":                     true,
	"ComposeBindInRoot":               true,
	"ComposeVolumeBindInRoot":         true,
	"ComposeExistingVolumeBindInRoot": true,
	"ComposeVolumeConfigChanged":      true,
	"ComposeHostAccessVolume":         true,
	"ComposePrivileged":               true,
	"ComposeHostNetwork":              true,
	"ComposeHostPID":                  true,
	"ComposeHostIPC":                  true,
	"ComposeHostUTS":                  true,
	"ComposeHostUser":                 true,
	"ComposeHostCgroup":               true,
	"ComposeCapAdd":                   true,
	"ComposeHostDevices":              true,
	"ComposeRelaxedSecurity":          true,
	"ComposeEnvFile":                  true,
	"ComposeHostPath":                 true,
	"ComposeSharesContainer":          true,
	"ComposeHostSecretFile":           true,
	"ComposeHostConfigFile":           true,
	"StatefulRecreate":                true,
	"StatefulRemove":                  true,
	"StatefulScaleDown":               true,
	"StatefulRemovalNeedsFlag":        true,
	"ComposeServiceExited":            true,
	"ComposeServiceRestarted":         true,
	"ComposeServiceUnhealthy":         true,
	"ComposeServiceNotReady":          true,
	"ComposeAdoptionServiceChange":    true,
	"ComposeAdoptionVolumeChange":     true,
	"ComposeClaimConflict":            true,
	"ComposeInvalidProjectName":       true,
	"ComposeInvalidVolumeName":        true,
	"ComposeInvalidNetworkName":       true,
	"ComposeProjectShared":            true,
	"ComposeNoRunningContainer":       true,
	"RolloutGaveUp":                   true,
	"RolloutReadinessUnavailable":     true,
	"RolloutReadinessStatus":          true,
	"RolloutReadinessNoHTTP":          true,
	"WithStoppedFirst":                true,
	"CaptureTaskExcerpt":              true,
	"CaptureCommandExcerpt":           true,
	"TaskOOM":                         true,
	"TaskUnhealthy":                   true,
	"TaskExit":                        true,
	"TaskRejected":                    true,
	"TaskDeadline":                    true,
	"WithTaskAttempts":                true,
	"OneOffOOM":                       true,
	"OneOffTimeout":                   true,
	"OneOffExit":                      true,
	"OneOffUncertain":                 true,
	"BackupHookStage":                 true,
	"CancelledBy":                     true,
	"JoinEvidence":                    true,
	"CommandExit":                     true,
	"CommandTimeout":                  true,
	"CommandRefusal":                  true,
}

func checkReasonExportedSurface(reasonScope *types.Scope) []guardFinding {
	errorType := types.Universe.Lookup("error").Type()
	byteSliceType := types.NewSlice(types.Universe.Lookup("byte").Type())
	byteSliceSliceType := types.NewSlice(byteSliceType)

	var targetTypes []types.Type
	var findings []guardFinding
	for _, structName := range []string{"Reason", "Record", "TaskExcerpt", "CommandExcerpt"} {
		obj := reasonScope.Lookup(structName)
		if obj == nil {
			findings = append(findings, guardFinding{
				owner:       "kedgr/internal/reason." + structName,
				subject:     "reason." + structName,
				kind:        findingMissingField,
				message:     fmt.Sprintf("internal/reason missing %s", structName),
				replacement: "keep typed value in internal/reason",
			})
			continue
		}
		targetTypes = append(targetTypes, obj.Type())
		st, ok := obj.Type().Underlying().(*types.Struct)
		if !ok {
			findings = append(findings, guardFinding{
				pos:         obj.Pos(),
				owner:       "kedgr/internal/reason." + structName,
				subject:     "reason." + structName,
				kind:        findingFieldType,
				message:     fmt.Sprintf("reason.%s is not a struct", structName),
				replacement: "keep unexported struct fields",
			})
			continue
		}
		for i := range st.NumFields() {
			if f := st.Field(i); f.Exported() {
				findings = append(findings, guardFinding{
					pos:         f.Pos(),
					owner:       "kedgr/internal/reason." + structName,
					subject:     fmt.Sprintf("reason.%s.%s", structName, f.Name()),
					kind:        findingUnapprovedField,
					message:     fmt.Sprintf("reason.%s.%s must not be exported", structName, f.Name()),
					replacement: "construct only through reviewed checked constructors",
				})
			}
		}
	}

	checkParams := func(obj types.Object, label string, sig *types.Signature) {
		subject := "reason." + label
		for i := range sig.Params().Len() {
			pt := sig.Params().At(i).Type()
			if types.Identical(pt, errorType) && label != "From" {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/reason." + label,
					subject:     subject,
					kind:        findingSignature,
					message:     fmt.Sprintf("%s accepts general error", subject),
					replacement: "only reason.From may accept error",
				})
			}
			if types.Identical(pt, byteSliceType) || types.Identical(pt, byteSliceSliceType) {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/reason." + label,
					subject:     subject,
					kind:        findingSignature,
					message:     fmt.Sprintf("%s accepts raw byte slice (%s)", subject, pt),
					replacement: "keep redaction in internal/deploy",
				})
			}
			if _, isFunc := types.Unalias(pt).Underlying().(*types.Signature); isFunc {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/reason." + label,
					subject:     subject,
					kind:        findingSignature,
					message:     fmt.Sprintf("%s accepts caller-supplied function (%s)", subject, pt),
					replacement: "validate operands in internal/reason without callbacks",
				})
			}
		}
	}

	seenAllowed := map[string]bool{}
	checkExport := func(obj types.Object, label, kind string, typ types.Type) {
		if !containsTargetType(typ, targetTypes) {
			return
		}
		if reviewedReasonConstructors[label] {
			seenAllowed[label] = true
			return
		}
		findings = append(findings, guardFinding{
			pos:         obj.Pos(),
			owner:       "kedgr/internal/reason." + label,
			subject:     "reason." + label,
			kind:        findingUnreviewedExport,
			message:     fmt.Sprintf("unreviewed exported %s reason.%s (%s)", kind, label, typ),
			replacement: "use an existing checked constructor or add a reviewed entry to reviewedReasonConstructors",
		})
	}
	for _, name := range reasonScope.Names() {
		obj := reasonScope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		switch o := obj.(type) {
		case *types.Func:
			sig := o.Type().(*types.Signature)
			checkParams(o, name, sig)
			checkExport(o, name, "constructor", sig)
		case *types.Var:
			checkExport(o, name, "variable", o.Type())
		case *types.TypeName:
			named, ok := o.Type().(*types.Named)
			if !ok {
				continue
			}
			for i := range named.NumMethods() {
				m := named.Method(i)
				if !m.Exported() {
					continue
				}
				label := name + "." + m.Name()
				sig := m.Type().(*types.Signature)
				checkParams(m, label, sig)
				checkExport(m, label, "method", sig)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(reviewedReasonConstructors)) {
		if !seenAllowed[name] {
			findings = append(findings, guardFinding{
				owner:       "kedgr/internal/reason." + name,
				subject:     "reason." + name,
				kind:        findingUnreviewedExport,
				message:     fmt.Sprintf("stale entry %q in reviewedReasonConstructors no longer matches an exported constructor", name),
				replacement: "remove stale entry from reviewedReasonConstructors",
			})
		}
	}
	return findings
}

// checkExternalReasonLiterals rejects populated composite literals of Reason, Record,
// TaskExcerpt, or CommandExcerpt outside internal/reason.
func checkExternalReasonLiterals(files []*ast.File, info *types.Info, pkgPath string, protectedTypes []types.Type) []guardFinding {
	if pkgPath == "kedgr/internal/reason" {
		return nil
	}
	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || len(lit.Elts) == 0 {
					return true
				}
				lt := info.TypeOf(lit)
				for _, pt := range protectedTypes {
					if types.Identical(lt, pt) {
						findings = append(findings, guardFinding{
							pos:         lit.Pos(),
							owner:       owner,
							subject:     pt.String(),
							kind:        findingPopulatedLiteral,
							message:     fmt.Sprintf("populated composite literal constructs %s outside internal/reason", pt),
							replacement: "use reviewed constructors in internal/reason",
						})
					}
				}
				return true
			})
		}
	}
	return findings
}

// commandRefusalArgChecks verifies that every call to reason.CommandRefusal receives
// the Refusal field of the jobs.Outcome carried by the incoming *backup.CommandError
// (either a *backup.CommandError parameter or a local extracted from an error parameter
// via errors.As), never a locally built or mutated jobs.Outcome.
func commandRefusalArgChecks(files []*ast.File, info *types.Info, pkgPath string, cmdRefusalObj types.Object, jobsOutcomeType, backupCmdErrType types.Type) []guardFinding {
	refusalFieldObj := resolveStructFieldObj(jobsOutcomeType, "Refusal")
	outcomeFieldObj := resolveStructFieldObj(backupCmdErrType, "Outcome")
	cmdErrPtrType := types.NewPointer(backupCmdErrType)
	errorType := types.Universe.Lookup("error").Type()

	isErrorsAs := func(expr ast.Expr) bool {
		sel, ok := unwrapParens(expr).(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "As" {
			return false
		}
		obj := info.Uses[sel.Sel]
		return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "errors"
	}

	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			fn, isFunc := decl.(*ast.FuncDecl)
			if !isFunc || fn.Body == nil {
				ast.Inspect(decl, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok && exprResolvesTo(info, call.Fun, cmdRefusalObj) {
						findings = append(findings, guardFinding{
							pos:         call.Pos(),
							owner:       owner,
							subject:     "reason.CommandRefusal",
							kind:        findingProvenance,
							message:     "reason.CommandRefusal called outside a function receiving *backup.CommandError",
							replacement: "pass f.Outcome.Refusal directly from the incoming *backup.CommandError",
						})
					}
					return true
				})
				continue
			}

			incomingCmdErrs := map[types.Object]bool{}
			errorParams := map[types.Object]bool{}
			if fn.Type.Params != nil {
				for _, field := range fn.Type.Params.List {
					for _, name := range field.Names {
						obj := info.Defs[name]
						if obj == nil {
							continue
						}
						if types.Identical(obj.Type(), cmdErrPtrType) {
							incomingCmdErrs[obj] = true
						} else if types.Identical(obj.Type(), errorType) {
							errorParams[obj] = true
						}
					}
				}
			}

			errorsAsAddrPos := map[token.Pos]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || !isErrorsAs(call.Fun) || len(call.Args) != 2 {
					return true
				}
				if !errorParams[identObject(info, call.Args[0])] {
					return true
				}
				un, ok := unwrapParens(call.Args[1]).(*ast.UnaryExpr)
				if !ok || un.Op != token.AND {
					return true
				}
				dstObj := identObject(info, un.X)
				if dstObj != nil && types.Identical(dstObj.Type(), cmdErrPtrType) {
					incomingCmdErrs[dstObj] = true
					errorsAsAddrPos[un.Pos()] = true
				}
				return true
			})

			incomingOutcomes := map[types.Object]bool{}
			invalidateTarget := func(expr ast.Expr) {
				if obj := identObject(info, expr); obj != nil {
					delete(incomingCmdErrs, obj)
					delete(incomingOutcomes, obj)
					return
				}
				sel, ok := unwrapParens(expr).(*ast.SelectorExpr)
				if !ok {
					return
				}
				if selectsFieldObj(sel, info, outcomeFieldObj) {
					delete(incomingCmdErrs, identObject(info, sel.X))
				}
				if selectsFieldObj(sel, info, refusalFieldObj) {
					if inner, ok := unwrapParens(sel.X).(*ast.SelectorExpr); ok && selectsFieldObj(inner, info, outcomeFieldObj) {
						delete(incomingCmdErrs, identObject(info, inner.X))
					} else {
						delete(incomingOutcomes, identObject(info, sel.X))
					}
				}
			}
			walkLocalBindings(fn.Body, info, func(b localBinding) {
				if (b.isAddr && errorsAsAddrPos[b.pos]) || (b.isZeroDecl && incomingCmdErrs[b.obj]) {
					return
				}
				if !b.untrusted && !b.multiRHS && b.obj != nil && b.rhs != nil {
					if sel, ok := unwrapParens(b.rhs).(*ast.SelectorExpr); ok && selectsFieldObj(sel, info, outcomeFieldObj) && incomingCmdErrs[identObject(info, sel.X)] {
						incomingOutcomes[b.obj] = true
						return
					}
				}
				invalidateTarget(b.target)
			})

			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || !exprResolvesTo(info, call.Fun, cmdRefusalObj) {
					return true
				}
				valid := false
				if len(call.Args) == 1 {
					if argSel, ok := unwrapParens(call.Args[0]).(*ast.SelectorExpr); ok && selectsFieldObj(argSel, info, refusalFieldObj) {
						recv := unwrapParens(argSel.X)
						if outSel, ok := recv.(*ast.SelectorExpr); ok && selectsFieldObj(outSel, info, outcomeFieldObj) {
							valid = incomingCmdErrs[identObject(info, outSel.X)]
						} else {
							valid = incomingOutcomes[identObject(info, recv)]
						}
					}
				}
				if !valid {
					findings = append(findings, guardFinding{
						pos:         call.Pos(),
						owner:       owner,
						subject:     "reason.CommandRefusal",
						kind:        findingProvenance,
						message:     "reason.CommandRefusal argument is not jobs.Outcome.Refusal from the incoming *backup.CommandError",
						replacement: "pass f.Outcome.Refusal directly from the incoming *backup.CommandError (never a locally constructed or mutated jobs.Outcome)",
					})
				}
				return true
			})
		}
	}
	return findings
}

// checkCaptureProvenance performs local def-use checks inside each approved capture owner
// and each approved capturer creator (from approvedCapturerCreators).
func checkCaptureProvenance(files []*ast.File, info *types.Info, pkgPath string, captureCmdObj, captureTaskObj, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj types.Object, capturerType types.Type) []guardFinding {
	redactFieldObj := resolveStructFieldObj(capturerType, "redact")
	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			owner := declOwnerName(pkgPath, decl)
			switch {
			case owner == "kedgr/internal/deploy.Controller.captureCommandTail":
				findings = append(findings, checkCommandTailProvenance(fn, info, owner, captureCmdObj, unboundedRedactorObj)...)
			case owner == "kedgr/internal/deploy.taskExcerptCapturer.capture":
				findings = append(findings, checkTaskCaptureProvenance(fn, info, owner, captureTaskObj, redactFieldObj)...)
			case approvedCapturerCreators[owner]:
				findings = append(findings, checkCapturerInitProvenance(fn, info, owner, capturerType, redactFieldObj, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj)...)
			}
		}
	}
	return findings
}

type provKind uint8

const (
	provUntrusted provKind = iota
	provRedactor
	provDerived
)

type provMap map[types.Object]provKind

type provJoinAcc struct {
	hit   bool
	state provMap
}

func (a *provJoinAcc) merge(s provMap) {
	if !a.hit {
		a.hit = true
		a.state = cloneProv(s)
		return
	}
	a.state = joinProv(a.state, s)
}

func cloneProv(m provMap) provMap {
	out := make(provMap, len(m))
	maps.Copy(out, m)
	return out
}

func joinProv(a, b provMap) provMap {
	out := make(provMap)
	for obj, va := range a {
		if va != provUntrusted && b[obj] == va {
			out[obj] = va
		}
	}
	return out
}

func sameProv(a, b provMap) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func mergeProvBranches(a provMap, aTerm bool, b provMap, bTerm bool) (provMap, bool) {
	switch {
	case aTerm && bTerm:
		return nil, true
	case aTerm:
		return b, false
	case bTerm:
		return a, false
	default:
		return joinProv(a, b), false
	}
}

// captureProvChecker performs forward path-sensitive provenance analysis over a function
// declaration. Parameters, receiver, named results, zero-initialized declarations, and
// addressed variables start untrusted; control-flow merges join conservatively so any path
// that can leave a variable unredacted leaves it untrusted after the merge; unstructured
// control flow (labels, goto, labeled jumps) clears trusted state.
type captureProvChecker struct {
	info      *types.Info
	addressed map[types.Object]bool
	classify  func(b localBinding, state provMap) provKind
	checkCall func(call *ast.CallExpr, state provMap) *guardFinding
	findings  []guardFinding
}

func (c *captureProvChecker) run(fn *ast.FuncDecl) []guardFinding {
	c.addressed = map[types.Object]bool{}
	walkLocalBindings(fn, c.info, func(b localBinding) {
		if b.isAddr && b.obj != nil {
			c.addressed[b.obj] = true
		}
	})
	entry := provMap{}
	emitBindingsForNode(fn, c.info, func(b localBinding) {
		if b.obj != nil {
			delete(entry, b.obj)
		}
	})
	c.evalBlock(fn.Body, entry, nil, nil, true)
	return c.findings
}

func (c *captureProvChecker) applyBindings(node ast.Node, state provMap) {
	type update struct {
		obj  types.Object
		kind provKind
	}
	var updates []update
	emitBindingsForNode(node, c.info, func(b localBinding) {
		if b.obj == nil {
			return
		}
		kind := provUntrusted
		if !c.addressed[b.obj] && !b.untrusted {
			kind = c.classify(b, state)
		}
		updates = append(updates, update{obj: b.obj, kind: kind})
	})
	for _, u := range updates {
		if u.kind == provUntrusted {
			delete(state, u.obj)
		} else {
			state[u.obj] = u.kind
		}
	}
}

func (c *captureProvChecker) inspectExpr(expr ast.Expr, state provMap, record bool) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if fl, ok := n.(*ast.FuncLit); ok {
			c.evalBlock(fl.Body, provMap{}, nil, nil, record)
			walkLocalBindings(fl.Body, c.info, func(b localBinding) {
				if b.obj != nil {
					delete(state, b.obj)
				}
			})
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && record {
			if f := c.checkCall(call, state); f != nil {
				c.findings = append(c.findings, *f)
			}
		}
		return true
	})
}

func (c *captureProvChecker) evalBlock(block *ast.BlockStmt, state provMap, brk, cont *provJoinAcc, record bool) (provMap, bool) {
	if block == nil {
		return state, false
	}
	return c.evalStmtList(block.List, state, brk, cont, record)
}

func hasLabeledStmt(stmt ast.Stmt) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if _, ok := n.(*ast.LabeledStmt); ok {
			found = true
			return false
		}
		return !found
	})
	return found
}

func (c *captureProvChecker) evalStmtList(stmts []ast.Stmt, state provMap, brk, cont *provJoinAcc, record bool) (provMap, bool) {
	cur := state
	term := false
	for _, stmt := range stmts {
		if term {
			if hasLabeledStmt(stmt) {
				cur = provMap{}
				term = false
			} else {
				c.evalStmt(stmt, provMap{}, brk, cont, record)
				continue
			}
		}
		cur, term = c.evalStmt(stmt, cur, brk, cont, record)
	}
	if term {
		return nil, true
	}
	return cur, false
}

func (c *captureProvChecker) evalStmt(stmt ast.Stmt, state provMap, brk, cont *provJoinAcc, record bool) (provMap, bool) {
	if stmt == nil {
		return state, false
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		return c.evalBlock(s, state, brk, cont, record)
	case *ast.EmptyStmt:
		return state, false
	case *ast.ExprStmt:
		c.inspectExpr(s.X, state, record)
		return state, false
	case *ast.SendStmt:
		c.inspectExpr(s.Chan, state, record)
		c.inspectExpr(s.Value, state, record)
		return state, false
	case *ast.IncDecStmt:
		c.inspectExpr(s.X, state, record)
		c.applyBindings(s, state)
		return state, false
	case *ast.AssignStmt:
		for _, lhs := range s.Lhs {
			c.inspectExpr(lhs, state, record)
		}
		for _, rhs := range s.Rhs {
			c.inspectExpr(rhs, state, record)
		}
		c.applyBindings(s, state)
		return state, false
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						c.inspectExpr(val, state, record)
					}
					c.applyBindings(vs, state)
				}
			}
		}
		return state, false
	case *ast.ReturnStmt:
		for _, res := range s.Results {
			c.inspectExpr(res, state, record)
		}
		return nil, true
	case *ast.DeferStmt:
		c.inspectExpr(s.Call, state, record)
		return state, false
	case *ast.GoStmt:
		c.inspectExpr(s.Call, state, record)
		return state, false
	case *ast.BranchStmt:
		if s.Label != nil || s.Tok == token.GOTO {
			clear(state)
			if brk != nil {
				brk.merge(provMap{})
			}
			if cont != nil {
				cont.merge(provMap{})
			}
			return state, false
		}
		switch s.Tok {
		case token.BREAK:
			if brk != nil {
				brk.merge(state)
			}
			return nil, true
		case token.CONTINUE:
			if cont != nil {
				cont.merge(state)
			}
			return nil, true
		default:
			return state, false
		}
	case *ast.LabeledStmt:
		return c.evalStmt(s.Stmt, provMap{}, brk, cont, record)
	case *ast.IfStmt:
		return c.evalIfStmt(s, state, brk, cont, record)
	case *ast.ForStmt:
		return c.evalForStmt(s, state, record)
	case *ast.RangeStmt:
		return c.evalRangeStmt(s, state, record)
	case *ast.SwitchStmt:
		return c.evalSwitchStmt(s.Init, s.Tag, nil, s.Body, state, cont, record)
	case *ast.TypeSwitchStmt:
		return c.evalSwitchStmt(s.Init, nil, s.Assign, s.Body, state, cont, record)
	case *ast.SelectStmt:
		return c.evalSelectStmt(s, state, cont, record)
	default:
		return provMap{}, false
	}
}

func (c *captureProvChecker) evalIfStmt(s *ast.IfStmt, state provMap, brk, cont *provJoinAcc, record bool) (provMap, bool) {
	cur := cloneProv(state)
	if s.Init != nil {
		cur, _ = c.evalStmt(s.Init, cur, brk, cont, record)
	}
	c.inspectExpr(s.Cond, cur, record)
	thenState, thenTerm := c.evalBlock(s.Body, cloneProv(cur), brk, cont, record)
	elseState, elseTerm := cloneProv(cur), false
	if s.Else != nil {
		elseState, elseTerm = c.evalStmt(s.Else, cloneProv(cur), brk, cont, record)
	}
	return mergeProvBranches(thenState, thenTerm, elseState, elseTerm)
}

func (c *captureProvChecker) evalForStmt(s *ast.ForStmt, state provMap, record bool) (provMap, bool) {
	cur := cloneProv(state)
	if s.Init != nil {
		cur, _ = c.evalStmt(s.Init, cur, nil, nil, record)
	}
	preLoop := cloneProv(cur)
	loopIn := cloneProv(preLoop)
	for {
		var loopBrk, loopCont provJoinAcc
		c.inspectExpr(s.Cond, loopIn, false)
		bodyOut, bodyTerm := c.evalBlock(s.Body, cloneProv(loopIn), &loopBrk, &loopCont, false)
		backEdge, backTerm := mergeProvBranches(bodyOut, bodyTerm, loopCont.state, !loopCont.hit)
		if !backTerm && s.Post != nil {
			backEdge, backTerm = c.evalStmt(s.Post, backEdge, &loopBrk, &loopCont, false)
		}
		nextIn := cloneProv(preLoop)
		if !backTerm {
			nextIn = joinProv(preLoop, backEdge)
		}
		if sameProv(nextIn, loopIn) {
			break
		}
		loopIn = nextIn
	}
	var loopBrk, loopCont provJoinAcc
	c.inspectExpr(s.Cond, loopIn, record)
	bodyOut, bodyTerm := c.evalBlock(s.Body, cloneProv(loopIn), &loopBrk, &loopCont, record)
	if !bodyTerm && s.Post != nil {
		_, _ = c.evalStmt(s.Post, cloneProv(bodyOut), &loopBrk, &loopCont, record)
	}
	exitState := cloneProv(loopIn)
	if loopBrk.hit {
		exitState = joinProv(exitState, loopBrk.state)
	}
	return exitState, false
}

func (c *captureProvChecker) evalRangeStmt(s *ast.RangeStmt, state provMap, record bool) (provMap, bool) {
	preLoop := cloneProv(state)
	c.inspectExpr(s.X, preLoop, record)
	loopIn := cloneProv(preLoop)
	for {
		var loopBrk, loopCont provJoinAcc
		iterState := cloneProv(loopIn)
		c.applyBindings(s, iterState)
		bodyOut, bodyTerm := c.evalBlock(s.Body, iterState, &loopBrk, &loopCont, false)
		backEdge, backTerm := mergeProvBranches(bodyOut, bodyTerm, loopCont.state, !loopCont.hit)
		nextIn := cloneProv(preLoop)
		if !backTerm {
			nextIn = joinProv(preLoop, backEdge)
		}
		if sameProv(nextIn, loopIn) {
			break
		}
		loopIn = nextIn
	}
	var loopBrk, loopCont provJoinAcc
	iterState := cloneProv(loopIn)
	c.applyBindings(s, iterState)
	c.evalBlock(s.Body, iterState, &loopBrk, &loopCont, record)
	exitState := cloneProv(loopIn)
	if loopBrk.hit {
		exitState = joinProv(exitState, loopBrk.state)
	}
	return exitState, false
}

func (c *captureProvChecker) evalSwitchStmt(init ast.Stmt, tag ast.Expr, assign ast.Stmt, body *ast.BlockStmt, state provMap, cont *provJoinAcc, record bool) (provMap, bool) {
	cur := cloneProv(state)
	if init != nil {
		cur, _ = c.evalStmt(init, cur, nil, cont, record)
	}
	c.inspectExpr(tag, cur, record)
	if assign != nil {
		cur, _ = c.evalStmt(assign, cur, nil, cont, record)
	}
	var exitJoin, swBrk provJoinAcc
	hasDefault := false
	var prevFall provMap
	if body != nil {
		for _, raw := range body.List {
			clause, ok := raw.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, e := range clause.List {
				c.inspectExpr(e, cur, record)
			}
			if clause.List == nil {
				hasDefault = true
			}
			clauseIn := cloneProv(cur)
			if prevFall != nil {
				clauseIn = joinProv(clauseIn, prevFall)
				prevFall = nil
			}
			out, term := c.evalStmtList(clause.Body, clauseIn, &swBrk, cont, record)
			if !term {
				if n := len(clause.Body); n > 0 {
					if br, ok := clause.Body[n-1].(*ast.BranchStmt); ok && br.Tok == token.FALLTHROUGH {
						prevFall = out
						continue
					}
				}
				exitJoin.merge(out)
			}
		}
	}
	if prevFall != nil {
		exitJoin.merge(prevFall)
	}
	if !hasDefault {
		exitJoin.merge(cur)
	}
	if swBrk.hit {
		exitJoin.merge(swBrk.state)
	}
	if !exitJoin.hit {
		return nil, true
	}
	return exitJoin.state, false
}

func (c *captureProvChecker) evalSelectStmt(s *ast.SelectStmt, state provMap, cont *provJoinAcc, record bool) (provMap, bool) {
	cur := cloneProv(state)
	var exitJoin, selBrk provJoinAcc
	hasDefault := false
	if s.Body != nil {
		for _, raw := range s.Body.List {
			clause, ok := raw.(*ast.CommClause)
			if !ok {
				continue
			}
			clauseIn := cloneProv(cur)
			if clause.Comm == nil {
				hasDefault = true
			} else {
				clauseIn, _ = c.evalStmt(clause.Comm, clauseIn, &selBrk, cont, record)
			}
			out, term := c.evalStmtList(clause.Body, clauseIn, &selBrk, cont, record)
			if !term {
				exitJoin.merge(out)
			}
		}
	}
	if !hasDefault {
		exitJoin.merge(cur)
	}
	if selBrk.hit {
		exitJoin.merge(selBrk.state)
	}
	if !exitJoin.hit {
		return nil, true
	}
	return exitJoin.state, false
}

func checkCommandTailProvenance(fn *ast.FuncDecl, info *types.Info, owner string, captureCmdObj, unboundedRedactorObj types.Object) []guardFinding {
	isDerivedExpr := func(expr ast.Expr, state provMap) bool {
		switch e := unwrapParens(expr).(type) {
		case *ast.Ident:
			return state[info.Uses[e]] == provDerived
		case *ast.IndexExpr:
			return state[identObject(info, e.X)] == provDerived
		case *ast.SliceExpr:
			return state[identObject(info, e.X)] == provDerived
		case *ast.CallExpr:
			if state[identObject(info, e.Fun)] == provRedactor {
				return true
			}
			if len(e.Args) >= 1 && state[identObject(info, e.Args[0])] == provDerived {
				switch callee := unwrapParens(e.Fun).(type) {
				case *ast.SelectorExpr:
					if obj := info.Uses[callee.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "strings" {
						return true
					}
				case *ast.Ident:
					if callee.Name == "lastOutputLines" {
						return true
					}
				}
			}
		}
		return false
	}

	checker := &captureProvChecker{
		info: info,
		classify: func(b localBinding, state provMap) provKind {
			if b.rhs == nil {
				return provUntrusted
			}
			if b.rhsIndex == 0 {
				if call, ok := unwrapParens(b.rhs).(*ast.CallExpr); ok && exprResolvesTo(info, call.Fun, unboundedRedactorObj) {
					return provRedactor
				}
			}
			if isDerivedExpr(b.rhs, state) {
				return provDerived
			}
			return provUntrusted
		},
		checkCall: func(call *ast.CallExpr, state provMap) *guardFinding {
			if !exprResolvesTo(info, call.Fun, captureCmdObj) {
				return nil
			}
			if len(call.Args) == 1 && isDerivedExpr(call.Args[0], state) {
				return nil
			}
			return &guardFinding{
				pos:         call.Pos(),
				owner:       owner,
				subject:     "reason.CaptureCommandExcerpt",
				kind:        findingProvenance,
				message:     "reason.CaptureCommandExcerpt argument is not derived from Controller.unboundedRedactor output",
				replacement: replCommandTailRedactor,
			}
		},
	}
	return checker.run(fn)
}

func checkTaskCaptureProvenance(fn *ast.FuncDecl, info *types.Info, owner string, captureTaskObj, redactFieldObj types.Object) []guardFinding {
	isRedactCall := func(expr ast.Expr) bool {
		call, ok := unwrapParens(expr).(*ast.CallExpr)
		return ok && selectsFieldObj(call.Fun, info, redactFieldObj)
	}
	checker := &captureProvChecker{
		info: info,
		classify: func(b localBinding, _ provMap) provKind {
			if !b.multiRHS && b.rhs != nil && isRedactCall(b.rhs) {
				return provDerived
			}
			return provUntrusted
		},
		checkCall: func(call *ast.CallExpr, state provMap) *guardFinding {
			if !exprResolvesTo(info, call.Fun, captureTaskObj) {
				return nil
			}
			if len(call.Args) == 1 && (isRedactCall(call.Args[0]) || state[identObject(info, call.Args[0])] == provDerived) {
				return nil
			}
			return &guardFinding{
				pos:         call.Pos(),
				owner:       owner,
				subject:     "reason.CaptureTaskExcerpt",
				kind:        findingProvenance,
				message:     "reason.CaptureTaskExcerpt argument is not the result of cap.redact(...)",
				replacement: replTaskCapRedact,
			}
		},
	}
	return checker.run(fn)
}

// checkCapturerInitProvenance verifies that inside every approved capturer creator:
//   - tracked redactor, secret-slice, and matcher variables have exactly one unambiguous
//     binding (covering parameters, AssignStmt, ValueSpec, RangeStmt, IncDec, and &v) from
//     the approved source;
//   - every write to taskExcerptCapturer.redact — whether in a composite literal, a field
//     assignment, or an address-take — uses an approved redactor or matcher.redactAll closure.
func checkCapturerInitProvenance(fn *ast.FuncDecl, info *types.Info, owner string, capturerType types.Type, redactFieldObj, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj types.Object) []guardFinding {
	body := fn.Body
	writeCount := map[types.Object]int{}
	approvedRedactorWrites := map[types.Object]int{}
	approvedSecretWrites := map[types.Object]int{}
	approvedMatcherWrites := map[types.Object]int{}
	matcherSource := map[types.Object]types.Object{}
	unapprovedWrites := map[types.Object]int{}

	walkLocalBindings(fn, info, func(b localBinding) {
		if b.obj == nil {
			return
		}
		writeCount[b.obj]++
		if b.untrusted || b.rhs == nil || b.rhsIndex != 0 {
			unapprovedWrites[b.obj]++
			return
		}
		call, ok := unwrapParens(b.rhs).(*ast.CallExpr)
		if !ok {
			unapprovedWrites[b.obj]++
			return
		}
		switch {
		case exprResolvesTo(info, call.Fun, unboundedRedactorObj):
			approvedRedactorWrites[b.obj]++
		case exprResolvesTo(info, call.Fun, redactionValuesObj):
			approvedSecretWrites[b.obj]++
		case exprResolvesTo(info, call.Fun, newSecretMatcherObj) && len(call.Args) == 1:
			if src := identObject(info, call.Args[0]); src != nil {
				approvedMatcherWrites[b.obj]++
				matcherSource[b.obj] = src
				return
			}
			unapprovedWrites[b.obj]++
		default:
			unapprovedWrites[b.obj]++
		}
	})

	trustedRedactor := func(obj types.Object) bool {
		return obj != nil && writeCount[obj] == 1 && approvedRedactorWrites[obj] == 1 && unapprovedWrites[obj] == 0
	}
	trustedSecrets := func(obj types.Object) bool {
		return obj != nil && writeCount[obj] == 1 && approvedSecretWrites[obj] == 1 && unapprovedWrites[obj] == 0
	}
	trustedMatcher := func(obj types.Object) bool {
		return obj != nil && writeCount[obj] == 1 && approvedMatcherWrites[obj] == 1 && unapprovedWrites[obj] == 0 && trustedSecrets(matcherSource[obj])
	}

	isApprovedRedactExpr := func(expr ast.Expr) bool {
		switch rv := unwrapParens(expr).(type) {
		case *ast.Ident:
			return trustedRedactor(info.Uses[rv])
		case *ast.FuncLit:
			if rv.Body == nil || len(rv.Body.List) != 1 {
				return false
			}
			ret, ok := rv.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return false
			}
			call, ok := unwrapParens(ret.Results[0]).(*ast.CallExpr)
			if !ok || !exprResolvesTo(info, call.Fun, redactAllObj) {
				return false
			}
			sel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr)
			return ok && trustedMatcher(identObject(info, sel.X))
		default:
			return false
		}
	}

	const repl = "acquire redaction through Controller.unboundedRedactor or newSecretMatcher(c.redactionValues(ctx)) without reassignment"
	var findings []guardFinding
	ast.Inspect(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || !types.Identical(info.TypeOf(lit), capturerType) || len(lit.Elts) == 0 {
			return true
		}
		var redactVal ast.Expr
		for _, elem := range lit.Elts {
			kv, ok := elem.(*ast.KeyValueExpr)
			if !ok {
				findings = append(findings, guardFinding{
					pos:         elem.Pos(),
					owner:       owner,
					subject:     "taskExcerptCapturer.redact",
					kind:        findingProvenance,
					message:     "unkeyed taskExcerptCapturer literal obscures redact provenance",
					replacement: repl,
				})
				return true
			}
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "redact" {
				redactVal = kv.Value
			}
		}
		if redactVal != nil && !isApprovedRedactExpr(redactVal) {
			findings = append(findings, guardFinding{
				pos:         redactVal.Pos(),
				owner:       owner,
				subject:     "taskExcerptCapturer.redact",
				kind:        findingProvenance,
				message:     "taskExcerptCapturer.redact literal value is not an unambiguous approved redactor",
				replacement: repl,
			})
		}
		return true
	})
	walkLocalBindings(body, info, func(b localBinding) {
		if !selectsFieldObj(b.target, info, redactFieldObj) {
			return
		}
		if b.isAddr {
			findings = append(findings, guardFinding{
				pos:         b.pos,
				owner:       owner,
				subject:     "taskExcerptCapturer.redact",
				kind:        findingProvenance,
				message:     "address taken of taskExcerptCapturer.redact obscures provenance",
				replacement: repl,
			})
			return
		}
		if b.untrusted || b.multiRHS || b.rhs == nil || !isApprovedRedactExpr(b.rhs) {
			findings = append(findings, guardFinding{
				pos:         b.pos,
				owner:       owner,
				subject:     "taskExcerptCapturer.redact",
				kind:        findingProvenance,
				message:     "taskExcerptCapturer.redact field assignment is not an unambiguous approved redactor",
				replacement: repl,
			})
		}
	})
	return findings
}

// checkSuppressCommandOutput verifies that backup.suppressCommandOutput only ever writes
// zero values (reason.CommandExcerpt{} / reason.Reason{}) to jobs.Outcome.Excerpt or
// jobs.Outcome.Refusal.
func checkSuppressCommandOutput(files []*ast.File, info *types.Info, pkgPath string, jobsOutcomeType, excerptType, reasonType types.Type) []guardFinding {
	excerptFieldObj := resolveStructFieldObj(jobsOutcomeType, "Excerpt")
	refusalFieldObj := resolveStructFieldObj(jobsOutcomeType, "Refusal")
	isZeroValue := func(expr ast.Expr, wantType types.Type) bool {
		lit, ok := unwrapParens(expr).(*ast.CompositeLit)
		return ok && len(lit.Elts) == 0 && types.Identical(info.TypeOf(lit), wantType)
	}
	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			if owner != "kedgr/internal/backup.suppressCommandOutput" {
				continue
			}
			walkLocalBindings(decl, info, func(b localBinding) {
				if selectsFieldObj(b.target, info, excerptFieldObj) {
					if b.isAddr {
						findings = append(findings, guardFinding{
							pos:         b.pos,
							owner:       owner,
							subject:     "jobs.Outcome.Excerpt",
							kind:        findingSuppressNonZero,
							message:     "suppressCommandOutput takes address of jobs.Outcome.Excerpt",
							replacement: replSuppressExcerpt,
						})
					} else if b.untrusted || b.multiRHS || b.rhs == nil || !isZeroValue(b.rhs, excerptType) {
						findings = append(findings, guardFinding{
							pos:         b.pos,
							owner:       owner,
							subject:     "jobs.Outcome.Excerpt",
							kind:        findingSuppressNonZero,
							message:     "suppressCommandOutput writes non-zero jobs.Outcome.Excerpt",
							replacement: replSuppressExcerpt,
						})
					}
				}
				if selectsFieldObj(b.target, info, refusalFieldObj) {
					if b.isAddr {
						findings = append(findings, guardFinding{
							pos:         b.pos,
							owner:       owner,
							subject:     "jobs.Outcome.Refusal",
							kind:        findingSuppressNonZero,
							message:     "suppressCommandOutput takes address of jobs.Outcome.Refusal",
							replacement: replSuppressRefusal,
						})
					} else if b.untrusted || b.multiRHS || b.rhs == nil || !isZeroValue(b.rhs, reasonType) {
						findings = append(findings, guardFinding{
							pos:         b.pos,
							owner:       owner,
							subject:     "jobs.Outcome.Refusal",
							kind:        findingSuppressNonZero,
							message:     "suppressCommandOutput writes non-zero jobs.Outcome.Refusal",
							replacement: replSuppressRefusal,
						})
					}
				}
			})
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || !types.Identical(info.TypeOf(lit), jobsOutcomeType) {
					return true
				}
				for _, elem := range lit.Elts {
					kv, ok := elem.(*ast.KeyValueExpr)
					if !ok {
						findings = append(findings, guardFinding{
							pos:         elem.Pos(),
							owner:       owner,
							subject:     "jobs.Outcome",
							kind:        findingSuppressNonZero,
							message:     "unkeyed jobs.Outcome literal in suppressCommandOutput",
							replacement: replSuppressExcerpt,
						})
						continue
					}
					key, ok := kv.Key.(*ast.Ident)
					if !ok {
						continue
					}
					if key.Name == "Excerpt" && !isZeroValue(kv.Value, excerptType) {
						findings = append(findings, guardFinding{
							pos:         kv.Value.Pos(),
							owner:       owner,
							subject:     "jobs.Outcome.Excerpt",
							kind:        findingSuppressNonZero,
							message:     "suppressCommandOutput writes non-zero jobs.Outcome.Excerpt",
							replacement: replSuppressExcerpt,
						})
					}
					if key.Name == "Refusal" && !isZeroValue(kv.Value, reasonType) {
						findings = append(findings, guardFinding{
							pos:         kv.Value.Pos(),
							owner:       owner,
							subject:     "jobs.Outcome.Refusal",
							kind:        findingSuppressNonZero,
							message:     "suppressCommandOutput writes non-zero jobs.Outcome.Refusal",
							replacement: replSuppressRefusal,
						})
					}
				}
				return true
			})
		}
	}
	return findings
}

// rolloutErrorTextChecks inspects the rollout classification entry points and every
// package-local helper they call, rejecting any call that turns an error into a string
// (any .Error() method, fmt.Sprint*, fmt.Append*, or fmt.Fprint*).
func rolloutErrorTextChecks(files []*ast.File, info *types.Info, pkgPath string, entryDecls map[string]bool) []guardFinding {
	stringType := types.Universe.Lookup("string").Type()
	funcDeclsByObj := map[types.Object]*ast.FuncDecl{}
	ownerByObj := map[types.Object]string{}
	var queue []types.Object
	visited := map[types.Object]bool{}

	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			obj := info.Defs[fn.Name]
			if obj == nil {
				continue
			}
			owner := declOwnerName(pkgPath, decl)
			funcDeclsByObj[obj] = fn
			ownerByObj[obj] = owner
			if entryDecls[owner] {
				visited[obj] = true
				queue = append(queue, obj)
			}
		}
	}

	fmtStringFuncs := map[string]bool{
		"Sprint": true, "Sprintf": true, "Sprintln": true,
		"Append": true, "Appendf": true, "Appendln": true,
		"Fprint": true, "Fprintf": true, "Fprintln": true,
	}

	var findings []guardFinding
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		fn := funcDeclsByObj[cur]
		owner := ownerByObj[cur]
		if fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if sel := info.Selections[node]; sel != nil {
					if m, ok := sel.Obj().(*types.Func); ok {
						if m.Name() == "Error" {
							if sig, ok := m.Type().(*types.Signature); ok && sig.Params().Len() == 0 && sig.Results().Len() == 1 && types.Identical(sig.Results().At(0).Type(), stringType) {
								findings = append(findings, guardFinding{
									pos:         node.Pos(),
									owner:       owner,
									subject:     "error.Error",
									kind:        findingRolloutText,
									message:     "rollout classification reads Error() text",
									replacement: "match typed sentinel identities via errors.Is or errors.As",
								})
							}
						}
						if _, local := funcDeclsByObj[m]; local && !visited[m] {
							visited[m] = true
							queue = append(queue, m)
						}
					}
					return true
				}
				if obj := info.Uses[node.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "fmt" && fmtStringFuncs[obj.Name()] {
					findings = append(findings, guardFinding{
						pos:         node.Pos(),
						owner:       owner,
						subject:     "fmt." + obj.Name(),
						kind:        findingRolloutText,
						message:     fmt.Sprintf("rollout classification stringifies error via fmt.%s", obj.Name()),
						replacement: "match typed sentinel identities via errors.Is or errors.As",
					})
				}
			case *ast.Ident:
				if obj := info.Uses[node]; obj != nil {
					if _, local := funcDeclsByObj[obj]; local && !visited[obj] {
						visited[obj] = true
						queue = append(queue, obj)
					}
				}
			}
			return true
		})
	}
	return findings
}

// extractProductionOperationKinds derives the complete set of admitted and dispatched
// operation kinds directly from Request.admissionKind, Controller.Admit, and
// Controller.runOperation in internal/deploy.
func extractProductionOperationKinds(files []*ast.File, info *types.Info, pkgPath string, reqType types.Type) []string {
	reqKindFieldObj, _, _ := types.LookupFieldOrMethod(reqType, false, nil, "Kind")
	kinds := map[string]bool{}
	constString := func(expr ast.Expr) (string, bool) {
		val := info.Types[unwrapParens(expr)].Value
		if val == nil || val.Kind() != constant.String {
			return "", false
		}
		s := constant.StringVal(val)
		return s, s != ""
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			switch declOwnerName(pkgPath, decl) {
			case "kedgr/internal/deploy.Request.admissionKind":
				ast.Inspect(decl, func(n ast.Node) bool {
					if ret, ok := n.(*ast.ReturnStmt); ok {
						for _, r := range ret.Results {
							if s, ok := constString(r); ok {
								kinds[s] = true
							}
						}
					}
					return true
				})
			case "kedgr/internal/deploy.Controller.Admit":
				ast.Inspect(decl, func(n ast.Node) bool {
					sw, ok := n.(*ast.SwitchStmt)
					if !ok {
						return true
					}
					tag, ok := unwrapParens(sw.Tag).(*ast.Ident)
					if !ok || tag.Name != "kind" {
						return true
					}
					for _, stmt := range sw.Body.List {
						if cc, ok := stmt.(*ast.CaseClause); ok {
							for _, expr := range cc.List {
								if s, ok := constString(expr); ok {
									kinds[s] = true
								}
							}
						}
					}
					return true
				})
			case "kedgr/internal/deploy.Controller.runOperation":
				ast.Inspect(decl, func(n ast.Node) bool {
					bin, ok := n.(*ast.BinaryExpr)
					if !ok || (bin.Op != token.EQL && bin.Op != token.NEQ) {
						return true
					}
					if selectsFieldObj(bin.X, info, reqKindFieldObj) {
						if s, ok := constString(bin.Y); ok {
							kinds[s] = true
						}
					} else if selectsFieldObj(bin.Y, info, reqKindFieldObj) {
						if s, ok := constString(bin.X); ok {
							kinds[s] = true
						}
					}
					return true
				})
			}
		}
	}
	return slices.Sorted(maps.Keys(kinds))
}

func checkSourceFixture(t *testing.T, loaded map[string]*packages.Package, pkgPath, src string) (*token.FileSet, []*ast.File, *types.Info, *types.Package, error) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture.go", src, 0)
	if err != nil {
		return fset, nil, nil, nil, err
	}
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	pkg, err := (&types.Config{Importer: guardImporter(loaded)}).Check(pkgPath, fset, []*ast.File{file}, info)
	return fset, []*ast.File{file}, info, pkg, err
}

func declMatchesTarget(pkgPath string, decl ast.Decl, target string) bool {
	if declOwnerName(pkgPath, decl) == target {
		return true
	}
	gd, ok := decl.(*ast.GenDecl)
	if !ok {
		return false
	}
	for _, spec := range gd.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			if pkgPath+"."+s.Name.Name == target {
				return true
			}
		case *ast.ValueSpec:
			for _, name := range s.Names {
				if pkgPath+"."+name.Name == target {
					return true
				}
			}
		}
	}
	return false
}

// checkPackageFixture type-checks a real loaded package with an extra (or replacement)
// fixture file, sharing real unexported symbols and exact signatures with zero stubs.
func checkPackageFixture(t *testing.T, loaded map[string]*packages.Package, pkgPath string, replaceDecls []string, extraSrc string) (*token.FileSet, []*ast.File, *ast.File, *types.Info, *types.Package) {
	t.Helper()
	base := loaded[pkgPath]
	if base == nil {
		t.Fatalf("base package %s not loaded", pkgPath)
	}
	extraFile, err := parser.ParseFile(base.Fset, "fixture.go", extraSrc, 0)
	if err != nil {
		t.Fatalf("parse fixture for %s: %v", pkgPath, err)
	}
	files := make([]*ast.File, 0, len(base.Syntax)+1)
	for _, f := range base.Syntax {
		if len(replaceDecls) == 0 {
			files = append(files, f)
			continue
		}
		var kept []ast.Decl
		changed := false
		for _, d := range f.Decls {
			if slices.ContainsFunc(replaceDecls, func(target string) bool { return declMatchesTarget(pkgPath, d, target) }) {
				changed = true
				continue
			}
			kept = append(kept, d)
		}
		if changed {
			cp := *f
			cp.Decls = kept
			files = append(files, &cp)
		} else {
			files = append(files, f)
		}
	}
	files = append(files, extraFile)
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	conf := types.Config{
		Importer:                 guardImporter(loaded),
		DisableUnusedImportCheck: len(replaceDecls) > 0,
	}
	pkg, err := conf.Check(pkgPath, base.Fset, files, info)
	if err != nil {
		t.Fatalf("typecheck fixture for %s: %v", pkgPath, err)
	}
	return base.Fset, files, extraFile, info, pkg
}

type guardImporter map[string]*packages.Package

func (m guardImporter) Import(path string) (*types.Package, error) {
	if p, ok := m[path]; ok {
		return p.Types, nil
	}
	for _, p := range m {
		if imp, ok := p.Imports[path]; ok {
			return imp.Types, nil
		}
	}
	return nil, fmt.Errorf("package %q not loaded", path)
}

func outcomeAllowedFields(statePkg, reasonPkg *packages.Package) map[string]types.Type {
	stringType := types.Universe.Lookup("string").Type()
	boolType := types.Universe.Lookup("bool").Type()
	rawMsgType := statePkg.Imports["encoding/json"].Types.Scope().Lookup("RawMessage").Type()
	return map[string]types.Type{
		"Protected":    boolType,
		"SchemaBefore": stringType,
		"SchemaAfter":  stringType,
		"Public":       reasonPkg.Types.Scope().Lookup("Record").Type(),
		"State":        stringType,
		"Event":        rawMsgType,
		"Release":      types.NewPointer(statePkg.Types.Scope().Lookup("Release").Type()),
		"Settings":     types.NewPointer(statePkg.Types.Scope().Lookup("Settings").Type()),
	}
}

func operationAllowedFields(statePkg, reasonPkg *packages.Package) map[string]types.Type {
	stringType := types.Universe.Lookup("string").Type()
	timeType := statePkg.Imports["time"].Types.Scope().Lookup("Time").Type()
	return map[string]types.Type{
		"ID":           stringType,
		"Admission":    statePkg.Types.Scope().Lookup("Admission").Type(),
		"State":        stringType,
		"Started":      timeType,
		"Err":          stringType,
		"SchemaBefore": stringType,
		"SchemaAfter":  stringType,
		"Reason":       stringType,
		"Public":       reasonPkg.Types.Scope().Lookup("Record").Type(),
		"NoReturn":     stringType,
	}
}

func historyOperationAllowedFields(statePkg, reasonPkg *packages.Package) map[string]types.Type {
	stringType := types.Universe.Lookup("string").Type()
	boolType := types.Universe.Lookup("bool").Type()
	timeType := statePkg.Imports["time"].Types.Scope().Lookup("Time").Type()
	return map[string]types.Type{
		"OperationID":  stringType,
		"Kind":         stringType,
		"App":          stringType,
		"Commit":       stringType,
		"State":        stringType,
		"Err":          stringType,
		"SchemaBefore": stringType,
		"SchemaAfter":  stringType,
		"Reason":       stringType,
		"Tag":          stringType,
		"Public":       reasonPkg.Types.Scope().Lookup("Record").Type(),
		"Modified":     boolType,
		"Started":      timeType,
	}
}

func operationEventAllowedFields(deployPkg, statePkg, reasonPkg *packages.Package) map[string]types.Type {
	stringType := types.Universe.Lookup("string").Type()
	boolType := types.Universe.Lookup("bool").Type()
	timeType := deployPkg.Imports["time"].Types.Scope().Lookup("Time").Type()
	manifestType := deployPkg.Imports["kedgr/internal/manifest"].Types.Scope().Lookup("Manifest").Type()
	return map[string]types.Type{
		"OperationID": stringType,
		"Environment": stringType,
		"Kind":        stringType,
		"App":         stringType,
		"Actor":       stringType,
		"Version":     stringType,
		"Digest":      stringType,
		"State":       stringType,
		"Public":      reasonPkg.Types.Scope().Lookup("Record").Type(),
		"legacy":      types.NewPointer(statePkg.Types.Scope().Lookup("Operation").Type()),
		"Started":     timeType,
		"Ended":       timeType,
		"Resumed":     boolType,
		"Manifest":    types.NewPointer(manifestType),
	}
}

func evidenceOwnershipSpec(t *testing.T, reasonScope, deployScope *types.Scope, deployTypes *types.Package) (map[types.Object]string, map[string]map[string]bool, map[string]string) {
	t.Helper()
	lookupMethod := func(typ types.Type, name string) types.Object {
		obj, _, _ := types.LookupFieldOrMethod(typ, false, deployTypes, name)
		if obj == nil {
			t.Fatalf("method %s not found on %s", name, typ)
		}
		return obj
	}
	ctrlPtr := types.NewPointer(deployScope.Lookup("Controller").Type())
	capturerType := deployScope.Lookup("taskExcerptCapturer").Type()

	targets := map[types.Object]string{
		reasonScope.Lookup("CaptureTaskExcerpt"):        "reason.CaptureTaskExcerpt",
		reasonScope.Lookup("CaptureCommandExcerpt"):     "reason.CaptureCommandExcerpt",
		reasonScope.Lookup("CommandRefusal"):            "reason.CommandRefusal",
		lookupMethod(ctrlPtr, "captureTaskExcerpt"):     "Controller.captureTaskExcerpt",
		lookupMethod(capturerType, "capture"):           "taskExcerptCapturer.capture",
		lookupMethod(ctrlPtr, "newTaskExcerptCapturer"): "Controller.newTaskExcerptCapturer",
		lookupMethod(ctrlPtr, "captureRole"):            "Controller.captureRole",
		lookupMethod(ctrlPtr, "captureCommandTail"):     "Controller.captureCommandTail",
		lookupMethod(ctrlPtr, "lastLines"):              "Controller.lastLines",
		lookupMethod(ctrlPtr, "jobOutput"):              "Controller.jobOutput",
		deployScope.Lookup("commandRefusal"):            "deploy.commandRefusal",
		deployScope.Lookup("refusedRun"):                "deploy.refusedRun",
		deployScope.Lookup("commandReason"):             "deploy.commandReason",
	}
	allowed := map[string]map[string]bool{
		"reason.CaptureTaskExcerpt":         {"kedgr/internal/deploy.taskExcerptCapturer.capture": true},
		"reason.CaptureCommandExcerpt":      {"kedgr/internal/deploy.Controller.captureCommandTail": true},
		"reason.CommandRefusal":             {"kedgr/internal/deploy.commandReason": true},
		"Controller.captureTaskExcerpt":     {},
		"taskExcerptCapturer.capture":       {"kedgr/internal/deploy.Controller.captureTaskExcerpt": true, "kedgr/internal/deploy.Controller.captureRole": true},
		"Controller.newTaskExcerptCapturer": {"kedgr/internal/deploy.Controller.captureTaskExcerpt": true},
		"Controller.captureRole":            {"kedgr/internal/deploy.Controller.captureRollout": true},
		"Controller.captureCommandTail":     {"kedgr/internal/deploy.Controller.lastLines": true},
		"Controller.lastLines":              {"kedgr/internal/deploy.Controller.jobOutput": true, "kedgr/internal/deploy.Controller.runImageCommand": true, "kedgr/internal/deploy.Controller.runComposeCommand": true},
		"Controller.jobOutput":              {"kedgr/internal/deploy.Controller.runImageCommand": true},
		"deploy.commandRefusal":             {"kedgr/internal/deploy.refusedRun": true, "kedgr/internal/deploy.Controller.RunCommand": true, "kedgr/internal/deploy.Controller.runImageCommand": true, "kedgr/internal/deploy.Controller.runComposeCommand": true},
		"deploy.refusedRun":                 {"kedgr/internal/deploy.Controller.runImageCommand": true, "kedgr/internal/deploy.Controller.runComposeCommand": true},
		"deploy.commandReason":              {"kedgr/internal/deploy.Controller.runRestoreCommand": true},
	}
	replacements := map[string]string{
		"reason.CaptureTaskExcerpt":         "deploy.taskExcerptCapturer.capture",
		"reason.CaptureCommandExcerpt":      "deploy.Controller.captureCommandTail",
		"reason.CommandRefusal":             "deploy.commandReason",
		"Controller.captureTaskExcerpt":     "reviewed task capture in diagnostics.go",
		"taskExcerptCapturer.capture":       "reviewed task capture in diagnostics.go",
		"Controller.newTaskExcerptCapturer": "deploy.Controller.captureTaskExcerpt",
		"Controller.captureRole":            "deploy.Controller.captureRollout",
		"Controller.captureCommandTail":     "deploy.Controller.lastLines",
		"Controller.lastLines":              "reviewed command capture in jobrun.go",
		"Controller.jobOutput":              "deploy.Controller.runImageCommand",
		"deploy.commandRefusal":             "reviewed command producers in jobrun.go",
		"deploy.refusedRun":                 "reviewed command producers in jobrun.go",
		"deploy.commandReason":              "deploy.Controller.runRestoreCommand",
	}
	return targets, allowed, replacements
}

func runCaptureProvenanceForPkg(t *testing.T, files []*ast.File, info *types.Info, pkg *types.Package, reasonScope *types.Scope) []guardFinding {
	t.Helper()
	lookup := func(typ types.Type, name string) types.Object {
		obj, _, _ := types.LookupFieldOrMethod(typ, false, pkg, name)
		if obj == nil {
			t.Fatalf("method %s not found on %s", name, typ)
		}
		return obj
	}
	ctrlPtr := types.NewPointer(pkg.Scope().Lookup("Controller").Type())
	capturerType := pkg.Scope().Lookup("taskExcerptCapturer").Type()
	matcherPtr := types.NewPointer(pkg.Scope().Lookup("secretMatcher").Type())
	return checkCaptureProvenance(files, info, "kedgr/internal/deploy",
		reasonScope.Lookup("CaptureCommandExcerpt"),
		reasonScope.Lookup("CaptureTaskExcerpt"),
		lookup(ctrlPtr, "unboundedRedactor"),
		lookup(ctrlPtr, "redactionValues"),
		pkg.Scope().Lookup("newSecretMatcher"),
		lookup(matcherPtr, "redactAll"),
		capturerType,
	)
}

func scanEvidencePackages(pkgs map[string]*packages.Package, targets map[types.Object]string, allowed map[string]map[string]bool, replacements map[string]string, cmdRefusalObj types.Object, jobsOutcomeType, backupCmdErrType types.Type) (map[string][]guardFinding, map[string][]string) {
	byPkg := map[string][]guardFinding{}
	seen := map[string][]string{}
	for _, pkgPath := range slices.Sorted(maps.Keys(pkgs)) {
		pkg := pkgs[pkgPath]
		refs := walkTargetRefs(pkg.Syntax, pkg.TypesInfo, pkgPath, targets)
		findings, s := checkRefOwnership(refs, allowed, replacements)
		findings = append(findings, checkRefCallForm(refs)...)
		findings = append(findings, commandRefusalArgChecks(pkg.Syntax, pkg.TypesInfo, pkgPath, cmdRefusalObj, jobsOutcomeType, backupCmdErrType)...)
		if len(findings) > 0 {
			byPkg[pkgPath] = findings
		}
		for k, v := range s {
			seen[k] = append(seen[k], v...)
		}
	}
	return byPkg, seen
}

// TestPublicFailurePathsAreTyped verifies rules 1, 2, 5 and 9 across the real production packages.
func TestPublicFailurePathsAreTyped(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	deployPkg := loaded["kedgr/internal/deploy"]

	reasonType := reasonPkg.Types.Scope().Lookup("Reason").Type()
	outcomeType := statePkg.Types.Scope().Lookup("Outcome").Type()
	operationType := statePkg.Types.Scope().Lookup("Operation").Type()
	historyOpType := statePkg.Types.Scope().Lookup("HistoryOperation").Type()
	eventType := deployPkg.Types.Scope().Lookup("OperationEvent").Type()

	t.Run("rule 1 signatures and payloads", func(t *testing.T) {
		for _, f := range checkStructAllowedFields(outcomeType, "state.Outcome", outcomeAllowedFields(statePkg, reasonPkg), false, "Public reason.Record") {
			t.Error(f.format(statePkg.Fset))
		}
		for _, f := range checkStructAllowedFields(operationType, "state.Operation", operationAllowedFields(statePkg, reasonPkg), false, "Public reason.Record") {
			t.Error(f.format(statePkg.Fset))
		}
		for _, f := range checkStructAllowedFields(historyOpType, "state.HistoryOperation", historyOperationAllowedFields(statePkg, reasonPkg), false, "Public reason.Record") {
			t.Error(f.format(statePkg.Fset))
		}
		for _, f := range checkStructAllowedFields(eventType, "deploy.OperationEvent", operationEventAllowedFields(deployPkg, statePkg, reasonPkg), false, "Public reason.Record") {
			t.Error(f.format(deployPkg.Fset))
		}
		for _, f := range checkFailureSignatures(deployPkg.Types.Scope(), outcomeType, reasonType) {
			t.Error(f.format(deployPkg.Fset))
		}
	})

	t.Run("rule 2 approved state and payload writers", func(t *testing.T) {
		for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
			pkg := loaded[pkgPath]
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, outcomeType, "Public", approvedOutcomePublicWriters, "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome") {
				t.Error(f.format(pkg.Fset))
			}
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, eventType, "Public", approvedEventPublicWriters, "Controller.reportEnd") {
				t.Error(f.format(pkg.Fset))
			}
		}
	})

	t.Run("rule 5 zero explanation fails Store.Finish for every operation kind", func(t *testing.T) {
		reqType := deployPkg.Types.Scope().Lookup("Request").Type()
		kinds := extractProductionOperationKinds(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, reqType)
		wantFromMatrix := slices.Sorted(slices.Values(append(slices.Clone(testedNonDeployOperationKinds), "deploy")))
		if !slices.Equal(kinds, wantFromMatrix) {
			t.Fatalf("production operation kinds %v differ from TestFailedOperationKindHasReason (+ deploy) %v", kinds, wantFromMatrix)
		}
		catOnly := reason.RecordOf(reason.Fixed(reason.DeployPreflightFailed), reason.Reason{})
		if catOnly.IsZero() || !catOnly.Reason().IsZero() {
			t.Fatalf("expected valid category-only record, got %+v", catOnly)
		}
		validFailed := reason.RecordOf(reason.Fixed(reason.DeployPreflightFailed), reason.Fixed(reason.DeployPlan))
		for _, kind := range kinds {
			t.Run(kind, func(t *testing.T) {
				s := openStore(t)
				ctx := context.Background()
				op, _, err := s.Admit(ctx, state.Admission{
					RequestID:     "zero-exp-" + kind,
					ActorID:       "ci",
					Kind:          kind,
					App:           "web",
					PublicRequest: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatalf("admit %s: %v", kind, err)
				}
				err = s.Finish(ctx, op.ID, state.Outcome{State: "failed", Public: catOnly})
				if err == nil || err.Error() != "failed typed outcome requires an explanation" {
					t.Fatalf("Finish(%s, zero explanation) err = %v, want \"failed typed outcome requires an explanation\"", kind, err)
				}
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "failed", Public: validFailed}); err != nil {
					t.Fatalf("Finish(%s, valid failed control) unexpected error: %v", kind, err)
				}
			})
		}
		if got := failedAt(stepDeployPlan, reason.Reason{}); got.Public.Reason().IsZero() {
			t.Fatalf("failedAt(zero) produced zero explanation: %+v", got)
		}
	})

	t.Run("rule 9 rollout identities not text-matched", func(t *testing.T) {
		finalObj := deployPkg.Types.Scope().Lookup("finalRolloutFailure")
		finalKindObj := deployPkg.Types.Scope().Lookup("finalFailureKind")
		if finalObj == nil || finalKindObj == nil {
			t.Fatal("deploy.finalRolloutFailure or finalFailureKind not found")
		}
		for _, f := range checkStructAllowedFields(finalObj.Type(), "deploy.finalRolloutFailure", map[string]types.Type{
			"kind": finalKindObj.Type(),
		}, true, "closed finalFailureKind enum field only") {
			t.Error(f.format(deployPkg.Fset))
		}
		fbObj := deployPkg.Types.Scope().Lookup("rolloutFallback")
		if fbObj == nil {
			t.Fatal("deploy.rolloutFallback not found")
		}
		sig := fbObj.Type().(*types.Signature)
		if sig.Results().Len() != 1 || !types.Identical(sig.Results().At(0).Type(), reasonType) {
			t.Errorf("rolloutFallback result = %s, want %s", sig.Results(), reasonType)
		}
		for _, f := range rolloutErrorTextChecks(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, rolloutClassificationEntries) {
			t.Error(f.format(deployPkg.Fset))
		}
	})
}

// TestPublicFailureGuardDetectsBypasses runs compiling structural bypass fixtures through the
// exact production rule evaluators (rules 1, 2, 3, 5, 9), asserting structured findings
// (file, exact line, offending subject, kind, and non-empty replacement).
func TestPublicFailureGuardDetectsBypasses(t *testing.T) {
	loaded := loadGuardPackages(t)
	runAssertFindingsContractCheck(t)
	runCompilerContractFixtures(t, loaded)
	runRule1BypassFixtures(t, loaded)
	runRule2And3BypassFixtures(t, loaded)
	runRule9BypassFixtures(t, loaded)
}

func runAssertFindingsContractCheck(t *testing.T) {
	t.Helper()
	t.Run("assertFindingsExact rejects empty replacement and wrong line", func(t *testing.T) {
		fset := token.NewFileSet()
		tf := fset.AddFile("fixture.go", 1, 100)
		tf.SetLines([]int{0, 10, 20})
		gotEmpty := []guardFinding{{
			pos:         tf.Pos(12),
			owner:       "kedgr/internal/deploy.Controller.captureCommandTail",
			subject:     "reason.CaptureCommandExcerpt",
			kind:        findingProvenance,
			message:     "reason.CaptureCommandExcerpt argument is not derived from Controller.unboundedRedactor output",
			replacement: "",
		}}
		subEmpty := &testing.T{}
		assertFindingsExact(subEmpty, fset, "empty_repl", gotEmpty, []expectedFinding{
			{file: "fixture.go", line: 2, subject: "reason.CaptureCommandExcerpt", kind: findingProvenance, replacement: "unboundedRedactor"},
		})
		if !subEmpty.Failed() {
			t.Fatal("assertFindingsExact accepted a finding with empty replacement")
		}

		gotWrongLine := []guardFinding{{
			pos:         tf.Pos(12),
			owner:       "kedgr/internal/deploy.Controller.captureCommandTail",
			subject:     "reason.CaptureCommandExcerpt",
			kind:        findingProvenance,
			message:     "mismatch",
			replacement: "unboundedRedactor",
		}}
		subLine := &testing.T{}
		assertFindingsExact(subLine, fset, "wrong_line", gotWrongLine, []expectedFinding{
			{file: "fixture.go", line: 3, subject: "reason.CaptureCommandExcerpt", kind: findingProvenance, replacement: "unboundedRedactor"},
		})
		if !subLine.Failed() {
			t.Fatal("assertFindingsExact accepted a finding on the wrong line")
		}

		gotWrongRepl := []guardFinding{{
			pos:         tf.Pos(12),
			owner:       "kedgr/internal/bypass.bad",
			subject:     "jobs.Outcome.Refusal",
			kind:        findingFieldWrite,
			message:     "write",
			replacement: "WRONG: do not use " + replJobsRefusal,
		}}
		subRepl := &testing.T{}
		assertFindingsExact(subRepl, fset, "substr_repl", gotWrongRepl, []expectedFinding{
			{file: "fixture.go", line: 2, subject: "jobs.Outcome.Refusal", kind: findingFieldWrite, replacement: replJobsRefusal},
		})
		if !subRepl.Failed() {
			t.Fatal("assertFindingsExact accepted a non-equal replacement via substring match")
		}
	})
}

func runCompilerContractFixtures(t *testing.T, loaded map[string]*packages.Package) {
	t.Helper()
	for _, tc := range []struct {
		name        string
		src         string
		wantErrText string
	}{
		{
			name:        "plain string",
			src:         "package bypass\nimport \"kedgr/internal/deploy\"\nfunc bad() deploy.Refusal { return \"secret LATE_DB is not set\" }\n",
			wantErrText: `cannot use "secret LATE_DB is not set" (untyped string constant) as deploy.Refusal value in return statement`,
		},
		{
			name:        "named string",
			src:         "package bypass\nimport \"kedgr/internal/deploy\"\ntype myRefusal string\nfunc bad(s myRefusal) deploy.Refusal { return deploy.Refusal(s) }\n",
			wantErrText: `cannot convert s (variable of string type myRefusal) to type deploy.Refusal`,
		},
		{
			name:        "helper returning a string",
			src:         "package bypass\nimport \"kedgr/internal/reason\"\nfunc helper() string { return \"image pull failed\" }\nfunc bad() reason.Reason { return reason.Reason(helper()) }\n",
			wantErrText: `cannot convert helper() (value of type string) to type reason.Reason`,
		},
		{
			name:        "err.Error() as reason",
			src:         "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad(err error) reason.Reason { return err.Error() }\n",
			wantErrText: `cannot use err.Error() (value of type string) as reason.Reason value in return statement`,
		},
		{
			name:        "deleted raw string fields on state.Outcome",
			src:         "package bypass\nimport \"kedgr/internal/state\"\nfunc bad() state.Outcome { return state.Outcome{State: \"failed\", Err: \"image pull failed\"} }\n",
			wantErrText: `unknown field Err in struct literal of type state.Outcome`,
		},
	} {
		t.Run("compiler_contract/"+tc.name, func(t *testing.T) {
			_, _, _, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", tc.src)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrText) {
				t.Fatalf("fixture %q: got err %v, want error containing %q", tc.name, err, tc.wantErrText)
			}
		})
	}
}

func runRule1BypassFixtures(t *testing.T, loaded map[string]*packages.Package) {
	t.Helper()
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	outcomeType := statePkg.Types.Scope().Lookup("Outcome").Type()
	reasonType := reasonPkg.Types.Scope().Lookup("Reason").Type()

	t.Run("guard/rule1_renamed_Explanation_and_named_string_fields", func(t *testing.T) {
		src := `package state
import (
	"encoding/json"
	"kedgr/internal/reason"
)
type freeText string
type Outcome struct {
	Protected                 bool
	SchemaBefore, SchemaAfter string
	Public                    reason.Record
	State                     string
	Event                     json.RawMessage
	Release                   *Release
	Settings                  *Settings
	Explanation               string
	Note                      freeText
}
`
		fset, _, _, _, pkg := checkPackageFixture(t, loaded, "kedgr/internal/state", []string{"kedgr/internal/state.Outcome"}, src)
		mutOutcome := pkg.Scope().Lookup("Outcome").Type()
		allowed := outcomeAllowedFields(statePkg, reasonPkg)
		allowed["Release"] = types.NewPointer(pkg.Scope().Lookup("Release").Type())
		allowed["Settings"] = types.NewPointer(pkg.Scope().Lookup("Settings").Type())
		findings := checkStructAllowedFields(mutOutcome, "state.Outcome", allowed, false, "Public reason.Record")
		assertFindingsExact(t, fset, "rule1_renamed_fields", findings, []expectedFinding{
			{file: "fixture.go", line: 15, subject: "state.Outcome.Explanation", kind: findingUnapprovedField, replacement: "Public reason.Record"},
			{file: "fixture.go", line: 16, subject: "state.Outcome.Note", kind: findingUnapprovedField, replacement: "Public reason.Record"},
		})
	})

	t.Run("guard/rule1_string_Refusal_and_string_failedAt", func(t *testing.T) {
		src := `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
type failureStep uint8
type Refusal string
func failedAt(step failureStep, category string) state.Outcome { return state.Outcome{} }
func failedOutcomeAt(step failureStep, category reason.Reason, out state.Outcome) state.Outcome { return out }
func withEvidence(out state.Outcome, r reason.Reason) state.Outcome { return out }
func recoveryOutcome(category reason.Reason, out state.Outcome) state.Outcome { return out }
func interruptedOutcome(category reason.Reason, out state.Outcome) state.Outcome { return out }
`
		fset, _, _, pkg, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", src)
		if err != nil {
			t.Fatalf("typecheck: %v", err)
		}
		findings := checkFailureSignatures(pkg.Scope(), outcomeType, reasonType)
		assertFindingsExact(t, fset, "rule1_signatures", findings, []expectedFinding{
			{file: "fixture.go", line: 7, subject: "deploy.Refusal", kind: findingSignature, replacement: "type Refusal = reason.Reason"},
			{file: "fixture.go", line: 8, subject: "deploy.failedAt", kind: findingSignature, replacement: "concrete reason.Reason parameter"},
		})
	})
}

func runRule2And3BypassFixtures(t *testing.T, loaded map[string]*packages.Package) {
	t.Helper()
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	deployPkg := loaded["kedgr/internal/deploy"]
	outcomeType := statePkg.Types.Scope().Lookup("Outcome").Type()
	outcomePublicSubject := outcomeType.String() + ".Public"
	outcomeStateSubject := outcomeType.String() + ".State"

	legacyTargets, _, legacyReplacements, err := collectLegacyReasonRule(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.Types.Scope(), reasonPkg.Types.Scope())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		src  string
		want []expectedFinding
	}{
		{
			name: "alias writing Outcome.State and Outcome.Public",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
type aliasedOutcome = state.Outcome
func bad() aliasedOutcome {
	var o aliasedOutcome
	o.State = "failed"
	o.Public = reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan))
	return o
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 9, subject: outcomeStateSubject, kind: findingFailedStateWrite, replacement: replFailedState},
				{file: "fixture.go", line: 10, subject: outcomePublicSubject, kind: findingFieldWrite, replacement: replOutcomePublic},
			},
		},
		{
			name: "pointer alias writing Outcome.State and Outcome.Public",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
type outcomePtr = *state.Outcome
func bad(p outcomePtr) {
	p.State = "failed"
	p.Public = reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan))
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 8, subject: outcomeStateSubject, kind: findingFailedStateWrite, replacement: replFailedState},
				{file: "fixture.go", line: 9, subject: outcomePublicSubject, kind: findingFieldWrite, replacement: replOutcomePublic},
			},
		},
		{
			name: "promoted embedded field writing Outcome.State and Outcome.Public",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
type wrapper struct { state.Outcome }
func bad() wrapper {
	var w wrapper
	w.State = "failed"
	w.Public = reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan))
	return w
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 9, subject: outcomeStateSubject, kind: findingFailedStateWrite, replacement: replFailedState},
				{file: "fixture.go", line: 10, subject: outcomePublicSubject, kind: findingFieldWrite, replacement: replOutcomePublic},
			},
		},
		{
			name: "raw field mutation via parenthesized pointer address",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
func bad(o *state.Outcome) {
	p := &(o.Public)
	*p = reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan))
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 7, subject: outcomePublicSubject, kind: findingFieldWrite, replacement: replOutcomePublic},
			},
		},
		{
			name: "bare failure literal",
			src:  "package bypass\nimport \"kedgr/internal/state\"\nfunc bad() state.Outcome { return state.Outcome{State: \"failed\"} }\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 3, subject: outcomeStateSubject, kind: findingFailedStateWrite, replacement: replFailedState},
			},
		},
		{
			name: "forbidden legacy PublicMessage call",
			src:  "package bypass\nimport \"kedgr/internal/deploy\"\nfunc bad(s string) bool { return deploy.PublicMessage(s) }\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 3, subject: "deploy.PublicMessage", kind: findingUnauthorizedRef, replacement: replLegacyOrTyped},
			},
		},
		{
			name: "forbidden reason.Restore call",
			src:  "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad() (reason.Record, error) {\n\treturn reason.Restore(reason.OperationFailed, reason.DeployPlan, \"operation failed\", \"deploy failed before the rollout: deployment plan\", \"\")\n}\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 4, subject: "reason.Restore", kind: findingUnauthorizedRef, replacement: replRestoreDecoder},
			},
		},
		{
			name: "zero reason via Outcome.Public composite literal",
			src:  "package bypass\nimport (\n\t\"kedgr/internal/reason\"\n\t\"kedgr/internal/state\"\n)\nfunc bad() state.Outcome {\n\treturn state.Outcome{Public: reason.RecordOf(reason.Fixed(reason.DeployPreflightFailed), reason.Reason{})}\n}\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 7, subject: outcomePublicSubject, kind: findingFieldWrite, replacement: replOutcomePublic},
			},
		},
		{
			name: "range write to state.Outcome.State",
			src:  "package bypass\nimport \"kedgr/internal/state\"\nfunc bad() state.Outcome {\n\tstates := []string{\"failed\"}\n\tvar out state.Outcome\n\tfor _, out.State = range states {\n\t}\n\treturn out\n}\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 6, subject: outcomeStateSubject, kind: findingFailedStateWrite, replacement: "failedAt or failedOutcomeAt"},
			},
		},
		{
			name: "valid typed construction (positive)",
			src:  "package bypass\nimport (\n\t\"kedgr/internal/reason\"\n\t\"kedgr/internal/state\"\n)\nfunc good(secret string) (reason.Reason, state.Outcome) {\n\treturn reason.MissingSecret(secret), state.Outcome{State: \"succeeded\"}\n}\n",
			want: nil,
		},
	} {
		t.Run("guard/"+tc.name, func(t *testing.T) {
			fset, files, info, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", tc.src)
			if err != nil {
				t.Fatalf("fixture %q failed to type-check: %v", tc.name, err)
			}
			var findings []guardFinding
			for _, pos := range failureWrites(files, info, outcomeType) {
				findings = append(findings, guardFinding{
					pos:         pos,
					owner:       "kedgr/internal/bypass",
					subject:     outcomeStateSubject,
					kind:        findingFailedStateWrite,
					message:     "direct failed state write",
					replacement: "failedAt or failedOutcomeAt",
				})
			}
			findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", outcomeType, "Public", approvedOutcomePublicWriters, "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome")...)
			legacyFound, _ := checkRefOwnership(walkTargetRefs(files, info, "kedgr/internal/bypass", legacyTargets), map[string]map[string]bool{}, legacyReplacements)
			findings = append(findings, legacyFound...)
			assertFindingsExact(t, fset, tc.name, findings, tc.want)
		})
	}

	for _, tc := range []struct {
		name string
		src  string
		want expectedFinding
	}{
		{
			name: "direct historical recogniser access",
			src:  "package deploy\nfunc sneakRecogniser(err error) bool { return secretMessage.MatchString(err.Error()) }\n",
			want: expectedFinding{file: "fixture.go", line: 2, subject: "deploy.secretMessage", kind: findingUnauthorizedRef, replacement: replLegacyOrTyped},
		},
		{
			name: "direct historical vocabulary map access",
			src:  "package deploy\nfunc sneakMap(err error) bool { _, ok := legacySafeOperationErrors[err.Error()]; return ok }\n",
			want: expectedFinding{file: "fixture.go", line: 2, subject: "deploy.legacySafeOperationErrors", kind: findingUnauthorizedRef, replacement: replLegacyOrTyped},
		},
		{
			name: "direct legacySafeReason call",
			src:  "package deploy\nfunc sneakSafeReason(err error) string { return legacySafeReason(err.Error()) }\n",
			want: expectedFinding{file: "fixture.go", line: 2, subject: "deploy.legacySafeReason", kind: findingUnauthorizedRef, replacement: replLegacyOrTyped},
		},
		{
			name: "unauthorized OperationMessages call",
			src:  "package deploy\nimport \"kedgr/internal/state\"\nfunc sneakProject(err error) string { cat, _ := OperationMessages(state.Operation{Err: err.Error()}); return cat }\n",
			want: expectedFinding{file: "fixture.go", line: 3, subject: "deploy.OperationMessages", kind: findingUnauthorizedRef, replacement: replOperationMessages},
		},
	} {
		t.Run("guard/rule3_"+tc.name, func(t *testing.T) {
			fset, files, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, tc.src)
			targets, allowed, replacements, err := collectLegacyReasonRule(files, info, pkg.Scope(), reasonPkg.Types.Scope())
			if err != nil {
				t.Fatal(err)
			}
			findings, _ := checkRefOwnership(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", targets), allowed, replacements)
			assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
		})
	}
}

func runRule9BypassFixtures(t *testing.T, loaded map[string]*packages.Package) {
	t.Helper()
	t.Run("guard/rule9_rolloutFallback_fmt_Sprint_and_helper_Error", func(t *testing.T) {
		src := `package deploy
import (
	"fmt"
	"kedgr/internal/reason"
)
func rolloutFallback(cause error) reason.Reason {
	if fmt.Sprint(cause) == "service health deadline exceeded" {
		return reason.Fixed(reason.RolloutHealthDeadline)
	}
	return classifyRolloutText(cause)
}
func classifyRolloutText(cause error) reason.Reason {
	if cause != nil && cause.Error() == "service drain deadline exceeded" {
		return reason.Fixed(reason.RolloutUpdateDeadline)
	}
	return reason.Fixed(reason.RolloutFailed)
}
`
		fset, files, _, info, _ := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.rolloutFallback"}, src)
		findings := rolloutErrorTextChecks(files, info, "kedgr/internal/deploy", rolloutClassificationEntries)
		assertFindingsExact(t, fset, "rule9_rolloutFallback", findings, []expectedFinding{
			{file: "fixture.go", line: 7, subject: "fmt.Sprint", kind: findingRolloutText, replacement: replRolloutIdentities},
			{file: "fixture.go", line: 13, subject: "error.Error", kind: findingRolloutText, replacement: replRolloutIdentities},
		})
	})

	t.Run("guard/rule9_finalRolloutFailure_with_error_field", func(t *testing.T) {
		src := `package deploy
import "errors"
type finalRolloutFailure struct {
	kind finalFailureKind
	err  error
}
func makeStringFinal(text string) error {
	return finalRolloutFailure{kind: finalInspection, err: errors.New(text)}
}
`
		fset, _, _, _, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.finalRolloutFailure"}, src)
		finalObj := pkg.Scope().Lookup("finalRolloutFailure")
		finalKindObj := pkg.Scope().Lookup("finalFailureKind")
		findings := checkStructAllowedFields(finalObj.Type(), "deploy.finalRolloutFailure", map[string]types.Type{
			"kind": finalKindObj.Type(),
		}, true, replFinalFailureKind)
		assertFindingsExact(t, fset, "rule9_finalRolloutFailure", findings, []expectedFinding{
			{file: "fixture.go", line: 5, subject: "deploy.finalRolloutFailure.err", kind: findingUnapprovedField, replacement: replFinalFailureKind},
		})
	})
}

// TestLegacyReasonReaderHasNoLiveCallers verifies rule 3 across every production package in kedgr/...
func TestLegacyReasonReaderHasNoLiveCallers(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	deployPkg := loaded["kedgr/internal/deploy"]
	backupPkg := loaded["kedgr/internal/backup"]

	if backupPkg.Types.Scope().Lookup("PublicRefusal") != nil {
		t.Error("backup.PublicRefusal string allowlist must remain deleted; use backup.PublicReason")
	}

	targets, allowed, replacements, err := collectLegacyReasonRule(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.Types.Scope(), reasonPkg.Types.Scope())
	if err != nil {
		t.Fatal(err)
	}
	for _, mustDiscover := range []string{"deploy.OperationMessages", "deploy.secretMessage", "deploy.legacySafeOperationErrors", "deploy.legacySafeReason", "deploy.PublicMessage", "reason.Restore"} {
		if !slices.Contains(slices.Collect(maps.Values(targets)), mustDiscover) {
			t.Errorf("collectLegacyReasonRule did not discover %s", mustDiscover)
		}
	}

	seenAll := map[string][]string{}
	for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
		pkg := loaded[pkgPath]
		findings, seen := checkRefOwnership(walkTargetRefs(pkg.Syntax, pkg.TypesInfo, pkgPath, targets), allowed, replacements)
		for _, f := range findings {
			t.Error(f.format(pkg.Fset))
		}
		for k, v := range seen {
			seenAll[k] = append(seenAll[k], v...)
		}
	}
	for _, mustRef := range []string{"reason.Restore", "deploy.OperationMessages"} {
		if len(seenAll[mustRef]) == 0 {
			t.Errorf("expected at least one approved production reference to %s", mustRef)
		}
	}
}

// TestPublicReasonConstructionIsClosed verifies rules 4 and 10.
// Rule 4 fixed-category privacy and stored-operation visibility are enforced in detail by
// TestFixedCategoryPrivacyMatchesLegacyOutwardProjection and
// TestStoredOperationCategoryVisibilityMatchesBaseRule in refusal_cutover_test.go.
func TestPublicReasonConstructionIsClosed(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]

	for _, f := range checkReasonExportedSurface(reasonPkg.Types.Scope()) {
		t.Error(f.format(reasonPkg.Fset))
	}

	protectedTypes := []types.Type{
		reasonPkg.Types.Scope().Lookup("Reason").Type(),
		reasonPkg.Types.Scope().Lookup("Record").Type(),
		reasonPkg.Types.Scope().Lookup("TaskExcerpt").Type(),
		reasonPkg.Types.Scope().Lookup("CommandExcerpt").Type(),
	}
	for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
		pkg := loaded[pkgPath]
		for _, f := range checkExternalReasonLiterals(pkg.Syntax, pkg.TypesInfo, pkgPath, protectedTypes) {
			t.Error(f.format(pkg.Fset))
		}
	}

	// Designated compile-only exception: reason.Redact must not exist.
	t.Run("reason.Redact cannot compile", func(t *testing.T) {
		src := "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad(err error) reason.Reason { return reason.CommandExit(1, reason.Redact([]byte(err.Error()), nil)) }\n"
		_, _, _, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", src)
		if err == nil || !strings.Contains(err.Error(), "undefined: reason.Redact") {
			t.Fatalf("reason.Redact fixture err = %v, want undefined: reason.Redact", err)
		}
	})

	for _, tc := range []struct {
		name string
		src  string
		want expectedFinding
	}{
		{
			name: "unreviewed func UnsafeReason(s string) Reason",
			src:  "package reason\nfunc UnsafeReason(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }\n",
			want: expectedFinding{file: "fixture.go", line: 2, subject: "reason.UnsafeReason", kind: findingUnreviewedExport, replacement: replReviewedConstructors},
		},
		{
			name: "unreviewed named result wrapper FailureResult",
			src:  "package reason\ntype FailureResult struct { Explanation Reason }\nfunc FailureFromText(s string) FailureResult {\n\treturn FailureResult{Explanation: Reason{code: OperationFailed, text: s, kind: actionable}}\n}\n",
			want: expectedFinding{file: "fixture.go", line: 3, subject: "reason.FailureFromText", kind: findingUnreviewedExport, replacement: replReviewedConstructors},
		},
		{
			name: "unreviewed exported function-valued var",
			src:  "package reason\nvar MakeUnsafe = func(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }\n",
			want: expectedFinding{file: "fixture.go", line: 2, subject: "reason.MakeUnsafe", kind: findingUnreviewedExport, replacement: replReviewedConstructors},
		},
		{
			name: "unreviewed named function-valued export",
			src:  "package reason\ntype ReasonFactory func(string) Reason\nvar ExportedFactory ReasonFactory = func(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }\n",
			want: expectedFinding{file: "fixture.go", line: 3, subject: "reason.ExportedFactory", kind: findingUnreviewedExport, replacement: replReviewedConstructors},
		},
		{
			name: "unreviewed exported method returning Reason",
			src:  "package reason\nfunc (c Code) UnsafeFrom(s string) Reason { return Reason{code: c, text: s, kind: actionable} }\n",
			want: expectedFinding{file: "fixture.go", line: 2, subject: "reason.Code.UnsafeFrom", kind: findingUnreviewedExport, replacement: replReviewedConstructors},
		},
	} {
		t.Run("bypass/"+tc.name, func(t *testing.T) {
			fset, _, _, _, pkg := checkPackageFixture(t, loaded, "kedgr/internal/reason", nil, tc.src)
			assertFindingsExact(t, fset, tc.name, checkReasonExportedSurface(pkg.Scope()), []expectedFinding{tc.want})
		})
	}

	t.Run("bypass/external populated composite literal of Reason", func(t *testing.T) {
		src := "package bypass\ntype FakeReason struct { Text string }\nfunc makeLit() FakeReason { return FakeReason{Text: \"raw\"} }\n"
		fset, files, info, pkg, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", src)
		if err != nil {
			t.Fatalf("typecheck: %v", err)
		}
		fakeType := pkg.Scope().Lookup("FakeReason").Type()
		findings := checkExternalReasonLiterals(files, info, "kedgr/internal/bypass", []types.Type{fakeType})
		assertFindingsExact(t, fset, "external_literal", findings, []expectedFinding{
			{file: "fixture.go", line: 3, subject: fakeType.String(), kind: findingPopulatedLiteral, replacement: replInternalReasonConstructors},
		})
	})

	t.Run("rule 10 metadata struct has no operand fields", func(t *testing.T) {
		wantFields := map[string]bool{"Version": true, "CategoryCode": true, "ReasonCode": true, "Advice": true}
		for _, structName := range []string{"reasonMetadata", "rawReasonMetadata"} {
			obj := statePkg.Types.Scope().Lookup(structName)
			if obj == nil {
				t.Fatalf("internal/state missing %s", structName)
			}
			st := obj.Type().Underlying().(*types.Struct)
			if st.NumFields() != len(wantFields) {
				t.Errorf("state.%s has %d fields, want %d", structName, st.NumFields(), len(wantFields))
			}
			for i := range st.NumFields() {
				if name := st.Field(i).Name(); !wantFields[name] {
					t.Errorf("state.%s carries unexpected field %s; metadata must hold only codes and advice, never operands", structName, name)
				}
			}
		}
	})
}

// TestEvidenceConstructionHasReviewedOwners verifies rules 6, 7, and 8 plus negative and positive
// evidence bypass fixtures across the entire module kedgr/...
func TestEvidenceConstructionHasReviewedOwners(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	deployPkg := loaded["kedgr/internal/deploy"]
	jobsPkg := loaded["kedgr/internal/jobs"]
	backupPkg := loaded["kedgr/internal/backup"]

	ctrlPtr := types.NewPointer(deployPkg.Types.Scope().Lookup("Controller").Type())
	capturerType := deployPkg.Types.Scope().Lookup("taskExcerptCapturer").Type()
	jobsOutcomeType := jobsPkg.Types.Scope().Lookup("Outcome").Type()
	backupCmdErrType := backupPkg.Types.Scope().Lookup("CommandError").Type()
	excerptType := reasonPkg.Types.Scope().Lookup("CommandExcerpt").Type()
	reasonType := reasonPkg.Types.Scope().Lookup("Reason").Type()
	cmdRefusalObj := reasonPkg.Types.Scope().Lookup("CommandRefusal")

	lookupMethod := func(typ types.Type, pkg *types.Package, name string) types.Object {
		obj, _, _ := types.LookupFieldOrMethod(typ, false, pkg, name)
		if obj == nil {
			t.Fatalf("method %s not found on %s", name, typ)
		}
		return obj
	}
	privateTaskAdapter := lookupMethod(ctrlPtr, deployPkg.Types, "captureTaskExcerpt")
	privateCmdAdapter := lookupMethod(ctrlPtr, deployPkg.Types, "captureCommandTail")

	targets, allowed, replacements := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), deployPkg.Types.Scope(), deployPkg.Types)

	for _, requiredPkg := range []string{"kedgr/internal/registrycheck", "kedgr/cmd/kedgr"} {
		if _, ok := loaded[requiredPkg]; !ok {
			t.Errorf("module package discovery missed %s; guard must scan all kedgr/... production packages, not a hand-written list", requiredPkg)
		}
	}
	byPkg, seenAll := scanEvidencePackages(loaded, targets, allowed, replacements, cmdRefusalObj, jobsOutcomeType, backupCmdErrType)
	for _, pkgPath := range slices.Sorted(maps.Keys(byPkg)) {
		pkg := loaded[pkgPath]
		for _, f := range byPkg[pkgPath] {
			t.Error(f.format(pkg.Fset))
		}
	}
	for _, mustHave := range []string{"reason.CaptureTaskExcerpt", "reason.CaptureCommandExcerpt", "reason.CommandRefusal", "taskExcerptCapturer.capture", "Controller.captureCommandTail", "Controller.lastLines", "deploy.commandRefusal", "deploy.refusedRun", "deploy.commandReason"} {
		if len(seenAll[mustHave]) == 0 {
			t.Errorf("expected at least one reviewed production reference to %s", mustHave)
		}
	}

	t.Run("rule 7 capture owners prove redaction provenance", func(t *testing.T) {
		ctxType := deployPkg.Imports["context"].Types.Scope().Lookup("Context").Type()
		svcTaskType := deployPkg.Imports["kedgr/internal/engine"].Types.Scope().Lookup("ServiceTask").Type()
		stringType := types.Universe.Lookup("string").Type()

		taskSig := privateTaskAdapter.Type().(*types.Signature)
		if taskSig.Params().Len() != 2 || !types.Identical(taskSig.Params().At(0).Type(), ctxType) || !types.Identical(taskSig.Params().At(1).Type(), svcTaskType) {
			t.Errorf("captureTaskExcerpt params = %s, want (context.Context, engine.ServiceTask)", taskSig.Params())
		}
		cmdSig := privateCmdAdapter.Type().(*types.Signature)
		if cmdSig.Params().Len() != 2 || !types.Identical(cmdSig.Params().At(0).Type(), ctxType) || !types.Identical(cmdSig.Params().At(1).Type(), stringType) {
			t.Errorf("captureCommandTail params = %s, want (context.Context, string)", cmdSig.Params())
		}
		for _, field := range []string{"redact", "redactable"} {
			for _, f := range fieldWrites(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, capturerType, field, approvedCapturerCreators, "Controller.newTaskExcerptCapturer or Controller.captureRollout") {
				t.Error(f.format(deployPkg.Fset))
			}
		}
		for _, f := range runCaptureProvenanceForPkg(t, deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.Types, reasonPkg.Types.Scope()) {
			t.Error(f.format(deployPkg.Fset))
		}
	})

	t.Run("rule 8 jobs.Outcome Refusal and Excerpt ownership", func(t *testing.T) {
		for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
			pkg := loaded[pkgPath]
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, jobsOutcomeType, "Refusal", approvedJobsRefusalWriters, "deploy.commandRefusal") {
				t.Error(f.format(pkg.Fset))
			}
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, jobsOutcomeType, "Excerpt", approvedJobsExcerptWriters, "deploy.Controller.runImageCommand, runComposeCommand, or backup.suppressCommandOutput") {
				t.Error(f.format(pkg.Fset))
			}
			for _, f := range checkSuppressCommandOutput(pkg.Syntax, pkg.TypesInfo, pkgPath, jobsOutcomeType, excerptType, reasonType) {
				t.Error(f.format(pkg.Fset))
			}
		}
	})

	t.Run("negative evidence bypass fixtures", func(t *testing.T) {
		runExternalEvidenceBypassFixtures(t, loaded, targets, allowed, replacements, jobsOutcomeType)
		runDeployAdapterAndProvenanceFixtures(t, loaded, reasonPkg.Types.Scope())
		runBackupAndCommandRefusalFixtures(t, loaded, targets, allowed, replacements, cmdRefusalObj, jobsOutcomeType, backupCmdErrType, excerptType, reasonType)
	})
}

func runExternalEvidenceBypassFixtures(t *testing.T, loaded map[string]*packages.Package, targets map[types.Object]string, allowed map[string]map[string]bool, replacements map[string]string, jobsOutcomeType types.Type) {
	t.Helper()
	refusalSubject := jobsOutcomeType.String() + ".Refusal"
	excerptSubject := jobsOutcomeType.String() + ".Excerpt"

	for _, tc := range []struct {
		name string
		src  string
		want []expectedFinding
	}{
		{
			name: "function value for CaptureCommandExcerpt",
			src:  "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad(s string) reason.CommandExcerpt {\n\tfn := reason.CaptureCommandExcerpt\n\treturn fn(s)\n}\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 4, subject: "reason.CaptureCommandExcerpt", kind: findingUnauthorizedRef, replacement: "deploy.Controller.captureCommandTail"},
				{file: "fixture.go", line: 4, subject: "reason.CaptureCommandExcerpt", kind: findingValueUse, replacement: "call reason.CaptureCommandExcerpt(...) directly without binding or passing as a value"},
			},
		},
		{
			name: "aliased import for CaptureTaskExcerpt",
			src:  "package bypass\nimport pub \"kedgr/internal/reason\"\nfunc bad(s string) pub.TaskExcerpt { return pub.CaptureTaskExcerpt(s) }\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 3, subject: "reason.CaptureTaskExcerpt", kind: findingUnauthorizedRef, replacement: "deploy.taskExcerptCapturer.capture"},
			},
		},
		{
			name: "unauthorized direct CommandRefusal call",
			src:  "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad(r reason.Reason) reason.Reason { return reason.CommandRefusal(r) }\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 3, subject: "reason.CommandRefusal", kind: findingUnauthorizedRef, replacement: "deploy.commandReason"},
			},
		},
		{
			name: "package-level CommandRefusal function value",
			src:  "package bypass\nimport \"kedgr/internal/reason\"\nvar promoted = reason.CommandRefusal\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 3, subject: "reason.CommandRefusal", kind: findingUnauthorizedRef, replacement: "deploy.commandReason"},
				{file: "fixture.go", line: 3, subject: "reason.CommandRefusal", kind: findingValueUse, replacement: "call reason.CommandRefusal(...) directly without binding or passing as a value"},
			},
		},
		{
			name: "display-derived jobs.Outcome.Refusal write",
			src: `package bypass
import (
	"strings"
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func bad(out jobs.Outcome) jobs.Outcome {
	if strings.Contains(out.Output, "not in manifest") {
		out.Refusal = reason.Fixed(reason.CommandAppNotInManifest)
	}
	return out
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 9, subject: refusalSubject, kind: findingFieldWrite, replacement: replJobsRefusal},
			},
		},
		{
			name: "range write to jobs.Outcome.Refusal",
			src: `package bypass
import (
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func bad(reasons []reason.Reason) jobs.Outcome {
	var out jobs.Outcome
	for _, out.Refusal = range reasons {
	}
	return out
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 8, subject: refusalSubject, kind: findingFieldWrite, replacement: replJobsRefusal},
			},
		},
		{
			name: "promoted embedded jobs.Outcome Refusal and Excerpt writes",
			src: `package bypass
import (
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
type jobWrap struct { jobs.Outcome }
func bad(ex reason.CommandExcerpt) jobWrap {
	var w jobWrap
	w.Refusal = reason.Fixed(reason.CommandAppNotInManifest)
	w.Excerpt = ex
	return w
}
`,
			want: []expectedFinding{
				{file: "fixture.go", line: 9, subject: refusalSubject, kind: findingFieldWrite, replacement: replJobsRefusal},
				{file: "fixture.go", line: 10, subject: excerptSubject, kind: findingFieldWrite, replacement: replJobsExcerpt},
			},
		},
		{
			name: "pointer alias jobs.Outcome.Excerpt write",
			src:  "package bypass\nimport (\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\ntype jobPtr = *jobs.Outcome\nfunc bad(p jobPtr, ex reason.CommandExcerpt) { p.Excerpt = ex }\n",
			want: []expectedFinding{
				{file: "fixture.go", line: 7, subject: excerptSubject, kind: findingFieldWrite, replacement: replJobsExcerpt},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset, files, info, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", tc.src)
			if err != nil {
				t.Fatalf("bypass fixture %q failed to type-check: %v", tc.name, err)
			}
			refs := walkTargetRefs(files, info, "kedgr/internal/bypass", targets)
			findings, _ := checkRefOwnership(refs, allowed, replacements)
			findings = append(findings, checkRefCallForm(refs)...)
			findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", jobsOutcomeType, "Refusal", approvedJobsRefusalWriters, "deploy.commandRefusal")...)
			findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", jobsOutcomeType, "Excerpt", approvedJobsExcerptWriters, "deploy.Controller.runImageCommand, runComposeCommand, or backup.suppressCommandOutput")...)
			assertFindingsExact(t, fset, tc.name, findings, tc.want)
		})
	}
}

func runDeployAdapterAndProvenanceFixtures(t *testing.T, loaded map[string]*packages.Package, reasonScope *types.Scope) {
	t.Helper()
	for _, tc := range []struct {
		name string
		src  string
		want expectedFinding
	}{
		{
			name: "producer calls captureCommandTail with err.Error()",
			src:  "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc rogueCommandTail(c *Controller, ctx context.Context, err error) (string, reason.CommandExcerpt) {\n\treturn c.captureCommandTail(ctx, err.Error())\n}\n",
			want: expectedFinding{file: "fixture.go", line: 7, subject: "Controller.captureCommandTail", kind: findingUnauthorizedRef, replacement: "deploy.Controller.lastLines"},
		},
		{
			name: "producer calls lastLines with err.Error()",
			src:  "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc rogueLastLines(c *Controller, ctx context.Context, err error) (string, reason.CommandExcerpt) {\n\treturn c.lastLines(ctx, err.Error())\n}\n",
			want: expectedFinding{file: "fixture.go", line: 7, subject: "Controller.lastLines", kind: findingUnauthorizedRef, replacement: "reviewed command capture in jobrun.go"},
		},
		{
			name: "unauthorized caller of refusedRun outside command producers",
			src:  "package deploy\nimport \"kedgr/internal/jobs\"\nfunc rogueRefusedRun(err error) (jobs.Outcome, error) {\n\treturn refusedRun(jobs.Outcome{}, err)\n}\n",
			want: expectedFinding{file: "fixture.go", line: 4, subject: "deploy.refusedRun", kind: findingUnauthorizedRef, replacement: "reviewed command producers in jobrun.go"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, tc.src)
			pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonScope, pkg.Scope(), pkg)
			findings, _ := checkRefOwnership(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets), pkgAllowed, pkgRepl)
			assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
		})
	}

	for _, tc := range []struct {
		name        string
		replaceDecl string
		src         string
		want        expectedFinding
	}{
		{
			name:        "approved captureCommandTail passes unredacted tail to CaptureCommandExcerpt",
			replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
			src:         "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {\n\tredact, ok := c.unboundedRedactor(ctx)\n\tif !ok {\n\t\treturn \"\", reason.CommandExcerpt{}\n\t}\n\treturn redact(tail), reason.CaptureCommandExcerpt(tail)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 11, subject: "reason.CaptureCommandExcerpt", kind: findingProvenance, replacement: replCommandTailRedactor},
		},
		{
			name:        "approved captureCommandTail captures unredacted out before later redaction",
			replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
			src:         "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {\n\tredact, ok := c.unboundedRedactor(ctx)\n\tif !ok {\n\t\treturn \"\", reason.CommandExcerpt{}\n\t}\n\tout := tail\n\texcerpt := reason.CaptureCommandExcerpt(out)\n\tout = redact(out)\n\treturn out, excerpt\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 12, subject: "reason.CaptureCommandExcerpt", kind: findingProvenance, replacement: replCommandTailRedactor},
		},
		{
			name:        "approved captureCommandTail conditionally redacts incoming tail parameter",
			replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
			src:         "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {\n\tif redact, ok := c.unboundedRedactor(ctx); ok {\n\t\ttail = redact(tail)\n\t}\n\treturn \"\", reason.CaptureCommandExcerpt(tail)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 10, subject: "reason.CaptureCommandExcerpt", kind: findingProvenance, replacement: replCommandTailRedactor},
		},
		{
			name:        "approved captureCommandTail jumps over redaction with goto",
			replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
			src:         "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {\n\tredact, ok := c.unboundedRedactor(ctx)\n\tif !ok {\n\t\tgoto capture\n\t}\n\ttail = redact(tail)\ncapture:\n\treturn \"\", reason.CaptureCommandExcerpt(tail)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 13, subject: "reason.CaptureCommandExcerpt", kind: findingProvenance, replacement: replCommandTailRedactor},
		},
		{
			name:        "approved taskExcerptCapturer.capture passes unredacted raw to CaptureTaskExcerpt",
			replaceDecl: "kedgr/internal/deploy.taskExcerptCapturer.capture",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/engine\"\n\t\"kedgr/internal/reason\"\n)\nfunc (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {\n\tif !cap.redactable || task.Err == \"\" {\n\t\treturn reason.TaskExcerpt{}\n\t}\n\treturn reason.CaptureTaskExcerpt(task.Err)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 10, subject: "reason.CaptureTaskExcerpt", kind: findingProvenance, replacement: replTaskCapRedact},
		},
		{
			name:        "approved taskExcerptCapturer.capture captures raw before later redaction",
			replaceDecl: "kedgr/internal/deploy.taskExcerptCapturer.capture",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/engine\"\n\t\"kedgr/internal/reason\"\n)\nfunc (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {\n\traw := task.Err\n\texcerpt := reason.CaptureTaskExcerpt(raw)\n\traw = cap.redact(raw)\n\treturn excerpt\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 8, subject: "reason.CaptureTaskExcerpt", kind: findingProvenance, replacement: replTaskCapRedact},
		},
		{
			name:        "approved taskExcerptCapturer.capture conditionally redacts raw",
			replaceDecl: "kedgr/internal/deploy.taskExcerptCapturer.capture",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/engine\"\n\t\"kedgr/internal/reason\"\n)\nfunc (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {\n\traw := task.Err\n\tif cap.redactable {\n\t\traw = cap.redact(raw)\n\t}\n\treturn reason.CaptureTaskExcerpt(raw)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 11, subject: "reason.CaptureTaskExcerpt", kind: findingProvenance, replacement: replTaskCapRedact},
		},
		{
			name:        "approved newTaskExcerptCapturer substitutes identity redactor",
			replaceDecl: "kedgr/internal/deploy.Controller.newTaskExcerptCapturer",
			src:         "package deploy\nimport \"context\"\nfunc (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {\n\treturn taskExcerptCapturer{redact: func(s string) string { return s }, redactable: true}\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 4, subject: "taskExcerptCapturer.redact", kind: findingProvenance, replacement: replCapturerInit},
		},
		{
			name:        "approved newTaskExcerptCapturer reassigns redact to identity fallback",
			replaceDecl: "kedgr/internal/deploy.Controller.newTaskExcerptCapturer",
			src:         "package deploy\nimport \"context\"\nfunc (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {\n\tredact, ok := c.unboundedRedactor(ctx)\n\tif !ok {\n\t\tredact = func(s string) string { return s }\n\t}\n\treturn taskExcerptCapturer{redact: redact, redactable: true}\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 8, subject: "taskExcerptCapturer.redact", kind: findingProvenance, replacement: replCapturerInit},
		},
		{
			name:        "approved newTaskExcerptCapturer declares var identity default and conditionally overrides",
			replaceDecl: "kedgr/internal/deploy.Controller.newTaskExcerptCapturer",
			src:         "package deploy\nimport \"context\"\nfunc (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {\n\tvar redact = func(s string) string { return s }\n\tif c.Store != nil {\n\t\tredact, _ = c.unboundedRedactor(ctx)\n\t}\n\treturn taskExcerptCapturer{redact: redact, redactable: true}\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 8, subject: "taskExcerptCapturer.redact", kind: findingProvenance, replacement: replCapturerInit},
		},
		{
			name:        "approved captureRollout assigns identity redactor to capturer.redact field",
			replaceDecl: "kedgr/internal/deploy.Controller.captureRollout",
			src:         "package deploy\nimport \"context\"\nfunc (c *Controller) captureRollout(ctx context.Context, opID string, work []roleWork) ([]rolloutDiagnostic, map[string]bool) {\n\tvar capturer taskExcerptCapturer\n\tcapturer.redact = func(s string) string { return s }\n\tcapturer.redactable = true\n\t_ = capturer\n\treturn nil, nil\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 5, subject: "taskExcerptCapturer.redact", kind: findingProvenance, replacement: replCapturerInit},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{tc.replaceDecl}, tc.src)
			findings := runCaptureProvenanceForPkg(t, []*ast.File{extra}, info, pkg, reasonScope)
			assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
		})
	}

	t.Run("producer swaps taskExcerptCapturer.redact field", func(t *testing.T) {
		src := "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/engine\"\n\t\"kedgr/internal/reason\"\n)\nfunc rogueSwap(c *Controller, ctx context.Context, task engine.ServiceTask) reason.TaskExcerpt {\n\tcap := c.newTaskExcerptCapturer(ctx)\n\tcap.redact = func(s string) string { return s }\n\treturn cap.capture(task)\n}\n"
		fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, src)
		pkgCapturer := pkg.Scope().Lookup("taskExcerptCapturer").Type()
		findings := fieldWrites([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgCapturer, "redact", approvedCapturerCreators, replCapturerCreators)
		assertFindingsExact(t, fset, "rogueSwap", findings, []expectedFinding{
			{file: "fixture.go", line: 9, subject: pkgCapturer.String() + ".redact", kind: findingFieldWrite, replacement: replCapturerCreators},
		})
	})
}

func runBackupAndCommandRefusalFixtures(t *testing.T, loaded map[string]*packages.Package, targets map[types.Object]string, allowed map[string]map[string]bool, replacements map[string]string, cmdRefusalObj types.Object, jobsOutcomeType, backupCmdErrType, excerptType, reasonType types.Type) {
	t.Helper()
	reasonScope := loaded["kedgr/internal/reason"].Types.Scope()

	for _, tc := range []struct {
		name string
		src  string
		want expectedFinding
	}{
		{
			name: "suppressCommandOutput writes nonzero Excerpt",
			src:  "package backup\nimport \"kedgr/internal/jobs\"\nfunc suppressCommandOutput(out jobs.Outcome) jobs.Outcome {\n\tother := out\n\tout.Output = \"\"\n\tout.Excerpt = other.Excerpt\n\treturn out\n}\n",
			want: expectedFinding{file: "fixture.go", line: 6, subject: "jobs.Outcome.Excerpt", kind: findingSuppressNonZero, replacement: replSuppressExcerpt},
		},
		{
			name: "suppressCommandOutput assigns display-derived Refusal",
			src:  "package backup\nimport (\n\t\"strings\"\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\nfunc suppressCommandOutput(out jobs.Outcome) jobs.Outcome {\n\tif strings.Contains(out.Output, \"permission denied\") {\n\t\tout.Refusal = reason.Fixed(reason.CommandAppNotInManifest)\n\t}\n\tout.Output = \"\"\n\tout.Excerpt = reason.CommandExcerpt{}\n\treturn out\n}\n",
			want: expectedFinding{file: "fixture.go", line: 9, subject: "jobs.Outcome.Refusal", kind: findingSuppressNonZero, replacement: replSuppressRefusal},
		},
		{
			name: "suppressCommandOutput writes Refusal via range",
			src:  "package backup\nimport (\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\nfunc suppressCommandOutput(out jobs.Outcome) jobs.Outcome {\n\treasons := []reason.Reason{reason.Fixed(reason.CommandAppNotInManifest)}\n\tfor _, out.Refusal = range reasons {\n\t}\n\tout.Output = \"\"\n\tout.Excerpt = reason.CommandExcerpt{}\n\treturn out\n}\n",
			want: expectedFinding{file: "fixture.go", line: 8, subject: "jobs.Outcome.Refusal", kind: findingSuppressNonZero, replacement: replSuppressRefusal},
		},
		{
			name: "suppressCommandOutput takes address of Refusal",
			src:  "package backup\nimport (\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\nfunc suppressCommandOutput(out jobs.Outcome) jobs.Outcome {\n\tp := &out.Refusal\n\t*p = reason.Fixed(reason.CommandAppNotInManifest)\n\tout.Output = \"\"\n\tout.Excerpt = reason.CommandExcerpt{}\n\treturn out\n}\n",
			want: expectedFinding{file: "fixture.go", line: 7, subject: "jobs.Outcome.Refusal", kind: findingSuppressNonZero, replacement: replSuppressRefusal},
		},
		{
			name: "suppressCommandOutput takes address of Excerpt",
			src:  "package backup\nimport (\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\nfunc suppressCommandOutput(out jobs.Outcome) jobs.Outcome {\n\tp := &out.Excerpt\n\t*p = reason.CommandExcerpt{}\n\tout.Output = \"\"\n\treturn out\n}\n",
			want: expectedFinding{file: "fixture.go", line: 7, subject: "jobs.Outcome.Excerpt", kind: findingSuppressNonZero, replacement: replSuppressExcerpt},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset, _, extra, info, _ := checkPackageFixture(t, loaded, "kedgr/internal/backup", []string{"kedgr/internal/backup.suppressCommandOutput"}, tc.src)
			findings := checkSuppressCommandOutput([]*ast.File{extra}, info, "kedgr/internal/backup", jobsOutcomeType, excerptType, reasonType)
			assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
		})
	}

	for _, tc := range []struct {
		name            string
		src             string
		wantLine        int
		wantOwnerReject bool
	}{
		{
			name:     "commandReason passes arbitrary fixed reason",
			src:      "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\treturn reason.CommandRefusal(reason.Fixed(reason.AdoptPublishedPorts))\n}\n",
			wantLine: 7,
		},
		{
			name:     "commandReason passes local variable instead of jobs.Outcome.Refusal",
			src:      "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tr := f.Outcome.Refusal\n\treturn reason.CommandRefusal(r)\n}\n",
			wantLine: 8,
		},
		{
			name:     "commandReason passes Refusal from locally built jobs.Outcome",
			src:      "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tvar local jobs.Outcome\n\treturn reason.CommandRefusal(local.Refusal)\n}\n",
			wantLine: 9,
		},
		{
			name:            "commandReason fabricates outcome via commandRefusal",
			src:             "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tout := commandRefusal(f.Outcome, reason.Fixed(reason.AdoptPublishedPorts))\n\treturn reason.CommandRefusal(out.Refusal)\n}\n",
			wantLine:        8,
			wantOwnerReject: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.commandReason"}, tc.src)
			findings := commandRefusalArgChecks([]*ast.File{extra}, info, "kedgr/internal/deploy", cmdRefusalObj, jobsOutcomeType, backupCmdErrType)
			assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{
				{file: "fixture.go", line: tc.wantLine, subject: "reason.CommandRefusal", kind: findingProvenance, replacement: replCommandRefusalArg},
			})
			if tc.wantOwnerReject {
				pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonScope, pkg.Scope(), pkg)
				ownerFound, _ := checkRefOwnership(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets), pkgAllowed, pkgRepl)
				assertFindingsExact(t, fset, tc.name+"/owner", ownerFound, []expectedFinding{
					{file: "fixture.go", line: 7, subject: "deploy.commandRefusal", kind: findingUnauthorizedRef, replacement: "reviewed command producers in jobrun.go"},
				})
			}
		})
	}

	for _, tc := range []struct {
		name        string
		replaceDecl string
		src         string
		want        expectedFinding
	}{
		{
			name:        "commandReason binds reason.CommandRefusal to local var",
			replaceDecl: "kedgr/internal/deploy.commandReason",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tpromote := reason.CommandRefusal\n\treturn promote(reason.Fixed(reason.AdoptPublishedPorts))\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 7, subject: "reason.CommandRefusal", kind: findingValueUse, replacement: "call reason.CommandRefusal(...) directly without binding or passing as a value"},
		},
		{
			name:        "commandReason passes reason.CommandRefusal as argument",
			replaceDecl: "kedgr/internal/deploy.commandReason",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc applyReason(fn func(reason.Reason) reason.Reason, r reason.Reason) reason.Reason { return fn(r) }\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\treturn applyReason(reason.CommandRefusal, reason.Fixed(reason.AdoptPublishedPorts))\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 8, subject: "reason.CommandRefusal", kind: findingValueUse, replacement: "call reason.CommandRefusal(...) directly without binding or passing as a value"},
		},
		{
			name:        "commandReason parenthesizes reason.CommandRefusal callee",
			replaceDecl: "kedgr/internal/deploy.commandReason",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\treturn (reason.CommandRefusal)(f.Outcome.Refusal)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 7, subject: "reason.CommandRefusal", kind: findingParenCallee, replacement: "call reason.CommandRefusal(...) directly without parentheses"},
		},
		{
			name:        "captureCommandTail binds reason.CaptureCommandExcerpt to local var",
			replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
			src:         "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {\n\tredact, ok := c.unboundedRedactor(ctx)\n\tif !ok {\n\t\treturn \"\", reason.CommandExcerpt{}\n\t}\n\tfn := reason.CaptureCommandExcerpt\n\treturn redact(tail), fn(tail)\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 11, subject: "reason.CaptureCommandExcerpt", kind: findingValueUse, replacement: "call reason.CaptureCommandExcerpt(...) directly without binding or passing as a value"},
		},
		{
			name:        "taskExcerptCapturer.capture parenthesizes reason.CaptureTaskExcerpt callee",
			replaceDecl: "kedgr/internal/deploy.taskExcerptCapturer.capture",
			src:         "package deploy\nimport (\n\t\"kedgr/internal/engine\"\n\t\"kedgr/internal/reason\"\n)\nfunc (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {\n\tif !cap.redactable || task.Err == \"\" {\n\t\treturn reason.TaskExcerpt{}\n\t}\n\treturn (reason.CaptureTaskExcerpt)(cap.redact(task.Err))\n}\n",
			want:        expectedFinding{file: "fixture.go", line: 10, subject: "reason.CaptureTaskExcerpt", kind: findingParenCallee, replacement: "call reason.CaptureTaskExcerpt(...) directly without parentheses"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{tc.replaceDecl}, tc.src)
			pkgTargets, _, _ := evidenceOwnershipSpec(t, reasonScope, pkg.Scope(), pkg)
			findings := checkRefCallForm(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets))
			assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
		})
	}

	t.Run("internal/reason package unauthorized CommandRefusal call", func(t *testing.T) {
		src := "package reason\nfunc sneakInReason(r Reason) Reason { return CommandRefusal(r) }\n"
		fset, files, _, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/reason", nil, src)
		pkgTargets := map[types.Object]string{pkg.Scope().Lookup("CommandRefusal"): "reason.CommandRefusal"}
		findings, _ := checkRefOwnership(walkTargetRefs(files, info, "kedgr/internal/reason", pkgTargets), allowed, replacements)
		assertFindingsExact(t, fset, "internal_reason_sneak", findings, []expectedFinding{
			{file: "fixture.go", line: 2, subject: "reason.CommandRefusal", kind: findingUnauthorizedRef, replacement: "deploy.commandReason"},
		})
	})

	t.Run("unlisted consumer package caught by module discovery", func(t *testing.T) {
		src := "package unlisted\nimport \"kedgr/internal/reason\"\nfunc sneak(r reason.Reason) reason.Reason { return reason.CommandRefusal(r) }\n"
		fset, files, info, pkg, err := checkSourceFixture(t, loaded, "kedgr/internal/unlisted", src)
		if err != nil {
			t.Fatalf("typecheck unlisted package: %v", err)
		}
		extended := maps.Clone(loaded)
		extended["kedgr/internal/unlisted"] = &packages.Package{
			PkgPath:   "kedgr/internal/unlisted",
			Fset:      fset,
			Syntax:    files,
			Types:     pkg,
			TypesInfo: info,
		}
		byPkg, _ := scanEvidencePackages(extended, targets, allowed, replacements, cmdRefusalObj, jobsOutcomeType, backupCmdErrType)
		assertFindingsExact(t, fset, "unlisted_consumer", byPkg["kedgr/internal/unlisted"], []expectedFinding{
			{file: "fixture.go", line: 3, subject: "reason.CommandRefusal", kind: findingUnauthorizedRef, replacement: "deploy.commandReason"},
			{file: "fixture.go", line: 3, subject: "reason.CommandRefusal", kind: findingProvenance, replacement: replCommandRefusalArg},
		})
	})
}
