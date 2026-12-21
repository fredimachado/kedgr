package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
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
	message     string
	replacement string
}

func (f guardFinding) format(fset *token.FileSet) string {
	return fmt.Sprintf("%s (%s): %s; allowed replacement: %s", fset.Position(f.pos), f.owner, f.message, f.replacement)
}

// fieldWrites finds every write, keyed/unkeyed composite literal, field address, or
// conversion targeting structType.fieldName outside allowedOwners. Alias types and
// pointer receivers are resolved via types.Identical.
func fieldWrites(files []*ast.File, info *types.Info, pkgPath string, structType types.Type, fieldName string, allowedOwners map[string]bool, replacement string) []guardFinding {
	var out []guardFinding
	isField := func(expr ast.Expr) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != fieldName {
			return false
		}
		selection := info.Selections[sel]
		if selection == nil {
			return false
		}
		recv := selection.Recv()
		if ptr, ok := recv.(*types.Pointer); ok {
			recv = ptr.Elem()
		}
		return types.Identical(recv, structType)
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			if allowedOwners[owner] {
				continue
			}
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
								message:     fmt.Sprintf("unkeyed composite literal sets %s.%s", structType, fieldName),
								replacement: replacement,
							})
							continue
						}
						if key, ok := kv.Key.(*ast.Ident); ok && key.Name == fieldName {
							out = append(out, guardFinding{
								pos:         kv.Value.Pos(),
								owner:       owner,
								message:     fmt.Sprintf("composite literal writes %s.%s", structType, fieldName),
								replacement: replacement,
							})
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if isField(lhs) {
							out = append(out, guardFinding{
								pos:         lhs.Pos(),
								owner:       owner,
								message:     fmt.Sprintf("assignment writes %s.%s", structType, fieldName),
								replacement: replacement,
							})
						}
					}
				case *ast.UnaryExpr:
					if n.Op == token.AND && isField(n.X) {
						out = append(out, guardFinding{
							pos:         n.Pos(),
							owner:       owner,
							message:     fmt.Sprintf("address taken of %s.%s", structType, fieldName),
							replacement: replacement,
						})
					}
				case *ast.CallExpr:
					if info.Types[n.Fun].IsType() && types.Identical(info.TypeOf(n), structType) {
						out = append(out, guardFinding{
							pos:         n.Pos(),
							owner:       owner,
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

// objectRefs finds every reference (call, function value, method value, method expression,
// or aliased-import reference) to any object in targets outside its allowedOwners map.
func objectRefs(files []*ast.File, info *types.Info, pkgPath string, targets map[types.Object]string, allowed map[string]map[string]bool, replacements map[string]string) ([]guardFinding, map[string][]string) {
	var findings []guardFinding
	seen := map[string][]string{}
	recorded := map[token.Pos]bool{}
	record := func(pos token.Pos, owner, label, kind string) {
		if recorded[pos] {
			return
		}
		recorded[pos] = true
		seen[label] = append(seen[label], owner)
		if !allowed[label][owner] {
			findings = append(findings, guardFinding{
				pos:         pos,
				owner:       owner,
				message:     fmt.Sprintf("unauthorized %s of %s", kind, label),
				replacement: replacements[label],
			})
		}
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					if obj := info.Uses[node]; obj != nil {
						if label, ok := targets[obj]; ok {
							record(node.Pos(), owner, label, "reference")
						}
					}
				case *ast.SelectorExpr:
					if sel := info.Selections[node]; sel != nil {
						if label, ok := targets[sel.Obj()]; ok {
							record(node.Sel.Pos(), owner, label, "selection")
						}
					}
				}
				return true
			})
		}
	}
	return findings, seen
}

// commandRefusalArgChecks verifies that every call to reason.CommandRefusal receives
// a selector resolving directly to jobs.Outcome.Refusal (not an arbitrary reason value,
// local variable, or constructor call).
func commandRefusalArgChecks(files []*ast.File, info *types.Info, pkgPath string, cmdRefusalObj types.Object, jobsOutcomeType types.Type) []guardFinding {
	isRefusalField := func(expr ast.Expr) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Refusal" {
			return false
		}
		selection := info.Selections[sel]
		if selection == nil {
			return false
		}
		recv := selection.Recv()
		if ptr, ok := recv.(*types.Pointer); ok {
			recv = ptr.Elem()
		}
		return types.Identical(recv, jobsOutcomeType)
	}
	resolvesTo := func(expr ast.Expr) bool {
		switch fn := expr.(type) {
		case *ast.Ident:
			return info.Uses[fn] == cmdRefusalObj
		case *ast.SelectorExpr:
			return info.Uses[fn.Sel] == cmdRefusalObj
		default:
			return false
		}
	}
	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || !resolvesTo(call.Fun) {
					return true
				}
				if len(call.Args) != 1 || !isRefusalField(call.Args[0]) {
					findings = append(findings, guardFinding{
						pos:         call.Pos(),
						owner:       owner,
						message:     "reason.CommandRefusal argument is not jobs.Outcome.Refusal",
						replacement: "pass jobs.Outcome.Refusal produced by commandRefusal/refusedRun",
					})
				}
				return true
			})
		}
	}
	return findings
}

// rolloutErrorTextChecks detects calls to error.Error() inside rolloutFallback or
// finalRolloutFailure methods other than finalRolloutFailure.Error(), preventing
// rollout failure classification by matching display text.
func rolloutErrorTextChecks(files []*ast.File, info *types.Info, pkgPath string, checkedDecls map[string]bool) []guardFinding {
	errorIface := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	errorMethod := errorIface.Method(0)
	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			if !checkedDecls[owner] {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Error" {
					return true
				}
				if s := info.Selections[sel]; s != nil && s.Obj() == errorMethod {
					findings = append(findings, guardFinding{
						pos:         sel.Pos(),
						owner:       owner,
						message:     "rollout classification reads error.Error() text",
						replacement: "match typed sentinel identities via errors.Is or errors.As",
					})
				}
				return true
			})
		}
	}
	return findings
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
	conf := types.Config{
		Importer: guardImporter(loaded),
	}
	pkg, err := conf.Check(pkgPath, fset, []*ast.File{file}, info)
	return fset, []*ast.File{file}, info, pkg, err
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

func assertStructNoStringFields(t *testing.T, typ types.Type, name string, forbidden ...string) {
	t.Helper()
	st, ok := typ.Underlying().(*types.Struct)
	if !ok {
		t.Fatalf("%s is not a struct: %s", name, typ)
	}
	for i := range st.NumFields() {
		f := st.Field(i)
		if slices.Contains(forbidden, f.Name()) {
			t.Errorf("%s must not carry writable string field %s (%s)", name, f.Name(), f.Type())
		}
	}
}

func assertStructFieldType(t *testing.T, typ types.Type, structName, fieldName string, want types.Type) {
	t.Helper()
	st, ok := typ.Underlying().(*types.Struct)
	if !ok {
		t.Fatalf("%s is not a struct: %s", structName, typ)
	}
	for i := range st.NumFields() {
		f := st.Field(i)
		if f.Name() == fieldName {
			if !types.Identical(f.Type(), want) {
				t.Errorf("%s.%s has type %s, want %s", structName, fieldName, f.Type(), want)
			}
			return
		}
	}
	t.Errorf("%s is missing required field %s %s", structName, fieldName, want)
}

// TestPublicFailurePathsAreTyped verifies rules 1, 2, 5 and 9 across the real production packages.
func TestPublicFailurePathsAreTyped(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	deployPkg := loaded["kedgr/internal/deploy"]

	reasonType := reasonPkg.Types.Scope().Lookup("Reason").Type()
	recordType := reasonPkg.Types.Scope().Lookup("Record").Type()
	outcomeType := statePkg.Types.Scope().Lookup("Outcome").Type()
	eventType := deployPkg.Types.Scope().Lookup("OperationEvent").Type()
	stepType := deployPkg.Types.Scope().Lookup("failureStep").Type()

	// Rule 1: concrete reason.Reason parameters and reason.Record payloads, with no writable string failure fields.
	t.Run("rule 1 signatures and payloads", func(t *testing.T) {
		assertStructFieldType(t, outcomeType, "state.Outcome", "Public", recordType)
		assertStructNoStringFields(t, outcomeType, "state.Outcome", "Err", "Reason")

		assertStructFieldType(t, eventType, "deploy.OperationEvent", "Public", recordType)
		assertStructNoStringFields(t, eventType, "deploy.OperationEvent", "Err", "Reason")

		refusalObj := deployPkg.Types.Scope().Lookup("Refusal")
		if refusalObj == nil || !types.Identical(refusalObj.Type(), reasonType) {
			t.Fatalf("deploy.Refusal must alias reason.Reason, got %v", refusalObj)
		}

		checkSig := func(name string, wantParams []types.Type, wantResult types.Type) {
			t.Helper()
			obj := deployPkg.Types.Scope().Lookup(name)
			if obj == nil {
				t.Fatalf("deploy.%s not found", name)
			}
			sig, ok := obj.Type().(*types.Signature)
			if !ok {
				t.Fatalf("deploy.%s is not a function: %s", name, obj.Type())
			}
			if sig.Params().Len() != len(wantParams) {
				t.Fatalf("deploy.%s has %d params, want %d", name, sig.Params().Len(), len(wantParams))
			}
			for i, want := range wantParams {
				if !types.Identical(sig.Params().At(i).Type(), want) {
					t.Errorf("deploy.%s param %d has type %s, want %s", name, i, sig.Params().At(i).Type(), want)
				}
			}
			if sig.Results().Len() != 1 || !types.Identical(sig.Results().At(0).Type(), wantResult) {
				t.Errorf("deploy.%s result = %s, want %s", name, sig.Results(), wantResult)
			}
		}
		checkSig("failedAt", []types.Type{stepType, reasonType}, outcomeType)
		checkSig("failedOutcomeAt", []types.Type{stepType, reasonType, outcomeType}, outcomeType)
		checkSig("withEvidence", []types.Type{outcomeType, reasonType}, outcomeType)
		checkSig("recoveryOutcome", []types.Type{reasonType, outcomeType}, outcomeType)
		checkSig("interruptedOutcome", []types.Type{reasonType, outcomeType}, outcomeType)
	})

	// Rule 2: only approved transitions write Outcome.State="failed", Outcome.Public, or OperationEvent.Public.
	t.Run("rule 2 approved state and payload writers", func(t *testing.T) {
		approvedOutcomePublic := map[string]bool{
			"kedgr/internal/deploy.failedOutcomeAt":            true,
			"kedgr/internal/deploy.withEvidence":               true,
			"kedgr/internal/deploy.recoveryOutcome":            true,
			"kedgr/internal/deploy.interruptedOutcome":         true,
			"kedgr/internal/deploy.conclude":                   true,
			"kedgr/internal/deploy.Controller.ResolveRecovery": true,
		}
		for _, f := range fieldWrites(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, outcomeType, "Public", approvedOutcomePublic, "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome") {
			t.Error(f.format(deployPkg.Fset))
		}

		approvedEventPublic := map[string]bool{
			"kedgr/internal/deploy.Controller.reportEnd": true,
		}
		for _, f := range fieldWrites(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, eventType, "Public", approvedEventPublic, "Controller.reportEnd") {
			t.Error(f.format(deployPkg.Fset))
		}
		// No package outside deploy should mutate Outcome.Public or OperationEvent.Public.
		for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
			if pkgPath == "kedgr/internal/deploy" {
				continue
			}
			pkg := loaded[pkgPath]
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, outcomeType, "Public", nil, "deploy failure constructors") {
				t.Error(f.format(pkg.Fset))
			}
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, eventType, "Public", nil, "deploy.Controller.reportEnd") {
				t.Error(f.format(pkg.Fset))
			}
		}
	})

	// Rule 5: a failed typed outcome with no explanation (even with a valid category) fails Store.Finish across every operation kind.
	t.Run("rule 5 zero explanation fails Store.Finish for every operation kind", func(t *testing.T) {
		kinds := []string{"deploy", "rollback", "restart", "scale", "run", "exec", "remove", "destroy", "restore", "ingress", "prune", "park", "pull"}
		catOnly := reason.RecordOf(reason.Fixed(reason.DeployPreflightFailed), reason.Reason{})
		if catOnly.IsZero() || !catOnly.Reason().IsZero() {
			t.Fatalf("expected valid category-only record, got %+v", catOnly)
		}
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
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "failed", Public: catOnly}); err == nil {
					t.Fatalf("Finish(%s) accepted category-only failed record without explanation", kind)
				}
			})
		}
		// failedAt with zero category never produces a zero explanation.
		if got := failedAt(stepDeployPlan, reason.Reason{}); got.Public.Reason().IsZero() {
			t.Fatalf("failedAt(zero) produced zero explanation: %+v", got)
		}
	})

	// Rule 9: finalRolloutFailure is typed (no string fields) and rolloutFallback does not match cause.Error().
	t.Run("rule 9 rollout identities not text-matched", func(t *testing.T) {
		finalObj := deployPkg.Types.Scope().Lookup("finalRolloutFailure")
		if finalObj == nil {
			t.Fatal("deploy.finalRolloutFailure not found")
		}
		st, ok := finalObj.Type().Underlying().(*types.Struct)
		if !ok {
			t.Fatalf("finalRolloutFailure is not a struct: %s", finalObj.Type())
		}
		for i := range st.NumFields() {
			f := st.Field(i)
			if basic, ok := f.Type().Underlying().(*types.Basic); ok && basic.Kind() == types.String {
				t.Errorf("finalRolloutFailure.%s must not be string-backed (%s)", f.Name(), f.Type())
			}
		}

		fbObj := deployPkg.Types.Scope().Lookup("rolloutFallback")
		if fbObj == nil {
			t.Fatal("deploy.rolloutFallback not found")
		}
		sig := fbObj.Type().(*types.Signature)
		if sig.Results().Len() != 1 || !types.Identical(sig.Results().At(0).Type(), reasonType) {
			t.Errorf("rolloutFallback result = %s, want %s", sig.Results(), reasonType)
		}
		checked := map[string]bool{
			"kedgr/internal/deploy.rolloutFallback":            true,
			"kedgr/internal/deploy.finalRolloutFailure.Reason": true,
		}
		for _, f := range rolloutErrorTextChecks(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, checked) {
			t.Error(f.format(deployPkg.Fset))
		}
	})
}

// TestPublicFailureGuardDetectsBypasses runs table-driven source fixtures for every bypass class
// listed in slice 7 (rules 1, 2, 3, 5, 9) plus a valid typed construction positive case.
func TestPublicFailureGuardDetectsBypasses(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	deployPkg := loaded["kedgr/internal/deploy"]

	outcomeType := statePkg.Types.Scope().Lookup("Outcome").Type()
	legacyTargets := map[types.Object]string{
		deployPkg.Types.Scope().Lookup("PublicMessage"):        "deploy.PublicMessage",
		deployPkg.Types.Scope().Lookup("LegacyOperationError"): "deploy.LegacyOperationError",
		reasonPkg.Types.Scope().Lookup("Restore"):              "reason.Restore",
	}
	legacyReplacements := map[string]string{
		"deploy.PublicMessage":        "typed reason.Reason constructors",
		"deploy.LegacyOperationError": "deploy.OperationMessages",
		"reason.Restore":              "state.decodeOperationReason only",
	}

	// Compile-time rejection fixtures: Go's type system must reject every string conversion.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "plain string",
			src: `package bypass
import "kedgr/internal/deploy"
func bad() deploy.Refusal { return "secret LATE_DB is not set" }
`,
		},
		{
			name: "named string",
			src: `package bypass
import "kedgr/internal/deploy"
type myRefusal string
func bad(s myRefusal) deploy.Refusal { return deploy.Refusal(s) }
`,
		},
		{
			name: "helper returning a string",
			src: `package bypass
import "kedgr/internal/reason"
func helper() string { return "image pull failed" }
func bad() reason.Reason { return reason.Reason(helper()) }
`,
		},
		{
			name: "err.Error() as reason",
			src: `package bypass
import "kedgr/internal/reason"
func bad(err error) reason.Reason { return err.Error() }
`,
		},
		{
			name: "zero reason raw string field write on state.Outcome",
			src: `package bypass
import "kedgr/internal/state"
func bad() state.Outcome { return state.Outcome{State: "failed", Err: "image pull failed", Reason: "deploy failed"} }
`,
		},
	} {
		t.Run("type_error/"+tc.name, func(t *testing.T) {
			_, _, _, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", tc.src)
			if err == nil {
				t.Fatalf("fixture %q unexpectedly type-checked; expected type error", tc.name)
			}
		})
	}

	// Compiling AST/go-types guard bypass fixtures: each must fail with position and allowed replacement,
	// while the valid typed construction positive case produces zero findings.
	for _, tc := range []struct {
		name            string
		src             string
		wantFindings    int
		wantReplacement string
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
			wantFindings:    2,
			wantReplacement: "failedAt",
		},
		{
			name: "raw field mutation via pointer address",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
func bad(o *state.Outcome) {
	p := &o.Public
	*p = reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan))
}
`,
			wantFindings:    1,
			wantReplacement: "failedAt",
		},
		{
			name: "bare failure literal",
			src: `package bypass
import "kedgr/internal/state"
func bad() state.Outcome { return state.Outcome{State: "failed"} }
`,
			wantFindings:    1,
			wantReplacement: "failedAt",
		},
		{
			name: "err.Error() text matching in rolloutFallback",
			src: `package bypass
import "kedgr/internal/reason"
func rolloutFallback(cause error) reason.Reason {
	if cause != nil && cause.Error() == "service health deadline exceeded" {
		return reason.Fixed(reason.RolloutHealthDeadline)
	}
	return reason.Fixed(reason.RolloutFailed)
}
`,
			wantFindings:    1,
			wantReplacement: "errors.Is",
		},
		{
			name: "forbidden legacy PublicMessage call",
			src: `package bypass
import "kedgr/internal/deploy"
func bad(s string) bool { return deploy.PublicMessage(s) }
`,
			wantFindings:    1,
			wantReplacement: "typed reason.Reason constructors",
		},
		{
			name: "forbidden reason.Restore call",
			src: `package bypass
import "kedgr/internal/reason"
func bad() (reason.Record, error) {
	return reason.Restore(reason.OperationFailed, reason.DeployPlan, "operation failed", "deploy failed before the rollout: deployment plan", "")
}
`,
			wantFindings:    1,
			wantReplacement: "state.decodeOperationReason only",
		},
		{
			name: "zero reason via Outcome.Public composite literal",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
func bad() state.Outcome {
	return state.Outcome{Public: reason.RecordOf(reason.Fixed(reason.DeployPreflightFailed), reason.Reason{})}
}
`,
			wantFindings:    1,
			wantReplacement: "failedAt",
		},
		{
			name: "valid typed construction (positive)",
			src: `package bypass
import (
	"kedgr/internal/reason"
	"kedgr/internal/state"
)
func good(secret string) (reason.Reason, state.Outcome) {
	return reason.MissingSecret(secret), state.Outcome{State: "succeeded"}
}
`,
			wantFindings: 0,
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
					message:     "direct failed state write",
					replacement: "failedAt or failedOutcomeAt",
				})
			}
			findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", outcomeType, "Public", nil, "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome")...)
			legacyFound, _ := objectRefs(files, info, "kedgr/internal/bypass", legacyTargets, map[string]map[string]bool{}, legacyReplacements)
			findings = append(findings, legacyFound...)
			findings = append(findings, rolloutErrorTextChecks(files, info, "kedgr/internal/bypass", map[string]bool{"kedgr/internal/bypass.rolloutFallback": true})...)

			if len(findings) != tc.wantFindings {
				var formatted []string
				for _, f := range findings {
					formatted = append(formatted, f.format(fset))
				}
				t.Fatalf("fixture %q: got %d findings (%v), want %d", tc.name, len(findings), formatted, tc.wantFindings)
			}
			if tc.wantFindings > 0 {
				msg := findings[0].format(fset)
				if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, tc.wantReplacement) {
					t.Errorf("finding %q missing position or allowed replacement %q", msg, tc.wantReplacement)
				}
			}
		})
	}
}

// TestLegacyReasonReaderHasNoLiveCallers verifies rule 3 across every internal production package.
func TestLegacyReasonReaderHasNoLiveCallers(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	deployPkg := loaded["kedgr/internal/deploy"]
	backupPkg := loaded["kedgr/internal/backup"]

	if backupPkg.Types.Scope().Lookup("PublicRefusal") != nil {
		t.Error("backup.PublicRefusal string allowlist must remain deleted; use backup.PublicReason")
	}

	targets := map[types.Object]string{
		deployPkg.Types.Scope().Lookup("PublicMessage"):         "deploy.PublicMessage",
		deployPkg.Types.Scope().Lookup("LegacyOperationError"):  "deploy.LegacyOperationError",
		deployPkg.Types.Scope().Lookup("LegacyOperationReason"): "deploy.LegacyOperationReason",
		deployPkg.Types.Scope().Lookup("publicFailureCategory"): "deploy.publicFailureCategory",
		reasonPkg.Types.Scope().Lookup("Restore"):               "reason.Restore",
	}
	for obj, name := range targets {
		if obj == nil {
			t.Fatalf("missing expected symbol %s", name)
		}
	}

	allowed := map[string]map[string]bool{
		"deploy.PublicMessage": {
			"kedgr/internal/deploy.LegacyOperationError": true,
		},
		"deploy.publicFailureCategory": {
			"kedgr/internal/deploy.PublicMessage": true,
		},
		"deploy.LegacyOperationError": {
			"kedgr/internal/deploy.OperationMessages":     true,
			"kedgr/internal/deploy.LegacyOperationReason": true,
		},
		"deploy.LegacyOperationReason": {
			"kedgr/internal/deploy.OperationMessages": true,
		},
		"reason.Restore": {
			"kedgr/internal/state.decodeOperationReason": true,
		},
	}
	replacements := map[string]string{
		"deploy.PublicMessage":         "typed reason.Reason constructors or deploy.OperationMessages for legacy rows",
		"deploy.publicFailureCategory": "typed reason.Reason definitions",
		"deploy.LegacyOperationError":  "deploy.OperationMessages",
		"deploy.LegacyOperationReason": "deploy.OperationMessages",
		"reason.Restore":               "state.decodeOperationReason (storage compatibility decoder only)",
	}

	seenAll := map[string][]string{}
	for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
		pkg := loaded[pkgPath]
		findings, seen := objectRefs(pkg.Syntax, pkg.TypesInfo, pkgPath, targets, allowed, replacements)
		for _, f := range findings {
			t.Error(f.format(pkg.Fset))
		}
		for k, v := range seen {
			seenAll[k] = append(seenAll[k], v...)
		}
	}
	if len(seenAll["reason.Restore"]) == 0 {
		t.Error("expected state.decodeOperationReason to reference reason.Restore")
	}
}

// TestPublicReasonConstructionIsClosed verifies rules 4, 10, and the Rule 4 privacy extension.
func TestPublicReasonConstructionIsClosed(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	errorType := types.Universe.Lookup("error").Type()
	byteSliceType := types.NewSlice(types.Universe.Lookup("byte").Type())
	byteSliceSliceType := types.NewSlice(byteSliceType)

	// Rule 4: closed exported API of internal/reason.
	scope := reasonPkg.Types.Scope()
	for _, forbidden := range []string{"Redact", "Redacted", "Raw", "FromString"} {
		if obj := scope.Lookup(forbidden); obj != nil {
			t.Errorf("internal/reason must not export %s (%s)", forbidden, obj.Type())
		}
	}
	for _, structName := range []string{"Reason", "Record", "TaskExcerpt", "CommandExcerpt"} {
		obj := scope.Lookup(structName)
		if obj == nil {
			t.Fatalf("internal/reason missing %s", structName)
		}
		st, ok := obj.Type().Underlying().(*types.Struct)
		if !ok {
			t.Fatalf("reason.%s is not a struct", structName)
		}
		for i := range st.NumFields() {
			if f := st.Field(i); f.Exported() {
				t.Errorf("reason.%s.%s must not be exported; construct only through checked constructors", structName, f.Name())
			}
		}
	}
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		fn, ok := obj.(*types.Func)
		if !ok {
			continue
		}
		sig := fn.Type().(*types.Signature)
		for i := range sig.Params().Len() {
			pt := sig.Params().At(i).Type()
			if types.Identical(pt, errorType) && name != "From" {
				t.Errorf("reason.%s accepts general error; only reason.From may accept error", name)
			}
			if types.Identical(pt, byteSliceType) || types.Identical(pt, byteSliceSliceType) {
				t.Errorf("reason.%s accepts raw byte slice (%s); redaction stays in internal/deploy", name, pt)
			}
			if _, isFunc := pt.Underlying().(*types.Signature); isFunc {
				t.Errorf("reason.%s accepts caller-supplied function (%s)", name, pt)
			}
		}
	}

	// Plan negative type-checking fixture: reason.Redact must be impossible to compile.
	t.Run("reason.Redact cannot compile", func(t *testing.T) {
		src := `package bypass
import "kedgr/internal/reason"
func bad(err error) reason.Reason {
	return reason.CommandExit(1, reason.Redact([]byte(err.Error()), nil))
}
`
		if _, _, _, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", src); err == nil {
			t.Fatal("reason.Redact fixture unexpectedly compiled")
		}
	})

	// Rule 4 extension: every fixed category whose outward HTTP text is a generic fallback
	// must be explicitly marked private or operationPrivate (checked in detail by
	// TestFixedCategoryPrivacyMatchesLegacyOutwardProjection and TestStoredOperationCategoryVisibilityMatchesBaseRule).
	t.Run("rule 4 extension private and operationPrivate fixed categories", func(t *testing.T) {
		for _, code := range reason.FixedCodes() {
			r := reason.Fixed(code)
			if r.Step() || r.Evidence() || code == reason.OperationFailed {
				continue
			}
			if r.PublicText() == "operation failed" && r.OperationCategoryText() != "operation failed" {
				t.Errorf("%s: private in PublicText() must also mask in OperationCategoryText()", code)
			}
			if r.PublicText() == "operation failed" && r.Text() == "" {
				t.Errorf("%s: private category lost diagnostic Text()", code)
			}
		}
	})

	// Rule 10: persisted reason_meta struct carries only version, category_code, reason_code and optional advice.
	t.Run("rule 10 metadata struct has no operand fields", func(t *testing.T) {
		wantFields := map[string]bool{
			"Version":      true,
			"CategoryCode": true,
			"ReasonCode":   true,
			"Advice":       true,
		}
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
// evidence bypass fixtures across production packages.
func TestEvidenceConstructionHasReviewedOwners(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	deployPkg := loaded["kedgr/internal/deploy"]
	jobsPkg := loaded["kedgr/internal/jobs"]
	backupPkg := loaded["kedgr/internal/backup"]

	ctrlType := deployPkg.Types.Scope().Lookup("Controller").Type()
	capturerType := deployPkg.Types.Scope().Lookup("taskExcerptCapturer").Type()
	jobsOutcomeType := jobsPkg.Types.Scope().Lookup("Outcome").Type()

	lookupMethod := func(t *testing.T, typ types.Type, pkg *types.Package, name string) types.Object {
		t.Helper()
		obj, _, _ := types.LookupFieldOrMethod(typ, false, pkg, name)
		if obj == nil {
			t.Fatalf("method %s not found on %s", name, typ)
		}
		return obj
	}

	captureTaskObj := reasonPkg.Types.Scope().Lookup("CaptureTaskExcerpt")
	captureCmdObj := reasonPkg.Types.Scope().Lookup("CaptureCommandExcerpt")
	cmdRefusalObj := reasonPkg.Types.Scope().Lookup("CommandRefusal")
	privateTaskAdapter := lookupMethod(t, types.NewPointer(ctrlType), deployPkg.Types, "captureTaskExcerpt")
	privateCapturerMethod := lookupMethod(t, capturerType, deployPkg.Types, "capture")
	privateCmdAdapter := lookupMethod(t, types.NewPointer(ctrlType), deployPkg.Types, "captureCommandTail")
	redactorMethod := lookupMethod(t, types.NewPointer(ctrlType), deployPkg.Types, "unboundedRedactor")
	redactionValuesMethod := lookupMethod(t, types.NewPointer(ctrlType), deployPkg.Types, "redactionValues")

	targets := map[types.Object]string{
		captureTaskObj:        "reason.CaptureTaskExcerpt",
		captureCmdObj:         "reason.CaptureCommandExcerpt",
		cmdRefusalObj:         "reason.CommandRefusal",
		privateTaskAdapter:    "Controller.captureTaskExcerpt",
		privateCapturerMethod: "taskExcerptCapturer.capture",
		privateCmdAdapter:     "Controller.captureCommandTail",
	}
	allowed := map[string]map[string]bool{
		"reason.CaptureTaskExcerpt": {
			"kedgr/internal/deploy.taskExcerptCapturer.capture": true,
		},
		"reason.CaptureCommandExcerpt": {
			"kedgr/internal/deploy.Controller.captureCommandTail": true,
		},
		"reason.CommandRefusal": {
			"kedgr/internal/deploy.commandReason": true,
		},
		"Controller.captureTaskExcerpt": {
			// Reviewed entry point (also exercised by task evidence tests); no non-capture production callers.
		},
		"taskExcerptCapturer.capture": {
			"kedgr/internal/deploy.Controller.captureTaskExcerpt": true,
			"kedgr/internal/deploy.Controller.captureRole":        true,
		},
		"Controller.captureCommandTail": {
			"kedgr/internal/deploy.Controller.lastLines": true,
		},
	}
	replacements := map[string]string{
		"reason.CaptureTaskExcerpt":     "deploy.taskExcerptCapturer.capture",
		"reason.CaptureCommandExcerpt":  "deploy.Controller.captureCommandTail",
		"reason.CommandRefusal":         "deploy.commandReason",
		"Controller.captureTaskExcerpt": "reviewed task capture in diagnostics.go",
		"taskExcerptCapturer.capture":   "reviewed task capture in diagnostics.go",
		"Controller.captureCommandTail": "deploy.Controller.lastLines",
	}

	// Rule 6: object-reference ownership across every discovered production package in module kedgr/...
	// (excluding third_party), including consumer packages such as kedgr/internal/registrycheck and kedgr/cmd/kedgr.
	for _, requiredPkg := range []string{"kedgr/internal/registrycheck", "kedgr/cmd/kedgr"} {
		if _, ok := loaded[requiredPkg]; !ok {
			t.Errorf("module package discovery missed %s; guard must scan all kedgr/... production packages, not a hand-written list", requiredPkg)
		}
	}
	scanEvidenceOwnership := func(pkgs map[string]*packages.Package) ([]string, map[string][]string) {
		var msgs []string
		seen := map[string][]string{}
		for _, pkgPath := range slices.Sorted(maps.Keys(pkgs)) {
			if pkgPath == "kedgr/internal/reason" {
				continue
			}
			pkg := pkgs[pkgPath]
			findings, s := objectRefs(pkg.Syntax, pkg.TypesInfo, pkgPath, targets, allowed, replacements)
			for _, f := range findings {
				msgs = append(msgs, f.format(pkg.Fset))
			}
			for _, f := range commandRefusalArgChecks(pkg.Syntax, pkg.TypesInfo, pkgPath, cmdRefusalObj, jobsOutcomeType) {
				msgs = append(msgs, f.format(pkg.Fset))
			}
			for k, v := range s {
				seen[k] = append(seen[k], v...)
			}
		}
		return msgs, seen
	}
	ownerFindings, seenAll := scanEvidenceOwnership(loaded)
	for _, msg := range ownerFindings {
		t.Error(msg)
	}
	for _, mustHave := range []string{"reason.CaptureTaskExcerpt", "reason.CaptureCommandExcerpt", "reason.CommandRefusal", "taskExcerptCapturer.capture", "Controller.captureCommandTail"} {
		if len(seenAll[mustHave]) == 0 {
			t.Errorf("expected at least one reviewed production reference to %s", mustHave)
		}
	}

	// Rule 7: capture owners accept only task/tail inputs (never error or secret slices) and acquire
	// redaction through the controller's complete managed inventory.
	t.Run("rule 7 capture owners use complete inventory redactor", func(t *testing.T) {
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

		// Verify captureCommandTail and newTaskExcerptCapturer acquire complete redaction via unboundedRedactor,
		// and captureRollout acquires it via redactionValues.
		redactorTargets := map[types.Object]string{
			redactorMethod:        "Controller.unboundedRedactor",
			redactionValuesMethod: "Controller.redactionValues",
		}
		_, redactorSeen := objectRefs(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, redactorTargets, map[string]map[string]bool{
			"Controller.unboundedRedactor": {"kedgr/internal/deploy.Controller.captureCommandTail": true, "kedgr/internal/deploy.Controller.newTaskExcerptCapturer": true},
			"Controller.redactionValues":   {"kedgr/internal/deploy.Controller.captureRollout": true},
		}, map[string]string{})
		if !slices.Contains(redactorSeen["Controller.unboundedRedactor"], "kedgr/internal/deploy.Controller.captureCommandTail") {
			t.Error("Controller.captureCommandTail must acquire redaction through Controller.unboundedRedactor")
		}
		if !slices.Contains(redactorSeen["Controller.unboundedRedactor"], "kedgr/internal/deploy.Controller.newTaskExcerptCapturer") {
			t.Error("Controller.newTaskExcerptCapturer must acquire redaction through Controller.unboundedRedactor")
		}
		if !slices.Contains(redactorSeen["Controller.redactionValues"], "kedgr/internal/deploy.Controller.captureRollout") {
			t.Error("Controller.captureRollout must acquire redaction through Controller.redactionValues")
		}

		// taskExcerptCapturer may only be constructed in newTaskExcerptCapturer and captureRollout.
		approvedCapturerCreators := map[string]bool{
			"kedgr/internal/deploy.Controller.newTaskExcerptCapturer": true,
			"kedgr/internal/deploy.Controller.captureRollout":         true,
		}
		for _, f := range fieldWrites(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, capturerType, "redactable", approvedCapturerCreators, "Controller.newTaskExcerptCapturer or Controller.captureRollout") {
			t.Error(f.format(deployPkg.Fset))
		}
	})

	// Rule 8: jobs.Outcome.Refusal is only written by commandRefusal; jobs.Outcome.Excerpt is only
	// written by reviewed command runners or cleared by backup.suppressCommandOutput.
	t.Run("rule 8 jobs.Outcome Refusal and Excerpt ownership", func(t *testing.T) {
		approvedRefusal := map[string]bool{
			"kedgr/internal/deploy.commandRefusal": true,
		}
		approvedExcerpt := map[string]bool{
			"kedgr/internal/deploy.Controller.runImageCommand":   true,
			"kedgr/internal/deploy.Controller.runComposeCommand": true,
			"kedgr/internal/backup.suppressCommandOutput":        true,
		}
		for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
			pkg := loaded[pkgPath]
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, jobsOutcomeType, "Refusal", approvedRefusal, "deploy.commandRefusal") {
				t.Error(f.format(pkg.Fset))
			}
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, jobsOutcomeType, "Excerpt", approvedExcerpt, "deploy.Controller.runImageCommand, runComposeCommand, or backup.suppressCommandOutput") {
				t.Error(f.format(pkg.Fset))
			}
		}
		// Backup package must never reference CaptureCommandExcerpt, CaptureTaskExcerpt, or CommandRefusal.
		backupFindings, _ := objectRefs(backupPkg.Syntax, backupPkg.TypesInfo, backupPkg.PkgPath, map[types.Object]string{
			captureTaskObj: "reason.CaptureTaskExcerpt",
			captureCmdObj:  "reason.CaptureCommandExcerpt",
			cmdRefusalObj:  "reason.CommandRefusal",
		}, map[string]map[string]bool{}, replacements)
		for _, f := range backupFindings {
			t.Error(f.format(backupPkg.Fset))
		}
	})

	// Negative evidence fixtures: compiling bypasses must fail the ownership guards with position + replacement.
	t.Run("negative evidence bypass fixtures", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			src             string
			wantReplacement string
		}{
			{
				name: "redactOutput nil then CaptureCommandExcerpt",
				src: `package bypass
import "kedgr/internal/reason"
func redactOutput(b []byte, _ [][]byte) string { return string(b) }
func bad(err error) reason.Reason {
	detail := redactOutput([]byte(err.Error()), nil)
	excerpt := reason.CaptureCommandExcerpt(detail)
	return reason.CommandExit(1, excerpt)
}
`,
				wantReplacement: "deploy.Controller.captureCommandTail",
			},
			{
				name: "redactOutput unrelated secret then CaptureCommandExcerpt",
				src: `package bypass
import "kedgr/internal/reason"
func redactOutput(b []byte, _ [][]byte) string { return string(b) }
func bad(err error) reason.Reason {
	detail := redactOutput([]byte(err.Error()), [][]byte{[]byte("unrelated")})
	excerpt := reason.CaptureCommandExcerpt(detail)
	return reason.CommandExit(1, excerpt)
}
`,
				wantReplacement: "deploy.Controller.captureCommandTail",
			},
			{
				name: "function value for CaptureCommandExcerpt",
				src: `package bypass
import "kedgr/internal/reason"
func bad(s string) reason.CommandExcerpt {
	fn := reason.CaptureCommandExcerpt
	return fn(s)
}
`,
				wantReplacement: "deploy.Controller.captureCommandTail",
			},
			{
				name: "aliased import for CaptureTaskExcerpt",
				src: `package bypass
import pub "kedgr/internal/reason"
func bad(s string) pub.TaskExcerpt { return pub.CaptureTaskExcerpt(s) }
`,
				wantReplacement: "deploy.taskExcerptCapturer.capture",
			},
			{
				name: "unauthorized direct CommandRefusal call",
				src: `package bypass
import "kedgr/internal/reason"
func bad(r reason.Reason) reason.Reason { return reason.CommandRefusal(r) }
`,
				wantReplacement: "deploy.commandReason",
			},
			{
				name: "package-level CommandRefusal function value",
				src: `package bypass
import "kedgr/internal/reason"
var promoted = reason.CommandRefusal
`,
				wantReplacement: "deploy.commandReason",
			},
			{
				name: "unauthorized jobs.Outcome.Refusal write",
				src: `package bypass
import (
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func bad() jobs.Outcome {
	return jobs.Outcome{Refusal: reason.Fixed(reason.CommandAppNotInManifest)}
}
`,
				wantReplacement: "deploy.commandRefusal",
			},
			{
				name: "unauthorized jobs.Outcome.Excerpt write",
				src: `package bypass
import (
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func bad(ex reason.CommandExcerpt) jobs.Outcome {
	var out jobs.Outcome
	out.Excerpt = ex
	return out
}
`,
				wantReplacement: "runImageCommand",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, files, info, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", tc.src)
				if err != nil {
					t.Fatalf("bypass fixture %q failed to type-check: %v", tc.name, err)
				}
				var findings []guardFinding
				refFound, _ := objectRefs(files, info, "kedgr/internal/bypass", targets, allowed, replacements)
				findings = append(findings, refFound...)
				findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", jobsOutcomeType, "Refusal", nil, "deploy.commandRefusal")...)
				findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", jobsOutcomeType, "Excerpt", nil, "deploy.Controller.runImageCommand, runComposeCommand, or backup.suppressCommandOutput")...)

				if len(findings) == 0 {
					t.Fatalf("guard missed evidence bypass %q", tc.name)
				}
				msg := findings[0].format(fset)
				if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, tc.wantReplacement) {
					t.Errorf("finding %q missing position or replacement %q", msg, tc.wantReplacement)
				}
			})
		}

		// Negative private-adapter bypass inside package deploy: calling captureCommandTail with err.Error() outside lastLines.
		t.Run("producer calls captureCommandTail with err.Error()", func(t *testing.T) {
			fset := token.NewFileSet()
			src := `package deploy
import "context"
func rogueCommandTail(c *Controller, ctx context.Context, err error) {
	_, _ = c.captureCommandTail(ctx, err.Error())
}
`
			file, err := parser.ParseFile(fset, "rogue.go", src, 0)
			if err != nil {
				t.Fatal(err)
			}
			// Check against a minimal type-checked deploy stub sharing the same method object check.
			stubSrc := `package deploy
import "context"
type Controller struct{}
func (c *Controller) captureCommandTail(context.Context, string) (string, int) { return "", 0 }
`
			stubFile, err := parser.ParseFile(fset, "stub.go", stubSrc, 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{
				Types:      map[ast.Expr]types.TypeAndValue{},
				Defs:       map[*ast.Ident]types.Object{},
				Uses:       map[*ast.Ident]types.Object{},
				Selections: map[*ast.SelectorExpr]*types.Selection{},
			}
			conf := types.Config{Importer: guardImporter(loaded)}
			pkg, err := conf.Check("kedgr/internal/deploy", fset, []*ast.File{stubFile, file}, info)
			if err != nil {
				t.Fatalf("typecheck private adapter fixture: %v", err)
			}
			stubCtrl := pkg.Scope().Lookup("Controller").Type()
			stubMethod, _, _ := types.LookupFieldOrMethod(types.NewPointer(stubCtrl), false, pkg, "captureCommandTail")
			findings, _ := objectRefs([]*ast.File{file}, info, "kedgr/internal/deploy",
				map[types.Object]string{stubMethod: "Controller.captureCommandTail"},
				map[string]map[string]bool{"Controller.captureCommandTail": {"kedgr/internal/deploy.Controller.lastLines": true}},
				map[string]string{"Controller.captureCommandTail": "deploy.Controller.lastLines"},
			)
			if len(findings) != 1 {
				t.Fatalf("expected 1 private-adapter finding, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "rogue.go:4:") || !strings.Contains(msg, "deploy.Controller.lastLines") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		// Negative CommandRefusal argument provenance fixtures: even inside commandReason,
		// passing anything other than jobs.Outcome.Refusal must fail the go/types argument guard.
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "commandReason passes arbitrary fixed reason",
				src: `package deploy
import "kedgr/internal/reason"
func commandReason() reason.Reason {
	return reason.CommandRefusal(reason.Fixed(reason.AdoptPublishedPorts))
}
`,
			},
			{
				name: "commandReason passes local variable instead of jobs.Outcome.Refusal",
				src: `package deploy
import (
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func commandReason(out jobs.Outcome) reason.Reason {
	r := out.Refusal
	return reason.CommandRefusal(r)
}
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, files, info, _, err := checkSourceFixture(t, loaded, "kedgr/internal/deploy", tc.src)
				if err != nil {
					t.Fatalf("typecheck %q: %v", tc.name, err)
				}
				findings := commandRefusalArgChecks(files, info, "kedgr/internal/deploy", cmdRefusalObj, jobsOutcomeType)
				if len(findings) != 1 {
					t.Fatalf("expected 1 CommandRefusal argument finding for %q, got %d", tc.name, len(findings))
				}
				msg := findings[0].format(fset)
				if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "jobs.Outcome.Refusal") {
					t.Errorf("unexpected finding %q", msg)
				}
			})
		}

		// Negative package-discovery fixture: an unauthorized CommandRefusal call in a package
		// outside any hand-written consumer list is caught by the module-wide scanner.
		t.Run("unlisted consumer package caught by module discovery", func(t *testing.T) {
			src := `package unlisted
import "kedgr/internal/reason"
func sneak(r reason.Reason) reason.Reason { return reason.CommandRefusal(r) }
`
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
			msgs, _ := scanEvidenceOwnership(extended)
			found := false
			for _, msg := range msgs {
				if strings.Contains(msg, "kedgr/internal/unlisted.sneak") && strings.Contains(msg, "deploy.commandReason") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("module-wide ownership scanner missed unlisted package reference; findings=%v", msgs)
			}
		})
	})
}
