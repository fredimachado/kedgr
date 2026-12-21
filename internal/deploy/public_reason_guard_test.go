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
	message     string
	replacement string
}

func (f guardFinding) format(fset *token.FileSet) string {
	return fmt.Sprintf("%s (%s): %s; allowed replacement: %s", fset.Position(f.pos), f.owner, f.message, f.replacement)
}

type expectedFinding struct {
	posSubstr         string
	msgSubstr         string
	replacementSubstr string
}

// assertFindingsExact requires got to match want 1-to-1 on position, message, and replacement.
func assertFindingsExact(t *testing.T, fset *token.FileSet, label string, got []guardFinding, want []expectedFinding) {
	t.Helper()
	formatted := make([]string, len(got))
	for i, f := range got {
		formatted[i] = f.format(fset)
	}
	if len(got) != len(want) {
		t.Fatalf("%s: got %d findings (%v), want %d", label, len(got), formatted, len(want))
	}
	used := make([]bool, len(got))
	for _, w := range want {
		matched := false
		for i, msg := range formatted {
			if used[i] {
				continue
			}
			if (w.posSubstr == "" || strings.Contains(msg, w.posSubstr)) &&
				(w.msgSubstr == "" || strings.Contains(msg, w.msgSubstr)) &&
				(w.replacementSubstr == "" || strings.Contains(msg, w.replacementSubstr)) {
				used[i] = true
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("%s: missing expected finding {pos:%q msg:%q repl:%q} in %v", label, w.posSubstr, w.msgSubstr, w.replacementSubstr, formatted)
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
				message:     fmt.Sprintf("parenthesized callee hides guarded constructor %s", r.label),
				replacement: fmt.Sprintf("call %s(...) directly without parentheses", r.label),
			})
		default:
			findings = append(findings, guardFinding{
				pos:         r.pos,
				owner:       r.owner,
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
	var out []guardFinding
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
						if selectsFieldObj(lhs, info, targetObj) {
							out = append(out, guardFinding{
								pos:         lhs.Pos(),
								owner:       owner,
								message:     fmt.Sprintf("assignment writes %s.%s", structType, fieldName),
								replacement: replacement,
							})
						}
					}
				case *ast.UnaryExpr:
					if n.Op == token.AND && selectsFieldObj(n.X, info, targetObj) {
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

// checkStructAllowedFields validates a struct's fields against an explicit allowlist of
// permitted (fieldName -> exact type) entries. Any unapproved field whose type is or
// contains string (or any unapproved field at all when requireStrict is true) fails.
func checkStructAllowedFields(typ types.Type, structName string, allowed map[string]types.Type, requireStrict bool, replacement string) []guardFinding {
	st, ok := types.Unalias(typ).Underlying().(*types.Struct)
	if !ok {
		return []guardFinding{{
			owner:       structName,
			message:     fmt.Sprintf("%s is not a struct: %s", structName, typ),
			replacement: replacement,
		}}
	}
	var findings []guardFinding
	present := map[string]bool{}
	for i := range st.NumFields() {
		f := st.Field(i)
		present[f.Name()] = true
		if want, ok := allowed[f.Name()]; ok {
			if !types.Identical(f.Type(), want) {
				findings = append(findings, guardFinding{
					pos:         f.Pos(),
					owner:       structName,
					message:     fmt.Sprintf("%s.%s has type %s, want %s", structName, f.Name(), f.Type(), want),
					replacement: replacement,
				})
			}
			continue
		}
		if requireStrict || containsStringType(f.Type()) {
			findings = append(findings, guardFinding{
				pos:         f.Pos(),
				owner:       structName,
				message:     fmt.Sprintf("%s carries unapproved field %s (%s)", structName, f.Name(), f.Type()),
				replacement: replacement,
			})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(allowed)) {
		if !present[name] {
			findings = append(findings, guardFinding{
				owner:       structName,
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
			message:     fmt.Sprintf("deploy.Refusal must alias reason.Reason, got %v", refusalObj),
			replacement: "type Refusal = reason.Reason",
		})
	}
	stepObj := deployScope.Lookup("failureStep")
	if stepObj == nil {
		return append(findings, guardFinding{
			owner:       "kedgr/internal/deploy.failureStep",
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
		obj := deployScope.Lookup(want.name)
		if obj == nil {
			findings = append(findings, guardFinding{
				owner:       "kedgr/internal/deploy." + want.name,
				message:     fmt.Sprintf("deploy.%s not found", want.name),
				replacement: "typed reason.Reason failure constructor",
			})
			continue
		}
		sig, ok := obj.Type().(*types.Signature)
		if !ok || sig.Params().Len() != len(want.params) || sig.Results().Len() != 1 || !types.Identical(sig.Results().At(0).Type(), want.result) {
			findings = append(findings, guardFinding{
				pos:         obj.Pos(),
				owner:       "kedgr/internal/deploy." + want.name,
				message:     fmt.Sprintf("deploy.%s has signature %s", want.name, obj.Type()),
				replacement: "concrete reason.Reason parameter and state.Outcome result",
			})
			continue
		}
		for i, wantParam := range want.params {
			if !types.Identical(sig.Params().At(i).Type(), wantParam) {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/deploy." + want.name,
					message:     fmt.Sprintf("deploy.%s param %d has type %s, want %s", want.name, i, sig.Params().At(i).Type(), wantParam),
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
	targets := map[types.Object]string{
		restoreObj: "reason.Restore",
	}
	allowed := map[string]map[string]bool{
		"reason.Restore": {
			"kedgr/internal/state.decodeOperationReason": true,
		},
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
					message:     fmt.Sprintf("reason.%s.%s must not be exported", structName, f.Name()),
					replacement: "construct only through reviewed checked constructors",
				})
			}
		}
	}

	checkParams := func(obj types.Object, label string, sig *types.Signature) {
		for i := range sig.Params().Len() {
			pt := sig.Params().At(i).Type()
			if types.Identical(pt, errorType) && label != "From" {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/reason." + label,
					message:     fmt.Sprintf("reason.%s accepts general error", label),
					replacement: "only reason.From may accept error",
				})
			}
			if types.Identical(pt, byteSliceType) || types.Identical(pt, byteSliceSliceType) {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/reason." + label,
					message:     fmt.Sprintf("reason.%s accepts raw byte slice (%s)", label, pt),
					replacement: "keep redaction in internal/deploy",
				})
			}
			if _, isFunc := types.Unalias(pt).Underlying().(*types.Signature); isFunc {
				findings = append(findings, guardFinding{
					pos:         obj.Pos(),
					owner:       "kedgr/internal/reason." + label,
					message:     fmt.Sprintf("reason.%s accepts caller-supplied function (%s)", label, pt),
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
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i, lhs := range node.Lhs {
						if obj := identObject(info, lhs); obj != nil && len(node.Lhs) == len(node.Rhs) {
							if sel, ok := unwrapParens(node.Rhs[i]).(*ast.SelectorExpr); ok && selectsFieldObj(sel, info, outcomeFieldObj) && incomingCmdErrs[identObject(info, sel.X)] {
								incomingOutcomes[obj] = true
								continue
							}
						}
						invalidateTarget(lhs)
					}
				case *ast.UnaryExpr:
					if node.Op == token.AND && !errorsAsAddrPos[node.Pos()] {
						invalidateTarget(node.X)
					}
				}
				return true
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
				findings = append(findings, checkCommandTailProvenance(fn.Body, info, owner, captureCmdObj, unboundedRedactorObj)...)
			case owner == "kedgr/internal/deploy.taskExcerptCapturer.capture":
				findings = append(findings, checkTaskCaptureProvenance(fn.Body, info, owner, captureTaskObj, redactFieldObj)...)
			case approvedCapturerCreators[owner]:
				findings = append(findings, checkCapturerInitProvenance(fn.Body, info, owner, capturerType, redactFieldObj, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj)...)
			}
		}
	}
	return findings
}

func checkCommandTailProvenance(body *ast.BlockStmt, info *types.Info, owner string, captureCmdObj, unboundedRedactorObj types.Object) []guardFinding {
	redactors := map[types.Object]bool{}
	derived := map[types.Object]bool{}
	isDerivedExpr := func(expr ast.Expr) bool {
		switch e := unwrapParens(expr).(type) {
		case *ast.Ident:
			return derived[info.Uses[e]]
		case *ast.IndexExpr:
			return derived[identObject(info, e.X)]
		case *ast.SliceExpr:
			return derived[identObject(info, e.X)]
		case *ast.CallExpr:
			if redactors[identObject(info, e.Fun)] {
				return true
			}
			if len(e.Args) >= 1 && derived[identObject(info, e.Args[0])] {
				switch fn := unwrapParens(e.Fun).(type) {
				case *ast.SelectorExpr:
					if obj := info.Uses[fn.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "strings" {
						return true
					}
				case *ast.Ident:
					if fn.Name == "lastOutputLines" {
						return true
					}
				}
			}
		}
		return false
	}

	var findings []guardFinding
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 {
				if call, ok := unwrapParens(node.Rhs[0]).(*ast.CallExpr); ok && exprResolvesTo(info, call.Fun, unboundedRedactorObj) {
					if obj := identObject(info, node.Lhs[0]); obj != nil {
						redactors[obj] = true
					}
					return true
				}
				if isDerivedExpr(node.Rhs[0]) {
					for _, lhs := range node.Lhs {
						if obj := identObject(info, lhs); obj != nil {
							derived[obj] = true
						}
					}
					return true
				}
			}
			for i, lhs := range node.Lhs {
				obj := identObject(info, lhs)
				if obj == nil {
					continue
				}
				if i < len(node.Rhs) && isDerivedExpr(node.Rhs[i]) {
					derived[obj] = true
				} else {
					delete(derived, obj)
					delete(redactors, obj)
				}
			}
		case *ast.CallExpr:
			if !exprResolvesTo(info, node.Fun, captureCmdObj) {
				return true
			}
			if len(node.Args) != 1 || !isDerivedExpr(node.Args[0]) {
				findings = append(findings, guardFinding{
					pos:         node.Pos(),
					owner:       owner,
					message:     "reason.CaptureCommandExcerpt argument is not derived from Controller.unboundedRedactor output",
					replacement: "redact the tail with the Controller.unboundedRedactor function before calling reason.CaptureCommandExcerpt",
				})
			}
		}
		return true
	})
	return findings
}

func checkTaskCaptureProvenance(body *ast.BlockStmt, info *types.Info, owner string, captureTaskObj, redactFieldObj types.Object) []guardFinding {
	isRedactCall := func(expr ast.Expr) bool {
		call, ok := unwrapParens(expr).(*ast.CallExpr)
		return ok && selectsFieldObj(call.Fun, info, redactFieldObj)
	}
	derived := map[types.Object]bool{}
	var findings []guardFinding
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				obj := identObject(info, lhs)
				if obj == nil {
					continue
				}
				if i < len(node.Rhs) && isRedactCall(node.Rhs[i]) {
					derived[obj] = true
				} else {
					delete(derived, obj)
				}
			}
		case *ast.CallExpr:
			if !exprResolvesTo(info, node.Fun, captureTaskObj) {
				return true
			}
			okArg := len(node.Args) == 1 && (isRedactCall(node.Args[0]) || derived[identObject(info, node.Args[0])])
			if !okArg {
				findings = append(findings, guardFinding{
					pos:         node.Pos(),
					owner:       owner,
					message:     "reason.CaptureTaskExcerpt argument is not the result of cap.redact(...)",
					replacement: "pass cap.redact(raw) directly to reason.CaptureTaskExcerpt",
				})
			}
		}
		return true
	})
	return findings
}

// checkCapturerInitProvenance verifies that inside every approved capturer creator:
//   - tracked redactor, secret-slice, and matcher variables have exactly one unambiguous
//     write from the approved source (any unapproved or ambiguous reassignment invalidates them);
//   - every write to taskExcerptCapturer.redact — whether in a composite literal, a field
//     assignment, or an address-take — uses an approved redactor or matcher.redactAll closure.
func checkCapturerInitProvenance(body *ast.BlockStmt, info *types.Info, owner string, capturerType types.Type, redactFieldObj, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj types.Object) []guardFinding {
	writeCount := map[types.Object]int{}
	approvedRedactorWrites := map[types.Object]int{}
	approvedSecretWrites := map[types.Object]int{}
	approvedMatcherWrites := map[types.Object]int{}
	matcherSource := map[types.Object]types.Object{}
	unapprovedWrites := map[types.Object]int{}

	// Pass 1: record every write to local variables; any non-approved or repeated write invalidates provenance.
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				obj := identObject(info, lhs)
				if obj == nil {
					continue
				}
				writeCount[obj]++
				approved := false
				if len(node.Rhs) == 1 && i == 0 {
					if call, ok := unwrapParens(node.Rhs[0]).(*ast.CallExpr); ok {
						switch {
						case exprResolvesTo(info, call.Fun, unboundedRedactorObj):
							approvedRedactorWrites[obj]++
							approved = true
						case exprResolvesTo(info, call.Fun, redactionValuesObj):
							approvedSecretWrites[obj]++
							approved = true
						case exprResolvesTo(info, call.Fun, newSecretMatcherObj) && len(call.Args) == 1:
							if src := identObject(info, call.Args[0]); src != nil {
								approvedMatcherWrites[obj]++
								matcherSource[obj] = src
								approved = true
							}
						}
					}
				}
				if !approved {
					unapprovedWrites[obj]++
				}
			}
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				if obj := identObject(info, node.X); obj != nil {
					unapprovedWrites[obj]++
				}
			}
		}
		return true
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

	// Pass 2: enforce approved provenance on composite literals, field assignments, and address-takes.
	const repl = "acquire redaction through Controller.unboundedRedactor or newSecretMatcher(c.redactionValues(ctx)) without reassignment"
	var findings []guardFinding
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if !types.Identical(info.TypeOf(node), capturerType) || len(node.Elts) == 0 {
				return true
			}
			var redactVal ast.Expr
			for _, elem := range node.Elts {
				kv, ok := elem.(*ast.KeyValueExpr)
				if !ok {
					findings = append(findings, guardFinding{
						pos:         elem.Pos(),
						owner:       owner,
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
					message:     "taskExcerptCapturer.redact literal value is not an unambiguous approved redactor",
					replacement: repl,
				})
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				if !selectsFieldObj(lhs, info, redactFieldObj) {
					continue
				}
				if len(node.Lhs) != len(node.Rhs) || !isApprovedRedactExpr(node.Rhs[i]) {
					findings = append(findings, guardFinding{
						pos:         lhs.Pos(),
						owner:       owner,
						message:     "taskExcerptCapturer.redact field assignment is not an unambiguous approved redactor",
						replacement: repl,
					})
				}
			}
		case *ast.UnaryExpr:
			if node.Op == token.AND && selectsFieldObj(node.X, info, redactFieldObj) {
				findings = append(findings, guardFinding{
					pos:         node.Pos(),
					owner:       owner,
					message:     "address taken of taskExcerptCapturer.redact obscures provenance",
					replacement: repl,
				})
			}
		}
		return true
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
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i, lhs := range node.Lhs {
						if selectsFieldObj(lhs, info, excerptFieldObj) && (len(node.Lhs) != len(node.Rhs) || !isZeroValue(node.Rhs[i], excerptType)) {
							findings = append(findings, guardFinding{
								pos:         lhs.Pos(),
								owner:       owner,
								message:     "suppressCommandOutput writes non-zero jobs.Outcome.Excerpt",
								replacement: "assign zero value reason.CommandExcerpt{} only",
							})
						}
						if selectsFieldObj(lhs, info, refusalFieldObj) && (len(node.Lhs) != len(node.Rhs) || !isZeroValue(node.Rhs[i], reasonType)) {
							findings = append(findings, guardFinding{
								pos:         lhs.Pos(),
								owner:       owner,
								message:     "suppressCommandOutput writes non-zero jobs.Outcome.Refusal",
								replacement: "assign zero value reason.Reason{} only (never derive Refusal from command output)",
							})
						}
					}
				case *ast.CompositeLit:
					if !types.Identical(info.TypeOf(node), jobsOutcomeType) {
						break
					}
					for _, elem := range node.Elts {
						kv, ok := elem.(*ast.KeyValueExpr)
						if !ok {
							findings = append(findings, guardFinding{
								pos:         elem.Pos(),
								owner:       owner,
								message:     "unkeyed jobs.Outcome literal in suppressCommandOutput",
								replacement: "assign zero value reason.CommandExcerpt{} only",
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
								message:     "suppressCommandOutput writes non-zero jobs.Outcome.Excerpt",
								replacement: "assign zero value reason.CommandExcerpt{} only",
							})
						}
						if key.Name == "Refusal" && !isZeroValue(kv.Value, reasonType) {
							findings = append(findings, guardFinding{
								pos:         kv.Value.Pos(),
								owner:       owner,
								message:     "suppressCommandOutput writes non-zero jobs.Outcome.Refusal",
								replacement: "assign zero value reason.Reason{} only (never derive Refusal from command output)",
							})
						}
					}
				case *ast.UnaryExpr:
					if node.Op == token.AND && (selectsFieldObj(node.X, info, excerptFieldObj) || selectsFieldObj(node.X, info, refusalFieldObj)) {
						findings = append(findings, guardFinding{
							pos:         node.Pos(),
							owner:       owner,
							message:     "suppressCommandOutput takes address of jobs.Outcome.Excerpt or Refusal",
							replacement: "assign zero value reason.CommandExcerpt{} only",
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

	// Rule 1: concrete reason.Reason parameters and explicit field allowlists on state/event payloads.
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

	// Rule 2: only approved transitions write Outcome.State="failed", Outcome.Public, or OperationEvent.Public
	// across the entire module kedgr/... (excluding tests and third_party).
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

	// Rule 5: derive all operation kinds from production dispatch/admission, cross-check against
	// TestFailedOperationKindHasReason, verify the exact missing-explanation error, and verify
	// a valid failed control for each kind.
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

	// Rule 9: finalRolloutFailure allows only {kind finalFailureKind}, and rollout classification
	// functions (plus any package-local helpers they call) never stringify errors.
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
// exact production rule evaluators (rules 1, 2, 3, 5, 9), asserting the complete finding set
// (position, message, and replacement) for every fixture, plus supplementary compiler-contract
// checks with exact conversion errors for impossible conversions.
func TestPublicFailureGuardDetectsBypasses(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]
	deployPkg := loaded["kedgr/internal/deploy"]

	outcomeType := statePkg.Types.Scope().Lookup("Outcome").Type()
	reasonType := reasonPkg.Types.Scope().Lookup("Reason").Type()
	legacyTargets, _, legacyReplacements, err := collectLegacyReasonRule(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.Types.Scope(), reasonPkg.Types.Scope())
	if err != nil {
		t.Fatal(err)
	}

	// Supplementary compiler-contract checks with exact conversion error strings.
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

	// Rule 1 compiling structural mutations through production evaluators.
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
			{posSubstr: "fixture.go:15:", msgSubstr: "Explanation (string)", replacementSubstr: "Public reason.Record"},
			{posSubstr: "fixture.go:16:", msgSubstr: "Note (kedgr/internal/state.freeText)", replacementSubstr: "Public reason.Record"},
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
			{posSubstr: "fixture.go:7:", msgSubstr: "deploy.Refusal must alias reason.Reason", replacementSubstr: "type Refusal = reason.Reason"},
			{posSubstr: "fixture.go:8:", msgSubstr: "deploy.failedAt param 1 has type string", replacementSubstr: "concrete reason.Reason parameter"},
		})
	})

	// Rule 2 & 3 compiling bypass fixtures in external package (exact production evaluators, full finding-set assertions).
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
				{posSubstr: "fixture.go:9:", msgSubstr: "direct failed state write", replacementSubstr: "failedAt or failedOutcomeAt"},
				{posSubstr: "fixture.go:10:", msgSubstr: "assignment writes", replacementSubstr: "failedAt, failedOutcomeAt"},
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
				{posSubstr: "fixture.go:8:", msgSubstr: "direct failed state write", replacementSubstr: "failedAt or failedOutcomeAt"},
				{posSubstr: "fixture.go:9:", msgSubstr: "assignment writes", replacementSubstr: "failedAt, failedOutcomeAt"},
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
				{posSubstr: "fixture.go:9:", msgSubstr: "direct failed state write", replacementSubstr: "failedAt or failedOutcomeAt"},
				{posSubstr: "fixture.go:10:", msgSubstr: "assignment writes", replacementSubstr: "failedAt, failedOutcomeAt"},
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
				{posSubstr: "fixture.go:7:", msgSubstr: "address taken of", replacementSubstr: "failedAt, failedOutcomeAt"},
			},
		},
		{
			name: "bare failure literal",
			src: `package bypass
import "kedgr/internal/state"
func bad() state.Outcome { return state.Outcome{State: "failed"} }
`,
			want: []expectedFinding{
				{posSubstr: "fixture.go:3:", msgSubstr: "direct failed state write", replacementSubstr: "failedAt or failedOutcomeAt"},
			},
		},
		{
			name: "forbidden legacy PublicMessage call",
			src: `package bypass
import "kedgr/internal/deploy"
func bad(s string) bool { return deploy.PublicMessage(s) }
`,
			want: []expectedFinding{
				{posSubstr: "fixture.go:3:", msgSubstr: "deploy.PublicMessage", replacementSubstr: "typed reason.Reason constructors"},
			},
		},
		{
			name: "forbidden reason.Restore call",
			src: `package bypass
import "kedgr/internal/reason"
func bad() (reason.Record, error) {
	return reason.Restore(reason.OperationFailed, reason.DeployPlan, "operation failed", "deploy failed before the rollout: deployment plan", "")
}
`,
			want: []expectedFinding{
				{posSubstr: "fixture.go:4:", msgSubstr: "reason.Restore", replacementSubstr: "state.decodeOperationReason"},
			},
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
			want: []expectedFinding{
				{posSubstr: "fixture.go:7:", msgSubstr: "composite literal writes", replacementSubstr: "failedAt, failedOutcomeAt"},
			},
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
					message:     "direct failed state write",
					replacement: "failedAt or failedOutcomeAt",
				})
			}
			findings = append(findings, fieldWrites(files, info, "kedgr/internal/bypass", outcomeType, "Public", nil, "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome")...)
			legacyFound, _ := checkRefOwnership(walkTargetRefs(files, info, "kedgr/internal/bypass", legacyTargets), map[string]map[string]bool{}, legacyReplacements)
			findings = append(findings, legacyFound...)
			assertFindingsExact(t, fset, tc.name, findings, tc.want)
		})
	}

	// Rule 3 compiling bypasses inside real package deploy: direct recogniser, map, legacySafeReason,
	// and unauthorized OperationMessages access.
	for _, tc := range []struct {
		name string
		src  string
		want expectedFinding
	}{
		{
			name: "direct historical recogniser access",
			src:  "package deploy\nfunc sneakRecogniser(err error) bool { return secretMessage.MatchString(err.Error()) }\n",
			want: expectedFinding{posSubstr: "fixture.go:2:", msgSubstr: "deploy.secretMessage", replacementSubstr: "OperationMessages"},
		},
		{
			name: "direct historical vocabulary map access",
			src:  "package deploy\nfunc sneakMap(err error) bool { _, ok := legacySafeOperationErrors[err.Error()]; return ok }\n",
			want: expectedFinding{posSubstr: "fixture.go:2:", msgSubstr: "deploy.legacySafeOperationErrors", replacementSubstr: "OperationMessages"},
		},
		{
			name: "direct legacySafeReason call",
			src:  "package deploy\nfunc sneakSafeReason(err error) string { return legacySafeReason(err.Error()) }\n",
			want: expectedFinding{posSubstr: "fixture.go:2:", msgSubstr: "deploy.legacySafeReason", replacementSubstr: "OperationMessages"},
		},
		{
			name: "unauthorized OperationMessages call",
			src:  "package deploy\nimport \"kedgr/internal/state\"\nfunc sneakProject(err error) string { cat, _ := OperationMessages(state.Operation{Err: err.Error()}); return cat }\n",
			want: expectedFinding{posSubstr: "fixture.go:3:", msgSubstr: "deploy.OperationMessages", replacementSubstr: "OperationEvent.Messages or agent.operationMessages"},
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

	// Rule 9 compiling bypasses inside real package deploy: fmt.Sprint, helper calling cause.Error(),
	// and string/error-bearing finalRolloutFailure field.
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
			{posSubstr: "fixture.go:7:", msgSubstr: "fmt.Sprint", replacementSubstr: "errors.Is"},
			{posSubstr: "fixture.go:13:", msgSubstr: "Error() text", replacementSubstr: "errors.Is"},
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
		}, true, "closed finalFailureKind enum field only")
		assertFindingsExact(t, fset, "rule9_finalRolloutFailure", findings, []expectedFinding{
			{posSubstr: "fixture.go:5:", msgSubstr: "err (error)", replacementSubstr: "finalFailureKind"},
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

	// Compiling Rule 4 bypass fixtures: unreviewed function, named result wrapper,
	// exported func var, named function-valued export, and exported method.
	for _, tc := range []struct {
		name string
		src  string
		want expectedFinding
	}{
		{
			name: "unreviewed func UnsafeReason(s string) Reason",
			src:  "package reason\nfunc UnsafeReason(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }\n",
			want: expectedFinding{posSubstr: "fixture.go:2:", msgSubstr: "reason.UnsafeReason", replacementSubstr: "reviewedReasonConstructors"},
		},
		{
			name: "unreviewed named result wrapper FailureResult",
			src: `package reason
type FailureResult struct { Explanation Reason }
func FailureFromText(s string) FailureResult {
	return FailureResult{Explanation: Reason{code: OperationFailed, text: s, kind: actionable}}
}
`,
			want: expectedFinding{posSubstr: "fixture.go:3:", msgSubstr: "reason.FailureFromText", replacementSubstr: "reviewedReasonConstructors"},
		},
		{
			name: "unreviewed exported function-valued var",
			src:  "package reason\nvar MakeUnsafe = func(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }\n",
			want: expectedFinding{posSubstr: "fixture.go:2:", msgSubstr: "reason.MakeUnsafe", replacementSubstr: "reviewedReasonConstructors"},
		},
		{
			name: "unreviewed named function-valued export",
			src: `package reason
type ReasonFactory func(string) Reason
var ExportedFactory ReasonFactory = func(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }
`,
			want: expectedFinding{posSubstr: "fixture.go:3:", msgSubstr: "reason.ExportedFactory", replacementSubstr: "reviewedReasonConstructors"},
		},
		{
			name: "unreviewed exported method returning Reason",
			src:  "package reason\nfunc (c Code) UnsafeFrom(s string) Reason { return Reason{code: c, text: s, kind: actionable} }\n",
			want: expectedFinding{posSubstr: "fixture.go:2:", msgSubstr: "reason.Code.UnsafeFrom", replacementSubstr: "reviewedReasonConstructors"},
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
		findings := checkExternalReasonLiterals(files, info, "kedgr/internal/bypass", []types.Type{pkg.Scope().Lookup("FakeReason").Type()})
		assertFindingsExact(t, fset, "external_literal", findings, []expectedFinding{
			{posSubstr: "fixture.go:3:", msgSubstr: "populated composite literal", replacementSubstr: "internal/reason"},
		})
	})

	// Rule 10: persisted reason_meta struct carries only version, category_code, reason_code and optional advice.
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
	scanEvidenceOwnership := func(pkgs map[string]*packages.Package) ([]string, map[string][]string) {
		var msgs []string
		seen := map[string][]string{}
		for _, pkgPath := range slices.Sorted(maps.Keys(pkgs)) {
			pkg := pkgs[pkgPath]
			refs := walkTargetRefs(pkg.Syntax, pkg.TypesInfo, pkgPath, targets)
			findings, s := checkRefOwnership(refs, allowed, replacements)
			findings = append(findings, checkRefCallForm(refs)...)
			findings = append(findings, commandRefusalArgChecks(pkg.Syntax, pkg.TypesInfo, pkgPath, cmdRefusalObj, jobsOutcomeType, backupCmdErrType)...)
			for _, f := range findings {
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
	for _, mustHave := range []string{"reason.CaptureTaskExcerpt", "reason.CaptureCommandExcerpt", "reason.CommandRefusal", "taskExcerptCapturer.capture", "Controller.captureCommandTail", "Controller.lastLines", "deploy.commandRefusal", "deploy.refusedRun", "deploy.commandReason"} {
		if len(seenAll[mustHave]) == 0 {
			t.Errorf("expected at least one reviewed production reference to %s", mustHave)
		}
	}

	// Rule 7: capture owners accept only task/tail inputs, protect BOTH capturer fields (redact and
	// redactable), and pass the approved redactor's output directly into the excerpt constructors.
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

	// Rule 8: jobs.Outcome.Refusal is only written by commandRefusal (or zeroed in suppressCommandOutput);
	// jobs.Outcome.Excerpt is only written by reviewed command runners or zeroed by backup.suppressCommandOutput.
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

	// Negative evidence fixtures: every fixture type-checks cleanly and asserts the complete finding set.
	t.Run("negative evidence bypass fixtures", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
			want []expectedFinding
		}{
			{
				name: "function value for CaptureCommandExcerpt",
				src:  "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad(s string) reason.CommandExcerpt {\n\tfn := reason.CaptureCommandExcerpt\n\treturn fn(s)\n}\n",
				want: []expectedFinding{
					{posSubstr: "fixture.go:4:", msgSubstr: "unauthorized reference of reason.CaptureCommandExcerpt", replacementSubstr: "deploy.Controller.captureCommandTail"},
					{posSubstr: "fixture.go:4:", msgSubstr: "used as a value", replacementSubstr: "call reason.CaptureCommandExcerpt(...) directly"},
				},
			},
			{
				name: "aliased import for CaptureTaskExcerpt",
				src:  "package bypass\nimport pub \"kedgr/internal/reason\"\nfunc bad(s string) pub.TaskExcerpt { return pub.CaptureTaskExcerpt(s) }\n",
				want: []expectedFinding{
					{posSubstr: "fixture.go:3:", msgSubstr: "unauthorized reference of reason.CaptureTaskExcerpt", replacementSubstr: "deploy.taskExcerptCapturer.capture"},
				},
			},
			{
				name: "unauthorized direct CommandRefusal call",
				src:  "package bypass\nimport \"kedgr/internal/reason\"\nfunc bad(r reason.Reason) reason.Reason { return reason.CommandRefusal(r) }\n",
				want: []expectedFinding{
					{posSubstr: "fixture.go:3:", msgSubstr: "unauthorized reference of reason.CommandRefusal", replacementSubstr: "deploy.commandReason"},
				},
			},
			{
				name: "package-level CommandRefusal function value",
				src:  "package bypass\nimport \"kedgr/internal/reason\"\nvar promoted = reason.CommandRefusal\n",
				want: []expectedFinding{
					{posSubstr: "fixture.go:3:", msgSubstr: "unauthorized reference of reason.CommandRefusal", replacementSubstr: "deploy.commandReason"},
					{posSubstr: "fixture.go:3:", msgSubstr: "used as a value", replacementSubstr: "call reason.CommandRefusal(...) directly"},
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
					{posSubstr: "fixture.go:9:", msgSubstr: "assignment writes kedgr/internal/jobs.Outcome.Refusal", replacementSubstr: "deploy.commandRefusal"},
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
					{posSubstr: "fixture.go:9:", msgSubstr: "assignment writes kedgr/internal/jobs.Outcome.Refusal", replacementSubstr: "deploy.commandRefusal"},
					{posSubstr: "fixture.go:10:", msgSubstr: "assignment writes kedgr/internal/jobs.Outcome.Excerpt", replacementSubstr: "runImageCommand"},
				},
			},
			{
				name: "pointer alias jobs.Outcome.Excerpt write",
				src: `package bypass
import (
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
type jobPtr = *jobs.Outcome
func bad(p jobPtr, ex reason.CommandExcerpt) { p.Excerpt = ex }
`,
				want: []expectedFinding{
					{posSubstr: "fixture.go:7:", msgSubstr: "assignment writes kedgr/internal/jobs.Outcome.Excerpt", replacementSubstr: "runImageCommand"},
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

		// Real-package deploy fixtures (real Controller, real signatures, zero stubs).
		for _, tc := range []struct {
			name string
			src  string
			want expectedFinding
		}{
			{
				name: "producer calls captureCommandTail with err.Error()",
				src:  "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc rogueCommandTail(c *Controller, ctx context.Context, err error) (string, reason.CommandExcerpt) {\n\treturn c.captureCommandTail(ctx, err.Error())\n}\n",
				want: expectedFinding{posSubstr: "fixture.go:7:", msgSubstr: "Controller.captureCommandTail", replacementSubstr: "deploy.Controller.lastLines"},
			},
			{
				name: "producer calls lastLines with err.Error()",
				src:  "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc rogueLastLines(c *Controller, ctx context.Context, err error) (string, reason.CommandExcerpt) {\n\treturn c.lastLines(ctx, err.Error())\n}\n",
				want: expectedFinding{posSubstr: "fixture.go:7:", msgSubstr: "Controller.lastLines", replacementSubstr: "jobrun.go"},
			},
			{
				name: "unauthorized caller of refusedRun outside command producers",
				src:  "package deploy\nimport \"kedgr/internal/jobs\"\nfunc rogueRefusedRun(err error) (jobs.Outcome, error) {\n\treturn refusedRun(jobs.Outcome{}, err)\n}\n",
				want: expectedFinding{posSubstr: "fixture.go:4:", msgSubstr: "deploy.refusedRun", replacementSubstr: "jobrun.go"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, tc.src)
				pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
				findings, _ := checkRefOwnership(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets), pkgAllowed, pkgRepl)
				assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
			})
		}

		// Provenance fixtures inside approved capture owners and approved capturer creators (F6 & F14).
		for _, tc := range []struct {
			name        string
			replaceDecl string
			src         string
			want        expectedFinding
		}{
			{
				name:        "approved captureCommandTail passes unredacted tail to CaptureCommandExcerpt",
				replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
				src: `package deploy
import (
	"context"
	"kedgr/internal/reason"
)
func (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {
	redact, ok := c.unboundedRedactor(ctx)
	if !ok {
		return "", reason.CommandExcerpt{}
	}
	return redact(tail), reason.CaptureCommandExcerpt(tail)
}
`,
				want: expectedFinding{posSubstr: "fixture.go:11:", msgSubstr: "unboundedRedactor", replacementSubstr: "unboundedRedactor"},
			},
			{
				name:        "approved taskExcerptCapturer.capture passes unredacted raw to CaptureTaskExcerpt",
				replaceDecl: "kedgr/internal/deploy.taskExcerptCapturer.capture",
				src: `package deploy
import (
	"kedgr/internal/engine"
	"kedgr/internal/reason"
)
func (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {
	if !cap.redactable || task.Err == "" {
		return reason.TaskExcerpt{}
	}
	return reason.CaptureTaskExcerpt(task.Err)
}
`,
				want: expectedFinding{posSubstr: "fixture.go:10:", msgSubstr: "cap.redact", replacementSubstr: "cap.redact"},
			},
			{
				name:        "approved newTaskExcerptCapturer substitutes identity redactor",
				replaceDecl: "kedgr/internal/deploy.Controller.newTaskExcerptCapturer",
				src: `package deploy
import "context"
func (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {
	return taskExcerptCapturer{redact: func(s string) string { return s }, redactable: true}
}
`,
				want: expectedFinding{posSubstr: "fixture.go:4:", msgSubstr: "not an unambiguous approved redactor", replacementSubstr: "unboundedRedactor"},
			},
			{
				name:        "approved newTaskExcerptCapturer reassigns redact to identity fallback",
				replaceDecl: "kedgr/internal/deploy.Controller.newTaskExcerptCapturer",
				src: `package deploy
import "context"
func (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {
	redact, ok := c.unboundedRedactor(ctx)
	if !ok {
		redact = func(s string) string { return s }
	}
	return taskExcerptCapturer{redact: redact, redactable: true}
}
`,
				want: expectedFinding{posSubstr: "fixture.go:8:", msgSubstr: "not an unambiguous approved redactor", replacementSubstr: "unboundedRedactor"},
			},
			{
				name:        "approved captureRollout assigns identity redactor to capturer.redact field",
				replaceDecl: "kedgr/internal/deploy.Controller.captureRollout",
				src: `package deploy
import "context"
func (c *Controller) captureRollout(ctx context.Context, opID string, work []roleWork) ([]rolloutDiagnostic, map[string]bool) {
	var capturer taskExcerptCapturer
	capturer.redact = func(s string) string { return s }
	capturer.redactable = true
	_ = capturer
	return nil, nil
}
`,
				want: expectedFinding{posSubstr: "fixture.go:5:", msgSubstr: "field assignment is not an unambiguous approved redactor", replacementSubstr: "unboundedRedactor"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{tc.replaceDecl}, tc.src)
				findings := runCaptureProvenanceForPkg(t, []*ast.File{extra}, info, pkg, reasonPkg.Types.Scope())
				assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
			})
		}

		t.Run("producer swaps taskExcerptCapturer.redact field", func(t *testing.T) {
			src := `package deploy
import (
	"context"
	"kedgr/internal/engine"
	"kedgr/internal/reason"
)
func rogueSwap(c *Controller, ctx context.Context, task engine.ServiceTask) reason.TaskExcerpt {
	cap := c.newTaskExcerptCapturer(ctx)
	cap.redact = func(s string) string { return s }
	return cap.capture(task)
}
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, src)
			pkgCapturer := pkg.Scope().Lookup("taskExcerptCapturer").Type()
			findings := fieldWrites([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgCapturer, "redact", approvedCapturerCreators, "Controller.newTaskExcerptCapturer or Controller.captureRollout")
			assertFindingsExact(t, fset, "rogueSwap", findings, []expectedFinding{
				{posSubstr: "fixture.go:9:", msgSubstr: "taskExcerptCapturer.redact", replacementSubstr: "newTaskExcerptCapturer"},
			})
		})

		// Real-package backup fixtures for suppressCommandOutput (Rule 8 / F7).
		for _, tc := range []struct {
			name string
			src  string
			want expectedFinding
		}{
			{
				name: "suppressCommandOutput writes nonzero Excerpt",
				src: `package backup
import "kedgr/internal/jobs"
func suppressCommandOutput(out jobs.Outcome) jobs.Outcome {
	other := out
	out.Output = ""
	out.Excerpt = other.Excerpt
	return out
}
`,
				want: expectedFinding{posSubstr: "fixture.go:6:", msgSubstr: "non-zero jobs.Outcome.Excerpt", replacementSubstr: "reason.CommandExcerpt{}"},
			},
			{
				name: "suppressCommandOutput assigns display-derived Refusal",
				src: `package backup
import (
	"strings"
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func suppressCommandOutput(out jobs.Outcome) jobs.Outcome {
	if strings.Contains(out.Output, "permission denied") {
		out.Refusal = reason.Fixed(reason.CommandAppNotInManifest)
	}
	out.Output = ""
	out.Excerpt = reason.CommandExcerpt{}
	return out
}
`,
				want: expectedFinding{posSubstr: "fixture.go:9:", msgSubstr: "non-zero jobs.Outcome.Refusal", replacementSubstr: "reason.Reason{}"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, _ := checkPackageFixture(t, loaded, "kedgr/internal/backup", []string{"kedgr/internal/backup.suppressCommandOutput"}, tc.src)
				findings := checkSuppressCommandOutput([]*ast.File{extra}, info, "kedgr/internal/backup", jobsOutcomeType, excerptType, reasonType)
				assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
			})
		}

		// Negative CommandRefusal argument provenance fixtures (R-741-s7b-F6).
		for _, tc := range []struct {
			name            string
			src             string
			wantOwnerReject bool
		}{
			{
				name: "commandReason passes arbitrary fixed reason",
				src:  "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\treturn reason.CommandRefusal(reason.Fixed(reason.AdoptPublishedPorts))\n}\n",
			},
			{
				name: "commandReason passes local variable instead of jobs.Outcome.Refusal",
				src:  "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tr := f.Outcome.Refusal\n\treturn reason.CommandRefusal(r)\n}\n",
			},
			{
				name: "commandReason passes Refusal from locally built jobs.Outcome",
				src:  "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/jobs\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tvar local jobs.Outcome\n\treturn reason.CommandRefusal(local.Refusal)\n}\n",
			},
			{
				name:            "commandReason fabricates outcome via commandRefusal",
				src:             "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\tout := commandRefusal(f.Outcome, reason.Fixed(reason.AdoptPublishedPorts))\n\treturn reason.CommandRefusal(out.Refusal)\n}\n",
				wantOwnerReject: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.commandReason"}, tc.src)
				findings := commandRefusalArgChecks([]*ast.File{extra}, info, "kedgr/internal/deploy", cmdRefusalObj, jobsOutcomeType, backupCmdErrType)
				assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{
					{posSubstr: "fixture.go:", msgSubstr: "incoming *backup.CommandError", replacementSubstr: "f.Outcome.Refusal"},
				})
				if tc.wantOwnerReject {
					pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
					ownerFound, _ := checkRefOwnership(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets), pkgAllowed, pkgRepl)
					assertFindingsExact(t, fset, tc.name+"/owner", ownerFound, []expectedFinding{
						{posSubstr: "fixture.go:7:", msgSubstr: "deploy.commandRefusal", replacementSubstr: "jobrun.go"},
					})
				}
			})
		}

		// Negative R-741-s7b-F5 callee-only fixtures inside approved owners.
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
				want:        expectedFinding{posSubstr: "fixture.go:7:", msgSubstr: "used as a value", replacementSubstr: "call reason.CommandRefusal(...) directly"},
			},
			{
				name:        "commandReason passes reason.CommandRefusal as argument",
				replaceDecl: "kedgr/internal/deploy.commandReason",
				src:         "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc applyReason(fn func(reason.Reason) reason.Reason, r reason.Reason) reason.Reason { return fn(r) }\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\treturn applyReason(reason.CommandRefusal, reason.Fixed(reason.AdoptPublishedPorts))\n}\n",
				want:        expectedFinding{posSubstr: "fixture.go:8:", msgSubstr: "used as a value", replacementSubstr: "call reason.CommandRefusal(...) directly"},
			},
			{
				name:        "commandReason parenthesizes reason.CommandRefusal callee",
				replaceDecl: "kedgr/internal/deploy.commandReason",
				src:         "package deploy\nimport (\n\t\"kedgr/internal/backup\"\n\t\"kedgr/internal/reason\"\n)\nfunc commandReason(f *backup.CommandError) reason.Reason {\n\treturn (reason.CommandRefusal)(f.Outcome.Refusal)\n}\n",
				want:        expectedFinding{posSubstr: "fixture.go:7:", msgSubstr: "parenthesized callee", replacementSubstr: "without parentheses"},
			},
			{
				name:        "captureCommandTail binds reason.CaptureCommandExcerpt to local var",
				replaceDecl: "kedgr/internal/deploy.Controller.captureCommandTail",
				src:         "package deploy\nimport (\n\t\"context\"\n\t\"kedgr/internal/reason\"\n)\nfunc (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {\n\tredact, ok := c.unboundedRedactor(ctx)\n\tif !ok {\n\t\treturn \"\", reason.CommandExcerpt{}\n\t}\n\tfn := reason.CaptureCommandExcerpt\n\treturn redact(tail), fn(tail)\n}\n",
				want:        expectedFinding{posSubstr: "fixture.go:11:", msgSubstr: "used as a value", replacementSubstr: "call reason.CaptureCommandExcerpt(...) directly"},
			},
			{
				name:        "taskExcerptCapturer.capture parenthesizes reason.CaptureTaskExcerpt callee",
				replaceDecl: "kedgr/internal/deploy.taskExcerptCapturer.capture",
				src:         "package deploy\nimport (\n\t\"kedgr/internal/engine\"\n\t\"kedgr/internal/reason\"\n)\nfunc (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {\n\tif !cap.redactable || task.Err == \"\" {\n\t\treturn reason.TaskExcerpt{}\n\t}\n\treturn (reason.CaptureTaskExcerpt)(cap.redact(task.Err))\n}\n",
				want:        expectedFinding{posSubstr: "fixture.go:10:", msgSubstr: "parenthesized callee", replacementSubstr: "without parentheses"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{tc.replaceDecl}, tc.src)
				pkgTargets, _, _ := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
				findings := checkRefCallForm(walkTargetRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets))
				assertFindingsExact(t, fset, tc.name, findings, []expectedFinding{tc.want})
			})
		}

		// Negative R-741-s7b-F4 fixtures: internal/reason itself and unlisted consumer package.
		t.Run("internal/reason package unauthorized CommandRefusal call", func(t *testing.T) {
			src := "package reason\nfunc sneakInReason(r Reason) Reason { return CommandRefusal(r) }\n"
			fset, files, _, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/reason", nil, src)
			pkgTargets := map[types.Object]string{pkg.Scope().Lookup("CommandRefusal"): "reason.CommandRefusal"}
			findings, _ := checkRefOwnership(walkTargetRefs(files, info, "kedgr/internal/reason", pkgTargets), allowed, replacements)
			assertFindingsExact(t, fset, "internal_reason_sneak", findings, []expectedFinding{
				{posSubstr: "fixture.go:2:", msgSubstr: "reason.CommandRefusal", replacementSubstr: "deploy.commandReason"},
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
			msgs, _ := scanEvidenceOwnership(extended)
			found := slices.ContainsFunc(msgs, func(msg string) bool {
				return strings.Contains(msg, "kedgr/internal/unlisted.sneak") && strings.Contains(msg, "deploy.commandReason")
			})
			if !found {
				t.Fatalf("module-wide ownership scanner missed unlisted package reference; findings=%v", msgs)
			}
		})
	})
}
