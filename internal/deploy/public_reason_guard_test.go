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

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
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

// objectRefs finds every reference (call, function value, method value, method expression,
// variable reference, or aliased-import reference) to any object in targets outside its
// allowedOwners map.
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

func containsStringType(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if seen == nil {
		seen = map[types.Type]bool{}
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	switch u := t.(type) {
	case *types.Basic:
		return u.Kind() == types.String
	case *types.Named:
		return containsStringType(u.Underlying(), seen)
	case *types.Pointer:
		return containsStringType(u.Elem(), seen)
	case *types.Slice:
		return containsStringType(u.Elem(), seen)
	case *types.Array:
		return containsStringType(u.Elem(), seen)
	case *types.Map:
		return containsStringType(u.Key(), seen) || containsStringType(u.Elem(), seen)
	case *types.Chan:
		return containsStringType(u.Elem(), seen)
	case *types.Struct:
		for i := range u.NumFields() {
			if containsStringType(u.Field(i).Type(), seen) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func containsTargetType(t types.Type, targets []types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	for _, want := range targets {
		if types.Identical(t, want) {
			return true
		}
	}
	if seen == nil {
		seen = map[types.Type]bool{}
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	switch u := t.(type) {
	case *types.Pointer:
		return containsTargetType(u.Elem(), targets, seen)
	case *types.Slice:
		return containsTargetType(u.Elem(), targets, seen)
	case *types.Array:
		return containsTargetType(u.Elem(), targets, seen)
	case *types.Map:
		return containsTargetType(u.Key(), targets, seen) || containsTargetType(u.Elem(), targets, seen)
	case *types.Chan:
		return containsTargetType(u.Elem(), targets, seen)
	case *types.Struct:
		for i := range u.NumFields() {
			if containsTargetType(u.Field(i).Type(), targets, seen) {
				return true
			}
		}
		return false
	case *types.Signature:
		for i := range u.Results().Len() {
			if containsTargetType(u.Results().At(i).Type(), targets, seen) {
				return true
			}
		}
		return false
	default:
		return false
	}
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
		if requireStrict || containsStringType(f.Type(), nil) {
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
	wantSigs := []struct {
		name   string
		params []types.Type
		result types.Type
	}{
		{"failedAt", []types.Type{stepType, reasonType}, outcomeType},
		{"failedOutcomeAt", []types.Type{stepType, reasonType, outcomeType}, outcomeType},
		{"withEvidence", []types.Type{outcomeType, reasonType}, outcomeType},
		{"recoveryOutcome", []types.Type{reasonType, outcomeType}, outcomeType},
		{"interruptedOutcome", []types.Type{reasonType, outcomeType}, outcomeType},
	}
	for _, want := range wantSigs {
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
// defines deploy.PublicMessage (legacy_reason.go), except OperationMessages, and restricts
// all references to the frozen historical reader entry points.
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
		if id == nil || id.Name == "_" || id.Name == "OperationMessages" {
			return
		}
		obj := deployInfo.Defs[id]
		if obj == nil {
			return
		}
		label := "deploy." + id.Name
		targets[obj] = label
		switch id.Name {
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
	// Core and record constructors / accessors
	"Fixed":           true,
	"From":            true,
	"RecordOf":        true,
	"Record.Category": true,
	"Record.Reason":   true,
	"Restore":         true,

	// Core parameterised constructors
	"MissingSecret":         true,
	"ManagedCredential":     true,
	"RegistryPassword":      true,
	"RoleHealthcheck":       true,
	"AdoptionVolumeChange":  true,
	"RunTimeout":            true,
	"ManifestVersionTooOld": true,
	"SecretGuardAppState":   true,
	"SessionTerminalSize":   true,

	// Placement, server, naming, keep-version, and retained-volume constructors
	"ServerUnavailable":         true,
	"ServerRefused":             true,
	"ServerMismatch":            true,
	"ServerUnsupported":         true,
	"ServerUnregistered":        true,
	"ServerBehind":              true,
	"ServerArchUnknown":         true,
	"ServerArchMismatch":        true,
	"ServerNotJoined":           true,
	"ServerMissingLabel":        true,
	"ServerDuplicateLabel":      true,
	"NoMatchingServer":          true,
	"DataRequiresServer":        true,
	"DataMove":                  true,
	"UnlabelledVolume":          true,
	"DockerNameTaken":           true,
	"DockerNameTooLong":         true,
	"NetworkNameConflict":       true,
	"KeepNotDeployed":           true,
	"KeepChanged":               true,
	"StatefulStayCompose":       true,
	"StatefulKeepProject":       true,
	"RetainedVolumeUnreachable": true,
	"RetainedVolumeInUse":       true,

	// Compose and stateful constructors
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

	// Rollout constructors
	"RolloutGaveUp":               true,
	"RolloutReadinessUnavailable": true,
	"RolloutReadinessStatus":      true,
	"RolloutReadinessNoHTTP":      true,
	"WithStoppedFirst":            true,

	// Evidence and command excerpt constructors
	"CaptureTaskExcerpt":    true,
	"CaptureCommandExcerpt": true,
	"TaskOOM":               true,
	"TaskUnhealthy":         true,
	"TaskExit":              true,
	"TaskRejected":          true,
	"TaskDeadline":          true,
	"WithTaskAttempts":      true,
	"OneOffOOM":             true,
	"OneOffTimeout":         true,
	"OneOffExit":            true,
	"OneOffUncertain":       true,
	"BackupHookStage":       true,
	"CancelledBy":           true,
	"JoinEvidence":          true,
	"CommandExit":           true,
	"CommandTimeout":        true,
	"CommandRefusal":        true,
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
	for _, name := range reasonScope.Names() {
		obj := reasonScope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		switch o := obj.(type) {
		case *types.Func:
			sig := o.Type().(*types.Signature)
			checkParams(o, name, sig)
			if containsTargetType(sig, targetTypes, nil) {
				if !reviewedReasonConstructors[name] {
					findings = append(findings, guardFinding{
						pos:         o.Pos(),
						owner:       "kedgr/internal/reason." + name,
						message:     fmt.Sprintf("unreviewed exported constructor reason.%s (%s)", name, sig),
						replacement: "use an existing checked constructor or add a reviewed constructor to reviewedReasonConstructors",
					})
				} else {
					seenAllowed[name] = true
				}
			}
		case *types.Var:
			if containsTargetType(o.Type(), targetTypes, nil) {
				if !reviewedReasonConstructors[name] {
					findings = append(findings, guardFinding{
						pos:         o.Pos(),
						owner:       "kedgr/internal/reason." + name,
						message:     fmt.Sprintf("unreviewed exported variable reason.%s (%s)", name, o.Type()),
						replacement: "export only reviewed checked constructors in reviewedReasonConstructors",
					})
				} else {
					seenAllowed[name] = true
				}
			}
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
				if containsTargetType(sig, targetTypes, nil) {
					if !reviewedReasonConstructors[label] {
						findings = append(findings, guardFinding{
							pos:         m.Pos(),
							owner:       "kedgr/internal/reason." + label,
							message:     fmt.Sprintf("unreviewed exported method reason.%s (%s)", label, sig),
							replacement: "use an existing checked constructor or add a reviewed method to reviewedReasonConstructors",
						})
					} else {
						seenAllowed[label] = true
					}
				}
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

// constructorCalleeChecks verifies that every reference to a guarded constructor or adapter
// is an unparenthesized direct callee of a CallExpr. Value uses (bindings, arguments) and
// parenthesized callees fail everywhere, including inside approved owners.
func constructorCalleeChecks(files []*ast.File, info *types.Info, pkgPath string, targets map[types.Object]string) []guardFinding {
	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			directCalleePos := map[token.Pos]bool{}
			parenCalleePos := map[token.Pos]bool{}
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					directCalleePos[fn.Pos()] = true
				case *ast.SelectorExpr:
					directCalleePos[fn.Sel.Pos()] = true
				case *ast.ParenExpr:
					switch inner := unwrapParens(fn).(type) {
					case *ast.Ident:
						parenCalleePos[inner.Pos()] = true
					case *ast.SelectorExpr:
						parenCalleePos[inner.Sel.Pos()] = true
					}
				}
				return true
			})
			recorded := map[token.Pos]bool{}
			checkPos := func(pos token.Pos, label string) {
				if recorded[pos] || directCalleePos[pos] {
					return
				}
				recorded[pos] = true
				if parenCalleePos[pos] {
					findings = append(findings, guardFinding{
						pos:         pos,
						owner:       owner,
						message:     fmt.Sprintf("parenthesized callee hides guarded constructor %s", label),
						replacement: fmt.Sprintf("call %s(...) directly without parentheses", label),
					})
					return
				}
				findings = append(findings, guardFinding{
					pos:         pos,
					owner:       owner,
					message:     fmt.Sprintf("guarded constructor %s used as a value instead of a direct call", label),
					replacement: fmt.Sprintf("call %s(...) directly without binding or passing as a value", label),
				})
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					if obj := info.Uses[node]; obj != nil {
						if label, ok := targets[obj]; ok {
							checkPos(node.Pos(), label)
						}
					}
				case *ast.SelectorExpr:
					if sel := info.Selections[node]; sel != nil {
						if label, ok := targets[sel.Obj()]; ok {
							checkPos(node.Sel.Pos(), label)
						}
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

	resolvesTo := func(expr ast.Expr) bool {
		switch fn := unwrapParens(expr).(type) {
		case *ast.Ident:
			return info.Uses[fn] == cmdRefusalObj
		case *ast.SelectorExpr:
			return info.Uses[fn.Sel] == cmdRefusalObj
		default:
			return false
		}
	}
	identObj := func(expr ast.Expr) types.Object {
		id, ok := unwrapParens(expr).(*ast.Ident)
		if !ok {
			return nil
		}
		if obj := info.Uses[id]; obj != nil {
			return obj
		}
		return info.Defs[id]
	}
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
					if call, ok := n.(*ast.CallExpr); ok && resolvesTo(call.Fun) {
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

			// First pass: find errors.As(errParam, &cmdErr) targets and local out := f.Outcome aliases,
			// and invalidate any incoming error or outcome that is reassigned, mutated, or addressed.
			errorsAsAddrPos := map[token.Pos]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || !isErrorsAs(call.Fun) || len(call.Args) != 2 {
					return true
				}
				srcObj := identObj(call.Args[0])
				if !errorParams[srcObj] {
					return true
				}
				un, ok := unwrapParens(call.Args[1]).(*ast.UnaryExpr)
				if !ok || un.Op != token.AND {
					return true
				}
				dstObj := identObj(un.X)
				if dstObj != nil && types.Identical(dstObj.Type(), cmdErrPtrType) {
					incomingCmdErrs[dstObj] = true
					errorsAsAddrPos[un.Pos()] = true
				}
				return true
			})

			incomingOutcomes := map[types.Object]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i, lhs := range node.Lhs {
						if obj := identObj(lhs); obj != nil {
							if len(node.Lhs) == len(node.Rhs) {
								if sel, ok := unwrapParens(node.Rhs[i]).(*ast.SelectorExpr); ok && selectsFieldObj(sel, info, outcomeFieldObj) {
									if recvObj := identObj(sel.X); incomingCmdErrs[recvObj] {
										incomingOutcomes[obj] = true
										continue
									}
								}
							}
							delete(incomingCmdErrs, obj)
							delete(incomingOutcomes, obj)
							continue
						}
						if sel, ok := unwrapParens(lhs).(*ast.SelectorExpr); ok {
							if selectsFieldObj(sel, info, outcomeFieldObj) {
								delete(incomingCmdErrs, identObj(sel.X))
							}
							if selectsFieldObj(sel, info, refusalFieldObj) {
								if inner, ok := unwrapParens(sel.X).(*ast.SelectorExpr); ok && selectsFieldObj(inner, info, outcomeFieldObj) {
									delete(incomingCmdErrs, identObj(inner.X))
								} else {
									delete(incomingOutcomes, identObj(sel.X))
								}
							}
						}
					}
				case *ast.UnaryExpr:
					if node.Op != token.AND || errorsAsAddrPos[node.Pos()] {
						return true
					}
					if obj := identObj(node.X); obj != nil {
						delete(incomingCmdErrs, obj)
						delete(incomingOutcomes, obj)
					} else if sel, ok := unwrapParens(node.X).(*ast.SelectorExpr); ok {
						if selectsFieldObj(sel, info, outcomeFieldObj) {
							delete(incomingCmdErrs, identObj(sel.X))
						}
						if selectsFieldObj(sel, info, refusalFieldObj) {
							if inner, ok := unwrapParens(sel.X).(*ast.SelectorExpr); ok && selectsFieldObj(inner, info, outcomeFieldObj) {
								delete(incomingCmdErrs, identObj(inner.X))
							} else {
								delete(incomingOutcomes, identObj(sel.X))
							}
						}
					}
				}
				return true
			})

			// Second pass: verify every CommandRefusal call passes f.Outcome.Refusal from an unmodified incoming *backup.CommandError.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || !resolvesTo(call.Fun) {
					return true
				}
				valid := false
				if len(call.Args) == 1 {
					if argSel, ok := unwrapParens(call.Args[0]).(*ast.SelectorExpr); ok && selectsFieldObj(argSel, info, refusalFieldObj) {
						recv := unwrapParens(argSel.X)
						if outSel, ok := recv.(*ast.SelectorExpr); ok && selectsFieldObj(outSel, info, outcomeFieldObj) {
							if incomingCmdErrs[identObj(outSel.X)] {
								valid = true
							}
						} else if incomingOutcomes[identObj(recv)] {
							valid = true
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

// checkCaptureProvenance performs a local def-use check inside each approved capture owner:
//  1. Controller.captureCommandTail must pass a value derived from Controller.unboundedRedactor
//     to reason.CaptureCommandExcerpt.
//  2. taskExcerptCapturer.capture must pass a value produced by cap.redact(...) to
//     reason.CaptureTaskExcerpt.
//  3. Controller.newTaskExcerptCapturer and Controller.captureRollout must populate
//     taskExcerptCapturer.redact from Controller.unboundedRedactor or
//     newSecretMatcher(c.redactionValues(...)).redactAll.
func checkCaptureProvenance(files []*ast.File, info *types.Info, pkgPath string, captureCmdObj, captureTaskObj, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj types.Object, capturerType types.Type) []guardFinding {
	redactFieldObj := resolveStructFieldObj(capturerType, "redact")
	resolvesFunc := func(expr ast.Expr, target types.Object) bool {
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
	identObj := func(expr ast.Expr) types.Object {
		id, ok := unwrapParens(expr).(*ast.Ident)
		if !ok {
			return nil
		}
		if obj := info.Uses[id]; obj != nil {
			return obj
		}
		return info.Defs[id]
	}

	var findings []guardFinding
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			owner := declOwnerName(pkgPath, decl)
			switch owner {
			case "kedgr/internal/deploy.Controller.captureCommandTail":
				findings = append(findings, checkCommandTailProvenance(fn.Body, info, owner, captureCmdObj, unboundedRedactorObj, resolvesFunc, identObj)...)
			case "kedgr/internal/deploy.taskExcerptCapturer.capture":
				findings = append(findings, checkTaskCaptureProvenance(fn.Body, info, owner, captureTaskObj, redactFieldObj, resolvesFunc, identObj)...)
			case "kedgr/internal/deploy.Controller.newTaskExcerptCapturer", "kedgr/internal/deploy.Controller.captureRollout":
				findings = append(findings, checkCapturerInitProvenance(fn.Body, info, owner, capturerType, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj, resolvesFunc, identObj)...)
			}
		}
	}
	return findings
}

func checkCommandTailProvenance(body *ast.BlockStmt, info *types.Info, owner string, captureCmdObj, unboundedRedactorObj types.Object, resolvesFunc func(ast.Expr, types.Object) bool, identObj func(ast.Expr) types.Object) []guardFinding {
	redactors := map[types.Object]bool{}
	derived := map[types.Object]bool{}
	isDerivedExpr := func(expr ast.Expr) bool {
		expr = unwrapParens(expr)
		switch e := expr.(type) {
		case *ast.Ident:
			return derived[info.Uses[e]]
		case *ast.IndexExpr:
			if id, ok := unwrapParens(e.X).(*ast.Ident); ok {
				return derived[info.Uses[id]]
			}
		case *ast.SliceExpr:
			if id, ok := unwrapParens(e.X).(*ast.Ident); ok {
				return derived[info.Uses[id]]
			}
		case *ast.CallExpr:
			if id, ok := unwrapParens(e.Fun).(*ast.Ident); ok && redactors[info.Uses[id]] {
				return true
			}
			// Pure local string/line transforms applied to an already-derived variable.
			if len(e.Args) >= 1 {
				if argID, ok := unwrapParens(e.Args[0]).(*ast.Ident); ok && derived[info.Uses[argID]] {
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
		}
		return false
	}

	var findings []guardFinding
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 {
				if call, ok := unwrapParens(node.Rhs[0]).(*ast.CallExpr); ok && resolvesFunc(call.Fun, unboundedRedactorObj) {
					if obj := identObj(node.Lhs[0]); obj != nil {
						redactors[obj] = true
					}
					return true
				}
				if isDerivedExpr(node.Rhs[0]) {
					for _, lhs := range node.Lhs {
						if obj := identObj(lhs); obj != nil {
							derived[obj] = true
						}
					}
					return true
				}
			}
			for i, lhs := range node.Lhs {
				obj := identObj(lhs)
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
			if !resolvesFunc(node.Fun, captureCmdObj) {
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

func checkTaskCaptureProvenance(body *ast.BlockStmt, info *types.Info, owner string, captureTaskObj, redactFieldObj types.Object, resolvesFunc func(ast.Expr, types.Object) bool, identObj func(ast.Expr) types.Object) []guardFinding {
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
				obj := identObj(lhs)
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
			if !resolvesFunc(node.Fun, captureTaskObj) {
				return true
			}
			okArg := false
			if len(node.Args) == 1 {
				arg := unwrapParens(node.Args[0])
				if isRedactCall(arg) {
					okArg = true
				} else if id, ok := arg.(*ast.Ident); ok && derived[info.Uses[id]] {
					okArg = true
				}
			}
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

func checkCapturerInitProvenance(body *ast.BlockStmt, info *types.Info, owner string, capturerType types.Type, unboundedRedactorObj, redactionValuesObj, newSecretMatcherObj, redactAllObj types.Object, resolvesFunc func(ast.Expr, types.Object) bool, identObj func(ast.Expr) types.Object) []guardFinding {
	redactors := map[types.Object]bool{}
	secretSlices := map[types.Object]bool{}
	matchers := map[types.Object]bool{}
	var findings []guardFinding
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 {
				if call, ok := unwrapParens(node.Rhs[0]).(*ast.CallExpr); ok {
					switch {
					case resolvesFunc(call.Fun, unboundedRedactorObj):
						if obj := identObj(node.Lhs[0]); obj != nil {
							redactors[obj] = true
						}
					case resolvesFunc(call.Fun, redactionValuesObj):
						if obj := identObj(node.Lhs[0]); obj != nil {
							secretSlices[obj] = true
						}
					case resolvesFunc(call.Fun, newSecretMatcherObj) && len(call.Args) == 1:
						if argID, ok := unwrapParens(call.Args[0]).(*ast.Ident); ok && secretSlices[info.Uses[argID]] {
							if obj := identObj(node.Lhs[0]); obj != nil {
								matchers[obj] = true
							}
						}
					}
				}
			}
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
						replacement: "construct taskExcerptCapturer with keyed redact from unboundedRedactor or newSecretMatcher(redactionValues)",
					})
					return true
				}
				if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "redact" {
					redactVal = unwrapParens(kv.Value)
				}
			}
			if redactVal == nil {
				return true
			}
			approved := false
			switch rv := redactVal.(type) {
			case *ast.Ident:
				approved = redactors[info.Uses[rv]]
			case *ast.FuncLit:
				// Single-statement return calling matcher.redactAll(...) on an approved secretMatcher.
				if rv.Body != nil && len(rv.Body.List) == 1 {
					if ret, ok := rv.Body.List[0].(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
						if call, ok := unwrapParens(ret.Results[0]).(*ast.CallExpr); ok && resolvesFunc(call.Fun, redactAllObj) {
							if sel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr); ok {
								if recvID, ok := unwrapParens(sel.X).(*ast.Ident); ok && matchers[info.Uses[recvID]] {
									approved = true
								}
							}
						}
					}
				}
			}
			if !approved {
				findings = append(findings, guardFinding{
					pos:         redactVal.Pos(),
					owner:       owner,
					message:     "taskExcerptCapturer.redact is not acquired from Controller.unboundedRedactor or newSecretMatcher(Controller.redactionValues)",
					replacement: "acquire redaction through Controller.unboundedRedactor or newSecretMatcher(c.redactionValues(ctx))",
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
						if selectsFieldObj(lhs, info, excerptFieldObj) {
							if len(node.Lhs) != len(node.Rhs) || !isZeroValue(node.Rhs[i], excerptType) {
								findings = append(findings, guardFinding{
									pos:         lhs.Pos(),
									owner:       owner,
									message:     "suppressCommandOutput writes non-zero jobs.Outcome.Excerpt",
									replacement: "assign zero value reason.CommandExcerpt{} only",
								})
							}
						}
						if selectsFieldObj(lhs, info, refusalFieldObj) {
							if len(node.Lhs) != len(node.Rhs) || !isZeroValue(node.Rhs[i], reasonType) {
								findings = append(findings, guardFinding{
									pos:         lhs.Pos(),
									owner:       owner,
									message:     "suppressCommandOutput writes non-zero jobs.Outcome.Refusal",
									replacement: "assign zero value reason.Reason{} only (never derive Refusal from command output)",
								})
							}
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
// (any .Error() method, fmt.Sprint*, or fmt.Append*).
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
		"Sprint":   true,
		"Sprintf":  true,
		"Sprintln": true,
		"Append":   true,
		"Appendf":  true,
		"Appendln": true,
		"Fprint":   true,
		"Fprintf":  true,
		"Fprintln": true,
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
		if s == "" {
			return "", false
		}
		return s, true
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			owner := declOwnerName(pkgPath, decl)
			switch owner {
			case "kedgr/internal/deploy.Request.admissionKind":
				ast.Inspect(decl, func(n ast.Node) bool {
					ret, ok := n.(*ast.ReturnStmt)
					if !ok {
						return true
					}
					for _, r := range ret.Results {
						if s, ok := constString(r); ok {
							kinds[s] = true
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
						cc, ok := stmt.(*ast.CaseClause)
						if !ok {
							continue
						}
						for _, expr := range cc.List {
							if s, ok := constString(expr); ok {
								kinds[s] = true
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
	conf := types.Config{
		Importer: guardImporter(loaded),
	}
	pkg, err := conf.Check(pkgPath, fset, []*ast.File{file}, info)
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
			drop := false
			for _, target := range replaceDecls {
				if declMatchesTarget(pkgPath, d, target) {
					drop = true
					break
				}
			}
			if drop {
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
		approvedOutcomePublic := map[string]bool{
			"kedgr/internal/deploy.failedOutcomeAt":            true,
			"kedgr/internal/deploy.withEvidence":               true,
			"kedgr/internal/deploy.recoveryOutcome":            true,
			"kedgr/internal/deploy.interruptedOutcome":         true,
			"kedgr/internal/deploy.conclude":                   true,
			"kedgr/internal/deploy.Controller.ResolveRecovery": true,
		}
		approvedEventPublic := map[string]bool{
			"kedgr/internal/deploy.Controller.reportEnd": true,
		}
		for _, pkgPath := range slices.Sorted(maps.Keys(loaded)) {
			pkg := loaded[pkgPath]
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, outcomeType, "Public", approvedOutcomePublic, "failedAt, failedOutcomeAt, withEvidence, recoveryOutcome, or interruptedOutcome") {
				t.Error(f.format(pkg.Fset))
			}
			for _, f := range fieldWrites(pkg.Syntax, pkg.TypesInfo, pkgPath, eventType, "Public", approvedEventPublic, "Controller.reportEnd") {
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
				// Valid control: the same admitted operation succeeds with a typed explanation.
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
		checked := map[string]bool{
			"kedgr/internal/deploy.rolloutFallback":            true,
			"kedgr/internal/deploy.finalRolloutFailure.Reason": true,
		}
		for _, f := range rolloutErrorTextChecks(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, checked) {
			t.Error(f.format(deployPkg.Fset))
		}
	})
}

// TestPublicFailureGuardDetectsBypasses runs compiling structural bypass fixtures through the
// exact production rule evaluators (rules 1, 2, 3, 5, 9), plus compiler-contract assertions
// for impossible conversions where Go's type system already forbids the bypass.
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

	// Compiler-contract checks: verify exact Go type-checker rejection messages (not "any error")
	// for impossible conversions that the real API already makes uncompilable.
	for _, tc := range []struct {
		name        string
		src         string
		wantErrText string
	}{
		{
			name: "plain string",
			src: `package bypass
import "kedgr/internal/deploy"
func bad() deploy.Refusal { return "secret LATE_DB is not set" }
`,
			wantErrText: "cannot use",
		},
		{
			name: "named string",
			src: `package bypass
import "kedgr/internal/deploy"
type myRefusal string
func bad(s myRefusal) deploy.Refusal { return deploy.Refusal(s) }
`,
			wantErrText: "cannot convert",
		},
		{
			name: "helper returning a string",
			src: `package bypass
import "kedgr/internal/reason"
func helper() string { return "image pull failed" }
func bad() reason.Reason { return reason.Reason(helper()) }
`,
			wantErrText: "cannot convert",
		},
		{
			name: "err.Error() as reason",
			src: `package bypass
import "kedgr/internal/reason"
func bad(err error) reason.Reason { return err.Error() }
`,
			wantErrText: "cannot use",
		},
		{
			name: "deleted raw string fields on state.Outcome",
			src: `package bypass
import "kedgr/internal/state"
func bad() state.Outcome { return state.Outcome{State: "failed", Err: "image pull failed"} }
`,
			wantErrText: "unknown field Err in struct literal of type",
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
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings for Explanation and Note, got %d (%v)", len(findings), findings)
		}
		for _, f := range findings {
			msg := f.format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "Public reason.Record") {
				t.Errorf("unexpected finding %q", msg)
			}
		}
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
		if len(findings) != 2 {
			t.Fatalf("expected 2 signature findings (Refusal + failedAt), got %d", len(findings))
		}
		for _, f := range findings {
			msg := f.format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "reason.Reason") {
				t.Errorf("unexpected finding %q", msg)
			}
		}
	})

	// Rule 2 & 3 compiling bypass fixtures in external package (exact production evaluators).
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
			wantFindings:    2,
			wantReplacement: "failedAt",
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
			wantFindings:    2,
			wantReplacement: "failedAt",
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
			wantReplacement: "state.decodeOperationReason",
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

	// Rule 3 compiling bypasses inside real package deploy: direct recogniser, map, and legacySafeReason access.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "direct historical recogniser access",
			src: `package deploy
func sneakRecogniser(err error) bool { return secretMessage.MatchString(err.Error()) }
`,
		},
		{
			name: "direct historical vocabulary map access",
			src: `package deploy
func sneakMap(err error) bool { _, ok := legacySafeOperationErrors[err.Error()]; return ok }
`,
		},
		{
			name: "direct legacySafeReason call",
			src: `package deploy
func sneakSafeReason(err error) string { return legacySafeReason(err.Error()) }
`,
		},
	} {
		t.Run("guard/rule3_"+tc.name, func(t *testing.T) {
			fset, files, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, tc.src)
			targets, allowed, replacements, err := collectLegacyReasonRule(files, info, pkg.Scope(), reasonPkg.Types.Scope())
			if err != nil {
				t.Fatal(err)
			}
			findings, _ := objectRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", targets, allowed, replacements)
			if len(findings) != 1 {
				t.Fatalf("fixture %q: got %d findings, want 1", tc.name, len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "OperationMessages") {
				t.Errorf("unexpected finding %q", msg)
			}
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
		checked := map[string]bool{
			"kedgr/internal/deploy.rolloutFallback":            true,
			"kedgr/internal/deploy.finalRolloutFailure.Reason": true,
		}
		findings := rolloutErrorTextChecks(files, info, "kedgr/internal/deploy", checked)
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings (fmt.Sprint + helper Error()), got %d (%v)", len(findings), findings)
		}
		for _, f := range findings {
			msg := f.format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "errors.Is") {
				t.Errorf("unexpected finding %q", msg)
			}
		}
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
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding for finalRolloutFailure.err, got %d", len(findings))
		}
		msg := findings[0].format(fset)
		if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "finalFailureKind") {
			t.Errorf("unexpected finding %q", msg)
		}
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
	// Sanity-check that legacy_reason.go recognisers and maps were discovered dynamically.
	for _, mustDiscover := range []string{"deploy.secretMessage", "deploy.legacySafeOperationErrors", "deploy.legacySafeReason", "deploy.PublicMessage", "reason.Restore"} {
		found := false
		for _, label := range targets {
			if label == mustDiscover {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("collectLegacyReasonRule did not discover %s", mustDiscover)
		}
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

// TestPublicReasonConstructionIsClosed verifies rules 4 and 10.
// Rule 4 fixed-category privacy and stored-operation visibility are enforced in detail by
// TestFixedCategoryPrivacyMatchesLegacyOutwardProjection and
// TestStoredOperationCategoryVisibilityMatchesBaseRule in refusal_cutover_test.go.
func TestPublicReasonConstructionIsClosed(t *testing.T) {
	loaded := loadGuardPackages(t)
	reasonPkg := loaded["kedgr/internal/reason"]
	statePkg := loaded["kedgr/internal/state"]

	// Rule 4: allowlisted exported constructor surface in internal/reason.
	for _, f := range checkReasonExportedSurface(reasonPkg.Types.Scope()) {
		t.Error(f.format(reasonPkg.Fset))
	}

	// Rule 4: reject populated composite literals of Reason, Record, TaskExcerpt, or CommandExcerpt
	// outside internal/reason across the entire module.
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
		src := `package bypass
import "kedgr/internal/reason"
func bad(err error) reason.Reason {
	return reason.CommandExit(1, reason.Redact([]byte(err.Error()), nil))
}
`
		_, _, _, _, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", src)
		if err == nil || !strings.Contains(err.Error(), "undefined: reason.Redact") {
			t.Fatalf("reason.Redact fixture err = %v, want undefined: reason.Redact", err)
		}
	})

	// Compiling Rule 4 bypass fixtures: unreviewed function, exported func var, exported method,
	// and external populated composite literal.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "unreviewed func UnsafeReason(s string) Reason",
			src: `package reason
func UnsafeReason(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }
`,
		},
		{
			name: "unreviewed exported function-valued var",
			src: `package reason
var MakeUnsafe = func(s string) Reason { return Reason{code: OperationFailed, text: s, kind: actionable} }
`,
		},
		{
			name: "unreviewed exported method returning Reason",
			src: `package reason
func (c Code) UnsafeFrom(s string) Reason { return Reason{code: c, text: s, kind: actionable} }
`,
		},
	} {
		t.Run("bypass/"+tc.name, func(t *testing.T) {
			fset, _, _, _, pkg := checkPackageFixture(t, loaded, "kedgr/internal/reason", nil, tc.src)
			findings := checkReasonExportedSurface(pkg.Scope())
			if len(findings) != 1 {
				t.Fatalf("fixture %q: got %d findings, want 1", tc.name, len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "reviewedReasonConstructors") {
				t.Errorf("unexpected finding %q", msg)
			}
		})
	}

	t.Run("bypass/external populated composite literal of Reason", func(t *testing.T) {
		src := `package bypass
type FakeReason struct { Text string }
func makeLit() FakeReason { return FakeReason{Text: "raw"} }
`
		fset, files, info, pkg, err := checkSourceFixture(t, loaded, "kedgr/internal/bypass", src)
		if err != nil {
			t.Fatalf("typecheck: %v", err)
		}
		fakeType := pkg.Scope().Lookup("FakeReason").Type()
		findings := checkExternalReasonLiterals(files, info, "kedgr/internal/bypass", []types.Type{fakeType})
		if len(findings) != 1 {
			t.Fatalf("expected 1 composite-literal finding, got %d", len(findings))
		}
		msg := findings[0].format(fset)
		if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "internal/reason") {
			t.Errorf("unexpected finding %q", msg)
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
		"Controller.newTaskExcerptCapturer": {
			"kedgr/internal/deploy.Controller.captureTaskExcerpt": true,
		},
		"Controller.captureRole": {
			"kedgr/internal/deploy.Controller.captureRollout": true,
		},
		"Controller.captureCommandTail": {
			"kedgr/internal/deploy.Controller.lastLines": true,
		},
		"Controller.lastLines": {
			"kedgr/internal/deploy.Controller.jobOutput":         true,
			"kedgr/internal/deploy.Controller.runImageCommand":   true,
			"kedgr/internal/deploy.Controller.runComposeCommand": true,
		},
		"Controller.jobOutput": {
			"kedgr/internal/deploy.Controller.runImageCommand": true,
		},
		"deploy.commandRefusal": {
			"kedgr/internal/deploy.refusedRun":                   true,
			"kedgr/internal/deploy.Controller.RunCommand":        true,
			"kedgr/internal/deploy.Controller.runImageCommand":   true,
			"kedgr/internal/deploy.Controller.runComposeCommand": true,
		},
		"deploy.refusedRun": {
			"kedgr/internal/deploy.Controller.runImageCommand":   true,
			"kedgr/internal/deploy.Controller.runComposeCommand": true,
		},
		"deploy.commandReason": {
			"kedgr/internal/deploy.Controller.runRestoreCommand": true,
		},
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
	matcherPtr := types.NewPointer(deployPkg.Types.Scope().Lookup("secretMatcher").Type())
	jobsOutcomeType := jobsPkg.Types.Scope().Lookup("Outcome").Type()
	backupCmdErrType := backupPkg.Types.Scope().Lookup("CommandError").Type()
	excerptType := reasonPkg.Types.Scope().Lookup("CommandExcerpt").Type()
	reasonType := reasonPkg.Types.Scope().Lookup("Reason").Type()

	lookupMethod := func(typ types.Type, pkg *types.Package, name string) types.Object {
		obj, _, _ := types.LookupFieldOrMethod(typ, false, pkg, name)
		if obj == nil {
			t.Fatalf("method %s not found on %s", name, typ)
		}
		return obj
	}

	captureTaskObj := reasonPkg.Types.Scope().Lookup("CaptureTaskExcerpt")
	captureCmdObj := reasonPkg.Types.Scope().Lookup("CaptureCommandExcerpt")
	cmdRefusalObj := reasonPkg.Types.Scope().Lookup("CommandRefusal")
	privateTaskAdapter := lookupMethod(ctrlPtr, deployPkg.Types, "captureTaskExcerpt")
	privateCmdAdapter := lookupMethod(ctrlPtr, deployPkg.Types, "captureCommandTail")
	unboundedRedactorMethod := lookupMethod(ctrlPtr, deployPkg.Types, "unboundedRedactor")
	redactionValuesMethod := lookupMethod(ctrlPtr, deployPkg.Types, "redactionValues")
	newSecretMatcherObj := deployPkg.Types.Scope().Lookup("newSecretMatcher")
	redactAllMethod := lookupMethod(matcherPtr, deployPkg.Types, "redactAll")

	targets, allowed, replacements := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), deployPkg.Types.Scope(), deployPkg.Types)

	// Rule 6: object-reference ownership across every discovered production package in module kedgr/...
	// (excluding tests and third_party), including non-internal packages such as kedgr/cmd/kedgr.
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
			findings, s := objectRefs(pkg.Syntax, pkg.TypesInfo, pkgPath, targets, allowed, replacements)
			for _, f := range findings {
				msgs = append(msgs, f.format(pkg.Fset))
			}
			for _, f := range constructorCalleeChecks(pkg.Syntax, pkg.TypesInfo, pkgPath, targets) {
				msgs = append(msgs, f.format(pkg.Fset))
			}
			for _, f := range commandRefusalArgChecks(pkg.Syntax, pkg.TypesInfo, pkgPath, cmdRefusalObj, jobsOutcomeType, backupCmdErrType) {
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

		approvedCapturerCreators := map[string]bool{
			"kedgr/internal/deploy.Controller.newTaskExcerptCapturer": true,
			"kedgr/internal/deploy.Controller.captureRollout":         true,
		}
		for _, field := range []string{"redact", "redactable"} {
			for _, f := range fieldWrites(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, capturerType, field, approvedCapturerCreators, "Controller.newTaskExcerptCapturer or Controller.captureRollout") {
				t.Error(f.format(deployPkg.Fset))
			}
		}
		for _, f := range checkCaptureProvenance(deployPkg.Syntax, deployPkg.TypesInfo, deployPkg.PkgPath, captureCmdObj, captureTaskObj, unboundedRedactorMethod, redactionValuesMethod, newSecretMatcherObj, redactAllMethod, capturerType) {
			t.Error(f.format(deployPkg.Fset))
		}
	})

	// Rule 8: jobs.Outcome.Refusal is only written by commandRefusal (or zeroed in suppressCommandOutput);
	// jobs.Outcome.Excerpt is only written by reviewed command runners or zeroed by backup.suppressCommandOutput.
	t.Run("rule 8 jobs.Outcome Refusal and Excerpt ownership", func(t *testing.T) {
		approvedRefusal := map[string]bool{
			"kedgr/internal/deploy.commandRefusal":        true,
			"kedgr/internal/backup.suppressCommandOutput": true,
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
			for _, f := range checkSuppressCommandOutput(pkg.Syntax, pkg.TypesInfo, pkgPath, jobsOutcomeType, excerptType, reasonType) {
				t.Error(f.format(pkg.Fset))
			}
		}
	})

	// Negative evidence fixtures: compiling bypasses must fail the production evaluators with
	// exact file:line position and allowed replacement.
	t.Run("negative evidence bypass fixtures", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			src             string
			wantReplacement string
		}{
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
				wantReplacement: "deploy.commandRefusal",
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
				wantReplacement: "deploy.commandRefusal",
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

		// Real-package deploy fixtures (real Controller, real signatures, zero stubs).
		t.Run("producer calls captureCommandTail with err.Error()", func(t *testing.T) {
			src := `package deploy
import (
	"context"
	"kedgr/internal/reason"
)
func rogueCommandTail(c *Controller, ctx context.Context, err error) (string, reason.CommandExcerpt) {
	return c.captureCommandTail(ctx, err.Error())
}
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, src)
			pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
			findings, _ := objectRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets, pkgAllowed, pkgRepl)
			if len(findings) != 1 {
				t.Fatalf("expected 1 private-adapter finding, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "deploy.Controller.lastLines") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		t.Run("producer calls lastLines with err.Error()", func(t *testing.T) {
			src := `package deploy
import (
	"context"
	"kedgr/internal/reason"
)
func rogueLastLines(c *Controller, ctx context.Context, err error) (string, reason.CommandExcerpt) {
	return c.lastLines(ctx, err.Error())
}
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, src)
			pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
			findings, _ := objectRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets, pkgAllowed, pkgRepl)
			if len(findings) != 1 {
				t.Fatalf("expected 1 lastLines finding, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "jobrun.go") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		t.Run("approved captureCommandTail passes unredacted tail to CaptureCommandExcerpt", func(t *testing.T) {
			src := `package deploy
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
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.Controller.captureCommandTail"}, src)
			pkgCtrlPtr := types.NewPointer(pkg.Scope().Lookup("Controller").Type())
			pkgCapturer := pkg.Scope().Lookup("taskExcerptCapturer").Type()
			pkgMatcherPtr := types.NewPointer(pkg.Scope().Lookup("secretMatcher").Type())
			findings := checkCaptureProvenance([]*ast.File{extra}, info, "kedgr/internal/deploy",
				captureCmdObj, captureTaskObj,
				lookupMethod(pkgCtrlPtr, pkg, "unboundedRedactor"),
				lookupMethod(pkgCtrlPtr, pkg, "redactionValues"),
				pkg.Scope().Lookup("newSecretMatcher"),
				lookupMethod(pkgMatcherPtr, pkg, "redactAll"),
				pkgCapturer,
			)
			if len(findings) != 1 {
				t.Fatalf("expected 1 provenance finding for unredacted tail, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "unboundedRedactor") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		t.Run("approved taskExcerptCapturer.capture passes unredacted raw to CaptureTaskExcerpt", func(t *testing.T) {
			src := `package deploy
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
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.taskExcerptCapturer.capture"}, src)
			pkgCtrlPtr := types.NewPointer(pkg.Scope().Lookup("Controller").Type())
			pkgCapturer := pkg.Scope().Lookup("taskExcerptCapturer").Type()
			pkgMatcherPtr := types.NewPointer(pkg.Scope().Lookup("secretMatcher").Type())
			findings := checkCaptureProvenance([]*ast.File{extra}, info, "kedgr/internal/deploy",
				captureCmdObj, captureTaskObj,
				lookupMethod(pkgCtrlPtr, pkg, "unboundedRedactor"),
				lookupMethod(pkgCtrlPtr, pkg, "redactionValues"),
				pkg.Scope().Lookup("newSecretMatcher"),
				lookupMethod(pkgMatcherPtr, pkg, "redactAll"),
				pkgCapturer,
			)
			if len(findings) != 1 {
				t.Fatalf("expected 1 provenance finding for unredacted task.Err, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "cap.redact") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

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
			approvedCreators := map[string]bool{
				"kedgr/internal/deploy.Controller.newTaskExcerptCapturer": true,
				"kedgr/internal/deploy.Controller.captureRollout":         true,
			}
			findings := fieldWrites([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgCapturer, "redact", approvedCreators, "Controller.newTaskExcerptCapturer or Controller.captureRollout")
			if len(findings) != 1 {
				t.Fatalf("expected 1 field-write finding for cap.redact swap, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "newTaskExcerptCapturer") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		t.Run("approved newTaskExcerptCapturer substitutes identity redactor", func(t *testing.T) {
			src := `package deploy
import "context"
func (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {
	return taskExcerptCapturer{redact: func(s string) string { return s }, redactable: true}
}
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.Controller.newTaskExcerptCapturer"}, src)
			pkgCtrlPtr := types.NewPointer(pkg.Scope().Lookup("Controller").Type())
			pkgCapturer := pkg.Scope().Lookup("taskExcerptCapturer").Type()
			pkgMatcherPtr := types.NewPointer(pkg.Scope().Lookup("secretMatcher").Type())
			findings := checkCaptureProvenance([]*ast.File{extra}, info, "kedgr/internal/deploy",
				captureCmdObj, captureTaskObj,
				lookupMethod(pkgCtrlPtr, pkg, "unboundedRedactor"),
				lookupMethod(pkgCtrlPtr, pkg, "redactionValues"),
				pkg.Scope().Lookup("newSecretMatcher"),
				lookupMethod(pkgMatcherPtr, pkg, "redactAll"),
				pkgCapturer,
			)
			if len(findings) != 1 {
				t.Fatalf("expected 1 provenance finding for identity redactor, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "unboundedRedactor") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		// Real-package backup fixtures for suppressCommandOutput (Rule 8 / F7).
		t.Run("suppressCommandOutput writes nonzero Excerpt", func(t *testing.T) {
			src := `package backup
import "kedgr/internal/jobs"
func suppressCommandOutput(out jobs.Outcome) jobs.Outcome {
	other := out
	out.Output = ""
	out.Excerpt = other.Excerpt
	return out
}
`
			fset, _, extra, info, _ := checkPackageFixture(t, loaded, "kedgr/internal/backup", []string{"kedgr/internal/backup.suppressCommandOutput"}, src)
			findings := checkSuppressCommandOutput([]*ast.File{extra}, info, "kedgr/internal/backup", jobsOutcomeType, excerptType, reasonType)
			if len(findings) != 1 {
				t.Fatalf("expected 1 finding for nonzero Excerpt in suppressCommandOutput, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "reason.CommandExcerpt{}") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		t.Run("suppressCommandOutput assigns display-derived Refusal", func(t *testing.T) {
			src := `package backup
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
`
			fset, _, extra, info, _ := checkPackageFixture(t, loaded, "kedgr/internal/backup", []string{"kedgr/internal/backup.suppressCommandOutput"}, src)
			findings := checkSuppressCommandOutput([]*ast.File{extra}, info, "kedgr/internal/backup", jobsOutcomeType, excerptType, reasonType)
			if len(findings) != 1 {
				t.Fatalf("expected 1 finding for display-derived Refusal in suppressCommandOutput, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "reason.Reason{}") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		// Negative CommandRefusal argument provenance fixtures: even inside commandReason,
		// passing anything other than f.Outcome.Refusal from the incoming *backup.CommandError
		// must fail the go/types provenance guard.
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "commandReason passes arbitrary fixed reason",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/reason"
)
func commandReason(f *backup.CommandError) reason.Reason {
	return reason.CommandRefusal(reason.Fixed(reason.AdoptPublishedPorts))
}
`,
			},
			{
				name: "commandReason passes local variable instead of jobs.Outcome.Refusal",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/reason"
)
func commandReason(f *backup.CommandError) reason.Reason {
	r := f.Outcome.Refusal
	return reason.CommandRefusal(r)
}
`,
			},
			{
				name: "commandReason passes Refusal from locally built jobs.Outcome",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)
func commandReason(f *backup.CommandError) reason.Reason {
	var local jobs.Outcome
	return reason.CommandRefusal(local.Refusal)
}
`,
			},
			{
				name: "commandReason fabricates outcome via commandRefusal",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/reason"
)
func commandReason(f *backup.CommandError) reason.Reason {
	out := commandRefusal(f.Outcome, reason.Fixed(reason.AdoptPublishedPorts))
	return reason.CommandRefusal(out.Refusal)
}
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{"kedgr/internal/deploy.commandReason"}, tc.src)
				findings := commandRefusalArgChecks([]*ast.File{extra}, info, "kedgr/internal/deploy", cmdRefusalObj, jobsOutcomeType, backupCmdErrType)
				if len(findings) != 1 {
					t.Fatalf("expected 1 CommandRefusal provenance finding for %q, got %d", tc.name, len(findings))
				}
				msg := findings[0].format(fset)
				if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "f.Outcome.Refusal") {
					t.Errorf("unexpected finding %q", msg)
				}
				if tc.name == "commandReason fabricates outcome via commandRefusal" {
					pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
					ownerFound, _ := objectRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets, pkgAllowed, pkgRepl)
					if len(ownerFound) != 1 || !strings.Contains(ownerFound[0].format(fset), "deploy.commandRefusal") {
						t.Fatalf("expected writer-helper ownership guard to reject commandRefusal inside commandReason, got %v", ownerFound)
					}
				}
			})
		}

		// Negative R-741-s7b-F5 callee-only fixtures inside approved owners: value binding,
		// passing as an argument, and parenthesized callees must fail everywhere for every
		// guarded constructor.
		for _, tc := range []struct {
			name        string
			replaceDecl string
			src         string
			wantSubstr  string
		}{
			{
				name:        "commandReason binds reason.CommandRefusal to local var",
				replaceDecl: "kedgr/internal/deploy.commandReason",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/reason"
)
func commandReason(f *backup.CommandError) reason.Reason {
	promote := reason.CommandRefusal
	return promote(reason.Fixed(reason.AdoptPublishedPorts))
}
`,
				wantSubstr: "used as a value",
			},
			{
				name:        "commandReason passes reason.CommandRefusal as argument",
				replaceDecl: "kedgr/internal/deploy.commandReason",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/reason"
)
func applyReason(fn func(reason.Reason) reason.Reason, r reason.Reason) reason.Reason { return fn(r) }
func commandReason(f *backup.CommandError) reason.Reason {
	return applyReason(reason.CommandRefusal, reason.Fixed(reason.AdoptPublishedPorts))
}
`,
				wantSubstr: "used as a value",
			},
			{
				name:        "commandReason parenthesizes reason.CommandRefusal callee",
				replaceDecl: "kedgr/internal/deploy.commandReason",
				src: `package deploy
import (
	"kedgr/internal/backup"
	"kedgr/internal/reason"
)
func commandReason(f *backup.CommandError) reason.Reason {
	return (reason.CommandRefusal)(f.Outcome.Refusal)
}
`,
				wantSubstr: "parenthesized callee",
			},
			{
				name:        "captureCommandTail binds reason.CaptureCommandExcerpt to local var",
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
	fn := reason.CaptureCommandExcerpt
	return redact(tail), fn(tail)
}
`,
				wantSubstr: "used as a value",
			},
			{
				name:        "taskExcerptCapturer.capture parenthesizes reason.CaptureTaskExcerpt callee",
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
	return (reason.CaptureTaskExcerpt)(cap.redact(task.Err))
}
`,
				wantSubstr: "parenthesized callee",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", []string{tc.replaceDecl}, tc.src)
				pkgTargets, _, _ := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
				findings := constructorCalleeChecks([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets)
				if len(findings) != 1 {
					t.Fatalf("expected 1 callee finding for %q, got %d", tc.name, len(findings))
				}
				msg := findings[0].format(fset)
				if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, tc.wantSubstr) {
					t.Errorf("unexpected finding %q, want substring %q", msg, tc.wantSubstr)
				}
			})
		}

		// Negative R-741-s7b-F6 writer-helper fixture: unauthorized caller of refusedRun outside jobrun.go.
		t.Run("unauthorized caller of refusedRun outside command producers", func(t *testing.T) {
			src := `package deploy
import "kedgr/internal/jobs"
func rogueRefusedRun(err error) (jobs.Outcome, error) {
	return refusedRun(jobs.Outcome{}, err)
}
`
			fset, _, extra, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/deploy", nil, src)
			pkgTargets, pkgAllowed, pkgRepl := evidenceOwnershipSpec(t, reasonPkg.Types.Scope(), pkg.Scope(), pkg)
			findings, _ := objectRefs([]*ast.File{extra}, info, "kedgr/internal/deploy", pkgTargets, pkgAllowed, pkgRepl)
			if len(findings) != 1 {
				t.Fatalf("expected 1 writer-helper finding for refusedRun, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "jobrun.go") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

		// Negative R-741-s7b-F4 fixture: unauthorized CommandRefusal reference inside internal/reason itself.
		t.Run("internal/reason package unauthorized CommandRefusal call", func(t *testing.T) {
			src := `package reason
func sneakInReason(r Reason) Reason { return CommandRefusal(r) }
`
			fset, files, _, info, pkg := checkPackageFixture(t, loaded, "kedgr/internal/reason", nil, src)
			pkgTargets := map[types.Object]string{
				pkg.Scope().Lookup("CommandRefusal"): "reason.CommandRefusal",
			}
			findings, _ := objectRefs(files, info, "kedgr/internal/reason", pkgTargets, allowed, replacements)
			if len(findings) != 1 {
				t.Fatalf("expected 1 finding for unauthorized CommandRefusal inside internal/reason, got %d", len(findings))
			}
			msg := findings[0].format(fset)
			if !strings.Contains(msg, "fixture.go:") || !strings.Contains(msg, "deploy.commandReason") {
				t.Errorf("unexpected finding %q", msg)
			}
		})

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
