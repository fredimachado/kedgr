package deploy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"testing"
)

type convergenceUse struct {
	function string
	symbol   string
	position token.Pos
}

// pair is the identity both reviewed lists compare. A function alone would let
// a listed caller gain a second root or observer method unreviewed.
func (use convergenceUse) pair() string {
	return use.function + " -> " + use.symbol
}

// convergenceUses checks references, not calls: saving a method value or using a
// method expression must obey the same ownership as calling it directly.
func convergenceFacts(files []*ast.File, info *types.Info) ([]convergenceUse, []convergenceUse, []convergenceUse, []convergenceUse) {
	const deploy = "kedgr/internal/deploy"
	const engine = "kedgr/internal/engine"
	objects := map[string]types.Object{}
	nameOf := func(obj types.Object) string {
		if obj == nil || obj.Pkg() == nil {
			return ""
		}
		name := obj.Name()
		if fn, ok := obj.(*types.Func); ok {
			if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
				typ := recv.Type()
				if ptr, ok := typ.(*types.Pointer); ok {
					typ = ptr.Elem()
				}
				if named, ok := typ.(*types.Named); ok {
					name = named.Obj().Name() + "." + name
				}
			}
		}
		return obj.Pkg().Path() + "." + name
	}
	for _, obj := range info.Defs {
		if obj != nil && obj.Pkg() != nil && (obj.Parent() == obj.Pkg().Scope() || isConvergenceMethod(obj)) {
			objects[nameOf(obj)] = obj
		}
	}
	lookupType := func(path, name string) types.Type {
		if obj := objects[path+"."+name]; obj != nil {
			return obj.Type()
		}
		for _, obj := range info.Uses {
			if pkg, ok := obj.(*types.PkgName); ok && pkg.Imported().Path() == path {
				if found := pkg.Imported().Scope().Lookup(name); found != nil {
					return found.Type()
				}
			}
		}
		return nil
	}
	task := lookupType(engine, "ServiceTask")
	native := lookupType(engine, "UpdateStatus")
	evidence := lookupType(deploy, "taskEvidence")
	fields := map[types.Object]string{}
	for _, item := range []struct {
		typ   types.Type
		names []string
		kind  string
	}{
		{task, []string{"State", "DesiredState"}, engine + ".ServiceTask"},
		{native, []string{"State"}, engine + ".UpdateStatus"},
	} {
		if item.typ != nil {
			for _, name := range item.names {
				if field := resolveStructFieldObj(item.typ, name); field != nil {
					fields[field] = item.kind
				}
			}
		}
	}
	// Evidence is entirely task-derived. Snapshot service/nodes/start time are
	// inventory/spec/clock inputs; only tasks and facts carry raw task facts.
	if evidence != nil {
		if record, ok := evidence.Underlying().(*types.Struct); ok {
			for i := 0; i < record.NumFields(); i++ {
				fields[record.Field(i)] = deploy + ".taskEvidence"
			}
		}
	}
	if snapshot := lookupType(deploy, "rolloutSnapshot"); snapshot != nil {
		for _, name := range []string{"tasks", "facts"} {
			if field := resolveStructFieldObj(snapshot, name); field != nil {
				fields[field] = deploy + ".rolloutSnapshot"
			}
		}
	}

	taskMethods := map[types.Object]bool{}
	for _, typ := range []types.Type{lookupType(deploy, "healthReader"), lookupType(engine, "Cluster")} {
		if typ == nil {
			continue
		}
		if method, _, _ := types.LookupFieldOrMethod(typ, true, nil, "ServiceTasks"); method != nil {
			taskMethods[method] = true
		}
	}

	isTaskReader := func(selection *types.Selection) bool {
		obj := selection.Obj()
		if taskMethods[obj] {
			return true
		}
		if _, ok := selection.Recv().Underlying().(*types.Interface); ok && obj.Name() == "ServiceTasks" && task != nil {
			if sig, ok := obj.Type().(*types.Signature); ok && sig.Results().Len() > 0 {
				if result, ok := sig.Results().At(0).Type().(*types.Slice); ok && types.Identical(result.Elem(), task) {
					return true
				}
			}
		}
		return false
	}

	type edge struct {
		to       types.Object
		position token.Pos
	}
	decls := map[types.Object]*ast.FuncDecl{}
	var order []types.Object
	for _, file := range files {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				obj := info.Defs[fn.Name]
				if obj != nil && obj.Pkg().Path() == deploy && nameOf(obj) != deploy+".Controller.waitRemovedTasks" {
					decls[obj] = fn
					order = append(order, obj)
				}
			}
		}
	}
	// Class-hierarchy dispatch deliberately overapproximates interface calls.
	// Only named package types (and their pointers), never external bodies,
	// supply implementation edges. Origin keeps generic methods tied to decls.
	var concrete []types.Type
	for _, obj := range info.Defs {
		if tn, ok := obj.(*types.TypeName); ok && tn.Pkg() != nil && tn.Pkg().Path() == deploy && tn.Parent() == tn.Pkg().Scope() {
			if named, ok := types.Unalias(tn.Type()).(*types.Named); ok {
				if _, iface := named.Underlying().(*types.Interface); !iface {
					concrete = append(concrete, named, types.NewPointer(named))
				}
			}
		}
	}
	dispatch := func(sel *types.Selection) []types.Object {
		iface, ok := sel.Recv().Underlying().(*types.Interface)
		if !ok {
			return nil
		}
		method, ok := sel.Obj().(*types.Func)
		if !ok {
			return nil
		}
		seen := map[types.Object]bool{}
		var targets []types.Object
		for _, typ := range concrete {
			if types.Implements(typ, iface) {
				if member, _, _ := types.LookupFieldOrMethod(typ, false, method.Pkg(), method.Name()); member != nil {
					if fn, ok := member.(*types.Func); ok {
						origin := fn.Origin()
						if decls[origin] != nil && !seen[origin] {
							seen[origin] = true
							targets = append(targets, origin)
						}
					}
				}
			}
		}
		slices.SortFunc(targets, func(a, b types.Object) int { return strings.Compare(nameOf(a), nameOf(b)) })
		return targets
	}

	sinks := map[types.Object]bool{}
	for _, name := range []string{"rolloutWatch.Converge", "rolloutWatch.wait", "rolloutWatch.verify"} {
		if obj := objects[deploy+"."+name]; obj != nil {
			sinks[obj] = true
		}
	}
	graph := map[types.Object][]edge{}
	members := map[types.Object]convergenceUse{}
	directRoots := map[string]convergenceUse{}
	sinkCallers := map[string]convergenceUse{}
	var pacing []convergenceUse
	// Event pacing remains a separate invariant: it is not a task-fact read,
	// and pre-write/version and post-delete waits have distinct contracts.
	paceOwners := map[types.Object]bool{}
	for _, name := range []string{"rolloutWatch.wait", "rolloutWatch.verify", "inspectSettledUpdateTarget", "Controller.restoreBeforeSpec", "Controller.finishConnectorReplacement"} {
		if obj := objects[deploy+"."+name]; obj != nil {
			paceOwners[obj] = true
		}
	}
	for _, owner := range order {
		fn := decls[owner]
		root := func(n ast.Node, symbol string) {
			use := convergenceUse{nameOf(owner), symbol, n.Pos()}
			if _, seen := directRoots[use.pair()]; !seen {
				directRoots[use.pair()] = use
			}
			if _, ok := members[owner]; !ok {
				members[owner] = convergenceUse{nameOf(owner), symbol, n.Pos()}
			}
		}
		recordSink := func(target types.Object, position token.Pos) {
			if sinks[target] {
				use := convergenceUse{nameOf(owner), nameOf(target), position}
				sinkCallers[use.pair()] = use
			}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if selection := info.Selections[sel]; selection != nil {
					obj := selection.Obj()
					for _, target := range dispatch(selection) {
						graph[owner] = append(graph[owner], edge{target, sel.Pos()})
						recordSink(target, sel.Pos())
					}
					reader := isTaskReader(selection)
					if reader {
						root(sel, "ServiceTasks")
					}
					if kind := fields[obj]; kind != "" {
						root(sel, kind+"."+obj.Name())
					}
				}
			}
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			obj := info.Uses[id]
			if obj == nil {
				return true
			}
			if obj == objects[deploy+".TaskReady"] || obj == objects[deploy+".taskReady"] {
				root(id, obj.Name())
			}
			recordSink(obj, id.Pos())
			if decls[obj] != nil {
				graph[owner] = append(graph[owner], edge{obj, id.Pos()})
			}
			if obj == objects[deploy+".serviceEvents"] && !paceOwners[owner] {
				pacing = append(pacing, convergenceUse{nameOf(owner), "serviceEvents ownership", id.Pos()})
			}
			return true
		})
	}
	// Traverse references too, so saving a method for later cannot hide a path.
	// A callee sink cuts propagation, but its own body is analysed normally.
	for changed := true; changed; {
		changed = false
		for _, owner := range order {
			if _, ok := members[owner]; ok {
				continue
			}
			for _, edge := range graph[owner] {
				if sinks[edge.to] {
					continue
				}
				if child, ok := members[edge.to]; ok {
					members[owner] = convergenceUse{nameOf(owner), nameOf(edge.to) + " -> " + child.symbol, edge.position}
					changed = true
					break
				}
			}
		}
	}
	// A package alias is itself the finding. We do not follow function-typed
	// variables/parameters/fields as a points-to analysis.
	for _, file := range files {
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for index, name := range vs.Names {
					values := vs.Values
					if len(vs.Values) == len(vs.Names) {
						values = vs.Values[index : index+1]
					}
					var reason string
					for _, value := range values {
						ast.Inspect(value, func(n ast.Node) bool {
							if reason != "" {
								return false
							}
							if sel, ok := n.(*ast.SelectorExpr); ok {
								if selection := info.Selections[sel]; selection != nil {
									obj := selection.Obj()
									if isTaskReader(selection) {
										reason = "ServiceTasks initializer alias"
									}
									if kind := fields[obj]; kind != "" {
										reason = kind + "." + obj.Name() + " initializer alias"
									}
									for _, target := range dispatch(selection) {
										if member, ok := members[target]; ok {
											reason = member.function + " -> " + member.symbol + " initializer alias"
											break
										}
									}
								}
							}
							if id, ok := n.(*ast.Ident); ok {
								obj := info.Uses[id]
								if obj != nil {
									if obj == objects[deploy+".serviceEvents"] {
										reason = "serviceEvents initializer alias"
									}
									if obj == objects[deploy+".TaskReady"] || obj == objects[deploy+".taskReady"] {
										reason = obj.Name() + " initializer alias"
									}
									if member, ok := members[obj]; ok {
										reason = member.function + " -> " + member.symbol + " initializer alias"
									}
								}
							}
							return true
						})
					}
					if reason != "" {
						pacing = append(pacing, convergenceUse{nameOf(info.Defs[name]), reason, name.Pos()})
					}
				}
			}
		}
	}

	var result []convergenceUse
	for _, use := range members {
		result = append(result, use)
	}
	slices.SortFunc(result, func(a, b convergenceUse) int { return strings.Compare(a.function, b.function) })
	var direct, callers []convergenceUse
	for _, key := range slices.Sorted(maps.Keys(directRoots)) {
		direct = append(direct, directRoots[key])
	}
	for _, key := range slices.Sorted(maps.Keys(sinkCallers)) {
		callers = append(callers, sinkCallers[key])
	}
	return result, pacing, direct, callers
}

func convergenceMembers(files []*ast.File, info *types.Info) ([]convergenceUse, []convergenceUse) {
	members, other, _, _ := convergenceFacts(files, info)
	return members, other
}

// These exact ratchets protect changes inside already-reviewed R members and
// preserve the distinction between consuming an observation and driving it.
var reviewedDirectConvergenceRoots = []string{
	// Diagnostics.
	"kedgr/internal/deploy.Controller.captureRole -> ServiceTasks",
	"kedgr/internal/deploy.Controller.captureRole -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.Controller.captureRole -> taskReady",
	// Exec.
	"kedgr/internal/deploy.Controller.execTarget -> ServiceTasks",
	"kedgr/internal/deploy.Controller.execTarget -> kedgr/internal/engine.ServiceTask.DesiredState",
	"kedgr/internal/deploy.Controller.execTarget -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.Controller.execTarget -> taskReady",
	// Adoption planning.
	"kedgr/internal/deploy.Controller.planAdoption -> ServiceTasks",
	"kedgr/internal/deploy.Controller.planAdoption -> kedgr/internal/engine.ServiceTask.DesiredState",
	"kedgr/internal/deploy.Controller.planAdoption -> kedgr/internal/engine.ServiceTask.State",
	// Ingress status.
	"kedgr/internal/deploy.Controller.serviceReplicas -> ServiceTasks",
	// Observer internals.
	"kedgr/internal/deploy.TaskHealthOn -> kedgr/internal/engine.ServiceTask.DesiredState",
	"kedgr/internal/deploy.TaskHealthOn -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.TaskReady -> kedgr/internal/engine.ServiceTask.DesiredState",
	"kedgr/internal/deploy.TaskReady -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.assessRollout -> kedgr/internal/deploy.rolloutSnapshot.facts",
	"kedgr/internal/deploy.assessRollout -> kedgr/internal/deploy.taskEvidence.active",
	"kedgr/internal/deploy.assessRollout -> kedgr/internal/deploy.taskEvidence.next",
	"kedgr/internal/deploy.assessRollout -> kedgr/internal/deploy.taskEvidence.older",
	"kedgr/internal/deploy.assessRollout -> kedgr/internal/deploy.taskEvidence.presence",
	"kedgr/internal/deploy.assessRollout -> kedgr/internal/deploy.taskEvidence.ready",
	"kedgr/internal/deploy.classifyNative -> kedgr/internal/engine.UpdateStatus.State",
	"kedgr/internal/deploy.inspectTasks -> kedgr/internal/deploy.rolloutSnapshot.facts",
	"kedgr/internal/deploy.inspectTasks -> kedgr/internal/deploy.rolloutSnapshot.tasks",
	"kedgr/internal/deploy.inspectTasks -> kedgr/internal/deploy.taskEvidence.next",
	"kedgr/internal/deploy.inspectTasks -> kedgr/internal/deploy.taskEvidence.presence",
	"kedgr/internal/deploy.inspectTasks -> kedgr/internal/deploy.taskEvidence.ready",
	"kedgr/internal/deploy.inspectTasks -> kedgr/internal/deploy.taskEvidence.slots",
	"kedgr/internal/deploy.isActiveServiceTask -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.listedTasks -> kedgr/internal/deploy.taskEvidence.active",
	"kedgr/internal/deploy.listedTasks -> kedgr/internal/deploy.taskEvidence.failures",
	"kedgr/internal/deploy.listedTasks -> kedgr/internal/deploy.taskEvidence.older",
	"kedgr/internal/deploy.listedTasks -> kedgr/internal/deploy.taskEvidence.presence",
	"kedgr/internal/deploy.listedTasks -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.needsHealthProbe -> kedgr/internal/engine.ServiceTask.DesiredState",
	"kedgr/internal/deploy.needsHealthProbe -> kedgr/internal/engine.ServiceTask.State",
	"kedgr/internal/deploy.readRollout -> ServiceTasks",
	"kedgr/internal/deploy.readRollout -> kedgr/internal/deploy.rolloutSnapshot.facts",
	"kedgr/internal/deploy.readRollout -> kedgr/internal/deploy.rolloutSnapshot.tasks",
	"kedgr/internal/deploy.readyTaskSlots -> TaskReady",
	"kedgr/internal/deploy.rolloutWatch.Converge -> kedgr/internal/deploy.rolloutSnapshot.facts",
	"kedgr/internal/deploy.rolloutWatch.Converge -> kedgr/internal/deploy.rolloutSnapshot.tasks",
	"kedgr/internal/deploy.rolloutWatch.Converge -> kedgr/internal/deploy.taskEvidence.failures",
	"kedgr/internal/deploy.rolloutWatch.Converge -> kedgr/internal/deploy.taskEvidence.presence",
	"kedgr/internal/deploy.rolloutWatch.advance -> kedgr/internal/deploy.rolloutSnapshot.facts",
	"kedgr/internal/deploy.rolloutWatch.advance -> kedgr/internal/deploy.taskEvidence.ready",
	"kedgr/internal/deploy.rolloutWatch.observePause -> kedgr/internal/deploy.rolloutSnapshot.facts",
	"kedgr/internal/deploy.rolloutWatch.observePause -> kedgr/internal/deploy.taskEvidence.active",
	"kedgr/internal/deploy.rolloutWatch.observePause -> kedgr/internal/deploy.taskEvidence.older",
	"kedgr/internal/deploy.rolloutWatch.observePause -> kedgr/internal/deploy.taskEvidence.presence",
	"kedgr/internal/deploy.rolloutWatch.observePause -> kedgr/internal/deploy.taskEvidence.ready",
	"kedgr/internal/deploy.rolloutWatch.observePause -> kedgr/internal/deploy.taskEvidence.slots",
	"kedgr/internal/deploy.startFailed -> kedgr/internal/engine.ServiceTask.State",
	// Diagnostics.
	"kedgr/internal/deploy.taskExcerptCapturer.capture -> kedgr/internal/engine.ServiceTask.State",
	// Observer internals.
	"kedgr/internal/deploy.taskReady -> TaskReady",
}
var reviewedConvergenceSinkCallers = []string{
	// Direct observation consumers.
	"kedgr/internal/deploy.Controller.Wait -> kedgr/internal/deploy.rolloutWatch.wait",
	"kedgr/internal/deploy.Controller.imageWorkloads -> kedgr/internal/deploy.rolloutWatch.Converge",
	"kedgr/internal/deploy.Controller.planRoleWork -> kedgr/internal/deploy.rolloutWatch.Converge",
	"kedgr/internal/deploy.Controller.restoreUpdate -> kedgr/internal/deploy.rolloutWatch.wait",
	"kedgr/internal/deploy.Controller.rollRestartUnit -> kedgr/internal/deploy.rolloutWatch.wait",
	"kedgr/internal/deploy.Controller.verifyRollout -> kedgr/internal/deploy.rolloutWatch.verify",
	// Deploy drivers.
	"kedgr/internal/deploy.createRole -> kedgr/internal/deploy.rolloutWatch.wait",
	// Observer internals.
	"kedgr/internal/deploy.rolloutWatch.verify -> kedgr/internal/deploy.rolloutWatch.Converge",
	"kedgr/internal/deploy.rolloutWatch.wait -> kedgr/internal/deploy.rolloutWatch.Converge",
	// Deploy drivers.
	"kedgr/internal/deploy.updateRole -> kedgr/internal/deploy.rolloutWatch.wait",
}

func isConvergenceMethod(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	return ok && fn.Type().(*types.Signature).Recv() != nil
}

// reviewedConvergenceFunctions is an exact ratchet, not a set of permitted
// callees. Every newly introduced wrapper is derived before review comparison.
var reviewedConvergenceFunctions = []string{
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.Admit",
	// Handoff/workloads dispatch.
	"kedgr/internal/deploy.Controller.HandoffPull",
	"kedgr/internal/deploy.Controller.HandoffPurge",
	"kedgr/internal/deploy.Controller.HandoffStart",
	// Ingress status.
	"kedgr/internal/deploy.Controller.IngressStatus",
	// Exec.
	"kedgr/internal/deploy.Controller.OpenSession",
	// Handoff/workloads dispatch.
	"kedgr/internal/deploy.Controller.Park",
	// Adoption planning.
	"kedgr/internal/deploy.Controller.Plan",
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.Recover",
	// Diagnostics.
	"kedgr/internal/deploy.Controller.captureInterrupted",
	"kedgr/internal/deploy.Controller.captureRole",
	"kedgr/internal/deploy.Controller.captureRollout",
	"kedgr/internal/deploy.Controller.captureTaskExcerpt",
	"kedgr/internal/deploy.Controller.crossDeployBarrier",
	// Exec.
	"kedgr/internal/deploy.Controller.execTarget",
	"kedgr/internal/deploy.Controller.execute",
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.inspectOperation",
	// Exec.
	"kedgr/internal/deploy.Controller.openExecSession",
	// Adoption planning.
	"kedgr/internal/deploy.Controller.plan",
	"kedgr/internal/deploy.Controller.planAdoption",
	"kedgr/internal/deploy.Controller.planIngress",
	"kedgr/internal/deploy.Controller.planOperation",
	"kedgr/internal/deploy.Controller.planSchemaRevert",
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.prepareRestartUnit",
	// Diagnostics.
	"kedgr/internal/deploy.Controller.readyDeployRoles",
	"kedgr/internal/deploy.Controller.recordRolloutFailure",
	"kedgr/internal/deploy.Controller.rollDeployRoles",
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.rollRestartUnit",
	// Adoption planning.
	"kedgr/internal/deploy.Controller.runAdoption",
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.runDeploy",
	// Exec.
	"kedgr/internal/deploy.Controller.runExec",
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.runIngress",
	"kedgr/internal/deploy.Controller.runOperation",
	"kedgr/internal/deploy.Controller.runSchemaRevert",
	// Native pre-write.
	"kedgr/internal/deploy.Controller.scalePreflight",
	// Ingress status.
	"kedgr/internal/deploy.Controller.serviceReplicas",
	// Observer internals.
	"kedgr/internal/deploy.Controller.taskHealth",
	// Diagnostics.
	"kedgr/internal/deploy.Controller.unwindDeploy",
	"kedgr/internal/deploy.Controller.verifyDeployRoles",
	// Observer internals.
	"kedgr/internal/deploy.TaskHealthOn",
	"kedgr/internal/deploy.TaskReady",
	// Native pre-write.
	"kedgr/internal/deploy.applyIntent",
	"kedgr/internal/deploy.applyUpdateIntent",
	// Observer internals.
	"kedgr/internal/deploy.assessRollout",
	"kedgr/internal/deploy.classifyNative",
	"kedgr/internal/deploy.collectReadyTasks",
	// Ingress status.
	"kedgr/internal/deploy.connectorHealth.TaskHealth",
	// Native pre-write.
	"kedgr/internal/deploy.inspectSettledUpdateTarget",
	// Observer internals.
	"kedgr/internal/deploy.inspectTasks",
	"kedgr/internal/deploy.isActiveServiceTask",
	"kedgr/internal/deploy.listedTasks",
	"kedgr/internal/deploy.needsHealthProbe",
	"kedgr/internal/deploy.pollHealth.TaskHealth",
	"kedgr/internal/deploy.readRollout",
	"kedgr/internal/deploy.readyTaskSlots",
	"kedgr/internal/deploy.rolloutView.TaskHealth",
	"kedgr/internal/deploy.rolloutWatch.Converge",
	"kedgr/internal/deploy.rolloutWatch.advance",
	"kedgr/internal/deploy.rolloutWatch.observePause",
	"kedgr/internal/deploy.startFailed",
	// Diagnostics.
	"kedgr/internal/deploy.taskExcerptCapturer.capture",
	// Observer internals.
	"kedgr/internal/deploy.taskReady",
	// Native pre-write.
	"kedgr/internal/deploy.updateRole",
}

func checkedConvergenceUses(files []*ast.File, info *types.Info, reviewed []string) []convergenceUse {
	members, pacing := convergenceMembers(files, info)
	return checkedConvergenceMembership(files, members, pacing, reviewed)
}
func checkedConvergenceMembership(files []*ast.File, members, pacing []convergenceUse, reviewed []string) []convergenceUse {
	remaining := map[string]bool{}
	for _, name := range reviewed {
		remaining[name] = true
	}
	found := pacing
	for _, use := range members {
		if !remaining[use.function] {
			found = append(found, use)
		}
		delete(remaining, use.function)
	}
	for _, name := range slices.Sorted(maps.Keys(remaining)) {
		found = append(found, convergenceUse{name, "stale reviewed member", files[0].Pos()})
	}
	return found
}
func convergenceUses(files []*ast.File, info *types.Info) []convergenceUse {
	return checkedCouncilConvergenceUses(files, info, reviewedConvergenceFunctions, reviewedDirectConvergenceRoots, reviewedConvergenceSinkCallers)
}

func TestSwarmConvergenceOwnership(t *testing.T) {
	for _, list := range [][]string{reviewedConvergenceFunctions, reviewedDirectConvergenceRoots, reviewedConvergenceSinkCallers} {
		if !slices.IsSorted(list) || len(slices.Compact(slices.Clone(list))) != len(list) {
			t.Fatal("reviewed lists must be sorted and unique")
		}
	}
	pkg := loadGuardPackages(t)["kedgr/internal/deploy"]
	if pkg == nil {
		t.Fatal("shared loader missed kedgr/internal/deploy")
	}
	for _, use := range convergenceUses(pkg.Syntax, pkg.TypesInfo) {
		t.Errorf("%s: unreviewed or stale convergence member %s -> %s", pkg.Fset.Position(use.position), use.function, use.symbol)
	}
}

// guardFixtureImports supplies a typed engine package, not a second module load.
type convergenceFixtureImports struct{ engine *types.Package }

func (i convergenceFixtureImports) Import(path string) (*types.Package, error) { return i.engine, nil }

func TestSwarmConvergenceGuardDetectsBypasses(t *testing.T) {
	engineSet := token.NewFileSet()
	engineFile, err := parser.ParseFile(engineSet, "engine.go", `package engine
 type ServiceTask struct {State, DesiredState string}
 type UpdateStatus struct {State string}
 type Cluster interface {ServiceTasks() []ServiceTask}
 type ReplicaReader interface{Replicas([]ServiceTask)int}
 `, 0)
	if err != nil {
		t.Fatal(err)
	}
	enginePkg, err := new(types.Config).Check("kedgr/internal/engine", engineSet, []*ast.File{engineFile}, nil)
	if err != nil {
		t.Fatal(err)
	}
	testCouncilConvergenceContracts(t, enginePkg)
	const diagnostic = `func(c *Controller)captureRole(e healthReader){e.ServiceTasks()};func(c *Controller)captureRollout(e healthReader){c.captureRole(e)};`
	const status = `func(c *Controller)serviceReplicas(e healthReader)(int,int){return len(e.ServiceTasks()),1};`
	for _, tc := range []struct {
		name, source   string
		reviewed, want []string
	}{

		{"direct raw presence", `func readPresence(e taskEvidence)taskPresence{return e.presence}`, nil, []string{"readPresence"}},
		{"raw active", `func readActive(e taskEvidence)int{return e.active}`, nil, []string{"readActive"}},
		{"raw older", `func readOlder(e taskEvidence)int{return e.older}`, nil, []string{"readOlder"}},
		{"raw failures", `func readFailures(e taskEvidence){_=e.failures}`, nil, []string{"readFailures"}},
		{"raw maturity", `func readMaturity(e taskEvidence){_=e.next}`, nil, []string{"readMaturity"}},
		{"raw snapshot tasks", `func readTasks(s rolloutSnapshot)int{return len(s.tasks)}`, nil, []string{"readTasks"}},
		{"raw snapshot facts", `func readFacts(s rolloutSnapshot)taskEvidence{return s.facts}`, nil, []string{"readFacts"}},
		{"observer result fields", `func consume(o rolloutObservation)int{return o.state+o.presence}`, nil, nil},
		{"snapshot metadata", `func consume(s rolloutSnapshot)int{return s.started+s.service+len(s.nodes)}`, nil, nil},
		{"interface method value", status + `type replicaReader interface{serviceReplicas(healthReader)(int,int)};func allReady(r replicaReader,e healthReader){read:=r.serviceReplicas;read(e)}`, []string{"Controller.serviceReplicas"}, []string{"allReady"}},
		{"interface method expression", status + `type replicaReader interface{serviceReplicas(healthReader)(int,int)};func allReady(r replicaReader,e healthReader){read:=replicaReader.serviceReplicas;read(r,e)}`, []string{"Controller.serviceReplicas"}, []string{"allReady"}},
		{"foreign interface value receiver", `func(Controller)Replicas(ts []engine.ServiceTask)int{n:=0;for _,t:=range ts{if t.State=="running"{n++}};return n};func allReady(r engine.ReplicaReader,ts []engine.ServiceTask){r.Replicas(ts)}`, []string{"Controller.Replicas"}, []string{"allReady"}},
		{"initializer raw root", `type inventory interface{ServiceTasks()[]engine.ServiceTask};var readTasks=inventory.ServiceTasks`, nil, []string{"readTasks"}},
		{"ordinary initializer alias", `type other struct{};func(other)ServiceTasks()[]engine.ServiceTask{return nil};var otherTasks=other.ServiceTasks`, nil, nil},
		{"raw presence", `func hasRunning(s rolloutSnapshot)bool{return s.facts.presence==presenceRunning}`, nil, []string{"hasRunning"}},
		{"package task alias", `func activeTasks(ts []engine.ServiceTask)int{n:=0;for _,t:=range ts{if t.State=="running"{n++}};return n};var countActive=activeTasks;func poll(ts []engine.ServiceTask){_=countActive(ts)}`, []string{"activeTasks"}, []string{"countActive"}},
		{"package event alias", `func serviceEvents(){};var eventsFor=serviceEvents;func poll(){eventsFor()}`, nil, []string{"eventsFor"}},
		{"interface dispatch", status + `type replicaReader interface{serviceReplicas(healthReader)(int,int)};func allReady(r replicaReader,e healthReader){for{running,desired:=r.serviceReplicas(e);if running==desired{return}}}`, []string{"Controller.serviceReplicas"}, []string{"allReady"}},
		{"service count loop", status + `func(c *Controller)bypass(e healthReader){for{running,desired:=c.serviceReplicas(e);if running==desired{return}}}`, []string{"Controller.serviceReplicas"}, []string{"Controller.bypass"}},
		{"new diagnostic loop", diagnostic + `func(c *Controller)poll(e healthReader){for{c.captureRollout(e)}}`, []string{"Controller.captureRole", "Controller.captureRollout"}, []string{"Controller.poll"}},
		{"new free caller", diagnostic + `func poll(c *Controller,e healthReader){c.captureRollout(e)}`, []string{"Controller.captureRole", "Controller.captureRollout"}, []string{"poll"}},
		{"new closure caller", diagnostic + `func poll(c *Controller,e healthReader){f:=func(){c.captureRollout(e)};f()}`, []string{"Controller.captureRole", "Controller.captureRollout"}, []string{"poll"}},
		{"new diagnostic method value", diagnostic + `func poll(c *Controller,e healthReader){f:=c.captureRollout;f(e)}`, []string{"Controller.captureRole", "Controller.captureRollout"}, []string{"poll"}},
		{"service count method value", status + `func bypass(c *Controller,e healthReader){f:=c.serviceReplicas;f(e)}`, []string{"Controller.serviceReplicas"}, []string{"bypass"}},
		{"service count method expression", status + `func bypass(c *Controller,e healthReader){f:=(*Controller).serviceReplicas;f(c,e)}`, []string{"Controller.serviceReplicas"}, []string{"bypass"}},
		{"snapshot drain bypass", `func readRollout(e healthReader)[]engine.ServiceTask{return e.ServiceTasks()};func activeTasks(ts []engine.ServiceTask)int{n:=0;for _,t:=range ts{if t.State=="running"{n++}};return n};func bypass(e healthReader){snap:=readRollout(e);_=activeTasks(snap)}`, []string{"activeTasks", "readRollout"}, []string{"bypass"}},
		{"stale reviewed entry", `func stale(){}`, []string{"stale"}, []string{"stale"}},
		{"permitted ingress status", status + `func(c *Controller)IngressStatus(e healthReader){c.serviceReplicas(e)}`, []string{"Controller.IngressStatus", "Controller.serviceReplicas"}, nil},
		{"direct", `func bypass(e healthReader){e.ServiceTasks()}`, nil, []string{"bypass"}},
		{"method value", `func bypass(e healthReader){f:=e.ServiceTasks;f()}`, nil, []string{"bypass"}},
		{"method expression", `func bypass(e healthReader){f:=healthReader.ServiceTasks;f(e)}`, nil, []string{"bypass"}},
		{"copied reader interface", `type copied interface{ServiceTasks()[]engine.ServiceTask};func bypass(e copied){e.ServiceTasks()}`, nil, []string{"bypass"}},
		{"native status", `func bypass(s engine.UpdateStatus){_=s.State}`, nil, []string{"bypass"}},
		{"task state loop", `func bypass(ts []engine.ServiceTask)bool{for _,t:=range ts{if t.State!="running"{return false}};return true}`, nil, []string{"bypass"}},
		{"ready count loop", `func bypass(fs []taskEvidence)bool{ready:=0;for _,f:=range fs{ready+=f.ready};return ready==len(fs)}`, nil, []string{"bypass"}},
		{"diagnostics", `func(c *Controller)captureRole(e healthReader){e.ServiceTasks()}`, []string{"Controller.captureRole"}, nil},
		{"unrelated same method", `type other struct{};func(other)ServiceTasks()[]engine.ServiceTask{return nil};func bypass(e other){e.ServiceTasks()}`, nil, nil},
		{"deleted service alternative", `func(c *Controller)waitRemovedTasks(ts []engine.ServiceTask)bool{for _,t:=range ts{if t.State=="starting"{return false}};return true}`, nil, nil},
		{"deleted service different API", `func(c *Controller)waitRemovedTasks(observe func()bool)bool{return observe()}`, nil, nil},
		{"old split waits and handoff", `func waitHealthyTarget(e healthReader){e.ServiceTasks()};func waitDrain(e healthReader){e.ServiceTasks()};func(c *Controller)imageWorkloads(e healthReader){e.ServiceTasks()}`, nil, []string{"Controller.imageWorkloads", "waitDrain", "waitHealthyTarget"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, "fixture.go", `package deploy
 import "kedgr/internal/engine"
 type healthReader interface{ServiceTasks()[]engine.ServiceTask}
 type Controller struct{}
 type taskEvidence struct{ready,older,active int;presence taskPresence;failures []string;next int}
 type taskPresence int
 const presenceRunning taskPresence=1
 type rolloutSnapshot struct{tasks []engine.ServiceTask; facts taskEvidence; started,service int; nodes []int}
 type rolloutObservation struct{state,presence int}
 `+tc.source, 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
			cfg := types.Config{Importer: convergenceFixtureImports{enginePkg}}
			if _, err := cfg.Check("kedgr/internal/deploy", set, []*ast.File{file}, info); err != nil {
				t.Fatal(err)
			}
			var reviewed []string
			for _, name := range tc.reviewed {
				reviewed = append(reviewed, "kedgr/internal/deploy."+name)
			}
			uses := checkedConvergenceUses([]*ast.File{file}, info, reviewed)
			var got []string
			for _, use := range uses {
				got = append(got, strings.TrimPrefix(use.function, "kedgr/internal/deploy."))
				t.Logf("%s: %s -> %s", set.Position(use.position), use.function, use.symbol)
				if use.symbol == "" {
					t.Fatal("missing root path")
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("members=%v, want %v", got, tc.want)
			}
			if tc.name == "stale reviewed entry" && (len(uses) != 1 || uses[0].symbol != "stale reviewed member") {
				t.Fatalf("stale finding=%+v", uses)
			}
		})
	}
}

func checkedCouncilConvergenceUses(files []*ast.File, info *types.Info, reviewed, roots, sinks []string) []convergenceUse {
	members, other, direct, callers := convergenceFacts(files, info)
	found := checkedConvergenceMembership(files, members, other, reviewed)
	check := func(actual []convergenceUse, want []string, label string) {
		remaining := map[string]bool{}
		for _, key := range want {
			remaining[key] = true
		}
		for _, use := range actual {
			if !remaining[use.pair()] {
				found = append(found, convergenceUse{use.function, "unreviewed " + label + " " + use.symbol, use.position})
			}
			delete(remaining, use.pair())
		}
		for _, key := range slices.Sorted(maps.Keys(remaining)) {
			function, symbol, _ := strings.Cut(key, " -> ")
			found = append(found, convergenceUse{function, "stale " + label + " " + symbol, files[0].Pos()})
		}
	}
	check(direct, roots, "direct root")
	check(callers, sinks, "sink caller")
	return found
}

func testCouncilConvergenceContracts(t *testing.T, enginePkg *types.Package) {
	const prefix = "kedgr/internal/deploy."
	for _, tc := range []struct {
		name, source                string
		members, roots, sinks, want []string
	}{
		{"second waiting driver rejects new caller", `type rolloutWatch struct{};func(*rolloutWatch)Converge(e healthReader){e.ServiceTasks()};func(w *rolloutWatch)wait(e healthReader){w.Converge(e)};func consumer(w *rolloutWatch,e healthReader){for{w.wait(e);w.Converge(e)}}`, []string{"rolloutWatch.Converge"}, []string{"rolloutWatch.Converge -> ServiceTasks"}, []string{"rolloutWatch.wait -> kedgr/internal/deploy.rolloutWatch.Converge"}, []string{"consumer", "consumer"}},

		{"member adds task loop", `func leaf(s engine.UpdateStatus){_=s.State};func member(e healthReader,s engine.UpdateStatus){leaf(s);for{e.ServiceTasks()}}`, []string{"leaf", "member"}, []string{"leaf -> kedgr/internal/engine.UpdateStatus.State"}, nil, []string{"member"}},
		{"member adds native read", `func leaf(e healthReader){e.ServiceTasks()};func member(e healthReader,s engine.UpdateStatus){leaf(e);_=s.State}`, []string{"leaf", "member"}, []string{"leaf -> ServiceTasks"}, nil, []string{"member"}},
		{"new Converge loop", `type rolloutWatch struct{};func(*rolloutWatch)Converge(){};func consumer(w *rolloutWatch){for{w.Converge()}}`, nil, nil, nil, []string{"consumer"}},
		{"new wait caller", `type rolloutWatch struct{};func(*rolloutWatch)wait(){};func consumer(w *rolloutWatch){w.wait()}`, nil, nil, nil, []string{"consumer"}},
		{"reviewed wait caller adds Converge loop", `type rolloutWatch struct{};func(*rolloutWatch)Converge(){};func(*rolloutWatch)wait(){};func updateRole(w *rolloutWatch){w.wait();for{w.Converge()}}`, nil, nil, []string{"updateRole -> kedgr/internal/deploy.rolloutWatch.wait"}, []string{"updateRole"}},
		{"reviewed wait caller adds Converge loop through interface", `type rolloutWatch struct{};func(*rolloutWatch)Converge(){};func(*rolloutWatch)wait(){};type observer interface{Converge()};func updateRole(w *rolloutWatch,o observer){w.wait();for{o.Converge()}}`, nil, nil, []string{"updateRole -> kedgr/internal/deploy.rolloutWatch.wait"}, []string{"updateRole"}},
		{"stale pair", `func member(s engine.UpdateStatus){_=s.State}`, []string{"member"}, []string{"member -> ServiceTasks", "member -> kedgr/internal/engine.UpdateStatus.State"}, nil, []string{"member"}},
		{"stale sink caller", `func consumer(){}`, nil, nil, []string{"consumer -> kedgr/internal/deploy.rolloutWatch.wait"}, []string{"consumer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, "council.go", `package deploy;import "kedgr/internal/engine";type healthReader interface{ServiceTasks()[]engine.ServiceTask};`+tc.source, 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
			cfg := types.Config{Importer: convergenceFixtureImports{enginePkg}}
			if _, err := cfg.Check("kedgr/internal/deploy", set, []*ast.File{file}, info); err != nil {
				t.Fatal(err)
			}
			qualify := func(names []string) []string {
				out := make([]string, len(names))
				for i, name := range names {
					out[i] = prefix + name
				}
				return out
			}
			uses := checkedCouncilConvergenceUses([]*ast.File{file}, info, qualify(tc.members), qualify(tc.roots), qualify(tc.sinks))
			var got []string
			for _, use := range uses {
				got = append(got, strings.TrimPrefix(use.function, prefix))
				t.Logf("%s: %s -> %s", set.Position(use.position), use.function, use.symbol)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("findings=%v, want %v", got, tc.want)
			}
		})
	}
}
