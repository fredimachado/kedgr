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

// convergenceUses checks references, not calls: saving a method value or using a
// method expression must obey the same ownership as calling it directly.
func convergenceMembers(files []*ast.File, info *types.Info) ([]convergenceUse, []convergenceUse) {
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
		if obj != nil {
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
		{evidence, []string{"ready", "older", "active"}, deploy + ".taskEvidence"},
	} {
		if item.typ != nil {
			for _, name := range item.names {
				if field := resolveStructFieldObj(item.typ, name); field != nil {
					fields[field] = item.kind
				}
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
	sinks := map[types.Object]bool{}
	for _, name := range []string{"rolloutWatch.Converge", "rolloutWatch.wait", "rolloutWatch.verify"} {
		if obj := objects[deploy+"."+name]; obj != nil {
			sinks[obj] = true
		}
	}
	graph := map[types.Object][]edge{}
	members := map[types.Object]convergenceUse{}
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
			if _, ok := members[owner]; !ok {
				members[owner] = convergenceUse{nameOf(owner), symbol, n.Pos()}
			}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if selection := info.Selections[sel]; selection != nil {
					obj := selection.Obj()
					reader := taskMethods[obj]
					if _, ok := selection.Recv().Underlying().(*types.Interface); ok && obj.Name() == "ServiceTasks" && task != nil {
						if sig, ok := obj.Type().(*types.Signature); ok && sig.Results().Len() > 0 {
							if result, ok := sig.Results().At(0).Type().(*types.Slice); ok && types.Identical(result.Elem(), task) {
								reader = true
							}
						}
					}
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
	var result []convergenceUse
	for _, use := range members {
		result = append(result, use)
	}
	slices.SortFunc(result, func(a, b convergenceUse) int { return strings.Compare(a.function, b.function) })
	return result, pacing
}

// reviewedConvergenceFunctions is an exact ratchet, not a set of permitted
// callees. Every newly introduced wrapper is derived before review comparison.
var reviewedConvergenceFunctions = []string{
	// Native pre-write and operation dispatch.
	"kedgr/internal/deploy.Controller.Admit",
	// Handoff/workloads dispatch.
	"kedgr/internal/deploy.Controller.HandoffPull",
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
	"kedgr/internal/deploy.Controller.openExecSession",
	// Adoption planning.
	"kedgr/internal/deploy.Controller.plan",
	"kedgr/internal/deploy.Controller.planAdoption",
	"kedgr/internal/deploy.Controller.planIngress",
	"kedgr/internal/deploy.Controller.planOperation",
	"kedgr/internal/deploy.Controller.planSchemaRevert",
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
	// Ingress status.
	"kedgr/internal/deploy.Controller.serviceReplicas",
	// Diagnostics.
	"kedgr/internal/deploy.Controller.unwindDeploy",
	"kedgr/internal/deploy.Controller.verifyDeployRoles",
	// Observer internals.
	"kedgr/internal/deploy.TaskReady",
	"kedgr/internal/deploy.activeTasks",
	// Native pre-write.
	"kedgr/internal/deploy.applyIntent",
	"kedgr/internal/deploy.applyUpdateIntent",
	// Observer internals.
	"kedgr/internal/deploy.assessRollout",
	"kedgr/internal/deploy.classifyNative",
	"kedgr/internal/deploy.collectReadyTasks",
	// Native pre-write.
	"kedgr/internal/deploy.inspectSettledUpdateTarget",
	// Observer internals.
	"kedgr/internal/deploy.inspectTasks",
	"kedgr/internal/deploy.isActiveServiceTask",
	"kedgr/internal/deploy.listedTasks",
	"kedgr/internal/deploy.needsHealthProbe",
	"kedgr/internal/deploy.readRollout",
	"kedgr/internal/deploy.rolloutWatch.Converge",
	"kedgr/internal/deploy.rolloutWatch.advance",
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
	return checkedConvergenceUses(files, info, reviewedConvergenceFunctions)
}

func TestSwarmConvergenceOwnership(t *testing.T) {
	if !slices.IsSorted(reviewedConvergenceFunctions) || len(slices.Compact(slices.Clone(reviewedConvergenceFunctions))) != len(reviewedConvergenceFunctions) {
		t.Fatal("reviewed list must be sorted and unique")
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
 `, 0)
	if err != nil {
		t.Fatal(err)
	}
	enginePkg, err := new(types.Config).Check("kedgr/internal/engine", engineSet, []*ast.File{engineFile}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const diagnostic = `func(c *Controller)captureRole(e healthReader){e.ServiceTasks()};func(c *Controller)captureRollout(e healthReader){c.captureRole(e)};`
	const status = `func(c *Controller)serviceReplicas(e healthReader)(int,int){return len(e.ServiceTasks()),1};`
	for _, tc := range []struct {
		name, source   string
		reviewed, want []string
	}{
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
		{"second waiting driver consumes sink", `type rolloutWatch struct{};func(*rolloutWatch)Converge(e healthReader){e.ServiceTasks()};func(w *rolloutWatch)wait(e healthReader){w.Converge(e)};func consumer(w *rolloutWatch,e healthReader){for{w.wait(e);w.Converge(e)}}`, []string{"rolloutWatch.Converge"}, nil},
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
 type taskEvidence struct{ready,older,active int}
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
