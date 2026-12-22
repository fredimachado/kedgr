package deploy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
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
func convergenceUses(files []*ast.File, info *types.Info) []convergenceUse {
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
	allowed := func(owner types.Object, names ...string) bool {
		for _, name := range names {
			if obj := objects[deploy+"."+name]; obj != nil && obj == owner {
				return true
			}
		}
		return false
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
		{task, []string{"State", "DesiredState"}, "task state"},
		{native, []string{"State"}, "native status"},
		{evidence, []string{"ready", "older", "active"}, "completion evidence"},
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

	// Restrict both fact collectors and their consumers: a permitted helper
	// must not become an alternate completion reader through a new caller.
	helperOwners := map[string][]string{
		"Controller.serviceReplicas": {"Controller.IngressStatus"},
		"readRollout":                {"rolloutWatch.Converge"},
		"activeTasks":                {},
		"isActiveServiceTask":        {"activeTasks", "listedTasks"},
		"taskEnded":                  {"isActiveServiceTask"},
		"startFailed":                {"listedTasks"},
		"needsHealthProbe":           {"inspectTasks"},
		"inspectTasks":               {"rolloutWatch.Converge"},
		"collectReadyTasks":          {"inspectTasks", "Controller.serviceReplicas"},
		"listedTasks":                {"readRollout"},
		"assessRollout":              {"rolloutWatch.Converge", "rolloutWatch.advance"},
		"classifyNative":             {"applyUpdateIntent", "inspectSettledUpdateTarget", "assessRollout"},
		"TaskReady":                  {"collectReadyTasks", "taskReady"},
		"taskReady":                  {"Controller.captureRole", "Controller.execTarget"},
		"Controller.imageWorkloads":  {"Controller.workloads"},
		"Controller.workloads":       {"Controller.HandoffAppReset", "Controller.verifyAppDone", "Controller.confirmRunning", "Controller.VerifyWorkloads"},
		"imageWorkloadError":         {"Controller.imageWorkloads"},
		"rolloutWatch.accountStarts": {"rolloutWatch.Converge"},
		"rolloutWatch.advance":       {"rolloutWatch.Converge"},
		"rolloutWatch.confirmHold":   {"rolloutWatch.advance"},
		"rolloutWatch.expired":       {"rolloutWatch.Converge", "rolloutWatch.wait", "markRoleVerified"},
		"serviceEvents":              {"rolloutWatch.wait", "rolloutWatch.verify", "inspectSettledUpdateTarget", "Controller.restoreBeforeSpec", "Controller.finishConnectorReplacement"},
	}
	referenceOwners := map[types.Object][]string{}
	referenceSymbols := map[types.Object]string{}
	for symbol, owners := range helperOwners {
		if obj := objects[deploy+"."+symbol]; obj != nil {
			referenceOwners[obj] = owners
			referenceSymbols[obj] = symbol
		}
	}
	var found []convergenceUse
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			var owner types.Object
			if ok {
				owner = info.Defs[fn.Name]
			}
			// Deleted-service retirement is deliberately outside the live contract. No
			// particular read, helper or state decision is required inside this function.
			if allowed(owner, "Controller.waitRemovedTasks") {
				continue
			}
			report := func(node ast.Node, symbol string) {
				found = append(found, convergenceUse{nameOf(owner), symbol, node.Pos()})
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				if sel, ok := node.(*ast.SelectorExpr); ok {
					selection := info.Selections[sel]
					if selection == nil {
						return true
					}
					obj := selection.Obj()
					isTaskReader := taskMethods[obj]
					if _, ok := selection.Recv().Underlying().(*types.Interface); ok && obj.Name() == "ServiceTasks" && task != nil {
						if sig, ok := obj.Type().(*types.Signature); ok && sig.Results().Len() > 0 {
							if result, ok := sig.Results().At(0).Type().(*types.Slice); ok && types.Identical(result.Elem(), task) {
								isTaskReader = true
							}
						}
					}
					if obj == objects[deploy+".rolloutWatch.Converge"] && !allowed(owner, "rolloutWatch.wait", "rolloutWatch.verify", "Controller.planRoleWork", "Controller.imageWorkloads") {
						report(sel, "rolloutWatch.Converge")
					}
					if isTaskReader && !allowed(owner, "readRollout", "Controller.captureRole", "Controller.serviceReplicas", "Controller.execTarget", "Controller.planAdoption") {
						report(sel, "ServiceTasks")
					}
					switch fields[obj] {
					case "native status":
						if !allowed(owner, "classifyNative") {
							report(sel, "UpdateStatus.State")
						}
					case "task state":
						if !allowed(owner, "TaskReady", "needsHealthProbe", "listedTasks", "isActiveServiceTask", "startFailed", "Controller.captureRole", "Controller.execTarget", "Controller.planAdoption", "taskExcerptCapturer.capture") {
							report(sel, "ServiceTask."+obj.Name())
						}
					case "completion evidence":
						if !allowed(owner, "listedTasks", "inspectTasks", "assessRollout", "rolloutWatch.Converge", "rolloutWatch.advance") {
							report(sel, "taskEvidence."+obj.Name())
						}
					}
				}
				id, ok := node.(*ast.Ident)
				if !ok {
					return true
				}
				obj := info.Uses[id]
				// Object identity prevents a same-named local or unrelated receiver from
				// acquiring either a restriction or an exception.
				if owners, restricted := referenceOwners[obj]; restricted && !allowed(owner, owners...) {
					report(id, referenceSymbols[obj])
				}

				return true
			})
		}
	}
	return found
}

func TestSwarmConvergenceOwnership(t *testing.T) {
	pkg := loadGuardPackages(t)["kedgr/internal/deploy"]
	if pkg == nil {
		t.Fatal("shared loader missed kedgr/internal/deploy")
	}
	for _, use := range convergenceUses(pkg.Syntax, pkg.TypesInfo) {
		t.Errorf("%s: %s references %s outside its live convergence owner", pkg.Fset.Position(use.position), use.function, use.symbol)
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
	for _, tc := range []struct {
		name, source string
		want         []string
	}{

		{"service count loop", `func (c *Controller) serviceReplicas() (int,int) {return 0,1}; func (c *Controller) bypass() {for {running,desired:=c.serviceReplicas();if running==desired{return}}}`, []string{"Controller.serviceReplicas"}},
		{"snapshot drain bypass", `func readRollout() []engine.ServiceTask {return nil}; func activeTasks([]engine.ServiceTask) int {return 0}; func bypass() {snap:=readRollout();_ = activeTasks(snap)}`, []string{"readRollout", "activeTasks"}},
		{"permitted ingress status", `func (c *Controller) serviceReplicas() (int,int) {return 0,1};func (c *Controller) IngressStatus() {c.serviceReplicas()}`, nil},
		{"service count method value", `func (c *Controller) serviceReplicas() (int,int) {return 0,1};func bypass(c *Controller) {f:=c.serviceReplicas;f()}`, []string{"Controller.serviceReplicas"}},
		{"service count method expression", `func (c *Controller) serviceReplicas() (int,int) {return 0,1};func bypass(c *Controller) {f:=(*Controller).serviceReplicas;f(c)}`, []string{"Controller.serviceReplicas"}},
		{"direct", `func bypass(e healthReader) {e.ServiceTasks()}`, []string{"ServiceTasks"}},
		{"method value", `func bypass(e healthReader) {read := e.ServiceTasks; read()}`, []string{"ServiceTasks"}},
		{"method expression", `func bypass(e healthReader) {read := healthReader.ServiceTasks; read(e)}`, []string{"ServiceTasks"}},
		{"copied reader interface", `type copied interface {ServiceTasks() []engine.ServiceTask}; func bypass(e copied) {e.ServiceTasks()}`, []string{"ServiceTasks"}},
		{"second waiting driver", `type rolloutWatch struct{}; func (*rolloutWatch) Converge() {}; func bypass(w *rolloutWatch) {for {w.Converge()}}`, []string{"rolloutWatch.Converge"}},
		{"native status", `func bypass(s engine.UpdateStatus) { _ = s.State }`, []string{"UpdateStatus.State"}},
		{"task state loop", `func bypass(tasks []engine.ServiceTask) bool {for _, t := range tasks {if t.State != "running" {return false}}; return true}`, []string{"ServiceTask.State"}},
		{"ready count loop", `func bypass(facts []taskEvidence) bool {ready := 0; for _, f := range facts {ready += f.ready}; return ready == len(facts)}`, []string{"taskEvidence.ready"}},
		{"diagnostics", `func (c *Controller) captureRole(e healthReader) {e.ServiceTasks()}`, nil},
		{"unrelated same method", `type other struct{}; func (other) ServiceTasks() []engine.ServiceTask {return nil}; func bypass(e other) {e.ServiceTasks()}`, nil},
		{"deleted service alternative", `func (c *Controller) waitRemovedTasks(tasks []engine.ServiceTask) bool {for _, t := range tasks {if t.State == "starting" {return false}}; return true}`, nil},
		{"deleted service different API", `func (c *Controller) waitRemovedTasks(observe func() bool) bool {return observe()}`, nil},
		{"old split waits and handoff", `func waitHealthyTarget(e healthReader) {e.ServiceTasks()}; func waitDrain(e healthReader) {e.ServiceTasks()}; func (c *Controller) imageWorkloads(e healthReader) {e.ServiceTasks()}`, []string{"ServiceTasks", "ServiceTasks", "ServiceTasks"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, "fixture.go", `package deploy
 import "kedgr/internal/engine"
 type healthReader interface {ServiceTasks() []engine.ServiceTask}
 type Controller struct{}
 type taskEvidence struct {ready,older,active int}
 `+tc.source, 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
			cfg := types.Config{Importer: convergenceFixtureImports{enginePkg}}
			if _, err := cfg.Check("kedgr/internal/deploy", set, []*ast.File{file}, info); err != nil {
				t.Fatal(err)
			}
			uses := convergenceUses([]*ast.File{file}, info)
			var symbols []string
			for _, use := range uses {
				symbols = append(symbols, use.symbol)
				t.Logf("%s: %s references %s", set.Position(use.position), use.function, use.symbol)
			}
			if !slices.Equal(symbols, tc.want) {
				t.Fatalf("findings=%v, want %v", symbols, tc.want)
			}
			for _, use := range uses {
				if !strings.HasPrefix(use.function, "kedgr/internal/deploy.") {
					t.Fatalf("unscoped finding: %+v", use)
				}
			}
		})
	}
}
