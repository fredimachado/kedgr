package deploy

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"
)

// observationRule limits which declarations may refer to one object, for #740: a caller that reads a raw list, or that says
// "absent" itself, could take missing evidence for proof. The guard looks only at the declaration and the file that hold a
// reference. It does not follow calls, wrappers or branches: observation.Observation and the behavioral tests cover those.
type observationRule struct {
	// The guarded object: name in definedIn, or the method name of its type typeName.
	definedIn, typeName, name string
	// Where the rule applies: every package when inPackage is empty, and every file of it when inFile is empty.
	inPackage, inFile string
	// The declarations that may refer to the object there.
	owners      []string
	replacement string
}

const (
	agentPath       = "kedgr/internal/agent"
	deployPath      = "kedgr/internal/deploy"
	enginePath      = "kedgr/internal/engine"
	observationPath = "kedgr/internal/observation"

	findingMissingTarget = "missing_target"

	replProvenAbsent  = "a producer that checks the answer is complete, reviewed in observationRules"
	replObservedTasks = "engine.ObserveServiceTasks"
	replRemovedTasks  = "Controller.waitRemovedTasks"
	replObservedPorts = "agent.observePublishedTCP"
	replUnboundImage  = "Controller.observeUnboundImageServices"
	replReadInventory = "Monitoring.readInventory, whose inventoryRead keeps the coverage with its apps"
	replConnectorRead = "connectorHealth, which keeps whether every read succeeded"
)

var observationRules = []observationRule{
	{definedIn: observationPath, name: "ProvenAbsent", replacement: replProvenAbsent, owners: []string{
		enginePath + ".ObserveServiceTasks",
		agentPath + ".observePublishedTCP",
		agentPath + ".trivyCollector.retirementEvidence",
		deployPath + ".Controller.observeUnboundImageServices",
	}},
	{definedIn: enginePath, typeName: "Cluster", name: "ServiceTasks", inPackage: agentPath, inFile: "trivy_owners.go", replacement: replObservedTasks},
	{definedIn: enginePath, typeName: "Cluster", name: "RemovedServiceTasks", inPackage: agentPath, inFile: "trivy_owners.go", replacement: replObservedTasks},
	{definedIn: enginePath, typeName: "Cluster", name: "ServiceTasks", inPackage: deployPath, inFile: "connector_replace.go", replacement: replRemovedTasks},
	{definedIn: deployPath, typeName: "Engine", name: "ServiceTasks", inPackage: deployPath, inFile: "connector_replace.go", replacement: replRemovedTasks},
	{definedIn: enginePath, typeName: "Cluster", name: "RemovedServiceTasks", inPackage: deployPath, inFile: "connector_replace.go", replacement: replRemovedTasks},
	{definedIn: enginePath, typeName: "RemovedTaskReader", name: "RemovedServiceTasks", inPackage: deployPath, inFile: "connector_replace.go", replacement: replRemovedTasks},
	{definedIn: enginePath, typeName: "Host", name: "PublishedPorts", inPackage: agentPath, replacement: replObservedPorts, owners: []string{agentPath + ".observePublishedTCP"}},
	{definedIn: enginePath, name: "WithAppCoverage", inPackage: agentPath, inFile: "monitoring.go", replacement: replReadInventory, owners: []string{agentPath + ".Monitoring.readInventory"}},
	{definedIn: deployPath, typeName: "TaskHealthReader", name: "TaskHealth", inPackage: deployPath, inFile: "ingress_ops.go", replacement: replConnectorRead, owners: []string{deployPath + ".connectorHealth.TaskHealth"}},
	{definedIn: enginePath, name: "ObserveServiceTasks", inPackage: deployPath, replacement: replRemovedTasks, owners: []string{deployPath + ".Controller.waitRemovedTasks"}},
	{definedIn: enginePath, name: "LiveService", inPackage: deployPath, replacement: replRemovedTasks},
	{definedIn: deployPath, typeName: "serviceInventory", name: "InventoryServices", inPackage: deployPath, inFile: "handoff_finish.go", replacement: replUnboundImage, owners: []string{deployPath + ".Controller.observeUnboundImageServices"}},
}

func (r observationRule) label() string {
	if r.typeName != "" {
		return r.definedIn + "." + r.typeName + "." + r.name
	}
	return r.definedIn + "." + r.name
}

// target is the guarded object, or nil when the module no longer has it.
func (r observationRule) target(pkgs map[string]*packages.Package) types.Object {
	pkg := pkgs[r.definedIn]
	if pkg == nil {
		return nil
	}
	if r.typeName == "" {
		return pkg.Types.Scope().Lookup(r.name)
	}
	named := pkg.Types.Scope().Lookup(r.typeName)
	if named == nil {
		return nil
	}
	method, _, _ := types.LookupFieldOrMethod(named.Type(), true, pkg.Types, r.name)
	return method
}

// observationViolations reports each reference outside its rule, and each rule whose object, package or file is gone, since
// such a rule guards nothing.
func observationViolations(pkgs map[string]*packages.Package) []guardFinding {
	var findings []guardFinding
	for _, rule := range observationRules {
		label, target, applied := rule.label(), rule.target(pkgs), false
		allowed := map[string]bool{}
		for _, owner := range rule.owners {
			allowed[owner] = true
		}
		for _, pkgPath := range slices.Sorted(maps.Keys(pkgs)) {
			if rule.inPackage != "" && pkgPath != rule.inPackage {
				continue
			}
			pkg := pkgs[pkgPath]
			var files []*ast.File
			for _, file := range pkg.Syntax {
				if rule.inFile == "" || filepath.Base(pkg.Fset.Position(file.Package).Filename) == rule.inFile {
					files = append(files, file)
				}
			}
			applied = applied || len(files) > 0
			refs := walkTargetRefs(files, pkg.TypesInfo, pkgPath, map[types.Object]string{target: label})
			found, _ := checkRefOwnership(refs, map[string]map[string]bool{label: allowed}, map[string]string{label: rule.replacement})
			findings = append(findings, found...)
		}
		if target == nil || !applied {
			findings = append(findings, guardFinding{owner: path.Join(rule.inPackage, rule.inFile), subject: label, kind: findingMissingTarget, message: "the rule guards nothing", replacement: "update observationRules"})
		}
	}
	return findings
}

func TestObservationProducerOwnership(t *testing.T) {
	pkgs := loadGuardPackages(t)
	for _, finding := range observationViolations(pkgs) {
		t.Error(finding.format(pkgs[deployPath].Fset))
	}
}

// A bypass fixture is one file. In a real package it is checked together with the production files, so a finding that is not
// in want also means that a legitimate reference was refused. The //line directive gives the file its name.
func TestObservationGuardRejectsBypasses(t *testing.T) {
	loaded := loadGuardPackages(t)
	check := func(t *testing.T, fset *token.FileSet, pkgs map[string]*packages.Package, want ...string) {
		t.Helper()
		var got []string
		for _, f := range observationViolations(pkgs) {
			got = append(got, fmt.Sprintf("%d %s -> %s", fset.Position(f.pos).Line, f.owner, f.subject))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("findings:\n%q\nwant:\n%q", got, want)
		}
	}
	with := func(pkgPath string, pkg *packages.Package) map[string]*packages.Package {
		pkgs := maps.Clone(loaded)
		if pkg == nil {
			delete(pkgs, pkgPath)
		} else {
			pkgs[pkgPath] = pkg
		}
		return pkgs
	}
	const (
		absent       = observationPath + ".ProvenAbsent"
		liveTasks    = enginePath + ".Cluster.ServiceTasks"
		removedTasks = enginePath + ".Cluster.RemovedServiceTasks"
		coverage     = enginePath + ".WithAppCoverage"
		taskHealth   = deployPath + ".TaskHealthReader.TaskHealth"
	)

	t.Run("absence outside internal", func(t *testing.T) {
		const cmd = "kedgr/cmd/fixture"
		fset, files, info, pkg, err := checkSourceFixture(t, loaded, cmd, `package fixture
import (
	"kedgr/internal/observation"
	renamed "kedgr/internal/observation"
	. "kedgr/internal/observation"
)
func call() any { return observation.ProvenAbsent[int]() }
func renamedImport() any { return renamed.ProvenAbsent[int]() }
func dotImport() any { return ProvenAbsent[int]() }
func assigned() any { f := observation.ProvenAbsent[int]; return f() }
func nested() any { return func() any { return (observation.ProvenAbsent[int])() } }
var initialized = observation.ProvenAbsent[int]()
var constructor = observation.ProvenAbsent[int]
func ProvenAbsentHere() any { return []any{Seen(1), Unknown[int]("x"), renamed.Seen(1)} }
`)
		if err != nil {
			t.Fatal(err)
		}
		check(t, fset, with(cmd, &packages.Package{Fset: fset, Syntax: files, Types: pkg, TypesInfo: info}),
			"7 "+cmd+".call -> "+absent,
			"8 "+cmd+".renamedImport -> "+absent,
			"9 "+cmd+".dotImport -> "+absent,
			"10 "+cmd+".assigned -> "+absent,
			"11 "+cmd+".nested -> "+absent,
			"12 "+cmd+"."+guardPackageLevel+" -> "+absent,
			"13 "+cmd+"."+guardPackageLevel+" -> "+absent,
		)
	})

	for _, tc := range []struct {
		path, src string
		want      []string
	}{
		{agentPath, `//line trivy_owners.go:1
package agent
import ("context"; "kedgr/internal/engine"; "kedgr/internal/observation")
func bypassLive(ctx context.Context, cl engine.Cluster) { _, _ = cl.ServiceTasks(ctx, "id") }
func bypassRemoved(cl engine.Cluster) any { return cl.RemovedServiceTasks }
func bypassExpression() any { return engine.Cluster.ServiceTasks }
func (c *Cluster) bypassPorts(ctx context.Context, h engine.Host) { _, _ = h.PublishedPorts(ctx) }
func bypassPortsValue(h engine.Host) any { return h.PublishedPorts }
func (c *Cluster) retirementEvidence() any { return observation.ProvenAbsent[struct{}] }
type bypassLookalike interface { ServiceTasks(); RemovedServiceTasks(); PublishedPorts() }
func bypassUnrelated(l bypassLookalike) { l.ServiceTasks(); l.RemovedServiceTasks(); l.PublishedPorts() }
func bypassBinders(cl engine.Cluster) any { return []any{engine.LiveService(cl), engine.RemovedService(cl), engine.ObserveServiceTasks} }
`, []string{
			"3 " + agentPath + ".bypassLive -> " + liveTasks,
			"4 " + agentPath + ".bypassRemoved -> " + removedTasks,
			"5 " + agentPath + ".bypassExpression -> " + liveTasks,
			"6 " + agentPath + ".Cluster.bypassPorts -> " + enginePath + ".Host.PublishedPorts",
			"7 " + agentPath + ".bypassPortsValue -> " + enginePath + ".Host.PublishedPorts",
			"8 " + agentPath + ".Cluster.retirementEvidence -> " + absent,
		}},
		{agentPath, `//line monitoring.go:1
package agent
import "kedgr/internal/engine"
func (w *Monitoring) bypassCoverage() any { return engine.WithAppCoverage(nil) }
func bypassCoverageValue() any { return engine.WithAppCoverage }
func (c *Cluster) readInventory() any { return engine.WithAppCoverage(nil) }
func bypassThrough() any { return engine.Through(nil) }
`, []string{
			"3 " + agentPath + ".Monitoring.bypassCoverage -> " + coverage,
			"4 " + agentPath + ".bypassCoverageValue -> " + coverage,
			"5 " + agentPath + ".Cluster.readInventory -> " + coverage,
		}},
		{deployPath, `//line connector_replace.go:1
package deploy
import ("context"; "kedgr/internal/engine")
func bypassRemovedReader(r engine.RemovedTaskReader) any { return r.RemovedServiceTasks }
func bypassRemovedCluster(ctx context.Context, cl engine.Cluster) { _, _ = cl.RemovedServiceTasks(ctx, "id") }
func bypassLiveCluster(cl engine.Cluster) any { return cl.ServiceTasks }
func (c *Controller) bypassEngine(ctx context.Context) { _, _ = c.engine().ServiceTasks(ctx, "id") }
func bypassObserve(ctx context.Context, s engine.TaskSource) any { return engine.ObserveServiceTasks(ctx, "id", s) }
var bypassLiveService = engine.LiveService
type bypassLookalike interface { ServiceTasks(); RemovedServiceTasks() }
func bypassUnrelated(l bypassLookalike) { l.ServiceTasks(); l.RemovedServiceTasks() }
`, []string{
			"3 " + deployPath + ".bypassRemovedReader -> " + enginePath + ".RemovedTaskReader.RemovedServiceTasks",
			"4 " + deployPath + ".bypassRemovedCluster -> " + removedTasks,
			"5 " + deployPath + ".bypassLiveCluster -> " + liveTasks,
			"6 " + deployPath + ".Controller.bypassEngine -> " + deployPath + ".Engine.ServiceTasks",
			"7 " + deployPath + ".bypassObserve -> " + enginePath + ".ObserveServiceTasks",
			"8 " + deployPath + "." + guardPackageLevel + " -> " + enginePath + ".LiveService",
		}},
		{deployPath, `//line handoff_finish.go:1
package deploy
import "context"
func (c *Controller) bypassServices(ctx context.Context) { si, _ := c.engine().(serviceInventory); _, _ = si.InventoryServices(ctx) }
func bypassServicesValue(si serviceInventory) any { return si.InventoryServices }
type bypassLookalike interface { InventoryServices() }
func bypassUnrelated(l bypassLookalike) { l.InventoryServices() }
`, []string{
			"3 " + deployPath + ".Controller.bypassServices -> " + deployPath + ".serviceInventory.InventoryServices",
			"4 " + deployPath + ".bypassServicesValue -> " + deployPath + ".serviceInventory.InventoryServices",
		}},
		{deployPath, `//line ingress_ops.go:1
package deploy
import ("context"; "kedgr/internal/engine")
func bypassHealth(ctx context.Context, r TaskHealthReader, t engine.ServiceTask) { _, _ = r.TaskHealth(ctx, t) }
func (c *Controller) bypassHealthValue(r TaskHealthReader) any { return r.TaskHealth }
func (h *connectorHealth) bypassPromoted() any { return h.TaskHealthReader.TaskHealth }
type bypassLookalike interface { TaskHealth() }
func bypassUnrelated(l bypassLookalike, h *connectorHealth) any { l.TaskHealth(); return h.TaskHealth }
`, []string{
			"3 " + deployPath + ".bypassHealth -> " + taskHealth,
			"4 " + deployPath + ".Controller.bypassHealthValue -> " + taskHealth,
			"5 " + deployPath + ".connectorHealth.bypassPromoted -> " + taskHealth,
		}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			fset, files, _, info, pkg := checkPackageFixture(t, loaded, tc.path, nil, tc.src)
			check(t, fset, with(tc.path, &packages.Package{Fset: fset, Syntax: files, Types: pkg, TypesInfo: info}), tc.want...)
		})
	}

	t.Run("a rule without its object or file", func(t *testing.T) {
		fset := loaded[agentPath].Fset
		check(t, fset, with(observationPath, nil), "0  -> "+absent)
		moved := *loaded[agentPath]
		moved.Syntax = slices.DeleteFunc(slices.Clone(moved.Syntax), func(f *ast.File) bool {
			return filepath.Base(fset.Position(f.Package).Filename) == "trivy_owners.go"
		})
		check(t, fset, with(agentPath, &moved),
			"0 "+agentPath+"/trivy_owners.go -> "+liveTasks,
			"0 "+agentPath+"/trivy_owners.go -> "+removedTasks,
		)
	})
}
