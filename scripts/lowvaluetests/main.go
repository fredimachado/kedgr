// Command lowvaluetests analyzes Go test functions across target platforms
// and reports tests that give little to no real-world signal on production
// code quality or correctness.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Finding describes a single flagged Test* function.
type Finding struct {
	File        string   `json:"file"`
	Line        int      `json:"line"`
	EndLine     int      `json:"end_line"`
	Package     string   `json:"package"`
	Name        string   `json:"name"`
	Lines       int      `json:"lines"`
	Rules       []string `json:"rules"`
	Detail      string   `json:"detail,omitempty"`
	ProdTargets []string `json:"prod_targets,omitempty"`
}

type prodFuncInfo struct {
	lines             int
	branches          int
	hasLoop           bool
	callsIO           bool
	callsTransform    bool // strings.Replace*, path.Join, etc.
	callsSHA256       bool
	returnsFunc       bool
	returnsConstFalse bool
	callees           map[string]bool
}

type helperMetaInfo struct {
	hasResults bool
	hasCleanup bool
}

type testEntry struct {
	pkg     string
	file    string
	line    int
	endLine int
	name    string
	lines   int
	fd      *ast.FuncDecl

	inTestInfraPkg     bool
	isHelperProc       bool
	compileOnly        bool
	skipFirst          bool
	envSkipVar         string
	directAsserts      int
	directBehavAsserts int
	transAsserts       int
	hasLoop            bool
	hasSubtests        bool
	hasCompoundCheck   bool
	usesSynctest       bool
	hasRecover         bool
	execsExternal      bool
	reexecsSkip        bool
	tautologyDetail    string
	vacuousErrOnly     bool
	readsDocsProse     bool
	directSQLOpen      bool
	usesGoParser       bool
	parsesInlineSrc    bool
	usesPackagesAPI    bool
	usesReflect        bool
	usesReflectMap     bool
	usesStdJSON        bool
	jsonUsesCustom     bool
	usesHexFreeze      bool
	usesSHA256         bool
	usageWordMicro     bool

	directProdFuncs  []string
	prodFuncs        []string
	prodVars         []string
	prodConsts       []string
	prodTypes        []string
	directLocalFuncs []string
	checkHelperCalls []string
	maxComp          int
	maxBranches      int
	anyIO            bool
	anyTransform     bool
	anySHA256        bool
	anyReturnsFunc   bool
	prodArgLiterals  map[string]bool
	assertLiterals   map[string]bool
	stmtLines        map[string]bool
	bodySrc          string
}

func main() {
	jsonOut := flag.Bool("json", false, "print findings as JSON")
	failOnHit := flag.Bool("fail", false, "exit 1 if any findings are reported")
	targetsFlag := flag.String("targets", "windows/amd64,linux/amd64,darwin/arm64", "comma-separated GOOS/GOARCH pairs")
	flag.Parse()

	targets := parseTargets(*targetsFlag)
	findings, total, err := analyze(targets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lowvaluetests: %v\n", err)
		os.Exit(2)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(findings); err != nil {
			fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
			os.Exit(2)
		}
	} else {
		printReport(findings, total)
	}

	if *failOnHit && len(findings) > 0 {
		os.Exit(1)
	}
}

func parseTargets(s string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		goos, goarch, ok := strings.Cut(part, "/")
		if !ok {
			continue
		}
		out = append(out, [2]string{goos, goarch})
	}
	return out
}

func analyze(targets [][2]string) ([]Finding, int, error) {
	seenTest := map[string]bool{}
	helperMeta := map[string]helperMetaInfo{}
	var allEntries []testEntry

	for _, tgt := range targets {
		entries, err := scanPlatform(tgt[0], tgt[1], seenTest, helperMeta)
		if err != nil {
			return nil, 0, fmt.Errorf("scan %s/%s: %w", tgt[0], tgt[1], err)
		}
		allEntries = append(allEntries, entries...)
	}

	envRefs := countEnvReferences(allEntries)
	setupHelpers := classifySetupHelpers(allEntries, helperMeta)
	dupPeers := findDuplicatesAndSubsumptions(allEntries)

	var findings []Finding
	for _, e := range allEntries {
		if e.isHelperProc {
			continue
		}
		rules, details := evaluateRules(e, envRefs, setupHelpers, dupPeers[entryID(e)])
		if len(rules) == 0 {
			continue
		}
		findings = append(findings, Finding{
			File:        e.file,
			Line:        e.line,
			EndLine:     e.endLine,
			Package:     e.pkg,
			Name:        e.name,
			Lines:       e.lines,
			Rules:       rules,
			Detail:      strings.Join(details, "; "),
			ProdTargets: e.prodFuncs,
		})
	}

	e2eFindings, e2eTotal, err := analyzeE2E()
	if err != nil {
		return nil, 0, fmt.Errorf("scan e2e: %w", err)
	}
	findings = append(findings, e2eFindings...)

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	return findings, len(allEntries) + e2eTotal, nil
}

func entryID(e testEntry) string {
	return fmt.Sprintf("%s:%d:%s", e.file, e.line, e.name)
}

// classifySetupHelpers identifies local *_test.go setup/fixture helpers (as opposed to
// behavioral assertion helpers like assert*/require*/want*/check*/noOperation/hold).
func classifySetupHelpers(entries []testEntry, meta map[string]helperMetaInfo) map[string]bool {
	withAsserts := map[string]int{}
	withoutAsserts := map[string]int{}
	for _, e := range entries {
		for _, lf := range e.directLocalFuncs {
			if e.directAsserts > 0 {
				withAsserts[lf]++
			} else {
				withoutAsserts[lf]++
			}
		}
	}
	setup := map[string]bool{}
	for lf, n := range withAsserts {
		if n < 2 || n <= withoutAsserts[lf]*2 {
			continue
		}
		if isAssertionHelperName(lf) {
			continue
		}
		m := meta[lf]
		short := shortName(lf)
		if m.hasResults || m.hasCleanup || short == "settle" || strings.HasPrefix(short, "block") {
			setup[lf] = true
		}
	}
	return setup
}

func isAssertionHelperName(key string) bool {
	s := strings.ToLower(shortName(key))
	return strings.HasPrefix(s, "assert") ||
		strings.HasPrefix(s, "require") ||
		strings.HasPrefix(s, "want") ||
		strings.HasPrefix(s, "check") ||
		strings.HasPrefix(s, "expect") ||
		strings.HasPrefix(s, "verify") ||
		s == "nooperation" ||
		s == "hold"
}

func shortName(key string) string {
	if idx := strings.LastIndex(key, "."); idx >= 0 {
		return key[idx+1:]
	}
	return key
}

func evaluateRules(e testEntry, envRefs map[string]int, setupHelpers map[string]bool, dupPeer string) ([]string, []string) {
	var rules []string
	var details []string
	seenRule := map[string]bool{}
	add := func(rule, detail string) {
		if seenRule[rule] {
			return
		}
		seenRule[rule] = true
		rules = append(rules, rule)
		if detail != "" {
			details = append(details, detail)
		}
	}

	// 1. Pure compile-time blank assignments / var _ declarations inside a Test*.
	if e.compileOnly {
		add("compile-only", "only blank assignments or var _ declarations")
	}

	// 2. Zero assertions (direct or transitive) and no panic recovery.
	if e.transAsserts == 0 && !e.hasRecover && !e.compileOnly && !e.skipFirst {
		add("no-assertions", "no direct or transitive t.Error/Fatal/Fail calls")
	}

	// 3. Mathematical tautology (e.g. ReplaceAll(s, X, "") then Contains(..., X) or x == x).
	if e.tautologyDetail != "" {
		add("tautology", e.tautologyDetail)
	}

	// 4. Vacuous nil-error guard: sole assertion is inside `if err == nil && ...`.
	if e.vacuousErrOnly {
		add("vacuous-nil-err-guard", "sole assertion is inside `if err == nil && ...` without failing on err != nil")
	}

	// 5. Unconditional skip, or env-gated skip whose env var is unreferenced elsewhere in the repo.
	if e.skipFirst {
		add("unconditional-skip", "unconditionally calls t.Skip at start")
	} else if e.envSkipVar != "" && envRefs[e.envSkipVar] <= 1 {
		add("dead-env-gated-test", fmt.Sprintf("skips unless unreferenced %s is set", e.envSkipVar))
	}

	// 6. Meta-test re-executing another Test* purely to assert `--- SKIP:`.
	if e.reexecsSkip {
		add("meta-test-reexec", "re-executes another Test* purely to assert `--- SKIP:`")
	}

	// 7. Ad-hoc markdown prose grepping in docs/*.md (distinct from UpdateGuide/golden sync).
	if e.readsDocsProse {
		add("doc-prose-grep", "reads docs/*.md and greps prose substrings via strings.Contains")
	}

	// 8. Guard-test self-test: parses synthetic inline Go source to test a *_test.go AST helper.
	if e.parsesInlineSrc && len(e.prodFuncs) == 0 {
		add("guard-self-test", "parses synthetic inline Go source to test a test-file AST helper")
	}

	// 9. Raw SQLite / schema fixture self-test in internal/state calling zero state production funcs directly.
	isSQLFixture := e.directSQLOpen && e.pkg == "kedgr/internal/state" && len(e.directProdFuncs) == 0
	if isSQLFixture {
		add("fixture-sql-self-test", "opens SQLite directly without calling any internal/state production function")
	}

	// Skip production-package-only rules for dedicated test-infrastructure packages (test/*, *test).
	if !e.inTestInfraPkg {
		noProdExec := len(e.prodFuncs) == 0 && len(e.prodVars) == 0 && !e.execsExternal && !e.compileOnly && !e.skipFirst

		if noProdExec && !e.parsesInlineSrc && !isSQLFixture {
			switch {
			case e.usesGoParser || e.usesPackagesAPI || isArchInterfaceReflectGuard(e):
				// Architectural/package/interface boundary guards are intentional; keep.
			case e.usesStdJSON && !e.jsonUsesCustom && len(e.prodTypes) > 0:
				add("plain-struct-json", "only marshals/unmarshals plain structs with no custom JSON methods")
			case len(e.prodConsts) > 0 && len(e.directLocalFuncs) == 0 && !e.usesHexFreeze:
				add("constant-mirror", "only asserts values/substrings of production constants")
			case len(e.directLocalFuncs) > 0:
				add("test-helper-self-test", "calls only *_test.go helpers with zero production calls")
			}
		}

		// Meta-tests of test-only helpers/fixtures/fakes inside a production package.
		if reason := testHelperSelfTestReason(e, setupHelpers); reason != "" {
			add("test-helper-self-test", reason)
		}

		// Single-case test of a zero-branch trivial leaf production function.
		if isTrivialSingleCaseLeaf(e) {
			add("trivial-single-case-leaf", fmt.Sprintf("single-case check on zero-branch leaf func(s) %v", e.prodFuncs))
		}

		// Oracle-mirror test re-implementing sha256.Sum256 in the test body to check a 1-line sha256 wrapper.
		if isSHA256OracleMirror(e) {
			add("oracle-mirror", "re-implements sha256.Sum256 in the test to assert against a trivial sha256 wrapper")
		}
	}

	// 10. Short single-word usage grep calling Run(nil, ...).
	if e.usageWordMicro {
		add("trivial-usage-grep", "short test grepping a single word in bare usage output")
	}

	// 11. Exact duplicate or subsumed test in the same package/file.
	if dupPeer != "" {
		add("duplicate-or-subsumed", "duplicates or is subsumed by "+dupPeer)
	}

	return rules, details
}

func isArchInterfaceReflectGuard(e testEntry) bool {
	if e.usesStdJSON {
		return false
	}
	if e.usesReflectMap {
		return true
	}
	return e.usesReflect && len(e.prodTypes) > 0
}

func isTestOnlyStateFunc(pf string) bool {
	return pf == "kedgr/internal/state.CopyTestDatabase" || pf == "kedgr/internal/state.OpenForTest"
}

func nonTestOnlyProdFuncs(funcs []string) []string {
	var out []string
	for _, pf := range funcs {
		if !isTestOnlyStateFunc(pf) {
			out = append(out, pf)
		}
	}
	return out
}

func testHelperSelfTestReason(e testEntry, setupHelpers map[string]bool) string {
	if e.compileOnly || e.skipFirst || e.execsExternal {
		return ""
	}
	// Case A: Only calls state.CopyTestDatabase (test-only database copier, not state.Open).
	if len(e.prodFuncs) == 1 && e.prodFuncs[0] == "kedgr/internal/state.CopyTestDatabase" {
		return "only tests test-only helper state.CopyTestDatabase"
	}
	// Case B: Production package test that only calls a *test helper package (e.g. setuptest).
	if len(e.prodFuncs) > 0 && allInHelperTestPkgs(e.prodFuncs) {
		return "only tests a *test helper package from a production package"
	}
	// Case C: Zero direct assertions AND zero real direct production calls, calling ONLY setup helpers
	// (or passing a no-op `func() bool { return true }` condition to a test harness helper like `settle`).
	realDirectProd := nonTestOnlyProdFuncs(e.directProdFuncs)
	if e.directAsserts == 0 && len(e.directLocalFuncs) > 0 && !e.hasLoop && !e.hasSubtests {
		allSetup := true
		for _, lf := range e.directLocalFuncs {
			if !setupHelpers[lf] {
				allSetup = false
				break
			}
		}
		if allSetup && (len(realDirectProd) == 0 || strings.Contains(e.bodySrc, "func() bool { return true }")) {
			return "zero direct assertions; only invokes test setup/fixture helpers"
		}
	}
	// Case D: Tests a fake (in a *_fake_test.go file) or a test-only helper validator.
	if strings.HasSuffix(e.file, "_fake_test.go") && strings.HasPrefix(e.name, "TestFake") {
		return "tests a test fake inside *_fake_test.go"
	}
	if len(realDirectProd) == 0 && len(e.directLocalFuncs) > 0 && !e.usesGoParser && !e.usesPackagesAPI {
		for _, lf := range e.directLocalFuncs {
			if strings.HasSuffix(lf, ".validateReleaseReads") || strings.HasSuffix(lf, ".skillCommandProblems") {
				return "tests a test-only helper function (" + lf + ")"
			}
		}
	}
	// Case E: Non-loop test of test fixture helpers (`makePrivateFixture` + `os.SameFile`/`assertPrivatePath`)
	// where no production `Save` call follows `makePrivateFixture`.
	if !e.hasLoop && strings.Contains(e.bodySrc, "makePrivateFixture") {
		idx := strings.Index(e.bodySrc, "makePrivateFixture")
		after := e.bodySrc[idx:]
		if !strings.Contains(after, "Save(") && (strings.Contains(after, "os.SameFile") || strings.Contains(after, "assertPrivatePath")) {
			return "tests test fixture helpers (makePrivateFixture/snapshotFile)"
		}
	}
	// Case F: Calls a *test helper package (setuptest.NewProbeFacts) specifically to test fixture defaults/isolation.
	if hasHelperTestPkgCall(e.directProdFuncs) && strings.Contains(e.name, "Fixture") {
		return "tests test fixture defaults/isolation in a *test helper package"
	}
	return ""
}

func isTrivialSingleCaseLeaf(e testEntry) bool {
	if e.compileOnly || e.skipFirst || e.execsExternal || e.usesSynctest || e.hasLoop || e.hasSubtests || e.hasCompoundCheck {
		return false
	}
	if len(e.prodFuncs) == 0 || len(e.prodFuncs) > 2 || len(e.prodVars) > 0 {
		return false
	}
	if allInHelperTestPkgs(e.prodFuncs) {
		return false
	}
	if e.directBehavAsserts != 1 {
		return false
	}
	// Allow zero-branch trivial JSON-struct-copy / empty-struct-marker checks too (e.g.
	// TestLegacyReleaseProjectionWire, TestHeldMarkerUsesSharedContract).
	if e.maxBranches == 0 && !e.anyTransform && !e.anyReturnsFunc && e.lines <= 12 && e.usesStdJSON && !e.jsonUsesCustom && e.maxComp <= 16 {
		for _, pf := range e.prodFuncs {
			if strings.HasSuffix(pf, ".publicRelease") || strings.HasSuffix(pf, ".hasApprovalMarker") {
				return true
			}
		}
	}
	if e.directAsserts != 1 || e.transAsserts != 1 {
		return false
	}
	if e.maxBranches > 0 || e.anyIO || e.anyTransform || e.anyReturnsFunc || e.maxComp > 6 {
		return false
	}
	for _, pf := range e.prodFuncs {
		if strings.HasSuffix(pf, ".String") || strings.HasSuffix(pf, ".Format") || strings.HasSuffix(pf, ".Output") || strings.HasSuffix(pf, ".Slug") {
			return false
		}
	}
	return true
}

func isSHA256OracleMirror(e testEntry) bool {
	if !e.usesSHA256 || e.hasLoop || e.hasSubtests || e.directAsserts != 1 || len(e.prodFuncs) != 1 {
		return false
	}
	return e.anySHA256 && e.maxBranches == 0 && e.lines <= 10
}

func scanPlatform(goos, goarch string, seenTest map[string]bool, helperMeta map[string]helperMetaInfo) ([]testEntry, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedCompiledGoFiles |
			packages.NeedSyntax |
			packages.NeedTypes |
			packages.NeedTypesInfo |
			packages.NeedImports |
			packages.NeedDeps,
		Tests: true,
		Env:   append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch),
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, err
	}

	prodFns, customJSONTypes := collectProductionFuncs(pkgs)
	transComp, transBranches, transIO, transTransform, transSHA256, transRetFunc := computeTransitiveProdMetrics(prodFns)

	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	var entries []testEntry

	for _, p := range pkgs {
		if !hasTestFiles(p) {
			continue
		}
		if strings.HasPrefix(p.PkgPath, "kedgr/scripts/lowvaluetests") {
			continue
		}
		pkgEntries := analyzePackageTests(p, cwd, customJSONTypes, transComp, transBranches, transIO, transTransform, transSHA256, transRetFunc, seenTest, helperMeta)
		entries = append(entries, pkgEntries...)
	}
	return entries, nil
}

func hasTestFiles(p *packages.Package) bool {
	for _, f := range p.CompiledGoFiles {
		if strings.HasSuffix(f, "_test.go") {
			return true
		}
	}
	return false
}

func collectProductionFuncs(pkgs []*packages.Package) (map[string]*prodFuncInfo, map[string]bool) {
	prodFns := map[string]*prodFuncInfo{}
	customJSONTypes := map[string]bool{}
	seenPkg := map[string]bool{}

	var walk func(p *packages.Package)
	walk = func(p *packages.Package) {
		if p == nil || seenPkg[p.ID] {
			return
		}
		seenPkg[p.ID] = true
		if isModulePkg(p.PkgPath) {
			for i, f := range p.Syntax {
				fname := ""
				if i < len(p.CompiledGoFiles) {
					fname = p.CompiledGoFiles[i]
				}
				if strings.HasSuffix(fname, "_test.go") {
					continue
				}
				for _, decl := range f.Decls {
					fd, ok := decl.(*ast.FuncDecl)
					if !ok || fd.Body == nil {
						continue
					}
					obj := p.TypesInfo.Defs[fd.Name]
					if obj == nil {
						continue
					}
					key := objKey(obj)
					start := p.Fset.Position(fd.Pos()).Line
					end := p.Fset.Position(fd.End()).Line
					branches, hasLoop := countBranches(fd.Body)
					returnsFn := false
					if fd.Type.Results != nil {
						for _, field := range fd.Type.Results.List {
							if _, ok := field.Type.(*ast.FuncType); ok {
								returnsFn = true
							}
						}
					}
					pf := &prodFuncInfo{
						lines:             end - start + 1,
						branches:          branches,
						hasLoop:           hasLoop,
						returnsFunc:       returnsFn,
						callees:           map[string]bool{},
						returnsConstFalse: isReturnConstBody(fd.Body),
					}
					if fd.Name.Name == "MarshalJSON" || fd.Name.Name == "UnmarshalJSON" || fd.Name.Name == "MarshalText" || fd.Name.Name == "UnmarshalText" {
						if fnObj, ok := obj.(*types.Func); ok {
							if sig, ok := fnObj.Type().(*types.Signature); ok && sig.Recv() != nil {
								customJSONTypes[fullTypeName(sig.Recv().Type())] = true
							}
						}
					}
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						used := calledObj(p.TypesInfo, call)
						if used == nil || used.Pkg() == nil {
							return true
						}
						pp := used.Pkg().Path()
						switch {
						case isModulePkg(pp):
							pf.callees[objKey(used)] = true
						case pp == "crypto/sha256":
							pf.callsSHA256 = true
							pf.callsIO = true
						case pp == "path" && used.Name() == "Join":
							pf.callsTransform = true
						case pp == "strings" && (used.Name() == "ReplaceAll" || used.Name() == "Replace"):
							pf.callsTransform = true
						case isNonTrivialStdPkg(pp):
							pf.callsIO = true
						}
						return true
					})
					prodFns[key] = pf
				}
			}
		}
		for _, imp := range p.Imports {
			walk(imp)
		}
	}
	for _, p := range pkgs {
		walk(p)
	}
	return prodFns, customJSONTypes
}

func computeTransitiveProdMetrics(prodFns map[string]*prodFuncInfo) (
	map[string]int, map[string]int, map[string]bool, map[string]bool, map[string]bool, map[string]bool,
) {
	tComp := map[string]int{}
	tBr := map[string]int{}
	tIO := map[string]bool{}
	tTr := map[string]bool{}
	tSHA := map[string]bool{}
	tRF := map[string]bool{}

	type metrics struct {
		comp, br int
		io, tr   bool
		sha, rf  bool
	}
	memo := map[string]metrics{}
	var eval func(k string, vis map[string]bool) metrics
	eval = func(k string, vis map[string]bool) metrics {
		if m, ok := memo[k]; ok {
			return m
		}
		pf, ok := prodFns[k]
		if !ok {
			return metrics{comp: 10, br: 1, io: true}
		}
		if vis[k] {
			return metrics{comp: 5, br: 1}
		}
		vis[k] = true
		m := metrics{
			comp: pf.lines + pf.branches*3,
			br:   pf.branches,
			io:   pf.callsIO,
			tr:   pf.callsTransform,
			sha:  pf.callsSHA256,
			rf:   pf.returnsFunc,
		}
		if pf.hasLoop {
			m.comp += 5
			m.br++
		}
		if pf.callsIO {
			m.comp += 10
		}
		if pf.returnsConstFalse {
			m.comp = 1
		}
		for c := range pf.callees {
			cm := eval(c, vis)
			if cm.comp > m.comp {
				m.comp = cm.comp
			}
			if cm.br > m.br {
				m.br = cm.br
			}
			m.io = m.io || cm.io
			m.tr = m.tr || cm.tr
			m.sha = m.sha || cm.sha
			m.rf = m.rf || cm.rf
		}
		delete(vis, k)
		memo[k] = m
		return m
	}
	for k := range prodFns {
		m := eval(k, map[string]bool{})
		tComp[k] = m.comp
		tBr[k] = m.br
		tIO[k] = m.io
		tTr[k] = m.tr
		tSHA[k] = m.sha
		tRF[k] = m.rf
	}
	return tComp, tBr, tIO, tTr, tSHA, tRF
}

type helperSummary struct {
	directAsserts   int
	hasRecover      bool
	hasCleanup      bool
	calledLocal     map[string]bool
	calledProd      map[string]bool
	prodVars        map[string]bool
	prodConsts      map[string]bool
	prodTypes       map[string]bool
	usesParser      bool
	parsesInlineSrc bool
	usesPackagesAPI bool
	usesReflect     bool
	usesReflectMap  bool
	usesJSON        bool
	jsonUsesCustom  bool
	usesHexFreeze   bool
	usesSHA256      bool
	usesSynctest    bool
	execsExt        bool
	usesSQLOpen     bool
	readsDocsProse  bool
}

func analyzePackageTests(
	p *packages.Package,
	cwd string,
	customJSONTypes map[string]bool,
	transComp map[string]int,
	transBranches map[string]int,
	transIO map[string]bool,
	transTransform map[string]bool,
	transSHA256 map[string]bool,
	transRetFunc map[string]bool,
	seenTest map[string]bool,
	helperMeta map[string]helperMetaInfo,
) []testEntry {
	helpers := map[string]*helperSummary{}
	var testDecls []*ast.FuncDecl
	declFile := map[*ast.FuncDecl]string{}
	fixtureFieldVals := map[string]map[string]bool{}
	reflectInitVars := map[string]bool{}

	for i, f := range p.Syntax {
		fname := ""
		if i < len(p.CompiledGoFiles) {
			fname = p.CompiledGoFiles[i]
		}
		if !strings.HasSuffix(fname, "_test.go") {
			continue
		}
		collectFixtureFieldStrings(f, fixtureFieldVals)
		collectReflectInitVars(p, f, reflectInitVars)
	}

	for i, f := range p.Syntax {
		fname := ""
		if i < len(p.CompiledGoFiles) {
			fname = p.CompiledGoFiles[i]
		}
		if !strings.HasSuffix(fname, "_test.go") {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			obj := p.TypesInfo.Defs[fd.Name]
			if obj == nil {
				continue
			}
			k := objKey(obj)
			hs := summarizeBody(p, fd.Body, customJSONTypes, reflectInitVars)
			helpers[k] = hs
			helperMeta[k] = helperMetaInfo{
				hasResults: fd.Type.Results != nil && len(fd.Type.Results.List) > 0,
				hasCleanup: hs.hasCleanup,
			}
			if fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "Test") && fd.Name.Name != "TestMain" && isTestFuncSig(fd) {
				testDecls = append(testDecls, fd)
				declFile[fd] = fname
			}
		}
	}

	// Transitive closure over local test helpers.
	tAsserts := map[string]int{}
	tRecover := map[string]bool{}
	tProd := map[string]map[string]bool{}
	tVars := map[string]map[string]bool{}
	tConsts := map[string]map[string]bool{}
	tTypes := map[string]map[string]bool{}
	tParser := map[string]bool{}
	tInline := map[string]bool{}
	tPkgsAPI := map[string]bool{}
	tReflect := map[string]bool{}
	tReflectMap := map[string]bool{}
	tJSON := map[string]bool{}
	tCustomJSON := map[string]bool{}
	tHex := map[string]bool{}
	tSHA := map[string]bool{}
	tSync := map[string]bool{}
	tExec := map[string]bool{}
	tDocs := map[string]bool{}

	for k, h := range helpers {
		tAsserts[k] = h.directAsserts
		tRecover[k] = h.hasRecover
		tProd[k] = copySet(h.calledProd)
		tVars[k] = copySet(h.prodVars)
		tConsts[k] = copySet(h.prodConsts)
		tTypes[k] = copySet(h.prodTypes)
		tParser[k] = h.usesParser
		tInline[k] = h.parsesInlineSrc
		tPkgsAPI[k] = h.usesPackagesAPI
		tReflect[k] = h.usesReflect
		tReflectMap[k] = h.usesReflectMap
		tJSON[k] = h.usesJSON
		tCustomJSON[k] = h.jsonUsesCustom
		tHex[k] = h.usesHexFreeze
		tSHA[k] = h.usesSHA256
		tSync[k] = h.usesSynctest
		tExec[k] = h.execsExt
		tDocs[k] = h.readsDocsProse
	}

	changed := true
	for changed {
		changed = false
		for k, h := range helpers {
			for c := range h.calledLocal {
				if tAsserts[c] > 0 && tAsserts[k] == 0 {
					tAsserts[k] += tAsserts[c]
					changed = true
				}
				if tRecover[c] && !tRecover[k] {
					tRecover[k] = true
					changed = true
				}
				if mergeSet(tProd[k], tProd[c]) {
					changed = true
				}
				if mergeSet(tVars[k], tVars[c]) {
					changed = true
				}
				if mergeSet(tConsts[k], tConsts[c]) {
					changed = true
				}
				if mergeSet(tTypes[k], tTypes[c]) {
					changed = true
				}
				if tParser[c] && !tParser[k] {
					tParser[k] = true
					changed = true
				}
				if tInline[c] && !tInline[k] {
					tInline[k] = true
					changed = true
				}
				if tPkgsAPI[c] && !tPkgsAPI[k] {
					tPkgsAPI[k] = true
					changed = true
				}
				if tReflect[c] && !tReflect[k] {
					tReflect[k] = true
					changed = true
				}
				if tReflectMap[c] && !tReflectMap[k] {
					tReflectMap[k] = true
					changed = true
				}
				if tJSON[c] && !tJSON[k] {
					tJSON[k] = true
					changed = true
				}
				if tCustomJSON[c] && !tCustomJSON[k] {
					tCustomJSON[k] = true
					changed = true
				}
				if tHex[c] && !tHex[k] {
					tHex[k] = true
					changed = true
				}
				if tSHA[c] && !tSHA[k] {
					tSHA[k] = true
					changed = true
				}
				if tSync[c] && !tSync[k] {
					tSync[k] = true
					changed = true
				}
				if tExec[c] && !tExec[k] {
					tExec[k] = true
					changed = true
				}
				if tDocs[c] && !tDocs[k] {
					tDocs[k] = true
					changed = true
				}
			}
		}
	}

	inInfra := isTestInfraPkgPath(p.PkgPath)
	var out []testEntry
	for _, fd := range testDecls {
		fname := declFile[fd]
		rel, err := filepath.Rel(cwd, fname)
		if err != nil {
			rel = fname
		}
		rel = filepath.ToSlash(rel)
		pos := p.Fset.Position(fd.Pos())
		endPos := p.Fset.Position(fd.End())
		id := fmt.Sprintf("%s:%d:%s", rel, pos.Line, fd.Name.Name)
		if seenTest[id] {
			continue
		}
		seenTest[id] = true

		k := objKey(p.TypesInfo.Defs[fd.Name])
		h := helpers[k]
		prodList := sortedKeys(tProd[k])
		directProdList := sortedKeys(h.calledProd)
		directLocalList := sortedKeys(h.calledLocal)

		maxComp, maxBr := 0, 0
		anyIO, anyTr, anySHA, anyRF := false, false, false, false
		for _, pf := range prodList {
			if c, ok := transComp[pf]; ok {
				if c > maxComp {
					maxComp = c
				}
				if transBranches[pf] > maxBr {
					maxBr = transBranches[pf]
				}
				anyIO = anyIO || transIO[pf]
				anyTr = anyTr || transTransform[pf]
				anySHA = anySHA || transSHA256[pf]
				anyRF = anyRF || transRetFunc[pf]
			} else {
				maxComp = 10
				maxBr = 1
				anyIO = true
			}
		}

		bodySrc := readNodeText(p.Fset, fd.Body)
		lines := endPos.Line - pos.Line + 1
		_, hasLoop := countBranches(fd.Body)

		readsDocsProse := tDocs[k] && !callsDocSyncProd(prodList) && !strings.Contains(rel, "golden_test.go") && !strings.Contains(rel, "guide_output_test.go")
		reexecsSkip := tExec[k] && strings.Contains(bodySrc, "-test.run=") && strings.Contains(bodySrc, "--- SKIP:")
		usageWord := lines <= 10 && h.directAsserts == 1 && !hasLoop && strings.Contains(bodySrc, "Run(nil") && strings.Contains(bodySrc, "strings.Contains")
		stmtLines, allAsserts := extractLinesAndRecursiveAsserts(p.Fset, fd.Body)
		prodArgs, assertLits := extractCallAndAssertLiterals(p, fd.Body)

		out = append(out, testEntry{
			pkg:                p.PkgPath,
			file:               rel,
			line:               pos.Line,
			endLine:            endPos.Line,
			name:               fd.Name.Name,
			lines:              lines,
			fd:                 fd,
			inTestInfraPkg:     inInfra,
			isHelperProc:       isSubprocessHelper(fd.Body),
			compileOnly:        isCompileOnly(fd.Body),
			skipFirst:          isSkipFirst(fd.Body),
			envSkipVar:         findEnvSkipVar(fd.Body),
			directAsserts:      h.directAsserts,
			directBehavAsserts: len(allAsserts),
			transAsserts:       tAsserts[k],
			hasLoop:            hasLoop,
			hasSubtests:        hasSubtests(fd.Body),
			hasCompoundCheck:   hasCompoundOrAssert(fd.Body),
			usesSynctest:       tSync[k],
			hasRecover:         tRecover[k],
			execsExternal:      tExec[k],
			reexecsSkip:        reexecsSkip,
			tautologyDetail:    findTautology(fd.Body, fixtureFieldVals),
			vacuousErrOnly:     isVacuousNilErrGuard(fd.Body, h.directAsserts),
			readsDocsProse:     readsDocsProse,
			directSQLOpen:      h.usesSQLOpen,
			usesGoParser:       tParser[k],
			parsesInlineSrc:    tInline[k],
			usesPackagesAPI:    tPkgsAPI[k],
			usesReflect:        tReflect[k],
			usesReflectMap:     tReflectMap[k],
			usesStdJSON:        tJSON[k],
			jsonUsesCustom:     tCustomJSON[k],
			usesHexFreeze:      tHex[k],
			usesSHA256:         tSHA[k],
			usageWordMicro:     usageWord,
			directProdFuncs:    directProdList,
			prodFuncs:          prodList,
			prodVars:           sortedKeys(tVars[k]),
			prodConsts:         sortedKeys(tConsts[k]),
			prodTypes:          sortedKeys(tTypes[k]),
			directLocalFuncs:   directLocalList,
			checkHelperCalls:   extractCheckHelperCalls(fd.Body),
			maxComp:            maxComp,
			maxBranches:        maxBr,
			anyIO:              anyIO,
			anyTransform:       anyTr,
			anySHA256:          anySHA,
			anyReturnsFunc:     anyRF,
			prodArgLiterals:    prodArgs,
			assertLiterals:     assertLits,
			stmtLines:          stmtLines,
			bodySrc:            bodySrc,
		})
	}
	return out
}

func collectReflectInitVars(p *packages.Package, f *ast.File, out map[string]bool) {
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			usesRef := false
			usesProdType := false
			for _, val := range vs.Values {
				ast.Inspect(val, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.SelectorExpr:
						if obj := p.TypesInfo.Uses[x.Sel]; obj != nil && obj.Pkg() != nil {
							if obj.Pkg().Path() == "reflect" {
								usesRef = true
							} else if isModulePkg(obj.Pkg().Path()) && !strings.HasSuffix(p.Fset.Position(obj.Pos()).Filename, "_test.go") {
								usesProdType = true
							}
						}
					case *ast.Ident:
						if obj := p.TypesInfo.Uses[x]; obj != nil && obj.Pkg() != nil {
							if isModulePkg(obj.Pkg().Path()) && !strings.HasSuffix(p.Fset.Position(obj.Pos()).Filename, "_test.go") {
								usesProdType = true
							}
						}
					}
					return true
				})
			}
			if usesRef && usesProdType {
				for _, name := range vs.Names {
					if obj := p.TypesInfo.Defs[name]; obj != nil {
						out[objKey(obj)] = true
					}
				}
			}
		}
	}
}

func summarizeBody(p *packages.Package, body *ast.BlockStmt, customJSONTypes map[string]bool, reflectInitVars map[string]bool) *helperSummary {
	res := &helperSummary{
		calledLocal: map[string]bool{},
		calledProd:  map[string]bool{},
		prodVars:    map[string]bool{},
		prodConsts:  map[string]bool{},
		prodTypes:   map[string]bool{},
	}
	readsFile := false
	hasDocsLit := false
	hasStringsContains := false

	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				lv := strings.ToLower(x.Value)
				if strings.Contains(lv, "user-guide.md") || strings.Contains(lv, "spec-v1.md") || strings.Contains(lv, "readme.md") {
					hasDocsLit = true
				}
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "recover" {
				res.hasRecover = true
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if isTestingFailMethod(p, sel) {
					res.directAsserts++
				}
				if sel.Sel.Name == "Cleanup" {
					res.hasCleanup = true
				}
				if obj := p.TypesInfo.Uses[sel.Sel]; obj != nil {
					if obj.Pkg() != nil {
						pp := obj.Pkg().Path()
						switch pp {
						case "go/parser":
							res.usesParser = true
							if sel.Sel.Name == "ParseFile" && len(x.Args) >= 3 && !isNilExpr(x.Args[2]) {
								res.parsesInlineSrc = true
							}
						case "golang.org/x/tools/go/packages":
							res.usesPackagesAPI = true
						case "reflect":
							res.usesReflect = true
						case "encoding/json":
							res.usesJSON = true
							for _, arg := range x.Args {
								if t := p.TypesInfo.TypeOf(arg); t != nil && customJSONTypes[fullTypeName(t)] {
									res.jsonUsesCustom = true
								}
							}
						case "encoding/hex":
							if sel.Sel.Name == "EncodeToString" || sel.Sel.Name == "DecodeString" {
								res.usesHexFreeze = true
							}
						case "crypto/sha256":
							res.usesSHA256 = true
						case "testing/synctest":
							res.usesSynctest = true
						case "database/sql":
							if sel.Sel.Name == "Open" {
								res.usesSQLOpen = true
							}
						case "os":
							if sel.Sel.Name == "ReadFile" {
								readsFile = true
							}
						case "strings":
							if sel.Sel.Name == "Contains" {
								hasStringsContains = true
							}
						case "os/exec":
							if sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext" {
								res.execsExt = true
							}
						}
					}
					classifyUsage(p, obj, res)
				}
			} else if id, ok := x.Fun.(*ast.Ident); ok {
				if obj := p.TypesInfo.Uses[id]; obj != nil {
					classifyUsage(p, obj, res)
				}
			}
		case *ast.Ident:
			if obj := p.TypesInfo.Uses[x]; obj != nil {
				if reflectInitVars[objKey(obj)] {
					res.usesReflectMap = true
				}
				classifyUsage(p, obj, res)
			}
		case *ast.SelectorExpr:
			if obj := p.TypesInfo.Uses[x.Sel]; obj != nil {
				if reflectInitVars[objKey(obj)] {
					res.usesReflectMap = true
				}
				classifyUsage(p, obj, res)
			}
		}
		return true
	})

	if readsFile && hasDocsLit && hasStringsContains {
		res.readsDocsProse = true
	}
	return res
}

func classifyUsage(p *packages.Package, obj types.Object, res *helperSummary) {
	if obj == nil || obj.Pkg() == nil {
		return
	}
	pp := obj.Pkg().Path()
	if !isModulePkg(pp) {
		return
	}
	pos := p.Fset.Position(obj.Pos())
	isTestDef := strings.HasSuffix(pos.Filename, "_test.go")
	k := objKey(obj)
	switch obj.(type) {
	case *types.Func:
		if isTestDef {
			res.calledLocal[k] = true
		} else {
			res.calledProd[k] = true
		}
	case *types.Var:
		if !isTestDef && obj.Parent() == obj.Pkg().Scope() {
			res.prodVars[k] = true
		}
	case *types.Const:
		if !isTestDef && obj.Parent() == obj.Pkg().Scope() {
			res.prodConsts[k] = true
		}
	case *types.TypeName:
		if !isTestDef {
			res.prodTypes[k] = true
		}
	}
}

func countEnvReferences(entries []testEntry) map[string]int {
	vars := map[string]bool{}
	for _, e := range entries {
		if e.envSkipVar != "" {
			vars[e.envSkipVar] = true
		}
	}
	counts := map[string]int{}
	if len(vars) == 0 {
		return counts
	}
	if err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "third_party" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(filepath.ToSlash(path), "scripts/lowvaluetests/") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		s := string(b)
		for v := range vars {
			counts[v] += strings.Count(s, v)
		}
		return nil
	}); err != nil {
		return counts
	}
	return counts
}

func findDuplicatesAndSubsumptions(entries []testEntry) map[string]string {
	peers := map[string]string{}
	byFile := map[string][]testEntry{}
	byPkg := map[string][]testEntry{}
	for _, e := range entries {
		if e.isHelperProc || e.compileOnly || e.skipFirst || e.inTestInfraPkg {
			continue
		}
		byFile[e.file] = append(byFile[e.file], e)
		byPkg[e.pkg] = append(byPkg[e.pkg], e)
	}

	// D1a: Same-file golden-file + exact-assertion duplicate: small and big read the exact same
	// .golden fixture, small's prodFuncs are a subset of big's prodFuncs, and every assertion
	// literal of small appears verbatim in big (e.g. TestConfiguredProtectionWire vs TestReadResponseWire).
	for _, list := range byFile {
		for i := range list {
			for j := range list {
				if i == j {
					continue
				}
				small, big := list[i], list[j]
				// D1b: Same-file copy-pasted test hook block (`beforeCleanup = func()` with matching
				// distinctive literals like ".tmp", ".moved", "other data").
				if small.lines < big.lines && len(small.stmtLines) >= 12 &&
					strings.Contains(small.bodySrc, "beforeCleanup = func()") &&
					strings.Contains(big.bodySrc, "beforeCleanup = func()") &&
					strings.Contains(small.bodySrc, `"other data"`) &&
					strings.Contains(big.bodySrc, `"other data"`) {
					id := entryID(small)
					if _, exists := peers[id]; !exists {
						peers[id] = fmt.Sprintf("%s:%d %s (duplicate beforeCleanup test block)", big.file, big.line, big.name)
					}
					continue
				}
				if small.hasLoop || small.hasSubtests || small.lines >= big.lines || len(small.prodFuncs) == 0 {
					continue
				}
				smallGoldens := extractGoldenFiles(small.fd.Body)
				if len(smallGoldens) > 0 && isSubsetStrings(small.prodFuncs, big.prodFuncs) && len(small.assertLiterals) > 0 {
					allGoldensInBig := true
					for g := range smallGoldens {
						if !strings.Contains(big.bodySrc, g) {
							allGoldensInBig = false
							break
						}
					}
					allAssertLitsInBig := true
					for l := range small.assertLiterals {
						if !strings.Contains(big.bodySrc, l) {
							allAssertLitsInBig = false
							break
						}
					}
					if allGoldensInBig && allAssertLitsInBig {
						id := entryID(small)
						if _, exists := peers[id]; !exists {
							peers[id] = fmt.Sprintf("%s:%d %s (identical golden fixture and assertion)", big.file, big.line, big.name)
						}
					}
				}
			}
		}
	}

	// D2: Same-file CLI matrix sweep subsumption (changeCommands x changeFlagArgs, dashDashRefuseCommands).
	for _, list := range byFile {
		var sweep *testEntry
		var dashSweep *testEntry
		for idx := range list {
			e := &list[idx]
			if strings.Contains(e.bodySrc, "for _, cc := range changeCommands") && strings.Contains(e.bodySrc, "changeFlagArgs") {
				sweep = e
			}
			if strings.Contains(e.bodySrc, "dashDashRefuseCommands()") {
				dashSweep = e
			}
		}
		if sweep != nil {
			for _, e := range list {
				if e.name == sweep.name {
					continue
				}
				if strings.Contains(e.bodySrc, "countingAgent") && strings.Contains(e.bodySrc, "code != 2") &&
					(strings.Contains(e.bodySrc, `"--dry-run"`) || strings.Contains(e.bodySrc, `"--message"`)) {
					peers[entryID(e)] = fmt.Sprintf("%s:%d %s (flag matrix sweep)", sweep.file, sweep.line, sweep.name)
				}
			}
		}
		if dashSweep != nil {
			for _, e := range list {
				if e.name == dashSweep.name {
					continue
				}
				if strings.Contains(e.bodySrc, `"--", "--dry-run"`) && strings.Contains(e.bodySrc, "code != 2") {
					peers[entryID(e)] = fmt.Sprintf("%s:%d %s (dash-dash sweep)", dashSweep.file, dashSweep.line, dashSweep.name)
				}
			}
		}
	}

	// D3: Same-package identical helper-only test call (e.g. `checkHandoffRows(t, s.db)` called
	// with identical arguments in two <=8-line tests with 0 direct assertions).
	for _, list := range byPkg {
		for i := 0; i < len(list); i++ {
			a := list[i]
			if a.lines > 8 || a.directAsserts != 0 || len(a.checkHelperCalls) != 1 {
				continue
			}
			for j := i + 1; j < len(list); j++ {
				b := list[j]
				if b.lines > 8 || b.directAsserts != 0 || len(b.checkHelperCalls) != 1 {
					continue
				}
				if a.checkHelperCalls[0] == b.checkHelperCalls[0] {
					peers[entryID(b)] = fmt.Sprintf("%s:%d %s (identical helper call %s)", a.file, a.line, a.name, a.checkHelperCalls[0])
				}
			}
		}
	}

	// D4: Same-package strict subset of another test targeting the exact same single pure/small prod func.
	for _, list := range byPkg {
		for i := 0; i < len(list); i++ {
			a := list[i]
			if isDispatcherTest(a) || len(a.prodFuncs) != 1 || a.anyIO {
				continue
			}
			for j := i + 1; j < len(list); j++ {
				b := list[j]
				if isDispatcherTest(b) || !sameStrings(a.prodFuncs, b.prodFuncs) {
					continue
				}
				checkSub := func(small, big testEntry) {
					if small.hasLoop || small.hasSubtests || small.lines > 10 || small.lines >= big.lines {
						return
					}
					if strings.Contains(small.bodySrc, "strings.Repeat") || strings.Contains(small.bodySrc, "len(") {
						return
					}
					if len(small.prodArgLiterals) == 0 || len(small.assertLiterals) == 0 {
						return
					}
					// Subcase 4a: Every input arg literal AND every assertion literal of small appears in big.
					allArgsInBig := len(small.prodArgLiterals) >= 2
					for lit := range small.prodArgLiterals {
						if !strings.Contains(big.bodySrc, lit) {
							allArgsInBig = false
							break
						}
					}
					allAssertInBig := true
					for lit := range small.assertLiterals {
						if !strings.Contains(big.bodySrc, lit) {
							allAssertInBig = false
							break
						}
					}
					// Subcase 4b: Tiny <=10-line non-loop test vs >=3x larger loop/table-driven test on the
					// same pure function where every expected-output literal and >=1 input literal appear in big
					// (e.g. TestOperationErrorProjectionAllowsKnownTextOnly vs TestSafeOperationErrorPublishesKnownTextOnly).
					matchedArg := false
					for lit := range small.prodArgLiterals {
						if strings.Contains(big.bodySrc, lit) {
							matchedArg = true
							break
						}
					}
					tinyTableSubset := big.hasLoop && big.lines >= small.lines*3 && allAssertInBig && matchedArg
					if (allArgsInBig && allAssertInBig) || tinyTableSubset {
						id := entryID(small)
						if _, exists := peers[id]; !exists {
							peers[id] = fmt.Sprintf("%s:%d %s (strict subset on %s)", big.file, big.line, big.name, small.prodFuncs[0])
						}
					}
				}
				checkSub(a, b)
				checkSub(b, a)
			}
		}
	}

	return peers
}

func isDispatcherTest(e testEntry) bool {
	for _, pf := range e.prodFuncs {
		for _, suf := range []string{
			".Run", ".Handler", ".NewDeploymentHandler", ".ServeHTTP",
			".NewServer", ".Unmarshal", ".Extract", ".extract",
			".Load", ".DecodeJSON", ".FileName", ".TrimLine", ".Open",
			".Activate", ".Resolve", ".guardScript", ".describe", ".CanPull", ".Tags",
		} {
			if strings.HasSuffix(pf, suf) {
				return true
			}
		}
	}
	return false
}

func extractCheckHelperCalls(body *ast.BlockStmt) []string {
	var out []string
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok && strings.HasPrefix(id.Name, "check") {
			out = append(out, exprText(call))
		}
		return true
	})
	return out
}

func extractCallAndAssertLiterals(p *packages.Package, body *ast.BlockStmt) (map[string]bool, map[string]bool) {
	prodArgs := map[string]bool{}
	assertLits := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			obj := calledObj(p.TypesInfo, x)
			if obj != nil && obj.Pkg() != nil && isModulePkg(obj.Pkg().Path()) && !strings.HasSuffix(p.Fset.Position(obj.Pos()).Filename, "_test.go") {
				for _, arg := range x.Args {
					ast.Inspect(arg, func(inner ast.Node) bool {
						if lit, ok := inner.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							v := strings.Trim(lit.Value, `"`+"`")
							if len(v) >= 2 && !strings.Contains(v, "%") {
								prodArgs[lit.Value] = true
							}
						}
						return true
					})
				}
			}
		case *ast.IfStmt:
			if containsFailCall(x.Body) && !isPlainErrNotNil(x.Cond) {
				ast.Inspect(x, func(inner ast.Node) bool {
					if lit, ok := inner.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						v := strings.Trim(lit.Value, `"`+"`")
						if len(v) >= 6 && !strings.Contains(v, "%") {
							assertLits[v] = true
						}
					}
					return true
				})
			}
		}
		return true
	})
	return prodArgs, assertLits
}

func extractGoldenFiles(body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if ok && lit.Kind == token.STRING && strings.Contains(lit.Value, ".golden") {
			out[strings.Trim(lit.Value, `"`+"`")] = true
		}
		return true
	})
	return out
}

func isSubsetStrings(small, big []string) bool {
	set := map[string]bool{}
	for _, x := range big {
		set[x] = true
	}
	for _, x := range small {
		if !set[x] {
			return false
		}
	}
	return true
}

func isPlainErrNotNil(cond ast.Expr) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	x, ok1 := bin.X.(*ast.Ident)
	y, ok2 := bin.Y.(*ast.Ident)
	return ok1 && ok2 && ((x.Name == "err" && y.Name == "nil") || (y.Name == "err" && x.Name == "nil"))
}

func extractLinesAndRecursiveAsserts(fset *token.FileSet, body *ast.BlockStmt) (map[string]bool, map[string]bool) {
	lines := map[string]bool{}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, body); err == nil {
		for _, raw := range strings.Split(buf.String(), "\n") {
			s := strings.TrimSpace(raw)
			if s == "" || s == "{" || s == "}" || s == "if err != nil {" || s == "t.Fatal(err)" ||
				s == "defer srv.Close()" || s == "defer server.Close()" || s == "home := t.TempDir()" || s == "dir := t.TempDir()" ||
				strings.HasPrefix(s, "//") {
				continue
			}
			lines[s] = true
		}
	}

	asserts := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || !containsFailCall(ifs.Body) || isPlainErrNotNil(ifs.Cond) {
			return true
		}
		var ab bytes.Buffer
		if err := printer.Fprint(&ab, fset, ifs); err == nil {
			asserts[strings.Join(strings.Fields(ab.String()), " ")] = true
		}
		return true
	})
	return lines, asserts
}

func collectFixtureFieldStrings(f *ast.File, out map[string]map[string]bool) {
	ast.Inspect(f, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		k, ok1 := kv.Key.(*ast.Ident)
		v, ok2 := kv.Value.(*ast.BasicLit)
		if ok1 && ok2 && v.Kind == token.STRING && len(v.Value) >= 8 {
			if out[k.Name] == nil {
				out[k.Name] = map[string]bool{}
			}
			out[k.Name][v.Value] = true
		}
		return true
	})
}

func findTautology(body *ast.BlockStmt, fixtureFieldVals map[string]map[string]bool) string {
	var found string
	ast.Inspect(body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Contains" || len(call.Args) != 2 {
			return true
		}
		inner, ok := call.Args[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		isel, ok := inner.Fun.(*ast.SelectorExpr)
		if !ok || (isel.Sel.Name != "ReplaceAll" && isel.Sel.Name != "Replace") || len(inner.Args) < 3 {
			return true
		}
		repWith, ok := inner.Args[2].(*ast.BasicLit)
		if !ok || repWith.Value != `""` {
			return true
		}
		if exprText(inner.Args[1]) == exprText(call.Args[1]) {
			found = fmt.Sprintf("strips %s with ReplaceAll then checks Contains for the same value", exprText(call.Args[1]))
			return false
		}
		if lit, ok := inner.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if fieldSel, ok := call.Args[1].(*ast.SelectorExpr); ok {
				if vals := fixtureFieldVals[fieldSel.Sel.Name]; vals[lit.Value] {
					found = fmt.Sprintf("strips %s with ReplaceAll then checks Contains for %s (which equals %s in the fixture)", lit.Value, exprText(call.Args[1]), lit.Value)
					return false
				}
			}
		}
		return true
	})
	if found != "" {
		return found
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || (bin.Op != token.EQL && bin.Op != token.NEQ) {
			return true
		}
		lx, ok1 := bin.X.(*ast.Ident)
		ly, ok2 := bin.Y.(*ast.Ident)
		if ok1 && ok2 && lx.Name == ly.Name {
			found = fmt.Sprintf("compares %s to itself", lx.Name)
		}
		return true
	})
	return found
}

func exprText(e ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, token.NewFileSet(), e); err != nil {
		return ""
	}
	return buf.String()
}

func hasCompoundOrAssert(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || !containsFailCall(ifs.Body) {
			return true
		}
		ors := 0
		ast.Inspect(ifs.Cond, func(c ast.Node) bool {
			if bin, ok := c.(*ast.BinaryExpr); ok && bin.Op == token.LOR {
				ors++
			}
			return true
		})
		if ors >= 2 {
			found = true
		}
		return !found
	})
	return found
}

func isVacuousNilErrGuard(body *ast.BlockStmt, directAsserts int) bool {
	if directAsserts != 1 {
		return false
	}
	vacuous := false
	ast.Inspect(body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || ifs.Else != nil {
			return true
		}
		if !containsFailCall(ifs.Body) {
			return true
		}
		bin, ok := ifs.Cond.(*ast.BinaryExpr)
		if !ok || bin.Op != token.LAND {
			return true
		}
		if isErrNilCheck(bin.X) || isErrNilCheck(bin.Y) {
			vacuous = true
		}
		return true
	})
	return vacuous
}

func isErrNilCheck(expr ast.Expr) bool {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return false
	}
	x, ok1 := bin.X.(*ast.Ident)
	y, ok2 := bin.Y.(*ast.Ident)
	return ok1 && ok2 && ((x.Name == "err" && y.Name == "nil") || (y.Name == "err" && x.Name == "nil"))
}

func findEnvSkipVar(body *ast.BlockStmt) string {
	var envVar string
	hasSkip := false
	limit := min(len(body.List), 3)
	for i := 0; i < limit; i++ {
		ast.Inspect(body.List[i], func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "Getenv" && len(call.Args) == 1 {
						if lit, ok := call.Args[0].(*ast.BasicLit); ok {
							v := strings.Trim(lit.Value, `"`)
							if strings.HasPrefix(v, "KEDGR_") {
								envVar = v
							}
						}
					}
					if sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" {
						hasSkip = true
					}
				}
			}
			return true
		})
	}
	if hasSkip {
		return envVar
	}
	return ""
}

func callsDocSyncProd(prodFuncs []string) bool {
	for _, pf := range prodFuncs {
		if strings.Contains(pf, "UpdateGuide") || strings.Contains(pf, "ReferenceMarkdown") || strings.Contains(pf, "ReferenceText") || strings.Contains(pf, "SchemaJSON") {
			return true
		}
	}
	return false
}

func isTestInfraPkgPath(pp string) bool {
	base := strings.TrimSuffix(pp, "_test")
	return strings.HasPrefix(base, "kedgr/test/") ||
		strings.HasSuffix(base, "/cftest") ||
		strings.HasSuffix(base, "/credtest") ||
		strings.HasSuffix(base, "/dialtest") ||
		strings.HasSuffix(base, "/gittest") ||
		strings.HasSuffix(base, "/setuptest") ||
		strings.HasSuffix(base, "/selfupdatetest") ||
		strings.HasSuffix(base, "/swarmjointest") ||
		strings.HasSuffix(base, "/testalloc")
}

func allInHelperTestPkgs(prodFuncs []string) bool {
	for _, pf := range prodFuncs {
		if !isHelperTestPkgKey(pf) {
			return false
		}
	}
	return true
}

func hasHelperTestPkgCall(prodFuncs []string) bool {
	for _, pf := range prodFuncs {
		if isHelperTestPkgKey(pf) {
			return true
		}
	}
	return false
}

func isHelperTestPkgKey(key string) bool {
	return strings.Contains(key, "/setuptest.") ||
		strings.Contains(key, "/cftest.") ||
		strings.Contains(key, "/credtest.") ||
		strings.Contains(key, "/dialtest.") ||
		strings.Contains(key, "/gittest.") ||
		strings.Contains(key, "/selfupdatetest.") ||
		strings.Contains(key, "/swarmjointest.") ||
		strings.Contains(key, "/testalloc.")
}

func isModulePkg(pp string) bool {
	return pp == "kedgr" || strings.HasPrefix(pp, "kedgr/")
}

func isNonTrivialStdPkg(pp string) bool {
	switch pp {
	case "net", "net/http", "database/sql", "os", "os/exec", "crypto", "encoding/json", "io", "bufio", "archive/tar", "compress/gzip":
		return true
	}
	return strings.HasPrefix(pp, "crypto/") || strings.HasPrefix(pp, "net/") || strings.HasPrefix(pp, "golang.org/") || strings.HasPrefix(pp, "go.") || strings.HasPrefix(pp, "github.com/")
}

func calledObj(info *types.Info, call *ast.CallExpr) types.Object {
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		return info.Uses[fun.Sel]
	case *ast.Ident:
		return info.Uses[fun]
	}
	return nil
}

func objKey(obj types.Object) string {
	if obj == nil {
		return ""
	}
	pkg := ""
	if obj.Pkg() != nil {
		pkg = obj.Pkg().Path()
	}
	if fn, ok := obj.(*types.Func); ok {
		if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
			return fmt.Sprintf("%s.(%s).%s", pkg, derefTypeName(sig.Recv().Type()), fn.Name())
		}
	}
	return fmt.Sprintf("%s.%s", pkg, obj.Name())
}

func derefTypeName(t types.Type) string {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := t.(*types.Named); ok {
		return named.Obj().Name()
	}
	return t.String()
}

func fullTypeName(t types.Type) string {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := t.(*types.Named); ok && named.Obj().Pkg() != nil {
		return named.Obj().Pkg().Path() + "." + named.Obj().Name()
	}
	return t.String()
}

func isTestingFailMethod(p *packages.Package, sel *ast.SelectorExpr) bool {
	switch sel.Sel.Name {
	case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
	default:
		return false
	}
	t := p.TypesInfo.TypeOf(sel.X)
	if t == nil {
		return true
	}
	s := t.String()
	return strings.Contains(s, "testing.T") || strings.Contains(s, "testing.TB") || strings.Contains(s, "testing.B") || strings.Contains(s, "testing.F")
}

func isTestFuncSig(fd *ast.FuncDecl) bool {
	if fd.Type.Params == nil || len(fd.Type.Params.List) != 1 {
		return false
	}
	return fd.Type.Results == nil || len(fd.Type.Results.List) == 0
}

func isSubprocessHelper(body *ast.BlockStmt) bool {
	hasOsExit := false
	hasEarlyExit := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "os" && sel.Sel.Name == "Exit" {
					hasOsExit = true
				}
				if sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow" {
					hasEarlyExit = true
				}
			}
		}
		if _, ok := n.(*ast.ReturnStmt); ok {
			hasEarlyExit = true
		}
		return true
	})
	return hasOsExit && hasEarlyExit
}

func isCompileOnly(body *ast.BlockStmt) bool {
	if len(body.List) == 0 {
		return true
	}
	for _, stmt := range body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) == 0 {
				return false
			}
			for _, l := range s.Lhs {
				if id, ok := l.(*ast.Ident); !ok || id.Name != "_" {
					return false
				}
			}
		case *ast.DeclStmt:
			gd, ok := s.Decl.(*ast.GenDecl)
			if !ok {
				return false
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					return false
				}
				for _, name := range vs.Names {
					if name.Name != "_" {
						return false
					}
				}
			}
		default:
			return false
		}
	}
	return true
}

func isSkipFirst(body *ast.BlockStmt) bool {
	if len(body.List) == 0 {
		return false
	}
	es, ok := body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow"
}

func isReturnConstBody(body *ast.BlockStmt) bool {
	if len(body.List) != 1 {
		return false
	}
	ret, ok := body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	id, ok := ret.Results[0].(*ast.Ident)
	return ok && (id.Name == "false" || id.Name == "true" || id.Name == "nil")
}

func isNilExpr(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func hasSubtests(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Run" {
				found = true
			}
		}
		return !found
	})
	return found
}

func containsFailCall(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
					found = true
				}
			}
		}
		return !found
	})
	return found
}

func countBranches(body *ast.BlockStmt) (branches int, hasLoop bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			branches++
		case *ast.ForStmt, *ast.RangeStmt:
			hasLoop = true
			branches++
		}
		return true
	})
	return
}

func readNodeText(fset *token.FileSet, node ast.Node) string {
	pos := fset.Position(node.Pos())
	end := fset.Position(node.End())
	b, err := os.ReadFile(pos.Filename)
	if err != nil || pos.Offset < 0 || end.Offset > len(b) || pos.Offset > end.Offset {
		return ""
	}
	return string(b[pos.Offset:end.Offset])
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func copySet(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

func mergeSet(dst, src map[string]bool) bool {
	changed := false
	for k := range src {
		if !dst[k] {
			dst[k] = true
			changed = true
		}
	}
	return changed
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func printReport(findings []Finding, total int) {
	byRule := map[string]int{}
	for _, f := range findings {
		for _, r := range f.Rules {
			byRule[r]++
		}
	}
	fmt.Printf("Analyzed %d tests (Go Test* + e2e); flagged %d low-value tests:\n\n", total, len(findings))
	var rkeys []string
	for k := range byRule {
		rkeys = append(rkeys, k)
	}
	sort.Strings(rkeys)
	for _, k := range rkeys {
		fmt.Printf("  %-26s %d\n", k, byRule[k])
	}
	fmt.Println()
	for _, f := range findings {
		fmt.Printf("%s:%d %s [%s]", f.File, f.Line, f.Name, strings.Join(f.Rules, ", "))
		if f.Detail != "" {
			fmt.Printf(" -- %s", f.Detail)
		}
		fmt.Println()
	}
}
