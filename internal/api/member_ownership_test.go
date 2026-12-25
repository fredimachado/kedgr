package api

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// The scan recognizes member syntax and single-write local string bindings.
// Calls through arbitrary helpers still need review.
func TestAgentJSONMemberOwnership(t *testing.T) {
	fset := token.NewFileSet()
	parse := func(dir string) []*ast.File {
		t.Helper()
		paths, err := filepath.Glob(filepath.Join("..", dir, "*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("find sources in %s: %v", dir, err)
		}
		var files []*ast.File
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") || (dir == "agent" && filepath.Base(path) != "routes.go" && filepath.Base(path) != "approvals.go" && filepath.Base(path) != "requestbody.go") {
				continue
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
		return files
	}
	owned := map[string]bool{}
	for _, dir := range []string{"api", "logs", "metrics", "session"} {
		for _, file := range parse(dir) {
			ast.Inspect(file, func(n ast.Node) bool {
				if field, ok := n.(*ast.Field); ok && field.Tag != nil {
					owned[strings.ToLower(jsonTagName(field.Tag))] = true
				}
				return true
			})
		}
	}

	// Each occurrence belongs to the named declaration's local format.
	allowed := map[string]int{
		// CLI configuration. The host label is local display metadata.
		"agentclient/agentclient.go:Environment:tag:host": 1,
		// CLI arguments, query parameters and command output.
		"agentclient/agentclient.go:ChoiceValue:tag:value":         1,
		"agentclient/agentclient.go:ChoiceValue:tag:from":          1,
		"agentclient/agentclient.go:TargetDetails:tag:project":     1,
		"agentclient/agentclient.go:TargetDetails:tag:environment": 1,
		"cli/context_tree.go:contextListRow:tag:check":             1,
		"cli/backups.go:runBackupCommand:map key:backup":           1,
		"cli/context_tree.go:contextListRow:tag:environment":       1,
		"cli/context_tree.go:contextListRow:tag:project":           1,
		"cli/deploy.go:changeFlags:map key:destroy":                1,
		"cli/deploy.go:changeFlags:map key:diagnostics":            1,
		"cli/deploy.go:changeFlags:map key:exec":                   1,
		"cli/deploy.go:changeFlags:map key:remove":                 1,
		"cli/deploy.go:changeFlags:map key:restore":                1,
		"cli/deploy.go:changeFlags:map key:run":                    1,
		"cli/deploy.go:withChecks:index:checks":                    1,
		"cli/deployall.go:runDeployAll:map key:apps":               1,
		"cli/deployall.go:deployAllEntry:tag:app":                  1,
		"cli/deployall.go:deployAllEntry:tag:result":               1,
		"cli/deployall.go:deployAllEntry:tag:state":                1,
		"cli/keysave.go:runKeySave:tag:status":                     1,
		"cli/keysave.go:runKeySave:tag:path":                       1,
		"cli/update.go:updateReport:tag:ok":                        1,
		"cli/update.go:updateReport:tag:status":                    1,
		"cli/update.go:updateReport:tag:current":                   1,
		"cli/update.go:updateReport:tag:version":                   1,
		"cli/update.go:updateReport:tag:path":                      1,
		"cli/update.go:updateReport:tag:previous":                  1,
		"cli/update.go:updateReport:tag:error":                     1,
		"cli/server.go:serverOpReport:tag:action":                  1,
		"cli/server.go:serverOpReport:tag:detail":                  1,
		"cli/server.go:serverOpReport:tag:dry_run":                 1,
		"cli/server.go:serverOpReport:tag:environment":             1,
		"cli/server.go:serverOpReport:tag:error":                   1,
		"cli/server.go:serverOpReport:tag:ok":                      1,
		"cli/server.go:serverOpReport:tag:server":                  1,
		"cli/setup.go:setupReport:tag:dry_run":                     1,
		"cli/setup.go:setupReport:tag:environment":                 1,
		"cli/setup.go:setupReport:tag:ok":                          1,
		"cli/setup.go:setupReport:tag:project":                     1,
		"cli/setup.go:setupReport:tag:remove":                      1,
		"cli/setup.go:setupReport:tag:server":                      1,
		"cli/setup.go:setupReport:tag:steps":                       1,
		"cli/setup.go:setupReport:tag:target":                      1,
		"cli/setup.go:setupReport:tag:token":                       1,
		"cli/migrate.go:migrateReport:tag:dry_run":                 1,
		"cli/migrate.go:migrateReport:tag:environment":             1,
		"cli/migrate.go:migrateReport:tag:ok":                      1,
		"cli/migrate.go:migrateReport:tag:project":                 1,
		"cli/migrate.go:migrateReport:tag:steps":                   1,
		"cli/migrate.go:migrateReport:tag:volumes":                 1,
		"cli/migrate.go:migrateVolumeStay:tag:name":                1,
		"cli/migrate.go:migrateVolumeStay:tag:reason":              1,
		"cli/version.go:runVersion:tag:version":                    1,
		"cli/agent_error.go:connectionFailure:tag:code":            1,
		"cli/agent_error.go:connectionFailure:tag:reason":          1,
		"cli/agent_error.go:connectionFailure:tag:request_id":      1,
		"cli/secretset.go:cloudflarePermission:tag:key":            1,
		"cli/secretset.go:cloudflarePermission:tag:type":           1,
		"cli/secretimport.go:runSecretList:tag:secrets":            1,
		"cli/secretimport.go:runSecretList:tag:missing":            1,
		"cli/cloudflare.go:cloudflareLoginResult:tag:expires_at":   1,
		"cli/cloudflare.go:cloudflareLoginResult:tag:state":        1,

		// Cloudflare discovery uses a local CLI projection, not agent JSON.
		"cli/cloudflare_discovery.go:cloudflareDiscoveryAccount:tag:id":      1,
		"cli/cloudflare_discovery.go:cloudflareDiscoveryAccount:tag:name":    1,
		"cli/cloudflare_discovery.go:cloudflareDiscoveryZone:tag:account_id": 1,
		"cli/cloudflare_discovery.go:cloudflareDiscoveryZone:tag:id":         1,
		"cli/cloudflare_discovery.go:cloudflareDiscoveryZone:tag:name":       1,
		"cli/cloudflare_discovery.go:cloudflareDiscoveryZone:tag:status":     1,

		// Top-level CLI command names used in help output.
		"cli/alias.go:commandSummaries:map key:agent":       1,
		"cli/alias.go:commandSummaries:map key:backup":      1,
		"cli/alias.go:commandSummaries:map key:checks":      1,
		"cli/alias.go:commandSummaries:map key:cloudflare":  1,
		"cli/alias.go:commandSummaries:map key:completion":  1,
		"cli/alias.go:commandSummaries:map key:destroy":     1,
		"cli/alias.go:commandSummaries:map key:diagnostics": 1,
		"cli/alias.go:commandSummaries:map key:exec":        1,
		"cli/alias.go:commandSummaries:map key:ingress":     1,
		"cli/alias.go:commandSummaries:map key:job":         1,
		"cli/alias.go:commandSummaries:map key:jobs":        1,
		"cli/alias.go:commandSummaries:map key:key":         1,
		"cli/alias.go:commandSummaries:map key:logs":        1,
		"cli/alias.go:commandSummaries:map key:node":        1,
		"cli/alias.go:commandSummaries:map key:remove":      1,
		"cli/alias.go:commandSummaries:map key:restore":     1,
		"cli/alias.go:commandSummaries:map key:run":         1,
		"cli/alias.go:commandSummaries:map key:server":      1,
		"cli/alias.go:commandSummaries:map key:token":       1,
		"cli/alias.go:commandSummaries:map key:version":     1,
		// CLI subcommands and operation state values.
		"cli/context.go:contextCommands:map key:current":           1,
		"cli/context.go:contextCommands:map key:remove":            1,
		"cli/cloudflare.go:cloudflareCommands:map key:status":      1,
		"cli/deploy.go:changeKey:switch:ingress":                   1,
		"cli/deploy.go:changeKey:switch:key":                       1,
		"cli/deploy.go:changeKey:switch:job":                       1,
		"cli/deploy.go:changeKey:switch:backup":                    1,
		"cli/deploy.go:changeKey:switch:token":                     1,
		"cli/operation_watch.go:watchOperation:comparison:running": 2,
		// SSE framing.
		"agentclient/operation_events.go:readOperationEvents:switch:id": 1,
		// MCP tool inputs, replies and backup query.
		"mcp/server.go:NewServer:index:command":           1,
		"mcp/server.go:NewServer:index:request_id":        1, // the schema allows a string only
		"mcp/server.go:check:list:role":                   1,
		"mcp/server.go:check:list:request_id":             1, // the fields check() knows
		"mcp/server.go:check:list:version":                1,
		"mcp/server.go:check:map key:role":                1,
		"mcp/server.go:check:map key:request_id":          1, // which fields an input has
		"mcp/server.go:check:map key:version":             1,
		"mcp/server.go:execute:map key:approval_id":       1,
		"mcp/server.go:execute:map key:dry_run":           1,
		"mcp/server.go:execute:map key:expires":           1,
		"mcp/server.go:execute:map key:plan":              2, // dry-run and held tool replies
		"mcp/server.go:execute:map key:result":            1,
		"mcp/server.go:execute:map key:status":            1,
		"mcp/server.go:listBackups:map key:backup":        1,
		"mcp/server.go:commandResult:tag:backup_run_id":   1,
		"mcp/server.go:commandResult:tag:checks":          1,
		"mcp/server.go:commandResult:tag:key":             1,
		"mcp/server.go:commandResult:tag:operation_id":    1,
		"mcp/server.go:commandResult:tag:reason":          1,
		"mcp/server.go:commandResult:tag:request_id":      1, // the id of a change whose every answer was lost
		"mcp/server.go:commandResult:tag:state":           1,
		"mcp/server.go:diagnosticsInput:tag:operation_id": 1,
		"mcp/server.go:executeInput:tag:command":          1,
		"mcp/server.go:executeInput:tag:dry_run":          1,
		"mcp/server.go:executeInput:tag:request_id":       1, // the id to continue a lost change with
		"mcp/server.go:executeInput:tag:role":             1,
		"mcp/server.go:executeInput:tag:version":          1,
		"mcp/server.go:logsInput:tag:role":                1,
		"mcp/server.go:logsInput:tag:since":               1,
		"mcp/server.go:waitInput:tag:role":                1,
		"mcp/server.go:waitInput:tag:timeout":             1,
		// SSH fact records, setup progress and TUI polling task names.
		"setup/facts.go:ParseFacts:switch:docker": 1,
		"tui/model.go:Update:argument:checks":     2, // Polling task names, not JSON members.
		// Names the handoff status shares with older local formats: a command name, a version field, the MCP rollback
		// target and an SSH fact.
		"cli/alias.go:commandSummaries:map key:stateful": 1,
		"cli/deploy.go:changeKey:switch:stateful":        1,
		"cli/version.go:runVersion:tag:release":          1,
		"mcp/server.go:executeInput:tag:to":              1,
		"mcp/server.go:check:map key:to":                 1,
		"mcp/server.go:check:list:to":                    1,
		"setup/facts.go:ParseFacts:switch:network":       1,
		"setup/steps.go:pastTense:map key:start":         1,
		"setup/steps.go:StepResult:tag:detail":           1,
		"setup/steps.go:StepResult:tag:status":           1,
		"setup/steps.go:StepResult:tag:step":             1,
		"tui/model.go:poll:index:apps":                   1,
		// Fields projected by Docker inspect for the SSH cleanup step.
		"setup/cleanup_oneoffs.go:oneOffContainer:tag:id":          1,
		"setup/cleanup_oneoffs.go:oneOffContainer:tag:name":        1,
		"setup/cleanup_oneoffs.go:oneOffContainer:tag:status":      1,
		"setup/cleanup_oneoffs.go:oneOffContainer:tag:project":     1,
		"setup/cleanup_oneoffs.go:oneOffContainer:tag:environment": 1,
		"setup/cleanup_oneoffs.go:decodeOneOff:index:id":           1,
		"setup/cleanup_oneoffs.go:decodeOneOff:index:name":         1,
		"setup/cleanup_oneoffs.go:decodeOneOff:index:status":       1,
		"setup/cleanup_oneoffs.go:decodeOneOff:index:project":      1,
		"setup/cleanup_oneoffs.go:decodeOneOff:index:environment":  1,
		// The line kedgr agent handoff-state prints for setup on the same server: a helper's output, not the agent API.
		"setup/handoff_state.go:handoffStateLine:tag:phase":   1,
		"setup/handoff_state.go:handoffStateLine:tag:side":    1,
		"setup/handoff_state.go:handoffStateLine:tag:attempt": 1,
		"setup/handoff_state.go:handoffStateLine:tag:done":    1,
		"setup/handoff_state.go:handoffStateLine:tag:key_id":  1,
		"setup/handoff_state.go:handoffStateToken:tag:name":   1,
		"setup/handoff_state.go:handoffStateToken:tag:digest": 1,
		"setup/handoff_state.go:handoffStateToken:tag:scope":  1,
		"setup/handoff_state.go:handoffStateToken:tag:agent":  1,
		// The line kedgr agent handoff-volumes prints for kedgr migrate's setup session: a helper's output, not the agent API.
		"setup/handoff_volumes.go:heldVolumesLine:tag:volumes": 1,
		"setup/handoff_volumes.go:heldVolumeEntry:tag:name":    1,
		"setup/handoff_volumes.go:heldVolumeEntry:tag:attempt": 1,
		// The JSON kedgr agent applied-placements prints for setup on the same server: a helper's output, not the agent API.
		"setup/node_join.go:decodeAppliedPlacements:tag:app":     1,
		"setup/node_join.go:decodeAppliedPlacements:tag:apps":    1,
		"setup/node_join.go:decodeAppliedPlacements:tag:kind":    1,
		"setup/node_join.go:decodeAppliedPlacements:tag:roles":   1,
		"setup/node_join.go:decodeAppliedPlacements:tag:servers": 1,
	}

	// The text log row is a second view of the same agent contract.
	for _, file := range parse("api") {
		ast.Inspect(file, func(n ast.Node) bool {
			if typ, ok := n.(*ast.TypeSpec); ok && typ.Name.Name == "LogRecordText" {
				if row, ok := typ.Type.(*ast.StructType); ok {
					for _, field := range row.Fields.List {
						if field.Tag != nil {
							pos := fset.Position(field.Tag.Pos())
							if name := jsonTagName(field.Tag); owned[strings.ToLower(name)] && name != "" && name != "-" {
								t.Errorf("%s:%d: tag %q must use the shared API declaration", pos.Filename, pos.Line, name)
							}
						}
					}
				}
			}
			return true
		})
	}
	for _, dir := range []string{"cli", "mcp", "tui", "agentclient", "setup", "agent"} {
		for _, file := range parse(dir) {
			checkMemberUses(fset, file, owned, allowed, t.Errorf)
		}
	}
}

func checkMemberUses(fset *token.FileSet, file *ast.File, owned map[string]bool, allowed map[string]int, errorf func(string, ...any)) {
	seen := map[string]int{}
	report := func(owner string, n ast.Expr, use, name string) {
		if name == "" || name == "-" || !owned[strings.ToLower(name)] {
			return
		}
		pos := fset.Position(n.Pos())
		path := strings.TrimPrefix(filepath.ToSlash(pos.Filename), "../")
		id := path + ":" + owner + ":" + use + ":" + name
		seen[id]++
		if seen[id] > allowed[id] {
			errorf("%s:%d: %s %q must use the shared API declaration", path, pos.Line, use, name)
		}
	}

	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Scopes: map[ast.Node]*types.Scope{}}
	config := types.Config{Importer: importer.Default(), Error: func(error) {}}
	_, _ = config.Check(file.Name.Name, fset, []*ast.File{file}, info)
	bindings, members := memberBindings(file, info)
	isMemberKey := func(expr ast.Expr) bool {
		if c, ok := ast.Unparen(expr).(*ast.CallExpr); ok && callName(c.Fun) == "ToLower" && len(c.Args) == 1 {
			expr = c.Args[0]
		}
		id, ok := ast.Unparen(expr).(*ast.Ident)
		if !ok {
			return false
		}
		if members[info.ObjectOf(id)] {
			return true
		}
		// Decoders also compare member names before using them as map keys.
		switch id.Name {
		case "k", "key", "field", "folded", "member":
			return true
		}
		return false
	}
	spelling := func(expr ast.Expr) string {
		if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
			obj := info.ObjectOf(id)
			if obj == nil {
				// Type checking can skip literal keys when their type is declared in another file.
				if scope := info.Scopes[file].Innermost(id.Pos()); scope != nil {
					_, obj = scope.LookupParent(id.Name, id.Pos())
				}
			}
			binding := bindings[obj]
			if binding.pos < id.Pos() {
				return binding.name
			}
		}
		return stringLiteral(expr)
	}
	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		owner := memberOwner(stack)
		add := func(expr ast.Expr, use, name string) { report(owner, expr, use, name) }
		switch n := n.(type) {
		case *ast.Field:
			if n.Tag != nil {
				add(n.Tag, "tag", jsonTagName(n.Tag))
			}
		case *ast.IndexExpr:
			add(n.Index, "index", spelling(n.Index))
		case *ast.KeyValueExpr:
			add(n.Key, "map key", spelling(n.Key))
		case *ast.BinaryExpr:
			if n.Op == token.EQL || n.Op == token.NEQ {
				if isMemberKey(n.X) {
					add(n.Y, "comparison", spelling(n.Y))
				}
				if isMemberKey(n.Y) {
					add(n.X, "comparison", spelling(n.X))
				}
			}
		case *ast.SwitchStmt:
			if isMemberKey(n.Tag) {
				for _, stmt := range n.Body.List {
					for _, expr := range stmt.(*ast.CaseClause).List {
						add(expr, "switch", spelling(expr))
					}
				}
			}
		case *ast.CallExpr:
			if len(n.Args) == 0 {
				break
			}
			switch callName(n.Fun) {
			case "delete", "exactFields", "exactOnlyFields", "SplitJSONMembers":
				for _, arg := range n.Args[1:] {
					add(arg, "argument", spelling(arg))
					if list, ok := arg.(*ast.CompositeLit); ok {
						for _, expr := range list.Elts {
							add(expr, "argument", spelling(expr))
						}
					}
				}
			case "legacyString":
				add(n.Args[0], "argument", spelling(n.Args[0]))
			case "EqualFold":
				if len(n.Args) == 2 {
					if isMemberKey(n.Args[0]) {
						add(n.Args[1], "comparison", spelling(n.Args[1]))
					}
					if isMemberKey(n.Args[1]) {
						add(n.Args[0], "comparison", spelling(n.Args[0]))
					}
				}
			}
		case *ast.RangeStmt:
			if list, ok := n.X.(*ast.CompositeLit); ok {
				for _, expr := range list.Elts {
					add(expr, "list", spelling(expr))
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == 1 && len(n.Rhs) == 1 && callName(n.Lhs[0]) == "order" {
				if list, ok := n.Rhs[0].(*ast.CompositeLit); ok {
					for _, expr := range list.Elts {
						add(expr, "list", spelling(expr))
					}
				}
			}
		}
		return true
	})
}

func callName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

func memberOwner(stack []ast.Node) string {
	var declaration string
	for i := len(stack) - 1; i >= 0; i-- {
		switch n := stack[i].(type) {
		case *ast.FuncDecl:
			return n.Name.Name
		case *ast.TypeSpec:
			declaration = n.Name.Name
		case *ast.ValueSpec:
			declaration = n.Names[0].Name
		}
	}
	return declaration
}

type memberBinding struct {
	name string
	pos  token.Pos
}

// Only a local binding with one write has a spelling the scan can follow.
func memberBindings(file *ast.File, info *types.Info) (map[types.Object]memberBinding, map[types.Object]bool) {
	bindings := map[types.Object]memberBinding{}
	members := map[types.Object]bool{}
	mark := func(e ast.Expr) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok && info.ObjectOf(id) != nil {
			members[info.ObjectOf(id)] = true
		}
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		record := func(lhs ast.Expr, rhs []ast.Expr, index, size int, pos token.Pos) {
			id, ok := lhs.(*ast.Ident)
			if !ok || info.ObjectOf(id) == nil || info.ObjectOf(id).Pos() < fn.Body.Pos() {
				return
			}
			name := ""
			if _, seen := bindings[info.ObjectOf(id)]; !seen && len(rhs) == size {
				name = stringLiteral(rhs[index])
			}
			bindings[info.ObjectOf(id)] = memberBinding{name, pos}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.IndexExpr:
				mark(n.Index)
			case *ast.AssignStmt:
				// A tag lookup followed by Cut assigns the member name to the first variable.
				if len(n.Lhs) != 0 && len(n.Rhs) == 1 && isJSONTagName(n.Rhs[0]) {
					mark(n.Lhs[0])
				}
				for i, lhs := range n.Lhs {
					record(lhs, n.Rhs, i, len(n.Lhs), n.End())
				}
			case *ast.ValueSpec:
				if len(n.Values) != 0 {
					for i, lhs := range n.Names {
						record(lhs, n.Values, i, len(n.Names), n.End())
					}
				}
			case *ast.RangeStmt:
				mark(n.Key)
				if n.Tok == token.ASSIGN {
					record(n.Key, nil, 0, 1, n.Pos())
					record(n.Value, nil, 0, 1, n.Pos())
				}
			}
			return true
		})
	}
	return bindings, members
}

func isJSONTagName(expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || callName(call.Fun) != "Cut" || len(call.Args) != 2 || stringLiteral(call.Args[1]) != "," {
		return false
	}
	get, ok := ast.Unparen(call.Args[0]).(*ast.CallExpr)
	if !ok || len(get.Args) != 1 || stringLiteral(get.Args[0]) != "json" {
		return false
	}
	selector, ok := get.Fun.(*ast.SelectorExpr)
	return ok && selector.Sel.Name == "Get" && callName(selector.X) == "Tag"
}

func stringLiteral(e ast.Expr) string {
	if lit, ok := ast.Unparen(e).(*ast.BasicLit); ok && lit.Kind == token.STRING {
		value, _ := strconv.Unquote(lit.Value)
		return value
	}
	return ""
}

func jsonTagName(tag *ast.BasicLit) string {
	name, _, _ := strings.Cut(reflect.StructTag(stringLiteral(tag)).Get("json"), ",")
	return name
}
