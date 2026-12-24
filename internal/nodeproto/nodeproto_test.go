package nodeproto_test

import (
	"strings"
	"testing"

	"kedgr/internal/nodeproto"
)

func TestKedgrsLabels(t *testing.T) {
	for _, c := range []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"project and environment", map[string]string{"kedgr.project": "p", "kedgr.environment": "e"}, true},
		{"project alone", map[string]string{"kedgr.project": "p"}, false},
		{"environment alone", map[string]string{"kedgr.environment": "e"}, false},
		{"invalid environment", map[string]string{"kedgr.project": "p", "kedgr.environment": "E_1"}, false},
		{"invalid project", map[string]string{"kedgr.project": "-p", "kedgr.environment": "e"}, false},
		{"Compose project label alone", map[string]string{"com.docker.compose.project": "p"}, false},
		{"Compose project label and Kedgr project", map[string]string{"com.docker.compose.project": "p", "kedgr.project": "p"}, false},
		{"no labels", nil, false},
	} {
		if got := nodeproto.Kedgrs(c.labels); got != c.want {
			t.Errorf("%s: Kedgrs(%v) = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
}

func TestAllowlistRefusesInvalidRoutes(t *testing.T) {
	ok := nodeproto.Route{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Scope: nodeproto.ScopeContainer}
	for _, c := range []struct {
		name   string
		routes []nodeproto.Route
	}{
		{"zero scope", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"info"}}}},
		{"scope past the last", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"info"}, Scope: nodeproto.ScopeImageImport + 1}}},
		{"container scope without {id}", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"containers", "json"}, Scope: nodeproto.ScopeContainer}}},
		{"read scope with {id}", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Scope: nodeproto.ScopeRead}}},
		{"create scope with {id}", []nodeproto.Route{{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "create"}, Scope: nodeproto.ScopeCreateContainer}}},
		{"empty segment", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"containers", "", "json"}, Scope: nodeproto.ScopeRead}}},
		{"no segments", []nodeproto.Route{{Method: "GET", Version: "v1.44", Scope: nodeproto.ScopeRead}}},
		{"dot segment", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{".", "info"}, Scope: nodeproto.ScopeRead}}},
		{"dot-dot segment", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"..", "info"}, Scope: nodeproto.ScopeRead}}},
		{"two {id}", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "{id}"}, Scope: nodeproto.ScopeContainer}}},
		{"same route twice", []nodeproto.Route{ok, ok}},
		{"literal and {id} match the same request", []nodeproto.Route{ok, {Method: "GET", Version: "v1.44", Path: []string{"containers", "x", "json"}, Scope: nodeproto.ScopeRead}}},
		{"routes differing only in query match the same request", []nodeproto.Route{ok, {Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Query: []string{"size"}, Scope: nodeproto.ScopeContainer}}},
		{"routes differing only in upgrade match the same request", []nodeproto.Route{ok, {Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Upgrade: true, Scope: nodeproto.ScopeContainer}}},
		{"a version the protocol does not speak", []nodeproto.Route{{Method: "GET", Version: "v1.40", Path: []string{"info"}, Scope: nodeproto.ScopeRead}}},
		{"an unversioned route other than GET /version", []nodeproto.Route{{Method: "GET", Path: []string{"info"}, Scope: nodeproto.ScopeRead}}},
		{"an unversioned POST /version", []nodeproto.Route{{Method: "POST", Path: []string{"version"}, Scope: nodeproto.ScopeRead}}},
		{"an unversioned /version with more segments", []nodeproto.Route{{Method: "GET", Path: []string{"version", "x"}, Scope: nodeproto.ScopeRead}}},
		{"a path starting with a version", []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"v1.48", "info"}, Scope: nodeproto.ScopeRead}}},
		{"one request spelled with and without the version field", []nodeproto.Route{
			{Method: "GET", Version: "v1.44", Path: []string{"info"}, Scope: nodeproto.ScopeRead},
			{Method: "GET", Path: []string{"v1.44", "info"}, Scope: nodeproto.ScopeRead},
		}},
	} {
		if _, err := nodeproto.NewAllowlist(c.routes); err == nil {
			t.Errorf("%s: NewAllowlist accepted %+v", c.name, c.routes)
		}
	}
	if _, err := nodeproto.NewAllowlist(nodeproto.Routes); err != nil {
		t.Fatalf("NewAllowlist(Routes): %v", err)
	}
}

// TestAllowlistOwnsItsRoutes checks that neither the slice given to NewAllowlist nor a route Match answers can change
// what the allowlist matches afterwards.
func TestAllowlistOwnsItsRoutes(t *testing.T) {
	newRoutes := func() []nodeproto.Route {
		return []nodeproto.Route{{Method: "GET", Version: "v1.44", Path: []string{"containers", "json"}, Query: []string{"all"}, Scope: nodeproto.ScopeRead}}
	}
	matches := func(allow nodeproto.Allowlist, path, query string) bool {
		_, _, ok := allow.Match("GET", path, query, false)
		return ok
	}
	unchanged := func(t *testing.T, allow nodeproto.Allowlist) {
		t.Helper()
		if !matches(allow, "/v1.44/containers/json", "all=1") {
			t.Error("the allowlist no longer matches GET /v1.44/containers/json?all=1")
		}
		if matches(allow, "/v1.44/swarm/json", "") {
			t.Error("the allowlist matches GET /v1.44/swarm/json")
		}
		if matches(allow, "/v1.44/containers/json", "size=1") {
			t.Error("the allowlist matches the query key size")
		}
	}

	t.Run("constructor input", func(t *testing.T) {
		routes := newRoutes()
		allow, err := nodeproto.NewAllowlist(routes)
		if err != nil {
			t.Fatal(err)
		}
		routes[0].Path[0] = "swarm"
		routes[0].Query[0] = "size"
		routes[0].Upgrade = true
		unchanged(t, allow)
	})
	t.Run("match result", func(t *testing.T) {
		allow, err := nodeproto.NewAllowlist(newRoutes())
		if err != nil {
			t.Fatal(err)
		}
		r, _, ok := allow.Match("GET", "/v1.44/containers/json", "all=1", false)
		if !ok {
			t.Fatal("no match for GET /v1.44/containers/json?all=1")
		}
		r.Path[0] = "swarm"
		r.Query[0] = "size"
		unchanged(t, allow)
	})
}

func TestAllowlistMatchesUpgrade(t *testing.T) {
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		method  string
		path    string
		query   string
		upgrade bool
		want    bool
	}{
		// exec start is one route with Upgrade true: Exec streams without an upgrade, StartExecSession upgrades.
		{"exec start without upgrade", "POST", "/v1.44/exec/abc/start", "", false, true},
		{"exec start with upgrade", "POST", "/v1.44/exec/abc/start", "", true, true},
		{"attach with upgrade", "POST", "/v1.44/containers/web.1.abc/attach", "stream=1&stdout=1&stderr=1", true, true},
		{"inspect without upgrade", "GET", "/v1.44/containers/web.1.abc/json", "", false, true},
		{"inspect with upgrade", "GET", "/v1.44/containers/web.1.abc/json", "", true, false},
		{"logs with upgrade", "GET", "/v1.44/containers/web.1.abc/logs", "stdout=1&stderr=1", true, false},
	} {
		_, _, got := allow.Match(c.method, c.path, c.query, c.upgrade)
		if got != c.want {
			t.Errorf("%s: Match(%s %s?%s, upgrade %v) = %v, want %v", c.name, c.method, c.path, c.query, c.upgrade, got, c.want)
		}
	}
}

func TestAllowlistMatchesEscapedSegments(t *testing.T) {
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, c := range []struct {
		method, path, query string
		wantID              string
		want                bool
	}{
		{"GET", "/v1.44/containers/json", "all=1&filters=%7B%7D", "", true},
		{"GET", "/version", "", "", true},
		{"GET", "/v1.44/containers/web.1.abc/json", "", "web.1.abc", true},
		{"GET", "/v1.44/images/registry%2Fteam%2Fapp@" + digest + "/json", "", "registry/team/app@" + digest, true},
		{"GET", "/v1.48/images/app:1/json", "manifests=1", "app:1", true},
		{"POST", "/v1.44/images/create", "fromImage=app%3A1", "", true},
		{"POST", "/v1.44/images/create", "fromSrc=-&repo=app&tag=1&changes=CMD+x&changes=ENV+a%3Db", "", true},
		{"GET", "/v1.44/swarm", "", "", false},
		{"POST", "/v1.44/nodes/x/update", "", "", false},
		{"GET", "/v1.44/secrets", "", "", false},
		{"GET", "/v1.44/containers/x/archive", "", "", false},
		{"GET", "/v1.44/containers/json", "size=1", "", false},
		{"GET", "/v1.44/containers/json", "all=1&all=1", "", false},
		{"GET", "/v1.44/containers/json", "=1", "", false},
		{"GET", "/v1.44/containers/json", "\xff=1", "", false},
		{"GET", "/v1.44/containers/json", "%FF=1", "", false},
		{"GET", "/v1.44/containers/json", "all%FF=1", "", false},
		{"GET", "/v1.44//containers/json", "", "", false},
		{"GET", "/v1.44/containers/json/", "", "", false},
		{"GET", "", "", "", false},
		{"GET", "v1.44/containers/json", "", "", false},
		{"GET", "/v1.44/../containers/json", "", "", false},
		{"GET", "/v1.44/%2e%2e/containers/json", "", "", false},
		{"GET", "/v1.44/containers%2Fjson", "", "", false},
		{"GET", "/v1.44/containers/a%2F..%2Fb/json", "", "", false},
		{"GET", "/v1.44/images/a%2F..%2F..%2Fcontainers%2Fx/json", "", "", false},
		{"GET", "/v1.44/images/%zz/json", "", "", false},
		{"GET", "/v1.40/containers/json", "", "", false},
		{"GET", "/v1.44/version", "", "", false},
		{"POST", "/v1.44/images/create", "fromSrc=http://x", "", false},
		{"POST", "/v1.44/images/create", "fromImage=app&fromSrc=-", "", false},
		{"POST", "/v1.44/images/create", "repo=app&tag=1", "", false},
		{"POST", "/v1.44/images/create", "fromImage=app&\xff=1", "", false},
		{"POST", "/v1.44/images/create", "fromSrc=-&repo=app&tag=1&%FF=1", "", false},
		{"POST", "/v1.44/images/create", "fromSrc=-&repo=app&tag=1&tag=2", "", false},
		{"POST", "/v1.44/containers/create", "name=a&name=b", "", false},
		{"PUT", "/v1.44/containers/json", "", "", false},
	} {
		_, id, got := allow.Match(c.method, c.path, c.query, false)
		if got != c.want || id != c.wantID {
			t.Errorf("Match(%s %s?%s) = %q, %v, want %q, %v", c.method, c.path, c.query, id, got, c.wantID, c.want)
		}
	}
}

// TestAllowlistMatchesImageCreateForms checks the two forms of POST /images/create: PullImage sends only a non-empty
// fromImage; ImportImage sends fromSrc "-", repo, tag, and one changes key per instruction.
func TestAllowlistMatchesImageCreateForms(t *testing.T) {
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		query string
		want  bool
	}{
		{"fromImage=registry%3A5000%2Fteam%2Fapp%40sha256%3Aabc", true},
		{"fromSrc=-&repo=app&tag=1", true},
		{"fromSrc=-&repo=app&tag=1&changes=CMD+x", true},
		{"fromSrc=-&repo=app&tag=1&changes=CMD+x&changes=ENV+a%3Db&changes=WORKDIR+%2F", true},
		{"fromImage=app&tag=other&changes=A&changes=B", false},
		{"fromImage=app&tag=1", false},
		{"fromImage=app&repo=x", false},
		{"fromImage=", false},
		{"fromImage=app&fromImage=other", false},
		{"fromImage=app&fromSrc=-", false},
		{"fromSrc=-&repo=app&tag=1&fromImage=app", false},
		{"fromSrc=-&repo=app", false},
		{"fromSrc=-&tag=1", false},
		{"fromSrc=-&repo=&tag=1", false},
		{"fromSrc=-&repo=app&tag=", false},
		{"fromSrc=-&repo=app&tag=1&tag=2", false},
		{"fromSrc=-&repo=app&repo=b&tag=1", false},
		{"fromSrc=-&fromSrc=-&repo=app&tag=1", false},
		{"fromSrc=http%3A%2F%2Fx&repo=app&tag=1", false},
		{"repo=app&tag=1", false},
		{"", false},
	} {
		if _, _, got := allow.Match("POST", "/v1.44/images/create", c.query, false); got != c.want {
			t.Errorf("Match(POST /v1.44/images/create?%s) = %v, want %v", c.query, got, c.want)
		}
	}
}

// TestImageCreateKeepsTheRouteQuery checks that an image-create route's own query keys still bound what it accepts: a
// route declared with only fromImage serves pulls and refuses imports.
func TestImageCreateKeepsTheRouteQuery(t *testing.T) {
	for _, c := range []struct {
		keys  []string
		query string
		want  bool
	}{
		{[]string{"fromImage"}, "fromImage=app", true},
		{[]string{"fromImage"}, "fromSrc=-&repo=app&tag=1", false},
		{[]string{"fromSrc", "repo", "tag"}, "fromSrc=-&repo=app&tag=1", true},
		{[]string{"fromSrc", "repo", "tag"}, "fromSrc=-&repo=app&tag=1&changes=CMD+x", false},
		{[]string{"fromSrc", "repo", "tag"}, "fromImage=app", false},
	} {
		allow, err := nodeproto.NewAllowlist([]nodeproto.Route{{Method: "POST", Version: "v1.44", Path: []string{"images", "create"}, Query: c.keys, Scope: nodeproto.ScopeImageImport}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, got := allow.Match("POST", "/v1.44/images/create", c.query, false); got != c.want {
			t.Errorf("route keys %v: Match(?%s) = %v, want %v", c.keys, c.query, got, c.want)
		}
	}
}

func TestValidIDGrammars(t *testing.T) {
	digest := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct {
		scope nodeproto.Scope
		id    string
		want  bool
	}{
		{nodeproto.ScopeContainer, "web.1.abc", true},
		{nodeproto.ScopeContainer, "../x", false},
		{nodeproto.ScopeContainer, "a/b", false},
		{nodeproto.ScopeContainer, "", false},
		{nodeproto.ScopeExec, strings.Repeat("f", 64), true},
		{nodeproto.ScopeVolume, "p-e_data", true},
		{nodeproto.ScopeVolume, "a/b", false},
		{nodeproto.ScopeNetwork, "p-e", true},
		{nodeproto.ScopeNetwork, "..", false},
		{nodeproto.ScopeImage, "registry:5000/team/app@" + digest, true},
		{nodeproto.ScopeImage, "app:1.2", true},
		{nodeproto.ScopeImage, "a/../containers/x", false},
		{nodeproto.ScopeImage, "a//b", false},
		{nodeproto.ScopeImage, "./a", false},
		{nodeproto.ScopeImage, "a/.", false},
		{nodeproto.ScopeImage, "..", false},
		{nodeproto.ScopeImage, "", false},
		{nodeproto.ScopeImage, "a/", false},
		{nodeproto.ScopeImage, "a b", false},
		{nodeproto.ScopeRead, "x", false},
		{nodeproto.ScopeCreateContainer, "x", false},
		{nodeproto.Scope(0), "x", false},
	} {
		if got := nodeproto.ValidID(c.scope, c.id); got != c.want {
			t.Errorf("ValidID(%d, %q) = %v, want %v", c.scope, c.id, got, c.want)
		}
	}
}

func TestTokenDigest(t *testing.T) {
	// The SHA-256 of "abc" (FIPS 180-2 test vector), in lowercase hex.
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := nodeproto.TokenDigest([]byte("abc")); got != want {
		t.Fatalf("TokenDigest = %q, want %q", got, want)
	}
}

// A ComposeFile's name never is, nor starts with, the commit marker or its temporary name, in any case: the agent refuses
// to ship such a file and the node refuses to receive it (4d review r3 F4). Names that merely contain the marker are
// ordinary files.
func TestComposeFileNameReservesTheCommitMarker(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{".kedgr-committed", false},
		{".kedgr-committed.tmp", false},
		{".kedgr-committed/x", false},
		{".kedgr-committed.tmp/x/y", false},
		{".KEDGR-COMMITTED", false},
		{".Kedgr-Committed.Tmp", false},
		{".Kedgr-committed/x", false},
		{"x/.kedgr-committed", true},
		{".kedgr-committed-not", true},
		{"compose.yaml", true},
	} {
		if got := nodeproto.ValidComposeFileName(tc.name); got != tc.ok {
			t.Errorf("ValidComposeFileName(%q) = %t, want %t", tc.name, got, tc.ok)
		}
	}
}
