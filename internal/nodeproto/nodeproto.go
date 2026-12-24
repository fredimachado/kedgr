// Package nodeproto is the protocol between the agent and kedgr node: the node's own endpoints and answers, and the Docker
// requests a node forwards. Both the engine (client side) and the node (server side) import it, so it imports only the
// standard library, internal/dockername, internal/metrics and internal/scope.
package nodeproto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"kedgr/internal/dockername"
	"kedgr/internal/scope"
)

// Protocol is the node protocol this build speaks. 3a sets 1; 4d sets 2; Trivy exchange sets 3. TestProtocolFingerprint pins every value.
const Protocol = 3

// Paths of the node's own endpoints. Everything else a node serves is a Docker API request from Routes.
const (
	HelloPath   = "/kedgr-node/v1/hello"
	HostPath    = "/kedgr-node/v1/host"    // one metrics.Host sample of the server
	ComposePath = "/kedgr-node/v1/compose" // protocol 2
)

// InstalledBinary is the kedgr executable setup installs on every server, a build for that server's CPU architecture.
// HelperBinary is the executable of the agent's helper image. A node allows one bind mount: the first, read-only, over the
// second.
const (
	InstalledBinary = "/usr/local/bin/kedgr"
	HelperBinary    = "/kedgr"
)

// ComposeRoot is where a node keeps Compose projects. ComposeDir(P) holds project P's files while P is deployed there, and
// its existence is the record that P is Kedgr's on this node (plan section 2.8). ComposeStageDir(P) is where config and
// hash run. A project name never holds "." or "/", so neither directory is another project's.
const ComposeRoot = "/var/lib/kedgr-node/compose"

// ComposeDir is the directory a node runs project's up, restart, ps and down in.
func ComposeDir(project string) string { return ComposeRoot + "/" + project }

// ComposeStageDir is the directory a node runs project's config and hash in.
func ComposeStageDir(project string) string { return ComposeRoot + "/" + project + ".stage" }

// Limits of a ComposeRequest's files: Files and Extra together.
const (
	MaxComposeFiles = 64
	MaxComposeBytes = 4 << 20
)

// ComposeRequest is the body of POST ComposePath: one Compose command for Project. Files are the project directory's
// regular files by relative name, forward slashes, no ".."; Extra are the command's override files, in order. Files is
// empty exactly when Command is a down with NoFiles. DockerConfig is the registry auth config.json, or empty.
type ComposeRequest struct {
	Project      string         `json:"project"`
	Command      ComposeCommand `json:"command"`
	Files        []ComposeFile  `json:"files"`
	Extra        []ComposeFile  `json:"extra"`
	DockerConfig []byte         `json:"docker_config"`
	NoFiles      bool           `json:"no_files"`
}

// ComposeFile is one file of a ComposeRequest.
type ComposeFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// ComposeCommand is the wire form of a Compose command: Kind is one of the ComposeKind values, and each other field
// belongs to one kind only.
type ComposeCommand struct {
	Kind     string   `json:"kind"`
	Services []string `json:"services,omitempty"` // hash only
	Mode     string   `json:"mode,omitempty"`     // up only: replace, guarded or handoff
	Volumes  bool     `json:"volumes,omitempty"`  // down only
	Forget   bool     `json:"forget,omitempty"`   // down only: the app is removed, so its directory goes after an exit 0
}

// The kinds of ComposeCommand.
const (
	ComposeKindConfig  = "config"
	ComposeKindHash    = "hash"
	ComposeKindUp      = "up"
	ComposeKindRestart = "restart"
	ComposeKindPS      = "ps"
	// ComposeKindInstall makes a request's files the project's directory and starts nothing: the node runs a Compose
	// validation of those files by themselves, env files resolved, and commits them only when it passes. It carries no
	// override files. An adoption sends it, whose containers already run as the files say.
	ComposeKindInstall = "install"
	ComposeKindDown    = "down"
)

// ComposeResult answers a ComposeRequest the node ran: Compose's exit status and its output, bounded as the agent's own
// runner bounds it.
type ComposeResult struct {
	Exit   int    `json:"exit"`
	Stdout []byte `json:"stdout"`
	Stderr []byte `json:"stderr"`
}

// ComposeNotDeployed is the stderr of a restart or ps of a project with no directory on the node.
const ComposeNotDeployed = "project not deployed on this server"

// The stderr of an up or install the node refuses before it changes anything, with exit status 1. An agent that does not
// know them reports a failed up.
const (
	ComposeForeignFiles = "project directory holds files Kedgr did not write"
	ComposeDirUnread    = "project directory cannot be listed"
)

// ComposeCommitMarker is the file a node writes in a project's directory once Compose up exits 0 there: only a directory
// that holds it is a deployed project, whose objects are Kedgr's on that node (4d review r2 F4). No ComposeFile's name may
// be it, or the name it is written under first, or start with either as its first component, in any case: a file system
// that ignores case would otherwise resolve a shipped file to the marker (r3 F4).
const ComposeCommitMarker = ".kedgr-committed"

// ValidComposeFileName reports whether name is a ComposeFile's name: relative, "/"-separated, every segment non-empty and
// neither "." nor "..", with no backslash, colon or NUL, and whose first segment is neither ComposeCommitMarker nor its
// temporary name in any case. It means the same on every operating system.
func ValidComposeFileName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\:\x00") {
		return false
	}
	first, _, _ := strings.Cut(name, "/")
	if strings.EqualFold(first, ComposeCommitMarker) || strings.EqualFold(first, ComposeCommitMarker+".tmp") {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// Hello is the node's answer to HelloPath: its protocol and the Swarm node ID of its daemon.
type Hello struct {
	Protocol int    `json:"protocol"`
	NodeID   string `json:"node_id"`
}

// Fault is why a node refused a request. The set is closed; each value has one fixed text.
type Fault string

const (
	FaultToken   Fault = "token"   // 401: missing or wrong node token
	FaultRoute   Fault = "route"   // 403: not a request any Host method sends
	FaultScope   Fault = "scope"   // 403: the object is not Kedgr's, or the create would mount what a node does not allow
	FaultBody    Fault = "body"    // 400: a body the node must read was invalid or too large
	FaultCompose Fault = "compose" // 503: the node cannot run Compose
	FaultDocker  Fault = "docker"  // 502: Docker failed the inspect that shows whom an object belongs to, or answered one the node cannot read
)

// ErrorBody is every refusal the node itself makes.
type ErrorBody struct {
	Fault Fault `json:"fault"`
}

// Scope is what a route's {id} names, which decides the node's ownership check. The zero value is invalid: a route
// without a scope is refused by NewAllowlist, so it can never be served.
type Scope int

const (
	scopeInvalid         Scope = iota
	ScopeRead                  // read-only, no object to own and no {id}: lists, /info, /version, /system/df, /events
	ScopeNetwork               // GET /networks/{id} (protocol 2): read-only, {id} checked by dockername.Valid, no owner
	ScopeContainer             // /containers/{id}/...: the container must be Kedgr's
	ScopeExec                  // /exec/{id}/...: the exec's container must be Kedgr's
	ScopeVolume                // /volumes/{id}: the volume must be Kedgr's
	ScopeImage                 // /images/{ref}/... and /distribution/{ref}/json: images carry no owner
	ScopeCreateContainer       // POST /containers/create: labels and every mount are checked
	ScopeCreateVolume          // POST /volumes/create: labels are checked
	ScopeImageImport           // POST /images/create: fromImage, or fromSrc exactly "-"
	scopeEnd
)

// takesID reports whether a route of scope s names one object with an {id} segment. Every other valid scope has none.
func (s Scope) takesID() bool {
	switch s {
	case ScopeNetwork, ScopeContainer, ScopeExec, ScopeVolume, ScopeImage:
		return true
	}
	return false
}

// idSegment is the one path segment of a route that stands for the object it names.
const idSegment = "{id}"

// Route is one Docker request a Host method sends: method, API version segment ("v1.44", "v1.48", or "" for /version),
// the path after the version as segments where "{id}" is one parameter segment, the query keys it may carry, whether it
// may upgrade the connection, and its scope. A route whose Upgrade is true also matches the same request without one.
type Route struct {
	Method  string
	Version string
	Path    []string
	Query   []string
	Upgrade bool
	Scope   Scope
}

// Allowlist is a validated route set. It holds its own copy of the routes, so nothing outside it can change them.
type Allowlist struct {
	routes []Route
}

// NewAllowlist refuses a route whose scope is invalid, whose Path is empty or holds more than one {id}, an empty segment,
// "." or "..", whose scope needs an {id} it lacks (or has one it must not), whose Version is not one of the protocol's (only
// GET /version has none), whose Path starts with a version, or two routes that match the same request. It validates and
// keeps a deep copy of routes.
func NewAllowlist(routes []Route) (Allowlist, error) {
	own := make([]Route, len(routes))
	for i, r := range routes {
		own[i] = r.clone()
	}
	for i, r := range own {
		if err := r.check(); err != nil {
			return Allowlist{}, fmt.Errorf("route %d (%s %s): %w", i, r.Method, strings.Join(r.Path, "/"), err)
		}
		for _, o := range own[:i] {
			if r.overlaps(o) {
				return Allowlist{}, fmt.Errorf("route %d (%s %s) matches the same request as another route", i, r.Method, strings.Join(r.Path, "/"))
			}
		}
	}
	return Allowlist{routes: own}, nil
}

// clone copies r with its own Path and Query.
func (r Route) clone() Route {
	r.Path = slices.Clone(r.Path)
	r.Query = slices.Clone(r.Query)
	return r
}

// apiVersions are the Docker API version segments the protocol's routes use.
var apiVersions = []string{"v1.44", "v1.48"}

// versionSegment is a segment that reads as a Docker API version. A route's Path never starts with one, so a request has
// one spelling.
var versionSegment = regexp.MustCompile(`^v[0-9]+\.[0-9]+$`)

func (r Route) check() error {
	if r.Scope <= scopeInvalid || r.Scope >= scopeEnd {
		return errors.New("invalid scope")
	}
	if len(r.Path) == 0 {
		return errors.New("empty path")
	}
	if versionSegment.MatchString(r.Path[0]) {
		return errors.New("path starts with a version")
	}
	if r.Version == "" {
		// Docker serves /version without a version segment, and Version and InspectImageContent call it so.
		if r.Method != "GET" || !slices.Equal(r.Path, []string{"version"}) {
			return errors.New("only GET /version has no version")
		}
	} else if !slices.Contains(apiVersions, r.Version) {
		return errors.New("not a version of the protocol")
	}
	ids := 0
	for _, s := range r.Path {
		switch s {
		case "", ".", "..":
			return errors.New("empty, . or .. segment")
		case idSegment:
			ids++
		}
	}
	if ids > 1 {
		return errors.New("more than one {id}")
	}
	if (ids == 1) != r.Scope.takesID() {
		return errors.New("{id} does not fit the scope")
	}
	return nil
}

// overlaps reports whether one request could match both routes: the same method, version and segment count, and every
// pair of segments equal or one of them {id}. Query keys and upgrade do not tell two routes apart.
func (r Route) overlaps(o Route) bool {
	if r.Method != o.Method || r.Version != o.Version || len(r.Path) != len(o.Path) {
		return false
	}
	for i := range r.Path {
		if r.Path[i] != o.Path[i] && r.Path[i] != idSegment && o.Path[i] != idSegment {
			return false
		}
	}
	return true
}

// Match finds the route of a request by its method, its escaped path (never the decoded one), its raw query, and whether
// it asks to upgrade the connection. It answers a copy of the route and the {id}, unescaped once and valid for the route's
// scope.
//
// The path splits on "/". An empty segment, or a segment that is "." or ".." escaped or not, refuses. The first segment is
// the route's Version, except for /version. Every literal segment equals the route's byte for byte, so an escape in it
// refuses. Each query key is one of the route's, appears once and is not empty; POST /images/create takes only the pull
// or the import form (imageCreateQuery). A route whose Upgrade is false refuses an upgrade.
func (a Allowlist) Match(method, escapedPath, rawQuery string, upgrade bool) (Route, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, "/")
	if !ok {
		return Route{}, "", false
	}
	segs := strings.Split(rest, "/")
	for _, s := range segs {
		u, err := url.PathUnescape(s)
		if s == "" || err != nil || u == "." || u == ".." {
			return Route{}, "", false
		}
	}
	for _, r := range a.routes {
		id, ok := r.matchPath(method, segs)
		if !ok {
			continue
		}
		if (upgrade && !r.Upgrade) || !r.allowsQuery(rawQuery) {
			return Route{}, "", false
		}
		return r.clone(), id, true
	}
	return Route{}, "", false
}

func (r Route) matchPath(method string, segs []string) (string, bool) {
	if method != r.Method {
		return "", false
	}
	if r.Version != "" {
		if segs[0] != r.Version {
			return "", false
		}
		segs = segs[1:]
	}
	if len(segs) != len(r.Path) {
		return "", false
	}
	id := ""
	for i, s := range r.Path {
		if s != idSegment {
			if segs[i] != s {
				return "", false
			}
			continue
		}
		u, err := url.PathUnescape(segs[i])
		if err != nil || !ValidID(r.Scope, u) {
			return "", false
		}
		id = u
	}
	return id, true
}

func (r Route) allowsQuery(rawQuery string) bool {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	for k := range q {
		if k == "" || !slices.Contains(r.Query, k) {
			return false
		}
	}
	// Every key is the route's; POST /images/create then takes only its pull or import form.
	if r.Scope == ScopeImageImport {
		return imageCreateQuery(q)
	}
	for _, v := range q {
		if len(v) != 1 {
			return false
		}
	}
	return true
}

// imageCreateQuery reports whether q is one of the two forms of POST /images/create: PullImage's, a non-empty fromImage
// and nothing else, or ImportImage's, fromSrc "-" with a non-empty repo and tag, each once, and one changes key per
// Dockerfile instruction.
func imageCreateQuery(q url.Values) bool {
	if q.Has("fromImage") {
		return len(q) == 1 && len(q["fromImage"]) == 1 && q.Get("fromImage") != ""
	}
	for k, v := range q {
		switch k {
		case "fromSrc", "repo", "tag":
			if len(v) != 1 || v[0] == "" {
				return false
			}
		case "changes":
		default:
			return false
		}
	}
	return q.Get("fromSrc") == "-" && q.Has("repo") && q.Has("tag")
}

// imageComponent is one "/"-separated component of an image reference.
var imageComponent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+-]*$`)

// ValidID reports whether an unescaped {id} is valid for scope: dockername.Valid for container, exec, volume and network;
// for ScopeImage a reference whose "/"-separated components are each non-empty, never "." or "..", and match
// [A-Za-z0-9][A-Za-z0-9_.:@+-]*. Other scopes take no {id}.
func ValidID(s Scope, id string) bool {
	switch s {
	case ScopeContainer, ScopeExec, ScopeVolume, ScopeNetwork:
		return dockername.Valid(id)
	case ScopeImage:
		for _, c := range strings.Split(id, "/") {
			if c == "" || c == "." || c == ".." || !imageComponent.MatchString(c) {
				return false
			}
		}
		return true
	}
	return false
}

// Kedgrs reports whether labels carry a valid kedgr.project and kedgr.environment (scope.ValidProject,
// scope.ValidEnvironment). Compose ownership is the node's, not a label rule.
func Kedgrs(labels map[string]string) bool {
	return scope.ValidProject(labels[scope.LabelProject]) && scope.ValidEnvironment(labels[scope.LabelEnvironment])
}

// TokenDigest is the lowercase hex SHA-256 of a node token, as node.json and the servers table hold it.
func TokenDigest(token []byte) string {
	sum := sha256.Sum256(token)
	return hex.EncodeToString(sum[:])
}
