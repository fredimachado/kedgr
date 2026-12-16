package nodeproto_test

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/constant"
	"go/types"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/packages"

	"kedgr/internal/metrics"
	"kedgr/internal/nodeproto"
)

// fingerprints pins what each protocol means: its Routes, Fault values and the JSON its answers encode to. Once a release
// ships the fingerprint of a protocol, a change to any of them needs Protocol+1 and a new entry here; until then the commit
// that changes them updates the entry.
var fingerprints = map[int]string{
	1: "b53c108ad5405e6ed59cf1f2b4a0bd1ca2d593bb27a744bd8edfb64e6a59badb", // shipped with kedgr node in #473
	2: "3748aa23ee5cce59c63c47fb292f529b46a0054ea60249219f7897e76861ad8b", // shipped in v3.0.0
	3: "f9749d5fda3d4c733c95356bcac8d48971c75cee2b34af723217a5625ff8e4ad",
}

// fingerprintRoutes holds the Routes of each earlier protocol. The agent accepts a node one protocol behind, so Routes stays
// a superset of fingerprintRoutes[Protocol-1]. Protocol 0 had no routes. Protocol 1's are the Routes that shipped with
// kedgr node (#473); protocol 2 adds LocalNetwork's route and the node's Compose endpoint; protocol 3 keeps protocol 2's
// Docker routes and adds the node's Trivy exchange endpoint.
var fingerprintRoutes = map[int][]nodeproto.Route{
	0: nil,
	1: {
		// Version and InspectImageContent: the one request without a version segment.
		{Method: "GET", Path: []string{"version"}, Scope: nodeproto.ScopeRead},
		// Info, NodeID, LoggingDriver.
		{Method: "GET", Version: "v1.44", Path: []string{"info"}, Scope: nodeproto.ScopeRead},
		// DiskUsage.
		{Method: "GET", Version: "v1.44", Path: []string{"system", "df"}, Scope: nodeproto.ScopeRead},
		// Events and LastContainerExitCode.
		{Method: "GET", Version: "v1.44", Path: []string{"events"}, Query: []string{"since", "until", "filters"}, Scope: nodeproto.ScopeRead},
		// PublishedPorts, Containers, ReplicaInventory, InventoryContainers, ComposeContainers.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "json"}, Query: []string{"all", "filters"}, Scope: nodeproto.ScopeRead},
		// ProjectNetworks.
		{Method: "GET", Version: "v1.44", Path: []string{"networks"}, Query: []string{"filters"}, Scope: nodeproto.ScopeRead},
		// ProjectVolumes.
		{Method: "GET", Version: "v1.44", Path: []string{"volumes"}, Query: []string{"filters"}, Scope: nodeproto.ScopeRead},
		// InventoryImages.
		{Method: "GET", Version: "v1.44", Path: []string{"images", "json"}, Query: []string{"all"}, Scope: nodeproto.ScopeRead},

		// FillReplicaDetails, InspectContainer, InspectContainerHealth, InspectContainerDetail, DiagnoseContainer, ContainerEnv,
		// and Open before it reads the logs.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Scope: nodeproto.ScopeContainer},
		// Stats.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "stats"}, Query: []string{"stream", "one-shot"}, Scope: nodeproto.ScopeContainer},
		// ContainerLogs, and Open for LogTail and the log readers.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "logs"}, Query: []string{"stdout", "stderr", "timestamps", "tail", "follow", "since"}, Scope: nodeproto.ScopeContainer},
		// StartContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "start"}, Scope: nodeproto.ScopeContainer},
		// StopContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "stop"}, Query: []string{"t"}, Scope: nodeproto.ScopeContainer},
		// WaitContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "wait"}, Query: []string{"condition"}, Scope: nodeproto.ScopeContainer},
		// RemoveContainer.
		{Method: "DELETE", Version: "v1.44", Path: []string{"containers", "{id}"}, Query: []string{"force"}, Scope: nodeproto.ScopeContainer},
		// Attach, AttachStream and AttachSession.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "attach"}, Query: []string{"stream", "stdin", "stdout", "stderr"}, Upgrade: true, Scope: nodeproto.ScopeContainer},
		// ResizeContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "resize"}, Query: []string{"h", "w"}, Scope: nodeproto.ScopeContainer},
		// Exec, ExecDiscard, ExecStream and StartExecSession create the exec.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "exec"}, Scope: nodeproto.ScopeContainer},

		// Exec, ExecDiscard and ExecStream without stdin start the exec without an upgrade; StartExecSession upgrades.
		{Method: "POST", Version: "v1.44", Path: []string{"exec", "{id}", "start"}, Upgrade: true, Scope: nodeproto.ScopeExec},
		// ExecExitCode and ExecRunning.
		{Method: "GET", Version: "v1.44", Path: []string{"exec", "{id}", "json"}, Scope: nodeproto.ScopeExec},
		// ResizeExec.
		{Method: "POST", Version: "v1.44", Path: []string{"exec", "{id}", "resize"}, Query: []string{"h", "w"}, Scope: nodeproto.ScopeExec},

		// VolumeExists (and so CreateVolume), VolumeLabels, InspectVolume.
		{Method: "GET", Version: "v1.44", Path: []string{"volumes", "{id}"}, Scope: nodeproto.ScopeVolume},
		// RemoveVolume.
		{Method: "DELETE", Version: "v1.44", Path: []string{"volumes", "{id}"}, Scope: nodeproto.ScopeVolume},

		// InspectImage, and InspectImageContent on a daemon older than API 1.48.
		{Method: "GET", Version: "v1.44", Path: []string{"images", "{id}", "json"}, Scope: nodeproto.ScopeImage},
		// InspectImageContent on API 1.48 or later, which reports manifests.
		{Method: "GET", Version: "v1.48", Path: []string{"images", "{id}", "json"}, Query: []string{"manifests"}, Scope: nodeproto.ScopeImage},
		// RemoveImageRef and RemoveUnusedImage.
		{Method: "DELETE", Version: "v1.44", Path: []string{"images", "{id}"}, Scope: nodeproto.ScopeImage},
		// ResolveImage.
		{Method: "GET", Version: "v1.44", Path: []string{"distribution", "{id}", "json"}, Scope: nodeproto.ScopeImage},

		// CreateContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "create"}, Query: []string{"name"}, Scope: nodeproto.ScopeCreateContainer},
		// CreateVolume.
		{Method: "POST", Version: "v1.44", Path: []string{"volumes", "create"}, Scope: nodeproto.ScopeCreateVolume},
		// PullImage (fromImage) and ImportImage (fromSrc "-", repo, tag, and one changes key per instruction).
		{Method: "POST", Version: "v1.44", Path: []string{"images", "create"}, Query: []string{"fromImage", "fromSrc", "repo", "tag", "changes"}, Scope: nodeproto.ScopeImageImport},
	},
	2: {
		// Version and InspectImageContent: the one request without a version segment.
		{Method: "GET", Path: []string{"version"}, Scope: nodeproto.ScopeRead},
		// Info, NodeID, LoggingDriver.
		{Method: "GET", Version: "v1.44", Path: []string{"info"}, Scope: nodeproto.ScopeRead},
		// DiskUsage.
		{Method: "GET", Version: "v1.44", Path: []string{"system", "df"}, Scope: nodeproto.ScopeRead},
		// Events and LastContainerExitCode.
		{Method: "GET", Version: "v1.44", Path: []string{"events"}, Query: []string{"since", "until", "filters"}, Scope: nodeproto.ScopeRead},
		// PublishedPorts, Containers, ReplicaInventory, InventoryContainers, ComposeContainers.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "json"}, Query: []string{"all", "filters"}, Scope: nodeproto.ScopeRead},
		// ProjectNetworks.
		{Method: "GET", Version: "v1.44", Path: []string{"networks"}, Query: []string{"filters"}, Scope: nodeproto.ScopeRead},
		// ProjectVolumes.
		{Method: "GET", Version: "v1.44", Path: []string{"volumes"}, Query: []string{"filters"}, Scope: nodeproto.ScopeRead},
		// InventoryImages.
		{Method: "GET", Version: "v1.44", Path: []string{"images", "json"}, Query: []string{"all"}, Scope: nodeproto.ScopeRead},

		// FillReplicaDetails, InspectContainer, InspectContainerHealth, InspectContainerDetail, DiagnoseContainer, ContainerEnv,
		// and Open before it reads the logs.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "json"}, Scope: nodeproto.ScopeContainer},
		// Stats.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "stats"}, Query: []string{"stream", "one-shot"}, Scope: nodeproto.ScopeContainer},
		// ContainerLogs, and Open for LogTail and the log readers.
		{Method: "GET", Version: "v1.44", Path: []string{"containers", "{id}", "logs"}, Query: []string{"stdout", "stderr", "timestamps", "tail", "follow", "since"}, Scope: nodeproto.ScopeContainer},
		// StartContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "start"}, Scope: nodeproto.ScopeContainer},
		// StopContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "stop"}, Query: []string{"t"}, Scope: nodeproto.ScopeContainer},
		// WaitContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "wait"}, Query: []string{"condition"}, Scope: nodeproto.ScopeContainer},
		// RemoveContainer.
		{Method: "DELETE", Version: "v1.44", Path: []string{"containers", "{id}"}, Query: []string{"force"}, Scope: nodeproto.ScopeContainer},
		// Attach, AttachStream and AttachSession.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "attach"}, Query: []string{"stream", "stdin", "stdout", "stderr"}, Upgrade: true, Scope: nodeproto.ScopeContainer},
		// ResizeContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "resize"}, Query: []string{"h", "w"}, Scope: nodeproto.ScopeContainer},
		// Exec, ExecDiscard, ExecStream and StartExecSession create the exec.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "{id}", "exec"}, Scope: nodeproto.ScopeContainer},

		// Exec, ExecDiscard and ExecStream without stdin start the exec without an upgrade; StartExecSession upgrades.
		{Method: "POST", Version: "v1.44", Path: []string{"exec", "{id}", "start"}, Upgrade: true, Scope: nodeproto.ScopeExec},
		// ExecExitCode and ExecRunning.
		{Method: "GET", Version: "v1.44", Path: []string{"exec", "{id}", "json"}, Scope: nodeproto.ScopeExec},
		// ResizeExec.
		{Method: "POST", Version: "v1.44", Path: []string{"exec", "{id}", "resize"}, Query: []string{"h", "w"}, Scope: nodeproto.ScopeExec},

		// LocalNetwork (added in protocol 2).
		{Method: "GET", Version: "v1.44", Path: []string{"networks", "{id}"}, Scope: nodeproto.ScopeNetwork},

		// VolumeExists (and so CreateVolume), VolumeLabels, InspectVolume.
		{Method: "GET", Version: "v1.44", Path: []string{"volumes", "{id}"}, Scope: nodeproto.ScopeVolume},
		// RemoveVolume.
		{Method: "DELETE", Version: "v1.44", Path: []string{"volumes", "{id}"}, Scope: nodeproto.ScopeVolume},

		// InspectImage, and InspectImageContent on a daemon older than API 1.48.
		{Method: "GET", Version: "v1.44", Path: []string{"images", "{id}", "json"}, Scope: nodeproto.ScopeImage},
		// InspectImageContent on API 1.48 or later, which reports manifests.
		{Method: "GET", Version: "v1.48", Path: []string{"images", "{id}", "json"}, Query: []string{"manifests"}, Scope: nodeproto.ScopeImage},
		// RemoveImageRef and RemoveUnusedImage.
		{Method: "DELETE", Version: "v1.44", Path: []string{"images", "{id}"}, Scope: nodeproto.ScopeImage},
		// ResolveImage.
		{Method: "GET", Version: "v1.44", Path: []string{"distribution", "{id}", "json"}, Scope: nodeproto.ScopeImage},

		// CreateContainer.
		{Method: "POST", Version: "v1.44", Path: []string{"containers", "create"}, Query: []string{"name"}, Scope: nodeproto.ScopeCreateContainer},
		// CreateVolume.
		{Method: "POST", Version: "v1.44", Path: []string{"volumes", "create"}, Scope: nodeproto.ScopeCreateVolume},
		// PullImage (fromImage) and ImportImage (fromSrc "-", repo, tag, and one changes key per instruction).
		{Method: "POST", Version: "v1.44", Path: []string{"images", "create"}, Query: []string{"fromImage", "fromSrc", "repo", "tag", "changes"}, Scope: nodeproto.ScopeImageImport},
	},
}

// wireSample is one type the node and the agent exchange as JSON: its zero value, and a full value in which every field,
// element and pointed-to value is non-zero.
type wireSample struct{ zero, full any }

// wireSamples are the JSON the node and the agent exchange: the node's answers, protocol 2's Compose request and result,
// and protocol 3's Trivy exchange request and response.
func wireSamples() []wireSample {
	f := func(v float64) *float64 { return &v }
	u := func(v uint64) *uint64 { return &v }
	ts := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	workload := nodeproto.TrivyWorkload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	return []wireSample{
		{nodeproto.Hello{}, nodeproto.Hello{Protocol: 1, NodeID: "node-1"}},
		{nodeproto.ErrorBody{}, nodeproto.ErrorBody{Fault: nodeproto.FaultRoute}},
		{metrics.Host{}, metrics.Host{
			CPUPercent: f(12.5), MemoryTotal: u(1), MemoryAvailable: u(2), SwapTotal: u(3), SwapFree: u(4),
			Load: []float64{0.25, 0.5, 0.75}, CPUTempCelsius: f(41.5), CPUCount: u(5), UptimeSeconds: u(6),
			DiskReadBytes: u(7), DiskWriteBytes: u(8), NetworkRXBytes: u(9), NetworkTXBytes: u(10),
			Mounts: []metrics.Mount{{Path: "/", Total: 11, Available: 12, InodesTotal: 13, InodesFree: 14}},
			Errors: []string{"swap: unreadable"},
		}},
		{nodeproto.ComposeRequest{}, nodeproto.ComposeRequest{
			Project:      "shop-test-db",
			Command:      nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindDown, Services: []string{"db"}, Mode: "replace", Volumes: true, Forget: true},
			Files:        []nodeproto.ComposeFile{{Name: "compose.yaml", Data: []byte("services: {}\n")}},
			Extra:        []nodeproto.ComposeFile{{Name: "0-pins.yaml", Data: []byte("services: {}\n")}},
			DockerConfig: []byte(`{"auths":{}}`), NoFiles: true,
		}},
		{nodeproto.ComposeResult{}, nodeproto.ComposeResult{Exit: 3, Stdout: []byte("out"), Stderr: []byte("err")}},
		{nodeproto.TrivyRequest{}, nodeproto.TrivyRequest{
			Server: "worker-1",
			NodeID: "node-1",
			Owners: []nodeproto.TrivyOwner{{
				Workload:       workload,
				ServiceID:      "svc1",
				ServiceName:    "shop_prod_api_web",
				ComposeProject: "shop-prod-db",
			}},
		}},
		{nodeproto.TrivyResponse{}, nodeproto.TrivyResponse{
			Report: nodeproto.TrivyReport{
				Version:       1,
				Server:        "worker-1",
				NodeID:        "node-1",
				Slot:          ts,
				Finished:      ts.Add(time.Minute),
				Next:          ts.Add(24 * time.Hour),
				ScheduledNext: ts.Add(48 * time.Hour),
				LastSuccess:   ts.Add(time.Minute),
				Status:        "failed",
				Reason:        "database",
				Images: []nodeproto.TrivyImage{{
					ID:     "sha256:" + strings.Repeat("a", 64),
					Owners: []nodeproto.TrivyWorkload{workload},
					Findings: []nodeproto.TrivyFinding{{
						Advisory:  "CVE-2026-0001",
						Package:   "openssl",
						Installed: "3.0.1",
						Fixed:     "3.0.2",
						Severity:  "CRITICAL",
					}},
				}},
			},
			Inventory: nodeproto.TrivyInventory{
				Server:     "worker-1",
				NodeID:     "node-1",
				ObservedAt: ts.Add(2 * time.Minute),
				Pairs: []nodeproto.TrivyPair{{
					Workload: workload,
					ImageID:  "sha256:" + strings.Repeat("a", 64),
				}},
			},
		}},
	}
}

// specialEncodings lists, on purpose, each type inside a wire type that encoding/json does not encode by its fields and
// kind alone: one with a MarshalJSON or MarshalText method, an encoding/json type such as json.Number, or an interface.
// Its sample must then show every form its encoding takes. time.Time encodes as RFC 3339 (zero and non-zero shown).
var specialEncodings = map[reflect.Type]bool{
	reflect.TypeFor[time.Time](): true,
}

func TestProtocolFingerprint(t *testing.T) {
	want, ok := fingerprints[nodeproto.Protocol]
	if !ok {
		t.Fatalf("no pinned fingerprint for protocol %d", nodeproto.Protocol)
	}
	if got := protocolFingerprint(t); got != want {
		t.Errorf("protocol %d fingerprint = %s, pinned %s: a change to Routes, Fault or an answer's JSON needs a new protocol once the pinned one has shipped", nodeproto.Protocol, got, want)
	}
	earlier, ok := fingerprintRoutes[nodeproto.Protocol-1]
	if !ok {
		t.Fatalf("no routes kept for protocol %d", nodeproto.Protocol-1)
	}
	for _, r := range earlier {
		if !slices.ContainsFunc(nodeproto.Routes, func(x nodeproto.Route) bool { return reflect.DeepEqual(x, r) }) {
			t.Errorf("Routes dropped %+v of protocol %d, which the agent still accepts", r, nodeproto.Protocol-1)
		}
	}
}

// fingerprintInput is what the fingerprint hashes, as one JSON document: lists are JSON arrays and strings are quoted,
// so no entry can spell its neighbour.
type fingerprintInput struct {
	Routes []nodeproto.Route `json:"routes"`
	Faults json.RawMessage   `json:"faults"`
	Wire   []json.RawMessage `json:"wire"`
}

// protocolFingerprint is the SHA-256 of the JSON of Routes, every Fault constant the package declares (faultsPart), and
// each wire type's part (wirePart): its type's description and what encoding/json makes of its zero and full samples.
// It fails the test when a wire type holds an encoding the samples cannot be trusted to show (specialEncoding), or when
// a full sample leaves a field zero, so a new field cannot go unseen.
func protocolFingerprint(t *testing.T) string {
	t.Helper()
	input := fingerprintInput{Routes: nodeproto.Routes, Faults: json.RawMessage(faultsPart(faultValues(t)))}
	for _, s := range wireSamples() {
		typ := reflect.TypeOf(s.zero)
		if reflect.TypeOf(s.full) != typ {
			t.Errorf("the full sample of %v is a %T", typ, s.full)
		}
		for _, problem := range specialEncoding(typ, typ.String(), map[reflect.Type]bool{}) {
			t.Error(problem)
		}
		for _, problem := range zeroParts(reflect.ValueOf(s.full), typ.String()) {
			t.Errorf("the full sample leaves %s zero", problem)
		}
		input.Wire = append(input.Wire, json.RawMessage(wirePartText(t, s)))
	}
	b, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// wireEntry is a wire type's part of the fingerprint: the description of its type, which holds every field and tag
// whether or not a sample shows it, and what encoding/json makes of its zero and full samples.
type wireEntry struct {
	Type typeDesc        `json:"type"`
	Zero json.RawMessage `json:"zero"`
	Full json.RawMessage `json:"full"`
}

func wirePart(t *testing.T, s wireSample) wireEntry {
	t.Helper()
	zero, full := wireEncodings(t, s)
	return wireEntry{Type: describeType(reflect.TypeOf(s.zero), map[reflect.Type]bool{}), Zero: zero, Full: full}
}

// typeDesc describes one Go type as a value, so its JSON is unambiguous: its kind, package path and name when it is
// named, its array length, its key and element, and every struct field. Ref marks a named type met again inside its own
// description; only recursion uses a reference.
type typeDesc struct {
	Kind    string      `json:"kind"`
	PkgPath string      `json:"pkg_path"`
	Name    string      `json:"name"`
	Ref     bool        `json:"ref"`
	Len     int         `json:"len"`
	Key     *typeDesc   `json:"key"`
	Elem    *typeDesc   `json:"elem"`
	Fields  []fieldDesc `json:"fields"`
}

// fieldDesc is one struct field, exported or not: its Go name, its raw struct tag and its type. An unexported field
// counts because encoding/json's omitzero test sees it.
type fieldDesc struct {
	Name     string   `json:"name"`
	Exported bool     `json:"exported"`
	Embedded bool     `json:"embedded"`
	Tag      string   `json:"tag"`
	Type     typeDesc `json:"type"`
}

// describeType expands t fully through pointers, slices, arrays, maps and structs. entered holds the named types whose
// description is in progress, of any kind, so a type that refers to itself (through a struct, a slice or a map)
// becomes a reference there and the walk ends.
func describeType(t reflect.Type, entered map[reflect.Type]bool) typeDesc {
	d := typeDesc{Kind: t.Kind().String(), PkgPath: t.PkgPath(), Name: t.Name()}
	if t.Name() != "" {
		if entered[t] {
			d.Ref = true
			return d
		}
		entered[t] = true
		defer delete(entered, t)
	}
	sub := func(t reflect.Type) *typeDesc {
		x := describeType(t, entered)
		return &x
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice:
		d.Elem = sub(t.Elem())
	case reflect.Array:
		d.Len, d.Elem = t.Len(), sub(t.Elem())
	case reflect.Map:
		d.Key, d.Elem = sub(t.Key()), sub(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			f := t.Field(i)
			ft := describeType(f.Type, entered)
			d.Fields = append(d.Fields, fieldDesc{f.Name, f.IsExported(), f.Anonymous, string(f.Tag), ft})
		}
	}
	return d
}

// wirePartText is a wire type's part of the fingerprint as the hash reads it.
func wirePartText(t *testing.T, s wireSample) string {
	t.Helper()
	b, err := json.Marshal(wirePart(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// faultEntry is one Fault constant: its name and value.
type faultEntry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// faultsPart is the Fault constants' part of the fingerprint: a JSON array of name and value pairs.
func faultsPart(entries []faultEntry) string {
	b, err := json.Marshal(entries)
	if err != nil {
		panic(err) // a slice of string pairs always encodes
	}
	return string(b)
}

// wireEncodings are encoding/json's output for a sample's zero and full values.
func wireEncodings(t *testing.T, s wireSample) (zero, full json.RawMessage) {
	t.Helper()
	zero, err := json.Marshal(s.zero)
	if err != nil {
		t.Fatalf("%T zero: %v", s.zero, err)
	}
	full, err = json.Marshal(s.full)
	if err != nil {
		t.Fatalf("%T full: %v", s.full, err)
	}
	return zero, full
}

var (
	jsonMarshaler = reflect.TypeFor[json.Marshaler]()
	textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()
	zeroReporter  = reflect.TypeFor[interface{ IsZero() bool }]()
)

// ownIsZero reports whether t, or a pointer to t, has an IsZero() bool method, which omitzero then calls.
func ownIsZero(t reflect.Type) bool {
	return t.Implements(zeroReporter) || reflect.PointerTo(t).Implements(zeroReporter)
}

// zeroSeesUnexported reports whether reflect.Value.IsZero, which omitzero calls for a type without IsZero, looks at an
// unexported field of t: t is a struct, or an array of them, holding an unexported field at any depth of structs and
// arrays. It stops at pointers, slices and maps, whose zero is nil.
func zeroSeesUnexported(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Array:
		return zeroSeesUnexported(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			if f := t.Field(i); !f.IsExported() || zeroSeesUnexported(f.Type) {
				return true
			}
		}
	}
	return false
}

// omitsZero reports whether f's json tag has the omitzero option.
func omitsZero(f reflect.StructField) bool {
	_, options, _ := strings.Cut(f.Tag.Get("json"), ",")
	return slices.Contains(strings.Split(options, ","), "omitzero")
}

// specialEncoding lists each place in t, reached by path, whose JSON does not follow from its fields and kind alone: an
// embedded field (encoding/json promotes its fields), a type or pointer to it with MarshalJSON or MarshalText, a type from
// encoding/json (json.Number encodes a string as a number), an interface, or an omitzero field whose zero the samples
// cannot show: its type (or a pointer to it) has its own IsZero, or its zero test sees an unexported field. Types in
// specialEncodings are allowed.
func specialEncoding(t reflect.Type, path string, seen map[reflect.Type]bool) []string {
	if seen[t] || specialEncodings[t] {
		return nil
	}
	seen[t] = true
	pt := reflect.PointerTo(t)
	switch {
	case t.Implements(jsonMarshaler) || pt.Implements(jsonMarshaler) || t.Implements(textMarshaler) || pt.Implements(textMarshaler):
		return []string{fmt.Sprintf("%s: %v has its own JSON or text encoding", path, t)}
	case t.PkgPath() == "encoding/json":
		return []string{fmt.Sprintf("%s: %v is an encoding/json type", path, t)}
	}
	switch t.Kind() {
	case reflect.Interface:
		return []string{fmt.Sprintf("%s: %v is an interface", path, t)}
	case reflect.Pointer, reflect.Slice, reflect.Array:
		return specialEncoding(t.Elem(), path+"[]", seen)
	case reflect.Map:
		return append(specialEncoding(t.Key(), path+"{key}", seen), specialEncoding(t.Elem(), path+"{}", seen)...)
	case reflect.Struct:
		var problems []string
		for i := range t.NumField() {
			f := t.Field(i)
			switch {
			case f.Anonymous:
				problems = append(problems, fmt.Sprintf("%s.%s: an embedded field", path, f.Name))
			case f.IsExported() && !specialEncodings[f.Type] && omitsZero(f) && ownIsZero(f.Type):
				problems = append(problems, fmt.Sprintf("%s.%s: omitzero with %v's own IsZero", path, f.Name, f.Type))
			case f.IsExported() && !specialEncodings[f.Type] && omitsZero(f) && zeroSeesUnexported(f.Type):
				problems = append(problems, fmt.Sprintf("%s.%s: omitzero over %v, whose zero sees an unexported field",
					path, f.Name, f.Type))
			case f.IsExported():
				problems = append(problems, specialEncoding(f.Type, path+"."+f.Name, seen)...)
			}
		}
		return problems
	}
	return nil
}

// zeroParts lists each part of v, by path, that is zero: a field, a pointed-to value, or an element. An empty slice or
// map counts as zero.
func zeroParts(v reflect.Value, path string) []string {
	if v.IsZero() || (v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0 {
		return []string{path}
	}
	var zero []string
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		zero = zeroParts(v.Elem(), path)
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			zero = append(zero, zeroParts(v.Index(i), fmt.Sprintf("%s[%d]", path, i))...)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			zero = append(zero, zeroParts(v.MapIndex(k), fmt.Sprintf("%s[%v]", path, k))...)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				zero = append(zero, zeroParts(v.Field(i), path+"."+v.Type().Field(i).Name)...)
			}
		}
	}
	return zero
}

// faultValues lists every constant of the package whose resolved type is Fault, with its value, so a new Fault changes
// the fingerprint however it is declared (FaultX Fault = "x", FaultX = Fault("x"), or in an iota-free group).
func faultValues(t *testing.T) []faultEntry {
	t.Helper()
	pkgs, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedTypes}, ".")
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(pkgs) != 0 || len(pkgs) != 1 {
		t.Fatal("the package does not load")
	}
	scope := pkgs[0].Types.Scope()
	fault := scope.Lookup("Fault")
	if fault == nil {
		t.Fatal("the package declares no Fault")
	}
	var values []faultEntry
	for _, name := range scope.Names() {
		c, ok := scope.Lookup(name).(*types.Const)
		if !ok || !types.Identical(c.Type(), fault.Type()) {
			continue
		}
		if c.Val().Kind() != constant.String {
			t.Fatalf("Fault %s is not a string", name)
		}
		values = append(values, faultEntry{name, constant.StringVal(c.Val())})
	}
	if len(values) == 0 {
		t.Fatal("found no Fault constants")
	}
	slices.SortFunc(values, func(a, b faultEntry) int { return strings.Compare(a.Name, b.Name) })
	return values
}
