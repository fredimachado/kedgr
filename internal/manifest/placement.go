package manifest

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Placement is a manifest placement block as written. Validate refuses any shape but exactly one of Server and Labels, or
// EveryServer with optional Labels and PerServer. A key that is written is set whatever its value: Server is not nil, and
// Labels is not nil, even when empty.
type Placement struct {
	Server      *string           `json:"server,omitempty" yaml:"server,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	EveryServer bool              `json:"every_server,omitempty" yaml:"every_server,omitempty"`
	PerServer   *int              `json:"per_server,omitempty" yaml:"per_server,omitempty"`
}

// ConnectorPlacement is ingress.cloudflare.placement: a Placement without per_server.
type ConnectorPlacement struct {
	Server      *string           `json:"server,omitempty" yaml:"server,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	EveryServer bool              `json:"every_server,omitempty" yaml:"every_server,omitempty"`
}

func (c *ConnectorPlacement) placement() *Placement {
	if c == nil {
		return nil
	}
	return &Placement{Server: c.Server, Labels: c.Labels, EveryServer: c.EveryServer}
}

// MaxPerServer is the maximum value of placement.per_server.
const MaxPerServer = 10

// composeOnOneServer is the refusal of a Compose app's labels, every_server or role placement: Compose runs the app on one server.
const composeOnOneServer = "a Compose app runs on one server; use placement.server"

// dataOnSeveralServers is the refusal of data that a cluster of several servers does not pin to one of them.
const dataOnSeveralServers = "an app with data must name its server in a cluster of several servers"

// everyServerOnConnectorName is the refusal of every_server in a user app that has the managed connector's name.
const everyServerOnConnectorName = "every_server is not available for an app named " + ConnectorAppName + "; rename the app"

// ownPlacement is the block that places role r of image app a: the role's own, else the app's.
func (a App) ownPlacement(r Role) *Placement {
	if r.Placement != nil {
		return r.Placement
	}
	return a.Placement
}

// everyServer reports whether role r of app a is an image role placed with every_server.
func (a App) everyServer(r Role) bool {
	if a.Kind != "image" {
		return false
	}
	pl := a.ownPlacement(r)
	return pl != nil && pl.EveryServer
}

// RoleUnits is how many Swarm services run role of app: per_server of an every_server image role (1..MaxPerServer), else 1.
func (m *Manifest) RoleUnits(app, role string) int {
	a, ok := m.Apps[app]
	if !ok || a.Kind != "image" {
		return 1
	}
	r, ok := a.Roles[role]
	if !ok {
		return 1
	}
	return a.roleUnits(r)
}

func (a App) roleUnits(r Role) int {
	if !a.everyServer(r) {
		return 1
	}
	pl := a.ownPlacement(r)
	if pl != nil && pl.PerServer != nil && *pl.PerServer > 1 && *pl.PerServer <= MaxPerServer {
		return *pl.PerServer
	}
	return 1
}

// connectorNamed reports whether name is the managed connector's app name in a user manifest with no managed
// ingress. With an ingress block the name itself is already refused.
func (m *Manifest) connectorNamed(name string) bool {
	return !m.Connector && m.Ingress == nil && name == ConnectorAppName
}

// checkAppPlacement checks the placement of app a at path, which a Compose app gives only as a server.
func (m *Manifest) checkAppPlacement(p *Problems, name, path string, a App) {
	if a.Placement != nil && a.Placement.EveryServer {
		switch {
		case a.Kind == "compose":
			p.add(path+".every_server", "%s.every_server: %s", path, composeOnOneServer)
			return
		case m.connectorNamed(name):
			p.add(path+".every_server", "%s.every_server: %s", path, everyServerOnConnectorName)
			return
		}
	}
	if a.Kind == "compose" && a.Placement != nil && a.Placement.Labels != nil {
		p.add(path+".labels", "%s.labels: %s", path, composeOnOneServer)
		return
	}
	if a.Kind == "compose" && a.Placement != nil && a.Placement.PerServer != nil {
		p.add(path+".per_server", "%s.per_server: %s", path, composeOnOneServer)
		return
	}
	m.checkPlacement(p, path, a.Placement)
}

// checkRolePlacement checks the placement of a role of app a at path: a Compose app's roles take none.
func (m *Manifest) checkRolePlacement(p *Problems, path string, a App, r Role) {
	if a.Kind == "compose" && r.Placement != nil {
		p.add(path, "%s: %s", path, composeOnOneServer)
		return
	}
	m.checkPlacement(p, path, r.Placement)
}

// checkDataServers checks that, in a cluster of several servers, data is pinned to one: a Compose app, whose data stays
// where it runs, and an image role that mounts a volume must resolve to one server, from the role's own placement or else
// the app's. A placement that is itself wrong is reported where it is written, not again for its data. Only a submitted
// manifest is checked (see check).
func (m *Manifest) checkDataServers(p *Problems) {
	if len(m.Servers) < 2 {
		return
	}
	for _, app := range sortedKeys(m.Apps) {
		a, path := m.Apps[app], join("apps", app)
		switch a.Kind {
		case "compose":
			// A Compose placement that passes its checks names a server, so only a Compose app with none is unpinned.
			if a.Placement == nil {
				p.add(path+".placement", "%s.placement: %s", path, dataOnSeveralServers)
			}
		case "image":
			for _, role := range sortedKeys(a.Roles) {
				r := a.Roles[role]
				if a.everyServer(r) {
					continue
				}
				placement := a.ownPlacement(r)
				if _, one := placement.resolve().(OnServer); len(mountedVolumes(r)) > 0 && m.placementOK(placement) && !one {
					at := path + ".roles." + role + ".placement"
					p.add(at, "%s: %s", at, dataOnSeveralServers)
				}
			}
		}
	}
}

// checkVolumeServers checks that every image role that mounts a volume runs on the volume's one server: the first role in
// sorted order that mounts it decides, and a later role placed elsewhere is reported once, at its placement, however many
// of its volumes conflict; it still decides the volumes it mounts first. Only roles pinned to one server are compared:
// in a cluster of several servers checkDataServers reports any other, and with one server every role runs on it. A role
// whose placement is wrong is reported where it is written, not here. Only a submitted manifest is checked (see check).
func (m *Manifest) checkVolumeServers(p *Problems) {
	if len(m.Servers) < 2 {
		return
	}
	type mount struct {
		path  string
		where Where
	}
	first := map[string]mount{}
	for _, app := range sortedKeys(m.Apps) {
		a := m.Apps[app]
		if a.Kind != "image" || !ValidAppName(app) {
			continue
		}
		for _, role := range sortedKeys(a.Roles) {
			r := a.Roles[role]
			if a.everyServer(r) {
				continue
			}
			placement := a.ownPlacement(r)
			if !m.placementOK(placement) {
				continue
			}
			w, path := placement.resolve(), join("apps", app)+".roles."+role
			if _, one := w.(OnServer); !one {
				continue
			}
			reported := false
			for _, v := range mountedVolumes(r) {
				f, ok := first[v]
				if !ok {
					first[v] = mount{path: path, where: w}
					continue
				}
				if !reported && !SameWhere(f.where, w) {
					p.add(path+".placement", "%s.placement: volume %s is also mounted by %s, which is placed elsewhere", path, v, f.path)
					reported = true
				}
			}
		}
	}
}

// placementOK reports whether pl, which may be nil, passes checkPlacement.
func (m *Manifest) placementOK(pl *Placement) bool {
	var ps Problems
	m.checkPlacement(&ps, "placement", pl)
	return len(ps) == 0
}

// checkPlacement checks the placement block at path: either every_server with optional labels, or exactly one of server
// and labels written, labels that select by at least one label, and a server that servers lists.
func (m *Manifest) checkPlacement(p *Problems, path string, pl *Placement) {
	if pl == nil {
		return
	}
	if pl.EveryServer {
		if pl.Server != nil {
			p.add(path, "%s: every_server takes labels, not server", path)
			return
		}
		if pl.PerServer != nil && (*pl.PerServer < 1 || *pl.PerServer > MaxPerServer) {
			p.add(path+".per_server", "%s.per_server: must be from 1 to %d", path, MaxPerServer)
		}
		checkLabels(p, path+".labels", pl.Labels)
		return
	}
	if pl.PerServer != nil {
		p.add(path+".per_server", "%s.per_server: per_server needs every_server: true", path)
		return
	}
	if (pl.Server != nil) == (pl.Labels != nil) || (pl.Labels != nil && len(pl.Labels) == 0) {
		p.add(path, "%s: set exactly one of server and labels", path)
		return
	}
	if pl.Server != nil {
		if _, ok := m.Servers[*pl.Server]; !ok {
			p.add(path+".server", "%s.server: must be one of the servers keys", path)
		}
	}
	checkLabels(p, path+".labels", pl.Labels)
}

// checkLabels checks the node labels at path. A key problem is reported once at path, whichever keys have it, because a key
// can hold dots; a value problem at the key's own path.
func checkLabels(p *Problems, path string, labels map[string]string) {
	var reserved, invalid bool
	for _, k := range sortedKeys(labels) {
		switch {
		case !labelKey.MatchString(k):
			invalid = true
		case strings.HasPrefix(k, "kedgr."):
			reserved = true
		case !labelValueOK(labels[k]):
			p.add(path+"."+k, "%s.%s: invalid label value: use 1 to 128 letters, digits or :-_.*()?+[]\\^$|/", path, k)
		}
	}
	if reserved {
		p.add(path, "%s: label keys starting with kedgr. are reserved", path)
	}
	if invalid {
		p.add(path, "%s: invalid label key", path)
	}
}

// labelValue is the grammar of a placement label value: 1 to 128 of the characters Swarm's constraint parser accepts in a
// value (swarmkit v2.0.0, which moby v28.5.2 vendors: manager/constraint valuePattern), less whitespace, which it trims.
// Swarm rejects a service whose constraint has any other character. Its key pattern, [a-z_][a-z0-9-_.]+ ignoring case,
// accepts every node.labels.<key> that labelKey accepts.
var labelValue = regexp.MustCompile(`^[A-Za-z0-9:\-_.*()?+\[\]\\^$|/]{1,128}$`)

// PlacementLabelOK reports whether a placement's labels can hold key with value: a valid key outside kedgr.*, and a value
// Swarm accepts.
func PlacementLabelOK(key, value string) bool {
	return ValidNodeLabel(key, value) && !strings.HasPrefix(key, "kedgr.")
}

// ValidNodeLabel reports whether key and value satisfy the Swarm node label key and placement value grammars.
func ValidNodeLabel(key, value string) bool {
	return labelKey.MatchString(key) && labelValueOK(value)
}

// labelValueOK reports whether v is a placement label value Swarm accepts.
func labelValueOK(v string) bool { return labelValue.MatchString(v) }

// checkConnectorPlacement checks the managed connector's placement: every_server replaces replicas, and otherwise
// it follows checkPlacement.
func (m *Manifest) checkConnectorPlacement(p *Problems) {
	if m.Ingress == nil || m.Ingress.Cloudflare == nil || m.Ingress.Cloudflare.Placement == nil {
		return
	}
	const path = "ingress.cloudflare.placement"
	c := m.Ingress.Cloudflare.Placement
	if c.EveryServer && m.Ingress.Cloudflare.Replicas != nil {
		p.add("ingress.cloudflare.replicas", "ingress.cloudflare.replicas: every_server replaces replicas")
	}
	m.checkPlacement(p, path, c.placement())
}

// PlacementNulls returns a problem for each placement selector that the JSON manifest data writes as null (server, labels,
// every_server and per_server on apps and roles; server and labels on the connector), app placements first, then roles, then the
// connector. Decoding reads such a null as an absent key, so {"server": "a", "labels": null} would pass as one selector and
// {"every_server": null, "labels": {...}} would pass as replicated. Load and DecodeJSON refuse every explicit null already;
// the agent's request decoder, which reads a manifest inside a request body, calls this while the null is still visible.
// Data that is not a manifest's shape gives none: the strict decoding reports it.
func PlacementNulls(data []byte) Problems {
	type selectors map[string]json.RawMessage
	type role struct {
		Placement selectors `json:"placement"`
	}
	var doc struct {
		Apps map[string]struct {
			Placement selectors       `json:"placement"`
			Roles     map[string]role `json:"roles"`
		} `json:"apps"`
		Ingress *struct {
			Cloudflare *role `json:"cloudflare"`
		} `json:"ingress"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var p Problems
	check := func(path string, s selectors, keys []string) {
		for _, key := range keys {
			if raw, ok := s[key]; ok && string(bytes.TrimSpace(raw)) == "null" {
				p.add(path+"."+key, "%s.%s: a placement selector is null; write it with a value or leave it out", path, key)
			}
		}
	}
	appKeys := []string{"server", "labels", "every_server", "per_server"}
	connectorKeys := []string{"server", "labels"}
	for _, app := range sortedKeys(doc.Apps) {
		a := doc.Apps[app]
		check(join("apps", app)+".placement", a.Placement, appKeys)
		for _, r := range sortedKeys(a.Roles) {
			check(join("apps", app)+".roles."+r+".placement", a.Roles[r].Placement, appKeys)
		}
	}
	if doc.Ingress != nil && doc.Ingress.Cloudflare != nil {
		check("ingress.cloudflare.placement", doc.Ingress.Cloudflare.Placement, connectorKeys)
	}
	return p
}

// labelKey is the grammar of a node label key in a placement.
var labelKey = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)

// Where is a resolved placement: exactly one of Anywhere, OnServer, OnLabels and EveryServer. The set is closed.
type Where interface {
	Requirement
	NodeLabels() Labels
}

// Anywhere is no placement: Swarm spreads the tasks, and host work runs on the agent's server.
type Anywhere struct{}

// OnServer is placement.server: the one server, by its key in servers.
type OnServer struct{ Server string }

// OnLabels is placement.labels: any server that has every label.
type OnLabels struct{ Labels Labels }

// EveryServer is placement.every_server: one task on each server that has every label. Labels may be empty, which is every
// server.
type EveryServer struct{ Labels Labels }

func (Anywhere) requirement()    {}
func (OnServer) requirement()    {}
func (OnLabels) requirement()    {}
func (EveryServer) requirement() {}

// NodeLabels returns the Swarm node labels this placement requires, in key order.
func (Anywhere) NodeLabels() Labels { return Labels{} }

// NodeLabels returns the kedgr.server label required for this server pin.
func (w OnServer) NodeLabels() Labels {
	return Labels{pairs: []LabelPair{{Key: "kedgr.server", Value: w.Server}}}
}

// NodeLabels returns the placement's required labels in key order.
func (w OnLabels) NodeLabels() Labels { return w.Labels }

// NodeLabels returns the placement's optional filter labels in key order.
func (w EveryServer) NodeLabels() Labels { return w.Labels }

// Labels is a label set in key order. Validate has checked the keys and values of a manifest's labels.
type Labels struct{ pairs []LabelPair }

// LabelPair is one node label.
type LabelPair struct{ Key, Value string }

// Pairs returns the labels in key order.
func (l Labels) Pairs() []LabelPair { return slices.Clone(l.pairs) }

// LabelsFromMap copies values into an immutable Labels set sorted by key.
func LabelsFromMap(values map[string]string) Labels { return labelsOf(values) }

func labelsOf(m map[string]string) Labels {
	var l Labels
	for _, k := range sortedKeys(m) {
		l.pairs = append(l.pairs, LabelPair{Key: k, Value: m[k]})
	}
	return l
}

// SameWhere reports whether a and b are one placement: the same variant, with the same server or the same labels.
func SameWhere(a, b Where) bool {
	switch a := a.(type) {
	case OnLabels:
		b, ok := b.(OnLabels)
		return ok && slices.Equal(a.Labels.pairs, b.Labels.pairs)
	case EveryServer:
		b, ok := b.(EveryServer)
		return ok && slices.Equal(a.Labels.pairs, b.Labels.pairs)
	}
	// Anywhere and OnServer are comparable, and an interface comparison with a value of another type is false.
	return a == b
}

// resolve is the placement p names. A manifest has passed Validate, so p sets either EveryServer (with optional Labels)
// or exactly one of Server and Labels.
func (p *Placement) resolve() Where {
	switch {
	case p == nil:
		return Anywhere{}
	case p.EveryServer: // before Server: Validate has refused both together
		return EveryServer{Labels: labelsOf(p.Labels)}
	case p.Server != nil:
		return OnServer{Server: *p.Server}
	case len(p.Labels) > 0:
		return OnLabels{Labels: labelsOf(p.Labels)}
	}
	return Anywhere{}
}

// RoleWhere resolves the placement of one role: the role's own, else the app's, else Anywhere. A Compose app resolves its
// app placement; it never has role placement. For the connector app of a Connector manifest that carries a managed
// ingress.cloudflare block, it returns ConnectorWhere.
func (m *Manifest) RoleWhere(app, role string) Where {
	if m.Connector && app == ConnectorAppName && m.Ingress != nil && m.Ingress.Cloudflare != nil {
		return m.ConnectorWhere()
	}
	a := m.Apps[app]
	if r, ok := a.Roles[role]; ok && a.Kind == "image" {
		return a.ownPlacement(r).resolve()
	}
	return a.Placement.resolve()
}

// ConnectorWhere resolves the placement of the managed connector.
func (m *Manifest) ConnectorWhere() Where {
	if m.Ingress == nil || m.Ingress.Cloudflare == nil {
		return Anywhere{}
	}
	return m.Ingress.Cloudflare.Placement.placement().resolve()
}

// VolumeWhere is the resolved placement of the first role, in sorted order, of any image app, that mounts the named volume.
// With two or more servers Validate guarantees every such role agrees in a submitted manifest, though not in a release
// stored before that rule; with one server, they all run on it. ok is false when no role mounts it.
func (m *Manifest) VolumeWhere(volume string) (w Where, ok bool) {
	for _, app := range sortedKeys(m.Apps) {
		a := m.Apps[app]
		if a.Kind != "image" {
			continue
		}
		for _, role := range sortedKeys(a.Roles) {
			if slices.Contains(mountedVolumes(a.Roles[role]), volume) {
				return m.RoleWhere(app, role), true
			}
		}
	}
	return nil, false
}

// mountedVolumes are the names of the volumes the role mounts, in the order it lists them. An invalid mount is left out;
// Validate reports it.
// RoleVolumes names the volumes a role of an image app mounts, by their manifest names. A role with any holds data.
func (m *Manifest) RoleVolumes(app, role string) []string {
	a := m.Apps[app]
	if a.Kind != "image" {
		return nil
	}
	return mountedVolumes(a.Roles[role])
}

func mountedVolumes(r Role) []string {
	var names []string
	for _, raw := range r.Volumes {
		if mount, err := ParseMount(raw); err == nil {
			names = append(names, mount.Source)
		}
	}
	return names
}
