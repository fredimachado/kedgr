package deploy

import (
	"bytes"
	"io"
	"maps"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"kedgr/internal/engine"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// Compose (v5.5.1 reconcileVolumes, v2.38.2 ensureVolume) records the hash of a volume's configuration (name, driver,
// driver_opts, external and labels) in the com.docker.compose.config-hash label when it creates the volume, and never
// changes an existing volume. When the file's configuration no longer matches, up asks whether to recreate the volume,
// which loses its data; with no terminal it takes the empty answer as no, keeps the volume and exits 0. A deploy would
// then record a release whose volume configuration Docker does not hold, so the plan refuses it.

// composeLabelPrefix starts the labels Compose writes on what it creates. They are not the user's configuration.
const composeLabelPrefix = "com.docker.compose."

// composeVolumeSource says which of a volume's labels and driver options the source Compose file writes with
// interpolation. Compose interpolates the file in each run's own environment, which the plan cannot reproduce: HOME and
// PWD are the run's directory, a staging directory for the plan and the project's directory for up, and only up gets
// DOCKER_CONFIG. Such a value compares as equal whatever `compose config` rendered. The zero value compares every value.
type composeVolumeSource struct {
	Unread  bool            // the file's values could not be read: none of the volume's labels or options are compared
	Labels  map[string]bool // label keys whose value the file interpolates
	Options map[string]bool // driver-option keys whose value the file interpolates
}

// composeVolumeDiverged reports whether Compose would keep an existing volume whose configuration differs from want.
// Compose compares only a volume that carries its config-hash label and, in v5.5.1, belongs to this project: never one
// kedgr restore, a person or another tool created. The values are compared instead of Compose's hash: the driver ("" is
// local), the driver options and the labels other than Compose's own, except the values src says the file interpolates.
// A volume with the same values matches whatever its hash label says, since its configuration is the file's.
func composeVolumeDiverged(project string, want composeConfigVolume, live engine.VolumeInfo, src composeVolumeSource) bool {
	if live.Labels[composeLabelPrefix+"config-hash"] == "" || live.Labels[composeLabelPrefix+"project"] != project {
		return false
	}
	if !sameDriver(volumeDriver(want.Driver), volumeDriver(live.Driver)) {
		return true
	}
	if src.Unread {
		return false
	}
	liveLabels := userLabels(live.Labels)
	return !maps.Equal(settleInterpolated(unescapeConfig(want.DriverOpts), live.Options, src.Options), live.Options) ||
		!maps.Equal(settleInterpolated(userLabels(unescapeConfig(want.Labels)), liveLabels, src.Labels), liveLabels)
}

// settleInterpolated gives each interpolated key that want and live both hold live's value, so only its presence is
// compared. It changes want, which the caller built.
func settleInterpolated(want, live map[string]string, interpolated map[string]bool) map[string]string {
	for k := range interpolated {
		if _, ok := want[k]; ok {
			if v, ok := live[k]; ok {
				want[k] = v
			}
		}
	}
	return want
}

// composeVolumeSources reads from the source Compose file, for each volume key in keys, which labels and driver options
// it interpolates. A volume the file does not show plainly is Unread: a file that does not parse as one YAML mapping, a
// volume defined elsewhere (include), a YAML merge key (<<) in the volumes, a volume or its labels or options, a field
// name or value that is not a scalar, such as a name written as a YAML alias, and a list label whose name is interpolated.
func composeVolumeSources(file string, keys []string) map[string]composeVolumeSource {
	entries := sourceVolumeEntries(file)
	out := make(map[string]composeVolumeSource, len(keys))
	for _, key := range keys {
		entry, ok := entries[key]
		if !ok {
			out[key] = composeVolumeSource{Unread: true}
			continue
		}
		out[key] = readVolumeSource(entry)
	}
	return out
}

// sourceVolumeEntries returns the file's top-level volumes by key, or nil when they cannot be read.
func sourceVolumeEntries(file string) map[string]*yaml.Node {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader([]byte(file)))
	if err := dec.Decode(&doc); err != nil || len(doc.Content) != 1 {
		return nil
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil
	}
	root := resolveAlias(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil
	}
	volumes := mappingValue(root, "volumes")
	if volumes == nil || volumes.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]*yaml.Node{}
	for i := 0; i+1 < len(volumes.Content); i += 2 {
		k := volumes.Content[i]
		if k.Kind != yaml.ScalarNode || k.Value == "<<" {
			return nil
		}
		out[k.Value] = resolveAlias(volumes.Content[i+1])
	}
	return out
}

// mappingValue returns the value m gives key itself, or nil. A key written in the mapping wins over a merge key (<<), so
// a value supplied only by a merge key is not found.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return resolveAlias(m.Content[i+1])
		}
	}
	return nil
}

func readVolumeSource(entry *yaml.Node) composeVolumeSource {
	if entry.Tag == "!!null" {
		return composeVolumeSource{}
	}
	if entry.Kind != yaml.MappingNode {
		return composeVolumeSource{Unread: true}
	}
	var src composeVolumeSource
	for i := 0; i+1 < len(entry.Content); i += 2 {
		k := entry.Content[i]
		if k.Kind != yaml.ScalarNode || k.Value == "<<" {
			return composeVolumeSource{Unread: true}
		}
		var ok bool
		switch k.Value {
		case "labels":
			src.Labels, ok = interpolatedKeys(resolveAlias(entry.Content[i+1]), true)
		case "driver_opts":
			src.Options, ok = interpolatedKeys(resolveAlias(entry.Content[i+1]), false)
		default:
			ok = true
		}
		if !ok {
			return composeVolumeSource{Unread: true}
		}
	}
	return src
}

// interpolatedKeys returns the keys of a labels or driver_opts node whose value the file interpolates. Compose does not
// interpolate a mapping key, so it is the key as written. A list label ("name=value", labels only) is interpolated as a
// whole, so its name is taken unescaped, and the node is unreadable when that name is interpolated itself. Compose keeps
// the last list entry for a name, so that entry decides.
func interpolatedKeys(n *yaml.Node, list bool) (map[string]bool, bool) {
	out := map[string]bool{}
	switch {
	case n.Tag == "!!null":
	case n.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], resolveAlias(n.Content[i+1])
			if k.Kind != yaml.ScalarNode || k.Value == "<<" || v.Kind != yaml.ScalarNode {
				return nil, false
			}
			if interpolates(v.Value) {
				out[k.Value] = true
			}
		}
	case n.Kind == yaml.SequenceNode && list:
		for _, item := range n.Content {
			item = resolveAlias(item)
			if item.Kind != yaml.ScalarNode {
				return nil, false
			}
			name, value, _ := strings.Cut(item.Value, "=")
			if interpolates(name) {
				return nil, false
			}
			name = strings.ReplaceAll(name, "$$", "$")
			if interpolates(value) {
				out[name] = true
			} else {
				delete(out, name)
			}
		}
	default:
		return nil, false
	}
	return out, true
}

// interpolates reports whether Compose would interpolate s: it holds a $ that is not part of an escaped $$.
func interpolates(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			i++
			continue
		}
		return true
	}
	return false
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

// sameDriver reports whether Docker's driver live is the driver want the file names. Docker reports a managed plugin the
// file names without a tag (rclone) as NAME:latest, while Compose keeps the name as written; another tag or plugin
// differs.
func sameDriver(want, live string) bool {
	if live == want {
		return true
	}
	untagged := !strings.Contains(want[strings.LastIndex(want, "/")+1:], ":")
	return untagged && live == want+":latest"
}

// unescapeConfig undoes the escaping `compose config` applies to its output: it writes each literal $ of a label or
// driver option, key or value, as $$ (Compose v5.5.1 prints "USD $$5" for the label Docker holds as "USD $5"). Each $$
// becomes one $, so the values read as Compose passed them to Docker.
func unescapeConfig(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[strings.ReplaceAll(k, "$$", "$")] = strings.ReplaceAll(v, "$$", "$")
	}
	return out
}

// composeDeviceAt returns opts with a device inside stage moved to the same place inside dir. `compose config` resolves
// a relative bind device (device: ./x) against --project-directory, which for a plan is a new staging directory, while
// up runs in the project's own directory dir and passes the device resolved there to Docker. Only the device option is
// rewritten, and only when it is stage or lies under it; opts is not changed. An interpolated device is not compared.
func composeDeviceAt(opts map[string]string, stage, dir string) map[string]string {
	device, ok := opts["device"]
	if !ok || stage == "" {
		return opts
	}
	rest, found := strings.CutPrefix(device, stage)
	if !found || rest != "" && rest[0] != '/' && rest[0] != filepath.Separator {
		return opts
	}
	out := maps.Clone(opts)
	out["device"] = dir + rest
	return out
}

// volumeDriver is a volume's driver, local when none is named, as Docker and Compose's hash both take it.
func volumeDriver(driver string) string {
	if driver == "" {
		return "local"
	}
	return driver
}

// userLabels returns labels without Compose's own, and without the label a move's import adds: Compose never wrote it.
func userLabels(labels map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range labels {
		if !strings.HasPrefix(k, composeLabelPrefix) && k != state.HandoffVolumeLabel {
			out[k] = v
		}
	}
	return out
}

// composeVolumeBlocker refuses a deploy that would change the configuration of the existing volume with Compose key key.
// It names the key only: a label or option value can hold a secret.
func composeVolumeBlocker(key string) reason.Reason {
	return reason.ComposeVolumeConfigChanged(key)
}
