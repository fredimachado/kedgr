package swarmjoin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"

	"kedgr/internal/manifest"
)

const serverLabelKey = "kedgr.server"

var validNodeID = regexp.MustCompile(`^[a-z0-9]{25}$`)

// LabelRequest is the JSON input of kedgr agent node-label.
type LabelRequest struct {
	NodeID  string            `json:"node_id,omitempty"`
	Server  string            `json:"server"`
	Address string            `json:"address"`
	Labels  map[string]string `json:"labels,omitempty"`
	DryRun  bool              `json:"dry_run,omitempty"`
}

// LabelResult is the JSON output of kedgr agent node-label.
type LabelResult struct {
	Changed bool     `json:"changed"`
	Labels  []string `json:"labels"`
}

// Validate checks every field of a node-label request against its domain grammar.
func (r LabelRequest) Validate() error {
	if !manifest.ValidServerName(r.Server) {
		return errors.New("invalid label request")
	}
	addr, err := netip.ParseAddr(r.Address)
	if err != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() {
		return errors.New("invalid label request")
	}
	if r.NodeID != "" && !validNodeID.MatchString(r.NodeID) {
		return errors.New("invalid label request")
	}
	for k, v := range r.Labels {
		if !manifest.PlacementLabelOK(k, v) {
			return errors.New("invalid label request")
		}
	}
	return nil
}

// ParseLabelRequest reads one bounded JSON LabelRequest from r, accepting optional trailing LF or CRLF.
func ParseLabelRequest(r io.Reader) (LabelRequest, error) {
	const maxRequest = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(r, int64(maxRequest)+1))
	if err != nil || len(raw) == 0 || len(raw) > maxRequest {
		return LabelRequest{}, errors.New("invalid label request")
	}
	var req LabelRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return LabelRequest{}, errors.New("invalid label request")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return LabelRequest{}, errors.New("invalid label request")
	}
	if err := req.Validate(); err != nil {
		return LabelRequest{}, err
	}
	return req, nil
}

// FormatLabels returns kedgr.server=<server> followed by sorted k=v entries of labels.
func FormatLabels(server string, labels map[string]string) []string {
	out := make([]string, 0, 1+len(labels))
	out = append(out, serverLabelKey+"="+server)
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		out = append(out, k+"="+labels[k])
	}
	return out
}

// LabelNode ensures the target Swarm node carries kedgr.server=<Server> and every entry of Labels.
// It never changes the node's kedgr.server label when that is another valid server name, returning the cross-environment
// refusal instead. Any other value is replaced, such as the hostname of an agent without a server name, because no
// manifest can use it. It reads only this node, not whether another one carries the requested name.
func (c *Client) LabelNode(ctx context.Context, req LabelRequest) (LabelResult, error) {
	if err := req.Validate(); err != nil {
		return LabelResult{}, err
	}
	nodeID := req.NodeID
	if nodeID == "" {
		rawInfo, err := c.request(ctx, http.MethodGet, "/info", nil)
		if err != nil {
			return LabelResult{}, errors.New("could not read the Swarm node")
		}
		var info struct {
			Swarm struct{ NodeID string }
		}
		if json.Unmarshal(rawInfo, &info) != nil || info.Swarm.NodeID == "" || !validNodeID.MatchString(info.Swarm.NodeID) {
			return LabelResult{}, errors.New("could not read the Swarm node")
		}
		nodeID = info.Swarm.NodeID
	}
	rawNode, err := c.request(ctx, http.MethodGet, "/nodes/"+nodeID, nil)
	if err != nil {
		return LabelResult{}, errors.New("could not read the Swarm node")
	}
	var node struct {
		ID      string
		Version struct{ Index *uint64 }
		Spec    map[string]any
	}
	if json.Unmarshal(rawNode, &node) != nil || node.ID != nodeID || node.Version.Index == nil || node.Spec == nil {
		return LabelResult{}, errors.New("could not read the Swarm node")
	}
	existing := map[string]string{}
	if rawLabels, ok := node.Spec["Labels"]; ok && rawLabels != nil {
		m, ok := rawLabels.(map[string]any)
		if !ok {
			return LabelResult{}, errors.New("could not read the Swarm node")
		}
		for k, v := range m {
			sv, ok := v.(string)
			if !ok {
				return LabelResult{}, errors.New("could not read the Swarm node")
			}
			existing[k] = sv
		}
	}
	if other := existing[serverLabelKey]; other != req.Server && manifest.ValidServerName(other) {
		return LabelResult{}, fmt.Errorf("server at %s is named %s in the cluster; use that name", req.Address, other)
	}
	merged := maps.Clone(existing)
	changed := false
	if merged[serverLabelKey] != req.Server {
		merged[serverLabelKey] = req.Server
		changed = true
	}
	for _, k := range slices.Sorted(maps.Keys(req.Labels)) {
		if merged[k] != req.Labels[k] {
			merged[k] = req.Labels[k]
			changed = true
		}
	}
	summary := FormatLabels(req.Server, req.Labels)
	if changed && !req.DryRun {
		node.Spec["Labels"] = merged
		body, err := json.Marshal(node.Spec)
		if err != nil {
			return LabelResult{}, errors.New("could not update the node labels")
		}
		path := "/nodes/" + nodeID + "/update?version=" + strconv.FormatUint(*node.Version.Index, 10)
		if _, err := c.request(ctx, http.MethodPost, path, body); err != nil {
			return LabelResult{}, errors.New("could not update the node labels")
		}
	}
	return LabelResult{Changed: changed, Labels: summary}, nil
}
