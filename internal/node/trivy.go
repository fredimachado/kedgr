package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"unicode/utf8"

	"kedgr/internal/logctx"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

// ErrTrivyIdentity is returned when a Trivy ownership request does not match
// the node's configured server or local Swarm node identity.
var ErrTrivyIdentity = errors.New("trivy identity mismatch")

var (
	errTrivyBody        = errors.New("invalid trivy ownership request")
	errTrivyUnavailable = errors.New("trivy scanner unavailable")
)

// TrivyReader serves authenticated ownership refresh and report/inventory reads
// without starting a scan.
type TrivyReader interface {
	Exchange(context.Context, trivy.Ownership) (trivy.Report, trivy.InventorySnapshot, error)
}

// TrivyExchange implements TrivyReader using in-memory ownership, a committed
// report snapshot reader and fresh local Docker inventory reads.
type TrivyExchange struct {
	Server    string
	NodeID    string
	Owners    *TrivyOwnership
	Report    func() trivy.Report
	Docker    trivyscan.Docker
	Committed func(string) (bool, error)
}

// Exchange validates server and node identity, updates the in-memory ownership
// snapshot, reads the latest committed report and computes a fresh local Docker
// inventory using the ownership accepted by this request.
func (x TrivyExchange) Exchange(ctx context.Context, ownership trivy.Ownership) (trivy.Report, trivy.InventorySnapshot, error) {
	if x.Owners == nil || x.Report == nil || x.Docker == nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, errTrivyUnavailable
	}
	if err := trivy.ValidateOwnership(ownership); err != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, err
	}
	if ownership.Server != x.Server || ownership.NodeID != x.NodeID {
		return trivy.Report{}, trivy.InventorySnapshot{}, ErrTrivyIdentity
	}
	accepted := ownership
	accepted.Owners = slices.Clone(ownership.Owners)
	if err := x.Owners.Set(accepted); err != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, err
	}
	report := x.Report()
	current, err := (trivyscan.Inventory{
		Docker: x.Docker,
		Ownership: func(ctx context.Context) (trivy.Ownership, error) {
			if err := ctx.Err(); err != nil {
				return trivy.Ownership{}, err
			}
			out := accepted
			out.Owners = slices.Clone(accepted.Owners)
			return out, nil
		},
		Committed: x.Committed,
	}).Current(ctx)
	if err != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, err
	}
	return report, current, nil
}

func (n *node) trivyReport(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, trivy.MaxOwnershipBytes+1))
	if err != nil || len(body) > trivy.MaxOwnershipBytes {
		refuse(w, r, http.StatusBadRequest, nodeproto.FaultBody)
		return
	}
	ownership, err := decodeTrivyOwnership(body)
	if err != nil {
		refuse(w, r, http.StatusBadRequest, nodeproto.FaultBody)
		return
	}
	if n.scans == nil {
		logctx.From(r.Context(), nil).Warn("node has no Trivy scanner")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	nodeID, ok := n.localNodeID(r.Context())
	if !ok {
		logUnreachable(r)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if ownership.NodeID != nodeID {
		refuse(w, r, http.StatusForbidden, nodeproto.FaultScope)
		return
	}
	report, current, err := n.scans.Exchange(r.Context(), ownership)
	switch {
	case errors.Is(err, ErrTrivyIdentity):
		refuse(w, r, http.StatusForbidden, nodeproto.FaultScope)
		return
	case err != nil:
		logctx.From(r.Context(), nil).Warn("node Trivy exchange failed")
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	now := trivy.Now()
	if report.Server != ownership.Server || report.NodeID != nodeID ||
		current.Server != ownership.Server || current.NodeID != nodeID ||
		trivy.ValidateReport(report, now) != nil || trivy.ValidateInventory(current, now) != nil {
		logctx.From(r.Context(), nil).Warn("node Trivy exchange produced invalid evidence")
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	encoded, err := json.Marshal(trivyResponse(report, current))
	if err != nil || len(encoded) > trivy.MaxNodeResponseBytes {
		logctx.From(r.Context(), nil).Warn("node Trivy response exceeded limit")
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	//nolint:errcheck // the status is written; a client that stops reading loses only this answer
	w.Write(encoded)
	logAnswer(r, http.StatusOK)
}

func decodeTrivyOwnership(data []byte) (trivy.Ownership, error) {
	// json.Unmarshal trims surrounding whitespace before Ownership.UnmarshalJSON
	// checks its byte limit, so the raw body is measured here.
	if len(data) > trivy.MaxOwnershipBytes || !utf8.Valid(data) {
		return trivy.Ownership{}, errTrivyBody
	}
	var out trivy.Ownership
	if json.Unmarshal(data, &out) != nil {
		return trivy.Ownership{}, errTrivyBody
	}
	if err := trivy.ValidateOwnership(out); err != nil {
		return trivy.Ownership{}, err
	}
	return out, nil
}

func trivyResponse(r trivy.Report, current trivy.InventorySnapshot) nodeproto.TrivyResponse {
	wireReport := nodeproto.TrivyReport{
		Version:       r.Version,
		Server:        r.Server,
		NodeID:        r.NodeID,
		Slot:          r.Slot,
		Finished:      r.Finished,
		Next:          r.Next,
		ScheduledNext: r.ScheduledNext,
		LastSuccess:   r.LastSuccess,
		Status:        string(r.Status),
		Reason:        r.Reason,
	}
	if r.Images != nil {
		wireReport.Images = make([]nodeproto.TrivyImage, len(r.Images))
		for i, im := range r.Images {
			wireIm := nodeproto.TrivyImage{ID: im.ID}
			if im.Owners != nil {
				wireIm.Owners = make([]nodeproto.TrivyWorkload, len(im.Owners))
				for j, w := range im.Owners {
					wireIm.Owners[j] = trivyWorkloadToWire(w)
				}
			}
			if im.Findings != nil {
				wireIm.Findings = make([]nodeproto.TrivyFinding, len(im.Findings))
				for j, f := range im.Findings {
					wireIm.Findings[j] = nodeproto.TrivyFinding{
						Advisory:  f.Advisory,
						Package:   f.Package,
						Installed: f.Installed,
						Fixed:     f.Fixed,
						Severity:  f.Severity,
					}
				}
			}
			wireReport.Images[i] = wireIm
		}
	}
	wireInventory := nodeproto.TrivyInventory{
		Server:     current.Server,
		NodeID:     current.NodeID,
		ObservedAt: current.ObservedAt,
	}
	if current.Pairs != nil {
		wireInventory.Pairs = make([]nodeproto.TrivyPair, len(current.Pairs))
		for i, p := range current.Pairs {
			wireInventory.Pairs[i] = nodeproto.TrivyPair{
				Workload: trivyWorkloadToWire(p.Workload),
				ImageID:  p.ImageID,
			}
		}
	}
	return nodeproto.TrivyResponse{
		Report:    wireReport,
		Inventory: wireInventory,
	}
}

func trivyWorkloadToWire(w trivy.Workload) nodeproto.TrivyWorkload {
	return nodeproto.TrivyWorkload{
		Project:     w.Project,
		Environment: w.Environment,
		App:         w.App,
		Role:        w.Role,
		Kind:        w.Kind,
	}
}
