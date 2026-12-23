package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"

	"kedgr/internal/nodeproto"
	"kedgr/internal/strictjson"
	"kedgr/internal/trivy"
)

// ErrTrivyUnsupported is returned when a registered node speaks a supported
// older protocol (protocol 2) that lacks the Trivy exchange endpoint.
var ErrTrivyUnsupported = errors.New("server runs an older kedgr node without Trivy support")

// TrivyNoAnswerError marks an authenticated exchange that received no response head.
type TrivyNoAnswerError struct{ cause error }

func (e *TrivyNoAnswerError) Error() string { return e.cause.Error() }
func (e *TrivyNoAnswerError) Unwrap() error { return e.cause }

// trivyClockSkew is the single fixed clock-skew allowance between the agent and
// a remote node when checking response timestamps against the scanner clock.
const trivyClockSkew = trivy.ClockSkew

var (
	errInvalidTrivyOwnership = errors.New("invalid trivy ownership")
	errInvalidTrivyResponse  = errors.New("invalid trivy node response")
	trivyTimestampSyntax     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

// TrivyReport sends ownership to the registered server nodeID over its
// authenticated protocol 3 connection and returns its latest committed report
// alongside a fresh local Docker inventory.
func (hs *Hosts) TrivyReport(ctx context.Context, nodeID string, ownership trivy.Ownership) (trivy.Report, trivy.InventorySnapshot, error) {
	if nodeID == "" || ownership.NodeID != nodeID || trivy.ValidateOwnership(ownership) != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyOwnership
	}
	remote := hs.remotes[nodeID]
	if remote == nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, &ServerError{Server: ownership.Server, Fault: ServerUnregistered}
	}
	protocol, fault, noAnswer := hs.Resolver().helloResult(ctx, nodeID, remote)
	if fault != 0 {
		var err error = &ServerError{Server: ownership.Server, Fault: fault}
		if noAnswer && !errors.Is(ctx.Err(), context.Canceled) {
			err = &TrivyNoAnswerError{cause: err}
		}
		return trivy.Report{}, trivy.InventorySnapshot{}, err
	}
	if protocol != nodeproto.Protocol {
		return trivy.Report{}, trivy.InventorySnapshot{}, ErrTrivyUnsupported
	}
	body, err := json.Marshal(trivyRequest(ownership))
	if err != nil || len(body) > trivy.MaxOwnershipBytes {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyOwnership
	}
	resp, _, err := remote.sendRequest(ctx, nodeproto.TrivyPath[1:], http.MethodPost, "", body, nil, clientDeadline)
	if err != nil {
		var requestErr *RequestError
		if errors.As(err, &requestErr) && !errors.Is(ctx.Err(), context.Canceled) {
			err = &TrivyNoAnswerError{cause: err}
		}
		return trivy.Report{}, trivy.InventorySnapshot{}, err
	}
	defer resp.Body.Close() //nolint:errcheck // The decoded response determines the result.
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return trivy.Report{}, trivy.InventorySnapshot{}, &ServerError{Server: ownership.Server, Fault: ServerRefused}
	case http.StatusForbidden:
		return trivy.Report{}, trivy.InventorySnapshot{}, &ServerError{Server: ownership.Server, Fault: ServerMismatch}
	default:
		return trivy.Report{}, trivy.InventorySnapshot{}, &remoteError{
			message: fmt.Sprintf("kedgr node refused the Trivy request with status %d", resp.StatusCode),
			cause:   ErrTransport,
		}
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, trivy.MaxNodeResponseBytes+1))
	if err != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, remote.parseError(ctx, err)
	}
	if len(answer) > trivy.MaxNodeResponseBytes {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	return decodeTrivyResponse(answer, ownership.Server, nodeID, trivy.Now())
}

func trivyRequest(o trivy.Ownership) nodeproto.TrivyRequest {
	req := nodeproto.TrivyRequest{
		Server: o.Server,
		NodeID: o.NodeID,
	}
	if o.Owners != nil {
		req.Owners = make([]nodeproto.TrivyOwner, len(o.Owners))
		for i, ow := range o.Owners {
			req.Owners[i] = nodeproto.TrivyOwner{
				Workload:       trivyWorkloadToWire(ow.Workload),
				ServiceID:      ow.ServiceID,
				ServiceName:    ow.ServiceName,
				ComposeProject: ow.ComposeProject,
			}
		}
	}
	return req
}

func decodeTrivyResponse(data []byte, server, nodeID string, now time.Time) (trivy.Report, trivy.InventorySnapshot, error) {
	if now.IsZero() || len(data) > trivy.MaxNodeResponseBytes || !utf8.Valid(data) {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	if !checkTrivyResponseMembers(data) {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	var wire nodeproto.TrivyResponse
	limits := append(trivy.ReportArrayLimits("report"), trivy.InventoryArrayLimit("inventory"))
	if strictjson.UnmarshalWithLimits(data, &wire, limits...) != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	report := trivyReportFromWire(wire.Report)
	inv := trivyInventoryFromWire(wire.Inventory)

	if report.Server != server || report.NodeID != nodeID || inv.Server != server || inv.NodeID != nodeID {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	nowWithSkew := now.Add(trivyClockSkew)
	if trivy.ValidateReport(report, nowWithSkew) != nil || trivy.ValidateInventory(inv, nowWithSkew) != nil {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	if now.Sub(inv.ObservedAt) > trivy.MaxInventoryAge {
		return trivy.Report{}, trivy.InventorySnapshot{}, errInvalidTrivyResponse
	}
	return report, inv, nil
}

func checkTrivyResponseMembers(data []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return false
	}
	repRaw, okRep := top["report"]
	invRaw, okInv := top["inventory"]
	if !okRep || !okInv || isJSONNull(repRaw) || isJSONNull(invRaw) ||
		len(repRaw) > trivy.MaxReportBytes || len(invRaw) > trivy.MaxInventoryBytes {
		return false
	}
	var repMembers map[string]json.RawMessage
	if json.Unmarshal(repRaw, &repMembers) != nil {
		return false
	}
	for _, key := range []string{"version", "slot", "finished", "next", "last_success"} {
		val, ok := repMembers[key]
		if !ok || isJSONNull(val) || (key != "version" && !validTrivyTimestamp(val)) {
			return false
		}
	}
	if raw, present := repMembers["scheduled_next"]; present {
		var scheduled time.Time
		if !validTrivyTimestamp(raw) || json.Unmarshal(raw, &scheduled) != nil || scheduled.IsZero() {
			return false
		}
	}
	var invMembers map[string]json.RawMessage
	if json.Unmarshal(invRaw, &invMembers) != nil {
		return false
	}
	obsRaw, ok := invMembers["observed_at"]
	if !ok || !validTrivyTimestamp(obsRaw) {
		return false
	}
	return true
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func validTrivyTimestamp(raw json.RawMessage) bool {
	var text string
	return json.Unmarshal(raw, &text) == nil && trivyTimestampSyntax.MatchString(text)
}

func trivyReportFromWire(w nodeproto.TrivyReport) trivy.Report {
	out := trivy.Report{
		Version:       w.Version,
		Server:        w.Server,
		NodeID:        w.NodeID,
		Slot:          w.Slot,
		Finished:      w.Finished,
		Next:          w.Next,
		ScheduledNext: w.ScheduledNext,
		LastSuccess:   w.LastSuccess,
		Status:        trivy.Status(w.Status),
		Reason:        w.Reason,
	}
	if w.Images != nil {
		out.Images = make([]trivy.Image, len(w.Images))
		for i, im := range w.Images {
			domIm := trivy.Image{ID: im.ID}
			if im.Owners != nil {
				domIm.Owners = make([]trivy.Workload, len(im.Owners))
				for j, ow := range im.Owners {
					domIm.Owners[j] = trivyWorkloadFromWire(ow)
				}
			}
			if im.Findings != nil {
				domIm.Findings = make([]trivy.Finding, len(im.Findings))
				for j, f := range im.Findings {
					domIm.Findings[j] = trivy.Finding{
						Advisory:  f.Advisory,
						Package:   f.Package,
						Installed: f.Installed,
						Fixed:     f.Fixed,
						Severity:  f.Severity,
					}
				}
			}
			out.Images[i] = domIm
		}
	}
	return out
}

func trivyInventoryFromWire(w nodeproto.TrivyInventory) trivy.InventorySnapshot {
	out := trivy.InventorySnapshot{
		Server:     w.Server,
		NodeID:     w.NodeID,
		ObservedAt: w.ObservedAt,
	}
	if w.Pairs != nil {
		out.Pairs = make([]trivy.RunningPair, len(w.Pairs))
		for i, p := range w.Pairs {
			out.Pairs[i] = trivy.RunningPair{
				Workload: trivyWorkloadFromWire(p.Workload),
				ImageID:  p.ImageID,
			}
		}
	}
	return out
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

func trivyWorkloadFromWire(w nodeproto.TrivyWorkload) trivy.Workload {
	return trivy.Workload{
		Project:     w.Project,
		Environment: w.Environment,
		App:         w.App,
		Role:        w.Role,
		Kind:        w.Kind,
	}
}
