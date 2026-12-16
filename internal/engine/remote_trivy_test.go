package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
)

const (
	trivyTestImgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	trivyTestImgB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func sampleEngineOwnership(server, nodeID string) trivy.Ownership {
	return trivy.Ownership{
		Server: server,
		NodeID: nodeID,
		Owners: []trivy.Owner{
			{
				Workload: trivy.Workload{
					Project:     "shop",
					Environment: "prod",
					App:         "api",
					Role:        "web",
					Kind:        "image",
				},
				ServiceID:   "svc1",
				ServiceName: "shop_prod_api_web",
			},
			{
				Workload: trivy.Workload{
					Project:     "shop",
					Environment: "prod",
					App:         "db",
					Kind:        "compose",
				},
				ComposeProject: "shop-prod-db",
			},
		},
	}
}

func sampleEngineTrivyResponse(server, nodeID string, now time.Time) nodeproto.TrivyResponse {
	slot := now.Add(-2 * time.Hour).UTC().Truncate(time.Second)
	finished := slot.Add(3 * time.Minute)
	next := slot.Add(24 * time.Hour)
	wImage := nodeproto.TrivyWorkload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	wCompose := nodeproto.TrivyWorkload{Project: "shop", Environment: "prod", App: "db", Role: "pg", Kind: "compose"}
	return nodeproto.TrivyResponse{
		Report: nodeproto.TrivyReport{
			Version:     1,
			Server:      server,
			NodeID:      nodeID,
			Slot:        slot,
			Finished:    finished,
			Next:        next,
			LastSuccess: finished,
			Status:      string(trivy.Succeeded),
			Images: []nodeproto.TrivyImage{{
				ID:     trivyTestImgA,
				Owners: []nodeproto.TrivyWorkload{wImage},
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
			Server:     server,
			NodeID:     nodeID,
			ObservedAt: now.UTC().Truncate(time.Second),
			Pairs: []nodeproto.TrivyPair{
				{Workload: wImage, ImageID: trivyTestImgA},
				{Workload: wCompose, ImageID: trivyTestImgB},
			},
		},
	}
}

func trivyJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func trivyResponseBody(t *testing.T, report, inventory []byte, reportFirst bool) []byte {
	t.Helper()
	data := []byte(`{"report":` + string(report) + `,"inventory":` + string(inventory) + `}`)
	if !reportFirst {
		data = []byte(`{"inventory":` + string(inventory) + `,"report":` + string(report) + `}`)
	}
	if !json.Valid(data) || len(data) > trivy.MaxNodeResponseBytes ||
		bytes.Count(data, []byte(`"server":"api2"`)) != 2 || bytes.Count(data, []byte(`"node_id":"n2"`)) != 2 {
		t.Fatal("response fixture must retain valid JSON, identity and the combined byte bound")
	}
	return data
}

func paddedTrivyResponse(t *testing.T, now time.Time, part string, extra int) []byte {
	t.Helper()
	wire := sampleEngineTrivyResponse("api2", "n2", now)
	report, inventory := trivyJSON(t, wire.Report), trivyJSON(t, wire.Inventory)
	pad := func(data []byte, limit int) []byte {
		return append(append(bytes.Clone(data[:len(data)-1]), bytes.Repeat([]byte(" "), limit+extra-len(data))...), '}')
	}
	if part == "report" {
		report = pad(report, trivy.MaxReportBytes)
		if len(report) != trivy.MaxReportBytes+extra || len(inventory) >= trivy.MaxInventoryBytes {
			t.Fatal("report padding changed the wrong dimension")
		}
	} else {
		inventory = pad(inventory, trivy.MaxInventoryBytes)
		if len(inventory) != trivy.MaxInventoryBytes+extra || len(report) >= trivy.MaxReportBytes {
			t.Fatal("inventory padding changed the wrong dimension")
		}
	}
	return trivyResponseBody(t, report, inventory, true)
}

func trivyResponseRecords(t *testing.T, now time.Time, dimension, element string, count int, reportFirst bool) []byte {
	t.Helper()
	wire := sampleEngineTrivyResponse("api2", "n2", now)
	report, inventory := trivyJSON(t, wire.Report), trivyJSON(t, wire.Inventory)
	array := func(n int) []byte { return []byte("[" + strings.Repeat(element+",", n-1) + element + "]") }
	withArray := func(data []byte, key string, records []byte) []byte {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		fields[key] = records
		return trivyJSON(t, fields)
	}
	switch dimension {
	case "images":
		report = withArray(report, "images", array(count))
	case "owners", "findings":
		first := withArray(trivyJSON(t, wire.Report.Images[0]), dimension, array(count/2))
		wire.Report.Images[0].ID = trivyTestImgB
		second := withArray(trivyJSON(t, wire.Report.Images[0]), dimension, array(count-count/2))
		report = withArray(report, "images", []byte("["+string(first)+","+string(second)+"]"))
	case "pairs":
		inventory = withArray(inventory, "pairs", array(count))
	default:
		t.Fatal("unknown record fixture dimension")
	}
	if len(report) > trivy.MaxReportBytes || len(inventory) > trivy.MaxInventoryBytes {
		t.Fatal("record fixture exceeds a raw member byte limit")
	}
	data := trivyResponseBody(t, report, inventory, reportFirst)
	if bytes.Count(data, []byte(element)) != count {
		t.Fatal("record fixture does not contain the intended element count")
	}
	return data
}

func allocatedBytes(t *testing.T, decode func()) uint64 {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	decode()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestTrivyResponseBoundsEachRawPart(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	wire := sampleEngineTrivyResponse("api2", "n2", now)
	for _, part := range []string{"report", "inventory"} {
		for _, extra := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/extra=%d", part, extra), func(t *testing.T) {
				data := paddedTrivyResponse(t, now, part, extra)
				report, inventory, err := decodeTrivyResponse(data, "api2", "n2", now)
				if extra == 0 {
					if err != nil || !reflect.DeepEqual(report, trivyReportFromWire(wire.Report)) ||
						!reflect.DeepEqual(inventory, trivyInventoryFromWire(wire.Inventory)) {
						t.Fatalf("exact raw limit changed evidence: %v", err)
					}
					return
				}
				if !errors.Is(err, errInvalidTrivyResponse) || !reflect.DeepEqual(report, trivy.Report{}) ||
					!reflect.DeepEqual(inventory, trivy.InventorySnapshot{}) {
					t.Fatalf("padded overflow retained evidence or returned %v, want %v", err, errInvalidTrivyResponse)
				}
			})
		}
	}
}

func TestTrivyResponseBoundsWireRecords(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if _, _, err := decodeTrivyResponse(trivyJSON(t, sampleEngineTrivyResponse("api2", "n2", now)), "api2", "n2", now); err != nil {
		t.Fatalf("warm valid decode: %v", err)
	}
	const count, ceiling = 131072, 16 << 20
	for _, dimension := range []string{"images", "owners", "findings", "pairs"} {
		for _, element := range []string{"null", "{}"} {
			for _, reportFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/report-first=%t", dimension, element, reportFirst), func(t *testing.T) {
					data := trivyResponseRecords(t, now, dimension, element, count, reportFirst)
					var report trivy.Report
					var inventory trivy.InventorySnapshot
					var err error
					allocated := allocatedBytes(t, func() { report, inventory, err = decodeTrivyResponse(data, "api2", "n2", now) })
					t.Logf("bytes=%d records=%d allocated=%d ceiling=%d", len(data), count, allocated, ceiling)
					if !errors.Is(err, errInvalidTrivyResponse) || !reflect.DeepEqual(report, trivy.Report{}) ||
						!reflect.DeepEqual(inventory, trivy.InventorySnapshot{}) {
						t.Fatalf("over-count response retained evidence or returned %v", err)
					}
					if allocated > ceiling {
						t.Errorf("allocated %d bytes refusing wire records; ceiling %d", allocated, ceiling)
					}
				})
			}
		}
	}
}

func TestTrivyReportRefusesPaddedPeerEvidence(t *testing.T) {
	type testCase struct {
		name string
		body func(*testing.T, time.Time) []byte
		deny bool
	}
	cases := []testCase{
		{"ordinary", func(t *testing.T, now time.Time) []byte {
			return trivyJSON(t, sampleEngineTrivyResponse("api2", "n2", now))
		}, false},
	}
	for _, part := range []string{"report", "inventory"} {
		for _, extra := range []int{0, 1} {
			cases = append(cases, testCase{fmt.Sprintf("%s/extra=%d", part, extra), func(t *testing.T, now time.Time) []byte { return paddedTrivyResponse(t, now, part, extra) }, extra != 0})
		}
	}
	for _, dimension := range []string{"images", "owners", "findings", "pairs"} {
		for _, element := range []string{"null", "{}"} {
			cases = append(cases, testCase{dimension + "/" + element, func(t *testing.T, now time.Time) []byte {
				return trivyResponseRecords(t, now, dimension, element, 131072, true)
			}, true})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := trivy.Now()
				body := tc.body(t, now)
				hs, listener := nodesDocker().engine().Hosts(), newPipeListener()
				token := []byte("node token")
				var mu sync.Mutex
				var paths []string
				authenticated := true
				serveOn(t, listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					paths = append(paths, r.Method+" "+r.URL.Path)
					authenticated = authenticated && r.Header.Get("Authorization") == bearer(token)
					mu.Unlock()
					switch r.URL.Path {
					case nodeproto.HelloPath:
						fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					case nodeproto.TrivyPath:
						w.Header().Set("Content-Type", "application/json")
						w.Write(body) //nolint:errcheck // The client decode determines the asserted result.
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				remote := newRemoteHost(Remote{NodeID: "n2", Token: token}, listener.connect)
				t.Cleanup(remote.http.CloseIdleConnections)
				hs.remotes = map[string]*daemon{"n2": remote}
				report, inventory, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
				mu.Lock()
				defer mu.Unlock()
				if !authenticated || !slices.Equal(paths, []string{"GET " + nodeproto.HelloPath, "POST " + nodeproto.TrivyPath}) {
					t.Fatalf("authenticated exchange paths = %v, auth=%t", paths, authenticated)
				}
				if tc.deny {
					if !errors.Is(err, errInvalidTrivyResponse) || !reflect.DeepEqual(report, trivy.Report{}) ||
						!reflect.DeepEqual(inventory, trivy.InventorySnapshot{}) {
						t.Fatalf("peer overflow retained evidence or returned %v, want %v", err, errInvalidTrivyResponse)
					}
					return
				}
				wire := sampleEngineTrivyResponse("api2", "n2", now)
				if err != nil || !reflect.DeepEqual(report, trivyReportFromWire(wire.Report)) ||
					!reflect.DeepEqual(inventory, trivyInventoryFromWire(wire.Inventory)) {
					t.Fatalf("peer positive control changed evidence: %v", err)
				}
			})
		})
	}
}

func TestTrivyWireConversionPreservesEvidence(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	// Ownership -> wire request preserves every field and distinguishes empty from nil Owners.
	own := sampleEngineOwnership("api2", "n2")
	wireReq := trivyRequest(own)
	if wireReq.Server != "api2" || wireReq.NodeID != "n2" || len(wireReq.Owners) != 2 {
		t.Fatalf("trivyRequest header/len = %+v", wireReq)
	}
	if wireReq.Owners[0].ServiceID != "svc1" || wireReq.Owners[0].ServiceName != "shop_prod_api_web" ||
		wireReq.Owners[0].Workload.App != "api" || wireReq.Owners[0].Workload.Role != "web" || wireReq.Owners[0].Workload.Kind != "image" {
		t.Fatalf("image owner mismatch: %+v", wireReq.Owners[0])
	}
	if wireReq.Owners[1].ComposeProject != "shop-prod-db" || wireReq.Owners[1].Workload.Role != "" || wireReq.Owners[1].Workload.Kind != "compose" {
		t.Fatalf("compose owner mismatch: %+v", wireReq.Owners[1])
	}
	emptyReq := trivyRequest(trivy.Ownership{Server: "api2", NodeID: "n2", Owners: []trivy.Owner{}})
	if emptyReq.Owners == nil || len(emptyReq.Owners) != 0 {
		t.Fatalf("empty Owners lost non-nil slice: %#v", emptyReq.Owners)
	}
	nilReq := trivyRequest(trivy.Ownership{Server: "api2", NodeID: "n2"})
	if nilReq.Owners != nil {
		t.Fatalf("nil Owners became non-nil: %#v", nilReq.Owners)
	}

	// Full response round-trips every field accurately.
	wireResp := sampleEngineTrivyResponse("api2", "n2", now)
	data, err := json.Marshal(wireResp)
	if err != nil {
		t.Fatal(err)
	}
	report, inv, err := decodeTrivyResponse(data, "api2", "n2", now)
	if err != nil {
		t.Fatalf("decodeTrivyResponse valid: %v", err)
	}
	if report.Version != 1 || report.Server != "api2" || report.NodeID != "n2" || report.Status != trivy.Succeeded ||
		!report.Slot.Equal(wireResp.Report.Slot) || !report.Finished.Equal(wireResp.Report.Finished) ||
		!report.Next.Equal(wireResp.Report.Next) || !report.LastSuccess.Equal(wireResp.Report.LastSuccess) {
		t.Fatalf("report metadata mismatch: %+v", report)
	}
	if len(report.Images) != 1 || report.Images[0].ID != trivyTestImgA || len(report.Images[0].Owners) != 1 || len(report.Images[0].Findings) != 1 {
		t.Fatalf("report images mismatch: %+v", report.Images)
	}
	f := report.Images[0].Findings[0]
	if f.Advisory != "CVE-2026-0001" || f.Package != "openssl" || f.Installed != "3.0.1" || f.Fixed != "3.0.2" || f.Severity != "CRITICAL" {
		t.Fatalf("finding mismatch: %+v", f)
	}
	if inv.Server != "api2" || inv.NodeID != "n2" || !inv.ObservedAt.Equal(wireResp.Inventory.ObservedAt) || len(inv.Pairs) != 2 {
		t.Fatalf("inventory mismatch: %+v", inv)
	}

	// Explicitly empty arrays succeed and stay non-nil.
	emptyResp := wireResp
	emptyResp.Report.Images = []nodeproto.TrivyImage{}
	emptyResp.Inventory.Pairs = []nodeproto.TrivyPair{}
	emptyData, err := json.Marshal(emptyResp)
	if err != nil {
		t.Fatal(err)
	}
	emptyRep, emptyInv, err := decodeTrivyResponse(emptyData, "api2", "n2", now)
	if err != nil {
		t.Fatalf("explicitly empty arrays: %v", err)
	}
	if emptyRep.Images == nil || len(emptyRep.Images) != 0 {
		t.Errorf("empty report images = %#v, want non-nil empty", emptyRep.Images)
	}
	if emptyInv.Pairs == nil || len(emptyInv.Pairs) != 0 {
		t.Errorf("empty inventory pairs = %#v, want non-nil empty", emptyInv.Pairs)
	}

	// Failed report preserves fixed Reason.
	failedResp := wireResp
	failedResp.Report.Status = string(trivy.Failed)
	failedResp.Report.Reason = "database"
	failedResp.Report.LastSuccess = failedResp.Report.Slot.Add(-24 * time.Hour)
	failedData, err := json.Marshal(failedResp)
	if err != nil {
		t.Fatal(err)
	}
	failedRep, _, err := decodeTrivyResponse(failedData, "api2", "n2", now)
	if err != nil || failedRep.Status != trivy.Failed || failedRep.Reason != "database" {
		t.Fatalf("failed report = %+v, %v", failedRep, err)
	}

	// Small positive clock skew within allowance is accepted; beyond allowance or stale inventory is rejected.
	skewOK := wireResp
	skewOK.Inventory.ObservedAt = now.Add(10 * time.Second)
	skewOKData, _ := json.Marshal(skewOK)
	if _, _, err := decodeTrivyResponse(skewOKData, "api2", "n2", now); err != nil {
		t.Errorf("within clock skew rejected: %v", err)
	}
	skewTooFar := wireResp
	skewTooFar.Inventory.ObservedAt = now.Add(2 * time.Minute)
	skewTooFarData, _ := json.Marshal(skewTooFar)
	if _, _, err := decodeTrivyResponse(skewTooFarData, "api2", "n2", now); err == nil {
		t.Error("beyond clock skew accepted")
	}
	staleInv := wireResp
	staleInv.Inventory.ObservedAt = now.Add(-trivy.MaxInventoryAge - time.Second)
	staleInvData, _ := json.Marshal(staleInv)
	if _, _, err := decodeTrivyResponse(staleInvData, "api2", "n2", now); err == nil {
		t.Error("stale inventory accepted despite current report")
	}

	// Missing arrays, duplicate keys, unknown keys, bad timestamp offset and overflow are rejected.
	validReportJSON, _ := json.Marshal(wireResp.Report)
	validInvJSON, _ := json.Marshal(wireResp.Inventory)
	invalidUTF8Finding := bytes.Replace(data, []byte("openssl"), []byte("open\xffssl"), 1)
	if bytes.Equal(invalidUTF8Finding, data) {
		t.Fatal("failed to construct invalid UTF-8 finding fixture")
	}
	for name, raw := range map[string][]byte{
		"missing report":    []byte(`{"inventory":` + string(validInvJSON) + `}`),
		"missing inventory": []byte(`{"report":` + string(validReportJSON) + `}`),
		"null report":       []byte(`{"report":null,"inventory":` + string(validInvJSON) + `}`),
		"null inventory":    []byte(`{"report":` + string(validReportJSON) + `,"inventory":null}`),
		"missing images":    []byte(`{"report":{"version":1,"server":"api2","node_id":"n2","slot":"2026-12-15T08:00:00Z","finished":"2026-12-15T08:03:00Z","next":"2026-12-16T08:00:00Z","last_success":"2026-12-15T08:03:00Z","status":"succeeded"},"inventory":` + string(validInvJSON) + `}`),
		"null images":       []byte(`{"report":{"version":1,"server":"api2","node_id":"n2","slot":"2026-12-15T08:00:00Z","finished":"2026-12-15T08:03:00Z","next":"2026-12-16T08:00:00Z","last_success":"2026-12-15T08:03:00Z","status":"succeeded","images":null},"inventory":` + string(validInvJSON) + `}`),
		"missing pairs":     []byte(`{"report":` + string(validReportJSON) + `,"inventory":{"server":"api2","node_id":"n2","observed_at":"2026-12-15T10:00:00Z"}}`),
		"null pairs":        []byte(`{"report":` + string(validReportJSON) + `,"inventory":{"server":"api2","node_id":"n2","observed_at":"2026-12-15T10:00:00Z","pairs":null}}`),
		"missing findings":  []byte(`{"report":{"version":1,"server":"api2","node_id":"n2","slot":"2026-12-15T08:00:00Z","finished":"2026-12-15T08:03:00Z","next":"2026-12-16T08:00:00Z","last_success":"2026-12-15T08:03:00Z","status":"succeeded","images":[{"id":"` + trivyTestImgA + `","owners":[{"project":"shop","environment":"prod","app":"api","role":"web","kind":"image"}]}]},"inventory":` + string(validInvJSON) + `}`),
		"duplicate member":  []byte(`{"report":` + string(validReportJSON) + `,"report":` + string(validReportJSON) + `,"inventory":` + string(validInvJSON) + `}`),
		"unknown member":    []byte(`{"report":` + string(validReportJSON) + `,"inventory":` + string(validInvJSON) + `,"extra":true}`),
		// 11:00:00+00:60 normalizes in time.Time.UnmarshalJSON to 10:00:00Z (exact test clock),
		// so only the pre-parse timestamp syntax guard rejects it.
		"bad tz offset": []byte(`{"report":` + string(validReportJSON) + `,"inventory":{"server":"api2","node_id":"n2","observed_at":"2026-12-15T11:00:00+00:60","pairs":[]}}`),
		// 09:03:00+00:60 normalizes to 08:03:00Z (matching last_success), so only syntax validation rejects it.
		"bad report tz offset": bytes.Replace(data, []byte(`"finished":"2026-12-15T08:03:00Z"`), []byte(`"finished":"2026-12-15T09:03:00+00:60"`), 1),
		// Raw 0xff inside a finding's package text in an otherwise valid response would be replaced
		// with U+FFFD by encoding/json unless the pre-unmarshal UTF-8 guard rejects it.
		"invalid utf8": invalidUTF8Finding,
		"overflow":     append(slices.Clone(data), []byte(strings.Repeat(" ", trivy.MaxNodeResponseBytes))...),
	} {
		if _, _, err := decodeTrivyResponse(raw, "api2", "n2", now); err == nil {
			t.Errorf("%s: decoded without error, want rejection", name)
		}
	}
}

func TestTrivyNodeRejectsWrongIdentity(t *testing.T) {
	// Positive control: matching server and node ID succeed.
	t.Run("matching identity succeeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			now := trivy.Now()
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			body, _ := json.Marshal(sampleEngineTrivyResponse("api2", "n2", now))
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == nodeproto.HelloPath {
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write(body) //nolint:errcheck // The agent's decode determines the result.
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			rep, inv, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
			if err != nil {
				t.Fatalf("matching identity failed: %v", err)
			}
			if rep.Server != "api2" || rep.NodeID != "n2" || inv.Server != "api2" || inv.NodeID != "n2" {
				t.Fatalf("unexpected identity: rep=%+v inv=%+v", rep, inv)
			}
		})
	})

	// 1. Swapped response node IDs and server names are rejected by Hosts.TrivyReport.
	cases := []struct {
		name    string
		repSrv  string
		repNode string
		invSrv  string
		invNode string
	}{
		{"swapped node response", "api2", "n3", "api2", "n3"},
		{"wrong report node_id", "api2", "n3", "api2", "n2"},
		{"wrong inventory node_id", "api2", "n2", "api2", "n3"},
		{"swapped server name", "api3", "n2", "api3", "n2"},
		{"wrong report server", "api3", "n2", "api2", "n2"},
		{"wrong inventory server", "api2", "n2", "api3", "n2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := trivy.Now()
				hs := nodesDocker().engine().Hosts()
				l := newPipeListener()
				respPayload := sampleEngineTrivyResponse("api2", "n2", now)
				respPayload.Report.Server = tc.repSrv
				respPayload.Report.NodeID = tc.repNode
				respPayload.Inventory.Server = tc.invSrv
				respPayload.Inventory.NodeID = tc.invNode
				body, _ := json.Marshal(respPayload)
				serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == nodeproto.HelloPath {
						fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.Write(body) //nolint:errcheck // The agent's decode determines the result.
				}))
				remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
				t.Cleanup(remote.http.CloseIdleConnections)
				hs.remotes = map[string]*daemon{"n2": remote}

				if _, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2")); err == nil {
					t.Fatalf("%s: accepted mismatched identity", tc.name)
				}
			})
		})
	}

	// 2. Request identity mismatch between nodeID argument and ownership.NodeID is rejected before any network call.
	t.Run("request ownership node_id mismatch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			var called bool
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			if _, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n3")); err == nil {
				t.Fatal("accepted ownership with mismatched NodeID")
			}
			if called {
				t.Fatal("mismatched request contacted the node")
			}
		})
	})

	// 3. Agent's own node ID registered as a remote is refused as ServerMismatch before contacting the peer.
	t.Run("own node id rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			var called bool
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				fmt.Fprintf(w, `{"protocol":%d,"node_id":"n1"}`, nodeproto.Protocol)
			}))
			remote := newRemoteHost(Remote{NodeID: "n1", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n1": remote}

			_, _, err := hs.TrivyReport(t.Context(), "n1", sampleEngineOwnership("api1", "n1"))
			var se *ServerError
			if !errors.As(err, &se) || se.Fault != ServerMismatch {
				t.Fatalf("own node = %v, want ServerMismatch", err)
			}
			if called {
				t.Fatal("own-node registration contacted the peer")
			}
		})
	})

	// 4. Hello naming a different node ID is refused as ServerMismatch before POST /kedgr-node/v1/trivy.
	t.Run("hello wrong node id rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			var mu sync.Mutex
			var paths []string
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				fmt.Fprintf(w, `{"protocol":%d,"node_id":"n9"}`, nodeproto.Protocol)
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			_, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
			var se *ServerError
			if !errors.As(err, &se) || se.Fault != ServerMismatch {
				t.Fatalf("wrong hello node = %v, want ServerMismatch", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(paths, []string{nodeproto.HelloPath}) {
				t.Fatalf("paths = %q, want hello only", paths)
			}
		})
	})
}

func TestRemoteTrivyRequiresCurrentProtocol(t *testing.T) {
	t.Run("protocol 2 refused without POST", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			var mu sync.Mutex
			var asked []string
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				asked = append(asked, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if r.URL.Path == nodeproto.HelloPath {
					io.WriteString(w, `{"protocol":2,"node_id":"n2"}`) //nolint:errcheck // The agent's decode determines the result.
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			_, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
			if !errors.Is(err, ErrTrivyUnsupported) {
				t.Fatalf("protocol 2 = %v, want ErrTrivyUnsupported", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(asked, []string{"GET " + nodeproto.HelloPath}) {
				t.Fatalf("asked = %q, want hello only", asked)
			}
		})
	})

	t.Run("protocol 3 succeeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			token := []byte("node token")
			var mu sync.Mutex
			var asked []string
			var gotAuth string
			now := trivy.Now()
			wireResp := sampleEngineTrivyResponse("api2", "n2", now)
			respBody, _ := json.Marshal(wireResp)
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				asked = append(asked, r.Method+" "+r.URL.Path)
				if r.URL.Path == nodeproto.TrivyPath {
					gotAuth = r.Header.Get("Authorization")
				}
				mu.Unlock()
				if r.URL.Path == nodeproto.HelloPath {
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write(respBody) //nolint:errcheck // The agent's decode determines the result.
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: token}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			rep, inv, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
			if err != nil {
				t.Fatalf("protocol 3 TrivyReport: %v", err)
			}
			if rep.Server != "api2" || rep.NodeID != "n2" || len(inv.Pairs) != 2 {
				t.Fatalf("got report=%+v inv=%+v", rep, inv)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(asked, []string{"GET " + nodeproto.HelloPath, "POST " + nodeproto.TrivyPath}) {
				t.Fatalf("asked = %q", asked)
			}
			if gotAuth != bearer(token) {
				t.Fatalf("Authorization = %q, want %q", gotAuth, bearer(token))
			}
		})
	})

	for _, proto := range []int{1, 4} {
		t.Run(fmt.Sprintf("unsupported protocol %d", proto), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				hs := nodesDocker().engine().Hosts()
				l := newPipeListener()
				var mu sync.Mutex
				var asked []string
				serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					asked = append(asked, r.Method+" "+r.URL.Path)
					mu.Unlock()
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, proto)
				}))
				remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
				t.Cleanup(remote.http.CloseIdleConnections)
				hs.remotes = map[string]*daemon{"n2": remote}

				_, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
				var se *ServerError
				if !errors.As(err, &se) || se.Fault != ServerUnsupported {
					t.Fatalf("protocol %d = %v, want ServerUnsupported", proto, err)
				}
				mu.Lock()
				defer mu.Unlock()
				if !slices.Equal(asked, []string{"GET " + nodeproto.HelloPath}) {
					t.Fatalf("asked = %q, want hello only", asked)
				}
			})
		})
	}

	t.Run("peer error text never leaks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == nodeproto.HelloPath {
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					return
				}
				w.WriteHeader(http.StatusBadGateway)
				io.WriteString(w, "PEER-SECRET-TEXT") //nolint:errcheck // The agent's decode determines the result.
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			_, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
			if err == nil || strings.Contains(err.Error(), "PEER-SECRET-TEXT") {
				t.Fatalf("peer error = %v", err)
			}
		})
	})

	t.Run("disconnect during trivy POST", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == nodeproto.HelloPath {
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					return
				}
				if h, ok := w.(http.Hijacker); ok {
					c, _, err := h.Hijack()
					if err == nil {
						c.Close()
					}
				}
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			if _, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2")); err == nil {
				t.Fatal("disconnect returned nil error")
			}
		})
	})

	t.Run("incomplete JSON", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == nodeproto.HelloPath {
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"report":{"version":1`) //nolint:errcheck // The agent's decode determines the result.
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			if _, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2")); err == nil {
				t.Fatal("incomplete JSON returned nil error")
			}
		})
	})

	t.Run("stalled body hits deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hs := nodesDocker().engine().Hosts()
			l := newPipeListener()
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == nodeproto.HelloPath {
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				io.WriteString(w, `{"report":`) //nolint:errcheck // Intentional partial body before stalling.
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-release
			}))
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			hs.remotes = map[string]*daemon{"n2": remote}

			started := time.Now()
			_, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
			elapsed := time.Since(started)
			if err == nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("stalled body = %v, want DeadlineExceeded", err)
			}
			if elapsed != 5*time.Second {
				t.Errorf("stalled body took %v, want 5s client deadline", elapsed)
			}
		})
	})
}

func TestProtocolTwoKeepsComposeAndLocalNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hs := nodesDocker().engine().Hosts()
		l := newPipeListener()
		var mu sync.Mutex
		var asked []string
		serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			asked = append(asked, r.Method+" "+r.URL.Path)
			mu.Unlock()
			switch r.URL.Path {
			case nodeproto.HelloPath:
				io.WriteString(w, `{"protocol":2,"node_id":"n2"}`) //nolint:errcheck // The agent's decode determines the result.
			case nodeproto.ComposePath:
				io.WriteString(w, `{"exit":0,"stdout":"b2s=","stderr":""}`) //nolint:errcheck // The agent's decode determines the result.
			case "/v1.44/networks/shop-test-db_default":
				io.WriteString(w, `{"Id":"net1","Name":"shop-test-db_default","Driver":"bridge","Scope":"local"}`) //nolint:errcheck // The agent's decode determines the result.
			default:
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, `{"message":"no such volume"}`) //nolint:errcheck // The agent's decode determines the result.
			}
		}))
		remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("node token")}, l.connect)
		t.Cleanup(remote.http.CloseIdleConnections)
		hs.remotes = map[string]*daemon{"n2": remote}

		h, err := hs.Host(t.Context(), "api2")
		if err != nil {
			t.Fatalf("Host(api2) on protocol 2: %v", err)
		}
		out, _, err := h.RunCompose(t.Context(), ComposeRun{Project: "shop-test-db", Dir: t.TempDir(), Command: ComposeDown{}, NoFiles: true})
		if err != nil || string(out) != "ok" {
			t.Errorf("RunCompose on protocol 2 = %q, %v; want %q, nil", out, err, "ok")
		}
		netInfo, err := h.LocalNetwork(t.Context(), "shop-test-db_default")
		if err != nil || netInfo.ID != "net1" || netInfo.Driver != "bridge" || netInfo.Scope != "local" {
			t.Errorf("LocalNetwork on protocol 2 = %+v, %v", netInfo, err)
		}
		if exists, err := h.VolumeExists(t.Context(), "shop-test-db_data"); err != nil || exists {
			t.Errorf("VolumeExists on protocol 2 = %t, %v", exists, err)
		}
		// Trivy still requires protocol 3 on the same node.
		if _, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2")); !errors.Is(err, ErrTrivyUnsupported) {
			t.Errorf("TrivyReport on protocol 2 = %v, want ErrTrivyUnsupported", err)
		}
		mu.Lock()
		defer mu.Unlock()
		want := []string{
			"GET " + nodeproto.HelloPath,
			"POST " + nodeproto.ComposePath,
			"GET /v1.44/networks/shop-test-db_default",
			"GET /v1.44/volumes/shop-test-db_data",
			"GET " + nodeproto.HelloPath,
		}
		if !slices.Equal(asked, want) {
			t.Errorf("asked = %q, want %q", asked, want)
		}
	})
}

func trivyExchangeHosts(t *testing.T, dial func(context.Context) (net.Conn, error)) *Hosts {
	t.Helper()
	hs, err := HostsOf("box", map[string]Host{"box": onNode{id: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(Remote{NodeID: "n2", Token: []byte("node token")}, dial)
	return hs
}

func TestTrivyExchangeDistinguishesNoAnswerFromInvalidHello(t *testing.T) {
	for _, name := range []string{"refused_connection", "unanswered_deadline", "malformed_hello", "missing_fields", "http_failure", "token_refusal", "identity_mismatch", "unsupported_protocol", "cut_body", "stalled_body"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newPipeListener()
				release := make(chan struct{})
				var authCalls atomic.Int32
				var badAuth atomic.Bool
				serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					authCalls.Add(1)
					if r.Header.Get("Authorization") != bearer([]byte("node token")) {
						badAuth.Store(true)
					}
					if r.URL.Path != nodeproto.HelloPath || r.Method != http.MethodGet {
						t.Error("unexpected request after invalid hello")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					switch name {
					case "unanswered_deadline":
						<-release
					case "malformed_hello":
						_, _ = io.WriteString(w, "private malformed hello")
					case "missing_fields":
						_, _ = io.WriteString(w, `{}`)
					case "http_failure":
						w.WriteHeader(http.StatusServiceUnavailable)
					case "token_refusal":
						w.WriteHeader(http.StatusUnauthorized)
					case "identity_mismatch":
						_, _ = fmt.Fprintf(w, `{"protocol":%d,"node_id":"n3"}`, nodeproto.Protocol)
					case "unsupported_protocol":
						_, _ = io.WriteString(w, `{"protocol":0,"node_id":"n2"}`)
					case "cut_body":
						w.Header().Set("Content-Length", "100")
						_, _ = io.WriteString(w, `{"protocol":`)
					case "stalled_body":
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
						<-release
					}
				}))
				t.Cleanup(func() { close(release) })
				dial := l.connect
				if name == "refused_connection" {
					dial = func(context.Context) (net.Conn, error) { return nil, errors.New("private refused connection") }
				}
				hs := trivyExchangeHosts(t, dial)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				start := time.Now()
				_, _, err := hs.TrivyReport(ctx, "n2", sampleEngineOwnership("api2", "n2"))
				elapsed := time.Since(start)
				var marker *TrivyNoAnswerError
				var server *ServerError
				wantMarker := name == "refused_connection" || name == "unanswered_deadline"
				if errors.As(err, &marker) != wantMarker {
					t.Errorf("no-answer marker = %t, want %t; error %T: %v", marker != nil, wantMarker, err, err)
				}
				fault := ServerUnreachable
				switch name {
				case "token_refusal":
					fault = ServerRefused
				case "identity_mismatch":
					fault = ServerMismatch
				case "unsupported_protocol":
					fault = ServerUnsupported
				}
				if !errors.As(err, &server) || server.Fault != fault {
					t.Errorf("hello classification = %v, want %v", err, fault)
				}
				if strings.Contains(fmt.Sprint(err), "private") {
					t.Errorf("hello leaked diagnostics: %v", err)
				}
				if badAuth.Load() || (name != "refused_connection" && authCalls.Load() != 1) {
					t.Errorf("authenticated hello calls = %d, bad auth %t", authCalls.Load(), badAuth.Load())
				}
				if (name == "unanswered_deadline" || name == "stalled_body") && elapsed != 5*time.Second {
					t.Errorf("hello deadline = %v, want 5s", elapsed)
				}
			})
		})
	}
}

func TestTrivyExchangeMarksOnlyUnansweredPost(t *testing.T) {
	for _, name := range []string{"transport", "http_failure", "token_refusal", "malformed", "truncated", "stalled_body", "parent_canceled"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newPipeListener()
				release := make(chan struct{})
				var postCalls atomic.Int32
				var badAuth atomic.Bool
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != bearer([]byte("node token")) {
						badAuth.Store(true)
					}
					if r.URL.Path == nodeproto.HelloPath {
						_, _ = fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol)
						return
					}
					if r.URL.Path != nodeproto.TrivyPath || r.Method != http.MethodPost {
						t.Error("unexpected POST route")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					postCalls.Add(1)
					switch name {
					case "transport":
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
					case "http_failure":
						w.WriteHeader(http.StatusServiceUnavailable)
					case "token_refusal":
						w.WriteHeader(http.StatusUnauthorized)
					case "malformed":
						_, _ = io.WriteString(w, `{"private":`)
					case "truncated":
						w.Header().Set("Content-Length", "100")
						_, _ = io.WriteString(w, `{"report":`)
					case "stalled_body":
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
						<-release
					case "parent_canceled":
						cancel()
						<-release
					}
				}))
				t.Cleanup(func() { close(release) })
				hs := trivyExchangeHosts(t, l.connect)
				start := time.Now()
				_, _, err := hs.TrivyReport(ctx, "n2", sampleEngineOwnership("api2", "n2"))
				elapsed := time.Since(start)
				var marker *TrivyNoAnswerError
				if err == nil || errors.As(err, &marker) != (name == "transport") {
					t.Errorf("POST no-answer marker = %t, want %t; error %T: %v", marker != nil, name == "transport", err, err)
				}
				if name == "transport" {
					var request *RequestError
					if !errors.As(err, &request) || !errors.Is(err, ErrTransport) {
						t.Errorf("transport cause lost: %v", err)
					}
				}
				if name == "stalled_body" && (!errors.Is(err, context.DeadlineExceeded) || elapsed != 5*time.Second) {
					t.Errorf("body deadline = %v after %v", err, elapsed)
				}
				if strings.Contains(fmt.Sprint(err), "private") || badAuth.Load() || postCalls.Load() != 1 {
					t.Errorf("POST boundary = %v; calls %d, bad auth %t", err, postCalls.Load(), badAuth.Load())
				}
			})
		})
	}
}

func TestTrivyExchangeLocalIdentityFailureIsNotNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := nodesDocker()
		d.bodies["/v1.44/info"] = "private malformed local identity"
		hs := d.engine().Hosts()
		var dials atomic.Int32
		hs.RegisterForTest(Remote{NodeID: "n2", Token: []byte("node token")}, func(context.Context) (net.Conn, error) { dials.Add(1); return nil, errors.New("private dial") })
		_, _, err := hs.TrivyReport(t.Context(), "n2", sampleEngineOwnership("api2", "n2"))
		var marker *TrivyNoAnswerError
		var server *ServerError
		if errors.As(err, &marker) || !errors.As(err, &server) || server.Fault != ServerUnreachable || dials.Load() != 0 {
			t.Errorf("local identity failure = %T: %v, dials %d", err, err, dials.Load())
		}
	})
}

func TestTrivyResponseValidatesScheduleOverride(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	wire := sampleEngineTrivyResponse("api2", "n2", now)
	base := trivyJSON(t, wire.Report)
	inventory := trivyJSON(t, wire.Inventory)
	for name, raw := range map[string][]byte{
		"valid": trivyJSON(t, now.Add(48*time.Hour)), "null": []byte(`null`), "zero": trivyJSON(t, time.Time{}),
		"offset": []byte(`"2026-12-17T12:00:00+00:60"`), "utf8": {'"', 0xff, '"'},
		"slot": trivyJSON(t, wire.Report.Slot), "finish": trivyJSON(t, wire.Report.Finished),
	} {
		t.Run(name, func(t *testing.T) {
			report := append(append(bytes.Clone(base[:len(base)-1]), []byte(`,"scheduled_next":`)...), append(raw, '}')...)
			data := append(append([]byte(`{"report":`), report...), []byte(`,"inventory":`+string(inventory)+`}`)...)
			got, _, err := decodeTrivyResponse(data, "api2", "n2", now)
			if name == "valid" {
				if err != nil || !got.ScheduledNext.Equal(now.Add(48*time.Hour)) {
					t.Fatalf("valid schedule: %+v, %v", got, err)
				}
			} else if err == nil {
				t.Fatalf("accepted scheduled_next %q", raw)
			}
		})
	}
}
