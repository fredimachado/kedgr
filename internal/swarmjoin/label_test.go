package swarmjoin

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func pipeDocker(t *testing.T, handler http.Handler) *Client {
	t.Helper()
	conns := make(chan net.Conn)
	done := make(chan struct{})
	var once sync.Once
	pl := &labelPipeListener{conns: conns, done: done, closeFn: func() { once.Do(func() { close(done) }) }}
	srv := httptest.NewUnstartedServer(handler)
	if err := srv.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	srv.Listener = pl
	srv.Start()
	t.Cleanup(srv.Close)
	return New(func(ctx context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		select {
		case conns <- b:
			return a, nil
		case <-done:
		case <-ctx.Done():
		}
		_ = a.Close()
		_ = b.Close()
		return nil, net.ErrClosed
	})
}

type labelPipeListener struct {
	conns   chan net.Conn
	done    chan struct{}
	closeFn func()
}

func (l *labelPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *labelPipeListener) Close() error   { l.closeFn(); return nil }
func (l *labelPipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

func TestLabelNodeSetsPreservesAndRefusesCrossEnv(t *testing.T) {
	const nodeID = "node000000000000000000001"
	var mu sync.Mutex
	version := uint64(3)
	labels := map[string]string{"existing": "keep"}
	updates := 0

	c := pipeDocker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/info":
			_ = json.NewEncoder(w).Encode(map[string]any{"Swarm": map[string]any{"NodeID": nodeID}})
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/"+nodeID:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ID":      nodeID,
				"Version": map[string]any{"Index": version},
				"Spec": map[string]any{
					"Role":         "manager",
					"Availability": "active",
					"Labels":       labels,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/nodes/"+nodeID+"/update":
			var spec struct {
				Role         string            `json:"Role"`
				Availability string            `json:"Availability"`
				Labels       map[string]string `json:"Labels"`
			}
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || spec.Role != "manager" || spec.Availability != "active" {
				http.Error(w, "invalid spec", http.StatusBadRequest)
				return
			}
			labels = maps.Clone(spec.Labels)
			version++
			updates++
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "secret docker body", http.StatusInternalServerError)
		}
	}))

	// First run: sets kedgr.server and tier while keeping existing unrelated labels.
	res, err := c.LabelNode(t.Context(), LabelRequest{
		Server:  "pg",
		Address: "10.0.0.5",
		Labels:  map[string]string{"tier": "db"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !slices.Equal(res.Labels, []string{"kedgr.server=pg", "tier=db"}) {
		t.Fatalf("first result = %+v", res)
	}
	mu.Lock()
	if updates != 1 || labels["kedgr.server"] != "pg" || labels["tier"] != "db" || labels["existing"] != "keep" {
		mu.Unlock()
		t.Fatalf("after first update: updates=%d labels=%v", updates, labels)
	}
	mu.Unlock()

	// Second run with same labels: idempotent, no update.
	res, err = c.LabelNode(t.Context(), LabelRequest{
		Server:  "pg",
		Address: "10.0.0.5",
		Labels:  map[string]string{"tier": "db"},
	})
	if err != nil || res.Changed {
		t.Fatalf("second run = %+v, %v; want unchanged", res, err)
	}
	mu.Lock()
	if updates != 1 {
		mu.Unlock()
		t.Fatalf("second run sent update: %d", updates)
	}
	mu.Unlock()

	// Cross-environment refusal: another name on kedgr.server is never overwritten.
	_, err = c.LabelNode(t.Context(), LabelRequest{
		Server:  "db",
		Address: "10.0.0.5",
		Labels:  map[string]string{"tier": "db"},
	})
	want := "server at 10.0.0.5 is named pg in the cluster; use that name"
	if err == nil || err.Error() != want {
		t.Fatalf("cross-env err = %v, want %q", err, want)
	}
	mu.Lock()
	if updates != 1 || labels["kedgr.server"] != "pg" {
		mu.Unlock()
		t.Fatalf("cross-env refusal mutated node: updates=%d labels=%v", updates, labels)
	}
	mu.Unlock()

	// Dry run reports would-change without updating Docker.
	res, err = c.LabelNode(t.Context(), LabelRequest{
		Server:  "pg",
		Address: "10.0.0.5",
		Labels:  map[string]string{"tier": "primary"},
		DryRun:  true,
	})
	if err != nil || !res.Changed {
		t.Fatalf("dry run = %+v, %v; want changed", res, err)
	}
	mu.Lock()
	if updates != 1 || labels["tier"] != "db" {
		mu.Unlock()
		t.Fatalf("dry run mutated node: updates=%d labels=%v", updates, labels)
	}
	mu.Unlock()
}

// An agent whose configuration names no server labels its node with the hostname. When no manifest can hold that name,
// setup replaces it; a name another manifest may use stays, whatever it is (#490).
func TestLabelNodeReplacesOnlyANameNoManifestCanHold(t *testing.T) {
	const nodeID = "node000000000000000000001"
	for _, tc := range []struct {
		name, existing string
		replaced       bool
	}{
		{"uppercase", "Desktop-1", true},
		{"dotted", "srv1.example.com", true},
		{"another valid name", "desktop-2", false},
		{"a valid name of digits", "1", false},
	} {
		for _, dryRun := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, dry run %t", tc.name, dryRun), func(t *testing.T) {
				updates := make(chan map[string]string, 1)
				c := pipeDocker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet && r.URL.Path == "/nodes/"+nodeID {
						_ = json.NewEncoder(w).Encode(map[string]any{"ID": nodeID, "Version": map[string]any{"Index": 3},
							"Spec": map[string]any{"Role": "manager", "Availability": "active", "Labels": map[string]string{"kedgr.server": tc.existing, "existing": "keep"}}})
						return
					}
					var spec struct{ Labels map[string]string }
					if r.Method != http.MethodPost || r.URL.Path != "/nodes/"+nodeID+"/update" || json.NewDecoder(r.Body).Decode(&spec) != nil {
						http.Error(w, "unexpected request", http.StatusBadRequest)
						return
					}
					updates <- spec.Labels
				}))
				res, err := c.LabelNode(t.Context(), LabelRequest{NodeID: nodeID, Server: "desktop-1", Address: "10.0.0.5", DryRun: dryRun})
				var sent map[string]string
				select {
				case sent = <-updates:
				default:
				}
				if !tc.replaced {
					want := "server at 10.0.0.5 is named " + tc.existing + " in the cluster; use that name"
					if err == nil || err.Error() != want || sent != nil {
						t.Fatalf("label: %v, update %v; want the refusal %q and no update", err, sent, want)
					}
					return
				}
				if err != nil || !res.Changed || !slices.Equal(res.Labels, []string{"kedgr.server=desktop-1"}) {
					t.Fatalf("label = %+v, %v; want kedgr.server=desktop-1 changed", res, err)
				}
				want := map[string]string{"kedgr.server": "desktop-1", "existing": "keep"}
				if dryRun {
					want = nil
				}
				if !maps.Equal(sent, want) {
					t.Fatalf("update sent labels %v, want %v", sent, want)
				}
			})
		}
	}
}

func TestParseLabelRequestRejectsInvalidInput(t *testing.T) {
	if req, err := ParseLabelRequest(strings.NewReader("{\"server\":\"pg\",\"address\":\"10.0.0.5\",\"labels\":{\"tier\":\"db\"}}\r\n")); err != nil || req.Server != "pg" {
		t.Fatalf("valid CRLF request failed: %+v, %v", req, err)
	}
	for _, raw := range []string{
		"",
		`{"server":"pg","address":"10.0.0.5","extra":1}`,
		`{"server":"Bad Name","address":"10.0.0.5"}`,
		`{"server":"pg","address":"0.0.0.0"}`,
		`{"server":"pg","address":"10.0.0.5","labels":{"kedgr.role":"x"}}`,
		`{"server":"pg","address":"10.0.0.5","labels":{"tier":"bad space"}}`,
		`{"server":"pg","address":"10.0.0.5"}{"extra":1}`,
	} {
		if _, err := ParseLabelRequest(strings.NewReader(raw)); err == nil {
			t.Errorf("accepted invalid request %q", raw)
		}
	}
}
