package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/logctx"
	"kedgr/internal/nodeproto"
	"kedgr/internal/observation"
)

// appsCluster is the agent's fake Docker in a cluster of the agent's n1, n2 (api2, registered) and n3 (api3, never
// registered). The service web has a replica on each node; the agent also runs Compose project shop's db.
func appsCluster() *recordedDocker {
	return &recordedDocker{bodies: map[string]string{
		"/v1.44/info": `{"Swarm":{"NodeID":"n1"}}`,
		"/v1.44/nodes": `[{"ID":"n1","Description":{"Hostname":"box"}},{"ID":"n2","Spec":{"Labels":{"kedgr.server":"api2"}}},` +
			`{"ID":"n3","Spec":{"Labels":{"kedgr.server":"api3"}}}]`,
		"/v1.44/containers/json": `[{"Id":"c1","Labels":{"com.docker.swarm.task.id":"T1"}},` +
			`{"Id":"k1","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}}]`,
		"/v1.44/services": `[{"ID":"web-id","Spec":{"Name":"web","Mode":{"Replicated":{"Replicas":3}}}}]`,
		"/v1.44/tasks": `[{"ID":"T1","ServiceID":"web-id","NodeID":"n1","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}},` +
			`{"ID":"T2","ServiceID":"web-id","NodeID":"n2","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c2"}}},` +
			`{"ID":"T3","ServiceID":"web-id","NodeID":"n3","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c3"}}}]`,
		"/v1.44/containers/c1/json": `{"RestartCount":1,"State":{"Health":{"Status":"healthy"}}}`,
		"/v1.44/containers/k1/json": `{"State":{}}`,
	}}
}

// api2Node is the node of api2: its hello, its containers (web's T2, shop's db with only Compose labels, and a foreign
// Compose container f9 the node refuses with 403 scope), and their inspects. A path in fail answers 500; c2, when set,
// is the answer to c2's inspect, and "404" a 404.
func api2Node(fail, c2 string) http.Handler {
	bodies := map[string]string{
		nodeproto.HelloPath: fmt.Sprintf(`{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol),
		"/v1.44/containers/json": `[{"Id":"c2","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","com.docker.swarm.task.id":"T2"}},` +
			`{"Id":"k2","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}},` +
			`{"Id":"f9","Image":"img","State":"running","Labels":{"com.docker.compose.project":"theirs","com.docker.compose.service":"db"}}]`,
		"/v1.44/containers/c2/json": `{"Id":"c2","RestartCount":4,"State":{"Health":{"Status":"healthy"}}}`,
		"/v1.44/containers/k2/json": `{"Id":"k2","State":{}}`,
	}
	if c2 != "" {
		bodies["/v1.44/containers/c2/json"] = c2
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fail {
			http.Error(w, "{}", http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/v1.44/containers/f9/json" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"fault":"scope"}`) //nolint:errcheck // The agent's decode determines the result.
			return
		}
		body, ok := bodies[r.URL.Path]
		if body == "404" {
			http.NotFound(w, r)
			return
		}
		if !ok {
			http.Error(w, "{}", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, body) //nolint:errcheck // The agent's decode determines the result.
	})
}

// appsReplicas is each replica of apps by app and task or container ID, as "server health restarts".
func appsReplicas(apps []api.App) map[string]string {
	out := map[string]string{}
	for _, a := range apps {
		for _, role := range a.Roles {
			for _, r := range role.Replicas {
				restarts := "-"
				if r.RestartCount != nil {
					restarts = strconv.Itoa(*r.RestartCount)
				}
				id := r.TaskID
				if id == "" {
					id = r.ContainerID
				}
				out[a.Ref.Name+"/"+id] = r.Server + " " + r.Health + " " + restarts
			}
		}
	}
	return out
}

// appsCoverage is each server of coverage as "seen", or the reason it was not read.
func appsCoverage(coverage map[string]observation.Observation[struct{}]) map[string]string {
	out := map[string]string{}
	for server, o := range coverage {
		out[server] = observation.Fold(o, func(struct{}) string { return "seen" }, func() string { return "absent" }, func(reason string) string { return reason })
	}
	return out
}

// Apps reads every server with a kedgr node. A registered server that cannot be read, at its hello, its inventory or its
// inspects, leaves its Swarm replicas without details and its Compose replicas out, with one log line naming it; an
// unregistered node's replicas keep their server and no details. An inspect that is null, or names another container,
// is a failed read, never details; a container the node has no record of (404) only leaves its replica without details.
// The agent's own server failing is still Apps' error. WithAppCoverage tells the servers that were read from those that were
// not, and changes neither the answer nor the log.
func TestAppsSurvivesAnUnreachableServer(t *testing.T) {
	healthy := map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 healthy 4", "web/T3": "api3 unknown -",
		"shop/k1": "agent none 0", "shop/k2": "api2 none 0"}
	degraded := map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 unknown -", "web/T3": "api3 unknown -",
		"shop/k1": "agent none 0"}
	noCompose := map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 healthy 4", "web/T3": "api3 unknown -",
		"shop/k1": "agent none 0"}
	for _, tc := range []struct {
		name   string
		listen bool   // false: api2's listener never accepts
		fail   string // the path api2's node answers 500
		c2     string // api2's answer to c2's inspect, when set
		list   string // api2's container list, when set
		read   bool   // whether api2 counts as read
		want   map[string]string
	}{
		{"every server answers", true, "", "", "", true, healthy},
		{"api2 runs no container", true, "", "", "[]", true, noCompose},
		{"api2 unreachable", false, "", "", "", false, degraded},
		{"api2's inventory fails", true, "/v1.44/containers/json", "", "", false, degraded},
		{"api2's inventory is null", true, "", "", "null", false, degraded},
		{"api2's inspect fails", true, "/v1.44/containers/c2/json", "", "", false, degraded},
		{"api2's Compose ownership inspect fails", true, "/v1.44/containers/k2/json", "", "", false, degraded},
		{"api2's inspect is null", true, "", "null", "", false, degraded},
		{"api2's inspect names another container", true, "", `{"Id":"k2","RestartCount":4,"State":{"Health":{"Status":"healthy"}}}`, "", false, degraded},
		{"api2 has no record of c2", true, "", "404", "", true, map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 unknown -",
			"web/T3": "api3 unknown -", "shop/k1": "agent none 0", "shop/k2": "api2 none 0"}},
	} {
		run := func(t *testing.T, covered bool) {
			d := appsCluster()
			e := d.engine()
			l := newPipeListener()
			if tc.listen {
				node := api2Node(tc.fail, tc.c2)
				serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.list != "" && r.URL.Path == "/v1.44/containers/json" {
						io.WriteString(w, tc.list) //nolint:errcheck // The agent's decode determines the result.
						return
					}
					node.ServeHTTP(w, r)
				}))
			}
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			e.Hosts().remotes = map[string]*daemon{"n2": remote}
			var log bytes.Buffer
			ctx := logctx.With(t.Context(), slog.New(slog.NewJSONHandler(&log, nil)))
			opts := []AppsOption{Through(e.Hosts().Resolver())}
			coverage := map[string]observation.Observation[struct{}]{}
			if covered {
				opts = append(opts, WithAppCoverage(coverage))
			}
			apps, err := e.Apps(ctx, opts...)
			if err != nil {
				t.Fatal(err)
			}
			if got := appsReplicas(apps); !maps.Equal(got, tc.want) {
				t.Fatalf("replicas %v\nwant %v", got, tc.want)
			}
			if covered {
				want := map[string]string{"agent": "seen", "api2": "seen"}
				if !tc.read {
					want["api2"] = "Compose server inventory unavailable"
				}
				if got := appsCoverage(coverage); !maps.Equal(got, want) {
					t.Fatalf("coverage %v, want %v", got, want)
				}
			}
			var records []map[string]any
			for dec := json.NewDecoder(&log); dec.More(); {
				var r map[string]any
				if err := dec.Decode(&r); err != nil {
					t.Fatal(err)
				}
				records = append(records, r)
			}
			if tc.read {
				if len(records) != 0 {
					t.Fatalf("log %v, want nothing", records)
				}
				return
			}
			if len(records) != 1 || records[0]["msg"] != "server unavailable for apps" || records[0]["server"] != "api2" || len(records[0]) != 4 {
				t.Fatalf("log %v, want one line naming api2", records)
			}
		}
		t.Run(tc.name, func(t *testing.T) {
			for _, covered := range []bool{false, true} {
				synctest.Test(t, func(t *testing.T) { run(t, covered) })
			}
		})
	}
	t.Run("the agent's server fails", func(t *testing.T) {
		d := appsCluster()
		delete(d.bodies, "/v1.44/containers/json")
		coverage := map[string]observation.Observation[struct{}]{}
		if apps, err := d.engine().Apps(context.Background(), WithAppCoverage(coverage)); err == nil || apps != nil || len(coverage) != 0 {
			t.Fatalf("Apps = %v, %v with coverage %v, want the agent's error and no coverage", apps, err, appsCoverage(coverage))
		}
	})
}

func TestAppsReportsStartsOnARegisteredServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := appsCluster()
		e := d.engine()
		l := newPipeListener()
		base := api2Node("", `{"Id":"c2","RestartCount":4,"State":{"Running":true,"StartedAt":"2026-12-01T10:00:00Z","Health":{"Status":"healthy"}}}`)
		serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1.44/containers/k2/json" {
				io.WriteString(w, `{"Id":"k2","State":{"Running":true,"StartedAt":"2026-12-01T11:30:00Z"}}`) //nolint:errcheck // The agent's decode determines the result.
				return
			}
			base.ServeHTTP(w, r)
		}))
		remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
		t.Cleanup(remote.http.CloseIdleConnections)
		e.Hosts().remotes = map[string]*daemon{"n2": remote}
		apps, err := e.Apps(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]api.Replica{}
		for _, a := range apps {
			for _, role := range a.Roles {
				for _, r := range role.Replicas {
					id := r.TaskID
					if id == "" {
						id = r.ContainerID
					}
					byKey[a.Ref.Name+"/"+id] = r
				}
			}
		}
		wantT2 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		if r := byKey["web/T2"]; r.StartedAt == nil || !r.StartedAt.Equal(wantT2) || r.StartedAt.Location() != time.UTC {
			t.Errorf("web/T2 StartedAt = %v, want %v (UTC)", r.StartedAt, wantT2)
		}
		wantK2 := time.Date(2026, 12, 1, 11, 30, 0, 0, time.UTC)
		if r := byKey["shop/k2"]; r.StartedAt == nil || !r.StartedAt.Equal(wantK2) || r.StartedAt.Location() != time.UTC {
			t.Errorf("shop/k2 StartedAt = %v, want %v (UTC)", r.StartedAt, wantK2)
		}
	})
}

// Remote Compose ownership inspects are cached by container ID (evicting IDs absent from the latest list, never caching
// failures), reused for ps details on the first read so no container is inspected twice, and bounded by Apps' remote
// deadline when a node stalls.
func TestRemoteComposeOwnershipCacheAndReuse(t *testing.T) {
	t.Run("reuses ownership inspect on first ps and caches on second", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			hits := map[string]int{}
			k2Restarts := 2
			node := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				hits[r.URL.Path]++
				restarts := k2Restarts
				mu.Unlock()
				switch r.URL.Path {
				case nodeproto.HelloPath:
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol) //nolint:errcheck // The agent's decode determines the result.
				case "/v1.44/containers/json":
					io.WriteString(w, `[{"Id":"c2","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","com.docker.swarm.task.id":"T2"}},`+ //nolint:errcheck // The agent's decode determines the result.
						`{"Id":"k2","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}},`+
						`{"Id":"f9","Image":"img","State":"running","Labels":{"com.docker.compose.project":"theirs","com.docker.compose.service":"db"}}]`)
				case "/v1.44/containers/c2/json":
					io.WriteString(w, `{"Id":"c2","RestartCount":4,"State":{"Health":{"Status":"healthy"}}}`) //nolint:errcheck // The agent's decode determines the result.
				case "/v1.44/containers/k2/json":
					io.WriteString(w, `{"Id":"k2","RestartCount":`+strconv.Itoa(restarts)+`,"State":{"Health":{"Status":"healthy"}}}`) //nolint:errcheck // The agent's decode determines the result.
				case "/v1.44/containers/f9/json":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					io.WriteString(w, `{"fault":"scope"}`) //nolint:errcheck // The agent's decode determines the result.
				default:
					http.Error(w, "{}", http.StatusInternalServerError)
				}
			})
			d := appsCluster()
			e := d.engine()
			l := newPipeListener()
			serveOn(t, l, node)
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			e.Hosts().remotes = map[string]*daemon{"n2": remote}

			// First ps: ownership inspect for k2 is reused for details (1 inspect total, not 2); f9 is refused once.
			apps, err := e.Apps(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			got := appsReplicas(apps)
			if got["shop/k2"] != "api2 healthy 2" {
				t.Fatalf("first Apps shop/k2 = %q, want %q (all %v)", got["shop/k2"], "api2 healthy 2", got)
			}
			if _, leaked := got["theirs/f9"]; leaked {
				t.Fatalf("first Apps leaked foreign Compose container: %v", got)
			}
			mu.Lock()
			k2First, f9First := hits["/v1.44/containers/k2/json"], hits["/v1.44/containers/f9/json"]
			k2Restarts = 5
			mu.Unlock()
			if k2First != 1 || f9First != 1 {
				t.Fatalf("first Apps inspects: k2=%d f9=%d, want 1 and 1 (reuse inspect for details)", k2First, f9First)
			}

			// Direct second ReplicaInventory and Containers make zero new ownership inspects for cached IDs.
			if _, err := remote.ReplicaInventory(t.Context()); err != nil {
				t.Fatal(err)
			}
			refs, err := remote.Containers(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(refs) != 2 || refs[0].ID != "c2" || refs[1].ID != "k2" {
				t.Fatalf("Containers = %+v, want [c2 k2]", refs)
			}
			mu.Lock()
			k2AfterInv, f9AfterInv := hits["/v1.44/containers/k2/json"], hits["/v1.44/containers/f9/json"]
			mu.Unlock()
			if k2AfterInv != 1 || f9AfterInv != 1 {
				t.Fatalf("cached inventory inspects: k2=%d f9=%d, want 1 and 1 (zero new ownership requests)", k2AfterInv, f9AfterInv)
			}

			// Second ps: zero new ownership inspects for f9, and one detail inspect for k2 reading updated RestartCount.
			apps, err = e.Apps(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			got = appsReplicas(apps)
			if got["shop/k2"] != "api2 healthy 5" {
				t.Fatalf("second Apps shop/k2 = %q, want %q", got["shop/k2"], "api2 healthy 5")
			}
			mu.Lock()
			k2Second, f9Second := hits["/v1.44/containers/k2/json"], hits["/v1.44/containers/f9/json"]
			mu.Unlock()
			if k2Second != 2 || f9Second != 1 {
				t.Fatalf("second Apps inspects: k2=%d f9=%d, want 2 and 1", k2Second, f9Second)
			}
		})
	})

	t.Run("evicts vanished IDs from the cache", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var includeForeign atomic.Bool
			includeForeign.Store(true)
			var f9Hits atomic.Int32
			node := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1.44/containers/json":
					if includeForeign.Load() {
						io.WriteString(w, `[{"Id":"k2","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}},`+ //nolint:errcheck // The agent's decode determines the result.
							`{"Id":"f9","Image":"img","State":"running","Labels":{"com.docker.compose.project":"theirs","com.docker.compose.service":"db"}}]`)
					} else {
						io.WriteString(w, `[{"Id":"k2","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}}]`) //nolint:errcheck // The agent's decode determines the result.
					}
				case "/v1.44/containers/k2/json":
					io.WriteString(w, `{"Id":"k2","State":{}}`) //nolint:errcheck // The agent's decode determines the result.
				case "/v1.44/containers/f9/json":
					f9Hits.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					io.WriteString(w, `{"fault":"scope"}`) //nolint:errcheck // The agent's decode determines the result.
				default:
					http.Error(w, "{}", http.StatusInternalServerError)
				}
			})
			l := newPipeListener()
			serveOn(t, l, node)
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)

			if _, err := remote.ReplicaInventory(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := remote.ReplicaInventory(t.Context()); err != nil {
				t.Fatal(err)
			}
			if f9Hits.Load() != 1 {
				t.Fatalf("cached f9 inspects = %d, want 1 before vanishing", f9Hits.Load())
			}
			// Vanish f9 so the cache drops it.
			includeForeign.Store(false)
			if _, err := remote.ReplicaInventory(t.Context()); err != nil {
				t.Fatal(err)
			}
			// Reappear f9: because it was evicted, the client must ask the node again.
			includeForeign.Store(true)
			if _, err := remote.ReplicaInventory(t.Context()); err != nil {
				t.Fatal(err)
			}
			if f9Hits.Load() != 2 {
				t.Fatalf("f9 inspects after eviction and reappearance = %d, want 2", f9Hits.Load())
			}
		})
	})

	t.Run("does not cache failures", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var failK2 atomic.Bool
			failK2.Store(true)
			node := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1.44/containers/json":
					io.WriteString(w, `[{"Id":"k2","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}}]`) //nolint:errcheck // The agent's decode determines the result.
				case "/v1.44/containers/k2/json":
					if failK2.Load() {
						http.Error(w, "{}", http.StatusInternalServerError)
						return
					}
					io.WriteString(w, `{"Id":"k2","State":{}}`) //nolint:errcheck // The agent's decode determines the result.
				default:
					http.Error(w, "{}", http.StatusInternalServerError)
				}
			})
			l := newPipeListener()
			serveOn(t, l, node)
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)

			if _, err := remote.ReplicaInventory(t.Context()); err == nil {
				t.Fatal("first ReplicaInventory succeeded despite 500 inspect")
			}
			failK2.Store(false)
			inv, err := remote.ReplicaInventory(t.Context())
			if err != nil || len(inv.Compose) != 1 || inv.Compose[0].Ref.Name != "shop" {
				t.Fatalf("second ReplicaInventory = %+v, %v, want shop after transient failure", inv, err)
			}
		})
	})

	t.Run("delayed node lets ps finish within its deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var list strings.Builder
			list.WriteByte('[')
			for i := range 20 {
				if i > 0 {
					list.WriteByte(',')
				}
				list.WriteString(`{"Id":"f` + strconv.Itoa(i) + `","Image":"img","State":"running","Labels":{"com.docker.compose.project":"other` + strconv.Itoa(i) + `","com.docker.compose.service":"db"}}`)
			}
			list.WriteByte(']')
			listBody := list.String()
			node := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == nodeproto.HelloPath:
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol) //nolint:errcheck // The agent's decode determines the result.
				case r.URL.Path == "/v1.44/containers/json":
					io.WriteString(w, listBody) //nolint:errcheck // The agent's decode determines the result.
				case strings.HasPrefix(r.URL.Path, "/v1.44/containers/"):
					select {
					case <-time.After(2 * time.Second):
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusForbidden)
						io.WriteString(w, `{"fault":"scope"}`) //nolint:errcheck // The agent's decode determines the result.
					case <-r.Context().Done():
					}
				default:
					http.Error(w, "{}", http.StatusInternalServerError)
				}
			})
			d := appsCluster()
			e := d.engine()
			l := newPipeListener()
			serveOn(t, l, node)
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			e.Hosts().remotes = map[string]*daemon{"n2": remote}

			var log bytes.Buffer
			start := time.Now()
			ctx, cancel := context.WithTimeout(logctx.With(t.Context(), slog.New(slog.NewJSONHandler(&log, nil))), 3*time.Second)
			defer cancel()
			apps, err := e.Apps(ctx)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("Apps: %v", err)
			}
			if elapsed >= 2*time.Second {
				t.Fatalf("Apps took %v, want less than 2s (half of 3s caller deadline)", elapsed)
			}
			want := map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 unknown -", "web/T3": "api3 unknown -", "shop/k1": "agent none 0"}
			if got := appsReplicas(apps); !maps.Equal(got, want) {
				t.Fatalf("replicas %v, want %v", got, want)
			}
			if !strings.Contains(log.String(), "server unavailable for apps") {
				t.Fatalf("log = %s, want api2 unavailable", log.String())
			}
		})
	})

	t.Run("parallel ownership checks finish within budget where serial would time out", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var list strings.Builder
			list.WriteByte('[')
			for i := range 16 {
				if i > 0 {
					list.WriteByte(',')
				}
				list.WriteString(`{"Id":"f` + strconv.Itoa(i) + `","Image":"img","State":"running","Labels":{"com.docker.compose.project":"other` + strconv.Itoa(i) + `","com.docker.compose.service":"db"}}`)
			}
			list.WriteString(`,{"Id":"k2","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}}]`)
			listBody := list.String()
			node := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == nodeproto.HelloPath:
					fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol) //nolint:errcheck // The agent's decode determines the result.
				case r.URL.Path == "/v1.44/containers/json":
					io.WriteString(w, listBody) //nolint:errcheck // The agent's decode determines the result.
				case r.URL.Path == "/v1.44/containers/k2/json":
					select {
					case <-time.After(400 * time.Millisecond):
						io.WriteString(w, `{"Id":"k2","State":{}}`) //nolint:errcheck // The agent's decode determines the result.
					case <-r.Context().Done():
					}
				case strings.HasPrefix(r.URL.Path, "/v1.44/containers/"):
					select {
					case <-time.After(400 * time.Millisecond):
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusForbidden)
						io.WriteString(w, `{"fault":"scope"}`) //nolint:errcheck // The agent's decode determines the result.
					case <-r.Context().Done():
					}
				default:
					http.Error(w, "{}", http.StatusInternalServerError)
				}
			})
			d := appsCluster()
			e := d.engine()
			l := newPipeListener()
			serveOn(t, l, node)
			remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
			t.Cleanup(remote.http.CloseIdleConnections)
			e.Hosts().remotes = map[string]*daemon{"n2": remote}

			// 17 candidates * 400ms would take 6.8s serially (> 2s half-budget of 4s caller deadline),
			// but with inspectWorkers (8) in parallel it finishes in ~1.2s and returns shop/k2.
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			apps, err := e.Apps(ctx)
			if err != nil {
				t.Fatalf("Apps: %v", err)
			}
			got := appsReplicas(apps)
			if got["shop/k2"] != "api2 none 0" {
				t.Fatalf("shop/k2 = %q, want %q (all %v)", got["shop/k2"], "api2 none 0", got)
			}
		})
	})
}

func TestRemoteComposeAdoptionInvalidatesCachedScopeRefusal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  web:\n    image: nginx:latest\n"), 0600); err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		var (
			mu       sync.Mutex
			adopted  = map[string]bool{}
			inspHits = map[string]int{}
		)
		node := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.44/containers/json":
				io.WriteString(w, `[{"Id":"a1","Image":"img","State":"running","Labels":{"com.docker.compose.project":"adoptme","com.docker.compose.service":"web"}},`+ //nolint:errcheck // The agent's decode determines the result.
					`{"Id":"u1","Image":"img","State":"running","Labels":{"com.docker.compose.project":"upme","com.docker.compose.service":"web"}},`+
					`{"Id":"f9","Image":"img","State":"running","Labels":{"com.docker.compose.project":"foreign","com.docker.compose.service":"db"}}]`)
			case nodeproto.ComposePath:
				var req nodeproto.ComposeRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "{}", http.StatusBadRequest)
					return
				}
				if req.Command.Kind == "install" || req.Command.Kind == "up" {
					mu.Lock()
					adopted[req.Project] = true
					mu.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"exit":0}`) //nolint:errcheck // The agent's decode determines the result.
			case "/v1.44/containers/a1/json", "/v1.44/containers/u1/json", "/v1.44/containers/f9/json":
				id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1.44/containers/"), "/json")
				proj := map[string]string{"a1": "adoptme", "u1": "upme", "f9": "foreign"}[id]
				mu.Lock()
				inspHits[id]++
				ok := adopted[proj]
				mu.Unlock()
				if !ok {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					io.WriteString(w, `{"fault":"scope"}`) //nolint:errcheck // The agent's decode determines the result.
					return
				}
				io.WriteString(w, `{"Id":"`+id+`","State":{"Health":{"Status":"healthy"}}}`) //nolint:errcheck // The agent's decode determines the result.
			default:
				http.Error(w, "{}", http.StatusInternalServerError)
			}
		})
		l := newPipeListener()
		serveOn(t, l, node)
		remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
		t.Cleanup(remote.http.CloseIdleConnections)

		// 1. Before adoption, a1, u1, and f9 are all refused with 403 scope and cached.
		inv, err := remote.ReplicaInventory(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(inv.Compose) != 0 {
			t.Fatalf("before adoption: ReplicaInventory.Compose = %+v, want empty", inv.Compose)
		}
		if _, err := remote.ReplicaInventory(t.Context()); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		a1Before, u1Before, f9Before := inspHits["a1"], inspHits["u1"], inspHits["f9"]
		mu.Unlock()
		if a1Before != 1 || u1Before != 1 || f9Before != 1 {
			t.Fatalf("cached refusals before adoption: a1=%d u1=%d f9=%d, want 1/1/1", a1Before, u1Before, f9Before)
		}

		// 2. Adopt "adoptme" via ComposeInstall without recreating a1 (unchanged container ID).
		if _, _, err := remote.RunCompose(t.Context(), ComposeRun{Project: "adoptme", Dir: dir, Command: ComposeInstall{}}); err != nil {
			t.Fatalf("RunCompose install adoptme: %v", err)
		}

		// Next inventory MUST show a1 immediately, while u1 and f9 stay cached refused (zero new inspects).
		inv, err = remote.ReplicaInventory(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(inv.Compose) != 1 || inv.Compose[0].Ref.Name != "adoptme" {
			t.Fatalf("after adoptme install: ReplicaInventory.Compose = %+v, want [adoptme]", inv.Compose)
		}
		refs, err := remote.Containers(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(refs) != 1 || refs[0].ID != "a1" {
			t.Fatalf("after adoptme install: Containers = %+v, want [a1]", refs)
		}
		mu.Lock()
		a1After, u1After, f9After := inspHits["a1"], inspHits["u1"], inspHits["f9"]
		mu.Unlock()
		if a1After != 2 || u1After != 1 || f9After != 1 {
			t.Fatalf("inspects after adoptme install: a1=%d u1=%d f9=%d, want 2/1/1", a1After, u1After, f9After)
		}

		// 3. Deploy "upme" via ComposeUp without recreating u1 (unchanged container ID).
		if _, _, err := remote.RunCompose(t.Context(), ComposeRun{Project: "upme", Dir: dir, Command: ComposeUp{Mode: UpGuarded}}); err != nil {
			t.Fatalf("RunCompose up upme: %v", err)
		}
		inv, err = remote.ReplicaInventory(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(inv.Compose) != 2 {
			t.Fatalf("after upme up: ReplicaInventory.Compose = %+v, want [a1 u1]", inv.Compose)
		}
		mu.Lock()
		a1Final, u1Final, f9Final := inspHits["a1"], inspHits["u1"], inspHits["f9"]
		mu.Unlock()
		if a1Final != 2 || u1Final != 2 || f9Final != 1 {
			t.Fatalf("inspects after upme up: a1=%d u1=%d f9=%d, want 2/2/1", a1Final, u1Final, f9Final)
		}
	})
}
