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
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/logctx"
	"kedgr/internal/nodeproto"
)

// callerBudget is the agent's read budget for an apps request (agent readTimeout).
const callerBudget = 5 * time.Second

// api3Node is the node of api3: its hello, its containers (web's T3 and shop's db), and their inspects.
func api3Node() http.Handler {
	bodies := map[string]string{
		nodeproto.HelloPath: fmt.Sprintf(`{"protocol":%d,"node_id":"n3"}`, nodeproto.Protocol),
		"/v1.44/containers/json": `[{"Id":"c3","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","com.docker.swarm.task.id":"T3"}},` +
			`{"Id":"k3","Image":"img","State":"running","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","com.docker.compose.project":"shop","com.docker.compose.service":"db"}}]`,
		"/v1.44/containers/c3/json": `{"Id":"c3","RestartCount":2,"State":{"Health":{"Status":"healthy"}}}`,
		"/v1.44/containers/k3/json": `{"Id":"k3","State":{}}`,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.Error(w, "{}", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, body) //nolint:errcheck // The agent's decode determines the result.
	})
}

// Each registered server is looked up on its own. api2's hello waits until api3's hello has arrived and api3's waits
// until api2's has, so both answer only when the two hellos are in flight at once: api2 then refuses, and api3 gives its
// Compose replica and its details. Lookups that wait for each other run into Apps' own timeout instead, and api3's replicas
// come back without details. The test runs on the real clock, because synctest cannot advance its fake clock while a
// goroutine waits on a mutex; the minute's watchdog only ends a regression that would otherwise hang the package.
func TestAppsLooksServersUpAtOnce(t *testing.T) {
	d := appsCluster()
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		if body, ok := d.bodies[r.URL.Path]; ok {
			return response(200, body), nil
		}
		return response(404, `{}`), nil
	})
	hello2, hello3 := make(chan struct{}), make(chan struct{})
	var once2, once3, releaseOnce sync.Once
	released := make(chan struct{})
	release := func() { releaseOnce.Do(func() { close(released) }) }
	// meet marks this node's hello as arrived and waits for the other's, the request's end or the fixture's release.
	meet := func(r *http.Request, once *sync.Once, own, other chan struct{}) bool {
		once.Do(func() { close(own) })
		select {
		case <-other:
			return true
		case <-r.Context().Done():
		case <-released:
		}
		return false
	}
	l2, l3 := newPipeListener(), newPipeListener()
	serveOn(t, l2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nodeproto.HelloPath {
			meet(r, &once2, hello2, hello3)
		}
		http.Error(w, "{}", http.StatusInternalServerError)
	}))
	api3 := api3Node()
	serveOn(t, l3, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nodeproto.HelloPath && !meet(r, &once3, hello3, hello2) {
			return
		}
		api3.ServeHTTP(w, r)
	}))
	n2 := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l2.connect)
	n3 := newRemoteHost(Remote{NodeID: "n3", Token: []byte("token")}, l3.connect)
	t.Cleanup(n2.http.CloseIdleConnections)
	t.Cleanup(n3.http.CloseIdleConnections)
	e.Hosts().remotes = map[string]*daemon{"n2": n2, "n3": n3}
	type result struct {
		apps []api.App
		err  error
	}
	done := make(chan result, 1)
	go func() {
		apps, err := e.Apps(t.Context())
		done <- result{apps, err}
	}()
	// t.Context ends before cleanups run: the release frees the handlers, and Apps is joined before the servers close.
	t.Cleanup(func() {
		release()
		<-done
	})
	var got result
	select {
	case got = <-done:
		done <- got
	case <-time.After(time.Minute):
		t.Fatal("Apps did not return within a minute")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	want := map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 unknown -", "web/T3": "api3 healthy 2",
		"shop/k1": "agent none 0", "shop/k3": "api3 none 0"}
	if replicas := appsReplicas(got.apps); !maps.Equal(replicas, want) {
		t.Fatalf("replicas %v\nwant %v", replicas, want)
	}
}

// A registered server whose node accepts the hello and never answers uses up its share of the caller's budget. Apps
// reads the agent's own server and the cluster first, so the local apps still come back, and the stalled server degrades like any
// other failed server: no details for its replicas, its Compose replicas left out, one log line. Apps returns with time
// left in the caller's budget for the reads that follow it.
func TestAppsReadsLocallyFirstWhenAServerStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := appsCluster()
		// The daemon cannot answer a caller that has given up: an expired context fails every request.
		e := fakeEngine(func(r *http.Request) (*http.Response, error) {
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			if body, ok := d.bodies[r.URL.Path]; ok {
				return response(200, body), nil
			}
			return response(404, `{}`), nil
		})
		l := newPipeListener()
		serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		remote := newRemoteHost(Remote{NodeID: "n2", Token: []byte("token")}, l.connect)
		t.Cleanup(remote.http.CloseIdleConnections)
		e.Hosts().remotes = map[string]*daemon{"n2": remote}
		var log bytes.Buffer
		ctx, cancel := context.WithTimeout(logctx.With(t.Context(), slog.New(slog.NewJSONHandler(&log, nil))), callerBudget)
		defer cancel()
		started := time.Now()
		apps, err := e.Apps(ctx)
		if err != nil {
			t.Fatalf("Apps after %v: %v, want the local apps", time.Since(started), err)
		}
		want := map[string]string{"web/T1": "agent healthy 1", "web/T2": "api2 unknown -", "web/T3": "api3 unknown -", "shop/k1": "agent none 0"}
		if got := appsReplicas(apps); !maps.Equal(got, want) {
			t.Fatalf("replicas %v\nwant %v", got, want)
		}
		var record map[string]any
		if err := json.Unmarshal(log.Bytes(), &record); err != nil || record["msg"] != "server unavailable for apps" || record["server"] != "api2" {
			t.Fatalf("log %q, want one line naming api2", log.String())
		}
		if ctx.Err() != nil {
			t.Fatal("Apps used up the caller's whole budget")
		}
	})
}

// The history limit only decides whether a count shows "+", so an /info that stalls on it leaves the caller the time to
// read the containers.
func TestAppsReadsDetailsWhenTheHistoryLimitStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := appsCluster()
		d.bodies["/v1.44/tasks"] = `[{"ID":"T1","ServiceID":"web-id","NodeID":"n1","Slot":1,"DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}},` +
			`{"ID":"T0","ServiceID":"web-id","NodeID":"n1","Slot":1,"DesiredState":"shutdown","Status":{"State":"failed"}}]`
		stalled := false
		e := fakeEngine(func(r *http.Request) (*http.Response, error) {
			if stalled && r.URL.Path == "/v1.44/info" {
				<-r.Context().Done()
			}
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			if body, ok := d.bodies[r.URL.Path]; ok {
				return response(200, body), nil
			}
			return response(404, `{}`), nil
		})
		// The agent keeps its node's ID from the first /info that answered.
		if _, err := e.Hosts().RefreshAgentNode(t.Context()); err != nil {
			t.Fatal(err)
		}
		stalled = true
		ctx, cancel := context.WithTimeout(t.Context(), callerBudget)
		defer cancel()
		apps, err := e.Apps(ctx)
		if err != nil {
			t.Fatalf("Apps: %v, want the apps", err)
		}
		if ctx.Err() != nil {
			t.Fatal("Apps used up the caller's whole budget")
		}
		if got, want := appsReplicas(apps), map[string]string{"web/T1": "agent healthy 1", "shop/k1": "agent none 0"}; !maps.Equal(got, want) {
			t.Fatalf("replicas %v\nwant %v", got, want)
		}
		for _, a := range apps {
			if a.Ref.Name != "web" {
				continue
			}
			if n := a.Roles[0].Replicas[0].TaskRestarts; n == nil || n.String() != "1+" {
				t.Fatalf("task restarts %v, want 1+", n)
			}
		}
	})
}
