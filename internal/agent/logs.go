package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/logs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// limits are the stream limits of one hosted environment: how many followers of its logs and stats, and how many watchers of
// its operations, it serves at once. Each environment has its own, so a full one does not refuse the others.
type limits struct {
	followers, watchers chan struct{}
}

// maxStreams is how many streams of each kind one environment serves at once.
const maxStreams = 16

const ambiguousAppHint = "ambiguous app; use image:, swarm: or compose:"

func newLimits() *limits {
	return &limits{followers: make(chan struct{}, maxStreams), watchers: make(chan struct{}, maxStreams)}
}

func serveLogs(w http.ResponseWriter, r *http.Request, e *engine.Engine, name string, deployment *deploy.Controller, lim *limits) {
	q := r.URL.Query()
	tail := 100
	var err error
	if q.Get("tail") != "" {
		tail, err = strconv.Atoi(q.Get("tail"))
		if err != nil || tail < 0 || tail > logs.MaxTail {
			writeError(w, 400, "bad_request", "invalid tail")
			return
		}
	}
	var since time.Time
	if q.Get("since") != "" {
		since, err = parseSince(q.Get("since"), time.Now())
		if err != nil {
			writeError(w, 400, "bad_request", "invalid since")
			return
		}
	}
	var re *regexp.Regexp
	if q.Get("grep") != "" {
		re, err = regexp.Compile(q.Get("grep"))
		if err != nil {
			writeError(w, 400, "bad_request", "invalid grep expression")
			return
		}
	}
	if e == nil {
		writeError(w, 503, "docker_unavailable", "docker unavailable")
		return
	}
	// One Resolver serves the whole request: the inventory, the replica selection, the environment reads and the opens
	// share each server's lookup, so a registered server answers one hello.
	hosts := e.Hosts().Resolver()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	apps, err := appInventory(ctx, e, deployment, engine.Through(hosts))
	cancel()
	if err != nil {
		writeAPIError(w, dockerReadError(err))
		return
	}
	app, code := api.Select(apps, name)
	if code != 200 {
		if code == 409 {
			writeError(w, code, "conflict", ambiguousAppHint)
		} else {
			writeError(w, code, "not_found", "app not found")
		}
		return
	}
	ctx, cancel = context.WithTimeout(r.Context(), 5*time.Second)
	readable := func(server string) bool {
		_, err := hosts.Host(ctx, server)
		return err == nil
	}
	ids, status, message := logSources(app, q.Get("role"), q.Get("replica"), readable)
	cancel()
	if status != 200 {
		code := "not_found"
		if status == 400 {
			code = "bad_request"
		}
		writeError(w, status, code, message)
		return
	}
	if len(ids) > logs.MaxSources {
		writeError(w, 400, "bad_request", "too many sources")
		return
	}
	ctx, cancel = context.WithTimeout(r.Context(), 5*time.Second)
	src := routedSourceOf(hosts, app)
	secrets, err := managedLogSecrets(ctx, deployment, e.Cluster(), src, app, ids)
	cancel()
	if err != nil {
		writeError(w, 503, "logs_unavailable", "logs unavailable")
		return
	}
	matcher := newLogMatcher(secrets)
	opts := logs.Options{Tail: tail, Since: since}
	if q.Get("follow") != "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		rows, err := logs.Tail(ctx, src, ids, opts)
		if err != nil {
			writeAPIError(w, logReadError(err))
			return
		}
		rows = redactLogs(rows, matcher, re)
		if rows == nil {
			rows = []logs.Record{}
		}
		json.NewEncoder(w).Encode(rows) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}
	select {
	case lim.followers <- struct{}{}:
		defer func() { <-lim.followers }()
	default:
		writeError(w, 503, "too_many_followers", "too many followers")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, 500, "stream_unavailable", "stream unavailable")
		return
	}
	ctx, cancel = context.WithCancel(r.Context())
	defer cancel()
	type event struct {
		record logs.Record
		err    error
		done   bool
	}
	events := make(chan event)
	go func() {
		err := logs.Follow(ctx, src, ids, opts, func(record logs.Record) error {
			filtered := redactLogs([]logs.Record{record}, matcher, re)
			if len(filtered) == 0 {
				return nil
			}
			select {
			case events <- event{record: filtered[0]}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		select {
		case events <- event{err: err, done: true}:
		case <-ctx.Done():
		}
	}()
	started := false
	send := func(kind string, v any) bool {
		b, _ := json.Marshal(v) //nolint:errcheck // Events contain strings, booleans and RFC3339-parsed timestamps.
		if !started {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			started = true
		}
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, b); err != nil {
			return false
		}
		flusher.Flush()
		http.NewResponseController(w).SetWriteDeadline(time.Time{})
		return true
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if ev.done {
				if ev.err != nil {
					public := logReadError(ev.err)
					if !started {
						writeAPIError(w, public)
					} else {
						send("error", public)
					}
				} else {
					send("done", api.LogDone{Complete: true})
				}
				return
			}
			if !send("log", ev.record) {
				return
			}
		case <-ticker.C:
			if !started {
				w.Header().Set("Content-Type", "text/event-stream")
				started = true
			}
			http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
			http.NewResponseController(w).SetWriteDeadline(time.Time{})
		}
	}
}

// parseSince accepts an RFC3339 timestamp or a positive Go duration, which is
// subtracted from now.
func parseSince(value string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return time.Time{}, fmt.Errorf("invalid since")
	}
	return now.Add(-d), nil
}

// minReplicaPrefix is the shortest prefix that names a replica. The 12 characters that docker ps and a container's host name
// show are well past it; a shorter prefix matches only a whole id.
const minReplicaPrefix = 6

// replicaNamed reports whether want names this replica: its task id or its container id, whole. With prefixes set it also
// names the replica by a prefix of at least minReplicaPrefix characters.
func replicaNamed(want, taskID, containerID string, prefixes bool) bool {
	if want == taskID || want == containerID {
		return true
	}
	if !prefixes || len(want) < minReplicaPrefix {
		return false
	}
	return strings.HasPrefix(taskID, want) || strings.HasPrefix(containerID, want)
}

// unreadableReplica is the answer for a replica filter whose replica runs on no server the agent has a host for, or on no
// known server.
const unreadableReplica = "replica is on a server this agent cannot read"

// missingReplica is the answer for a replica filter whose replica is on a readable server that has no container for it: the
// container is not created yet, or its host answered 404 to the inspection.
const missingReplica = "replica container not found on its server"

// logSources returns the containers the agent can read for the role and replica filters: each replica's container on its
// server, when readable says the agent has a host for that server. No server has the empty name, so readable("") is false.
// A replica with no server, on a server that is not readable, or not inspected on its server, still counts as found but
// is not a log source; a replica filter that names only such a replica is refused, since an empty read would claim there
// was nothing to read. A replica filter that names more than one replica of the app (on any server) is refused: it could
// be any of them. A whole id names its replica even when it is also a prefix of another's, so prefixes count only when no
// replica has that whole id.
func logSources(app api.App, wantRole, wantReplica string, readable func(server string) bool) (ids []logs.Identity, status int, message string) {
	wholeID := false
	for _, role := range app.Roles {
		if wantRole != "" && wantRole != role.Name {
			continue
		}
		for _, rep := range role.Replicas {
			wholeID = wholeID || (wantReplica != "" && replicaNamed(wantReplica, rep.TaskID, rep.ContainerID, false))
		}
	}
	roleFound := wantRole == ""
	matched := 0
	unreadable, missing := false, false
	for _, role := range app.Roles {
		if wantRole != "" && wantRole != role.Name {
			continue
		}
		roleFound = true
		for _, rep := range role.Replicas {
			identity := rep.ContainerID
			if rep.TaskID != "" {
				identity = rep.TaskID
			}
			if wantReplica != "" && !replicaNamed(wantReplica, rep.TaskID, rep.ContainerID, !wholeID) {
				continue
			}
			matched++
			// A task Swarm has not placed has no server, so it is unreadable before it is a task without a container.
			if !readable(rep.Server) {
				unreadable = unreadable || wantReplica != ""
				continue
			}
			if rep.ContainerID == "" || rep.RestartCount == nil {
				missing = missing || wantReplica != ""
				continue
			}
			ids = append(ids, logs.Identity{Role: role.Name, Replica: identity, ContainerID: rep.ContainerID})
		}
	}
	if !roleFound || (wantReplica != "" && matched == 0) {
		return nil, 404, "role or replica not found"
	}
	if wantReplica != "" && matched > 1 {
		return nil, 400, fmt.Sprintf("replica %q matches several replicas; give more characters", wantReplica)
	}
	if unreadable && len(ids) == 0 {
		return nil, 404, unreadableReplica
	}
	if missing && len(ids) == 0 {
		return nil, 404, missingReplica
	}
	return ids, 200, ""
}

// routedSource reads each container's logs and environment through the host of the server that runs it.
type routedSource struct {
	hosts  *engine.Resolver
	server map[string]string // container ID to the name of its server
}

// routedSourceOf maps the containers of the app's replicas to their servers.
func routedSourceOf(hosts *engine.Resolver, app api.App) routedSource {
	s := routedSource{hosts: hosts, server: map[string]string{}}
	for _, role := range app.Roles {
		for _, rep := range role.Replicas {
			if rep.ContainerID != "" {
				s.server[rep.ContainerID] = rep.Server
			}
		}
	}
	return s
}

func (s routedSource) host(ctx context.Context, id string) (engine.Host, error) {
	server, ok := s.server[id]
	if !ok {
		return nil, fmt.Errorf("container %s has no server", id)
	}
	return s.hosts.Host(ctx, server)
}

func (s routedSource) Open(ctx context.Context, id string, opts logs.OpenOptions) (io.ReadCloser, bool, error) {
	h, err := s.host(ctx, id)
	if err != nil {
		return nil, false, err
	}
	return h.Open(ctx, id, opts)
}

func (s routedSource) ContainerEnv(ctx context.Context, id string) ([]string, error) {
	h, err := s.host(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.ContainerEnv(ctx, id)
}

func logReadError(err error) *api.Error {
	if errors.Is(err, context.DeadlineExceeded) {
		return api.NewError(http.StatusServiceUnavailable, api.CodeDockerDeadline, "docker deadline", err)
	}
	return api.NewError(http.StatusServiceUnavailable, api.CodeLogsUnavailable, "logs unavailable", err)
}
