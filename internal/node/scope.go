package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"kedgr/internal/dockername"
	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
)

// maxCreateBody is the largest create body the node reads: it must read a create body whole to check it.
const maxCreateBody = 1 << 20

// composeProjectLabel is the label Compose puts on every object of a project.
const composeProjectLabel = "com.docker.compose.project"

// Why a scoped request is not forwarded. A *notFound is Docker's own 404, which the caller receives as Docker sent it.
var (
	errUnreachable = errors.New("docker cannot be read")
	errNotKedgrs   = errors.New("the object is not Kedgr's")
	errBody        = errors.New("the body is invalid or too large")
	// errInspect is an ownership inspect that Docker failed or answered with what the node cannot read. It shows nothing
	// about the object, so it is not errNotKedgrs: the caller must not take a failed read for an object that is not its own.
	errInspect = errors.New("docker failed the inspect")
)

// notFound is Docker's 404 for an inspected object.
type notFound struct {
	contentType string
	body        []byte
}

func (*notFound) Error() string { return "docker has no such object" }

// answerUnscoped answers a scoped request the node does not forward: Docker's 404 as Docker sent it, 502 with an empty
// body when Docker cannot be read, 502 docker when Docker failed an ownership inspect, 400 body for a create body it
// cannot read, and 403 scope for anything else.
func answerUnscoped(w http.ResponseWriter, r *http.Request, err error) {
	var missing *notFound
	switch {
	case errors.As(err, &missing):
		logAnswer(r, http.StatusNotFound)
		if missing.contentType != "" {
			w.Header().Set("Content-Type", missing.contentType)
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write(missing.body) //nolint:errcheck // the status is written; a client that stops reading loses only this answer
	case errors.Is(err, errUnreachable):
		logUnreachable(r)
		w.WriteHeader(http.StatusBadGateway)
	case errors.Is(err, errInspect):
		refuse(w, r, http.StatusBadGateway, nodeproto.FaultDocker)
	case errors.Is(err, errBody):
		refuse(w, r, http.StatusBadRequest, nodeproto.FaultBody)
	default:
		refuse(w, r, http.StatusForbidden, nodeproto.FaultScope)
	}
}

// scoped checks a matched request against its route's scope and answers the request to forward. A request naming a
// container, an exec or a volume is forwarded with that {id} replaced by the full ID Docker's inspect answered, so it acts
// on the object the node checked. A create body is read whole, checked, and forwarded as the same bytes.
func (n *node) scoped(r *http.Request, route nodeproto.Route, id string) (*http.Request, error) {
	switch route.Scope {
	case nodeproto.ScopeContainer, nodeproto.ScopeExec, nodeproto.ScopeVolume:
		full, err := n.owned(r.Context(), route.Scope, id)
		if err != nil {
			return nil, err
		}
		return withID(r, route, full), nil
	case nodeproto.ScopeCreateContainer, nodeproto.ScopeCreateVolume:
		return n.checkCreate(r, route.Scope)
	}
	return r, nil
}

// owned answers the full ID of the container, exec or volume id when it is Kedgr's. An exec is Kedgr's when its container
// is.
func (n *node) owned(ctx context.Context, s nodeproto.Scope, id string) (string, error) {
	switch s {
	case nodeproto.ScopeContainer:
		return n.ownedContainer(ctx, id)
	case nodeproto.ScopeExec:
		var exec struct {
			ID          string
			ContainerID string
		}
		if err := n.inspect(ctx, "/v1.44/exec/"+url.PathEscape(id)+"/json", &exec); err != nil {
			return "", err
		}
		if !dockername.Valid(exec.ID) || !dockername.Valid(exec.ContainerID) {
			return "", errNotKedgrs
		}
		if _, err := n.ownedContainer(ctx, exec.ContainerID); err != nil {
			return "", err
		}
		return exec.ID, nil
	case nodeproto.ScopeVolume:
		return n.ownedVolume(ctx, id)
	}
	return "", errNotKedgrs
}

func (n *node) ownedContainer(ctx context.Context, id string) (string, error) {
	var c struct {
		ID     string `json:"Id"`
		Config struct{ Labels map[string]string }
	}
	if err := n.inspect(ctx, "/v1.44/containers/"+url.PathEscape(id)+"/json", &c); err != nil {
		return "", err
	}
	if !dockername.Valid(c.ID) || !n.kedgrs(c.Config.Labels) {
		return "", errNotKedgrs
	}
	return c.ID, nil
}

// ownedVolume answers name when it is a local volume of exactly that name and Kedgr's. On a Swarm manager the inspect can
// answer a cluster volume, which a local volume can share a name with, so a cluster volume, or an answer that names any
// other volume, is not Kedgr's.
func (n *node) ownedVolume(ctx context.Context, name string) (string, error) {
	var v struct {
		Name          string
		Labels        map[string]string
		ClusterVolume json.RawMessage
	}
	if err := n.inspect(ctx, "/v1.44/volumes/"+url.PathEscape(name), &v); err != nil {
		return "", err
	}
	cluster := len(v.ClusterVolume) > 0 && string(v.ClusterVolume) != "null"
	if v.Name != name || cluster || !n.kedgrsVolume(v.Name, v.Labels) {
		return "", errNotKedgrs
	}
	return v.Name, nil
}

// kedgrsVolume reports whether a local volume is Kedgr's on this node: either kedgrs accepts its labels, or its
// Compose project recorded this exact volume name as retained when a removal deleted the project directory without
// --volumes.
func (n *node) kedgrsVolume(name string, labels map[string]string) bool {
	if n.kedgrs(labels) {
		return true
	}
	p := labels[composeProjectLabel]
	if !engine.ValidComposeProject(p) {
		return false
	}
	return retainedVolume(dirsOf(n.composeRoot, p).volumes, name)
}

// kedgrs reports whether an object with labels is Kedgr's on this node: it carries Kedgr's scope labels, or it belongs to
// a Compose project P that Compose would accept and whose entry under the Compose root is a committed directory, not a
// symlink and not a candidate an up has not finished (plan §2.8, 4d review r2 F4).
func (n *node) kedgrs(labels map[string]string) bool {
	if nodeproto.Kedgrs(labels) {
		return true
	}
	p := labels[composeProjectLabel]
	if !engine.ValidComposeProject(p) {
		return false
	}
	ok, err := committed(filepath.Join(n.composeRoot, p))
	return err == nil && ok
}

// inspect reads one object from Docker, in one round trip, into v. Docker's 404 is a *notFound; any other answer that is
// not 200 with exactly one JSON value is errInspect: it shows neither that the object is Kedgr's nor that it is not.
func (n *node) inspect(ctx context.Context, escapedPath string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+escapedPath, nil)
	if err != nil {
		return errNotKedgrs
	}
	resp, err := n.docker.RoundTrip(req)
	if err != nil {
		return errUnreachable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		if !decodeOne(resp.Body, v) {
			return errInspect
		}
		return nil
	case http.StatusNotFound:
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return errUnreachable
		}
		return &notFound{contentType: resp.Header.Get("Content-Type"), body: body}
	}
	return errInspect
}

// checkCreate reads a create body of at most maxCreateBody bytes and checks it. A container create carries Kedgr's scope
// labels, no binds and no volumes-from, and mounts only Kedgr's existing volumes and, at most once, this server's own
// kedgr read-only over the helper image's: an agent of another CPU architecture has no build that runs here. A volume
// create carries Kedgr's scope labels and no cluster volume spec, and a name it gives is absent or Kedgr's volume: Docker
// answers a create of an existing name with that volume, unchanged. Only the checked fields are decoded; the request it
// answers carries the same bytes.
//
// The node decodes the checked fields as Docker does. Docker decodes these bodies with encoding/json too, into
// container.CreateRequest (an embedded *Config holding Labels, and a *HostConfig) and volume.CreateOptions. So a repeated
// object merges into the same map or struct, a repeated value is replaced by the last one, the elements of a repeated list
// are decoded over those of the earlier one, and keys match field names without regard to case, in both. A null drops what
// an earlier map, list or pointer held and leaves a string, a bool or a struct as it was, so each field here is a pointer
// exactly where Docker's is.
func (n *node) checkCreate(r *http.Request, s nodeproto.Scope) (*http.Request, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCreateBody+1))
	if err != nil || len(body) > maxCreateBody {
		return nil, errBody
	}
	if s == nodeproto.ScopeCreateVolume {
		var v struct {
			Name   string
			Labels map[string]string
			// Docker makes a Swarm cluster volume when its *ClusterVolumeSpec decodes non-nil: any object, the empty one
			// included. A pointer here decodes the same way, so the node refuses exactly those creates.
			ClusterVolumeSpec *struct{}
		}
		if !decodeOne(bytes.NewReader(body), &v) {
			return nil, errBody
		}
		if !nodeproto.Kedgrs(v.Labels) || v.ClusterVolumeSpec != nil || (v.Name != "" && !dockername.Valid(v.Name)) {
			return nil, errNotKedgrs
		}
		if v.Name != "" {
			// An absent name is created; Kedgr's own volume is answered unchanged; any other volume is not the caller's.
			var missing *notFound
			if _, err := n.ownedVolume(r.Context(), v.Name); err != nil && !errors.As(err, &missing) {
				return nil, err
			}
		}
		return withBody(r, body), nil
	}
	var c struct {
		Labels     map[string]string
		HostConfig *struct {
			Binds       []string
			VolumesFrom []string
			Mounts      []struct {
				Type, Source, Target string
				ReadOnly             bool
				BindOptions          *struct{}
			}
		}
	}
	if !decodeOne(bytes.NewReader(body), &c) {
		return nil, errBody
	}
	if !nodeproto.Kedgrs(c.Labels) {
		return nil, errNotKedgrs
	}
	if c.HostConfig == nil {
		return withBody(r, body), nil
	}
	if len(c.HostConfig.Binds) > 0 || len(c.HostConfig.VolumesFrom) > 0 {
		return nil, errNotKedgrs
	}
	binary := false
	for _, m := range c.HostConfig.Mounts {
		if !binary && m.Type == "bind" && m.Source == nodeproto.InstalledBinary && m.Target == nodeproto.HelperBinary && m.ReadOnly && m.BindOptions == nil {
			binary = true
			continue
		}
		if m.Type != "volume" || !dockername.Valid(m.Source) {
			return nil, errNotKedgrs
		}
		if _, err := n.ownedVolume(r.Context(), m.Source); err != nil {
			if errors.Is(err, errUnreachable) || errors.Is(err, errInspect) {
				return nil, err
			}
			// An absent volume is not Kedgr's: Docker would create it without labels.
			return nil, errNotKedgrs
		}
	}
	return withBody(r, body), nil
}

// withBody is r carrying body, which the node has read whole.
func withBody(r *http.Request, body []byte) *http.Request {
	out := r.WithContext(r.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.TransferEncoding = nil
	return out
}

// idSegment is nodeproto's path segment for the object a route names.
const idSegment = "{id}"

// withID is r with its {id} segment replaced by full. A container, exec or volume route's other segments are literal and
// unescaped, and full is a valid Docker identifier, so the path needs no escaping; the query is unchanged.
func withID(r *http.Request, route nodeproto.Route, full string) *http.Request {
	segs := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	i := slices.Index(route.Path, idSegment)
	if route.Version != "" {
		i++
	}
	segs[i] = full
	u := *r.URL
	u.Path, u.RawPath = "/"+strings.Join(segs, "/"), ""
	out := r.WithContext(r.Context())
	out.URL = &u
	return out
}
