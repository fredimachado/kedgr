package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/dockername"
	"kedgr/internal/registrycheck"
	"kedgr/internal/strictjson"
)

const maxDockerResponse = 8 << 20
const maxCommandOutput = 1 << 20

// ErrServiceVersionConflict means Swarm refused an update whose version is no longer the service's. The update can still
// have been written: Docker may have sent it twice, and Swarm refused only the second one.
var ErrServiceVersionConflict = errors.New("service update out of sequence")

// ErrServiceStatusUnavailable means Docker did not return an unambiguous ServiceStatus for a global service.
var ErrServiceStatusUnavailable = errors.New("service status unavailable")

type RegistryAuth struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	ServerAddress string `json:"serveraddress,omitempty"`
}
type UpdateStatus struct{ State, Message string }
type ServiceStatus struct {
	RunningTasks   uint64
	DesiredTasks   uint64
	CompletedTasks uint64
}
type ServiceSnapshot struct {
	ID                 string
	Version            uint64
	Spec, PreviousSpec json.RawMessage
	UpdateStatus       UpdateStatus
	ServiceStatus      *ServiceStatus
}
type ServiceTask struct {
	ID, ServiceID, NodeID, ContainerID, State, DesiredState, Image string
	Slot, Version, SpecVersion                                     uint64
	Labels                                                         map[string]string
	Spec                                                           json.RawMessage `json:"-"`
	// Timestamp is when the task last changed state: Docker's status timestamp, or its last update when that is missing.
	Timestamp time.Time
	// RunningSince is the status timestamp of a running task. UpdatedAt cannot establish when it started.
	RunningSince time.Time
	// Err and Message are Docker's task status error and message, such as "task: non-zero exit (1)". ExitCode is the
	// container's exit code when Docker reports one.
	Err, Message string
	ExitCode     *int
}
type Network struct {
	ID, Name, Driver, Scope string
	Attachable              bool
	Options                 map[string]string // driver options Docker reports
}

// Encryption is what a swarm overlay's driver options prove.
type Encryption int

const (
	EncryptionUnknown Encryption = iota // the options prove neither
	Encrypted                           // the key "encrypted" is present
	NotEncrypted                        // "com.docker.network.driver.overlay.vxlanid_list" is present and "encrypted" is not
)

// OverlayEncryption classifies a swarm overlay from the driver options Docker reports. NotEncrypted needs the
// vxlanid_list key as positive evidence; an options object that proves neither is EncryptionUnknown.
func OverlayEncryption(options map[string]string) Encryption {
	if _, ok := options["encrypted"]; ok {
		return Encrypted
	}
	if _, ok := options["com.docker.network.driver.overlay.vxlanid_list"]; ok {
		return NotEncrypted
	}
	return EncryptionUnknown
}

type Image struct {
	ID          string
	RepoDigests []string
	Healthcheck json.RawMessage
}
type ContainerSnapshot struct {
	ID, ImageID, State, StartedAt, Health string
	Labels                                map[string]string
	Running                               bool
	ExitCode, RestartCount                *int
	FinishedAt                            *time.Time
}
type ExecResult struct {
	Output   []byte
	ExitCode int
}
type InventoryImage struct {
	ID                    string
	RepoTags, RepoDigests []string
}
type InventoryContainer struct {
	ID, Image, ImageID, State string
	Names                     []string
	Labels                    map[string]string
}

// HelperRepo is the repository of the images Kedgr imports from its own binary for its helper containers.
const HelperRepo = "kedgr-helper"

type InventoryService struct {
	ID                 string
	Spec, PreviousSpec json.RawMessage
}

// ValidName reports whether s is a Docker identifier the engine accepts for a container.
func ValidName(s string) bool { return dockername.Valid(s) }

func pathID(id string) (string, error) {
	if !dockername.Valid(id) {
		return "", fmt.Errorf("invalid Docker identifier")
	}
	return url.PathEscape(id), nil
}
func authHeader(auth *RegistryAuth) (string, error) {
	if auth == nil {
		return "", nil
	}
	b, e := json.Marshal(auth)
	if e != nil {
		return "", e
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// dockerAPI is the API version of every request but the image content inspect, which needs 1.48 for manifest data.
const dockerAPI = "v1.44"

// ErrTransport means the Docker request failed before an HTTP response arrived.
var ErrTransport = errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.

// ErrUnansweredDeadline means the Docker HTTP client's own deadline passed before any response headers arrived.
// It is kept distinct from ErrTransport so remote inspect retries (Compose readiness, server drain health) do not
// abort as unreachable-server faults, while prune inventory still classifies it as Docker unavailable.
var ErrUnansweredDeadline = errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.

// RequestError preserves the cause and the time available to the request when it started.
type RequestError struct {
	cause              error
	deadline           time.Duration
	message            string
	unansweredDeadline bool
}

func (e *RequestError) Error() string {
	if e.message != "" {
		return e.message
	}
	return e.cause.Error()
}

func (e *RequestError) Unwrap() []error {
	if e.unansweredDeadline {
		return []error{e.cause, ErrUnansweredDeadline}
	}
	return []error{e.cause}
}

func (e *RequestError) RequestDeadline() time.Duration { return e.deadline }

// A nonempty requestDeadline requires a context deadline and supplies the refusal when it is missing.
type requestDeadline string

const (
	clientDeadline          requestDeadline = ""
	streamDeadline          requestDeadline = "Docker stream requires a deadline"
	answerDeadline          requestDeadline = "Docker exec requires a deadline" // ctx ends the wait for the answer, not its body
	serviceMutationDeadline requestDeadline = "Docker service mutation requires a deadline"
	registryDeadline        requestDeadline = "Docker registry request requires a deadline"
	volumeMutationDeadline  requestDeadline = "Docker volume removal requires a deadline"
)

func (e *client) request(ctx context.Context, method, path string, body []byte, auth *RegistryAuth, limit requestDeadline) (*http.Response, error) {
	resp, _, err := e.requestAt(ctx, dockerAPI, method, path, body, auth, limit)
	return resp, err
}

func (e *client) requestAt(ctx context.Context, version, method, path string, body []byte, auth *RegistryAuth, limit requestDeadline) (*http.Response, time.Duration, error) {
	resp, deadline, err := e.sendRequest(ctx, version, method, path, body, auth, limit)
	if err != nil {
		return nil, deadline, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, deadline, &RequestError{cause: e.statusError(resp), deadline: deadline}
	}
	return resp, deadline, nil
}

func (e *client) sendRequest(ctx context.Context, version, method, path string, body []byte, auth *RegistryAuth, limit requestDeadline) (*http.Response, time.Duration, error) {
	resp, deadline, sent, err := e.send(ctx, version, method, path, body, auth, limit)
	switch {
	case err != nil:
		return nil, deadline, err
	case sent != nil:
		return nil, deadline, unanswered(ctx, sent, deadline)
	}
	return resp, deadline, nil
}

// unanswered is the error of a request sent that got no response head, from net/http's error sent: the context's error,
// or ErrTransport, the text of a client deadline too.
func unanswered(ctx context.Context, sent error, deadline time.Duration) error {
	switch {
	case ctx.Err() != nil:
		return &RequestError{cause: ctx.Err(), deadline: deadline}
	case errors.Is(sent, context.DeadlineExceeded):
		return &RequestError{cause: context.DeadlineExceeded, deadline: deadline, message: ErrTransport.Error(), unansweredDeadline: true}
	}
	return &RequestError{cause: ErrTransport, deadline: deadline}
}

// send sends a request and returns Docker's response, the time available to it, and either net/http's own error for a
// request that got no response head, sent, or err for a request it could not send.
func (e *client) send(ctx context.Context, version, method, path string, body []byte, auth *RegistryAuth, limit requestDeadline) (resp *http.Response, deadline time.Duration, sent, err error) {
	reqCtx := ctx
	if limit == answerDeadline {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, cancel)
		if ctx.Err() != nil {
			cancel() // AfterFunc cancels in a goroutine of its own, which the request can overtake.
		}
		defer func() {
			// ctx still ends the reading of a refusal.
			if resp != nil && resp.StatusCode < 300 {
				stop()
			}
		}()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, "http://docker/"+version+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, nil, fmt.Errorf("invalid Docker request")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	h, err := authHeader(auth)
	if err != nil {
		return nil, 0, nil, err
	}
	if h != "" {
		req.Header.Set("X-Registry-Auth", h)
	}
	client := e.http
	cutoff, bounded := ctx.Deadline()
	if limit != clientDeadline {
		if !bounded {
			return nil, 0, nil, errors.New(string(limit))
		}
		client = e.untimed()
	}
	deadline = client.Timeout
	if bounded {
		remaining := max(0, time.Until(cutoff))
		if deadline == 0 || remaining < deadline {
			deadline = remaining
		}
	}
	resp, sent = doDocker(client, req)
	return resp, deadline, sent, nil
}
func (e *client) jsonRequest(ctx context.Context, method, path string, body []byte, auth *RegistryAuth, out any) error {
	return e.jsonRequestAt(ctx, dockerAPI, method, path, body, auth, out, clientDeadline)
}

func (e *client) jsonRequestAt(ctx context.Context, version, method, path string, body []byte, auth *RegistryAuth, out any, limit requestDeadline) error {
	resp, deadline, err := e.requestAt(ctx, version, method, path, body, auth, limit)
	if err != nil {
		return err
	}
	return readDockerJSON(resp, deadline, out)
}

func readDockerJSON(resp *http.Response, deadline time.Duration, out any) error {
	defer resp.Body.Close()
	if out == nil {
		_, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxDockerResponse))
		if err != nil {
			return &RequestError{cause: err, deadline: deadline}
		}
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDockerResponse+1))
	if err != nil {
		return &RequestError{cause: err, deadline: deadline, message: "Docker response read failed"}
	}
	if len(b) > maxDockerResponse {
		return fmt.Errorf("Docker response too large") //nolint:staticcheck // Docker is a proper name.
	}
	if err = decodeAnswer(b, out); err != nil {
		return fmt.Errorf("invalid Docker response")
	}
	return nil
}
func (e *manager) InspectService(ctx context.Context, id string) (ServiceSnapshot, error) {
	p, err := pathID(id)
	if err != nil {
		return ServiceSnapshot{}, err
	}
	var x struct {
		ID                 string
		Version            struct{ Index uint64 }
		Spec, PreviousSpec json.RawMessage
		UpdateStatus       UpdateStatus
		ServiceStatus      *ServiceStatus
	}
	if err = e.jsonRequest(ctx, "GET", "/services/"+p, nil, nil, &x); err != nil {
		return ServiceSnapshot{}, err
	}
	if x.ServiceStatus == nil && isGlobalServiceSpec(x.Spec) {
		// Docker's GET /services/{id} omits ServiceStatus; GET /services?status=true populates DesiredTasks from Swarm's
		// own scheduler, honouring every constraint Swarm supports.
		status, err := e.serviceStatus(ctx, x.ID)
		if err != nil {
			return ServiceSnapshot{}, err
		}
		x.ServiceStatus = status
	}
	return ServiceSnapshot{ID: x.ID, Version: x.Version.Index, Spec: x.Spec, PreviousSpec: x.PreviousSpec, UpdateStatus: x.UpdateStatus, ServiceStatus: x.ServiceStatus}, nil
}

func isGlobalServiceSpec(spec json.RawMessage) bool {
	var m struct {
		Mode struct {
			Global     *struct{}
			Replicated *struct{}
		}
	}
	return json.Unmarshal(spec, &m) == nil && m.Mode.Global != nil && m.Mode.Replicated == nil
}

func (e *manager) serviceStatus(ctx context.Context, id string) (*ServiceStatus, error) {
	filters, err := json.Marshal(map[string][]string{"id": {id}})
	if err != nil {
		return nil, err
	}
	var list []struct {
		ID            string
		ServiceStatus *ServiceStatus
	}
	if err := e.jsonRequest(ctx, "GET", "/services?status=true&filters="+url.QueryEscape(string(filters)), nil, nil, &list); err != nil {
		return nil, err
	}
	if len(list) != 1 || list[0].ID != id {
		return nil, ErrServiceStatusUnavailable
	}
	return list[0].ServiceStatus, nil
}
func validSpec(s json.RawMessage) bool {
	return len(s) > 0 && len(s) <= maxDockerResponse && json.Valid(s) && s[0] == '{'
}
func (e *manager) CreateService(ctx context.Context, spec json.RawMessage, auth *RegistryAuth) (string, error) {
	if !validSpec(spec) {
		return "", fmt.Errorf("invalid service spec")
	}
	var x struct{ ID string }
	err := e.jsonRequestAt(ctx, dockerAPI, "POST", "/services/create", spec, auth, &x, serviceMutationDeadline)
	return x.ID, err
}
func (e *manager) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *RegistryAuth) error {
	p, err := pathID(id)
	if err != nil {
		return err
	}
	if !validSpec(spec) {
		return fmt.Errorf("invalid service spec")
	}
	resp, deadline, err := e.sendRequest(ctx, dockerAPI, "POST", "/services/"+p+"/update?version="+strconv.FormatUint(version, 10), spec, auth, serviceMutationDeadline)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return updateAnswer(resp, deadline, ErrServiceVersionConflict)
}

// updateAnswer reads the answer to a Swarm object update. Swarm's refusal of a version that is no longer the object's is
// conflict; any other refusal keeps its status.
func updateAnswer(resp *http.Response, deadline time.Duration, conflict error) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &StatusError{Code: resp.StatusCode}
		// Docker 28.5.2 exposes this Swarm refusal as a generic HTTP 500 with only a message.
		if resp.StatusCode == http.StatusInternalServerError {
			const limit = 4096
			var body struct {
				Message string `json:"message"`
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
			if err == nil && len(data) <= limit && strictjson.Unmarshal(data, &body) == nil &&
				body.Message == "rpc error: code = Unknown desc = update out of sequence" {
				return &RequestError{cause: errors.Join(conflict, status), deadline: deadline, message: conflict.Error()}
			}
		}
		return &RequestError{cause: status, deadline: deadline}
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxDockerResponse)); err != nil {
		return &RequestError{cause: err, deadline: deadline}
	}
	return nil
}
func (e *manager) DeleteService(ctx context.Context, id string) error {
	p, err := pathID(id)
	if err != nil {
		return err
	}
	return e.jsonRequestAt(ctx, dockerAPI, "DELETE", "/services/"+p, nil, nil, nil, serviceMutationDeadline)
}
func (e *manager) InspectNetwork(ctx context.Context, name string) (Network, error) {
	return e.inspectNetwork(ctx, name)
}

// LocalNetwork inspects the network name as this server's daemon knows it: a bridge network Compose made here, which the
// Swarm manager does not list, or an overlay once a task on this server joined it. It sends the same request as the
// Cluster's InspectNetwork, under its own name so the Cluster and Host guards stay meaningful (4d, S35-8).
func (e *daemon) LocalNetwork(ctx context.Context, name string) (Network, error) {
	return e.inspectNetwork(ctx, name)
}

// inspectNetwork is GET /networks/{name}; an answer that names another network is refused.
func (e *client) inspectNetwork(ctx context.Context, name string) (Network, error) {
	p, err := pathID(name)
	if err != nil {
		return Network{}, err
	}
	var n Network
	err = e.jsonRequest(ctx, "GET", "/networks/"+p, nil, nil, &n)
	if err == nil && n.Name != name {
		return Network{}, fmt.Errorf("network name does not match requested name")
	}
	return n, err
}
func refPath(ref string) (string, error) {
	if ref == "" || len(ref) > 512 || strings.ContainsAny(ref, "?#\x00\r\n") {
		return "", fmt.Errorf("invalid image reference")
	}
	return url.PathEscape(ref), nil
}
func (e *daemon) ResolveImage(ctx context.Context, ref string, auth *RegistryAuth) (string, error) {
	p, err := refPath(ref)
	if err != nil {
		return "", err
	}
	var x struct{ Descriptor struct{ Digest string } }
	resp, deadline, err := e.sendRequest(ctx, dockerAPI, "GET", "/distribution/"+p+"/json", nil, auth, registryDeadline)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return "", &RequestError{cause: distributionFailure(resp), deadline: deadline}
	}
	if err = readDockerJSON(resp, deadline, &x); err != nil {
		return "", err
	}
	if x.Descriptor.Digest == "" {
		return "", fmt.Errorf("Docker returned no digest") //nolint:staticcheck // Docker is a proper name.
	}
	return x.Descriptor.Digest, nil
}

func distributionFailure(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return registrycheck.ErrDenied
	case http.StatusNotFound:
		return registrycheck.ErrNotFound
	case http.StatusInternalServerError:
		// Distribution inspect flattens registry errors into Docker's JSON message on HTTP 500.
		// Match protocol phrases only here; never return or wrap the untrusted message.
		const maxRegistryFailure = 8 << 10
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryFailure+1))
		var answer struct{ Message string }
		if err == nil && len(b) <= maxRegistryFailure && json.Unmarshal(b, &answer) == nil {
			message := answer.Message
			switch {
			case strings.Contains(message, "unauthorized: authentication required"),
				strings.Contains(message, "unauthorized: incorrect username or password"),
				strings.Contains(message, "denied: requested access to the resource is denied"),
				message == "no basic auth credentials",
				(strings.HasPrefix(message, `Get "`) || strings.HasPrefix(message, `Head "`)) && strings.HasSuffix(message, `": no basic auth credentials`):
				return registrycheck.ErrDenied
			case message == "manifest unknown", strings.Contains(message, "manifest unknown:"):
				return registrycheck.ErrNotFound
			}
		}
	}
	return &StatusError{Code: resp.StatusCode}
}
func (e *daemon) PullImage(ctx context.Context, ref string, auth *RegistryAuth) error {
	if _, err := refPath(ref); err != nil {
		return err
	}
	q := url.Values{"fromImage": {ref}}
	resp, err := e.request(ctx, "POST", "/images/create?"+q.Encode(), nil, auth, streamDeadline)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limited := &io.LimitedReader{R: resp.Body, N: maxDockerResponse + 1}
	d := json.NewDecoder(limited)
	for {
		var x struct {
			Error       string
			ErrorDetail struct{ Message string }
		}
		err = d.Decode(&x)
		if err == io.EOF && limited.N > 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid Docker pull response")
		}
		if x.Error != "" || x.ErrorDetail.Message != "" {
			return fmt.Errorf("Docker image pull failed") //nolint:staticcheck // Docker is a proper name.
		}
	}
}
func (e *daemon) InspectImage(ctx context.Context, ref string) (Image, error) {
	p, err := refPath(ref)
	if err != nil {
		return Image{}, err
	}
	var x struct {
		ID          string
		RepoDigests []string
		Config      *struct {
			Healthcheck json.RawMessage
		}
	}
	err = e.jsonRequest(ctx, "GET", "/images/"+p+"/json", nil, nil, &x)
	image := Image{ID: x.ID, RepoDigests: x.RepoDigests}
	if x.Config != nil {
		image.Healthcheck = x.Config.Healthcheck
	}
	return image, err
}

// TagImage tags the local image source as repo:tag on the agent's own Docker daemon.
func (e localDaemon) TagImage(ctx context.Context, source, repo, tag string) error {
	p, err := refPath(source)
	if err != nil {
		return err
	}
	if repo == "" || tag == "" {
		return fmt.Errorf("image repository and tag required")
	}
	if _, err := refPath(repo + ":" + tag); err != nil {
		return err
	}
	q := url.Values{"repo": {repo}, "tag": {tag}}
	return e.jsonRequest(ctx, "POST", "/images/"+p+"/tag?"+q.Encode(), nil, nil, nil)
}

// listResponse requests a list that can prove absence and accepts only HTTP 200. Any other 2xx, such as 206, does not
// promise the whole list, so an empty one would not prove that nothing exists.
func (e *client) listResponse(ctx context.Context, path string, limit requestDeadline) (*http.Response, time.Duration, error) {
	resp, deadline, err := e.requestAt(ctx, dockerAPI, "GET", path, nil, nil, limit)
	if err != nil {
		return nil, deadline, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close() //nolint:errcheck // The HTTP status determines the refusal.
		return nil, deadline, &RequestError{cause: &StatusError{Code: resp.StatusCode}, deadline: deadline}
	}
	return resp, deadline, nil
}

// ServiceTasks reads only the live service's tasks, so retained tasks elsewhere cannot exhaust the response limit.
func (e *manager) ServiceTasks(ctx context.Context, serviceID string) ([]ServiceTask, error) {
	if _, err := pathID(serviceID); err != nil {
		return nil, err
	}
	filter, _ := json.Marshal(map[string][]string{"service": {serviceID}}) //nolint:errcheck // The service filter contains only string slices, which always marshal.
	resp, deadline, err := e.listResponse(ctx, "/tasks?filters="+url.QueryEscape(string(filter)), clientDeadline)
	if err != nil {
		return nil, err
	}
	var all []dockerTask
	if err := readDockerJSON(resp, deadline, &all); err != nil {
		return nil, err
	}
	var out []ServiceTask
	for _, task := range all {
		t, keep, err := task.forService(serviceID)
		if err != nil {
			return nil, err
		}
		if keep {
			out = append(out, t)
		}
	}
	return out, nil
}

// RemovedServiceTasks streams the manager inventory without resolving a deleted service through a Docker filter.
// Only exact service-ID matches are retained. Absence is established only by a complete array followed by EOF.
func (e *manager) RemovedServiceTasks(ctx context.Context, serviceID string) ([]ServiceTask, error) {
	if _, err := pathID(serviceID); err != nil {
		return nil, err
	}
	resp, _, err := e.listResponse(ctx, "/tasks", streamDeadline)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	start, err := dec.Token()
	if err != nil || start != json.Delim('[') {
		return nil, errors.New("invalid Docker response")
	}
	var out []ServiceTask
	for dec.More() {
		var task dockerTask
		if err := dec.Decode(&task); err != nil {
			return nil, errors.New("invalid Docker response")
		}
		t, keep, err := task.forService(serviceID)
		if err != nil {
			return nil, err
		}
		if keep {
			out = append(out, t)
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim(']') {
		return nil, errors.New("invalid Docker response")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid Docker response")
	}
	return out, nil
}

type dockerTask struct {
	ID, ServiceID, NodeID, DesiredState string
	Slot                                uint64
	UpdatedAt                           time.Time
	Version                             struct{ Index uint64 }
	SpecVersion                         struct{ Index uint64 }
	Spec                                json.RawMessage
	Status                              struct {
		State, Err, Message string
		Timestamp           time.Time
		ContainerStatus     struct {
			ContainerID string
			ExitCode    *int
		}
	}
}

func (t dockerTask) forService(serviceID string) (ServiceTask, bool, error) {
	if _, err := pathID(t.ServiceID); err != nil {
		return ServiceTask{}, false, errors.New("invalid Docker response")
	}
	if t.ServiceID != serviceID {
		return ServiceTask{}, false, nil
	}
	var spec struct {
		ContainerSpec struct {
			Labels map[string]string
			Image  string
		}
	}
	if len(t.Spec) > 0 && json.Unmarshal(t.Spec, &spec) != nil {
		return ServiceTask{}, false, errors.New("invalid Docker response")
	}
	at := t.Status.Timestamp
	if at.IsZero() {
		at = t.UpdatedAt
	}
	var runningSince time.Time
	if t.Status.State == "running" {
		runningSince = t.Status.Timestamp
	}
	return ServiceTask{ID: t.ID, ServiceID: t.ServiceID, NodeID: t.NodeID, ContainerID: t.Status.ContainerStatus.ContainerID, State: t.Status.State, DesiredState: t.DesiredState, Slot: t.Slot, Version: t.Version.Index, SpecVersion: t.SpecVersion.Index, Labels: spec.ContainerSpec.Labels, Image: spec.ContainerSpec.Image, Spec: t.Spec, Timestamp: at, RunningSince: runningSince, Err: t.Status.Err, Message: t.Status.Message, ExitCode: t.Status.ContainerStatus.ExitCode}, true, nil
}

// FailedTasksSince counts the tasks that failed at or after since: tasks Swarm marked failed or rejected. Swarm marks a
// container that exits on its own as failed. A task that was shut down, such as the old tasks of a rolling update, is not
// a failure whatever its exit code. Tasks without a timestamp are not counted.
func FailedTasksSince(tasks []ServiceTask, since time.Time) int {
	n := 0
	for _, t := range tasks {
		if t.Timestamp.IsZero() || t.Timestamp.Before(since) {
			continue
		}
		if t.State == "failed" || t.State == "rejected" {
			n++
		}
	}
	return n
}
func (e *daemon) InspectContainer(ctx context.Context, id string) (ContainerSnapshot, error) {
	p, err := pathID(id)
	if err != nil {
		return ContainerSnapshot{}, err
	}
	var x struct {
		ID, Image    string
		RestartCount *int
		Config       struct{ Labels map[string]string }
		State        struct {
			Status, StartedAt string
			Running           bool
			ExitCode          *int
			FinishedAt        *time.Time
			Health            *struct{ Status string }
		}
	}
	if err = e.jsonRequest(ctx, "GET", "/containers/"+p+"/json", nil, nil, &x); err != nil {
		return ContainerSnapshot{}, err
	}
	health := ""
	if x.State.Health != nil {
		health = x.State.Health.Status
	} else if x.State.Running {
		health = "none"
	}
	return ContainerSnapshot{
		ID: x.ID, ImageID: x.Image, Labels: x.Config.Labels, State: x.State.Status, Running: x.State.Running,
		StartedAt: x.State.StartedAt, FinishedAt: x.State.FinishedAt, ExitCode: x.State.ExitCode, RestartCount: x.RestartCount, Health: health,
	}, nil
}
func (e *daemon) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	p, err := pathID(id)
	if err != nil {
		return "", err
	}
	var x struct {
		State struct {
			Running bool
			Health  *struct{ Status string }
		}
	}
	if err = e.jsonRequest(ctx, "GET", "/containers/"+p+"/json", nil, nil, &x); err != nil {
		return "", err
	}
	if x.State.Health == nil {
		return "none", nil
	}
	if !x.State.Running {
		return "", nil
	}
	return x.State.Health.Status, nil
}

// HealthProbe is one result of a container's health check.
type HealthProbe = api.HealthProbe

// ContainerDiagnosis is what Docker knows about why a container is not running or not healthy.
type ContainerDiagnosis struct {
	State     string
	Running   bool
	ExitCode  int
	OOMKilled bool
	Error     string
	Health    string // empty when the container has no health check
	HealthLog []HealthProbe
}

const (
	maxHealthProbes      = 5
	maxHealthProbeOutput = 1 << 10
)

// DiagnoseContainer reads a container's state, exit code, out-of-memory flag, error and the last results of its health check.
func (e *daemon) DiagnoseContainer(ctx context.Context, id string) (ContainerDiagnosis, error) {
	p, err := pathID(id)
	if err != nil {
		return ContainerDiagnosis{}, err
	}
	var x struct {
		State struct {
			Status, Error string
			Running       bool
			ExitCode      int
			OOMKilled     bool
			Health        *struct {
				Status string
				Log    []struct {
					Start    time.Time
					ExitCode int
					Output   string
				}
			}
		}
	}
	if err = e.jsonRequest(ctx, "GET", "/containers/"+p+"/json", nil, nil, &x); err != nil {
		return ContainerDiagnosis{}, err
	}
	d := ContainerDiagnosis{State: x.State.Status, Running: x.State.Running, ExitCode: x.State.ExitCode, OOMKilled: x.State.OOMKilled, Error: x.State.Error}
	if x.State.Health != nil {
		d.Health = x.State.Health.Status
		log := x.State.Health.Log
		if len(log) > maxHealthProbes {
			log = log[len(log)-maxHealthProbes:]
		}
		for _, probe := range log {
			out := probe.Output
			if len(out) > maxHealthProbeOutput {
				out = strings.ToValidUTF8(out[:maxHealthProbeOutput], "")
			}
			d.HealthLog = append(d.HealthLog, HealthProbe{Start: probe.Start, ExitCode: probe.ExitCode, Output: out})
		}
	}
	return d, nil
}
func (e *daemon) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	if _, err := pathID(name); err != nil {
		return "", err
	}
	if !validSpec(spec) {
		return "", fmt.Errorf("invalid container spec")
	}
	q := url.Values{"name": {name}}
	var x struct{ ID string }
	err := e.jsonRequest(ctx, "POST", "/containers/create?"+q.Encode(), spec, nil, &x)
	return x.ID, err
}
func (e *daemon) StartContainer(ctx context.Context, id string) error {
	p, err := pathID(id)
	if err != nil {
		return err
	}
	return e.jsonRequest(ctx, "POST", "/containers/"+p+"/start", nil, nil, nil)
}
func (e *daemon) StopContainer(ctx context.Context, id string, seconds int) error {
	p, err := pathID(id)
	if err != nil {
		return err
	}
	if seconds < 0 || seconds > 300 {
		return fmt.Errorf("invalid stop timeout")
	}
	// Docker answers once the container has stopped, which is up to seconds after SIGTERM and then the kill. That can be longer than
	// the pooled client's cap, so the stop is bounded by the grace it asks for plus a margin instead.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+stopMargin)
	defer cancel()
	resp, err := e.request(ctx, "POST", "/containers/"+p+"/stop?t="+strconv.Itoa(seconds), nil, nil, streamDeadline)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDockerResponse))
	return err
}

// stopMargin is the time StopContainer allows Docker beyond the grace it was given, to kill the container and answer.
const stopMargin = 10 * time.Second

func (e *daemon) WaitContainer(ctx context.Context, id string) (int, error) {
	p, err := pathID(id)
	if err != nil {
		return 0, err
	}
	resp, err := e.request(ctx, "POST", "/containers/"+p+"/wait?condition=not-running", nil, nil, streamDeadline)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var x struct {
		StatusCode *int
		Error      *struct{ Message string }
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, maxDockerResponse)).Decode(&x); err != nil {
		return 0, fmt.Errorf("invalid Docker wait response")
	}
	if x.Error != nil && x.Error.Message != "" {
		return 0, fmt.Errorf("Docker container wait failed") //nolint:staticcheck // Docker is a proper name.
	}
	if x.StatusCode == nil {
		return 0, fmt.Errorf("invalid Docker wait response")
	}
	return *x.StatusCode, nil
}

// RemoveContainer removes a container, stopping it first if it runs: the backup helpers are throwaway and must go even when
// their work failed half-way.
func (e *daemon) RemoveContainer(ctx context.Context, id string) error {
	p, err := pathID(id)
	if err != nil {
		return err
	}
	return e.jsonRequest(ctx, "DELETE", "/containers/"+p+"?force=1", nil, nil, nil)
}

// dockerOutput consumes the non-TTY multiplexed stream without exposing framing. It refuses more than maxCommandOutput.
func dockerOutput(r io.Reader) ([]byte, error) {
	var out bytes.Buffer
	if err := dockerStream(r, &out, maxCommandOutput); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// dockerStream copies the payload of the non-TTY multiplexed stream r to w, validating its framing. A frame is copied
// whole, so memory stays bounded by w. limit is the most payload to accept, or a negative number for no limit.
func dockerStream(r io.Reader, w io.Writer, limit int64) error { return demux(r, w, w, limit) }

// demux is dockerStream with the stdout and stderr frames sent to separate writers. A failing writer's error is returned as
// it is, so a caller can tell a client that went away from a stream that is broken.
func demux(r io.Reader, stdout, stderr io.Writer, limit int64) error {
	var total int64
	for {
		var hdr [8]byte
		_, err := io.ReadFull(r, hdr[:])
		if err == io.EOF {
			return nil
		}
		if err != nil || (hdr[0] != 1 && hdr[0] != 2) || hdr[1] != 0 || hdr[2] != 0 || hdr[3] != 0 {
			return fmt.Errorf("invalid Docker output stream")
		}
		size := int64(binary.BigEndian.Uint32(hdr[4:]))
		if limit >= 0 && size > limit-total {
			return fmt.Errorf("Docker output exceeds limit") //nolint:staticcheck // Docker is a proper name.
		}
		total += size
		dst := stdout
		if hdr[0] == 2 {
			dst = stderr
		}
		var writeErr error
		w := writerFunc(func(p []byte) (int, error) {
			n, err := dst.Write(p)
			writeErr = err
			return n, err
		})
		if _, err = io.CopyN(w, r, size); err != nil {
			if writeErr != nil {
				return writeErr
			}
			return fmt.Errorf("invalid Docker output stream")
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
func (e *daemon) ContainerLogs(ctx context.Context, id string) ([]byte, error) {
	p, err := pathID(id)
	if err != nil {
		return nil, err
	}
	resp, err := e.request(ctx, "GET", "/containers/"+p+"/logs?stdout=1&stderr=1", nil, nil, streamDeadline)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return dockerOutput(resp.Body)
}
func (e *daemon) Exec(ctx context.Context, id string, command []string) (ExecResult, error) {
	var out bytes.Buffer
	_, code, err := e.exec(ctx, id, command, func(r io.Reader) error {
		o, err := dockerOutput(r)
		out.Write(o)
		return err
	})
	if err != nil {
		return ExecResult{}, err
	}
	return ExecResult{Output: out.Bytes(), ExitCode: code}, nil
}

// ExecDiscard runs a command in a container like Exec, but reads the command's output and throws it away, so a command
// that prints a great deal still returns its exit code. Memory use does not depend on the amount of output. ctx must have
// a deadline.
func (e *daemon) ExecDiscard(ctx context.Context, id string, command []string) (int, error) {
	_, code, err := e.exec(ctx, id, command, func(r io.Reader) error { return dockerStream(r, io.Discard, -1) })
	return code, err
}

// ExecStream runs a command in a container with its input and output streamed. What stdin gives is sent to the command, and
// its input is closed at the end of it; with a nil stdin the command's input is left alone. The command's stdout goes to
// stdout, and the last tailMax bytes of its stderr are returned with the exit code, also when the run fails. With a nil stdout
// the tail holds the stdout and stderr, interleaved as they came. Memory use is bounded by tailMax, whatever the command
// prints. A stdout that fails ends the run with its error, and so does a stdin that cannot be read. A stdin that
// the command stopped taking is an error only when the command exited 0, since a non-zero exit code says more. ctx must have a
// deadline. execID names the exec once it was created, also with an error: a start that failed may have reached Docker, and
// Docker cannot stop an exec, so one whose wait ended early, such as at ctx's deadline, may still run. ExecRunning can tell
// for one with neither stdin nor stdout, such as a job's (see execTail).
func (e *daemon) ExecStream(ctx context.Context, id string, command []string, stdin io.Reader, stdout io.Writer, tailMax int) (exit int, tail string, execID string, err error) {
	if stdin == nil && stdout == nil {
		return e.execTail(ctx, id, command, tailMax)
	}
	buf := NewTailBuffer(tailMax)
	if stdout == nil {
		stdout = buf
	}
	if stdin == nil {
		execID, exit, err = e.exec(ctx, id, command, func(r io.Reader) error { return demux(r, stdout, buf, -1) })
		return exit, buf.String(), execID, err
	}
	s, execID, err := e.StartExecSession(ctx, id, command, false)
	if err != nil {
		return 0, "", execID, err
	}
	defer s.Close() //nolint:errcheck // Stream and command results determine the outcome.
	inErr, err := copyStream(s, stdin, stdout, buf)
	if err != nil {
		return 0, buf.String(), execID, err
	}
	code, err := e.execExitCodeWhenSet(ctx, execID)
	switch {
	case err != nil:
		return 0, buf.String(), execID, err
	case inErr != nil && code == 0:
		return code, buf.String(), execID, inErr
	}
	return code, buf.String(), execID, nil
}

// execTail is ExecStream without stdin and stdout. When ctx ends it returns at once, and the output is read on until the
// command ends: once a write to an exec's closed output connection fails, Docker calls the exec ended, also while its command
// runs. Nothing waits for that read, which the agent's exit ends too.
func (e *daemon) execTail(ctx context.Context, id string, command []string, tailMax int) (exit int, tail string, execID string, err error) {
	execID, body, err := e.startExec(ctx, id, command, answerDeadline)
	if err != nil {
		return 0, "", execID, err
	}
	var mu sync.Mutex // guards buf, which a write can still hold when ctx ends
	buf := NewTailBuffer(tailMax)
	ended := make(chan error, 1)
	go func() {
		err := dockerStream(body, writerFunc(func(p []byte) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() != nil {
				return len(p), nil
			}
			return buf.Write(p)
		}), -1)
		body.Close() //nolint:errcheck // The output read and exec exit status determine the result.
		ended <- err
	}()
	select {
	case err = <-ended:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err == nil {
		exit, err = e.ExecExitCode(ctx, execID)
	}
	mu.Lock()
	defer mu.Unlock()
	return exit, buf.String(), execID, err
}

// AttachStream attaches to a created container, calls start to start it, and streams like ExecStream: stdin is sent and
// closed, stdout is written to stdout, and the last tailMax bytes of stderr are returned; a nil stdout is kept in the tail with
// stderr, as ExecStream does. A nil stdin is closed at once. The
// container needs OpenStdin and StdinOnce. err is the failure of start, of stdout, or of a stdin that cannot be read; inErr is
// a stdin that the container stopped taking, which only the exit code (Wait on the container) can judge. ctx must have a
// deadline.
func (e *daemon) AttachStream(ctx context.Context, id string, stdin io.Reader, stdout io.Writer, tailMax int, start func() error) (tail string, inErr, err error) {
	s, err := e.AttachSession(ctx, id)
	if err != nil {
		return "", nil, err
	}
	defer s.Close() //nolint:errcheck // Stream and command results determine the outcome.
	if err = start(); err != nil {
		return "", nil, err
	}
	t := NewTailBuffer(tailMax)
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = t
	}
	inErr, err = copyStream(s, stdin, stdout, t)
	return t.String(), inErr, err
}

// copyStream sends stdin to the stream and then ends the input, and splits the stream's output into stdout and tail until it
// ends. err is a failed stdout, a stdin that cannot be read, or a broken output stream; a stdin that cannot be read ends the
// stream, since the command would wait for the rest of it for ever. inErr is a failure to send, such as a command that stopped
// reading its input. The stream is closed when it returns.
func copyStream(s *Stream, stdin io.Reader, stdout io.Writer, tail *TailBuffer) (inErr, err error) {
	src := &sourceReader{r: stdin}
	sent := make(chan error, 1)
	go func() {
		_, err := io.Copy(s, src)
		if src.err != nil {
			s.Close() //nolint:errcheck // The stdin read error determines the outcome.
		} else if err == nil {
			err = s.CloseWrite()
		}
		sent <- err
	}()
	outErr := demux(s, stdout, tail, -1)
	// The output has ended or failed. Dropping the connection unblocks a copy of the input that is still writing.
	s.Close() //nolint:errcheck // Output and input errors determine the outcome.
	inErr = <-sent
	switch {
	case src.err != nil:
		return nil, src.err
	case outErr != nil:
		return nil, outErr
	}
	return inErr, nil
}

// sourceReader remembers the error of the reader it wraps, to tell it from an error of the writer a copy ends with.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// execExitCodeWhenSet is ExecExitCode for an exec whose output has just ended: Docker records the exit code a moment later.
func (e *daemon) execExitCodeWhenSet(ctx context.Context, execID string) (int, error) {
	var err error
	for range 50 {
		var code int
		if code, err = e.ExecExitCode(ctx, execID); err == nil {
			return code, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return 0, err
}

// TailBuffer keeps the last max bytes written to it. It compacts when it holds twice that, so a write costs O(1) on average.
// It is not safe for concurrent use.
type TailBuffer struct {
	max int
	buf []byte
}

// NewTailBuffer returns a TailBuffer that keeps the last max bytes.
func NewTailBuffer(max int) *TailBuffer { return &TailBuffer{max: max} }

func (t *TailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *TailBuffer) bytes() []byte {
	b := t.buf
	if len(b) > t.max {
		b = b[len(b)-t.max:]
	}
	return b
}

// String is what was kept, with bytes that are not valid UTF-8 dropped, which a cut in the middle of a character leaves.
func (t *TailBuffer) String() string {
	return strings.ToValidUTF8(string(t.bytes()), "")
}

// exec creates an exec in a container, starts it, hands the output stream to consume, and returns the exec's id and exit code.
// The id is returned once the exec was created, also with an error: a start that failed may have reached Docker.
func (e *daemon) exec(ctx context.Context, id string, command []string, consume func(io.Reader) error) (string, int, error) {
	execID, body, err := e.startExec(ctx, id, command, streamDeadline)
	if err != nil {
		return execID, 0, err
	}
	err = consume(body)
	body.Close() //nolint:errcheck // The output read and exec exit status determine the result.
	if err != nil {
		return execID, 0, err
	}
	code, err := e.ExecExitCode(ctx, execID)
	return execID, code, err
}

// startExec creates an exec without input in a container, starts it, and returns its id, as exec does, and its output stream.
// limit says whether ctx ends that stream.
func (e *daemon) startExec(ctx context.Context, id string, command []string, limit requestDeadline) (string, io.ReadCloser, error) {
	execID, err := e.createExec(ctx, id, command, false, false)
	if err != nil {
		return "", nil, err
	}
	resp, err := e.request(ctx, "POST", "/exec/"+execID+"/start", []byte(`{"Detach":false,"Tty":false}`), nil, limit)
	if err != nil {
		return execID, nil, err
	}
	return execID, resp.Body, nil
}

// createExec creates an exec in a container and returns its id, ready to be put in a path. It always attaches stdout and
// stderr; stdin and a terminal are the caller's choice.
func (e *client) createExec(ctx context.Context, containerID string, command []string, stdin, tty bool) (string, error) {
	p, err := pathID(containerID)
	if err != nil {
		return "", err
	}
	if len(command) == 0 || command[0] == "" {
		return "", fmt.Errorf("empty command")
	}
	body, err := json.Marshal(struct {
		AttachStdin, AttachStdout, AttachStderr bool
		Tty                                     bool
		Cmd                                     []string
	}{stdin, true, true, tty, command})
	if err != nil {
		return "", err
	}
	var x struct{ ID string }
	if err = e.jsonRequest(ctx, "POST", "/containers/"+p+"/exec", body, nil, &x); err != nil {
		return "", err
	}
	execID, err := pathID(x.ID)
	if err != nil {
		return "", fmt.Errorf("invalid Docker exec response")
	}
	return execID, nil
}

// ExecExitCode is the exit code of a finished exec. An exec that still runs is an error.
func (e *daemon) ExecExitCode(ctx context.Context, execID string) (int, error) {
	p, err := pathID(execID)
	if err != nil {
		return 0, err
	}
	var status struct {
		Running  bool
		ExitCode *int
	}
	if err = e.jsonRequest(ctx, "GET", "/exec/"+p+"/json", nil, nil, &status); err != nil {
		return 0, err
	}
	if status.Running || status.ExitCode == nil {
		return 0, fmt.Errorf("Docker exec has no exit status") //nolint:staticcheck // Docker is a proper name.
	}
	return *status.ExitCode, nil
}

// ExecRunning reports whether an exec still runs. Docker answers 404 for an exec it no longer holds, which removing its
// container leaves, and that exec has ended. An answer without a running state is an error, never an exec that ended.
func (e *daemon) ExecRunning(ctx context.Context, execID string) (bool, error) {
	p, err := pathID(execID)
	if err != nil {
		return false, err
	}
	var status struct{ Running *bool }
	err = e.jsonRequest(ctx, "GET", "/exec/"+p+"/json", nil, nil, &status)
	var notFound *StatusError
	switch {
	case errors.As(err, &notFound) && notFound.Code == 404:
		return false, nil
	case err != nil:
		return false, err
	case status.Running == nil:
		return false, fmt.Errorf("Docker exec has no running state") //nolint:staticcheck // Docker is a proper name.
	}
	return *status.Running, nil
}
func (e *daemon) InventoryImages(ctx context.Context) ([]InventoryImage, error) {
	var x []InventoryImage
	err := e.jsonRequest(ctx, "GET", "/images/json?all=1", nil, nil, &x)
	return x, err
}
func (e *daemon) InventoryContainers(ctx context.Context) ([]InventoryContainer, error) {
	var x []InventoryContainer
	resp, deadline, err := e.listResponse(ctx, "/containers/json?all=1", clientDeadline)
	if err != nil {
		return nil, err
	}
	err = readDockerJSON(resp, deadline, &x)
	return x, err
}
func (e *manager) InventoryServices(ctx context.Context) ([]InventoryService, error) {
	var x []InventoryService
	resp, deadline, err := e.listResponse(ctx, "/services", clientDeadline)
	if err != nil {
		return nil, err
	}
	err = readDockerJSON(resp, deadline, &x)
	return x, err
}
func (e *daemon) RemoveImageRef(ctx context.Context, ref string) error {
	if !strings.Contains(ref, "@sha256:") {
		return fmt.Errorf("immutable image reference required")
	}
	p, err := refPath(ref)
	if err != nil {
		return err
	}
	return e.jsonRequest(ctx, "DELETE", "/images/"+p, nil, nil, nil)
}

// RemoveUnusedImage removes ref, an image ID or a name:tag. It does not force the removal, so Docker refuses an image
// that a container uses.
func (e *daemon) RemoveUnusedImage(ctx context.Context, ref string) error {
	p, err := refPath(ref)
	if err != nil {
		return err
	}
	return e.jsonRequest(ctx, "DELETE", "/images/"+p, nil, nil, nil)
}

// ImportImage creates the image repo:tag from archive, a tar of its root filesystem, with the Dockerfile instructions in
// changes applied. Docker reports a failed import in its progress stream, which is read to the end.
func (e *daemon) ImportImage(ctx context.Context, repo, tag string, changes []string, archive []byte) error {
	// A node accepts an import only with a non-empty repo and tag, and the combined reference alone allows either empty.
	if repo == "" || tag == "" {
		return fmt.Errorf("image repository and tag required")
	}
	if _, err := refPath(repo + ":" + tag); err != nil {
		return err
	}
	q := url.Values{"fromSrc": {"-"}, "repo": {repo}, "tag": {tag}, "changes": changes}
	resp, err := e.request(ctx, "POST", "/images/create?"+q.Encode(), archive, nil, streamDeadline)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limited := &io.LimitedReader{R: resp.Body, N: maxDockerResponse + 1}
	d := json.NewDecoder(limited)
	for {
		var x struct {
			Error       string
			ErrorDetail struct{ Message string }
		}
		err = d.Decode(&x)
		if err == io.EOF && limited.N > 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid Docker import response")
		}
		if x.Error != "" || x.ErrorDetail.Message != "" {
			return fmt.Errorf("Docker image import failed") //nolint:staticcheck // Docker is a proper name.
		}
	}
}

// PortBinding is a host address and port that a container port is published on.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// ContainerDetail is the part of a container's inspect output that the agent checks its own containers against.
type ContainerDetail struct {
	ID, ImageID, User, RestartPolicy string
	Running, ReadonlyRootfs          bool
	CapDrop, SecurityOpt             []string
	Memory                           int64
	Labels                           map[string]string
	// PortBindings are the publications asked for, and Ports the ones Docker made.
	PortBindings map[string][]PortBinding
	Ports        map[string][]PortBinding
	// Networks maps each network the container is attached to by name to its ID.
	Networks map[string]string
	// Addresses maps each network the container is attached to by name to its IPv4 address on it.
	Addresses map[string]string
}

// InspectContainerDetail returns the settings of a container that the agent's own containers are checked against.
func (e *daemon) InspectContainerDetail(ctx context.Context, id string) (ContainerDetail, error) {
	p, err := pathID(id)
	if err != nil {
		return ContainerDetail{}, err
	}
	var x struct {
		ID, Image string
		Config    struct {
			User   string
			Labels map[string]string
		}
		State      struct{ Running bool }
		HostConfig struct {
			ReadonlyRootfs       bool
			CapDrop, SecurityOpt []string
			Memory               int64
			RestartPolicy        struct{ Name string }
			PortBindings         map[string][]PortBinding
		}
		NetworkSettings struct {
			Ports    map[string][]PortBinding
			Networks map[string]struct {
				NetworkID string
				IPAddress string
			}
		}
	}
	if err = e.jsonRequest(ctx, "GET", "/containers/"+p+"/json", nil, nil, &x); err != nil {
		return ContainerDetail{}, err
	}
	networks := make(map[string]string, len(x.NetworkSettings.Networks))
	var addresses map[string]string
	for name, n := range x.NetworkSettings.Networks {
		networks[name] = n.NetworkID
		if addr, err := netip.ParseAddr(n.IPAddress); err == nil && addr.Is4() && !addr.IsUnspecified() {
			if addresses == nil {
				addresses = make(map[string]string)
			}
			addresses[name] = addr.String()
		}
	}
	return ContainerDetail{
		ID: x.ID, ImageID: x.Image, User: x.Config.User, Labels: x.Config.Labels, Running: x.State.Running,
		ReadonlyRootfs: x.HostConfig.ReadonlyRootfs, CapDrop: x.HostConfig.CapDrop, SecurityOpt: x.HostConfig.SecurityOpt,
		Memory: x.HostConfig.Memory, RestartPolicy: x.HostConfig.RestartPolicy.Name, PortBindings: x.HostConfig.PortBindings,
		Ports: x.NetworkSettings.Ports, Networks: networks, Addresses: addresses,
	}, nil
}
