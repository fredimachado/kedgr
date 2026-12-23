package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/nodeproto"
	"kedgr/internal/procgroup"
)

// MaxComposeOutput is the byte limit for Compose output, excluding stderr's extra byte of context.
const MaxComposeOutput = 1 << 20

// composeProject matches the project names the Compose CLI accepts.
var composeProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

// ValidComposeProject reports whether p is a project name the Compose CLI accepts.
func ValidComposeProject(p string) bool { return composeProject.MatchString(p) }

// Compose runs the Compose CLI against the agent's Docker daemon.
type Compose struct {
	Command []string // e.g. ["docker","compose"]
	Host    string   // DOCKER_HOST, e.g. "unix:///var/run/docker.sock"
}

// ComposeCommand is one Compose command Kedgr runs: exactly one of the variants below. Its arguments are fixed per variant,
// so a command can be sent to another server and checked there (4d).
type ComposeCommand interface{ composeArgs() []string }

// ComposeConfig is `config --format json --no-env-resolution`: the project as Compose reads it.
type ComposeConfig struct{}

// ComposeHash is `config --hash` of Services, comma-separated, or of every service ("*") when Services is empty.
type ComposeHash struct{ Services []string }

// ComposeUp is `up -d`, with the options of its Mode.
type ComposeUp struct {
	Mode     UpMode
	Services []string // UpHandoff only: the services to start, after "--"
}

// ComposeRestart is `restart`.
type ComposeRestart struct{}

// ComposePS is `ps --all --no-trunc --format json`.
type ComposePS struct{}

// ComposeDown is `down --remove-orphans`, and `--volumes` with Volumes. Forget marks the down of an app being removed: once
// it exits 0, a kedgr node removes the project's directory, with its files and .env, as it does after a down --volumes.
// It adds no flag: on the agent's own server, the removal deletes the agent's copy itself.
type ComposeDown struct{ Volumes, Forget bool }

// ComposeInstall makes the run's files the project's directory on a kedgr node, as an up does, and starts nothing: the
// node checks the files by themselves with ComposeValidate and commits them only when Compose accepts them. An adoption
// sends it to the app's server, whose containers already match the files (4d). It carries no override files, and it has
// no arguments, so Compose.Run refuses it.
type ComposeInstall struct{}

// ComposeValidate is `config --quiet`: Compose loads the project, its env files included, and starts nothing. A kedgr
// node runs it on an install's files before it commits them (4d review r3 F14). It has no wire form.
type ComposeValidate struct{}

// UpMode is how a ComposeUp treats what already runs.
type UpMode int

const (
	UpReplace UpMode = iota + 1 // up -d --remove-orphans
	UpGuarded                   // up -d --no-recreate --remove-orphans=false
	UpHandoff                   // up -d --no-deps --pull never --remove-orphans=false --no-recreate -- <services> (#39)
)

func (ComposeConfig) composeArgs() []string {
	return []string{"config", "--format", "json", "--no-env-resolution"}
}

func (h ComposeHash) composeArgs() []string {
	services := "*"
	if len(h.Services) > 0 {
		services = strings.Join(h.Services, ",")
	}
	return []string{"config", "--hash", services}
}

func (u ComposeUp) composeArgs() []string {
	switch u.Mode {
	case UpReplace:
		return []string{"up", "-d", "--remove-orphans"}
	case UpGuarded:
		// --no-recreate keeps every existing container whatever changed; =false also overrides COMPOSE_REMOVE_ORPHANS.
		return []string{"up", "-d", "--no-recreate", "--remove-orphans=false"}
	case UpHandoff:
		// -- ends the options, so no service name is read as one (review S4-F4).
		return append([]string{"up", "-d", "--no-deps", "--pull", "never", "--remove-orphans=false", "--no-recreate", "--"}, u.Services...)
	}
	return nil
}

func (ComposeRestart) composeArgs() []string { return []string{"restart"} }

func (ComposeInstall) composeArgs() []string { return nil }

func (ComposeValidate) composeArgs() []string { return []string{"config", "--quiet"} }

// composeService is a Compose service name as Compose accepts it. A wire command's services must be one, so none holds
// the "," that joins a hash's services or reads as an option.
var composeService = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// upModes names each UpMode on the wire.
var upModes = map[UpMode]string{UpReplace: "replace", UpGuarded: "guarded", UpHandoff: "handoff"}

// WireCommand is c's wire form for a node (4d); false for a command that is no variant, or an up of no mode.
func WireCommand(c ComposeCommand) (nodeproto.ComposeCommand, bool) {
	switch v := c.(type) {
	case ComposeConfig:
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindConfig}, true
	case ComposeHash:
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindHash, Services: slices.Clone(v.Services)}, true
	case ComposeUp:
		mode, ok := upModes[v.Mode]
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindUp, Mode: mode, Services: slices.Clone(v.Services)}, ok
	case ComposeRestart:
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindRestart}, true
	case ComposePS:
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindPS}, true
	case ComposeDown:
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindDown, Volumes: v.Volumes, Forget: v.Forget}, true
	case ComposeInstall:
		return nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindInstall}, true
	}
	return nodeproto.ComposeCommand{}, false
}

// CommandOfWire decodes w strictly: a known kind, and each other field only on the kind it belongs to. Services belong
// to a hash and to an up in handoff mode, which needs at least one, and each must be a Compose service name. false for
// anything else.
func CommandOfWire(w nodeproto.ComposeCommand) (ComposeCommand, bool) {
	for _, s := range w.Services {
		if !composeService.MatchString(s) {
			return nil, false
		}
	}
	if w.Kind != nodeproto.ComposeKindUp && w.Mode != "" || w.Kind != nodeproto.ComposeKindDown && (w.Volumes || w.Forget) {
		return nil, false
	}
	plain := len(w.Services) == 0
	switch w.Kind {
	case nodeproto.ComposeKindConfig:
		return ComposeConfig{}, plain
	case nodeproto.ComposeKindHash:
		return ComposeHash{Services: slices.Clone(w.Services)}, true
	case nodeproto.ComposeKindUp:
		for mode, name := range upModes {
			if name == w.Mode && (mode == UpHandoff) != plain {
				return ComposeUp{Mode: mode, Services: slices.Clone(w.Services)}, true
			}
		}
		return nil, false
	case nodeproto.ComposeKindRestart:
		return ComposeRestart{}, plain
	case nodeproto.ComposeKindPS:
		return ComposePS{}, plain
	case nodeproto.ComposeKindDown:
		return ComposeDown{Volumes: w.Volumes, Forget: w.Forget}, plain
	case nodeproto.ComposeKindInstall:
		return ComposeInstall{}, plain
	}
	return nil, false
}

func (ComposePS) composeArgs() []string {
	return []string{"ps", "--all", "--no-trunc", "--format", "json"}
}

func (d ComposeDown) composeArgs() []string {
	if d.Volumes {
		return []string{"down", "--remove-orphans", "--volumes"}
	}
	return []string{"down", "--remove-orphans"}
}

// ComposeRun is one Compose command for a project whose files are in Dir.
type ComposeRun struct {
	Project, Dir string         // Dir holds compose.yaml and .env, mode 0700
	Files        []string       // more Compose files by absolute path, after compose.yaml; each overrides what comes before it
	Command      ComposeCommand // after the global flags
	DockerConfig string         // optional DOCKER_CONFIG dir with registry auths
	// NoFiles runs the command for the project name alone, with no Compose file or environment file. Compose finds the
	// project's containers, networks and volumes by their labels, which is all that bringing a project down needs. Dir is
	// then only the private working directory and home, and may be empty. It is valid only with ComposeDown.
	NoFiles bool
}

// Args are the arguments r's command sends after the global flags, or none when r has no valid command.
func (r ComposeRun) Args() []string {
	if r.Command == nil {
		return nil
	}
	return slices.Clone(r.Command.composeArgs())
}

// boundedBuffer keeps the first max bytes written to it and discards the rest. It never fails a write, so a chatty
// command is not stopped by its own output.
type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Run executes `<Command> -p <Project> --project-directory <Dir> -f <Dir>/compose.yaml --env-file <Dir>/.env <Args...>`
// with a minimal environment: PATH, HOME set to Dir, DOCKER_HOST, COMPOSE_STATUS_STDOUT and DOCKER_CONFIG when set.
// Stdout keeps its first MaxComposeOutput bytes. Stderr keeps its last MaxComposeOutput+1 bytes so callers can detect
// truncation and use the extra byte as context. Errors never include the environment file or the command output.
// The command runs in its own process group. Cancelling ctx kills the whole group, and on Linux the command also
// dies with the agent, so a Compose CLI never outlives the agent that started it.
func (c Compose) Run(ctx context.Context, r ComposeRun) (stdout, stderr []byte, err error) {
	if len(c.Command) == 0 || c.Command[0] == "" || c.Host == "" {
		return nil, nil, errors.New("compose unavailable")
	}
	command := r.Args()
	_, down := r.Command.(ComposeDown)
	if !composeProject.MatchString(r.Project) || r.Dir == "" || len(command) == 0 || r.NoFiles && (len(r.Files) > 0 || !down) {
		return nil, nil, errors.New("invalid compose command")
	}
	args := append([]string(nil), c.Command[1:]...)
	args = append(args, "-p", r.Project)
	if !r.NoFiles {
		args = append(args, "--project-directory", r.Dir, "-f", filepath.Join(r.Dir, "compose.yaml"))
		for _, f := range r.Files {
			args = append(args, "-f", f)
		}
		args = append(args, "--env-file", filepath.Join(r.Dir, ".env"))
	}
	args = append(args, command...)
	cmd := exec.CommandContext(ctx, c.Command[0], args...)
	procgroup.Prepare(cmd)
	cmd.Cancel = func() error { return procgroup.Kill(cmd) }
	cmd.Dir = r.Dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + r.Dir, "DOCKER_HOST=" + c.Host, "COMPOSE_STATUS_STDOUT=1"}
	if r.DockerConfig != "" {
		cmd.Env = append(cmd.Env, "DOCKER_CONFIG="+r.DockerConfig)
	}
	cmd.WaitDelay = 10 * time.Second
	out := boundedBuffer{max: MaxComposeOutput}
	errOut := NewTailBuffer(MaxComposeOutput + 1)
	cmd.Stdout, cmd.Stderr = &out, errOut
	err = cmd.Run()
	stdout, stderr = out.buf.Bytes(), errOut.bytes()
	if err != nil {
		if ctx.Err() != nil {
			return stdout, stderr, ctx.Err()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return stdout, stderr, &ComposeExitError{Code: exit.ExitCode()}
		}
		return stdout, stderr, errors.New("compose could not run")
	}
	return stdout, stderr, nil
}

// ComposeExitError is a Compose command that ran and exited with a status other than 0.
type ComposeExitError struct{ Code int }

func (e *ComposeExitError) Error() string {
	return fmt.Sprintf("compose exited with status %d", e.Code)
}

// Version runs the Compose CLI's version command with HOME set to home, as the agent runs it, and returns the first
// line of its output.
func (c Compose) Version(ctx context.Context, home string) (string, error) {
	if len(c.Command) == 0 || c.Command[0] == "" || c.Host == "" || home == "" {
		return "", errors.New("unavailable")
	}
	args := append(append([]string(nil), c.Command[1:]...), "version")
	cmd := exec.CommandContext(ctx, c.Command[0], args...)
	procgroup.Prepare(cmd)
	cmd.Cancel = func() error { return procgroup.Kill(cmd) }
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "DOCKER_HOST=" + c.Host}
	cmd.WaitDelay = time.Second
	var out boundedBuffer
	out.max = 4096
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", errors.New("unavailable")
	}
	line, _, _ := strings.Cut(strings.TrimSpace(out.buf.String()), "\n")
	line = strings.TrimSpace(line)
	if line == "" || !utf8.ValidString(line) || strings.IndexFunc(line, func(r rune) bool { return r < ' ' }) >= 0 {
		return "", errors.New("unavailable")
	}
	return line, nil
}

// ForeignComposeFiles reports whether dir, a project's directory, holds an entry a deploy must not delete: one that is
// not compose.yaml and whose name does not start with a dot. Dot entries are Kedgr's .env and commit marker, and what
// Compose and its providers keep in their home, which Run makes dir. A dir that is absent or is itself not a directory,
// such as a symlink, holds none.
func ForeignComposeFiles(dir string) (bool, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !info.IsDir() {
		return false, nil
	}
	entries, err := os.ReadDir(dir)
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		return e.Name() != "compose.yaml" && !strings.HasPrefix(e.Name(), ".")
	}), err
}

// ComposeContainer is one container of a Compose project, as its labels describe it.
type ComposeContainer struct {
	ID, Service, ConfigHash string
	// ImageID is the ID of the image the container runs, as the container list reports it.
	ImageID string
	OneOff  bool
	// Name is the container's canonical name (canonicalName). Compose resolves a service reference to the container of
	// that service whose canonical name sorts first.
	Name string
	// State is Docker's container state, such as running or exited. Number is the replica number Compose gave the
	// container, or 0 when it gave none.
	State  string
	Number int
	// ImageLabel and ImageVolumeLabel are Compose's com.docker.compose.image and com.docker.compose.image-volume-digest
	// labels, "" when absent.
	ImageLabel, ImageVolumeLabel string
	// Volumes are the names of the named volumes mounted in the container, and Networks the IDs of the networks it is
	// attached to, each sorted.
	Volumes, Networks []string
	// Image is the image reference the container was created with, its inspect's Config.Image. Only
	// ComposeContainerImages fills it, for a move; ComposeContainers leaves it empty.
	Image string
}

// ComposeContainers lists every container of a Compose project, stopped ones included.
func (e *daemon) ComposeContainers(ctx context.Context, project string) ([]ComposeContainer, error) {
	if !composeProject.MatchString(project) {
		return nil, fmt.Errorf("invalid Compose project")
	}
	f, err := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + project}})
	if err != nil {
		return nil, err
	}
	q := url.Values{"all": {"1"}, "filters": {string(f)}}
	var raw []struct {
		Id              string
		ImageID         string
		Names           []string
		State           string
		Labels          map[string]string
		Mounts          []struct{ Type, Name string }
		NetworkSettings *struct {
			Networks map[string]struct{ NetworkID string }
		}
	}
	if err = e.jsonRequest(ctx, "GET", "/containers/json?"+q.Encode(), nil, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]ComposeContainer, 0, len(raw))
	for _, c := range raw {
		if _, err = pathID(c.Id); err != nil {
			return nil, err
		}
		number, _ := strconv.Atoi(c.Labels["com.docker.compose.container-number"]) //nolint:errcheck // The parsed number is used for ordering even when the label is malformed.
		var volumes, networks []string
		for _, m := range c.Mounts {
			if m.Type == "volume" {
				volumes = append(volumes, m.Name)
			}
		}
		if c.NetworkSettings != nil {
			for _, n := range c.NetworkSettings.Networks {
				networks = append(networks, n.NetworkID)
			}
		}
		sort.Strings(volumes)
		sort.Strings(networks)
		out = append(out, ComposeContainer{
			State:            c.State,
			Number:           number,
			ID:               c.Id,
			ImageID:          c.ImageID,
			Name:             canonicalName(c.Names, c.Id),
			Service:          c.Labels["com.docker.compose.service"],
			ConfigHash:       c.Labels["com.docker.compose.config-hash"],
			OneOff:           strings.EqualFold(c.Labels["com.docker.compose.oneoff"], "true"),
			ImageLabel:       c.Labels["com.docker.compose.image"],
			ImageVolumeLabel: c.Labels["com.docker.compose.image-volume-digest"],
			Volumes:          volumes,
			Networks:         networks,
		})
	}
	return out, nil
}

// ComposeContainerImages inspects each container and returns those still present with Image set to the reference each
// was created with, Config.Image. The container list's Image can be an image ID or a shortened name, so only the inspect
// says which reference a container runs. A container that is gone by its inspect is left out: it has no container. The
// containers given are not changed.
func (e *daemon) ComposeContainerImages(ctx context.Context, containers []ComposeContainer) ([]ComposeContainer, error) {
	out := make([]ComposeContainer, 0, len(containers))
	for _, c := range containers {
		p, err := pathID(c.ID)
		if err != nil {
			return nil, err
		}
		var x struct{ Config struct{ Image string } }
		err = e.jsonRequest(ctx, "GET", "/containers/"+p+"/json", nil, nil, &x)
		var status *StatusError
		if errors.As(err, &status) && status.Code == 404 {
			continue
		}
		if err != nil {
			return nil, err
		}
		c.Image = x.Config.Image
		out = append(out, c)
	}
	return out, nil
}

// ProjectVolumes lists the names of the volumes Compose created for a project, found by the project label, in name order.
// A volume the Compose file declares external carries no such label, so it is never listed.
func (e *daemon) ProjectVolumes(ctx context.Context, project string) ([]string, error) {
	if !composeProject.MatchString(project) {
		return nil, fmt.Errorf("invalid Compose project")
	}
	f, err := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + project}})
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err = e.jsonRequest(ctx, "GET", "/volumes?"+url.Values{"filters": {string(f)}}.Encode(), nil, nil, &raw); err != nil {
		return nil, err
	}
	volsRaw, ok := raw["Volumes"]
	if !ok {
		return nil, errors.New("volume inventory unavailable")
	}
	if warnRaw, ok := raw["Warnings"]; ok {
		var warnings []string
		if err = json.Unmarshal(warnRaw, &warnings); err != nil || len(warnings) > 0 {
			return nil, errors.New("volume inventory unavailable")
		}
	}
	var volumes []*struct {
		Name   string
		Labels map[string]string
	}
	if err = json.Unmarshal(volsRaw, &volumes); err != nil {
		return nil, errors.New("volume inventory unavailable")
	}
	out := make([]string, 0, len(volumes))
	for _, v := range volumes {
		if v == nil || v.Labels["com.docker.compose.project"] != project {
			return nil, errors.New("volume inventory unavailable")
		}
		if _, err = pathID(v.Name); err != nil {
			return nil, errors.New("volume inventory unavailable")
		}
		out = append(out, v.Name)
	}
	sort.Strings(out)
	return out, nil
}

// VolumeLabels returns the labels of the named volume, and false when Docker holds no such volume.
func (e *daemon) VolumeLabels(ctx context.Context, name string) (map[string]string, bool, error) {
	p, err := pathID(name)
	if err != nil {
		return nil, false, err
	}
	var v struct{ Labels map[string]string }
	err = e.jsonRequest(ctx, "GET", "/volumes/"+p, nil, nil, &v)
	var status *StatusError
	switch {
	case err == nil:
		return v.Labels, true, nil
	case errors.As(err, &status) && status.Code == 404:
		return nil, false, nil
	}
	return nil, false, err
}

// VolumeInfo is what Docker reports for a volume: its driver, the driver options it was created with, and its labels.
type VolumeInfo struct {
	Driver  string
	Options map[string]string
	Labels  map[string]string
	// CreatedAt is Docker's creation time of the volume, as Docker writes it. A move records it to know the volume again.
	CreatedAt string
}

// InspectVolume returns the driver, options, labels and creation time of a named volume. Docker answers 404 for a volume it does not
// hold. An incomplete response (missing or mismatched Name, missing Driver, or missing/malformed Options) fails closed.
func (e *daemon) InspectVolume(ctx context.Context, name string) (VolumeInfo, error) {
	p, err := pathID(name)
	if err != nil {
		return VolumeInfo{}, err
	}
	var raw map[string]json.RawMessage
	if err = e.jsonRequest(ctx, "GET", "/volumes/"+p, nil, nil, &raw); err != nil {
		return VolumeInfo{}, err
	}
	return parseVolumeInfo(name, raw)
}

func parseVolumeInfo(wantName string, raw map[string]json.RawMessage) (VolumeInfo, error) {
	errBad := errors.New("volume inspect unavailable")
	var gotName, driver string
	if nameRaw, ok := raw["Name"]; !ok || json.Unmarshal(nameRaw, &gotName) != nil || gotName != wantName {
		return VolumeInfo{}, errBad
	}
	if driverRaw, ok := raw["Driver"]; !ok || json.Unmarshal(driverRaw, &driver) != nil || driver == "" {
		return VolumeInfo{}, errBad
	}
	optsRaw, ok := raw["Options"]
	if !ok {
		return VolumeInfo{}, errBad
	}
	opts, ok := parseStringMap(optsRaw)
	if !ok {
		return VolumeInfo{}, errBad
	}
	var labels map[string]string
	if labelsRaw, ok := raw["Labels"]; ok {
		if labels, ok = parseStringMap(labelsRaw); !ok {
			return VolumeInfo{}, errBad
		}
	}
	var createdAt string
	if createdRaw, ok := raw["CreatedAt"]; ok && string(bytes.TrimSpace(createdRaw)) != "null" {
		if json.Unmarshal(createdRaw, &createdAt) != nil {
			return VolumeInfo{}, errBad
		}
	}
	return VolumeInfo{Driver: driver, Options: opts, Labels: labels, CreatedAt: createdAt}, nil
}

// parseStringMap decodes a JSON null or an object whose every value is a JSON string, rejecting null or non-string entries.
func parseStringMap(raw json.RawMessage) (map[string]string, bool) {
	if string(bytes.TrimSpace(raw)) == "null" {
		return nil, true
	}
	var m map[string]*string
	if json.Unmarshal(raw, &m) != nil {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if v == nil {
			return nil, false
		}
		out[k] = *v
	}
	return out, true
}

// VolumeExists reports whether Docker holds a volume with this name. Docker answers 404 for a volume it does not hold.
// A failed inspect is a *VolumeError, which reads and unwraps as the inspect's error and carries its VolumeFault.
func (e *daemon) VolumeExists(ctx context.Context, name string) (bool, error) {
	p, err := pathID(name)
	if err != nil {
		return false, err
	}
	resp, deadline, sent, err := e.send(ctx, dockerAPI, "GET", "/volumes/"+p, nil, nil, clientDeadline)
	switch {
	case err != nil:
		return false, err
	case sent != nil:
		return false, &VolumeError{Fault: unansweredFault(ctx, sent), err: unanswered(ctx, sent, deadline)}
	}
	defer resp.Body.Close() //nolint:errcheck // The status and the bounded reads below determine the result.
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxDockerResponse)); err != nil {
			return false, &VolumeError{Fault: answeredFault(ctx), err: &RequestError{cause: err, deadline: deadline}}
		}
		return true, nil
	case resp.StatusCode == http.StatusNotFound:
		return false, nil
	}
	status := e.statusError(resp)
	// The fault is read once the status and body are processed: a check cancelled meanwhile is cancelled, whatever came.
	return false, &VolumeError{Fault: answeredFault(ctx), err: &RequestError{cause: status, deadline: deadline}}
}

// canonicalName is Compose's getCanonicalContainerName: the name without its leading slash among a container's names
// (the others are link aliases such as /web/db), else the first name, else the first 12 characters of the ID.
func canonicalName(names []string, id string) string {
	for _, n := range names {
		if strings.LastIndex(n, "/") == 0 {
			return n[1:]
		}
	}
	if len(names) > 0 {
		return strings.TrimPrefix(names[0], "/")
	}
	return id[:min(len(id), 12)]
}
