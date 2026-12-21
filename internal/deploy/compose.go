package deploy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/fsretry"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// ComposeRunner runs the Compose CLI for one project. engine.Compose implements it.
type ComposeRunner interface {
	Run(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error)
}

// composeEngine is the part of the Docker API a Compose plan reads. The Engine of a Controller may implement it.
type composeEngine interface {
	ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
	VolumeExists(context.Context, string) (bool, error)
}

type ComposeService = api.ComposeService
type ComposeVolume = api.ComposeVolume
type ComposePlan = api.ComposePlan

const (
	composeSourceOrdinal  = 9001
	composeRunOrdinal     = 9002
	composeDefaultTimeout = 120 * time.Second
	composeUpWindow       = 30 * time.Second
	composeRestartLimit   = 2 * time.Minute
)

const (
	errAllowRecreateAdmin   Refusal = "recreating a stateful app requires administrator access"
	errComposeFile          Refusal = "compose file must be non-empty UTF-8 text of at most 512 KiB without NUL"
	errComposeNotCompose    Refusal = "compose file is for compose apps only"
	errComposeUnavailable   Refusal = "Compose unavailable"
	errComposeFiles         Refusal = "compose project files unavailable"
	errComposeConfig        Refusal = "compose configuration invalid"
	errComposeNetwork       Refusal = "Compose network unavailable or name mismatch"
	errComposeOverlay       Refusal = "overlay network unavailable"
	errComposePlan          Refusal = "compose plan failed"
	errComposeJournal       Refusal = "compose journal failed"
	errComposeUp            Refusal = "compose up failed"
	errComposeReadyHold     Refusal = "Compose project did not stay ready long enough"
	errComposeRestart       Refusal = "compose restart failed"
	errComposeFailed        Refusal = "compose deploy failed"
	errComposeNoFiles       Refusal = "compose project has no deployed files"
	errComposeSourceMissing Refusal = "compose source unavailable for rollback"
	errComposeInterrupted   Refusal = "compose deploy interrupted"
	errComposeRegistry      Refusal = "registry credential unavailable"
	errComposeEnv           Refusal = "environment value cannot be written to a Compose environment file"
	errComposeSecret        Refusal = "secret value cannot be written to a Compose environment file"
	errScaleCompose         Refusal = "scale is for image apps"
	errExecServiceImage     Refusal = "use --role for an image app"
	errExecServices         Refusal = "the app has several services: name one with --service"
	errComposeRole          Refusal = "compose apps have no roles"
)

// composeMessage matches the refusals a Compose plan, an adoption or an exec can name a service, port or app in. Only these
// dynamic texts are public besides the fixed Refusal values.
var composeMessage = regexp.MustCompile(`^(service [A-Za-z0-9][A-Za-z0-9._-]{0,127} (exited with code -?[0-9]{1,3}|restarted \(last exit code unavailable\)|is unhealthy|not ready after [0-9]{1,6}s|publishes port [0-9]{1,5}(-[0-9]{1,5})? on all interfaces; bind it to a private address|builds an image; Compose apps deploy images only|binds a path inside the server's Compose directory; use a named volume or a path outside it|(runs privileged|uses the host (network|pid|ipc|uts|user|cgroup) namespace|adds capabilities|maps host devices|relaxes security options|reads an env_file from the host|mounts host path [ -~]{1,200}|shares container [ -~]{1,200}|reads a host file through (secret|config) [A-Za-z0-9][A-Za-z0-9._-]{0,127}); deploy it with an admin token)|volume [A-Za-z0-9][A-Za-z0-9._-]{0,127} uses a host-access driver; deploy it with an admin token|volume [A-Za-z0-9_.-]{1,128} binds a path inside the server's Compose directory; use a named volume or a path outside it|volume [A-Za-z0-9][A-Za-z0-9_.-]{0,127} binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first|volume [A-Za-z0-9_.-]{1,128} keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name|stateful app [a-z0-9][a-z0-9_-]{0,62} would (recreate|remove) [A-Za-z0-9][A-Za-z0-9._-]{0,127}; deploy with --allow-recreate and an admin token|stateful app [a-z0-9][a-z0-9_-]{0,62} would scale [A-Za-z0-9][A-Za-z0-9._-]{0,127} down from [0-9]{1,6} to [0-9]{1,6} containers; deploy with --allow-recreate and an admin token|removing stateful app [a-z0-9][a-z0-9_-]{0,62} needs --allow-recreate|stateful app [a-z0-9][a-z0-9_-]{0,62} must stay a stateful Compose app; keep kind: compose and stateful: true, or have an admin run kedgr stateful clear [a-z0-9][a-z0-9_-]{0,62}|stateful app [a-z0-9][a-z0-9_-]{0,62} must keep its Compose project; keep project_name, or have an admin run kedgr stateful clear [a-z0-9][a-z0-9_-]{0,62}|adoption would change (service|volume) [A-Za-z0-9][A-Za-z0-9._-]{0,127}; align the manifest first|no running container for [a-z0-9][a-z0-9_-]{0,62}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127})?)$`)

// composeHash matches one config hash printed by `compose config --hash`.
var composeHash = regexp.MustCompile(`^[A-Za-z0-9:._-]{8,256}$`)

// composeEnvEscaper escapes the characters that keep their meaning inside a double-quoted environment value.
var composeEnvEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`)

// composeRequest reports whether req targets a Compose app.
func composeRequest(req Request) bool {
	a, ok := req.Manifest.Apps[req.App]
	return ok && a.Kind == "compose"
}

// checkComposeRequest refuses a Compose file that a Compose app cannot run without, and a Compose file sent for any other app.
func checkComposeRequest(req Request) error {
	if !composeRequest(req) {
		if req.ComposeFile != "" {
			return errComposeNotCompose
		}
		return nil
	}
	if manifest.CheckComposeFile([]byte(req.ComposeFile)) != nil {
		return errComposeFile
	}
	return nil
}

// composeReady reports whether the controller can run Compose commands and read the Docker API they depend on.
func (c *Controller) composeReady() error {
	if c.Compose == nil || c.StateDir == "" || c.Store == nil {
		return errComposeUnavailable
	}
	if _, ok := c.agentHostOr().(composeEngine); !ok {
		return errComposeUnavailable
	}
	return nil
}

// composeRoot is the directory that holds every Compose project's files.
func (c *Controller) composeRoot() string {
	return filepath.Join(c.StateDir, "compose")
}

// composeDir is the working directory of a deployed Compose project. Its files are replaced by each deploy.
func (c *Controller) composeDir(project string) string {
	return filepath.Join(c.composeRoot(), project)
}

// newComposeDir creates a new private directory under the Compose root.
func (c *Controller) newComposeDir(prefix string) (string, error) {
	if err := os.MkdirAll(c.composeRoot(), 0700); err != nil {
		return "", errComposeFiles
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errComposeFiles
	}
	dir := filepath.Join(c.composeRoot(), prefix+hex.EncodeToString(b[:]))
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", errComposeFiles
	}
	return dir, nil
}

func (c *Controller) cleanupCompose(ctx context.Context, dir string) {
	if err := os.RemoveAll(dir); err != nil {
		logctx.From(ctx, c.Log).ErrorContext(ctx, "compose temporary cleanup failed")
	}
}

// composeEnvValue quotes v for a Compose environment file. A value with no single quote is single-quoted, which Compose
// reads literally. Any other value is double-quoted with backslash, double quote and dollar escaped. A value with a line
// break or NUL cannot be written and reports false.
func composeEnvValue(v string) (string, bool) {
	if strings.ContainsAny(v, "\x00\r\n") {
		return "", false
	}
	if !strings.Contains(v, "'") {
		return "'" + v + "'", true
	}
	return `"` + composeEnvEscaper.Replace(v) + `"`, true
}

// stageCompose writes compose.yaml and .env (plain and secret values, 0600) into dir. When the manifest lists registries,
// it writes their credentials as DOCKER_CONFIG/config.json in a new directory and returns that directory; the caller
// removes it once the command that needs it has run. It returns an empty string when no registry is listed.
func (c *Controller) stageCompose(ctx context.Context, dir string, req Request) (string, error) {
	app := req.Manifest.Apps[req.App]
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(req.ComposeFile), 0600); err != nil {
		return "", errComposeFiles
	}
	var env strings.Builder
	// The Kedgr identity comes first, so a Compose file can pass it on as ${KEDGR_ENVIRONMENT} and the like.
	composeIdentity := map[string]string{"KEDGR_APP": req.App, "KEDGR_ENVIRONMENT": c.Environment, "KEDGR_NETWORK": req.Manifest.NetworkName(c.Environment), "KEDGR_PROJECT": req.Manifest.Project}
	for _, k := range sortedKeys(composeIdentity) {
		v, ok := composeEnvValue(composeIdentity[k])
		if !ok {
			return "", errComposeEnv
		}
		env.WriteString(k + "=" + v + "\n")
	}
	vars, err := c.resolveEnv(ctx, app.Env)
	if err != nil {
		var r Refusal
		if errors.As(err, &r) {
			return "", r
		}
		return "", errComposeEnv
	}
	for _, e := range vars {
		v, ok := composeEnvValue(e.Value)
		switch {
		case !ok && e.Sensitive:
			return "", errComposeSecret
		case !ok:
			return "", errComposeEnv
		}
		env.WriteString(e.Name + "=" + v + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env.String()), 0600); err != nil {
		return "", errComposeFiles
	}
	if len(req.Manifest.Registries) == 0 {
		return "", nil
	}
	type auth struct {
		Auth string `json:"auth"`
	}
	config := struct {
		Auths map[string]auth `json:"auths"`
	}{Auths: map[string]auth{}}
	for _, host := range sortedKeys(req.Manifest.Registries) {
		reg := req.Manifest.Registries[host]
		info, value, err := c.Store.Secret(ctx, reg.PasswordSecret)
		if err != nil || info.Registry != host {
			return "", errComposeRegistry
		}
		config.Auths[host] = auth{Auth: base64.StdEncoding.EncodeToString([]byte(reg.Username + ":" + string(value)))}
	}
	b, err := json.Marshal(config)
	if err != nil {
		return "", errComposeFiles
	}
	authDir, err := c.newComposeDir(".auth-")
	if err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(authDir, "config.json"), b, 0600); err != nil {
		c.cleanupCompose(ctx, authDir)
		return "", errComposeFiles
	}
	return authDir, nil
}

// composeConfigPort is a published or unpublished port in `compose config --format json`.
type composeConfigPort struct {
	HostIP    string `json:"host_ip,omitempty"`
	Published string `json:"published,omitempty"`
}

// composeConfigMount is a volume mount of a service in `compose config --format json`.
type composeConfigMount struct {
	Type   string `json:"type,omitempty"`
	Source string `json:"source,omitempty"`
	Target string `json:"target,omitempty"`
}

// composeConfigService is the part of a service the plan reads. Most fields are one setting that a deploy must not use
// unless it comes from an administrator, or is a fixed rule of its own. Image, Platform, Networks, Scale and Deploy are
// what Compose compares a container with, and the number of containers it keeps.
type composeConfigService struct {
	ContainerName string                     `json:"container_name,omitempty"`
	Image         string                     `json:"image,omitempty"`
	Platform      string                     `json:"platform,omitempty"`
	Networks      map[string]json.RawMessage `json:"networks,omitempty"`
	Scale         *int                       `json:"scale,omitempty"`
	Deploy        *struct {
		Replicas *int `json:"replicas,omitempty"`
	} `json:"deploy,omitempty"`
	Build             json.RawMessage      `json:"build,omitempty"`
	Ports             []composeConfigPort  `json:"ports,omitempty"`
	Volumes           []composeConfigMount `json:"volumes,omitempty"`
	VolumesFrom       []string             `json:"volumes_from,omitempty"`
	Privileged        bool                 `json:"privileged,omitempty"`
	NetworkMode       string               `json:"network_mode,omitempty"`
	Pid               string               `json:"pid,omitempty"`
	Ipc               string               `json:"ipc,omitempty"`
	Uts               string               `json:"uts,omitempty"`
	UsernsMode        string               `json:"userns_mode,omitempty"`
	Cgroup            string               `json:"cgroup,omitempty"`
	CapAdd            []string             `json:"cap_add,omitempty"`
	Devices           json.RawMessage      `json:"devices,omitempty"`
	DeviceCgroupRules []string             `json:"device_cgroup_rules,omitempty"`
	SecurityOpt       []string             `json:"security_opt,omitempty"`
	EnvFile           json.RawMessage      `json:"env_file,omitempty"`
	Secrets           []composeServiceRef  `json:"secrets,omitempty"`
	Configs           []composeServiceRef  `json:"configs,omitempty"`
	Logging           *composeLogging      `json:"logging,omitempty"`
}

// composeLogging is a service's log driver and options in `compose config --format json`.
type composeLogging struct {
	Driver  string            `json:"driver,omitempty"`
	Options map[string]string `json:"options,omitempty"`
}

// composeLogUnlimited reports whether a Compose service's logs grow without a size limit. daemonDriver is the daemon's
// default log driver; daemonMaxSize is log-opts.max-size from the daemon's configuration, "" when none. Only json-file
// can be unlimited: local rotates by default, and any other driver is the operator's choice, which Kedgr does not judge.
// Docker merges the daemon's log-opts into a container's log config, key by key, when the container's driver is the
// daemon's default driver. So the service's max-size, or else the daemon's when the drivers match, decides, and the
// service is unlimited only when that is empty. Other log-opts do not matter here.
func composeLogUnlimited(l *composeLogging, daemonDriver, daemonMaxSize string) bool {
	driver, options := daemonDriver, map[string]string(nil)
	if l != nil {
		if l.Driver != "" {
			driver = l.Driver
		}
		options = l.Options
	}
	if driver != "json-file" {
		return false
	}
	maxSize := options["max-size"]
	if maxSize == "" && driver == daemonDriver {
		maxSize = daemonMaxSize
	}
	return maxSize == ""
}

// composeServiceRef is a secret or config a service uses, by its top-level name.
type composeServiceRef struct {
	Source string `json:"source"`
}

// composeTopFile is a top-level secret or config. A file is a path on the host.
type composeTopFile struct {
	File string `json:"file,omitempty"`
}

// composeConfigVolume is a named volume in `compose config --format json`.
type composeConfigVolume struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver,omitempty"`
	DriverOpts map[string]string `json:"driver_opts,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	External   json.RawMessage   `json:"external,omitempty"`
}

// composeConfigFile is the part of `compose config --format json` the plan reads.
type composeConfigFile struct {
	Services map[string]composeConfigService `json:"services"`
	Volumes  map[string]composeConfigVolume  `json:"volumes,omitempty"`
	Networks map[string]composeConfigVolume  `json:"networks,omitempty"`
	Secrets  map[string]composeTopFile       `json:"secrets,omitempty"`
	Configs  map[string]composeTopFile       `json:"configs,omitempty"`
}

func (v composeConfigVolume) external() bool {
	s := string(v.External)
	return s != "" && s != "null" && s != "false"
}

// ComposeUncheckable is a Compose read that the app's server could not answer, or whose server could not be found: its
// Reason is that public refusal, such as "server b is unreachable". A caller that judges the project says it could not
// check it, never that it passed (4d, S35-11).
type ComposeUncheckable struct{ Reason Refusal }

func (e ComposeUncheckable) Error() string { return string(e.Reason) }

// errLogDriverUnread is the reason a Compose app's logs could not be checked when its server's daemon did not report its
// default log driver.
const errLogDriverUnread Refusal = "the server's log driver could not be read"

// uncheckable is err as ComposeUncheckable when it is a refusal PublicMessage accepts, and err otherwise.
func uncheckable(err error) error {
	var r Refusal
	if errors.As(err, &r) && PublicMessage(string(r)) {
		return ComposeUncheckable{r}
	}
	return err
}

// ComposeServicesWithoutLogLimit returns the sorted names of the services of app's deployed Compose project in m whose
// logs grow without a size limit, by composeLogUnlimited. It reads the project's stored files with config on the app's
// server, and that server's default log driver. daemonMaxSize is the log-opts max-size of the agent's own daemon, so it
// counts only for an app there: another server's daemon.json is not the agent's to read, and a service on it that relies
// on its daemon's limit counts as unlimited. A server that cannot be found or does not answer is ComposeUncheckable. It
// changes nothing.
func (c *Controller) ComposeServicesWithoutLogLimit(ctx context.Context, m manifest.Manifest, app, daemonMaxSize string) ([]string, error) {
	if c.StateDir == "" {
		return nil, errComposeUnavailable
	}
	site, err := c.composeOn(ctx, m, app)
	if err != nil {
		return nil, uncheckable(err)
	}
	if site.remote {
		daemonMaxSize = ""
	}
	daemonDriver := ""
	if le, ok := site.host.(logDriverEngine); ok {
		if daemonDriver, err = le.LoggingDriver(ctx); err != nil {
			if f := site.fault(err); f != nil {
				return nil, uncheckable(f)
			}
			// A daemon that answered its node and then not /info, such as a timeout or a proxy's 502, still leaves the
			// app unchecked, which the doctor says (4d review F4).
			return nil, ComposeUncheckable{errLogDriverUnread}
		}
	}
	project := m.ComposeProject(c.Environment, app)
	out, _, err := site.RunCompose(ctx, engine.ComposeRun{Project: project, Dir: c.composeDir(project), Command: engine.ComposeConfig{}})
	if err != nil {
		if f := site.fault(err); f != nil {
			return nil, uncheckable(f)
		}
		return nil, errComposeConfig
	}
	var cfg composeConfigFile
	if json.Unmarshal(out, &cfg) != nil {
		return nil, errComposeConfig
	}
	var names []string
	for name, svc := range cfg.Services {
		if composeLogUnlimited(svc.Logging, daemonDriver, daemonMaxSize) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// composeHashes reads the `<service> <hash>` lines of `compose config --hash *`. A service named twice is no answer.
func composeHashes(out []byte) (map[string]string, error) {
	hashes := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if _, repeated := hashes[fields[0]]; repeated || len(fields) != 2 || !composeHash.MatchString(fields[1]) {
			return nil, errComposeConfig
		}
		hashes[fields[0]] = fields[1]
	}
	return hashes, nil
}

// composeInputs is everything buildComposePlan needs, so the plan can be tested without Docker or the Compose CLI.
type composeInputs struct {
	Project, App   string
	Root           string // the Compose root; a bind mount inside it would be replaced by the next deploy
	Stateful       bool
	AllowRecreate  bool // the request carries --allow-recreate and an administrator token
	Adopt          bool
	Admin          bool // the request carries an administrator token; settings that reach the host need one
	Config         composeConfigFile
	Hashes         map[string]string
	Containers     []engine.ComposeContainer
	VolumeExists   map[string]bool                // by resolved volume name, for every non-external volume
	Volumes        map[string]engine.VolumeInfo   // by resolved volume name, what Docker reports for each existing non-external volume
	ProjectVolumes map[string]engine.VolumeInfo   // by Docker volume name, existing volumes labelled with this project
	HostVolumes    map[string]bool                // by Compose volume key
	Sources        map[string]composeVolumeSource // by Compose volume key, which values the source file interpolates
	Expected       map[string]composeExpected     // by service; nil unless the app is stateful (then only the hash is compared)
	// Unresolved are the services Compose hashes with their references resolved (resolvedHash) whose resolved hash could
	// not be read. Their plain hash proves nothing, so an existing container of one is recreated.
	Unresolved map[string]bool
	// Only, when it is not nil, limits the plan's actions to these services: a handoff start's up names them with
	// --no-deps and removes no orphan, so nothing else changes.
	Only map[string]bool
}

// acts reports whether the plan covers service name.
func (in composeInputs) acts(name string) bool {
	return in.Only == nil || in.Only[name]
}

// guarded reports whether the app's containers must not be recreated, removed or scaled down: a stateful app without an
// administrator's --allow-recreate. The plan's blockers and the guarded up share it.
func (in composeInputs) guarded() bool {
	return in.Stateful && !in.AllowRecreate
}

// PortBlocker describes an explicitly published port bound to all interfaces.
func PortBlocker(service, port string) string {
	return fmt.Sprintf("service %s publishes port %s on all interfaces; bind it to a private address", service, port)
}

// BuildBlocker describes a service that builds an image.
func BuildBlocker(service string) string {
	return fmt.Sprintf("service %s builds an image; Compose apps deploy images only", service)
}

func bindBlocker(service string) string {
	return fmt.Sprintf("service %s binds a path inside the server's Compose directory; use a named volume or a path outside it", service)
}

func deviceBlocker(volume string) string {
	return fmt.Sprintf("volume %s binds a path inside the server's Compose directory; use a named volume or a path outside it", volume)
}

func existingDeviceBlocker(volume string) string {
	return fmt.Sprintf("volume %s binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first", volume)
}

// insideComposeRoot reports whether path is relative, or is root itself or lies under it.
func insideComposeRoot(path, root string) bool {
	if !strings.HasPrefix(path, "/") && !filepath.IsAbs(path) {
		return true
	}
	if root == "" {
		return false
	}
	clean := filepath.Clean(path)
	base := filepath.Clean(root)
	if clean == base {
		return true
	}
	prefix := base
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(clean, prefix)
}

// bindsInside reports whether a volume's driver options bind a path inside root, or a relative path that Compose
// resolves against the project directory.
func bindsInside(opts map[string]string, root string) bool {
	device := opts["device"]
	if device == "" || !hasBindOption(opts["o"]) {
		return false
	}
	return insideComposeRoot(device, root)
}

func hasBindOption(o string) bool {
	for _, part := range strings.Split(o, ",") {
		if p := strings.TrimSpace(part); p == "bind" || p == "rbind" {
			return true
		}
	}
	return false
}

func statefulBlocker(app, service, action string) string {
	verb := "recreate"
	if action == "remove" {
		verb = "remove"
	}
	return fmt.Sprintf("stateful app %s would %s %s; deploy with --allow-recreate and an admin token", app, verb, service)
}

// buildComposePlan compares the configured services and volumes with what exists and lists the blockers. It makes no
// calls, so it is the same whether the plan is a dry run or a deploy.
func buildComposePlan(in composeInputs) ComposePlan {
	plan := ComposePlan{Project: in.Project, Services: []ComposeService{}, Volumes: []ComposeVolume{}}
	byService := map[string][]engine.ComposeContainer{}
	orphans := map[string]bool{}
	for _, ctr := range in.Containers {
		if ctr.OneOff || ctr.Service == "" {
			continue
		}
		if _, ok := in.Config.Services[ctr.Service]; ok {
			byService[ctr.Service] = append(byService[ctr.Service], ctr)
		} else {
			orphans[ctr.Service] = true
		}
	}
	var blockers []string
	actions := map[string]string{}
	for _, name := range sortedKeys(in.Config.Services) {
		svc := in.Config.Services[name]
		if len(svc.Build) > 0 && string(svc.Build) != "null" {
			blockers = append(blockers, BuildBlocker(name))
		}
		for _, p := range svc.Ports {
			if p.Published != "" && (p.HostIP == "" || p.HostIP == "0.0.0.0" || p.HostIP == "::") {
				blockers = append(blockers, PortBlocker(name, p.Published))
				break
			}
		}
		for _, m := range svc.Volumes {
			// A bind mount inside the Compose root is replaced by the next deploy. This applies to administrators too.
			if m.Type == "bind" && insideComposeRoot(m.Source, in.Root) {
				blockers = append(blockers, bindBlocker(name))
				break
			}
		}
		action := "create"
		if containers := byService[name]; len(containers) > 0 {
			action = "keep"
			for _, ctr := range containers {
				// For a service with references, in.Hashes holds the hash with them resolved (composeRefHashes); one whose
				// resolved hash could not be read is recreated.
				if in.Unresolved[name] || ctr.ConfigHash != in.Hashes[name] || in.Expected != nil && composeDiverged(ctr, in.Hashes[name], in.Expected[name]) {
					action = "recreate"
					break
				}
			}
		}
		actions[name] = action
	}
	// Compose recreates a service when it creates or recreates a service it references, though its own hash, resolved
	// against the current container, still matches. A referenced service whose container count changes may change which
	// container comes first by canonical name, the one a reference resolves to; rather than predict Compose's choice, the
	// services that reference it are recreated too. Repeat until nothing changes, so a chain of references follows.
	changes := func(ref string) bool {
		a := actions[ref]
		return a == "create" || a == "recreate" || len(byService[ref]) != in.Config.Services[ref].scale()
	}
	for changed := true; changed; {
		changed = false
		for name, svc := range in.Config.Services {
			for _, ref := range referencedServices(svc) {
				if actions[name] == "keep" && changes(ref) {
					actions[name], changed = "recreate", true
				}
			}
		}
	}
	for _, name := range sortedKeys(in.Config.Services) {
		if in.acts(name) {
			plan.Services = append(plan.Services, ComposeService{Name: name, Action: actions[name]})
		}
	}
	// --remove-orphans removes the containers of services the file no longer defines.
	for _, name := range sortedKeys(orphans) {
		if in.Only != nil {
			break
		}
		plan.Services = append(plan.Services, ComposeService{Name: name, Action: "remove"})
	}
	volumeBlocked := map[string]bool{}
	for _, key := range sortedKeys(in.Config.Volumes) {
		v := in.Config.Volumes[key]
		if v.external() {
			continue
		}
		// A bind device inside the Compose root is replaced by the next deploy. This applies to administrators and adoptions too.
		if bindsInside(v.DriverOpts, in.Root) {
			blockers = append(blockers, deviceBlocker(key))
			volumeBlocked[v.Name] = true
		}
		action := "keep"
		if !in.VolumeExists[v.Name] {
			action = "create"
		} else if live, ok := in.Volumes[v.Name]; ok && composeVolumeDiverged(in.Project, v, live, in.Sources[key]) {
			// Compose keeps the volume as it is, so the plan says keep; the deploy may not claim the file's configuration.
			// This applies to administrators and adoptions too: only a new volume takes a new configuration.
			blockers = append(blockers, composeVolumeBlocker(key))
			volumeBlocked[v.Name] = true
		}
		plan.Volumes = append(plan.Volumes, ComposeVolume{Name: v.Name, Action: action})
	}
	// An existing project volume whose bind device lies inside the Compose root loses its data when replaceProjectDir runs,
	// even if the incoming file switched to another volume, dropped the declaration, or declared it without bind options.
	for _, name := range sortedKeys(in.ProjectVolumes) {
		if volumeBlocked[name] {
			continue
		}
		if bindsInside(in.ProjectVolumes[name].Options, in.Root) {
			blockers = append(blockers, existingDeviceBlocker(name))
		}
	}
	// Settings that reach the host need an administrator's token, for a deploy and for an adoption alike.
	if !in.Admin {
		for _, key := range sortedKeys(in.Config.Volumes) {
			v := in.Config.Volumes[key]
			if (v.Driver != "" && v.Driver != "local") || len(v.DriverOpts) > 0 || in.HostVolumes[key] {
				blockers = append(blockers, fmt.Sprintf("volume %s uses a host-access driver%s", key, hostAccessSuffix))
			}
		}
		for _, name := range sortedKeys(in.Config.Services) {
			blockers = append(blockers, hostAccessBlockers(name, in.Config.Services[name], in.Config)...)
		}
	}
	if in.guarded() && !in.Adopt {
		for _, s := range plan.Services {
			if s.Action == "recreate" || s.Action == "remove" {
				blockers = append(blockers, statefulBlocker(in.App, s.Name, s.Action))
			}
		}
		// Compose removes the excess containers of a scaled-down service whatever the recreate policy.
		for _, name := range sortedKeys(in.Config.Services) {
			if have, want := len(byService[name]), in.Config.Services[name].scale(); have > want && in.acts(name) {
				blockers = append(blockers, statefulScaleBlocker(in.App, name, have, want))
			}
		}
	}
	plan.Blockers = blockers
	return plan
}

// hostAccessSuffix ends the refusal for a setting that reaches the host. Only an administrator's token may deploy it.
const hostAccessSuffix = "; deploy it with an admin token"

// hostAccessBlockers lists what one service reaches on the host: privileged mode, host namespaces, added capabilities,
// host devices, relaxed security options, host bind mounts, env_file, and secrets or configs read from host files.
func hostAccessBlockers(name string, svc composeConfigService, cfg composeConfigFile) []string {
	var out []string
	if svc.Privileged {
		out = append(out, fmt.Sprintf("service %s runs privileged%s", name, hostAccessSuffix))
	}
	namespaces := []struct{ label, mode string }{
		{"network", svc.NetworkMode}, {"pid", svc.Pid}, {"ipc", svc.Ipc}, {"uts", svc.Uts}, {"user", svc.UsernsMode}, {"cgroup", svc.Cgroup},
	}
	for _, ns := range namespaces {
		if ns.mode == "host" {
			out = append(out, fmt.Sprintf("service %s uses the host %s namespace%s", name, ns.label, hostAccessSuffix))
		}
	}
	// A namespace or volume shared with a container outside the project shares that container's resources. Only a
	// service of the project is allowed: a bare name in volumes_from, or service: for a namespace.
	for _, mode := range []string{svc.NetworkMode, svc.Pid, svc.Ipc, svc.UsernsMode} {
		if other, ok := sharedContainer(mode); ok {
			out = append(out, sharesContainerBlocker(name, other))
		}
	}
	for _, ref := range svc.VolumesFrom {
		if other, ok := sharedContainer(ref); ok {
			out = append(out, sharesContainerBlocker(name, other))
		}
	}
	if len(svc.CapAdd) > 0 {
		out = append(out, fmt.Sprintf("service %s adds capabilities%s", name, hostAccessSuffix))
	}
	if nonEmptyJSON(svc.Devices) || len(svc.DeviceCgroupRules) > 0 {
		out = append(out, fmt.Sprintf("service %s maps host devices%s", name, hostAccessSuffix))
	}
	for _, opt := range svc.SecurityOpt {
		if relaxesSecurity(opt) {
			out = append(out, fmt.Sprintf("service %s relaxes security options%s", name, hostAccessSuffix))
			break
		}
	}
	for _, m := range svc.Volumes {
		if m.Type == "bind" {
			out = append(out, fmt.Sprintf("service %s mounts host path %s%s", name, safePath(m.Source), hostAccessSuffix))
		}
	}
	if nonEmptyJSON(svc.EnvFile) {
		out = append(out, fmt.Sprintf("service %s reads an env_file from the host%s", name, hostAccessSuffix))
	}
	for _, ref := range svc.Secrets {
		if cfg.Secrets[ref.Source].File != "" {
			out = append(out, fmt.Sprintf("service %s reads a host file through secret %s%s", name, ref.Source, hostAccessSuffix))
		}
	}
	for _, ref := range svc.Configs {
		if cfg.Configs[ref.Source].File != "" {
			out = append(out, fmt.Sprintf("service %s reads a host file through config %s%s", name, ref.Source, hostAccessSuffix))
		}
	}
	return out
}

// relaxesSecurity reports whether a security_opt entry switches a protection off.
func relaxesSecurity(opt string) bool {
	return strings.Contains(opt, "unconfined") || strings.Contains(opt, "label:disable") || strings.Contains(opt, "label=disable")
}

// safePath returns a host path that a refusal may show: short printable ASCII. Any other path is not shown.
func safePath(p string) string {
	if p == "" || len(p) > 200 {
		return "(path not shown)"
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return "(path not shown)"
		}
	}
	return p
}

// sharedContainer returns the container a reference names. A reference is "container:NAME", optionally followed by a
// ":mode" suffix as volumes_from allows. A service of the project is not a container, so it reports false.
func sharedContainer(ref string) (string, bool) {
	name, ok := strings.CutPrefix(ref, "container:")
	if !ok {
		return "", false
	}
	name, _, _ = strings.Cut(name, ":")
	return name, true
}

// sharesContainerBlocker refuses a service that shares a container outside the project. The name is shown only when
// it is safe to show.
func sharesContainerBlocker(service, container string) string {
	return fmt.Sprintf("service %s shares container %s%s", service, safePath(container), hostAccessSuffix)
}

// nonEmptyJSON reports whether a list or object in a Compose config holds anything.
func nonEmptyJSON(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t != "" && t != "null" && t != "[]" && t != "{}"
}

// firstDifference names the first service or volume an adoption would change, or returns "" when it would change none.
func firstDifference(p ComposePlan) string {
	for _, s := range p.Services {
		if s.Action != "keep" {
			return "service " + s.Name
		}
	}
	for _, v := range p.Volumes {
		if v.Action != "keep" {
			return "volume " + v.Name
		}
	}
	return ""
}

// composePlanIn plans req inside dir, which holds the staged files. It makes no changes. files are extra Compose files
// every run reads after the project's own, such as a handoff start's pins override. services, when it is not nil, limits
// the plan's actions to those services.
func (c *Controller) composePlanIn(ctx context.Context, dir string, actor Actor, req Request, adopt bool, files, services []string, reserve ...func([]state.Claim) error) (checked composeChecked, resultErr error) {
	check := "compose overlay network"
	defer func() {
		if resultErr != nil {
			resultErr = preflightCheck(check, resultErr)
		}
	}()
	project := req.Manifest.ComposeProject(c.Environment, req.App)
	app := req.Manifest.Apps[req.App]
	if !req.rollback {
		if c.engine() == nil {
			return composeChecked{}, errComposeOverlay
		}
		networkName := req.Manifest.NetworkName(c.Environment)
		network, err := c.engine().InspectNetwork(ctx, networkName)
		if err != nil || network.Name != networkName || network.Driver != "overlay" || network.Scope != "swarm" || !network.Attachable {
			return composeChecked{}, errComposeOverlay
		}
	}
	check = "compose configuration"
	// Config and hash run on the app's server, so a path they resolve is that server's (S35-10).
	site, err := c.composeOn(ctx, req.Manifest, req.App)
	if err != nil {
		return composeChecked{}, err
	}
	// --no-env-resolution keeps env_file in the output; config --hash still resolves env files, so a missing one fails here.
	out, _, err := site.RunCompose(ctx, engine.ComposeRun{Project: project, Dir: dir, Files: files, Command: engine.ComposeConfig{}})
	if err != nil {
		return composeChecked{}, site.failure(err, errComposeConfig)
	}
	var cfg composeConfigFile
	if json.Unmarshal(out, &cfg) != nil || len(cfg.Services) == 0 {
		return composeChecked{}, errComposeConfig
	}
	check = "compose networks"
	// A deploy checked the overlay on the Cluster above; a rollback, which may not use its old overlay, checks it there only
	// when its configuration does.
	if err := c.checkComposeNetworkModes(ctx, req.Manifest, req.App, cfg, !req.rollback); err != nil {
		return composeChecked{}, err
	}
	check = "compose hostnames"
	if err := checkComposeHostnames(app, cfg, req.Manifest.NetworkName(c.Environment)); err != nil {
		return composeChecked{}, err
	}
	check = "compose name reservation"
	names, err := composeConfigNames(project, cfg, false)
	if err != nil {
		return composeChecked{}, err
	}
	if len(reserve) > 0 && reserve[0] != nil {
		if !req.rollback {
			names = append(names, state.Claim{Kind: state.ClaimNetwork, Name: req.Manifest.NetworkName(c.Environment)})
		}
		if err := reserve[0](names); err != nil {
			return composeChecked{}, sanitizeComposeConflict(err, composeClaimLabels(project, cfg))
		}
	}
	check = "compose configuration hashes"
	hashOut, _, err := site.RunCompose(ctx, engine.ComposeRun{Project: project, Dir: dir, Files: files, Command: engine.ComposeHash{}})
	if err != nil {
		return composeChecked{}, site.failure(err, errComposeConfig)
	}
	hashes, err := composeHashes(hashOut)
	if err != nil {
		return composeChecked{}, err
	}
	for name := range cfg.Services {
		if hashes[name] == "" {
			return composeChecked{}, errComposeConfig
		}
	}
	check = "compose containers"
	// The project's containers, volumes and images are its server's (4d).
	ce, ok := site.host.(composeEngine)
	if !ok {
		return composeChecked{}, errComposeUnavailable
	}
	containers, err := ce.ComposeContainers(ctx, project)
	if err != nil {
		return composeChecked{}, site.failure(err, errComposePlan)
	}
	// From here on, a service with references has the hash Compose writes for it, or is unresolved.
	refHashes, err := c.composeRefHashes(ctx, site, project, dir, files, cfg, containers)
	if err != nil {
		return composeChecked{}, err
	}
	unresolved := map[string]bool{}
	for name, svc := range cfg.Services {
		if hash, ok := refHashes[name]; ok {
			hashes[name] = hash
		} else if resolvedHash(svc) {
			unresolved[name] = true
		}
	}
	var expected map[string]composeExpected
	if app.Stateful {
		if expected, err = c.composeExpectations(ctx, req.Manifest, req.App, pinnedConfig(cfg, req.handoffPins)); err != nil {
			return composeChecked{}, err
		}
	}
	check = "compose volumes"
	if err := c.checkComposeRetainedVolumes(ctx, req.App, site.server, cfg); err != nil {
		return composeChecked{}, err
	}
	inspector, _ := site.host.(interface {
		InspectVolume(context.Context, string) (engine.VolumeInfo, error)
	})
	// inspected holds what Docker reports by volume name, so each volume is inspected once; a volume Docker does not hold
	// is recorded as absent.
	inspected := map[string]engine.VolumeInfo{}
	absent := map[string]bool{}
	inspect := func(name string) (engine.VolumeInfo, bool, error) {
		if info, ok := inspected[name]; ok {
			return info, true, nil
		}
		if absent[name] {
			return engine.VolumeInfo{}, false, nil
		}
		if inspector == nil {
			return engine.VolumeInfo{}, false, errComposeUnavailable
		}
		info, err := inspector.InspectVolume(ctx, name)
		switch {
		case statusIs(err, 404):
			absent[name] = true
			return engine.VolumeInfo{}, false, nil
		case err != nil:
			return engine.VolumeInfo{}, false, site.failure(err, errComposePlan)
		case info.Driver == "":
			return engine.VolumeInfo{}, false, errComposePlan
		}
		inspected[name] = info
		return info, true, nil
	}
	hostVolumes := map[string]bool{}
	for _, service := range cfg.Services {
		for _, mount := range service.Volumes {
			volume, ok := cfg.Volumes[mount.Source]
			if mount.Type != "volume" || !ok {
				continue
			}
			info, found, err := inspect(volume.Name)
			if err != nil {
				return composeChecked{}, err
			}
			if found && ((info.Driver != "" && info.Driver != "local") || len(info.Options) > 0) {
				hostVolumes[mount.Source] = true
			}
		}
	}
	exists := map[string]bool{}
	live := map[string]engine.VolumeInfo{}
	for _, key := range sortedKeys(cfg.Volumes) {
		v := cfg.Volumes[key]
		if v.external() {
			continue
		}
		if v.Name == "" {
			return composeChecked{}, errComposeConfig
		}
		info, found, err := inspect(v.Name)
		if err != nil {
			return composeChecked{}, err
		}
		exists[v.Name] = found
		if found {
			live[v.Name] = info
		}
		// up runs in the project's directory, not where config ran, and resolves a relative device there: on the agent's
		// server dir and c.composeDir, on another the node's stage and project directories (S35-9).
		stage := cmp.Or(site.stage, dir)
		v.DriverOpts = composeDeviceAt(v.DriverOpts, stage, site.dir)
		cfg.Volumes[key] = v
	}
	pe, ok := site.host.(projectVolumeEngine)
	if !ok {
		return composeChecked{}, errComposeUnavailable
	}
	projectVolumeNames, err := pe.ProjectVolumes(ctx, project)
	if err != nil {
		return composeChecked{}, site.failure(err, errComposePlan)
	}
	projectVolumes := map[string]engine.VolumeInfo{}
	for _, name := range projectVolumeNames {
		if !engine.ValidName(name) {
			return composeChecked{}, errComposePlan
		}
		info, found, err := inspect(name)
		if err != nil {
			return composeChecked{}, err
		}
		if found {
			projectVolumes[name] = info
		}
	}
	in := composeInputs{
		Project:        project,
		App:            req.App,
		Root:           site.root,
		Stateful:       app.Stateful,
		AllowRecreate:  req.AllowRecreate && actor.Admin,
		Admin:          actor.Admin,
		Adopt:          adopt,
		Config:         cfg,
		Hashes:         hashes,
		Unresolved:     unresolved,
		Containers:     containers,
		VolumeExists:   exists,
		Volumes:        live,
		ProjectVolumes: projectVolumes,
		HostVolumes:    hostVolumes,
		Sources:        composeVolumeSources(req.ComposeFile, sortedKeys(cfg.Volumes)),
		Expected:       expected,
	}
	if services != nil {
		in.Only = map[string]bool{}
		for _, name := range services {
			in.Only[name] = true
		}
	}
	return composeChecked{Plan: buildComposePlan(in), Guarded: in.guarded() && !in.Adopt, Config: cfg, Hashes: hashes, Containers: containers, Site: site}, nil
}

// planCompose plans a Compose deploy or adoption without changing anything. Blockers are part of the plan.
func (c *Controller) planCompose(ctx context.Context, actor Actor, req Request) (Plan, error) {
	if err := validateManifest(req); err != nil {
		return Plan{}, err
	}
	if err := c.composePreflight(ctx, req); err != nil {
		return Plan{}, err
	}
	dir, err := c.newComposeDir(".plan-")
	if err != nil {
		return Plan{}, err
	}
	defer c.cleanupCompose(ctx, dir)
	auth, err := c.stageCompose(ctx, dir, req)
	if err != nil {
		return Plan{}, err
	}
	if auth != "" {
		defer c.cleanupCompose(ctx, auth)
	}
	checked, err := c.composePlanIn(ctx, dir, actor, req, req.Adopt, nil, nil)
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{App: req.App, Roles: []string{}, Compose: &checked.Plan}
	if req.DryRun {
		wants, err := c.plannedComposeWants(ctx, req, checked)
		if err != nil {
			return Plan{}, err
		}
		if err = c.dryRunPublish(ctx, &plan, req, wants); err != nil {
			return Plan{}, err
		}
		composeHostnameNotes(&plan, wants)
	}
	return plan, nil
}

// composePreflight is the check a Compose deploy runs before it stages anything, the same in its plan, an adoption's
// included, and in its operation: the request, Compose itself, and the app's placement, whose failure is recorded as the
// placement check.
func (c *Controller) composePreflight(ctx context.Context, req Request) error {
	if err := checkComposeRequest(req); err != nil {
		return err
	}
	if err := c.composeReady(); err != nil {
		return err
	}
	// A Compose app runs no command with no role.
	if err := c.checkPlacement(ctx, req.Manifest, []string{req.App}, false); err != nil {
		return preflightCheck("placement", err)
	}
	return nil
}

// planComposeOperation plans a restart or scale of a Compose app. Only restart is supported. An exec is planned by execTarget.
func (c *Controller) planComposeOperation(ctx context.Context, req Request, m manifest.Manifest) (Plan, error) {
	if _, err := c.composeOperationSite(ctx, req, m); err != nil {
		return Plan{}, err
	}
	return Plan{App: req.App, Roles: []string{}}, nil
}

// composeOperationSite is the site a restart of a Compose app runs on, after the checks its plan and its operation
// share: the request, Compose, the app's server and what that server's node can run (composeOn), and the project's
// deployed files. A dry run and the restart therefore refuse with the same text (4d review F9).
func (c *Controller) composeOperationSite(ctx context.Context, req Request, m manifest.Manifest) (composeSite, error) {
	if req.Kind == "scale" {
		return composeSite{}, errScaleCompose
	}
	if req.Role != "" {
		return composeSite{}, errComposeRole
	}
	if err := c.composeReady(); err != nil {
		return composeSite{}, err
	}
	site, err := c.composeOn(ctx, m, req.App)
	if err != nil {
		return composeSite{}, err
	}
	if _, err := os.Stat(c.composeDir(m.ComposeProject(c.Environment, req.App))); err != nil {
		return composeSite{}, errComposeNoFiles
	}
	return site, nil
}

// runComposeRestart restarts the containers of a deployed Compose app. It recreates nothing.
func (c *Controller) runComposeRestart(ctx context.Context, m manifest.Manifest, req Request) state.Outcome {
	site, err := c.composeOperationSite(ctx, req, m)
	if err != nil {
		return failedWith(stepRestartComposeLookup, err)
	}
	project := m.ComposeProject(c.Environment, req.App)
	rctx, cancel := context.WithTimeout(ctx, composeRestartLimit)
	defer cancel()
	if _, _, err := site.RunCompose(rctx, engine.ComposeRun{Project: project, Dir: c.composeDir(project), Command: engine.ComposeRestart{}}); err != nil {
		return failedWith(stepRestartComposeRun, site.failure(err, errComposeRestart))
	}
	return state.Outcome{State: "succeeded"}
}

// failedWith records err as the failure text. Refusals keep their text; anything else gets a generic message.
func failedWith(step failureStep, err error) state.Outcome {
	var r Refusal
	if errors.As(err, &r) {
		return failedAt(step, string(r))
	}
	return failedAt(step, string(errComposeFailed))
}

// reasonEvent is the public event data for one blocker.
func reasonEvent(text string) json.RawMessage {
	b, _ := json.Marshal(api.ReasonEvent{Reason: text}) //nolint:errcheck // A string-only map always marshals as JSON.
	return b
}

// composeDigest is the release digest of a Compose deploy: the SHA-256 of the file it ran.
func composeDigest(file string) string {
	sum := sha256.Sum256([]byte(file))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// runCompose deploys a Compose app, or with adoption records it when nothing would change. Nothing changes when the
// plan has a blocker.
func (c *Controller) runCompose(ctx context.Context, op state.Operation, actor Actor, req Request, rollback bool) (outcome state.Outcome) {
	failPreflight := func(step failureStep, err error) state.Outcome {
		var refusal Refusal
		if errors.As(err, &refusal) {
			switch refusal {
			case errComposeRegistry:
				err = &preflightFailure{check: "compose registry credentials", category: "credential unavailable", err: err}
			case errComposeFiles:
				err = preflightCheck("compose staging files", err)
			case errComposeConfig, errComposeFile, errComposeNotCompose:
				err = preflightCheck("compose configuration", err)
			case errComposeUnavailable:
				err = preflightCheck("compose availability", err)
			case errComposeEnv, errComposeSecret:
				err = preflightCheck("compose environment", err)
			}
		}
		c.recordPreflight(ctx, op.ID, "compose plan", err)
		return failedWith(composePreflightStep(err, step), err)
	}

	req.rollback = rollback
	if err := validateManifest(req); err != nil {
		return failPreflight(stepComposeManifest, errComposeConfig)
	}
	if err := c.composePreflight(ctx, req); err != nil {
		return failPreflight(stepComposeAvailability, err)
	}
	app := req.Manifest.Apps[req.App]
	project := req.Manifest.ComposeProject(c.Environment, req.App)
	budget := composeDefaultTimeout
	if app.Deploy.DeployTimeout != "" {
		d, err := time.ParseDuration(app.Deploy.DeployTimeout)
		if err != nil || d < time.Second {
			return failPreflight(stepComposeBudget, errComposeConfig)
		}
		budget = d
	}
	stage, err := c.newComposeDir(".plan-")
	if err != nil {
		return failPreflight(stepComposeStaging, err)
	}
	defer c.cleanupCompose(ctx, stage)
	auth, err := c.stageCompose(ctx, stage, req)
	if err != nil {
		return failPreflight(stepComposeEnvironment, err)
	}
	if auth != "" {
		defer c.cleanupCompose(ctx, auth)
	}
	var reserved reservation
	defer func() {
		settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		c.dropReservation(settleCtx, reserved)
	}()
	var reserve func([]state.Claim) error
	if c.Reserve != nil {
		reserve = func(names []state.Claim) error {
			var err error
			reserved, err = c.reserveClaims(ctx, names)
			return err
		}
	}
	// A handoff start tags each pinned image under the service's own reference when safe so containers keep the plain
	// config hash, and passes a pins override only for fallback services or retries of earlier override containers
	// (plan-39 R5-1).
	var files []string
	var handoffTags []handoffTag
	handoff := req.handoffServices != nil
	if handoff {
		// A handoff start keeps what runs and starts what is missing: it never recreates by --allow-recreate (R5-1).
		req.AllowRecreate = false
		if len(req.handoffServices) > 0 {
			site, err := c.composeOn(ctx, req.Manifest, req.App)
			if err != nil {
				return failPreflight(stepComposeHandoffConfig, err)
			}
			cfg, err := c.composeConfigOn(ctx, site, stage, project)
			if err != nil {
				return failPreflight(stepComposeHandoffConfig, err)
			}
			if len(cfg.Services) == 0 {
				return failPreflight(stepComposeHandoffConfig, errComposeConfig)
			}
			pins, tags, err := c.handoffOverride(ctx, project, cfg, req)
			if err != nil {
				return failPreflight(stepComposeHandoffPins, err)
			}
			handoffTags = tags
			if len(pins) > 0 {
				tmp, err := c.newComposeDir(".pins-")
				if err != nil {
					return failPreflight(stepComposeHandoffPins, err)
				}
				defer c.cleanupCompose(ctx, tmp)
				file := filepath.Join(tmp, "pins.yaml")
				if os.WriteFile(file, pinsOverride(pins), 0600) != nil {
					return failPreflight(stepComposeHandoffPins, errComposeFiles)
				}
				files = []string{file}
			}
		}
	}
	checked, err := c.composePlanIn(ctx, stage, actor, req, req.Adopt, files, req.handoffServices, reserve)
	if err != nil {
		return failPreflight(stepComposePlan, err)
	}
	plan := checked.Plan
	for _, b := range plan.Blockers {
		_ = c.Store.AppendEvent(ctx, op.ID, state.Event{Kind: "blocked", Data: reasonEvent(b)}) //nolint:errcheck // The first blocker determines the refusal.
	}
	if len(plan.Blockers) > 0 {
		return failPreflight(stepComposeBlockers, Refusal(plan.Blockers[0]))
	}
	if req.Adopt {
		if first := firstDifference(plan); first != "" {
			return failPreflight(stepComposeAdoption, Refusal("adoption would change "+first+"; align the manifest first"))
		}
	}
	// The check step of a publishing deploy confirms, before the project changes, that its routes and records can be
	// published. A handoff start only restarts what park stopped, so it publishes nothing.
	var ing *ingressPublish
	if !handoff {
		wants, err := c.plannedComposeWants(ctx, req, checked)
		if err == nil {
			ing, err = c.publishCheck(ctx, op.ID, req, wants)
		}
		if err != nil {
			return failedAt(stepComposePublishCheck, ingressFailure(err, errIngressPublish))
		}
	}
	if handoff {
		// Each pinned image is present before anything changes: on the target the pull put it there, on the source it never
		// left, so this needs no registry (plan-39 a F1). Retagging runs after the pins are present and before up --pull never.
		if err := c.ensureHandoffImages(ctx, req); err != nil {
			return failPreflight(stepComposeHandoffImages, err)
		}
		if err := c.tagHandoffImages(ctx, checked.Site.host, handoffTags); err != nil {
			return failPreflight(stepComposeHandoffTags, err)
		}
	}
	source, err := json.Marshal(struct {
		ComposeFile string `json:"compose_file"`
		Project     string `json:"project"`
	}{req.ComposeFile, project})
	if err != nil {
		return failedWith(stepComposeSource, errComposeJournal)
	}
	// The source is journaled before the project directory changes, so a rollback can redeploy this file. It is the Compose
	// deploy's point of no return: Compose has no compensation, so from the first change a cancel is refused.
	if err = c.cross(ctx, op.ID, state.Intent{Ordinal: composeSourceOrdinal, Kind: "compose_source", Name: project, Desired: source}, reasonCompose); err != nil {
		if isCancelled(err) {
			return failedWith(stepComposeSource, err)
		}
		return failedWith(stepComposeSource, errComposeJournal)
	}
	dir, err := c.replaceProjectDir(stage, project)
	if err != nil {
		return failedWith(stepComposeInstall, err)
	}
	manifestJSON, err := json.Marshal(req.Manifest)
	if err != nil {
		return failedWith(stepComposeManifest, errComposeJournal)
	}
	cleared := c.accountedRetainedData(req.Manifest, req.App)
	if to := composeTargetServer(checked.Site.server, c.hosts()); to != "" {
		for _, volName := range composeResolvedVolumes(checked.Config) {
			cleared = append(cleared, state.RetainedData{App: req.App, Volume: volName, Server: to, Kind: "compose", Project: project})
		}
	}
	release := &state.Release{App: req.App, Digest: composeDigest(req.ComposeFile), Commit: req.Commit, Modified: req.Modified, Manifest: manifestJSON, ClearedRetained: cleared}
	settings, err := releaseSettings(req, rollback)
	if err != nil {
		return failedWith(stepComposeSettings, errComposeJournal)
	}
	if req.Adopt {
		// On another server the node has no directory for the project yet, so a restart or down there would find nothing:
		// install the adopted files there, as replaceProjectDir did here, and start nothing (4d review F7).
		if checked.Site.remote {
			if _, _, err := checked.Site.RunCompose(ctx, engine.ComposeRun{Project: project, Dir: dir, Command: engine.ComposeInstall{}}); err != nil {
				return failedWith(stepComposeAdoptionInstall, checked.Site.failure(err, errComposeFiles))
			}
		}
		return c.finishComposePublish(ctx, op.ID, req, ing, state.Outcome{State: "succeeded", Protected: req.Manifest.Protected, Release: release, Settings: settings})
	}
	if handoff && len(req.handoffServices) == 0 {
		// The app had no container at park, so its start starts nothing: a bare up would start every service (A6-2).
		return state.Outcome{State: "succeeded", Protected: req.Manifest.Protected, Release: release, Settings: settings}
	}
	// The run is journaled before up starts, so recovery knows a run may have changed the project.
	if err = c.Store.RecordIntent(ctx, op.ID, state.Intent{Ordinal: composeRunOrdinal, Kind: "compose", Name: project, Desired: source}); err != nil {
		return failedWith(stepComposeRunIntent, errComposeJournal)
	}
	if err = c.Store.MarkStep(ctx, op.ID, composeRunOrdinal, "issued", json.RawMessage(`{}`)); err != nil {
		return failedWith(stepComposeRunReceipt, errComposeJournal)
	}
	// Kedgr judges readiness itself: Compose's --wait fails a project whose service has exited, even with code 0, so a
	// one-shot service could never be deployed. The budget counts from before up, as Compose's wait timeout did.
	upStarted := time.Now()
	deadline := upStarted.Add(budget)
	upCtx, cancel := context.WithDeadline(ctx, deadline.Add(composeUpWindow))
	defer cancel()
	up := engine.ComposeUp{Mode: engine.UpReplace}
	if checked.Guarded {
		// --no-recreate keeps every existing container whatever changed; =false also overrides COMPOSE_REMOVE_ORPHANS.
		// A change that needed either shows in composeGuardHolds.
		up = engine.ComposeUp{Mode: engine.UpGuarded}
	}
	if handoff {
		// Only the services that had a container at park, each alone, from the images it pinned: --no-deps leaves every
		// other service as it is, --pull never overrides each pull_policy, and =false removes nothing park left (R6-1).
		// --no-recreate keeps every container that survived, stateful or not: Compose would recreate one whose local tag
		// names another image now, on that image and off its pin (review S4-F3).
		up = engine.ComposeUp{Mode: engine.UpHandoff, Services: req.handoffServices}
	}
	runStep := stepComposeUp
	_, stderr, err := checked.Site.RunCompose(upCtx, engine.ComposeRun{Project: project, Dir: dir, Files: files, Command: up, DockerConfig: auth})
	if err != nil {
		c.recordComposeUpFailure(ctx, op.ID, req, checked.Site, err, stderr)
		err = checked.Site.failure(err, errComposeUp)
	} else if checked.Guarded {
		// Read the expectations again: up may have pulled a newer image for the same reference.
		after, e1 := checked.Site.host.(composeEngine).ComposeContainers(upCtx, project)
		want, e2 := c.composeExpectations(upCtx, req.Manifest, req.App, pinnedConfig(checked.Config, req.handoffPins))
		before := checked.Containers
		if handoff {
			// A handoff start's up touches only the services it names, so only theirs are judged (R6-1).
			before, after = namedContainers(before, req.handoffServices), namedContainers(after, req.handoffServices)
		}
		switch {
		case e1 != nil:
			err = checked.Site.failure(e1, errComposeFailed)
		case e2 != nil:
			// composeExpectations has classified a fault of the app's server; failure passes it through (4d review r2 F8).
			err = checked.Site.failure(e2, errComposeFailed)
		case !composeGuardHolds(before, after, checked.Hashes, want):
			err = errComposeGuard
		}
	}
	if err == nil {
		var only []string
		if handoff {
			// ps lists the whole project; a handoff start answers only for the services it names (review S4-F5).
			only = req.handoffServices
		}
		runStep = stepComposeReadiness
		err = c.waitComposeOn(upCtx, checked.Site, project, dir, only, upStarted, deadline, budget)
	}
	if err != nil {
		if err := c.Store.MarkStep(ctx, op.ID, composeRunOrdinal, "finished", json.RawMessage(`{"ok":false}`)); err != nil {
			return failedWith(stepComposeResult, errComposeJournal)
		}
		var r Refusal
		if errors.As(err, &r) {
			return failedWith(runStep, r)
		}
		return failedWith(runStep, errComposeUp)
	}
	if err = c.Store.MarkStep(ctx, op.ID, composeRunOrdinal, "finished", json.RawMessage(`{"ok":true}`)); err != nil {
		return failedWith(stepComposeResult, errComposeJournal)
	}
	return c.finishComposePublish(ctx, op.ID, req, ing, state.Outcome{State: "succeeded", Protected: req.Manifest.Protected, Release: release, Settings: settings})
}

// composeContainer is one line of `compose ps --all --format json`, parsed where it enters.
type composeContainer struct {
	ID       string `json:"ID"`
	Service  string `json:"Service"`
	State    string `json:"State"`  // running, exited, created, restarting, paused, dead, removing
	Health   string `json:"Health"` // "", starting, healthy, unhealthy
	ExitCode *int   `json:"ExitCode"`
}

// parseComposePS parses the output of `compose ps --all --format json`. Compose prints one JSON object per line; older
// releases print one JSON array. Blank output is no containers. Each container becomes a replica of its service: the exit
// code is kept for an exited one only, and no health check is the inventory's "none".
func parseComposePS(out []byte) (map[string][]api.Replica, error) {
	var list []composeContainer
	if trimmed := bytes.TrimSpace(out); len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, errors.New("compose ps output is not JSON")
		}
	} else {
		for _, line := range bytes.Split(out, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var c composeContainer
			if err := json.Unmarshal(line, &c); err != nil {
				return nil, errors.New("compose ps output is not JSON")
			}
			list = append(list, c)
		}
	}
	services := map[string][]api.Replica{}
	for _, c := range list {
		if c.Service == "" {
			return nil, errors.New("compose ps container has no service")
		}
		r := api.Replica{ContainerID: c.ID, State: c.State, Health: c.Health}
		if r.Health == "" {
			r.Health = "none"
		}
		if c.State == "exited" {
			r.ExitCode = c.ExitCode
		}
		services[c.Service] = append(services[c.Service], r)
	}
	return services, nil
}

type composeObservation struct {
	replica    api.Replica
	failure    string
	incomplete bool
	// err is the container inspect's error, which the wait classifies with its site: a server that gave no answer fails
	// the wait with its text, and only container state Docker did report can be incomplete.
	err error
}

type composeInspector interface {
	InspectContainer(context.Context, string) (engine.ContainerSnapshot, error)
}

// observeCompose inspects the containers ps listed on host, the project's server.
func (c *Controller) observeCompose(ctx context.Context, host Host, services map[string][]api.Replica, upStarted time.Time) map[string][]composeObservation {
	inspector, _ := host.(composeInspector)
	observations := make(map[string][]composeObservation, len(services))
	for name, replicas := range services {
		for _, replica := range replicas {
			observations[name] = append(observations[name], c.observeComposeContainer(ctx, host, inspector, name, replica, upStarted))
		}
	}
	return observations
}

func (c *Controller) observeComposeContainer(ctx context.Context, host Host, inspector composeInspector, name string, ps api.Replica, upStarted time.Time) (observed composeObservation) {
	if failure := composeContainerFailure(name, ps); failure != "" {
		return composeObservation{replica: ps, failure: failure}
	}
	id := ps.ContainerID
	var live engine.ContainerSnapshot
	if inspector != nil && id != "" {
		var err error
		live, err = inspector.InspectContainer(ctx, id)
		if err != nil || live.ID != id {
			live = engine.ContainerSnapshot{}
		}
		// The wait classifies the inspect's error with its site (observedFault).
		defer func() { observed.err = err }()
	}
	current := ps
	if live.ID != "" {
		current = api.Replica{ContainerID: id, State: live.State, Health: live.Health}
		if live.State == "exited" || live.State == "dead" {
			current.ExitCode = live.ExitCode
		}
	}
	obs := composeObservation{replica: current}
	observedAt := time.Now()
	if ps.State == "restarting" || live.State == "restarting" {
		obs.failure = composeRestartFailure(ctx, host, name, id, live, upStarted, observedAt)
		return obs
	}
	if live.ID == "" || live.State == "running" && !live.Running {
		obs.incomplete = true
		return obs
	}
	restarted, complete := composeRestartSinceUp(live, upStarted, observedAt)
	if restarted {
		obs.failure = composeRestartFailure(ctx, host, name, id, live, upStarted, observedAt)
		return obs
	}
	if obs.failure = composeContainerFailure(name, current); obs.failure != "" {
		return obs
	}
	switch current.State {
	case "running":
		obs.incomplete = !complete || current.Health != "none" && current.Health != "healthy" && current.Health != "starting"
	case "exited":
		obs.incomplete = !complete || live.Running || current.ExitCode == nil
	case "created", "starting", "paused", "removing":
	default:
		obs.incomplete = true
	}
	return obs
}

// A running container retains the previous run's finish time. An exited container keeps the start and finish of the same run.
func composeRestartSinceUp(live engine.ContainerSnapshot, since, until time.Time) (restarted, complete bool) {
	if live.State != "running" && live.State != "exited" {
		return false, true
	}
	if live.RestartCount == nil || *live.RestartCount < 0 {
		return false, false
	}
	if *live.RestartCount == 0 {
		return false, true
	}
	started, err := time.Parse(time.RFC3339Nano, live.StartedAt)
	if err != nil || started.IsZero() || live.FinishedAt == nil || live.FinishedAt.IsZero() {
		return false, false
	}
	first, second := started, *live.FinishedAt
	if live.State == "running" {
		first, second = second, first
	}
	if first.After(second) || second.After(until) {
		return false, false
	}
	return !first.Before(since), true
}

// composeRestartFailure names the exit that restarted a container, read from host, the project's server.
func composeRestartFailure(ctx context.Context, host Host, name, id string, live engine.ContainerSnapshot, since, until time.Time) string {
	if live.ExitCode != nil && (live.State == "restarting" || live.State == "exited" || live.State == "dead") {
		return composeExitFailure(name, *live.ExitCode)
	}
	if history, ok := host.(interface {
		LastContainerExitCode(context.Context, string, time.Time, time.Time) (int, bool, error)
	}); ok && id != "" {
		if code, found, err := history.LastContainerExitCode(ctx, id, since, until); err == nil && found {
			return composeExitFailure(name, code)
		}
	}
	return "service " + name + " restarted (last exit code unavailable)"
}

func composeContainerFailure(name string, r api.Replica) string {
	switch {
	case r.State == "dead":
		if r.ExitCode == nil {
			return composeExitFailure(name, -1)
		}
		return composeExitFailure(name, *r.ExitCode)
	case r.State == "exited" && r.ExitCode != nil && *r.ExitCode != 0:
		return composeExitFailure(name, *r.ExitCode)
	case r.State == "running" && r.Health == "unhealthy":
		return "service " + name + " is unhealthy"
	}
	return ""
}

func composeExitFailure(name string, code int) string {
	return fmt.Sprintf("service %s exited with code %d", name, code)
}

// composeVerdict considers services in name order. A definite failure takes precedence over an incomplete read or a
// pending service. When the poll is incomplete, all three results are zero and the wait retries the read.
func composeVerdict(services map[string][]composeObservation) (ready bool, pending string, failure string) {
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	incomplete := false
	for _, name := range names {
		for _, obs := range services[name] {
			r := obs.replica
			switch {
			case obs.failure != "":
				return false, "", obs.failure
			case obs.incomplete:
				incomplete = true
			case r.FinishedOneShot():
			case r.State == "running" && (r.Health == "none" || r.Health == "healthy"):
			case pending == "":
				pending = name
			}
		}
	}
	if incomplete {
		return false, "", ""
	}
	return pending == "", pending, ""
}

// waitCompose requires a fresh ready poll started after the hold, within the deploy deadline. Docker events can wake a poll
// during the hold. A pending observation or failed ps breaks the hold, and malformed output ends the wait immediately.
func (c *Controller) waitCompose(ctx context.Context, project, dir string, upStarted, deadline time.Time, budget time.Duration) error {
	return c.waitComposeServices(ctx, project, dir, nil, upStarted, deadline, budget)
}

// waitComposeServices is waitCompose for the services in only, or every service when only is nil: a container of any other
// service is set aside before it is inspected or judged, and its events wake no poll (review S4-F10).
func (c *Controller) waitComposeServices(ctx context.Context, project, dir string, only []string, upStarted, deadline time.Time, budget time.Duration) error {
	return c.waitComposeOn(ctx, c.agentSite(project), project, dir, only, upStarted, deadline, budget)
}

// waitComposeOn is waitComposeServices on site, the app's server: ps runs there and its containers are inspected there.
// A ps that got no answer from a registered server fails the wait with the server's text.
func (c *Controller) waitComposeOn(ctx context.Context, site composeSite, project, dir string, only []string, upStarted, deadline time.Time, budget time.Duration) error {
	pace := newPacer(c.engine(), waitEvents(project, only))
	defer pace.close()
	wctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	hold := c.monitorHold()
	var readySince time.Time
	timeout := errComposeUp
	for {
		pollStarted := time.Now()
		if !pollStarted.Before(deadline) || wctx.Err() != nil {
			break
		}
		out, _, err := site.RunCompose(wctx, engine.ComposeRun{Project: project, Dir: dir, Command: engine.ComposePS{}})
		if wctx.Err() != nil {
			break
		}
		var next time.Time
		if f := site.fault(err); f != nil {
			return f
		}
		if err != nil {
			timeout = errComposeUp
		} else {
			services, perr := parseComposePS(out)
			if perr != nil {
				return errComposeUp
			}
			if only != nil {
				for name := range services {
					if !slices.Contains(only, name) {
						delete(services, name)
					}
				}
			}
			observed := c.observeCompose(wctx, site.host, services, upStarted)
			if f := observedFault(site, observed); f != nil {
				return f
			}
			ready, pending, failure := composeVerdict(observed)
			if failure != "" {
				return Refusal(failure)
			}
			observedAt := time.Now()
			if !observedAt.Before(deadline) {
				break
			}
			if ready {
				timeout = errComposeReadyHold
				if readySince.IsZero() {
					readySince = observedAt
				}
				next = readySince.Add(hold)
				if hold == 0 || !pollStarted.Before(next) {
					if ctx.Err() != nil {
						return errComposeUp
					}
					// An event queued during inspection may invalidate a container already read in this poll.
					if pace.takeQueuedEvent() {
						continue
					}
					return nil
				}
			} else if pending != "" {
				timeout = Refusal("service " + pending + " not ready after " + strconv.FormatInt(int64(budget/time.Second), 10) + "s")
			} else {
				timeout = errComposeUp
			}
		}
		if next.IsZero() {
			readySince = time.Time{}
		}
		if !pace.waitUntil(wctx, next) {
			break
		}
	}
	if ctx.Err() != nil {
		return errComposeUp
	}
	return timeout
}

// observedFault is the first fault of site among the inspects of observed, in service name order, or nil.
func observedFault(site composeSite, observed map[string][]composeObservation) error {
	for _, name := range sortedKeys(observed) {
		for _, obs := range observed[name] {
			if f := site.fault(obs.err); f != nil {
				return f
			}
		}
	}
	return nil
}

// replaceProjectDir moves the staged files into the project's directory. The new contents are written beside it first.
func (c *Controller) replaceProjectDir(stage, project string) (string, error) {
	next := filepath.Join(c.composeRoot(), project+".next")
	dir := c.composeDir(project)
	if err := fsretry.RemoveAll(next); err != nil {
		return "", errComposeFiles
	}
	if err := fsretry.Rename(stage, next); err != nil {
		return "", errComposeFiles
	}
	if err := fsretry.RemoveAll(dir); err != nil {
		return "", errComposeFiles
	}
	if err := fsretry.Rename(next, dir); err != nil {
		return "", errComposeFiles
	}
	return dir, nil
}

// composeSource returns the Compose file a deploy journaled, or refuses when the operation kept none.
func (c *Controller) composeSource(ctx context.Context, opID string) (string, error) {
	if opID == "" {
		return "", errComposeSourceMissing
	}
	intents, err := c.Store.Intents(ctx, opID)
	if err != nil {
		return "", errComposeSourceMissing
	}
	for _, i := range intents {
		if i.Kind != "compose_source" {
			continue
		}
		var source struct {
			ComposeFile string `json:"compose_file"`
		}
		if json.Unmarshal(i.Desired, &source) != nil || source.ComposeFile == "" {
			return "", errComposeSourceMissing
		}
		return source.ComposeFile, nil
	}
	return "", errComposeSourceMissing
}

// appliedCompose returns the applied manifest of app and whether app is a Compose app. An app with no applied release is
// not one.
func (c *Controller) appliedCompose(ctx context.Context, app string) (manifest.Manifest, bool, error) {
	if c.Store == nil || app == "" {
		return manifest.Manifest{}, false, nil
	}
	r, err := c.Store.Applied(ctx, app)
	if errors.Is(err, sql.ErrNoRows) {
		return manifest.Manifest{}, false, nil
	}
	if err != nil {
		return manifest.Manifest{}, false, errors.New("applied release unavailable")
	}
	var m manifest.Manifest
	if json.Unmarshal(r.Manifest, &m) != nil {
		return manifest.Manifest{}, false, errors.New("applied manifest unavailable")
	}
	a, ok := m.Apps[app]
	return m, ok && a.Kind == "compose", nil
}

func (c *Controller) composeNamesWithLabels(ctx context.Context, req Request) ([]state.Claim, map[state.Claim]string, error) {
	if err := c.composeReady(); err != nil {
		return nil, nil, err
	}
	dir, err := c.newComposeDir(".names-")
	if err != nil {
		return nil, nil, err
	}
	defer c.cleanupCompose(ctx, dir)
	auth, err := c.stageCompose(ctx, dir, req)
	if err != nil {
		return nil, nil, err
	}
	if auth != "" {
		defer c.cleanupCompose(ctx, auth)
	}
	return c.composeNamesIn(ctx, dir, req)
}

func (c *Controller) composeNamesIn(ctx context.Context, dir string, req Request) ([]state.Claim, map[state.Claim]string, error) {
	return c.composeNamesAtWithLabels(ctx, dir, req.Manifest.ComposeProject(c.Environment, req.App), false, req.Manifest, req.App)
}

// composeConfigOn reads and decodes the project's Compose configuration in dir on site, the project's server.
func (c *Controller) composeConfigOn(ctx context.Context, site composeSite, dir, project string) (composeConfigFile, error) {
	out, _, err := site.RunCompose(ctx, engine.ComposeRun{Project: project, Dir: dir, Command: engine.ComposeConfig{}})
	if err != nil {
		return composeConfigFile{}, site.failure(err, errComposeConfig)
	}
	var cfg composeConfigFile
	if json.Unmarshal(out, &cfg) != nil {
		return composeConfigFile{}, errComposeConfig
	}
	return cfg, nil
}

// composeNamesAtWithLabels reads the project's configuration and its claims. Unless managedNetworksOnly, it checks the
// configuration's networks on the server of app in m first.
func (c *Controller) composeNamesAtWithLabels(ctx context.Context, dir, project string, managedNetworksOnly bool, m manifest.Manifest, app string) ([]state.Claim, map[state.Claim]string, error) {
	site, err := c.composeOn(ctx, m, app)
	if err != nil {
		return nil, nil, err
	}
	out, _, err := site.RunCompose(ctx, engine.ComposeRun{Project: project, Dir: dir, Command: engine.ComposeConfig{}})
	if err != nil {
		return nil, nil, site.failure(err, errComposeConfig)
	}
	var cfg composeConfigFile
	if json.Unmarshal(out, &cfg) != nil {
		return nil, nil, errComposeConfig
	}
	if !managedNetworksOnly {
		if err := c.checkComposeNetworkModes(ctx, m, app, cfg, false); err != nil {
			return nil, nil, err
		}
	}
	claims, err := composeConfigNames(project, cfg, managedNetworksOnly)
	return claims, composeClaimLabels(project, cfg), err
}

func namedComposeNetworkMode(mode string) bool {
	return mode != "" && mode != "host" && mode != "none" && mode != "bridge" && mode != "default" && !strings.HasPrefix(mode, "service:") && !strings.HasPrefix(mode, "container:")
}

// checkComposeNetworkModes checks the networks the configuration declares, and each network_mode that names a network,
// on the server that runs app in m: a Compose network is that daemon's own (4d, S35-8). The environment overlay is the
// Cluster's, so it is read there, never on the server: a server with no task on it may not know it yet. overlayChecked
// says the caller has already checked the overlay on the Cluster, so it is skipped.
func (c *Controller) checkComposeNetworkModes(ctx context.Context, m manifest.Manifest, app string, cfg composeConfigFile, overlayChecked bool) error {
	overlay := m.NetworkName(c.Environment)
	local := c.appNetworks(m, app)
	inspect := func(ctx context.Context, name string) (engine.Network, error) {
		if name == overlay {
			return c.engine().InspectNetwork(ctx, name)
		}
		return local(ctx, name)
	}
	var lookup appHostError
	for _, key := range sortedKeys(cfg.Networks) {
		name := cfg.Networks[key].Name
		if !composeResourceKey.MatchString(key) || name == "" || c.engine() == nil {
			return errComposeConfig
		}
		if !engine.ValidName(name) {
			return invalidComposeName("networks", key)
		}
		if name == overlay && overlayChecked {
			continue
		}
		network, err := inspect(ctx, name)
		if errors.As(err, &lookup) {
			return lookup.err
		}
		if err != nil && (!statusIs(err, 404) || cfg.Networks[key].external()) || err == nil && network.Name != name {
			return errComposeNetwork
		}
	}
	for _, key := range sortedKeys(cfg.Services) {
		mode := cfg.Services[key].NetworkMode
		if !namedComposeNetworkMode(mode) {
			continue
		}
		if !engine.ValidName(mode) || c.engine() == nil {
			return errComposeConfig
		}
		if mode == overlay && overlayChecked {
			continue
		}
		network, err := inspect(ctx, mode)
		if errors.As(err, &lookup) {
			return lookup.err
		}
		if err != nil || network.Name != mode {
			return errComposeConfig
		}
	}
	return nil
}

// composeTargetServer returns the server a Compose site targets: siteServer when set, otherwise the agent's server.
func composeTargetServer(siteServer string, hs Hosts) string {
	if siteServer != "" {
		return siteServer
	}
	if hs != nil {
		return hs.AgentServer()
	}
	return ""
}

type composeResolvedVolume struct {
	Name     string
	External bool
}

// composeResolvedVolumeEntries returns every resolved Docker volume declared in cfg.Volumes or mounted as a volume by
// cfg.Services, sorted and deduplicated, preserving whether any declaration marked the volume external: true.
func composeResolvedVolumeEntries(cfg composeConfigFile) []composeResolvedVolume {
	ext := map[string]bool{}
	seen := map[string]bool{}
	add := func(name string, isExternal bool) {
		if name == "" {
			return
		}
		seen[name] = true
		if isExternal {
			ext[name] = true
		}
	}
	for _, key := range sortedKeys(cfg.Volumes) {
		v := cfg.Volumes[key]
		add(v.Name, v.external())
	}
	for _, svcName := range sortedKeys(cfg.Services) {
		for _, mount := range cfg.Services[svcName].Volumes {
			if mount.Type != "volume" {
				continue
			}
			if v, ok := cfg.Volumes[mount.Source]; ok && v.Name != "" {
				add(v.Name, v.external())
			} else if mount.Source != "" {
				add(mount.Source, false)
			}
		}
	}
	names := sortedKeys(seen)
	out := make([]composeResolvedVolume, 0, len(names))
	for _, name := range names {
		out = append(out, composeResolvedVolume{Name: name, External: ext[name]})
	}
	return out
}

// composeResolvedVolumes returns every resolved Docker volume name declared in cfg.Volumes or mounted as a volume by
// cfg.Services, sorted and deduplicated.
func composeResolvedVolumes(cfg composeConfigFile) []string {
	entries := composeResolvedVolumeEntries(cfg)
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name
	}
	return names
}

// checkComposeRetainedVolumes refuses placing any resolved Compose volume on another server than a retained_data row
// for that Docker volume name, regardless of whether the retained row came from an image app or another Compose project.
func (c *Controller) checkComposeRetainedVolumes(ctx context.Context, app, siteServer string, cfg composeConfigFile) error {
	if c.Store == nil {
		return nil
	}
	to := composeTargetServer(siteServer, c.hosts())
	for _, volName := range composeResolvedVolumes(cfg) {
		retained, err := c.Store.RetainedDataByVolume(ctx, volName)
		if err != nil {
			return placementFailure{err}
		}
		for _, r := range retained {
			if err := checkDataLocation(app, r.Server, to); err != nil {
				return err
			}
		}
	}
	return nil
}

func composeConfigNames(project string, cfg composeConfigFile, managedNetworksOnly bool) ([]state.Claim, error) {
	if !engine.ValidName(project) {
		return nil, invalidComposeName("project", "")
	}
	claims := []state.Claim{{Kind: state.ClaimComposeProject, Name: project}}
	for _, k := range sortedKeys(cfg.Volumes) {
		if !composeResourceKey.MatchString(k) {
			return nil, errComposeConfig
		}
		if managedNetworksOnly && cfg.Volumes[k].external() {
			continue
		}
		if cfg.Volumes[k].Name == "" {
			return nil, errComposeConfig
		}
		if !engine.ValidName(cfg.Volumes[k].Name) {
			return nil, invalidComposeName("volumes", k)
		}
		claims = append(claims, state.Claim{Kind: state.ClaimVolume, Name: cfg.Volumes[k].Name})
	}
	for _, k := range sortedKeys(cfg.Networks) {
		if !composeResourceKey.MatchString(k) {
			return nil, errComposeConfig
		}
		if managedNetworksOnly && cfg.Networks[k].external() {
			continue
		}
		if cfg.Networks[k].Name == "" {
			return nil, errComposeConfig
		}
		if !engine.ValidName(cfg.Networks[k].Name) {
			return nil, invalidComposeName("networks", k)
		}
		claims = append(claims, state.Claim{Kind: state.ClaimNetwork, Name: cfg.Networks[k].Name})
	}
	if !managedNetworksOnly {
		for _, key := range sortedKeys(cfg.Services) {
			mode := cfg.Services[key].NetworkMode
			if !namedComposeNetworkMode(mode) {
				continue
			}
			if !composeResourceKey.MatchString(key) || !engine.ValidName(mode) {
				return nil, errComposeConfig
			}
			claims = append(claims, state.Claim{Kind: state.ClaimNetwork, Name: mode})
		}
	}
	return claims, nil
}

func composeClaimLabels(project string, cfg composeConfigFile) map[state.Claim]string {
	labels := map[state.Claim]string{{Kind: state.ClaimComposeProject, Name: project}: "project"}
	for _, key := range sortedKeys(cfg.Volumes) {
		if composeResourceKey.MatchString(key) {
			labels[state.Claim{Kind: state.ClaimVolume, Name: cfg.Volumes[key].Name}] = "volumes." + key
		}
	}
	for _, key := range sortedKeys(cfg.Networks) {
		if composeResourceKey.MatchString(key) {
			labels[state.Claim{Kind: state.ClaimNetwork, Name: cfg.Networks[key].Name}] = "networks." + key
		}
	}
	for _, key := range sortedKeys(cfg.Services) {
		claim := state.Claim{Kind: state.ClaimNetwork, Name: cfg.Services[key].NetworkMode}
		if _, ok := labels[claim]; !ok && namedComposeNetworkMode(claim.Name) && composeResourceKey.MatchString(key) {
			labels[claim] = "services." + key + ".network_mode"
		}
	}
	return labels
}

func composeClaimConflict(label string) Refusal {
	return Refusal("Compose " + label + " name is taken by another project or environment on this server")
}

func sanitizeComposeConflict(err error, labels map[state.Claim]string) error {
	var conflict interface{ ConflictingClaim() state.Claim }
	if errors.As(err, &conflict) {
		if label, ok := labels[conflict.ConflictingClaim()]; ok {
			return composeClaimConflict(label)
		}
	}
	return err
}

var composeResourceKey = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func invalidComposeName(kind, key string) Refusal {
	resource := kind
	if kind != "project" {
		if !composeResourceKey.MatchString(key) {
			return errComposeConfig
		}
		resource += "." + key
	}
	return Refusal(fmt.Sprintf("Compose %s name is not a valid Docker name of at most 128 characters", resource))
}
