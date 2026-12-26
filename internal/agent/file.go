package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"kedgr/internal/manifest"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
	"kedgr/internal/trivy"
)

// File is agent.json: what the agent process needs, and the environments it hosts.
type File struct {
	// Server names the agent's server. Setup writes it from the manifest's servers; without it the name is the
	// hostname. Setup never changes it once set.
	Server           string        `json:"server,omitempty"`
	Listen           string        `json:"listen"`
	DockerSocket     string        `json:"docker_socket"`
	LogFormat        string        `json:"log_format,omitempty"`
	LogLevel         string        `json:"log_level,omitempty"`
	CloudflareAPIURL string        `json:"cloudflare_api_url,omitempty"`
	TelegramAPIURL   string        `json:"telegram_api_url,omitempty"`
	ComposeCommand   []string      `json:"compose_command,omitempty"`
	ApprovalTTL      string        `json:"approval_ttl,omitempty"`
	Cluster          ClusterConfig `json:"cluster"`
	Environments     []Hosted      `json:"environments"`
}

// ClusterConfig holds the server's state and alert settings.
type ClusterConfig struct {
	StateDir string         `json:"state_dir"`
	KeyFile  string         `json:"key_file"`
	Alerts   *ClusterAlerts `json:"alerts,omitempty"`
	Trivy    *trivy.Config  `json:"trivy,omitempty"`
}

// ClusterAlerts configures delivery of server alerts.
type ClusterAlerts struct {
	Reminder string             `json:"reminder,omitempty" yaml:"reminder,omitempty"`
	Telegram *manifest.Telegram `json:"telegram,omitempty" yaml:"telegram,omitempty"`
	Webhook  *manifest.Webhook  `json:"webhook,omitempty" yaml:"webhook,omitempty"`
}

func (a ClusterAlerts) manifestAlerts() manifest.Alerts {
	return manifest.Alerts{Reminder: a.Reminder, Telegram: a.Telegram, Webhook: a.Webhook}
}

// Validate checks the server alert settings using the manifest's channel rules.
func (a ClusterAlerts) Validate() error { return manifest.CheckAlertChannels(a.manifestAlerts()) }

// Hosted is one hosted environment of agent.json.
type Hosted struct {
	Project     string  `json:"project"`
	Environment string  `json:"environment"`
	StateDir    string  `json:"state_dir"`
	KeyFile     string  `json:"key_file"`
	Protected   bool    `json:"protected,omitempty"`
	Network     string  `json:"network,omitempty"`
	Tokens      []Token `json:"tokens"`
}

// ErrOldLayout is the refusal of an agent.json of a release before projects.
var ErrOldLayout = errors.New("agent.json is in the layout of an earlier Kedgr release: set the server up again with kedgr setup")

func ParseFile(b []byte) (File, error) {
	f, _, err := ParseFileWithClusterPresence(b)
	return f, err
}

// ParseFileWithClusterPresence also reports whether the input contained a cluster member, including a null value.
func ParseFileWithClusterPresence(b []byte) (File, bool, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		return File{}, false, err
	}
	if _, ok := keys["environment"]; ok {
		return File{}, false, ErrOldLayout
	}
	var f File
	if err := strictjson.Unmarshal(b, &f); err != nil {
		return File{}, false, fmt.Errorf("agent.json: %w", err)
	}
	// Setup recovery reads agent.json without validating it, so the parser refuses a malformed server itself.
	if err := checkServerName(f.Server); err != nil {
		return File{}, false, fmt.Errorf("agent.json: %w", err)
	}
	_, hasCluster := keys["cluster"]
	return f, hasCluster, nil
}

// errServerName refuses an agent.json server that is not a key of the manifest's servers. It does not repeat the value,
// which may hold a line break.
var errServerName = errors.New("server must be a name of the manifest's servers: lowercase letters, digits, - and _")

// checkServerName checks agent.json's server, which the parsers and Validate share. The name reaches the checks, the
// stats and the server list, so it follows the manifest's grammar. An empty name is the hostname's.
func checkServerName(name string) error {
	if name != "" && !manifest.ValidServerName(name) {
		return errServerName
	}
	return nil
}

// ServerName is the name of the agent's server: the file's server, or else the hostname.
func (f File) ServerName() (string, error) { return f.serverName(os.Hostname) }

func (f File) serverName(hostname func() (string, error)) (string, error) {
	if f.Server != "" {
		return f.Server, nil
	}
	return hostname()
}

func LoadFile(path string) (File, error) {
	var f File
	st, err := os.Stat(path)
	if err != nil {
		return f, err
	}
	if st.Mode().Perm()&0077 != 0 {
		return f, fmt.Errorf("agent config must not be accessible by group or others")
	}
	return parseAgentFile(path)
}

// LoadFileForCLI reads agent.json for an offline CLI command such as kedgr agent token --config. On Windows the
// permission bits are not meaningful, so the private-file check of LoadFile is skipped. Elsewhere it is LoadFile.
func LoadFileForCLI(path string) (File, error) {
	if runtime.GOOS == "windows" {
		return parseAgentFile(path)
	}
	return LoadFile(path)
}

func parseAgentFile(path string) (File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	f, err := ParseFile(b)
	if err != nil {
		return File{}, err
	}
	return f, f.Validate()
}

func (f File) Validate() error {
	if err := checkServerName(f.Server); err != nil {
		return err
	}
	switch f.LogFormat {
	case "", "text", "json":
	default:
		return errors.New("log_format must be text or json")
	}
	switch f.LogLevel {
	case "", "info", "debug":
	default:
		return errors.New("log_level must be info or debug")
	}
	if len(f.Environments) == 0 {
		return fmt.Errorf("at least one environment is required")
	}
	if f.Cluster.StateDir == "" || f.Cluster.KeyFile == "" {
		return errors.New("cluster needs state_dir and key_file")
	}
	if f.Cluster.Alerts != nil {
		if err := f.Cluster.Alerts.Validate(); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
	}
	if f.Cluster.Trivy != nil {
		if err := f.Cluster.Trivy.Validate(); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
	}
	ids := map[string]bool{}
	prefixes := map[string]bool{}
	networks := map[string]bool{}
	digests := map[string]bool{}
	for _, h := range f.Environments {
		if h.Project == "" {
			return fmt.Errorf("a hosted environment needs a project")
		}
		if h.StateDir == "" || h.KeyFile == "" {
			return fmt.Errorf("a hosted environment needs state_dir and key_file")
		}
		id := h.Project + "/" + h.Environment
		if ids[id] {
			return fmt.Errorf("duplicate hosted environment")
		}
		ids[id] = true
		prefix := h.Project + "-" + h.Environment
		if prefixes[prefix] {
			return fmt.Errorf("duplicate project-environment prefix")
		}
		prefixes[prefix] = true
		if h.Network != "" {
			if networks[h.Network] {
				return fmt.Errorf("duplicate network")
			}
			networks[h.Network] = true
		}
		for _, tok := range h.Tokens {
			d := strings.ToLower(tok.Digest)
			if digests[d] {
				return fmt.Errorf("duplicate token digest")
			}
			digests[d] = true
		}
	}
	if err := checkPaths(Hosted{StateDir: f.Cluster.StateDir, KeyFile: f.Cluster.KeyFile}, f.Environments); err != nil {
		return err
	}
	for _, c := range f.Configs() {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// NewLogger creates the process logger for the validated agent configuration.
func (f File) NewLogger(w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if f.LogLevel == "debug" {
		opts.Level = slog.LevelDebug
	}
	if f.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// hostedPathsOverlap compares Linux server paths, including rotation files.
func hostedPathsOverlap(a, b Hosted) bool {
	clean := func(p string) string { return path.Clean("/" + p) }
	contains := func(dir, p string) bool { return p == dir || strings.HasPrefix(p, strings.TrimRight(dir, "/")+"/") }
	ad, bd := clean(a.StateDir), clean(b.StateDir)
	if contains(ad, bd) || contains(bd, ad) {
		return true
	}
	ak, bk := clean(a.KeyFile), clean(b.KeyFile)
	af := []string{ak, ak + state.KeyNextSuffix, ak + state.KeyPrevSuffix}
	bf := []string{bk, bk + state.KeyNextSuffix, bk + state.KeyPrevSuffix}
	for _, x := range af {
		if contains(bd, x) {
			return true
		}
		for _, y := range bf {
			if x == y {
				return true
			}
		}
	}
	for _, y := range bf {
		if contains(ad, y) {
			return true
		}
	}
	return false
}

func (f File) Configs() []Config {
	out := make([]Config, len(f.Environments))
	for i, h := range f.Environments {
		out[i] = Config{
			Project:          h.Project,
			Environment:      h.Environment,
			Listen:           f.Listen,
			DockerSocket:     f.DockerSocket,
			StateDir:         h.StateDir,
			KeyFile:          h.KeyFile,
			Protected:        h.Protected,
			Network:          h.Network,
			CloudflareAPIURL: f.CloudflareAPIURL,
			TelegramAPIURL:   f.TelegramAPIURL,
			ComposeCommand:   f.ComposeCommand,
			ApprovalTTL:      f.ApprovalTTL,
			Tokens:           h.Tokens,
		}
	}
	return out
}

// checkPaths refuses environments whose state or key paths repeat or overlap each other's or the cluster's.
func checkPaths(cluster Hosted, envs []Hosted) error {
	states := map[string]bool{}
	keyFiles := map[string]bool{}
	for _, h := range envs {
		if hostedPathsOverlap(cluster, h) {
			return fmt.Errorf("cluster and hosted environment paths overlap: %s/%s", h.Project, h.Environment)
		}
		if states[h.StateDir] {
			return fmt.Errorf("duplicate state_dir")
		}
		states[h.StateDir] = true
		if keyFiles[h.KeyFile] {
			return fmt.Errorf("duplicate key_file")
		}
		keyFiles[h.KeyFile] = true
	}
	for i, a := range envs {
		for _, b := range envs[i+1:] {
			if hostedPathsOverlap(a, b) {
				return fmt.Errorf("hosted environment paths overlap: %s/%s and %s/%s", a.Project, a.Environment, b.Project, b.Environment)
			}
		}
	}
	return nil
}

// Resolve maps a configured path to its canonical form on this host. A path that does not exist yet resolves through its
// nearest existing ancestor, with the remaining components appended (realpath -m semantics).
type Resolve func(p string) (string, error)

// errDotDotAfterSymlink means a path's configured spelling and its cleaned spelling resolve to different places.
var errDotDotAfterSymlink = errors.New("a .. follows a symlink")

// ValidateResolved runs the path checks of Validate (overlaps and duplicate state_dir/key_file) on the resolved paths, so
// a symlink cannot make two environments, or the cluster and an environment, share a store or a key file. Rotation files
// are the resolved key file's siblings. Only absolute Linux paths are compared: a resolved path that is relative is an
// error, since its base is unknown here. f must already pass Validate.
//
// The store opens its files with filepath.Join, which cleans a .. before the kernel sees it, while the kernel follows a
// symlink before the .. after it. A path whose two spellings resolve to different places is refused, so the place checked
// here is the place every consumer uses. resolve is therefore also asked about path.Clean of each path.
func (f File) ValidateResolved(resolve Resolve) error {
	absolute := func(p string) (string, error) {
		r, err := resolve(p)
		if err == nil && !path.IsAbs(r) {
			err = fmt.Errorf("%s is not an absolute path", r)
		}
		return r, err
	}
	same := func(p string) (string, error) {
		r, err := absolute(p)
		if err != nil || path.Clean(p) == p {
			return r, err
		}
		c, err := absolute(path.Clean(p))
		if err == nil && c != r {
			err = errDotDotAfterSymlink
		}
		return r, err
	}
	both := func(h Hosted) (Hosted, error) {
		state, err := same(h.StateDir)
		if err != nil {
			return h, err
		}
		key, err := same(h.KeyFile)
		if err != nil {
			return h, err
		}
		return Hosted{Project: h.Project, Environment: h.Environment, StateDir: state, KeyFile: key}, nil
	}
	const dotDot = "has a state_dir or key_file whose .. follows a symlink: write it without a .. component"
	cluster, err := both(Hosted{StateDir: f.Cluster.StateDir, KeyFile: f.Cluster.KeyFile})
	if errors.Is(err, errDotDotAfterSymlink) {
		return errors.New("the cluster " + dotDot)
	}
	if err != nil {
		return fmt.Errorf("cannot resolve the cluster paths: %w", err)
	}
	envs := make([]Hosted, len(f.Environments))
	for i, h := range f.Environments {
		envs[i], err = both(h)
		if errors.Is(err, errDotDotAfterSymlink) {
			return fmt.Errorf("%s/%s %s", h.Project, h.Environment, dotDot)
		}
		if err != nil {
			return fmt.Errorf("cannot resolve the paths of %s/%s: %w", h.Project, h.Environment, err)
		}
	}
	return checkPaths(cluster, envs)
}

// maxSymlinks bounds the links ResolveLocal follows, as Linux's ELOOP limit does.
const maxSymlinks = 40

// ResolveLocal resolves p on this host with realpath -m semantics, as the agent opens it: a relative p starts at the working
// directory, and the components are taken in the kernel's order, so a .. applies to where the symlink before it points,
// including a .. in a symlink's target. Cleaning p first would apply the .. to the link's own name. Components that do not
// exist are taken as they are.
func ResolveLocal(p string) (string, error) {
	if !filepath.IsAbs(p) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		p = wd + string(filepath.Separator) + p
	}
	sep := string(filepath.Separator)
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r < 0x80 && os.IsPathSeparator(uint8(r)) })
	}
	vol := filepath.VolumeName(p)
	resolved := vol + sep
	pending := split(p[len(vol):])
	for links := 0; len(pending) > 0; {
		c := pending[0]
		pending = pending[1:]
		switch c {
		case ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, c)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			resolved = next
			continue
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if links++; links > maxSymlinks {
			return "", fmt.Errorf("%s: too many levels of symbolic links", p)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		switch {
		case filepath.IsAbs(target):
			v := filepath.VolumeName(target)
			resolved, target = v+sep, target[len(v):]
		case target != "" && os.IsPathSeparator(target[0]):
			resolved = filepath.VolumeName(resolved) + sep
		}
		pending = append(split(target), pending...)
	}
	return resolved, nil
}
