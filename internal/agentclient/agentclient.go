// Package agentclient is what the CLI and the MCP server share to talk to an agent: the CLI configuration, the HTTP client, the
// request, the printable form of a refusal, and the request body of a deploy.
package agentclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/credstore"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
)

// ErrInvalidResponse is an answer of the agent that cannot be read within the endpoint's response limit.
var ErrInvalidResponse = errors.New("invalid agent response")

// Environment is one environment's entry of the CLI configuration.
type Environment struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	// Host is an optional display label for grouping entries in the ui picker. It never selects a URL or a credential.
	Host string `json:"host,omitempty"`
}

// Project is one project's entry of the CLI configuration: its environments.
type Project struct {
	Environments map[string]Environment `json:"environments"`
}

// Config is the CLI configuration file: each project's environments, where each one's agent is and which environment variable
// holds its token.
type Config struct {
	Projects map[string]Project `json:"projects"`
}

// SortedIDs returns configured pairs in project and environment order.
func (c Config) SortedIDs() []scope.ID {
	var ids []scope.ID
	for project, p := range c.Projects {
		for env := range p.Environments {
			ids = append(ids, scope.ID{Project: project, Environment: env})
		}
	}
	slices.SortFunc(ids, func(a, b scope.ID) int {
		if n := strings.Compare(a.Project, b.Project); n != 0 {
			return n
		}
		return strings.Compare(a.Environment, b.Environment)
	})
	return ids
}

// ErrEarlierLayout is the refusal of a CLI configuration written as environments.<environment>, before projects.
var ErrEarlierLayout = errors.New("the CLI configuration is in the layout of an earlier release: run kedgr setup again, or write it as projects.<project>.environments.<environment>")

// ParseConfig reads the configuration file's content: unknown fields and trailing data are refused. The errors never repeat
// any value of the file.
func ParseConfig(b []byte) (Config, error) {
	var c Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		var earlier struct {
			Environments json.RawMessage `json:"environments"`
		}
		if json.Unmarshal(b, &earlier) == nil && earlier.Environments != nil {
			return Config{}, ErrEarlierLayout
		}
		return Config{}, errors.New("invalid config")
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return Config{}, errors.New("invalid trailing JSON")
	}
	return c, nil
}

// Target is one environment's agent as the configuration names it.
type Target struct {
	Project string
	Env     string
	// Base is the agent's URL.
	Base *url.URL
	// Prefix is the path of the environment's API, with a trailing slash.
	Prefix string
	// Token is the bearer token. Nothing prints it.
	Token string
}

// ConfigEnv is the environment variable that names the CLI configuration file when --config is not given.
const ConfigEnv = "KEDGR_CONFIG"

// EnvironmentEnv names the variable that gives -e its value when the flag is not given.
const EnvironmentEnv = "KEDGR_ENV"

// ChoiceValue records a selected value and its source.
type ChoiceValue struct {
	Value string `json:"value"`
	From  string `json:"from"`
}

// TargetDetails describes a selected target without credentials.
type TargetDetails struct {
	Project     ChoiceValue `json:"project"`
	Environment ChoiceValue `json:"environment"`
	URL         ChoiceValue `json:"url"`
	Config      ChoiceValue `json:"config"`
}

// ConfigLocation selects the CLI configuration file and records its source. given says whether --config was on the
// command line: when it was, an empty value is a usage error and nothing falls back to KEDGR_CONFIG or the user config
// directory.
func ConfigLocation(flag string, given bool) (ChoiceValue, error) {
	if given && flag == "" {
		return ChoiceValue{}, UsageError("--config requires a file")
	}
	if flag != "" {
		return ChoiceValue{flag, "--config"}, nil
	}
	if p := os.Getenv(ConfigEnv); p != "" {
		return ChoiceValue{p, "KEDGR_CONFIG"}, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return ChoiceValue{}, errors.New("no CLI configuration: give --config or set KEDGR_CONFIG")
	}
	return ChoiceValue{filepath.Join(dir, "kedgr", "config.json"), "user config directory"}, nil
}

// ConfigPath returns the selected CLI configuration file.
func ConfigPath(flag string, given bool) (string, error) {
	location, err := ConfigLocation(flag, given)
	return location.Value, err
}

// RefuseUsage writes a usage refusal followed by the command's usage line and returns exit code 2.
// When message already begins with "usage: ", it is printed once without appending usage.
func RefuseUsage(errout io.Writer, message, usage string) int {
	if message != "" {
		fmt.Fprintln(errout, message)
		if strings.HasPrefix(message, "usage: ") {
			return 2
		}
	}
	if usage != "" {
		fmt.Fprintln(errout, usage)
	}
	return 2
}

// FlagNames are the names of every flag of every Kedgr command. TestFlagNamesListEveryFlag keeps the list complete.
var FlagNames = strings.Fields(`
	abort account-id adopt agent all allow-recreate backup binary bucket bytes check cleanup cluster
	cluster-alerts cluster-secret commit config confirm context current-replicas delete-token detailed-exitcode diff dir
	disable-trivy dry-run e enable-trivy endpoint exec expires f follow format from grep h healthy help host i
	interactive into json key-file leave listen local lock-wait m manifest-dir mark-retired message name network
	new-token no-browser no-install-docker object origin out overlay permissions project protected purge region
	registry remove replace replace-existing replica replicas request-id resume retire-agent revert-schema revoke role run
	save-token scope server service show-token since tail timeout to token-env tree trivy-hour tunnel url user
	verbose version volumes watch
`)

// FlagValueRefusal is the refusal of a value that is itself a Kedgr flag, or "" for any other value. Taken as the value,
// that flag would be lost without a word once name is given again. Only a known flag is named: any other word may be a
// secret.
func FlagValueRefusal(name, value string) string {
	word, dashed := strings.CutPrefix(value, "-")
	if !dashed || !slices.Contains(FlagNames, strings.TrimPrefix(word, "-")) {
		return ""
	}
	return fmt.Sprintf("%s requires a value, but the next word is the flag %s", name, value)
}

// EnvironmentName is the environment a command means. given says whether -e was on the command line: when it was, flag is
// the answer, an empty one included, so -e "$EMPTY" never falls through to the variable. When it was not, the answer is
// $KEDGR_ENV, and fromVariable reports that the variable gave it.
func EnvironmentName(flag string, given bool) (name string, fromVariable bool) {
	if given {
		return flag, false
	}
	if v := os.Getenv(EnvironmentEnv); v != "" {
		return v, true
	}
	return "", false
}

// Selector says which environment a command means.
type Selector struct {
	Project     string // --project; empty when not given
	Environment string // -e
	ManifestDir string // where kedgr.yml is looked for when Project is empty; empty means do not look
}

// Resolve reads the configuration file and returns the target the selector means, with its token from the named
// variable or the credential store. The project is the selector's, else the one of the kedgr.yml in ManifestDir, else the only project that has the
// environment. The errors name projects and environments and never repeat any other value of the file.
func Resolve(path string, sel Selector) (*Target, error) {
	return ResolveContext(context.Background(), path, sel)
}

// ResolveContext resolves a target and bounds credential lookup by ctx.
func ResolveContext(ctx context.Context, path string, sel Selector) (*Target, error) {
	return resolve(path, sel, Tokens(ctx))
}

// ResolveWithStore resolves a target using the supplied credential store.
func ResolveWithStore(path string, sel Selector, store credstore.Store) (*Target, error) {
	return resolve(path, sel, store)
}

// ResolveEnvOnly resolves a target using only its token variable.
func ResolveEnvOnly(path string, sel Selector) (*Target, error) {
	return resolve(path, sel, nil)
}

type selectedEntry struct {
	id          scope.ID
	entry       Environment
	projectFrom string
}

func selectEntry(path string, sel Selector) (selectedEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return selectedEntry{}, missingContext(path, sel)
		}
		return selectedEntry{}, fmt.Errorf("%w %s", ErrUnreadable, TerminalSafe(path))
	}
	c, err := ParseConfig(b)
	if err != nil {
		return selectedEntry{}, err
	}
	project, env, projectFrom, err := resolveSelectorProject(sel)
	if err != nil {
		return selectedEntry{}, err
	}
	var entry Environment
	switch {
	case project != "":
		var ok bool
		if entry, ok = c.Projects[project].Environments[env]; !ok {
			return selectedEntry{}, fmt.Errorf("no environment %s for project %s in the CLI configuration", env, project)
		}
	default:
		var have []string
		for name, p := range c.Projects {
			if _, ok := p.Environments[env]; ok {
				have = append(have, name)
			}
		}
		slices.Sort(have)
		switch len(have) {
		case 0:
			return selectedEntry{}, errors.New("unknown environment or missing token_env")
		case 1:
			project = have[0]
			projectFrom = "projects." + project + ".environments." + env
			entry = c.Projects[project].Environments[env]
		default:
			return selectedEntry{}, fmt.Errorf("environment %s exists in several projects (%s): give --project, or run the command in the project's directory", env, strings.Join(have, ", "))
		}
	}
	if !scope.ValidProject(project) || !scope.ValidEnvironment(env) || entry.TokenEnv == "" {
		return selectedEntry{}, errors.New("unknown environment or missing token_env")
	}
	if err := (scope.ID{Project: project, Environment: env}).CheckLength(); err != nil {
		return selectedEntry{}, err
	}
	return selectedEntry{scope.ID{Project: project, Environment: env}, entry, projectFrom}, nil
}

// resolveSelectorProject returns the project and environment the selector names, and where the project came from.
// An empty project means the caller must pick one from the configuration.
func resolveSelectorProject(sel Selector) (project, env, projectFrom string, err error) {
	project, env = sel.Project, sel.Environment
	projectFrom = "--project"
	if project == "" && sel.ManifestDir != "" {
		name, ok, err := manifest.ProjectName(sel.ManifestDir)
		if err != nil {
			return "", "", "", fmt.Errorf("cannot read the project of %s: give --project", filepath.Join(sel.ManifestDir, "kedgr.yml"))
		}
		if ok {
			project = name
			projectFrom = filepath.Join(sel.ManifestDir, "kedgr.yml") + "#project"
		}
	}
	return project, env, projectFrom, nil
}

// missingContext is the refusal when a command needs a context and the CLI configuration file is absent.
// It reuses resolveSelectorProject; a manifest read error is ignored so the message still names the missing config.
func missingContext(path string, sel Selector) error {
	project, env, _, err := resolveSelectorProject(sel)
	if err != nil {
		project, env = sel.Project, sel.Environment
	}
	shown := TerminalSafe(path)
	switch {
	case project != "" && env != "":
		return fmt.Errorf("no context for %s/%s in %s: kedgr setup writes one, or add it with kedgr context add", project, env, shown)
	case env != "":
		return fmt.Errorf("no context for %s in %s: kedgr setup writes one, or add it with kedgr context add", env, shown)
	default:
		return fmt.Errorf("no context in %s: kedgr setup writes one, or add it with kedgr context add", shown)
	}
}

// InspectTarget selects a target without reading credentials or contacting the agent.
func InspectTarget(config ChoiceValue, sel Selector, envFrom string) (TargetDetails, error) {
	selected, err := selectEntry(config.Value, sel)
	if err != nil {
		return TargetDetails{}, err
	}
	u, err := ParseAgentURL(selected.entry.URL)
	if err != nil {
		return TargetDetails{}, err
	}
	return TargetDetails{
		Project:     ChoiceValue{selected.id.Project, selected.projectFrom},
		Environment: ChoiceValue{selected.id.Environment, envFrom},
		URL:         ChoiceValue{u.String(), "projects." + selected.id.Project + ".environments." + selected.id.Environment + ".url"},
		Config:      config,
	}, nil
}

func resolve(path string, sel Selector, store credstore.Store) (*Target, error) {
	selected, err := selectEntry(path, sel)
	if err != nil {
		return nil, err
	}
	project, env, entry := selected.id.Project, selected.id.Environment, selected.entry
	u, err := ParseAgentURL(entry.URL)
	if err != nil {
		return nil, err
	}
	if !StoreUsable(project, env, entry) {
		store = nil
	}
	token, _, err := FindToken(os.Getenv, store, project, env, entry)
	if err != nil {
		return nil, err
	}
	return &Target{Project: project, Env: env, Base: u, Prefix: strings.TrimRight(u.Path, "/") + scope.ID{Project: project, Environment: env}.APIPath(), Token: token}, nil
}

// ParseAgentURL is the URL rule Resolve and Put share: http, a host, no user, query or fragment.
// A bare "#" is refused too: url.Parse leaves Fragment empty for it.
func ParseAgentURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, errors.New("invalid agent URL")
	}
	return u, nil
}

// NewHTTPClient is the HTTP client for the agent: no proxy, short connect and header limits, and no redirects.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 20 * time.Second,
			IdleConnTimeout:       60 * time.Second,
		},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Send sends a request to the agent with the token. A nil body sends none. Every request goes through it, so it is the one place
// that tells an agent of a release before projects from a missing path: see olderAgent.
func Send(ctx context.Context, c *http.Client, method, address, token string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return SendRequest(ctx, c, req, token)
}

// SendRequest sends a prepared request and checks a 404 for an older agent.
func SendRequest(ctx context.Context, c *http.Client, req *http.Request, token string) (*http.Response, error) {
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		return resp, err
	}
	return olderAgent(ctx, c, req.URL, token, resp), nil
}

// OlderAgentMessage is what a person is told when the agent runs a release that is older than this CLI.
const OlderAgentMessage = "the agent runs an older release than this CLI; upgrade it with kedgr setup"

// olderAgentBody marks a response synthesized after the legacy endpoint probe succeeds.
type olderAgentBody struct{ io.ReadCloser }

// IsOlderAgent reports whether this response came from the local legacy probe.
func IsOlderAgent(resp *http.Response) bool {
	_, ok := resp.Body.(olderAgentBody)
	return ok
}

// projectPath splits the path of a request to a hosted environment's API: what comes before /v1/projects/, and the environment.
var projectPath = regexp.MustCompile(`^(.*)/v1/projects/[^/]+/environments/([^/]+)/`)

// olderAgent is the answer to a 404 on the project path. An agent of a release before projects serves only
// /v1/environments/<environment>/, so it answers 404 to every request this CLI sends. When it answers the older path with the same
// token, the 404 is replaced by one that says to upgrade the agent. Any other 404 is returned as it came, and the probe is made
// only after a 404, so a request that succeeds costs nothing.
func olderAgent(ctx context.Context, c *http.Client, u *url.URL, token string, notFound *http.Response) *http.Response {
	m := projectPath.FindStringSubmatch(u.Path)
	if m == nil {
		return notFound
	}
	probe := *u
	probe.Path, probe.RawQuery = m[1]+"/v1/environments/"+m[2]+"/agent", ""
	resp, err := Send(ctx, c, "GET", probe.String(), token, nil)
	if err != nil {
		return notFound
	}
	resp.Body.Close() //nolint:errcheck // The probe status decides whether the agent is older.
	if resp.StatusCode != http.StatusOK {
		return notFound
	}
	notFound.Body.Close() //nolint:errcheck // The successful probe decides the replacement response.
	body := `{"code":"not_found","message":"` + OlderAgentMessage + `"}`
	notFound.Body = olderAgentBody{io.NopCloser(strings.NewReader(body))}
	notFound.ContentLength = int64(len(body))
	return notFound
}

// Result keeps local probe provenance alongside the response that produced it.
type Result struct {
	Data   []byte
	Status int
	Older  bool
}

// Caller returns a function that sends a request without a body to the agent under prefix and reads the answer, at most 1 MiB
// of it.
func Caller(ctx context.Context, client *http.Client, base *url.URL, prefix, token string) func(method, path, query string) ([]byte, int, error) {
	return func(method, path, query string) ([]byte, int, error) {
		return Do(ctx, client, base, prefix, token, method, path, query, nil)
	}
}

// CallerResult retains the local legacy probe result for display.
func CallerResult(ctx context.Context, client *http.Client, base *url.URL, prefix, token string) func(method, path, query string) (Result, error) {
	return func(method, path, query string) (Result, error) {
		return DoResult(ctx, client, base, prefix, token, method, path, query, nil)
	}
}

// Do sends one request to the agent under prefix and reads the answer, at most 1 MiB of it. A nil body sends none.
func Do(ctx context.Context, client *http.Client, base *url.URL, prefix, token, method, path, query string, body []byte) ([]byte, int, error) {
	r, err := DoResult(ctx, client, base, prefix, token, method, path, query, body)
	return r.Data, r.Status, err
}

// DoResult sends one request and retains the local legacy probe result.
func DoResult(ctx context.Context, client *http.Client, base *url.URL, prefix, token, method, path, query string, body []byte) (Result, error) {
	u := *base
	u.Path, u.RawQuery = prefix+path, query
	resp, err := Send(ctx, client, method, u.String(), token, body)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	// Deploy admission answers with 202. The 200 response to the opt-in request is the dry-run document.
	fieldPreview := resp.StatusCode == http.StatusOK && method == http.MethodPost && path == "deploys" && u.Query().Get("diff") == "fields"
	limit := 1 << 20
	if fieldPreview {
		limit = api.MaxDeployDiffResponse
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil || len(data) > limit || (fieldPreview && !json.Valid(data)) {
		return Result{}, ErrInvalidResponse
	}
	return Result{Data: data, Status: resp.StatusCode, Older: IsOlderAgent(resp)}, nil
}

// Message describes a refused agent request. The agent message is shown only when it is safe to print.
func Message(status int, body []byte) string {
	var reply api.Error
	if json.Unmarshal(body, &reply) == nil && PrintableMessage(reply.Message) {
		return fmt.Sprintf("agent returned HTTP %d: %s", status, reply.Message)
	}
	return fmt.Sprintf("agent returned HTTP %d", status)
}

// PrintableMessage reports whether s is at most 300 bytes of valid UTF-8 without control characters.
func PrintableMessage(s string) bool {
	if s == "" || len(s) > 300 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// WithTimeout returns c with its request limit, and the wait for response headers, set to d: for a request the agent holds open.
func WithTimeout(c *http.Client, d time.Duration) *http.Client {
	c.Timeout = d
	c.Transport.(*http.Transport).ResponseHeaderTimeout = d
	return c
}

// NewRequestID returns a random id for a change, with which the agent recognizes a retry of the same request.
func NewRequestID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(random[:]), nil
}

// Redact removes the token from s.
func (t *Target) Redact(s string) string {
	if t.Token == "" {
		return s
	}
	return strings.ReplaceAll(s, t.Token, "[redacted]")
}
