package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"kedgr/internal/agent"
	"kedgr/internal/scope"
	"kedgr/internal/trivy"
)

// agentWants are the owner and mode the agent insists on, as the probe's stat prints them.
const (
	wantPrivateDir = "kedgr:kedgr 700"
	wantPrivate    = "kedgr:kedgr 600"
	dockerSocket   = "/var/run/docker.sock"
)

// decodeAgentConfig reads the agent's configuration the way the agent does: unknown fields and trailing data are refused, and
// the result must validate. An install may supply cluster paths for a v0.8.0 file with no cluster member.
func decodeAgentConfig(b []byte, allowClusterUpgrade bool) (agent.File, bool, error) {
	c, hasCluster, err := agent.ParseFileWithClusterPresence(b)
	if errors.Is(err, agent.ErrOldLayout) {
		return c, false, errors.New("this server has the agent of an earlier Kedgr release, which cannot be upgraded in place. Move it aside, do not delete it: sudo systemctl stop kedgr && sudo mv /etc/kedgr /etc/kedgr.pre-projects && sudo mv /var/lib/kedgr /var/lib/kedgr.pre-projects && sudo chmod 0700 /var/lib/kedgr.pre-projects, then run setup again. Its apps keep running and are yours to remove or adopt; its state and key stay in /var/lib/kedgr.pre-projects.") //nolint:staticcheck // This operator-facing recovery instruction is a complete paragraph.
	}
	if err != nil {
		return c, false, fmt.Errorf("%s cannot be read as an agent configuration", configPath)
	}
	added := allowClusterUpgrade && !hasCluster
	if added {
		c.Cluster.StateDir, c.Cluster.KeyFile = clusterPaths()
	}
	if err := c.Validate(); err != nil {
		return c, false, fmt.Errorf("%s is not a valid agent configuration: %v", configPath, err)
	}
	return c, added, nil
}

// loadConfig reads the server's agent configuration once, into memory. It is never printed. The probe says whether there is
// one.
func (s *Session) loadConfig(ctx context.Context, allowClusterUpgrade bool) (*agent.File, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return nil, err
	}
	if !f.AgentConfig {
		return nil, nil
	}
	if s.configRead && (allowClusterUpgrade || !s.clusterAdded) {
		return s.existing, nil
	}
	res, err := s.R.Run(ctx, "cat "+configPath, nil)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", configPath, err)
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("reading %s: %s", configPath, failureText(res))
	}
	c, added, err := decodeAgentConfig(res.Stdout, allowClusterUpgrade)
	if err != nil {
		return nil, err
	}
	s.existing, s.existingRaw, s.clusterAdded, s.configRead = &c, bytes.Clone(res.Stdout), added, true
	return s.existing, nil
}

// resolveListen settles the address the agent listens on: --listen on a first run, the configuration's afterwards, or the
// manifest's Kedgr address:7710 when neither is set. A different --listen than the configuration's, or a manifest Kedgr
// address that is not the configuration's IP, is refused. The one exception is an agent whose address the server no longer
// has: --listen moves it, and the manifest must agree. An empty address list does not prove that the address is gone.
func (s *Session) resolveListen(ctx context.Context, f *Facts) error {
	cfg, err := s.loadConfig(ctx, true)
	if err != nil {
		return err
	}
	if cfg != nil {
		ip, port, err := ParseListen(cfg.Listen)
		if err != nil {
			return fmt.Errorf("%s: %v", configPath, err)
		}
		gone := s.Opts.AllowListenMove && f != nil && len(f.Addrs) != 0 && !addressAssigned(f, ip)
		portOnly := s.Opts.ListenIP != nil && s.Opts.ListenIP.Equal(ip) && s.Opts.ListenPort != port
		if gone && !portOnly {
			const move = "run setup again with --listen NEW:PORT to move the agent; see \"The server's address changed\" in the user guide"
			named := s.Opts.ListenIP != nil && !s.Opts.ListenIP.Equal(ip)
			fromManifest := s.Opts.DefaultListenIP
			if fromManifest != nil && (fromManifest.Equal(ip) || named && !fromManifest.Equal(s.Opts.ListenIP)) {
				return fmt.Errorf("the agent listens on %s, an address this server no longer has, and the manifest gives %s for it: correct the server's address in the manifest, then "+move, cfg.Listen, fromManifest)
			}
			if !named {
				return fmt.Errorf("the agent listens on %s, an address this server no longer has: give the address back, or "+move, cfg.Listen)
			}
			s.moveListen = true
			return nil
		}
		if s.Opts.ListenIP != nil && (!s.Opts.ListenIP.Equal(ip) || s.Opts.ListenPort != port) {
			return fmt.Errorf("the agent listens on %s; setup does not move it", cfg.Listen)
		}
		if s.Opts.DefaultListenIP != nil && !s.Opts.DefaultListenIP.Equal(ip) {
			if s.Opts.SwarmIP != nil {
				return fmt.Errorf("the agent listens on %s, not on the manifest's kedgr_address %s: setup does not move the agent; see \"Move the agent API to kedgr_address\" in the user guide", cfg.Listen, s.Opts.DefaultListenIP)
			}
			return fmt.Errorf("the agent listens on %s, not on the manifest's address %s: correct the server's address in the manifest, or set kedgr_address when the agent listens on another address than Docker Swarm uses", cfg.Listen, s.Opts.DefaultListenIP)
		}
		s.Opts.ListenIP, s.Opts.ListenPort = ip, port
		return nil
	}
	if s.Opts.ListenIP == nil {
		if s.Opts.DefaultListenIP == nil {
			return errors.New("--listen ADDRESS:PORT is needed: this server has no agent configuration yet and the manifest gives no address for it")
		}
		s.Opts.ListenIP, s.Opts.ListenPort = s.Opts.DefaultListenIP, DefaultListenPort
		s.listenFromManifest = true
	}
	probe := agent.Config{Environment: s.Opts.Env, Listen: s.Opts.listen(), Tokens: []agent.Token{{Digest: strings.Repeat("0", 64), Scope: "admin"}}}
	if err := probe.Validate(); err != nil {
		if s.listenFromManifest {
			return fmt.Errorf("invalid address %s from the manifest: %v", s.Opts.listen(), err)
		}
		return fmt.Errorf("invalid --listen %s: %v", s.Opts.listen(), err)
	}
	return nil
}

func inGroup(groups []string, name string) bool { return slices.Contains(groups, name) }

func userStep(ctx context.Context, s *Session) (string, string, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	var script []string
	var did []string
	if !f.UserExists {
		script = append(script, "useradd --system --user-group --home-dir "+dataDir+" --shell /usr/sbin/nologin kedgr")
		did = append(did, "created the kedgr user")
	}
	if !f.UserExists || !inGroup(f.UserGroups, "docker") {
		script = append(script, "usermod -aG docker kedgr")
		did = append(did, "added it to the docker group")
	}
	if len(script) == 0 {
		return StatusOK, "kedgr, in the docker group", nil
	}
	command := "set -e\n" + strings.Join(script, "\n") + "\n"
	if s.DryRun {
		s.Log.Would(command)
		return StatusWouldChange, "would " + wouldText(did), nil
	}
	if _, err := s.change(ctx, "creating the kedgr user", command); err != nil {
		return "", "", err
	}
	f.UserExists = true
	f.UserGroups = append(f.UserGroups, "kedgr", "docker")
	return StatusChanged, strings.Join(did, ", "), nil
}

// readKeyFile reads the key --key-file names: exactly 32 bytes.
func readKeyFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read --key-file")
	}
	if len(b) != 32 {
		return nil, errors.New("--key-file must hold exactly 32 bytes")
	}
	return b, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// rootNeedsRepair leaves non-root-owned directories alone and checks the access kedgr needs.
func rootNeedsRepair(stat string, writable bool) bool {
	if stat == "" {
		return true
	}
	fields := strings.Fields(stat)
	if len(fields) != 2 {
		return false
	}
	owner, group, _ := strings.Cut(fields[0], ":")
	if owner != "root" {
		return false
	}
	mode, err := strconv.ParseUint(fields[1], 8, 32)
	if err != nil {
		return false
	}
	bits := mode & 7
	if group == "kedgr" {
		bits = (mode >> 3) & 7
	}
	need := uint64(1)
	if writable {
		need = 3
	}
	return bits&need != need
}

// keyStep makes sure the encryption key and the directories of the agent's state are in place. It never replaces a key.
// With Opts.State, a move's install, it then puts the moved state in place (installMovedState).
func keyStep(ctx context.Context, s *Session) (string, string, error) {
	status, detail, err := keyAndDirsStep(ctx, s)
	if err != nil || s.Opts.State == nil {
		return status, detail, err
	}
	changed, did, err := s.installMovedState(ctx)
	switch {
	case err != nil:
		return "", "", err
	case !changed:
		return status, detail + "; " + did, nil
	case s.DryRun:
		return StatusWouldChange, detail + "; would " + wouldText([]string{did}), nil
	}
	return StatusChanged, detail + "; " + did, nil
}

func keyAndDirsStep(ctx context.Context, s *Session) (string, string, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	stateDir, keyPath := s.paths()
	pf, err := probePaths(ctx, s.R, stateDir, keyPath)
	if err != nil {
		return "", "", err
	}
	if s.suppliedKeyErr != nil {
		return "", "", s.suppliedKeyErr
	}
	local := s.suppliedKey
	defer func() { clear(s.suppliedKey); s.suppliedKey = nil }()
	if pf.KeyExists {
		if !strings.HasPrefix(pf.KeyStat, "32 ") {
			return "", "", fmt.Errorf("%s is not 32 bytes; setup does not replace a key", keyPath)
		}
		if local != nil && sha256Hex(local) != pf.KeySHA {
			return "", "", errors.New("the server has a different encryption key; setup never replaces it")
		}
	} else if local == nil && pf.StateDB {
		return "", "", fmt.Errorf("%s has state but no key: pass --key-file with the saved key", stateDir)
	}
	cluster := s.clusterConfig()
	cf, err := probePaths(ctx, s.R, cluster.StateDir, cluster.KeyFile)
	if err != nil {
		return "", "", fmt.Errorf("reading cluster paths: %w", err)
	}
	if cf.KeyExists && !strings.HasPrefix(cf.KeyStat, "32 ") {
		return "", "", fmt.Errorf("%s is not 32 bytes; restore the matching cluster key", cluster.KeyFile)
	}
	if !cf.KeyExists && cf.StateDB {
		return "", "", fmt.Errorf("%s has state but no key: restore the matching cluster key at %s", cluster.StateDir, cluster.KeyFile)
	}

	fix, did := keyPreparation(pf, stateDir, keyPath, local != nil)
	if rootNeedsRepair(f.DataDirStat, true) {
		fix = append([]string{"install -d -o kedgr -g kedgr -m 0700 " + dataDir}, fix...)
		did = append([]string{"prepared " + dataDir}, did...)
	}
	clusterFix, clusterDid := keyPreparation(cf, cluster.StateDir, cluster.KeyFile, false)
	if len(did) == 0 && len(clusterDid) == 0 {
		return StatusOK, "the key and the state directory are in place", nil
	}
	var upload []byte
	if !pf.KeyExists {
		upload = local
	}
	if err := s.prepareKey(ctx, fix, upload); err != nil {
		return "", "", err
	}
	if err := s.prepareKey(ctx, clusterFix, nil); err != nil {
		return "", "", fmt.Errorf("cluster: %w", err)
	}
	if len(clusterDid) > 0 {
		did = append(did, "prepared the cluster state directory and key")
	}
	if s.DryRun {
		return StatusWouldChange, "would " + wouldText(did), nil
	}
	return StatusChanged, strings.Join(did, ", "), nil
}

func keyPreparation(pf PathFacts, stateDir, keyPath string, upload bool) (fix, did []string) {
	keyDir := path.Dir(keyPath)
	for _, dir := range managedParents(stateDir, keyPath) {
		if dir == stateDir {
			continue
		}
		writable := dir == keyDir
		if rootNeedsRepair(pf.ParentStats[dir], writable) {
			owner, mode := "root", "0750"
			if writable {
				owner, mode = "kedgr", "0700"
			}
			fix = append(fix, "install -d -o "+owner+" -g kedgr -m "+mode+" "+shellQuote(dir))
			did = append(did, "prepared "+dir)
		}
	}
	if rootNeedsRepair(pf.StateDirStat, true) {
		fix = append(fix, "install -d -o kedgr -g kedgr -m 0700 "+shellQuote(stateDir))
		did = append(did, "prepared "+stateDir)
	}
	if pf.StateForeign {
		fix = append(fix, "find "+shellQuote(stateDir)+" -type f -user root -exec chown kedgr:kedgr {} +")
		did = append(did, "gave the state to kedgr")
	}
	switch {
	case pf.KeyExists:
		if !strings.HasSuffix(pf.KeyStat, " "+wantPrivate) {
			fix = append(fix, "chown kedgr:kedgr "+shellQuote(keyPath), "chmod 0600 "+shellQuote(keyPath))
			did = append(did, "fixed the owner and mode of the key")
		}
	case upload:
		fix = append(fix, keyUploadScript(keyPath))
		did = append(did, "installed the key from --key-file")
	default:
		fix = append(fix, keyGenerateScript(keyPath))
		did = append(did, "generated an encryption key on the server")
	}
	return fix, did
}

func (s *Session) prepareKey(ctx context.Context, fix []string, upload []byte) error {
	if len(fix) == 0 {
		return nil
	}
	script := "set -e\numask 077\n" + strings.Join(fix, "\n") + "\n"
	if s.DryRun {
		s.Log.Would(script)
		return nil
	}
	var stdin io.Reader
	if upload != nil {
		// The marker after the key tells the script the whole key arrived (keyUploadScript).
		stdin = io.MultiReader(bytes.NewReader(upload), strings.NewReader(keyUploadEnd))
	}
	res, err := s.R.Run(ctx, script, stdin)
	if err != nil {
		return fmt.Errorf("preparing the key and the state directory: %w", err)
	}
	if res.Code != 0 {
		return fmt.Errorf("preparing the key and the state directory: %s", failureText(res))
	}
	if upload != nil && firstField(res.Stdout) != sha256Hex(upload) {
		return errors.New("the key on the server does not match --key-file after the upload")
	}
	return nil
}

// wouldText turns what a step did into what it would do: "prepared X, generated Y" becomes "prepare X, generate Y".
func wouldText(did []string) string {
	out := make([]string, len(did))
	for i, d := range did {
		verb, rest, _ := strings.Cut(d, " ")
		switch verb {
		case "prepared":
			verb = "prepare"
		case "gave":
			verb = "give"
		case "fixed":
			verb = "fix"
		case "installed":
			verb = "install"
		case "generated":
			verb = "generate"
		case "replaced":
			verb = "replace"
		case "created":
			verb = "create"
		case "added":
			verb = "add"
		}
		out[i] = verb + " " + rest
	}
	return strings.Join(out, ", ")
}

func firstField(b []byte) string {
	lines := nonEmptyLines(b)
	if len(lines) == 0 {
		return ""
	}
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// keyGenerateScript makes the key on the server from its random source. Only cli_key takes it off the server, wrapped for the operator's machine.
func keyGenerateScript(keyPath string) string {
	dir := shellQuote(path.Dir(keyPath))
	return "if [ ! -d " + dir + " ]; then install -d -o kedgr -g kedgr -m 0700 " + dir + "; fi\n" +
		"tmp=$(mktemp " + shellQuote(path.Dir(keyPath)+"/.key.XXXXXX") + ")\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"head -c 32 /dev/urandom > \"$tmp\"\n" +
		"[ \"$(wc -c < \"$tmp\")\" -eq 32 ]\n" +
		"chown kedgr:kedgr \"$tmp\"\n" +
		"chmod 0600 \"$tmp\"\n" +
		"mv -f \"$tmp\" " + shellQuote(keyPath)
}

// keyUploadEnd follows the 32 bytes of an uploaded key on stdin: the key is put in place only when both arrived.
const keyUploadEnd = "kedgr-key-complete\n"

// keyUploadScript installs the key from standard input and prints its SHA-256. The input is the 32 key bytes followed by
// keyUploadEnd. The script takes the whole input first and puts the key in place only when the input has exactly that
// length and ends with the marker, compared byte for byte in hex (command substitution would drop a NUL), so a stream
// cut anywhere leaves no short key and keeps a key already there. It never prints the input.
func keyUploadScript(keyPath string) string {
	dir := shellQuote(path.Dir(keyPath))
	temp := shellQuote(path.Dir(keyPath) + "/.key.XXXXXX")
	return "if [ ! -d " + dir + " ]; then install -d -o kedgr -g kedgr -m 0700 " + dir + "; fi\n" +
		"in=$(mktemp " + temp + ")\n" +
		"trap 'rm -f \"$in\"' EXIT\n" +
		"tmp=$(mktemp " + temp + ")\n" +
		"trap 'rm -f \"$in\" \"$tmp\"' EXIT\n" +
		"cat > \"$in\"\n" +
		"if [ \"$(($(wc -c <\"$in\")))\" -ne " + strconv.Itoa(32+len(keyUploadEnd)) + " ] || " +
		"[ \"$(tail -c +33 \"$in\" | od -An -v -tx1 | tr -d ' \\n')\" != " + hex.EncodeToString([]byte(keyUploadEnd)) + " ]; then\n" +
		"  echo 'the key did not arrive whole; nothing was installed' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"head -c 32 \"$in\" > \"$tmp\"\n" +
		"chown kedgr:kedgr \"$tmp\"\n" +
		"chmod 0600 \"$tmp\"\n" +
		"mv -f \"$tmp\" " + shellQuote(keyPath) + "\n" +
		"sha256sum " + shellQuote(keyPath)
}

// adminTokenName is the name of the first admin token.
const adminTokenName = "admin"

func tokenStep(ctx context.Context, s *Session) (string, string, error) {
	if _, err := s.loadConfig(ctx, true); err != nil {
		return "", "", err
	}
	if s.Opts.State != nil {
		return s.movedTokenStep(ctx)
	}
	more := s.hosted() != nil
	if more && !s.Opts.NewToken {
		return StatusOK, "the tokens of " + configPath + " are kept", nil
	}
	name := adminTokenName
	what := "an admin token"
	if more {
		name = adminTokenName + "-" + s.Opts.now().Format("20060102-150405")
		what = "another admin token"
	}
	if s.DryRun {
		s.dryToken = true
		return StatusWouldChange, "would create " + what, nil
	}
	token, digest, err := agent.NewToken(scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env})
	if err != nil {
		return "", "", fmt.Errorf("creating the token: %w", err)
	}
	s.Token = token
	s.newToken = &agent.Token{Name: name, Digest: digest, Scope: "admin"}
	return StatusChanged, fmt.Sprintf("created %s named %s", what, name), nil
}

// hostedPaths names the state and key of one hosted environment on the Linux server.
func hostedPaths(project, env string) (string, string) {
	base := projectDir(project) + "/" + env
	return base + "/state", base + "/key"
}

// hosted returns the existing entry for this run, if there is one.
func (s *Session) hosted() *agent.Hosted {
	if s.existing != nil {
		for i := range s.existing.Environments {
			h := &s.existing.Environments[i]
			if h.Project == s.Opts.Project && h.Environment == s.Opts.Env {
				return h
			}
		}
	}
	return nil
}

func (s *Session) paths() (string, string) {
	if h := s.hosted(); h != nil {
		return h.StateDir, h.KeyFile
	}
	return hostedPaths(s.Opts.Project, s.Opts.Env)
}

// KeyFile is the selected environment's key on the server.
func (s *Session) KeyFile() string { _, key := s.paths(); return key }

func clusterPaths() (stateDir, keyFile string) {
	return dataDir + "/cluster/state", dataDir + "/cluster/key"
}

func (s *Session) clusterConfig() agent.ClusterConfig {
	var cfg agent.ClusterConfig
	if s.existing != nil {
		cfg = s.existing.Cluster
	} else {
		cfg.StateDir, cfg.KeyFile = clusterPaths()
	}
	if s.Opts.ClusterAlertsGiven {
		cfg.Alerts = s.Opts.ClusterAlerts
	}
	if s.trivyResolved {
		cfg.Trivy = cloneTrivyConfig(s.trivyConfig)
	} else if resolved, err := ResolveTrivy(cfg.Trivy, s.Opts.Trivy); err == nil {
		cfg.Trivy = resolved
	}
	return cfg
}

// ClusterAlertSecretNames lists the distinct credentials of the desired server alert destinations.
func (s *Session) ClusterAlertSecretNames() []string {
	alerts := s.clusterConfig().Alerts
	if alerts == nil {
		return nil
	}
	var names []string
	if alerts.Telegram != nil {
		names = append(names, alerts.Telegram.BotTokenSecret)
	}
	if alerts.Webhook != nil {
		names = append(names, alerts.Webhook.URLSecret)
		if alerts.Webhook.HeadersSecret != "" {
			names = append(names, alerts.Webhook.HeadersSecret)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// desiredFile keeps every other hosted environment and updates this one.
func (s *Session) desiredFile(f *Facts) (agent.File, error) {
	if !s.trivyResolved {
		var prev *trivy.Config
		if s.existing != nil {
			prev = s.existing.Cluster.Trivy
		}
		resolved, err := ResolveTrivy(prev, s.Opts.Trivy)
		if err != nil {
			return agent.File{}, err
		}
		s.trivyConfig, s.trivyResolved = resolved, true
	}
	var file agent.File
	if s.existing != nil {
		file = *s.existing
		file.Environments = slices.Clone(s.existing.Environments)
	}
	file.Cluster = s.clusterConfig()
	if file.Listen == "" || s.moveListen {
		file.Listen = s.Opts.listen()
	}
	if file.DockerSocket == "" {
		file.DockerSocket = dockerSocket
	}
	if s.Opts.Server != "" {
		// Placements and the node's kedgr.server label name the server, so a name once written stays.
		if file.Server != "" && file.Server != s.Opts.Server {
			return file, fmt.Errorf("the agent's server is named %s; setup does not rename it", clean(file.Server))
		}
		file.Server = s.Opts.Server
	}
	idx := -1
	for i, h := range file.Environments {
		if h.Project == s.Opts.Project && h.Environment == s.Opts.Env {
			idx = i
			break
		}
	}
	if idx < 0 {
		state, key := hostedPaths(s.Opts.Project, s.Opts.Env)
		file.Environments = append(file.Environments, agent.Hosted{Project: s.Opts.Project, Environment: s.Opts.Env, StateDir: state, KeyFile: key})
		idx = len(file.Environments) - 1
	}
	h := &file.Environments[idx]
	h.Tokens = slices.Clone(h.Tokens)
	h.Network = s.Opts.Network
	h.Protected = h.Protected || s.Opts.Protected
	switch {
	case s.movedTokens != nil:
		h.Tokens = slices.Clone(s.movedTokens)
	case s.newToken != nil:
		h.Tokens = append(h.Tokens, *s.newToken)
	}
	check := file
	check.Environments = slices.Clone(file.Environments)
	if len(check.Environments[idx].Tokens) == 0 {
		// Validation precedes token generation. Pick a digest that no existing entry uses.
		used := map[string]bool{}
		for _, e := range check.Environments {
			for _, token := range e.Tokens {
				used[strings.ToLower(token.Digest)] = true
			}
		}
		for n := 0; ; n++ {
			digest := fmt.Sprintf("%064x", n)
			if !used[digest] {
				check.Environments[idx].Tokens = []agent.Token{{Digest: digest, Scope: "admin"}}
				break
			}
		}
	}
	if err := check.Validate(); err != nil {
		return file, fmt.Errorf("the agent configuration would not be valid: %v", err)
	}
	return file, nil
}

// marshalConfig is the file's content: indented JSON.
func marshalConfig(c agent.File) ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// environmentRanges finds the original JSON object for each hosted environment.
func environmentRanges(b []byte) ([][2]int, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	var ranges [][2]int
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil, err
		}
		if name != "environments" {
			var value json.RawMessage
			if err := d.Decode(&value); err != nil {
				return nil, err
			}
			continue
		}
		if _, err := d.Token(); err != nil {
			return nil, err
		}
		ranges = nil
		for d.More() {
			start := int(d.InputOffset())
			for start < len(b) && (b[start] == ',' || b[start] == ' ' || b[start] == '\n' || b[start] == '\r' || b[start] == '\t') {
				start++
			}
			var value json.RawMessage
			if err := d.Decode(&value); err != nil {
				return nil, err
			}
			ranges = append(ranges, [2]int{start, int(d.InputOffset())})
		}
		if _, err := d.Token(); err != nil {
			return nil, err
		}
	}
	return ranges, nil
}

// keepOtherEntries retains the original bytes of entries this run does not own.
func (s *Session) keepOtherEntries(want []byte) ([]byte, error) {
	if s.existing == nil {
		return want, nil
	}
	oldRanges, err := environmentRanges(s.existingRaw)
	if err != nil {
		return nil, err
	}
	newRanges, err := environmentRanges(want)
	if err != nil {
		return nil, err
	}
	if len(oldRanges) != len(s.existing.Environments) || len(newRanges) < len(oldRanges) {
		return nil, errors.New("cannot preserve hosted environment entries")
	}
	for i := len(oldRanges) - 1; i >= 0; i-- {
		h := s.existing.Environments[i]
		if h.Project == s.Opts.Project && h.Environment == s.Opts.Env {
			continue
		}
		old, next := oldRanges[i], newRanges[i]
		out := make([]byte, 0, len(want)-(next[1]-next[0])+(old[1]-old[0]))
		out = append(out, want[:next[0]]...)
		out = append(out, s.existingRaw[old[0]:old[1]]...)
		want = append(out, want[next[1]:]...)
	}
	return want, nil
}

// configWriteScript writes the configuration that arrives on the script's standard input to agent.json.new: owned by kedgr and
// private, for the service step to put in place.
// A short write is removed: the file is written in place, and Activate promotes agent.json.new when the run staged it.
func configWriteScript(expectedBytes int) string {
	newFile := shellQuote(configPath + ".new")
	return "set -e\numask 077\n" +
		"install -d -o root -g kedgr -m 0750 " + agentConfigDir + "\n" +
		"cat > " + configPath + ".new\n" +
		fmt.Sprintf("[ \"$(wc -c < %s)\" -eq %d ] || { rm -f %s; exit 1; }\n", newFile, expectedBytes, newFile) +
		"chown kedgr:kedgr " + configPath + ".new\n" +
		"chmod 0600 " + configPath + ".new\n"
}

// configFixScript gives the live configuration the owner and mode the agent insists on.
func configFixScript() string {
	return "chown kedgr:kedgr " + configPath + " && chmod 0600 " + configPath
}

const (
	resolvePathsMarker = "# resolve agent paths\n"
	resolveFailure     = "could not resolve the agent's state and key paths on the server"
)

// checkResolvedPaths refuses a configuration whose environments, or the cluster and an environment, overlap on the server
// once symlinks are resolved: the agent would refuse to start with it. realpath -m answers for paths that do not exist yet.
// A relative path is refused: the agent opens it from its working directory, which the unit setup installs does not set, and
// realpath would resolve it from the SSH session's. So is a path whose .. follows a symlink: the agent's store would open
// another place than the one checked.
func (s *Session) checkResolvedPaths(ctx context.Context, cfg agent.File) error {
	if !path.IsAbs(cfg.Cluster.StateDir) || !path.IsAbs(cfg.Cluster.KeyFile) {
		return fmt.Errorf("the cluster has a relative state_dir or key_file in %s: make it absolute", configPath)
	}
	paths := []string{cfg.Cluster.StateDir, cfg.Cluster.KeyFile}
	for _, h := range cfg.Environments {
		if !path.IsAbs(h.StateDir) || !path.IsAbs(h.KeyFile) {
			return fmt.Errorf("%s/%s has a relative state_dir or key_file in %s: make it absolute", h.Project, h.Environment, configPath)
		}
		paths = append(paths, h.StateDir, h.KeyFile)
	}
	// ValidateResolved also asks about the cleaned spelling of each path, which the agent's store opens. The one script
	// answers both spellings.
	for _, p := range paths[:len(paths):len(paths)] {
		if path.Clean(p) != p {
			paths = append(paths, path.Clean(p))
		}
	}
	script := resolvePathsMarker + "set -eu\n"
	for _, p := range paths {
		script += "realpath -zm -- " + shellQuote(p) + "\n"
	}
	res, err := s.R.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return fmt.Errorf("resolving the agent's paths: %w", err)
	}
	if err != nil || res.Code != 0 || len(res.Stderr) != 0 || len(res.Stdout) >= maxCaptured {
		return errors.New(resolveFailure)
	}
	resolved := make(map[string]string, len(paths))
	rest := string(res.Stdout)
	for _, p := range paths {
		r, tail, ok := strings.Cut(rest, "\x00")
		if !ok || !path.IsAbs(r) || path.Clean(r) != r || strings.ContainsAny(r, "\r\n") {
			return errors.New(resolveFailure)
		}
		resolved[p], rest = r, tail
	}
	if rest != "" {
		return errors.New(resolveFailure)
	}
	err = cfg.ValidateResolved(func(p string) (string, error) { return resolved[p], nil })
	if err != nil {
		return fmt.Errorf("the agent configuration would not be valid on the server: %v", err)
	}
	return nil
}

// configStep writes the agent's configuration next to the live one, only when its content changes; the service step puts it in
// place. It starts from the server's own configuration and keeps everything setup does not own.
func configStep(ctx context.Context, s *Session) (string, string, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	if _, err := s.loadConfig(ctx, true); err != nil {
		return "", "", err
	}
	cfg, err := s.desiredFile(f)
	if err != nil {
		return "", "", err
	}
	want, err := marshalConfig(cfg)
	if err != nil {
		return "", "", err
	}
	want, err = s.keepOtherEntries(want)
	if err != nil {
		return "", "", fmt.Errorf("preserving %s: %w", configPath, err)
	}
	addsToken := s.newToken != nil || (s.DryRun && (s.hosted() == nil || s.Opts.NewToken))
	s.hostedCount = len(cfg.Environments)
	summary := fmt.Sprintf("%s (listen %s, %d %s)", configPath, cfg.Listen, s.hostedCount, plural(s.hostedCount, "environment", "environments"))
	changed := s.existing == nil || s.clusterAdded || addsToken
	if !changed {
		have, err := marshalConfig(*s.existing)
		if err != nil {
			return "", "", err
		}
		canonicalWant, err := marshalConfig(cfg)
		if err != nil {
			return "", "", err
		}
		changed = !bytes.Equal(have, canonicalWant)
	}
	if !changed {
		if f.AgentConfigStat == wantPrivate {
			return StatusOK, summary, nil
		}
		fix := configFixScript()
		if s.DryRun {
			s.Log.Would(fix)
			return StatusWouldChange, "would fix the owner and mode of " + configPath, nil
		}
		if _, err := s.change(ctx, "fixing "+configPath, fix); err != nil {
			return "", "", err
		}
		return StatusChanged, "fixed the owner and mode of " + configPath, nil
	}
	verb := "update"
	if s.existing == nil {
		verb = "create"
	}
	if err := s.stageConfig(ctx, want); err != nil {
		return "", "", err
	}
	s.staged.Config = true
	if s.hosted() == nil {
		s.staged.Added = &scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env}
	}
	if s.DryRun {
		return StatusWouldChange, "would " + verb + " " + summary, nil
	}
	return StatusChanged, verb + "d " + summary, nil
}

func (s *Session) stageConfig(ctx context.Context, want []byte) error {
	script := configWriteScript(len(want))
	if s.DryRun {
		s.Log.Would(script)
	} else {
		res, err := s.R.Run(ctx, script, bytes.NewReader(want))
		if err != nil {
			return fmt.Errorf("writing %s: %w", configPath, err)
		}
		if res.Code != 0 {
			return fmt.Errorf("writing %s: %s", configPath, failureText(res))
		}
	}
	return nil
}
