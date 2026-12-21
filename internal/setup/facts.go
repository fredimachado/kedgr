package setup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
)

// Facts is what one probe of the server found. A fact the server could not give is the zero value.
type Facts struct {
	OS, Arch     string
	Systemd      bool
	Addrs        []string
	HostPrefixes []netip.Prefix
	Curl         bool
	Wget         bool

	Docker                       bool
	DockerCommit, DockerPlatform string
	DockerBuildRead              bool
	DockerVersion                string // the Engine's version, from the daemon; empty when the daemon is not running
	DockerClientVersion          string // the docker client's version, which needs no daemon
	DockerActive                 bool
	DockerEnabled                bool

	SwarmState    string // the Swarm's local node state: inactive, active, pending, error or locked; empty when unknown
	SwarmManager  bool
	SwarmWildcard bool

	NetworkOptions    map[string]string
	NetworkFound      bool
	NetworkName       string
	NetworkDriver     string
	NetworkScope      string
	NetworkAttachable bool
	NetworkSubnets    []netip.Prefix
	IngressSubnets    []netip.Prefix
	IngressError      string
	NetworkError      string // why the network could not be inspected, when it could not and is not simply missing

	// What the agent needs on the server. Hashes are SHA-256 in hex; an empty one means the file is not there.
	BinSHA          string // /usr/local/bin/kedgr
	UserExists      bool   // the kedgr system user
	UserGroups      []string
	UnitSHA         string // /etc/systemd/system/kedgr.service
	ServiceActive   bool
	ServiceEnabled  bool
	DataDirStat     string // /var/lib/kedgr: "OWNER:GROUP MODE"; empty when it does not exist
	AgentConfig     bool   // /etc/kedgr/agent.json exists
	AgentConfigStat string // "OWNER:GROUP MODE"

	// Server clock and time zone, plus installed Trivy binary and private scanner directory state.
	ZoneName         string         // IANA zone from /etc/localtime symlink under zoneinfo, or "" when unknown
	ZoneLocation     *time.Location // rules of a regular /etc/localtime copy, or nil when unknown
	ZoneOffset       string         // numeric UTC offset from date +%z, e.g. "+1000"
	ZoneAbbr         string         // zone abbreviation from date +%Z, e.g. "AEST"
	ServerTime       time.Time      // server's UTC clock observation from date +%s
	TrivySHA         string         // /usr/local/lib/kedgr/trivy (regular file, not symlink)
	TrivyLibStat     string
	TrivyBinStat     string
	TrivyDirStat     string // /var/lib/kedgr/trivy: "OWNER:GROUP MODE"
	NodeTrivyDirStat string // /var/lib/kedgr-node/trivy: "OWNER:GROUP MODE"
}

// maxProbeTZifBytes bounds the copied /etc/localtime the probe sends. Bundled zone files are a few KiB.
const maxProbeTZifBytes = 64 << 10

// probeScript prints the facts as key=value lines. It only reads, so a dry run can run it. Every command is silenced and
// defaulted, so a missing tool gives an empty value and never a failed probe. Docker is asked only once systemd says it is
// running: the docker command would otherwise start it through its socket.
const probeScript = `set -f
echo "os=$(uname -s 2>/dev/null)"
echo "arch=$(uname -m 2>/dev/null)"
if [ -d /run/systemd/system ]; then echo "systemd=yes"; else echo "systemd="; fi
ips=$(ip -o addr show 2>/dev/null | sed -n 's|^[0-9]*: *[^ ]* *inet6\{0,1\} \([^ ]*/[^ ]*\).*|\1|p')
[ -n "$ips" ] || ips=$(hostname -I 2>/dev/null | tr ' ' '\n')
for a in $ips; do echo "addr=$a"; done
echo "curl=$(command -v curl 2>/dev/null)"
echo "wget=$(command -v wget 2>/dev/null)"
d=$(command -v docker 2>/dev/null)
echo "docker=$d"
if [ -n "$d" ]; then
  echo "docker_client_version=$(docker --version 2>/dev/null | sed -n 's/^Docker version \([^,]*\),.*/\1/p')"
  active=$(systemctl is-active docker 2>/dev/null)
  echo "docker_active=$active"
  echo "docker_enabled=$(systemctl is-enabled docker 2>/dev/null)"
  if [ "$active" = active ]; then
    t=
    command -v timeout >/dev/null 2>&1 && t="timeout 30"
    echo "docker_version=$($t docker version --format '{{.Server.Version}}' 2>/dev/null)"
    printf 'docker_build=%%s\n' "$($t docker version --format '{{json .Server.GitCommit}} {{json .Server.Platform.Name}}' 2>/dev/null)"
    swarm=$($t docker info --format '{{.Swarm.LocalNodeState}} {{.Swarm.ControlAvailable}}' 2>/dev/null)
    echo "swarm=$swarm"
    if [ "$swarm" = "active true" ]; then
      for table in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$table" ] || continue
        if awk '$4 == "0A" && ($2 == "00000000:0949" ||
                $2 == "00000000000000000000000000000000:0949") {
                found = 1
              }
              END { exit !found }' "$table" 2>/dev/null; then
          echo "swarm_wildcard=yes"
          break
        fi
      done
      # Keep stdout and stderr separate without writing a file in a dry run.
      marker='
kedgr_ingress_result='
      newline='
'
      captured=$(
        { err=$($t docker network inspect -f '{{json .IPAM.Config}}' ingress 2>&1 1>&3); code=$?
          printf '\nkedgr_ingress_result=%%s\n%%s\n.' "$code" "$err"
        } 3>&1
      )
      result=${captured#*"$marker"}
      code=${result%%%%"$newline"*}
      if [ "$code" -eq 0 ] 2>/dev/null; then
        echo "ingress_subnets=${captured%%%%"$marker"*}"
      else
        err=${result#*"$newline"}
        err=${err%%%%"$newline"*}
        [ -n "$err" ] || err="inspect exited $code"
        echo "ingress_error=$err"
      fi
    fi
    out=$($t docker network inspect -f '{{.Driver}} {{.Scope}} {{.Attachable}} {{.Name}} {{json .IPAM.Config}}' %s 2>&1)
    if [ $? -eq 0 ]; then
      echo "network=$out"
      printf 'network_options=%%s\n' "$($t docker network inspect -f '{{json .Options}}' %[1]s 2>/dev/null)"
    else
      case "$out" in
        *"No such network"*|*"not found"*) ;;
        *) echo "network_error=$(echo "$out" | head -n 1)" ;;
      esac
    fi
  fi
fi
f=/etc/kedgr/agent.json
if [ -f "$f" ]; then
  echo "agent_config=yes"
  echo "agent_config_stat=$(stat -c '%%U:%%G %%a' "$f" 2>/dev/null)"
fi
b=/usr/local/bin/kedgr
[ -f "$b" ] && echo "bin_sha=$(sha256sum "$b" 2>/dev/null | cut -d' ' -f1)"
echo "user=$(id -u kedgr 2>/dev/null)"
echo "user_groups=$(id -nG kedgr 2>/dev/null)"
u=/etc/systemd/system/kedgr.service
[ -f "$u" ] && echo "unit_sha=$(sha256sum "$u" 2>/dev/null | cut -d' ' -f1)"
echo "service_active=$(systemctl is-active kedgr 2>/dev/null)"
echo "service_enabled=$(systemctl is-enabled kedgr 2>/dev/null)"
d=/var/lib/kedgr
[ -d "$d" ] && echo "data_dir_stat=$(stat -c '%%U:%%G %%a' "$d" 2>/dev/null)"
echo "clock=$(date '+%%s %%z %%Z' 2>/dev/null)"
lt=/etc/localtime
if [ -L "$lt" ]; then
  tz=$(readlink -f "$lt" 2>/dev/null || readlink "$lt" 2>/dev/null)
  case "$tz" in
    */zoneinfo/*) printf 'zone_name=%%s\n' "${tz#*/zoneinfo/}" ;;
  esac
elif [ -f "$lt" ]; then
  if tzn=$(stat -c '%%s' "$lt" 2>/dev/null) && [ "$tzn" -gt 0 ] 2>/dev/null && [ "$tzn" -le %[2]d ] 2>/dev/null; then
    # Keep binary bytes in the pipe and check both commands without requiring pipefail.
    if tze=$(
      { tzstatus=$(
          { { head -c %[3]d "$lt" 2>/dev/null; printf '%%s ' "$?" >&3; } | base64 -w 0 2>/dev/null >&4
            printf '%%s' "$?" >&3
          } 3>&1
        )
        [ "$tzstatus" = '0 0' ]
      } 4>&1
    ); then
      tzbytes=$((${#tze} / 4 * 3))
      case "$tze" in
        *==) tzbytes=$((tzbytes - 2)) ;;
        *=) tzbytes=$((tzbytes - 1)) ;;
      esac
      [ "$tzbytes" -eq "$tzn" ] && printf 'zone_tzif=%%s %%s\n' "$tzn" "$tze"
    fi
  fi
fi
tl=/usr/local/lib/kedgr
tb="$tl/trivy"
if [ -L "$tl" ] || { [ -e "$tl" ] && [ ! -d "$tl" ]; }; then
  echo 'trivy_lib_stat=unsafe'
  echo 'trivy_bin_stat=unknown'
elif [ ! -e "$tl" ]; then
  echo 'trivy_lib_stat=absent'
  echo 'trivy_bin_stat=absent'
else
  tls=$(stat -c '%%u:%%g %%a' "$tl" 2>/dev/null) || tls=unknown
  echo "trivy_lib_stat=$tls"
  if [ "$tls" = unknown ]; then
    echo 'trivy_bin_stat=unknown'
  elif [ -L "$tb" ] || { [ -e "$tb" ] && [ ! -f "$tb" ]; }; then
    echo 'trivy_bin_stat=unsafe'
  elif [ ! -e "$tb" ]; then
    echo 'trivy_bin_stat=absent'
  else
    tbs=$(stat -c '%%u:%%g %%a' "$tb" 2>/dev/null) || tbs=unknown
    echo "trivy_bin_stat=$tbs"
    [ "$tbs" = unknown ] || echo "trivy_sha=$(sha256sum "$tb" 2>/dev/null | cut -d' ' -f1)"
  fi
fi
td=/var/lib/kedgr/trivy
[ -d "$td" ] && [ ! -L "$td" ] && echo "trivy_dir_stat=$(stat -c '%%U:%%G %%a' "$td" 2>/dev/null)"
ntd=/var/lib/kedgr-node/trivy
[ -d "$ntd" ] && [ ! -L "$ntd" ] && echo "node_trivy_dir_stat=$(stat -c '%%U:%%G %%a' "$ntd" 2>/dev/null)"
exit 0
`

// probeCommand is probeScript for the shared network.
func probeCommand(network string) string {
	return fmt.Sprintf(probeScript, shellQuote(network), maxProbeTZifBytes, maxProbeTZifBytes+1)
}

// Probe reads the facts of the server in one script. network is the shared network to look for.
func Probe(ctx context.Context, r Runner, network string) (*Facts, error) {
	res, err := r.Run(ctx, probeCommand(network), nil)
	if err != nil {
		return nil, fmt.Errorf("could not read the state of %s: %w", r.Target(), err)
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("could not read the state of %s: %s", r.Target(), failureText(res))
	}
	facts := ParseFacts(string(res.Stdout))
	if facts.NetworkFound && facts.NetworkName != network {
		facts.NetworkError = "inspected network name does not match the requested name"
	}
	return facts, nil
}

// ParseFacts reads the key=value lines of the probe. Lines it does not know, or cannot split, are ignored.
func ParseFacts(out string) *Facts {
	f := &Facts{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "os":
			f.OS = value
		case "arch":
			f.Arch = value
		case "systemd":
			f.Systemd = value == "yes"
		case "addr":
			if p, err := netip.ParsePrefix(value); err == nil {
				f.Addrs = append(f.Addrs, p.Addr().String())
				f.HostPrefixes = append(f.HostPrefixes, p.Masked())
			} else if value != "" {
				f.Addrs = append(f.Addrs, value)
			}
		case "curl":
			f.Curl = value != ""
		case "wget":
			f.Wget = value != ""
		case "docker":
			f.Docker = value != ""
		case "docker_version":
			f.DockerVersion = value
		case "docker_build":
			f.DockerCommit, f.DockerPlatform, f.DockerBuildRead = parseDockerBuild(value)
		case "docker_client_version":
			f.DockerClientVersion = value
		case "docker_active":
			f.DockerActive = value == "active"
		case "docker_enabled":
			f.DockerEnabled = value == "enabled"
		case "swarm":
			fields := strings.Fields(value)
			if len(fields) > 0 {
				f.SwarmState = fields[0]
			}
			f.SwarmManager = len(fields) > 1 && fields[1] == "true"
		case "swarm_wildcard":
			f.SwarmWildcard = value == "yes"
		case "network":
			var fields []string
			for len(fields) < 4 && value != "" {
				field, rest, _ := strings.Cut(value, " ")
				fields = append(fields, field)
				value = strings.TrimSpace(rest)
			}
			if len(fields) >= 3 {
				f.NetworkFound = true
				f.NetworkDriver, f.NetworkScope, f.NetworkAttachable = fields[0], fields[1], fields[2] == "true"
				if len(fields) == 4 {
					f.NetworkName = fields[3]
				}
				f.NetworkSubnets = parseSubnets(value)
			}
		case "network_options":
			var options map[string]*string
			f.NetworkOptions = nil
			if json.Unmarshal([]byte(value), &options) == nil && options != nil {
				parsed := make(map[string]string, len(options))
				valid := true
				for key, option := range options {
					if option == nil {
						valid = false
						break
					}
					parsed[key] = *option
				}
				if valid {
					f.NetworkOptions = parsed
				}
			}
		case "ingress_subnets":
			f.IngressSubnets = parseSubnets(value)
		case "ingress_error":
			f.IngressError = value
		case "network_error":
			f.NetworkError = value
		case "bin_sha":
			f.BinSHA = value
		case "user":
			f.UserExists = value != ""
		case "user_groups":
			f.UserGroups = strings.Fields(value)
		case "unit_sha":
			f.UnitSHA = value
		case "service_active":
			f.ServiceActive = value == "active"
		case "service_enabled":
			f.ServiceEnabled = value == "enabled"
		case "data_dir_stat":
			f.DataDirStat = value
		case "agent_config":
			f.AgentConfig = value == "yes"
		case "agent_config_stat":
			f.AgentConfigStat = value
		case "clock":
			if serverTime, offset, abbr, ok := parseProbeClock(value); ok {
				f.ServerTime, f.ZoneOffset, f.ZoneAbbr = serverTime, offset, abbr
			}
		case "zone_name":
			if name, ok := parseProbeZoneName(value); ok {
				f.ZoneName = name
			}
		case "zone_tzif":
			f.ZoneLocation = parseProbeTZif(value)
		case "trivy_sha":
			if stateSHA256.MatchString(value) {
				f.TrivySHA = value
			}
		case "trivy_lib_stat":
			f.TrivyLibStat = value
		case "trivy_bin_stat":
			f.TrivyBinStat = value
		case "trivy_dir_stat":
			f.TrivyDirStat = value
		case "node_trivy_dir_stat":
			f.NodeTrivyDirStat = value
		}
	}
	return f
}

var (
	probeZoneName   = regexp.MustCompile(`^[A-Za-z0-9_+.-]+(/[A-Za-z0-9_+.-]+)*$`)
	probeZoneOffset = regexp.MustCompile(`^[+-]([01][0-9]|2[0-3])[0-5][0-9]$`)
	probeZoneAbbr   = regexp.MustCompile(`^[A-Za-z0-9+-]{1,16}$`)
)

func parseProbeZoneName(raw string) (string, bool) {
	raw = strings.TrimPrefix(raw, "posix/")
	raw = strings.TrimPrefix(raw, "right/")
	if raw == "" || len(raw) > 128 || raw == "Local" || strings.Contains(raw, "..") || !probeZoneName.MatchString(raw) {
		return "", false
	}
	return raw, true
}

// parseProbeTZif loads a copied /etc/localtime from its observed byte count and standard base64 bytes. Anything
// incomplete, oversized or unparsable gives nil.
func parseProbeTZif(raw string) *time.Location {
	size, encoded, ok := strings.Cut(raw, " ")
	if !ok || len(encoded) > base64.StdEncoding.EncodedLen(maxProbeTZifBytes) || strings.ContainsAny(encoded, " \t\r\n") {
		return nil
	}
	if size == "" || strings.Trim(size, "0123456789") != "" {
		return nil
	}
	n, err := strconv.Atoi(size)
	if err != nil || n <= 0 || n > maxProbeTZifBytes {
		return nil
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) != n {
		return nil
	}
	loc, err := time.LoadLocationFromTZData("localtime", data)
	if err != nil {
		return nil
	}
	return loc
}

func parseProbeClock(raw string) (time.Time, string, string, bool) {
	fields := strings.Fields(raw)
	if len(fields) < 2 || len(fields) > 3 {
		return time.Time{}, "", "", false
	}
	sec, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, "", "", false
	}
	offset := fields[1]
	if !probeZoneOffset.MatchString(offset) {
		return time.Time{}, "", "", false
	}
	abbr := ""
	if len(fields) == 3 {
		if !probeZoneAbbr.MatchString(fields[2]) {
			return time.Time{}, "", "", false
		}
		abbr = fields[2]
	}
	return time.Unix(sec, 0).UTC(), offset, abbr, true
}

// DockerBuild identifies the Docker a daemon runs, as its /version reports it.
type DockerBuild manifest.DockerBuild

var dockerBuildPart = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~:_-]{0,79}$`)
var dockerPlatform = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z .()+_-]{0,79}$`)

func parseDockerBuild(value string) (string, string, bool) {
	decoder := json.NewDecoder(strings.NewReader(value))
	var commit, platform *string
	var extra any
	if decoder.Decode(&commit) != nil || commit == nil || decoder.Decode(&platform) != nil || platform == nil || decoder.Decode(&extra) != io.EOF {
		return "", "", false
	}
	if (*commit != "" && !dockerBuildPart.MatchString(*commit)) || (*platform != "" && !dockerPlatform.MatchString(*platform)) {
		return "", "", false
	}
	return *commit, *platform, true
}

// DockerBuild is the build the probe read. ok requires a valid version and build line.
func (f *Facts) DockerBuild() (DockerBuild, bool) {
	if !f.DockerBuildRead || !dockerBuildPart.MatchString(f.DockerVersion) {
		return DockerBuild{}, false
	}
	return DockerBuild{f.DockerVersion, f.DockerCommit, f.DockerPlatform}, true
}

// String describes the build, leaving out empty commit and platform parts.
func (b DockerBuild) String() string {
	parts := []string{}
	for _, part := range []string{b.Commit, b.Platform} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return b.Version
	}
	return b.Version + " (" + strings.Join(parts, ", ") + ")"
}

func parseSubnets(value string) []netip.Prefix {
	var configs []struct{ Subnet string }
	if err := json.Unmarshal([]byte(value), &configs); err != nil || len(configs) == 0 {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(configs))
	for _, config := range configs {
		prefix, err := netip.ParsePrefix(config.Subnet)
		if err != nil {
			return nil
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes
}

// PathFacts describe one hosted environment's key and state directory.
type PathFacts struct {
	KeyExists                     bool
	KeySHA, KeyStat, StateDirStat string
	StateDB, StateForeign         bool
	ParentStats                   map[string]string
}

func managedParents(stateDir, keyFile string) []string {
	seen := map[string]bool{}
	for _, name := range []string{stateDir, keyFile} {
		for dir := path.Dir(path.Clean(name)); strings.HasPrefix(dir, dataDir+"/"); dir = path.Dir(dir) {
			seen[dir] = true
		}
	}
	parents := make([]string, 0, len(seen))
	for dir := range seen {
		parents = append(parents, dir)
	}
	slices.Sort(parents)
	return parents
}

func probePaths(ctx context.Context, r Runner, stateDir, keyFile string) (PathFacts, error) {
	script := `# hosted path probe
s=%s
k=%s
[ -d "$s" ] && echo "state_dir_stat=$(stat -c '%%U:%%G %%a' "$s" 2>/dev/null)"
[ -e "$s/state.db" ] && echo "state_db=yes"
if [ -d "$s" ]; then
  bu=$(id -u kedgr 2>/dev/null)
  if [ -z "$bu" ]; then
    [ -n "$(find "$s" -mindepth 1 2>/dev/null | head -n 1)" ] && echo "state_foreign=yes"
  elif [ -n "$(find "$s" ! -uid "$bu" 2>/dev/null | head -n 1)" ]; then
    echo "state_foreign=yes"
  fi
fi
if [ -f "$k" ]; then
  echo "key_sha=$(sha256sum "$k" 2>/dev/null | cut -d' ' -f1)"
  echo "key_stat=$(stat -c '%%s %%U:%%G %%a' "$k" 2>/dev/null)"
fi
`
	command := fmt.Sprintf(script, shellQuote(stateDir), shellQuote(keyFile))
	parents := managedParents(stateDir, keyFile)
	for i, dir := range parents {
		command += fmt.Sprintf("echo \"parent_%d=$(stat -c '%%U:%%G %%a' %s 2>/dev/null)\"\n", i, shellQuote(dir))
	}
	command += "exit 0\n"
	res, err := r.Run(ctx, command, nil)
	if err != nil {
		return PathFacts{}, fmt.Errorf("reading hosted environment paths: %w", err)
	}
	if res.Code != 0 {
		return PathFacts{}, fmt.Errorf("reading hosted environment paths: %s", failureText(res))
	}
	f := PathFacts{ParentStats: make(map[string]string)}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "key_sha":
			f.KeyExists = true
			f.KeySHA = v
		case "key_stat":
			f.KeyExists = true
			f.KeyStat = v
		case "state_dir_stat":
			f.StateDirStat = v
		case "state_db":
			f.StateDB = v == "yes"
		case "state_foreign":
			f.StateForeign = v == "yes"
		default:
			if strings.HasPrefix(k, "parent_") {
				if i, err := strconv.Atoi(strings.TrimPrefix(k, "parent_")); err == nil && i >= 0 && i < len(parents) {
					f.ParentStats[parents[i]] = v
				}
			}
		}
	}
	return f, nil
}

// NetworkEncryption is what the probed driver options prove.
func (f *Facts) NetworkEncryption() engine.Encryption {
	return engine.OverlayEncryption(f.NetworkOptions)
}
