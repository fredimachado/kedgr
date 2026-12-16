package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"time"
	_ "time/tzdata"

	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

const (
	defaultTrivyHour trivy.Hour = 2

	trivyLibDir          = "/usr/local/lib/kedgr"
	trivyBinPath         = trivyLibDir + "/trivy"
	trivyAgentDataDir    = dataDir + "/trivy"
	trivyNodeDataDir     = "/var/lib/kedgr-node/trivy"
	trivyMaxArchiveBytes = 128 * 1024 * 1024
	trivyDownloadSeconds = 300
	wantTrivyInstallStat = "0:0 755"
)

type trivyInstallAction uint8

const (
	trivyCurrent trivyInstallAction = iota
	trivyRepair
	trivyDownload
)

var trivyInstallStat = regexp.MustCompile(`^[0-9]+:[0-9]+ [0-7]{1,4}$`)

func trivyAction(f *Facts, asset trivy.Asset) (trivyInstallAction, error) {
	for _, entry := range []struct{ stat, message string }{
		{f.TrivyLibStat, "trivy install directory is not a regular directory"},
		{f.TrivyBinStat, "trivy destination is not a regular file"},
	} {
		if entry.stat == "unsafe" {
			return trivyCurrent, errors.New(entry.message)
		}
		if entry.stat != "absent" && !trivyInstallStat.MatchString(entry.stat) {
			return trivyCurrent, errors.New("could not verify trivy installation metadata")
		}
	}
	if f.TrivyLibStat == "absent" || f.TrivyBinStat == "absent" || f.TrivySHA != asset.BinarySHA256 {
		return trivyDownload, nil
	}
	if f.TrivyLibStat != wantTrivyInstallStat || f.TrivyBinStat != wantTrivyInstallStat {
		return trivyRepair, nil
	}
	return trivyCurrent, nil
}

func trivyInstallPaths() string {
	return "dir=" + shellQuote(trivyLibDir) + "\n" +
		"dest=" + shellQuote(trivyBinPath) + "\n" +
		"if [ -L \"$dir\" ] || { [ -e \"$dir\" ] && [ ! -d \"$dir\" ]; }; then\n" +
		"  echo 'trivy install directory is not a regular directory' >&2\n  exit 1\nfi\n" +
		"if [ -L \"$dest\" ] || { [ -e \"$dest\" ] && [ ! -f \"$dest\" ]; }; then\n" +
		"  echo 'trivy destination is not a regular file' >&2\n  exit 1\nfi\n"
}

// TrivyChoice captures the operator's scanner flags for one setup run.
type TrivyChoice struct {
	Enable  bool
	Disable bool
	Hour    *trivy.Hour
}

// ResolveTrivy determines the desired scanner configuration from the saved setting and CLI flags.
func ResolveTrivy(previous *trivy.Config, choice TrivyChoice) (*trivy.Config, error) {
	if choice.Enable && choice.Disable {
		return nil, errors.New("cannot combine --enable-trivy and --disable-trivy")
	}
	if choice.Hour != nil && !choice.Enable {
		return nil, errors.New("--trivy-hour requires --enable-trivy")
	}
	if choice.Hour != nil {
		if err := (trivy.Config{Hour: *choice.Hour}).Validate(); err != nil {
			return nil, err
		}
	}
	if previous != nil {
		if err := previous.Validate(); err != nil {
			return nil, err
		}
	}
	switch {
	case choice.Disable:
		return nil, nil
	case choice.Enable:
		if choice.Hour != nil {
			return &trivy.Config{Hour: *choice.Hour}, nil
		}
		if previous != nil {
			return &trivy.Config{Hour: previous.Hour}, nil
		}
		return &trivy.Config{Hour: defaultTrivyHour}, nil
	default:
		return cloneTrivyConfig(previous), nil
	}
}

func cloneTrivyConfig(cfg *trivy.Config) *trivy.Config {
	if cfg == nil {
		return nil
	}
	copy := *cfg
	return &copy
}

func trivyConfigEqual(a, b *trivy.Config) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Hour == b.Hour
}

// TrivyConfig returns the resolved scanner configuration for this session, or nil when disabled or unresolved.
func (s *Session) TrivyConfig() *trivy.Config {
	if !s.trivyResolved {
		return nil
	}
	return cloneTrivyConfig(s.trivyConfig)
}

func (s *Session) resolveTrivy(ctx context.Context) (*trivy.Config, error) {
	if s.trivyResolved {
		return cloneTrivyConfig(s.trivyConfig), nil
	}
	if s.Opts.TrivyFromAgentGiven {
		if s.Opts.TrivyFromAgent != nil {
			if err := s.Opts.TrivyFromAgent.Validate(); err != nil {
				return nil, err
			}
		}
		s.trivyConfig = cloneTrivyConfig(s.Opts.TrivyFromAgent)
		s.trivyResolved = true
		return cloneTrivyConfig(s.trivyConfig), nil
	}
	var previous *trivy.Config
	if s.agentCfg != nil {
		previous = s.agentCfg.Cluster.Trivy
	} else {
		if !s.configRead {
			if _, err := s.loadConfig(ctx, true); err != nil {
				return nil, err
			}
		}
		if s.existing != nil {
			previous = s.existing.Cluster.Trivy
		}
	}
	resolved, err := ResolveTrivy(previous, s.Opts.Trivy)
	if err != nil {
		return nil, err
	}
	s.trivyConfig = resolved
	s.trivyResolved = true
	return cloneTrivyConfig(s.trivyConfig), nil
}

// trivyInstallScript downloads the pinned Trivy archive into a private directory on the destination filesystem,
// verifies the archive SHA-256 before extracting the single regular trivy executable, verifies the extracted
// binary SHA-256, and atomically installs it as root:root 0755 without executing it.
func trivyInstallScript(asset trivy.Asset, fetch string) string {
	maxBytes := strconv.Itoa(trivyMaxArchiveBytes)
	var download string
	if fetch == "wget" {
		download = "command -v timeout >/dev/null 2>&1 && command -v prlimit >/dev/null 2>&1 || { echo 'wget requires timeout and prlimit' >&2; exit 1; }\n" +
			"timeout --signal=KILL " + strconv.Itoa(trivyDownloadSeconds) + " prlimit --fsize=" + maxBytes + ":" + maxBytes + " -- " +
			"wget --no-hsts --https-only --connect-timeout=30 --read-timeout=30 --tries=1 -qO \"$archive\" " + shellQuote(asset.URL) +
			" || { echo 'trivy download failed' >&2; exit 1; }"
	} else {
		download = "curl --proto =https --proto-redir =https --connect-timeout 30 --max-time 300 --max-filesize " + maxBytes + " -fsSL " + shellQuote(asset.URL) + " -o \"$archive\""
	}
	return "# install trivy\n" +
		"set -eu\n" +
		"umask 077\n" +
		trivyInstallPaths() +
		"install -d -o root -g root -m 0755 \"$dir\"\n" +
		"tmp=$(mktemp -d \"$dir/.kedgr-trivy.XXXXXX\")\n" +
		"trap 'rm -rf \"$tmp\"' EXIT\n" +
		"archive=\"$tmp/archive.tar.gz\"\n" +
		download + "\n" +
		"size=$(wc -c < \"$archive\")\n" +
		"if [ \"$size\" -le 0 ] || [ \"$size\" -gt " + maxBytes + " ]; then\n" +
		"  echo 'archive size out of bounds' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"printf '%s  %s\\n' " + shellQuote(asset.ArchiveSHA256) + " \"$archive\" | sha256sum -c - >/dev/null 2>&1 || { echo 'archive checksum mismatch' >&2; exit 1; }\n" +
		"mkdir \"$tmp/extract\"\n" +
		"tar -xzf \"$archive\" -C \"$tmp/extract\" -- trivy\n" +
		"if [ ! -f \"$tmp/extract/trivy\" ] || [ -L \"$tmp/extract/trivy\" ]; then\n" +
		"  echo 'extracted trivy is not a regular file' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"printf '%s  %s\\n' " + shellQuote(asset.BinarySHA256) + " \"$tmp/extract/trivy\" | sha256sum -c - >/dev/null 2>&1 || { echo 'binary checksum mismatch' >&2; exit 1; }\n" +
		"chown root:root \"$tmp/extract/trivy\"\n" +
		"chmod 0755 \"$tmp/extract/trivy\"\n" +
		trivyInstallPaths() +
		"mv -fT -- \"$tmp/extract/trivy\" \"$dest\"\n"
}

func trivyRepairScript(asset trivy.Asset) string {
	return "# repair trivy\nset -eu\numask 077\n" + trivyInstallPaths() +
		"[ -f \"$dest\" ] || { echo 'trivy destination is not a regular file' >&2; exit 1; }\n" +
		"printf '%s  %s\\n' " + shellQuote(asset.BinarySHA256) + " \"$dest\" | sha256sum -c - >/dev/null 2>&1 || { echo 'binary checksum mismatch' >&2; exit 1; }\n" +
		"install -d -o root -g root -m 0755 \"$dir\"\nchmod 00755 \"$dir\"\n" +
		"tmp=$(mktemp -d \"$dir/.kedgr-trivy.XXXXXX\")\ntrap 'rm -rf \"$tmp\"' EXIT\n" +
		"cp -- \"$dest\" \"$tmp/trivy\"\n" +
		"printf '%s  %s\\n' " + shellQuote(asset.BinarySHA256) + " \"$tmp/trivy\" | sha256sum -c - >/dev/null 2>&1 || { echo 'binary checksum mismatch' >&2; exit 1; }\n" +
		"chown root:root \"$tmp/trivy\"\nchmod 0755 \"$tmp/trivy\"\n" + trivyInstallPaths() +
		"mv -fT -- \"$tmp/trivy\" \"$dest\"\n" + trivyInstallPaths() +
		"[ \"$(stat -c '%u:%g %a' \"$dir\")\" = '0:0 755' ] && [ \"$(stat -c '%u:%g %a' \"$dest\")\" = '0:0 755' ] || { echo 'could not verify trivy installation metadata' >&2; exit 1; }\n"
}

func trivyDirScript(dir string) string {
	parent := path.Dir(dir)
	return "# prepare trivy directory\n" +
		"set -eu\n" +
		"umask 077\n" +
		"for d in " + shellQuote(parent) + " " + shellQuote(dir) + "; do\n" +
		"  if [ -L \"$d\" ] || { [ -e \"$d\" ] && [ ! -d \"$d\" ]; }; then\n" +
		"    echo 'trivy directory is not a regular directory' >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"done\n" +
		"install -d -o kedgr -g kedgr -m 0700 " + shellQuote(parent) + " " + shellQuote(dir) + "\n"
}

func parseZoneOffsetSeconds(offset string) (int, bool) {
	if !probeZoneOffset.MatchString(offset) {
		return 0, false
	}
	hours, err := strconv.Atoi(offset[1:3])
	if err != nil {
		return 0, false
	}
	mins, err := strconv.Atoi(offset[3:5])
	if err != nil {
		return 0, false
	}
	sec := hours*3600 + mins*60
	if offset[0] == '-' {
		sec = -sec
	}
	return sec, true
}

func trivyScheduleSummary(f *Facts, hour trivy.Hour) (string, error) {
	if f == nil || f.ServerTime.IsZero() {
		return "", errors.New("could not read the server's clock and time zone")
	}
	var loc *time.Location
	var zoneLabel string
	if f.ZoneName != "" {
		if loaded, err := time.LoadLocation(f.ZoneName); err == nil {
			loc = loaded
			zoneLabel = f.ZoneName
		}
	}
	if loc == nil && f.ZoneLocation != nil {
		// A copied /etc/localtime carries the rules but no IANA name.
		loc = f.ZoneLocation
		zoneLabel = "localtime"
	}
	fixed := loc == nil
	if fixed {
		sec, ok := parseZoneOffsetSeconds(f.ZoneOffset)
		if !ok {
			return "", errors.New("could not read the server's time zone")
		}
		abbr := f.ZoneAbbr
		if abbr == "" {
			abbr = "UTC" + f.ZoneOffset
		}
		loc = time.FixedZone(abbr, sec)
		zoneLabel = fmt.Sprintf("unknown zone (%s %s)", abbr, f.ZoneOffset)
	}
	next, err := trivy.Next(hour, loc, f.ServerTime)
	if err != nil {
		return "", err
	}
	nextLocal := next.In(loc)
	offset := nextLocal.Format("-0700")
	if !fixed {
		zoneLabel = fmt.Sprintf("%s (%s)", zoneLabel, offset)
	}
	// Abbreviations in a copied zone file are server data.
	abbr, _ := nextLocal.Zone()
	if !probeZoneAbbr.MatchString(abbr) {
		abbr = "UTC" + offset
	}
	return fmt.Sprintf("daily at %02d:00 %s, next %s %s", hour, zoneLabel, nextLocal.Format("2006-01-02 15:04 -0700"), abbr), nil
}

func trivyFetchTool(f *Facts) (string, error) {
	switch {
	case f.Curl:
		return "curl", nil
	case f.Wget:
		return "wget", nil
	}
	return "", errors.New("neither curl nor wget is available on the server to download Trivy")
}

func trivyStep(ctx context.Context, s *Session) (string, string, error) {
	cfg, err := s.resolveTrivy(ctx)
	if err != nil {
		return "", "", err
	}
	if cfg == nil {
		return StatusOK, "scans are off", nil
	}
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	arch := goArch(f.Arch)
	asset, err := trivy.PinnedAsset(arch)
	if err != nil {
		return "", "", fmt.Errorf("unsupported CPU architecture %s for Trivy", orUnknown(clean(f.Arch)))
	}
	scheduleSummary, err := trivyScheduleSummary(f, cfg.Hour)
	if err != nil {
		return "", "", err
	}
	scannerDir := trivyAgentDataDir
	dirStat := f.TrivyDirStat
	if s.Opts.AgentServer != "" {
		scannerDir = trivyNodeDataDir
		dirStat = f.NodeTrivyDirStat
	}
	action, err := trivyAction(f, asset)
	if err != nil {
		return "", "", err
	}
	needBinary := action != trivyCurrent
	needDir := dirStat != wantPrivateDir
	if !needBinary && !needDir {
		return StatusOK, fmt.Sprintf("trivy v%s, %s", trivy.Version, scheduleSummary), nil
	}
	var installCmd, dirCmd string
	verb, preview := "installed", "install"
	switch action {
	case trivyRepair:
		installCmd = trivyRepairScript(asset)
		verb, preview = "repaired permissions for", "repair permissions for"
	case trivyDownload:
		fetch, err := trivyFetchTool(f)
		if err != nil {
			return "", "", err
		}
		installCmd = trivyInstallScript(asset, fetch)
	}
	if needDir {
		dirCmd = trivyDirScript(scannerDir)
	}
	if s.DryRun {
		if needBinary {
			s.Log.Would(installCmd)
		}
		if needDir {
			s.Log.Would(dirCmd)
		}
		switch {
		case needBinary && needDir:
			return StatusWouldChange, fmt.Sprintf("would %s trivy v%s and prepare %s (%s)", preview, trivy.Version, scannerDir, scheduleSummary), nil
		case needBinary:
			return StatusWouldChange, fmt.Sprintf("would %s trivy v%s (%s)", preview, trivy.Version, scheduleSummary), nil
		default:
			return StatusWouldChange, fmt.Sprintf("would prepare %s (trivy v%s, %s)", scannerDir, trivy.Version, scheduleSummary), nil
		}
	}
	if needBinary {
		if _, err := s.change(ctx, "installing trivy", installCmd); err != nil {
			return "", "", err
		}
		f.TrivySHA = asset.BinarySHA256
		f.TrivyLibStat, f.TrivyBinStat = wantTrivyInstallStat, wantTrivyInstallStat
	}
	if needDir {
		if _, err := s.change(ctx, "preparing "+scannerDir, dirCmd); err != nil {
			return "", "", err
		}
		if s.Opts.AgentServer != "" {
			f.NodeTrivyDirStat = wantPrivateDir
		} else {
			f.TrivyDirStat = wantPrivateDir
		}
	}
	switch {
	case needBinary && needDir:
		return StatusChanged, fmt.Sprintf("%s trivy v%s and prepared %s (%s)", verb, trivy.Version, scannerDir, scheduleSummary), nil
	case needBinary:
		return StatusChanged, fmt.Sprintf("%s trivy v%s (%s)", verb, trivy.Version, scheduleSummary), nil
	default:
		return StatusChanged, fmt.Sprintf("prepared %s (trivy v%s, %s)", scannerDir, trivy.Version, scheduleSummary), nil
	}
}

const (
	trivyCoverageUnavailable  = "the manifest does not cover every registered node; use a manifest that includes every registered node to change Trivy settings"
	trivyInventoryUnavailable = "could not verify all registered nodes; upgrade the agent with setup without Trivy flags and retry"
	trivyTargetUnavailable    = "could not verify a setup target's Swarm node ID"
)

func readRegisteredNodeIDs(ctx context.Context, r Runner) (map[string]struct{}, error) {
	script := "exec setpriv --reuid=kedgr --regid=kedgr --clear-groups " + shellQuote(binPath) + " agent server-ids"
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return nil, preserveTransport(err, trivyInventoryUnavailable)
	}
	bad := errors.New(trivyInventoryUnavailable)
	raw := res.Stdout
	if res.Code != 0 || len(res.Stderr) != 0 || len(raw) >= maxCaptured || len(raw) < 3 || raw[len(raw)-1] != '\n' {
		return nil, bad
	}
	body := raw[:len(raw)-1]
	if body[0] != '[' || body[len(body)-1] != ']' {
		return nil, bad
	}
	var ids []string
	if err := json.Unmarshal(body, &ids); err != nil || ids == nil {
		return nil, bad
	}
	out := make(map[string]struct{}, len(ids))
	previous := ""
	for _, id := range ids {
		if !state.ValidNodeID(id) || id <= previous {
			return nil, bad
		}
		out[id] = struct{}{}
		previous = id
	}
	return out, nil
}
