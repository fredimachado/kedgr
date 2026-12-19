package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"kedgr/internal/releasesig"
	"kedgr/internal/selfupdate"
	"kedgr/internal/setup"
	"kedgr/internal/version"
)

type updateOptions struct {
	check, json bool
	version     string
}

func updateFlags(o *updateOptions) localFlags {
	return localFlags{localBoolFlag("--check", &o.check), localBoolFlag("--json", &o.json), localStringFlag("--version", &o.version)}
}

// updateConfig describes this CLI and the release site for an update. Tests replace it.
var updateConfig = func() (selfupdate.Config, error) {
	exe, err := os.Executable()
	if err != nil {
		return selfupdate.Config{}, err
	}
	raw := os.Getenv("KEDGR_RELEASE_URL")
	base, err := setup.ReleaseBase(raw)
	if err != nil {
		return selfupdate.Config{}, err
	}
	cfg := selfupdate.Config{Current: version.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Executable: exe, Base: base, Keys: releasesig.Keys}
	if raw == "" {
		cfg.LatestURL = strings.TrimSuffix(setup.DefaultReleaseURL, "/download") + "/latest"
	}
	if runtime.GOOS == "linux" {
		cfg.AgentMarkers = setup.AgentMarkers()
	}
	return cfg, nil
}

const updateUsage = "usage: kedgr update [--check] [--version VERSION] [--json]"

type updateReport struct {
	OK       bool              `json:"ok"`
	Status   selfupdate.Status `json:"status,omitempty"`
	Current  string            `json:"current,omitempty"`
	Version  string            `json:"version,omitempty"`
	Path     string            `json:"path,omitempty"`
	Previous string            `json:"previous,omitempty"`
	Error    string            `json:"error,omitempty"`
}

func runUpdate(args []string, out, errout io.Writer) (code int) {
	var o updateOptions
	flags := updateFlags(&o)
	if code, ok := flags.help(args, out, errout, "update"); ok {
		return code
	}
	if slices.Contains(args, "--") {
		fmt.Fprintln(errout, updateUsage)
		return 2
	}
	if arg, ok := flags.parse(args); !ok {
		if strings.HasPrefix(arg, "-") && !slices.ContainsFunc(flags, func(option localFlag) bool { return option.name == arg }) {
			return refuseUsage(errout, fmt.Sprintf("unknown flag %s", arg), updateUsage, false)
		}
		return refuseUsage(errout, "", updateUsage, false)
	}
	for i := 0; i < len(args); i++ {
		if args[i] != "--version" {
			continue
		}
		i++
		if _, ok := selfupdate.ParseVersion(args[i]); !ok {
			return refuseUsage(errout, "--version must be a release version such as v2.1.0", updateUsage, false)
		}
	}
	ctx, stop := commandContextFor(os.Interrupt, syscall.SIGTERM)
	defer finishInterrupt(ctx, stop, &code)
	cfg, err := updateConfig()
	var result selfupdate.Result
	if err == nil {
		result, err = selfupdate.Run(ctx, cfg, selfupdate.Request{Version: o.version, Check: o.check})
	}
	report := updateReport{OK: err == nil}
	if err != nil {
		report.Error = err.Error()
		printRefusal(errout, report.Error, !o.json)
		code = 1
	} else {
		report.Status, report.Current, report.Version = result.Status, result.Current, result.Version
		report.Path, report.Previous = result.Path, result.Previous
	}
	if o.json {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			printRefusal(errout, err.Error(), false)
			return 1
		}
		fmt.Fprintln(out, string(b))
		return code
	}
	if err != nil {
		return code
	}
	switch result.Status {
	case selfupdate.StatusUpdated:
		fmt.Fprintf(out, "updated kedgr %s to %s\nthe previous binary is at %s\nagents keep their version: run kedgr setup to upgrade one\n", result.Current, result.Version, result.Previous)
	case selfupdate.StatusCurrent:
		if o.version != "" {
			fmt.Fprintf(out, "kedgr %s is already installed\n", result.Current)
		} else {
			fmt.Fprintf(out, "kedgr %s is the latest release\n", result.Current)
		}
	case selfupdate.StatusNewer:
		fmt.Fprintf(out, "kedgr %s is newer than the latest release %s\n", result.Current, result.Version)
	case selfupdate.StatusAvailable:
		fmt.Fprintf(out, "kedgr %s is available; this CLI is %s\n", result.Version, result.Current)
	}
	return 0
}
