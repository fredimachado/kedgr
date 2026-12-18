//go:build !windows && !darwin

package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

var unixBrowserEnvAllow = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_*", "TERM",
	"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP",
	"XDG_SESSION_TYPE", "XDG_DATA_DIRS", "XDG_CONFIG_DIRS", "XDG_CONFIG_HOME",
	"XDG_DATA_HOME", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY", "BROWSER",
}

func openCloudflareBrowser(ctx context.Context, startURL string) error {
	if err := validateCloudflareStartURL(startURL); err != nil {
		return err
	}
	launchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(launchCtx, "xdg-open", startURL)
	cmd.Env = sanitizedBrowserEnv(os.Environ(), unixBrowserEnvAllow)
	if err := cmd.Run(); err != nil {
		return errors.New("could not open browser")
	}
	return nil
}
