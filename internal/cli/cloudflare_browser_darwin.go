//go:build darwin

package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

var darwinBrowserEnvAllow = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_*", "TERM",
}

func openCloudflareBrowser(ctx context.Context, startURL string) error {
	if err := validateCloudflareStartURL(startURL); err != nil {
		return err
	}
	launchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(launchCtx, "/usr/bin/open", startURL)
	cmd.Env = sanitizedBrowserEnv(os.Environ(), darwinBrowserEnvAllow)
	if err := cmd.Run(); err != nil {
		return errors.New("could not open browser")
	}
	return nil
}
