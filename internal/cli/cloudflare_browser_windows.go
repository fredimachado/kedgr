//go:build windows

package cli

import (
	"context"
	"errors"

	"golang.org/x/sys/windows"
)

var shellExecuteURL = func(target string) error {
	verbPtr, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verbPtr, targetPtr, nil, nil, windows.SW_SHOWNORMAL)
}

func openCloudflareBrowser(ctx context.Context, startURL string) error {
	if err := validateCloudflareStartURL(startURL); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := shellExecuteURL(startURL); err != nil {
		return errors.New("could not open browser")
	}
	return nil
}
