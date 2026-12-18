package cli

import (
	"fmt"
	"io"

	"kedgr/internal/manifest"
)

func printSetupCloudflareGuidance(dir, env string, errout io.Writer) bool {
	prep, err := manifest.PrepareCloudflare(dir, env)
	if err != nil || (!prep.MissingAccount && !prep.MissingSecret) {
		return false
	}
	snippet, err := cloudflareManifestSnippet(prep, "")
	if err != nil {
		return false
	}
	fmt.Fprintln(errout)
	fmt.Fprint(errout, snippet)
	if prep.MissingAccount {
		fmt.Fprintln(errout, "Use kedgr cloudflare login and kedgr cloudflare accounts to discover your account ID.")
	}
	fmt.Fprintln(errout, "After editing the manifest, run kedgr setup again.")
	return true
}
