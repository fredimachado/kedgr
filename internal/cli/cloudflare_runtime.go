//go:build !kedgr_e2e

package cli

import (
	"errors"
	"os"
	"path/filepath"

	"kedgr/internal/cloudflare"
	"kedgr/internal/credstore"
)

// cloudflareRuntime is resolved by future Cloudflare commands after parsing arguments.
// Empty identity overrides leave normal client and namespace selection to BuildIdentity in A5.
type cloudflareRuntime struct {
	AuthorizeURL, TokenURL, RevokeURL string
	CallbackURL, APIBase, StateDir    string
	ClientID, Namespace               string
	SessionStore                      func(service string) (credstore.Store, error)
}

func cloudflareRuntimeForCLI() (cloudflareRuntime, error) {
	disabled := false
	switch os.Getenv(credstore.StoreEnv) {
	case "none":
		disabled = true
	case "":
	default:
		return cloudflareRuntime{}, errors.New(`KEDGR_TOKEN_STORE must be "none" or unset`)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return cloudflareRuntime{}, errors.New("Cloudflare session directory is unavailable")
	}
	return cloudflareRuntime{
		AuthorizeURL: "https://dash.cloudflare.com/oauth2/auth",
		TokenURL:     "https://dash.cloudflare.com/oauth2/token",
		RevokeURL:    "https://dash.cloudflare.com/oauth2/revoke",
		CallbackURL:  "http://127.0.0.1:18763/oauth/callback",
		APIBase:      cloudflare.DefaultBaseURL,
		StateDir:     filepath.Join(dir, "kedgr", "cloudflare"),
		SessionStore: func(service string) (credstore.Store, error) {
			if disabled {
				return credstore.None(), nil
			}
			return credstore.OS(service), nil
		},
	}, nil
}
