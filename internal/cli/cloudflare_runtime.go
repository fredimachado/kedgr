//go:build !kedgr_e2e

package cli

import (
	"errors"
	"os"
	"path/filepath"

	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/credstore"
)

// Interim development public client ID until A5 wires BuildIdentity.
const cloudflareInterimDevClientID = "4d57d89324b4ae9ba33877926986badf"

// cloudflareRuntime is resolved by Cloudflare commands after parsing arguments.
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
		ClientID:     cloudflareInterimDevClientID,
		Namespace:    cfoauth.ServiceName("dev", cloudflareInterimDevClientID),
		SessionStore: func(service string) (credstore.Store, error) {
			if disabled {
				return credstore.None(), nil
			}
			return credstore.OS(service), nil
		},
	}, nil
}
