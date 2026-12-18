//go:build kedgr_e2e

package cli

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

const cloudflareTestClientID = "000000000000000000000000000000a1"
const cloudflareTestNamespace = "kedgr-cloudflare-e2e-" + cloudflareTestClientID

// cloudflareRuntime is resolved by future Cloudflare commands after parsing arguments.
// These identity overrides keep test credentials outside both real client namespaces.
type cloudflareRuntime struct {
	AuthorizeURL, TokenURL, RevokeURL string
	CallbackURL, APIBase, StateDir    string
	ClientID, Namespace               string
	SessionStore                      func(service string) (credstore.Store, error)
}

func cloudflareRuntimeForCLI() (cloudflareRuntime, error) {
	runtime := cloudflareRuntime{
		AuthorizeURL: os.Getenv("KEDGR_E2E_CLOUDFLARE_AUTHORIZE_URL"),
		TokenURL:     os.Getenv("KEDGR_E2E_CLOUDFLARE_TOKEN_URL"),
		RevokeURL:    os.Getenv("KEDGR_E2E_CLOUDFLARE_REVOKE_URL"),
		CallbackURL:  os.Getenv("KEDGR_E2E_CLOUDFLARE_CALLBACK_URL"),
		APIBase:      os.Getenv("KEDGR_E2E_CLOUDFLARE_API_BASE"),
		StateDir:     os.Getenv("KEDGR_E2E_CLOUDFLARE_STATE_DIR"),
		ClientID:     cloudflareTestClientID,
		Namespace:    cloudflareTestNamespace,
	}
	for _, endpoint := range []struct {
		raw, path string
		callback  bool
	}{
		{runtime.AuthorizeURL, "/oauth2/auth", false},
		{runtime.TokenURL, "/oauth2/token", false},
		{runtime.RevokeURL, "/oauth2/revoke", false},
		{runtime.APIBase, "/client/v4", false},
		{runtime.CallbackURL, "/oauth/callback", true},
	} {
		if !cloudflareHarnessURL(endpoint.raw, endpoint.path, endpoint.callback) {
			return cloudflareRuntime{}, errors.New("Cloudflare test runtime requires complete loopback endpoints")
		}
	}
	if runtime.StateDir == "" || !filepath.IsAbs(runtime.StateDir) || filepath.Dir(filepath.Clean(runtime.StateDir)) == filepath.Clean(runtime.StateDir) {
		return cloudflareRuntime{}, errors.New("Cloudflare test runtime requires an isolated state directory")
	}
	mode := os.Getenv("KEDGR_E2E_CLOUDFLARE_STORE")
	if mode != "files" && mode != "none" {
		return cloudflareRuntime{}, errors.New("Cloudflare test runtime requires an explicit test store mode")
	}
	runtime.SessionStore = func(service string) (credstore.Store, error) {
		if service != cloudflareTestNamespace {
			return nil, errors.New("Cloudflare test runtime requires its synthetic credential namespace")
		}
		if mode == "none" {
			return credstore.None(), nil
		}
		store, err := credtest.NewFiles(runtime.StateDir, service)
		if err != nil {
			return nil, err
		}
		return store, nil
	}
	return runtime, nil
}

// Literal loopback addresses avoid DNS, and callbacks alone may request an allocated port.
func cloudflareHarnessURL(raw, path string, callback bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.Path != path || u.RawPath != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 0 || port > 65535 || !callback && port == 0 {
		return false
	}
	if callback && (u.Scheme != "http" || u.Hostname() != "127.0.0.1") {
		return false
	}
	return true
}
