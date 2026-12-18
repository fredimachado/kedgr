package main

import (
	"net/http"

	"kedgr/internal/cloudflare/cftest"
)

func registerOAuth(mux *http.ServeMux, legacy *cftest.Fake) {
	oauth := cftest.NewOAuthFake()
	oauth.Attach(legacy)
	oauth.RegisterControls(mux)
}
