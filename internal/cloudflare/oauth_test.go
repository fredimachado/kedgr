package cloudflare_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

// Response changes run after the fake has enforced account filtering and authentication.
func authenticatedOAuthFake(t *testing.T, f *cftest.OAuthFake, config cftest.OAuthConfig, change func(*http.Request, map[string]any)) *cloudflare.Client {
	t.Helper()
	f.Configure(config)
	mux := http.NewServeMux()
	f.Register(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if change != nil && strings.HasPrefix(r.URL.Path, "/client/v4/") && rec.Code == 200 && json.Valid(rec.Body.Bytes()) {
			var body map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &body) != nil {
				t.Error("invalid fake response")
				return
			}
			change(r, body)
			w.WriteHeader(rec.Code)
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Error(err)
			}
			return
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		if _, err := w.Write(rec.Body.Bytes()); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)

	verifier := strings.Repeat("synthetic-verifier-", 4)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {config.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {config.RedirectURI},
		"scope":                 {strings.Join(config.Scopes, " ")},
		"state":                 {"synthetic-state"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	hc := *srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(srv.URL + "/oauth2/auth?" + q.Encode())
	if err != nil {
		t.Fatal("authorize failed")
	}
	resp.Body.Close()
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != 302 {
		t.Fatal("invalid authorization")
	}
	resp, err = hc.PostForm(srv.URL+"/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {config.ClientID},
		"redirect_uri":  {config.RedirectURI},
		"code":          {callback.Query().Get("code")},
		"code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal("exchange failed")
	}
	defer resp.Body.Close()
	var session struct {
		AccessToken string `json:"access_token"`
	}
	if json.NewDecoder(resp.Body).Decode(&session) != nil || session.AccessToken == "" {
		t.Fatal("invalid session")
	}
	return &cloudflare.Client{BaseURL: srv.URL + "/client/v4", Token: session.AccessToken, HTTP: &hc}
}
