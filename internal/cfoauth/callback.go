package cfoauth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	callbackShutdownTimeout = 2 * time.Second
	maxCallbackCodeLen      = 4096
)

const (
	pageAuthorized = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Kedgr — Cloudflare authorization received</title></head>
<body><h1>Cloudflare authorization received</h1><p>You can close this window and return to Kedgr.</p></body>
</html>
`
	pageNotCompleted = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Kedgr — Cloudflare authorization did not complete</title></head>
<body><h1>Cloudflare authorization did not complete</h1><p>You can close this window and return to Kedgr.</p></body>
</html>
`
	pageInvalid = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Kedgr — Invalid callback</title></head>
<body><h1>Invalid callback request</h1><p>Return to Kedgr and open the login link again.</p></body>
</html>
`
	pageCompleted = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Kedgr — Login link inactive</title></head>
<body><h1>This login link is no longer active</h1><p>You can close this window and return to Kedgr.</p></body>
</html>
`
)

// RFC 6749 §4.1.2.1 authorization response error codes.
var recognizedAuthErrors = []string{
	"access_denied",
	"invalid_request",
	"unauthorized_client",
	"unsupported_response_type",
	"invalid_scope",
	"server_error",
	"temporarily_unavailable",
}

type callbackResult struct {
	code    string
	errCode string
}

type callbackServer struct {
	ln        net.Listener
	boundAddr string
	startPath string
	server    *http.Server
	resultCh  chan callbackResult
	serveDone chan struct{}
	serveErr  chan error
	finished  atomic.Bool
	once      sync.Once
	shutOnce  sync.Once
}

func newCallbackServer(ln net.Listener, boundAddr, callbackPath, startNonce, authURL, state string) *callbackServer {
	cs := &callbackServer{
		ln:        ln,
		boundAddr: boundAddr,
		startPath: "/oauth/start/" + startNonce,
		resultCh:  make(chan callbackResult, 1),
		serveDone: make(chan struct{}),
		serveErr:  make(chan error, 1),
	}

	mux := http.NewServeMux()
	mux.HandleFunc(cs.startPath, func(w http.ResponseWriter, r *http.Request) {
		cs.handleStart(w, r, authURL)
	})
	mux.HandleFunc(callbackPath, func(w http.ResponseWriter, r *http.Request) {
		cs.handleCallback(w, r, callbackPath, state)
	})

	// Exact host and path validation runs before ServeMux to prevent implicit redirects.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSecurityHeaders(w)
		if r.Host != cs.boundAddr {
			writeStaticPage(w, http.StatusBadRequest, pageInvalid)
			return
		}
		if r.URL.RawPath != "" || (r.URL.Path != cs.startPath && r.URL.Path != callbackPath) {
			writeStaticPage(w, http.StatusNotFound, pageInvalid)
			return
		}
		mux.ServeHTTP(w, r)
	})

	cs.server = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	go func() {
		defer close(cs.serveDone)
		if err := cs.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cs.serveErr <- err
		}
	}()
	return cs
}

func (cs *callbackServer) startURL() string {
	return "http://" + cs.boundAddr + cs.startPath
}

func (cs *callbackServer) wait(ctx context.Context) (callbackResult, error) {
	select {
	case res := <-cs.resultCh:
		return res, nil
	case <-ctx.Done():
		return callbackResult{}, ctx.Err()
	case <-cs.serveErr:
		return callbackResult{}, ErrTransport
	}
}

func (cs *callbackServer) shutdown() {
	cs.shutOnce.Do(func() {
		cs.finished.Store(true)
		shutCtx, cancel := context.WithTimeout(context.Background(), callbackShutdownTimeout)
		defer cancel()
		if err := cs.server.Shutdown(shutCtx); err != nil {
			closeQuiet(cs.server)
		}
		<-cs.serveDone
	})
}

func (cs *callbackServer) handleStart(w http.ResponseWriter, r *http.Request, authURL string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeStaticPage(w, http.StatusMethodNotAllowed, pageInvalid)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeStaticPage(w, http.StatusBadRequest, pageInvalid)
		return
	}
	if cs.finished.Load() {
		writeStaticPage(w, http.StatusGone, pageCompleted)
		return
	}
	w.Header().Set("Location", authURL)
	w.WriteHeader(http.StatusFound)
}

func (cs *callbackServer) handleCallback(w http.ResponseWriter, r *http.Request, callbackPath, state string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeStaticPage(w, http.StatusMethodNotAllowed, pageInvalid)
		return
	}
	if r.URL.Path != callbackPath || r.URL.RawPath != "" {
		writeStaticPage(w, http.StatusNotFound, pageInvalid)
		return
	}
	res, ok := parseCallbackQuery(r.URL.RawQuery, state)
	if !ok {
		writeStaticPage(w, http.StatusBadRequest, pageInvalid)
		return
	}
	accepted := false
	cs.once.Do(func() {
		accepted = true
		cs.finished.Store(true)
		cs.resultCh <- res
	})
	if !accepted {
		writeStaticPage(w, http.StatusConflict, pageCompleted)
		return
	}
	if res.errCode != "" {
		writeStaticPage(w, http.StatusOK, pageNotCompleted)
		return
	}
	writeStaticPage(w, http.StatusOK, pageAuthorized)
}

func parseCallbackQuery(rawQuery, expectedState string) (callbackResult, bool) {
	if rawQuery == "" {
		return callbackResult{}, false
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return callbackResult{}, false
	}
	for _, values := range q {
		if len(values) != 1 {
			return callbackResult{}, false
		}
	}
	states := q["state"]
	if len(states) != 1 || states[0] == "" || subtle.ConstantTimeCompare([]byte(states[0]), []byte(expectedState)) != 1 {
		return callbackResult{}, false
	}
	codes, hasCode := q["code"]
	errs, hasError := q["error"]
	if hasCode == hasError {
		return callbackResult{}, false
	}
	if hasCode {
		if q.Has("error_description") || q.Has("error_uri") {
			return callbackResult{}, false
		}
		code := codes[0]
		if !validCallbackCode(code) {
			return callbackResult{}, false
		}
		return callbackResult{code: code}, true
	}
	errCode := errs[0]
	if !slices.Contains(recognizedAuthErrors, errCode) {
		return callbackResult{}, false
	}
	return callbackResult{errCode: errCode}, true
}

func validCallbackCode(code string) bool {
	if code == "" || len(code) > maxCallbackCodeLen {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] <= 0x20 || code[i] >= 0x7f {
			return false
		}
	}
	return true
}

func writeSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

func writeStaticPage(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprint(w, body)
}
