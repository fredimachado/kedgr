package cfoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"kedgr/internal/credstore"
	"kedgr/internal/strictjson"
)

const (
	sessionVersion       = 1
	maxSessionBytes      = 2560
	maxMacOSCommandBytes = 4096
	defaultStoreTimeout  = 15 * time.Second
	maxRefreshMargin     = 5 * time.Minute

	StateSignedIn    = "signed_in"
	StateSignedOut   = "signed_out"
	StateExpired     = "expired"
	StateSessionOnly = "session_only"
	StateUnavailable = "unavailable"
	StateUnreadable  = "unreadable"

	LogoutLocalRemoved  = "removed"
	LogoutLocalNone     = "none"
	LogoutLocalDisabled = "disabled"
	LogoutLocalFailed   = "failed"

	LogoutRevokeNotRequested = "not_requested"
	LogoutRevokeRevoked      = "revoked"
	LogoutRevokeNoSession    = "no_session"
	LogoutRevokeNoToken      = "no_refresh_token"
	LogoutRevokeUnreadable   = "unreadable_session"
	LogoutRevokeLookupFailed = "lookup_failed"
	LogoutRevokeFailed       = "failed"
)

// LogoutOutcome reports the observed local removal and provider revocation outcomes separately.
type LogoutOutcome struct {
	Local      string
	Revocation string
}

var (
	ErrNotSignedIn    = errors.New("not signed in to Cloudflare")
	ErrCorruptSession = errors.New("saved Cloudflare session is unreadable or invalid")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrSessionTooLarge  = errors.New("Cloudflare session exceeds portable credential store size limit")
	ErrStoreUnavailable = errors.New("credential store is unavailable")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrPersistenceFailed = errors.New("Cloudflare renewed the session but could not save it to secure storage")
	ErrSessionChanged    = errors.New("a newer Cloudflare session was saved during sign-in")

	errManagerUninitialized = errors.New("session manager is not initialized")
)

// Fixed key for the one operator session under the client's dedicated credential service.
var sessionKey = credstore.Key{
	URL:         "https://dash.cloudflare.com",
	Project:     "cloudflare",
	Environment: "operator",
	Variable:    "oauth-session",
}

// Session is the versioned operator OAuth session persisted for one client identity.
type Session struct {
	Version  int
	ClientID string
	Grant    Grant
}

// String redacts OAuth credentials from fmt formatting.
func (Session) String() string { return "[redacted cloudflare oauth session]" }

// GoString redacts OAuth credentials from %#v formatting.
func (Session) GoString() string { return "cfoauth.Session{redacted}" }

// Format ensures no fmt verb can print raw Session tokens.
func (s Session) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		fmt.Fprint(f, s.GoString())
		return
	}
	fmt.Fprint(f, s.String())
}

// LogValue redacts OAuth credentials if passed to slog.
func (s Session) LogValue() slog.Value { return slog.StringValue(s.String()) }

// SessionInfo is the non-secret status projection of the operator's Cloudflare session.
type SessionInfo struct {
	State, Storage string
	Scopes         []string
	ExpiresAt      time.Time
	Persistent     bool
}

// Manager coordinates operator login, inspection, serialized refresh, and logout.
type Manager struct {
	client        *Client
	store         credstore.Store
	key           credstore.Key
	dir           string
	lockPath      string
	service       string
	storeTimeout  time.Duration
	revokeTimeout time.Duration
	now           func() time.Time
	beforeSave    func()

	mu           sync.Mutex
	hasLocal     bool
	localUnsaved bool
	localGrant   Grant
}

// ServiceName returns the dedicated OS credential service for a Cloudflare OAuth client kind ("dev" or "prod").
func ServiceName(kind, clientID string) string {
	return "kedgr-cloudflare-" + kind + "-" + clientID
}

// NewManager creates a session manager backed by store and a per-client lock file under dir.
func NewManager(client *Client, store credstore.Store, dir string) (*Manager, error) {
	if client == nil {
		return nil, errors.New("oauth client is required")
	}
	if store == nil {
		return nil, errors.New("credential store is required")
	}
	var lockPath string
	if !credstore.Disabled(store) {
		if strings.TrimSpace(dir) == "" {
			return nil, errors.New("session lock directory is required")
		}
		sum := sha256.Sum256([]byte(client.clientID))
		lockPath = filepath.Join(dir, fmt.Sprintf("session-%x.lock", sum))
	}
	nowFn := client.now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Manager{
		client:        client,
		store:         store,
		key:           sessionKey,
		dir:           dir,
		lockPath:      lockPath,
		service:       ServiceName("prod", client.clientID),
		storeTimeout:  defaultStoreTimeout,
		revokeTimeout: oauthHTTPTimeout,
		now:           nowFn,
	}, nil
}

// Login runs browser/headless OAuth without holding the session lock, then persists under the lock.
func (m *Manager) Login(ctx context.Context, in Authorization) (SessionInfo, error) {
	if m == nil || m.client == nil {
		return SessionInfo{}, errManagerUninitialized
	}

	var beforeRaw string
	var beforeChecked bool
	if !credstore.Disabled(m.store) {
		raw, err := credstore.Bounded(ctx, m.store, m.storeTimeout).Get(m.key)
		switch {
		case err == nil:
			beforeRaw = raw
			beforeChecked = true
		case errors.Is(err, credstore.ErrNotFound):
			beforeRaw = ""
			beforeChecked = true
		}
	}

	grant, err := m.client.Authorize(ctx, in)
	if err != nil {
		return SessionInfo{}, err
	}
	m.setLocal(grant, true)

	sessionOnly := SessionInfo{
		State:      StateSessionOnly,
		Storage:    "session only",
		Scopes:     slices.Clone(grant.Scopes),
		ExpiresAt:  grant.ExpiresAt.UTC(),
		Persistent: false,
	}
	if credstore.Disabled(m.store) {
		return sessionOnly, nil
	}

	candidate := Session{
		Version:  sessionVersion,
		ClientID: m.client.clientID,
		Grant:    grant,
	}
	payload, err := encodeSession(candidate, m.service)
	if err != nil {
		return sessionOnly, err
	}

	saveErr := m.runLockedStore(ctx, m.storeTimeout, func() error {
		curRaw, curErr := m.store.Get(m.key)
		switch {
		case curErr == nil:
			if _, decErr := decodeSession(curRaw, m.client.clientID); decErr != nil {
				return ErrCorruptSession
			}
			if beforeChecked && curRaw != beforeRaw {
				return ErrSessionChanged
			}
		case errors.Is(curErr, credstore.ErrNotFound):
			if beforeChecked && beforeRaw != "" {
				return ErrSessionChanged
			}
		default:
			return fmt.Errorf("%w: %w", ErrStoreUnavailable, curErr)
		}
		return m.writeVerifiedPayload(payload)
	})
	if saveErr != nil {
		if errors.Is(saveErr, ErrCorruptSession) || errors.Is(saveErr, ErrSessionChanged) {
			return sessionOnly, saveErr
		}
		if errors.Is(saveErr, credstore.ErrUnavailable) || errors.Is(saveErr, ErrStoreUnavailable) {
			return sessionOnly, fmt.Errorf("%w: %w", ErrStoreUnavailable, saveErr)
		}
		return sessionOnly, saveErr
	}

	m.setLocal(grant, false)
	return SessionInfo{
		State:      StateSignedIn,
		Storage:    m.store.Name(),
		Scopes:     slices.Clone(grant.Scopes),
		ExpiresAt:  grant.ExpiresAt.UTC(),
		Persistent: true,
	}, nil
}

// Inspect returns the current session status without refreshing tokens.
func (m *Manager) Inspect(ctx context.Context) (SessionInfo, error) {
	if m == nil || m.client == nil {
		return SessionInfo{}, errManagerUninitialized
	}
	if credstore.Disabled(m.store) {
		if local, ok := m.getLocal(); ok {
			return SessionInfo{
				State:      StateSessionOnly,
				Storage:    "session only",
				Scopes:     slices.Clone(local.Scopes),
				ExpiresAt:  local.ExpiresAt.UTC(),
				Persistent: false,
			}, nil
		}
		return SessionInfo{
			State:      StateSignedOut,
			Storage:    "disabled",
			Persistent: false,
		}, nil
	}

	raw, err := credstore.Bounded(ctx, m.store, m.storeTimeout).Get(m.key)
	if errors.Is(err, credstore.ErrNotFound) {
		if local, ok := m.getLocal(); ok {
			return SessionInfo{
				State:      StateSessionOnly,
				Storage:    "session only",
				Scopes:     slices.Clone(local.Scopes),
				ExpiresAt:  local.ExpiresAt.UTC(),
				Persistent: false,
			}, nil
		}
		return SessionInfo{
			State:      StateSignedOut,
			Storage:    m.store.Name(),
			Persistent: false,
		}, nil
	}
	if err != nil {
		return SessionInfo{
			State:      StateUnavailable,
			Storage:    m.store.Name(),
			Persistent: false,
		}, fmt.Errorf("%w: %w", ErrStoreUnavailable, err)
	}

	sess, err := decodeSession(raw, m.client.clientID)
	if err != nil {
		return SessionInfo{
			State:      StateUnreadable,
			Storage:    m.store.Name(),
			Persistent: false,
		}, err
	}

	state := StateSignedIn
	if !m.now().Before(sess.Grant.ExpiresAt) && sess.Grant.RefreshToken == "" {
		state = StateExpired
	}
	return SessionInfo{
		State:      state,
		Storage:    m.store.Name(),
		Scopes:     slices.Clone(sess.Grant.Scopes),
		ExpiresAt:  sess.Grant.ExpiresAt.UTC(),
		Persistent: true,
	}, nil
}

// Access returns a fresh grant, serializing refresh and verified replacement under the session lock.
func (m *Manager) Access(ctx context.Context) (Grant, error) {
	if m == nil || m.client == nil {
		return Grant{}, errManagerUninitialized
	}
	if credstore.Disabled(m.store) || m.hasUnsavedLocal() {
		return m.accessLocal(ctx)
	}

	unlock, err := lockSession(ctx, m.lockPath)
	if err != nil {
		return Grant{}, err
	}

	type accessOutcome struct {
		grant Grant
		err   error
	}
	// Ownership of unlock belongs to this worker goroutine until any store read or write+readback finishes.
	var (
		phaseMu       sync.Mutex
		readCompleted bool
		abandoned     bool
	)
	readDone := make(chan struct{})
	savePhase := make(chan Grant, 1)
	done := make(chan accessOutcome, 1)

	go func() {
		defer func() {
			if uErr := unlock(); uErr != nil {
				return
			}
		}()

		raw, getErr := m.store.Get(m.key)
		phaseMu.Lock()
		if abandoned {
			phaseMu.Unlock()
			return
		}
		readCompleted = true
		close(readDone)
		phaseMu.Unlock()

		if errors.Is(getErr, credstore.ErrNotFound) {
			if local, ok := m.getLocal(); ok && isGrantFresh(local, m.now()) {
				done <- accessOutcome{grant: local}
				return
			}
			done <- accessOutcome{err: ErrNotSignedIn}
			return
		}
		if getErr != nil {
			if local, ok := m.getLocal(); ok && isGrantFresh(local, m.now()) {
				done <- accessOutcome{grant: local}
				return
			}
			done <- accessOutcome{err: fmt.Errorf("%w: %w", ErrStoreUnavailable, getErr)}
			return
		}

		sess, decErr := decodeSession(raw, m.client.clientID)
		if decErr != nil {
			done <- accessOutcome{err: decErr}
			return
		}
		if isGrantFresh(sess.Grant, m.now()) {
			m.setLocal(sess.Grant, false)
			done <- accessOutcome{grant: sess.Grant}
			return
		}
		if sess.Grant.RefreshToken == "" {
			done <- accessOutcome{err: ErrInvalidGrant}
			return
		}

		renewed, refErr := m.client.Refresh(ctx, sess.Grant.RefreshToken)
		if refErr != nil {
			done <- accessOutcome{err: classifyRefreshFailure(refErr)}
			return
		}
		if renewed.RefreshToken == "" {
			renewed.RefreshToken = sess.Grant.RefreshToken
		}
		if len(renewed.Scopes) == 0 {
			renewed.Scopes = slices.Clone(sess.Grant.Scopes)
		}
		if missing := MissingScopes(renewed.Scopes, requiredScopes); len(missing) > 0 {
			done <- accessOutcome{err: fmt.Errorf("%w: %s", ErrMissingRequiredScope, strings.Join(missing, ", "))}
			return
		}

		m.setLocal(renewed, true)
		if m.beforeSave != nil {
			m.beforeSave()
		}

		payload, encErr := encodeSession(Session{
			Version:  sessionVersion,
			ClientID: m.client.clientID,
			Grant:    renewed,
		}, m.service)
		if encErr != nil {
			done <- accessOutcome{grant: renewed, err: fmt.Errorf("%w: %w", ErrPersistenceFailed, encErr)}
			return
		}

		savePhase <- renewed
		if writeErr := m.writeVerifiedPayload(payload); writeErr != nil {
			done <- accessOutcome{grant: renewed, err: fmt.Errorf("%w: %w", ErrPersistenceFailed, writeErr)}
			return
		}
		m.setLocal(renewed, false)
		done <- accessOutcome{grant: renewed}
	}()

	// Phase 1: bound the initial credential-store read; an abandoned read keeps the lock until Get finishes and never refreshes.
	readTimer := time.NewTimer(m.storeTimeout)
	select {
	case <-readDone:
		readTimer.Stop()
	case <-ctx.Done():
		readTimer.Stop()
		phaseMu.Lock()
		if !readCompleted {
			abandoned = true
			phaseMu.Unlock()
			return Grant{}, fmt.Errorf("%w: %w", ErrStoreUnavailable, credstore.ErrGivenUp)
		}
		phaseMu.Unlock()
	case <-readTimer.C:
		phaseMu.Lock()
		if !readCompleted {
			abandoned = true
			phaseMu.Unlock()
			return Grant{}, fmt.Errorf("%w: %w", ErrStoreUnavailable, credstore.ErrGivenUp)
		}
		phaseMu.Unlock()
	}

	// Phase 2: await freshness check or provider refresh (bounded by ctx and the HTTP client timeout).
	var renewedInSave Grant
	select {
	case out := <-done:
		return out.grant, out.err
	case g := <-savePhase:
		renewedInSave = g
	}

	// Phase 3: bound the store write and readback while keeping lock ownership in the worker.
	saveTimer := time.NewTimer(m.storeTimeout)
	defer saveTimer.Stop()
	select {
	case out := <-done:
		return out.grant, out.err
	case <-ctx.Done():
		return renewedInSave, fmt.Errorf("%w: %w", ErrPersistenceFailed, credstore.ErrGivenUp)
	case <-saveTimer.C:
		return renewedInSave, fmt.Errorf("%w: %w", ErrPersistenceFailed, credstore.ErrGivenUp)
	}
}

func (m *Manager) accessLocal(ctx context.Context) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasLocal {
		return Grant{}, ErrNotSignedIn
	}
	if isGrantFresh(m.localGrant, m.now()) {
		return m.localGrant, nil
	}
	if m.localGrant.RefreshToken == "" {
		return Grant{}, ErrInvalidGrant
	}
	renewed, err := m.client.Refresh(ctx, m.localGrant.RefreshToken)
	if err != nil {
		return Grant{}, classifyRefreshFailure(err)
	}
	if renewed.RefreshToken == "" {
		renewed.RefreshToken = m.localGrant.RefreshToken
	}
	if len(renewed.Scopes) == 0 {
		renewed.Scopes = slices.Clone(m.localGrant.Scopes)
	}
	if missing := MissingScopes(renewed.Scopes, requiredScopes); len(missing) > 0 {
		return Grant{}, fmt.Errorf("%w: %s", ErrMissingRequiredScope, strings.Join(missing, ", "))
	}
	m.localGrant = renewed
	return renewed, nil
}

// Logout removes the local session. When revoke is true, it reads the refresh token with a
// bounded read, revokes it at the provider under its own timeout, and then removes the local
// entry under a bounded session lock regardless of the revocation outcome.
func (m *Manager) Logout(ctx context.Context, revoke bool) (LogoutOutcome, error) {
	if m == nil || m.client == nil {
		return LogoutOutcome{}, errManagerUninitialized
	}

	local, hadLocal := m.clearLocal()
	if credstore.Disabled(m.store) {
		out := LogoutOutcome{
			Local:      LogoutLocalDisabled,
			Revocation: LogoutRevokeNotRequested,
		}
		if !revoke {
			return out, nil
		}
		if !hadLocal {
			out.Revocation = LogoutRevokeNoSession
			return out, nil
		}
		if local.RefreshToken == "" {
			out.Revocation = LogoutRevokeNoToken
			return out, nil
		}
		revokeCtx, cancel := context.WithTimeout(ctx, m.revokeTimeout)
		defer cancel()
		if err := m.client.Revoke(revokeCtx, local.RefreshToken); err != nil {
			out.Revocation = LogoutRevokeFailed
			return out, fmt.Errorf("%w: %w", ErrRevocationFailed, err)
		}
		out.Revocation = LogoutRevokeRevoked
		return out, nil
	}

	out := LogoutOutcome{Revocation: LogoutRevokeNotRequested}
	var revokeErr, deleteErr error

	// Phase 1: when revocation is requested, perform a bounded read without acquiring the session
	// lock so a blocked credential lookup never prevents local deletion.
	var refreshToken string
	if revoke {
		raw, getErr := credstore.Bounded(ctx, m.store, m.storeTimeout).Get(m.key)
		switch {
		case getErr == nil:
			sess, decErr := decodeSession(raw, m.client.clientID)
			if decErr != nil {
				out.Revocation = LogoutRevokeUnreadable
				revokeErr = fmt.Errorf("%w: %w", ErrRevocationFailed, decErr)
			} else if sess.Grant.RefreshToken == "" {
				out.Revocation = LogoutRevokeNoToken
			} else {
				refreshToken = sess.Grant.RefreshToken
			}
		case errors.Is(getErr, credstore.ErrNotFound):
			if hadLocal && local.RefreshToken != "" {
				refreshToken = local.RefreshToken
			} else {
				out.Revocation = LogoutRevokeNoSession
			}
		default:
			out.Revocation = LogoutRevokeLookupFailed
			revokeErr = fmt.Errorf("%w: %w", ErrRevocationFailed, fmt.Errorf("%w: %w", ErrStoreUnavailable, getErr))
		}
	}

	// Phase 2: revoke at the provider outside the lock under its own timeout.
	if revoke && refreshToken != "" {
		revokeCtx, cancel := context.WithTimeout(ctx, m.revokeTimeout)
		err := m.client.Revoke(revokeCtx, refreshToken)
		cancel()
		if err != nil {
			out.Revocation = LogoutRevokeFailed
			revokeErr = fmt.Errorf("%w: %w", ErrRevocationFailed, err)
		} else {
			out.Revocation = LogoutRevokeRevoked
		}
	}

	// Phase 3: always attempt local removal under a bounded session lock. The worker returns a
	// private result over a channel so only the caller assembles LogoutOutcome and errors.
	type deleteResult struct {
		local string
		err   error
	}
	delRes, delLockErr := runLockedStoreValue(ctx, m.lockPath, m.storeTimeout, func() (deleteResult, error) {
		removed, delErr := m.store.Delete(m.key)
		if delErr != nil {
			return deleteResult{
				local: LogoutLocalFailed,
				err:   fmt.Errorf("%w: %w", ErrStoreUnavailable, delErr),
			}, nil
		}
		if _, verifyErr := m.store.Get(m.key); !errors.Is(verifyErr, credstore.ErrNotFound) {
			return deleteResult{
				local: LogoutLocalFailed,
				err:   fmt.Errorf("%w: delete verification failed", ErrStoreUnavailable),
			}, nil
		}
		if removed {
			return deleteResult{local: LogoutLocalRemoved}, nil
		}
		return deleteResult{local: LogoutLocalNone}, nil
	})
	if delLockErr != nil {
		out.Local = LogoutLocalFailed
		deleteErr = fmt.Errorf("%w: %w", ErrStoreUnavailable, delLockErr)
	} else {
		out.Local = delRes.local
		deleteErr = delRes.err
	}

	return out, errors.Join(revokeErr, deleteErr)
}

func (m *Manager) saveSessionLocked(ctx context.Context, s Session) error {
	payload, err := encodeSession(s, m.service)
	if err != nil {
		return err
	}
	return m.runLockedStore(ctx, m.storeTimeout, func() error {
		return m.writeVerifiedPayload(payload)
	})
}

func (m *Manager) writeVerifiedPayload(payload string) error {
	if err := m.store.Set(m.key, payload); err != nil {
		return fmt.Errorf("%w: %w", ErrStoreUnavailable, err)
	}
	got, err := m.store.Get(m.key)
	if err != nil || got != payload {
		return fmt.Errorf("%w: save verification failed", ErrStoreUnavailable)
	}
	return nil
}

// runLockedStore acquires the file lock within wait and transfers unlock ownership to the worker
// goroutine so a caller timeout or cancellation never releases the lock before the store operation finishes.
func (m *Manager) runLockedStore(ctx context.Context, wait time.Duration, fn func() error) error {
	_, err := runLockedStoreValue(ctx, m.lockPath, wait, func() (struct{}, error) {
		return struct{}{}, fn()
	})
	return err
}

// runLockedStoreValue bounds both lock acquisition and fn execution to wait and transfers unlock
// ownership to the worker goroutine. The worker returns a private value through a channel so
// caller and worker never share mutable outcome state across a timeout.
func runLockedStoreValue[T any](ctx context.Context, lockPath string, wait time.Duration, fn func() (T, error)) (T, error) {
	var zero T
	lockCtx := ctx
	var cancel context.CancelFunc
	if wait > 0 {
		lockCtx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	unlock, err := lockSession(lockCtx, lockPath)
	if err != nil {
		if wait > 0 && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return zero, credstore.ErrGivenUp
		}
		return zero, err
	}
	type result struct {
		val T
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer func() {
			if uErr := unlock(); uErr != nil {
				return
			}
		}()
		v, fnErr := fn()
		done <- result{val: v, err: fnErr}
	}()
	select {
	case r := <-done:
		return r.val, r.err
	case <-lockCtx.Done():
		return zero, credstore.ErrGivenUp
	}
}

func (m *Manager) setLocal(g Grant, unsaved bool) {
	m.mu.Lock()
	m.localGrant = g
	m.localGrant.Scopes = slices.Clone(g.Scopes)
	m.hasLocal = true
	m.localUnsaved = unsaved
	m.mu.Unlock()
}

func (m *Manager) hasUnsavedLocal() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hasLocal && m.localUnsaved
}

func (m *Manager) getLocal() (Grant, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasLocal {
		return Grant{}, false
	}
	g := m.localGrant
	g.Scopes = slices.Clone(g.Scopes)
	return g, true
}

func (m *Manager) clearLocal() (Grant, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.localGrant, m.hasLocal
	m.localGrant = Grant{}
	m.hasLocal = false
	m.localUnsaved = false
	return g, ok
}

func isGrantFresh(g Grant, now time.Time) bool {
	if g.AccessToken == "" || g.ExpiresAt.IsZero() {
		return false
	}
	margin := maxRefreshMargin
	if lifetime := g.ExpiresAt.Sub(g.IssuedAt); lifetime > 0 {
		if tenth := lifetime / 10; tenth < margin {
			margin = tenth
		}
	}
	return now.Add(margin).Before(g.ExpiresAt)
}

func classifyRefreshFailure(err error) error {
	switch {
	case errors.Is(err, ErrInvalidGrant):
		return ErrInvalidGrant
	case errors.Is(err, ErrAuthorizationFailed):
		return ErrAuthorizationFailed
	case errors.Is(err, ErrInvalidResponse), errors.Is(err, ErrUnexpectedRedirect):
		return err
	case errors.Is(err, ErrProviderUnavailable), errors.Is(err, ErrTransport), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return fmt.Errorf("%w: %w", ErrProviderUnavailable, err)
	default:
		return err
	}
}

type wireSession struct {
	V int      `json:"v"`
	C string   `json:"c"`
	A string   `json:"a"`
	R string   `json:"r,omitempty"`
	S []string `json:"s"`
	I int64    `json:"i"`
	E int64    `json:"e"`
}

func encodeSession(s Session, service string) (string, error) {
	if s.Version != sessionVersion || !validClientID(s.ClientID) || !validSecretToken(s.Grant.AccessToken) {
		return "", ErrCorruptSession
	}
	if s.Grant.RefreshToken != "" && !validSecretToken(s.Grant.RefreshToken) {
		return "", ErrCorruptSession
	}
	if len(s.Grant.Scopes) == 0 || len(MissingScopes(s.Grant.Scopes, requiredScopes)) > 0 {
		return "", ErrCorruptSession
	}
	issued := s.Grant.IssuedAt.UTC().Unix()
	expires := s.Grant.ExpiresAt.UTC().Unix()
	if issued <= 0 || expires <= issued || expires-issued > maxExpiresIn {
		return "", ErrCorruptSession
	}
	wire := wireSession{
		V: s.Version,
		C: s.ClientID,
		A: s.Grant.AccessToken,
		R: s.Grant.RefreshToken,
		S: slices.Clone(s.Grant.Scopes),
		I: issued,
		E: expires,
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return "", ErrCorruptSession
	}
	payload := string(b)
	if len(payload) > maxSessionBytes || macOSKeychainCommandLen(service, sessionKey.Account(), payload) > maxMacOSCommandBytes {
		return "", ErrSessionTooLarge
	}
	return payload, nil
}

func decodeSession(raw, wantClientID string) (Session, error) {
	if len(raw) == 0 || len(raw) > maxSessionBytes || !utf8.ValidString(raw) {
		return Session{}, ErrCorruptSession
	}
	var wire wireSession
	if strictjson.Unmarshal([]byte(raw), &wire) != nil {
		return Session{}, ErrCorruptSession
	}
	if wire.V != sessionVersion || wire.C != wantClientID || !validSecretToken(wire.A) {
		return Session{}, ErrCorruptSession
	}
	if wire.R != "" && !validSecretToken(wire.R) {
		return Session{}, ErrCorruptSession
	}
	if len(wire.S) == 0 {
		return Session{}, ErrCorruptSession
	}
	seen := make([]string, 0, len(wire.S))
	for _, scope := range wire.S {
		if !validScopeToken(scope) || scope == forbiddenZoneAccessScope || slices.Contains(seen, scope) {
			return Session{}, ErrCorruptSession
		}
		seen = append(seen, scope)
	}
	if len(MissingScopes(seen, requiredScopes)) > 0 {
		return Session{}, ErrCorruptSession
	}
	if wire.I <= 0 || wire.E <= wire.I || wire.E-wire.I > maxExpiresIn {
		return Session{}, ErrCorruptSession
	}
	return Session{
		Version:  wire.V,
		ClientID: wire.C,
		Grant: Grant{
			AccessToken:  wire.A,
			RefreshToken: wire.R,
			Scopes:       seen,
			IssuedAt:     time.Unix(wire.I, 0).UTC(),
			ExpiresAt:    time.Unix(wire.E, 0).UTC(),
		},
	}, nil
}

// macOSKeychainCommandLen mirrors go-keyring v0.2.8 keyring_darwin.go's /usr/bin/security -i line length.
func macOSKeychainCommandLen(service, account, payload string) int {
	const prefix = "go-keyring-base64:"
	encoded := prefix + base64.StdEncoding.EncodeToString([]byte(payload))
	return len("add-generic-password -U -s ") + shellQuoteLen(service) +
		len(" -a ") + shellQuoteLen(account) +
		len(" -w ") + shellQuoteLen(encoded) + 1
}

func shellQuoteLen(s string) int {
	if s == "" {
		return 2
	}
	safe := true
	quotes := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			quotes++
		}
		if !isShellSafeByte(ch) {
			safe = false
		}
	}
	if safe {
		return len(s)
	}
	return len(s) + 2 + quotes*3
}

func isShellSafeByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '@' || ch == '%' || ch == '+' || ch == '=' || ch == ':' || ch == ',' || ch == '.' || ch == '/' || ch == '-' || ch == '_'
}
