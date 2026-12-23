package agentclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"kedgr/internal/credstore"
	"kedgr/internal/scope"
)

type TokenSource string

const (
	TokenFromEnv   TokenSource = "env"
	TokenFromStore TokenSource = "store"
)

// TokenStore is the process credential store. Its default never accesses the OS store.
var TokenStore credstore.Store = credstore.None()

// StoreWait bounds each credential store call.
var StoreWait = 30 * time.Second

// Tokens returns the credential store with bounded calls.
func Tokens(ctx context.Context) credstore.Store {
	return credstore.Bounded(ctx, TokenStore, StoreWait)
}

// StoreKey identifies the token for one configuration entry.
func StoreKey(project, env string, e Environment) credstore.Key {
	return credstore.Key{URL: e.URL, Project: project, Environment: env, Variable: e.TokenEnv}
}

// StoreUsable reports whether an entry can address an unambiguous store key.
func StoreUsable(project, env string, e Environment) bool {
	if !scope.ValidProject(project) || !scope.ValidEnvironment(env) || !ValidTokenEnv(e.TokenEnv) {
		return false
	}
	_, err := ParseAgentURL(e.URL)
	return err == nil
}

// MissingTokenError indicates that an entry has no available credential.
type MissingTokenError struct{ message string }

func (e *MissingTokenError) Error() string { return e.message }

// tokenFault reports why a token cannot go in an Authorization header. Go's
// transport refuses CR, LF and other ASCII control bytes before dialing.
func tokenFault(token string) string {
	for i := 0; i < len(token); i++ {
		switch b := token[i]; {
		case b == '\r' || b == '\n':
			return "holds a line break"
		case b < 0x20 || b == 0x7f:
			return "holds a control character"
		}
	}
	return ""
}

// FindToken reads the variable first, then the store when provided.
func FindToken(getenv func(string) string, store credstore.Store, project, env string, e Environment) (string, TokenSource, error) {
	if token := getenv(e.TokenEnv); token != "" {
		if fault := tokenFault(token); fault != "" {
			return "", "", fmt.Errorf("%s %s: remove it", e.TokenEnv, fault)
		}
		return token, TokenFromEnv, nil
	}
	prefix := fmt.Sprintf("no token for %s/%s: its token variable is empty", project, env)
	if store == nil || !StoreUsable(project, env, e) {
		return "", "", &MissingTokenError{prefix + " (kedgr context list names it)"}
	}
	token, err := store.Get(StoreKey(project, env, e))
	if err == nil {
		if fault := tokenFault(token); fault != "" {
			return "", "", fmt.Errorf("the token saved for %s/%s %s: save it again with kedgr setup --new-token", project, env, fault)
		}
		return token, TokenFromStore, nil
	}
	if errors.Is(err, credstore.ErrNotFound) {
		return "", "", &MissingTokenError{fmt.Sprintf("%s and the %s has none saved for it; run kedgr setup --new-token, or set the variable (kedgr context list names it)", prefix, store.Name())}
	}
	// ErrGivenUp wraps ErrUnavailable, so it must be named before the absent-store message.
	if errors.Is(err, credstore.ErrGivenUp) {
		return "", "", &MissingTokenError{fmt.Sprintf("%s and the %s did not answer; it may be locked: unlock it, or set the variable (kedgr context list names it)", prefix, store.Name())}
	}
	return "", "", &MissingTokenError{prefix + " and this machine has no credential store; set the variable (kedgr context list names it)"}
}
