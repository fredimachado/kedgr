package setup

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/credstore"
)

// DefaultTokenEnv is the variable that holds the token of env unless the CLI configuration names another.
func DefaultTokenEnv(project, env string) string {
	return "KEDGR_" + strings.ToUpper(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, project+"_"+env)) + "_TOKEN"
}

// agentURL is the address of the agent as the CLI configuration holds it.
func agentURL(listen string) string { return "http://" + listen }

// cliConfigStep adds the environment to the CLI configuration, under its project: the agent's address and the variable that
// holds its token. The file is the one --config names, or else the one the CLI finds without it (KEDGR_CONFIG, then the default
// file). The file never holds a token, and the other environments and projects are kept as they are.
func cliConfigStep(ctx context.Context, s *Session) (string, string, error) {
	project, env := s.Opts.Project, s.Opts.Env
	s.credentialRead = false
	url := s.AgentURL()
	tokenEnv := DefaultTokenEnv(project, env)
	path, err := agentclient.ConfigPath(s.Opts.CLIConfig, s.Opts.CLIConfigGiven)
	if err != nil {
		// No location is known, so the entry is for the person to add by hand.
		s.TokenEnv = tokenEnv
		return StatusSkipped, fmt.Sprintf(`add {"url": %q, "token_env": %q} as projects.%s.environments.%s of the CLI configuration: there is no default location, so give --config or set KEDGR_CONFIG`, url, tokenEnv, project, env), nil
	}
	c, err := ReadCLIConfig(path)
	if err != nil {
		return "", "", err
	}

	have := c.Projects[project].Environments[env]
	if have.TokenEnv != "" {
		tokenEnv = have.TokenEnv
	}
	s.TokenEnv = tokenEnv
	want := agentclient.Environment{URL: url, TokenEnv: tokenEnv, Host: have.Host}
	changed, err := c.Put(project, env, want)
	if err != nil {
		return "", "", err
	}
	if !changed {
		s.cliEntry = want
		s.cliConfigKnown = true
		return StatusOK, fmt.Sprintf("%s has %s at %s (token in $%s)", filepath.Base(path), env, url, tokenEnv), nil
	}
	if s.DryRun {
		s.cliEntry = want
		s.cliConfigKnown = true
		return StatusWouldChange, fmt.Sprintf("would write %s to %s", env, filepath.Base(path)), nil
	}
	var carry tokenCarry
	if have.URL != "" && s.Opts.Tokens != nil && !credstore.Disabled(s.Opts.Tokens) &&
		agentclient.StoreUsable(project, env, have) && agentclient.StoreUsable(project, env, want) &&
		agentclient.StoreKey(project, env, have).Account() != agentclient.StoreKey(project, env, want).Account() {
		carry, err = s.carryStoredToken(have, want, s.Opts.getenv(tokenEnv) != "")
		if err != nil {
			return "", "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", "", fmt.Errorf("creating the CLI configuration directory: %w", err)
	}
	if err := agentclient.WriteConfig(path, c); err != nil {
		return "", "", fmt.Errorf("writing the CLI configuration: %w", err)
	}
	s.cliEntry = want
	s.cliConfigKnown = true
	if carry.remove != nil {
		if err := carry.remove(); err != nil {
			carry.note = "; the token stored for the old address could not be removed"
		}
	}
	return StatusChanged, fmt.Sprintf("wrote %s at %s to %s (token in $%s)", env, url, filepath.Base(path), tokenEnv) + carry.note, nil
}

// tokenCarry is what moving a stored admin token to the key of a new URL came to.
type tokenCarry struct {
	note   string       // fixed text appended to the step detail; "" when there is nothing to say
	remove func() error // removes the old URL's credential once the configuration names the new one; nil when nothing is to remove
}

// carryStoredToken files the entry's stored admin token under the key of its new URL. variableSet says whether the
// entry's token variable holds a token, which the CLI reads before the store. An error means the configuration must
// not be written.
func (s *Session) carryStoredToken(old, next agentclient.Environment, variableSet bool) (tokenCarry, error) {
	store := s.Opts.Tokens
	project, env := s.Opts.Project, s.Opts.Env
	oldKey := agentclient.StoreKey(project, env, old)
	newKey := agentclient.StoreKey(project, env, next)
	storeName := store.Name()

	oldToken, err := store.Get(oldKey)
	if errors.Is(err, credstore.ErrNotFound) {
		return tokenCarry{}, nil
	}
	if err != nil {
		return tokenCarry{
			note: fmt.Sprintf("; the %s could not be read, so a token saved there for the agent's old address was not moved", storeName),
		}, nil
	}
	if s.Token != "" || s.newToken != nil {
		return tokenCarry{
			note: "; a new token was made, so the token saved on this machine for the old address was left there",
		}, nil
	}
	if !s.targetRecognisesAdminToken(oldToken) {
		return tokenCarry{
			note: "; a token saved on this machine for the old address is not this agent's, so it was left there",
		}, nil
	}

	var removeOld func() error
	if !strings.EqualFold(oldKey.Account(), newKey.Account()) {
		// Windows Credential Manager matches target names without regard to case; deleting the old
		// account would remove the sole credential when old and new differ only in case.
		removeOld = func() error {
			_, err := store.Delete(oldKey)
			return err
		}
	}
	unmoved := func() (tokenCarry, error) {
		if variableSet {
			return tokenCarry{
				note: fmt.Sprintf("; the token saved in the %s for the agent's old address could not be moved and stays there", storeName),
			}, nil
		}
		return tokenCarry{}, fmt.Errorf("the admin token could not be moved to the agent's new address in the %s, which holds its only copy on this machine: restore access to the %s, or set the token in $%s, then run setup again", storeName, storeName, next.TokenEnv)
	}

	newToken, err := store.Get(newKey)
	switch {
	case err == nil:
		if newToken == oldToken {
			return tokenCarry{remove: removeOld}, nil
		}
		if variableSet {
			return tokenCarry{
				note: fmt.Sprintf("; the %s holds a different token for each of the agent's addresses and both were kept", storeName),
			}, nil
		}
		return tokenCarry{}, fmt.Errorf("the %s holds two different admin tokens for %s/%s, one for the agent's old address and one for its new address: set the one that works in $%s, then run setup again", storeName, project, env, next.TokenEnv)
	case errors.Is(err, credstore.ErrNotFound):
		if err := store.Set(newKey, oldToken); err != nil {
			return unmoved()
		}
		return tokenCarry{remove: removeOld}, nil
	default:
		return unmoved()
	}
}

// targetRecognisesAdminToken reports whether the target server's existing agent configuration lists token as an admin
// token for this run's project and environment.
func (s *Session) targetRecognisesAdminToken(token string) bool {
	h := s.hosted()
	if h == nil {
		return false
	}
	want, err := hex.DecodeString(agent.Digest(token))
	if err != nil || len(want) != 32 {
		return false
	}
	matched := false
	for _, t := range h.Tokens {
		if t.Scope != "admin" {
			continue
		}
		got, err := hex.DecodeString(t.Digest)
		if err == nil && len(got) == 32 && subtle.ConstantTimeCompare(want, got) == 1 {
			matched = true
		}
	}
	return matched
}

// AgentURL is the agent's URL as the CLI configuration holds it.
func (s *Session) AgentURL() string {
	if s.Opts.listen() == "" {
		return ""
	}
	return agentURL(s.Opts.listen())
}

// tokenStoreStep saves a newly live token when the CLI entry can find it.
func tokenStoreStep(ctx context.Context, s *Session) (string, string, error) {
	if s.DryRun && s.dryToken {
		return StatusWouldChange, "would save the admin token on this machine, or show it when there is no credential store", nil
	}
	store := s.Opts.Tokens
	usable := s.cliConfigKnown && agentclient.StoreUsable(s.Opts.Project, s.Opts.Env, s.cliEntry)
	if s.Token != "" && s.TokenLive {
		if !s.cliConfigKnown {
			return StatusSkipped, "not saved: there is no CLI configuration to find it from; the token is shown below", nil
		}
		if store != nil && usable {
			err := store.Set(agentclient.StoreKey(s.Opts.Project, s.Opts.Env, s.cliEntry), s.Token)
			if err == nil {
				s.TokenStored = true
				return StatusChanged, fmt.Sprintf("saved the admin token in the %s", store.Name()), nil
			}
			if errors.Is(err, credstore.ErrGivenUp) {
				return StatusSkipped, fmt.Sprintf("could not confirm the save in the %s: the token is shown below; set it in $%s", store.Name(), s.TokenEnv), nil
			}
		}
		return StatusSkipped, fmt.Sprintf("no credential store on this machine: the token is shown below; set it in $%s", s.TokenEnv), nil
	}
	_, source, err := s.existingCredential()
	if err != nil {
		return "", "", err
	}
	if source == agentclient.TokenFromEnv {
		return StatusOK, fmt.Sprintf("the admin token is in $%s", s.TokenEnv), nil
	}
	if source == agentclient.TokenFromStore {
		return StatusOK, fmt.Sprintf("the admin token is in the %s", store.Name()), nil
	}
	return StatusSkipped, fmt.Sprintf("no admin token on this machine: set $%s, or run setup with --new-token", s.TokenEnv), nil
}

// ReadCLIConfig reports configuration errors as setup does.
func ReadCLIConfig(path string) (agentclient.Config, error) {
	c, err := agentclient.ReadConfig(path)
	switch {
	case errors.Is(err, agentclient.ErrEarlierLayout):
		// The CLI's own text sends the person to setup, which is where they are.
		return c, fmt.Errorf("the CLI configuration %s is in the layout of an earlier release: move it aside, or give --config with a new file, then run setup again", path)
	case errors.Is(err, agentclient.ErrUnreadable):
		return c, err
	case err != nil:
		return c, fmt.Errorf("the CLI configuration is not valid: %v", err)
	}
	return c, nil
}
