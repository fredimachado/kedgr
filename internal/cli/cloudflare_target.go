package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/manifest"
)

type cloudflareTarget struct {
	selection commandSelection
	agent     *agentclient.Target
	loaded    *manifest.Loaded
	status    api.CloudflareCredentialStatus
}

func resolveCloudflareTarget(ctx context.Context, command string, f cloudflareFlags) (cloudflareTarget, error) {
	selectionCmd := command
	if command == "cloudflare connect" && f.resume {
		if f.selection.dirGiven {
			return cloudflareTarget{}, agentclient.UsageError("--manifest-dir cannot be used with --resume")
		}
		// Recovery uses the remote selection path without requiring a manifest link.
		selectionCmd = "cloudflare rotate"
	}

	sel, err := resolveSelection(selectionCmd, f.selection)
	if err != nil {
		return cloudflareTarget{}, err
	}
	if _, err := sel.inspect(); err != nil {
		return cloudflareTarget{}, err
	}
	agentTarget, err := sel.target(ctx)
	if err != nil {
		return cloudflareTarget{}, err
	}

	var (
		loaded     *manifest.Loaded
		secretName string
	)
	if command == "cloudflare connect" && !f.resume {
		l, loadErr := manifest.LoadDetailed(sel.selector.ManifestDir, sel.selector.Environment)
		if loadErr != nil {
			return cloudflareTarget{}, localSourceError(sel, loadErr)
		}
		if err := validateCloudflareManifestProject(sel, agentTarget, l.Manifest.Project); err != nil {
			return cloudflareTarget{}, err
		}
		if l.Manifest.Ingress == nil || l.Manifest.Ingress.Cloudflare == nil {
			return cloudflareTarget{}, errors.New("manifest does not configure ingress.cloudflare")
		}
		loaded = l
		secretName = l.Manifest.Ingress.Cloudflare.APITokenSecret
	}

	target, err := checkCloudflareConnectionTarget(ctx, sel, agentTarget, loaded, secretName, f.accountID)
	if err != nil {
		return cloudflareTarget{}, err
	}
	if command == "cloudflare status" && target.loaded == nil {
		target.loaded = loadOptionalStatusManifest(sel, agentTarget)
	}
	return target, nil
}

// loadOptionalStatusManifest loads the effective manifest for cloudflare status
// when available, without failing unlinked or checkout-free invocations and
// without falling back to the current directory for an explicit --context.
func loadOptionalStatusManifest(sel commandSelection, target *agentclient.Target) *manifest.Loaded {
	dir := ""
	if sel.envFrom == "--context" {
		links, err := agentclient.ReadProjectLinks(sel.location.Value)
		if err != nil {
			return nil
		}
		dir = links[target.Project]
	} else {
		dir = sel.selector.ManifestDir
	}
	if dir == "" {
		return nil
	}
	loaded, err := manifest.LoadDetailed(dir, target.Env)
	if err != nil || loaded == nil || loaded.Manifest == nil || loaded.Manifest.Project != target.Project {
		return nil
	}
	return loaded
}

// checkCloudflareConnectionTarget validates an already selected target without resolving it again.
func checkCloudflareConnectionTarget(ctx context.Context, sel commandSelection, agentTarget *agentclient.Target, loaded *manifest.Loaded, secretName, accountID string) (cloudflareTarget, error) {
	client := agentclient.NewHTTPClient()
	if err := agentclient.CheckContext(ctx, client, agentTarget); err != nil {
		return cloudflareTarget{}, fmt.Errorf("agent identity check failed for %s/%s: %w", agentTarget.Project, agentTarget.Env, sanitizeAgentError(agentTarget, err))
	}
	identity, err := agentclient.TokenIdentity(ctx, client, agentTarget)
	if err != nil {
		return cloudflareTarget{}, fmt.Errorf("agent authentication check failed for %s/%s: %w", agentTarget.Project, agentTarget.Env, sanitizeAgentError(agentTarget, err))
	}
	if identity.Scope != "admin" {
		return cloudflareTarget{}, fmt.Errorf("Cloudflare credential management requires an admin token (current token has %s scope)", identity.Scope) //nolint:staticcheck // Cloudflare is a proper name.
	}
	if loaded != nil {
		if err := agentclient.CheckAgentVersion(ctx, client, agentTarget, *loaded.Manifest); err != nil {
			return cloudflareTarget{}, err
		}
	}
	status, err := agentclient.CloudflareCredential(ctx, client, agentTarget, secretName)
	if err != nil {
		return cloudflareTarget{}, sanitizeAgentError(agentTarget, err)
	}
	if status.Project != agentTarget.Project || status.Environment != agentTarget.Env {
		return cloudflareTarget{}, agentclient.ErrInvalidResponse
	}

	target := cloudflareTarget{
		selection: sel,
		agent:     agentTarget,
		loaded:    loaded,
		status:    status,
	}
	if err := checkCloudflareTargetConsistency(loaded, status, accountID, cloudflareSelectors(target)); err != nil {
		return cloudflareTarget{}, err
	}
	return target, nil
}

func validateCloudflareManifestProject(sel commandSelection, target *agentclient.Target, manifestProject string) error {
	if err := checkSelectedProject(sel, manifestProject); err != nil {
		return err
	}
	if sel.envFrom != "--context" {
		if err := agentclient.CheckManifestProject(sel.selector.ManifestDir, manifestProject, target.Project); err != nil {
			return errors.New(terminalSafe(err.Error()))
		}
	}
	return nil
}

func checkCloudflareTargetConsistency(loaded *manifest.Loaded, status api.CloudflareCredentialStatus, flagAccountID, selectors string) error {
	var knownAccounts []string
	addAccount := func(id string) {
		if id == "" {
			return
		}
		for _, existing := range knownAccounts {
			if existing == id {
				return
			}
		}
		knownAccounts = append(knownAccounts, id)
	}
	if status.Current != nil {
		addAccount(status.Current.AccountID)
	}
	if status.Previous != nil {
		addAccount(status.Previous.AccountID)
	}
	addAccount(status.AppliedAccountID)

	manifestAccount := ""
	manifestSecret := ""
	if loaded != nil && loaded.Manifest.Ingress != nil && loaded.Manifest.Ingress.Cloudflare != nil {
		manifestAccount = loaded.Manifest.Ingress.Cloudflare.AccountID
		manifestSecret = loaded.Manifest.Ingress.Cloudflare.APITokenSecret
	}

	if flagAccountID != "" && manifestAccount != "" && flagAccountID != manifestAccount {
		return fmt.Errorf("--account-id %s conflicts with manifest account_id %s", flagAccountID, manifestAccount)
	}
	for _, appliedAccount := range knownAccounts {
		if manifestAccount != "" && appliedAccount != manifestAccount {
			if status.Mode == "managed" || status.Mode == "pending" {
				return fmt.Errorf("changing the Cloudflare account of an installed credential (%s to %s) is not supported directly: remove ingress dependencies and disconnect the existing credential first", appliedAccount, manifestAccount)
			}
			return fmt.Errorf("changing the Cloudflare account of applied ingress (%s to %s) is not supported directly: remove applied ingress first", appliedAccount, manifestAccount)
		}
		if flagAccountID != "" && flagAccountID != appliedAccount {
			if status.Mode == "managed" || status.Mode == "pending" {
				return fmt.Errorf("--account-id %s conflicts with installed credential account %s", flagAccountID, appliedAccount)
			}
			return fmt.Errorf("--account-id %s conflicts with applied ingress account %s", flagAccountID, appliedAccount)
		}
	}
	if status.SecretName != "" && manifestSecret != "" && manifestSecret != status.SecretName {
		if status.Mode == "managed" || status.Mode == "pending" {
			return fmt.Errorf("renaming the managed Cloudflare secret from %s to %s is not supported directly: disconnect the existing credential or update the manifest to use %s", status.SecretName, manifestSecret, status.SecretName)
		}
		return fmt.Errorf("changing the Cloudflare secret from %s to %s is not supported directly: update the manifest to use %s or remove applied ingress first", status.SecretName, manifestSecret, status.SecretName)
	}
	if loaded != nil && manifestAccount == "" && len(knownAccounts) > 1 {
		return fmt.Errorf("the recorded Cloudflare credential and applied ingress use different accounts (%s): review kedgr cloudflare status%s and kedgr ingress status", strings.Join(knownAccounts, ", "), selectors)
	}
	return nil
}

func sanitizeAgentError(target *agentclient.Target, err error) error {
	if err == nil || target == nil {
		return err
	}
	if errors.Is(err, agentclient.ErrCloudflareCredentialUnsupported) || errors.Is(err, agentclient.ErrInvalidResponse) {
		return err
	}
	return errors.New(target.Redact(err.Error()))
}
