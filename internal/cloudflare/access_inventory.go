package cloudflare

import (
	"context"
	"errors"
	"net/http"
)

// AccessInventory is what an account holds for Cloudflare Access: its Zero Trust organization, identity providers,
// reusable policies and applications, each read in full.
type AccessInventory struct {
	Organization Organization
	Providers    []IdentityProvider
	Policies     []AccessPolicy
	Apps         []AccessApp
}

// The kinds of AccessInventory failure. Each error AccessInventory returns matches exactly one of them with errors.Is,
// and keeps Cloudflare's answer (an *APIError, when there was one) as its cause.
var (
	// ErrAccessOrganizationMissing: Cloudflare answered that the account has no Zero Trust organization.
	ErrAccessOrganizationMissing = errors.New("cloudflare Zero Trust organization not found")
	// ErrAccessOrganizationsRefused: Cloudflare refused the token a read of the organization or the identity providers.
	ErrAccessOrganizationsRefused = errors.New("cloudflare refused the Access organization or identity provider read")
	// ErrAccessAppsRefused: Cloudflare refused the token a read of the Access policies or applications.
	ErrAccessAppsRefused = errors.New("cloudflare refused the Access policy or application read")
	// ErrAccessUnavailable: Cloudflare could not be asked, or its answer was not a complete, valid inventory.
	ErrAccessUnavailable = errors.New("cloudflare Access unavailable")
)

type accessReadError struct {
	kind, cause error
	read        string
}

func (e *accessReadError) Error() string   { return e.kind.Error() }
func (e *accessReadError) Unwrap() []error { return []error{e.kind, e.cause} }

// AccessRead returns which inventory read failed, or an empty string for other errors.
func AccessRead(err error) string {
	var read *accessReadError
	if errors.As(err, &read) {
		return read.read
	}
	return ""
}

// AccessDenied reports whether Cloudflare refused the request because the token lacks the permission: HTTP 401 or 403.
// Any other failure says nothing about the token's permissions.
func AccessDenied(err error) bool {
	var api *APIError
	return errors.As(err, &api) && (api.Status == http.StatusUnauthorized || api.Status == http.StatusForbidden)
}

// AccessInventory reads the account's Access configuration with GET requests only. A refusal names the permission
// family whose read was refused; an HTTP 404 for the organization is the organization's absence. Anything else that
// fails, including an incomplete or malformed answer, is ErrAccessUnavailable: it never proves that something is absent.
func (c *Client) AccessInventory(ctx context.Context, account string) (AccessInventory, error) {
	var inv AccessInventory
	var err error
	if inv.Organization, err = c.Organization(ctx, account); err != nil {
		var api *APIError
		if errors.As(err, &api) && api.Status == http.StatusNotFound {
			return AccessInventory{}, &accessReadError{ErrAccessOrganizationMissing, err, "organization"}
		}
		return AccessInventory{}, accessReadFailure(err, ErrAccessOrganizationsRefused, "organization")
	}
	if inv.Providers, err = c.IdentityProviders(ctx, account); err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessOrganizationsRefused, "identity_providers")
	}
	if inv.Policies, err = c.AccessPolicies(ctx, account); err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessAppsRefused, "policies")
	}
	if inv.Apps, err = c.AccessApps(ctx, account); err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessAppsRefused, "apps")
	}
	return inv, nil
}

func accessReadFailure(err, refused error, read string) error {
	if AccessDenied(err) {
		return &accessReadError{refused, err, read}
	}
	return &accessReadError{ErrAccessUnavailable, err, read}
}
