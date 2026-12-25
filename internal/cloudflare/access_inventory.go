package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"kedgr/internal/scope"
)

// AccessSubject names what the caller of AccessInventory will judge or change. The zero value asks for no details.
type AccessSubject struct {
	Owner     scope.ID // when set, every object that carries the Kedgr mark of any environment
	Hostnames []string // wanted and recorded hostnames
	AppIDs    []string // recorded application IDs
	PolicyIDs []string // recorded policy IDs
}

func (s AccessSubject) zero() bool {
	return s.Owner == (scope.ID{}) && len(s.Hostnames) == 0 && len(s.AppIDs) == 0 && len(s.PolicyIDs) == 0
}

// names reports whether the subject covers an object by its Kedgr mark or by its recorded ID.
func (s AccessSubject) names(recorded []string, id, name string) bool {
	_, marked := AccessManagedBy(name)
	return marked && s.Owner != (scope.ID{}) || slices.Contains(recorded, id)
}

func (s AccessSubject) app(a AccessAppUse) bool {
	return s.names(s.AppIDs, a.ID, a.Name) || slices.ContainsFunc(s.Hostnames, a.Claims)
}

// AccessInventory is what an account holds for Cloudflare Access, as far as an AccessSubject needs it. An object that is
// in Policies or Apps was read by ID. Absence from them alone does not mean that the account lacks the object.
type AccessInventory struct {
	Organization Organization
	Providers    []IdentityProvider
	Policies     []AccessPolicy // the subject's, marked ones, and those an application in Apps uses
	Apps         []AccessApp    // the subject's, marked ones, and every one that claims a subject hostname
	Users        []AccessAppUse // every application of the account; nil for the zero subject
}

// AccessAppUse is what is known of any application: which hostnames it claims and which policies it uses. It is no
// AccessApp, so it cannot be adopted, updated or deleted.
type AccessAppUse struct {
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	Domain            string              `json:"domain"`
	SelfHostedDomains []string            `json:"self_hosted_domains"`
	Destinations      []AccessDestination `json:"destinations"`
	Policies          []AccessPolicyLink  `json:"policies"`
}

// Use is what a claims and uses.
func (a AccessApp) Use() AccessAppUse {
	return AccessAppUse{ID: a.ID, Name: a.Name, Domain: a.Domain, SelfHostedDomains: a.SelfHostedDomains, Destinations: a.Destinations, Policies: a.Policies}
}

// Claims reports whether the application protects hostname, by a destination or by the older domain fields, a path below
// the hostname included.
func (a AccessAppUse) Claims(hostname string) bool {
	covers := func(uri string) bool { return uri == hostname || strings.HasPrefix(uri, hostname+"/") }
	return slices.ContainsFunc(a.Destinations, func(d AccessDestination) bool { return covers(d.URI) }) || covers(a.Domain) || slices.ContainsFunc(a.SelfHostedDomains, covers)
}

// UsesPolicy reports whether the application uses the policy id.
func (a AccessAppUse) UsesPolicy(id string) bool {
	return slices.ContainsFunc(a.Policies, func(l AccessPolicyLink) bool { return l.ID == id })
}

// listedAppUse decodes a list item. It reports false when the item does not show every hostname and policy of the
// application, so only a read by ID can tell them.
func listedAppUse(raw json.RawMessage) (AccessAppUse, bool) {
	var use AccessAppUse
	if accessObject(raw, &use) != nil || use.Name == "" || use.Destinations == nil || use.Policies == nil {
		return AccessAppUse{}, false
	}
	// One visible hostname does not mean that all are visible. Without a domain, the item is complete only when it has a
	// destination and every destination has a URI. With one, only a public destination needs a URI: other types name a
	// network, a Worker or an MCP server instead. Missing self_hosted_domains hide nothing: Cloudflare documents them as a
	// copy of the public destinations' URIs.
	named := use.Domain != "" || len(use.Destinations) > 0
	hidden := slices.ContainsFunc(use.Destinations, func(d AccessDestination) bool {
		return d.URI == "" && (use.Domain == "" || d.Type == "" || d.Type == "public")
	})
	invalid := slices.ContainsFunc(use.Policies, func(l AccessPolicyLink) bool { return !validAccessID(l.ID) })
	return use, named && !hidden && !invalid
}

// listedID is the ID of a list item, which accessInventory has checked.
func listedID(raw json.RawMessage) string {
	var item struct {
		ID string `json:"id"`
	}
	if accessObject(raw, &item) != nil {
		return ""
	}
	return item.ID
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

type accessReadError struct{ kind, cause error }

func (e *accessReadError) Error() string   { return e.kind.Error() }
func (e *accessReadError) Unwrap() []error { return []error{e.kind, e.cause} }

// AccessDenied reports whether Cloudflare refused the request because the token lacks the permission: HTTP 401 or 403.
// Any other failure says nothing about the token's permissions.
func AccessDenied(err error) bool {
	var api *APIError
	return errors.As(err, &api) && (api.Status == http.StatusUnauthorized || api.Status == http.StatusForbidden)
}

// AccessInventory reads the account's Access configuration with GET requests only: every list, and by ID the objects
// subject covers and those whose list item is incomplete. The zero subject reads only the lists, which shows whether the
// token may read each permission family. A refusal names the family whose read was refused; an HTTP 404 for the
// organization is the organization's absence. Anything else that fails, including an incomplete or malformed answer and a
// 404 for an object the list named, is ErrAccessUnavailable: it never proves that something is absent.
func (c *Client) AccessInventory(ctx context.Context, account string, subject AccessSubject) (AccessInventory, error) {
	var inv AccessInventory
	var err error
	if inv.Organization, err = c.AccessOrganization(ctx, account); err != nil {
		return AccessInventory{}, err
	}
	if inv.Providers, err = c.IdentityProviders(ctx, account); err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessOrganizationsRefused)
	}
	policies, err := c.accessInventory(ctx, account, "policies")
	if err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessAppsRefused)
	}
	apps, err := c.accessInventory(ctx, account, "apps")
	if err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessAppsRefused)
	}
	if subject.zero() {
		return inv, nil
	}
	if inv.Apps, inv.Users, err = c.subjectApps(ctx, account, subject, apps); err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessAppsRefused)
	}
	if inv.Policies, err = c.subjectPolicies(ctx, account, subject, policies, inv.Apps); err != nil {
		return AccessInventory{}, accessReadFailure(err, ErrAccessAppsRefused)
	}
	return inv, nil
}

// subjectApps returns the applications subject covers and the use of every listed one. An application read by ID is
// judged by that answer, not by its list item.
func (c *Client) subjectApps(ctx context.Context, account string, subject AccessSubject, listed []json.RawMessage) ([]AccessApp, []AccessAppUse, error) {
	var apps []AccessApp
	users := make([]AccessAppUse, 0, len(listed))
	for _, raw := range listed {
		use, complete := listedAppUse(raw)
		if !complete || subject.app(use) {
			app, err := c.AccessApp(ctx, account, listedID(raw))
			if err != nil {
				return nil, nil, err
			}
			if use = app.Use(); subject.app(use) {
				apps = append(apps, app)
			}
		}
		users = append(users, use)
	}
	return apps, users, nil
}

// subjectPolicies returns the listed policies that subject covers or that one of apps uses.
func (c *Client) subjectPolicies(ctx context.Context, account string, subject AccessSubject, listed []json.RawMessage, apps []AccessApp) ([]AccessPolicy, error) {
	covered := func(id, name string) bool {
		return subject.names(subject.PolicyIDs, id, name) || slices.ContainsFunc(apps, func(a AccessApp) bool { return a.Use().UsesPolicy(id) })
	}
	var out []AccessPolicy
	for _, raw := range listed {
		id := listedID(raw)
		var item struct {
			Name string `json:"name"`
		}
		if accessObject(raw, &item) == nil && item.Name != "" && !covered(id, item.Name) {
			continue
		}
		policy, err := c.AccessPolicy(ctx, account, id)
		if err != nil {
			return nil, err
		}
		if covered(id, policy.Name) {
			out = append(out, policy)
		}
	}
	return out, nil
}

// AccessOrganization reads only the account's Zero Trust organization, with the errors AccessInventory returns for it.
func (c *Client) AccessOrganization(ctx context.Context, account string) (Organization, error) {
	org, err := c.Organization(ctx, account)
	if err == nil {
		return org, nil
	}
	var api *APIError
	if errors.As(err, &api) && api.Status == http.StatusNotFound {
		return Organization{}, &accessReadError{ErrAccessOrganizationMissing, err}
	}
	return Organization{}, accessReadFailure(err, ErrAccessOrganizationsRefused)
}

func accessReadFailure(err, refused error) error {
	if AccessDenied(err) {
		return &accessReadError{refused, err}
	}
	return &accessReadError{ErrAccessUnavailable, err}
}
