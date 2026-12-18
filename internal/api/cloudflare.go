package api

import (
	"time"

	"kedgr/internal/cloudflare"
)

// CloudflareTokenMetadata is the non-secret identity and normalized policy of
// a managed Cloudflare account API token.
type CloudflareTokenMetadata struct {
	ID                string                      `json:"id"`
	Name              string                      `json:"name"`
	AccountID         string                      `json:"account_id"`
	ClientID          string                      `json:"client_id"`
	ZoneIDs           []string                    `json:"zone_ids,omitempty"`
	AccessPermissions bool                        `json:"access_permissions,omitempty"`
	Policy            cloudflare.CredentialPolicy `json:"policy"`
	ExpiresAt         *time.Time                  `json:"expires_at,omitempty"`
	CreatedAt         time.Time                   `json:"created_at"`
}

// CloudflareSecretChange is the managed Cloudflare lifecycle change carried on
// POST secrets (install, finish_retirement) or DELETE secrets/{name} (detach).
// ExpectedRevision uses a pointer because omission differs from revision 0.
type CloudflareSecretChange struct {
	Action           string                   `json:"action"`
	ExpectedRevision *int64                   `json:"expected_revision,omitempty"`
	AttemptID        string                   `json:"attempt_id,omitempty"`
	Candidate        *CloudflareTokenMetadata `json:"candidate,omitempty"`
	RetireID         string                   `json:"retire_id,omitempty"`
	MarkRetired      bool                     `json:"mark_retired,omitempty"`
}

// CloudflareKeptTunnel identifies a tunnel retained after ingress destruction
// so status and disconnect can report it without invoking destroy.
type CloudflareKeptTunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CloudflareCredentialStatus is the admin-only projection returned by
// GET cloudflare/credential. It never holds secret values or hashes of them.
type CloudflareCredentialStatus struct {
	Project           string                       `json:"project"`
	Environment       string                       `json:"environment"`
	Mode              string                       `json:"mode"`
	SecretName        string                       `json:"secret_name,omitempty"`
	AppliedAccountID  string                       `json:"applied_account_id,omitempty"`
	Revision          int64                        `json:"revision"`
	AttemptID         string                       `json:"attempt_id,omitempty"`
	Current           *CloudflareTokenMetadata     `json:"current,omitempty"`
	Previous          *CloudflareTokenMetadata     `json:"previous,omitempty"`
	Dependencies      []string                     `json:"dependencies,omitempty"`
	RequiredZoneIDs   []string                     `json:"required_zone_ids,omitempty"`
	AccessRequired    bool                         `json:"access_required,omitempty"`
	AccessOutstanding bool                         `json:"access_outstanding,omitempty"`
	KeptTunnel        *CloudflareKeptTunnel        `json:"kept_tunnel,omitempty"`
	Checks            []cloudflare.CapabilityCheck `json:"checks,omitempty"`
	ActionRequired    string                       `json:"action_required,omitempty"`
}

// CloudflarePolicyDiff summarizes the canonical policy difference between an
// existing managed credential and a replacement candidate.
type CloudflarePolicyDiff struct {
	Changed         bool     `json:"changed"`
	PreviousHash    string   `json:"previous_hash,omitempty"`
	CandidateHash   string   `json:"candidate_hash,omitempty"`
	AddedZones      []string `json:"added_zones,omitempty"`
	RemovedZones    []string `json:"removed_zones,omitempty"`
	AddedPolicies   []string `json:"added_policies,omitempty"`
	RemovedPolicies []string `json:"removed_policies,omitempty"`
}

// CloudflareSecretPlan is the non-secret decision projection carried on
// api.SecretPlan for managed Cloudflare credential changes and held approvals.
type CloudflareSecretPlan struct {
	Action           string                   `json:"action"`
	ExpectedRevision int64                    `json:"expected_revision"`
	AccountID        string                   `json:"account_id,omitempty"`
	AttemptID        string                   `json:"attempt_id,omitempty"`
	Current          *CloudflareTokenMetadata `json:"current,omitempty"`
	Previous         *CloudflareTokenMetadata `json:"previous,omitempty"`
	Candidate        *CloudflareTokenMetadata `json:"candidate,omitempty"`
	PolicyDiff       *CloudflarePolicyDiff    `json:"policy_diff,omitempty"`
	ExpiresAt        *time.Time               `json:"expires_at,omitempty"`
	Dependencies     []string                 `json:"dependencies,omitempty"`
	RequiredZoneIDs  []string                 `json:"required_zone_ids,omitempty"`
	RetireID         string                   `json:"retire_id,omitempty"`
	MarkRetired      *bool                    `json:"mark_retired,omitempty"`
}

// CloudflareReceipt is the non-secret confirmation returned on SecretSetResult
// after a managed Cloudflare credential change and readback succeed.
type CloudflareReceipt struct {
	Revision  int64                        `json:"revision"`
	AttemptID string                       `json:"attempt_id,omitempty"`
	TokenID   string                       `json:"token_id,omitempty"`
	Checks    []cloudflare.CapabilityCheck `json:"checks,omitempty"`
}
