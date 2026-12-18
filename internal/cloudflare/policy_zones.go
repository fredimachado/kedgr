package cloudflare

import (
	"errors"
	"slices"
	"strings"
)

// Zones validates p's account and zone resources and returns the sorted,
// distinct exact zone IDs granted by p. It requires the exact
// com.cloudflare.api.account.<AccountID> resource and rejects invalid account
// IDs, wildcards, other accounts, unknown resources, and empty permission
// groups.
func (p CredentialPolicy) Zones() ([]string, error) {
	if !validResourceID(p.AccountID) {
		return nil, errors.New("invalid cloudflare account ID")
	}
	if len(p.Policies) == 0 {
		return nil, errors.New("cloudflare token policy is empty")
	}
	accountResource := accountResourcePrefix + p.AccountID
	hasAccount := false
	var zones []string
	for _, pol := range p.Policies {
		if len(pol.GroupIDs) == 0 {
			return nil, errors.New("cloudflare token policy has no permission groups")
		}
		switch {
		case pol.Resource == accountResource:
			hasAccount = true
		case strings.HasPrefix(pol.Resource, zoneResourcePrefix):
			zoneID := strings.TrimPrefix(pol.Resource, zoneResourcePrefix)
			if !validResourceID(zoneID) {
				return nil, errors.New("cloudflare token policy has an invalid resource")
			}
			zones = append(zones, zoneID)
		default:
			return nil, errors.New("cloudflare token policy has an invalid resource")
		}
	}
	if !hasAccount {
		return nil, errors.New("cloudflare token policy is missing the account resource")
	}
	if len(zones) > 0 {
		slices.Sort(zones)
		zones = slices.Compact(zones)
	}
	return zones, nil
}
