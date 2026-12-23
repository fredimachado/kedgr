package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/strictjson"
)

// Account is an accessible Cloudflare account. Names need not be unique.
type Account struct{ ID, Name string }

// AccountZone retains the owner of a discovered zone.
type AccountZone struct {
	AccountID string
	Zone      Zone
}

// Discovery is the complete inventory visible to the operator's grant.
type Discovery struct {
	Accounts []Account
	Zones    []AccountZone
}

var errDiscoveryResponse = errors.New("invalid or incomplete cloudflare discovery response")

type cloudflarePage struct {
	rows                               []json.RawMessage
	page, perPage, count, total, pages int
}

func (p *cloudflarePage) receiveCloudflare(env envelope) error {
	var info map[string]json.RawMessage
	if !utf8.Valid(env.Result) || !utf8.Valid(env.ResultInfo) ||
		strictjson.Unmarshal(env.Result, &p.rows) != nil || p.rows == nil ||
		strictjson.Unmarshal(env.ResultInfo, &info) != nil {
		return errDiscoveryResponse
	}
	for key, value := range map[string]*int{"page": &p.page, "per_page": &p.perPage, "count": &p.count, "total_count": &p.total} {
		raw := info[key]
		if len(raw) == 0 || string(raw) == "null" || json.Unmarshal(raw, value) != nil {
			return errDiscoveryResponse
		}
	}
	if p.perPage <= 0 || p.total < 0 {
		return errDiscoveryResponse
	}
	// Accounts omits total_pages; other lists may supply it as corroborating metadata.
	p.pages = p.total / p.perPage
	if p.total%p.perPage != 0 {
		p.pages++
	}
	if raw, present := info["total_pages"]; present {
		var pages int
		if string(raw) == "null" || json.Unmarshal(raw, &pages) != nil || pages != p.pages {
			return errDiscoveryResponse
		}
	}
	return nil
}

// listCloudflare owns pagination for discovery and subsequent account inventories.
// Metadata, rather than a short page, establishes that every result was received.
func listCloudflare[T any](ctx context.Context, c *Client, path string, query url.Values, decode func(json.RawMessage) (T, string, error)) ([]T, error) {
	const perPage = 50
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	values := url.Values{}
	for key, entries := range query {
		values[key] = append([]string(nil), entries...)
	}
	values.Set("per_page", strconv.Itoa(perPage))
	out := make([]T, 0)
	seen := make(map[string]bool)
	total, pages, size := -1, -1, -1
	for page := 1; page <= maxPages; page++ {
		values.Set("page", strconv.Itoa(page))
		var p cloudflarePage
		if err := c.call(ctx, http.MethodGet, path, values, nil, &p); err != nil {
			var api *APIError
			if errors.As(err, &api) {
				return nil, api
			}
			if errors.Is(err, errDiscoveryResponse) || isInvalidResponseError(err) {
				return nil, errDiscoveryResponse
			}
			return nil, errors.New("cloudflare discovery request failed")
		}
		if p.page != page || p.perPage < 1 || p.perPage > perPage || p.count != len(p.rows) || p.count > p.perPage || p.total < 0 || p.total > maxPages*perPage || p.pages < 0 || p.pages > maxPages {
			return nil, errDiscoveryResponse
		}
		if total == -1 {
			total, pages, size = p.total, p.pages, p.perPage
		}
		if total != p.total || pages != p.pages || size != p.perPage || p.count != min(p.perPage, p.total-len(out)) {
			return nil, errDiscoveryResponse
		}
		for _, raw := range p.rows {
			item, id, err := decode(raw)
			if err != nil || !validResourceID(id) || seen[id] {
				return nil, errDiscoveryResponse
			}
			seen[id] = true
			out = append(out, item)
		}
		if page >= p.pages {
			if len(out) != total {
				return nil, errDiscoveryResponse
			}
			return out, nil
		}
	}
	return nil, errDiscoveryResponse
}

// Accounts lists all accessible accounts without collapsing equal display names.
func (c *Client) Accounts(ctx context.Context) ([]Account, error) {
	return listCloudflare(ctx, c, "/accounts", nil, func(raw json.RawMessage) (Account, string, error) {
		var row struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		err := json.Unmarshal(raw, &row)
		if strings.TrimSpace(row.Name) == "" {
			err = errDiscoveryResponse
		}
		return Account{ID: row.ID, Name: row.Name}, row.ID, err
	})
}

// AccountZones lists a complete inventory and verifies each returned owner.
func (c *Client) AccountZones(ctx context.Context, accountID string) ([]AccountZone, error) {
	if !validResourceID(accountID) {
		return nil, errors.New("invalid cloudflare account ID")
	}
	return listCloudflare(ctx, c, "/zones", url.Values{"account.id": {accountID}}, func(raw json.RawMessage) (AccountZone, string, error) {
		var row struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Status  string `json:"status"`
			Account struct {
				ID string `json:"id"`
			} `json:"account"`
		}
		err := json.Unmarshal(raw, &row)
		name, valid := discoveryHostname(row.Name)
		if !valid || row.Account.ID != accountID || row.Status == "" {
			err = errDiscoveryResponse
		}
		return AccountZone{AccountID: row.Account.ID, Zone: Zone{ID: row.ID, Name: name, Status: row.Status}}, row.ID, err
	})
}

// ZonesOfAccounts lists the zones of each account. A zone has one owner: the same ID under two accounts is refused.
func (c *Client) ZonesOfAccounts(ctx context.Context, accounts []Account) ([]AccountZone, error) {
	var all []AccountZone
	seen := make(map[string]string, len(accounts))
	for _, a := range accounts {
		zones, err := c.AccountZones(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		for _, z := range zones {
			if prev, ok := seen[z.Zone.ID]; ok && prev != z.AccountID {
				return nil, errDiscoveryResponse
			}
			seen[z.Zone.ID] = z.AccountID
			all = append(all, z)
		}
	}
	return all, nil
}

// Keep the grammar aligned with internal/manifest's hostnamePattern and 253-byte limit.
var discoveryHostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func discoveryHostname(host string) (string, bool) {
	host = strings.ToLower(host)
	return host, len(host) <= 253 && discoveryHostnamePattern.MatchString(host)
}

// Match searches every accessible account before choosing the longest zone.
// Ambiguity returns the equally specific candidates with a fixed error.
// Callers matching several hosts must require the same AccountID for every host.
func (d Discovery) Match(hostname string) ([]AccountZone, error) {
	host, valid := discoveryHostname(hostname)
	if !valid {
		return nil, errors.New("invalid cloudflare discovery hostname")
	}
	var matches []AccountZone
	longest := 0
	for _, zone := range d.Zones {
		name, valid := discoveryHostname(zone.Zone.Name)
		if !valid {
			return nil, errDiscoveryResponse
		}
		if host != name && !strings.HasSuffix(host, "."+name) {
			continue
		}
		if len(name) > longest {
			longest = len(name)
			matches = nil
		}
		if len(name) == longest {
			matches = append(matches, zone)
		}
	}
	if len(matches) == 0 {
		return nil, ErrZoneNotFound
	}
	if len(matches) > 1 {
		return matches, errors.New("ambiguous cloudflare zone accounts for hostname")
	}
	return matches, nil
}
