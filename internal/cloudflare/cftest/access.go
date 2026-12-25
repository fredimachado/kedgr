package cftest

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
)

// These wire types deliberately do not use the production client's Access types.
type accessProvider struct {
	ID     string                     `json:"id"`
	Name   string                     `json:"name"`
	Type   string                     `json:"type"`
	Config map[string]json.RawMessage `json:"config"`
}

type accessPolicy struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Decision         string            `json:"decision"`
	Include          []json.RawMessage `json:"include"`
	Exclude          []json.RawMessage `json:"exclude"`
	Require          []json.RawMessage `json:"require"`
	Reusable         bool              `json:"reusable"`
	SessionDuration  string            `json:"session_duration"`
	ApprovalRequired bool              `json:"approval_required"`
	AppCount         int               `json:"app_count"`
}

type accessLink struct {
	ID         string `json:"id"`
	Precedence int    `json:"precedence"`
}

type accessDestination struct {
	Type string `json:"type"`
	URI  string `json:"uri"`
}

type accessApp struct {
	ID                       string              `json:"id"`
	AUD                      string              `json:"aud"`
	Name                     string              `json:"name"`
	Type                     string              `json:"type"`
	Destinations             []accessDestination `json:"destinations"`
	AllowedIDPs              []string            `json:"allowed_idps"`
	AutoRedirect             bool                `json:"auto_redirect_to_identity"`
	AllowAuthenticateViaWarp *bool               `json:"allow_authenticate_via_warp,omitempty"`
	SessionDuration          string              `json:"session_duration"`
	Policies                 []accessLink        `json:"policies"`
	Tags                     []string            `json:"tags"`
}

// SetOrganization seeds the organization without an API write. An empty domain removes it.
func (f *Fake) SetOrganization(domain, session string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.organization = nil
	if domain != "" {
		f.organization = accessJSON(map[string]string{"auth_domain": domain, "session_duration": session})
	}
}

// DeleteAccessApp simulates dashboard deletion without changing routes or the API write log.
func (f *Fake) DeleteAccessApp(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.apps[id]; !ok {
		return false
	}
	delete(f.apps, id)
	return true
}

// OmitFromLists leaves fields out of every item in later list answers of kind, "apps" or "policies". Reads by ID keep them.
func (f *Fake) OmitFromLists(kind string, fields ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unlisted[kind] = fields
}

// listed is raw as an item of kind's list. The caller holds f.mu.
func (f *Fake) listed(kind string, raw json.RawMessage) json.RawMessage {
	obj := accessValue[map[string]json.RawMessage](raw)
	for _, field := range f.unlisted[kind] {
		delete(obj, field)
	}
	return accessJSON(obj)
}

func cloneAccess(src map[string]json.RawMessage) map[string]json.RawMessage {
	dst := make(map[string]json.RawMessage, len(src))
	for id, raw := range src {
		dst[id] = append(json.RawMessage(nil), raw...)
	}
	return dst
}

func accessJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic("cftest: invalid Access fixture")
	}
	return raw
}

func accessValue[T any](raw json.RawMessage) T {
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		panic("cftest: invalid stored Access fixture")
	}
	return v
}

// access serves the account already checked by serve. The caller holds f.mu.
func (f *Fake) access(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 1 && parts[0] == "organizations" {
		if !allow(w, r, http.MethodGet) {
			return
		}
		if len(f.organization) == 0 {
			writeNotFound(w)
			return
		}
		writeResult(w, f.organization)
		return
	}
	if len(parts) == 1 && parts[0] == "identity_providers" {
		f.accessProviders(w, r)
		return
	}
	if len(parts) < 1 || len(parts) > 3 {
		writeNotFound(w)
		return
	}
	switch parts[0] {
	case "apps":
		if len(parts) == 3 {
			if parts[2] != "revoke_tokens" {
				writeNotFound(w)
				return
			}
			if !allow(w, r, http.MethodPost) {
				return
			}
			if _, ok := f.apps[parts[1]]; !ok {
				writeNotFound(w)
				return
			}
			f.note(r, "revoke_tokens", parts[1])
			writeResult(w, map[string]any{})
			return
		}
		f.accessApps(w, r, parts)
	case "policies":
		if len(parts) > 2 {
			writeNotFound(w)
			return
		}
		f.accessPolicies(w, r, parts)
	default:
		writeNotFound(w)
	}
}

func (f *Fake) accessProviders(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		accessList(w, r, f.providers)
	case http.MethodPost:
		var provider accessProvider
		if !decode(w, r, &provider) {
			return
		}
		if provider.Name == "" || provider.Type != "onetimepin" || provider.Config == nil || len(provider.Config) != 0 {
			writeFailure(w, http.StatusBadRequest, 1001, "Invalid identity provider")
			return
		}
		provider.ID = f.nextUUID()
		f.providers[provider.ID] = accessJSON(provider)
		f.note(r, "idp_create", provider.ID)
		writeResult(w, provider)
	default:
		writeMethodNotAllowed(w)
	}
}

func (f *Fake) accessPolicyResult(id string) accessPolicy {
	p := accessValue[accessPolicy](f.policies[id])
	p.AppCount = 0
	for _, raw := range f.apps {
		for _, link := range accessValue[accessApp](raw).Policies {
			if link.ID == id {
				p.AppCount++
				break
			}
		}
	}
	return p
}

func (f *Fake) accessPolicies(w http.ResponseWriter, r *http.Request, parts []string) {
	id := ""
	if len(parts) == 2 {
		id = parts[1]
		if _, ok := f.policies[id]; !ok {
			writeNotFound(w)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		if id != "" {
			writeResult(w, f.accessPolicyResult(id))
			return
		}
		results := make(map[string]json.RawMessage, len(f.policies))
		for key := range f.policies {
			results[key] = f.listed("policies", accessJSON(f.accessPolicyResult(key)))
		}
		accessList(w, r, results)
	case http.MethodPost, http.MethodPut:
		if (r.Method == http.MethodPost) != (id == "") {
			writeMethodNotAllowed(w)
			return
		}
		var policy accessPolicy
		if !decode(w, r, &policy) {
			return
		}
		if policy.Name == "" || policy.Decision == "" || len(policy.Include) == 0 {
			writeFailure(w, http.StatusBadRequest, 1001, "Invalid Access policy")
			return
		}
		kind := "policy_update"
		if id == "" {
			id = f.nextUUID()
			kind = "policy_create"
		}
		policy.ID, policy.Reusable, policy.AppCount = id, true, 0
		f.policies[id] = accessJSON(policy)
		f.note(r, kind, id)
		writeResult(w, f.accessPolicyResult(id))
	case http.MethodDelete:
		if id == "" {
			writeMethodNotAllowed(w)
			return
		}
		if f.accessPolicyResult(id).AppCount != 0 {
			writeFailure(w, http.StatusBadRequest, 1001, "Access policy is in use")
			return
		}
		delete(f.policies, id)
		f.note(r, "policy_delete", id)
		writeResult(w, map[string]string{"id": id})
	default:
		writeMethodNotAllowed(w)
	}
}

func (f *Fake) accessAppResult(id string) json.RawMessage {
	app := accessValue[accessApp](f.apps[id])
	obj := accessValue[map[string]json.RawMessage](f.apps[id])
	policies := []map[string]json.RawMessage{}
	for _, link := range app.Policies {
		policy := accessValue[map[string]json.RawMessage](accessJSON(f.accessPolicyResult(link.ID)))
		policy["precedence"] = accessJSON(link.Precedence)
		policies = append(policies, policy)
	}
	obj["policies"] = accessJSON(policies)
	return accessJSON(obj)
}

func (f *Fake) validAccessApp(app accessApp, self string) bool {
	if app.Name == "" || app.Type != "self_hosted" || len(app.Destinations) == 0 || len(app.Policies) == 0 {
		return false
	}
	if app.AutoRedirect && len(app.AllowedIDPs) != 1 {
		return false
	}
	for _, id := range app.AllowedIDPs {
		if _, ok := f.providers[id]; !ok {
			return false
		}
	}
	for _, link := range app.Policies {
		if _, ok := f.policies[link.ID]; !ok {
			return false
		}
	}
	seen := map[accessDestination]bool{}
	for _, dest := range app.Destinations {
		if dest.Type != "public" || dest.URI == "" || seen[dest] {
			return false
		}
		seen[dest] = true
		for id, raw := range f.apps {
			if id == self {
				continue
			}
			for _, other := range accessValue[accessApp](raw).Destinations {
				if dest == other {
					return false
				}
			}
		}
	}
	return true
}

func (f *Fake) accessApps(w http.ResponseWriter, r *http.Request, parts []string) {
	id := ""
	if len(parts) == 2 {
		id = parts[1]
		if _, ok := f.apps[id]; !ok {
			writeNotFound(w)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		if id != "" {
			writeResult(w, f.accessAppResult(id))
			return
		}
		results := make(map[string]json.RawMessage, len(f.apps))
		for key := range f.apps {
			results[key] = f.listed("apps", f.accessAppResult(key))
		}
		accessList(w, r, results)
	case http.MethodPost, http.MethodPut:
		if (r.Method == http.MethodPost) != (id == "") {
			writeMethodNotAllowed(w)
			return
		}
		var app accessApp
		if !decode(w, r, &app) {
			return
		}
		if !f.validAccessApp(app, id) {
			writeFailure(w, http.StatusBadRequest, 1001, "Invalid Access application")
			return
		}
		kind := "app_update"
		if id == "" {
			id = f.nextUUID()
			app.AUD = "fake-audience-" + id
			kind = "app_create"
		} else {
			app.AUD = accessValue[accessApp](f.apps[id]).AUD
		}
		app.ID = id
		f.apps[id] = accessJSON(app)
		f.note(r, kind, id)
		writeResult(w, f.accessAppResult(id))
	case http.MethodDelete:
		if id == "" {
			writeMethodNotAllowed(w)
			return
		}
		delete(f.apps, id)
		f.note(r, "app_delete", id)
		writeResult(w, map[string]string{"id": id})
	default:
		writeMethodNotAllowed(w)
	}
}

func accessList(w http.ResponseWriter, r *http.Request, objects map[string]json.RawMessage) {
	ids := make([]string, 0, len(objects))
	for id := range objects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	n, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || n < 1 {
		n = 1
	}
	perPage, err := strconv.Atoi(r.URL.Query().Get("per_page"))
	if err != nil || perPage < 1 {
		perPage = 20
	}
	q := r.URL.Query()
	q.Set("page", strconv.Itoa(n))
	q.Set("per_page", strconv.Itoa(perPage))
	selected := page(ids, q)
	list := make([]json.RawMessage, 0, len(selected))
	for _, id := range selected {
		list = append(list, objects[id])
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "errors": []any{}, "messages": []any{}, "result": list,
		"result_info": map[string]int{"page": n, "per_page": perPage, "count": len(list), "total_count": len(ids), "total_pages": (len(ids) + perPage - 1) / perPage},
	})
}
