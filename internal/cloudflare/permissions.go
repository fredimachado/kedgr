package cloudflare

// Permission describes one Cloudflare permission used by managed ingress.
// Name and ResourceScope select the entry in Cloudflare's account permission-group
// catalog; OAuthScope is the corresponding operator OAuth scope identifier;
// TemplateKey and TemplateType populate Cloudflare's manual API token link when
// TemplateKey is non-empty.
type Permission struct {
	Name, ResourceScope string
	OAuthScope          string
	TemplateKey         string
	TemplateType        string
}

// Requirements describes the ingress capabilities and exact zones an
// environment credential requires.
type Requirements struct {
	DNS, Access bool
	ZoneIDs     []string
}

// PermissionGroup is one entry returned by Cloudflare's account permission-group
// catalog.
type PermissionGroup struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

// Policy grants a set of permission group IDs on one exact Cloudflare resource
// key, such as com.cloudflare.api.account.<id> or
// com.cloudflare.api.account.zone.<id>.
type Policy struct {
	Resource string   `json:"resource"`
	GroupIDs []string `json:"group_ids"`
}

// CredentialPolicy is the normalized allow policy for one Cloudflare account
// API token.
type CredentialPolicy struct {
	AccountID string   `json:"account_id"`
	Policies  []Policy `json:"policies"`
}
