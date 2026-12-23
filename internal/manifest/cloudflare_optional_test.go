package manifest

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// optionalCloudflareBase is a valid manifest whose cloudflare block holds the image and the given lines.
func optionalCloudflareBase(lines ...string) string {
	block := ""
	for _, line := range lines {
		block += "    " + line + "\n"
	}
	return "project: demo\nnetwork: demo\ningress:\n  cloudflare:\n    image: cloudflare/cloudflared:2026.11.0\n" + block +
		"apps:\n  api:\n    kind: image\n    image: ghcr.io/acme/api\n    roles:\n      web:\n        port: 80\n"
}

func TestOptionalCloudflareFields(t *testing.T) {
	const account, secret = "account_id: acct", "api_token_secret: CF_TOKEN"
	both := optionalCloudflareBase(account, secret)
	deleted := "ingress:\n  cloudflare:\n    account_id: null\n    api_token_secret: null\n"
	for _, tc := range []struct {
		name, base, overlay     string
		wantAccount, wantSecret string
	}{
		{"both omitted", optionalCloudflareBase(), "", "", "CLOUDFLARE_API_TOKEN"},
		{"account omitted", optionalCloudflareBase(secret), "", "", "CF_TOKEN"},
		{"secret omitted", optionalCloudflareBase(account), "", "acct", "CLOUDFLARE_API_TOKEN"},
		{"empty strings", optionalCloudflareBase(`account_id: ""`, `api_token_secret: ""`), "", "", "CLOUDFLARE_API_TOKEN"},
		{"inherited by an overlay", both, "ingress:\n  cloudflare:\n    dns: false\n", "acct", "CF_TOKEN"},
		{"deleted by an overlay", both, deleted, "", "CLOUDFLARE_API_TOKEN"},
		{"account deleted by an overlay", both, "ingress:\n  cloudflare:\n    account_id: null\n", "", "CF_TOKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"kedgr.yml": tc.base}
			if tc.overlay != "" {
				files["kedgr.prod.yml"] = tc.overlay
			}
			m, err := Load(writeFiles(t, files), "prod")
			if err != nil {
				t.Fatal(err)
			}
			check := func(from string, m *Manifest) {
				t.Helper()
				if c := m.Ingress.Cloudflare; c.AccountID != tc.wantAccount || c.APITokenSecret != tc.wantSecret {
					t.Errorf("%s: account %q, secret %q, want %q and %q", from, c.AccountID, c.APITokenSecret, tc.wantAccount, tc.wantSecret)
				}
			}
			check("loaded", m)
			want := []SecretNeed{{Name: tc.wantSecret, NeededBy: []string{"ingress cloudflare"}}}
			if got := m.SecretNeeds(); !reflect.DeepEqual(got, want) {
				t.Errorf("secrets %+v, want %+v", got, want)
			}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			sent, err := DecodeJSON(raw)
			if err != nil {
				t.Fatalf("the agent refuses the loaded manifest: %v", err)
			}
			check("sent", sent)
			if again, err := json.Marshal(sent); err != nil || string(again) != string(raw) {
				t.Errorf("round trip changed the manifest: %v\n%s\n%s", err, raw, again)
			}
		})
	}

	t.Run("built in code", func(t *testing.T) {
		m := Manifest{Ingress: &Ingress{Cloudflare: &Cloudflare{}}}
		want := []SecretNeed{{Name: "CLOUDFLARE_API_TOKEN", NeededBy: []string{"ingress cloudflare"}}}
		if got := m.SecretNeeds(); !reflect.DeepEqual(got, want) {
			t.Errorf("secrets %+v, want %+v", got, want)
		}
	})
}

func TestOptionalCloudflareSchema(t *testing.T) {
	pattern := func(t *testing.T, node map[string]any) *regexp.Regexp {
		t.Helper()
		p, _ := withoutNull(node)["pattern"].(string)
		re, err := regexp.Compile(p)
		if p == "" || err != nil {
			t.Fatalf("pattern %q: %v", p, err)
		}
		return re
	}
	cloudflare := at(t, schemaOf(t, false), "ingress", "cloudflare")
	if got := stringsOf(cloudflare["required"]); !slices.Equal(got, []string{"image"}) {
		t.Errorf("required %v, want only image", got)
	}
	for _, overlay := range []bool{false, true} {
		s := schemaOf(t, overlay)
		secret := at(t, s, "ingress", "cloudflare", "api_token_secret")
		if got := withoutNull(secret)["default"]; got != "CLOUDFLARE_API_TOKEN" {
			t.Errorf("overlay %v: default %v, want CLOUDFLARE_API_TOKEN", overlay, got)
		}
		re := pattern(t, secret)
		for name, want := range map[string]bool{"": true, "CF_TOKEN": true, "bad/name": false, "CF_TOKEN bad/name": false} {
			if re.MatchString(name) != want {
				t.Errorf("overlay %v: %q matches %q = %v, want %v", overlay, name, re, !want, want)
			}
		}
		if pattern(t, at(t, s, "registries", "*", "password_secret")).MatchString("") {
			t.Errorf("overlay %v: a registry password secret may be empty", overlay)
		}
		if overlay && (!acceptsNull(secret) || !acceptsNull(at(t, s, "ingress", "cloudflare", "account_id"))) {
			t.Error("the overlay refuses to delete a credential field")
		}
	}
}

func TestCloudflareFieldValidation(t *testing.T) {
	const image = "image: cloudflare/cloudflared:2026.11.0"
	for _, tc := range []struct {
		name, base, path, message string
	}{
		{"bad secret name", optionalCloudflareBase("api_token_secret: bad/name"), "ingress.cloudflare.api_token_secret", "invalid Cloudflare ingress"},
		{"reserved secret name", optionalCloudflareBase("api_token_secret: TUNNEL_TOKEN"), "ingress.cloudflare.api_token_secret", reservedMessage},
		{"image missing", strings.Replace(optionalCloudflareBase("dns: true"), "    "+image+"\n", "", 1), "ingress.cloudflare.image", "invalid Cloudflare ingress"},
		{"image without a tag", strings.Replace(optionalCloudflareBase(), ":2026.11.0", "", 1), "ingress.cloudflare.image", "a tag or digest is required"},
		{"malformed image", strings.Replace(optionalCloudflareBase(), image, "image: '###'", 1), "ingress.cloudflare.image", "invalid Cloudflare image"},
		{"account of another type", optionalCloudflareBase("account_id: []"), "ingress.cloudflare.account_id", ""},
		{"account twice", optionalCloudflareBase("account_id: one", "account_id: two"), "", "account_id"},
		{"null in the base file", optionalCloudflareBase("account_id: null"), "", "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := loadProblems(t, map[string]string{"kedgr.yml": tc.base})
			if len(ps) != 1 || ps[0].File != "kedgr.yml" || ps[0].Line == 0 || !strings.Contains(ps[0].Message, tc.message) || tc.path != "" && ps[0].Path != tc.path {
				t.Fatalf("got %+v, want one problem at %q with %q", []Problem(ps), tc.path, tc.message)
			}
		})
	}
}
