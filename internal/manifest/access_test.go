package manifest

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const accessManifest = `{"project":"demo","ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared:2026.1.0","access":{"login":["onetimepin"],"policies":{"family":{"emails":["Alice@EXAMPLE.COM"],"email_domains":["EXAMPLE.ORG"]}}}}},"apps":{"api":{"kind":"image","image":"registry.example.com/api","roles":{"web":{"port":8080,"hostnames":["api.example.com"],"access":"family"}}},"dashboard":{"kind":"compose","file":"dashboard.compose.yml","hostnames":[{"hostname":"dashboard.example.com","service":"web","port":80,"access":"family"},{"hostname":"public.example.com","service":"web","port":80}]}}}`

func TestCloudflareAccessManifest(t *testing.T) {
	t.Run("selector comparison uses copies", func(t *testing.T) {
		var raw Manifest
		input := strings.Replace(accessManifest, `"Alice@EXAMPLE.COM"`, `"z@example.com","a@EXAMPLE.COM"`, 1)
		input = strings.Replace(input, `"EXAMPLE.ORG"`, `"z.example.org","A.EXAMPLE.ORG"`, 1)
		if err := json.Unmarshal([]byte(input), &raw); err != nil {
			t.Fatal(err)
		}
		before, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		first := raw.Defaulted()
		after, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatal("defaulting modified caller's selector slices")
		}
		policy := raw.Ingress.Cloudflare.Access.Policies["family"]
		slices.Reverse(policy.Emails)
		slices.Reverse(policy.EmailDomains)
		if !reflect.DeepEqual(first, raw.Defaulted()) {
			t.Fatal("selector order changed effective policy")
		}
	})
	dir := writeFiles(t, map[string]string{"kedgr.yml": accessManifest})
	m, err := Load(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, decode := range []func([]byte) (*Manifest, error){DecodeJSON, func(b []byte) (*Manifest, error) { return DecodeRelease(b, false) }} {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decode(b)
		if err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(out), `"access":"family"`) != 2 {
			t.Fatalf("lost policy references: %s", out)
		}
		if !strings.Contains(string(out), `"Alice@example.com"`) || !strings.Contains(string(out), `"example.org"`) {
			t.Fatalf("selectors not normalized: %s", out)
		}
		settings, err := json.Marshal(got.EnvScope())
		if err != nil {
			t.Fatal(err)
		}
		env, err := DecodeSettings(settings)
		if err != nil {
			t.Fatal(err)
		}
		assembled := Assemble(env, map[string]Manifest{"api": got.AppScope("api"), "dashboard": got.AppScope("dashboard")})
		if !reflect.DeepEqual(assembled.Defaulted(), got.Defaulted()) {
			t.Fatal("scope assembly lost Access settings or references")
		}
		if got.AppScope("api").Ingress != nil {
			t.Fatal("policy definitions leaked into app scope")
		}
	}
}

func TestCloudflareAccessValidation(t *testing.T) {
	type testCase struct{ name, from, to, path, message string }
	cases := []testCase{
		{"unknown role policy", `"access":"family"`, `"access":"typo"`, "apps.api.roles.web.access", "unknown Cloudflare Access policy"},
		{"empty reference", `"access":"family"`, `"access":""`, "apps.api.roles.web.access", "invalid Cloudflare Access policy reference"},
		{"empty policy", `{"emails":["Alice@EXAMPLE.COM"],"email_domains":["EXAMPLE.ORG"]}`, `{}`, "ingress.cloudflare.access.policies.family", "Cloudflare Access policy requires emails or email_domains"},
		{"empty policies", `"family":{"emails":["Alice@EXAMPLE.COM"],"email_domains":["EXAMPLE.ORG"]}`, ``, "ingress.cloudflare.access.policies", "Cloudflare Access policies are required"},
		{"wrong login", `"onetimepin"`, `"google"`, "ingress.cloudflare.access.login", "Cloudflare Access login must be [onetimepin]"},
		{"multiple providers", `"onetimepin"`, `"onetimepin","onetimepin"`, "ingress.cloudflare.access.login", "Cloudflare Access login must be [onetimepin]"},
		{"missing login", `"login":["onetimepin"],`, ``, "ingress.cloudflare.access.login", "Cloudflare Access login must be [onetimepin]"},
		{"policy name", `"family":{`, `"BAD":{`, "ingress.cloudflare.access.policies.BAD", "invalid Cloudflare Access policy name"},
		{"no role hostnames", `"hostnames":["api.example.com"],`, ``, "apps.api.roles.web.access", "Cloudflare Access requires role hostnames"},
		{"unknown compose policy", `"port":80,"access":"family"`, `"port":80,"access":"typo"`, "apps.dashboard.hostnames.0.access", "unknown Cloudflare Access policy"},
	}
	for _, email := range []string{"alice", " Alice@example.com", "Alice@example.com ", "Alice <alice@example.com>", "alice(comment)@example.com", "alice@localhost", "alice@*.example.com", "alice@example.com\r\n", "alice@İ.example.com"} {
		b, _ := json.Marshal(email)
		cases = append(cases, testCase{"mailbox " + email, `"Alice@EXAMPLE.COM"`, string(b), "ingress.cloudflare.access.policies.family.emails.0", "invalid Cloudflare Access email"})
	}
	for _, domain := range []string{"*.example.org", "@example.org", "https://example.org", "example.org/", "localhost", " example.org", "example.org.", "İ.example.com"} {
		b, _ := json.Marshal(domain)
		cases = append(cases, testCase{"domain " + domain, `"EXAMPLE.ORG"`, string(b), "ingress.cloudflare.access.policies.family.email_domains.0", "invalid Cloudflare Access email domain"})
	}
	cases = append(cases,
		testCase{"duplicate email", `"Alice@EXAMPLE.COM"`, `"Alice@EXAMPLE.COM","Alice@example.com"`, "ingress.cloudflare.access.policies.family.emails.1", "duplicate Cloudflare Access email"},
		testCase{"duplicate domain", `"EXAMPLE.ORG"`, `"EXAMPLE.ORG","example.org"`, "ingress.cloudflare.access.policies.family.email_domains.1", "duplicate Cloudflare Access email domain"},
		testCase{"domain only invalid", `"emails":["Alice@EXAMPLE.COM"],"email_domains":["EXAMPLE.ORG"]`, `"email_domains":["*.example.org"]`, "ingress.cloudflare.access.policies.family.email_domains.0", "invalid Cloudflare Access email domain"},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var m Manifest
			if err := json.Unmarshal([]byte(strings.Replace(accessManifest, tc.from, tc.to, 1)), &m); err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(m.Check(), func(p Problem) bool { return p.Path == tc.path && p.Message == tc.message }) {
				t.Fatalf("missing %s: %s; got %v", tc.path, tc.message, m.Check())
			}
		})
	}
	t.Run("absent ingress", func(t *testing.T) {
		var m Manifest
		if err := json.Unmarshal([]byte(accessManifest), &m); err != nil {
			t.Fatal(err)
		}
		m.Ingress = nil
		if !slices.ContainsFunc(m.Check(), func(p Problem) bool {
			return p.Path == "apps.api.roles.web.access" && p.Message == "Cloudflare Access requires ingress.cloudflare.access"
		}) {
			t.Fatalf("missing Access configuration problem: %v", m.Check())
		}
	})
	for _, selectors := range []string{`"emails":["Alice@EXAMPLE.COM","alice@example.com"]`, `"email_domains":["EXAMPLE.ORG"]`} {
		if _, err := DecodeJSON([]byte(strings.Replace(accessManifest, `"emails":["Alice@EXAMPLE.COM"],"email_domains":["EXAMPLE.ORG"]`, selectors, 1))); err != nil {
			t.Errorf("valid policy union/local part: %v", err)
		}
	}
}

func TestCloudflareAccessSessionBounds(t *testing.T) {
	for _, tc := range []struct {
		session string
		want    time.Duration
		bad     bool
	}{
		{"omitted", 168 * time.Hour, false}, {"0s", 0, false}, {"720h", 720 * time.Hour, false}, {"10080m", 168 * time.Hour, false}, {"2h45m", 165 * time.Minute, false},
		{"", 0, true}, {"-1ns", 0, true}, {"720h1ns", 0, true}, {"999999999999999h", 0, true}, {"one week", 0, true},
	} {
		t.Run(tc.session, func(t *testing.T) {
			input := accessManifest
			if tc.session != "omitted" {
				b, _ := json.Marshal(tc.session)
				input = strings.Replace(input, `"policies":`, `"session":`+string(b)+`,"policies":`, 1)
			}
			m, err := DecodeJSON([]byte(input))
			if tc.bad {
				if err == nil {
					t.Fatal("invalid session accepted")
				}
				if _, err := (CloudflareAccess{Session: &tc.session}).SessionDuration(); err == nil {
					t.Fatal("accessor accepted invalid session")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := m.Ingress.Cloudflare.Access.SessionDuration(); err != nil || got != tc.want {
				t.Fatalf("effective session = %s, %v; want %s", got, err, tc.want)
			}
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Ingress struct {
					Cloudflare struct{ Access struct{ Session string } }
				}
			}
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			d, err := time.ParseDuration(doc.Ingress.Cloudflare.Access.Session)
			if err != nil || d != tc.want {
				t.Fatalf("session %q = %s, %v; want %s", doc.Ingress.Cloudflare.Access.Session, d, err, tc.want)
			}
		})
	}
	var original Manifest
	if err := json.Unmarshal([]byte(accessManifest), &original); err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	next := original.Defaulted()
	after, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("defaulting changed caller's selectors")
	}
	session := "10080m"
	original.Ingress.Cloudflare.Access.Session = &session
	if !reflect.DeepEqual(original.Defaulted(), next) {
		t.Fatal("equivalent durations compare differently")
	}
}

func TestAccessNullsAndOverlayRemoval(t *testing.T) {
	t.Run("overlay schema matches loading", func(t *testing.T) {
		for _, tc := range []struct {
			name, overlay string
			path          []string
		}{
			{"role map removal", "apps:\n  api:\n    roles:\n      web:\n        access: null\n", []string{"apps", "*", "roles", "*", "access"}},
			{"Compose replacement entry", "apps:\n  dashboard:\n    hostnames:\n      - hostname: dashboard.example.com\n        service: web\n        port: 80\n        access: null\n", []string{"apps", "*", "hostnames", "[]", "access"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := writeFiles(t, map[string]string{"kedgr.yml": accessManifest, "kedgr.test.yml": tc.overlay})
				_, err := Load(dir, "test")
				nullable := acceptsNull(at(t, schemaOf(t, true), tc.path...))
				if nullable != (err == nil) {
					t.Fatalf("schema accepts null=%v, overlay loading error=%v", nullable, err)
				}
			})
		}
	})
	dir := writeFiles(t, map[string]string{"kedgr.yml": accessManifest, "kedgr.test.yml": `apps:
  api:
    roles:
      web:
        access: null
  dashboard:
    hostnames:
      - hostname: replacement.example.com
        service: web
        port: 80
ingress:
  cloudflare:
    access: null
`})
	m, err := Load(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"access"`) {
		t.Fatalf("overlay failed to remove access: %s", b)
	}
	if hosts := m.Apps["dashboard"].Hostnames; len(hosts) != 1 || hosts[0].Hostname != "replacement.example.com" {
		t.Fatalf("list not replaced: %+v", hosts)
	}
	base, err := Load(dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(base)
	if strings.Count(string(b), `"access":"family"`) != 2 {
		t.Fatal("overlay changed base references")
	}
	for _, value := range []string{`"access":null`, `"access":""`} {
		if _, err := DecodeJSON([]byte(strings.Replace(accessManifest, `"access":"family"`, value, 1))); err == nil {
			t.Fatalf("accepted %s", value)
		}
	}
}

func TestAccessKeysAndSchemas(t *testing.T) {
	compose, ok := keyAt("apps.<name>.hostnames[].access")
	if !ok || compose.Applies != "compose" {
		t.Errorf("Compose Access applicability = %q", compose.Applies)
	}
	_, row, found := strings.Cut(ReferenceMarkdown(), "| `hostnames[].access` |")
	row, _, _ = strings.Cut(row, "\n")
	if !found || !strings.HasPrefix(strings.TrimSpace(row), "compose |") {
		t.Errorf("Compose Access reference row lacks applicability: %s", row)
	}
	paths := []string{"ingress.cloudflare.access", "ingress.cloudflare.access.login", "ingress.cloudflare.access.session", "ingress.cloudflare.access.policies", "ingress.cloudflare.access.policies.<name>", "ingress.cloudflare.access.policies.<name>.emails", "ingress.cloudflare.access.policies.<name>.email_domains", "apps.<name>.roles.<role>.access", "apps.<name>.hostnames[].access"}
	guide, err := os.ReadFile("../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	const since = "3.2.0-rc.2"
	for _, path := range paths {
		key, ok := keyAt(path)
		if !ok {
			t.Errorf("%s missing: %+v", path, key)
			continue
		}
		if key.Since != since {
			t.Errorf("%s Since = %q, want %q", path, key.Since, since)
			continue
		}
		ref, err := ReferenceText(key.Section)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(ref), " "), "Needs 3.2.0-rc.2 or later") {
			t.Errorf("CLI reference lacks release guidance for %s", path)
		}
		if !strings.Contains(string(guide), key.Description) {
			t.Errorf("generated guide lacks %s", path)
		}
	}
	for _, overlay := range []bool{false, true} {
		s := schemaOf(t, overlay)
		for _, path := range [][]string{{"ingress", "cloudflare", "access"}, {"apps", "*", "roles", "*", "access"}, {"apps", "*", "hostnames", "[]", "access"}} {
			n := at(t, s, path...)
			if acceptsNull(n) != (overlay && !slices.Contains(path, "[]")) {
				t.Errorf("nullable %v overlay=%v", path, overlay)
			}
		}
		a := withoutNull(at(t, s, "ingress", "cloudflare", "access"))
		if overlay && a["required"] != nil {
			t.Error("overlay requires Access keys")
		}
		login := withoutNull(at(t, a, "login"))
		if login["minItems"] != float64(1) || login["maxItems"] != float64(1) || !slices.Equal(stringsOf(at(t, login, "[]")["enum"]), []string{"onetimepin"}) {
			t.Errorf("login constraints: %v", login)
		}
		session := withoutNull(at(t, a, "session"))
		if session["default"] != "168h" || !strings.Contains(session["description"].(string), "720h") {
			t.Errorf("session: %v", session)
		}
		policies := withoutNull(at(t, a, "policies"))
		if !overlay && policies["minProperties"] != float64(1) {
			t.Errorf("policies empty: %v", policies)
		}
		if policies["propertyNames"].(map[string]any)["pattern"] != identifier.String() {
			t.Error("policy names lack grammar")
		}
		policy := withoutNull(at(t, policies, "*"))
		if !overlay && len(policy["anyOf"].([]any)) != 2 {
			t.Error("policy permits no selectors")
		}
		if overlay && policy["required"] != nil {
			t.Error("partial policy overlay refused")
		}
		for _, key := range []string{"emails", "email_domains"} {
			list := withoutNull(at(t, policy, key))
			if list["uniqueItems"] != true {
				t.Errorf("%s lacks unique selectors", key)
			}
		}
	}
}
