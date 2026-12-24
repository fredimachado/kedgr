package cli

import (
	"bytes"
	"strings"
	"testing"

	"kedgr/internal/cloudflare"
)

func cloudflareColorPlan() cloudflarePlan {
	return cloudflarePlan{
		Project: "shop", Environment: "prod", Agent: "http://agent",
		Account:    cloudflare.Account{ID: "acct", Name: "Example"},
		Hosts:      []string{"app.example.com"},
		Zones:      []cloudflare.AccountZone{{Zone: cloudflare.Zone{ID: "zone", Name: "example.com"}}},
		SecretName: "CF_API_TOKEN", Action: "replace",
		Added:                 []string{"Access: Apps and Policies Write (account)", "DNS Write (example.com, zone)"},
		Retained:              []string{"Zone Read (old.example, old)"},
		Removed:               []string{"Old permission (account)"},
		unresolvedPermissions: []string{"Catalog permission"},
		additionalConsent:     true, incomplete: true, incompleteReason: "authorize Access",
	}
}

func TestCloudflareConnectTextPlain(t *testing.T) {
	var out bytes.Buffer
	writeCloudflareConnectText(&out, cloudflareColorPlan(), cliStyle{})
	const want = `Environment   shop/prod
Agent         http://agent
Account       Example (acct)
Hostnames     app.example.com
Zones         example.com (zone)
Secret        CF_API_TOKEN

Cloudflare credentials need updating.

Add account-wide permissions:
  + Access Apps and Policies Write

Added permissions:
  + DNS Write (example.com, zone)

Retained for cleanup:
  ~ Zone Read (old.example, old)

Removed permissions:
  - Old permission (account)

Permissions to verify after authorization:
  Catalog permission

Additional Cloudflare consent is required.

Preview incomplete: authorize Access
`
	if out.String() != want {
		t.Fatalf("preview = %q, want %q", out.String(), want)
	}
}

func TestCloudflareConnectTextColor(t *testing.T) {
	var out bytes.Buffer
	writeCloudflareConnectText(&out, cloudflareColorPlan(), cliStyle{color: true})
	for _, want := range []string{
		"\x1b[2mEnvironment   \x1b[0mshop/prod",
		"Example \x1b[2m(acct)\x1b[0m",
		"example.com \x1b[2m(zone)\x1b[0m",
		"\x1b[1mAdd account-wide permissions:\x1b[0m",
		"\x1b[1mAdded permissions:\x1b[0m",
		"\x1b[1mRetained for cleanup:\x1b[0m",
		"\x1b[1mRemoved permissions:\x1b[0m",
		"\x1b[1mPermissions to verify after authorization:\x1b[0m",
		"  \x1b[32m+ Access Apps and Policies Write\x1b[0m",
		"  \x1b[32m+ DNS Write (example.com, zone)\x1b[0m",
		"  \x1b[33m~ Zone Read (old.example, old)\x1b[0m",
		"  \x1b[31m- Old permission (account)\x1b[0m",
		"\x1b[33mCloudflare credentials need updating.\x1b[0m",
		"\x1b[33mAdditional Cloudflare consent is required.\x1b[0m",
		"\x1b[33mPreview incomplete: authorize Access\x1b[0m",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("preview missing %q: %q", want, out.String())
		}
	}
}

func TestCloudflareConnectTextHostileAccount(t *testing.T) {
	plan := cloudflareColorPlan()
	plan.Account.Name = "Hostile\x1b[31mAccount"
	var out bytes.Buffer
	writeCloudflareConnectText(&out, plan, cliStyle{})
	if strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), terminalSafe(plan.Account.Name)) {
		t.Fatalf("unsafe account: %q", out.String())
	}
}

func TestCloudflareCredentialMenuAndPrompt(t *testing.T) {
	for _, color := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "color"}[color], func(t *testing.T) {
			s := cliStyle{color: color}
			var out bytes.Buffer
			writeCloudflareCredentialMenu(&out, s)
			want := "Cloudflare\nThis environment uses managed Cloudflare ingress.\n\n  1. Sign in with Cloudflare\n  2. Enter an existing API token\n  3. Configure later\n"
			prompt := "Authorize additional Cloudflare permissions? [y/N] "
			choice := "Choose [1-3]: "
			if color {
				want = "\x1b[1mCloudflare\x1b[0m\nThis environment uses managed Cloudflare ingress.\n\n  \x1b[36m1.\x1b[0m Sign in with Cloudflare\n  \x1b[36m2.\x1b[0m Enter an existing API token\n  \x1b[36m3.\x1b[0m Configure later\n"
				prompt = "Authorize additional Cloudflare permissions? \x1b[36m[y/N]\x1b[0m "
				choice = "Choose \x1b[36m[1-3]\x1b[0m: "
			}
			if out.String() != want {
				t.Errorf("menu = %q, want %q", out.String(), want)
			}
			if got := styleCloudflarePrompt(s, "Authorize additional Cloudflare permissions? [y/N] "); got != prompt {
				t.Errorf("prompt = %q, want %q", got, prompt)
			}
			if got := styleCloudflarePrompt(s, "Choose [1-3]: "); got != choice {
				t.Errorf("choice = %q, want %q", got, choice)
			}
		})
	}
}
