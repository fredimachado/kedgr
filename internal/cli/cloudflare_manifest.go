package cli

import (
	"fmt"
	"strings"

	"kedgr/internal/manifest"
	"kedgr/internal/scope"

	"go.yaml.in/yaml/v3"
)

func cloudflareManifestSnippet(prep manifest.CloudflarePreparation, accountID string) (string, error) {
	if !scope.ValidEnvironment(prep.Environment) || prep.Overlay != manifest.Files(prep.Environment)[1] {
		return "", fmt.Errorf("invalid Cloudflare preparation target")
	}
	if !prep.MissingAccount && accountID != "" && accountID != prep.AccountID {
		return "", fmt.Errorf("Cloudflare account conflicts with manifest") //nolint:staticcheck // Cloudflare is a proper name.
	}
	if !prep.MissingAccount && !prep.MissingSecret {
		return "", nil
	}
	var doc struct {
		Ingress struct {
			Cloudflare struct {
				AccountID      string `yaml:"account_id,omitempty"`
				APITokenSecret string `yaml:"api_token_secret,omitempty"`
			} `yaml:"cloudflare"`
		} `yaml:"ingress"`
	}
	placeholder := prep.MissingAccount && accountID == ""
	if prep.MissingAccount {
		if placeholder {
			accountID = "<YOUR_CLOUDFLARE_ACCOUNT_ID>"
		}
		doc.Ingress.Cloudflare.AccountID = accountID
	}
	if prep.MissingSecret {
		doc.Ingress.Cloudflare.APITokenSecret = "CLOUDFLARE_API_TOKEN"
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Cloudflare configuration is incomplete.\nAdd the following fields under the ingress.cloudflare mapping in %s and run connect again.\n", prep.Overlay)
	if placeholder {
		out.WriteString("Replace <YOUR_CLOUDFLARE_ACCOUNT_ID> with your Cloudflare account ID.\n")
	}
	out.WriteByte('\n')
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(doc); err != nil {
		return "", err
	}
	if err := encoder.Close(); err != nil {
		return "", err
	}
	return out.String(), nil
}
