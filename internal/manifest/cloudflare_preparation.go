package manifest

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"
)

// CloudflarePreparation is read-only guidance for one environment's Cloudflare ingress.
type CloudflarePreparation struct {
	Project        string
	Environment    string
	AccountID      string
	MissingAccount bool
	MissingSecret  bool
	Overlay        string
	Hosts          []string
	DNS            bool
}

// PrepareCloudflare validates an effective manifest with placeholders only for
// omitted credential fields. It returns guidance, never a deployable manifest.
func PrepareCloudflare(dir, env string) (CloudflarePreparation, error) {
	captured, err := captureManifest(dir, env)
	if err != nil {
		return CloudflarePreparation{}, err
	}
	prep := CloudflarePreparation{Environment: env, Overlay: Files(env)[1]}
	cloudflare := preparationNode(captured.merged, "ingress", "cloudflare")
	if cloudflare == nil || cloudflare.Kind != yaml.MappingNode {
		if _, err := captured.load(env); err != nil {
			return CloudflarePreparation{}, err
		}
		return CloudflarePreparation{}, fmt.Errorf("manifest does not configure Cloudflare ingress")
	}
	for _, field := range []struct {
		key         string
		placeholder string
		missing     *bool
	}{
		{"account_id", "preparation", &prep.MissingAccount},
		{"api_token_secret", "CLOUDFLARE_API_TOKEN", &prep.MissingSecret},
	} {
		// Overlay deletion is explicit input, not an omitted credential field.
		if captured.where.overlay != nil {
			n := preparationNode(captured.where.overlay.root, "ingress", "cloudflare", field.key)
			if n != nil && isNull(n) {
				ps := Problems{{Path: "ingress.cloudflare." + field.key, Message: "invalid Cloudflare ingress"}}
				captured.where.place(ps)
				return CloudflarePreparation{}, ps
			}
		}
		if keyIndex(cloudflare, field.key) < 0 {
			*field.missing = true
			cloudflare.Content = append(cloudflare.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.key},
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.placeholder})
		}
	}
	loaded, err := captured.load(env)
	if err != nil {
		return CloudflarePreparation{}, err
	}
	m := loaded.Manifest
	prep.Project = m.Project
	if !prep.MissingAccount {
		prep.AccountID = m.Ingress.Cloudflare.AccountID
	}
	prep.DNS = m.Ingress.Cloudflare.DNS == nil || *m.Ingress.Cloudflare.DNS
	prep.Hosts = PublishedHostnames(m)
	return prep, nil
}

func preparationNode(n *yaml.Node, path ...string) *yaml.Node {
	for _, key := range path {
		_, n = child(n, key)
	}
	return n
}

// PublishedHostnames returns the sorted, distinct hostnames that the manifest's apps publish.
func PublishedHostnames(m *Manifest) []string {
	var hosts []string
	for _, app := range m.Apps {
		for _, h := range app.Hostnames {
			hosts = append(hosts, h.Hostname)
		}
		for _, role := range app.Roles {
			hosts = append(hosts, role.Hostnames...)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}
