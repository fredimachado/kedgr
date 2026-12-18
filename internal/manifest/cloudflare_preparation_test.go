package manifest

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const preparationBase = `project: demo
network: demo
ingress:
  cloudflare:
    dns: true
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: nginx
    roles:
      web:
        port: 80
`

func preparationFiles(t *testing.T, base, overlay string) string {
	t.Helper()
	dir := t.TempDir()
	for name, contents := range map[string]string{"kedgr.yml": base, "kedgr.prod.yml": overlay} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, []byte(contents)) {
				t.Errorf("%s changed: %q, %v", name, got, err)
			}
		})
	}
	return dir
}

func TestCloudflarePreparationPreservesValidation(t *testing.T) {
	dir := preparationFiles(t, preparationBase, "{}\n")
	prep, err := PrepareCloudflare(dir, "prod")
	if err != nil || !prep.MissingAccount || !prep.MissingSecret {
		t.Fatalf("omitted fields: %+v, %v", prep, err)
	}
	if _, err := LoadDetailed(dir, "prod"); err == nil {
		t.Fatal("ordinary loader accepted omissions")
	}
	for _, base := range []string{preparationBase + "unknown: true\n", strings.Replace(preparationBase, "port: 80", "port: -1", 1)} {
		dir := preparationFiles(t, base, "{}\n")
		_, err := PrepareCloudflare(dir, "prod")
		var problems Problems
		if !errors.As(err, &problems) || len(problems) == 0 || problems[0].File != "kedgr.yml" || problems[0].Line == 0 {
			t.Fatalf("validation/location lost: %#v, %v", problems, err)
		}
	}
}

func TestCloudflarePreparationEffectiveOverlay(t *testing.T) {
	overlay := `ingress:
  cloudflare:
    account_id: acct
    dns: false
apps:
  api:
    roles:
      web:
        hostnames: [api.example.com]
  shop:
    kind: compose
    file: compose.yml
    hostnames:
      - {hostname: shop.example.com, service: web, port: 80}
`
	dir := preparationFiles(t, preparationBase, overlay)
	got, err := PrepareCloudflare(dir, "prod")
	want := CloudflarePreparation{Project: "demo", Environment: "prod", AccountID: "acct", MissingSecret: true, Overlay: "kedgr.prod.yml", Hosts: []string{"api.example.com", "shop.example.com"}, DNS: false}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	dev, err := PrepareCloudflare(dir, "dev")
	if err != nil || !dev.DNS || !dev.MissingAccount || len(dev.Hosts) != 0 || dev.Overlay != "kedgr.dev.yml" {
		t.Fatalf("environment isolation: %+v, %v", dev, err)
	}
}

func TestCloudflarePreparationDistinguishesOmittedValues(t *testing.T) {
	for name, overlay := range map[string]string{
		"empty account":       "ingress:\n  cloudflare:\n    account_id: \"\"\n",
		"empty secret":        "ingress:\n  cloudflare:\n    api_token_secret: \"\"\n",
		"bad account shape":   "ingress:\n  cloudflare:\n    account_id: []\n",
		"bad secret":          "ingress:\n  cloudflare:\n    api_token_secret: bad/name\n",
		"reserved secret":     "ingress:\n  cloudflare:\n    api_token_secret: TUNNEL_TOKEN\n",
		"null account":        "ingress:\n  cloudflare:\n    account_id: null\n",
		"duplicate account":   "ingress:\n  cloudflare:\n    account_id: one\n    account_id: two\n",
		"conflicting project": "project: other\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := preparationFiles(t, preparationBase, overlay)
			if _, err := PrepareCloudflare(dir, "prod"); err == nil {
				t.Fatal("explicit invalid/conflicting value accepted as omission")
			}
		})
	}
}

func TestCloudflarePreparationDeletedCredentialsMatchValidation(t *testing.T) {
	base := strings.Replace(preparationBase, "    dns: true", "    account_id: acct\n    api_token_secret: CF_TOKEN\n    dns: true", 1)
	dir := preparationFiles(t, base, "ingress:\n  cloudflare:\n    account_id: null\n    api_token_secret: null\n")
	_, loadErr := LoadDetailed(dir, "prod")
	var want Problems
	if !errors.As(loadErr, &want) || len(want) != 2 {
		t.Fatalf("ordinary validation = %#v, %v; want both credential problems", want, loadErr)
	}
	for i, problem := range want {
		if problem.File != "kedgr.prod.yml" || problem.Line != i+3 {
			t.Fatalf("ordinary validation location = %#v", problem)
		}
	}
	_, prepErr := PrepareCloudflare(dir, "prod")
	var got Problems
	if !errors.As(prepErr, &got) || !reflect.DeepEqual(got, want) {
		t.Fatalf("preparation problems = %#v, %v; want %#v", got, prepErr, want)
	}
}

func TestCloudflarePreparationRequiresExplicitImage(t *testing.T) {
	for name, image := range map[string]string{"missing": "", "unpinned": "    image: cloudflare/cloudflared\n", "malformed": "    image: '###'\n"} {
		t.Run(name, func(t *testing.T) {
			base := strings.Replace(preparationBase, "    image: cloudflare/cloudflared:2026.11.0\n", image, 1)
			dir := preparationFiles(t, base, "{}\n")
			_, err := PrepareCloudflare(dir, "prod")
			var problems Problems
			if !errors.As(err, &problems) || len(problems) == 0 || problems[0].Path != "ingress.cloudflare.image" {
				t.Fatalf("image validation lost: %#v, %v", problems, err)
			}
		})
	}
}
