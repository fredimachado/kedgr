package agent

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
)

func TestAccessNullsAndOverlayRemoval(t *testing.T) {
	for _, field := range []string{
		`"ingress":{"cloudflare":{"access":null}}`,
		`"ingress":{"cloudflare":{"access":{"login":null}}}`,
		`"ingress":{"cloudflare":{"access":{"login":[null]}}}`,
		`"ingress":{"cloudflare":{"access":{"session":null}}}`,
		`"ingress":{"cloudflare":{"access":{"policies":null}}}`,
		`"ingress":{"cloudflare":{"access":{"policies":{"family":null}}}}`,
		`"ingress":{"cloudflare":{"access":{"policies":{"family":{"emails":null}}}}}`,
		`"ingress":{"cloudflare":{"access":{"policies":{"family":{"emails":[null]}}}}}`,
		`"ingress":{"cloudflare":{"access":{"policies":{"family":{"email_domains":null}}}}}`,
		`"apps":{"api":{"roles":{"web":{"access":null}}}}`,
		`"apps":{"dashboard":{"hostnames":[{"access":null}]}}`,
	} {
		for _, plan := range []bool{false, true} {
			for _, optional := range []bool{false, true} {
				body := `{"manifest":{` + field + `}}`
				r := httptest.NewRequest("POST", "/", strings.NewReader(body))
				if plan {
					r = asPlan(r)
				}
				var req api.DeployRequest
				decode := decodeBody
				if optional {
					decode = decodeOptionalBody
				}
				err := decode(httptest.NewRecorder(), r, &req)
				var problems manifest.Problems
				if !errors.As(err, &problems) || len(problems) == 0 || !strings.Contains(problems[0].Message, "must not be null") {
					t.Errorf("plan=%v optional=%v %s: %v", plan, optional, field, err)
				}
			}
		}
	}
	for _, field := range []string{``, `"ingress":{"cloudflare":{}}`, `"apps":{"api":{"roles":{"web":{}}}}`} {
		r := asPlan(httptest.NewRequest("POST", "/", strings.NewReader(`{"manifest":{`+field+`}}`)))
		var req api.DeployRequest
		if err := decodeBody(httptest.NewRecorder(), r, &req); err != nil {
			t.Fatalf("omitted Access: %v", err)
		}
		if !req.DryRun {
			t.Fatal("lost approval planning")
		}
	}
}
