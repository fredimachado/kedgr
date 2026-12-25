package deploy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// accessRequests runs fn and returns the paths under /access/ that w's client asked meanwhile, sorted.
func (w *accessWorld) accessRequests(fn func()) []string {
	w.t.Helper()
	var mu sync.Mutex
	var paths []string
	w.f.api.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if _, path, ok := strings.Cut(r.URL.Path, "/access/"); ok {
			mu.Lock()
			paths = append(paths, path)
			mu.Unlock()
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	defer func() { w.f.api.HTTP = nil }()
	fn()
	mu.Lock()
	defer mu.Unlock()
	slices.Sort(paths)
	return paths
}

func TestAccessPlanSkipsUnrelatedDetails(t *testing.T) {
	requests := func(unrelated int) []string {
		w, _, _, _, _ := sharedFamily(t, emailRule("a@example.com"))
		for i := range unrelated {
			p := w.policy(fmt.Sprintf("manual %d", i), emailRule("m@example.com"))
			w.app(fmt.Sprintf("manual %d", i), fmt.Sprintf("manual-%d.example.org", i), "24h", p.ID)
		}
		block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
		return w.accessRequests(func() {
			work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
			if len(work.Plan.Conflicts) != 0 {
				t.Fatalf("conflicts %q", work.Plan.Conflicts)
			}
		})
	}
	// The four collections, and the two policies and three applications the environment recorded.
	if none, many := requests(0), requests(30); len(none) != 9 || len(many) != len(none) {
		t.Errorf("%d Access requests with 30 unrelated pairs, %d with none, want 9: %q", len(many), len(none), many)
	}
}

// accessListGaps are the fields a list answer may lack. Each must leave the plan as it is with complete items.
var accessListGaps = map[string][]string{
	"complete items":  nil,
	"no destinations": {"destinations"},
	"no policies":     {"policies"},
	"no name":         {"name"},
	"none of them":    {"destinations", "policies", "name"},
}

func TestAccessPlanFindsForeignClaims(t *testing.T) {
	other := scope.ID{Project: "demo", Environment: "other"}
	for gap, fields := range accessListGaps {
		for _, tc := range []struct{ name, app, destination, conflict string }{
			{"unmarked", "manual", accessHost, "is used by another configuration"},
			{"unmarked, below the hostname", "manual", accessHost + "/admin", "is used by another configuration"},
			{"another environment's", cloudflare.AccessName(other, "app", accessHost), accessHost, "is managed by another hosted environment"},
		} {
			t.Run(gap+", "+tc.name, func(t *testing.T) {
				w := newAccessWorld(t)
				w.otp()
				p := w.policy("manual", emailRule("m@example.com"))
				w.app(tc.app, tc.destination, "24h", p.ID)
				w.f.cf.OmitFromLists("apps", fields...)
				w.f.cf.OmitFromLists("policies", "name")
				block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
				work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
				if want := "Access application for " + accessHost + " " + tc.conflict; !reflect.DeepEqual(work.Plan.Conflicts, []string{want}) {
					t.Errorf("conflicts %q, want %q", work.Plan.Conflicts, want)
				}
			})
		}
	}
}

// TestAccessPlanFindsClaimByUnlistedDomain gives an application the wanted hostname as its domain, which only a read by
// ID shows. The fake stores neither a domain nor a private destination, so the client's transport edits its answers.
func TestAccessPlanFindsClaimByUnlistedDomain(t *testing.T) {
	const marker = "marker.example.com"
	const private = `{"type":"private","hostname":"` + accessHost + `"}`
	for name, destinations := range map[string]string{
		"private destination":            private,
		"private and public destination": private + `,{"type":"public","uri":"` + accessUnrelated + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := newAccessWorld(t)
			w.otp()
			a := w.app("manual", marker, "24h", w.policy("manual", emailRule("m@example.com")).ID)
			w.f.api.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err != nil {
					return nil, err
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					return nil, err
				}
				domain := ""
				if strings.HasSuffix(r.URL.Path, "/access/apps/"+a.ID) {
					domain = `"domain":"` + accessHost + `",`
				}
				body = bytes.Replace(body, []byte(`"destinations":[{"type":"public","uri":"`+marker+`"}]`), []byte(domain+`"destinations":[`+destinations+`]`), 1)
				resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
				return resp, nil
			})}
			block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
			work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
			if want := []string{"Access application for " + accessHost + " is used by another configuration"}; !reflect.DeepEqual(work.Plan.Conflicts, want) {
				t.Errorf("conflicts %q, want %q", work.Plan.Conflicts, want)
			}
		})
	}
}

// TestAccessPlanFindsForeignPolicyUsers attaches an application Kedgr does not manage, on a hostname of its own, to the
// environment's policy: Kedgr must neither change the policy's members nor delete it.
func TestAccessPlanFindsForeignPolicyUsers(t *testing.T) {
	for gap, fields := range accessListGaps {
		seed := func(t *testing.T) (*accessWorld, cloudflare.AccessPolicy, cloudflare.AccessApp) {
			w := newAccessWorld(t)
			w.otp()
			family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("a@example.com"), emailRule("b@example.com"))
			w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}}, nil)
			manual := w.app("manual", "manual.example.org", "24h", family.ID)
			w.f.cf.OmitFromLists("apps", fields...)
			return w, family, manual
		}
		t.Run(gap+", update", func(t *testing.T) {
			w, _, _ := seed(t)
			for _, emails := range [][]string{{"a@example.com"}, {"a@example.com", "b@example.com", "c@example.com"}} {
				block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: emails}})
				work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
				if want := []string{"access policy family is shared with an application Kedgr does not manage"}; !reflect.DeepEqual(work.Plan.Conflicts, want) {
					t.Errorf("members %q: conflicts %q, want %q", emails, work.Plan.Conflicts, want)
				}
			}
		})
		t.Run(gap+", removal", func(t *testing.T) {
			w, family, manual := seed(t)
			work := w.plan(nil, nil, false, false)
			step := policyStep(t, work.Access, "family")
			if step.Action != accessRelease || step.Live == nil || step.Live.ID != family.ID || !slices.Equal(step.Attached, []string{manual.ID}) {
				t.Errorf("policy step %+v, want a release that names %s", step, manual.ID)
			}
		})
	}
}

// TestAccessPlanRevokesUsersFromIncompleteLists narrows a policy that two applications of the environment use.
func TestAccessPlanRevokesUsersFromIncompleteLists(t *testing.T) {
	for gap, fields := range accessListGaps {
		t.Run(gap, func(t *testing.T) {
			w, _, apiA, webA, _ := sharedFamily(t, emailRule("a@example.com"), emailRule("b@example.com"))
			w.f.cf.OmitFromLists("apps", fields...)
			block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
			work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
			attached := []string{apiA.ID, webA.ID}
			slices.Sort(attached)
			if step := policyStep(t, work.Access, "family"); step.Action != accessUpdate || !slices.Equal(step.Attached, attached) {
				t.Errorf("policy step %+v, want an update that reaches %q", step, attached)
			}
			if got, want := revoked(work.Access), []string{accessHost + "=" + apiA.ID, accessSibling + "=" + webA.ID}; !slices.Equal(got, want) {
				t.Errorf("revocations %q, want %q", got, want)
			}
		})
	}
}

// TestAccessPlanFindsUnrecordedPolicy seeds the policy a run created just before it stopped, without its record: the
// next plan uses it instead of creating a second one.
func TestAccessPlanFindsUnrecordedPolicy(t *testing.T) {
	w := newAccessWorld(t)
	w.otp()
	family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("a@example.com"))
	w.f.cf.OmitFromLists("policies", "name")
	block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
	work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
	if step := policyStep(t, work.Access, "family"); step.Action != accessKeep || step.Live == nil || step.Live.ID != family.ID {
		t.Errorf("policy step %+v, want %s kept", step, family.ID)
	}
}

// TestAccessPlanFindsRenamedPolicy checks that a recorded policy that lost Kedgr's name, and that no application of the
// plan uses, is still seen: reading it as absent would create a second one.
func TestAccessPlanFindsRenamedPolicy(t *testing.T) {
	w := newAccessWorld(t)
	w.otp()
	renamed := w.policy("renamed by hand", emailRule("a@example.com"))
	w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: renamed.ID, Created: true}}, nil)
	block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
	work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "family")}, false, false)
	if want := []string{"access policy family no longer carries Kedgr's name"}; !reflect.DeepEqual(work.Plan.Conflicts, want) {
		t.Errorf("conflicts %q, want %q", work.Plan.Conflicts, want)
	}
	if step := policyStep(t, w.plan(nil, nil, false, false).Access, "family"); step.Action != accessRelease || step.Live == nil || step.Live.ID != renamed.ID {
		t.Errorf("policy step %+v, want a release of %s", step, renamed.ID)
	}
}
