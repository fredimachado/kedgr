package agentclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/scope"
)

func TestHostedEnvironmentsDistinguishesMissingDeniedAndInvalid(t *testing.T) {
	ids := []scope.ID{{Project: "demo", Environment: "prod"}, {Project: "shop", Environment: "prod"}}
	want := []scope.ID{{Project: "demo", Environment: "prod"}, {Project: "remote", Environment: "dev"}}
	const good = `["demo/prod","remote/dev"]`
	for _, tc := range []struct {
		name, firstToken, secondToken string
		firstStatus, secondStatus     int
		firstBody, secondBody         string
		wantCalls                     []string
		wantErr                       string
		invalid, unavailable, empty   bool
	}{
		{name: "first success stops", firstToken: "first-secret", secondToken: "second-secret", firstStatus: 200, firstBody: good, wantCalls: []string{"demo:first-secret"}},
		{name: "empty listing", firstToken: "first-secret", firstStatus: 200, firstBody: `[]`, wantCalls: []string{"demo:first-secret"}, empty: true},
		{name: "missing first", secondToken: "second-secret", secondStatus: 200, secondBody: good, wantCalls: []string{"shop:second-secret"}},
		{name: "unauthorized first", firstToken: "first-secret", secondToken: "second-secret", firstStatus: 401, secondStatus: 200, secondBody: good, wantCalls: []string{"demo:first-secret", "shop:second-secret"}},
		{name: "forbidden first", firstToken: "first-secret", secondToken: "second-secret", firstStatus: 403, secondStatus: 200, secondBody: good, wantCalls: []string{"demo:first-secret", "shop:second-secret"}},
		{name: "unsupported stops", firstToken: "first-secret", secondToken: "second-secret", firstStatus: 404, secondStatus: 200, secondBody: good, wantCalls: []string{"demo:first-secret"}, unavailable: true},
		{name: "denied exhausted", firstToken: "first-secret", firstStatus: 401, wantCalls: []string{"demo:first-secret"}, wantErr: "no token"},
		{name: "all denied", firstToken: "first-secret", secondToken: "second-secret", firstStatus: 401, secondStatus: 403, wantCalls: []string{"demo:first-secret", "shop:second-secret"}, wantErr: "agent returned HTTP 403"},
		{name: "missing exhausted", wantErr: "no token"},
		{name: "server failure stops", firstToken: "first-secret", secondToken: "second-secret", firstStatus: 503, firstBody: "first-secret", wantCalls: []string{"demo:first-secret"}, wantErr: "agent returned HTTP 503"},
		{name: "null", firstBody: `null`},
		{name: "invalid JSON", firstBody: `["demo/prod"`},
		{name: "object", firstBody: `{}`},
		{name: "null item", firstBody: `[null]`},
		{name: "invalid name", firstBody: `["private-response-secret"]`},
		{name: "long pair", firstBody: `["` + strings.Repeat("p", 30) + `/` + strings.Repeat("e", 30) + `"]`},
		{name: "trailing JSON", firstBody: good + `[]`},
		{name: "oversized", firstBody: good + strings.Repeat(" ", 1<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, resolver := range []bool{false, true} {
				t.Run(fmt.Sprintf("resolver=%v", resolver), func(t *testing.T) {
					if tc.firstStatus == 0 && tc.firstBody != "" {
						tc.firstStatus, tc.firstToken, tc.secondToken, tc.invalid = 200, "first-secret", "second-secret", true
						tc.wantCalls = []string{"demo:first-secret"}
					}
					t.Setenv("HOSTED_FIRST_TOKEN", tc.firstToken)
					t.Setenv("HOSTED_SECOND_TOKEN", tc.secondToken)
					var mu sync.Mutex
					var calls []string
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if strings.Contains(r.URL.Path, "/v1/environments/") {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						var project string
						var status int
						var body string
						switch r.URL.Path {
						case "/prefix/v1/projects/demo/environments/prod/cluster/environments":
							project, status, body = "demo", tc.firstStatus, tc.firstBody
						case "/prefix/v1/projects/shop/environments/prod/cluster/environments":
							project, status, body = "shop", tc.secondStatus, tc.secondBody
						default:
							w.WriteHeader(http.StatusNotFound)
							return
						}
						mu.Lock()
						calls = append(calls, project+":"+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
						mu.Unlock()
						if status == 0 {
							status = 500
						}
						w.WriteHeader(status)
						fmt.Fprint(w, body)
					}))
					defer server.Close()
					config := writeConfig(t, fmt.Sprintf(`{"projects":{"demo":{"environments":{"prod":{"url":%q,"token_env":"HOSTED_FIRST_TOKEN"}}},"shop":{"environments":{"prod":{"url":%q,"token_env":"HOSTED_SECOND_TOKEN"}}}}}`, server.URL+"/prefix", server.URL+"/prefix"))
					var got []scope.ID
					var err error
					if resolver {
						got, err = HostedEnvironmentsWithResolver(context.Background(), server.Client(), ids, func(id scope.ID) (*Target, error) {
							return ResolveContext(context.Background(), config, Selector{Project: id.Project, Environment: id.Environment})
						})
					} else {
						got, err = HostedEnvironments(context.Background(), server.Client(), config, ids)
					}
					mu.Lock()
					actualCalls := append([]string(nil), calls...)
					mu.Unlock()
					if !reflect.DeepEqual(actualCalls, tc.wantCalls) {
						t.Errorf("calls = %v, want %v", actualCalls, tc.wantCalls)
					}
					switch {
					case tc.invalid:
						if !errors.Is(err, ErrInvalidResponse) {
							t.Errorf("error = %v, want invalid response", err)
						}
					case tc.unavailable:
						if !errors.Is(err, ErrListingUnavailable) {
							t.Errorf("error = %v, want unavailable", err)
						}
					case tc.wantErr != "":
						if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
							t.Errorf("error = %v, want %q", err, tc.wantErr)
						}
					case tc.empty:
						if err != nil || got == nil || len(got) != 0 {
							t.Errorf("empty listing: %v, %v", got, err)
						}
					default:
						if err != nil || !reflect.DeepEqual(got, want) {
							t.Errorf("got %v, %v; want %v", got, err, want)
						}
					}
					if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), tc.firstBody) && tc.firstBody != "") {
						t.Errorf("error exposed response or credential: %v", err)
					}
				})
			}
		})
	}
	t.Run("transport failure stops safely", func(t *testing.T) {
		t.Setenv("HOSTED_FIRST_TOKEN", "first-secret")
		t.Setenv("HOSTED_SECOND_TOKEN", "second-secret")
		config := writeConfig(t, `{"projects":{"demo":{"environments":{"prod":{"url":"http://localhost/prefix","token_env":"HOSTED_FIRST_TOKEN"}}},"shop":{"environments":{"prod":{"url":"http://localhost/prefix","token_env":"HOSTED_SECOND_TOKEN"}}}}}`)
		calls := 0
		client := &http.Client{Transport: operationTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("private transport first-secret")
		})}
		_, err := HostedEnvironments(context.Background(), client, config, ids)
		if calls != 1 || err == nil || !strings.Contains(err.Error(), "connection failed") || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "private transport") {
			t.Errorf("calls %d, error %v", calls, err)
		}
	})
}
