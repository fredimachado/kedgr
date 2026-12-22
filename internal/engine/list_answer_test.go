package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

// A Docker list is a JSON array. null is no list: it is a malformed answer, never an empty one, so a reader cannot take a
// broken answer for "nothing there" (r1 F6). [] is an empty list. Both decoders that read Docker lists check it: the
// containers and images a prune inventories, a Compose project's containers, and the published ports and nodes read with
// get.
func TestADockerListAnswerMustBeAnArray(t *testing.T) {
	lists := []struct {
		name string
		read func(context.Context, *testDocker) (int, error)
	}{
		{"containers", func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.InventoryContainers(ctx)
			return len(x), err
		}},
		{"images", func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.InventoryImages(ctx)
			return len(x), err
		}},
		{"compose containers", func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.ComposeContainers(ctx, "shop-db")
			return len(x), err
		}},
		{"published ports", func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.PublishedPorts(ctx)
			return len(x), err
		}},
		{"nodes", func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.Nodes(ctx)
			return len(x), err
		}},
	}
	// A body is one JSON value: []null and [] followed by anything else are malformed too (r2 F8).
	for _, answer := range []string{"null", " null\n", "[]", " []\n", "[]null", "[] garbage"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, answer) }))
		e := testEngine(&http.Client{Transport: rewriteTransport{base: s.URL}})
		for _, l := range lists {
			n, err := l.read(context.Background(), e)
			if empty := answer == "[]" || answer == " []\n"; empty && (err != nil || n != 0) {
				t.Errorf("%s from %q: %d %v, want an empty list", l.name, answer, n, err)
			} else if !empty && err == nil {
				t.Errorf("%s from %q: %d items and no error, want a malformed answer", l.name, answer, n)
			}
		}
		s.Close()
	}
}

func TestPublishedPortsPublisher(t *testing.T) {
	read := func(t *testing.T, status int, body string) ([]PublishedPort, error) {
		t.Helper()
		calls := 0
		e := fakeEngine(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != http.MethodGet || r.URL.Path != "/v1.44/containers/json" || r.URL.RawQuery != "" {
				t.Errorf("unexpected Docker request %s %s", r.Method, r.URL.RequestURI())
				return response(http.StatusNotFound, `{}`), nil
			}
			return response(status, body), nil
		})
		ports, err := e.PublishedPorts(context.Background())
		if calls != 1 {
			t.Errorf("Docker request count = %d, want 1", calls)
		}
		return ports, err
	}

	const (
		validDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		otherID     = "sha256:9999" + "000000000000000000000000000000000000000000000000000000000000"
	)

	t.Run("multi-port and two containers", func(t *testing.T) {
		body := `[
			{
				"Id": "1111111111111111111111111111111111111111111111111111111111111111",
				"Names": ["/other/test-db", "/test-db_1"],
				"Image": "postgres:16",
				"ImageID": "` + otherID + `",
				"Ports": [
					{"IP": "0.0.0.0", "PrivatePort": 5432, "PublicPort": 5432, "Type": "tcp"},
					{"PrivatePort": 8080, "Type": "tcp"},
					{"IP": "127.0.0.1", "PrivatePort": 5433, "PublicPort": 0, "Type": "tcp"},
					{"IP": "::", "PrivatePort": 5432, "PublicPort": 15432, "Type": "udp"}
				]
			},
			{
				"Id": "2222222222222222222222222222222222222222222222222222222222222222",
				"Names": ["/ryuk-01"],
				"Image": "testcontainers/ryuk:0.11.0",
				"ImageID": "sha256:` + validDigest + `",
				"Ports": [
					{"IP": "0.0.0.0", "PrivatePort": 8080, "PublicPort": 32798, "Type": "tcp"}
				]
			},
			{
				"Names": ["/no-ports"],
				"Image": "alpine:3.20",
				"Ports": null
			}
		]`
		got, err := read(t, http.StatusOK, body)
		if err != nil {
			t.Fatalf("PublishedPorts error: %v", err)
		}
		want := []PublishedPort{
			{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db_1", Image: "postgres"},
			{IP: "::", PublicPort: 15432, Type: "udp", Container: "test-db_1", Image: "postgres"},
			{IP: "0.0.0.0", PublicPort: 32798, Type: "tcp", Container: "ryuk-01", Image: "testcontainers/ryuk"},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("PublishedPorts =\n%+v\nwant:\n%+v", got, want)
		}
	})

	t.Run("names", func(t *testing.T) {
		name128 := strings.Repeat("a", 128)
		name129 := strings.Repeat("a", 129)
		longInvalid := strings.Repeat("a", 40) + " canary"
		cases := []struct {
			name      string
			namesJSON string // empty string omits the Names member
			want      string
		}{
			{name: "slash-free valid", namesJSON: `["test-db"]`, want: "test-db"},
			{name: "docker punctuation", namesJSON: `["/a_b.c-1"]`, want: "a_b.c-1"},
			{name: "128 chars", namesJSON: `["/` + name128 + `"]`, want: name128},
			{name: "alias only", namesJSON: `["/web/db"]`, want: ""},
			{name: "missing", namesJSON: "", want: ""},
			{name: "null", namesJSON: `null`, want: ""},
			{name: "empty array", namesJSON: `[]`, want: ""},
			{name: "empty string", namesJSON: `[""]`, want: ""},
			{name: "mistyped string", namesJSON: `"/test-db"`, want: ""},
			{name: "mistyped number", namesJSON: `123`, want: ""},
			{name: "mixed type array", namesJSON: `["/test-db", 123]`, want: ""},
			{name: "leading hyphen", namesJSON: `["/-bad"]`, want: ""},
			{name: "leading dot", namesJSON: `["/.bad"]`, want: ""},
			{name: "leading underscore", namesJSON: `["/_bad"]`, want: ""},
			{name: "embedded slash", namesJSON: `["/bad/name"]`, want: ""},
			{name: "escaped newline", namesJSON: `["/test-db\ncanary"]`, want: ""},
			{name: "escaped ansi", namesJSON: `["/test-db\u001bcanary"]`, want: ""},
			{name: "trailing invalid after valid prefix", namesJSON: `["/` + longInvalid + `"]`, want: ""},
			{name: "129 chars", namesJSON: `["/` + name129 + `"]`, want: ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				namesField := ""
				if tc.namesJSON != "" {
					namesField = `"Names":` + tc.namesJSON + `,`
				}
				body := `[{` + namesField + `"Id":"deadbeef00001111","Image":"postgres:16","ImageID":"` + otherID + `","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`
				got, err := read(t, http.StatusOK, body)
				if err != nil {
					t.Fatalf("PublishedPorts error: %v", err)
				}
				want := []PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: tc.want, Image: "postgres"}}
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			})
		}
	})

	t.Run("images", func(t *testing.T) {
		cases := []struct {
			name  string
			image string
			want  string
		}{
			{name: "docker hub library", image: "docker.io/library/postgres:16", want: "postgres"},
			{name: "docker hub org", image: "testcontainers/ryuk:0.11.0", want: "testcontainers/ryuk"},
			{name: "private registry with port", image: "registry.example.com:5000/team/app:1.2", want: "registry.example.com:5000/team/app"},
			{name: "valid sha256 pin", image: "registry.example.com:5000/team/app@sha256:" + validDigest, want: "registry.example.com:5000/team/app"},
			{name: "tag plus pin", image: "registry.example.com:5000/team/app:1.2@sha256:" + validDigest, want: "registry.example.com:5000/team/app"},
			{name: "registry named sha256 with port", image: "sha256:5000/team/app:1", want: "sha256:5000/team/app"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := `[{"Names":["/test-db"],"Image":"` + tc.image + `","ImageID":"` + otherID + `","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`
				got, err := read(t, http.StatusOK, body)
				if err != nil {
					t.Fatalf("PublishedPorts error: %v", err)
				}
				want := []PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: tc.want}}
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			})
		}
	})

	t.Run("identifiers", func(t *testing.T) {
		fullHex := "abcdef123456" + strings.Repeat("0", 52)
		fullID := "sha256:" + fullHex
		cases := []struct {
			name    string
			image   string
			imageID string
			want    string
		}{
			{name: "abbreviated bare hex matches ImageID", image: "abcdef123456", imageID: fullID, want: ""},
			{name: "abbreviated sha256 matches ImageID", image: "sha256:abcd", imageID: fullID, want: ""},
			{name: "full sha256 matches ImageID", image: fullID, imageID: fullID, want: ""},
			{name: "bare 64-hex matches ImageID", image: fullHex, imageID: fullID, want: ""},
			{name: "hex-looking repository with different ImageID", image: "abcdef123456", imageID: otherID, want: "abcdef123456"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := `[{"Names":["/test-db"],"Image":"` + tc.image + `","ImageID":"` + tc.imageID + `","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`
				got, err := read(t, http.StatusOK, body)
				if err != nil {
					t.Fatalf("PublishedPorts error: %v", err)
				}
				want := []PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: tc.want}}
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			})
		}
	})

	t.Run("optional ImageID", func(t *testing.T) {
		cases := []struct {
			name        string
			image       string
			imageIDJSON string // empty string omits the ImageID member
			want        string
		}{
			{name: "absent ImageID", image: "postgres:16", imageIDJSON: "", want: "postgres"},
			{name: "null ImageID", image: "postgres:16", imageIDJSON: `null`, want: "postgres"},
			{name: "empty ImageID", image: "postgres:16", imageIDJSON: `""`, want: "postgres"},
			{name: "mistyped ImageID number", image: "postgres:16", imageIDJSON: `123`, want: "postgres"},
			{name: "mistyped ImageID array", image: "postgres:16", imageIDJSON: `["sha256:abc"]`, want: "postgres"},
			{name: "standalone full digest without ImageID", image: "sha256:" + validDigest, imageIDJSON: "", want: ""},
			{name: "standalone bare 64-hex without ImageID", image: validDigest, imageIDJSON: "", want: ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				idField := ""
				if tc.imageIDJSON != "" {
					idField = `,"ImageID":` + tc.imageIDJSON
				}
				body := `[{"Names":["/test-db"],"Image":"` + tc.image + `"` + idField + `,"Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`
				got, err := read(t, http.StatusOK, body)
				if err != nil {
					t.Fatalf("PublishedPorts error: %v", err)
				}
				want := []PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: tc.want}}
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			})
		}
	})

	t.Run("image refusals", func(t *testing.T) {
		longPrefix := strings.Repeat("a", 60)
		cases := []struct {
			name      string
			imageJSON string // empty string omits the Image member
		}{
			{name: "missing", imageJSON: ""},
			{name: "null", imageJSON: `null`},
			{name: "empty", imageJSON: `""`},
			{name: "wrong type number", imageJSON: `123`},
			{name: "wrong type array", imageJSON: `["postgres:16"]`},
			{name: "malformed digest", imageJSON: `"postgres@sha256:bad"`},
			{name: "bad uppercase path", imageJSON: `"team/UPPER:1"`},
			{name: "double slash path", imageJSON: `"a//b:1"`},
			{name: "credentials", imageJSON: `"user:pass@registry.example.com/app:1"`},
			{name: "escaped newline", imageJSON: `"postgres\ncanary"`},
			{name: "escaped ansi", imageJSON: `"postgres\u001bcanary"`},
			{name: "invalid canary after valid long prefix", imageJSON: `"` + longPrefix + `/app:1\ncanary"`},
			{name: "invalid digest after valid long prefix", imageJSON: `"` + longPrefix + `/app@sha256:bad"`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				imageField := ""
				if tc.imageJSON != "" {
					imageField = `"Image":` + tc.imageJSON + `,`
				}
				body := `[{"Names":["/test-db"],` + imageField + `"ImageID":"` + otherID + `","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`
				got, err := read(t, http.StatusOK, body)
				if err != nil {
					t.Fatalf("PublishedPorts error: %v", err)
				}
				want := []PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: ""}}
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			})
		}
	})

	t.Run("nested port fields cannot inject publisher", func(t *testing.T) {
		var direct PublishedPort
		if err := json.Unmarshal([]byte(`{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp","Container":"injected-name","Image":"injected/image"}`), &direct); err != nil {
			t.Fatalf("Unmarshal PublishedPort error: %v", err)
		}
		if direct.Container != "" || direct.Image != "" {
			t.Fatalf("Unmarshal populated derived fields: %+v", direct)
		}

		body := `[
			{
				"Ports": [
					{"IP": "0.0.0.0", "PublicPort": 5432, "Type": "tcp", "Container": "injected-name", "Image": "injected/image"}
				]
			},
			{
				"Names": ["/real-db"],
				"Image": "postgres:16",
				"Ports": [
					{"IP": "0.0.0.0", "PublicPort": 5433, "Type": "tcp", "Container": "injected-name", "Image": "injected/image"}
				]
			}
		]`
		got, err := read(t, http.StatusOK, body)
		if err != nil {
			t.Fatalf("PublishedPorts error: %v", err)
		}
		want := []PublishedPort{
			{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "", Image: ""},
			{IP: "0.0.0.0", PublicPort: 5433, Type: "tcp", Container: "real-db", Image: "postgres"},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("extra and differently cased fields", func(t *testing.T) {
		body := `[{"names":["/test-db"],"image":"postgres:16","imageid":"` + otherID + `","Extra":{"ignored":true},"Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp","Extra":1}]}]`
		got, err := read(t, http.StatusOK, body)
		if err != nil {
			t.Fatalf("PublishedPorts error: %v", err)
		}
		want := []PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: "postgres"}}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("whole-inventory failures", func(t *testing.T) {
		cases := []struct {
			name   string
			status int
			body   string
		}{
			{
				name:   "core port type error",
				status: http.StatusOK,
				body:   `[{"Names":["/test-db"],"Image":"postgres:16","Ports":[{"IP":"0.0.0.0","PublicPort":"5432","Type":"tcp"}]}]`,
			},
			{
				name:   "malformed json unescaped newline",
				status: http.StatusOK,
				body:   "[{\"Names\":[\"/test-db\ncanary\"],\"Image\":\"postgres:16\",\"Ports\":[{\"IP\":\"0.0.0.0\",\"PublicPort\":5432,\"Type\":\"tcp\"}]}]",
			},
			{
				name:   "non-200 status",
				status: http.StatusInternalServerError,
				body:   `{"message":"boom"}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := read(t, tc.status, tc.body)
				if err == nil {
					t.Fatalf("PublishedPorts = %+v, nil; want error", got)
				}
				if len(got) != 0 {
					t.Fatalf("PublishedPorts returned %+v alongside error %v", got, err)
				}
			})
		}
	})
}

// The service and container inventories can prove that nothing is left, so only a complete list on HTTP 200 is one (#763).
func TestProofInventoriesRequireHTTP200(t *testing.T) {
	const clientTimeout = 5 * time.Second
	inventories := []struct {
		name, uri, populated string
		read                 func(context.Context, *testDocker) (int, error)
	}{
		{"services", "/v1.44/services", `[{"ID":"svc1"}]`, func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.InventoryServices(ctx)
			return len(x), err
		}},
		{"containers", "/v1.44/containers/json?all=1", `[{"Id":"c1"}]`, func(ctx context.Context, d *testDocker) (int, error) {
			x, err := d.InventoryContainers(ctx)
			return len(x), err
		}},
	}
	for _, inventory := range inventories {
		// read answers one inventory request with status and body, and returns what the reader made of it.
		read := func(t *testing.T, status int, body io.Reader) (int, error) {
			t.Helper()
			closes := 0
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != inventory.uri {
					t.Errorf("request %s %s, want GET %s", r.Method, r.URL.RequestURI(), inventory.uri)
				}
				resp := response(status, "")
				resp.Body = closingBody{body, &closes}
				return resp, nil
			})
			e.http.Timeout = clientTimeout
			n, err := inventory.read(t.Context(), e)
			if closes == 0 {
				t.Error("response body left open")
			}
			return n, err
		}
		for _, status := range []int{http.StatusOK, http.StatusAccepted, http.StatusPartialContent, http.StatusNotFound, http.StatusInternalServerError} {
			for want, body := range []string{"[]", inventory.populated} {
				t.Run(fmt.Sprintf("%s %d with %d rows", inventory.name, status, want), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						n, err := read(t, status, strings.NewReader(body))
						if status == http.StatusOK {
							if err != nil || n != want {
								t.Errorf("complete list = %d rows, %v; want %d", n, err, want)
							}
							return
						}
						var refused *StatusError
						var request *RequestError
						if n != 0 || !errors.As(err, &refused) || refused.Code != status || !errors.As(err, &request) || request.RequestDeadline() != clientTimeout {
							t.Errorf("%d rows, error = %#v; want none, status %d and the %v deadline", n, err, status, clientTimeout)
						}
					})
				})
			}
		}
		for name, tc := range map[string]struct {
			body io.Reader
			want string
		}{
			"null":            {strings.NewReader("null"), "invalid Docker response"},
			"no body":         {strings.NewReader(""), "invalid Docker response"},
			"cut list":        {strings.NewReader(strings.TrimSuffix(inventory.populated, "]")), "invalid Docker response"},
			"trailing answer": {strings.NewReader("[] []"), "invalid Docker response"},
			"failed read":     {io.MultiReader(strings.NewReader("[]"), iotest.ErrReader(io.ErrUnexpectedEOF)), "Docker response read failed"},
		} {
			t.Run(inventory.name+" "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					if _, err := read(t, http.StatusOK, tc.body); err == nil || err.Error() != tc.want {
						t.Errorf("error = %v, want %q", err, tc.want)
					}
				})
			})
		}
		t.Run(inventory.name+" transport failure", func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })
			if _, err := inventory.read(t.Context(), e); !errors.Is(err, ErrTransport) {
				t.Errorf("error = %v, want ErrTransport", err)
			}
		})
		t.Run(inventory.name+" canceled", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				cancel()
				return nil, r.Context().Err()
			})
			if _, err := inventory.read(ctx, e); !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v, want context.Canceled", err)
			}
		})
	}
}
