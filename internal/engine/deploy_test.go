package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/registrycheck"
)

func TestResolveImageClassifiesRegistryFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		message string
		want    string
	}{
		{"unauthorized", 401, "private-canary", "registry refused the credentials"},
		{"forbidden", 403, "private-canary", "registry refused the credentials"},
		{"missing", 404, "private-canary", "image tag not found"},
		{"engine unauthorized", 500, "Head https://private-canary/v2/web/manifests/v1: unauthorized: authentication required", "registry refused the credentials"},
		{"engine bad password", 500, "unauthorized: incorrect username or password", "registry refused the credentials"},
		{"engine denied", 500, "denied: requested access to the resource is denied", "registry refused the credentials"},
		{"anonymous basic registry", 500, `Get "http://private-canary/v2/web/manifests/v1": no basic auth credentials`, "registry refused the credentials"},
		{"bare basic refusal", 500, "no basic auth credentials", "registry refused the credentials"},
		{"unrelated basic phrase", 500, "proxy: no basic auth credentials", "check failed"},
		{"engine manifest unknown", 500, "manifest unknown: manifest unknown private-canary", "image tag not found"},
		{"engine not found", 500, "manifest for private-canary/web:v1 not found: manifest unknown: manifest unknown", "image tag not found"},
		{"unknown not found", 500, "unknown: not found", "check failed"},
		{"proxy not found", 500, "proxy: not found", "check failed"},
		{"proxy request failure", 500, `Get "https://private-canary/v2/": proxyconnect tcp: proxy: not found`, "check failed"},
		{"rate limited", 429, "toomanyrequests: private-canary", "check failed"},
		{"engine rate limited", 500, "toomanyrequests: private-canary", "check failed"},
		{"other", 500, "private-canary", "check failed"},
		{"unrelated missing", 500, "proxy not found private-canary", "check failed"},
		{"unrelated unauthorized", 502, "unauthorized: authentication required", "check failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]string{"message": tc.message})
			if err != nil {
				t.Fatal(err)
			}
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				return response(tc.status, string(body)), nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			_, err = e.ResolveImage(ctx, "example/web:v1", nil)
			if err == nil || registrycheck.ResolutionCategory(err) != tc.want || strings.Contains(err.Error(), "private-canary") {
				t.Fatalf("ResolveImage = %v, want fixed category %q", err, tc.want)
			}
		})
	}
}

type deadlineResponseBody struct {
	ctx context.Context
}

func (b deadlineResponseBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (deadlineResponseBody) Close() error { return nil }

func TestServiceJSONReadPreservesDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		run    func(context.Context, *testDocker) error
		budget time.Duration
	}{
		{"inspect client deadline", func(ctx context.Context, e *testDocker) error {
			_, err := e.InspectService(ctx, "service1")
			return err
		}, 5 * time.Second},
		{"create context deadline", func(ctx context.Context, e *testDocker) error {
			_, err := e.CreateService(ctx, json.RawMessage(`{"Name":"web"}`), nil)
			return err
		}, 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(r *http.Request) (*http.Response, error) {
					resp := response(http.StatusOK, "")
					resp.Body = deadlineResponseBody{ctx: r.Context()}
					return resp, nil
				})
				e.http.Timeout = 5 * time.Second
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				started := time.Now()
				err := tc.run(ctx, e)
				var requestErr *RequestError
				if !errors.Is(err, context.DeadlineExceeded) || err.Error() != "Docker response read failed" ||
					!errors.As(err, &requestErr) || requestErr.RequestDeadline() != tc.budget {
					t.Fatalf("JSON read error = %v, want fixed text with deadline cause and %v budget", err, tc.budget)
				}
				if elapsed := time.Since(started); elapsed != tc.budget {
					t.Fatalf("JSON read elapsed = %v, want %v", elapsed, tc.budget)
				}
			})
		})
	}
}

func TestServiceUpdateRequestDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := fakeEngine(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		e.http.Timeout = 5 * time.Second
		const budget = 8 * time.Second
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		started := time.Now()
		err := e.UpdateService(ctx, "service1", 42, json.RawMessage(`{"Name":"web"}`), nil)
		var requestErr *RequestError
		if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &requestErr) || requestErr.RequestDeadline() != budget {
			t.Fatalf("UpdateService error = %v, want context deadline with recorded budget %v", err, budget)
		}
		if elapsed := time.Since(started); elapsed != budget {
			t.Fatalf("UpdateService elapsed = %v, want %v", elapsed, budget)
		}
	})
}

func TestServiceMutationsUseCallerDeadline(t *testing.T) {
	const spec = `{"Name":"web"}`
	for _, tc := range []struct {
		name string
		call func(context.Context, *testDocker) error
	}{
		{"create", func(ctx context.Context, e *testDocker) error {
			_, err := e.CreateService(ctx, json.RawMessage(spec), nil)
			return err
		}},
		{"update", func(ctx context.Context, e *testDocker) error {
			return e.UpdateService(ctx, "service1", 42, json.RawMessage(spec), nil)
		}},
		{"delete", func(ctx context.Context, e *testDocker) error {
			return e.DeleteService(ctx, "service1")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("slow reply", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const replyAfter = 6 * time.Second
					e := fakeEngine(func(r *http.Request) (*http.Response, error) {
						select {
						case <-time.After(replyAfter):
							return response(200, `{"ID":"service1"}`), nil
						case <-r.Context().Done():
							return nil, r.Context().Err()
						}
					})
					e.http.Timeout = 5 * time.Second
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					started := time.Now()
					if err := tc.call(ctx, e); err != nil {
						t.Fatalf("mutation with 10s deadline failed after %v: %v", time.Since(started), err)
					}
					if elapsed := time.Since(started); elapsed != replyAfter {
						t.Fatalf("mutation elapsed = %v, want %v", elapsed, replyAfter)
					}
				})
			})
			t.Run("missing deadline", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					called := false
					e := fakeEngine(func(*http.Request) (*http.Response, error) {
						called = true
						return response(200, `{"ID":"service1"}`), nil
					})
					err := tc.call(context.Background(), e)
					if called || err == nil || err.Error() != "Docker service mutation requires a deadline" {
						t.Fatalf("transport called = %t, error = %v, want deadline refusal before request", called, err)
					}
				})
			})
		})
	}
}

func TestResolveImageUsesCallerDeadline(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	t.Run("slow reply", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const replyAfter = 6 * time.Second
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/v1.44/distribution/") || !strings.HasSuffix(r.URL.Path, "/json") {
					t.Fatalf("unexpected request %s %s", r.Method, r.URL)
				}
				select {
				case <-time.After(replyAfter):
					return response(200, `{"Descriptor":{"Digest":"`+digest+`"}}`), nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			})
			e.http.Timeout = 5 * time.Second
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			started := time.Now()
			got, err := e.ResolveImage(ctx, "example/web:v1", nil)
			if err != nil {
				t.Fatalf("ResolveImage with 15s deadline failed after %v: %v", time.Since(started), err)
			}
			if got != digest {
				t.Fatalf("digest = %q, want %q", got, digest)
			}
			if elapsed := time.Since(started); elapsed != replyAfter {
				t.Fatalf("ResolveImage elapsed = %v, want %v", elapsed, replyAfter)
			}
		})
	})
	t.Run("missing deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			called := false
			e := fakeEngine(func(*http.Request) (*http.Response, error) {
				called = true
				return response(200, `{"Descriptor":{"Digest":"`+digest+`"}}`), nil
			})
			_, err := e.ResolveImage(context.Background(), "example/web:v1", nil)
			if called || err == nil || err.Error() != "Docker registry request requires a deadline" {
				t.Fatalf("transport called = %t, error = %v, want deadline refusal before request", called, err)
			}
		})
	})
}

func TestServiceInspectRequestDeadline(t *testing.T) {
	for _, tc := range []struct {
		name           string
		contextTimeout time.Duration
		wantText       string
	}{
		{"client", 10 * time.Second, "Docker unavailable"},
		{"context", 2 * time.Second, "context deadline exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					return nil, r.Context().Err()
				})
				e.http.Timeout = 5 * time.Second
				ctx, cancel := context.WithTimeout(context.Background(), tc.contextTimeout)
				defer cancel()
				started := time.Now()
				_, err := e.InspectService(ctx, "service1")
				if !errors.Is(err, context.DeadlineExceeded) || err.Error() != tc.wantText {
					t.Fatalf("InspectService error = %v, want deadline error with text %q", err, tc.wantText)
				}
				want := min(e.http.Timeout, tc.contextTimeout)
				var requestErr interface{ RequestDeadline() time.Duration }
				if !errors.As(err, &requestErr) || requestErr.RequestDeadline() != want {
					t.Fatalf("InspectService error = %v, want recorded deadline %v", err, want)
				}
				if elapsed := time.Since(started); elapsed != want {
					t.Fatalf("InspectService elapsed = %v, want %v", elapsed, want)
				}
			})
		})
	}
}

func TestServiceUpdateUsesVersionAndAuth(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Path != "/v1.44/services/service1/update" || r.URL.Query().Get("version") != "42" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		b, err := base64.URLEncoding.DecodeString(r.Header.Get("X-Registry-Auth"))
		if err != nil {
			t.Error(err)
		}
		var auth map[string]string
		if err = json.Unmarshal(b, &auth); err != nil || auth["password"] != "secret" {
			t.Error("bad auth")
		}
		data, _ := io.ReadAll(r.Body)
		if string(data) != `{"Name":"web"}` {
			t.Errorf("bad spec %s", data)
		}
		return response(200, `{}`), nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := e.UpdateService(ctx, "service1", 42, json.RawMessage(`{"Name":"web"}`), &RegistryAuth{Username: "u", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
}
func TestPullReportsDockerProgressError(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		return response(200, "{\"status\":\"pulling\"}\n{\"error\":\"sensitive docker error\"}\n"), nil
	})
	err := e.PullImage(context.Background(), "ghcr.io/acme/api:tag", nil)
	if err == nil || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("unexpected error %v", err)
	}
}
func TestInspectServicePreservesSpecs(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		return response(200, `{"ID":"id1","Version":{"Index":9},"Spec":{"Name":"web","TaskTemplate":{"Networks":[{"Target":"net"}]}},"PreviousSpec":{"Name":"old"},"UpdateStatus":{"State":"updating"}}`), nil
	})
	s, err := e.InspectService(context.Background(), "web")
	if err != nil || s.ID != "id1" || s.Version != 9 || !strings.Contains(string(s.Spec), `"Networks"`) || !strings.Contains(string(s.PreviousSpec), `"old"`) {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestInspectContainerPreservesExitCodePresence(t *testing.T) {
	zero, three := 0, 3
	for _, tt := range []struct {
		name, field string
		want        *int
	}{
		{"omitted", "", nil},
		{"null", `,"ExitCode":null`, nil},
		{"zero", `,"ExitCode":0`, &zero},
		{"three", `,"ExitCode":3`, &three},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" || r.URL.Path != "/v1.44/containers/c1/json" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				return response(200, `{"ID":"c1","RestartCount":2,"State":{"Status":"exited","Running":false,`+
					`"StartedAt":"2026-11-19T09:00:00Z","FinishedAt":"2026-11-19T09:00:02Z"`+tt.field+`}}`), nil
			})
			got, err := e.InspectContainer(t.Context(), "c1")
			if err != nil {
				t.Fatal(err)
			}
			code := got.ExitCode
			if code == nil && tt.want != nil || code != nil && (tt.want == nil || *code != *tt.want) {
				t.Errorf("unexpected exit code in %+v", got)
			}
			if got.ID != "c1" || got.State != "exited" || got.Running || got.StartedAt != "2026-11-19T09:00:00Z" ||
				got.FinishedAt == nil || !got.FinishedAt.Equal(time.Date(2026, 11, 19, 9, 0, 2, 0, time.UTC)) ||
				got.RestartCount == nil || *got.RestartCount != 2 {
				t.Errorf("incomplete container snapshot %+v", got)
			}
		})
	}
	for _, tt := range []struct{ name, field, want string }{
		{"no health check", "", "none"},
		{"healthy", `,"Health":{"Status":"healthy"}`, "healthy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) {
				return response(200, `{"ID":"c1","State":{"Status":"running","Running":true`+tt.field+`}}`), nil
			})
			got, err := e.InspectContainer(t.Context(), "c1")
			if err != nil || !got.Running || got.Health != tt.want || got.RestartCount != nil || got.FinishedAt != nil {
				t.Fatalf("container snapshot %+v, %v", got, err)
			}
		})
	}
}

func TestTasksFilterServiceAndRetainVersion(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("filters") != `{"service":["service1"]}` {
			t.Error("live task list must be service-filtered")
		}
		return response(200, `[{"ID":"task1","ServiceID":"service1","NodeID":"n1","Slot":2,"Version":{"Index":8},"SpecVersion":{"Index":7},"Status":{"State":"running","ContainerStatus":{"ContainerID":"container1"}}},{"ID":"foreign","ServiceID":"service2"}]`), nil
	})
	tasks, err := e.ServiceTasks(context.Background(), "service1")
	if err != nil || len(tasks) != 1 || tasks[0].SpecVersion != 7 || tasks[0].ContainerID != "container1" {
		t.Fatalf("%+v %v", tasks, err)
	}
}

func TestStopContainerUsesBoundedTimeout(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Path != "/v1.44/containers/c1/stop" || r.URL.Query().Get("t") != "5" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		return response(204, ``), nil
	})
	if err := e.StopContainer(context.Background(), "c1", 5); err != nil {
		t.Fatal(err)
	}
}

func TestServiceTasksIncludesTaskGenerationLabel(t *testing.T) {
	e := fakeEngine(func(*http.Request) (*http.Response, error) {
		return response(200, `[{"ID":"task","ServiceID":"service","Spec":{"ContainerSpec":{"Labels":{"kedgr.operation":"op1"}}}}]`), nil
	})
	tasks, err := e.ServiceTasks(context.Background(), "service")
	if err != nil || len(tasks) != 1 || tasks[0].Labels["kedgr.operation"] != "op1" {
		t.Fatalf("task generation not returned: %+v, %v", tasks, err)
	}
}

func TestServiceTaskIncludesImage(t *testing.T) {
	e := fakeEngine(func(*http.Request) (*http.Response, error) {
		return response(200, `[{"ID":"task","ServiceID":"service","Spec":{"ContainerSpec":{"Image":"repo@sha256:abc"}}}]`), nil
	})
	tasks, err := e.ServiceTasks(context.Background(), "service")
	if err != nil || len(tasks) != 1 || tasks[0].Image != "repo@sha256:abc" {
		t.Fatalf("task image: %+v %v", tasks, err)
	}
}

// TestStopContainerOutlastsThePooledClientTimeout: Docker answers a stop only after the container has stopped, which can take
// longer than the pooled client's cap. The stop is bounded by its own grace, not by that cap.
func TestStopContainerOutlastsThePooledClientTimeout(t *testing.T) {
	e := testEngine(&http.Client{Timeout: 100 * time.Millisecond, Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return response(204, ``), nil
	})})
	if err := e.StopContainer(context.Background(), "c1", 5); err != nil {
		t.Fatalf("a stop that Docker answers late failed: %v", err)
	}
}

// Removing a volume waits on Docker deleting its data, which can take longer than the pooled client's 5 s cap: the removal
// is bounded by its own limit instead, and a removal Docker never answers fails at that limit (review S3-F3).
func TestRemoveVolumeOutlastsTheClientTimeout(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply time.Duration // when Docker answers; 0 never
		want  time.Duration
		ok    bool
	}{
		{"slow removal", 8 * time.Second, 8 * time.Second, true},
		{"no answer", 0, volumeRemoveLimit, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(r *http.Request) (*http.Response, error) {
					if r.Method != "DELETE" || r.URL.Path != "/v1.44/volumes/shop-db_data" {
						return response(500, `{}`), nil
					}
					var reply <-chan time.Time
					if tc.reply > 0 {
						reply = time.After(tc.reply)
					}
					select {
					case <-reply:
						return response(http.StatusNoContent, ""), nil
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
				})
				e.http.Timeout = 5 * time.Second
				started := time.Now()
				err := e.RemoveVolume(t.Context(), "shop-db_data")
				if elapsed := time.Since(started); elapsed != tc.want || (err == nil) != tc.ok {
					t.Fatalf("RemoveVolume = %v after %v, want ok %v after %v", err, elapsed, tc.ok, tc.want)
				}
			})
		})
	}
}

func TestWaitContainerRequiresExplicitStatusCode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		want    int
		wantErr bool
	}{
		{"missing status code", `{}`, 0, true},
		{"null status code", `{"StatusCode":null}`, 0, true},
		{"explicit zero", `{"StatusCode":0}`, 0, false},
		{"explicit nonzero", `{"StatusCode":1}`, 1, false},
		{"error object", `{"Error":{"Message":"failed"}}`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				if r.Method != "POST" || r.URL.Path != "/v1.44/containers/c1/wait" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				return response(200, tc.body), nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, err := e.WaitContainer(ctx, "c1")
			if (err != nil) != tc.wantErr {
				t.Fatalf("WaitContainer(%s) = (%d, %v), wantErr=%v", tc.body, got, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("WaitContainer(%s) = %d, want %d", tc.body, got, tc.want)
			}
		})
	}
}

func TestInventoryClientTimeoutBeforeHeadersVsBodyTimeout(t *testing.T) {
	calls := []struct {
		name string
		run  func(context.Context, *testDocker) error
	}{
		{"services", func(ctx context.Context, e *testDocker) error {
			_, err := e.InventoryServices(ctx)
			return err
		}},
		{"images", func(ctx context.Context, e *testDocker) error {
			_, err := e.InventoryImages(ctx)
			return err
		}},
		{"containers", func(ctx context.Context, e *testDocker) error {
			_, err := e.InventoryContainers(ctx)
			return err
		}},
		{"service tasks", func(ctx context.Context, e *testDocker) error {
			_, err := e.ServiceTasks(ctx, "svc1")
			return err
		}},
	}
	for _, tc := range calls {
		t.Run(tc.name+"/before_headers", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					return nil, r.Context().Err()
				})
				e.http.Timeout = 5 * time.Second
				started := time.Now()
				err := tc.run(t.Context(), e)
				if err == nil {
					t.Fatal("expected timeout error")
				}
				if err.Error() != ErrTransport.Error() {
					t.Errorf("Error() = %q, want %q", err.Error(), ErrTransport.Error())
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("errors.Is(err, context.DeadlineExceeded) = false (err=%v)", err)
				}
				if !errors.Is(err, ErrUnansweredDeadline) {
					t.Errorf("errors.Is(err, ErrUnansweredDeadline) = false (err=%v)", err)
				}
				if errors.Is(err, ErrTransport) {
					t.Errorf("unanswered client deadline must not match ErrTransport (err=%v)", err)
				}
				if elapsed := time.Since(started); elapsed != 5*time.Second {
					t.Errorf("elapsed = %v, want 5s", elapsed)
				}
			})
		})

		t.Run(tc.name+"/response_body", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(r *http.Request) (*http.Response, error) {
					resp := response(http.StatusOK, "")
					resp.Body = deadlineResponseBody{ctx: r.Context()}
					return resp, nil
				})
				e.http.Timeout = 5 * time.Second
				started := time.Now()
				err := tc.run(t.Context(), e)
				if err == nil {
					t.Fatal("expected body timeout error")
				}
				if err.Error() != "Docker response read failed" {
					t.Errorf("Error() = %q, want %q", err.Error(), "Docker response read failed")
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("errors.Is(err, context.DeadlineExceeded) = false (err=%v)", err)
				}
				if errors.Is(err, ErrTransport) {
					t.Errorf("response body timeout must not match ErrTransport (err=%v)", err)
				}
				if errors.Is(err, ErrUnansweredDeadline) {
					t.Errorf("response body timeout must not match ErrUnansweredDeadline (err=%v)", err)
				}
				if elapsed := time.Since(started); elapsed != 5*time.Second {
					t.Errorf("elapsed = %v, want 5s", elapsed)
				}
			})
		})
	}
}
