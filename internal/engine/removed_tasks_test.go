package engine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

func TestRemovedServiceTasksStreamsCompleteArray(t *testing.T) {
	old := `{"ID":"old","ServiceID":"svc-old","DesiredState":"remove","Status":{"State":"assigned"}}`
	foreign := `{"ID":"foreign","ServiceID":"svc-old-suffix","Spec":{"ContainerSpec":{"Image":"` + strings.Repeat("x", 1<<20) + `"}},"Status":{"State":"running"}}`
	large := "[" + strings.Repeat(foreign+",", 9) + old + "]"
	if len(large) <= maxDockerResponse {
		t.Fatal("fixture must exceed the bounded JSON response limit")
	}
	for _, tc := range []struct {
		name, body string
		status     int
		readErr    error // ends the body in place of io.EOF
		refused    string
	}{
		{"large unrelated history", large, 200, nil, ""},
		{"cut after matching task", "[" + old, 200, nil, "invalid Docker response"},
		{"cut after comma", "[" + old + ",", 200, nil, "invalid Docker response"},
		{"non-array", old, 200, nil, "invalid Docker response"},
		{"null", "null", 200, nil, "invalid Docker response"},
		{"trailing value", "[" + old + "]{}", 200, nil, "invalid Docker response"},
		{"read failure after a complete array", "[" + old + "]", 200, io.ErrUnexpectedEOF, "invalid Docker response"},
		{"partial content", "[" + old + "]", 206, nil, (&StatusError{Code: 206}).Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := fakeEngine(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != "/v1.44/tasks" || r.URL.RawQuery != "" {
						t.Errorf("removed task request: %s", r.URL)
					}
					resp := response(tc.status, tc.body)
					if tc.readErr != nil {
						resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(tc.body), iotest.ErrReader(tc.readErr)))
					}
					return resp, nil
				})
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				tasks, err := e.RemovedServiceTasks(ctx, "svc-old")
				if tc.refused != "" {
					if err == nil || err.Error() != tc.refused || len(tasks) != 0 {
						t.Fatalf("incomplete/invalid list accepted: tasks=%v error=%v", tasks, err)
					}
					return
				}
				if err != nil || len(tasks) != 1 || tasks[0].ID != "old" || tasks[0].State != "assigned" {
					t.Fatalf("large removed-task list: tasks=%v error=%v", tasks, err)
				}
			})
		})
	}
}
