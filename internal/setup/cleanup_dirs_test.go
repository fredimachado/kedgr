package setup

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/scope"
)

func TestEnvironmentDirs(t *testing.T) {
	const project = "/var/lib/kedgr/environments/alpha"
	id := scope.ID{Project: "alpha", Environment: "dev"}
	for _, tc := range []struct {
		name, state, key string
		want             []string
	}{
		{"default", project + "/dev/state", project + "/dev/key", []string{project + "/dev", project}},
		{"custom", "/custom/target/state", "/custom/target/key", nil},
		{"separate parents", project + "/dev/state", project + "/keys/k", []string{project + "/dev", project + "/keys", project}},
		{"different depths", project + "/dev/deep/state", project + "/keys/k", []string{project + "/dev/deep", project + "/dev", project + "/keys", project}},
		{"another project", project + "-peer/dev/state", project + "-peer/dev/key", nil},
		{"key outside project", project + "/dev/state", "/custom/target/key", nil},
		{"state outside project", "/custom/target/state", project + "/dev/key", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := environmentDirs(id, tc.state, tc.key); !slices.Equal(got, tc.want) {
				t.Fatalf("directories %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEnvironmentDirsScript(t *testing.T) {
	const project = "/var/lib/kedgr/environments/alpha"
	const env = project + "/dev"
	const failure = "could not remove the environment's empty directories: run kedgr migrate --cleanup again"
	for _, tc := range []struct {
		name, out, status, detail string
	}{
		{"removed and kept", "removed\nkept\n", StatusChanged, "removed " + env + "; kept " + project + " because it is not empty"},
		{"both removed", "removed\nremoved\n", StatusChanged, "removed " + env + " and " + project},
		{"already absent", "absent\nabsent\n", StatusOK, "the environment's directories are already gone"},
		{"busy and kept", "busy\nkept\n", StatusOK, "kept " + env + " because it could not be removed; kept " + project + " because it is not empty"},
		{"bad line", "removed\nbad\n", "", failure},
		{"short answer", "removed\n", "", failure},
		{"extra answer", "removed\nabsent\nabsent\n", "", failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s := &Session{
				origin:  cleanupRemoval{},
				removal: &removal{ID: scope.ID{Project: "alpha", Environment: "dev"}, StateDir: env + "/state", KeyFile: env + "/key", Activated: true, Origin: cleanupRemoval{}},
				R: funcRunner{run: func(script string, stdin io.Reader) Result {
					calls++
					if stdin != nil || !strings.HasPrefix(script, "# remove environment directories\n") ||
						!strings.Contains(script, "for dir in '"+env+"' '"+project+"'; do\n") {
						t.Fatalf("unexpected script: %s", script)
					}
					return Result{Stdout: []byte(tc.out)}
				}},
			}
			status, detail, err := removeEnvironmentDirsStep(context.Background(), s)
			if tc.status == "" {
				if calls != 1 || err == nil || err.Error() != tc.detail || status != "" || detail != "" {
					t.Fatalf("calls %d, status %q, detail %q, error %v", calls, status, detail, err)
				}
				return
			}
			if calls != 1 || status != tc.status || detail != tc.detail || err != nil {
				t.Fatalf("calls %d, status %q, detail %q, error %v", calls, status, detail, err)
			}
		})
	}
}
