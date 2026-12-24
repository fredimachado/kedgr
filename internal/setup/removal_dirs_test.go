package setup

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/scope"
)

// RemovalSteps(true) removes empty managed environment directories after the state purge;
// RemovalSteps(false) leaves them alone. Non-empty parents stay.
func TestRemovalStepsPurgeCleansEmptyEnvironmentDirs(t *testing.T) {
	const project = "/var/lib/kedgr/environments/alpha"
	const env = project + "/dev"
	id := scope.ID{Project: "alpha", Environment: "dev"}

	stepsNamed := func(purge bool) []string {
		var names []string
		for _, step := range RemovalSteps(purge) {
			names = append(names, step.Name)
		}
		return names
	}
	if slices.Contains(stepsNamed(false), "directories") {
		t.Fatal("RemovalSteps(false) must not remove environment directories")
	}
	got := stepsNamed(true)
	stateAt, dirsAt := slices.Index(got, "state"), slices.Index(got, "directories")
	if dirsAt < 0 || dirsAt != stateAt+1 {
		t.Fatalf("RemovalSteps(true) directories after state: %v", got)
	}

	for _, tc := range []struct {
		name, out, status, detail string
	}{
		{"empty dirs removed", "removed\nremoved\n", StatusChanged, "removed " + env + " and " + project},
		{"non-empty kept", "kept\nkept\n", StatusOK, "kept " + env + " because it is not empty; kept " + project + " because it is not empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{
				origin:  ordinaryRemoval{},
				removal: &removal{ID: id, StateDir: env + "/state", KeyFile: env + "/key", Activated: true, Origin: ordinaryRemoval{}},
				R: funcRunner{run: func(script string, stdin io.Reader) Result {
					if stdin != nil || !strings.HasPrefix(script, "# remove environment directories\n") {
						t.Fatalf("unexpected script: %s", script)
					}
					return Result{Stdout: []byte(tc.out)}
				}},
			}
			var status, detail string
			ok := Run(context.Background(), s, []Step{{"directories", removeEnvironmentDirsStep}}, func(res StepResult) {
				status, detail = res.Status, res.Detail
			})
			if !ok || status != tc.status || detail != tc.detail {
				t.Fatalf("ok=%t status %q detail %q, want %q %q", ok, status, detail, tc.status, tc.detail)
			}
		})
	}

	t.Run("purge failure names setup --remove", func(t *testing.T) {
		s := &Session{
			origin:  ordinaryRemoval{},
			removal: &removal{ID: id, StateDir: env + "/state", KeyFile: env + "/key", Activated: true, Origin: ordinaryRemoval{}},
			R: funcRunner{run: func(string, io.Reader) Result {
				return Result{Stdout: []byte("bad\n")}
			}},
		}
		_, _, err := removeEnvironmentDirsStep(context.Background(), s)
		const want = "could not remove the environment's empty directories: retry kedgr setup --remove --purge"
		if err == nil || err.Error() != want {
			t.Fatalf("error %v, want %q", err, want)
		}
	})

	t.Run("retirement failure names --retire-agent", func(t *testing.T) {
		rec := decommission{ID: id, StateDir: env + "/state", KeyFile: env + "/key", Kind: HostedCopy}
		purge := rec.purge()
		s := &Session{decommission: &rec, removal: &purge, R: funcRunner{run: func(string, io.Reader) Result { return Result{Code: 1} }}}
		_, _, err := removeEnvironmentDirsStep(context.Background(), s)
		const want = "could not remove the environment's empty directories: retry kedgr setup --remove --purge --retire-agent"
		if err == nil || err.Error() != want {
			t.Fatalf("error %v, want %q", err, want)
		}
	})
}
