package deploy

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

func TestFailedRunHasReason(t *testing.T) {
	for _, fault := range []string{"preparation", "host capability", "nonzero", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, _ := runFixture(t, runManifest("web"))
				req := runRequest("probe", "true")
				want := errRunNonzero.Text()
				switch fault {
				case "preparation":
					req.Command = nil
					want = errRunCommand.Text()
				case "host capability":
					c.Hosts = hostOf(f.positiveEngine)
					want = "one-off containers unavailable"
				case "nonzero":
					f.exit = 1
				case "timeout":
					f.block = true
					req.Timeout = "1s"
					want = "run timed out after 1s"
				}
				requireFailureReason(t, c, finishFailureProbe(t, c, runAdmin, req), want)
			})
		})
	}
}

type failureExecHost struct{ *composeExecEngine }

func (f failureExecHost) Exec(context.Context, string, []string) (engine.ExecResult, error) {
	return engine.ExecResult{ExitCode: 1}, nil
}

func TestFailedExecHasReason(t *testing.T) {
	for _, fault := range []string{"target", "intent", "start receipt", "state key not settled", "nonzero"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			c, _, host := execComposeControllerWithStore(t, openStoreAt(t, dir), engine.ComposeContainer{ID: "db", Service: "postgres", State: "running", Number: 1})
			f := failureExecHost{host}
			c.Engine, c.Hosts = f, hostOf(f)
			req := Request{DeployRequest: api.DeployRequest{Kind: "exec", App: "db", Service: "postgres", Command: []string{"false"}}}
			want := "exec returned nonzero"
			switch fault {
			case "target":
				host.containers = nil
				want = "no running container for db/postgres"
			case "intent":
				failureProbeSQL(t, dir, `CREATE TRIGGER refuse_exec BEFORE INSERT ON intents WHEN NEW.kind='exec' BEGIN SELECT RAISE(ABORT, 'private intent detail'); END`)
				want = "exec journal failed"
			case "start receipt":
				failureProbeSQL(t, dir, `CREATE TRIGGER refuse_exec BEFORE UPDATE OF phase ON intents WHEN NEW.kind='exec' AND NEW.phase='start_pending' BEGIN SELECT RAISE(ABORT, 'private receipt detail'); END`)
				want = "exec journal failed"
			case "state key not settled":
				c.Store.FailRotationCommitForTest(errors.New("private commit detail"))
				if _, err := c.Store.RotateKey(t.Context(), state.Actor{ID: "admin"}, false); !errors.Is(err, state.ErrKeyFiles) {
					t.Fatalf("rotate with a failed commit: %v", err)
				}
				want = "exec journal failed"
			}
			requireFailureReason(t, c, finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req), want)
		})
	}
}

func TestFailedRestoreHasReason(t *testing.T) {
	for _, fault := range []string{"preflight", "intent", "issued receipt", "restore", "finished receipt"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			f := &fakeRestorer{}
			c := restoreControllerWithStore(f, openStoreAt(t, dir))
			want := errRestoreJournal.Text()
			switch fault {
			case "preflight":
				f.checkErr = errors.New("private restore check detail")
				want = errRestoreFailed.Text()
			case "intent":
				failureProbeSQL(t, dir, `CREATE TRIGGER refuse_restore BEFORE INSERT ON intents WHEN NEW.kind='restore' BEGIN SELECT RAISE(ABORT, 'private restore detail'); END`)
			case "issued receipt":
				failureProbeSQL(t, dir, `CREATE TRIGGER refuse_restore BEFORE UPDATE OF phase ON intents WHEN NEW.kind='restore' AND NEW.phase='issued' BEGIN SELECT RAISE(ABORT, 'private restore detail'); END`)
			case "restore":
				f.err = errors.New("private restore detail")
				want = errRestoreFailed.Text()
			case "finished receipt":
				refuseFinishedReceipt(t, dir, restoreKind)
			}
			requireFailureReason(t, c, finishFailureProbe(t, c, restoreAdmin, restoreRequest("probe")), want)
		})
	}
}

func TestFailedRemovalHasReason(t *testing.T) {
	for _, fault := range []string{"not deployed", "publish", "compose down", "compose receipt", "destroy preflight", "prune inventory"} {
		t.Run(fault, func(t *testing.T) {
			switch fault {
			case "not deployed", "destroy preflight", "prune inventory":
				c := &Controller{Store: openStore(t), Environment: "test"}
				req := Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "web"}}
				want := errRemoveNotDeployed.Text()
				if fault == "destroy preflight" {
					req.Kind = "destroy"
					want = errDestroyConfirm.Text()
				}
				if fault == "prune inventory" {
					req.Kind = "prune"
					want = "image inventory unavailable"
				}
				requireFailureReason(t, c, finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req), want)
			case "publish":
				f := newRemoveFixture(t)
				f.cf.FailRequests("PUT", "/accounts/", http.StatusInternalServerError)
				requireFailureReason(t, f.ctrl, f.remove("probe", nil), "ingress publish failed")
			case "compose down", "compose receipt":
				dir := t.TempDir()
				c, _, runner, _ := composeRemoveFixtureWithStore(t, false, openStoreAt(t, dir))
				want := errRemoveCompose.Text()
				if fault == "compose down" {
					runner.downErr = errors.New("private down detail")
				} else {
					refuseFinishedReceipt(t, dir, composeDownKind)
					want = errRemoveJournal.Text()
				}
				req := Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "db"}}
				requireFailureReason(t, c, finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req), want)
			}
		})
	}
}
