package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/objectstore"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/statebackup"
)

type stateRestoreCLIFlags struct {
	projectFlag, manifestDir, endpoint, region, bucket, object, dir, keyFile string
}

func stateRestoreFlagSet(opts *stateRestoreCLIFlags, errout io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("state-restore", flag.ContinueOnError)
	fs.SetOutput(errout)
	fs.Usage = func() { printFlagSetHelp(fs, errout, stateRestoreUsage) }
	fs.StringVar(&opts.projectFlag, "project", "", "")
	fs.StringVar(&opts.manifestDir, "manifest-dir", manifest.DefaultDir(), "")
	fs.StringVar(&opts.endpoint, "endpoint", "", "")
	fs.StringVar(&opts.region, "region", "", "")
	fs.StringVar(&opts.bucket, "bucket", "", "")
	fs.StringVar(&opts.object, "object", "", "")
	fs.StringVar(&opts.dir, "out", "", "")
	fs.StringVar(&opts.keyFile, "key-file", "", "")
	return fs
}

const stateRestoreUsage = "usage: kedgr state-restore [--project PROJECT] [--manifest-dir DIR] --endpoint URL --bucket NAME [--region R] --object KEY --out DIR --key-file PATH"

// runStateRestore runs "state-restore": it rebuilds an agent's state from a snapshot in object storage, with the saved key. It
// needs no agent, so it works when the server is gone. The credentials come from KEDGR_S3_ACCESS_KEY and KEDGR_S3_SECRET_KEY
// and never from a flag, so they stay out of shell history and the process list.
func runStateRestore(args []string, out, errout io.Writer) (code int) {
	var opts stateRestoreCLIFlags
	fs := stateRestoreFlagSet(&opts, errout)
	if code, ok := flagSetHelp(fs, args, out, stateRestoreUsage); ok {
		return code
	}
	if err := parseFlagSet(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || opts.endpoint == "" || opts.bucket == "" || opts.object == "" || opts.dir == "" || opts.keyFile == "" {
		fmt.Fprintln(errout, stateRestoreUsage)
		return 2
	}
	if opts.projectFlag != "" && !scope.ValidProject(opts.projectFlag) {
		return refuseUsage(errout, "valid --project required", stateRestoreUsage, false)
	}
	access, secret := os.Getenv("KEDGR_S3_ACCESS_KEY"), os.Getenv("KEDGR_S3_SECRET_KEY")
	if access == "" || secret == "" {
		return refuseUsage(errout, "set KEDGR_S3_ACCESS_KEY and KEDGR_S3_SECRET_KEY", stateRestoreUsage, false)
	}
	parts := strings.Split(opts.object, "/")
	if len(parts) < 3 || !scope.ValidEnvironment(parts[1]) {
		return refuseUsage(errout, "object key must start with PROJECT/ENVIRONMENT/", stateRestoreUsage, false)
	}
	ctx, stop := commandContext()
	defer finishInterrupt(ctx, stop, &code)
	store, err := objectstore.New(objectstore.Config{Endpoint: opts.endpoint, Region: opts.region, Bucket: opts.bucket, AccessKey: access, SecretKey: secret})
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	progress := startWait(errout, true, "finding project")
	project, err := resolveStateRestoreProject(ctx, opts.projectFlag, opts.manifestDir, parts[1], store)
	progress.Close()
	if err != nil {
		fmt.Fprintln(errout, err)
		var disc *projectDiscoveryError
		if errors.As(err, &disc) {
			return 1
		}
		return 2
	}
	if parts[0] != project {
		return refuseUsage(errout, "object key must start with PROJECT/ENVIRONMENT/", stateRestoreUsage, false)
	}
	progress = startWait(errout, true, "restoring state")
	rep, err := statebackup.Restore(ctx, statebackup.RestoreOptions{Endpoint: opts.endpoint, Region: opts.region, Bucket: opts.bucket, Object: opts.object,
		Out: opts.dir, KeyFile: opts.keyFile, Project: project, Environment: parts[1], AccessKey: access, SecretKey: secret})
	progress.Close()
	var mismatch *statebackup.KeyMismatchError
	switch {
	case errors.As(err, &mismatch):
		// It names the key the snapshot needs, so the person knows which saved key to look for.
		fmt.Fprintln(errout, terminalSafe(mismatch.Error()))
		return 1
	case errors.Is(err, state.ErrWrongKey):
		fmt.Fprintln(errout, state.ErrWrongKey)
		return 1
	case err != nil:
		fmt.Fprintln(errout, err)
		return 1
	}
	fmt.Fprintf(out, "restored: %s\nenvironment: %s\nschema: %d\nsize: %s\nsha256: %s\nsecrets: %d\n",
		terminalSafe(rep.Path), terminalSafe(rep.Environment), rep.SchemaVersion, api.HumanSize(rep.Size), rep.SHA256, len(rep.Secrets))
	for _, name := range rep.Secrets {
		fmt.Fprintf(out, "  %s\n", terminalSafe(name))
	}
	return 0
}

// projectDiscoveryError is a storage failure while finding the project from object keys. Passing --project skips that listing.
type projectDiscoveryError struct{ err error }

func (e *projectDiscoveryError) Error() string {
	return "cannot list the bucket to find the project; pass --project to skip discovery: " + e.err.Error()
}

func (e *projectDiscoveryError) Unwrap() error { return e.err }

// resolveStateRestoreProject chooses the project for an offline restore: the flag, else the manifest in dir, else the only
// project that has environment among the bucket's scoped object keys.
func resolveStateRestoreProject(ctx context.Context, project, dir, environment string, store objectstore.Store) (string, error) {
	if project != "" {
		return project, nil
	}
	if name, ok, err := manifest.ProjectName(dir); err != nil {
		return "", fmt.Errorf("cannot read the project of %s: give --project", filepath.Join(dir, "kedgr.yml"))
	} else if ok {
		return name, nil
	}
	have, err := projectsWithEnvironment(ctx, store, environment)
	if err != nil {
		return "", &projectDiscoveryError{err: err}
	}
	switch len(have) {
	case 0:
		return "", fmt.Errorf("no project has environment %s in the bucket: give --project", environment)
	case 1:
		return have[0], nil
	default:
		return "", fmt.Errorf("environment %s exists in several projects (%s): give --project, or run the command in the project's directory", environment, strings.Join(have, ", "))
	}
}

// projectsWithEnvironment lists the distinct projects that have at least one object under project/environment/ in store,
// using listed key names only.
func projectsWithEnvironment(ctx context.Context, store objectstore.Store, environment string) ([]string, error) {
	list, err := store.List(ctx, "")
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var have []string
	for _, o := range list {
		parts := strings.Split(o.Key, "/")
		if len(parts) < 3 || parts[1] != environment || !scope.ValidProject(parts[0]) {
			continue
		}
		if _, ok := seen[parts[0]]; ok {
			continue
		}
		seen[parts[0]] = struct{}{}
		have = append(have, parts[0])
	}
	slices.Sort(have)
	return have, nil
}

// runStateBackupCommand runs "state-backup": it asks the agent for a state snapshot now, waits for the run to finish, and prints
// it. It exits 0 only when the snapshot succeeded.
func runStateBackupCommand(ctx context.Context, f commandFlags, base *url.URL, prefix, token string, out, errout io.Writer) int {
	if len(f.pos) != 0 {
		return refuseUsage(errout, "state-backup takes no arguments", changeUsage("state-backup", nil, false), !f.json)
	}
	return runStateBackup(ctx, agentclient.NewHTTPClient(), base, prefix, token, f.json, out, errout)
}

func runStateBackup(ctx context.Context, client *http.Client, base *url.URL, prefix, token string, asJSON bool, out, errout io.Writer) int {
	call := agentclient.Caller(ctx, client, base, prefix, token)
	result, err := agentclient.DoResult(ctx, client, base, prefix, token, "POST", "state-backup", "", nil)
	data, status := result.Data, result.Status
	if err != nil {
		printAgentRequestError(out, errout, agentclient.Target{Base: base, Token: token}, err, asJSON)
		return 1
	}
	if status != http.StatusAccepted {
		printAgentRefusal(errout, safeSecretText(agentclient.Message(status, data), token), !asJSON, result.Older)
		return 1
	}
	if code, held := reportHeldMarkers(data, out, errout, asJSON, nil, token); held {
		return code
	}
	var started api.StateBackupStarted
	if json.Unmarshal(data, &started) != nil || started.RunID == 0 {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	progress := startWait(errout, !asJSON, "waiting for state backup")
	defer progress.Close()
	deadline := time.Now().Add(backupWaitLimit)
	failures := 0
	for {
		data, status, err := call("GET", "state-backup/runs", "limit=100")
		var runs []api.StateBackupRun
		if err != nil || status != http.StatusOK || json.Unmarshal(data, &runs) != nil {
			if failures++; failures >= 3 {
				progress.Close()
				fmt.Fprintln(errout, "run status unavailable")
				return 1
			}
		} else {
			failures = 0
			for _, run := range runs {
				if run.ID == started.RunID && run.Status != "running" {
					progress.Close()
					return printStateBackupRun(out, errout, run, asJSON)
				}
			}
		}
		if time.Now().After(deadline) {
			progress.Close()
			fmt.Fprintf(errout, "run %d did not finish in time\n", started.RunID)
			return 1
		}
		select {
		case <-time.After(backupPollInterval):
		case <-ctx.Done():
			progress.Close()
			fmt.Fprintf(errout, "stopped waiting; run %d continues on the agent\n", started.RunID)
			return 1
		}
	}
}

// printStateBackupRun prints a finished state snapshot and returns 0 when it succeeded.
func printStateBackupRun(out, errout io.Writer, run api.StateBackupRun, asJSON bool) int {
	if asJSON {
		pretty, err := json.MarshalIndent(run, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		fmt.Fprintln(out, string(pretty))
	} else {
		fmt.Fprintf(out, "run: %d\nstatus: %s\n", run.ID, styleFor(out, true).Status(run.Status))
		if run.Status == "succeeded" {
			fmt.Fprintf(out, "key: %s\nsize: %d\nsha256: %s\n", terminalSafe(run.Key), run.Size, terminalSafe(run.SHA256))
		}
		if run.Detail != "" {
			fmt.Fprintf(out, "detail: %s\n", terminalSafe(run.Detail))
		}
	}
	if run.Status == "succeeded" {
		return 0
	}
	return 1
}
