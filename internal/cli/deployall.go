package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/distribution/reference"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
)

// allVersions is the version REF given for each image app that has one.
type allVersions map[string]string

// splitAllVersions reads the --version values of a deploy without an app: one plain REF, or APP=REF values that each name a
// different app and a version. It needs no manifest, so its refusals come before configuration or a manifest is read. An
// explicitly empty REF is refused, because an empty plain result means the flag was not given.
func splitAllVersions(values []string) (plain string, named allVersions, err error) {
	var plains []string
	named = allVersions{}
	for _, v := range values {
		app, ref, isNamed := strings.Cut(v, "=")
		if !isNamed {
			if v == "" {
				return "", nil, errors.New("--version requires a REF")
			}
			plains = append(plains, v)
			continue
		}
		switch {
		case app == "":
			return "", nil, fmt.Errorf("--version %s: an app is needed before =", v)
		case ref == "":
			return "", nil, fmt.Errorf("--version %s: a version is needed after =", v)
		}
		if _, again := named[app]; again {
			return "", nil, fmt.Errorf("--version given twice for app %s", app)
		}
		named[app] = ref
	}
	switch {
	case len(plains) > 0 && len(named) > 0:
		return "", nil, errors.New("--version REF cannot be combined with --version APP=REF")
	case len(plains) > 1:
		return "", nil, errors.New("--version given more than once: use --version APP=REF")
	case len(plains) == 1:
		return plains[0], nil, nil
	}
	return "", named, nil
}

// parseAllVersions turns the versions splitAllVersions read into one version per image app of m, or an error for the
// operator. A plain REF is for a manifest with exactly one image app; otherwise each APP=REF names an image app of m.
func parseAllVersions(m *manifest.Manifest, plain string, named allVersions) (allVersions, error) {
	versions := allVersions{}
	if plain != "" {
		var images []string
		for name, app := range m.Apps {
			if app.Kind == "image" {
				images = append(images, name)
			}
		}
		if len(images) != 1 {
			return nil, errors.New("--version REF needs a manifest with exactly one image app: use --version APP=REF")
		}
		versions[images[0]] = plain
	}
	for _, app := range slices.Sorted(maps.Keys(named)) {
		v := app + "=" + named[app]
		switch {
		case m.Apps[app].Kind == "":
			return nil, fmt.Errorf("--version %s: unknown app %q", v, app)
		case m.Apps[app].Kind != "image":
			return nil, fmt.Errorf("--version %s: %s is a compose app and takes no version", v, app)
		}
		versions[app] = named[app]
	}
	return versions, nil
}

// deployStep is one app of a deploy without an app: its request, ready to send, and what its header says about the version.
type deployStep struct {
	app             string
	req             api.DeployRequest
	header          string
	tag             string
	image           string
	appliedID       int64
	preview         []byte
	previewErr      string
	previewFieldErr error
	previewOlder    bool
	diffPreview     *deployDiffPreview
	diffBlockers    deployPlanBlockers
	diffShown       *deploy.Diff
}

// deployAllEntry is what the --json document of a deploy without an app says about one app: how its deploy ended and what
// `deploy APP --json` printed, or that it was not run.
type deployAllEntry struct {
	App    string          `json:"app"`
	Exit   *int            `json:"exit,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	State  string          `json:"state,omitempty"`
}

type appliedRelease = api.AppliedRelease

// runDeployAll deploys every app of the manifest, one after another in depends_on order, each as `kedgr deploy APP` would.
// It prepares every app's request before admission. A field preview binds that request to the release it compared.
// Execution stops at the first app that does not succeed. With --dry-run it plans every app and reports the ones that failed.
func runDeployAll(ctx context.Context, f commandFlags, target *agentclient.Target, out, errout io.Writer) int {
	base, prefix, token := target.Base, target.Prefix, target.Token
	plain, named, err := splitAllVersions(f.versions)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 2
	}
	before, err := captureDeployCheckout(ctx, f.dir)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	loaded, err := loadDeployManifest(f.dir, f.env)
	if err != nil {
		fmt.Fprintln(errout, localSourceError(f.selection, err))
		return 1
	}
	m := loaded.Manifest
	if err := checkSelectedProject(f.selection, m.Project); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if !manifestMatchesTarget(errout, f.dir, m.Project, target.Project) {
		return 2
	}
	versions, err := parseAllVersions(m, plain, named)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 2
	}
	steps := make([]deployStep, 0, len(m.Apps))
	tags := make(map[string]string)
	for _, app := range m.DeployOrder() {
		req := api.DeployRequest{App: app, Commit: f.commit, DryRun: f.dry}
		step := deployStep{app: app}
		if ref, ok := versions[app]; ok {
			selected, e := m.ImageReference(app, ref)
			if e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			if tagged, ok := selected.(reference.NamedTagged); ok {
				if _, digest := selected.(reference.Canonical); !digest {
					tags[app] = tagged.Tag()
				}
			}
			if _, mutable := tags[app]; !mutable {
				if _, e := m.CheckImageDeploy(app, ref, false); e != nil {
					fmt.Fprintln(errout, e)
					return 1
				}
			}
			req.Version = ref
			step.header = " (" + terminalSafe(ref) + ")"
		} else if m.Apps[app].Kind == "image" {
			req.KeepVersion = true
		}
		if req.RequestID, err = agentclient.NewRequestID(); err != nil {
			return 1
		}
		step.req = req
		steps = append(steps, step)
	}
	reqs := make([]*api.DeployRequest, len(steps))
	for i := range steps {
		reqs[i] = &steps[i].req
	}
	co, err := agentclient.PrepareCapturedDeployFiles(ctx, f.dir, f.env, loaded, reqs, before)
	if err != nil {
		var composeApps []string
		for _, step := range steps {
			if m.Apps[step.app].Kind == "compose" {
				composeApps = append(composeApps, step.app)
			}
		}
		fmt.Fprintf(errout, "apps %s: %v (nothing was deployed)\n", strings.Join(composeApps, ", "), err)
		return 1
	}
	client := newDeploymentHTTPClient()
	printCheckoutBanner(errout, f, target, co)
	warnCheckout(errout, f.commit, co)
	if len(tags) == 0 || m.Protected {
		if e := refuseLocalChanges(ctx, client, target, m.Protected, co); e != nil {
			fmt.Fprintf(errout, "%v (nothing was deployed)\n", e)
			return 1
		}
	}
	if e := agentclient.CheckAgentVersion(ctx, client, target, *m); e != nil {
		printRefusal(errout, terminalSafe(e.Error()), !f.json)
		return 1
	}
	if code := checkKeptVersions(ctx, client, target, steps, errout, f.json); code != 0 {
		return code
	}
	if len(tags) == 0 && hasTaggedKept(steps) {
		policy := agentclient.ProtectionProtected
		if !m.Protected {
			policy, err = agentclient.AgentProtection(ctx, client, target)
			if err != nil {
				printAgentProtectionError(out, errout, target, err, f.json)
				return 1
			}
		}
		if err := guardTaggedKept(ctx, client, target, m, co, steps, policy, f); err != nil {
			printRefusal(errout, safeSecretText(err.Error(), target.Token), !f.json)
			return 1
		}
	}
	if len(tags) != 0 {
		if handled, code := prepareBatchTags(ctx, client, target, f, m, co, steps, tags, out, errout); handled {
			return code
		}
	}

	// A run of more than one app holds one deploy lock from its first app to its end. A dry run takes no lock.
	var run *deployRun
	if !f.dry && len(steps) > 1 {
		run = &deployRun{apps: len(steps)}
		f.deployRun = run
	}
	results := make([]deployAllEntry, len(steps))
	failed, stoppedAt := false, -1
	changed := false
	exit := 0
	for i, step := range steps {
		stdout := out
		var captured bytes.Buffer
		if f.json {
			stdout = &captured
		} else if !f.dry || (step.preview == nil && step.previewErr == "") {
			fmt.Fprintf(out, "==> deploy %s\n", target.Redact(step.app+step.header))
		} else if step.previewErr != "" {
			fmt.Fprintf(out, "==> deploy %s\n", target.Redact(step.app))
		}
		code := 0
		if f.dry && step.previewErr != "" {
			if step.previewFieldErr != nil {
				reportDeployFieldRequestError(stdout, errout, target, step.previewFieldErr, step.previewOlder, f.json)
			} else {
				printAgentRefusal(errout, safeSecretText(step.previewErr, target.Token), !f.json, step.previewOlder)
			}
			code = 1
		} else if f.wantsDeployFieldPreview() {
			code = runDeployFieldStep(ctx, client, target, f, step, stdout, errout)
		} else if f.dry && step.preview != nil {
			heading := ""
			if !f.json {
				heading = "==> deploy " + step.app + step.header
			}
			if err := showImagePlan(stdout, step.preview, token, f.json, heading); err != nil {
				fmt.Fprintln(errout, err)
				code = 1
			}
		} else {
			code = sendCommand(ctx, client, base, prefix, token, "POST", "deploys", step.req, f, "deploy", stdout, errout)
		}
		if f.detailedExitCode && code == exitDeployChanged {
			changed = true
			code = 0
		}
		result, capturedErr := capturedDocument(captured.Bytes())
		if capturedErr != nil && code == 0 {
			fmt.Fprintf(errout, "app %s: %v\n", target.Redact(step.app), capturedErr)
			code = 1
		}
		results[i] = deployAllEntry{App: target.Redact(step.app), Exit: &code, Result: result}
		if code == 0 {
			continue
		}
		failed = true
		if f.dry {
			continue
		}
		exit, stoppedAt = code, i
		break
	}
	// The warning promises no time: the lease's idle timeout starts only once the run's last operation ends, and an operation
	// that needs recovery keeps the lock until recovery resolve.
	if run != nil && run.release(context.WithoutCancel(ctx), client, target) != nil && !f.json {
		fmt.Fprintln(errout, "the deploy lock of this run could not be released; check it with kedgr lock status")
	}
	if f.dry && failed {
		exit = 1
	} else if changed {
		exit = exitDeployChanged
	}

	if stoppedAt >= 0 {
		printDeployBatchStop(errout, target, steps, stoppedAt, stoppedAt+1)
		for i := stoppedAt + 1; i < len(steps); i++ {
			results[i] = deployAllEntry{App: target.Redact(steps[i].app), State: "not_run"}
		}
	}
	if f.json {
		doc, _ := json.MarshalIndent(map[string][]deployAllEntry{"apps": results}, "", "  ") //nolint:errcheck // Each result is nil or a JSON value checked by capturedDocument; the other fields are scalars.
		fmt.Fprintln(out, string(doc))
	} else if stoppedAt < 0 {
		for _, r := range results {
			state := "succeeded"
			switch {
			case *r.Exit != 0:
				state = "failed"
			case f.dry:
				state = "planned"
			}
			fmt.Fprintf(out, "%s  %s\n", r.App, state)
		}
	}
	return exit
}

func printDeployBatchStop(errout io.Writer, target *agentclient.Target, steps []deployStep, stoppedAt, firstUnrun int) {
	var notRun []string
	for i := firstUnrun; i < len(steps); i++ {
		if i != stoppedAt {
			notRun = append(notRun, steps[i].app)
		}
	}
	line := "deploy stopped at " + steps[stoppedAt].app
	if len(notRun) > 0 {
		line += "; not run: " + strings.Join(notRun, ", ")
	}
	fmt.Fprintln(errout, target.Redact(line))
}

func runDeployFieldStep(ctx context.Context, client *http.Client, target *agentclient.Target, f commandFlags, step deployStep, out, errout io.Writer) int {
	preview, blockers := step.diffPreview, step.diffBlockers
	if preview == nil {
		var err error
		var older bool
		preview, older, err = requestDeployFieldPreview(ctx, client, target, &step.req, step.appliedID, step.tag, errout, !f.json)
		if err != nil && !errors.As(err, &blockers) {
			return reportDeployFieldRequestError(out, errout, target, err, older, f.json)
		}
	}
	if f.detailedExitCode {
		return finishDetailedPreview(out, errout, target, step.app, preview, blockers, f.json)
	}
	f.shownDeployDiff = step.diffShown
	if f.shownDeployDiff == nil {
		shown, err := renderDeployFieldPreview(out, target, step.app, preview, blockers, f.dry)
		if err != nil {
			return reportDeployFieldError(errout, target, err, false, !f.json)
		}
		f.shownDeployDiff = shown
	}
	if len(blockers) != 0 && (!f.dry || step.diffPreview != nil) {
		return reportDeployFieldError(errout, target, blockers, false, !f.json)
	}
	if f.dry {
		return 0
	}
	return sendCommand(ctx, client, target.Base, target.Prefix, target.Token, "POST", "deploys", step.req, f, "deploy", out, errout)
}

// capturedDocument is the one JSON value a single deploy printed to its captured stdout. It is nil when nothing was printed,
// as when the agent could not be reached, and an error when what was printed is not exactly one JSON value.
func capturedDocument(b []byte) (json.RawMessage, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var doc json.RawMessage
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("its output is not a JSON document")
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("its output is more than one JSON document")
	}
	return doc, nil
}

// checkKeptVersions asks the agent, with a read that changes nothing, for the release of every image app that keeps its version.
// An app that was never deployed has none, and the agent would refuse it only when its turn came, after the apps before it
// were deployed, so it is refused here, before anything is sent. The apps' headers say which version each keeps.
func checkKeptVersions(ctx context.Context, client *http.Client, target *agentclient.Target, steps []deployStep, errout io.Writer, asJSON bool) int {
	missing := false
	for i := range steps {
		step := &steps[i]
		if !step.req.KeepVersion {
			continue
		}
		answer, found, err := readApplied(ctx, client, target, step.app)
		if err != nil {
			printRefusal(errout, err.Error()+" (nothing was deployed)", !asJSON)
			return 1
		}
		if !found {
			printRefusal(errout, fmt.Sprintf("image app %s is not deployed yet: give --version %s=REF (nothing was deployed)", terminalSafe(step.app), terminalSafe(step.app)), !asJSON)
			missing = true
		} else {
			image, err := promotionImage(&step.req.Manifest, step.app, answer.Digest)
			stored, parseErr := reference.ParseNormalizedNamed(answer.Digest)
			if err != nil || parseErr != nil || stored.String() != answer.Digest || (answer.Tag != "" && reference.TagRegexp.FindString(answer.Tag) != answer.Tag) {
				printRefusal(errout, fmt.Sprintf("image app %s has an invalid applied release (nothing was deployed)", terminalSafe(step.app)), !asJSON)
				return 1
			}
			// The agent refuses the deploy if the app runs another version by the time it deploys it, so what the header says is
			// what is kept.
			step.req.KeepDigest = answer.Digest
			step.header = " (keeps " + terminalSafe(keptVersionName(answer)) + ")"
			step.tag = answer.Tag
			if tagged, ok := stored.(reference.NamedTagged); step.tag == "" && ok {
				step.tag = tagged.Tag()
			}
			step.image = image
			step.appliedID = answer.ID
		}
	}
	if missing {
		return 2
	}
	return 0
}

// keptVersionName is the name a person knows a release by: its tag, or the start of its digest.
func keptVersionName(r appliedRelease) string {
	if r.Tag != "" {
		return r.Tag
	}
	return deploy.ShortDigest(r.Digest)
}
