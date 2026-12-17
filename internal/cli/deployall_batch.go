package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/distribution/reference"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/gitcheck"
	"kedgr/internal/manifest"
)

// prepareBatchTags completes all policy, registry and plan reads before any admission.
func prepareBatchTags(ctx context.Context, client *http.Client, target *agentclient.Target, f commandFlags, m *manifest.Manifest, co gitcheck.Checkout, steps []deployStep, tags map[string]string, out, errout io.Writer) (bool, int) {
	fail := func(err any) (bool, int) {
		printRefusal(errout, safeSecretText(fmt.Sprint(err), target.Token), !f.json)
		return true, 1
	}
	progress := newProgressLine(errout, !f.json && stderrTerminal(errout))
	progress.Start("Checking agent policy")
	policy, err := agentclient.AgentProtection(ctx, client, target)
	progress.Close()
	if err != nil {
		printAgentProtectionError(out, errout, target, err, f.json)
		return true, 1
	}
	protected := m.Protected || policy == agentclient.ProtectionProtected || policy == agentclient.ProtectionLegacyProtected
	if protected && len(co.Changed) > 0 {
		return fail("the manifest has local changes: commit them first: " + terminalSafe(strings.Join(co.Changed, ", ")))
	}
	if policy == agentclient.ProtectionLegacyProtected || (policy == agentclient.ProtectionLegacyUnprotected && protected) {
		return fail("protected tag deployment requires an agent upgrade or an explicit digest")
	}
	if err := guardTaggedKept(ctx, client, target, m, co, steps, policy, f); err != nil {
		return fail(err)
	}
	if protected {
		for i := range steps {
			step := &steps[i]
			if !step.req.KeepVersion || step.previewErr != "" {
				continue
			}
			step.req.Version = step.image
			step.req.VersionTag = step.tag
			step.req.ExpectedApplied = &step.appliedID
			step.req.KeepVersion = false
			step.req.KeepDigest = ""
		}
	}
	if protected && !f.dry && !interactiveDeploy(f, out) {
		return fail("deploy confirmation requires terminal input and preview output; run interactively or deploy an explicit digest")
	}
	fieldDiff := f.wantsDeployFieldPreview()
	if !protected && (policy != agentclient.ProtectionLegacyUnprotected || fieldDiff) {
		return false, 0
	}
	if protected {
		for i := range steps {
			step := &steps[i]
			if m.Apps[step.app].Kind != "image" || step.req.KeepVersion {
				continue
			}
			if _, mutable := tags[step.app]; mutable {
				continue
			}
			image, err := m.CheckImageDeploy(step.app, step.req.Version, true)
			if err != nil {
				return fail(err)
			}
			step.image = image
		}
	}
	for i := range steps {
		step := &steps[i]
		tag, explicit := tags[step.app]
		if !explicit {
			continue
		}
		if policy == agentclient.ProtectionLegacyUnprotected {
			guard := step.req
			guard.DryRun = true
			guard.Modified = guard.Modified || len(co.Changed) > 0
			payload, _ := json.Marshal(guard) //nolint:errcheck // The prepared request contains the validated manifest and scalar request fields.
			progress.Start("Checking legacy agent")
			data, status, e := agentclient.Do(ctx, client, target.Base, target.Prefix, target.Token, "POST", "deploys", "", payload)
			progress.Close()
			var guardErr string
			if e != nil {
				guardErr = "legacy agent check failed"
			} else if status != http.StatusOK {
				guardErr = agentclient.Message(status, data)
			} else if e = imagePlan(data, m, guard, "", tag); e != nil {
				guardErr = e.Error()
			}
			if guardErr != "" {
				guardErr += "; upgrade the agent or deploy an explicit digest"
				if !f.dry {
					return fail(guardErr)
				}
				step.previewErr = guardErr
				continue
			}
			step.preview = data
			continue
		}
		payload, err := json.Marshal(api.ImageLookup{Manifest: *m, App: step.app, Tag: tag})
		if err != nil {
			return fail("cannot construct image tag lookup")
		}
		progress.Start("Resolving image tag")
		result, e := agentclient.DoResult(ctx, client, target.Base, target.Prefix, target.Token, "POST", "images/resolve", "", payload)
		data, status := result.Data, result.Status
		progress.Close()
		if e != nil {
			return fail("image tag lookup failed")
		}
		if status != http.StatusOK {
			printAgentRefusal(errout, safeSecretText(agentclient.Message(status, data), target.Token), !f.json, result.Older)
			return true, 1
		}
		resolved, e := readResolvedImage(data)
		if e != nil || resolved.Tag != tag || !pinnedImage(m, step.app, resolved.Image) {
			return fail("invalid image tag lookup response")
		}
		image := resolved.Image
		step.req.Version, step.req.VersionTag = image, tag
		step.image = image
		if _, e = m.CheckImageDeploy(step.app, image, true); e != nil {
			return fail(e)
		}
	}
	if !protected {
		return false, 0
	}
	if fieldDiff {
		return prepareBatchFieldPreviews(ctx, client, target, f, steps, out, errout)
	}
	for i := range steps {
		step := &steps[i]
		if step.previewErr != "" {
			continue
		}
		preview := step.req
		preview.DryRun = true
		payload, err := json.Marshal(preview)
		if err != nil {
			return fail("cannot construct deploy preview")
		}
		progress.Start("Planning deploy")
		result, e := agentclient.DoResult(ctx, client, target.Base, target.Prefix, target.Token, "POST", "deploys", "", payload)
		data, status := result.Data, result.Status
		progress.Close()
		var planErr error
		if e != nil {
			planErr = errors.New("deploy preview failed")
		} else if status != http.StatusOK {
			planErr = errors.New(agentclient.Message(status, data))
		}
		image, tag := step.image, step.req.VersionTag
		if step.req.KeepVersion {
			tag = step.tag
		}
		if planErr == nil {
			planErr = batchPlan(data, m, f.env, step.req, image, tag, target.Token, f.json)
		}
		if planErr != nil {
			if !f.dry {
				if result.Older {
					printAgentRefusal(errout, safeSecretText(planErr.Error(), target.Token), !f.json, true)
					return true, 1
				}
				return fail(planErr)
			}
			step.previewErr = planErr.Error()
			step.previewOlder = result.Older
			continue
		}
		step.preview = data
	}
	if f.dry {
		return false, 0
	}
	for _, step := range steps {
		if err := showImagePlan(out, step.preview, target.Token, false, "Deploy "+target.Project+"/"+target.Env+" app "+step.app); err != nil {
			return fail(err)
		}
	}
	yes, err := confirmDeploy(ctx, os.Stdin, out)
	if errors.Is(err, errConfirmInterrupted) {
		return true, 130
	}
	if err != nil {
		return fail(err)
	}
	if !yes || ctx.Err() != nil {
		return true, 1
	}
	return false, 0
}

func prepareBatchFieldPreviews(ctx context.Context, client *http.Client, target *agentclient.Target, f commandFlags, steps []deployStep, out, errout io.Writer) (bool, int) {
	stop := func(i int, err error, older bool) (bool, int) {
		code := reportDeployFieldRequestError(out, errout, target, err, older, f.json)
		printDeployBatchStop(errout, target, steps, i, 0)
		return true, code
	}
	for i := range steps {
		step := &steps[i]
		if step.previewErr != "" {
			continue
		}
		preview, older, err := requestDeployFieldPreview(ctx, client, target, &step.req, step.appliedID, step.tag, errout, !f.json)
		if err != nil && !errors.As(err, &step.diffBlockers) {
			if !f.dry {
				return stop(i, err, older)
			}
			step.previewErr, step.previewOlder = err.Error(), older
			step.previewFieldErr = err
			continue
		}
		step.diffPreview = preview
		if f.dry {
			continue
		}
		if preview.Base < 0 {
			return stop(i, errDeployFieldUnavailable, false)
		}
		if len(step.diffBlockers) != 0 {
			_, renderErr := renderDeployFieldPreview(out, target, step.app, preview, step.diffBlockers, false)
			if renderErr != nil {
				err = renderErr
			}
			return stop(i, err, false)
		}
	}
	if f.dry {
		return false, 0
	}
	for i := range steps {
		step := &steps[i]
		var err error
		if i == 0 {
			step.diffShown, err = renderDeployFieldPreview(out, target, step.app, step.diffPreview, nil, false)
		} else {
			heading := "Deploy " + target.Project + "/" + target.Env + " app " + step.app
			err = showImagePlan(out, step.diffPreview.Plan, target.Token, false, heading)
		}
		if err != nil {
			return stop(i, err, false)
		}
	}
	yes, err := confirmDeploy(ctx, os.Stdin, out)
	if errors.Is(err, errConfirmInterrupted) {
		return true, 130
	}
	if err != nil {
		return true, reportDeployFieldError(errout, target, err, false, !f.json)
	}
	if !yes || ctx.Err() != nil {
		return true, 1
	}
	return false, 0
}

func batchPlan(data []byte, m *manifest.Manifest, env string, req api.DeployRequest, image, tag, token string, asJSON bool) error {
	invalid := errors.New("invalid agent deploy plan")
	if m.Apps[req.App].Kind != "compose" {
		return imagePlan(data, m, req, image, tag)
	}
	fields, err := exactFields(data, api.JSONField[api.DeployPlan]("App"), api.JSONField[api.DeployPlan]("Image"), api.JSONField[api.DeployPlan]("Tag"), api.JSONField[api.DeployPlan]("Roles"), api.JSONField[api.DeployPlan]("Blockers"), api.JSONField[api.DeployPlan]("Compose"), api.JSONField[api.DeployPlan]("Diff"), api.JSONField[api.DeployPlan]("Ingress"), api.JSONField[api.DeployPlan]("Remove"), api.JSONField[api.DeployPlan]("Destroy"), api.JSONField[api.DeployPlan]("Restore"), api.JSONField[api.DeployPlan]("Exec"), api.JSONField[api.DeployPlan]("Command"))
	if err != nil {
		return invalid
	}
	if raw := fields[api.JSONField[api.DeployPlan]("Diff")]; raw != nil && !validImageDiff(raw) {
		return invalid
	}
	for _, key := range []string{api.JSONField[api.DeployPlan]("Remove"), api.JSONField[api.DeployPlan]("Destroy"), api.JSONField[api.DeployPlan]("Restore"), api.JSONField[api.DeployPlan]("Exec"), api.JSONField[api.DeployPlan]("Command")} {
		if raw := fields[key]; raw != nil && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return invalid
		}
	}
	var app string
	var gotImage, gotTag *string
	var roles []string
	if json.Unmarshal(fields[api.JSONField[api.DeployPlan]("App")], &app) != nil || app != req.App || json.Unmarshal(fields[api.JSONField[api.DeployPlan]("Image")], &gotImage) != nil || gotImage == nil || *gotImage != "" || json.Unmarshal(fields[api.JSONField[api.DeployPlan]("Roles")], &roles) != nil || roles == nil || len(roles) != 0 {
		return invalid
	}
	if fields[api.JSONField[api.DeployPlan]("Tag")] != nil && (json.Unmarshal(fields[api.JSONField[api.DeployPlan]("Tag")], &gotTag) != nil || gotTag == nil || *gotTag != "") {
		return invalid
	}
	cf, err := exactFields(fields[api.JSONField[api.DeployPlan]("Compose")], api.JSONField[api.ComposePlan]("Project"), api.JSONField[api.ComposePlan]("Services"), api.JSONField[api.ComposePlan]("Volumes"), api.JSONField[api.ComposePlan]("Blockers"))
	if err != nil {
		return invalid
	}
	var plan deploy.ComposePlan
	if json.Unmarshal(cf[api.JSONField[api.ComposePlan]("Project")], &plan.Project) != nil || plan.Project != m.ComposeProject(env, req.App) {
		return invalid
	}
	for _, field := range []string{api.JSONField[api.ComposePlan]("Services"), api.JSONField[api.ComposePlan]("Volumes")} {
		names := make(map[string]bool)
		var entries []json.RawMessage
		if json.Unmarshal(cf[field], &entries) != nil || entries == nil {
			return invalid
		}
		for _, entry := range entries {
			nameKey, actionKey := api.JSONField[api.ComposeService]("Name"), api.JSONField[api.ComposeService]("Action")
			if field == api.JSONField[api.ComposePlan]("Volumes") {
				nameKey, actionKey = api.JSONField[api.ComposeVolume]("Name"), api.JSONField[api.ComposeVolume]("Action")
			}
			item, err := exactFields(entry, nameKey, actionKey)
			var name, action string
			if err != nil || json.Unmarshal(item[nameKey], &name) != nil || json.Unmarshal(item[actionKey], &action) != nil || name == "" || action == "" || names[name] {
				return invalid
			}
			names[name] = true
			if field == api.JSONField[api.ComposePlan]("Services") {
				plan.Services = append(plan.Services, api.ComposeService{Name: name, Action: action})
			} else {
				plan.Volumes = append(plan.Volumes, api.ComposeVolume{Name: name, Action: action})
			}
		}
		if field == api.JSONField[api.ComposePlan]("Volumes") && len(entries) == 0 {
			plan.Volumes = []api.ComposeVolume{}
		}
	}
	if len(plan.Services) == 0 || plan.Volumes == nil {
		return invalid
	}

	top, err := readDeployBlockers(fields[api.JSONField[api.DeployPlan]("Blockers")])
	if err != nil {
		return invalid
	}
	if raw := fields[api.JSONField[api.DeployPlan]("Ingress")]; raw != nil && !validDeployIngress(raw, top) {
		return invalid
	}
	compose, err := readDeployBlockers(cf[api.JSONField[api.ComposePlan]("Blockers")])
	if err != nil {
		return invalid
	}
	safeDecision := func(s string) bool {
		visible := redactSecretText(s, token)
		if !asJSON {
			visible = terminalSafe(visible)
		}
		return visible == s
	}
	if !safeDecision(plan.Project) {
		return errors.New("cannot safely display deploy selection")
	}
	desired := false
	for _, s := range plan.Services {
		if s.Name == "" || (s.Action != "create" && s.Action != "recreate" && s.Action != "keep" && s.Action != "remove") {
			return invalid
		}
		if !safeDecision(s.Name) || !safeDecision(s.Action) {
			return errors.New("cannot safely display deploy selection")
		}
		if s.Action != "remove" {
			desired = true
		}
	}
	if !desired {
		return invalid
	}
	for _, v := range plan.Volumes {
		if v.Name == "" || (v.Action != "create" && v.Action != "keep") {
			return invalid
		}
		if !safeDecision(v.Name) || !safeDecision(v.Action) {
			return errors.New("cannot safely display deploy selection")
		}
	}
	if blockers := append(top, compose...); len(blockers) > 0 {
		return blockers
	}
	return nil
}

// hasTaggedKept identifies historical tag-plus-digest releases that protected agents reject.
func hasTaggedKept(steps []deployStep) bool {
	for _, step := range steps {
		if !step.req.KeepVersion {
			continue
		}
		ref, err := reference.ParseNormalizedNamed(step.req.KeepDigest)
		if err == nil {
			if _, ok := ref.(reference.NamedTagged); ok {
				return true
			}
		}
	}
	return false
}

// guardTaggedKept checks only the historical form whose validity depends on effective protection.
func guardTaggedKept(ctx context.Context, client *http.Client, target *agentclient.Target, m *manifest.Manifest, co gitcheck.Checkout, steps []deployStep, policy agentclient.Protection, f commandFlags) error {
	for i := range steps {
		step := &steps[i]
		if !step.req.KeepVersion {
			continue
		}
		ref, err := reference.ParseNormalizedNamed(step.req.KeepDigest)
		if err != nil {
			return errors.New("invalid applied release")
		}
		if _, tagged := ref.(reference.NamedTagged); !tagged {
			continue
		}
		var guardErr error
		switch {
		case m.Protected || policy == agentclient.ProtectionProtected || policy == agentclient.ProtectionLegacyProtected:
			guardErr = fmt.Errorf("image app %s keeps a tagged digest; deploy an explicit digest", step.app)
		case policy == agentclient.ProtectionLegacyUnprotected && !f.wantsDeployFieldPreview():
			guard := step.req
			guard.DryRun = true
			guard.Modified = guard.Modified || len(co.Changed) > 0
			payload, _ := json.Marshal(guard) //nolint:errcheck // The prepared request contains the validated manifest and scalar request fields.
			data, status, err := agentclient.Do(ctx, client, target.Base, target.Prefix, target.Token, "POST", "deploys", "", payload)
			switch {
			case err != nil:
				guardErr = errors.New("legacy agent check failed; upgrade the agent or deploy an explicit digest")
			case status != http.StatusOK:
				guardErr = errors.New(agentclient.Message(status, data) + "; upgrade the agent or deploy an explicit digest")
			default:
				if err := legacyKeptPlan(data, m, *step); err != nil {
					guardErr = err
				} else if f.dry {
					step.preview = data
				}
			}
		}
		if guardErr != nil {
			if !f.dry {
				return guardErr
			}
			step.previewErr = guardErr.Error()
		}
	}
	return nil
}

func legacyKeptPlan(data []byte, m *manifest.Manifest, step deployStep) error {
	invalid := errors.New("invalid legacy deploy plan; upgrade the agent or deploy an explicit digest")
	fields, err := exactFields(data, api.JSONField[api.DeployPlan]("App"), api.JSONField[api.DeployPlan]("Image"), api.JSONField[api.DeployPlan]("Tag"), api.JSONField[api.DeployPlan]("Roles"), api.JSONField[api.DeployPlan]("Blockers"), api.JSONField[api.DeployPlan]("Compose"), api.JSONField[api.DeployPlan]("Diff"), api.JSONField[api.DeployPlan]("Remove"), api.JSONField[api.DeployPlan]("Destroy"), api.JSONField[api.DeployPlan]("Restore"), api.JSONField[api.DeployPlan]("Exec"), api.JSONField[api.DeployPlan]("Command"), api.JSONField[api.DeployPlan]("SchemaRevert"))
	if err != nil {
		return invalid
	}
	var image string
	if json.Unmarshal(fields[api.JSONField[api.DeployPlan]("Image")], &image) != nil {
		return invalid
	}
	canonical, err := promotionImage(m, step.app, image)
	if err != nil || canonical != step.image {
		return invalid
	}
	tag := step.tag
	if raw := fields[api.JSONField[api.DeployPlan]("Tag")]; raw != nil {
		var present *string
		if json.Unmarshal(raw, &present) != nil || present == nil || *present != tag {
			return invalid
		}
	} else if tag != "" {
		return invalid
	}
	var plan map[string]json.RawMessage
	if json.Unmarshal(data, &plan) != nil {
		return invalid
	}
	plan[api.JSONField[api.DeployPlan]("Image")], _ = json.Marshal(canonical) //nolint:errcheck // A string always marshals to JSON.
	normalized, err := json.Marshal(plan)
	if err != nil || imagePlan(normalized, m, step.req, canonical, tag) != nil {
		return invalid
	}
	return nil
}
