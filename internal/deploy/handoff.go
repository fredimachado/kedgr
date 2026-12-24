package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"

	"github.com/distribution/reference"
)

// The park's failures. Each is fixed text that names nothing of the environment.
var (
	errParkState       = reason.Fixed(reason.HandoffParkStateFailed)
	errParkHelper      = reason.Fixed(reason.HandoffParkHelperFailed)
	errParkStop        = reason.Fixed(reason.HandoffParkStopFailed)
	errParkContainers  = reason.Fixed(reason.HandoffParkContainersRunning)
	errParkVolumes     = reason.Fixed(reason.HandoffParkVolumesUnavailable)
	errParkInterrupted = reason.Fixed(reason.HandoffParkInterrupted)
	errPullState       = reason.Fixed(reason.HandoffPullStateFailed)
	errPullImage       = reason.Fixed(reason.ImagePullFailed)
	errPullInterrupted = reason.Fixed(reason.HandoffPullInterrupted)
)

// containersGoneWait is how long a park waits for the environment's containers to go once its apps are stopped.
const containersGoneWait = 2 * time.Minute

// handoffEngine is what a park needs of the agent server's Docker host. The controller finds it by a type assertion.
type handoffEngine interface {
	composeEngine
	InventoryContainers(context.Context) ([]engine.InventoryContainer, error)
	InspectVolume(context.Context, string) (engine.VolumeInfo, error)
	ProjectVolumes(context.Context, string) ([]string, error)
}

var _ handoffEngine = engine.Host(nil)

// imageTagger is the local-only capability of the agent's own Docker host that tags a pinned image under a Compose
// service's own reference. Handoff starts run only on the agent's sole server, so remote nodes never implement it.
type imageTagger interface {
	TagImage(ctx context.Context, source, repo, tag string) error
}

// appliedApp is one applied app with its release and the manifest that release recorded.
type appliedApp struct {
	release state.Release
	m       manifest.Manifest
	app     manifest.App
}

// appliedApps reads every applied app, in the order a deploy of all of them runs, the connector last. Each release was
// checked on its own, so the order uses only the dependencies among the applied apps: one on an app with no applied release
// orders nothing. Dependencies that form a cycle across the releases are refused with fixed text.
func (c *Controller) appliedApps(ctx context.Context) ([]string, map[string]appliedApp, error) {
	names, err := c.Store.AppliedApps(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]appliedApp{}
	all := manifest.Manifest{Apps: map[string]manifest.App{}}
	for _, name := range names {
		rel, err := c.Store.Applied(ctx, name)
		if err != nil {
			return nil, nil, err
		}
		var m manifest.Manifest
		if err := json.Unmarshal(rel.Manifest, &m); err != nil {
			return nil, nil, errors.New("saved release invalid")
		}
		out[name] = appliedApp{release: rel, m: m, app: m.Apps[name]}
		if name != manifest.ConnectorAppName {
			all.Apps[name] = m.Apps[name]
		}
	}
	for name, app := range all.Apps {
		app.DependsOn = slices.DeleteFunc(slices.Clone(app.DependsOn), func(dep string) bool { _, ok := all.Apps[dep]; return !ok })
		all.Apps[name] = app
	}
	order := all.DeployOrder()
	if len(order) != len(all.Apps) {
		return nil, nil, dependencyCycle(all.Apps, order)
	}
	if _, ok := out[manifest.ConnectorAppName]; ok {
		order = append(order, manifest.ConnectorAppName)
	}
	seen := map[string]bool{}
	for _, name := range order {
		if _, ok := out[name]; seen[name] || !ok {
			return nil, nil, errors.New("applied apps unavailable")
		}
		seen[name] = true
	}
	if len(seen) != len(out) {
		return nil, nil, errors.New("applied apps unavailable")
	}
	return order, out, nil
}

// dependencyCycle is the refusal of applied apps that a dependency cycle blocks: the apps the order could not place, those in
// the cycle and those that wait on it. It names them only when every name is a valid app name.
func dependencyCycle(apps map[string]manifest.App, placed []string) error {
	var stuck []string
	for _, name := range sortedKeys(apps) {
		if !slices.Contains(placed, name) {
			if !manifest.ValidAppName(name) {
				return api.NewError(409, "conflict", "apps of the environment cannot be ordered because of a dependency cycle; deploy them so their dependencies form no cycle, then run kedgr migrate again", nil)
			}
			stuck = append(stuck, name)
		}
	}
	return api.NewError(409, "conflict", "apps "+strings.Join(stuck, ", ")+" cannot be ordered because of a dependency cycle; deploy them so their dependencies form no cycle, then run kedgr migrate again", nil)
}

// HandoffApps is the app list a first park records, read live: every applied app at its applied release, in deploy order with
// the connector last. An image app carries its release's repo@sha256 reference. A Compose app carries, for each service that
// has a container, the registry digest of the image the container runs, read before anything is stopped.
// A Compose app that cannot be moved is refused with one of these fixed reasons (plan-39 slice 4 and amendment A6-1).
const (
	reasonNoRegistryDigest = "a Compose service image has no registry digest"
	reasonMissingReference = "a service uses a service that has no container; deploy the app, then run kedgr migrate again"
	reasonMixedImages      = "the containers of a Compose service run different images; deploy the app, then run kedgr migrate again"
	reasonServiceName      = "a Compose service name must start with a letter or digit, hold only letters, digits, '.', '_' and '-', and be at most 128 characters long"
	reasonImageMount       = "a Compose service mounts an image, which kedgr migrate cannot move yet"
	reasonForeignFiles     = "its project directory on this server holds files Kedgr did not write; move them out, then run kedgr migrate again"
)

// HandoffApps is the app list a first park records, read live. A Compose app that cannot be moved refuses the park with its
// reason, before anything is recorded.
func (c *Controller) HandoffApps(ctx context.Context) ([]state.HandoffApp, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return nil, err
	}
	apps, reasons, err := c.handoffApps(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if reason := reasons[a.Name]; reason != "" {
			if !strings.HasPrefix(reason, "app ") && manifest.ValidAppName(a.Name) {
				reason = "app " + a.Name + ": " + reason
			}
			return nil, api.NewError(409, "conflict", reason, nil)
		}
	}
	return apps, nil
}

// handoffApps reads every applied app at its applied release, in deploy order with the connector last. An image app
// carries its release's repo@sha256 reference. A Compose app carries, for each service that has a container, the registry
// digest of the image the container runs, read before anything is stopped. reasons holds, by app, why a Compose app
// cannot be moved; such an app's pins are incomplete.
func (c *Controller) handoffApps(ctx context.Context) (apps []state.HandoffApp, reasons map[string]string, err error) {
	order, applied, err := c.appliedApps(ctx)
	if err != nil {
		return nil, nil, err
	}
	apps, reasons = make([]state.HandoffApp, 0, len(order)), map[string]string{}
	for i, name := range order {
		a := applied[name]
		h := state.HandoffApp{Name: name, Ordinal: i, Release: a.release.ID, Digest: a.release.Digest, Pins: map[string]string{}}
		if a.app.Kind == "compose" {
			h.Compose, h.Stateful = true, a.app.Stateful
			if h.Pins, reasons[name], err = c.composePins(ctx, name, a.m.ComposeProject(c.Environment, name)); err != nil {
				return nil, nil, err
			}
		} else if ref, err := a.m.ImageReference(name, a.release.Digest); err == nil {
			h.Image = ref.String()
		}
		apps = append(apps, h)
	}
	return apps, reasons, nil
}

// HandoffImages reports, for each applied app, whether a move can reproduce it on the target: a Compose app needs a
// registry digest for each service that has a container, and no such service may use a service that has none. It is read
// live and changes nothing.
func (c *Controller) HandoffImages(ctx context.Context) (api.HandoffImages, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return api.HandoffImages{}, err
	}
	apps, reasons, err := c.handoffApps(ctx)
	if err != nil {
		return api.HandoffImages{}, err
	}
	out := api.HandoffImages{Apps: make([]api.HandoffAppImages, 0, len(apps))}
	for _, a := range apps {
		out.Apps = append(out.Apps, api.HandoffAppImages{Name: a.Name, Reproducible: reasons[a.Name] == "", Reason: reasons[a.Name]})
	}
	return out, nil
}

// HandoffInventory is what a park would record if it began now, read live: the apps HandoffApps lists, the volumes the park
// would record, and the claimed volumes a move leaves where they are, each with its fixed reason.
func (c *Controller) HandoffInventory(ctx context.Context) ([]state.HandoffApp, []state.HandoffVolume, []UnmovableVolume, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return nil, nil, nil, err
	}
	apps, _, err := c.handoffApps(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	vols, stays, err := c.handoffVolumes(ctx, apps, false)
	if err != nil {
		return nil, nil, nil, err
	}
	return apps, vols, stays, nil
}

// HandoffStays lists the claimed volumes a move leaves on this server, each with its fixed reason, read live for the apps
// a park recorded. They stay on the source whatever the phase, so its status keeps showing them after the park. A volume
// the park recorded is never listed here. On a restoring source a handoff start applies a new release with the recorded
// digest, so that release is read too: the status must still answer after a start whose response was lost (review S5-F1).
// Docker keeps the read of a volume waiting while it deletes that volume, so a read that fails during a purge is
// ErrPurgeRunning.
func (c *Controller) HandoffStays(ctx context.Context, apps []state.HandoffApp, recorded []state.HandoffVolume) ([]UnmovableVolume, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return nil, err
	}
	_, stays, err := c.handoffVolumes(ctx, apps, true)
	if err != nil {
		return nil, c.orPurgeRunning(ctx, err)
	}
	return slices.DeleteFunc(stays, func(v UnmovableVolume) bool {
		return slices.ContainsFunc(recorded, func(r state.HandoffVolume) bool { return r.Name == v.Name })
	}), nil
}

// composePins maps each service of the Compose app's project that has a container to the registry digest of the image its
// containers run: the digest, among the image's RepoDigests, of the repository the service's configured image names. A
// service whose containers run different images cannot be moved. A service with
// no container gets no pin; a handoff start leaves it alone. reason is why the app cannot be moved, or "": a service with a
// container whose image has no digest of its repository, or that uses a service with no container, which up --no-deps
// cannot start alone (amendment A6-1). The names in that reason come from the live configuration and are checked first
// (amendment A7-n). A service with a container must also have a name of that grammar, since a start names it to up, and
// must not mount an image, a second image no pin covers. Only the containers that survive their inspect count.
func (c *Controller) composePins(ctx context.Context, app, project string) (pins map[string]string, reason string, err error) {
	// A start after a park replaces the project's directory, which is refused then, so the park must not stop the app.
	if foreign, err := engine.ForeignComposeFiles(c.composeDir(project)); err != nil {
		return nil, "", errComposeFiles
	} else if foreign {
		return nil, reasonForeignFiles, nil
	}
	h := c.agentHostOr()
	ce, ok := h.(interface {
		ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
		ComposeContainerImages(context.Context, []engine.ComposeContainer) ([]engine.ComposeContainer, error)
	})
	if !ok {
		return nil, "", errComposeUnavailable
	}
	containers, err := ce.ComposeContainers(ctx, project)
	if err != nil {
		return nil, "", err
	}
	// A project with no service container has nothing to pin and nothing to start.
	if !slices.ContainsFunc(containers, func(ct engine.ComposeContainer) bool { return !ct.OneOff && ct.Service != "" }) {
		return map[string]string{}, "", nil
	}
	if c.Compose == nil {
		return nil, "", errComposeUnavailable
	}
	out, _, err := c.Compose.Run(ctx, engine.ComposeRun{Project: project, Dir: c.composeDir(project), Command: engine.ComposeConfig{}})
	if err != nil {
		return nil, "", errComposeConfig
	}
	// A configuration with no service names none of the live containers: it is incomplete, not an app with nothing to pin
	// (review S4-F7).
	var cfg composeConfigFile
	if json.Unmarshal(out, &cfg) != nil || len(cfg.Services) == 0 {
		return nil, "", errComposeConfig
	}
	// A service has a container only when one survives its inspect: a container removed after the listing has none, though
	// Docker keeps its image (amendment A7-n, review S4-F2).
	if containers, err = ce.ComposeContainerImages(ctx, containers); err != nil {
		return nil, "", err
	}
	// The image of each configured service that has a container. Every replica must run it: one pin starts them all on
	// the target, so replicas a partial update left on two images cannot move (review S4-F1).
	images := map[string]string{}
	mixed := false
	for _, ct := range containers {
		if _, configured := cfg.Services[ct.Service]; !configured || ct.OneOff {
			continue
		}
		if have, ok := images[ct.Service]; ok && have != ct.ImageID {
			mixed = true
		}
		images[ct.Service] = ct.ImageID
	}
	for _, name := range sortedKeys(images) {
		// A handoff start names each of these services in up's arguments (review S4-F4).
		if !composeServiceName.MatchString(name) {
			return nil, reasonServiceName, nil
		}
		// An image mount's source is a second image the pin does not cover (review S4-F6).
		if slices.ContainsFunc(cfg.Services[name].Volumes, func(m composeConfigMount) bool { return m.Type == "image" }) {
			return nil, reasonImageMount, nil
		}
		for _, other := range referencedServices(cfg.Services[name]) {
			if _, ok := images[other]; !ok {
				return nil, missingReference(app, name, other), nil
			}
		}
	}
	if mixed {
		return nil, reasonMixedImages, nil
	}
	pins = map[string]string{}
	for _, name := range sortedKeys(images) {
		img, err := h.InspectImage(ctx, images[name])
		if err != nil {
			return nil, "", err
		}
		pin, ok := repositoryDigest(cfg.Services[name].Image, img.RepoDigests)
		if !ok {
			return nil, reasonNoRegistryDigest, nil
		}
		pins[name] = pin
	}
	return pins, "", nil
}

// missingReference is the refusal of a service that uses a service with no container. It names the app and both services
// only when each is a valid name and the text stays printable in full.
func missingReference(app, service, other string) string {
	text := "app " + app + ": service " + service + " uses service " + other + ", which has no container; deploy the app, then run kedgr migrate again"
	if manifest.ValidAppName(app) && composeServiceName.MatchString(service) && composeServiceName.MatchString(other) && len(text) <= 300 {
		return text
	}
	if manifest.ValidAppName(app) {
		return "app " + app + ": " + reasonMissingReference
	}
	return reasonMissingReference
}

// composeServiceName is the service grammar of the public Compose refusals (composeMessage).
var composeServiceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// repositoryDigest returns the digest among digests (an image's RepoDigests) of the repository image names, as the
// normalized repo@sha256 reference, the smallest when there are several.
func repositoryDigest(image string, digests []string) (string, bool) {
	configured, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", false
	}
	var pins []string
	for _, d := range digests {
		ref, err := reference.ParseNormalizedNamed(d)
		if err != nil {
			continue
		}
		if digested, ok := ref.(reference.Canonical); ok && ref.Name() == configured.Name() {
			pins = append(pins, digested.String())
		}
	}
	if len(pins) == 0 {
		return "", false
	}
	return slices.Min(pins), true
}

// BeginPark records the start of a move to the agent at to. Only a first park reads the apps live; a retry of a park that
// is stopping or parked keeps the list it recorded first, because what it stopped can no longer be read.
func (c *Controller) BeginPark(ctx context.Context, actor state.Actor, from, to string, tokens []state.FileToken) (state.Handoff, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return state.Handoff{}, err
	}
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return state.Handoff{}, err
	}
	var apps []state.HandoffApp
	if !ok || h.Side != state.HandoffSource || (h.Phase != state.HandoffStopping && h.Phase != state.HandoffParked) {
		if apps, err = c.HandoffApps(ctx); err != nil {
			return state.Handoff{}, err
		}
	}
	return c.Store.BeginPark(ctx, actor, from, to, tokens, apps)
}

// Park begins a move to the agent at to and admits its park operation, bound to that move. The request id is resolved
// before anything changes: one already admitted answers only as this move's park, resent while the move is stopping or
// parked; any other is refused. closed runs once the move is recorded, before the admission, to stop what a closed
// environment does not run.
func (c *Controller) Park(ctx context.Context, actor Actor, req Request, from, to string, tokens []state.FileToken, closed func()) (state.Operation, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return state.Operation{}, err
	}
	stateActor := state.Actor{ID: actor.ID, Name: actor.Name, Remote: actor.Remote}
	if _, err := c.Store.OperationForRequest(ctx, req.RequestID); err == nil {
		h, ok, err := c.Store.Handoff(ctx)
		if err != nil {
			return state.Operation{}, err
		}
		if ok && h.Side == state.HandoffSource && (h.Phase == state.HandoffStopping || h.Phase == state.HandoffParked) {
			sum, err := requestSum(req.ForMove(h.Attempt, from, to))
			if err != nil {
				return state.Operation{}, err
			}
			if op, err := c.Store.AdmissionForRequest(ctx, req.RequestID, actor.ID, sum); err == nil {
				return op, nil
			}
		}
		return state.Operation{}, api.NewError(409, "conflict", "the request id belongs to another request", nil)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return state.Operation{}, err
	}
	h, err := c.BeginPark(ctx, stateActor, from, to, tokens)
	if err != nil {
		return state.Operation{}, err
	}
	closed()
	op, _, err := c.Admit(ctx, actor, req.ForMove(h.Attempt, from, to))
	return op, err
}

// handoffPullKind is the operation that pulls a move's images on its parked target. The gate admits it in any phase; the
// controller admits it only on the parked target of its attempt.
const handoffPullKind = "handoff_pull"

// HandoffPull admits the pull of the images of the move attempt, on its parked target. The request id is bound to the
// attempt, so one resent for another move is another request. The operation pulls each recorded image the target lacks.
func (c *Controller) HandoffPull(ctx context.Context, actor Actor, req Request, attempt string) (state.Operation, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return state.Operation{}, err
	}
	req.Kind, req.move = handoffPullKind, attempt
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return state.Operation{}, err
	}
	if !ok || h.Phase != state.HandoffParked || h.Side != state.HandoffTarget || h.Attempt != attempt {
		return state.Operation{}, api.NewError(409, "conflict", "the move is not waiting for its images here", nil)
	}
	op, _, err := c.Admit(ctx, actor, req)
	return op, err
}

// runHandoffPull makes every image of the move's recorded apps present on its parked target, app by app in the recorded
// order, and marks each app pulled. An app already marked is skipped, and an image Docker holds is not pulled again. The
// registry credentials are those of the app's recorded manifest.
func (c *Controller) runHandoffPull(ctx context.Context, req Request) state.Outcome {
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil || !ok || h.Phase != state.HandoffParked || h.Side != state.HandoffTarget || h.Attempt != req.move {
		return failedAt(stepPullState, errPullState)
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return failedAt(stepPullApps, errPullState)
	}
	for _, a := range apps {
		if a.Pulled {
			continue
		}
		m, err := c.recordedManifest(ctx, a)
		if err != nil {
			return failedAt(stepPullManifest, errPullState)
		}
		refs := slices.Sorted(maps.Values(a.Pins))
		if a.Image != "" {
			refs = append(refs, a.Image)
		}
		for _, ref := range refs {
			named, err := reference.ParseNormalizedNamed(ref)
			if err != nil {
				return failedAt(stepPullPin, errPullImage)
			}
			auth, err := c.registryAuth(ctx, m, reference.Domain(named), false)
			if err != nil {
				return failedAt(stepPullCredentials, errPullImage)
			}
			if _, failure, err := c.ensureHandoffReference(ctx, ref, auth); err != nil {
				logctx.From(ctx, c.Log).WarnContext(ctx, "handoff image unavailable", "failure", failure.Text())
				return failedAt(stepPullImage, reason.Fixed(reason.ImagePullFailed))
			}
		}
		if err := c.Store.MarkPulled(ctx, req.move, a.Name); err != nil {
			return failedAt(stepPullProgress, errPullState)
		}
	}
	return state.Outcome{State: "succeeded"}
}

type handoffImageMode int

const (
	handoffImageOverride handoffImageMode = iota // reference cannot be retagged safely; fall back to pins.yaml
	handoffImagePinned                           // configured image already carries the pin's repository and digest
	handoffImageRetag                            // configured image is a tag (or untagged) in the pin's repository
)

type handoffTag struct {
	pin, repo, tag string
}

// classifyHandoffImage decides how a handoff start makes configured resolve to pin without changing the service's
// Compose config hash when possible. When configured already carries pin's repository and digest, nothing is needed.
// When configured is not digested and its normalized repository equals pin's, tagging pin as repo:tag lets up --pull
// never run the pinned image with the plain hash. Any other reference (repository differs, different digest, or
// unparsable) falls back to the pins.yaml override because Docker cannot retag a digest or safely retarget another
// repository.
func classifyHandoffImage(configured, pin string) (handoffImageMode, handoffTag) {
	pinRef, err := reference.ParseNormalizedNamed(pin)
	if err != nil {
		return handoffImageOverride, handoffTag{}
	}
	pinCanonical, ok := pinRef.(reference.Canonical)
	if !ok {
		return handoffImageOverride, handoffTag{}
	}
	cfgRef, err := reference.ParseNormalizedNamed(configured)
	if err != nil || cfgRef.Name() != pinRef.Name() {
		return handoffImageOverride, handoffTag{}
	}
	if cfgCanonical, digested := cfgRef.(reference.Canonical); digested {
		if cfgCanonical.Digest() == pinCanonical.Digest() {
			return handoffImagePinned, handoffTag{}
		}
		return handoffImageOverride, handoffTag{}
	}
	tagged, ok := reference.TagNameOnly(cfgRef).(reference.NamedTagged)
	if !ok {
		return handoffImageOverride, handoffTag{}
	}
	return handoffImageRetag, handoffTag{pin: pin, repo: tagged.Name(), tag: tagged.Tag()}
}

type handoffTagState int

const (
	tagAbsent   handoffTagState = iota // repo:tag does not exist locally: safe to tag with pin
	tagMatches                         // repo:tag already resolves to pin's image ID: no write needed
	tagOccupied                        // repo:tag already resolves to another image: never move it; fall back to pins.yaml
)

// localTagState inspects tag.repo:tag.tag against tag.pin on h so a handoff start never moves an existing tag that
// resolves to another image.
func localTagState(ctx context.Context, h Host, tag handoffTag) (handoffTagState, error) {
	ref := tag.repo + ":" + tag.tag
	existing, err := h.InspectImage(ctx, ref)
	if statusIs(err, 404) {
		return tagAbsent, nil
	}
	if err != nil || existing.ID == "" {
		return 0, errComposePlan
	}
	pinImg, err := h.InspectImage(ctx, tag.pin)
	if statusIs(err, 404) {
		// Pin is not held locally yet, so existing cannot resolve to it.
		return tagOccupied, nil
	}
	if err != nil || pinImg.ID == "" {
		return 0, errComposePlan
	}
	if existing.ID == pinImg.ID {
		return tagMatches, nil
	}
	return tagOccupied, nil
}

// handoffOverride returns the pins override and local image tags for a handoff start of req.
//
// Each named service whose configured image resolves in the pin's repository is left out of the override when its local
// tag is either absent (tagged after ensureHandoffImages makes the pin present) or already resolves to the pin's image
// ID (no write needed), so Compose computes the plain config hash that later normal plans and drift checks expect. A
// service whose configured image already carries the pin's digest needs no tag.
//
// The pins.yaml override is kept only as a fallback when a service's reference cannot be retagged safely (the local tag
// already resolves to another image, repository differs, different digest, unparsable reference, or two services sharing
// one tag with different pins), and when retrying a service whose existing containers were created by an earlier
// override (ct.Image == pin while the Compose file spells the image differently), so the retry keeps their hash and does
// not recreate them (plan-39 R5-1, n2). Any other existing container keeps its service out of the override so its plain
// hash is preserved. A container gone by its inspect counts as none.
//
// Such a service is refused with errStartReplica when its reference does not lead to the pin and it has fewer containers
// than its scale: up would create the missing ones from that reference (#589). A container in any state counts, for
// Compose starts an existing one again, or fails, and creates none in its place.
func (c *Controller) handoffOverride(ctx context.Context, project string, cfg composeConfigFile, req Request) (map[string]string, []handoffTag, error) {
	h := c.agentHostOr()
	ce, ok := h.(interface {
		ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
		ComposeContainerImages(context.Context, []engine.ComposeContainer) ([]engine.ComposeContainer, error)
	})
	if !ok {
		return nil, nil, errComposeUnavailable
	}
	containers, err := ce.ComposeContainers(ctx, project)
	if err != nil {
		return nil, nil, errComposePlan
	}
	containers = slices.DeleteFunc(slices.Clone(containers), func(ct engine.ComposeContainer) bool {
		_, named := req.handoffPins[ct.Service]
		return ct.OneOff || !named
	})
	if containers, err = ce.ComposeContainerImages(ctx, containers); err != nil {
		return nil, nil, errComposePlan
	}
	hasPlain := map[string]bool{}
	hasPinned := map[string]bool{}
	replicas := map[string]int{}
	for _, ct := range containers {
		replicas[ct.Service]++
		if ct.Image == req.handoffPins[ct.Service] {
			hasPinned[ct.Service] = true
		} else {
			hasPlain[ct.Service] = true
		}
	}
	modes := make(map[string]handoffImageMode, len(req.handoffServices))
	targets := make(map[string]handoffTag, len(req.handoffServices))
	// Two services sharing the same repo:tag with different pins cannot both use that single local tag; fall back to
	// pins.yaml for those services.
	tagPin := map[string]string{}
	tagConflict := map[string]bool{}
	for _, name := range req.handoffServices {
		mode, tag := classifyHandoffImage(cfg.Services[name].Image, req.handoffPins[name])
		modes[name], targets[name] = mode, tag
		if mode != handoffImageRetag || (!hasPlain[name] && hasPinned[name]) {
			continue
		}
		key := tag.repo + ":" + tag.tag
		if prev, seen := tagPin[key]; seen && prev != tag.pin {
			tagConflict[key] = true
		} else {
			tagPin[key] = tag.pin
		}
	}
	pins := map[string]string{}
	var tags []handoffTag
	seenTag := map[string]bool{}
	tagStates := map[string]handoffTagState{}
	// override gives a service whose reference does not lead to its pin the pin, unless a plain container keeps it out.
	override := func(name string) error {
		switch {
		case !hasPlain[name]:
			pins[name] = req.handoffPins[name]
		case replicas[name] < cfg.Services[name].scale():
			return errStartReplica
		}
		return nil
	}
	for _, name := range req.handoffServices {
		pin := req.handoffPins[name]
		mode := modes[name]
		tag := targets[name]
		if mode == handoffImageRetag && tagConflict[tag.repo+":"+tag.tag] {
			mode = handoffImageOverride
		}
		switch mode {
		case handoffImagePinned:
			if !hasPlain[name] && hasPinned[name] && cfg.Services[name].Image != pin {
				pins[name] = pin
			}
		case handoffImageRetag:
			if !hasPlain[name] && hasPinned[name] {
				pins[name] = pin
				continue
			}
			key := tag.repo + ":" + tag.tag
			state, checked := tagStates[key]
			if !checked {
				state, err = localTagState(ctx, h, tag)
				if err != nil {
					return nil, nil, err
				}
				tagStates[key] = state
			}
			switch state {
			case tagAbsent:
				if !seenTag[key] {
					seenTag[key] = true
					tags = append(tags, tag)
				}
			case tagMatches:
			case tagOccupied:
				if err := override(name); err != nil {
					return nil, nil, err
				}
			}
		case handoffImageOverride:
			if err := override(name); err != nil {
				return nil, nil, err
			}
		}
	}
	return pins, tags, nil
}

// tagHandoffImages tags each pinned image under its Compose service's configured repo:tag so up --pull never runs the
// pinned image with the service's plain Compose config hash.
func (c *Controller) tagHandoffImages(ctx context.Context, host Host, tags []handoffTag) error {
	if len(tags) == 0 {
		return nil
	}
	tagger, ok := host.(imageTagger)
	if !ok {
		return errComposeUnavailable
	}
	for _, t := range tags {
		if err := tagger.TagImage(ctx, t.pin, t.repo, t.tag); err != nil {
			logctx.From(ctx, c.Log).WarnContext(ctx, "handoff image tag failed")
			return errComposeFailed
		}
	}
	return nil
}

// namedContainers returns the containers of the services in names.
func namedContainers(cs []engine.ComposeContainer, names []string) []engine.ComposeContainer {
	return slices.DeleteFunc(slices.Clone(cs), func(ct engine.ComposeContainer) bool { return !slices.Contains(names, ct.Service) })
}

// pinsOverride is the Compose override that sets the image of each service in pins to its pin, and nothing else.
func pinsOverride(pins map[string]string) []byte {
	var b strings.Builder
	b.WriteString("services:\n")
	for _, name := range sortedKeys(pins) {
		n, _ := json.Marshal(name)         //nolint:errcheck // A string always marshals.
		ref, _ := json.Marshal(pins[name]) //nolint:errcheck // As above.
		b.WriteString("  " + string(n) + ":\n    image: " + string(ref) + "\n")
	}
	return []byte(b.String())
}

// ensureHandoffImages makes the pin of every service a handoff start names present, pulling only an absent one, with
// the registry credentials of the request's manifest.
func (c *Controller) ensureHandoffImages(ctx context.Context, req Request) error {
	for _, name := range req.handoffServices {
		ref := req.handoffPins[name]
		named, err := reference.ParseNormalizedNamed(ref)
		if err != nil {
			return errPullImage
		}
		auth, err := c.registryAuth(ctx, req.Manifest, reference.Domain(named), false)
		if err != nil {
			return errPullImage
		}
		if _, failure, err := c.ensureHandoffReference(ctx, ref, auth); err != nil {
			logctx.From(ctx, c.Log).WarnContext(ctx, "handoff image unavailable", "failure", failure.Text())
			return errPullImage
		}
	}
	return nil
}

// The fixed reasons HandoffCheck gives for an app a handoff start could not start again. The connector has its own, because
// kedgr ingress apply releases it and kedgr deploy does not.
const (
	HandoffNotStartable          = "the recorded release cannot be started again"
	HandoffLocalChanges          = "the recorded release has local changes and the environment is protected: deploy the app from a clean checkout first"
	HandoffConnectorLocalChanges = "the recorded ingress connector release has local changes and the environment is protected: run kedgr ingress apply from a clean checkout first"
)

// HandoffAppCheck is what HandoffCheck reads once from an app's handoff target release: why it cannot be started again
// ("" when it can), the sorted distinct placement.server names that release pins, and its per-role placement label
// requirements.
type HandoffAppCheck struct {
	Reason  string
	Servers []string
	Labels  []api.HandoffPlacementLabels
}

// HandoffCheck resolves each recorded app's target release (HandoffTarget) once and reports both why a handoff start
// cannot start it again, or "" when it can (a start is a rollback to that release, so this checks resolution and
// refuseLocalChanges, council PB-F1), and the sorted distinct placement.server names (manifest.OnServer) pinned by its
// image roles (including the managed connector) or Compose placement. A resolution failure stays unstartable
// (HandoffNotStartable) with no pins. It returns no error, so it takes sole, the Host SoleHost returned to its caller,
// which refused a cluster of several servers (plan section 2.7).
func (c *Controller) HandoffCheck(ctx context.Context, sole Host, apps []state.HandoffApp) map[string]HandoffAppCheck {
	out := make(map[string]HandoffAppCheck, len(apps))
	for _, a := range apps {
		// The release a start runs: under deploy.retain: 1 an earlier start may have retired the recorded id (plan-39 R5-2).
		planned, err := c.rollbackRequest(ctx, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: a.Name, TargetRelease: c.HandoffTarget(ctx, sole, a)}})
		if err != nil {
			out[a.Name] = HandoffAppCheck{Reason: HandoffNotStartable}
			continue
		}
		servers, labels := handoffPlacement(planned.Manifest, a.Name)
		check := HandoffAppCheck{
			Servers: servers,
			Labels:  labels,
		}
		err = c.refuseLocalChanges(ctx, planned)
		switch {
		case err == nil:
		case errors.Is(err, errLocalChanges) && a.Name == manifest.ConnectorAppName:
			check.Reason = HandoffConnectorLocalChanges
		case errors.Is(err, errLocalChanges):
			check.Reason = HandoffLocalChanges
		default:
			check.Reason = HandoffNotStartable
		}
		out[a.Name] = check
	}
	return out
}

// handoffPlacement collects the sorted distinct OnServer names and per-role non-empty node label requirements from app's
// resolved placements in m. The managed connector is reported once with Role "".
func handoffPlacement(m manifest.Manifest, app string) ([]string, []api.HandoffPlacementLabels) {
	a, ok := m.Apps[app]
	if !ok {
		return nil, nil
	}
	seen := map[string]struct{}{}
	var labels []api.HandoffPlacementLabels
	record := func(role string, w manifest.Where) {
		if on, ok := w.(manifest.OnServer); ok {
			if on.Server != "" {
				seen[on.Server] = struct{}{}
			}
			return
		}
		pairs := w.NodeLabels().Pairs()
		if len(pairs) == 0 {
			return
		}
		lbls := make(map[string]string, len(pairs))
		for _, p := range pairs {
			lbls[p.Key] = p.Value
		}
		labels = append(labels, api.HandoffPlacementLabels{Role: role, Labels: lbls})
	}
	switch {
	case m.Connector && app == manifest.ConnectorAppName && m.Ingress != nil && m.Ingress.Cloudflare != nil:
		record("", m.ConnectorWhere())
	case a.Kind == "compose":
		if on, ok := m.RoleWhere(app, "").(manifest.OnServer); ok && on.Server != "" {
			seen[on.Server] = struct{}{}
		}
	case a.Kind == "image":
		for _, role := range sortedKeys(a.Roles) {
			record(role, m.RoleWhere(app, role))
		}
	}
	var servers []string
	if len(seen) > 0 {
		servers = slices.Sorted(maps.Keys(seen))
	}
	return servers, labels
}

// runPark stops the environment for a move. It works from the recorded app list only, so a retry after a failure stops what
// is left: it removes the probe helper, stops the apps in reverse deploy order (an app already gone counts as stopped), waits
// for every container of the environment to go, and records the volumes it leaves. Claims are kept: the names stay the
// environment's while it is parked.
func (c *Controller) runPark(ctx context.Context) state.Outcome {
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil || !ok || h.Side != state.HandoffSource || (h.Phase != state.HandoffStopping && h.Phase != state.HandoffParked) {
		return failedAt(stepParkState, errParkState)
	}
	if h.Phase == state.HandoffParked {
		return state.Outcome{State: "succeeded"}
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return failedAt(stepParkApps, errParkState)
	}
	if c.DropProbeHelper != nil {
		if err := c.DropProbeHelper(ctx); err != nil {
			return failedAt(stepParkHelper, errParkHelper)
		}
	}
	// The claims of what is stopped are collected here and never released.
	ctx, _, _ = removalContext(ctx)
	for i := len(apps) - 1; i >= 0; i-- {
		if err := c.stopForPark(ctx, apps[i]); err != nil {
			return failedAt(stepParkStop, errParkStop)
		}
	}
	if err := c.waitContainersGone(ctx, apps); err != nil {
		return failedAt(stepParkDrain, errParkContainers)
	}
	vols, _, err := c.handoffVolumes(ctx, apps, false)
	if err != nil {
		return failedAt(stepParkVolumes, errParkVolumes)
	}
	if err := c.Store.FinishPark(ctx, h.Attempt, vols); err != nil {
		return failedAt(stepParkRecording, errParkState)
	}
	return state.Outcome{State: "succeeded"}
}

// recordedManifest is the manifest of a recorded app's release. The gate keeps the applied release what the park recorded.
func (c *Controller) recordedManifest(ctx context.Context, a state.HandoffApp) (manifest.Manifest, error) {
	return c.appliedManifest(ctx, a, false)
}

// appliedManifest is the manifest of a recorded app's applied release, which must be the release the park recorded or,
// with started, one a handoff start applied: a release with the recorded digest.
func (c *Controller) appliedManifest(ctx context.Context, a state.HandoffApp, started bool) (manifest.Manifest, error) {
	rel, err := c.Store.Applied(ctx, a.Name)
	if err != nil {
		return manifest.Manifest{}, err
	}
	if rel.ID != a.Release && (!started || rel.Digest != a.Digest) {
		return manifest.Manifest{}, errors.New("applied release changed")
	}
	var m manifest.Manifest
	if err := json.Unmarshal(rel.Manifest, &m); err != nil {
		return manifest.Manifest{}, err
	}
	return m, nil
}

// stopForPark stops one recorded app and keeps its state: a Compose app's project goes down with its volumes kept, and an
// image app's bound services are deleted. What is already gone counts as stopped.
func (c *Controller) stopForPark(ctx context.Context, a state.HandoffApp) error {
	m, err := c.recordedManifest(ctx, a)
	if err != nil {
		return err
	}
	if a.Compose {
		return c.composeDown(ctx, m.ComposeProject(c.Environment, a.Name), false)
	}
	bindings, err := c.Store.Bindings(ctx, a.Name)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		if err := c.deleteBoundService(ctx, state.Intent{Name: b.Name, ServiceID: b.ServiceID}); err != nil {
			return err
		}
	}
	return nil
}

// waitContainersGone waits until every container of the environment is stopped: one with its labels, a Compose project
// or a Swarm service it claims. It makes no exception: the helper, the archive and restore helpers, jobs and sessions are all gone by
// now. It gives up after containersGoneWait, and at once when Docker cannot list the containers: only a complete list
// shows that none runs.
func (c *Controller) waitContainersGone(ctx context.Context, apps []state.HandoffApp) error {
	he, ok := c.agentHostOr().(handoffEngine)
	if !ok {
		return errors.New("container inventory unavailable")
	}
	claims, err := c.Store.Claims(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, containersGoneWait)
	defer cancel()
	for {
		containers, err := he.InventoryContainers(ctx)
		if err != nil {
			return err
		}
		if !c.anyOwnedLive(containers, claims) {
			return nil
		}
		if sleepContext(ctx, time.Second) != nil {
			return errors.New("containers still running")
		}
	}
}

// anyOwnedLive reports whether a container of the environment is in any state but a known stopped one.
func (c *Controller) anyOwnedLive(containers []engine.InventoryContainer, claims []state.Claim) bool {
	for _, ct := range containers {
		if idle(ct.State) {
			continue
		}
		owned := c.id().Owns(ct.Labels) ||
			slices.Contains(claims, state.Claim{Kind: state.ClaimComposeProject, Name: ct.Labels["com.docker.compose.project"]}) ||
			slices.Contains(claims, state.Claim{Kind: state.ClaimService, Name: ct.Labels["com.docker.swarm.service.name"]})
		if owned {
			return true
		}
	}
	return false
}

// The reasons a claimed volume stays where it is (amendment A9-1). Each is fixed text; a driver is named only when its name
// is a Docker driver name.
const (
	volumeNotOwned   = "created outside this environment"
	volumeBindBacked = "bind-backed"
)

// composeProjectLabel is the label Compose writes on what it creates for a project, volumes included, at creation.
const composeProjectLabel = "com.docker.compose.project"

// driverName reports whether s is a name Docker gives a volume driver: a plugin's named reference,
// [registry[:port]/]name[/name...][:tag], without a digest.
func driverName(s string) bool {
	ref, err := reference.ParseNormalizedNamed(s)
	if err != nil {
		return false
	}
	_, digested := ref.(reference.Digested)
	return !digested
}

// UnmovableVolume is a volume the environment claims that a move neither copies nor removes, with its fixed reason.
type UnmovableVolume struct{ Name, Reason string }

// volumeOwners is what says a volume was created by this environment (amendments A9-1, A9-2), read from the applied apps.
type volumeOwners struct {
	id       scope.ID
	projects map[string]bool // the Compose projects of the applied Compose apps
	images   map[string]bool // the derived names of the volumes the applied image releases mount
}

// movableVolume reports whether a volume moves with the environment, or the fixed reason it stays. It moves only when this
// environment created it and it holds its own data. Created here means one of: Compose's project label names an applied
// Compose app's project; its name is an applied image release's derived volume name and it has no Compose project label,
// so no Compose project can alias it; or it carries the environment's own labels, as a restore writes them. Its own data
// means the local driver with no device and no bind option. What a Compose file declares today does not enter.
func (o volumeOwners) movableVolume(name string, v engine.VolumeInfo) (bool, string) {
	project, composed := v.Labels[composeProjectLabel]
	owned := composed && o.projects[project] || !composed && o.images[name] || o.id.Owns(v.Labels)
	if !owned {
		return false, volumeNotOwned
	}
	if reason := volumeDataReason(v); reason != "" {
		return false, reason
	}
	return true, ""
}

// volumeDataReason reports why a volume does not hold its own data, or "" when it does: the local driver with no device and
// no bind option.
func volumeDataReason(v engine.VolumeInfo) string {
	_, device := v.Options["device"]
	switch {
	case v.Driver != "local":
		if len(v.Driver) <= 255 && driverName(v.Driver) {
			return "driver " + v.Driver
		}
		return "driver"
	case device || strings.Contains(v.Options["o"], "bind"):
		return volumeBindBacked
	}
	return ""
}

// sameVolume reports whether Docker's volume is the one a move recorded, on positive evidence only: a creation time recorded
// and reported alike, never two empty ones, the same labels, and still a volume that holds its own data. A volume whose
// identity or data cannot be established this way is not the recorded one: a move neither copies nor deletes it.
func sameVolume(rec state.HandoffVolume, info engine.VolumeInfo) bool {
	return rec.Created != "" && info.CreatedAt == rec.Created && maps.Equal(info.Labels, rec.Labels) && volumeDataReason(info) == ""
}

// handoffOwners reads what says a volume is this environment's from the recorded apps: the Compose project of each Compose
// app and the derived names of the volumes each image app mounts. With started, an app's manifest may come from a release
// a handoff start applied (appliedManifest).
func (c *Controller) handoffOwners(ctx context.Context, apps []state.HandoffApp, started bool) (volumeOwners, error) {
	owners := volumeOwners{id: c.id(), projects: map[string]bool{}, images: map[string]bool{}}
	for _, a := range apps {
		m, err := c.appliedManifest(ctx, a, started)
		if err != nil {
			return volumeOwners{}, err
		}
		if a.Compose {
			owners.projects[m.ComposeProject(c.Environment, a.Name)] = true
			continue
		}
		for _, name := range declaredVolumes(m.Apps[a.Name], func(v string) string { return m.VolumeName(c.Environment, v) }) {
			owners.images[name] = true
		}
	}
	return owners, nil
}

// HandoffVolumeIntact reports whether Docker still holds, under a recorded volume's name, the volume the park recorded
// (sameVolume), and still one that moves with the environment. A volume made under that name after the
// park, such as an operator's, is not, and a move must not copy it as the environment's. An error means Docker or the state
// could not be read, including a volume Docker no longer holds.
func (c *Controller) HandoffVolumeIntact(ctx context.Context, v state.HandoffVolume) (bool, error) {
	sole, err := c.soleHost(ctx)
	if err != nil {
		return false, err
	}
	ve, ok := sole.(interface {
		InspectVolume(context.Context, string) (engine.VolumeInfo, error)
	})
	if !ok {
		return false, errors.New("volume inspect unavailable")
	}
	info, err := ve.InspectVolume(ctx, v.Name)
	if err != nil {
		return false, err
	}
	if !sameVolume(v, info) {
		return false, nil
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return false, err
	}
	owners, err := c.handoffOwners(ctx, apps, false)
	if err != nil {
		return false, err
	}
	movable, _ := owners.movableVolume(v.Name, info)
	return movable, nil
}

// handoffVolumes sorts the volumes of the stopped environment: the volumes it claims, the named volumes of its image apps,
// and the volumes Compose made for its projects, each read once. A volume movableVolume accepts is recorded with its labels
// and creation time; any other stays where it is, with its reason. A volume Docker does not hold is left out. An environment
// with no volume to look for does not need Docker. started is handoffOwners'.
func (c *Controller) handoffVolumes(ctx context.Context, apps []state.HandoffApp, started bool) ([]state.HandoffVolume, []UnmovableVolume, error) {
	he, ok := c.agentHostOr().(handoffEngine)
	errInventory := errors.New("volume inventory unavailable")
	owners, err := c.handoffOwners(ctx, apps, started)
	if err != nil {
		return nil, nil, err
	}
	names := maps.Clone(owners.images)
	claims, err := c.Store.Claims(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, claim := range claims {
		if claim.Kind == state.ClaimVolume {
			names[claim.Name] = true
		}
	}
	for _, project := range sortedKeys(owners.projects) {
		if !ok {
			return nil, nil, errInventory
		}
		made, err := he.ProjectVolumes(ctx, project)
		if err != nil {
			return nil, nil, err
		}
		for _, name := range made {
			names[name] = true
		}
	}
	var vols []state.HandoffVolume
	var stays []UnmovableVolume
	for _, name := range sortedKeys(names) {
		if !ok {
			return nil, nil, errInventory
		}
		info, err := he.InspectVolume(ctx, name)
		if statusIs(err, 404) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if movable, reason := owners.movableVolume(name, info); !movable {
			stays = append(stays, UnmovableVolume{Name: name, Reason: reason})
			continue
		}
		vols = append(vols, state.HandoffVolume{Name: name, Labels: info.Labels, Created: info.CreatedAt})
	}
	return vols, stays, nil
}

// pinnedConfig is cfg with each pinned service's image set to its pin; with no pin it is cfg. A handoff start judges a
// container it keeps against the pin a park recorded, not against the image the service's configured tag names now:
// the tag may have moved since park (orchestrator decision on the known gap of plan-39 R5-1).
func pinnedConfig(cfg composeConfigFile, pins map[string]string) composeConfigFile {
	if len(pins) == 0 {
		return cfg
	}
	services := make(map[string]composeConfigService, len(cfg.Services))
	for name, svc := range cfg.Services {
		if pin, ok := pins[name]; ok {
			svc.Image = pin
		}
		services[name] = svc
	}
	cfg.Services = services
	return cfg
}
