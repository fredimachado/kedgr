package deploy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/distribution/reference"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/version"
)

func (c *Controller) id() scope.ID {
	return scope.ID{Project: c.Project, Environment: c.Environment}
}

type Request struct {
	api.DeployRequest

	// run ties the admission to a deploy run's lease. It is unexported, so it is not public, not in the request hash and not
	// persisted with the operation: a retry of the same request is the same request whatever run sends it.
	run state.RunLease

	// recordTag is the tag to record when the version is a digest taken from an earlier release: the tag of the release a
	// rollback returns to, or of the applied release a keep_version deploy keeps. It is unexported, so a client cannot send
	// it, and it is not in the request hash.
	recordTag string
	rollback  bool
	// drift marks a Compose plan that only compares, so a server that could start nothing now does not refuse it.
	drift bool

	// move binds a park admission to its move: the attempt and the addresses are in the request hash, so a park's request
	// id resent for another move is another request. A pull holds its attempt, and a handoff start its kind and attempt,
	// for the same reason. It is unexported, so it is not public and not persisted.
	move string

	// handoffServices and handoffPins make a rollback a handoff start (plan-39 slice 4, R5-1, R6-1, A6-6). The run starts
	// only handoffServices, the app's services that had a container at park, sorted, with up --no-deps --pull never; each
	// pinned image is tagged under the service's own reference when its normalized repository matches so containers keep
	// the plain config hash, falling back to a pins override only when retagging is unsafe or when retrying a container an
	// earlier override made. handoffServices is non-nil for a handoff start, even when no service had a container. Only
	// the handoff start sets them, after its own checks; they are unexported, so they are not public, not in the request
	// hash and not persisted.
	handoffServices []string
	handoffPins     map[string]string
}

// forHandoff returns req as a handoff start of an app whose park recorded pins: one per service that had a container.
func (req Request) forHandoff(pins map[string]string) Request {
	req.handoffServices = sortedKeys(pins)
	if req.handoffServices == nil {
		req.handoffServices = []string{}
	}
	req.handoffPins = maps.Clone(pins)
	return req
}

// admissionKind is the kind req is admitted, gated and dispatched as. A handoff start is a rollback that runs under its own
// kind (amendments A8-5, A8-13).
func (req Request) admissionKind() string {
	switch {
	case req.handoffServices != nil:
		return handoffStartKind
	case req.Kind == "":
		return "deploy"
	}
	return req.Kind
}

// ForMove returns req as the park of the move attempt from from to to. Only Controller.Park sets it.
func (req Request) ForMove(attempt, from, to string) Request {
	req.move = attempt + "\x00" + from + "\x00" + to
	return req
}

// requestSum is the hash that makes a resent request the same request: everything but its id and dry run, with the
// connector app of an ingress admission and the move of a park, a pull, a purge or a handoff start.
func requestSum(req Request) ([32]byte, error) {
	// An ingress admission records the connector app before hashing the request.
	hashReq := req
	if hashReq.Kind == "ingress" {
		hashReq.App = manifest.ConnectorAppName
	}
	hashReq.RequestID = ""
	hashReq.DryRun = false
	encoded, err := json.Marshal(hashReq)
	if err != nil {
		return [32]byte{}, err
	}
	if req.move != "" {
		encoded = append(append(encoded, 0), req.move...)
	}
	return sha256.Sum256(encoded), nil
}

// InRun returns req as an admission of the deploy run r. Only the agent route that read the run from its client sets it.
func (req Request) InRun(r state.RunLease) Request {
	req.run = r
	return req
}

func (req Request) publicRequest() (json.RawMessage, error) {
	return json.Marshal(struct {
		App             string `json:"app"`
		Version         string `json:"version"`
		Commit          string `json:"commit"`
		Modified        bool   `json:"modified,omitempty"`
		Adopt           bool   `json:"adopt"`
		RevertSchema    bool   `json:"revert_schema,omitempty"`
		TargetRelease   int64  `json:"target_release,omitempty"`
		ReplaceExisting bool   `json:"replace_existing,omitempty"`
		AllowRecreate   bool   `json:"allow_recreate,omitempty"`
		Volumes         bool   `json:"volumes,omitempty"`
		Tunnel          bool   `json:"tunnel,omitempty"`
		RestoreKey      string `json:"restore_key,omitempty"`
		RestoreInto     string `json:"restore_into,omitempty"`
		KeepVersion     bool   `json:"keep_version,omitempty"`
		KeepDigest      string `json:"keep_digest,omitempty"`
		VersionTag      string `json:"version_tag,omitempty"`
		ExpectedApplied *int64 `json:"expected_applied,omitempty"`
	}{req.App, req.Version, req.Commit, req.Modified, req.Adopt, req.RevertSchema, req.TargetRelease, req.ReplaceExisting, req.AllowRecreate, req.Volumes, req.Tunnel, req.RestoreKey, req.RestoreInto, req.KeepVersion, req.KeepDigest, req.VersionTag, req.ExpectedApplied})
}

type Actor struct {
	ID, Name, Remote string
	Admin            bool
	// Agent marks an AI agent's token. On a protected environment its changes are held until a person approves them.
	Agent bool
}
type Plan = api.DeployPlan
type ExecPlan = api.ExecPlan
type SchemaRevertSummary = api.SchemaRevertSummary

type Engine interface {
	InspectService(context.Context, string) (engine.ServiceSnapshot, error)
	CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error)
	UpdateService(context.Context, string, uint64, json.RawMessage, *engine.RegistryAuth) error
	DeleteService(context.Context, string) error
	InspectNetwork(context.Context, string) (engine.Network, error)
	ServiceTasks(context.Context, string) ([]engine.ServiceTask, error)
}

var _ Engine = engine.Cluster(nil)

type Foreign struct {
	Claims  map[state.Claim]bool
	Images  map[string]bool
	Ingress []state.IngressState
}

type ClaimConflict struct{ Claim state.Claim }

func (e ClaimConflict) Error() string {
	return fmt.Sprintf("name %s is taken by another project or environment on this server", e.Claim.Name)
}

func (e ClaimConflict) Unwrap() error                 { return reason.DockerNameTaken(e.Claim.Name) }
func (e ClaimConflict) ConflictingClaim() state.Claim { return e.Claim }

type Controller struct {
	Reserve           func(context.Context, []state.Claim) ([]state.Claim, error)
	FinishReservation func(context.Context, []state.Claim, []state.Claim, []state.Claim) error
	Foreign           func(context.Context) (Foreign, error)
	Log               *slog.Logger
	// Engine is the cluster's Swarm manager API.
	Engine Engine
	// Hosts is the Docker host of each server. Nil means host work fails as Docker unavailable.
	Hosts       Hosts
	Store       *state.Store
	Environment string
	Network     string
	// Project is the project this hosted environment belongs to. A deploy or an apply of a manifest of another project is
	// refused. Empty means no check, which only tests build.
	Project   string
	Protected bool
	// CloudflareURL is the Cloudflare API base URL. Empty means the production API.
	CloudflareURL string
	// CloudflareHTTP makes the Cloudflare API requests. Nil: the API client's default. Tests set it.
	CloudflareHTTP *http.Client
	// Compose runs the Compose CLI for Compose apps. StateDir holds their working directories under compose/.
	Compose  ComposeRunner
	StateDir string
	// Restorer reads backups from object storage for a restore. Nil means restore is unavailable.
	Restorer VolumeRestorer
	// Backups runs the volume backups of `backup:` hooks. Nil means a deploy with such a hook fails at it.
	Backups BackupRunner
	// recoverMu serializes Recover and ResolveRecovery so a resolve never lands during a recovery attempt's Docker changes.
	recoverMu sync.Mutex
	// sessions are the interactive sessions that are open.
	sessions sessionSet
	// running counts the goroutines of the operations Admit started.
	running sync.WaitGroup
	// runs is the cancel state of each running operation, by its ID. runsMu guards the map; the controller is its only writer.
	runsMu sync.Mutex
	runs   map[string]*opRun
	// Observer hears every operation start and end. Nil: nobody is told.
	Observer Observer
	// Reacher opens a connection to a role's port on the shared network, for the check at the end of a deploy. Nil: the
	// deploy does not check the network.
	Reacher Reacher
	// HandoffChanged is told when a move changes the handoff phase, so the agent starts or stops its service workers to
	// match. Nil: nobody is told.
	HandoffChanged func(context.Context)
	// DropProbeHelper removes the overlay probe helper for a park, whatever its lease. Nil: there is none to remove.
	DropProbeHelper func(context.Context) error
	// Outside makes the requests of the outside check, which asks each hostname a role publishes. Nil: a client with the
	// default timeout. Tests set it.
	Outside *http.Client
	// rolloutHold lets tests skip the monitor; nil uses the production duration.
	rolloutHold *time.Duration
	// barrierWrite lets tests hold a barrier journal write until its context ends.
	barrierWrite func(context.Context, string, state.Intent) error
	// planHook lets tests inject a planning error before preflight classification.
	planHook func(context.Context, Request) error
	// secretInventory overrides Store for secret inventory reads in tests.
	secretInventory secretInventoryStore
	// outsidePause is the wait between two tries of the outside check. Zero is the default; tests shorten it.
	outsidePause time.Duration
}

// ErrRecoveryPending means an operation is still recovery_required; retries record nothing new.
var ErrRecoveryPending = errors.New("recovery still required")

// checkRequestManifest refuses a manifest whose min_version is above this agent's release. A development build runs any
// manifest. The refusal says what to do, so it is public.
func checkRequestManifest(m manifest.Manifest) error {
	var old *manifest.TooOld
	if err := m.CheckVersion(version.Version); errors.As(err, &old) {
		return reason.ManifestVersionTooOld(old.Need, old.Have)
	}
	return nil
}

// checkProject checks the project and Compose names a deployment would apply.
func (c *Controller) checkProject(ctx context.Context, req Request) error {
	if req.Kind == "rollback" && !req.RevertSchema {
		resolved, err := c.rollbackRequest(ctx, req)
		if err == nil && resolved.Manifest.Apps[req.App].Kind == "compose" {
			resolved.Kind = "deploy"
			return c.checkProject(ctx, resolved)
		}
	}
	if req.Kind != "" && req.Kind != "deploy" && req.Kind != "ingress" {
		return nil
	}
	mismatch := c.Project != "" && req.Manifest.Project != c.Project
	// Compose collision messages can include names derived from the submitted project.
	if mismatch && !scope.ValidProject(req.Manifest.Project) {
		return api.OperationFailure("invalid manifest project", nil)
	}
	if req.Kind == "" || req.Kind == "deploy" {
		if conflicts := req.Manifest.ComposeProjectConflicts(c.Environment); len(conflicts) > 0 {
			c0 := conflicts[0]
			return reason.ComposeProjectShared(c0.Project, c0.FirstApp, c0.SecondApp)
		}
	}
	if mismatch {
		return api.OperationFailure(fmt.Sprintf("environment %s runs project %s; this manifest is for project %s", c.Environment, c.Project, req.Manifest.Project), nil)
	}
	app, ok := req.Manifest.Apps[req.App]
	if !ok || app.Kind != "compose" || c.Store == nil {
		return nil
	}
	applied, err := c.Store.AppliedApps(ctx)
	if err != nil {
		return err
	}
	for _, name := range applied {
		if name == req.App {
			continue
		}
		m, compose, err := c.appliedCompose(ctx, name)
		if err != nil {
			return err
		}
		if _, ok := m.Apps[name]; !ok {
			return errors.New("applied app unavailable")
		}
		if !compose {
			continue
		}
		pair := manifest.Manifest{Project: req.Manifest.Project, Apps: map[string]manifest.App{
			req.App: app,
			name:    {Kind: "compose", ProjectName: m.ComposeProject(c.Environment, name)},
		}}
		if conflicts := pair.ComposeProjectConflicts(c.Environment); len(conflicts) > 0 {
			c0 := conflicts[0]
			return reason.ComposeProjectShared(c0.Project, c0.FirstApp, c0.SecondApp)
		}
	}
	return nil
}

// Plan performs no durable or Docker mutations. It checks the manifest a client sent. A rollback's manifest is the stored
// one, so it is not checked, and neither is anything plan calls itself.
func (c *Controller) Plan(ctx context.Context, actor Actor, req Request) (Plan, error) {
	if req.Kind != "rollback" {
		if err := checkRequestManifest(req.Manifest); err != nil {
			return Plan{}, err
		}
	}
	if err := c.checkProject(ctx, req); err != nil {
		return Plan{}, err
	}
	if err := c.checkNames(ctx, req); err != nil {
		return Plan{}, err
	}
	if err := c.validatePin(req); err != nil {
		return Plan{}, err
	}
	if err := checkCurrentReplicas(req); err != nil {
		return Plan{}, err
	}
	if err := c.checkExpectedApplied(ctx, req); err != nil {
		return Plan{}, err
	}
	return c.plan(ctx, actor, req)
}

// EffectiveProtected combines configured and sticky environment protection.
func (c *Controller) EffectiveProtected(ctx context.Context) (bool, error) {
	if c.Store == nil {
		return c.Protected, nil
	}
	sticky, err := c.Store.Protected(ctx)
	return c.Protected || sticky, err
}

func (c *Controller) validatePin(req Request) error {
	if req.VersionTag == "" && req.ExpectedApplied == nil {
		return nil
	}
	keepOrCompose := req.KeepVersion || req.KeepDigest != "" || composeRequest(req)
	if (req.Kind != "" && req.Kind != "deploy") || req.Adopt || (req.VersionTag != "" && keepOrCompose) {
		return errors.New("image selection fields require an ordinary image deploy")
	}
	if req.ExpectedApplied != nil && *req.ExpectedApplied < 0 {
		return errors.New("invalid expected applied release")
	}
	if keepOrCompose {
		return nil
	}
	ref, err := req.Manifest.ImageReference(req.App, req.Version)
	if err != nil {
		return err
	}
	if _, ok := ref.(reference.Canonical); !ok {
		return errors.New("image selection requires a digest")
	}
	if req.VersionTag != "" {
		if _, ok := ref.(reference.NamedTagged); ok {
			return errors.New("image selection requires digest without tag")
		}
		if _, err := reference.WithTag(reference.TrimNamed(ref), req.VersionTag); err != nil {
			return errors.New("invalid image tag")
		}
	}
	return nil
}

// checkCurrentReplicas refuses an expected count that no scale would check, so a client never takes it for checked.
func checkCurrentReplicas(req Request) error {
	if n := req.CurrentReplicas; n != nil && (req.Kind != "scale" || *n < 0 || *n > 1000) {
		return api.OperationFailure("current_replicas applies to scale and is 0 to 1000", nil)
	}
	return nil
}

func (c *Controller) checkExpectedApplied(ctx context.Context, req Request) error {
	if req.ExpectedApplied != nil {
		if c.Store == nil {
			return errors.New("state unavailable")
		}
		release, err := c.Store.Applied(ctx, req.App)
		if errors.Is(err, sql.ErrNoRows) {
			if *req.ExpectedApplied != 0 {
				return state.ErrConflict
			}
		} else if err != nil {
			return err
		} else if release.ID != *req.ExpectedApplied {
			return state.ErrConflict
		}
	}
	return nil
}

func (c *Controller) plan(ctx context.Context, actor Actor, req Request) (result Plan, resultErr error) {
	check := "local changes"
	defer func() {
		if resultErr != nil {
			resultErr = preflightCheck(check, resultErr)
		}
	}()
	if err := c.refuseLocalChanges(ctx, req); err != nil {
		return Plan{}, err
	}
	check = "authorization"
	if req.ReplaceExisting && !actor.Admin {
		return Plan{}, errReplaceAdmin
	}
	if req.AllowRecreate && !actor.Admin {
		return Plan{}, errAllowRecreateAdmin
	}
	check = "version"
	if req.KeepVersion || req.KeepDigest != "" {
		resolved, err := c.resolveKeepVersion(ctx, req)
		if err != nil {
			return Plan{}, err
		}
		return c.plan(ctx, actor, resolved)
	}
	check = "stateful designation"
	if req.Kind == "" || req.Kind == "deploy" {
		if err := c.refuseStatefulDrop(ctx, req); err != nil {
			return Plan{}, err
		}
	}
	check = "network names"
	if req.Kind == "" || req.Kind == "deploy" || (req.Kind == "ingress" && req.Manifest.Ingress != nil) {
		if err := c.checkNetworkNames(ctx, req); err != nil {
			return Plan{}, err
		}
	}
	check = "operation plan"
	if req.Kind == "ingress" {
		return c.planIngress(ctx, actor, req)
	}
	if req.Adopt && !actor.Admin {
		return Plan{}, errors.New("adoption requires administrator access")
	}
	// A rollback adopts the release it returns to, so that release is resolved first, as the operation does.
	if req.Kind == "rollback" && req.RevertSchema {
		return c.planSchemaRevert(ctx, actor, req)
	}
	if req.Kind == "rollback" {
		resolved, err := c.rollbackRequest(ctx, req)
		if err != nil {
			return Plan{}, err
		}
		resolved.Kind = "deploy"
		p, err := c.plan(ctx, actor, resolved)
		if err != nil {
			return Plan{}, err
		}
		p.RollbackRelease = resolved.TargetRelease
		return p, nil
	}
	if req.Adopt {
		if composeRequest(req) {
			return c.planCompose(ctx, actor, req)
		}
		plan, bindings, err := c.planAdoption(ctx, req)
		if err != nil {
			return Plan{}, err
		}
		if req.DryRun {
			// The routes an adoption publishes follow its bindings, which the plan does not yet record.
			if err = c.dryRunPublish(ctx, &plan, req, appRouteWants(req.Manifest, c.Environment, req.App, bindings)); err != nil {
				return Plan{}, err
			}
		}
		return plan, nil
	}
	if req.Kind != "" && req.Kind != "deploy" && req.Kind != "rollback" {
		return c.planOperation(ctx, actor, req)
	}
	check = "manifest validation"
	if err := validateManifest(req); err != nil {
		return Plan{}, err
	}
	check = "compose plan"
	if composeRequest(req) {
		// planCompose checks the placement in the Compose preflight it shares with execution.
		p, err := c.planCompose(ctx, actor, req)
		if err != nil {
			return Plan{}, err
		}
		if err = c.addDiff(ctx, &p, req, composeDigest(req.ComposeFile), ""); err != nil {
			return Plan{}, err
		}
		return p, nil
	}
	check = "placement"
	if err := c.checkPlacement(ctx, req.Manifest, []string{req.App}, !req.rollback); err != nil {
		return Plan{}, err
	}
	if !req.rollback {
		if err := c.checkOneOffs(ctx, req.Manifest, req.App); err != nil {
			return Plan{}, err
		}
	}
	if err := c.checkReadinessHelper(ctx, req.Manifest, req.App); err != nil {
		return Plan{}, err
	}
	check = "image selection"
	if err := checkComposeRequest(req); err != nil {
		return Plan{}, err
	}
	protected := c.Protected
	if c.Store != nil {
		sticky, err := c.Store.Protected(ctx)
		if err != nil {
			return Plan{}, err
		}
		protected = protected || sticky
	}
	image, err := req.Manifest.CheckImageDeploy(req.App, req.Version, protected)
	if err != nil {
		return Plan{}, err
	}
	if req.Adopt && !actor.Admin {
		return Plan{}, errors.New("adoption requires administrator access")
	}
	if req.Kind != "" && req.Kind != "deploy" {
		return Plan{}, errors.New("unsupported operation")
	}
	check = "deployment preparation"
	p, err := c.prepare(ctx, req, image)
	if err != nil {
		return Plan{}, err
	}
	if req.VersionTag != "" {
		p.Tag = req.VersionTag
	}
	if req.recordTag != "" {
		// The digest of an earlier release has no tag of its own, so the deploy records the one that release had.
		p.Tag = req.recordTag
	}
	if err = c.addDiff(ctx, &p, req, p.Image, p.Tag); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// addDiff puts into a plan what the request changes compared with the app's applied release. image and tag are what the
// request would run: the pinned image and its tag, or the digest of the Compose file. Nothing is added when the release the app
// runs cannot be read as a manifest.
func (c *Controller) addDiff(ctx context.Context, p *Plan, req Request, image, tag string) error {
	if c.Store == nil {
		return nil
	}
	var prev *ReleaseSide
	release, err := c.Store.Applied(ctx, req.App)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return errors.New("applied release unavailable")
	default:
		if prev, err = releaseSide(release); err != nil {
			return nil
		}
	}
	d := ReleaseDiff(req.App, prev, &ReleaseSide{Manifest: req.Manifest, Image: image, Tag: tag})
	if p.Compose != nil {
		d = d.WithCompose(*p.Compose)
	}
	p.Diff = &d
	if prev == nil {
		p.DiffBase = new(int64)
	} else if _, ok := prev.Manifest.Apps[req.App]; ok {
		p.DiffBase = &release.ID
	}
	return nil
}

// hasHostnames reports whether the app declares a public hostname, on any role or, for a Compose app, on the app.
func hasHostnames(app manifest.App) bool {
	if len(app.Hostnames) > 0 {
		return true
	}
	for _, role := range app.Roles {
		if len(role.Hostnames) > 0 {
			return true
		}
	}
	return false
}

// Admit durably claims the environment before an agent-owned worker starts.
func (c *Controller) Admit(ctx context.Context, actor Actor, req Request) (state.Operation, bool, error) {
	if req.DryRun {
		return state.Operation{}, false, errors.New("use Plan for dry run")
	}
	if actor.ID == "" || req.RequestID == "" {
		return state.Operation{}, false, errors.New("actor and request ID required")
	}
	if req.Adopt && !actor.Admin {
		return state.Operation{}, false, errors.New("adoption requires administrator access")
	}
	if req.RevertSchema && !actor.Admin {
		return state.Operation{}, false, errors.New("schema revert requires administrator access")
	}
	if req.ReplaceExisting && !actor.Admin {
		return state.Operation{}, false, errReplaceAdmin
	}
	if req.AllowRecreate && !actor.Admin {
		return state.Operation{}, false, errAllowRecreateAdmin
	}
	if (req.Kind == "park" || req.Kind == handoffPullKind || req.Kind == handoffPurgeKind || req.handoffServices != nil) && !actor.Admin {
		return state.Operation{}, false, errors.New("administrator required")
	}
	sum, err := requestSum(req)
	if err != nil {
		return state.Operation{}, false, err
	}
	if c.Store != nil {
		op, err := c.Store.AdmissionForRequest(ctx, req.RequestID, actor.ID, sum)
		if err == nil {
			return op, false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return state.Operation{}, false, err
		}
		// A handoff refuses what it does not admit before any check that needs a manifest or Docker; Store.Admit refuses
		// it again in its own transaction.
		if err := c.Store.AdmissionGate(ctx, req.admissionKind()); err != nil {
			return state.Operation{}, false, err
		}
	}
	if req.Kind != "rollback" {
		if err := checkRequestManifest(req.Manifest); err != nil {
			return state.Operation{}, false, err
		}
	}
	if err := c.checkProject(ctx, req); err != nil {
		return state.Operation{}, false, err
	}
	if err := c.checkNames(ctx, req); err != nil {
		return state.Operation{}, false, err
	}
	if err := c.validatePin(req); err != nil {
		return state.Operation{}, false, err
	}
	if err := checkCurrentReplicas(req); err != nil {
		return state.Operation{}, false, err
	}
	if req.KeepVersion || req.KeepDigest != "" {
		// What state alone can refuse is refused now, so the caller sees it at once instead of in a failed operation.
		if _, err := c.resolveKeepVersion(ctx, req); err != nil {
			return state.Operation{}, false, err
		}
	}
	// A rollback deploys the release it returns to, so that release is what the local-changes rule judges.
	planned := req
	if req.Kind == "rollback" && !req.RevertSchema {
		if resolved, err := c.rollbackRequest(ctx, req); err == nil {
			planned = resolved
		} else if errors.Is(err, errReleaseRetired) {
			return state.Operation{}, false, err
		}
	}
	if req.Kind == "rollback" && req.RevertSchema && req.TargetRelease != 0 && c.Store != nil && c.Foreign == nil {
		// A hosted controller already checked the schema plan while resolving foreign claims.
		if err := c.checkRetiredRelease(ctx, req.App, req.TargetRelease, 0); errors.Is(err, errReleaseRetired) {
			return state.Operation{}, false, err
		}
	}
	if err := c.refuseLocalChanges(ctx, planned); err != nil {
		return state.Operation{}, false, err
	}
	if req.Kind == "ingress" {
		req.App = manifest.ConnectorAppName
		if err := req.Manifest.Validate(); err != nil {
			return state.Operation{}, false, err
		}
	}
	if req.Kind == "remove" {
		// What state alone can refuse is refused now, so the caller sees it at once instead of in a failed operation.
		if _, _, err := c.removeCheck(ctx, actor, req); err != nil {
			return state.Operation{}, false, err
		}
	}
	if req.Kind == "destroy" {
		if err := c.destroyCheck(actor, req); err != nil {
			return state.Operation{}, false, err
		}
	}
	if req.Kind == restoreKind {
		// What the backup and the volume alone can refuse is refused now, so the caller sees it at once.
		if _, err := c.restoreCheck(ctx, actor, req); err != nil {
			return state.Operation{}, false, err
		}
	}
	if req.Kind == "" || req.Kind == "deploy" {
		if err := req.Manifest.Validate(); err != nil {
			return state.Operation{}, false, err
		}
		if err := checkComposeRequest(req); err != nil {
			return state.Operation{}, false, err
		}
		if !req.Adopt && !req.KeepVersion && !composeRequest(req) {
			protected, err := c.EffectiveProtected(ctx)
			if err != nil {
				return state.Operation{}, false, err
			}
			if protected || req.Manifest.Protected {
				if _, err := req.Manifest.CheckImageDeploy(req.App, req.Version, protected); err != nil {
					return state.Operation{}, false, err
				}
			}
		}
	}
	if c.Store != nil && req.Kind == "scale" {
		m, compose, err := c.appliedCompose(ctx, req.App)
		if err != nil {
			return state.Operation{}, false, err
		}
		if compose {
			return state.Operation{}, false, errScaleCompose
		}
		if refusal := scaleEveryServer(m, req.App, req.Role); !refusal.IsZero() {
			return state.Operation{}, false, refusal
		}
	}
	if req.Kind == "exec" {
		// A flag the app's kind does not take is refused now, so the caller sees it at once instead of in a failed operation.
		if _, _, err := c.execKind(ctx, req); err != nil {
			return state.Operation{}, false, err
		}
	}
	if req.Kind == "run" {
		// What state alone can refuse is refused now, so the caller sees it at once instead of in a failed operation.
		if _, err := c.runTarget(ctx, req); err != nil {
			return state.Operation{}, false, err
		}
	}
	public, err := req.publicRequest()
	if err != nil {
		return state.Operation{}, false, err
	}
	if c.Store == nil {
		return state.Operation{}, false, errors.New("state unavailable")
	}
	kind := req.admissionKind()
	op, created, err := c.Store.Admit(ctx, state.Admission{RequestID: req.RequestID, ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: kind, App: req.App, Commit: req.Commit, Modified: req.Modified, RequestHash: sum, PublicRequest: public, ExpectedApplied: req.ExpectedApplied, Run: req.run})
	if err != nil || !created {
		return op, created, err
	}
	logger := c.OperationLogger(op)
	c.started(logctx.With(ctx, logger), op, req)
	switch kind {
	case "deploy", "rollback", handoffStartKind:
		c.start(op.ID, logger, func(run context.Context) { c.execute(run, op, actor, req) })
	case "ingress":
		c.start(op.ID, logger, func(run context.Context) {
			outcome := c.runIngress(run, op, actor, req)
			c.finishWorker(run, op, outcome, target{})
		})
	default:
		c.start(op.ID, logger, func(run context.Context) {
			outcome := c.runOperation(run, op, actor, req)
			c.finishWorker(run, op, outcome, target{})
		})
	}
	return op, true, nil
}

// start runs an admitted operation in its own goroutine, which Drain waits for: the goroutine writes to the state until it has
// recorded the outcome and told the observer, so whoever closes the store has to wait for it first. run gets the context that
// carries the operation's cancel state, which is registered before the goroutine starts so that a cancel finds it.
func (c *Controller) start(opID string, logger *slog.Logger, run func(context.Context)) {
	ctx := logctx.With(c.register(opID), logger)
	c.running.Add(1)
	go func() {
		defer c.running.Done()
		defer c.unregister(opID)
		run(ctx)
	}()
}

// Drain returns nil when every operation that Admit started has ended, or ctx's error when ctx ends first. The agent calls it
// before it closes the store, and so does a test.
func (c *Controller) Drain(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		c.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type recoveringKey struct{}

const recoveryFinishTimeout = 10 * time.Second

func (c *Controller) finishRecovery(ctx context.Context, op state.Operation, outcome state.Outcome) error {
	// Docker can use the entire recovery budget before the outcome is known.
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryFinishTimeout)
	defer cancel()
	return c.finish(finishCtx, op, outcome, target{})
}

func (c *Controller) Recover(ctx context.Context) error {
	c.recoverMu.Lock()
	defer c.recoverMu.Unlock()
	ctx = context.WithValue(ctx, recoveringKey{}, true)
	if c.Store == nil || c.engine() == nil {
		return errors.New("recovery unavailable")
	}
	op, err := c.Store.Active(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	ctx = logctx.With(ctx, c.OperationLogger(op))
	intents, err := c.Store.Intents(ctx, op.ID)
	if err != nil {
		return err
	}
	if (op.Kind == "remove" || op.Kind == "destroy") && op.State == "running" {
		return c.recoverRemove(ctx, op, intents)
	}
	if op.Kind == restoreKind && op.State == "running" {
		return c.recoverRestore(ctx, op, intents)
	}
	if op.Kind == "park" && op.State == "running" {
		// A park changes nothing it cannot do again: the move's next run parks again from the recorded list.
		return c.finishRecovery(ctx, op, failedAt(stepParkInterrupted, errParkInterrupted))
	}
	if op.Kind == handoffPullKind && op.State == "running" {
		// A pull changes nothing but the images Docker holds: the move's next run pulls again what is not marked pulled.
		return c.finishRecovery(ctx, op, failedAt(stepPullInterrupted, errPullInterrupted))
	}
	if op.Kind == handoffPurgeKind && op.State == "running" {
		// A purge records each volume's outcome as it happens: the next cleanup goes on with the volumes that have none.
		return c.finishRecovery(ctx, op, failedAt(stepOperationResolution, errPurgeInterrupted))
	}
	before, after := recordedSchema(op, intents)
	var ev reason.Reason
	// A retry of an operation already marked recovery_required must not append another event and audit row.
	required := func(cat reason.Reason) error {
		if op.State == "recovery_required" {
			return ErrRecoveryPending
		}
		base := state.Outcome{SchemaBefore: before, SchemaAfter: after}
		return c.finishRecovery(ctx, op, recoveryOutcome(cat, withEvidence(base, ev)))
	}
	hasHooks := false
	composeRun := false
	var barrier *state.Intent
	for _, i := range intents {
		if i.Kind == "oneoff" {
			hasHooks = true
		} else if i.Kind == "schema_source" || i.Kind == "compose_source" || i.Kind == "claims" || i.Kind == connectorRemoveKind {
		} else if i.Kind == "compose" {
			composeRun = true
		} else if i.Kind == "barrier" {
			copyIntent := i
			barrier = &copyIntent
		} else if i.Kind == "exec" && i.Phase == "finished" {
		} else if i.Kind != "create" && i.Kind != "update" {
			return required(reason.Fixed(reason.UnsupportedRecoveryStep))
		}
	}
	if hasHooks {
		if err = c.recoverHooks(ctx, op.ID); err != nil {
			return required(reason.Fixed(reason.OneOffRecoveryRequired))
		}
	}
	if barrier != nil {
		out, err := c.recoverBarrier(ctx, intents, *barrier)
		if err != nil {
			return required(reason.Fixed(reason.VerifiedReleaseInspection))
		}
		if out.SchemaBefore == "" {
			out.SchemaBefore = before
		}
		if out.SchemaAfter == "" {
			out.SchemaAfter = after
		}
		return c.finishRecovery(ctx, op, out)
	}
	if composeRun {
		// Compose has no compensation: the next deploy converges the project, as up is idempotent.
		return c.finishRecovery(ctx, op, interruptedOutcome(errComposeInterrupted, state.Outcome{SchemaBefore: before, SchemaAfter: after}))
	}
	ev = c.captureInterrupted(ctx, op.ID, intents)
	if err = c.compensateRollout(ctx, op.App, intents); err != nil {
		return required(reason.Fixed(reason.ServiceRecoveryRequired))
	}
	for _, i := range intents {
		if i.Kind == connectorRemoveKind && i.Phase != "finished" {
			if err := c.finishConnectorReplacement(ctx, op.ID, i); err != nil {
				return required(errConnectorReplaceRecovery)
			}
		}
	}
	return c.finishRecovery(ctx, op, interruptedOutcome(reason.Fixed(reason.OperationInterruptedCleaned), withEvidence(state.Outcome{SchemaBefore: before, SchemaAfter: after}, ev)))
}

// recordedSchema returns the schema states of an operation, falling back to the versions its finished one-offs journaled.
func recordedSchema(op state.Operation, intents []state.Intent) (before, after string) {
	before, after = op.SchemaBefore, op.SchemaAfter
	for _, i := range intents {
		if i.Kind != "oneoff" || i.Phase != "finished" {
			continue
		}
		var r struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(i.Receipt, &r) != nil || r.Version == "" {
			continue
		}
		switch i.Role {
		case "schema_before", "revert_before":
			if before == "" {
				before = r.Version
			}
		case "schema_after", "revert_after":
			if after == "" {
				after = r.Version
			}
		}
	}
	return before, after
}

// validateManifest validates the request's manifest. A rollback's is the stored manifest of the release it returns to, which
// can come from before the rules that keep data on one server, so they are not applied to it.
func validateManifest(req Request) error {
	if req.rollback {
		return req.Manifest.ValidateStored()
	}
	return req.Manifest.Validate()
}

func (c *Controller) rollbackRequest(ctx context.Context, req Request) (Request, error) {
	if c.Store == nil || req.App == "" {
		return Request{}, errors.New("rollback history unavailable")
	}
	if req.RevertSchema {
		return Request{}, errors.New("use schema revert")
	}

	chosen, err := c.selectRollback(ctx, req)
	if err != nil {
		return Request{}, err
	}
	var m manifest.Manifest
	if json.Unmarshal(chosen.Manifest, &m) != nil {
		return Request{}, errors.New("saved release invalid")
	}
	m.Connector = req.App == manifest.ConnectorAppName
	req.Manifest = m
	req.TargetRelease = chosen.ID
	req.Version = chosen.Digest
	req.recordTag = chosen.Tag
	req.Commit = chosen.Commit
	req.Modified = chosen.Modified
	req.rollback = true
	if composeRequest(req) {
		// A Compose release has no image digest. Its deploy journaled the Compose file it ran.
		file, err := c.composeSource(ctx, chosen.OperationID)
		if err != nil {
			return Request{}, err
		}
		req.ComposeFile = file
		req.Version = ""
	}
	return req, nil
}

// errLocalChanges refuses a deploy from a checkout with local changes on a protected environment. The CLI names the files
// before it sends anything, so the agent says only this.
var errLocalChanges = reason.Fixed(reason.ManifestLocalChanges)

// refuseLocalChanges refuses a request that comes from a checkout with local changes when its environment is protected: by the
// agent's configuration, by the request's manifest, or by an earlier protected deploy.
func (c *Controller) refuseLocalChanges(ctx context.Context, req Request) error {
	if !req.Modified {
		return nil
	}
	protected := c.Protected || req.Manifest.Protected
	if !protected && c.Store != nil {
		sticky, err := c.Store.Protected(ctx)
		if err != nil {
			return err
		}
		protected = sticky
	}
	if protected {
		return errLocalChanges
	}
	return nil
}

var (
	errKeepVersionKind    = reason.Fixed(reason.KeepVersionKind)
	errKeepVersionExclude = reason.Fixed(reason.KeepVersionExclude)
	errKeepVersionImage   = reason.Fixed(reason.KeepVersionImage)
	errKeepDigestAlone    = reason.Fixed(reason.KeepDigestAlone)
)

// ShortDigest shortens an image digest, with or without its repository, to sha256: and its first 12 hex characters, for a text
// a person reads. Anything else, such as a tag, is returned as it is.
func ShortDigest(v string) string {
	if _, digest, found := strings.Cut(v, "@"); found {
		v = digest
	}
	if hex, ok := strings.CutPrefix(v, "sha256:"); ok && len(hex) > 12 {
		return "sha256:" + hex[:12]
	}
	return v
}

// resolveKeepVersion turns a keep_version deploy into one of the version the app runs now: the digest of its applied release,
// and that release's tag to record. With a keep_digest it refuses the deploy when the app runs another digest, so a
// deploy that landed after the client read the version is not undone by this one. A request without keep_version is returned as
// it is. The client's own request, not this one, is what the request hash covers.
func (c *Controller) resolveKeepVersion(ctx context.Context, req Request) (Request, error) {
	if !req.KeepVersion {
		if req.KeepDigest != "" {
			return Request{}, errKeepDigestAlone
		}
		return req, nil
	}
	switch {
	case req.Kind != "" && req.Kind != "deploy", req.Adopt:
		return Request{}, errKeepVersionKind
	case req.Version != "":
		return Request{}, errKeepVersionExclude
	case req.Manifest.Apps[req.App].Kind != "image":
		return Request{}, errKeepVersionImage
	case c.Store == nil:
		return Request{}, errors.New("applied release unavailable")
	}
	applied, err := c.Store.Applied(ctx, req.App)
	if errors.Is(err, sql.ErrNoRows) {
		return Request{}, reason.KeepNotDeployed(req.App)
	}
	if err != nil {
		return Request{}, errors.New("applied release unavailable")
	}
	if req.KeepDigest != "" && applied.Digest != req.KeepDigest {
		return Request{}, reason.KeepChanged(req.App, applied.Digest, req.KeepDigest)
	}
	req.Version = applied.Digest
	req.recordTag = applied.Tag
	req.KeepVersion = false
	req.KeepDigest = ""
	return req, nil
}

type finalFailureKind uint8

const (
	finalInspection finalFailureKind = iota + 1
	finalIdentityChanged
	finalSpecChanged
	finalHealth
	finalDrain
	finalUpdateIncomplete
)

type finalRolloutFailure struct {
	kind finalFailureKind
}

func (e finalRolloutFailure) Reason() reason.Reason {
	switch e.kind {
	case finalInspection:
		return reason.Fixed(reason.RolloutFinalVerificationUnavailable)
	case finalIdentityChanged:
		return reason.Fixed(reason.RolloutServiceIdentityChanged)
	case finalSpecChanged:
		return reason.Fixed(reason.RolloutVerifiedServiceChanged)
	case finalHealth:
		return reason.Fixed(reason.RolloutFinalHealthFailed)
	case finalDrain:
		return reason.Fixed(reason.RolloutFinalDrainFailed)
	case finalUpdateIncomplete:
		return reason.Fixed(reason.RolloutUpdateIncomplete)
	default:
		return reason.Fixed(reason.RolloutFailed)
	}
}

func (e finalRolloutFailure) Error() string { return e.Reason().Text() }

func (c *Controller) verifyRollout(ctx context.Context, intents []state.Intent, app manifest.App) error {
	for _, i := range intents {
		if i.Kind != "create" && i.Kind != "update" {
			continue
		}
		if i.Phase != "verified" {
			return errors.New("unverified service")
		}
		var receipt struct {
			ID   string          `json:"id"`
			Spec json.RawMessage `json:"spec"`
		}
		if json.Unmarshal(i.Receipt, &receipt) != nil || receipt.ID == "" {
			return errors.New("missing service observation")
		}
		live, err := c.engine().InspectService(ctx, i.Name)
		if err != nil {
			return finalRolloutFailure{kind: finalInspection}
		}
		if live.ID != receipt.ID || !sameSpec(live.Spec, receipt.Spec) {
			return errors.New("service changed after verification")
		}
		_, err = snapshotDesiredTasks(live)
		if err != nil && !isGlobalSpec(live.Spec) {
			return errors.New("invalid service mode")
		}
		role, ok := app.Roles[i.Role]
		if !ok {
			return errors.New("candidate role unavailable")
		}
		uptime, err := role.Health.UptimeThreshold()
		if err != nil {
			return err
		}
		goal, err := newRolloutGoal(taskMatch{serviceID: receipt.ID, generation: i.Generation}, receipt.Spec, i.Before, i.Kind == "update", false)
		if err != nil {
			return err
		}
		watch := newRolloutWatch(goal, startBudget{uptime: uptime}, rolloutTiming{})
		if isGlobalSpec(receipt.Spec) {
			budget, err := deployStartupBudget(app)
			if err != nil {
				return err
			}
			verifyCtx, stop := context.WithTimeout(ctx, budget)
			err = watch.verify(verifyCtx, c.rollout())
			stop()
			if err != nil {
				return err
			}
		} else if err := watch.verify(ctx, c.rollout()); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) recoverBarrier(ctx context.Context, intents []state.Intent, barrier state.Intent) (state.Outcome, error) {
	var out state.Outcome
	if json.Unmarshal(barrier.Desired, &out) != nil || out.Release == nil {
		return state.Outcome{}, errors.New("invalid verification barrier")
	}
	var m manifest.Manifest
	if json.Unmarshal(out.Release.Manifest, &m) != nil {
		return state.Outcome{}, errors.New("candidate manifest unavailable")
	}
	app, ok := m.Apps[out.Release.App]
	if !ok {
		return state.Outcome{}, errors.New("candidate app unavailable")
	}
	if err := c.verifyRollout(ctx, intents, app); err != nil {
		return state.Outcome{}, err
	}
	out.Event = nil
	out = failedOutcomeAt(stepDeployInterrupted, reason.Fixed(reason.PostDeployCompletionInterrupted), out)
	return out, nil
}

func (c *Controller) selectRollback(ctx context.Context, req Request) (state.Release, error) {
	current, err := c.Store.Applied(ctx, req.App)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) && req.TargetRelease != 0 {
			if retired := c.checkRetiredRelease(ctx, req.App, req.TargetRelease, 0); retired != nil {
				return state.Release{}, retired
			}
		}
		return state.Release{}, errors.New("applied release unavailable")
	}
	history, err := c.Store.History(ctx, req.App)
	if err != nil {
		return state.Release{}, err
	}
	var previous state.Release
	for _, r := range history {
		if req.TargetRelease != 0 && r.ID == req.TargetRelease {
			return r, nil
		}
		if req.TargetRelease == 0 && r.ID < current.ID {
			previous = r
			break
		}
	}
	var retired error
	if req.TargetRelease != 0 {
		retired = c.checkRetiredRelease(ctx, req.App, req.TargetRelease, 0)
	} else {
		retired = c.checkRetiredRelease(ctx, req.App, previous.ID, current.ID)
	}
	if retired != nil {
		return state.Release{}, retired
	}
	if previous.ID != 0 {
		return previous, nil
	}
	return state.Release{}, errors.New("rollback release unavailable")
}

// A nonzero predecessorOf checks whether the immediate predecessor was retired after the last retained candidate, id.
// Otherwise the check is for id itself.
func (c *Controller) checkRetiredRelease(ctx context.Context, app string, id, predecessorOf int64) error {
	if predecessorOf != 0 {
		retired, err := c.Store.LatestRetiredReleaseBefore(ctx, app, predecessorOf)
		if err != nil {
			return err
		}
		if retired > id {
			return errReleaseRetired
		}
	} else {
		retired, err := c.Store.ReleaseWasRetired(ctx, app, id)
		if err != nil {
			return err
		}
		if retired {
			return errReleaseRetired
		}
	}
	return nil
}

// planSchemaRevert describes a schema revert without changing anything.
func (c *Controller) planSchemaRevert(ctx context.Context, actor Actor, req Request) (Plan, error) {
	if !actor.Admin {
		return Plan{}, errAdminRequired
	}
	sr, err := c.schemaRevertPlan(ctx, req)
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{App: req.App, Image: sr.Prepared.Image, Roles: []string{}}
	summary := SchemaRevertSummary{SourceOperation: sr.Source.ID, SourceImage: sr.Prepared.Image, From: sr.Source.SchemaAfter, Target: sr.Target}
	if sr.Image != nil {
		imgReq := req
		imgReq.RevertSchema = false
		imgReq.TargetRelease = sr.Image.ID
		resolved, err := c.rollbackRequest(ctx, imgReq)
		if err != nil {
			return Plan{}, err
		}
		resolved.Kind = "deploy"
		// An adoption's plan leaves out some of the operation's checks of this release; an ordinary plan makes them all.
		if req.Adopt {
			if _, _, err = c.checkRevertRelease(ctx, resolved); err != nil {
				return Plan{}, err
			}
		}
		if plan, err = c.plan(ctx, actor, resolved); err != nil {
			return Plan{}, err
		}
		summary.RollbackRelease = sr.Image.ID
	}
	if err = c.checkCommandPlacement(ctx, sr.Prepared.Request.Manifest, sr.Prepared.Request.App); err != nil {
		return Plan{}, err
	}
	plan.SchemaRevert = &summary
	return plan, nil
}

type schemaRevert struct {
	Source          state.Operation
	Prepared        preparedPlan
	Target          string
	Revert, Version []string
	Timeout         time.Duration  // the migration's own time limit for each command
	Image           *state.Release // rolled back to first; nil keeps the current image
}

// schemaRevertPlan picks the newest recorded migration, the state to revert to, and the release to roll back to first.
func (c *Controller) schemaRevertPlan(ctx context.Context, req Request) (schemaRevert, error) {
	if c.Store == nil || req.App == "" {
		return schemaRevert{}, errors.New("schema revert unavailable")
	}
	if req.TargetRelease != 0 {
		if err := c.checkRetiredRelease(ctx, req.App, req.TargetRelease, 0); err != nil {
			return schemaRevert{}, err
		}
	}
	src, err := c.Store.LatestMigration(ctx, req.App)
	if errors.Is(err, sql.ErrNoRows) {
		return schemaRevert{}, errNoMigration
	}
	if err != nil {
		return schemaRevert{}, err
	}
	intents, err := c.Store.Intents(ctx, src.ID)
	if err != nil {
		return schemaRevert{}, err
	}
	var source struct {
		Manifest manifest.Manifest `json:"manifest"`
		Image    string            `json:"image"`
	}
	journaled := false
	for _, i := range intents {
		if i.Kind == "schema_source" {
			journaled = json.Unmarshal(i.Desired, &source) == nil
			break
		}
	}
	// The source is a deploy that ran, so its manifest is stored, like a release's.
	if !journaled || source.Manifest.ValidateStored() != nil {
		return schemaRevert{}, errSourceMissing
	}
	app, ok := source.Manifest.Apps[req.App]
	if !ok || app.Migrations == nil || len(app.Migrations.Revert) == 0 || len(app.Migrations.Version) == 0 {
		return schemaRevert{}, errNoRevertCommand
	}
	ref, err := reference.ParseNormalizedNamed(source.Image)
	if err != nil {
		return schemaRevert{}, errSourceImage
	}
	if _, ok := ref.(reference.Canonical); !ok {
		return schemaRevert{}, errSourceNotPinned
	}
	current, err := c.Store.Applied(ctx, req.App)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return schemaRevert{}, errors.New("applied release unavailable")
	}
	hasCurrent := err == nil
	history, err := c.Store.History(ctx, req.App)
	if err != nil {
		return schemaRevert{}, err
	}
	var target string
	var image, explicit *state.Release
	if req.TargetRelease != 0 {
		for i := range history {
			if history[i].ID == req.TargetRelease {
				explicit = &history[i]
				break
			}
		}
		if explicit == nil {
			return schemaRevert{}, errTargetMissing
		}
		if !hasCurrent || current.ID != explicit.ID {
			image = explicit
		}
	} else {
		target = src.SchemaBefore
		switch {
		case hasCurrent && current.OperationID == src.ID:
			var previousID int64
			for i := range history {
				if history[i].ID < current.ID {
					image = &history[i]
					previousID = image.ID
					break
				}
			}
			if err := c.checkRetiredRelease(ctx, req.App, previousID, current.ID); err != nil {
				return schemaRevert{}, err
			}
			if image == nil {
				return schemaRevert{}, errNoEarlierRelease
			}
		case hasCurrent && current.Created.After(src.Started):
			return schemaRevert{}, errNewerRelease
		}
	}
	if image != nil {
		var m manifest.Manifest
		if json.Unmarshal(image.Manifest, &m) == nil && m.Apps[req.App].Kind == "compose" {
			return schemaRevert{}, errRevertCompose
		}
	}
	if explicit != nil {
		if explicit.SchemaAfter == "" || !explicit.Created.Before(src.Started) {
			return schemaRevert{}, errTargetMissing
		}
		target = explicit.SchemaAfter
	}
	args := append([]string(nil), app.Migrations.Revert...)
	count := 0
	for i, v := range args {
		if v == "{target}" {
			args[i] = target
			count++
		}
	}
	if count != 1 {
		return schemaRevert{}, errBadRevertCommand
	}
	if c.engine() == nil {
		return schemaRevert{}, errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.
	}
	p, err := c.prepareExecution(ctx, Request{DeployRequest: api.DeployRequest{App: req.App, Manifest: source.Manifest}}, Plan{Image: source.Image})
	if err != nil {
		return schemaRevert{}, err
	}
	return schemaRevert{Source: src, Prepared: p, Target: target, Revert: args, Version: app.Migrations.Version, Timeout: app.Migrations.TimeoutDuration(), Image: image}, nil
}

// effectiveNames returns the Docker names an operation will take after resolving its inputs.
func (c *Controller) effectiveNames(ctx context.Context, req Request, labels ...map[state.Claim]string) ([]state.Claim, error) {
	if (req.Kind == "" || req.Kind == "deploy" || req.Kind == "ingress") && req.Manifest.Network != "" && !manifest.ValidNetwork(req.Manifest.Network) {
		return nil, reason.Fixed(reason.InvalidProjectOrNetwork)
	}
	if req.Kind == "ingress" && req.Manifest.Ingress != nil {
		connector, err := connectorRequest(req.Manifest, req, c.Environment, false)
		if err != nil {
			return nil, err
		}
		return c.effectiveNames(ctx, connector, labels...)
	}
	if req.Kind == "apply" {
		return []state.Claim{{Kind: state.ClaimNetwork, Name: req.Manifest.NetworkName(c.Environment)}}, nil
	}
	if req.Kind == "restore" {
		if req.RestoreInto == "" {
			return nil, nil
		}
		return []state.Claim{{Kind: state.ClaimVolume, Name: req.RestoreInto}}, nil
	}
	if req.Kind == "rollback" && req.RevertSchema {
		sr, err := c.schemaRevertPlan(ctx, req)
		if err != nil {
			return nil, err
		}
		network := state.Claim{Kind: state.ClaimNetwork, Name: sr.Prepared.Request.Manifest.NetworkName(c.Environment)}
		if sr.Image == nil {
			return []state.Claim{network}, nil
		}
		req.RevertSchema = false
		req.TargetRelease = sr.Image.ID
		claims, err := c.effectiveNames(ctx, req, labels...)
		if err != nil {
			return nil, err
		}
		return append([]state.Claim{network}, claims...), nil
	}
	if req.Kind == "rollback" && !req.RevertSchema {
		resolved, err := c.rollbackRequest(ctx, req)
		if err != nil {
			return nil, err
		}
		resolved.Kind = "deploy"
		return c.effectiveNames(ctx, resolved, labels...)
	}
	if req.Kind != "" && req.Kind != "deploy" {
		return nil, nil
	}
	app, ok := req.Manifest.Apps[req.App]
	if !ok {
		return nil, nil
	}
	if app.Kind == "compose" {
		claims, resourceLabels, err := c.composeNamesWithLabels(ctx, req)
		if err != nil {
			return nil, err
		}
		if len(labels) > 0 {
			for claim, label := range resourceLabels {
				labels[0][claim] = label
			}
		}
		if !req.rollback {
			claims = append(claims, state.Claim{Kind: state.ClaimNetwork, Name: req.Manifest.NetworkName(c.Environment)})
		}
		return claims, nil
	}
	if app.Kind != "image" {
		return nil, nil
	}
	bindings := map[unitKey]string{}
	if c.Store != nil {
		bs, err := c.Store.Bindings(ctx, req.App)
		if err != nil {
			return nil, err
		}
		for _, b := range bs {
			bindings[unitKey{b.Role, b.Unit}] = b.Name
		}
	}
	claims := []state.Claim{{Kind: state.ClaimNetwork, Name: req.Manifest.NetworkName(c.Environment)}}
	for _, role := range sortedKeys(app.Roles) {
		r := app.Roles[role]
		want := req.Manifest.RoleUnits(req.App, role)
		for unit := 1; unit <= want; unit++ {
			name := bindings[unitKey{role, unit}]
			if req.Adopt && unit == 1 {
				name = r.Service
			}
			if name == "" {
				if msg := req.Manifest.ServiceNameError(c.Environment, req.App, role); msg != "" {
					return nil, reason.DockerNameTooLong(req.Manifest.UnitServiceName(c.Environment, req.App, role, want))
				}
				name = req.Manifest.UnitServiceName(c.Environment, req.App, role, unit)
			}
			claims = append(claims, state.Claim{Kind: state.ClaimService, Name: name})
		}
		for _, raw := range r.Volumes {
			mount, err := manifest.ParseMount(raw)
			if err != nil {
				return nil, err
			}
			claims = append(claims, state.Claim{Kind: state.ClaimVolume, Name: req.Manifest.VolumeName(c.Environment, mount.Source)})
		}
	}
	return claims, nil
}

func (c *Controller) checkNames(ctx context.Context, req Request) error {
	if c.Foreign == nil {
		return nil
	}
	labels := map[state.Claim]string{}
	claims, err := c.effectiveNames(ctx, req, labels)
	if err != nil {
		return err
	}
	if len(claims) == 0 {
		return nil
	}
	foreign, err := c.Foreign(ctx)
	if err != nil {
		return err
	}
	for _, claim := range claims {
		if foreign.Claims[claim] {
			if label, ok := labels[claim]; ok {
				return composeClaimConflict(label)
			}
			return reason.DockerNameTaken(claim.Name)
		}
	}
	return nil
}

type reservation struct{ leased, added []state.Claim }

func (c *Controller) reserveNames(ctx context.Context, req Request) (reservation, error) {
	if c.Reserve == nil {
		return reservation{}, nil
	}
	claims, err := c.effectiveNames(ctx, req)
	if err != nil {
		return reservation{}, err
	}
	return c.reserveClaims(ctx, claims)
}
func (c *Controller) reserveClaims(ctx context.Context, claims []state.Claim) (reservation, error) {
	added, err := c.Reserve(ctx, claims)
	if err != nil {
		return reservation{}, err
	}
	return reservation{leased: claims, added: added}, nil
}

// dropReservation ends the in-process lease without releasing any names.
func (c *Controller) dropReservation(ctx context.Context, r reservation) {
	if c.FinishReservation != nil {
		c.reportClaimCleanup(ctx, c.FinishReservation(ctx, r.leased, nil, nil))
	}
}

func (c *Controller) reportClaimCleanup(ctx context.Context, err error) {
	if err != nil {
		logctx.From(ctx, c.Log).ErrorContext(ctx, "claim cleanup failed")
	}
}

// absentClaims reports names Docker confirms are gone; an inspection failure keeps a claim.
func (c *Controller) absentClaims(ctx context.Context, claims []state.Claim) []state.Claim {
	if c.engine() == nil {
		return nil
	}
	ctx = withHostScope(ctx)
	var gone []state.Claim
	var projects map[string]string
	projectsRead := false
	// A volume or a Compose project may be on any server, so it is absent only when every server confirms it; a server
	// that cannot answer keeps the claim (4c, S35-8). A node with no kedgr registration holds nothing of Kedgr's.
	var hosts []pullTarget
	hostsRead, hostsOK := false, false
	everyHostAgrees := func(absentOn func(Host) bool) bool {
		if !hostsRead {
			hostsRead = true
			targets, faults, err := c.everyHost(ctx)
			hosts, hostsOK = targets, err == nil && len(faults) == 0 && len(targets) > 0
		}
		if !hostsOK {
			return false
		}
		for _, h := range hosts {
			if !absentOn(h.Host) {
				return false
			}
		}
		return true
	}
	for _, claim := range claims {
		absent := false
		switch claim.Kind {
		case state.ClaimService:
			_, err := c.engine().InspectService(ctx, claim.Name)
			absent = serviceMissing(err)
		case state.ClaimNetwork:
			// The Cluster knows an overlay, and a server's daemon a Compose network it made (4d, S35-29).
			_, err := c.engine().InspectNetwork(ctx, claim.Name)
			absent = statusIs(err, 404) && everyHostAgrees(func(h Host) bool {
				ln, ok := h.(localNetworker)
				if !ok {
					return false
				}
				_, err := ln.LocalNetwork(ctx, claim.Name)
				return statusIs(err, 404)
			})
		case state.ClaimVolume:
			absent = everyHostAgrees(func(h Host) bool {
				e, ok := h.(interface {
					VolumeExists(context.Context, string) (bool, error)
				})
				if !ok {
					return false
				}
				exists, err := e.VolumeExists(ctx, claim.Name)
				return err == nil && !exists
			})
		case state.ClaimComposeProject:
			if everyHostAgrees(func(h Host) bool {
				e, ok := h.(composeEngine)
				if !ok {
					return false
				}
				containers, err := e.ComposeContainers(ctx, claim.Name)
				return err == nil && len(containers) == 0
			}) {
				if !projectsRead {
					projectsRead = true
					var err error
					projects, err = c.AppliedComposeProjects(ctx)
					if err != nil {
						projects = nil
					}
				}
				_, applied := projects[claim.Name]
				absent = projects != nil && !applied
			}
		}
		if absent {
			gone = append(gone, claim)
		}
	}
	return gone
}

// AppliedComposeProject is one applied Compose app's project name, app key and placement.
type AppliedComposeProject struct {
	Project string
	App     string
	Where   manifest.Where
}

// AppliedComposeSites returns each applied Compose app's project name, app key and placement,
// sorted by project name and app key.
func (c *Controller) AppliedComposeSites(ctx context.Context) ([]AppliedComposeProject, error) {
	if c.Store == nil {
		return nil, errors.New("state unavailable")
	}
	apps, err := c.Store.AppliedApps(ctx)
	if err != nil {
		return nil, err
	}
	sites := make([]AppliedComposeProject, 0)
	for _, app := range apps {
		m, compose, err := c.appliedCompose(ctx, app)
		if err != nil {
			return nil, err
		}
		a, ok := m.Apps[app]
		if !ok || (a.Kind != "image" && a.Kind != "compose") {
			return nil, errors.New("applied app unavailable")
		}
		if compose {
			sites = append(sites, AppliedComposeProject{
				Project: m.ComposeProject(c.Environment, app),
				App:     app,
				Where:   m.RoleWhere(app, ""),
			})
		}
	}
	slices.SortFunc(sites, func(a, b AppliedComposeProject) int {
		if a.Project != b.Project {
			return strings.Compare(a.Project, b.Project)
		}
		return strings.Compare(a.App, b.App)
	})
	return sites, nil
}

// AppliedComposeProjects maps each applied Compose project to its app key.
func (c *Controller) AppliedComposeProjects(ctx context.Context) (map[string]string, error) {
	sites, err := c.AppliedComposeSites(ctx)
	if err != nil {
		return nil, err
	}
	projects := make(map[string]string, len(sites))
	for _, site := range sites {
		projects[site.Project] = site.App
	}
	return projects, nil
}

// AbsentClaims confirms which names no longer exist in Docker.
func (c *Controller) AbsentClaims(ctx context.Context, claims []state.Claim) []state.Claim {
	return c.absentClaims(ctx, claims)
}

type removalReleasesKey struct{}

type removalReleases struct{ claims []state.Claim }

func removalContext(ctx context.Context) (context.Context, *removalReleases, bool) {
	if pending, _ := ctx.Value(removalReleasesKey{}).(*removalReleases); pending != nil {
		return ctx, pending, false
	}
	pending := &removalReleases{}
	return context.WithValue(ctx, removalReleasesKey{}, pending), pending, true
}

func (c *Controller) finishRemoval(ctx context.Context, pending *removalReleases, owner bool, outcome *state.Outcome) {
	if owner && outcome.State == "succeeded" {
		c.settle(context.WithValue(ctx, removalReleasesKey{}, (*removalReleases)(nil)), pending.claims)
	}
}

func (c *Controller) finishReservation(ctx context.Context, r reservation) {
	if pending, _ := ctx.Value(removalReleasesKey{}).(*removalReleases); pending != nil {
		c.dropReservation(ctx, r)
		pending.claims = append(pending.claims, r.added...)
		return
	}
	c.finishEligible(ctx, r, c.absentClaims(ctx, r.leased))
}
func (c *Controller) finishEligible(ctx context.Context, r reservation, eligible []state.Claim) {
	if c.FinishReservation != nil {
		c.reportClaimCleanup(ctx, c.FinishReservation(ctx, r.leased, r.added, eligible))
		return
	}
	var release []state.Claim
	for _, claim := range r.added {
		if slices.Contains(eligible, claim) {
			release = append(release, claim)
		}
	}
	if c.Store != nil {
		c.reportClaimCleanup(ctx, c.Store.ReleaseClaims(ctx, release))
	}
}

// settle gives up claims only after Docker confirms their objects are absent.
func (c *Controller) settle(ctx context.Context, claims []state.Claim) {
	if recovering, _ := ctx.Value(recoveringKey{}).(bool); recovering {
		return
	}
	if pending, _ := ctx.Value(removalReleasesKey{}).(*removalReleases); pending != nil {
		pending.claims = append(pending.claims, claims...)
		return
	}
	if c.Store == nil {
		return
	}
	held, err := c.Store.Claims(ctx)
	if err != nil {
		return
	}
	var candidates []state.Claim
	for _, claim := range claims {
		if slices.Contains(held, claim) {
			candidates = append(candidates, claim)
		}
	}
	if len(candidates) == 0 {
		return
	}
	eligible := c.absentClaims(ctx, candidates)
	if c.FinishReservation != nil {
		c.reportClaimCleanup(ctx, c.FinishReservation(ctx, nil, candidates, eligible))
	} else {
		c.reportClaimCleanup(ctx, c.Store.ReleaseClaims(ctx, eligible))
	}
}

// notForeign refuses a destructive call on a name held by another hosted environment.
func (c *Controller) notForeign(ctx context.Context, claim state.Claim) error {
	if c.Foreign == nil {
		return nil
	}
	foreign, err := c.Foreign(ctx)
	if err != nil {
		return err
	}
	if foreign.Claims[claim] {
		return reason.DockerNameTaken(claim.Name)
	}
	return nil
}
