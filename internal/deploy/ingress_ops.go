package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/observation"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// maxConflictEvents bounds how many conflicts an operation records as events.
const maxConflictEvents = 10

// cloudflareClient builds an API client from the named Cloudflare secret, including managed credentials.
func (c *Controller) cloudflareClient(ctx context.Context, tokenSecret string) (*cloudflare.Client, error) {
	if c.Store == nil {
		return nil, errCloudflareSecret
	}
	info, value, err := c.Store.CloudflareSecret(ctx, tokenSecret)
	if err != nil || info.Registry != "" || len(value) == 0 {
		return nil, errCloudflareSecret
	}
	return &cloudflare.Client{BaseURL: c.CloudflareURL, Token: string(value), HTTP: c.CloudflareHTTP}, nil
}

// managedCloudflareScope describes the account and exact zone set authorized for an active managed Cloudflare credential.
// When managed is false, the credential is external/manual and no managed-policy boundary applies.
type managedCloudflareScope struct {
	managed   bool
	access    bool
	accountID string
	zones     map[string]bool
}

func (c *Controller) managedCloudflareScopeFor(ctx context.Context, secretName string) (managedCloudflareScope, error) {
	if c.Store == nil {
		return managedCloudflareScope{}, errors.New("state unavailable")
	}
	cred, err := c.Store.CloudflareCredential(ctx)
	if err != nil {
		return managedCloudflareScope{}, err
	}
	if cred.Current == nil || cred.SecretName != secretName {
		return managedCloudflareScope{}, nil
	}
	zoneIDs, err := cred.Current.Policy.Zones()
	if err != nil {
		return managedCloudflareScope{}, err
	}
	zones := make(map[string]bool, len(zoneIDs))
	for _, z := range zoneIDs {
		zones[z] = true
	}
	return managedCloudflareScope{
		managed:   true,
		access:    cred.Current.AccessPermissions,
		accountID: cred.Current.AccountID,
		zones:     zones,
	}, nil
}

// ingressTarget is the configuration an ingress run acts on: the manifest's, or the stored one when the run removes
// managed ingress.
type ingressTarget struct {
	removal       bool
	account       string
	accountSource string // where account came from: manifest, credential or applied_ingress
	secret        string
	tunnelName    string
	dns           bool
	managed       managedCloudflareScope
	cf            *cloudflare.Client
	tunnel        *cloudflare.Tunnel         // nil when the tunnel does not exist yet
	access        *manifest.CloudflareAccess // nil when the manifest declares none, and when the run removes managed ingress
}

// connectorManifest is m with the account and secret the run resolved, for planning the connector. m keeps its own
// ingress block, so what a request stores or an approval replays still says what the operator wrote.
func (t ingressTarget) connectorManifest(m manifest.Manifest) manifest.Manifest {
	ingress := *m.Ingress
	cf := *ingress.Cloudflare
	cf.AccountID, cf.APITokenSecret = t.account, t.secret
	ingress.Cloudflare = &cf
	m.Ingress = &ingress
	return m
}

// recordedAccount is the account of a manifest that names none: the managed credential's, or else that of applied
// ingress. It also says which of the two it is. Records that disagree, and no record at all, are refused.
func (c *Controller) recordedAccount(ctx context.Context, scope managedCloudflareScope) (account, source string, err error) {
	st, err := c.Store.Ingress(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", errIngressState
	}
	applied := err == nil
	if applied && st.AccountID == "" || scope.managed && scope.accountID == "" {
		return "", "", errIngressState
	}
	switch {
	case scope.managed && applied && scope.accountID != st.AccountID:
		return "", "", errCloudflareAccountConflict
	case scope.managed:
		return scope.accountID, "credential", nil
	case applied:
		return st.AccountID, "applied_ingress", nil
	}
	return "", "", errCloudflareAccountUnknown
}

// ingressTargetFor resolves the account of an ingress run, then reads the Cloudflare side of the run and checks it: the
// token works, and the tunnel with the configured name, when it exists, is remotely managed. It changes nothing.
func (c *Controller) ingressTargetFor(ctx context.Context, m manifest.Manifest) (ingressTarget, error) {
	if c.Store == nil {
		return ingressTarget{}, errors.New("state unavailable")
	}
	var t ingressTarget
	if m.Ingress == nil {
		st, err := c.Store.Ingress(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return t, errIngressNotConfigured
		}
		if err != nil {
			return t, errIngressPublish
		}
		t.removal = true
		t.account, t.accountSource = st.AccountID, "applied_ingress"
		t.secret, t.tunnelName, t.dns = st.APITokenSecret, st.TunnelName, st.DNS
	} else {
		cfg := m.Ingress.Cloudflare
		t.account, t.accountSource = cfg.AccountID, "manifest"
		t.secret, t.tunnelName = cfg.TokenSecret(), m.TunnelName(c.Environment)
		t.dns = cfg.DNS == nil || *cfg.DNS
		t.access = cfg.Access
	}
	scope, err := c.managedCloudflareScopeFor(ctx, t.secret)
	if err != nil {
		return t, errIngressState
	}
	if t.account == "" {
		if t.account, t.accountSource, err = c.recordedAccount(ctx, scope); err != nil {
			return t, err
		}
	}
	if scope.managed && scope.accountID != t.account {
		return t, errCloudflareReconnect
	}
	t.managed = scope
	cf, err := c.cloudflareClient(ctx, t.secret)
	if err != nil {
		return t, err
	}
	t.cf = cf
	if err = cf.VerifyToken(ctx, t.account); err != nil {
		return t, errCloudflareToken
	}
	tunnel, err := cf.FindTunnel(ctx, t.account, t.tunnelName)
	if err != nil {
		return t, errCloudflareUnavailable
	}
	if tunnel != nil && !tunnel.RemoteConfig {
		return t, errTunnelNotRemote
	}
	if tunnel != nil {
		if err := c.checkForeignTunnel(ctx, t.account, tunnel.ID); err != nil {
			return t, err
		}
	}
	t.tunnel = tunnel
	return t, nil
}

func (c *Controller) checkForeignTunnel(ctx context.Context, account, id string) error {
	if c.Foreign == nil {
		return nil
	}
	foreign, err := c.Foreign(ctx)
	if err != nil {
		return err
	}
	for _, peer := range foreign.Ingress {
		if peer.AccountID == account && peer.TunnelID == id {
			return errTunnelForeign
		}
	}
	return nil
}

// newIngressSync returns the sync engine for an ingress run. tunnelID is empty while the tunnel does not exist.
func (c *Controller) newIngressSync(t ingressTarget, opID, tunnelID string) *ingressSync {
	return &ingressSync{c: c, cf: t.cf, opID: opID, managed: t.managed, access: t.access, st: state.IngressState{AccountID: t.account, APITokenSecret: t.secret, TunnelID: tunnelID, TunnelName: t.tunnelName, DNS: t.dns}}
}

// tunnelIDOf returns the tunnel's ID, or "" when there is no tunnel.
func tunnelIDOf(t *cloudflare.Tunnel) string {
	if t == nil {
		return ""
	}
	return t.ID
}

// everyRoute lets a run remove any route Kedgr owns that the manifest no longer asks for.
func everyRoute(state.IngressRoute) bool { return true }

// applyRemovable decides which owned routes an ingress apply may remove. The manifest does not ask for the routes of an app
// it no longer names, but when that app still has an applied release its services keep running, so its routes stay until
// kedgr remove takes the app down. The notes name each such app that owns a route. An app with no applied release has
// nothing left to serve, so its routes may go. The routes of a skipped app stay too, with a note even when it owns none.
func (c *Controller) applyRemovable(ctx context.Context, m manifest.Manifest, skipped []skippedApp) (func(state.IngressRoute) bool, []string, error) {
	if c.Store == nil {
		return nil, nil, errors.New("state unavailable")
	}
	applied, err := c.Store.AppliedApps(ctx)
	if err != nil {
		return nil, nil, err
	}
	routes, err := c.Store.IngressRoutes(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	owners := map[string]bool{}
	for _, r := range routes {
		owners[r.App] = true
	}
	kept := map[string]bool{}
	var notes []string
	for _, app := range applied {
		if _, named := m.Apps[app]; named || app == manifest.ConnectorAppName {
			continue
		}
		kept[app] = true
		if owners[app] {
			notes = append(notes, fmt.Sprintf("app %s is deployed but not in the manifest; run kedgr remove %s", app, app))
		}
	}
	for _, s := range skipped {
		kept[s.App] = true
		notes = append(notes, s.note())
	}
	return func(r state.IngressRoute) bool { return !kept[r.App] }, notes, nil
}

// connectorRequest is the deploy request that runs the connector app, with the commit and checkout flag of from. withToken is
// false only before the tunnel token is stored, so the connector can still be planned.
func connectorRequest(m manifest.Manifest, from Request, environment string, withToken bool) (Request, error) {
	app, version, err := m.ConnectorApp()
	if err != nil {
		return Request{}, err
	}
	if !withToken {
		app.Env.Secret = nil
	}
	synth := manifest.Manifest{Project: m.Project, Network: m.NetworkName(environment), Protected: m.Protected, Registries: m.Registries, Apps: map[string]manifest.App{manifest.ConnectorAppName: app}, Connector: true}
	if c := m.Ingress.Cloudflare; c.Placement != nil {
		// Carry only placement, the account, secret and image, and a bare server entry when placement.server names
		// one: a placement change rolls the connector while dns, tunnel and server-address changes do not. Leaving
		// Ingress nil when unplaced keeps the synthesized manifest byte-identical to earlier releases.
		pl := manifest.ConnectorPlacement{EveryServer: c.Placement.EveryServer}
		if c.Placement.Server != nil {
			server := *c.Placement.Server
			pl.Server = &server
			synth.Servers = map[string]manifest.Server{server: {}}
		}
		if len(c.Placement.Labels) > 0 {
			pl.Labels = maps.Clone(c.Placement.Labels)
		}
		synth.Ingress = &manifest.Ingress{Cloudflare: &manifest.Cloudflare{
			AccountID:      c.AccountID,
			APITokenSecret: c.TokenSecret(),
			Image:          c.Image,
			Placement:      &pl,
		}}
	}
	return Request{DeployRequest: api.DeployRequest{App: manifest.ConnectorAppName, Version: version, Commit: from.Commit, Modified: from.Modified, Manifest: synth, Kind: "deploy"}}, nil
}

// tokenStored reports whether the connector's tunnel token is already in the secret store.
func (c *Controller) tokenStored(ctx context.Context) bool {
	_, _, err := c.Store.Secret(ctx, manifest.TunnelTokenSecret)
	return err == nil
}

// tokenMatches reports whether the stored tunnel token is token. The stored value is never returned.
func (c *Controller) tokenMatches(ctx context.Context, token string) bool {
	_, value, err := c.Store.Secret(ctx, manifest.TunnelTokenSecret)
	return err == nil && string(value) == token
}

// storeTunnelToken stores the connector's tunnel token for the operation that holds the lock, unless the stored value
// already matches. It reports whether it stored a different value. The token is never printed.
func (c *Controller) storeTunnelToken(ctx context.Context, opID, token string) (bool, error) {
	if c.tokenMatches(ctx, token) {
		return false, nil
	}
	if err := c.Store.PutOperationSecret(ctx, opID, manifest.TunnelTokenSecret, []byte(token)); err != nil {
		return false, err
	}
	return true, nil
}

// connectorCurrent reports whether the running connector already matches what this apply would deploy, so the rollout
// can be skipped. It requires the same pinned image as the connector's applied release, no local changes in that release
// unless this apply has some too, the same manifest that release stored (connector app, registries, network, project and
// protection), the tunnel token unchanged in this run, and for every bound role: the live service is still the bound one,
// matches the role's placement and replicas, and was started with the stored tunnel token. Health is not checked here;
// status and doctor report it. Anything that cannot be read counts as not current, so the rollout runs. It changes nothing.
func (c *Controller) connectorCurrent(ctx context.Context, creq Request, image string, tokenChanged bool) bool {
	if tokenChanged || c.engine() == nil {
		return false
	}
	rel, err := c.Store.Applied(ctx, manifest.ConnectorAppName)
	if err != nil || rel.Digest != image {
		return false
	}
	// Only a rollout records a release, so a clean apply replaces a modified one, which a protected environment could not
	// start again. The other way round nothing is lost: the clean release still describes what runs.
	if rel.Modified && !creq.Modified {
		return false
	}
	prev, err := manifest.DecodeRelease(rel.Manifest, true)
	if err != nil {
		return false
	}
	stored, err := json.Marshal(prev)
	if err != nil {
		return false
	}
	wanted, err := json.Marshal(creq.Manifest)
	if err != nil || !bytes.Equal(stored, wanted) {
		return false
	}
	app := creq.Manifest.Apps[manifest.ConnectorAppName]
	bindings, err := c.Store.Bindings(ctx, manifest.ConnectorAppName)
	if err != nil || len(bindings) != len(app.Roles) {
		return false
	}
	_, token, err := c.Store.Secret(ctx, manifest.TunnelTokenSecret)
	if err != nil {
		return false
	}
	environment := manifest.TunnelTokenSecret + "=" + string(token)
	for _, b := range bindings {
		role, ok := app.Roles[b.Role]
		if !ok {
			return false
		}
		live, err := c.engine().InspectService(ctx, b.Name)
		if err != nil || live.ID != b.ServiceID {
			return false
		}
		var spec struct {
			TaskTemplate struct {
				ContainerSpec struct{ Env []string }
				Placement     struct{ Constraints []string }
			}
		}
		liveDesired, err := snapshotDesiredTasks(live)
		if json.Unmarshal(live.Spec, &spec) != nil || err != nil {
			return false
		}
		where := creq.Manifest.RoleWhere(manifest.ConnectorAppName, b.Role)
		constraints := manifest.Constraints(where)
		slices.Sort(constraints)
		slices.Sort(spec.TaskTemplate.Placement.Constraints)
		if !slices.Equal(spec.TaskTemplate.Placement.Constraints, constraints) {
			return false
		}
		_, wantGlobal := where.(manifest.EveryServer)
		if wantGlobal != isGlobalSpec(live.Spec) {
			return false
		}
		if !wantGlobal {
			replicas := 1
			if role.Replicas != nil {
				replicas = *role.Replicas
			}
			if liveDesired != replicas {
				return false
			}
		}
		if !slices.Contains(spec.TaskTemplate.ContainerSpec.Env, environment) {
			return false
		}
	}
	return true
}

// recordConflicts appends an event for each conflict, so the operator can see why the run stopped.
func (c *Controller) recordConflicts(ctx context.Context, opID string, conflicts []string) {
	for i, msg := range conflicts {
		if i == maxConflictEvents {
			break
		}
		data, err := json.Marshal(api.ReasonEvent{Reason: msg})
		if err != nil {
			continue
		}
		_ = c.Store.AppendEvent(ctx, opID, state.Event{Kind: "conflict", Data: data}) //nolint:errcheck // The ingress conflict already determines the refusal.
	}
}

// ingressFailure returns the typed public reason an operation records for err: a typed refusal
// as it is, anything else as fallback.
func ingressFailure(err error, fallback reason.Reason) reason.Reason {
	if r, ok := reason.From(err); ok {
		return r
	}
	return fallback
}

// publishScope reports whether a deploy of app must publish: the app declares hostnames, or Kedgr owns routes or Access
// state for it, which may need removing. The connector app never publishes. It also returns the routes Kedgr owns for
// app.
func (c *Controller) publishScope(ctx context.Context, m manifest.Manifest, app string) (bool, []state.IngressRoute, error) {
	if app == manifest.ConnectorAppName {
		return false, nil, nil
	}
	if c.Store == nil {
		return false, nil, errors.New("state unavailable")
	}
	owned, err := c.Store.IngressRoutes(ctx, app)
	if err != nil {
		return false, nil, err
	}
	if hasHostnames(m.Apps[app]) || len(owned) > 0 {
		return true, owned, nil
	}
	access, err := (&ingressSync{c: c}).accessRemoval(ctx, app)
	return access, owned, err
}

// heldRoles names the roles whose hostnames stay unpublished because managed ingress is not applied.
// Each role appears once, in name order, so re-planning yields the same notes.
func heldRoles(err error, wants []RouteWant) []string {
	if len(wants) == 0 || !errors.Is(err, errIngressNotApplied) {
		return nil
	}
	var roles []string
	for _, want := range wants {
		if !slices.Contains(roles, want.Role) {
			roles = append(roles, want.Role)
		}
	}
	slices.Sort(roles)
	return roles
}

// hostnamesHeld is the warning and plan note for a role whose hostnames are waiting for ingress apply.
func hostnamesHeld(role string) string {
	return "role " + role + ": hostnames not published: " + errIngressNotApplied.Text()
}

// ingressPublish is the publish step of one deploy: the sync engine for the environment's tunnel, the routes the release
// wants, and the routes it may remove, which are the app's own.
type ingressPublish struct {
	sync      *ingressSync
	wants     []RouteWant
	removable func(state.IngressRoute) bool
}

// ownedBy lets a deploy of app remove the routes Kedgr created for that app, and no other.
func ownedBy(app string) func(state.IngressRoute) bool {
	return func(r state.IngressRoute) bool { return r.App == app }
}

// publishSync reads the stored ingress configuration, checks the account the manifest names, if any, against it, and then
// checks for a connector release if the deploy adds or keeps routes. A deploy can remove an app's routes after the
// manifest drops managed ingress, even without a running connector. It checks the Cloudflare token before returning the
// sync engine.
func (c *Controller) publishSync(ctx context.Context, m manifest.Manifest, opID string, adds bool) (*ingressSync, error) {
	st, err := c.Store.Ingress(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errIngressNotApplied
	}
	if err != nil {
		return nil, err
	}
	if m.Ingress != nil && m.Ingress.Cloudflare != nil && m.Ingress.Cloudflare.AccountID != "" && m.Ingress.Cloudflare.AccountID != st.AccountID {
		return nil, errIngressChanged
	}
	if adds {
		_, err = c.Store.Applied(ctx, manifest.ConnectorAppName)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errIngressNotApplied
		}
		if err != nil {
			return nil, err
		}
	}
	scope, err := c.managedCloudflareScopeFor(ctx, st.APITokenSecret)
	if err != nil {
		return nil, errIngressState
	}
	if scope.managed && scope.accountID != st.AccountID {
		return nil, errCloudflareReconnect
	}
	cf, err := c.cloudflareClient(ctx, st.APITokenSecret)
	if err != nil {
		return nil, err
	}
	if err = cf.VerifyToken(ctx, st.AccountID); err != nil {
		return nil, errCloudflareToken
	}
	sy := &ingressSync{c: c, cf: cf, opID: opID, managed: scope, st: st}
	if m.Ingress != nil && m.Ingress.Cloudflare != nil {
		sy.access = m.Ingress.Cloudflare.Access
	}
	return sy, nil
}

// publishCheck confirms before rollout that the deploy of req can publish its routes and records. A conflict is recorded
// on the operation and stops the deploy. When managed ingress is not applied and the deploy wants routes, it records one
// warning per affected role and returns nil so the release can run without publishing its hostnames.
func (c *Controller) publishCheck(ctx context.Context, opID string, req Request, wants []RouteWant) (*ingressPublish, error) {
	publishes, _, err := c.publishScope(ctx, req.Manifest, req.App)
	if err != nil || !publishes {
		return nil, err
	}
	sy, err := c.publishSync(ctx, req.Manifest, opID, len(wants) > 0)
	if roles := heldRoles(err, wants); roles != nil {
		for _, role := range roles {
			c.verifyEvent(ctx, opID, role, "ingress", "warn", hostnamesHeld(role))
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sy.rollback = req.rollback
	ing := &ingressPublish{sync: sy, wants: wants, removable: ownedBy(req.App)}
	work, err := sy.plan(ctx, wants, ing.removable, req.ReplaceExisting)
	if err != nil {
		return nil, err
	}
	if len(work.Plan.Conflicts) > 0 {
		c.recordConflicts(ctx, opID, work.Plan.Conflicts)
		return nil, errIngressConflict
	}
	return ing, nil
}

// publishIngress is the publish step of a deploy. It runs once the new version is healthy. It records the intended
// Access protection of its routes, plans again from fresh reads, then writes the routes and records. A nil publish does
// nothing.
func (c *Controller) publishIngress(ctx context.Context, opID string, ing *ingressPublish, replace bool) error {
	if ing == nil {
		return nil
	}
	// The release has reached its publication boundary: its intended protection is recorded before the fresh reads.
	if err := ing.sync.recordAccessIntents(ctx, ing.wants); err != nil {
		return err
	}
	work, err := ing.sync.plan(ctx, ing.wants, ing.removable, replace)
	if err != nil {
		return err
	}
	if len(work.Plan.Conflicts) > 0 {
		c.recordConflicts(ctx, opID, work.Plan.Conflicts)
		return errIngressConflict
	}
	return ing.sync.apply(ctx, work)
}

// dryRunPublish adds the routes and records the deploy of req would change to the plan. A refusal becomes a blocker.
// When managed ingress is not applied and the deploy wants routes, the plan carries a note per affected role.
func (c *Controller) dryRunPublish(ctx context.Context, plan *Plan, req Request, wants []RouteWant) error {
	publishes, _, err := c.publishScope(ctx, req.Manifest, req.App)
	if err != nil || !publishes {
		return err
	}
	sy, err := c.publishSync(ctx, req.Manifest, "", len(wants) > 0)
	if roles := heldRoles(err, wants); roles != nil {
		for _, role := range roles {
			plan.Notes = append(plan.Notes, hostnamesHeld(role))
		}
		return nil
	}
	var ip IngressPlan
	if err == nil {
		sy.rollback = req.rollback
		var work ingressWork
		work, err = sy.plan(ctx, wants, ownedBy(req.App), req.ReplaceExisting)
		ip = work.Plan
	}
	if err != nil {
		if r, ok := reason.From(err); ok {
			plan.Blockers = append(plan.Blockers, r.Text())
			return nil
		}
		return err
	}
	plan.Ingress = &ip
	plan.Blockers = append(plan.Blockers, ip.Conflicts...)
	return nil
}

// planIngress describes an ingress apply, or the removal of managed ingress, without writing anything. No tunnel is
// created, no route or record is written, and no connector is deployed.
func (c *Controller) planIngress(ctx context.Context, actor Actor, req Request) (Plan, error) {
	m := req.Manifest
	if err := m.Validate(); err != nil {
		return Plan{}, err
	}
	t, err := c.ingressTargetFor(ctx, m)
	if err != nil {
		return Plan{}, err
	}
	if !t.removal {
		m = t.connectorManifest(m)
	}
	wants, skipped, err := c.wantsFor(ctx, m)
	if err != nil {
		return Plan{}, err
	}
	ing := c.newIngressSync(t, "", tunnelIDOf(t.tunnel))
	removable, notes := everyRoute, []string(nil)
	if !t.removal {
		if removable, notes, err = c.applyRemovable(ctx, m, skipped); err != nil {
			return Plan{}, err
		}
	}
	work, err := ing.plan(ctx, wants, removable, req.ReplaceExisting)
	if err != nil {
		return Plan{}, err
	}
	ip := work.Plan
	ip.AccountID, ip.AccountSource = t.account, t.accountSource
	ip.Notes = append(ip.Notes, notes...)
	ip.CreateTunnel = !t.removal && t.tunnel == nil
	p := Plan{App: manifest.ConnectorAppName, Roles: []string{}, Blockers: ip.Conflicts}
	if t.removal {
		if _, err := c.readConnector(ctx); err != nil {
			return Plan{}, errConnectorUnconfirmed
		}
		ip.RemoveConnector = true
	} else {
		creq, err := connectorRequest(m, req, c.Environment, c.tokenStored(ctx))
		if err != nil {
			return Plan{}, err
		}
		cp, err := c.Plan(ctx, actor, creq)
		if err != nil {
			return Plan{}, err
		}
		p.Roles, p.Image, p.Tag = cp.Roles, cp.Image, cp.Tag
		ip.Connector = &cp
		// The token is compared, never shown: an apply would store it only if it differs. A tunnel that does not exist
		// yet gets a new token, and a token that cannot be read stops the apply, so both count as a change.
		tokenChanged := true
		if t.tunnel != nil {
			token, err := t.cf.TunnelToken(ctx, t.account, t.tunnel.ID)
			if err != nil {
				p.Blockers = append(p.Blockers, errTunnelToken.Error())
			} else {
				tokenChanged = !c.tokenMatches(ctx, token)
			}
		}
		ip.ConnectorUnchanged = c.connectorCurrent(ctx, creq, cp.Image, tokenChanged)
	}
	p.Ingress = &ip
	return p, nil
}

// runIngress applies managed ingress to the environment, or removes it when the manifest has no ingress block. The
// checks run first, and nothing changes until they pass.
func (c *Controller) runIngress(ctx context.Context, op state.Operation, actor Actor, req Request) state.Outcome {
	fail := func(step failureStep, err error) state.Outcome {
		return failedAt(step, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)))
	}
	if req.ReplaceExisting && !actor.Admin {
		return fail(stepIngressAuthorization, errReplaceAdmin)
	}
	m := req.Manifest
	if err := m.Validate(); err != nil {
		return fail(stepIngressManifest, err)
	}
	if m.Ingress == nil {
		return c.runIngressRemoval(ctx, op, req)
	}
	if err := c.checkNetworkNames(ctx, req); err != nil {
		return fail(stepIngressNetwork, err)
	}
	t, err := c.ingressTargetFor(ctx, m)
	if err != nil {
		return fail(stepIngressLookup, err)
	}
	m = t.connectorManifest(m)
	wants, skipped, err := c.wantsFor(ctx, m)
	if err != nil {
		return fail(stepIngressTargets, err)
	}
	ing := c.newIngressSync(t, op.ID, tunnelIDOf(t.tunnel))
	removable, notes, err := c.applyRemovable(ctx, m, skipped)
	if err != nil {
		return fail(stepIngressRemovalPlan, err)
	}
	for _, note := range notes {
		if data, e := json.Marshal(api.StepEvent{Step: note}); e == nil {
			_ = c.Store.AppendEvent(ctx, op.ID, state.Event{Kind: "step", Data: data}) //nolint:errcheck // The ingress plan and mutations determine the outcome; this event only reports progress.
		}
	}
	first, err := ing.plan(ctx, wants, removable, req.ReplaceExisting)
	if err != nil {
		return fail(stepIngressPlan, err)
	}
	if len(first.Plan.Conflicts) > 0 {
		c.recordConflicts(ctx, op.ID, first.Plan.Conflicts)
		return fail(stepIngressConflicts, errIngressConflict)
	}
	// The connector must be deployable before anything is created in Cloudflare.
	preflight, err := connectorRequest(m, req, c.Environment, c.tokenStored(ctx))
	if err != nil {
		return fail(stepIngressConnector, err)
	}
	cp, err := c.Plan(ctx, actor, preflight)
	if err != nil {
		// A public refusal, such as a stateful designation of the connector's app name, names its cause, as the dry run does.
		if r, ok := reason.From(err); ok {
			return failedAt(stepIngressConnector, r)
		}
		return failedAt(stepIngressConnector, reason.Fixed(reason.DeployPreflightFailed))
	}
	tunnel := t.tunnel
	record := c.Store.SetIngress
	if tunnel == nil {
		created, err := t.cf.CreateTunnel(ctx, t.account, t.tunnelName)
		if err != nil {
			return fail(stepIngressTunnel, errIngressPublish)
		}
		tunnel = &created
		record = c.Store.SetIngressWithNewTunnel
	}
	if err := c.checkForeignTunnel(ctx, t.account, tunnel.ID); err != nil {
		return fail(stepIngressOwnership, err)
	}
	// The applications still have the session of an earlier run; recordSession replaces it once one has the new session.
	previous, err := c.Store.Ingress(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fail(stepIngressRecording, errIngressState)
	}
	st := state.IngressState{AccountID: t.account, APITokenSecret: t.secret, TunnelID: tunnel.ID, TunnelName: t.tunnelName, DNS: t.dns, AccessSession: previous.AccessSession}
	if err = record(ctx, op.ID, st); err != nil {
		return fail(stepIngressRecording, errIngressState)
	}
	ing.st = st
	// The intended protection is recorded once the ingress row exists, and before the tunnel token, the connector, any
	// Access object, the tunnel configuration or DNS changes, so a run that fails later still leaves it for status and
	// health checks. The tunnel itself publishes no hostname.
	if err = ing.recordAccessIntents(ctx, wants); err != nil {
		return fail(stepIngressAccess, err)
	}
	token, err := t.cf.TunnelToken(ctx, t.account, tunnel.ID)
	if err != nil {
		return fail(stepIngressToken, errTunnelToken)
	}
	changed, err := c.storeTunnelToken(ctx, op.ID, token)
	if err != nil {
		return fail(stepIngressToken, errTunnelToken)
	}
	connector, err := connectorRequest(m, req, c.Environment, true)
	if err != nil {
		return fail(stepIngressConnector, err)
	}
	// A connector that already matches is left running, so a repeat apply does not restart it. Otherwise it is rolled out.
	outcome := state.Outcome{State: "succeeded"}
	if c.connectorCurrent(ctx, connector, cp.Image, changed) {
		data, _ := json.Marshal(api.StepEvent{Step: "connector unchanged"})        //nolint:errcheck // A string-only event always marshals.
		_ = c.Store.AppendEvent(ctx, op.ID, state.Event{Kind: "step", Data: data}) //nolint:errcheck // The ingress plan and mutations determine the outcome; this event only reports progress.
	} else {
		outcome, _ = c.runDeploy(ctx, op, actor, connector, false)
		if outcome.State != "succeeded" {
			return outcome
		}
	}
	// The connector is running, so the routes can point at it. Plan again from fresh reads, then write.
	work, err := ing.plan(ctx, wants, removable, req.ReplaceExisting)
	if err == nil && len(work.Plan.Conflicts) > 0 {
		c.recordConflicts(ctx, op.ID, work.Plan.Conflicts)
		err = errIngressConflict
	}
	if err == nil {
		err = ing.apply(ctx, work)
	}
	if err != nil {
		// The release stays. The connector is running, and the next apply repairs the routes.
		outcome = failedOutcomeAt(stepIngressPublish, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)), outcome)
	}
	return outcome
}

// runIngressRemoval removes the routes and records Kedgr created, deletes the connector and forgets the stored
// ingress. It never deletes the tunnel. A connector that could not be deleted refuses the removal before anything changes
// in Cloudflare.
func (c *Controller) runIngressRemoval(ctx context.Context, op state.Operation, req Request) (outcome state.Outcome) {
	ctx, pending, owner := removalContext(ctx)
	defer c.finishRemoval(ctx, pending, owner, &outcome)
	fail := func(step failureStep, err error) state.Outcome {
		return failedAt(step, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)))
	}
	t, err := c.ingressTargetFor(ctx, req.Manifest)
	if err != nil {
		return fail(stepIngressLookup, err)
	}
	ing := c.newIngressSync(t, op.ID, tunnelIDOf(t.tunnel))
	work, err := ing.plan(ctx, nil, everyRoute, false)
	if err != nil {
		return fail(stepIngressPlan, err)
	}
	conn, err := c.readConnector(ctx)
	if err != nil {
		return fail(stepIngressRemoveConnector, errConnectorUnconfirmed)
	}
	if err = ing.apply(ctx, work); err != nil {
		return fail(stepIngressRemovePublish, err)
	}
	if err = c.removeConnector(ctx, conn); err != nil {
		return fail(stepIngressRemoveConnector, errConnectorRemoval)
	}
	if err = c.Store.ForgetApp(ctx, op.ID, manifest.ConnectorAppName); err != nil {
		return fail(stepIngressRemoveRecording, errIngressState)
	}
	// The tunnel token goes before the ingress state is cleared, so a failure here leaves the removal to be retried.
	if err = c.Store.DeleteOperationSecret(ctx, op.ID, manifest.TunnelTokenSecret); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fail(stepIngressRemoveToken, errTunnelTokenRemoval)
	}
	if err = c.Store.ClearIngress(ctx, op.ID); err != nil {
		return fail(stepIngressRemoveRecording, errIngressState)
	}
	return state.Outcome{State: "succeeded"}
}

// boundConnector is the connector as a removal reads it: its bindings and the project its services must belong to.
type boundConnector struct {
	project  string
	bindings []state.Binding
}

// readConnector returns what removeConnector deletes, and fails when a bound service could not be deleted now. It changes
// nothing, so a removal can ask before it touches Cloudflare. Without a bound service it does not need Docker. The bindings
// it could read come with an error too, for a plan that lists them.
func (c *Controller) readConnector(ctx context.Context) (boundConnector, error) {
	bindings, err := c.Store.Bindings(ctx, manifest.ConnectorAppName)
	conn := boundConnector{bindings: bindings}
	if err != nil || len(bindings) == 0 {
		return conn, err
	}
	if c.engine() == nil {
		return conn, errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.
	}
	rel, err := c.Store.Applied(ctx, manifest.ConnectorAppName)
	if err != nil {
		return conn, err
	}
	m, err := manifest.DecodeRelease(rel.Manifest, true)
	if err != nil {
		return conn, err
	}
	conn.project = m.Project
	for _, b := range bindings {
		if _, _, err := c.removableConnectorService(ctx, conn.project, b.Name); err != nil {
			return conn, err
		}
	}
	return conn, nil
}

// removableConnectorService reads a service bound to the connector app. The service must still carry Kedgr's labels for this
// environment. found is false when it is already gone, which counts as removed.
func (c *Controller) removableConnectorService(ctx context.Context, project, name string) (live engine.ServiceSnapshot, found bool, err error) {
	live, err = c.engine().InspectService(ctx, name)
	if serviceMissing(err) {
		return engine.ServiceSnapshot{}, false, nil
	}
	if err != nil {
		return engine.ServiceSnapshot{}, false, err
	}
	var owner struct{ Labels map[string]string }
	if json.Unmarshal(live.Spec, &owner) != nil || owner.Labels["kedgr.environment"] != c.Environment || owner.Labels["kedgr.app"] != manifest.ConnectorAppName {
		return engine.ServiceSnapshot{}, false, errors.New("connector service ownership changed")
	}
	if existing, ok := owner.Labels["kedgr.project"]; ok && existing != project {
		return engine.ServiceSnapshot{}, false, errors.New("connector service ownership changed")
	}
	return live, true, nil
}

// removeConnector deletes the services of conn, checking each again first because Docker may have changed since
// readConnector.
func (c *Controller) removeConnector(ctx context.Context, conn boundConnector) error {
	for _, b := range conn.bindings {
		live, found, err := c.removableConnectorService(ctx, conn.project, b.Name)
		if err != nil {
			return err
		}
		if found {
			if err = c.deleteBoundService(ctx, state.Intent{Name: b.Name, ServiceID: live.ID}); err != nil {
				return err
			}
			if _, err = c.engine().InspectService(ctx, b.Name); !serviceMissing(err) {
				if err != nil {
					return err
				}
				return errors.New("connector service still present")
			}
		}
		c.settle(ctx, []state.Claim{{Kind: state.ClaimService, Name: b.Name}})
	}
	return nil
}

// serviceMissing reports whether err is Docker's answer that the service does not exist.
func serviceMissing(err error) bool {
	var status *engine.StatusError
	return errors.As(err, &status) && status.Code == 404
}

// Ingress status contracts are shared with the agent's clients.
type TunnelStatus = api.TunnelStatus
type RoleStatus = api.RoleStatus
type RouteStatus = api.RouteStatus
type IngressStatus = api.IngressStatus

// problemConnectorNotDeployed is the problem status reports when managed ingress is configured but the connector app has
// no applied release, so no connector runs for the tunnel.
const problemConnectorNotDeployed = "connector not deployed; run ingress apply"

// problemConnectorUnchecked is the problem status reports for a role whose running count may be too low because the health
// of a replica could not be read.
func problemConnectorUnchecked(role string) string {
	return "role " + role + ": the health of some connector replicas could not be checked"
}

// problemRevocationsOwed is the problem status reports while n Access applications still owe a token revocation: someone
// who lost access may still have a working session.
func problemRevocationsOwed(n int) string {
	what := "1 Access application has"
	if n != 1 {
		what = fmt.Sprintf("%d Access applications have", n)
	}
	return what + " sessions still to revoke after an access policy change; run ingress apply"
}

// IngressStatus reports the tunnel as Cloudflare sees it, the connector's replicas and every stored route. A Cloudflare
// failure is reported in the result, not returned as an error.
func (c *Controller) IngressStatus(ctx context.Context) (IngressStatus, error) {
	if c.Store == nil {
		return IngressStatus{}, errors.New("state unavailable")
	}
	out := IngressStatus{Connector: []RoleStatus{}, Routes: []RouteStatus{}}
	st, err := c.Store.Ingress(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return IngressStatus{}, err
	}
	out.Configured = true
	out.Tunnel = &TunnelStatus{Name: st.TunnelName, ID: st.TunnelID}
	owed, err := c.Store.AccessRevocations(ctx)
	if err != nil {
		return IngressStatus{}, err
	}
	if len(owed) > 0 {
		out.Problems = append(out.Problems, problemRevocationsOwed(len(owed)))
	}
	// Docker is asked before Cloudflare, so a slow Cloudflare cannot use up the deadline and hide that Docker is missing.
	_, err = c.Store.Applied(ctx, manifest.ConnectorAppName)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		out.Problems = append(out.Problems, problemConnectorNotDeployed)
	case err != nil:
		return IngressStatus{}, err
	default:
		bindings, err := c.Store.Bindings(ctx, manifest.ConnectorAppName)
		if err != nil {
			return IngressStatus{}, err
		}
		health := c.rollout().connectorReader()
		for _, b := range bindings {
			row, coverage, err := c.serviceReplicas(ctx, b, health)
			if err != nil {
				return IngressStatus{}, err
			}
			out.Connector = append(out.Connector, row)
			checked := observation.Fold(coverage, func(struct{}) bool { return true }, func() bool { return false }, func(string) bool { return false })
			// A role with several units has a service, and so a row, for each.
			if problem := problemConnectorUnchecked(b.Role); !checked && !slices.Contains(out.Problems, problem) {
				out.Problems = append(out.Problems, problem)
			}
		}
	}
	cf, clientErr := c.cloudflareClient(ctx, st.APITokenSecret)
	reachable := clientErr == nil
	if reachable {
		tunnel, err := cf.GetTunnel(ctx, st.AccountID, st.TunnelID)
		reachable = err == nil
		if reachable {
			out.Tunnel.Status, out.Tunnel.Connections = tunnel.Status, len(tunnel.Connections)
		}
	}
	out.Cloudflare = "unavailable"
	if reachable {
		out.Cloudflare = "available"
	}
	routes, err := c.Store.IngressRoutes(ctx, "")
	if err != nil {
		return IngressStatus{}, err
	}
	apps, err := c.Store.AccessApplications(ctx, "")
	if err != nil {
		return IngressStatus{}, err
	}
	bound := make(map[string]state.AccessApplication, len(apps))
	for _, a := range apps {
		bound[a.Hostname] = a
	}
	view := c.newRouteView(ctx)
	for _, r := range routes {
		row := RouteStatus{Hostname: r.Hostname, App: r.App, Role: r.Role, Target: view.service(ctx, r.App, r.Role, r.Service)}
		switch {
		case !st.DNS:
			row.DNS = "off"
		case clientErr == nil:
			row.DNS = c.recordState(ctx, cf, r)
		}
		if a, ok := bound[r.Hostname]; ok {
			row.Access, row.AccessSession = a.Policy, a.Session
		}
		out.Routes = append(out.Routes, row)
	}
	intents, err := c.Store.AccessIntents(ctx, "")
	if err != nil {
		return IngressStatus{}, err
	}
	if slices.ContainsFunc(intents, func(i state.AccessIntent) bool { return i.Policy != "" }) {
		out.AccessSession, out.GlobalSession = st.AccessSession, "unavailable"
		if reachable {
			out.GlobalSession, out.GlobalSessionShorter = c.globalSession(ctx, cf, st)
		}
	}
	return out, nil
}

// globalSession reads the account's global session and reports whether it ends before the applied application session.
// A session Cloudflare does not report is "unavailable": its default is never assumed.
func (c *Controller) globalSession(ctx context.Context, cf *cloudflare.Client, st state.IngressState) (string, bool) {
	org, err := cf.Organization(ctx, st.AccountID)
	if err != nil {
		attrs := append([]slog.Attr{slog.String("reason", "read_failed")}, accessFailureAttributes(err)...)
		logctx.From(ctx, c.Log).LogAttrs(ctx, slog.LevelWarn, "global Access session unavailable", attrs...)
		return "unavailable", false
	}
	if org.SessionDuration == "" {
		logctx.From(ctx, c.Log).WarnContext(ctx, "global Access session unavailable", "reason", "session_duration_missing")
		return "unavailable", false
	}
	global, gerr := time.ParseDuration(org.SessionDuration)
	app, aerr := time.ParseDuration(st.AccessSession)
	return org.SessionDuration, gerr == nil && aerr == nil && global < app
}

// recordState reports whether the DNS record of a route is still there: managed, or missing. It is empty when
// Cloudflare cannot be asked.
func (c *Controller) recordState(ctx context.Context, cf *cloudflare.Client, r state.IngressRoute) string {
	if r.DNSRecordID == "" {
		return "missing"
	}
	records, err := cf.DNSRecords(ctx, r.ZoneID, r.Hostname)
	if err != nil {
		return ""
	}
	for _, rec := range records {
		if rec.ID == r.DNSRecordID && cloudflare.IsManaged(rec, c.id()) {
			return "managed"
		}
	}
	return "missing"
}

// serviceReplicas returns how many replicas of a bound service are confirmed healthy on its current generation, and how
// many it should run. The observation is seen when the health of every running replica could be read.
func (c *Controller) serviceReplicas(ctx context.Context, b state.Binding, reader TaskHealthReader) (RoleStatus, observation.Observation[struct{}], error) {
	var unread observation.Observation[struct{}]
	if c.engine() == nil {
		return RoleStatus{}, unread, errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name.
	}
	live, err := c.engine().InspectService(ctx, b.Name)
	if err != nil || live.ID != b.ServiceID {
		return RoleStatus{}, unread, errors.New("bound service unavailable")
	}
	var spec struct {
		TaskTemplate struct {
			ContainerSpec struct{ Labels map[string]string }
		}
	}
	global := isGlobalSpec(live.Spec)
	desired, err := snapshotDesiredTasks(live)
	if json.Unmarshal(live.Spec, &spec) != nil || err != nil {
		return RoleStatus{}, unread, errors.New("invalid bound service")
	}
	generation := spec.TaskTemplate.ContainerSpec.Labels["kedgr.operation"]
	tasks, err := c.engine().ServiceTasks(ctx, live.ID)
	if err != nil {
		return RoleStatus{}, unread, errors.New("task inspection failed")
	}
	match := taskMatch{serviceID: live.ID, generation: generation}
	health := &connectorHealth{TaskHealthReader: reader, coverage: observation.Seen(struct{}{})}
	running, _ := collectReadyTasks(ctx, health, tasks, match, global, 0, time.Now(), nil)
	if err := ctx.Err(); err != nil {
		return RoleStatus{}, unread, err
	}
	return RoleStatus{Role: b.Role, Service: b.Name, Running: running, Desired: desired}, health.coverage, nil
}

// connectorHealth reads the health of one connector service's tasks and keeps whether every read succeeded: a replica
// whose health could not be read is not counted, and that alone does not say it is down.
type connectorHealth struct {
	TaskHealthReader
	coverage observation.Observation[struct{}]
}

func (h *connectorHealth) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	health, err := h.TaskHealthReader.TaskHealth(ctx, t)
	if err != nil {
		h.coverage = observation.Unknown[struct{}]("connector health unavailable")
	}
	return health, err
}

// TunnelHealth reports whether managed ingress is configured and, if it is, the tunnel's status as Cloudflare reports
// it. The status is "unavailable" when Cloudflare cannot be asked.
func (c *Controller) TunnelHealth(ctx context.Context) (bool, string) {
	if c.Store == nil {
		return false, ""
	}
	st, err := c.Store.Ingress(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ""
	}
	if err != nil {
		return true, "unavailable"
	}
	cf, err := c.cloudflareClient(ctx, st.APITokenSecret)
	if err != nil {
		return true, "unavailable"
	}
	tunnel, err := cf.GetTunnel(ctx, st.AccountID, st.TunnelID)
	if err != nil || tunnel.Status == "" {
		return true, "unavailable"
	}
	return true, tunnel.Status
}
