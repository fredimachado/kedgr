package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// ingressWork is everything one ingress pass would do: the public plan, the tunnel configuration it would write before
// Access guards are resolved, the DNS steps and the Access work. Planning builds it without writing; apply writes it.
type ingressWork struct {
	Plan   IngressPlan
	Config cloudflare.TunnelConfig
	DNS    []dnsStep
	Access accessWork
}

// accessAction is what a pass does to one Access policy or application.
type accessAction uint8

const (
	accessKeep accessAction = iota
	accessCreate
	accessAdopt
	accessUpdate
	accessTakeOver
	accessDelete
	accessRelease
)

// accessPolicyStep is the work for one reusable policy, named by its manifest key.
type accessPolicyStep struct {
	Name     string
	Action   accessAction
	Previous *state.AccessPolicy
	Live     *cloudflare.AccessPolicy
	Desired  cloudflare.AccessPolicySpec
	// Attached are the IDs of the live applications using the policy an update changes, sorted: whom the update reaches.
	Attached []string
}

// accessAppStep is the work for the Access application of one hostname: a protected one, a public one that loses its
// protection, or a dropped one that the pass stops publishing.
type accessAppStep struct {
	Want     RouteWant
	Action   accessAction
	Previous *state.AccessApplication
	Live     *cloudflare.AccessApp
	Policy   string
	Session  string
	// Dropped marks a hostname the pass no longer publishes. Its rule is not guarded or unguarded here: an owned rule
	// goes, and a released one keeps its guard, so it fails closed.
	Dropped bool
}

// accessRevocation is an application whose users must log in again. Policy names the narrowed policy whose update
// triggers it; it is empty for an application rebound to a policy without one of its members, revoked after its rebind.
type accessRevocation struct {
	AppID, Hostname, Policy string
}

// accessWork is the Access part of an ingress pass, across every hostname it covers.
type accessWork struct {
	TeamName       string
	ProviderID     string
	CreateProvider bool
	Policies       []accessPolicyStep
	Apps           []accessAppStep
	Revoke         []accessRevocation
	// Retry are the applications an earlier run still owed a revocation and no write of this pass revokes. Gone are the owed
	// ones that are no longer in the account.
	Retry []accessRevocation
	Gone  []state.AccessRevocation
	// Guards are the guards Kedgr remembers having put on this tunnel's rules, by hostname. PublicGuards are the public
	// hostnames without an application step whose rule still has theirs, which the pass removes; plan sets them once it has
	// read the rules.
	Guards       map[string]state.AccessGuard
	PublicGuards []string
	// Forget are the intents of the hostnames the pass drops. They go last, so a cleanup cut short is found again.
	Forget []state.AccessIntent
}

// revokedBy returns the revocations one write of the work triggers: those of the update of policy, or those of the rebind
// of application appID when policy is empty.
func (w accessWork) revokedBy(policy, appID string) []accessRevocation {
	var out []accessRevocation
	for _, r := range w.Revoke {
		if r.Policy == policy && (policy != "" || r.AppID == appID) {
			out = append(out, r)
		}
	}
	return out
}

// app returns the application step of hostname, if the work has one.
func (w accessWork) app(hostname string) (accessAppStep, bool) {
	for _, a := range w.Apps {
		if a.Want.Hostname == hostname {
			return a, true
		}
	}
	return accessAppStep{}, false
}

// guardWrite reports whether publishing want needs a write to the Access guard of its existing rule. A protected want
// needs one unless the rule already requires exactly the audience of the application this work keeps for it; an
// application it creates has no audience yet. A public want needs one only to remove a guard that is Kedgr's. Any other
// guard on a public rule is left alone.
func (w accessWork) guardWrite(want RouteWant, rule cloudflare.Rule) bool {
	current, err := rule.AccessGuard()
	step, ok := w.app(want.Hostname)
	if want.Access == "" {
		return err == nil && w.ownGuard(want.Hostname, current, step)
	}
	if err != nil || current == nil || !ok || step.Live == nil || step.Action == accessCreate {
		return true
	}
	return !current.Required || current.TeamName != w.TeamName || !slices.Equal(current.AudTag, []string{step.Live.AUD})
}

// guardOnly reports whether the change of want's rule only writes its Access guard: before the pass, the hostname had one
// rule, without a path, that already routed to want's service. Such a change keeps the rule's recorded ownership, so a rule
// Kedgr adopted does not become Kedgr's to delete because protection was attached to it.
func guardOnly(base cloudflare.TunnelConfig, want RouteWant) bool {
	existing := rulesFor(base.Ingress, want.Hostname)
	return len(existing) == 1 && existing[0].Path == "" && existing[0].Service == want.Service
}

// accessConflicts are the reasons an Access plan cannot be published. plan adds them to the plan's conflicts, so they
// stop the run and show in previews like route conflicts.
type accessConflicts []string

func (c accessConflicts) Error() string { return "cloudflare Access conflicts" }

// accessPlanner holds what one read-only Access planning pass has read.
type accessPlanner struct {
	s       *ingressSync
	id      scope.ID
	inv     cloudflare.AccessInventory
	replace bool
	session string
	// policyRows and appRows are the environment's recorded objects in the sync's account, by policy name and hostname.
	policyRows map[string]state.AccessPolicy
	appRows    map[string]state.AccessApplication
	work       accessWork
	conflicts  accessConflicts
	// settings is the Access block of the environment's current settings. A rollback reads it only for a policy that
	// is absent, or for the session when none is stored.
	settings     *manifest.CloudflareAccess
	settingsRead bool
}

// accessRecords is the environment's recorded Access state, read once per planning pass.
type accessRecords struct {
	apps        []state.AccessApplication
	policies    []state.AccessPolicy
	intents     []state.AccessIntent
	revocations []state.AccessRevocation
	guards      map[string]state.AccessGuard // of the sync's account and tunnel, by hostname
}

func (s *ingressSync) accessRecords(ctx context.Context) (accessRecords, error) {
	var r accessRecords
	var err error
	if r.apps, err = s.c.Store.AccessApplications(ctx, ""); err != nil {
		return r, err
	}
	if r.policies, err = s.c.Store.AccessPolicies(ctx); err != nil {
		return r, err
	}
	if r.intents, err = s.c.Store.AccessIntents(ctx, ""); err != nil {
		return r, err
	}
	if r.revocations, err = s.c.Store.AccessRevocations(ctx); err != nil {
		return r, err
	}
	guards, err := s.c.Store.AccessGuards(ctx, s.st.AccountID, s.st.TunnelID)
	r.guards = map[string]state.AccessGuard{}
	for _, g := range guards {
		r.guards[g.Hostname] = g
	}
	return r, err
}

// accessMoved is the conflict of a pass whose account or tunnel is not the stored ingress's while the environment still
// records Access objects, protection or owed revocations there. Those objects would be left behind, and their guards with
// the old tunnel.
func (s *ingressSync) accessMoved(ctx context.Context, r accessRecords) (string, error) {
	protected := slices.ContainsFunc(r.intents, func(i state.AccessIntent) bool { return i.Policy != "" })
	if len(r.apps) == 0 && len(r.policies) == 0 && len(r.revocations) == 0 && !protected {
		return "", nil
	}
	st, err := s.c.Store.Ingress(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if st.AccountID != s.st.AccountID || st.TunnelName != s.st.TunnelName {
		return "Cloudflare Access protection is managed in the current account and tunnel; remove it before changing them", nil
	}
	return "", nil
}

// planAccess reads the Access inventory when the pass needs it and decides the Access work for wants. It writes nothing.
// A pass that needs no Access returns work that at most forgets the intents of dropped hostnames. Reasons the work cannot
// be published come back as accessConflicts, with the work planned so far.
//
// A hostname is dropped when it is not wanted and removable lets the pass remove its route. Everything else the
// environment records stays: a policy is cleaned up only when no want, no retained application and no retained
// protected intent names it. The inventory is read from the sync's account, the stored one in removals, and afresh in
// every pass; a pass with no protected want, nothing to clean up and no revocation owed makes no Access request. A
// remembered guard is no reason for one, because the tunnel's rules show whether it is still there.
//
// The removal of one app publishes nothing, so it leaves the revocations owed to other applications recorded: Cloudflare
// refusing one of them must not keep an app, or an environment being destroyed app by app, from being removed.
func (s *ingressSync) planAccess(ctx context.Context, wants []RouteWant, removable func(state.IngressRoute) bool, replace bool) (accessWork, error) {
	records, err := s.accessRecords(ctx)
	if err != nil {
		return accessWork{}, err
	}
	if msg, err := s.accessMoved(ctx, records); err != nil || msg != "" {
		if err != nil {
			return accessWork{}, err
		}
		return accessWork{}, accessConflicts{msg}
	}
	wanted := map[string]bool{}
	refs := map[string]bool{}
	for _, w := range wants {
		wanted[w.Hostname] = true
		if w.Access != "" {
			refs[w.Access] = true
		}
	}
	dropped := func(host, app, role string) bool {
		return !wanted[host] && removable(state.IngressRoute{Hostname: host, App: app, Role: role})
	}
	need := len(refs) > 0
	var forget []state.AccessIntent
	for _, i := range records.intents {
		switch {
		case wanted[i.Hostname]:
		case dropped(i.Hostname, i.App, i.Role):
			forget = append(forget, i)
			need = need || i.Policy != ""
		case i.Policy != "":
			refs[i.Policy] = true
		}
	}
	for _, row := range records.apps {
		switch {
		case row.AccountID != s.st.AccountID:
		case wanted[row.Hostname] || dropped(row.Hostname, row.App, row.Role):
			// A wanted hostname's application is kept, rebound or, once the hostname is public, ended.
			need = true
		default:
			refs[row.Policy] = true
		}
	}
	owed := records.revocations
	if s.removesApp {
		owed = nil
	}
	need = need || len(owed) > 0 || slices.ContainsFunc(records.policies, func(row state.AccessPolicy) bool { return row.AccountID == s.st.AccountID && !refs[row.Name] })
	if !need {
		return accessWork{Forget: forget, Guards: records.guards}, nil
	}
	if s.managed.managed && !s.managed.access {
		return accessWork{}, errManagedAccessAppsPermission
	}
	p := &accessPlanner{s: s, id: s.c.id(), replace: replace, session: accessSession(s.access),
		policyRows: map[string]state.AccessPolicy{}, appRows: map[string]state.AccessApplication{}}
	p.work.Forget, p.work.Guards = forget, records.guards
	subject := cloudflare.AccessSubject{Owner: p.id, Hostnames: sortedKeys(wanted)}
	for _, row := range records.policies {
		if row.AccountID == s.st.AccountID {
			p.policyRows[row.Name] = row
			subject.PolicyIDs = append(subject.PolicyIDs, row.PolicyID)
		}
	}
	for _, row := range records.apps {
		if row.AccountID == s.st.AccountID {
			p.appRows[row.Hostname] = row
			subject.AppIDs = append(subject.AppIDs, row.AppID)
			subject.Hostnames = append(subject.Hostnames, row.Hostname)
		}
	}
	for _, r := range owed {
		subject.AppIDs = append(subject.AppIDs, r.AppID)
	}
	if p.inv, err = s.cf.AccessInventory(ctx, s.st.AccountID, subject); err != nil {
		return accessWork{}, s.accessReadError(err)
	}
	if s.rollback {
		// The session is environment-wide, so a rollback keeps the applied one rather than its release's (D7).
		if p.session = s.st.AccessSession; p.session == "" {
			current, err := p.current(ctx)
			if err != nil {
				return accessWork{}, err
			}
			p.session = accessSession(current)
		}
	}
	if p.work.TeamName, err = p.inv.Organization.TeamName(); err != nil {
		return accessWork{}, errAccessUnavailable
	}
	byPolicy := map[string][]RouteWant{}
	for _, w := range sortedWants(wants) {
		if w.Access == "" {
			p.unprotect(w)
			continue
		}
		byPolicy[w.Access] = append(byPolicy[w.Access], w)
	}
	if len(byPolicy) > 0 {
		p.provider()
	}
	for _, key := range sortedKeys(byPolicy) {
		step, ok, err := p.policy(ctx, key, byPolicy[key])
		if err != nil {
			return accessWork{}, err
		}
		if !ok {
			continue
		}
		p.work.Policies = append(p.work.Policies, step)
		for _, w := range byPolicy[key] {
			p.app(w, step)
		}
	}
	for _, host := range sortedKeys(p.appRows) {
		if row := p.appRows[host]; dropped(host, row.App, row.Role) {
			p.drop(row)
		}
	}
	p.cleanup(refs)
	sort.SliceStable(p.work.Apps, func(i, j int) bool { return p.work.Apps[i].Want.Hostname < p.work.Apps[j].Want.Hostname })
	p.conflicts = append(p.conflicts, p.work.sharedApplications()...)
	p.attachments()
	p.revocations(owed)
	if len(p.conflicts) > 0 {
		return p.work, p.conflicts
	}
	return p.work, nil
}

func (p *accessPlanner) conflict(msg string) { p.conflicts = append(p.conflicts, msg) }

// provider selects the account's one-time PIN login method, or plans its creation when there is none.
func (p *accessPlanner) provider() {
	var otp []string
	for _, idp := range p.inv.Providers {
		if idp.Type == "onetimepin" {
			otp = append(otp, idp.ID)
		}
	}
	switch len(otp) {
	case 0:
		p.work.CreateProvider = true
	case 1:
		p.work.ProviderID = otp[0]
	default:
		p.conflict("Cloudflare Access has more than one one-time PIN login method")
	}
}

func (p *accessPlanner) livePolicy(id string) *cloudflare.AccessPolicy {
	for i := range p.inv.Policies {
		if p.inv.Policies[i].ID == id {
			return &p.inv.Policies[i]
		}
	}
	return nil
}

func (p *accessPlanner) liveApp(id string) *cloudflare.AccessApp {
	for i := range p.inv.Apps {
		if p.inv.Apps[i].ID == id {
			return &p.inv.Apps[i]
		}
	}
	return nil
}

// unmarked reports whether name carries no Kedgr mark of any environment.
func unmarked(name string) bool {
	_, ok := cloudflare.AccessManagedBy(name)
	return !ok
}

// policy decides the reusable policy of key, used by wants. It reports false after recording a conflict. An owned
// policy is the recorded one, or one carrying exactly this environment's mark; it is reconciled to the declaration,
// except by a rollback, which binds to it as it is. A recorded adopted policy is never changed. Without either, a policy
// that an exactly matching unmarked application of these hostnames uses is adopted, and otherwise one is created.
func (p *accessPlanner) policy(ctx context.Context, key string, wants []RouteWant) (accessPolicyStep, bool, error) {
	step := accessPolicyStep{Name: key}
	mark := cloudflare.AccessName(p.id, "policy", key)
	row, recorded := p.policyRows[key]
	if recorded {
		step.Previous = &row
	}
	var live *cloudflare.AccessPolicy
	owned := true
	if recorded {
		live = p.livePolicy(row.PolicyID)
		owned = row.Created
	}
	if live != nil && owned && live.Name != mark {
		if other, ok := cloudflare.AccessManagedBy(live.Name); ok && other != p.id {
			p.conflict("access policy " + key + " is managed by another hosted environment")
		} else {
			p.conflict("access policy " + key + " no longer carries Kedgr's name")
		}
		return step, false, nil
	}
	if live == nil {
		owned = true
		var marked []*cloudflare.AccessPolicy
		for i := range p.inv.Policies {
			if p.inv.Policies[i].Name == mark {
				marked = append(marked, &p.inv.Policies[i])
			}
		}
		if len(marked) > 1 {
			p.conflict("more than one Access policy carries Kedgr's name for " + key)
			return step, false, nil
		}
		if len(marked) == 1 {
			live = marked[0]
		}
	}
	if live != nil && p.s.rollback {
		// A rollback never updates an existing policy: an ingress apply may have changed its members since the release.
		step.Action, step.Live, step.Desired = accessKeep, live, live.AccessPolicySpec
		return step, true, nil
	}
	def, ok, err := p.definition(ctx, key)
	if err != nil || !ok {
		return step, false, err
	}
	desired := cloudflare.AccessPolicySpec{Name: mark, Decision: "allow", Include: accessIncludes(def)}
	switch {
	case live == nil:
		if adopted := p.adoptablePolicy(wants, desired); adopted != nil {
			step.Action, step.Live, step.Desired = accessAdopt, adopted, adopted.AccessPolicySpec
			return step, true, nil
		}
		step.Action, step.Desired = accessCreate, desired
		return step, true, nil
	case !owned:
		if !sameAccessMembers(live.Include, desired.Include) {
			p.conflict("access policy " + key + " was adopted; Kedgr does not change its members")
			return step, false, nil
		}
		if live.Decision != "allow" || len(live.Unsupported) > 0 {
			// Keeping an adopted policy takes the exactness of adopting it: the hostname must not publish behind a policy that
			// now bypasses login or adds rules Kedgr does not model.
			p.conflict("access policy " + key + " was adopted and has changed; Kedgr does not change it")
			return step, false, nil
		}
		step.Action, step.Live, step.Desired = accessKeep, live, live.AccessPolicySpec
		return step, true, nil
	}
	step.Live, step.Desired = live, desired
	if live.Decision == "allow" && len(live.Unsupported) == 0 && sameAccessMembers(live.Include, desired.Include) {
		step.Action = accessKeep
		return step, true, nil
	}
	if !p.onlyOwnUsers(live.ID) {
		p.conflict("access policy " + key + " is shared with an application Kedgr does not manage")
		return step, false, nil
	}
	step.Action = accessUpdate
	return step, true, nil
}

// definition is the declared policy of key. A rollback reads it from the environment's current settings, because its
// own manifest may be older than an ingress apply; it gets there only for a policy that is absent.
func (p *accessPlanner) definition(ctx context.Context, key string) (manifest.AccessPolicy, bool, error) {
	block := p.s.access
	where := "ingress.cloudflare.access"
	if p.s.rollback {
		where = "the environment's settings"
		var err error
		if block, err = p.current(ctx); err != nil {
			return manifest.AccessPolicy{}, false, err
		}
	}
	if block != nil {
		if def, ok := block.Policies[key]; ok && len(def.Emails)+len(def.EmailDomains) > 0 {
			return def, true, nil
		}
	}
	p.conflict("access policy " + key + " is not defined in " + where)
	return manifest.AccessPolicy{}, false, nil
}

// current is the Access block of the environment's current settings, read once per pass. It is nil when the settings
// hold none or cannot be decoded.
func (p *accessPlanner) current(ctx context.Context) (*manifest.CloudflareAccess, error) {
	if !p.settingsRead {
		p.settingsRead = true
		st, ok, err := p.s.c.Store.Settings(ctx)
		if err != nil {
			return nil, err
		}
		if ok {
			if m, err := manifest.DecodeSettings(st.Manifest); err == nil && m.Ingress != nil && m.Ingress.Cloudflare != nil {
				p.settings = m.Ingress.Cloudflare.Access
			}
		}
	}
	return p.settings, nil
}

// accessSession is the application session a declared Access block asks for, the default when it names none.
func accessSession(a *manifest.CloudflareAccess) string {
	if a != nil && a.Session != nil {
		return *a.Session
	}
	return manifest.DefaultAccessSession
}

// accessIncludes is the include list of a declared policy: its emails, then its domains, in declaration order.
func accessIncludes(def manifest.AccessPolicy) []cloudflare.AccessRule {
	out := make([]cloudflare.AccessRule, 0, len(def.Emails)+len(def.EmailDomains))
	for _, e := range def.Emails {
		out = append(out, cloudflare.AccessRule{Email: &cloudflare.AccessEmail{Email: e}})
	}
	for _, d := range def.EmailDomains {
		out = append(out, cloudflare.AccessRule{EmailDomain: &cloudflare.AccessDomain{Domain: d}})
	}
	return out
}

// adoptablePolicy is the unmarked reusable policy, with exactly the desired members, that an exactly matching unmarked
// application of one of wants uses. Identical members alone do not make a policy a candidate.
func (p *accessPlanner) adoptablePolicy(wants []RouteWant, desired cloudflare.AccessPolicySpec) *cloudflare.AccessPolicy {
	for _, w := range wants {
		if _, recorded := p.appRows[w.Hostname]; recorded {
			continue
		}
		claims := p.claims(w.Hostname)
		if len(claims) != 1 || !unmarked(claims[0].Name) || len(claims[0].Policies) != 1 || !p.appSettingsMatch(claims[0], w.Hostname) {
			continue
		}
		live := p.livePolicy(claims[0].Policies[0].ID)
		if live != nil && unmarked(live.Name) && live.Decision == "allow" && len(live.Unsupported) == 0 && sameAccessMembers(live.Include, desired.Include) {
			return live
		}
	}
	return nil
}

// onlyOwnUsers reports whether every live application using policy id is one this environment recorded or marked, so
// changing the policy changes no one else's authorization.
func (p *accessPlanner) onlyOwnUsers(id string) bool {
	recorded := map[string]state.AccessApplication{}
	for _, row := range p.appRows {
		recorded[row.AppID] = row
	}
	for _, a := range p.inv.Users {
		if !a.UsesPolicy(id) {
			continue
		}
		if row, ok := recorded[a.ID]; ok {
			if !p.stillOurs(row, a) {
				return false
			}
			continue
		}
		if other, ok := cloudflare.AccessManagedBy(a.Name); !ok || other != p.id {
			return false
		}
	}
	return true
}

// stillOurs reports whether live is still the application row records: the recorded ID, carrying exactly this
// environment's mark for the hostname when Kedgr created or took it over, and no Kedgr mark or that exact mark when Kedgr
// adopted it. Another environment may have marked it since (D1); then it is never trusted by its recorded ID.
func (p *accessPlanner) stillOurs(row state.AccessApplication, live cloudflare.AccessAppUse) bool {
	if live.ID != row.AppID {
		return false
	}
	if row.Created {
		return live.Name == cloudflare.AccessName(p.id, "app", row.Hostname)
	}
	// An adopted application that carries this environment's exact mark was taken over by a run cut short before it was
	// recorded as created.
	return unmarked(live.Name) || live.Name == cloudflare.AccessName(p.id, "app", row.Hostname)
}

// notOurs is the conflict of a recorded application that is no longer this environment's.
func (p *accessPlanner) notOurs(row state.AccessApplication, live cloudflare.AccessApp) string {
	subject := "Access application for " + row.Hostname
	if other, ok := cloudflare.AccessManagedBy(live.Name); ok && other != p.id {
		return subject + " is managed by another hosted environment"
	}
	if row.Created {
		return subject + " no longer carries Kedgr's name"
	}
	return subject + " was adopted and now carries a Kedgr name"
}

// claims returns the live applications that claim hostname, which must be one of the subject's.
func (p *accessPlanner) claims(hostname string) []cloudflare.AccessApp {
	var out []cloudflare.AccessApp
	for _, a := range p.inv.Apps {
		if a.Use().Claims(hostname) {
			out = append(out, a)
		}
	}
	return out
}

// appSettingsMatch reports whether a has the settings Kedgr declares for hostname, apart from its name and policy:
// self-hosted on exactly that hostname, one-time PIN only with automatic redirect, and the declared session.
func (p *accessPlanner) appSettingsMatch(a cloudflare.AccessApp, hostname string) bool {
	if len(a.Unsupported) > 0 || p.work.ProviderID == "" || a.Type != "self_hosted" || !a.AutoRedirectToIdentity || a.AllowAuthenticateViaWarp {
		return false
	}
	if len(a.Destinations) != 1 || a.Destinations[0].Type != "public" || a.Destinations[0].URI != hostname || len(a.Destinations[0].Overrides) > 0 {
		return false
	}
	if (a.Domain != "" && a.Domain != hostname) || slices.ContainsFunc(a.SelfHostedDomains, func(d string) bool { return d != hostname }) {
		return false
	}
	have, err := time.ParseDuration(a.SessionDuration)
	want, werr := time.ParseDuration(p.session)
	return err == nil && werr == nil && have == want && slices.Equal(a.AllowedIDPs, []string{p.work.ProviderID})
}

// appMatches reports whether a has every declared setting for hostname and uses exactly the policy policyID.
func (p *accessPlanner) appMatches(a cloudflare.AccessApp, hostname, policyID string) bool {
	return policyID != "" && len(a.Policies) == 1 && a.Policies[0].ID == policyID && p.appSettingsMatch(a, hostname)
}

// app decides the application of a protected want under the policy step. A recorded or exactly named application is
// Kedgr's and reconciled to the declaration. A recorded adopted one stays adopted while it matches. Otherwise the one
// unmarked application that claims the hostname is adopted when it matches, taken over in place on an admin's
// replacement, and a conflict otherwise. Another environment's mark is always a conflict.
func (p *accessPlanner) app(w RouteWant, policy accessPolicyStep) {
	host := w.Hostname
	step := accessAppStep{Want: w, Policy: policy.Name, Session: p.session}
	mark := cloudflare.AccessName(p.id, "app", host)
	policyID := ""
	if policy.Live != nil {
		policyID = policy.Live.ID
	}
	differs := func() {
		if p.replace && !onlyProtects(*step.Live, host) {
			// A takeover rewrites the destinations to this hostname alone, so it would unprotect the others.
			p.conflict("Access application for " + host + " also protects other destinations")
			return
		}
		if p.replace {
			step.Action = accessTakeOver
			p.work.Apps = append(p.work.Apps, step)
			return
		}
		p.conflict("Access application for " + host + " is used by another configuration")
	}
	owned := func() {
		step.Action = accessUpdate
		if step.Live.Name == mark && p.appMatches(*step.Live, host, policyID) {
			step.Action = accessKeep
		}
		p.work.Apps = append(p.work.Apps, step)
	}
	if row, ok := p.appRows[host]; ok {
		step.Previous = &row
		if step.Live = p.liveApp(row.AppID); step.Live != nil {
			switch {
			case !p.stillOurs(row, step.Live.Use()):
				p.conflict(p.notOurs(row, *step.Live))
			case row.Created || step.Live.Name == mark:
				owned()
			case p.appMatches(*step.Live, host, policyID):
				step.Action = accessKeep
				p.work.Apps = append(p.work.Apps, step)
			default:
				differs()
			}
			return
		}
	}
	claims := p.claims(host)
	switch len(claims) {
	case 0:
		step.Action = accessCreate
		p.work.Apps = append(p.work.Apps, step)
		return
	case 1:
	default:
		p.conflict("more than one Access application claims " + host)
		return
	}
	step.Live = &claims[0]
	other, marked := cloudflare.AccessManagedBy(step.Live.Name)
	switch {
	case step.Live.Name == mark:
		owned()
	case marked && other != p.id:
		p.conflict("Access application for " + host + " is managed by another hosted environment")
	case marked:
		p.conflict("Access application for " + host + " belongs to another hostname")
	case p.appMatches(*step.Live, host, policyID):
		step.Action = accessAdopt
		p.work.Apps = append(p.work.Apps, step)
	default:
		differs()
	}
}

// unprotect plans the end of protection for a public want whose hostname has a recorded application: its guard comes
// off the rule, and then the application is deleted or released.
func (p *accessPlanner) unprotect(w RouteWant) {
	if row, ok := p.appRows[w.Hostname]; ok {
		p.work.Apps = append(p.work.Apps, p.removal(w, row))
	}
}

// drop plans the end of the recorded application of a hostname the pass stops publishing, after its rule and record.
func (p *accessPlanner) drop(row state.AccessApplication) {
	step := p.removal(RouteWant{Hostname: row.Hostname, App: row.App, Role: row.Role}, row)
	step.Dropped = true
	p.work.Apps = append(p.work.Apps, step)
}

// removal is the end of row's application: Kedgr deletes the one it created or took over while the live application at
// the recorded ID still carries this environment's exact mark for the hostname. Any other is released untouched: one
// Kedgr adopted, one that lost the mark or carries another's, and one the complete inventory no longer has.
func (p *accessPlanner) removal(w RouteWant, row state.AccessApplication) accessAppStep {
	step := accessAppStep{Want: w, Action: accessRelease, Previous: &row, Live: p.liveApp(row.AppID), Policy: row.Policy, Session: row.Session}
	if step.Live != nil && row.Created && p.stillOurs(row, step.Live.Use()) {
		step.Action = accessDelete
	}
	return step
}

// cleanup plans the end of every recorded policy that refs, the policies of the wants and of the retained bindings, does
// not name. Kedgr deletes one it created that still carries its exact mark and that no live application uses once the
// pass's deletions and rebinds are done. Any other is released untouched: an adopted one, one that lost the mark, one
// another application still uses, and one the complete inventory no longer has. The one-time PIN login method is never
// part of it.
func (p *accessPlanner) cleanup(refs map[string]bool) {
	leaving := map[string]bool{}
	for _, a := range p.work.Apps {
		if a.Live != nil && (a.Action == accessDelete || a.Action == accessUpdate || a.Action == accessTakeOver) {
			// An update or takeover binds the application to its one declared policy, which refs names.
			leaving[a.Live.ID] = true
		}
	}
	for _, name := range sortedKeys(p.policyRows) {
		if refs[name] {
			continue
		}
		row := p.policyRows[name]
		step := accessPolicyStep{Name: name, Action: accessRelease, Previous: &row, Live: p.livePolicy(row.PolicyID)}
		if step.Live != nil && row.Created && step.Live.Name == cloudflare.AccessName(p.id, "policy", name) {
			for _, a := range p.inv.Users {
				if a.UsesPolicy(step.Live.ID) && !leaving[a.ID] {
					step.Attached = append(step.Attached, a.ID)
				}
			}
			slices.Sort(step.Attached)
			if len(step.Attached) == 0 {
				step.Action = accessDelete
			}
		}
		p.work.Policies = append(p.work.Policies, step)
	}
}

// attachments records, for each policy the work updates, the live applications that use it: a widening grants access to
// each of them, so a held approval must refuse a plan whose policy gained an application.
func (p *accessPlanner) attachments() {
	for i := range p.work.Policies {
		step := &p.work.Policies[i]
		if step.Action != accessUpdate || step.Live == nil {
			continue
		}
		for _, a := range p.inv.Users {
			if a.UsesPolicy(step.Live.ID) {
				step.Attached = append(step.Attached, a.ID)
			}
		}
		slices.Sort(step.Attached)
	}
}

// revocations lists the applications whose users must log in again: every live application using a policy whose update
// removes a member, and every existing application rebound to a policy without one of its old members. An application in
// owed that none of those writes revokes is retried, unless the pass deletes it, which ends its tokens too, or the
// complete inventory no longer has it.
func (p *accessPlanner) revocations(owed []state.AccessRevocation) {
	hostOf := func(a cloudflare.AccessAppUse) string {
		for _, row := range p.appRows {
			if row.AppID == a.ID {
				return row.Hostname
			}
		}
		for _, d := range a.Destinations {
			host, _, _ := strings.Cut(d.URI, "/")
			return host
		}
		return a.Domain
	}
	seen := map[string]bool{}
	// An application both narrowed and rebound is revoked once, right after the narrowing.
	add := func(id, host, policy string) {
		if !seen[id] {
			seen[id] = true
			p.work.Revoke = append(p.work.Revoke, accessRevocation{AppID: id, Hostname: host, Policy: policy})
		}
	}
	for _, step := range p.work.Policies {
		if step.Action != accessUpdate || !removedAccessMembers(step.Live.Include, step.Desired.Include) {
			continue
		}
		for _, a := range p.inv.Users {
			if a.UsesPolicy(step.Live.ID) {
				add(a.ID, hostOf(a), step.Name)
			}
		}
	}
	for _, app := range p.work.Apps {
		if app.Live == nil || (app.Action != accessUpdate && app.Action != accessTakeOver) {
			continue
		}
		var next accessPolicyStep
		for _, step := range p.work.Policies {
			if step.Name == app.Policy {
				next = step
			}
		}
		if next.Live != nil && len(app.Live.Policies) == 1 && app.Live.Policies[0].ID == next.Live.ID {
			continue // the same policy: its own update decides
		}
		var before []cloudflare.AccessRule
		unknown := false
		for _, link := range app.Live.Policies {
			if live := p.livePolicy(link.ID); live != nil {
				before = append(before, live.Include...)
			} else {
				unknown = true
			}
		}
		if unknown || removedAccessMembers(before, next.Desired.Include) {
			add(app.Live.ID, app.Want.Hostname, "")
		}
	}
	for _, app := range p.work.Apps {
		if app.Action == accessDelete {
			seen[app.Live.ID] = true
		}
	}
	for _, r := range owed {
		if seen[r.AppID] {
			continue
		}
		i := slices.IndexFunc(p.inv.Users, func(a cloudflare.AccessAppUse) bool { return a.ID == r.AppID })
		if i < 0 {
			p.work.Gone = append(p.work.Gone, r)
			continue
		}
		p.work.Retry = append(p.work.Retry, accessRevocation{AppID: r.AppID, Hostname: hostOf(p.inv.Users[i])})
	}
	for _, list := range [][]accessRevocation{p.work.Revoke, p.work.Retry} {
		sort.SliceStable(list, func(i, j int) bool {
			a, b := list[i], list[j]
			return a.Hostname < b.Hostname || a.Hostname == b.Hostname && a.AppID < b.AppID
		})
	}
}

// accessTransition says how the protection of host changes from the policy before to the policy after, where an empty
// policy is public. It is empty when the protection stays the same. Release comparisons and live previews share it, so
// both say "<host> becomes public" for the same change.
func accessTransition(host, before, after string) string {
	switch {
	case before == after:
		return ""
	case after == "":
		return host + " becomes public"
	case before == "":
		return host + " becomes protected by access policy " + after
	}
	return host + " changes from access policy " + before + " to " + after
}

// decision is the protection decision a preview shows for the wanted hostname host, empty when the work has no Access step
// for it. It compares the policy Kedgr recorded for the hostname's application with the want, so it follows what an
// earlier ingress apply put in place rather than an earlier release's declaration. A takeover and a release say what
// happens to the existing application.
func (w accessWork) decision(host string) string {
	step, ok := w.app(host)
	if !ok {
		return ""
	}
	before := ""
	if step.Previous != nil {
		before = step.Previous.Policy
	}
	adopted := step.Previous != nil && !step.Previous.Created
	if step.Dropped {
		switch {
		case step.Action == accessDelete:
			return host + ": Kedgr stops publishing it, then deletes its Access application"
		case step.Live == nil && adopted:
			return host + ": its adopted Access application is no longer in Cloudflare; Kedgr forgets it"
		case step.Live == nil:
			return host + ": its Access application is no longer in Cloudflare; Kedgr forgets it"
		}
		return host + ": Kedgr releases the existing Access application; it stays in Cloudflare and still controls access"
	}
	if step.Want.Access == "" {
		if step.Action == accessRelease && (step.Live == nil || !protectsHost(*step.Live, host)) {
			// The complete inventory lacks the application, or it no longer covers the hostname: nothing guards the
			// hostname once its rule is public.
			what := "its Access application"
			if adopted {
				what = "its adopted Access application"
			}
			if step.Live == nil {
				return host + " becomes public; " + what + " is no longer in Cloudflare"
			}
			return host + " becomes public; " + what + " no longer covers it"
		}
		if step.Action == accessRelease {
			return host + ": Kedgr releases the existing Access application; it stays in Cloudflare and still controls access, and deleting it there would make " + host + " public"
		}
		return accessTransition(host, before, "") + "; Kedgr removes the route's Access guard, then deletes its Access application"
	}
	protection := accessTransition(host, before, step.Want.Access)
	if protection == "" {
		protection = host + " stays protected by access policy " + step.Want.Access
	}
	protection += " (session " + step.Session + ")"
	switch step.Action {
	case accessCreate:
		return protection + "; Kedgr creates its Access application"
	case accessUpdate:
		return protection + "; Kedgr updates its Access application"
	case accessAdopt:
		return protection + "; Kedgr adopts the matching Access application and its policy without changing them"
	case accessTakeOver:
		return host + ": Kedgr will take over the existing Access application, update it in place, mark it as Kedgr's and delete it when the hostname is removed; " + protection
	}
	return protection
}

// notes are the plan notes of the work: each policy it updates, which changes every hostname using it, and each policy it
// deletes or releases, then each hostname whose users log in again, once, in hostname order, those of this pass's writes
// before those an earlier run still owed. Member values stay out of them.
func (w accessWork) notes() []string {
	var out []string
	for _, p := range w.Policies {
		switch {
		case p.Action == accessUpdate:
			out = append(out, "access policy "+p.Name+" changes for every hostname that uses it")
		case p.Action == accessDelete:
			out = append(out, "access policy "+p.Name+": Kedgr deletes it after its last application")
		case p.Action != accessRelease:
		case p.Live == nil:
			out = append(out, "access policy "+p.Name+" is no longer in Cloudflare; Kedgr forgets it")
		case !p.Previous.Created:
			out = append(out, "access policy "+p.Name+": Kedgr releases the adopted policy; it stays in Cloudflare")
		case len(p.Attached) > 0:
			out = append(out, "access policy "+p.Name+" stays in Cloudflare: an Access application Kedgr does not delete still uses it")
		default:
			out = append(out, "access policy "+p.Name+" no longer carries Kedgr's name; Kedgr releases it and leaves it in Cloudflare")
		}
	}
	seen := map[string]bool{}
	for _, r := range w.Revoke {
		if !seen[r.Hostname] {
			seen[r.Hostname] = true
			out = append(out, r.Hostname+": users will log in again after the access policy changes")
		}
	}
	for _, r := range w.Retry {
		if !seen[r.Hostname] {
			seen[r.Hostname] = true
			out = append(out, r.Hostname+": users will log in again; an earlier run did not finish revoking their sessions")
		}
	}
	if len(w.Gone) > 0 {
		out = append(out, "an Access application with sessions still to revoke is no longer in Cloudflare; Kedgr forgets the revocation")
	}
	for _, host := range w.PublicGuards {
		out = append(out, host+" becomes public; Kedgr removes the Access guard it left on the route")
	}
	return out
}

// accessDigestPolicy is the part of one policy step the digest covers: the desired members and the live content, each
// sorted, so neither the order of a policy's includes nor the order of the inventory changes it.
type accessDigestPolicy struct {
	Name     string       `json:"name"`
	Action   accessAction `json:"action"`
	Desired  []string     `json:"desired"`
	LiveID   string       `json:"live_id,omitempty"`
	Decision string       `json:"decision,omitempty"`
	Include  []string     `json:"include,omitempty"`
	Exclude  []string     `json:"exclude,omitempty"`
	Require  []string     `json:"require,omitempty"`
	Attached []string     `json:"attached,omitempty"`
}

// accessDigestApp is the part of one application step the digest covers: the application it updates, takes over,
// adopts or releases, and the policies that application uses now.
type accessDigestApp struct {
	Hostname     string       `json:"hostname"`
	Action       accessAction `json:"action"`
	LiveID       string       `json:"live_id,omitempty"`
	LivePolicies []string     `json:"live_policies,omitempty"`
	PreviousID   string       `json:"previous_id,omitempty"`
}

// digest fingerprints what the decisions and notes rest on but do not show: each policy's desired members and live
// content, the live application of each hostname with its policies, the applications whose users log in again, the
// revocations an earlier run still owed, and the public hostnames that lose a remembered guard. Two live policies with
// members of the same number, or two applications under one hostname, read the same in a preview and differ here, so a
// held approval refuses them. It is empty when the work has no Access step and removes no remembered guard. Member values
// and IDs only enter the hash.
func (w accessWork) digest() string {
	if len(w.Policies) == 0 && len(w.Apps) == 0 && len(w.Revoke) == 0 && len(w.Retry) == 0 && len(w.Gone) == 0 && len(w.PublicGuards) == 0 && !w.CreateProvider {
		return ""
	}
	sorted := func(values []string) []string {
		slices.Sort(values)
		return values
	}
	members := func(rules []cloudflare.AccessRule) []string {
		out := make([]string, 0, len(rules))
		for _, r := range rules {
			out = append(out, accessMember(r))
		}
		return sorted(out)
	}
	raws := func(values []json.RawMessage) []string {
		var out []string
		for _, v := range values {
			out = append(out, canonicalJSON(v))
		}
		return sorted(out)
	}
	in := struct {
		ProviderID     string               `json:"provider_id,omitempty"`
		CreateProvider bool                 `json:"create_provider,omitempty"`
		Policies       []accessDigestPolicy `json:"policies"`
		Apps           []accessDigestApp    `json:"apps"`
		Revoke         []string             `json:"revoke"`
		Retry          []string             `json:"retry,omitempty"`
		Gone           []string             `json:"gone,omitempty"`
		PublicGuards   []string             `json:"public_guards,omitempty"`
	}{ProviderID: w.ProviderID, CreateProvider: w.CreateProvider, Policies: []accessDigestPolicy{}, Apps: []accessDigestApp{}, Revoke: []string{}, PublicGuards: w.PublicGuards}
	for _, p := range w.Policies {
		d := accessDigestPolicy{Name: p.Name, Action: p.Action, Desired: members(p.Desired.Include)}
		if p.Live != nil {
			d.LiveID, d.Decision = p.Live.ID, p.Live.Decision
			d.Include, d.Exclude, d.Require = members(p.Live.Include), raws(p.Live.Exclude), raws(p.Live.Require)
			d.Attached = p.Attached
		}
		in.Policies = append(in.Policies, d)
	}
	for _, a := range w.Apps {
		d := accessDigestApp{Hostname: a.Want.Hostname, Action: a.Action}
		if a.Live != nil {
			d.LiveID = a.Live.ID
			for _, link := range a.Live.Policies {
				d.LivePolicies = append(d.LivePolicies, link.ID)
			}
			sorted(d.LivePolicies)
		}
		if a.Previous != nil {
			d.PreviousID = a.Previous.AppID
		}
		in.Apps = append(in.Apps, d)
	}
	for _, r := range w.Revoke {
		in.Revoke = append(in.Revoke, r.Hostname+"\x00"+r.AppID)
	}
	sorted(in.Revoke)
	for _, r := range w.Retry {
		in.Retry = append(in.Retry, r.Hostname+"\x00"+r.AppID)
	}
	for _, r := range w.Gone {
		in.Gone = append(in.Gone, r.AppID)
	}
	sort.SliceStable(in.Policies, func(i, j int) bool { return in.Policies[i].Name < in.Policies[j].Name })
	sort.SliceStable(in.Apps, func(i, j int) bool { return in.Apps[i].Hostname < in.Apps[j].Hostname })
	encoded, err := json.Marshal(in)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// canonicalJSON is raw with the keys of every object sorted, so a selector Cloudflare returns with its nested keys in another
// order compares and hashes the same. Raw that does not decode stays as it is.
func canonicalJSON(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

// accessMember is the normalized identity of one include: its selector kind and value. Emails and domains compare
// without case; a selector Kedgr does not model compares by its JSON.
func accessMember(r cloudflare.AccessRule) string {
	switch {
	case r.Email != nil:
		return "email:" + strings.ToLower(r.Email.Email)
	case r.EmailDomain != nil:
		return "domain:" + strings.ToLower(r.EmailDomain.Domain)
	case r.Group != nil:
		return "group:" + r.Group.ID
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "rule:?"
	}
	return "rule:" + canonicalJSON(raw)
}

func accessMemberSet(rules []cloudflare.AccessRule) map[string]bool {
	out := make(map[string]bool, len(rules))
	for _, r := range rules {
		out[accessMember(r)] = true
	}
	return out
}

// removedAccessMembers reports whether any include of before is missing from after, whatever was added.
func removedAccessMembers(before, after []cloudflare.AccessRule) bool {
	kept := accessMemberSet(after)
	for m := range accessMemberSet(before) {
		if !kept[m] {
			return true
		}
	}
	return false
}

// sameAccessMembers reports whether two include lists name the same members, in any order.
func sameAccessMembers(a, b []cloudflare.AccessRule) bool {
	return !removedAccessMembers(a, b) && !removedAccessMembers(b, a)
}

// requiresExactly reports whether guard requires a token of exactly team and exactly the one audience aud.
func requiresExactly(guard *cloudflare.AccessGuard, team, aud string) bool {
	return guard != nil && guard.Required && guard.TeamName == team && slices.Equal(guard.AudTag, []string{aud})
}

// ownGuard reports whether guard, on the rule of host, is Kedgr's to replace or remove: its team is the recorded team and
// it requires exactly the recorded audience of the hostname's application, or the work's team and exactly the audience of
// the application found for it, or exactly the pair Kedgr remembers for the hostname on this tunnel, which outlives the
// application. Any other guard, one that also requires another audience included, is foreign. A nil guard is nobody's.
func (w accessWork) ownGuard(host string, guard *cloudflare.AccessGuard, step accessAppStep) bool {
	if guard == nil {
		return false
	}
	if step.Previous != nil && guard.TeamName == step.Previous.TeamName && slices.Equal(guard.AudTag, []string{step.Previous.Audience}) {
		return true
	}
	if step.Live != nil && guard.TeamName == w.TeamName && slices.Equal(guard.AudTag, []string{step.Live.AUD}) {
		return true
	}
	left, ok := w.Guards[host]
	return ok && requiresExactly(guard, left.TeamName, left.Audience)
}

// leftGuards returns the public wants without an application step whose rule in rules has a guard Kedgr left on it, in
// hostname order. An application step already says what happens to the guard of its hostname.
func (w accessWork) leftGuards(wants []RouteWant, rules []cloudflare.Rule) []string {
	var out []string
	for _, want := range sortedWants(wants) {
		if _, ok := w.app(want.Hostname); ok || want.Access != "" {
			continue
		}
		if slices.ContainsFunc(rulesFor(rules, want.Hostname), func(r cloudflare.Rule) bool { return w.guardWrite(want, r) }) {
			out = append(out, want.Hostname)
		}
	}
	return out
}

// preserveAccessGuards remembers, for every application Kedgr created or took over, the guard the tunnel's rule still
// requires for it. It runs before the pass replaces or forgets the application's row, the only other place that says the
// guard is Kedgr's. A guard is stored only when the rule the plan read requires exactly the row's team and audience, so a
// later match can only be a guard Kedgr wrote; that of an adopted application is its operator's and is never stored. In
// every other case what is remembered stays as it was.
func (s *ingressSync) preserveAccessGuards(ctx context.Context) error {
	rows, err := s.c.Store.AccessApplications(ctx, "")
	if err != nil {
		return errIngressState
	}
	if len(rows) == 0 {
		return nil
	}
	st, err := s.c.Store.Ingress(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return errIngressState
	}
	if err != nil || st.TunnelID == "" || st.AccountID != s.st.AccountID || st.TunnelID != s.st.TunnelID {
		return nil
	}
	for _, row := range rows {
		if !row.Created || row.AccountID != st.AccountID {
			continue
		}
		if !slices.ContainsFunc(rulesFor(s.base.Ingress, row.Hostname), func(r cloudflare.Rule) bool {
			guard, err := r.AccessGuard()
			return err == nil && requiresExactly(guard, row.TeamName, row.Audience)
		}) {
			continue
		}
		if err := s.c.Store.SetAccessGuard(ctx, s.opID, state.AccessGuard{AccountID: st.AccountID, TunnelID: st.TunnelID, Hostname: row.Hostname, TeamName: row.TeamName, Audience: row.Audience}); err != nil {
			return errIngressState
		}
	}
	return nil
}

// foreignGuard reports whether one of rules, the existing rules of a protected want's hostname, carries an Access guard
// that does not belong to the want's application step. Publishing would overwrite it.
func (w accessWork) foreignGuard(want RouteWant, rules []cloudflare.Rule) bool {
	step, _ := w.app(want.Hostname)
	for _, r := range rules {
		guard, err := r.AccessGuard()
		if err != nil || (guard != nil && !w.ownGuard(want.Hostname, guard, step)) {
			return true
		}
	}
	return false
}

// recordAccessIntents records the Access decision of every want under the operation's lock: its policy, or an empty
// policy for a public hostname. A pass whose wants are all public and none of whose hostnames has an intent records
// nothing, so an environment that never used Access keeps no rows. Hostnames that are not wanted keep their intents here;
// finishAccess forgets those of the hostnames a pass drops, after their cleanup.
// Deploys, adoptions and rollbacks call it in publishIngress, Compose releases in finishComposePublish and ingress apply in
// runIngress, each before its first Access write, tunnel configuration PUT or DNS write; runIngress once its ingress
// row is stored. App removal (removeRoutes) and ingress removal (runIngressRemoval) do not: they publish no protected
// hostname.
func (s *ingressSync) recordAccessIntents(ctx context.Context, wants []RouteWant) error {
	known, err := s.c.Store.AccessIntents(ctx, "")
	if err != nil {
		return errIngressState
	}
	recorded := map[string]bool{}
	for _, i := range known {
		recorded[i.Hostname] = true
	}
	need := false
	intents := make([]state.AccessIntent, 0, len(wants))
	for _, w := range sortedWants(wants) {
		need = need || w.Access != "" || recorded[w.Hostname]
		intents = append(intents, state.AccessIntent{Hostname: w.Hostname, App: w.App, Role: w.Role, Policy: w.Access})
	}
	if !need {
		return nil
	}
	if err = s.c.Store.SetAccessIntents(ctx, s.opID, intents); err != nil {
		return errIngressState
	}
	return nil
}

// prepareAccess makes the Access objects of work exist before any route is published: the one-time PIN login method,
// then the policies, then the applications, recording each as it is written. A narrowed policy's applications have their
// tokens revoked right after its update; a rebound application's right after it is attached to its new policy. Both are
// recorded as owed before the write, because afterwards nothing in Cloudflare shows them; what an earlier run still owed
// comes first. It fills in the IDs and audiences the guards need. The first failure stops it with a fixed refusal, except
// that a revocation Cloudflare does not accept lets the other writes and revocations finish, and is returned last. After
// any failure nothing is published, and what it already prepared stays recorded for the next run.
func (s *ingressSync) prepareAccess(ctx context.Context, work *accessWork) error {
	account := s.st.AccountID
	var refused error
	revoke := func(revocations []accessRevocation) error {
		first, err := s.revoke(ctx, revocations)
		if refused == nil {
			refused = first
		}
		return err
	}
	for _, r := range work.Gone {
		if err := s.c.Store.CompleteAccessRevocation(ctx, s.opID, r); err != nil {
			return errIngressState
		}
	}
	if err := revoke(work.Retry); err != nil {
		return err
	}
	if work.CreateProvider {
		idp, err := s.cf.CreateOneTimePIN(ctx, account)
		if err != nil || idp.ID == "" {
			return s.accessWriteError(accessOrganizations, accessResultError(err))
		}
		work.ProviderID, work.CreateProvider = idp.ID, false
	}
	policyIDs := map[string]string{}
	for i := range work.Policies {
		step := &work.Policies[i]
		if step.Action == accessDelete || step.Action == accessRelease {
			continue // Ending a policy no binding uses is the cleanup's work.
		}
		created := step.Previous == nil || step.Previous.Created
		var live cloudflare.AccessPolicy
		var err error
		switch step.Action {
		case accessCreate:
			live, err = s.cf.CreateAccessPolicy(ctx, account, step.Desired)
			step.Live, created = &live, true
		case accessUpdate:
			narrowed := work.revokedBy(step.Name, "")
			if err = s.requireRevocations(ctx, narrowed); err != nil {
				return err
			}
			live, err = s.cf.UpdateAccessPolicy(ctx, account, step.Live.ID, step.Desired)
			step.Live, created = &live, true
			// Cloudflare accepted the narrowing, so its users log in again before the answer is checked.
			if err == nil {
				if err = revoke(narrowed); err != nil {
					return err
				}
			}
		case accessAdopt:
			created = false
		}
		if wrote := step.Action == accessCreate || step.Action == accessUpdate; wrote && err == nil && live.ID != "" {
			// The answer must be the policy Kedgr asked for; a field it leaves out is read back.
			if live.Decision == "" || live.Include == nil {
				live, err = s.cf.AccessPolicy(ctx, account, live.ID)
				step.Live = &live
			}
			if err == nil && (live.Decision != step.Desired.Decision || !sameAccessMembers(live.Include, step.Desired.Include)) {
				return errAccessUpdate
			}
		}
		if err != nil || step.Live == nil || step.Live.ID == "" {
			return s.accessWriteError(accessApps, accessResultError(err))
		}
		policyIDs[step.Name] = step.Live.ID
		row := state.AccessPolicy{AccountID: account, Name: step.Name, PolicyID: step.Live.ID, Created: created}
		if step.Previous == nil || *step.Previous != row {
			if err = s.c.Store.SetAccessPolicy(ctx, s.opID, row); err != nil {
				return errIngressState
			}
		}
	}
	id := s.c.id()
	for i := range work.Apps {
		step := &work.Apps[i]
		if step.Want.Access == "" {
			continue // Removing protection from a public hostname is the cleanup's work.
		}
		spec := cloudflare.AccessAppSpec{Name: cloudflare.AccessName(id, "app", step.Want.Hostname), Type: "self_hosted",
			Destinations: []cloudflare.AccessDestination{{Type: "public", URI: step.Want.Hostname}}, AllowedIDPs: []string{work.ProviderID},
			AutoRedirectToIdentity: true, SessionDuration: step.Session, Policies: []cloudflare.AccessPolicyLink{{ID: policyIDs[step.Policy], Precedence: 1}}}
		// An application at the recorded ID that carries this environment's exact mark is Kedgr's, even if a takeover was cut
		// short before it was recorded as created.
		created := step.Previous == nil || step.Previous.Created || step.Live != nil && step.Live.Name == spec.Name
		var live cloudflare.AccessApp
		var err error
		switch step.Action {
		case accessCreate:
			live, err = s.cf.CreateAccessApp(ctx, account, spec)
			step.Live, created = &live, true
		case accessUpdate, accessTakeOver:
			rebound := work.revokedBy("", step.Live.ID)
			if err = s.requireRevocations(ctx, rebound); err != nil {
				return err
			}
			live, err = s.cf.UpdateAccessApp(ctx, account, step.Live.ID, spec)
			step.Live, created = &live, true
			// Cloudflare accepted the rebind, so the application's users log in again before the answer is checked.
			if err == nil {
				if err = revoke(rebound); err != nil {
					return err
				}
			}
		case accessAdopt:
			created = false
		}
		wrote := step.Action == accessCreate || step.Action == accessUpdate || step.Action == accessTakeOver
		if err == nil && step.Live != nil && step.Live.ID != "" && (step.Live.AUD == "" || wrote && appAnswerIncomplete(*step.Live)) {
			// A write answer without the audience, or without a field the check below needs, is read back.
			live, err = s.cf.AccessApp(ctx, account, step.Live.ID)
			step.Live = &live
		}
		if wrote && err == nil && step.Live.ID != "" && !appAnswerMatches(*step.Live, spec) {
			// The guard goes up only for the application Kedgr asked for.
			return errAccessUpdate
		}
		if err != nil || step.Live == nil || step.Live.ID == "" || step.Live.AUD == "" {
			return s.accessWriteError(accessApps, accessResultError(err))
		}
		row := state.AccessApplication{Hostname: step.Want.Hostname, App: step.Want.App, Role: step.Want.Role, AccountID: account, AppID: step.Live.ID,
			Policy: step.Policy, PolicyID: policyIDs[step.Policy], Audience: step.Live.AUD, TeamName: work.TeamName, Session: step.Session, Created: created}
		if step.Previous == nil || *step.Previous != row {
			if err = s.c.Store.SetAccessApplication(ctx, s.opID, row); err != nil {
				return errIngressState
			}
		}
	}
	return refused
}

// accessResultError stands for a write that answered without the object Kedgr needs.
func accessResultError(err error) error {
	if err == nil {
		return errAccessUpdate
	}
	return err
}

// owed is the state row of r.
func (s *ingressSync) owed(r accessRevocation) state.AccessRevocation {
	return state.AccessRevocation{AccountID: s.st.AccountID, AppID: r.AppID}
}

// requireRevocations records that revocations are owed, before the write that makes them necessary.
func (s *ingressSync) requireRevocations(ctx context.Context, revocations []accessRevocation) error {
	if len(revocations) == 0 {
		return nil
	}
	rows := make([]state.AccessRevocation, 0, len(revocations))
	for _, r := range revocations {
		rows = append(rows, s.owed(r))
	}
	if err := s.c.Store.RequireAccessRevocations(ctx, s.opID, rows); err != nil {
		return errIngressState
	}
	return nil
}

// revoke revokes the tokens of every one of revocations, and forgets each that Cloudflare accepted. refused is the
// refusal of the first one it did not accept, which stays owed: the missing permission, or the revocation refusal. err
// means the state could not be written, which stops the run at once.
func (s *ingressSync) revoke(ctx context.Context, revocations []accessRevocation) (refused, err error) {
	for _, r := range revocations {
		if err := s.cf.RevokeAccessTokens(ctx, s.st.AccountID, r.AppID); err != nil {
			if refused == nil {
				refused = errAccessRevoke
				if cloudflare.AccessDenied(err) {
					refused = s.managedAccessRefusal(errAccessAppsPermission)
				}
			}
			continue
		}
		if err := s.c.Store.CompleteAccessRevocation(ctx, s.opID, s.owed(r)); err != nil {
			return refused, errIngressState
		}
	}
	return refused, nil
}

// guardedConfig is cfg with the connector guard of every Access decision in place: a protected hostname's rule requires
// its application's audience, and a public hostname's rule loses a guard that is Kedgr's. A dropped hostname's released
// rule keeps its guard. Other rules and fields are unchanged.
func (w accessWork) guardedConfig(cfg cloudflare.TunnelConfig) (cloudflare.TunnelConfig, error) {
	out := cloudflare.TunnelConfig{Ingress: slices.Clone(cfg.Ingress), Extra: cfg.Extra}
	for i, r := range out.Ingress {
		step, ok := w.app(r.Hostname)
		if r.Hostname == "" || r.Path != "" || step.Dropped || !ok && !slices.Contains(w.PublicGuards, r.Hostname) {
			continue
		}
		var guard *cloudflare.AccessGuard
		if step.Want.Access != "" {
			if step.Live == nil || step.Live.AUD == "" {
				return cfg, errAccessUpdate
			}
			guard = &cloudflare.AccessGuard{Required: true, TeamName: w.TeamName, AudTag: []string{step.Live.AUD}}
		} else if current, err := r.AccessGuard(); err != nil || !w.ownGuard(r.Hostname, current, step) {
			continue
		}
		guarded, err := r.WithAccessGuard(guard)
		if err != nil {
			return cfg, errIngressPublish
		}
		out.Ingress[i] = guarded
	}
	return out, nil
}

// putRoutes writes cfg as the tunnel's configuration when it differs from the one the plan read.
func (s *ingressSync) putRoutes(ctx context.Context, cfg cloudflare.TunnelConfig) error {
	if s.st.TunnelID == "" {
		return nil
	}
	before, err := json.Marshal(s.base)
	if err != nil {
		return errIngressPublish
	}
	after, err := json.Marshal(cfg)
	if err != nil {
		return errIngressPublish
	}
	if bytes.Equal(before, after) {
		return nil
	}
	if err = s.cf.PutConfig(ctx, s.st.AccountID, s.st.TunnelID, cfg); err != nil {
		return errIngressPublish
	}
	return nil
}

// appliedSession decides the environment's application session from the stored one, the recorded applications of every
// app and the pass's Access block, nil when it has none. The block's session counts only once an application has it: the
// pass may cover a public app alone. Sessions compare as durations, because the agent takes a manifest as a client spells
// it and the row of a hostname outside the pass keeps its own spelling. Without an application the block's session stands.
func appliedSession(stored string, apps []state.AccessApplication, access *manifest.CloudflareAccess) string {
	if len(apps) == 0 {
		if access == nil {
			return ""
		}
		return accessSession(access)
	}
	if access == nil {
		return stored
	}
	want, err := time.ParseDuration(accessSession(access))
	if err != nil {
		return stored
	}
	for _, a := range apps {
		if have, err := time.ParseDuration(a.Session); err == nil && have == want {
			return a.Session
		}
	}
	return stored
}

// recordSession stores what appliedSession decides with the environment's ingress, where ingress status reads it and a
// later rollback finds it (D7). It reads the ingress row and the application rows itself, because a removal's s.st does
// not carry the stored session. It asks the application rows, not the intents: an intent is stored before its application
// exists, and turns public before that application goes. A rollback leaves the value as it is. When prepareAccess fails
// half way, some applications may already have the new session while the old one stays stored; the next successful run
// settles both.
func (s *ingressSync) recordSession(ctx context.Context) error {
	if s.rollback {
		return nil
	}
	st, err := s.c.Store.Ingress(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return errIngressState
	}
	apps, err := s.c.Store.AccessApplications(ctx, "")
	if err != nil {
		return errIngressState
	}
	session := appliedSession(st.AccessSession, apps, s.access)
	if session != st.AccessSession {
		st.AccessSession = session
		if err := s.c.Store.SetIngress(ctx, s.opID, st); err != nil {
			return errIngressState
		}
	}
	s.st.AccessSession = session
	return nil
}

// accessRemoval reports whether the environment records an Access application or intent for app. A removal or deploy of
// app must then publish, even with no route left: a cleanup cut short after the routes went leaves only these, and the
// intents are what lead the next pass to the policies left behind.
func (s *ingressSync) accessRemoval(ctx context.Context, app string) (bool, error) {
	apps, err := s.c.Store.AccessApplications(ctx, app)
	if err != nil {
		return false, err
	}
	intents, err := s.c.Store.AccessIntents(ctx, app)
	if err != nil {
		return false, err
	}
	return len(apps) > 0 || len(intents) > 0, nil
}

// finishAccess ends what the pass stops using, once its rules and DNS records are settled: it deletes the applications it
// planned to delete and releases the others, stores the session that leaves, then deletes or releases the policies no
// retained binding uses, then forgets the dropped hostnames' intents. Each row goes once its object is deleted or released, so a failure leaves the
// rest recorded and the next run plans it again. A deletion Cloudflare answers with not found is done; any other failure,
// a refused one included, stops with a fixed refusal and never counts as absence.
func (s *ingressSync) finishAccess(ctx context.Context, work accessWork) error {
	account := s.st.AccountID
	ended := false
	for _, step := range work.Apps {
		if step.Action != accessDelete && step.Action != accessRelease {
			continue
		}
		if step.Action == accessDelete {
			if err := s.cf.DeleteAccessApp(ctx, account, step.Live.ID); err != nil && !notFound(err) {
				return s.accessWriteError(accessApps, err)
			}
			// Its tokens ended with it, so a revocation an earlier run still owed is settled.
			if err := s.c.Store.CompleteAccessRevocation(ctx, s.opID, state.AccessRevocation{AccountID: account, AppID: step.Live.ID}); err != nil {
				return errIngressState
			}
		}
		if err := s.c.Store.DeleteAccessApplication(ctx, s.opID, step.Want.Hostname); err != nil {
			return errIngressState
		}
		ended = true
	}
	// A policy or intent cleanup that fails below must not leave the session of an application that is gone.
	if ended {
		if err := s.recordSession(ctx); err != nil {
			return err
		}
	}
	for _, step := range work.Policies {
		if step.Action != accessDelete && step.Action != accessRelease {
			continue
		}
		if step.Action == accessDelete {
			if err := s.cf.DeleteAccessPolicy(ctx, account, step.Live.ID); err != nil && !notFound(err) {
				return s.accessWriteError(accessApps, err)
			}
		}
		if err := s.c.Store.DeleteAccessPolicy(ctx, s.opID, step.Name); err != nil {
			return errIngressState
		}
	}
	for _, i := range work.Forget {
		if err := s.c.Store.DeleteAccessIntent(ctx, s.opID, i.Hostname); err != nil {
			return errIngressState
		}
	}
	return nil
}

// protectsHost reports whether a, a self-hosted application, covers the whole of hostname, by a public destination or an
// older domain field. A private destination guards a network target, not the hostname's public route.
func protectsHost(a cloudflare.AccessApp, hostname string) bool {
	if a.Type != "self_hosted" {
		return false
	}
	return slices.ContainsFunc(a.Destinations, func(d cloudflare.AccessDestination) bool { return d.Type == "public" && d.URI == hostname }) ||
		a.Domain == hostname || slices.Contains(a.SelfHostedDomains, hostname)
}

// onlyProtects reports whether a protects hostname and nothing else: every destination and older domain field is exactly
// hostname.
func onlyProtects(a cloudflare.AccessApp, hostname string) bool {
	if len(a.Destinations) == 0 && a.Domain == "" && len(a.SelfHostedDomains) == 0 {
		return false
	}
	for _, d := range a.Destinations {
		if d.URI != hostname {
			return false
		}
	}
	return (a.Domain == "" || a.Domain == hostname) && !slices.ContainsFunc(a.SelfHostedDomains, func(d string) bool { return d != hostname })
}

// sharedApplications lists a conflict for every live application that more than one protected hostname of the work would
// use. Each hostname needs its own application: writing one for two would leave one of them unprotected.
func (w accessWork) sharedApplications() []string {
	hosts := map[string][]string{}
	var ids []string
	for _, a := range w.Apps {
		if a.Live == nil || a.Want.Access == "" {
			continue
		}
		if _, seen := hosts[a.Live.ID]; !seen {
			ids = append(ids, a.Live.ID)
		}
		hosts[a.Live.ID] = append(hosts[a.Live.ID], a.Want.Hostname)
	}
	var out []string
	for _, id := range ids {
		if h := hosts[id]; len(h) > 1 {
			slices.Sort(h)
			out = append(out, "Access application for "+strings.Join(h, " and ")+" is one application")
		}
	}
	return out
}

// appAnswerIncomplete reports whether an application write's answer leaves out a field appAnswerMatches checks.
func appAnswerIncomplete(a cloudflare.AccessApp) bool {
	return a.Policies == nil || a.Destinations == nil || a.AllowedIDPs == nil || a.SessionDuration == ""
}

// appAnswerMatches reports whether a is the application spec asked for in what decides who gets in: its one policy link,
// its one public destination, the one-time PIN login only and the session. Cloudflare may leave out
// allow_authenticate_via_warp, which Kedgr sends as false, so it is not checked.
func appAnswerMatches(a cloudflare.AccessApp, spec cloudflare.AccessAppSpec) bool {
	have, err := time.ParseDuration(a.SessionDuration)
	want, werr := time.ParseDuration(spec.SessionDuration)
	return len(a.Policies) == 1 && len(spec.Policies) == 1 && a.Policies[0].ID == spec.Policies[0].ID &&
		len(a.Destinations) == 1 && a.Destinations[0].Type == "public" && a.Destinations[0].URI == spec.Destinations[0].URI &&
		len(a.Destinations[0].Overrides) == 0 && slices.Equal(a.AllowedIDPs, spec.AllowedIDPs) &&
		err == nil && werr == nil && have == want
}

// AccessHealth is one confirmed reason a hostname meant to be protected is not: Problem is one of the fixed
// accessProblem texts.
type AccessHealth struct {
	Hostname string
	Problem  string
}

// The problems AccessHealth confirms, in the order it reports them for one hostname.
const (
	accessProblemNoApp       = "no Access application"
	accessProblemDestination = "Access application does not protect it"
	accessProblemDetached    = "Access policy not attached"
	accessProblemPolicyGone  = "Access policy missing"
	accessProblemNoGuard     = "no connector guard"
	accessProblemGuard       = "connector guard does not match"
)

// The reasons AccessHealth could not check. Their texts are fixed, so they can be shown as they are.
var (
	errAccessHealthState  = errors.New("state unavailable")
	errAccessHealthBusy   = errors.New("an operation is running")
	errAccessHealthCF     = errors.New("Cloudflare Access unavailable") //nolint:staticcheck // Cloudflare is a proper name.
	errAccessHealthPolicy = errors.New("incomplete Access policy detail")
)

// accessHealthEvidence holds the Cloudflare objects read for one AccessHealth evaluation. In apps and policies, an
// absent key has not been read, a present nil entry is a confirmed HTTP 404, and a non-nil entry is the validated
// object at that ID.
type accessHealthEvidence struct {
	apps     map[string]*cloudflare.AccessApp
	policies map[string]*cloudflare.AccessPolicy
	team     string
	cfg      cloudflare.TunnelConfig
}

// AccessHealth reports, sorted by hostname, every confirmed reason a hostname whose protection intent names an Access
// policy is not protected. The intent decides, not the release or the settings: a failed publication that would have
// protected a public hostname is reported until a later run protects it, and an ingress apply that made it public removes
// it from the check. A hostname that was never published has nothing to protect and is not reported: it has no route row,
// and the tunnel configuration has no rule that may serve it. The missing row alone proves nothing, because a run can stop
// between writing the rule and recording it, and an adopted tunnel can have the operator's own rule.
//
// A hostname with a route row but no recorded application is reported from state alone; the others read the account's Zero
// Trust organization, each recorded application and policy by ID, and the tunnel configuration. An error says the check
// could not finish, with fixed text; the rows confirmed before it are returned with it. An environment without a protected
// hostname makes no request. While an operation holds the lock it may still be writing, so nothing is judged; a manual
// lock, which can last for days, does not stop the check.
func (c *Controller) AccessHealth(ctx context.Context) ([]AccessHealth, error) {
	if c.Store == nil {
		return nil, errAccessHealthState
	}
	intents, err := c.Store.AccessIntents(ctx, "")
	if err != nil {
		return nil, errAccessHealthState
	}
	intents = slices.DeleteFunc(intents, func(i state.AccessIntent) bool { return i.Policy == "" })
	if len(intents) == 0 {
		return nil, nil
	}
	if lock, lerr := c.Store.Lock(ctx); lerr == nil && lock.OperationID != "" {
		return nil, errAccessHealthBusy
	} else if lerr != nil && !errors.Is(lerr, sql.ErrNoRows) {
		return nil, errAccessHealthState
	}
	recorded, err := c.Store.AccessApplications(ctx, "")
	if err != nil {
		return nil, errAccessHealthState
	}
	apps := map[string]state.AccessApplication{}
	for _, a := range recorded {
		apps[a.Hostname] = a
	}
	routes, err := c.Store.IngressRoutes(ctx, "")
	if err != nil {
		return nil, errAccessHealthState
	}
	routed := map[string]bool{}
	for _, r := range routes {
		routed[r.Hostname] = true
	}
	reads := &accessHealthReads{c: c, start: time.Now()}
	var rules []cloudflare.Rule // nil when not needed, not readable or missing from the answer
	var configErr error
	if slices.ContainsFunc(intents, func(i state.AccessIntent) bool { return !routed[i.Hostname] }) {
		var cfg cloudflare.TunnelConfig
		cfg, configErr = reads.config(ctx)
		rules = cfg.Ingress
	}
	var out []AccessHealth
	var remote []state.AccessApplication
	var unsure error
	for _, i := range intents {
		if !routed[i.Hostname] {
			if rules == nil {
				unsure = errAccessHealthCF
				continue
			}
			if !mayServe(rules, i.Hostname) {
				continue
			}
		}
		app, ok := apps[i.Hostname]
		switch {
		case !ok:
			out = append(out, AccessHealth{i.Hostname, accessProblemNoApp})
		case app.Policy != i.Policy:
			out = append(out, AccessHealth{i.Hostname, accessProblemDetached})
		default:
			remote = append(remote, app)
		}
	}
	if configErr != nil {
		return out, configErr
	}
	if len(remote) == 0 {
		return out, unsure
	}
	evidence, err := reads.evidence(ctx, remote)
	if err != nil {
		return out, err
	}
	for _, app := range remote {
		problems, incomplete := accessProblems(app, evidence)
		for _, problem := range problems {
			out = append(out, AccessHealth{app.Hostname, problem})
		}
		if incomplete != nil {
			unsure = incomplete
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, unsure
}

// mayServe reports whether one of rules could send a request for hostname to a service. It errs on the side of yes: every
// rule of the hostname counts whatever it serves, and so does every wildcard.
func mayServe(rules []cloudflare.Rule, hostname string) bool {
	return slices.ContainsFunc(rules, func(r cloudflare.Rule) bool {
		if r.Hostname == "" {
			return !strings.HasPrefix(r.Service, "http_status:")
		}
		return strings.Contains(r.Hostname, "*") || strings.EqualFold(r.Hostname, hostname)
	})
}

// accessHealthReads makes the Cloudflare reads of one AccessHealth evaluation and logs a failed one.
type accessHealthReads struct {
	c     *Controller
	start time.Time
	st    state.IngressState
	cf    *cloudflare.Client       // nil until connect succeeds
	cfg   *cloudflare.TunnelConfig // nil until config succeeds
}

func (r *accessHealthReads) warn(ctx context.Context, step, read string, err error) {
	attrs := []slog.Attr{slog.String("step", step), slog.Int64("elapsed_ms", time.Since(r.start).Milliseconds())}
	if deadline, ok := ctx.Deadline(); ok {
		attrs = append(attrs, slog.Int64("deadline_ms", time.Until(deadline).Milliseconds()))
	}
	if read != "" {
		attrs = append(attrs, slog.String("read", read))
	}
	switch step {
	case "client":
		attrs = append(attrs, slog.String("failure", "secret"))
	case "team_name":
		attrs = append(attrs, slog.String("failure", "response"))
	default:
		attrs = append(attrs, accessFailureAttributes(err)...)
	}
	logctx.From(ctx, r.c.Log).LogAttrs(ctx, slog.LevelWarn, "Access health check could not read Cloudflare", attrs...)
}

func (r *accessHealthReads) connect(ctx context.Context) error {
	if r.cf != nil {
		return nil
	}
	var err error
	if r.st, err = r.c.Store.Ingress(ctx); err != nil {
		return errAccessHealthState
	}
	if r.cf, err = r.c.cloudflareClient(ctx, r.st.APITokenSecret); err != nil {
		r.warn(ctx, "client", "", err)
		return errAccessHealthCF
	}
	return nil
}

// config returns the tunnel's configuration, read from Cloudflare once.
func (r *accessHealthReads) config(ctx context.Context) (cloudflare.TunnelConfig, error) {
	if r.cfg != nil {
		return *r.cfg, nil
	}
	if err := r.connect(ctx); err != nil {
		return cloudflare.TunnelConfig{}, err
	}
	cfg, err := r.cf.GetConfig(ctx, r.st.AccountID, r.st.TunnelID)
	if err != nil {
		r.warn(ctx, "tunnel_config", "", err)
		return cloudflare.TunnelConfig{}, errAccessHealthCF
	}
	r.cfg = &cfg
	return cfg, nil
}

// evidence reads only what AccessHealth compares the recorded applications with: the organization's team name, each
// distinct recorded application and policy by ID, and the tunnel's configuration. An HTTP 404 on a recorded application or
// policy ID is stored as nil (confirmed absence); every other read failure aborts the evaluation.
func (r *accessHealthReads) evidence(ctx context.Context, remote []state.AccessApplication) (accessHealthEvidence, error) {
	if err := r.connect(ctx); err != nil {
		return accessHealthEvidence{}, err
	}
	st, cf := r.st, r.cf
	org, err := cf.Organization(ctx, st.AccountID)
	if err != nil {
		r.warn(ctx, "inventory", "organization", err)
		return accessHealthEvidence{}, errAccessHealthCF
	}
	team, err := org.TeamName()
	if err != nil {
		r.warn(ctx, "team_name", "", err)
		return accessHealthEvidence{}, errAccessHealthCF
	}
	evidence := accessHealthEvidence{
		apps:     make(map[string]*cloudflare.AccessApp, len(remote)),
		policies: make(map[string]*cloudflare.AccessPolicy, len(remote)),
		team:     team,
	}
	for _, app := range remote {
		if _, seen := evidence.apps[app.AppID]; !seen {
			live, err := cf.AccessApp(ctx, st.AccountID, app.AppID)
			switch {
			case err == nil:
				evidence.apps[app.AppID] = &live
			case notFound(err):
				evidence.apps[app.AppID] = nil
			default:
				r.warn(ctx, "inventory", "apps", err)
				return accessHealthEvidence{}, errAccessHealthCF
			}
		}
		if _, seen := evidence.policies[app.PolicyID]; !seen {
			policy, err := cf.AccessPolicy(ctx, st.AccountID, app.PolicyID)
			switch {
			case err == nil:
				evidence.policies[app.PolicyID] = &policy
			case notFound(err):
				evidence.policies[app.PolicyID] = nil
			default:
				r.warn(ctx, "inventory", "policies", err)
				return accessHealthEvidence{}, errAccessHealthCF
			}
		}
	}
	if evidence.cfg, err = r.config(ctx); err != nil {
		return accessHealthEvidence{}, err
	}
	return evidence, nil
}

func accessFailureAttributes(err error) []slog.Attr {
	f := cloudflare.ClassifyFailure(err)
	attrs := []slog.Attr{slog.String("failure", f.Class)}
	if f.Class == "status" {
		attrs = append(attrs, slog.Int("status", f.Status), slog.Any("codes", f.Codes))
	}
	return attrs
}

// accessProblems compares the recorded application of one protected hostname with Cloudflare: the application at the
// recorded ID protects exactly that hostname, uses exactly the recorded policy, which exists, and the hostname's one
// tunnel rule requires the team and that application's current audience. A nil list was missing or null in Cloudflare's
// answer, so it confirms no problem, while an empty one does. incomplete says that a list was missing, or that the
// recorded policy's detail has fields the decoder could not confirm: the hostname is not proven protected even when out
// is empty.
func accessProblems(app state.AccessApplication, evidence accessHealthEvidence) (out []string, incomplete error) {
	live := evidence.apps[app.AppID]
	if live == nil {
		out = append(out, accessProblemNoApp)
	} else {
		dest := live.Destinations
		if dest == nil {
			incomplete = errAccessHealthCF
		}
		if live.Type != "self_hosted" || dest != nil && (len(dest) != 1 || dest[0].Type != "public" || dest[0].URI != app.Hostname || len(dest[0].Overrides) > 0) {
			out = append(out, accessProblemDestination)
		}
		if live.Policies == nil {
			incomplete = errAccessHealthCF
		} else if len(live.Policies) != 1 || live.Policies[0].ID != app.PolicyID {
			out = append(out, accessProblemDetached)
		}
	}
	if policy := evidence.policies[app.PolicyID]; policy == nil {
		out = append(out, accessProblemPolicyGone)
	} else if len(policy.Unsupported) > 0 {
		incomplete = errAccessHealthPolicy
	}
	if evidence.cfg.Ingress == nil {
		return out, errAccessHealthCF
	}
	rules := rulesFor(evidence.cfg.Ingress, app.Hostname)
	var guard *cloudflare.AccessGuard
	var err error
	if len(rules) == 1 {
		guard, err = rules[0].AccessGuard()
	}
	switch {
	case len(rules) != 1 || err != nil || guard == nil:
		out = append(out, accessProblemNoGuard)
	case !guard.Required || guard.TeamName != evidence.team || live != nil && !slices.Equal(guard.AudTag, []string{live.AUD}):
		out = append(out, accessProblemGuard)
	}
	return out, incomplete
}
