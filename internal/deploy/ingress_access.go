package deploy

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"kedgr/internal/cloudflare"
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
}

// accessAppStep is the work for the Access application of one protected hostname.
type accessAppStep struct {
	Want     RouteWant
	Action   accessAction
	Previous *state.AccessApplication
	Live     *cloudflare.AccessApp
	Policy   string
	Session  string
}

// accessRevocation is an application whose users must log in again.
type accessRevocation struct {
	AppID, Hostname string
}

// accessWork is the Access part of an ingress pass, across every hostname it covers.
type accessWork struct {
	TeamName       string
	ProviderID     string
	CreateProvider bool
	Policies       []accessPolicyStep
	Apps           []accessAppStep
	Revoke         []accessRevocation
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
// application it creates has no audience yet. A public want needs one only to remove the guard of an application
// Kedgr recorded for the hostname. A guard Kedgr never recorded is left alone.
func (w accessWork) guardWrite(want RouteWant, rule cloudflare.Rule) bool {
	current, err := rule.AccessGuard()
	step, ok := w.app(want.Hostname)
	if want.Access == "" {
		return ok && (step.Action == accessDelete || step.Action == accessRelease) && (err != nil || current != nil)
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
	// settings is the Access block of the environment's current settings. A rollback reads it only once a policy it
	// needs is absent.
	settings     *manifest.CloudflareAccess
	settingsRead bool
}

// planAccess reads the Access inventory when the pass needs it and decides the Access work for wants. It writes nothing.
// A pass that needs no Access returns empty work. Reasons the work cannot be published come back as accessConflicts,
// with the work planned so far.
func (s *ingressSync) planAccess(ctx context.Context, wants []RouteWant, removable func(state.IngressRoute) bool, replace bool) (accessWork, error) {
	inv, err := s.accessInventory(ctx, wants, removable)
	if err != nil || inv == nil {
		return accessWork{}, err
	}
	p := &accessPlanner{s: s, id: s.c.id(), inv: *inv, replace: replace, session: manifest.DefaultAccessSession,
		policyRows: map[string]state.AccessPolicy{}, appRows: map[string]state.AccessApplication{}}
	if s.access != nil && s.access.Session != nil {
		p.session = *s.access.Session
	}
	if p.work.TeamName, err = inv.Organization.TeamName(); err != nil {
		return accessWork{}, errAccessUnavailable
	}
	policies, err := s.c.Store.AccessPolicies(ctx)
	if err != nil {
		return accessWork{}, err
	}
	for _, row := range policies {
		if row.AccountID == s.st.AccountID {
			p.policyRows[row.Name] = row
		}
	}
	apps, err := s.c.Store.AccessApplications(ctx, "")
	if err != nil {
		return accessWork{}, err
	}
	for _, row := range apps {
		if row.AccountID == s.st.AccountID {
			p.appRows[row.Hostname] = row
		}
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
	sort.SliceStable(p.work.Apps, func(i, j int) bool { return p.work.Apps[i].Want.Hostname < p.work.Apps[j].Want.Hostname })
	p.revocations()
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
		if !p.settingsRead {
			p.settingsRead = true
			st, ok, err := p.s.c.Store.Settings(ctx)
			if err != nil {
				return manifest.AccessPolicy{}, false, err
			}
			if ok {
				if m, err := manifest.DecodeSettings(st.Manifest); err == nil && m.Ingress != nil && m.Ingress.Cloudflare != nil {
					p.settings = m.Ingress.Cloudflare.Access
				}
			}
		}
		block = p.settings
	}
	if block != nil {
		if def, ok := block.Policies[key]; ok && len(def.Emails)+len(def.EmailDomains) > 0 {
			return def, true, nil
		}
	}
	p.conflict("access policy " + key + " is not defined in " + where)
	return manifest.AccessPolicy{}, false, nil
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
	recorded := map[string]bool{}
	for _, row := range p.appRows {
		recorded[row.AppID] = true
	}
	for _, a := range p.inv.Apps {
		if !usesPolicy(a, id) {
			continue
		}
		if other, ok := cloudflare.AccessManagedBy(a.Name); !recorded[a.ID] && (!ok || other != p.id) {
			return false
		}
	}
	return true
}

func usesPolicy(a cloudflare.AccessApp, id string) bool {
	return slices.ContainsFunc(a.Policies, func(l cloudflare.AccessPolicyLink) bool { return l.ID == id })
}

// claims returns the live applications that protect hostname, by destination or by the older domain fields, a path
// below it included.
func (p *accessPlanner) claims(hostname string) []cloudflare.AccessApp {
	covers := func(uri string) bool { return uri == hostname || strings.HasPrefix(uri, hostname+"/") }
	var out []cloudflare.AccessApp
	for _, a := range p.inv.Apps {
		if slices.ContainsFunc(a.Destinations, func(d cloudflare.AccessDestination) bool { return covers(d.URI) }) || covers(a.Domain) || slices.ContainsFunc(a.SelfHostedDomains, covers) {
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
			case row.Created && step.Live.Name != mark:
				p.conflict("Access application for " + host + " no longer carries Kedgr's name")
			case row.Created:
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
// off the rule. An application Kedgr owns is deleted and an adopted one released once the rule is public.
func (p *accessPlanner) unprotect(w RouteWant) {
	row, ok := p.appRows[w.Hostname]
	if !ok {
		return
	}
	step := accessAppStep{Want: w, Action: accessRelease, Previous: &row, Live: p.liveApp(row.AppID), Policy: row.Policy, Session: row.Session}
	if row.Created {
		step.Action = accessDelete
	}
	p.work.Apps = append(p.work.Apps, step)
}

// revocations lists the applications whose users must log in again: every live application using a policy whose update
// removes a member, and every existing application rebound to a policy without one of its old members.
func (p *accessPlanner) revocations() {
	hostOf := func(a cloudflare.AccessApp) string {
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
	add := func(a cloudflare.AccessApp, host string) {
		if !seen[a.ID] {
			seen[a.ID] = true
			p.work.Revoke = append(p.work.Revoke, accessRevocation{AppID: a.ID, Hostname: host})
		}
	}
	for _, step := range p.work.Policies {
		if step.Action != accessUpdate || !removedAccessMembers(step.Live.Include, step.Desired.Include) {
			continue
		}
		for _, a := range p.inv.Apps {
			if usesPolicy(a, step.Live.ID) {
				add(a, hostOf(a))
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
			add(*app.Live, app.Want.Hostname)
		}
	}
	sort.SliceStable(p.work.Revoke, func(i, j int) bool {
		a, b := p.work.Revoke[i], p.work.Revoke[j]
		return a.Hostname < b.Hostname || a.Hostname == b.Hostname && a.AppID < b.AppID
	})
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
	return "rule:" + string(raw)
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
