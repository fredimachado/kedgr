package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"kedgr/internal/api"
	"net/http"
	"slices"
	"sort"
	"strings"
	"unicode"

	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// RouteWant is one hostname the environment's tunnel should route to a role's service.
type RouteWant struct {
	Hostname, App, Role, Service string // Service e.g. "http://myapp-api-web:8080"
	Access                       string
	// HideService says the container name in Service may hold a secret, so only shownService may be shown.
	HideService bool
	// CustomService says a live container has a name Compose did not make itself. A routeView decides whether it may be
	// shown; until then it is hidden.
	CustomService bool
}

// shownService is what a plan may show of Service.
func (w RouteWant) shownService() string {
	if w.HideService || w.CustomService {
		return hiddenContainerService(w.Service)
	}
	return w.Service
}

// accessFamily is the Cloudflare permission group an Access request needs.
type accessFamily uint8

const (
	accessApps          accessFamily = iota // Access: Apps and Policies, including token revocation
	accessOrganizations                     // Access: Organizations, Identity Providers, and Groups
)

// accessWriteRefusal is the public refusal for a failed Access write of family. Reads cannot show Edit permission (D2),
// so Cloudflare's 401 or 403 on the first required write is what names the missing permission.
func accessWriteRefusal(family accessFamily, err error) error {
	switch {
	case err == nil:
		return nil
	case !cloudflare.AccessDenied(err):
		return errAccessUpdate
	case family == accessOrganizations:
		return errAccessOrganizationsPermission
	}
	return errAccessAppsPermission
}

// accessReadRefusal is the public refusal for a failed AccessInventory.
func accessReadRefusal(err error) error {
	switch {
	case errors.Is(err, cloudflare.ErrAccessOrganizationMissing):
		return errAccessTeam
	case errors.Is(err, cloudflare.ErrAccessOrganizationsRefused):
		return errAccessOrganizationsPermission
	case errors.Is(err, cloudflare.ErrAccessAppsRefused):
		return errAccessAppsPermission
	}
	return errAccessUnavailable
}

func (s *ingressSync) managedAccessRefusal(err error) error {
	if !s.managed.managed {
		return err
	}
	switch err {
	case errAccessAppsPermission:
		return errManagedAccessAppsPermission
	case errAccessOrganizationsPermission:
		return errManagedAccessOrganizationsPermission
	default:
		return err
	}
}

func (s *ingressSync) accessReadError(err error) error {
	return s.managedAccessRefusal(accessReadRefusal(err))
}

func (s *ingressSync) accessWriteError(family accessFamily, err error) error {
	return s.managedAccessRefusal(accessWriteRefusal(family, err))
}

type IngressChange = api.IngressChange
type IngressPlan = api.IngressPlan

// dnsStep is the DNS work for one hostname. A step with remove set deletes the record of a hostname that is leaving
// the tunnel, or releases it when Kedgr adopted it. The other steps belong to wanted hostnames.
type dnsStep struct {
	Want    RouteWant
	Action  string // add, change, adopt, keep, remove, release, or "" when DNS is off or nothing is to be done
	Zone    cloudflare.Zone
	Record  *cloudflare.DNSRecord  // the record to update, delete or adopt
	Replace []cloudflare.DNSRecord // foreign records deleted by --replace-existing before creating ours
	remove  bool
	// prior is the comment a released record gets back.
	prior string
}

// ingressSync plans and applies the routes and DNS records of one environment against one tunnel.
type ingressSync struct {
	c       *Controller
	cf      *cloudflare.Client
	st      state.IngressState
	managed managedCloudflareScope
	opID    string
	base    cloudflare.TunnelConfig // the configuration the last plan read; apply writes only when the new one differs
	// access is the manifest's Access block; nil when it declares none and in the stored-only cleanup path.
	access *manifest.CloudflareAccess
	// rollback is set when the pass publishes a rollback, which never updates an existing Access policy.
	rollback bool
	// removesApp is set when the pass only removes one app, which publishes nothing.
	removesApp bool
}

// mergeRoutes builds the tunnel's new rule list. A wanted hostname that has a rule keeps its place, so a run that changes
// nothing returns the list as it was. Rules for new hostnames go to the front, sorted by hostname, and so does a rule
// behind one that may take its requests, because the first match wins. Every other rule keeps its relative order, and the
// final catch-all stays last. owned maps hostnames Kedgr owns to their state rows; removable is the set of owned
// hostnames this run may remove. When there are conflicts the configuration is returned unchanged, so the caller writes
// nothing.
func mergeRoutes(cfg cloudflare.TunnelConfig, wants []RouteWant, owned map[string]state.IngressRoute, removable map[string]bool, replace bool) (cloudflare.TunnelConfig, []IngressChange, []string) {
	rules := cfg.Ingress
	catchAll := cloudflare.Rule{Service: "http_status:404"}
	if n := len(rules); n > 0 && rules[n-1].Hostname == "" && rules[n-1].Path == "" {
		catchAll = rules[n-1]
		rules = rules[:n-1]
	}
	sorted := sortedWants(wants)
	wanted := map[string]bool{}
	for _, w := range sorted {
		wanted[w.Hostname] = true
	}
	var changes []IngressChange
	var conflicts []string
	kedgr := map[string]cloudflare.Rule{}
	for _, w := range sorted {
		existing := rulesFor(rules, w.Hostname)
		owner, isOwned := owned[w.Hostname]
		single := len(existing) == 1
		exact := single && existing[0].Path == "" && existing[0].Service == w.Service
		ch := IngressChange{Hostname: w.Hostname, App: w.App, Role: w.Role, Target: w.shownService()}
		rule := cloudflare.Rule{Hostname: w.Hostname, Service: w.Service}
		switch {
		case isOwned && owner.App != w.App && !replace && !exact:
			// A route Kedgr created for another app that differs from the want stops the run. One that matches is adopted,
			// and an admin's replace hands any of them over.
			conflicts = append(conflicts, "route "+w.Hostname+" belongs to app "+owner.App)
			continue
		case len(existing) == 0:
			ch.Route = "add"
		case isOwned && exact:
			ch.Route, rule = "keep", existing[0]
		case isOwned:
			ch.Route, ch.Previous = "change", servicesOf(existing)
		case exact:
			ch.Route, rule = "adopt", existing[0]
		case replace:
			ch.Route, ch.Previous = "change", servicesOf(existing)
		default:
			conflicts = append(conflicts, "route "+w.Hostname+" is used by another rule")
			continue
		}
		if ch.Route == "change" && single {
			rule.Extra = existing[0].Extra
		}
		kedgr[w.Hostname] = rule
		changes = append(changes, ch)
	}
	removed := map[string]bool{}
	for _, h := range sortedKeys(owned) {
		if wanted[h] || !removable[h] {
			continue
		}
		row := owned[h]
		ch := IngressChange{Hostname: h, App: row.App, Role: row.Role, Route: "remove", Previous: servicesOf(rulesFor(rules, h))}
		if row.RouteCreated {
			removed[h] = true
		} else {
			// Kedgr adopted this rule, so it was never Kedgr's to delete. Kedgr lets go of it and the rule stays.
			ch.Route = "release"
		}
		changes = append(changes, ch)
	}
	sortChanges(changes)
	if len(conflicts) > 0 {
		return cfg, changes, conflicts
	}
	var stay []cloudflare.Rule
	placed := map[string]bool{}
	for _, r := range rules {
		if r.Hostname != "" && removed[r.Hostname] {
			continue
		}
		if own, ok := kedgr[r.Hostname]; ok {
			// Once the hostname's rule is in stay, this also drops its other rules.
			if slices.ContainsFunc(stay, func(s cloudflare.Rule) bool { return mayTakeRequestsOf(s.Hostname, r.Hostname) }) {
				continue
			}
			placed[r.Hostname] = true
			r = own
		}
		stay = append(stay, r)
	}
	var out []cloudflare.Rule
	for _, h := range sortedKeys(kedgr) {
		if !placed[h] {
			out = append(out, kedgr[h])
		}
	}
	out = append(append(out, stay...), catchAll)
	return cloudflare.TunnelConfig{Ingress: out, Extra: cfg.Extra}, changes, conflicts
}

// mayTakeRequestsOf reports whether a rule for pattern, whatever its path, can match a request for hostname, a hostname
// from a manifest. In cloudflared (Matches in ingress/rule.go, matchHost in ingress/ingress.go) a rule without a hostname
// matches every host, and "*." matches any number of labels, but not the bare domain. cloudflared also compares the
// lower-case ASCII form of a pattern. This errs on the side of yes: case is ignored, and a pattern with other characters
// may match anything.
func mayTakeRequestsOf(pattern, hostname string) bool {
	pattern = strings.ToLower(pattern)
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok && strings.HasSuffix(hostname, suffix) {
		return true
	}
	return pattern == "" || pattern == hostname || strings.ContainsFunc(pattern, func(r rune) bool { return r > unicode.MaxASCII })
}

// plan reads Cloudflare and state and returns what an apply would do. It changes nothing. removable decides which owned
// routes may be removed.
func (s *ingressSync) plan(ctx context.Context, wants []RouteWant, removable func(state.IngressRoute) bool, replace bool) (ingressWork, error) {
	routes, err := s.c.Store.IngressRoutes(ctx, "")
	if err != nil {
		return ingressWork{}, err
	}
	var work ingressWork
	var accessConflict accessConflicts
	work.Access, err = s.planAccess(ctx, wants, removable, replace)
	if errors.As(err, &accessConflict) {
		err = nil
	}
	if err != nil {
		return ingressWork{}, err
	}
	owned := map[string]state.IngressRoute{}
	removables := map[string]bool{}
	for _, r := range routes {
		owned[r.Hostname] = r
		removables[r.Hostname] = removable(r)
	}
	var cfg cloudflare.TunnelConfig
	target := ""
	if s.st.TunnelID != "" {
		if cfg, err = s.cf.GetConfig(ctx, s.st.AccountID, s.st.TunnelID); err != nil {
			return ingressWork{}, errCloudflareUnavailable
		}
		target = cloudflare.TunnelTarget(s.st.TunnelID)
	}
	s.base = cfg
	merged, changes, conflicts := mergeRoutes(cfg, wants, owned, removables, replace)
	conflicts = append(conflicts, accessConflict...)
	work.Access.PublicGuards = work.Access.leftGuards(wants, merged.Ingress)
	for _, w := range sortedWants(wants) {
		// Protection never silently replaces an Access guard someone else put on the hostname's rule.
		if w.Access != "" && !replace && work.Access.foreignGuard(w, rulesFor(cfg.Ingress, w.Hostname)) {
			conflicts = append(conflicts, "route "+w.Hostname+" has an Access guard Kedgr does not manage")
		}
	}
	wanted := map[string]bool{}
	dnsConflict := map[string]bool{}
	var steps []dnsStep
	for _, w := range sortedWants(wants) {
		wanted[w.Hostname] = true
		step := dnsStep{Want: w}
		if s.st.DNS {
			var prev *state.IngressRoute
			if r, ok := owned[w.Hostname]; ok {
				prev = &r
			}
			var msg string
			if step, msg, err = s.dnsFor(ctx, w, prev, target, replace); err != nil {
				return ingressWork{}, err
			}
			if msg != "" {
				conflicts = append(conflicts, msg)
				dnsConflict[w.Hostname] = true
			}
		}
		steps = append(steps, step)
	}
	for _, h := range sortedKeys(owned) {
		if wanted[h] || !removables[h] {
			continue
		}
		step, err := s.dnsRemoval(ctx, owned[h])
		if err != nil {
			return ingressWork{}, err
		}
		steps = append(steps, step)
	}
	actions := map[string]string{}
	wantOf := map[string]RouteWant{}
	for _, step := range steps {
		actions[step.Want.Hostname] = step.Action
		if !step.remove {
			wantOf[step.Want.Hostname] = step.Want
		}
	}
	kept := []IngressChange{}
	shown := map[string]bool{}
	view := s.c.newRouteView(ctx)
	for _, ch := range changes {
		if dnsConflict[ch.Hostname] {
			continue
		}
		ch.DNS = actions[ch.Hostname]
		// mergeRoutes compares targets only. A kept rule whose guard needs a write changes, though its service does not.
		var rule cloudflare.Rule
		existing := rulesFor(cfg.Ingress, ch.Hostname)
		if len(existing) > 0 {
			rule = existing[0]
		}
		if ch.Previous != "" {
			app, role := ch.App, ch.Role
			if row, ok := owned[ch.Hostname]; ok {
				app, role = row.App, row.Role
			}
			ch.Previous = view.services(ctx, app, role, existing)
		}
		w, isWanted := wantOf[ch.Hostname]
		if w.CustomService {
			ch.Target = view.service(ctx, w.App, w.Role, w.Service)
		}
		if isWanted && ch.Route == "keep" && work.Access.guardWrite(w, rule) {
			ch.Route, ch.Previous = "change", ch.Target
		}
		ch.Access = work.Access.decision(ch.Hostname)
		shown[ch.Hostname] = true
		kept = append(kept, ch)
	}
	notes := work.Access.notes()
	for _, a := range work.Access.Apps {
		// A dropped hostname whose route is already gone, after a cleanup cut short, has no change to carry its decision.
		if a.Dropped && !shown[a.Want.Hostname] {
			notes = append(notes, work.Access.decision(a.Want.Hostname))
		}
	}
	work.Plan = IngressPlan{Tunnel: s.st.TunnelName, TunnelID: s.st.TunnelID, DNS: s.st.DNS, Changes: kept, Conflicts: conflicts, Notes: notes, AccessDigest: work.Access.digest()}
	work.Config, work.DNS = merged, steps
	return work, nil
}

// dnsFor decides the DNS record of one wanted hostname: add, change, adopt or keep it, or report the conflict that
// stops the run. target is the tunnel's address, and is empty while the tunnel does not exist yet.
func (s *ingressSync) dnsFor(ctx context.Context, w RouteWant, prev *state.IngressRoute, target string, replace bool) (dnsStep, string, error) {
	if s.managed.managed {
		if s.managed.accountID != s.st.AccountID || len(s.managed.zones) == 0 {
			return dnsStep{Want: w}, "", errCloudflareReconnect
		}
		if prev != nil && prev.DNSRecordID != "" && prev.ZoneID != "" && !s.managed.zones[prev.ZoneID] {
			return dnsStep{Want: w}, "", errCloudflareReconnect
		}
	}
	zone, err := s.cf.FindZone(ctx, s.st.AccountID, w.Hostname)
	if s.managed.managed {
		switch {
		case errors.Is(err, cloudflare.ErrZoneNotFound) || cloudflare.Refused(err):
			return dnsStep{Want: w}, "", errCloudflareReconnect
		case err != nil:
			return dnsStep{Want: w}, "", errCloudflareUnavailable
		case !s.managed.zones[zone.ID]:
			// Never fall back to a parent zone when the matched zone is not authorized by the managed credential.
			return dnsStep{Want: w}, "", errCloudflareReconnect
		}
		if err := s.checkNoDelegatedSubzone(ctx, zone, w.Hostname); err != nil {
			return dnsStep{Want: w}, "", err
		}
	} else {
		if errors.Is(err, cloudflare.ErrZoneNotFound) {
			return dnsStep{Want: w}, "no Cloudflare zone for " + w.Hostname, nil
		}
		if err != nil {
			return dnsStep{Want: w}, "", errCloudflareUnavailable
		}
	}
	records, err := s.cf.DNSRecords(ctx, zone.ID, w.Hostname)
	if err != nil {
		return dnsStep{Want: w}, "", s.dnsReadError(err)
	}
	if s.managed.managed && !strings.EqualFold(w.Hostname, zone.Name) {
		for _, r := range records {
			if strings.EqualFold(r.Type, "NS") {
				return dnsStep{Want: w}, "", errCloudflareReconnect
			}
		}
	}
	step := dnsStep{Want: w, Zone: zone}
	id := s.c.id()
	if prev != nil && prev.DNSRecordID != "" {
		for i := range records {
			if records[i].ID == prev.DNSRecordID && cloudflare.IsManaged(records[i], id) {
				step.Record = &records[i]
				step.Action = "change"
				if pointsAt(records[i], target) {
					step.Action = "keep"
				}
				return step, "", nil
			}
		}
	}
	if conflict, ok := foreignManagedConflict(w.Hostname, id, records); ok {
		return dnsStep{Want: w}, conflict, nil
	}
	switch {
	case len(records) == 0:
		step.Action = "add"
	case len(records) == 1 && pointsAt(records[0], target):
		step.Record = &records[0]
		step.Action = "adopt"
		if cloudflare.IsManaged(records[0], id) {
			step.Action = "keep"
		}
	case len(records) == 1 && records[0].Type == "CNAME" && cloudflare.IsManaged(records[0], id):
		step.Record = &records[0]
		step.Action = "change"
	case !replace:
		return dnsStep{Want: w}, "DNS name " + w.Hostname + " is used by another record", nil
	case len(records) == 1 && records[0].Type == "CNAME":
		step.Record = &records[0]
		step.Action = "change"
	default:
		step.Action = "add"
		step.Replace = records
	}
	return step, "", nil
}

// foreignManagedConflict reports a conflict when any of records carries Kedgr's managed mark for a different hosted environment.
func foreignManagedConflict(hostname string, id scope.ID, records []cloudflare.DNSRecord) (string, bool) {
	for _, r := range records {
		other, ok := cloudflare.ManagedBy(r)
		if !ok || other == id {
			continue
		}
		return "DNS name " + hostname + " is managed by another hosted environment", true
	}
	return "", false
}

// checkNoDelegatedSubzone refuses writing into a parent zone when an intermediate label between hostname and zone.Name
// is delegated via NS records to a subzone that the restricted managed credential cannot see or authorize.
func (s *ingressSync) checkNoDelegatedSubzone(ctx context.Context, zone cloudflare.Zone, hostname string) error {
	host := strings.ToLower(strings.TrimSuffix(hostname, "."))
	zoneName := strings.ToLower(strings.TrimSuffix(zone.Name, "."))
	if zoneName == "" || host == zoneName || !strings.HasSuffix(host, "."+zoneName) {
		return nil
	}
	prefix := strings.TrimSuffix(host, "."+zoneName)
	labels := strings.Split(prefix, ".")
	// Intermediate labels strictly between host and zoneName (e.g. shop.example.com for api.shop.example.com in example.com).
	for i := 1; i < len(labels); i++ {
		sub := strings.Join(labels[i:], ".") + "." + zoneName
		records, err := s.cf.DNSRecords(ctx, zone.ID, sub)
		if err != nil {
			return s.dnsReadError(err)
		}
		for _, r := range records {
			if strings.EqualFold(r.Type, "NS") {
				return errCloudflareReconnect
			}
		}
	}
	return nil
}

// dnsRemoval plans the end of the record Kedgr keeps for a hostname that is leaving the tunnel: deleted when Kedgr
// created it, released when Kedgr adopted it, which puts the old comment back and keeps the record. A record that is
// missing, not marked as Kedgr's, or not the one Kedgr recorded is left alone.
func (s *ingressSync) dnsRemoval(ctx context.Context, row state.IngressRoute) (dnsStep, error) {
	step := dnsStep{Want: RouteWant{Hostname: row.Hostname, App: row.App, Role: row.Role, Service: row.Service}, Zone: cloudflare.Zone{ID: row.ZoneID}, remove: true}
	if row.DNSRecordID == "" || row.ZoneID == "" {
		return step, nil
	}
	if s.managed.managed && !s.managed.zones[row.ZoneID] {
		return step, errCloudflareReconnect
	}
	records, err := s.cf.DNSRecords(ctx, row.ZoneID, row.Hostname)
	if notFound(err) {
		return step, nil
	}
	if err != nil {
		return step, s.dnsReadError(err)
	}
	for i := range records {
		if records[i].ID == row.DNSRecordID && cloudflare.IsManaged(records[i], s.c.id()) {
			step.Action = "remove"
			if !row.DNSCreated {
				step.Action, step.prior = "release", row.DNSPriorComment
			}
			step.Record = &records[i]
		}
	}
	return step, nil
}

// apply writes the work of a plan. It remembers which Access guards on the tunnel are Kedgr's, prepares the Access
// objects of protected hostnames and stores their session, then writes the tunnel configuration, with every guard in
// place, when it changed, then the DNS records of the wanted hostnames, then the removals, and last the Access cleanup, so
// an application goes only after its rule and record are settled. It writes nothing when the plan has conflicts, and no
// route or record when Access preparation fails. What a write made Kedgr's is stored before the next write that can fail:
// a later run would take an unrecorded rule for somebody else's, and an unrecorded adopted record for Kedgr's own.
func (s *ingressSync) apply(ctx context.Context, work ingressWork) error {
	plan, steps := work.Plan, work.DNS
	if len(plan.Conflicts) > 0 {
		return errIngressConflict
	}
	if err := s.preserveAccessGuards(ctx); err != nil {
		return err
	}
	if err := s.prepareAccess(ctx, &work.Access); err != nil {
		return err
	}
	if err := s.recordSession(ctx); err != nil {
		return err
	}
	cfg, err := work.Access.guardedConfig(work.Config)
	if err != nil {
		return err
	}
	previous, err := s.c.Store.IngressRoutes(ctx, "")
	if err != nil {
		return errIngressState
	}
	before := map[string]state.IngressRoute{}
	for _, r := range previous {
		before[r.Hostname] = r
	}
	routeActions := map[string]string{}
	for _, ch := range plan.Changes {
		routeActions[ch.Hostname] = ch.Route
	}
	if err = s.putRoutes(ctx, cfg); err != nil {
		return err
	}
	for _, st := range steps {
		action := routeActions[st.Want.Hostname]
		if st.remove || action != "add" && action != "change" {
			continue
		}
		if err := s.storeRoute(ctx, before[st.Want.Hostname], action, st, false); err != nil {
			return err
		}
	}
	target := cloudflare.TunnelTarget(s.st.TunnelID)
	for i := range steps {
		st := &steps[i]
		if st.remove {
			continue
		}
		if target == "" && st.Action != "" && st.Action != "keep" {
			return errIngressPublish
		}
		switch st.Action {
		case "add":
			for _, r := range st.Replace {
				if err := s.cf.DeleteDNSRecord(ctx, st.Zone.ID, r.ID); err != nil && !notFound(err) {
					return errIngressPublish
				}
			}
			created, err := s.cf.CreateDNSRecord(ctx, st.Zone.ID, s.record(st.Want.Hostname, target))
			if err != nil {
				return errIngressPublish
			}
			st.Record = &created
		case "change", "adopt":
			if st.Record == nil {
				return errIngressPublish
			}
			if _, err := s.cf.UpdateDNSRecord(ctx, st.Zone.ID, st.Record.ID, s.record(st.Want.Hostname, target)); err != nil {
				return errIngressPublish
			}
		}
		if err := s.storeRoute(ctx, before[st.Want.Hostname], routeActions[st.Want.Hostname], *st, true); err != nil {
			return err
		}
	}
	for _, st := range steps {
		if !st.remove {
			continue
		}
		if st.Action == "remove" && st.Record != nil {
			if err := s.cf.DeleteDNSRecord(ctx, st.Zone.ID, st.Record.ID); err != nil && !notFound(err) {
				return errIngressPublish
			}
		}
		if st.Action == "release" && st.Record != nil {
			// The record goes back to what it was before Kedgr marked it: same name, target and proxying, old comment.
			released := *st.Record
			released.Comment = st.prior
			if _, err := s.cf.UpdateDNSRecord(ctx, st.Zone.ID, st.Record.ID, released); err != nil && !notFound(err) {
				return errIngressPublish
			}
		}
		if err := s.c.Store.DeleteIngressRoute(ctx, s.opID, st.Want.Hostname); err != nil {
			return errIngressState
		}
	}
	return s.finishAccess(ctx, work.Access)
}

// storeRoute records the route of one wanted hostname. before is the row of an earlier run, if any; action is what the
// plan does to the rule. Until the hostname's DNS step is done, its row keeps the DNS fields of before.
func (s *ingressSync) storeRoute(ctx context.Context, before state.IngressRoute, action string, st dnsStep, dnsDone bool) error {
	if action == "change" && guardOnly(s.base, st.Want) {
		action = "keep"
	}
	routeCreated, dnsCreated, prior := ownership(before, action, st)
	route := before
	route.Hostname, route.App, route.Role, route.Service = st.Want.Hostname, st.Want.App, st.Want.Role, st.Want.Service
	route.RouteCreated = routeCreated
	if dnsDone {
		route.ZoneID, route.DNSRecordID, route.DNSCreated, route.DNSPriorComment = "", "", dnsCreated, prior
		if st.Action != "" {
			route.ZoneID = st.Zone.ID
		}
		if st.Record != nil {
			route.DNSRecordID = st.Record.ID
		}
	}
	if err := s.c.Store.SetIngressRoute(ctx, s.opID, route); err != nil {
		return errIngressState
	}
	return nil
}

// ownership decides what Kedgr created for one wanted hostname: the rule, the record, and the comment the record had
// before Kedgr marked it. before is the row of an earlier run, if any; route is what the plan does to the rule. A rule
// or record Kedgr adopted stays adopted across later runs, and anything Kedgr adds, changes or takes over counts as its
// own.
func ownership(before state.IngressRoute, route string, st dnsStep) (routeCreated, dnsCreated bool, prior string) {
	routeCreated = true
	switch route {
	case "adopt":
		routeCreated = false
	case "keep":
		routeCreated = before.Hostname == "" || before.RouteCreated
	}
	dnsCreated = true
	switch {
	case st.Action == "adopt":
		dnsCreated = false
		if st.Record != nil {
			prior = st.Record.Comment
		}
	case (st.Action == "keep" || st.Action == "change") && st.Record != nil && before.DNSRecordID == st.Record.ID:
		dnsCreated, prior = before.DNSCreated, before.DNSPriorComment
	}
	return routeCreated, dnsCreated, prior
}

// record is the DNS record Kedgr writes for a hostname: a proxied CNAME to the tunnel, marked as Kedgr's.
func (s *ingressSync) record(hostname, target string) cloudflare.DNSRecord {
	return cloudflare.DNSRecord{Type: "CNAME", Name: hostname, Content: target, Proxied: true, TTL: 1, Comment: cloudflare.RecordComment(s.c.id())}
}

// routeWants lists the routes of the given apps. An image app's follow its current bindings; one that was never deployed
// has none, so its first deploy can ask for its routes before its release is recorded. A Compose app's hostnames come from
// m, and their targets from the project its applied release runs, on that release's server: a change to the file or the
// placement that was never rolled out must not move a hostname. A failed lookup is an error, never an empty set.
func (c *Controller) routeWants(ctx context.Context, m manifest.Manifest, apps []string) ([]RouteWant, error) {
	if c.Store == nil {
		return nil, errors.New("state unavailable")
	}
	var out []RouteWant
	for _, name := range apps {
		app, ok := m.Apps[name]
		switch {
		case !ok:
		case app.Kind == "image":
			bindings, err := c.Store.Bindings(ctx, name)
			if err != nil {
				return nil, err
			}
			out = append(out, appRouteWants(m, c.Environment, name, bindings)...)
		case app.Kind == "compose" && len(app.Hostnames) > 0:
			applied, compose, err := c.appliedCompose(ctx, name)
			if err != nil {
				return nil, err
			}
			if !compose || applied.NetworkName(c.Environment) != m.NetworkName(c.Environment) {
				return nil, errComposeHostnameTarget
			}
			wants, err := c.liveComposeWants(ctx, applied, name, app.Hostnames)
			if err != nil {
				return nil, err
			}
			out = append(out, wants...)
		}
	}
	return sortedWants(out), nil
}

// appRouteWants lists the routes of one image app for the bindings its release holds: one for every hostname of every
// role. A multi-unit role routes to its shared alias <app>-<role>; a one-unit role routes to the binding of unit 1 when
// bound, and to its manifest name otherwise. Bindings of higher units are never a route target.
func appRouteWants(m manifest.Manifest, environment, name string, bindings []state.Binding) []RouteWant {
	bound := map[string]string{}
	for _, b := range bindings {
		if b.Unit == 1 {
			bound[b.Role] = b.Name
		}
	}
	var out []RouteWant
	for role, r := range m.Apps[name].Roles {
		var service string
		if m.RoleUnits(name, role) > 1 {
			service = name + "-" + role
		} else if service = bound[role]; service == "" {
			service = m.ServiceName(environment, name, role)
		}
		for _, host := range r.Hostnames {
			w := RouteWant{Hostname: host, App: name, Role: role, Service: fmt.Sprintf("http://%s:%d", service, r.Port)}
			if r.Access != nil {
				w.Access = *r.Access
			}
			out = append(out, w)
		}
	}
	return out
}

// deployedApps lists the image and Compose apps that have an applied release, in name order. An app that was never
// deployed is published by its first deploy, not by an ingress apply.
func (c *Controller) deployedApps(ctx context.Context, m manifest.Manifest) ([]string, error) {
	var out []string
	for _, name := range sortedKeys(m.Apps) {
		if kind := m.Apps[name].Kind; kind != "image" && kind != "compose" {
			continue
		}
		if _, err := c.Store.Applied(ctx, name); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		out = append(out, name)
	}
	return out, nil
}

// skippedApp is a Compose app whose routes an ingress apply leaves as they are, because no container can take them now.
type skippedApp struct{ App, Service string } // Service is empty when the applied release itself does not match

func (s skippedApp) note() string {
	if s.Service == "" {
		return "app " + s.App + " is skipped: its applied release does not match the manifest; its hostnames are not updated. Deploy the app, then run kedgr ingress apply again"
	}
	return "app " + s.App + " is skipped: service " + s.Service + " has no running container on the shared network; its hostnames are not updated. Start it or deploy the app, then run kedgr ingress apply again"
}

// wantsFor lists the routes a manifest asks for: the hostnames of the deployed image and Compose apps. A Compose app
// without a usable target for one of its hostnames is skipped as a whole, so none of its routes is judged on half of its
// services. Any other failure, a failed lookup included, is an error.
func (c *Controller) wantsFor(ctx context.Context, m manifest.Manifest) ([]RouteWant, []skippedApp, error) {
	apps, err := c.deployedApps(ctx, m)
	if err != nil {
		return nil, nil, err
	}
	var out []RouteWant
	var skipped []skippedApp
	for _, app := range apps {
		wants, err := c.routeWants(ctx, m, []string{app})
		if errors.Is(err, errComposeHostnameTarget) {
			var target composeTargetError
			errors.As(err, &target)
			skipped = append(skipped, skippedApp{App: app, Service: target.service})
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		out = append(out, wants...)
	}
	return sortedWants(out), skipped, nil
}

// pointsAt reports whether r is a proxied CNAME to the tunnel's address.
func pointsAt(r cloudflare.DNSRecord, target string) bool {
	return target != "" && r.Type == "CNAME" && r.Content == target && r.Proxied
}

// dnsReadError maps HTTP 403 Forbidden DNS reads under a managed credential to errCloudflareReconnect while
// leaving outages and manual credentials on errCloudflareUnavailable.
func (s *ingressSync) dnsReadError(err error) error {
	var api *cloudflare.APIError
	if s.managed.managed && errors.As(err, &api) && api.Status == http.StatusForbidden {
		return errCloudflareReconnect
	}
	return errCloudflareUnavailable
}

// notFound reports whether err is Cloudflare's answer that the object does not exist.
func notFound(err error) bool {
	var api *cloudflare.APIError
	return errors.As(err, &api) && api.Status == http.StatusNotFound
}

// rulesFor returns the rules of rules whose hostname is hostname, in order.
func rulesFor(rules []cloudflare.Rule, hostname string) []cloudflare.Rule {
	var out []cloudflare.Rule
	for _, r := range rules {
		if r.Hostname == hostname {
			out = append(out, r)
		}
	}
	return out
}

// servicesOf lists the distinct services of rules, in order, as one value for a change's previous service.
func servicesOf(rules []cloudflare.Rule) string {
	var services []string
	for _, r := range rules {
		seen := false
		for _, s := range services {
			if s == r.Service {
				seen = true
			}
		}
		if !seen {
			services = append(services, r.Service)
		}
	}
	return strings.Join(services, ", ")
}

// sortedWants returns a copy of wants ordered by hostname.
func sortedWants(wants []RouteWant) []RouteWant {
	out := append([]RouteWant(nil), wants...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// sortChanges orders changes by hostname.
func sortChanges(changes []IngressChange) {
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Hostname < changes[j].Hostname })
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
