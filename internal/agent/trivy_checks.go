package agent

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/engine"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

func (w *Monitoring) vulnerabilityChecks(ctx context.Context) ([]monitor.Check, error) {
	out := []monitor.Check{}
	if w.trivySnapshot == nil {
		return out, nil
	}
	stored, err := w.store.Checks(ctx)
	if err != nil {
		return nil, err
	}
	cp := w.trivySnapshot()
	workloads := map[string]bool{}
	for _, a := range cp.Assessments {
		if a.Workload.Project == w.cfg.Project && a.Workload.Environment == w.cfg.Environment {
			workloads["vulnerabilities:"+a.Workload.Name()] = true
		}
	}
	previous := map[string]state.CheckState{}
	for _, row := range stored {
		if !strings.HasPrefix(row.Name, "vulnerabilities:") {
			continue
		}
		previous[row.Name] = row
		if _, exists := workloads[row.Name]; !exists && !trivyCoverageComplete(cp) {
			workloads[row.Name] = true
		}
	}
	for name := range workloads {
		prior := previous[name]
		out = append(out, monitor.NewFunc(name, time.Minute, 1, func(context.Context) monitor.Result {
			latest := w.trivySnapshot()
			assessments := []trivy.Assessment{}
			covered := trivyCoverageComplete(latest)
			complete := covered
			for _, a := range latest.Assessments {
				if a.Workload.Project != w.cfg.Project || a.Workload.Environment != w.cfg.Environment || "vulnerabilities:"+a.Workload.Name() != name {
					continue
				}
				if !covered {
					a.Complete = false
				}
				complete = complete && a.Complete
				assessments = append(assessments, a)
			}
			slices.SortFunc(assessments, func(a, b trivy.Assessment) int { return strings.Compare(a.Workload.Kind, b.Workload.Kind) })
			result := vulnerabilityResults(assessments)
			if result.State != monitor.Unknown {
				if !complete && prior.State == monitor.Critical && result.State == monitor.Warning {
					return monitor.Result{State: monitor.Critical, Detail: vulnerabilityDetail("previous assessment incident still open; ", assessments)}
				}
				return result
			}
			if prior.State == monitor.Warning || prior.State == monitor.Critical {
				text := vulnerabilityNotesSuffix.ReplaceAllString(prior.Detail, "")
				return monitor.Result{State: prior.State, Detail: joinVulnerabilityDetail("", []string{text}, vulnerabilityNotes(assessments))}
			}
			if slices.ContainsFunc(assessments, func(a trivy.Assessment) bool { return a.TaskReason != "" }) {
				return result
			}
			return monitor.Result{State: monitor.Unknown, Detail: vulnerabilityIncomplete + "; awaiting scan"}
		}))
	}
	slices.SortFunc(out, func(a, b monitor.Check) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// vulnerabilityResults combines the assessments of one workload, at most one per kind and in the order of their kinds.
func vulnerabilityResults(assessments []trivy.Assessment) monitor.Result {
	if len(assessments) == 0 {
		return monitor.Result{State: monitor.Unknown}
	}
	result := monitor.Result{State: monitor.OK, Detail: vulnerabilityDetail("", assessments)}
	for _, a := range assessments {
		switch state := a.Severity(); {
		case state == monitor.Critical,
			state == monitor.Warning && result.State != monitor.Critical,
			state == monitor.Unknown && result.State == monitor.OK:
			result.State = state
		}
	}
	return result
}

func trivyCoverageComplete(cp trivy.Checkpoint) bool {
	if len(cp.Coverage) == 0 {
		return false
	}
	now := trivy.Now()
	for _, cov := range cp.Coverage {
		covered := cov.Status == trivy.Succeeded
		if cov.Status == trivy.Running {
			for _, contribution := range cp.Contributions {
				if contribution.Server == cov.Server && contribution.NodeID == cov.NodeID && contribution.Report.Status == trivy.Succeeded &&
					(cov.RequireAfter.IsZero() || contribution.Report.Slot.After(cov.RequireAfter)) && !now.After(contribution.Report.EffectiveNext().Add(trivy.RunBudget)) {
					covered = true
					break
				}
			}
		}
		if !covered || (!cov.Next.IsZero() && now.After(cov.Next.Add(trivy.RunBudget))) {
			return false
		}
	}
	return true
}

// A detail is the findings of each kind followed by generated notes. Findings can contain any text, including that of a
// note, so the two stay apart until joinVulnerabilityDetail, and only the end of a stored detail is read back as notes.
const vulnerabilityIncomplete = "coverage incomplete"

var vulnerabilityNotesSuffix = regexp.MustCompile(`(; ((image|compose): )?` + vulnerabilityIncomplete +
	`(; (` + trivy.TaskInventoryUnavailable + `|` + trivy.UnregisteredNode + `|` + trivy.RetirementUnconfirmed + `))?)+$`)

func vulnerabilityDetail(prefix string, assessments []trivy.Assessment) string {
	texts := make([]string, 0, len(assessments))
	for _, a := range assessments {
		texts = append(texts, vulnerabilityKind(a, assessments)+vulnerabilityText(a))
	}
	return joinVulnerabilityDetail(prefix, texts, vulnerabilityNotes(assessments))
}

func vulnerabilityText(a trivy.Assessment) string {
	text := trivy.Detail(a.Findings, false)
	if a.Retained == nil {
		return text
	}
	retained := "previous image " + trivyImagePrefixes(a.Retained.ImageIDs) + " incident still open; "
	if len(a.PendingIDs) > 0 {
		retained += "replacement " + trivyImagePrefixes(a.PendingIDs) + " awaiting scan; "
	}
	return retained + text
}

// vulnerabilityNotes names each incomplete assessment and its reason. Without any assessment, coverage is incomplete.
func vulnerabilityNotes(assessments []trivy.Assessment) string {
	notes := ""
	for _, a := range assessments {
		if a.Complete && a.Retained == nil && a.TaskReason == "" {
			continue
		}
		notes += "; " + vulnerabilityKind(a, assessments) + vulnerabilityIncomplete
		if a.TaskReason != "" {
			notes += "; " + a.TaskReason
		}
	}
	if len(assessments) == 0 {
		return "; " + vulnerabilityIncomplete
	}
	return notes
}

// vulnerabilityKind labels a's part of a detail that covers several kinds.
func vulnerabilityKind(a trivy.Assessment, assessments []trivy.Assessment) string {
	if len(assessments) == 1 {
		return ""
	}
	return a.Workload.Kind + ": "
}

// joinVulnerabilityDetail shortens only texts, each to an equal share, so that neither a note nor a later kind is cut off.
func joinVulnerabilityDetail(prefix string, texts []string, notes string) string {
	limit := (trivy.MaxDetailBytes - len(prefix) - len(notes) - 2*(len(texts)-1)) / len(texts)
	bounded := make([]string, 0, len(texts))
	for _, text := range texts {
		bounded = append(bounded, trivyBoundDetail(text, limit))
	}
	return prefix + strings.Join(bounded, "; ") + notes
}

func trivyImagePrefixes(ids []string) string {
	prefixes := make([]string, 0, len(ids))
	for _, id := range ids {
		prefixes = append(prefixes, trivyImagePrefix(id))
	}
	return strings.Join(prefixes, ", ")
}

func trivyImagePrefix(id string) string {
	hex, ok := strings.CutPrefix(id, "sha256:")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return "unknown"
	}
	return hex[:12]
}

// trivyBoundDetail ends a shortened detail in "...", so the cut cannot leave text that reads as a generated note.
func trivyBoundDetail(detail string, limit int) string {
	detail = cleanText(detail, len(detail))
	if len(detail) <= limit {
		return detail
	}
	cut := limit - 3
	for cut > 0 && !utf8.RuneStart(detail[cut]) {
		cut--
	}
	return detail[:cut] + "..."
}

func (c *Cluster) trivyChecks() ([]monitor.Check, bool) {
	out := []monitor.Check{}
	if c.trivySnapshot == nil {
		return out, true
	}
	expected := map[string]string{c.hostname: ""}
	complete := true
	var names *engine.Resolver
	if c.shared.Engine != nil && c.shared.Engine.Hosts() != nil {
		names = c.shared.Engine.Hosts().Resolver()
	}
	ctx, cancel := context.WithTimeout(context.Background(), trivyStoreTimeout)
	defer cancel()
	if c.store == nil {
		complete = false
	} else if registrations, err := c.store.Servers(ctx); err != nil {
		complete = false
	} else {
		for _, registration := range registrations {
			if names == nil {
				complete = false
				continue
			}
			name, err := names.ServerOf(ctx, registration.NodeID)
			if err != nil || name == "" {
				complete = false
				continue
			}
			expected[name] = registration.NodeID
		}
	}
	for server, nodeID := range expected {
		out = append(out, monitor.NewFunc("trivy:"+server, time.Minute, 1, func(context.Context) monitor.Result {
			for _, cov := range c.trivySnapshot().Coverage {
				if cov.Server == server && (nodeID == "" || cov.NodeID == nodeID) {
					return trivyHealth(cov, trivy.Now())
				}
			}
			return trivyHealth(trivy.Coverage{Status: trivy.Pending}, trivy.Now())
		}))
	}
	slices.SortFunc(out, func(a, b monitor.Check) int { return strings.Compare(a.Name(), b.Name()) })
	return out, complete
}

func trivyHealth(c trivy.Coverage, now time.Time) monitor.Result {
	state, reason := monitor.Unknown, "pending"
	switch {
	case c.Status == trivy.Failed:
		state, reason = monitor.Warning, "coverage unavailable"
		switch c.Reason {
		case trivyscan.ReasonInventory, trivyscan.ReasonOwnershipUnavailable, trivyscan.ReasonPriority, trivyscan.ReasonDatabase, trivyscan.ReasonTimeout, trivyscan.ReasonInvalidReport, trivyscan.ReasonOutputLimit, trivyscan.ReasonInterruptedRun, trivyscan.ReasonUnavailableStorage,
			"disconnected", "refused", "mismatch", "incompatible node", "unregistered", "missing report", "stale inventory", "overdue", "fresh scan required", "stale report", "conflicting report":
			reason = c.Reason
		}
	case !c.Next.IsZero() && now.After(c.Next.Add(trivy.RunBudget)):
		state, reason = monitor.Warning, "overdue"
	case c.Status == trivy.Succeeded && (c.LastSuccess.IsZero() || c.Next.IsZero()):
		state, reason = monitor.Warning, "invalid report"
	case c.Status == trivy.Succeeded && !c.RequireAfter.IsZero():
		state, reason = monitor.Warning, "fresh scan required"
	case c.Status == trivy.Succeeded:
		state, reason = monitor.OK, "coverage complete"
	case c.Status == trivy.Running:
		reason = "scan running"
	case c.Status != trivy.Pending:
		state, reason = monitor.Warning, "invalid report"
	}
	last, next := "never", "pending"
	if !c.LastSuccess.IsZero() {
		last = c.LastSuccess.UTC().Format(time.RFC3339)
	}
	if !c.Next.IsZero() {
		next = c.Next.UTC().Format(time.RFC3339)
	}
	return monitor.Result{State: state, Detail: reason + "; last success " + last + "; next run " + next}
}
