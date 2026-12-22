package agent

import (
	"context"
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
			result := vulnerabilityResults(assessments)
			taskReason := ""
			if i := slices.IndexFunc(assessments, func(a trivy.Assessment) bool { return a.TaskReason != "" }); i >= 0 {
				taskReason = assessments[i].TaskReason
			}
			if result.State != monitor.Unknown {
				if !complete && prior.State == monitor.Critical && result.State == monitor.Warning {
					result.State = monitor.Critical
					result.Detail = trivyIncompleteDetail("previous assessment incident still open; "+result.Detail, taskReason, trivy.MaxDetailBytes)
				}
				return result
			}
			if prior.State == monitor.Warning || prior.State == monitor.Critical {
				return monitor.Result{State: prior.State, Detail: trivyIncompleteDetail(prior.Detail, taskReason, trivy.MaxDetailBytes)}
			}
			if taskReason != "" {
				return result
			}
			return monitor.Result{State: monitor.Unknown, Detail: "coverage incomplete; awaiting scan"}
		}))
	}
	slices.SortFunc(out, func(a, b monitor.Check) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

func vulnerabilityResults(assessments []trivy.Assessment) monitor.Result {
	if len(assessments) == 0 {
		return monitor.Result{State: monitor.Unknown}
	}
	if len(assessments) == 1 {
		return vulnerabilityResult(assessments[0])
	}
	slices.SortFunc(assessments, func(a, b trivy.Assessment) int { return strings.Compare(a.Workload.Kind, b.Workload.Kind) })
	result := monitor.Result{State: monitor.OK}
	parts := make([]string, 0, len(assessments))
	// Give each kind room so an earlier section cannot truncate the later finding.
	limit := (trivy.MaxDetailBytes - 2*(len(assessments)-1)) / len(assessments)
	for _, a := range assessments {
		current := vulnerabilityResult(a)
		switch {
		case current.State == monitor.Critical,
			current.State == monitor.Warning && result.State != monitor.Critical,
			current.State == monitor.Unknown && result.State == monitor.OK:
			result.State = current.State
		}
		detail := a.Workload.Kind + ": " + current.Detail
		if a.TaskReason != "" {
			detail = trivyIncompleteDetail(detail, a.TaskReason, limit)
		}
		parts = append(parts, trivyBoundDetail(detail, limit))
	}
	result.Detail = strings.Join(parts, "; ")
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

func vulnerabilityResult(a trivy.Assessment) monitor.Result {
	detail := trivy.Detail(a.Findings, !a.Complete)
	if a.Retained != nil {
		ids := make([]string, 0, len(a.Retained.ImageIDs))
		for _, id := range a.Retained.ImageIDs {
			ids = append(ids, trivyImagePrefix(id))
		}
		detail = "previous image " + strings.Join(ids, ", ") + " incident still open"
		if len(a.PendingIDs) > 0 {
			pending := make([]string, 0, len(a.PendingIDs))
			for _, id := range a.PendingIDs {
				pending = append(pending, trivyImagePrefix(id))
			}
			detail += "; replacement " + strings.Join(pending, ", ") + " awaiting scan"
		}
		detail += "; " + trivy.Detail(a.Findings, true)
	}
	if a.TaskReason != "" {
		detail = trivyIncompleteDetail(detail, a.TaskReason, trivy.MaxDetailBytes)
	}
	return monitor.Result{State: a.Severity(), Detail: trivyCheckDetail(detail)}
}

// trivyIncompleteDetail bounds detail to limit and keeps the coverage note and reason, which truncation would otherwise cut.
// detail can be a stored one that already holds the note or an earlier reason.
func trivyIncompleteDetail(detail, reason string, limit int) string {
	const note = "coverage incomplete"
	for _, earlier := range []string{trivy.TaskInventoryUnavailable, trivy.UnregisteredNode, trivy.RetirementUnconfirmed} {
		detail = strings.ReplaceAll(detail, "; "+earlier, "")
	}
	detail = strings.TrimSuffix(detail, "; "+note)
	suffix := ""
	if reason != "" {
		suffix = "; " + reason
	}
	if bounded := trivyBoundDetail(detail, limit-len(suffix)); strings.Contains(bounded, note) {
		return bounded + suffix
	}
	suffix = "; " + note + suffix
	return trivyBoundDetail(detail, limit-len(suffix)) + suffix
}

func trivyImagePrefix(id string) string {
	hex, ok := strings.CutPrefix(id, "sha256:")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return "unknown"
	}
	return hex[:12]
}

func trivyCheckDetail(detail string) string {
	return trivyBoundDetail(detail, trivy.MaxDetailBytes)
}

func trivyBoundDetail(detail string, limit int) string {
	detail = cleanText(detail, limit)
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
