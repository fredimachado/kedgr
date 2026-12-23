package trivy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"kedgr/internal/dockername"
	"kedgr/internal/manifest"
	"kedgr/internal/observation"
	"kedgr/internal/strictjson"
)

// RunBudget is the bounded daily scan runtime used to determine when an
// expected report becomes overdue.
const RunBudget = time.Hour

// MaxInventoryAge bounds how old a collection's fresh inventory may be.
const MaxInventoryAge = 2 * time.Minute

const (
	severityCritical = "critical"
	severityWarning  = "warning"
	severityOK       = "ok"
	severityUnknown  = "unknown"
	maxReasonBytes   = 128
)

// The task-evidence reasons a check may show. TaskInventoryUnavailable is the reason of engine.ObserveServiceTasks.
const (
	TaskInventoryUnavailable = "task inventory unavailable"
	UnregisteredNode         = "unregistered swarm node"
	RetirementUnconfirmed    = "retirement unconfirmed"
)

type RetainedIncident struct {
	Severity string   `json:"severity"`
	ImageIDs []string `json:"image_ids"`
}

type Assessment struct {
	LastOwners []Owner           `json:"last_owners,omitempty"`
	Workload   Workload          `json:"workload"`
	Findings   []Affected        `json:"findings"`
	PendingIDs []string          `json:"pending_ids"`
	Retained   *RetainedIncident `json:"retained,omitempty"`
	Complete   bool              `json:"complete"`
	AssessedAt time.Time         `json:"assessed_at"`
	// TaskReason is why the last merge could not confirm the workload's tasks: one of the task-evidence reasons, or empty.
	// It is not stored, so a restored assessment has none until the next merge.
	TaskReason string `json:"-"`
}

type Coverage struct {
	Server string `json:"server"`
	NodeID string `json:"node_id"`
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Slot and Next describe the last valid report observed, including a running scan.
	Slot           time.Time `json:"slot,omitzero"`
	ObservedStatus Status    `json:"observed_status,omitempty"`
	ReportHash     string    `json:"report_hash,omitempty"`
	LastSuccess    time.Time `json:"last_success"`
	Next           time.Time `json:"next"`
	RequireAfter   time.Time `json:"require_after"`
}

type Contribution struct {
	Server string `json:"server"`
	NodeID string `json:"node_id"`
	Report Report `json:"report"`
}

type Checkpoint struct {
	Version       int            `json:"version"`
	Contributions []Contribution `json:"contributions"`
	Assessments   []Assessment   `json:"assessments"`
	Coverage      []Coverage     `json:"coverage"`
}

type Observation struct {
	AwaitingFirstReport bool
	Server              string
	NodeID              string
	Report              *Report
	Inventory           *InventorySnapshot
	Reason              string
}

type Gap struct {
	Workload Workload
	NodeID   string
	Reason   string
}

type Evidence struct {
	// Retirement reports whether anything of a workload that has no current owner may still run on behalf of its last
	// owners. Only proven absence lets Merge drop the assessment, so a missing entry keeps it.
	Retirement map[Workload]observation.Observation[struct{}]
	Servers    []Observation
	Owners     []Owner
	// DepartedOwners were current when the collection began and no longer when it ended. They give no authority to
	// scan or assess: Merge only records them as the last owners of a workload that has no earlier ones.
	DepartedOwners    []Owner
	Gaps              []Gap
	OwnershipComplete bool
}

var (
	errCheckpoint = errors.New("invalid trivy checkpoint")
	errEvidence   = errors.New("invalid trivy evidence")
)

func checkSeverityRank(sev string) int {
	switch sev {
	case severityCritical:
		return 2
	case severityWarning:
		return 1
	default:
		return 0
	}
}

func findingsSeverity(findings []Affected) string {
	sev := ""
	for _, af := range findings {
		if !Actionable(af.Finding.Severity, af.Finding.Fixed) {
			continue
		}
		if af.Finding.Severity == "CRITICAL" {
			return severityCritical
		}
		sev = severityWarning
	}
	return sev
}

// Severity returns the check state implied by current findings, any retained
// unresolved incident, and assessment completeness.
func (a Assessment) Severity() string {
	sev := findingsSeverity(a.Findings)
	if a.Retained != nil && checkSeverityRank(a.Retained.Severity) > checkSeverityRank(sev) {
		sev = a.Retained.Severity
	}
	if sev != "" {
		return sev
	}
	if a.Complete && len(a.PendingIDs) == 0 {
		return severityOK
	}
	return severityUnknown
}

type serverState struct {
	observedWorkloads map[Workload]bool
	server            string
	nodeID            string
	prevServerName    string
	hasContrib        bool
	contrib           Contribution
	retainedImages    []Image
	retainedAt        time.Time
	evidenceAt        time.Time
	coverage          Coverage
	invValid          bool
	healthy           bool
	currentPairs      map[Workload]map[string]bool
	assessedPairs     map[RunningPair][]Finding
}

// Merge reconciles server reports, fresh current inventories, ownership, and
// coverage gaps into a new immutable checkpoint without mutating previous.
func Merge(previous Checkpoint, evidence Evidence, now time.Time) (Checkpoint, error) {
	if now.IsZero() {
		return Checkpoint{}, errEvidence
	}
	if !isEmptyCheckpoint(previous) {
		if err := validateCheckpoint(previous, now.Add(ClockSkew)); err != nil {
			return Checkpoint{}, err
		}
	}
	if err := validateEvidenceInputs(evidence); err != nil {
		return Checkpoint{}, err
	}

	prevContribs := make(map[string]Contribution, len(previous.Contributions))
	prevSlotByServer := make(map[string]time.Time, len(previous.Contributions))
	prevNodeByServer := make(map[string]string, len(previous.Contributions))
	for _, c := range previous.Contributions {
		prevContribs[c.NodeID] = c
		if c.Report.Slot.After(prevSlotByServer[c.Server]) {
			prevSlotByServer[c.Server] = c.Report.Slot
			prevNodeByServer[c.Server] = c.NodeID
		}
	}
	prevCovs := make(map[string]Coverage, len(previous.Coverage))
	for _, c := range previous.Coverage {
		prevCovs[c.NodeID] = c
		if c.Slot.After(prevSlotByServer[c.Server]) {
			prevSlotByServer[c.Server] = c.Slot
			prevNodeByServer[c.Server] = c.NodeID
		}
		if c.RequireAfter.After(prevSlotByServer[c.Server]) {
			prevSlotByServer[c.Server] = c.RequireAfter
			prevNodeByServer[c.Server] = c.NodeID
		}
	}
	prevAssess := make(map[Workload]Assessment, len(previous.Assessments))
	for _, a := range previous.Assessments {
		prevAssess[a.Workload] = a
	}

	servers := make([]serverState, 0, len(evidence.Servers))
	allServersHealthy := true
	for _, obs := range evidence.Servers {
		prevC, hasPrevC := prevContribs[obs.NodeID]
		prevV, hasPrevV := prevCovs[obs.NodeID]
		identityReqAfter := time.Time{}
		if prevNode, ok := prevNodeByServer[obs.Server]; ok && prevNode != obs.NodeID {
			identityReqAfter = prevSlotByServer[obs.Server]
		}
		st := evaluateServer(obs, prevC, hasPrevC, prevV, hasPrevV, identityReqAfter, evidence.Owners, now)
		if !st.healthy {
			allServersHealthy = false
		}
		servers = append(servers, st)
	}

	candidates := collectWorkloads(prevAssess, evidence.Owners, evidence.Gaps, servers)

	out := Checkpoint{
		Version:       1,
		Contributions: make([]Contribution, 0, len(servers)),
		Assessments:   make([]Assessment, 0, len(candidates)),
		Coverage:      make([]Coverage, 0, len(servers)),
	}
	for _, srv := range servers {
		if srv.hasContrib {
			out.Contributions = append(out.Contributions, cloneContribution(srv.contrib))
		}
		out.Coverage = append(out.Coverage, srv.coverage)
	}

	for _, w := range candidates {
		a, keep := assessWorkload(w, prevAssess, servers, evidence, allServersHealthy)
		if keep {
			out.Assessments = append(out.Assessments, a)
		}
	}

	sortCheckpoint(&out)
	if !withinBytes(out, MaxCheckpointBytes) {
		return Checkpoint{}, errCheckpoint
	}
	return out, nil
}

func isEmptyCheckpoint(cp Checkpoint) bool {
	return cp.Version == 0 && len(cp.Contributions) == 0 && len(cp.Assessments) == 0 && len(cp.Coverage) == 0
}

func validateEvidenceInputs(ev Evidence) error {
	seenNodes := make(map[string]bool, len(ev.Servers))
	for _, obs := range ev.Servers {
		if !validServer(obs.Server, obs.NodeID) || seenNodes[obs.NodeID] {
			return errEvidence
		}
		seenNodes[obs.NodeID] = true
	}
	for _, o := range ev.Owners {
		if !validWorkload(o.Workload, true) {
			return errEvidence
		}
	}
	for _, g := range ev.Gaps {
		if !validWorkload(g.Workload, true) {
			return errEvidence
		}
	}
	return nil
}

func evaluateServer(obs Observation, prevC Contribution, hasPrevC bool, prevV Coverage, hasPrevV bool, identityReqAfter time.Time, owners []Owner, now time.Time) serverState {
	st := serverState{
		server:            obs.Server,
		nodeID:            obs.NodeID,
		hasContrib:        hasPrevC,
		currentPairs:      map[Workload]map[string]bool{},
		observedWorkloads: map[Workload]bool{},
		assessedPairs:     map[RunningPair][]Finding{},
	}
	if hasPrevV {
		st.prevServerName = prevV.Server
	} else if hasPrevC {
		st.prevServerName = prevC.Server
	}
	if hasPrevC {
		st.contrib = renamedContribution(prevC, obs.Server)
	}

	comparison := prevV
	if hasPrevC && prevC.Report.Slot.After(comparison.Slot) {
		comparison.Slot = prevC.Report.Slot
		comparison.ObservedStatus = Succeeded
		comparison.ReportHash = ""
	}
	if hasPrevC && comparison.Slot.Equal(prevC.Report.Slot) && comparison.ReportHash == "" &&
		(comparison.ObservedStatus == "" || comparison.ObservedStatus == Succeeded) {
		comparison.ObservedStatus = Succeeded
		comparison.ReportHash, _ = reportHash(prevC.Report) //nolint:errcheck // Checkpoint validation already marshaled this contribution successfully.
	}
	reqAfter := time.Time{}
	lastSuccess := time.Time{}
	nextSlot := time.Time{}
	observedSlot := time.Time{}
	if hasPrevV {
		reqAfter = prevV.RequireAfter
		lastSuccess = prevV.LastSuccess
		nextSlot = prevV.Next
		observedSlot = prevV.Slot
	}
	if identityReqAfter.After(reqAfter) {
		reqAfter = identityReqAfter
	}
	if hasPrevC && prevC.Report.LastSuccess.After(lastSuccess) {
		lastSuccess = prevC.Report.LastSuccess
	}
	if hasPrevC && nextSlot.IsZero() {
		nextSlot = prevC.Report.EffectiveNext()
	}
	if observedSlot.IsZero() && hasPrevC && (!hasPrevV || prevV.Status == Succeeded || prevV.ObservedStatus == Succeeded) {
		observedSlot = prevC.Report.Slot
	}
	nextPassed := !nextSlot.IsZero() && !now.Before(nextSlot)
	wasFailed := hasPrevV && prevV.Status == Failed

	if obs.Reason == "" && obs.Inventory != nil &&
		obs.Inventory.NodeID == obs.NodeID && obs.Inventory.Server == obs.Server &&
		ValidateInventory(*obs.Inventory, now.Add(ClockSkew)) == nil &&
		now.Sub(obs.Inventory.ObservedAt) <= MaxInventoryAge {
		st.invValid = true
		for _, pair := range obs.Inventory.Pairs {
			st.observedWorkloads[pair.Workload] = true
			if !admittedByOwners(pair.Workload, owners) {
				continue
			}
			imgs := st.currentPairs[pair.Workload]
			if imgs == nil {
				imgs = map[string]bool{}
				st.currentPairs[pair.Workload] = imgs
			}
			imgs[pair.ImageID] = true
		}
	}

	disconnect := func(reason string, next time.Time) {
		if nextPassed && observedSlot.After(reqAfter) {
			reqAfter = observedSlot
		}
		if next.IsZero() {
			next = nextSlot
		}
		st.coverage = Coverage{
			Server:         obs.Server,
			NodeID:         obs.NodeID,
			Status:         Failed,
			Reason:         safeReason(reason, "disconnected"),
			Slot:           observedSlot,
			ObservedStatus: prevV.ObservedStatus,
			ReportHash:     prevV.ReportHash,
			LastSuccess:    lastSuccess,
			Next:           next,
			RequireAfter:   reqAfter,
		}
		st.healthy = false
	}

	switch {
	case obs.AwaitingFirstReport && !hasPrevC && observedSlot.IsZero() && nextSlot.IsZero() && lastSuccess.IsZero() && prevV.ObservedStatus == "" && prevV.ReportHash == "":
		st.coverage = Coverage{Server: obs.Server, NodeID: obs.NodeID, Status: Pending, RequireAfter: reqAfter}
		st.healthy = false
	case obs.Reason != "":
		disconnect(obs.Reason, nextSlot)
	case obs.Report == nil:
		disconnect("missing report", nextSlot)
	case obs.Report.NodeID != obs.NodeID || obs.Report.Server != obs.Server || ValidateReport(*obs.Report, now.Add(ClockSkew)) != nil:
		disconnect("invalid report", nextSlot)
	case !st.invValid:
		disconnect("stale inventory", nextSlot)
	default:
		hash, reason := acceptReport(comparison, *obs.Report)
		if reason != "" {
			barrier := reqAfter
			disconnect(reason, nextSlot)
			st.coverage.RequireAfter = barrier
			st.invValid = false
			st.currentPairs = map[Workload]map[string]bool{}
		} else {
			if wasFailed && nextPassed && observedSlot.After(reqAfter) {
				reqAfter = observedSlot
			}
			applyValidReport(&st, *obs.Report, hasPrevC, prevC, observedSlot, wasFailed, reqAfter, lastSuccess, now)
			st.coverage.Slot = obs.Report.Slot.UTC()
			st.coverage.Next = obs.Report.EffectiveNext().UTC()
			st.coverage.LastSuccess = st.coverage.LastSuccess.UTC()
			st.coverage.ObservedStatus = obs.Report.Status
			st.coverage.ReportHash = hash
		}
	}

	var evidenceImages []Image
	if st.hasContrib {
		evidenceImages = st.contrib.Report.Images
		st.evidenceAt = st.contrib.Report.LastSuccess
	} else if len(st.retainedImages) > 0 {
		evidenceImages = st.retainedImages
		st.evidenceAt = st.retainedAt
	}
	for _, im := range evidenceImages {
		for _, w := range im.Owners {
			st.assessedPairs[RunningPair{Workload: w, ImageID: im.ID}] = im.Findings
		}
	}
	return st
}

func reportHash(r Report) (string, error) {
	r.Server = ""
	r.ScheduledNext = time.Time{}
	r.Slot, r.Finished, r.Next, r.LastSuccess = r.Slot.UTC(), r.Finished.UTC(), r.Next.UTC(), r.LastSuccess.UTC()
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func acceptReport(previous Coverage, r Report) (string, string) {
	hash, err := reportHash(r)
	if err != nil {
		return "", "invalid report"
	}
	if r.Status == Pending {
		if !previous.Slot.IsZero() {
			return "", "stale report"
		}
		return hash, ""
	}
	if r.Slot.Before(previous.Slot) {
		return "", "stale report"
	}
	if !r.Slot.Equal(previous.Slot) {
		return hash, ""
	}
	if previous.ReportHash == hash {
		return hash, ""
	}
	if previous.ObservedStatus == Running && (r.Status == Succeeded || r.Status == Failed) {
		return hash, ""
	}
	if previous.ReportHash == "" && (previous.ObservedStatus == "" || previous.ObservedStatus == r.Status) {
		return hash, ""
	}
	return "", "conflicting report"
}

func applyValidReport(st *serverState, r Report, hasPrevC bool, prevC Contribution, observedSlot time.Time, wasFailed bool, reqAfter, lastSuccess, now time.Time) {
	if wasFailed && !r.Slot.Equal(observedSlot) && observedSlot.After(reqAfter) {
		reqAfter = observedSlot
	}
	switch r.Status {
	case Pending:
		if now.After(r.EffectiveNext().Add(RunBudget)) {
			st.coverage = Coverage{
				Server:       st.server,
				NodeID:       st.nodeID,
				Status:       Failed,
				Reason:       "overdue",
				LastSuccess:  lastSuccess,
				Next:         r.EffectiveNext(),
				RequireAfter: reqAfter,
			}
		} else {
			st.coverage = Coverage{
				Server:       st.server,
				NodeID:       st.nodeID,
				Status:       Pending,
				LastSuccess:  lastSuccess,
				Next:         r.EffectiveNext(),
				RequireAfter: reqAfter,
			}
		}
		st.healthy = false

	case Failed:
		if !hasPrevC && !r.LastSuccess.IsZero() && len(r.Images) > 0 {
			st.retainedImages = r.Images
			st.retainedAt = r.LastSuccess.UTC()
		}
		if r.LastSuccess.After(lastSuccess) {
			lastSuccess = r.LastSuccess
		}
		st.coverage = Coverage{
			Server:       st.server,
			NodeID:       st.nodeID,
			Status:       Failed,
			Reason:       r.Reason,
			LastSuccess:  lastSuccess,
			Next:         r.EffectiveNext(),
			RequireAfter: reqAfter,
		}
		st.healthy = false

	case Running:
		if !hasPrevC && !r.LastSuccess.IsZero() && len(r.Images) > 0 {
			st.retainedImages = r.Images
			st.retainedAt = r.LastSuccess.UTC()
		}
		if r.LastSuccess.After(lastSuccess) {
			lastSuccess = r.LastSuccess
		}
		hasSuccess := hasPrevC && prevC.Report.Status == Succeeded
		overdue := now.After(r.Slot.Add(RunBudget)) || (hasSuccess && now.After(prevC.Report.EffectiveNext().Add(RunBudget)))
		if overdue {
			st.coverage = Coverage{
				Server:       st.server,
				NodeID:       st.nodeID,
				Status:       Failed,
				Reason:       "overdue",
				LastSuccess:  lastSuccess,
				Next:         r.EffectiveNext(),
				RequireAfter: reqAfter,
			}
			st.healthy = false
			return
		}
		st.coverage = Coverage{
			Server:       st.server,
			NodeID:       st.nodeID,
			Status:       Running,
			LastSuccess:  lastSuccess,
			Next:         r.EffectiveNext(),
			RequireAfter: reqAfter,
		}
		st.healthy = hasSuccess && (reqAfter.IsZero() || prevC.Report.Slot.After(reqAfter))

	case Succeeded:
		if !reqAfter.IsZero() && !r.Slot.After(reqAfter) {
			if r.LastSuccess.After(lastSuccess) {
				lastSuccess = r.LastSuccess
			}
			st.coverage = Coverage{
				Server:       st.server,
				NodeID:       st.nodeID,
				Status:       Failed,
				Reason:       "fresh scan required",
				LastSuccess:  lastSuccess,
				Next:         r.EffectiveNext(),
				RequireAfter: reqAfter,
			}
			st.healthy = false
			return
		}
		if !hasPrevC || !r.Slot.Equal(prevC.Report.Slot) {
			st.contrib = Contribution{Server: st.server, NodeID: st.nodeID, Report: cloneReport(r)}
		}
		st.contrib.Report.ScheduledNext = r.ScheduledNext
		st.hasContrib = true
		if now.After(r.EffectiveNext().Add(RunBudget)) {
			st.coverage = Coverage{
				Server:       st.server,
				NodeID:       st.nodeID,
				Status:       Failed,
				Reason:       "overdue",
				LastSuccess:  r.LastSuccess,
				Next:         r.EffectiveNext(),
				RequireAfter: reqAfter,
			}
			st.healthy = false
			return
		}
		st.coverage = Coverage{
			Server:       st.server,
			NodeID:       st.nodeID,
			Status:       Succeeded,
			LastSuccess:  r.LastSuccess,
			Next:         r.EffectiveNext(),
			RequireAfter: time.Time{},
		}
		st.healthy = true
	}
}

func collectWorkloads(prevAssess map[Workload]Assessment, owners []Owner, gaps []Gap, servers []serverState) []Workload {
	set := make(map[Workload]bool, len(prevAssess)+len(owners))
	for w := range prevAssess {
		set[w] = true
	}
	for _, o := range owners {
		if validWorkload(o.Workload, false) {
			set[o.Workload] = true
		}
	}
	for _, srv := range servers {
		for w := range srv.currentPairs {
			set[w] = true
		}
	}
	for _, g := range gaps {
		if validWorkload(g.Workload, false) {
			set[g.Workload] = true
		}
	}
	list := make([]Workload, 0, len(set))
	for w := range set {
		list = append(list, w)
	}
	slices.SortFunc(list, compareWorkload)
	return list
}

func assessWorkload(w Workload, prevAssess map[Workload]Assessment, servers []serverState, ev Evidence, allServersHealthy bool) (Assessment, bool) {
	owned := admittedByOwners(w, ev.Owners)
	hasGap := workloadHasGap(w, ev.Gaps)
	prev, hasPrev := prevAssess[w]

	byKey := map[imageFindingIdentity]Affected{}
	pendingSet := map[string]bool{}
	assessedOnline := map[string]bool{}
	runningCount := 0
	observed := false
	combineOverflow := false
	anyInvUnavailable := false
	assessedAt := time.Time{}

	addFinding := func(imgID string, f Finding, server string) {
		if !Actionable(f.Severity, f.Fixed) {
			return
		}
		if fixed, err := combineFixes(f.Fixed, ""); err != nil {
			combineOverflow = true
		} else {
			f.Fixed = fixed
		}
		key := imageFindingIdentity{ImageID: imgID, Finding: identityOfFinding(f)}
		if cur, ok := byKey[key]; ok {
			if severityOrder(f.Severity) < severityOrder(cur.Finding.Severity) {
				cur.Finding.Severity = f.Severity
			}
			cur.Servers = append(cur.Servers, server)
			byKey[key] = cur
			return
		}
		byKey[key] = Affected{
			ImageID: imgID,
			Finding: f,
			Servers: []string{server},
		}
	}

	for _, srv := range servers {
		observed = observed || srv.observedWorkloads[w]
		if srv.invValid {
			for imgID := range srv.currentPairs[w] {
				runningCount++
				repFindings, assessed := srv.assessedPairs[RunningPair{Workload: w, ImageID: imgID}]
				if !assessed {
					pendingSet[imgID] = true
					continue
				}
				assessedOnline[imgID] = true
				if srv.evidenceAt.After(assessedAt) {
					assessedAt = srv.evidenceAt
				}
				for _, f := range repFindings {
					addFinding(imgID, f, srv.server)
				}
			}
			continue
		}

		anyInvUnavailable = true
		for pair, repFindings := range srv.assessedPairs {
			if pair.Workload != w {
				continue
			}
			for _, f := range repFindings {
				if hasPrev && (!srv.hasContrib || !previousFindingOnServer(prev, srv.prevServerName, pair, f)) {
					continue
				}
				addFinding(pair.ImageID, f, srv.server)
			}
		}
	}

	if anyInvUnavailable && hasPrev {
		for _, pid := range prev.PendingIDs {
			if !assessedOnline[pid] {
				pendingSet[pid] = true
			}
		}
	}

	taskReason := workloadTaskReason(w, ev.Gaps)
	if !owned && hasPrev {
		absent := false
		taskReason = observation.Fold(ev.Retirement[w],
			func(struct{}) string { return RetirementUnconfirmed },
			func() string { absent = true; return "" },
			func(reason string) string {
				if reason == TaskInventoryUnavailable {
					return reason
				}
				return RetirementUnconfirmed
			},
		)
		if absent && !observed && runningCount == 0 && !hasGap && allServersHealthy && ev.OwnershipComplete && !anyInvUnavailable {
			return Assessment{}, false
		}
	}

	findings := make([]Affected, 0, len(byKey))
	for _, af := range byKey {
		slices.Sort(af.Servers)
		af.Servers = slices.Compact(af.Servers)
		findings = append(findings, af)
	}
	slices.SortFunc(findings, compareAffected)

	pendingIDs := make([]string, 0, len(pendingSet))
	for id := range pendingSet {
		pendingIDs = append(pendingIDs, id)
	}
	slices.Sort(pendingIDs)

	complete := owned && allServersHealthy && ev.OwnershipComplete && !hasGap && len(pendingIDs) == 0 && !combineOverflow && runningCount > 0

	if assessedAt.IsZero() && hasPrev {
		assessedAt = prev.AssessedAt
	}

	var retained *RetainedIncident
	if hasPrev {
		retained = unresolvedIncident(prev, findings, complete)
	}

	lastOwners := workloadOwners(w, ev.Owners)
	if !owned {
		lastOwners = slices.Clone(prev.LastOwners)
		if len(lastOwners) == 0 {
			lastOwners = workloadOwners(w, ev.DepartedOwners)
		}
	}
	return Assessment{
		LastOwners: lastOwners,
		Workload:   w,
		Findings:   findings,
		PendingIDs: pendingIDs,
		Retained:   retained,
		Complete:   complete,
		AssessedAt: assessedAt,
		TaskReason: taskReason,
	}, true
}

func previousFindingOnServer(prev Assessment, server string, pair RunningPair, f Finding) bool {
	if server == "" || prev.Workload != pair.Workload {
		return false
	}
	for _, af := range prev.Findings {
		if af.ImageID == pair.ImageID && af.Finding.Advisory == f.Advisory &&
			af.Finding.Package == f.Package && af.Finding.Installed == f.Installed &&
			slices.Contains(af.Servers, server) {
			return true
		}
	}
	return false
}

func unresolvedIncident(prev Assessment, current []Affected, complete bool) *RetainedIncident {
	if complete {
		return nil
	}
	currentRank := checkSeverityRank(findingsSeverity(current))
	lowered := checkSeverityRank(prev.Severity()) > currentRank
	// A disappeared image stays unresolved during incomplete coverage even
	// when no replacement ID is known yet, as for a disconnected new node.
	ids := retainedImageIDs(prev, current)
	if lowered {
		// A still-current image can retain a more severe unresolved assessment.
		for _, af := range prev.Findings {
			if checkSeverityRank(findingsSeverity([]Affected{af})) > currentRank {
				ids = append(ids, af.ImageID)
			}
		}
		if prev.Retained != nil && checkSeverityRank(prev.Retained.Severity) > currentRank {
			ids = append(ids, prev.Retained.ImageIDs...)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return nil
	}
	var unresolved []Affected
	for _, af := range prev.Findings {
		if slices.Contains(ids, af.ImageID) {
			unresolved = append(unresolved, af)
		}
	}
	severity := findingsSeverity(unresolved)
	if prev.Retained != nil && checkSeverityRank(prev.Retained.Severity) > checkSeverityRank(severity) {
		for _, id := range prev.Retained.ImageIDs {
			if slices.Contains(ids, id) {
				severity = prev.Retained.Severity
				break
			}
		}
	}
	return &RetainedIncident{Severity: severity, ImageIDs: ids}
}

func retainedImageIDs(prev Assessment, current []Affected) []string {
	all := map[string]bool{}
	for _, af := range prev.Findings {
		all[af.ImageID] = true
	}
	if prev.Retained != nil {
		for _, id := range prev.Retained.ImageIDs {
			all[id] = true
		}
	}
	present := map[string]bool{}
	for _, af := range current {
		present[af.ImageID] = true
	}
	removed := make([]string, 0, len(all))
	for id := range all {
		if !present[id] {
			removed = append(removed, id)
		}
	}
	slices.Sort(removed)
	return removed
}

func matchesWorkloadScope(pattern, target Workload) bool {
	if pattern == target {
		return true
	}
	return pattern.Kind == "compose" && pattern.Role == "" &&
		target.Kind == "compose" &&
		pattern.Project == target.Project &&
		pattern.Environment == target.Environment &&
		pattern.App == target.App &&
		dockername.Valid(target.Role)
}

func admittedByOwners(w Workload, owners []Owner) bool {
	for _, o := range owners {
		if matchesWorkloadScope(o.Workload, w) {
			return true
		}
	}
	return false
}

func workloadHasGap(w Workload, gaps []Gap) bool {
	for _, g := range gaps {
		if matchesWorkloadScope(g.Workload, w) {
			return true
		}
	}
	return false
}

// workloadTaskReason is the task-evidence reason among w's gaps. A gap's other reasons are not for display.
func workloadTaskReason(w Workload, gaps []Gap) string {
	for _, reason := range []string{TaskInventoryUnavailable, UnregisteredNode} {
		for _, g := range gaps {
			if g.Reason == reason && matchesWorkloadScope(g.Workload, w) {
				return reason
			}
		}
	}
	return ""
}

func safeReason(reason, fallback string) string {
	if validText(reason, maxReasonBytes, false) {
		return reason
	}
	return fallback
}

func compareAffected(a, b Affected) int {
	return cmp.Or(compareFinding(a.Finding, b.Finding), cmp.Compare(a.Finding.Fixed, b.Finding.Fixed), cmp.Compare(a.ImageID, b.ImageID))
}

func sortCheckpoint(cp *Checkpoint) {
	slices.SortFunc(cp.Contributions, func(a, b Contribution) int {
		return cmp.Or(cmp.Compare(a.NodeID, b.NodeID), cmp.Compare(a.Server, b.Server))
	})
	slices.SortFunc(cp.Coverage, func(a, b Coverage) int {
		return cmp.Or(cmp.Compare(a.NodeID, b.NodeID), cmp.Compare(a.Server, b.Server))
	})
	slices.SortFunc(cp.Assessments, func(a, b Assessment) int {
		return compareWorkload(a.Workload, b.Workload)
	})
}

func cloneReport(r Report) Report {
	out := r
	if r.Images != nil {
		out.Images = make([]Image, len(r.Images))
		for i, im := range r.Images {
			im.Owners = slices.Clone(im.Owners)
			im.Findings = slices.Clone(im.Findings)
			out.Images[i] = im
		}
	}
	return out
}

func cloneContribution(c Contribution) Contribution {
	c.Report = cloneReport(c.Report)
	return c
}

func renamedContribution(c Contribution, server string) Contribution {
	c = cloneContribution(c)
	c.Server = server
	c.Report.Server = server
	return c
}

func cloneAssessment(a Assessment) Assessment {
	out := a
	if a.Findings != nil {
		out.Findings = make([]Affected, len(a.Findings))
		for i, af := range a.Findings {
			af.Servers = slices.Clone(af.Servers)
			out.Findings[i] = af
		}
	}
	out.PendingIDs = slices.Clone(a.PendingIDs)
	out.LastOwners = slices.Clone(a.LastOwners)
	if a.Retained != nil {
		out.Retained = &RetainedIncident{
			Severity: a.Retained.Severity,
			ImageIDs: slices.Clone(a.Retained.ImageIDs),
		}
	}
	return out
}

// MarshalJSON sorts copies so equivalent checkpoints serialize deterministically
// without mutating snapshots held by concurrent readers.
func (c Checkpoint) MarshalJSON() ([]byte, error) {
	type wire Checkpoint
	out := wire{
		Version:       c.Version,
		Contributions: make([]Contribution, len(c.Contributions)),
		Assessments:   make([]Assessment, len(c.Assessments)),
		Coverage:      slices.Clone(c.Coverage),
	}
	if out.Coverage == nil {
		out.Coverage = []Coverage{}
	}
	for i, contrib := range c.Contributions {
		out.Contributions[i] = cloneContribution(contrib)
	}
	for i, assess := range c.Assessments {
		cp := cloneAssessment(assess)
		slices.SortFunc(cp.LastOwners, compareHistoricalOwner)
		if cp.Findings == nil {
			cp.Findings = []Affected{}
		}
		for j := range cp.Findings {
			if cp.Findings[j].Servers == nil {
				cp.Findings[j].Servers = []string{}
			}
			slices.Sort(cp.Findings[j].Servers)
		}
		slices.SortFunc(cp.Findings, compareAffected)
		if cp.PendingIDs == nil {
			cp.PendingIDs = []string{}
		}
		slices.Sort(cp.PendingIDs)
		if cp.Retained != nil && cp.Retained.ImageIDs != nil {
			slices.Sort(cp.Retained.ImageIDs)
		}
		out.Assessments[i] = cp
	}
	cp := Checkpoint(out)
	sortCheckpoint(&cp)
	return json.Marshal(wire(cp))
}

func (c *Checkpoint) UnmarshalJSON(data []byte) error {
	type wire Checkpoint
	if len(data) > MaxCheckpointBytes || !utf8.Valid(data) {
		return errCheckpoint
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil {
		return errCheckpoint
	}
	for _, key := range []string{"version", "contributions", "assessments", "coverage"} {
		value, ok := members[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errCheckpoint
		}
	}
	if err := checkCheckpointTimestamps(members["assessments"], members["coverage"]); err != nil {
		return err
	}
	var next wire
	if strictjson.Unmarshal(data, &next) != nil {
		return errCheckpoint
	}
	*c = Checkpoint(next)
	return nil
}

func checkCheckpointTimestamps(assessmentsRaw, coverageRaw json.RawMessage) error {
	var assessments []map[string]json.RawMessage
	if json.Unmarshal(assessmentsRaw, &assessments) != nil || assessments == nil {
		return errCheckpoint
	}
	for _, a := range assessments {
		if !validTimestamp(a["assessed_at"]) {
			return errCheckpoint
		}
	}
	var coverage []map[string]json.RawMessage
	if json.Unmarshal(coverageRaw, &coverage) != nil || coverage == nil {
		return errCheckpoint
	}
	for _, cov := range coverage {
		if slot, ok := cov["slot"]; ok && !validTimestamp(slot) {
			return errCheckpoint
		}
		for _, key := range []string{"last_success", "next", "require_after"} {
			if !validTimestamp(cov[key]) {
				return errCheckpoint
			}
		}
	}
	return nil
}

// DecodeCheckpoint strictly decodes and validates a persisted cluster checkpoint
// against the scanner clock.
func DecodeCheckpoint(data []byte, now time.Time) (Checkpoint, error) {
	if len(data) > MaxCheckpointBytes || now.IsZero() {
		return Checkpoint{}, errCheckpoint
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return Checkpoint{}, errCheckpoint
	}
	if err := validateCheckpoint(cp, now); err != nil {
		return Checkpoint{}, err
	}
	restoreObservedSlots(&cp, now)
	return cp, nil
}

func restoreObservedSlots(cp *Checkpoint, now time.Time) {
	contributions := make(map[string]Contribution, len(cp.Contributions))
	for _, c := range cp.Contributions {
		contributions[c.NodeID] = c
	}
	for i := range cp.Coverage {
		cov := &cp.Coverage[i]
		c, hasContribution := contributions[cov.NodeID]
		if cov.ObservedStatus == "" && cov.Status == Running {
			cov.ObservedStatus = Running
		}
		// The successful report names the rescan occurrence; Next alone cannot
		// reconstruct it across schedule changes or daylight saving.
		if cov.Slot.IsZero() && cov.ObservedStatus == Running && hasContribution &&
			c.Report.EffectiveNext().After(c.Report.Slot) && !c.Report.EffectiveNext().After(now) && cov.Next.After(c.Report.EffectiveNext()) {
			cov.Slot = c.Report.EffectiveNext()
		}
		if cov.Slot.IsZero() && cov.Status == Succeeded && hasContribution {
			cov.Slot = c.Report.Slot
		}
		if cov.ObservedStatus == "" && hasContribution && cov.Slot.Equal(c.Report.Slot) {
			cov.ObservedStatus = Succeeded
		}
	}
}

func validateCheckpoint(cp Checkpoint, now time.Time) error {
	if now.IsZero() || cp.Version != 1 || cp.Contributions == nil || cp.Assessments == nil || cp.Coverage == nil || !withinBytes(cp, MaxCheckpointBytes) {
		return errCheckpoint
	}
	seenContrib := make(map[string]bool, len(cp.Contributions))
	for _, c := range cp.Contributions {
		if !validServer(c.Server, c.NodeID) || seenContrib[c.NodeID] || c.Report.Status != Succeeded || c.Report.Server != c.Server || c.Report.NodeID != c.NodeID || ValidateReport(c.Report, now) != nil {
			return errCheckpoint
		}
		seenContrib[c.NodeID] = true
	}
	seenCov := make(map[string]bool, len(cp.Coverage))
	for _, cov := range cp.Coverage {
		if !validServer(cov.Server, cov.NodeID) || seenCov[cov.NodeID] || !validCoverageStatus(cov.Status) || !validObservedIdentity(cov) || (cov.ObservedStatus != "" && !validCoverageStatus(cov.ObservedStatus)) || !validText(cov.Reason, maxReasonBytes, true) || cov.Slot.After(now) || (!cov.Slot.IsZero() && !cov.Next.After(cov.Slot)) || cov.LastSuccess.After(now) || cov.RequireAfter.After(now) {
			return errCheckpoint
		}
		seenCov[cov.NodeID] = true
	}
	seenWorkloads := make(map[Workload]bool, len(cp.Assessments))
	for _, a := range cp.Assessments {
		if !validWorkload(a.Workload, false) || seenWorkloads[a.Workload] || a.Findings == nil || a.PendingIDs == nil || a.AssessedAt.After(now) {
			return errCheckpoint
		}
		seenWorkloads[a.Workload] = true
		if err := validateAssessmentBody(a); err != nil {
			return err
		}
	}
	return nil
}

func validObservedIdentity(cov Coverage) bool {
	if cov.ReportHash == "" {
		return true
	}
	hash, err := hex.DecodeString(cov.ReportHash)
	return cov.ObservedStatus != "" && err == nil && len(hash) == sha256.Size &&
		hex.EncodeToString(hash) == cov.ReportHash && (cov.ObservedStatus == Pending) == cov.Slot.IsZero()
}

func validCoverageStatus(s Status) bool {
	switch s {
	case Pending, Running, Succeeded, Failed:
		return true
	default:
		return false
	}
}

func validateAssessmentBody(a Assessment) error {
	if len(a.LastOwners) > 0 {
		if ValidateOwnership(Ownership{Server: "history", NodeID: "history", Owners: a.LastOwners}) != nil {
			return errCheckpoint
		}
		for _, o := range a.LastOwners {
			if !matchesWorkloadScope(o.Workload, a.Workload) {
				return errCheckpoint
			}
		}
	}

	if a.Complete && (len(a.PendingIDs) > 0 || a.Retained != nil) {
		return errCheckpoint
	}
	seenFindings := make(map[imageFindingIdentity]bool, len(a.Findings))
	for _, af := range a.Findings {
		if !imageDigest.MatchString(af.ImageID) || !validFinding(af.Finding) || !Actionable(af.Finding.Severity, af.Finding.Fixed) || len(af.Servers) == 0 {
			return errCheckpoint
		}
		finding := af.Finding
		fixed, err := combineFixes(finding.Fixed, "")
		if err != nil {
			return errCheckpoint
		}
		finding.Fixed = fixed
		key := imageFindingIdentity{ImageID: af.ImageID, Finding: identityOfFinding(finding)}
		if seenFindings[key] {
			return errCheckpoint
		}
		seenFindings[key] = true
		seenServers := make(map[string]bool, len(af.Servers))
		for _, s := range af.Servers {
			if !manifest.ValidServerName(s) || seenServers[s] {
				return errCheckpoint
			}
			seenServers[s] = true
		}
	}
	seenPending := make(map[string]bool, len(a.PendingIDs))
	for _, id := range a.PendingIDs {
		if !imageDigest.MatchString(id) || seenPending[id] {
			return errCheckpoint
		}
		seenPending[id] = true
	}
	if a.Retained != nil {
		if (a.Retained.Severity != severityCritical && a.Retained.Severity != severityWarning) || len(a.Retained.ImageIDs) == 0 {
			return errCheckpoint
		}
		seenRetained := make(map[string]bool, len(a.Retained.ImageIDs))
		for _, id := range a.Retained.ImageIDs {
			if !imageDigest.MatchString(id) || seenRetained[id] {
				return errCheckpoint
			}
			seenRetained[id] = true
		}
	}
	return nil
}

// workloadOwners preserves physical identities, including wildcard Compose roles.
func workloadOwners(w Workload, owners []Owner) []Owner {
	var out []Owner
	for _, o := range owners {
		if matchesWorkloadScope(o.Workload, w) {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, compareHistoricalOwner)
	return slices.Compact(out)
}

func compareHistoricalOwner(a, b Owner) int {
	if n := compareWorkload(a.Workload, b.Workload); n != 0 {
		return n
	}
	if n := cmp.Compare(a.ServiceID, b.ServiceID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.ServiceName, b.ServiceName); n != 0 {
		return n
	}
	return cmp.Compare(a.ComposeProject, b.ComposeProject)
}
