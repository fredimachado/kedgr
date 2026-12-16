// Package trivy defines bounded scanner evidence and daily scheduling.
package trivy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kedgr/internal/dockername"
	"kedgr/internal/manifest"
	"kedgr/internal/schedule"
	"kedgr/internal/scope"
	"kedgr/internal/strictjson"
)

type Hour uint8

type Config struct {
	Hour Hour `json:"hour"`
}

type Workload struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Role        string `json:"role"`
	Kind        string `json:"kind"`
}

type Owner struct {
	Workload       Workload `json:"workload"`
	ServiceID      string   `json:"service_id,omitempty"`
	ServiceName    string   `json:"service_name,omitempty"`
	ComposeProject string   `json:"compose_project,omitempty"`
}

type Ownership struct {
	Server string  `json:"server"`
	NodeID string  `json:"node_id"`
	Owners []Owner `json:"owners"`
}

type RunningPair struct {
	Workload Workload `json:"workload"`
	ImageID  string   `json:"image_id"`
}

type InventorySnapshot struct {
	Server     string        `json:"server"`
	NodeID     string        `json:"node_id"`
	ObservedAt time.Time     `json:"observed_at"`
	Pairs      []RunningPair `json:"pairs"`
}

type Finding struct {
	Advisory  string `json:"advisory"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Severity  string `json:"severity"`
}

type Image struct {
	ID       string     `json:"id"`
	Owners   []Workload `json:"owners"`
	Findings []Finding  `json:"findings"`
}

type Status string

const (
	Pending   Status = "pending"
	Running   Status = "running"
	Succeeded Status = "succeeded"
	Failed    Status = "failed"
)

type Report struct {
	Version       int       `json:"version"`
	Server        string    `json:"server"`
	NodeID        string    `json:"node_id"`
	Slot          time.Time `json:"slot"`
	Finished      time.Time `json:"finished"`
	Next          time.Time `json:"next"`
	ScheduledNext time.Time `json:"scheduled_next,omitzero"`
	LastSuccess   time.Time `json:"last_success"`
	Status        Status    `json:"status"`
	Reason        string    `json:"reason,omitempty"`
	Images        []Image   `json:"images"`
}

// EffectiveNext returns the authoritative occurrence without changing scan evidence.
func (r Report) EffectiveNext() time.Time {
	if !r.ScheduledNext.IsZero() {
		return r.ScheduledNext
	}
	return r.Next
}

// Limits bound complete assessments; exceeding one invalidates coverage.
const (
	MaxOwnershipBytes    = 1 << 20
	MaxOwners            = 4096
	MaxStdoutBytes       = 32 << 20
	MaxStderrBytes       = 64 << 10
	MaxReportBytes       = 4 << 20
	MaxInventoryBytes    = 2 << 20
	MaxRunningPairs      = 8192
	MaxNodeResponseBytes = 6<<20 + 4<<10
	MaxImages            = 512
	MaxAssociations      = 8192
	MaxFindings          = 16384
	MaxAdvisoryBytes     = 128
	MaxPackageBytes      = 256
	MaxInstalledBytes    = 128
	MaxFixedBytes        = 256
	MaxCheckpointBytes   = 32 << 20
	MaxDetailBytes       = 512
	MaxSampleFindings    = 3
)

// ClockSkew is the single fixed clock-skew allowance between the agent and a
// remote node when validating scanner report and inventory timestamps.
const ClockSkew = 30 * time.Second

var (
	errHour        = errors.New("trivy hour must be a decimal hour from 0 to 23")
	errConfig      = errors.New("invalid trivy configuration")
	errOwnership   = errors.New("invalid trivy ownership")
	errInventory   = errors.New("invalid trivy inventory")
	errReport      = errors.New("invalid trivy report")
	imageDigest    = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	composeProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	// time.Time.UnmarshalJSON normalizes impossible zone offsets such as +00:60.
	timestampSyntax = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

func ParseHour(text string) (Hour, error) {
	if text == "" || len(text) > 2 {
		return 0, errHour
	}
	for _, c := range text {
		if c < '0' || c > '9' {
			return 0, errHour
		}
	}
	n, err := strconv.Atoi(text)
	if err != nil || n > 23 {
		return 0, errHour
	}
	return Hour(n), nil
}
func (c Config) Validate() error {
	if c.Hour > 23 {
		return errHour
	}
	return nil
}

// UnmarshalJSON distinguishes an explicitly selected midnight from an absent hour.
func (c *Config) UnmarshalJSON(data []byte) error {
	var wire struct {
		Hour *Hour `json:"hour"`
	}
	if strictjson.Unmarshal(data, &wire) != nil || wire.Hour == nil {
		return errConfig
	}
	next := Config{Hour: *wire.Hour}
	if err := next.Validate(); err != nil {
		return err
	}
	*c = next
	return nil
}
func Daily(hour Hour, loc *time.Location) (schedule.Schedule, error) {
	if err := (Config{Hour: hour}).Validate(); err != nil {
		return schedule.Schedule{}, err
	}
	if loc == nil {
		return schedule.Schedule{}, errors.New("trivy schedule requires a time zone")
	}
	return schedule.ParseIn(fmt.Sprintf("0 %d * * *", hour), loc)
}
func Next(hour Hour, loc *time.Location, now time.Time) (time.Time, error) {
	s, err := Daily(hour, loc)
	if err != nil {
		return time.Time{}, err
	}
	return s.Next(now), nil
}
func (w Workload) Name() string { return w.App + "/" + w.Role }

func validWorkload(w Workload, projectOwner bool) bool {
	if !scope.ValidProject(w.Project) || !scope.ValidEnvironment(w.Environment) || (scope.ID{Project: w.Project, Environment: w.Environment}).CheckLength() != nil || !manifest.ValidAppName(w.App) {
		return false
	}
	switch w.Kind {
	case "image":
		return manifest.ValidAppName(w.Role)
	case "compose":
		return (projectOwner && w.Role == "") || dockername.Valid(w.Role)
	default:
		return false
	}
}
func validServer(server, node string) bool {
	return manifest.ValidServerName(server) && dockername.Valid(node)
}
func withinBytes(v any, limit int) bool {
	b, err := json.Marshal(v)
	return err == nil && len(b) <= limit
}
func validText(s string, limit int, empty bool) bool {
	return (empty || s != "") && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
func ValidateOwnership(o Ownership) error {
	if !validServer(o.Server, o.NodeID) || o.Owners == nil || len(o.Owners) > MaxOwners || !withinBytes(o, MaxOwnershipBytes) {
		return errOwnership
	}
	seen := map[string]bool{}
	serviceNames := map[string]bool{}
	for _, owner := range o.Owners {
		if !validWorkload(owner.Workload, true) {
			return errOwnership
		}
		var key string
		switch owner.Workload.Kind {
		case "image":
			if !dockername.Valid(owner.ServiceID) || !dockername.Valid(owner.ServiceName) || owner.ComposeProject != "" {
				return errOwnership
			}
			if serviceNames[owner.ServiceName] {
				return errOwnership
			}
			serviceNames[owner.ServiceName] = true
			key = "service/" + owner.ServiceID
		case "compose":
			if !composeProject.MatchString(owner.ComposeProject) || owner.ServiceID != "" || owner.ServiceName != "" {
				return errOwnership
			}
			key = "compose/" + owner.ComposeProject
		}
		if seen[key] {
			return errOwnership
		}
		seen[key] = true
	}
	return nil
}

// UnmarshalJSON keeps required arrays and timestamps distinct from zero values.
func (s *InventorySnapshot) UnmarshalJSON(data []byte) error {
	type wire InventorySnapshot
	var next wire
	if len(data) > MaxInventoryBytes || !utf8.Valid(data) {
		return errInventory
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil || !validTimestamp(members["observed_at"]) || strictjson.UnmarshalWithLimits(data, &next, InventoryArrayLimit()) != nil {
		return errInventory
	}
	*s = InventorySnapshot(next)
	return nil
}
func ValidateInventory(s InventorySnapshot, now time.Time) error {
	if !validServer(s.Server, s.NodeID) || now.IsZero() || s.ObservedAt.IsZero() || s.ObservedAt.After(now) || s.Pairs == nil || len(s.Pairs) > MaxRunningPairs || !withinBytes(s, MaxInventoryBytes) {
		return errInventory
	}
	seen := map[RunningPair]bool{}
	images := map[string]bool{}
	for _, p := range s.Pairs {
		if !validWorkload(p.Workload, false) || !imageDigest.MatchString(p.ImageID) || seen[p] {
			return errInventory
		}
		seen[p] = true
		images[p.ImageID] = true
		if len(images) > MaxImages {
			return errInventory
		}
	}
	return nil
}

func (r *Report) UnmarshalJSON(data []byte) error {
	type wire Report
	var next wire
	if len(data) > MaxReportBytes || !utf8.Valid(data) {
		return errReport
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil {
		return errReport
	}
	for _, key := range []string{"version", "slot", "finished", "next", "last_success"} {
		value, ok := members[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) || (key != "version" && !validTimestamp(value)) {
			return errReport
		}
	}
	if raw, present := members["scheduled_next"]; present {
		var scheduled time.Time
		if !validTimestamp(raw) || json.Unmarshal(raw, &scheduled) != nil || scheduled.IsZero() {
			return errReport
		}
	}
	if strictjson.UnmarshalWithLimits(data, &next, ReportArrayLimits()...) != nil {
		return errReport
	}
	*r = Report(next)
	return nil
}

// ReportArrayLimits bounds a report's records while it is decoded, before any record slice is allocated. The prefix
// is the report's member path when it is nested in another document.
func ReportArrayLimits(prefix ...string) []strictjson.ArrayLimit {
	return []strictjson.ArrayLimit{
		{Path: slices.Concat(prefix, []string{"images"}), Max: MaxImages},
		{Path: slices.Concat(prefix, []string{"images", "owners"}), Max: MaxAssociations},
		{Path: slices.Concat(prefix, []string{"images", "findings"}), Max: MaxFindings},
	}
}

// InventoryArrayLimit bounds an inventory's pairs while it is decoded. The prefix is the inventory's member path when
// it is nested in another document.
func InventoryArrayLimit(prefix ...string) strictjson.ArrayLimit {
	return strictjson.ArrayLimit{Path: slices.Concat(prefix, []string{"pairs"}), Max: MaxRunningPairs}
}

func DecodeReport(data []byte, now time.Time) (Report, error) {
	if len(data) > MaxReportBytes {
		return Report{}, errReport
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return Report{}, errReport
	}
	if err := ValidateReport(r, now); err != nil {
		return Report{}, err
	}
	return r, nil
}
func validReportTimes(r Report, now time.Time) bool {
	if now.IsZero() || r.Next.IsZero() || r.Slot.After(now) || r.Finished.After(now) || r.LastSuccess.After(now) {
		return false
	}
	if !r.Slot.IsZero() && !r.Next.After(r.Slot) {
		return false
	}
	if !r.ScheduledNext.IsZero() && (!r.ScheduledNext.After(r.Slot) ||
		((r.Status == Succeeded || r.Status == Failed) && !r.ScheduledNext.After(r.Finished))) {
		return false
	}
	switch r.Status {
	case Pending:
		return r.Slot.IsZero() && r.Finished.IsZero() && r.LastSuccess.IsZero() && len(r.Images) == 0 && r.Reason == ""
	case Running:
		return !r.Slot.IsZero() && r.Finished.IsZero() && r.Reason == "" && (r.LastSuccess.IsZero() || r.LastSuccess.Before(r.Slot))
	case Succeeded:
		return !r.Slot.IsZero() && !r.Finished.IsZero() && !r.Finished.Before(r.Slot) && r.Next.After(r.Finished) && r.LastSuccess.Equal(r.Finished) && r.Reason == "" && r.Images != nil
	case Failed:
		return !r.Slot.IsZero() && !r.Finished.IsZero() && !r.Finished.Before(r.Slot) && r.Next.After(r.Finished) && (r.LastSuccess.IsZero() || r.LastSuccess.Before(r.Slot)) && validReason(r.Reason)
	default:
		return false
	}
}
func ValidateReport(r Report, now time.Time) error {
	if r.Version != 1 || !validServer(r.Server, r.NodeID) || !validReportTimes(r, now) || len(r.Images) > MaxImages || !withinBytes(r, MaxReportBytes) {
		return errReport
	}
	if len(r.Images) > 0 && r.LastSuccess.IsZero() {
		return errReport
	}
	seen := map[string]bool{}
	associations, findings := 0, 0
	for _, im := range r.Images {
		if !imageDigest.MatchString(im.ID) || seen[im.ID] || len(im.Owners) == 0 || im.Findings == nil {
			return errReport
		}
		seen[im.ID] = true
		owners := map[Workload]bool{}
		for _, w := range im.Owners {
			if !validWorkload(w, false) || owners[w] {
				return errReport
			}
			owners[w] = true
		}
		records := map[[3]string]bool{}
		for _, f := range im.Findings {
			key := [3]string{f.Advisory, f.Package, f.Installed}
			if !validFinding(f) || records[key] {
				return errReport
			}
			records[key] = true
		}
		associations += len(im.Owners)
		findings += len(im.Findings)
		if associations > MaxAssociations || findings > MaxFindings {
			return errReport
		}
	}
	return nil
}
func validFinding(f Finding) bool {
	if !validText(f.Advisory, MaxAdvisoryBytes, false) || !validText(f.Package, MaxPackageBytes, false) || !validText(f.Installed, MaxInstalledBytes, false) || !validText(f.Fixed, MaxFixedBytes, true) {
		return false
	}
	switch f.Severity {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN":
		return true
	default:
		return false
	}
}

// MarshalJSON sorts copies so equivalent assessments persist byte-identically
// without changing snapshots held by other readers.
func (r Report) MarshalJSON() ([]byte, error) {
	type wire Report
	out := wire(r)
	out.Images = slices.Clone(r.Images)
	for i, im := range out.Images {
		im.Owners = slices.Clone(im.Owners)
		im.Findings = slices.Clone(im.Findings)
		slices.SortFunc(im.Owners, compareWorkload)
		slices.SortFunc(im.Findings, func(a, b Finding) int {
			return cmp.Or(cmp.Compare(a.Advisory, b.Advisory), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Installed, b.Installed), cmp.Compare(a.Fixed, b.Fixed), cmp.Compare(a.Severity, b.Severity))
		})
		out.Images[i] = im
	}
	slices.SortFunc(out.Images, func(a, b Image) int { return cmp.Compare(a.ID, b.ID) })
	return json.Marshal(out)
}
func compareWorkload(a, b Workload) int {
	return cmp.Or(cmp.Compare(a.Project, b.Project), cmp.Compare(a.Environment, b.Environment), cmp.Compare(a.App, b.App), cmp.Compare(a.Role, b.Role), cmp.Compare(a.Kind, b.Kind))
}

func validReason(reason string) bool {
	switch reason {
	case "inventory", "ownership unavailable", "priority", "database", "timeout", "invalid report", "output limit", "interrupted run", "unavailable storage":
		return true
	default:
		return false
	}
}

func (o *Ownership) UnmarshalJSON(data []byte) error {
	type wire Ownership
	var next wire
	if len(data) > MaxOwnershipBytes || !utf8.Valid(data) ||
		strictjson.UnmarshalWithLimits(data, &next, strictjson.ArrayLimit{Path: []string{"owners"}, Max: MaxOwners}) != nil {
		return errOwnership
	}
	*o = Ownership(next)
	return nil
}

// ValidTimestampSyntax checks the scanner wire grammar before time parsing can
// normalize impossible zone offsets. Calendar validity still requires parsing.
func ValidTimestampSyntax(data json.RawMessage) bool {
	return validTimestamp(data)
}

func validTimestamp(data json.RawMessage) bool {
	var text string
	return json.Unmarshal(data, &text) == nil && timestampSyntax.MatchString(text)
}
